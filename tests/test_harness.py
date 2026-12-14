#!/usr/bin/env python3
"""Behavioral regression test suite for AGY Harness 2.0 (portable public edition).

Author: elvis
"""
from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


guard = _load_script("agy_harness_guard", REPO_ROOT / "hooks" / "harness-guard.py")
rr_mod = _load_script("agy_readonly_review", REPO_ROOT / "bin" / "agy-readonly-review")
chk_mod = _load_script("agy_check_harness", REPO_ROOT / "scripts" / "check_harness.py")
inst_mod = _load_script("agy_install", REPO_ROOT / "scripts" / "install.py")
priv_mod = _load_script("agy_check_privacy", REPO_ROOT / "scripts" / "check_privacy.py")
tail_mod = _load_script(
    "agy_extract_tail",
    REPO_ROOT / "skills" / "handoff-new-window" / "scripts" / "extract_session_tail.py",
)


class HarnessGuardTests(unittest.TestCase):
    def _eval(self, name: str, args: dict, *, cwd: str = "/tmp", policy: dict | None = None) -> dict:
        payload = json.dumps({"toolCall": {"name": name, "args": args}, "cwd": cwd})
        return guard.evaluate(payload, policy=policy if policy is not None else {})

    def test_blocks_direct_scope_locks_tampering_and_bypasses(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "governed-cli-autoloop"
            lock_dir = state_dir / "runtime" / "scope-locks"
            lock_file = lock_dir / "deadbeef.json"
            orig_state = os.environ.get("AUTOLOOP_STATE_ROOT")
            try:
                os.environ["AUTOLOOP_STATE_ROOT"] = str(state_dir / "runtime")
                self.assertEqual(self._eval("write_file", {"Path": str(lock_file)})["decision"], "deny")
                self.assertEqual(self._eval("edit_file", {"Path": str(lock_file)})["decision"], "deny")

                deny_cmds = [
                    f"rm -f {lock_file}",
                    f"echo '{{}}' > {lock_file}",
                    f"rm -f {lock_file} # autoloop_ctl.py",
                    f'python3 "$CTL" status x; rm -rf {lock_dir}',
                    f"rm -rf {state_dir}/runtime",
                    f"find {lock_dir} -delete",
                    f"unlink {lock_file}",
                    f"ls {lock_dir} | xargs rm -f",
                    f"cp /tmp/fake.json {lock_file}",
                    f"sed -i '' 's/a/b/' {lock_file}",
                    f"cd {lock_dir} && rm -f *.json",
                    f"cd {lock_dir} && cp /tmp/fake.json deadbeef.json",
                    f"cd {lock_dir} && cp -t . /tmp/fake.json",
                    f"python3 -c 'import pathlib; pathlib.Path(\"{lock_file}\").unlink()'",
                    f"python3 -c'import pathlib; pathlib.Path(\"{lock_file}\").unlink()' autoloop_ctl.py",
                    f"python3 -Bc'import pathlib; pathlib.Path(\"{lock_file}\").unlink()' autoloop_ctl.py",
                    f"python3 -m json.tool /tmp/fake.json {lock_file}",
                    f"env -i rm -rf {lock_dir}",
                    f'env -S "rm -rf {lock_dir}"',
                    f'env -S "rm -f" {lock_file}',
                    f"env -C {lock_dir} cp /tmp/fake.json deadbeef.json",
                    f"nice -n 10 rm -rf {lock_dir}",
                    f"command -- rm -rf {lock_dir}",
                ]
                for cmd in deny_cmds:
                    res = self._eval("run_command", {"CommandLine": cmd})
                    self.assertEqual(res["decision"], "deny", f"Expected deny for: {cmd}")

                # Parameter smuggling across Path + TargetFile must be blocked
                self.assertEqual(
                    self._eval(
                        "write_to_file",
                        {"Path": "/tmp/safe.txt", "TargetFile": str(lock_file)},
                    )["decision"],
                    "deny",
                )

                # $HOME expansion with trailing /. must also be blocked
                os.environ.pop("AUTOLOOP_STATE_ROOT", None)
                orig_home = os.environ.get("AGY_HARNESS_HOME")
                os.environ["AGY_HARNESS_HOME"] = str(tmp)
                try:
                    self.assertEqual(
                        self._eval(
                            "run_command",
                            {"CommandLine": 'rm -rf "$HOME/.local/state/governed-cli-autoloop/runtime/."'},
                        )["decision"],
                        "deny",
                    )
                    self.assertEqual(
                        self._eval(
                            "run_command",
                            {"CommandLine": 'env -iS \'rm -rf "$HOME/.local/state/governed-cli-autoloop/runtime/."\''},
                        )["decision"],
                        "deny",
                    )
                finally:
                    if orig_home is None:
                        os.environ.pop("AGY_HARNESS_HOME", None)
                    else:
                        os.environ["AGY_HARNESS_HOME"] = orig_home
                    os.environ["AUTOLOOP_STATE_ROOT"] = str(state_dir / "runtime")

                self.assertEqual(
                    self._eval("run_command", {"CommandLine": "rm -f *.json", "Cwd": str(lock_dir)})["decision"],
                    "deny",
                )

                allow_cmds = [
                    f"cat {lock_file} 2>&1",
                    f"python3 -m json.tool {lock_file}",
                    f"python3 -B -m json.tool {lock_file}",
                    f"sed -n '1,10p' {lock_file}",
                    f"cp {lock_file} /tmp/copy.json",
                    "python3 ~/.gemini/harness/autoloop/autoloop_ctl.py update-scope --req x.md --confirm-reason ok",
                    "python3 -B ~/.gemini/harness/autoloop/autoloop_ctl.py update-scope --req x.md --confirm-reason ok",
                ]
                for cmd in allow_cmds:
                    res = self._eval("run_command", {"CommandLine": cmd})
                    self.assertEqual(res["decision"], "allow", f"Expected allow for: {cmd}")
            finally:
                if orig_state is None:
                    os.environ.pop("AUTOLOOP_STATE_ROOT", None)
                else:
                    os.environ["AUTOLOOP_STATE_ROOT"] = orig_state

    def test_policy_driven_repo_workbench_build_and_blocked_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = root / "notes"
            wb = vault / "workbenches" / "demo-svc"
            policy = {
                "protected_repos": [
                    {
                        "name": "demo-svc",
                        "dir_markers": ["demo-svc"],
                        "redirect_workbench": str(wb),
                    }
                ],
                "workbench_isolation": {
                    "enabled": True,
                    "vault_root": str(vault),
                    "workbench_root": str(wb),
                    "allowed_repo_markers": ["demo-svc"],
                    "daily_kb_targets": [str(vault / "engineering")],
                    "bypass_env": "HARNESS_ALLOW_CROSS_WORKBENCH",
                },
                "required_build_tools": [
                    {
                        "bare_exe": "mvn",
                        "required_bin": "/opt/maven/bin/mvn",
                        "required_flags": ["-s", "--settings"],
                        "bypass_env": "HARNESS_ALLOW_SYSTEM_MVN",
                        "hint": "/opt/maven/bin/mvn -s ~/.m2/settings.xml test",
                    }
                ],
                "blocked_commands": [
                    {
                        "exe": "pi",
                        "with_any_args": ["-p", "--print"],
                        "reason": "Dormant pi -p disabled",
                    }
                ],
            }

            # Protected repo blocks AI docs, allows source code
            self.assertEqual(
                self._eval("write_file", {"Path": str(root / "demo-svc" / "AGENTS.md")}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval(
                    "write_file", {"Path": str(root / "demo-svc-wt1" / "docs" / "req" / "r1.md")}, policy=policy
                )["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("write_file", {"Path": str(root / "demo-svc" / "src" / "App.java")}, policy=policy)[
                    "decision"
                ],
                "allow",
            )

            # Workbench isolation blocks non-matching cwd (file write + obsidian CLI)
            wb_target = str(wb / "docs" / "learning-candidates" / "2026-12-14-x.md")
            self.assertEqual(
                self._eval("write_file", {"Path": wb_target}, cwd=str(root / "other-repo"), policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("write_file", {"Path": wb_target}, cwd=str(root / "demo-svc"), policy=policy)["decision"],
                "allow",
            )
            self.assertEqual(
                self._eval(
                    "run_command",
                    {"CommandLine": 'obsidian create path="workbenches/demo-svc/docs/req/a.md" content="x"'},
                    cwd=str(root / "other-repo"),
                    policy=policy,
                )["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval(
                    "run_command",
                    {"CommandLine": 'obsidian read path="workbenches/demo-svc/docs/req/a.md"'},
                    cwd=str(root / "other-repo"),
                    policy=policy,
                )["decision"],
                "allow",
            )

            # Build tool enforcement & bypass (incl. wrong absolute bin & -strict flag collision)
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "cd /tmp && mvn test"}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "/usr/bin/mvn test"}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "/opt/maven/bin/mvn test"}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "/opt/maven/bin/mvn -strict test"}, policy=policy)[
                    "decision"
                ],
                "deny",
            )
            self.assertEqual(
                self._eval(
                    "run_command", {"CommandLine": "/opt/maven/bin/mvn -s ~/.m2/settings.xml test"}, policy=policy
                )["decision"],
                "allow",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "HARNESS_ALLOW_SYSTEM_MVN=1 mvn test"}, policy=policy)[
                    "decision"
                ],
                "allow",
            )

            # Parameter smuggling into protected repo
            self.assertEqual(
                self._eval(
                    "replace_file_content",
                    {"Path": "/tmp/ok.txt", "TargetFile": str(root / "demo-svc" / "AGENTS.md")},
                    policy=policy,
                )["decision"],
                "deny",
            )

            # Shipped example policy has all sample rules disabled by default -> safe out of the box
            example_policy = json.loads(
                (REPO_ROOT / "config" / "harness-policy.example.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": "mvn test"}, policy=example_policy)["decision"],
                "allow",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": 'pi -p "review"'}, policy=example_policy)["decision"],
                "allow",
            )

            # Blocked dormant command (including via env -S wrapper)
            self.assertEqual(
                self._eval("run_command", {"CommandLine": 'pi -p "review"'}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": 'env -S \'pi -p "review"\''}, policy=policy)["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("run_command", {"CommandLine": 'env -S "mvn test"'}, policy=policy)["decision"],
                "deny",
            )

    def test_yields_immediately_during_readonly_review_env(self):
        guard_script = REPO_ROOT / "hooks" / "harness-guard.py"
        with tempfile.TemporaryDirectory() as tmp:
            policy_file = Path(tmp) / "policy.json"
            policy_file.write_text(
                json.dumps({"blocked_commands": [{"exe": "pi", "with_any_args": ["-p"], "reason": "blocked"}]}),
                encoding="utf-8",
            )
            payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": 'pi -p "hi"'}}})
            env = dict(os.environ)
            env["HARNESS_POLICY_PATH"] = str(policy_file)
            env["AGY_READONLY_REVIEW"] = "1"
            p = subprocess.run([str(guard_script)], input=payload, text=True, capture_output=True, env=env)
            self.assertEqual(p.returncode, 0)
            self.assertEqual(json.loads(p.stdout)["decision"], "allow")

            env.pop("AGY_READONLY_REVIEW", None)
            p2 = subprocess.run([str(guard_script)], input=payload, text=True, capture_output=True, env=env)
            self.assertEqual(p2.returncode, 0)
            self.assertEqual(json.loads(p2.stdout)["decision"], "deny")


class ReadonlyReviewGuardTests(unittest.TestCase):
    def test_allowlist_and_workspace_boundary(self):
        guard_sh = REPO_ROOT / "hooks" / "readonly-review-guard.sh"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            outside = Path(tmp) / "outside.txt"
            ws.mkdir()
            inside = ws / "ok.py"
            inside.write_text("x = 1\n", encoding="utf-8")
            outside.write_text("secret\n", encoding="utf-8")

            env_active = {**os.environ, "AGY_READONLY_REVIEW": "1"}
            env_idle = {k: v for k, v in os.environ.items() if k != "AGY_READONLY_REVIEW"}

            # Inactive env allows everything
            p_idle = subprocess.run(
                [str(guard_sh)],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}}),
                text=True,
                capture_output=True,
                env=env_idle,
            )
            self.assertEqual(json.loads(p_idle.stdout)["decision"], "allow")

            # Active env allows in-workspace read_file
            p_ok = subprocess.run(
                [str(guard_sh)],
                input=json.dumps(
                    {"cwd": str(ws), "toolCall": {"name": "read_file", "args": {"Path": str(inside)}}}
                ),
                text=True,
                capture_output=True,
                env=env_active,
            )
            self.assertEqual(json.loads(p_ok.stdout)["decision"], "allow")

            # Active env blocks outside-workspace read and non-read tools
            p_out = subprocess.run(
                [str(guard_sh)],
                input=json.dumps(
                    {"cwd": str(ws), "toolCall": {"name": "read_file", "args": {"Path": str(outside)}}}
                ),
                text=True,
                capture_output=True,
                env=env_active,
            )
            self.assertEqual(json.loads(p_out.stdout)["decision"], "deny")

            p_write = subprocess.run(
                [str(guard_sh)],
                input=json.dumps(
                    {"cwd": str(ws), "toolCall": {"name": "write_file", "args": {"Path": str(inside)}}}
                ),
                text=True,
                capture_output=True,
                env=env_active,
            )
            self.assertEqual(json.loads(p_write.stdout)["decision"], "deny")

            # Parameter smuggling (safe Path + outside AbsolutePath) must be denied
            p_smuggle = subprocess.run(
                [str(guard_sh)],
                input=json.dumps(
                    {
                        "cwd": str(ws),
                        "toolCall": {
                            "name": "view_file",
                            "args": {"Path": str(inside), "AbsolutePath": str(outside)},
                        },
                    }
                ),
                text=True,
                capture_output=True,
                env=env_active,
            )
            self.assertEqual(json.loads(p_smuggle.stdout)["decision"], "deny")

            # Relative path resolution uses payload cwd, not hook process cwd
            p_rel_ok = subprocess.run(
                [str(guard_sh)],
                input=json.dumps({"cwd": str(ws), "toolCall": {"name": "read_file", "args": {"Path": "ok.py"}}}),
                text=True,
                capture_output=True,
                env=env_active,
                cwd=str(Path(tmp)),
            )
            self.assertEqual(json.loads(p_rel_ok.stdout)["decision"], "allow")

            p_rel_escape = subprocess.run(
                [str(guard_sh)],
                input=json.dumps(
                    {"cwd": str(ws), "toolCall": {"name": "read_file", "args": {"Path": "../outside.txt"}}}
                ),
                text=True,
                capture_output=True,
                env=env_active,
                cwd=str(ws),
            )
            self.assertEqual(json.loads(p_rel_escape.stdout)["decision"], "deny")


class ReadonlyLauncherAndInstallTests(unittest.TestCase):
    def test_hot_reloads_models_json_and_blocks_shadowing(self):
        orig_cfg = os.environ.get("HARNESS_MODELS_CONFIG")
        orig_primary = os.environ.pop("AGY_REVIEW_PRIMARY_MODEL", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cfg_p = Path(tmp) / "models.json"
                cfg_p.write_text(
                    json.dumps(
                        {
                            "fast": "antigravity/gemini-4-neon:high",
                            "fast_escalated": "antigravity/claude-opus-5-5:high",
                            "pre_mr": "antigravity/claude-opus-5-5:high",
                            "fallback": "antigravity/gemini-4-neon:xhigh",
                            "manual_default": "antigravity/gemini-4-carbon:medium",
                            "manual_override_effort": False,
                        }
                    ),
                    encoding="utf-8",
                )
                os.environ["HARNESS_MODELS_CONFIG"] = str(cfg_p)
                _, _, m_default, is_def = rr_mod.parse_and_validate_args(["-p", "review diff"])
                self.assertEqual(m_default, "gemini-4-carbon-medium")
                self.assertTrue(is_def)
                _, _, m_effort, _ = rr_mod.parse_and_validate_args(["--effort", "xhigh", "-p", "review diff"])
                self.assertEqual(m_effort, "gemini-4-neon-xhigh")

                cfg_p.write_text(
                    json.dumps(
                        {
                            "manual_default": "antigravity/gemini-4-hydrogen:medium",
                            "manual_override_effort": True,
                        }
                    ),
                    encoding="utf-8",
                )
                _, _, m_hot, _ = rr_mod.parse_and_validate_args(["--effort", "high", "-p", "review diff"])
                self.assertEqual(m_hot, "gemini-4-hydrogen-medium")

                # Explicit --model validation and provider/model:effort normalization
                _, _, m_norm, _ = rr_mod.parse_and_validate_args(
                    ["--model", "antigravity/gemini-4-neon:high", "-p", "review diff"]
                )
                self.assertEqual(m_norm, "gemini-4-neon-high")
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        rr_mod.parse_and_validate_args(["--model", "-invalid", "-p", "review diff"])

                # Shadow detection catches local readonly-reviewer override
                ws = Path(tmp) / "shadow_ws"
                (ws / ".agents" / "agents").mkdir(parents=True)
                (ws / ".agents" / "agents" / "readonly-reviewer.md").write_text("override", encoding="utf-8")
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        rr_mod.check_no_workspace_shadowing([ws])
        finally:
            if orig_cfg is None:
                os.environ.pop("HARNESS_MODELS_CONFIG", None)
            else:
                os.environ["HARNESS_MODELS_CONFIG"] = orig_cfg
            if orig_primary is not None:
                os.environ["AGY_REVIEW_PRIMARY_MODEL"] = orig_primary

    def test_end_to_end_install_into_isolated_home_and_check_harness_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            # Pre-seed an existing custom hook to ensure merge preserves it
            hooks_dir = fake_home / ".gemini" / "config"
            hooks_dir.mkdir(parents=True)
            (hooks_dir / "hooks.json").write_text(
                json.dumps({"custom-hook": {"enabled": True}}),
                encoding="utf-8",
            )

            with contextlib.redirect_stdout(io.StringIO()):
                rc = inst_mod.main(
                    ["--home", str(fake_home), "--mode", "copy", "--with-policy", "--link-agents-shared"]
                )
            self.assertEqual(rc, 0)

            merged_hooks = json.loads((hooks_dir / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("custom-hook", merged_hooks)
            self.assertIn("readonly-review-guard", merged_hooks)
            self.assertIn("harness-guard", merged_hooks)

            # check_harness passes on freshly installed isolated home
            errs, size = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs, [], f"Unexpected runtime check errors: {errs}")
            self.assertLessEqual(size, chk_mod.GEMINI_MD_BYTE_LIMIT)

            # Re-install without --force preserves customized GEMINI.md
            gemini_md = fake_home / ".gemini" / "GEMINI.md"
            gemini_md.write_text("# Custom Constitution\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                inst_mod.main(["--home", str(fake_home), "--mode", "copy"])
            self.assertEqual(gemini_md.read_text(encoding="utf-8"), "# Custom Constitution\n")

            # Modifying readonly-reviewer.md fails integrity until --refresh-pins is run
            rr_agent = fake_home / ".gemini" / "config" / "agents" / "readonly-reviewer.md"
            rr_agent.write_text(rr_agent.read_text(encoding="utf-8") + "\n- Extra rule\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                errs_after_tamper, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("global integrity failed" in e for e in errs_after_tamper), errs_after_tamper)

            with contextlib.redirect_stdout(io.StringIO()):
                inst_mod.main(["--home", str(fake_home), "--refresh-pins"])
            errs_after_refresh, _ = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs_after_refresh, [], errs_after_refresh)

    def test_symlink_mode_install_passes_runtime_check_and_refresh_pins_detaches_safely(self):
        repo_launcher = REPO_ROOT / "bin" / "agy-readonly-review"
        repo_launcher_sha_before = inst_mod.sha256_file(repo_launcher)
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = inst_mod.main(["--home", str(fake_home), "--mode", "symlink", "--link-agents-shared"])
            self.assertEqual(rc, 0)
            self.assertTrue((fake_home / ".gemini" / "harness" / "hooks" / "harness-guard.py").is_symlink())
            self.assertTrue((fake_home / ".agents" / "skills" / "deep-research").is_symlink())
            errs, _ = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs, [], f"Unexpected symlink runtime errors: {errs}")

            # Replace symlinked reviewer with local copy & refresh pins -> detaches launcher without touching repo
            rr_agent = fake_home / ".gemini" / "config" / "agents" / "readonly-reviewer.md"
            content = rr_agent.read_text(encoding="utf-8") + "\n- Local custom note\n"
            rr_agent.unlink()
            rr_agent.write_text(content, encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                inst_mod.main(["--home", str(fake_home), "--refresh-pins"])

            installed_launcher = fake_home / ".gemini" / "antigravity-cli" / "bin" / "agy-readonly-review"
            self.assertFalse(installed_launcher.is_symlink())
            self.assertEqual(inst_mod.sha256_file(repo_launcher), repo_launcher_sha_before)
            errs2, _ = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs2, [], f"Unexpected errors after symlink detach refresh: {errs2}")

            # Verify check_runtime_home rejects non-wildcard matcher and non-dict hooks.json
            hooks_p = fake_home / ".gemini" / "config" / "hooks.json"
            hooks_data = json.loads(hooks_p.read_text(encoding="utf-8"))
            hooks_data["harness-guard"]["PreToolUse"][0]["matcher"] = "read_file"
            hooks_p.write_text(json.dumps(hooks_data), encoding="utf-8")
            errs_bad_matcher, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("wildcard handler mismatch" in e for e in errs_bad_matcher), errs_bad_matcher)

            hooks_p.write_text("[]", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                errs_bad_root, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("root must be a JSON object" in e for e in errs_bad_root), errs_bad_root)

    def test_same_path_deploy_guards_against_self_deletion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "same.py"
            f.write_text("print('keep')\n", encoding="utf-8")
            d = root / "skill_dir"
            d.mkdir()
            (d / "SKILL.md").write_text("keep\n", encoding="utf-8")

            actions: list[str] = []
            inst_mod._deploy_file(f, f, mode="symlink", overwrite=True, dry_run=False, actions=actions)
            inst_mod._deploy_dir_link(d, d, mode="copy", overwrite=True, dry_run=False, actions=actions)
            self.assertTrue(f.is_file() and not f.is_symlink())
            self.assertEqual(f.read_text(encoding="utf-8"), "print('keep')\n")
            self.assertTrue((d / "SKILL.md").is_file())
            self.assertTrue(all("SKIP (same path)" in a for a in actions), actions)


class RepoChecksPrivacyAndSessionTailTests(unittest.TestCase):
    def test_repo_check_and_privacy_scan_pass_on_repo(self):
        errs, size = chk_mod.check_repo(REPO_ROOT)
        self.assertEqual(errs, [], f"Repo check errors: {errs}")
        self.assertLessEqual(size, chk_mod.GEMINI_MD_BYTE_LIMIT)

        findings, scanned = priv_mod.scan_directory(REPO_ROOT)
        self.assertGreater(scanned, 10)
        self.assertEqual(findings, [], f"Privacy findings in repo: {findings}")

    def test_privacy_scanner_catches_leaks_and_ignores_placeholders(self):
        bad_home = "/" + "Users/" + "someone/secret.txt"
        bad_ip = ".".join(["10", "0", "0", "42"])
        bad_email = "dev@" + "corp-internal.example"
        bad_tok = "gho_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        sample = "\n".join([bad_home, bad_ip, bad_email, bad_tok])
        hits = priv_mod.scan_text("sample.txt", sample)
        self.assertEqual(len(hits), 4, hits)

        clean = "/Users/example/project\n31510101+codebyelvis@users.noreply.github.com\n127.0.0.1\n"
        self.assertEqual(priv_mod.scan_text("clean.txt", clean), [])

    def test_extract_session_tail_parses_agy_transcript_and_quota_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "transcript.jsonl"
            records = [
                {"type": "USER_INPUT", "content": "<USER_REQUEST>Fix auth timeout</USER_REQUEST>"},
                {
                    "type": "PLANNER_RESPONSE",
                    "status": "OK",
                    "content": "Updated retry backoff.",
                    "tool_calls": [
                        {"name": "edit_file", "arguments": {"Path": "src/auth.py"}},
                        {"name": "write_to_file", "arguments": {"TargetFile": "src/retry.py"}},
                        {"name": "view_file", "arguments": {"AbsolutePath": "src/config.py"}},
                    ],
                },
                {"type": "USER_INPUT", "content": "Run full integration tests"},
                {"type": "PLANNER_RESPONSE", "status": "ERROR", "content": "HTTP 429 resource has been exhausted"},
            ]
            log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            summary = tail_mod.extract_session_summary(log_path, tail_turns=2)
            self.assertTrue(summary["quota_exhausted"])
            self.assertEqual(summary["modified_paths"], ["src/auth.py", "src/retry.py"])
            self.assertEqual(summary["inspected_paths"], ["src/config.py"])
            self.assertEqual(summary["pending_user_instruction"], "Run full integration tests")
            md = tail_mod.format_markdown_summary(summary)
            self.assertIn("quota_exhausted: `true`", md)


if __name__ == "__main__":
    unittest.main()
