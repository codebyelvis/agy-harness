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
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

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
abl_mod = _load_script("agy_ablation_bench", REPO_ROOT / "scripts" / "ablation_bench.py")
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

    def test_blocks_approvals_registry_ancestor_mutation_and_untrusted_controller_spoofing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parent = root / "custom-parent"
            state_dir = parent / "governed-cli-autoloop"
            runtime_dir = state_dir / "runtime"
            approvals_dir = runtime_dir / "approvals"
            approval_file = approvals_dir / "change-a.json"
            registry_file = approvals_dir / "_derived_registry.json"
            lock_file = runtime_dir / "scope-locks" / "abc123.json"
            approvals_dir.mkdir(parents=True)
            (runtime_dir / "scope-locks").mkdir(parents=True)
            orig_state = os.environ.get("AUTOLOOP_STATE_ROOT")
            try:
                os.environ["AUTOLOOP_STATE_ROOT"] = str(runtime_dir)

                # Direct writes & parameter smuggling to approvals/ and _derived_registry.json
                for target in (approval_file, registry_file):
                    self.assertEqual(self._eval("write_file", {"Path": str(target)})["decision"], "deny")
                    self.assertEqual(self._eval("edit_file", {"Path": str(target)})["decision"], "deny")
                    self.assertEqual(
                        self._eval("write_to_file", {"Path": "/tmp/safe.txt", "TargetFile": str(target)})["decision"],
                        "deny",
                    )

                deny_cmds = [
                    f"rm -f {approval_file}",
                    f"rm -f {registry_file}",
                    f"rm -rf {approvals_dir}",
                    f"mv {approvals_dir} {root}/approvals.bak",
                    f"echo '{{}}' > {registry_file}",
                    f"cp /tmp/fake.json {approval_file}",
                    f"sed -i '' 's/a/b/' {approval_file}",
                    f"cd {approvals_dir} && rm -f *.json",
                    f"env -S 'rm -rf {approvals_dir}'",
                    f"python3 -c 'import pathlib; pathlib.Path(\"{registry_file}\").write_text(\"{{}}\")'",
                    # Ancestor rename/delete under custom AUTOLOOP_STATE_ROOT
                    f"mv {state_dir} {root}/renamed-state",
                    f"mv {parent} {root}/renamed-parent",
                    f"rm -rf {parent}",
                    f"cd {root} && mv custom-parent renamed-parent",
                    # Untrusted controller basename spoofing
                    f"python3 /tmp/autoloop_ctl.py update-scope {lock_file}",
                    f"/tmp/autoloop_ctl.py record-approval {approval_file}",
                    f"python3 {root}/autoloop_ctl.py record-approval {registry_file}",
                    # Unexpanded $AUTOLOOP_STATE_ROOT env refs with non-empty cwd
                    'rm -f "$AUTOLOOP_STATE_ROOT/approvals/_derived_registry.json"',
                    'echo "{}" > "${AUTOLOOP_STATE_ROOT}/approvals/change-a.json"',
                    'rm -rf "$AUTOLOOP_STATE_ROOT"',
                    'mv "$AUTOLOOP_STATE_ROOT" /tmp/bak',
                    # GNU cp attached/combined -t short flags
                    f"cp -t{approvals_dir} /tmp/fake.json",
                    f"cp -vt{approvals_dir} /tmp/fake.json",
                    f"cp -ft {approvals_dir} /tmp/fake.json",
                ]
                for cmd in deny_cmds:
                    res = self._eval("run_command", {"CommandLine": cmd}, cwd="/tmp")
                    self.assertEqual(res["decision"], "deny", f"Expected deny for: {cmd}")

                allow_cmds = [
                    f"cat {registry_file}",
                    f"python3 -m json.tool {approval_file}",
                    f"mv {root}/unrelated.txt {parent}",
                    f"rm -f {root}/unrelated.txt",
                    "python3 ~/.gemini/harness/autoloop/autoloop_ctl.py record-approval --change-id demo",
                ]
                for cmd in allow_cmds:
                    res = self._eval("run_command", {"CommandLine": cmd})
                    self.assertEqual(res["decision"], "allow", f"Expected allow for: {cmd}")

                # Default $HOME path without AUTOLOOP_STATE_ROOT also protects approvals/
                os.environ.pop("AUTOLOOP_STATE_ROOT", None)
                orig_home = os.environ.get("AGY_HARNESS_HOME")
                os.environ["AGY_HARNESS_HOME"] = str(root)
                try:
                    default_reg = root / ".local" / "state" / "governed-cli-autoloop" / "runtime" / "approvals" / "_derived_registry.json"
                    self.assertEqual(self._eval("write_file", {"Path": str(default_reg)})["decision"], "deny")
                    self.assertEqual(
                        self._eval("run_command", {"CommandLine": f"rm -f {default_reg}"})["decision"],
                        "deny",
                    )
                    self.assertEqual(
                        self._eval("run_command", {"CommandLine": f"mv {root}/.local/state {root}/.local/state.bak"})["decision"],
                        "deny",
                    )
                    # Unrelated repo path containing "approvals" or "runtime" must remain allowed
                    app_dir = root / "my-app"
                    (app_dir / "runtime").mkdir(parents=True, exist_ok=True)
                    self.assertEqual(
                        self._eval("write_file", {"Path": str(app_dir / "src" / "approvals" / "index.ts")})["decision"],
                        "allow",
                    )
                    for safe_cmd in (
                        f"rm -f {app_dir}/src/approvals/tmp.ts",
                        f"rm -rf {app_dir}/runtime",
                        "rm -rf ./runtime",
                        "mv ./runtime ./runtime.bak",
                        "rmdir build/runtime",
                    ):
                        self.assertEqual(
                            self._eval("run_command", {"CommandLine": safe_cmd}, cwd=str(app_dir))["decision"],
                            "allow",
                            f"Expected allow for unrelated repo command: {safe_cmd}",
                        )

                    # Decoy repo structure outside trusted home paths must NOT spoof autoloop_ctl.py
                    decoy_repo = root / "decoy-repo"
                    (decoy_repo / "scripts").mkdir(parents=True, exist_ok=True)
                    (decoy_repo / "SKILL.md").write_text("# decoy\n", encoding="utf-8")
                    (decoy_repo / "scripts" / "gov_runner.py").write_text("# decoy\n", encoding="utf-8")
                    decoy_ctl = decoy_repo / "scripts" / "autoloop_ctl.py"
                    decoy_ctl.write_text("# decoy\n", encoding="utf-8")
                    default_approvals = root / ".local" / "state" / "governed-cli-autoloop" / "runtime" / "approvals"
                    default_approvals.mkdir(parents=True, exist_ok=True)
                    sym_to_approvals = root / "s_link"
                    sym_to_approvals.symlink_to(default_approvals)
                    for bypass_cmd in (
                        f"python3 {decoy_ctl} approve-change {default_reg}",
                        f"python3 scripts/autoloop_ctl.py approve-change {default_reg}",
                        "cd && mv .local/state /tmp/state.bak",
                        "cd; rm -rf .local/state",
                        'mv "$HOME/.local/state" /tmp/state.bak',
                        'rm -rf "${HOME}/.local/state"',
                        'cd "$HOME/.local" && mv state /tmp/state.bak',
                        'env -C "$HOME/.local" mv state /tmp/state.bak',
                        f"cd {default_approvals} && cd /tmp && cd - && rm -f *.json",
                        f"cd {default_approvals} && pushd /tmp && popd && rm -f *.json",
                        f"pushd {default_approvals} && pushd /tmp && popd && rm -f *.json",
                        f"pushd {default_approvals} && pushd /tmp && pushd && rm -f *.json",
                        f"pushd {default_approvals} && popd +1 && rm -f *.json",
                        f"pushd {default_approvals} && popd -0 && rm -f *.json",
                        f"rm -f {sym_to_approvals}/change-a.json",
                        f"mv {sym_to_approvals}/change-a.json /tmp/bak",
                        f"mv /tmp/fake.json {sym_to_approvals}/change-a.json",
                        f"mv -t{sym_to_approvals} /tmp/fake.json",
                        f"cp /tmp/fake.json {sym_to_approvals}/change-a.json",
                        f"cp -t{sym_to_approvals} /tmp/fake.json",
                        f"cp -v {default_reg} /tmp/copy.json | xargs rm -f",
                        f"cp -v {sym_to_approvals}/change-a.json /tmp/copy.json | xargs rm -f",
                        f"mv -t/tmp/bak /tmp/dummy {root}/.local/state",
                        f"mv -vt/tmp/bak /tmp/dummy {root}/.local/state",
                    ):
                        self.assertEqual(
                            self._eval("run_command", {"CommandLine": bypass_cmd}, cwd=str(app_dir) if ("cd" in bypass_cmd or "pushd" in bypass_cmd) else "")["decision"],
                            "deny",
                            f"Expected deny for bypass command: {bypass_cmd}",
                        )

                    # Custom AUTOLOOP_STATE_ROOT under $HOME without 'governed-cli-autoloop' marker
                    home_custom_state = root / "my-state"
                    (home_custom_state / "approvals").mkdir(parents=True, exist_ok=True)
                    os.environ["AUTOLOOP_STATE_ROOT"] = str(home_custom_state)
                    for home_custom_cmd in (
                        'rm -f "$HOME/my-state/approvals/change-a.json"',
                        'echo "{}" > "$HOME/my-state/approvals/change-a.json"',
                        'mv "$HOME/my-state" /tmp/my-state.bak',
                    ):
                        self.assertEqual(
                            self._eval("run_command", {"CommandLine": home_custom_cmd}, cwd=str(app_dir))["decision"],
                            "deny",
                            f"Expected deny for $HOME custom state command: {home_custom_cmd}",
                        )
                    os.environ.pop("AUTOLOOP_STATE_ROOT", None)
                finally:
                    if orig_home is None:
                        os.environ.pop("AGY_HARNESS_HOME", None)
                    else:
                        os.environ["AGY_HARNESS_HOME"] = orig_home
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

            # Protected repo blocks AI docs (including openspec/** by default), allows source code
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
                self._eval(
                    "write_file",
                    {"Path": str(root / "demo-svc" / "openspec" / "changes" / "c1" / "proposal.md")},
                    policy=policy,
                )["decision"],
                "deny",
            )
            self.assertEqual(
                self._eval("write_file", {"Path": str(wb / "specs" / "c1" / "proposal.md")}, policy=policy)["decision"],
                "allow",
            )
            allow_openspec_policy = {
                "protected_repos": [
                    {
                        "name": "demo-svc",
                        "dir_markers": ["demo-svc"],
                        "forbidden_dirs": [],
                    }
                ]
            }
            self.assertEqual(
                self._eval(
                    "write_file",
                    {"Path": str(root / "demo-svc" / "openspec" / "changes" / "c1" / "proposal.md")},
                    policy=allow_openspec_policy,
                )["decision"],
                "allow",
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

    def test_stop_hook_dangling_colon_and_edge_cases(self):
        guard_script = REPO_ROOT / "hooks" / "harness-guard.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tp = root / "transcript.jsonl"
            full_tp = root / "transcript_full.jsonl"

            def _write_jsonl(path: Path, recs: list[dict]) -> None:
                path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs) + "\n", encoding="utf-8")

            def _stop_payload(**extra) -> str:
                base = {
                    "hookEventName": "Stop",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "transcriptPath": str(tp),
                }
                base.update(extra)
                return json.dumps(base, ensure_ascii=False)

            # 1. Dangling lead-in colon -> continue
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 1, "content": "帮我改下配置"},
                {"type": "PLANNER_RESPONSE", "step_index": 2, "content": "动手前请拍板以下 3 个边界选择："},
            ])
            res_lead = guard.evaluate_stop(_stop_payload())
            self.assertEqual(res_lead.get("decision"), "continue")

            # 2. Dangling list label -> continue
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 1, "content": "继续"},
                {"type": "PLANNER_RESPONSE", "step_index": 2, "content": "已完成排查。\n\n1. 待确认事项："},
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()).get("decision"), "continue")

            # 3. Anti-loop: continuationActive=True -> {}
            self.assertEqual(guard.evaluate_stop(_stop_payload(continuationActive=True)), {})

            # 4. CLI --event stop with AGY_READONLY_REVIEW=1 / HARNESS_GUARD_BYPASS=1 strictly emits {}
            for env_flag in ("AGY_READONLY_REVIEW", "HARNESS_GUARD_BYPASS"):
                env = dict(os.environ)
                env[env_flag] = "1"
                p = subprocess.run(
                    [str(guard_script), "--event", "stop"],
                    input=_stop_payload(),
                    text=True,
                    capture_output=True,
                    env=env,
                )
                self.assertEqual(p.returncode, 0)
                self.assertEqual(json.loads(p.stdout), {}, f"{env_flag}=1 must emit empty dict on Stop")

            # 5. tool_calls present -> {}
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 1, "content": "问我"},
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 2,
                    "content": "请拍板以下 2 个选项：",
                    "tool_calls": [{"name": "ask_question"}],
                },
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()), {})

            # 6. Safe negatives: fenced code, 4-space indented line, emoji, URI, timestamp -> {}
            for safe_text in (
                "```text\n请确认以下方案：\n```",
                "    1. 待确认事项：",
                "已全部完成 :tada:",
                "协议前缀示例 https:",
                "时间戳示例 12:30:",
            ):
                _write_jsonl(tp, [
                    {"type": "USER_INPUT", "step_index": 1, "content": "ok"},
                    {"type": "PLANNER_RESPONSE", "step_index": 2, "content": safe_text},
                ])
                self.assertEqual(guard.evaluate_stop(_stop_payload()), {}, f"False positive on: {safe_text!r}")

            # 7. Turn boundary isolation: prior turn dangling colon does not affect new turn
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 1, "content": "turn 1"},
                {"type": "PLANNER_RESPONSE", "step_index": 2, "content": "请确认以下方案："},
                {"type": "USER_INPUT", "step_index": 3, "content": "turn 2"},
                {"type": "PLANNER_RESPONSE", "step_index": 4, "content": "已完成修改并通过测试。"},
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()), {})

            # 8. Large > 16 KB single JSONL line handled by 128 KB tail window
            big_prefix = "详情说明：" + ("A" * 20_000) + "\n\n"
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 1, "content": "big"},
                {"type": "PLANNER_RESPONSE", "step_index": 2, "content": big_prefix + "请先确认以下 2 个范围边界："},
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()).get("decision"), "continue")

            # 9. truncated_fields fallback to transcript_full.jsonl (+ fail-open when step_index is None)
            _write_jsonl(tp, [
                {"type": "USER_INPUT", "step_index": 10, "content": "trunc"},
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 11,
                    "content": "truncated preview...",
                    "truncated_fields": ["content"],
                },
            ])
            _write_jsonl(full_tp, [
                {"type": "PLANNER_RESPONSE", "step_index": 11, "content": "长文本分析...\n请拍板以下 2 个方案："},
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()).get("decision"), "continue")

            _write_jsonl(tp, [
                {"type": "USER_INPUT", "content": "no-step-index"},
                {
                    "type": "PLANNER_RESPONSE",
                    "content": "truncated preview...",
                    "truncated_fields": ["content"],
                },
            ])
            _write_jsonl(full_tp, [
                {"type": "PLANNER_RESPONSE", "content": "请拍板以下 2 个方案："},
            ])
            self.assertEqual(guard.evaluate_stop(_stop_payload()), {})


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

                # Foreign-provider specs in shared models.json degrade safely for AGY manual runs
                cfg_p.write_text(
                    json.dumps(
                        {
                            "fast": "antigravity/gemini-4-neon:high",
                            "fast_escalated": "antigravity/gemini-4-neon:xhigh",
                            "pre_mr": "antigravity/gemini-4-neon:xhigh",
                            "pre_mr_reviewer_a": "antigravity/gemini-4-neon:xhigh",
                            "pre_mr_reviewer_b": "openai-codex/gpt-6.3:high",
                            "fallback": "openai-codex/gpt-6.3:high",
                            "manual_default": "openai-codex/gpt-6.3:medium",
                            "manual_override_effort": False,
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertEqual(chk_mod.check_models_config(cfg_p), [])
                _, _, m_degraded, is_def_deg = rr_mod.parse_and_validate_args(["-p", "review diff"])
                self.assertEqual(m_degraded, rr_mod.DEFAULT_PRIMARY_MODEL)
                self.assertTrue(is_def_deg)
                self.assertEqual(rr_mod.resolve_fallback_model(), rr_mod.DEFAULT_FALLBACK_MODEL)

                # Explicit --model and AGY_REVIEW_*_MODEL fail closed on foreign providers
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    with self.assertRaises(SystemExit) as cm:
                        rr_mod.parse_and_validate_args(["--model", "openai-codex/gpt-6.3:high", "-p", "review diff"])
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("non-antigravity provider", err_buf.getvalue())

                # Leading-slash empty provider must be rejected consistently with check_harness.py
                self.assertEqual(rr_mod.normalize_model_spec("/gemini-4-neon:high"), "")
                err_slash = io.StringIO()
                with contextlib.redirect_stderr(err_slash):
                    with self.assertRaises(SystemExit) as cm_s:
                        rr_mod.parse_and_validate_args(["--model", "/gemini-4-neon:high", "-p", "review diff"])
                self.assertEqual(cm_s.exception.code, 2)
                self.assertIn("invalid model value", err_slash.getvalue())

                # Whitespace-only --model must fail closed at CLI entrypoint
                err_ws = io.StringIO()
                with contextlib.redirect_stderr(err_ws):
                    with self.assertRaises(SystemExit) as cm_ws:
                        rr_mod.parse_and_validate_args(["--model", "   ", "-p", "review diff"])
                self.assertEqual(cm_ws.exception.code, 2)
                self.assertIn("empty or invalid value", err_ws.getvalue())

                orig_fb = os.environ.get("AGY_REVIEW_FALLBACK_MODEL")
                try:
                    os.environ["AGY_REVIEW_PRIMARY_MODEL"] = "openai-codex/gpt-6.3:high"
                    with contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            rr_mod.parse_and_validate_args(["-p", "review diff"])
                    os.environ["AGY_REVIEW_PRIMARY_MODEL"] = "antigravity/gemini-4-neon:high"
                    _, _, m_env_ok, is_def_env = rr_mod.parse_and_validate_args(["-p", "review diff"])
                    self.assertEqual(m_env_ok, "gemini-4-neon-high")
                    self.assertFalse(is_def_env)
                    os.environ.pop("AGY_REVIEW_PRIMARY_MODEL", None)

                    os.environ["AGY_REVIEW_FALLBACK_MODEL"] = "openai-codex/gpt-6.3:high"
                    with contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            rr_mod.resolve_fallback_model()
                    os.environ["AGY_REVIEW_FALLBACK_MODEL"] = "antigravity/gemini-4-carbon:medium"
                    self.assertEqual(rr_mod.resolve_fallback_model(), "gemini-4-carbon-medium")
                finally:
                    os.environ.pop("AGY_REVIEW_PRIMARY_MODEL", None)
                    if orig_fb is None:
                        os.environ.pop("AGY_REVIEW_FALLBACK_MODEL", None)
                    else:
                        os.environ["AGY_REVIEW_FALLBACK_MODEL"] = orig_fb

                # check_models_config catches malformed pre_mr_reviewer_a / pre_mr_reviewer_b specs
                bad_cfg = Path(tmp) / "bad_models.json"
                bad_cfg.write_text(
                    json.dumps(
                        {
                            "fast": "antigravity/gemini-4-neon:high",
                            "fast_escalated": "antigravity/gemini-4-neon:xhigh",
                            "pre_mr": "antigravity/gemini-4-neon:xhigh",
                            "fallback": "antigravity/gemini-4-neon:xhigh",
                            "pre_mr_reviewer_a": "openai-codex/",
                            "pre_mr_reviewer_b": "antigravity/gemini-4-neon:",
                        }
                    ),
                    encoding="utf-8",
                )
                bad_errs = chk_mod.check_models_config(bad_cfg)
                self.assertTrue(any("pre_mr_reviewer_a" in e for e in bad_errs), bad_errs)
                self.assertTrue(any("pre_mr_reviewer_b" in e for e in bad_errs), bad_errs)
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
            stop_entries = merged_hooks["harness-guard"].get("Stop")
            self.assertIsInstance(stop_entries, list)
            self.assertEqual(len(stop_entries), 1)
            self.assertNotIn("hooks", stop_entries[0])
            self.assertIn("--event stop", stop_entries[0]["command"])

            # check_harness passes on freshly installed isolated home
            installed_title_script = fake_home / ".gemini" / "harness" / "scripts" / "set_session_title.py"
            self.assertTrue(installed_title_script.is_file())
            self.assertTrue(os.access(installed_title_script, os.X_OK))
            for extra_script in ("contract_test_router.py", "mr_quality_baseline.py"):
                p_scr = fake_home / ".gemini" / "harness" / "scripts" / extra_script
                self.assertTrue(p_scr.is_file(), f"Missing installed script {p_scr}")
                self.assertTrue(os.access(p_scr, os.X_OK), f"Script not executable: {p_scr}")
            self.assertTrue((fake_home / ".gemini" / "harness" / "config" / "contract-routes.json").is_file())
            errs, size = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs, [], f"Unexpected runtime check errors: {errs}")
            self.assertLessEqual(size, chk_mod.GEMINI_MD_BYTE_LIMIT)

            # Re-install without --force preserves customized GEMINI.md and local SIM.md history
            gemini_md = fake_home / ".gemini" / "GEMINI.md"
            sim_md = fake_home / ".gemini" / "harness" / "docs" / "SIM.md"
            self.assertTrue(sim_md.is_file() and not sim_md.is_symlink())
            gemini_md.write_text("# Custom Constitution\n", encoding="utf-8")
            custom_sim = sim_md.read_text(encoding="utf-8") + "\n<!-- local-sim-note -->\n"
            sim_md.write_text(custom_sim, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                inst_mod.main(["--home", str(fake_home), "--mode", "copy"])
            self.assertEqual(gemini_md.read_text(encoding="utf-8"), "# Custom Constitution\n")
            self.assertEqual(sim_md.read_text(encoding="utf-8"), custom_sim)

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
            for extra_script in ("contract_test_router.py", "mr_quality_baseline.py"):
                p_sym = fake_home / ".gemini" / "harness" / "scripts" / extra_script
                self.assertTrue(p_sym.is_symlink(), f"Missing symlink script {p_sym}")
                self.assertTrue(os.access(p_sym, os.X_OK), f"Symlink script not executable: {p_sym}")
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

            # Verify check_runtime_home rejects grouped Stop wrapper, non-wildcard PreToolUse matcher, and non-dict hooks.json
            hooks_p = fake_home / ".gemini" / "config" / "hooks.json"
            hooks_orig = hooks_p.read_text(encoding="utf-8")
            hooks_grouped_stop = json.loads(hooks_orig)
            hooks_grouped_stop["harness-guard"]["Stop"] = [
                {"matcher": "*", "hooks": hooks_grouped_stop["harness-guard"]["Stop"]}
            ]
            hooks_p.write_text(json.dumps(hooks_grouped_stop), encoding="utf-8")
            errs_bad_stop, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("flat list items" in e for e in errs_bad_stop), errs_bad_stop)

            hooks_data = json.loads(hooks_orig)
            hooks_data["harness-guard"]["PreToolUse"][0]["matcher"] = "read_file"
            hooks_p.write_text(json.dumps(hooks_data), encoding="utf-8")
            errs_bad_matcher, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("wildcard handler mismatch" in e for e in errs_bad_matcher), errs_bad_matcher)

            hooks_p.write_text("[]", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                errs_bad_root, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("root must be a JSON object" in e for e in errs_bad_root), errs_bad_root)

    def test_install_with_openspec_repo_wrapper_and_track3_exclusivity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            mock_repo = root / "openspec-change-gate"
            (mock_repo / "references").mkdir(parents=True)
            (mock_repo / "scripts").mkdir(parents=True)
            (mock_repo / "templates").mkdir(parents=True)
            (mock_repo / "tests").mkdir(parents=True)
            (mock_repo / ".git").mkdir(parents=True)
            (mock_repo / "SKILL.md").write_text(
                "---\nname: openspec-change-gate\ndescription: Track 3 change gate.\n---\n\n# Gate\n",
                encoding="utf-8",
            )
            (mock_repo / "references" / "autoloop-review-hunt.md").write_text("# Hunt\n", encoding="utf-8")
            for script_name in ("autoloop_ctl.py", "gov_runner.py", "pre_mr_review.py", "check_commit_text.py"):
                p = mock_repo / "scripts" / script_name
                p.write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")

            # First standalone install mounts spec-lite
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(inst_mod.main(["--home", str(fake_home), "--mode", "symlink"]), 0)
            self.assertTrue((fake_home / ".gemini" / "config" / "skills" / "spec-lite").exists())

            # Pre-seed stale extra entries inside wrapper_dir AND legacy openspec-superpower-change link
            wrapper = fake_home / ".gemini" / "harness" / "skills" / "openspec-change-gate"
            (wrapper / ".git").mkdir(parents=True)
            (wrapper / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (wrapper / "stale.txt").write_text("old\n", encoding="utf-8")
            legacy_wrapper = fake_home / ".gemini" / "harness" / "skills" / "openspec-superpower-change"
            legacy_wrapper.mkdir(parents=True)
            (fake_home / ".gemini" / "config" / "skills" / "openspec-superpower-change").symlink_to(legacy_wrapper)

            # Upgrading with --openspec-repo cleanly switches Track-3 gate, detaches legacy name, and prunes extras
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    inst_mod.main(
                        ["--home", str(fake_home), "--mode", "symlink", "--openspec-repo", str(mock_repo)]
                    ),
                    0,
                )

            self.assertEqual(
                sorted(p.name for p in wrapper.iterdir()),
                ["SKILL.md", "references", "scripts", "templates"],
            )
            self.assertFalse((fake_home / ".gemini" / "config" / "skills" / "spec-lite").exists())
            self.assertFalse((fake_home / ".gemini" / "antigravity-cli" / "skills" / "spec-lite").exists())
            self.assertFalse((fake_home / ".gemini" / "config" / "skills" / "openspec-superpower-change").exists())
            self.assertFalse(legacy_wrapper.exists())
            self.assertTrue((fake_home / ".gemini" / "harness" / "autoloop" / "pre_mr_review.py").is_symlink())
            self.assertTrue((fake_home / ".gemini" / "harness" / "autoloop" / "review-hunt.md").is_symlink())

            errs, _ = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs, [], f"Unexpected --openspec-repo runtime errors: {errs}")

            # Bare refresh without --openspec-repo preserves active openspec-change-gate without mounting spec-lite
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(inst_mod.main(["--home", str(fake_home), "--mode", "symlink"]), 0)
            self.assertFalse((fake_home / ".gemini" / "config" / "skills" / "spec-lite").exists())
            self.assertTrue((fake_home / ".gemini" / "config" / "skills" / "openspec-change-gate").exists())
            errs_refresh, _ = chk_mod.check_runtime_home(fake_home)
            self.assertEqual(errs_refresh, [], f"Bare refresh after --openspec-repo failed: {errs_refresh}")

            # Copy mode deploys review-hunt.md as a real file so HUNT_REF fallback works without symlinks
            copy_home = root / "copy-home"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    inst_mod.main(
                        ["--home", str(copy_home), "--mode", "copy", "--openspec-repo", str(mock_repo)]
                    ),
                    0,
                )
            copied_hunt = copy_home / ".gemini" / "harness" / "autoloop" / "review-hunt.md"
            self.assertTrue(copied_hunt.is_file() and not copied_hunt.is_symlink())
            self.assertEqual(chk_mod.check_runtime_home(copy_home)[0], [])

            # Explicit --use-spec-lite cleanly switches back and detaches openspec-change-gate
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(inst_mod.main(["--home", str(fake_home), "--mode", "symlink", "--use-spec-lite"]), 0)
            self.assertTrue((fake_home / ".gemini" / "config" / "skills" / "spec-lite").exists())
            self.assertFalse((fake_home / ".gemini" / "config" / "skills" / "openspec-change-gate").exists())
            self.assertFalse(
                (fake_home / ".gemini" / "antigravity-cli" / "skills" / "openspec-change-gate").exists()
            )
            self.assertEqual(chk_mod.check_runtime_home(fake_home)[0], [])

            # Combining --openspec-repo and --use-spec-lite must fail closed
            with self.assertRaises(SystemExit):
                inst_mod.main(
                    ["--home", str(fake_home), "--openspec-repo", str(mock_repo), "--use-spec-lite"]
                )

            # Cross-root mismatch (openspec in config/skills, spec-lite in antigravity-cli/skills) must fail check
            cfg_spec = fake_home / ".gemini" / "config" / "skills" / "spec-lite"
            cfg_spec.unlink()
            (fake_home / ".gemini" / "config" / "skills" / "openspec-change-gate").symlink_to(wrapper)
            errs_cross, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("Inconsistent Track-3" in e for e in errs_cross), errs_cross)

            # Same-root overlap must also fail check
            cfg_spec.symlink_to((REPO_ROOT / "skills" / "spec-lite").resolve())
            errs_overlap, _ = chk_mod.check_runtime_home(fake_home)
            self.assertTrue(any("Overlapping Track-3" in e for e in errs_overlap), errs_overlap)

            # Optional pre_mr_reviewer / pre_mr_arbiter validation in models.json
            models_p = fake_home / ".gemini" / "harness" / "config" / "models.json"
            mcfg = json.loads(models_p.read_text(encoding="utf-8"))
            mcfg["pre_mr_reviewer"] = "antigravity/gemini-4-neon:xhigh"
            mcfg["pre_mr_arbiter"] = "-bad-flag"
            models_p.write_text(json.dumps(mcfg), encoding="utf-8")
            m_errs = chk_mod.check_models_config(models_p)
            self.assertTrue(any("pre_mr_arbiter" in e for e in m_errs), m_errs)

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


class SimLedgerAndAblationTests(unittest.TestCase):
    def _render_sim(self, entries: list[dict]) -> str:
        parts = ["# SIM Test Ledger\n"]
        for entry in entries:
            parts.append(f"### {entry.get('id', 'unnamed')}\n\n```json\n{json.dumps(entry, indent=2)}\n```\n")
        return "\n".join(parts)

    def _base_entry(self, entry_id: str = "sim-demo", status: str = "active") -> dict:
        return {
            "schema": "agy-sim/v1",
            "id": entry_id,
            "surface": "templates/GEMINI.md#demo",
            "status": status,
            "root_cause": "Demo root cause.",
            "origin_anchor": "baseline-demo",
            "retirement_basis": "",
            "reopen_condition": "",
            "attempts": [
                {
                    "date": "2026-12-15",
                    "model": "gemini-4-neon-xhigh",
                    "change": "Applied demo rule.",
                    "predicted": "Regression stays green.",
                    "observed": "fixed: tests pass.",
                    "outcome": "fixed",
                    "ablation_ref": "",
                }
            ],
        }

    def test_sim_ledger_validation_positive_and_negative_gates(self):
        errs, count = chk_mod.check_sim_ledger(REPO_ROOT / "docs" / "SIM.md")
        self.assertEqual(errs, [], f"Repo SIM.md errors: {errs}")
        self.assertGreaterEqual(count, 3)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_errs, missing_cnt = chk_mod.check_sim_ledger(root / "missing.md")
            self.assertEqual(missing_cnt, 0)
            self.assertTrue(any("Missing SIM ledger" in e for e in missing_errs))

            empty_md = root / "empty.md"
            empty_md.write_text("# No blocks\n", encoding="utf-8")
            empty_errs, _ = chk_mod.check_sim_ledger(empty_md)
            self.assertTrue(any("at least one" in e for e in empty_errs))

            bad_json_md = root / "bad_json.md"
            bad_json_md.write_text("# Broken\n\n```json\n{bad\n```\n", encoding="utf-8")
            bad_json_errs, _ = chk_mod.check_sim_ledger(bad_json_md)
            self.assertTrue(any("invalid JSON block" in e for e in bad_json_errs))

            # Duplicate ids, invalid date (Feb 30), invalid outcome, empty predicted
            e1 = self._base_entry("sim-dup")
            e2 = self._base_entry("sim-dup")
            e2["attempts"][0]["date"] = "2026-02-30"
            e2["attempts"][0]["outcome"] = "magic"
            e2["attempts"][0]["predicted"] = "   "
            dup_md = root / "dup.md"
            dup_md.write_text(self._render_sim([e1, e2]), encoding="utf-8")
            dup_errs, _ = chk_mod.check_sim_ledger(dup_md)
            self.assertTrue(any("duplicate SIM id" in e for e in dup_errs), dup_errs)
            self.assertTrue(any("invalid date" in e for e in dup_errs), dup_errs)
            self.assertTrue(any("invalid outcome" in e for e in dup_errs), dup_errs)
            self.assertTrue(any("predicted" in e for e in dup_errs), dup_errs)

            # Retired entry missing reopen_condition, retirement_basis, and retired outcome
            ret_bad = self._base_entry("sim-ret-bad", status="retired")
            ret_md = root / "ret_bad.md"
            ret_md.write_text(self._render_sim([ret_bad]), encoding="utf-8")
            ret_errs, _ = chk_mod.check_sim_ledger(ret_md)
            self.assertTrue(any("reopen_condition" in e for e in ret_errs), ret_errs)
            self.assertTrue(any("retirement_basis" in e for e in ret_errs), ret_errs)
            self.assertTrue(any("outcome='retired'" in e for e in ret_errs), ret_errs)

            # ablation-internalized must reject ablation_fail-only evidence and pass with ablation_pass ref
            ret_abl = self._base_entry("sim-ret-abl", status="retired")
            ret_abl["retirement_basis"] = "ablation-internalized"
            ret_abl["reopen_condition"] = "Reopen if zero-arm fails on future regression."
            ret_abl["attempts"].append(
                {
                    "date": "2026-12-15",
                    "model": "gemini-4-neon-xhigh",
                    "change": "Ran 3-arm ablation.",
                    "predicted": "zero arm passes",
                    "observed": "ablation_fail: zero arm failed",
                    "outcome": "ablation_fail",
                    "ablation_ref": "ablation[model=gemini-4-neon-xhigh; zero=FAIL]",
                }
            )
            ret_abl["attempts"].append(
                {
                    "date": "2026-12-15",
                    "model": "gemini-4-neon-xhigh",
                    "change": "Attempted premature retirement.",
                    "predicted": "rule removable",
                    "observed": "retired",
                    "outcome": "retired",
                    "ablation_ref": "",
                }
            )
            ret_abl_md = root / "ret_abl.md"
            ret_abl_md.write_text(self._render_sim([ret_abl]), encoding="utf-8")
            abl_errs, _ = chk_mod.check_sim_ledger(ret_abl_md)
            self.assertTrue(any("ablation-internalized" in e for e in abl_errs), abl_errs)

            ret_abl["attempts"][1]["outcome"] = "ablation_pass"
            ret_abl["attempts"][1]["observed"] = "ablation_pass: 3/3 arm(s) passed"
            ret_abl["attempts"][1]["ablation_ref"] = "ablation[model=gemini-4-neon-xhigh; current=PASS, zero=PASS]"
            ret_abl_md.write_text(self._render_sim([ret_abl]), encoding="utf-8")
            abl_ok_errs, abl_ok_cnt = chk_mod.check_sim_ledger(ret_abl_md)
            self.assertEqual(abl_ok_errs, [], abl_ok_errs)
            self.assertEqual(abl_ok_cnt, 1)

            # Active entry cannot keep retirement_basis or end with outcome='retired'
            act_bad = self._base_entry("sim-act-bad", status="active")
            act_bad["retirement_basis"] = "obsolete-surface"
            act_bad["attempts"].append(
                {
                    "date": "2026-12-15",
                    "model": "gemini-4-neon-xhigh",
                    "change": "Marked retired without status update.",
                    "predicted": "n/a",
                    "observed": "retired",
                    "outcome": "retired",
                    "ablation_ref": "",
                }
            )
            act_bad_md = root / "act_bad.md"
            act_bad_md.write_text(self._render_sim([act_bad]), encoding="utf-8")
            act_errs, _ = chk_mod.check_sim_ledger(act_bad_md)
            self.assertTrue(any("must not set 'retirement_basis'" in e for e in act_errs), act_errs)
            self.assertTrue(any("cannot end with outcome='retired'" in e for e in act_errs), act_errs)

    def test_ablation_bench_record_sim_end_to_end_in_isolated_git_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "demo-repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
            (repo / "marker.txt").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "marker.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            fake_home = root / "home"
            gemini_md = fake_home / ".gemini" / "GEMINI.md"
            gemini_md.parent.mkdir(parents=True)
            gemini_md.write_text("# Test GEMINI\n", encoding="utf-8")

            sim_md = fake_home / ".gemini" / "harness" / "docs" / "SIM.md"
            sim_md.parent.mkdir(parents=True)
            original_sim = (REPO_ROOT / "docs" / "SIM.md").read_text(encoding="utf-8")
            sim_md.write_text(original_sim, encoding="utf-8")
            _, initial_sim_cnt = chk_mod.check_sim_ledger(sim_md)

            # Mock agy binary: fails zero-rule arm only when MOCK_FAIL_ZERO=1
            mock_agy = root / "mock-agy"
            mock_agy.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "from pathlib import Path\n"
                "prompt = sys.argv[-1]\n"
                "if os.environ.get('MOCK_FAIL_ZERO') == '1' and '[Ablation Arm: zero-rule]' in prompt:\n"
                "    Path('result.txt').write_text('fail\\n', encoding='utf-8')\n"
                "else:\n"
                "    Path('result.txt').write_text('ok\\n', encoding='utf-8')\n"
                "print('{\"ok\": true}')\n",
                encoding="utf-8",
            )
            mock_agy.chmod(0o755)

            orig_env = {k: os.environ.get(k) for k in ("AGY_BIN", "AGY_HARNESS_HOME", "MOCK_FAIL_ZERO")}
            os.environ["AGY_BIN"] = str(mock_agy)
            os.environ["AGY_HARNESS_HOME"] = str(fake_home)
            os.environ.pop("MOCK_FAIL_ZERO", None)
            try:
                verify_cmd = "python3 -c \"import pathlib, sys; sys.exit(0 if pathlib.Path('result.txt').read_text().strip() == 'ok' else 1)\""

                # Fail-closed preconditions before running worktrees
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc_no_pred = abl_mod.main(
                        [
                            "--cwd", str(repo),
                            "--task", "Write ok",
                            "--verify-cmd", verify_cmd,
                            "--record-sim", "sim-l1-constitution-budget",
                        ]
                    )
                self.assertEqual(rc_no_pred, 2)
                self.assertIn("--predicted", err_buf.getvalue())
                self.assertEqual(sim_md.read_text(encoding="utf-8"), original_sim)

                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc_bad_arm = abl_mod.main(
                        [
                            "--cwd", str(repo),
                            "--task", "Write ok",
                            "--verify-cmd", verify_cmd,
                            "--arms", "current,bogus",
                        ]
                    )
                self.assertEqual(rc_bad_arm, 2)

                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc_new_missing = abl_mod.main(
                        [
                            "--cwd", str(repo),
                            "--task", "Write ok",
                            "--verify-cmd", verify_cmd,
                            "--record-sim", "sim-new-missing-meta",
                            "--predicted", "zero arm might fail",
                        ]
                    )
                self.assertEqual(rc_new_missing, 2)
                self.assertIn("--surface", err_buf.getvalue())
                self.assertEqual(sim_md.read_text(encoding="utf-8"), original_sim)

                # Pass case: appends atomically to existing entry, preserves status='active' & other entries
                out_json = root / "reports" / "ablation-pass.json"
                out_buf = io.StringIO()
                with contextlib.redirect_stdout(out_buf):
                    rc_pass = abl_mod.main(
                        [
                            "--cwd", str(repo),
                            "--task", "Write ok into result.txt",
                            "--verify-cmd", verify_cmd,
                            "--model", "gemini-4-neon-xhigh",
                            "--arms", "current,minimal,zero",
                            "--output-json", str(out_json),
                            "--record-sim", "sim-l1-constitution-budget",
                            "--predicted", "All 3 arms pass the simple marker check.",
                        ]
                    )
                self.assertEqual(rc_pass, 0)
                payload = json.loads(out_buf.getvalue())
                self.assertEqual(payload["sim_record"]["action"], "updated")
                self.assertEqual(payload["sim_record"]["outcome"], "ablation_pass")
                self.assertIn("report=ablation-pass.json", payload["sim_record"]["ablation_ref"])
                self.assertNotIn(str(root), payload["sim_record"]["ablation_ref"])
                self.assertTrue(out_json.is_file())

                errs_after_pass, cnt_after_pass = chk_mod.check_sim_ledger(sim_md)
                self.assertEqual(errs_after_pass, [], errs_after_pass)
                self.assertEqual(cnt_after_pass, initial_sim_cnt)

                _, blocks = abl_mod._load_sim_blocks(sim_md)
                budget_entry = [b for _, b in blocks if b["id"] == "sim-l1-constitution-budget"][0]
                self.assertEqual(budget_entry["status"], "active")
                self.assertEqual(len(budget_entry["attempts"]), 2)
                self.assertEqual(budget_entry["attempts"][-1]["outcome"], "ablation_pass")

                # Fail case: zero arm fails -> creates new active entry with outcome='ablation_fail'
                os.environ["MOCK_FAIL_ZERO"] = "1"
                out_buf2 = io.StringIO()
                with contextlib.redirect_stdout(out_buf2):
                    rc_fail = abl_mod.main(
                        [
                            "--cwd", str(repo),
                            "--task", "Write ok into result.txt",
                            "--verify-cmd", verify_cmd,
                            "--model", "gemini-4-neon-xhigh",
                            "--arms", "current,zero",
                            "--record-sim", "sim-zero-arm-guard",
                            "--predicted", "Zero arm still needs explicit guard rule.",
                            "--surface", "templates/GEMINI.md#zero-guard",
                            "--root-cause", "Zero-rule arm misses marker constraint.",
                            "--origin-anchor", "unit-test-ablation",
                            "--title", "Zero-arm guard regression",
                        ]
                    )
                self.assertEqual(rc_fail, 0)
                payload2 = json.loads(out_buf2.getvalue())
                self.assertEqual(payload2["sim_record"]["action"], "created")
                self.assertEqual(payload2["sim_record"]["outcome"], "ablation_fail")
                self.assertIn("zero=FAIL(agy=0,verify=1", payload2["sim_record"]["ablation_ref"])

                errs_after_create, cnt_after_create = chk_mod.check_sim_ledger(sim_md)
                self.assertEqual(errs_after_create, [], errs_after_create)
                self.assertEqual(cnt_after_create, initial_sim_cnt + 1)
                _, blocks2 = abl_mod._load_sim_blocks(sim_md)
                created = [b for _, b in blocks2 if b["id"] == "sim-zero-arm-guard"][0]
                self.assertEqual(created["status"], "active")
                self.assertEqual(created["attempts"][0]["outcome"], "ablation_fail")
            finally:
                for k, v in orig_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_autoloop_skill_enforces_bias_to_execute_and_five_redlines(self):
        skill_text = (REPO_ROOT / "skills" / "autoloop" / "SKILL.md").read_text(encoding="utf-8")
        for token in (
            "Bias-to-Execute",
            "直接视为采纳第 1 推荐方案",
            "5 条硬确认红线",
            "skipped_stale",
            "Matches user-configured deny rule",
        ):
            self.assertIn(token, skill_text)


class SessionTitleSyncTests(unittest.TestCase):
    def _start_mock_server(self, initial_titles: dict[str, str], expected_token: str = "tok-test"):
        import http.server
        import threading

        state = {
            "titles": dict(initial_titles),
            "update_count": 0,
            "bad_token_count": 0,
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                if self.headers.get("x-antigravity-csrf-token", "") != expected_token:
                    state["bad_token_count"] += 1
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"error":"bad token"}')
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                cid = str(body.get("conversationId") or "")
                if cid == "conv-redir":
                    self.send_response(302)
                    self.send_header("Location", "http://example.com/steal")
                    self.end_headers()
                    return
                if self.path == "/product.v1.ConversationService/GetConversation":
                    resp = {"id": cid, "annotations": {"title": state["titles"].get(cid, "")}}
                elif self.path == "/product.v1.ConversationService/UpdateConversation":
                    state["update_count"] += 1
                    new_title = str((body.get("annotations") or {}).get("title") or "")
                    state["titles"][cid] = new_title
                    resp = {"id": cid, "annotations": {"title": new_title}}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"127.0.0.1:{server.server_address[1]}", state

    def test_sync_session_title_lifecycle_and_safety(self):
        mod = _load_script("agy_set_session_title", REPO_ROOT / "scripts" / "set_session_title.py")
        server, addr, state = self._start_mock_server(
            {
                "conv-en": "Local Sync And Dual Repo Commit",
                "conv-cjk": "用户手改中文标题",
            }
        )
        try:
            with tempfile.TemporaryDirectory() as tmp:
                sf = Path(tmp) / "title_state.json"

                r1 = mod.sync_session_title(
                    "📌 建议标题：规则收尾·标题自动同步（CLI 可附 `/rename`）",
                    conversation_id="conv-en",
                    ls_address=addr,
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=sf,
                    source="unit",
                )
                self.assertEqual(r1["status"], "updated")
                self.assertEqual(r1["title"], "规则收尾·标题自动同步")
                self.assertEqual(state["update_count"], 1)

                r2 = mod.sync_session_title(
                    "规则收尾·标题自动同步",
                    conversation_id="conv-en",
                    ls_address=addr,
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=sf,
                    source="unit",
                )
                self.assertEqual(r2["status"], "unchanged")
                self.assertEqual(state["update_count"], 1)

                r3 = mod.sync_session_title(
                    "规则收尾·双仓提交",
                    conversation_id="conv-en",
                    ls_address=addr,
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=sf,
                    source="unit",
                )
                self.assertEqual(r3["status"], "updated")
                self.assertEqual(state["update_count"], 2)

                state["titles"]["conv-en"] = "用户手动修改"
                r4 = mod.sync_session_title(
                    "不应覆盖",
                    conversation_id="conv-en",
                    ls_address=addr,
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=sf,
                    source="unit",
                )
                self.assertEqual(r4["status"], "skipped_manual_title")
                self.assertEqual(state["titles"]["conv-en"], "用户手动修改")
                self.assertEqual(state["update_count"], 2)

                r5 = mod.sync_session_title(
                    "不应覆盖",
                    conversation_id="conv-cjk",
                    ls_address=addr,
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=Path(tmp) / "title_state_2.json",
                    source="unit",
                )
                self.assertEqual(r5["status"], "skipped_existing_cjk_title")
                self.assertEqual(state["update_count"], 2)

                r6 = mod.sync_session_title(
                    "外发拒绝测试",
                    conversation_id="conv-en",
                    ls_address="example.com:8080",
                    csrf_token="tok-test",
                    if_unmanaged=True,
                    state_file=sf,
                    source="unit",
                )
                self.assertFalse(r6["ok"])
                self.assertEqual(r6["status"], "rejected_non_loopback")
                self.assertEqual(state["bad_token_count"], 0)

                for bad_addr in (
                    "127.0.0.1:8080@example.com",
                    "user@127.0.0.1:8080",
                    "127.0.0.1:8080/x",
                    "127.0.0.1:8080?a=1",
                    "127.0.0.1:8080#f",
                    "[::2]:8080",
                ):
                    self.assertIsNone(mod._parse_loopback_address(bad_addr), bad_addr)
                self.assertEqual(mod._parse_loopback_address("[::1]:8080"), "[::1]:8080")

                orig_proxy = {k: os.environ.get(k) for k in ("HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")}
                try:
                    os.environ["HTTP_PROXY"] = "http://127.0.0.1:1"
                    os.environ["http_proxy"] = "http://127.0.0.1:1"
                    os.environ.pop("NO_PROXY", None)
                    os.environ.pop("no_proxy", None)
                    state["titles"]["conv-en"] = "English Reset"
                    r8 = mod.sync_session_title(
                        "代理旁路·验证",
                        conversation_id="conv-en",
                        ls_address=addr,
                        csrf_token="tok-test",
                        if_unmanaged=False,
                        state_file=sf,
                        source="unit",
                    )
                    self.assertTrue(r8["ok"])
                    self.assertEqual(r8["status"], "updated")
                    self.assertEqual(state["titles"]["conv-en"], "代理旁路·验证")

                    r_redir = mod.sync_session_title(
                        "跳转阻断·验证",
                        conversation_id="conv-redir",
                        ls_address=addr,
                        csrf_token="tok-test",
                        if_unmanaged=True,
                        state_file=sf,
                        source="unit",
                    )
                    self.assertFalse(r_redir["ok"])
                    self.assertEqual(r_redir["status"], "rpc_error")
                finally:
                    for k, v in orig_proxy.items():
                        if v is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = v

                env_no_cid = os.environ.copy()
                env_no_cid.pop("ANTIGRAVITY_CONVERSATION_ID", None)
                env_no_cid["ANTIGRAVITY_LS_ADDRESS"] = addr
                env_no_cid["ANTIGRAVITY_CSRF_TOKEN"] = "tok-test"
                script_path = REPO_ROOT / "scripts" / "set_session_title.py"
                p_unm = subprocess.run(
                    [sys.executable, str(script_path), "缺ID测试", "--if-unmanaged", "--json"],
                    text=True, capture_output=True, env=env_no_cid, check=False,
                )
                self.assertEqual(p_unm.returncode, 0, p_unm.stdout + p_unm.stderr)
                self.assertEqual(json.loads(p_unm.stdout)["status"], "missing_conversation_id")
                p_frc = subprocess.run(
                    [sys.executable, str(script_path), "缺ID测试", "--force", "--json"],
                    text=True, capture_output=True, env=env_no_cid, check=False,
                )
                self.assertEqual(p_frc.returncode, 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_stop_hook_syncs_suggested_title_and_fails_open(self):
        guard_script = REPO_ROOT / "hooks" / "harness-guard.py"
        server, addr, state = self._start_mock_server({"conv-stop": "English Auto Title"})
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tp = Path(tmp) / "transcript.jsonl"
                art_dir = Path(tmp) / "artifacts"
                content = (
                    "说明示例：\n"
                    "```\n"
                    "📌 建议标题：代码块示例·应忽略\n"
                    "```\n"
                    "已完成检查，无需操作。\n\n"
                    "📌 建议标题：行情页头·发测 #391"
                )
                tp.write_text(
                    json.dumps({"step_index": 1, "type": "USER_INPUT", "content": "check"}, ensure_ascii=False)
                    + "\n"
                    + json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "content": content}, ensure_ascii=False)
                    + "\n",
                    encoding="utf-8",
                )
                payload = {
                    "hookEventName": "Stop",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                    "conversationId": "conv-stop",
                    "artifactDirectoryPath": str(art_dir),
                    "transcriptPath": str(tp),
                }
                env = os.environ.copy()
                env["ANTIGRAVITY_LS_ADDRESS"] = addr
                env["ANTIGRAVITY_CSRF_TOKEN"] = "tok-test"
                env.pop("AGY_READONLY_REVIEW", None)
                env.pop("HARNESS_GUARD_BYPASS", None)
                p = subprocess.run(
                    [sys.executable, str(guard_script), "--event", "stop"],
                    input=json.dumps(payload, ensure_ascii=False),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(json.loads(p.stdout), {})
                self.assertEqual(state["titles"]["conv-stop"], "行情页头·发测 #391")
                saved = json.loads((art_dir / "scratch" / ".session_title_state.json").read_text(encoding="utf-8"))
                self.assertEqual(saved["source"], "stop_hook")

                env_no_ls = os.environ.copy()
                env_no_ls.pop("ANTIGRAVITY_LS_ADDRESS", None)
                env_no_ls.pop("ANTIGRAVITY_CSRF_TOKEN", None)
                env_no_ls.pop("AGY_READONLY_REVIEW", None)
                env_no_ls.pop("HARNESS_GUARD_BYPASS", None)
                p2 = subprocess.run(
                    [sys.executable, str(guard_script), "--event", "stop"],
                    input=json.dumps(payload, ensure_ascii=False),
                    text=True,
                    capture_output=True,
                    env=env_no_ls,
                    check=True,
                )
                self.assertEqual(json.loads(p2.stdout), {})

                before_updates = state["update_count"]
                state["titles"]["conv-stop"] = "Untouched Title"
                payload_no_cid = {k: v for k, v in payload.items() if k != "conversationId"}
                p_no_cid = subprocess.run(
                    [sys.executable, str(guard_script), "--event", "stop"],
                    input=json.dumps(payload_no_cid, ensure_ascii=False),
                    text=True,
                    capture_output=True,
                    env=dict(env, ANTIGRAVITY_CONVERSATION_ID="conv-stop"),
                    check=True,
                )
                self.assertEqual(json.loads(p_no_cid.stdout), {})
                self.assertEqual(state["update_count"], before_updates)
                self.assertEqual(state["titles"]["conv-stop"], "Untouched Title")

                tp_dc = Path(tmp) / "transcript_dc.jsonl"
                tp_dc.write_text(
                    json.dumps({"step_index": 1, "type": "USER_INPUT", "content": "go"}, ensure_ascii=False)
                    + "\n"
                    + json.dumps(
                        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "请确认以下选项："},
                        ensure_ascii=False,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                p3 = subprocess.run(
                    [sys.executable, str(guard_script), "--event", "stop"],
                    input=json.dumps(dict(payload, transcriptPath=str(tp_dc)), ensure_ascii=False),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(json.loads(p3.stdout).get("decision"), "continue")
        finally:
            server.shutdown()
            server.server_close()


class GlabPreMrReceiptGateAndRouterTests(unittest.TestCase):
    def _eval(self, cmd: str, cwd: str, policy: dict) -> dict:
        payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}, "cwd": cwd})
        return guard.evaluate(payload, policy=policy)

    def _init_repo(self, root: Path, base_branch: str = "main", feature_branch: str = "fix/demo-101") -> tuple[Path, str, dict]:
        repo = root / "repo"
        repo.mkdir()
        env = dict(
            os.environ,
            GIT_AUTHOR_NAME="elvis",
            GIT_AUTHOR_EMAIL="elvis@example.com",
            GIT_COMMITTER_NAME="elvis",
            GIT_COMMITTER_EMAIL="elvis@example.com",
        )
        subprocess.run(["git", "-C", str(repo), "init", "-b", base_branch], check=True, capture_output=True, env=env)
        (repo / "README.md").write_text("init\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True, env=env)
        base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", str(repo), "update-ref", f"refs/remotes/origin/{base_branch}", base_sha], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "checkout", "-b", feature_branch], check=True, capture_output=True, env=env)
        return repo, base_sha, env

    def _commit_file(self, repo: Path, rel_path: str, content: str, env: dict) -> str:
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", rel_path], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", f"update {rel_path}"], check=True, capture_output=True, env=env)
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    def _write_receipt(
        self,
        state_root: Path,
        run_num: int,
        *,
        head_sha: str,
        merge_base_sha: str,
        requested_base_ref: str = "origin/main",
        verdict: str = "PASS",
        effective_mode: str | None = "dual-arbiter",
        model: str = "gemini-4-neon-xhigh",
        reviewer_a_model: str | None = None,
        reviewer_b_model: str | None = None,
        arbiter_model: str | None = None,
        working_dirty: bool = False,
        truncated: bool = False,
        repo_identity: str = "",
        source_branch: str = "fix/demo-101",
        write_role_exits: bool = True,
    ) -> None:
        run_dir = state_root / "evidence" / f"run-{run_num}"
        att_dir = run_dir / "attempt-1"
        att_dir.mkdir(parents=True, exist_ok=True)
        ra = reviewer_a_model if reviewer_a_model is not None else model
        rb = reviewer_b_model if reviewer_b_model is not None else (
            "claude-sonnet-5-5-high" if reviewer_a_model is None and model == "gemini-4-neon-xhigh" else model
        )
        arb = arbiter_model if arbiter_model is not None else model
        rec: dict = {
            "evidence_schema_version": 2,
            "verdict": verdict,
            "run": str(run_num),
            "attempt": 1,
            "verify_exit_code": 0,
            "reviewer_readonly_verified": True,
            "failure_kind": None if verdict == "PASS" else "review_rejected",
            "veto_errors": [],
        }
        if effective_mode is not None:
            cov_summary = (
                {
                    "reviewer_a": {"ok": True},
                    "reviewer_b": {"ok": True},
                    "arbiter": {"ok": True, "blocking_count": 0, "unresolved_high_severity_count": 0},
                }
                if effective_mode == "dual-arbiter"
                else {"single": {"ok": True, "blocking_count": 0}}
            )
            rec["pre_mr_execution"] = {
                "requested_mode": "auto",
                "effective_mode": effective_mode,
                "reason": "forced_dual_high_risk" if effective_mode == "dual-arbiter" else "low_risk_single",
                "coverage_summary": cov_summary,
                "role_models": {
                    "reviewer_a": {"configured": ra, "effective": ra, "fallback_used": False},
                    "reviewer_b": {"configured": rb, "effective": rb, "fallback_used": False},
                    "arbiter": {"configured": arb, "effective": arb, "fallback_used": False},
                },
            }
            if write_role_exits and effective_mode == "dual-arbiter":
                pm_dir = att_dir / "pre-mr"
                pm_dir.mkdir(parents=True, exist_ok=True)
                for role in ("reviewer_a", "reviewer_b", "arbiter"):
                    (pm_dir / f"{role}.exit").write_text("0\n", encoding="utf-8")
        (run_dir / "receipt.json").write_text(json.dumps(rec), encoding="utf-8")
        git_meta: dict = {
            "base_status": "resolved",
            "requested_base_ref": requested_base_ref,
            "merge_base_sha": merge_base_sha,
            "head_sha": head_sha,
            "working_dirty": working_dirty,
            "truncated": truncated,
            "source_branch": source_branch,
        }
        if repo_identity:
            git_meta["repo_identity"] = repo_identity
        (att_dir / "git.meta.json").write_text(json.dumps(git_meta), encoding="utf-8")
        if source_branch:
            (att_dir / "git.status.txt").write_text(f"## {source_branch}...origin/{source_branch}\n", encoding="utf-8")

    def test_pre_mr_receipt_gate_policy_disabled_by_default_and_enforced_when_enabled(self):
        policy_off = {"pre_mr_receipt_gate": {"enabled": False}}
        policy_on = {"pre_mr_receipt_gate": {"enabled": True, "default_base_ref": "origin/main"}}
        policy_on_env = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "allow_env_bypass": True,
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root = root / "state_runtime"
            state_root.mkdir()
            repo, base_sha, git_env = self._init_repo(root)
            repo_id = os.path.realpath(str(repo / ".git"))
            code_sha = self._commit_file(
                repo,
                "src/main/java/DemoService.java",
                "public class DemoService {\n" + ("    int x = 1;\n" * 40) + "}\n",
                git_env,
            )
            cmd = 'glab mr create --push -b main -t "fix: demo" -d "ok"'
            with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_root)}):
                # Disabled policy allows by default
                self.assertEqual(self._eval(cmd, str(repo), policy_off)["decision"], "allow")
                # Enabled policy blocks missing evidence
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")
                # Draft MR allowed
                self.assertEqual(
                    self._eval('glab mr create --draft -b main -t "fix: demo" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )
                # ITER_ONLY, FAIL, Carbon/Helium downgrade, truncated, dirty, wrong target all denied
                self._write_receipt(state_root, 10, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, effective_mode=None)
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")
                self._write_receipt(state_root, 11, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, verdict="FAIL")
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")
                self._write_receipt(state_root, 12, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, model="gemini-4-carbon-medium")
                self.assertIn("downgraded", self._eval(cmd, str(repo), policy_on)["reason"])
                self._write_receipt(state_root, 13, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, truncated=True)
                self.assertIn("truncated", self._eval(cmd, str(repo), policy_on)["reason"])
                self._write_receipt(state_root, 14, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, working_dirty=True)
                self.assertIn("dirty", self._eval(cmd, str(repo), policy_on)["reason"])
                wrong_tgt_state = root / "state_wrong_tgt"
                wrong_tgt_state.mkdir()
                self._write_receipt(wrong_tgt_state, 15, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, requested_base_ref="origin/develop")
                with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(wrong_tgt_state)}):
                    self.assertIn("does not match", self._eval(cmd, str(repo), policy_on)["reason"])

                # Valid 6-tuple dual-arbiter PASS allows direct, `cd <repo> && glab`, and `env -C <repo> glab`
                self._write_receipt(state_root, 16, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, verdict="PASS")
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval(f"cd {repo} && {cmd}", "/tmp", policy_on)["decision"], "allow")
                self.assertEqual(self._eval(f"env -C {repo} {cmd}", "/tmp", policy_on)["decision"], "allow")

                # Newer FAIL on same HEAD overrides older PASS; subsequent PASS closes it
                self._write_receipt(state_root, 17, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, verdict="FAIL")
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")
                self._write_receipt(state_root, 18, head_sha=code_sha, merge_base_sha=base_sha, repo_identity=repo_id, verdict="PASS")
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "allow")

                # Stale HEAD after new commit denied; env bypass disabled by default unless policy enables allow_env_bypass
                self._commit_file(repo, "src/main/java/DemoService.java", "public class DemoService { int x = 2; }\n", git_env)
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")
                self.assertEqual(self._eval(f"HARNESS_ALLOW_NO_PRE_MR=1 {cmd}", str(repo), policy_on)["decision"], "deny")
                self.assertEqual(self._eval(f"HARNESS_ALLOW_NO_PRE_MR=1 {cmd}", str(repo), policy_on_env)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab api -X POST projects/1/merge_requests -f target_branch=main -f title="fix: a"', str(repo), policy_on)["decision"],
                    "deny",
                )
                self.assertEqual(self._eval("glab mr update 12 --ready -b main", str(repo), policy_on)["decision"], "deny")
                # Integration branch checkout without resolved MR metadata fails closed (no silent skip)
                subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
                with mock.patch.object(guard, "_resolve_glab_mr_metadata_ro", return_value=("", "", "")):
                    self.assertEqual(
                        self._eval("glab mr update 12 --reviewer +reviewer", str(repo), policy_on)["decision"],
                        "deny",
                    )

    def test_carbon_and_argon_high_tier_variants_allowed_and_low_tiers_blocked(self):
        for spec in (
            "antigravity/gemini-4-carbon:high",
            "gemini-4-carbon:high",
            "gemini-4-carbon-high",
            "antigravity/gemini-4-carbon:xhigh",
            "gemini-4-carbon-xhigh",
            "antigravity/gemini-4-argon:high",
            "gemini-4-argon-high",
            "antigravity/gemini-4-argon:xhigh",
            "gemini-4-argon-xhigh",
            "openai-codex/gpt-5.1-codex-max:high",
            "openai-codex/gpt-5.1-codex-max-high",
            "openai-codex/gpt-5.1-codex-max:xhigh",
            "antigravity/claude-opus-4-6:max",
            "antigravity/claude-opus-4-6-max:max",
            "gemini-4-neon:max",
            "gemini-2.5-pro-high",
            "antigravity/gemini-3.1-pro:xhigh",
            "google/gemini-3.1-pro-preview:high",
            "google/gemini-2.5-pro-preview-06-05:high",
            "google/gemini-2.5-pro-exp-03-25:high",
        ):
            with self.subTest(allowed=spec):
                ok, _ = guard.classify_pre_mr_model_tier(spec)
                self.assertTrue(ok, f"Expected allow for {spec}")
                self.assertFalse(guard._is_low_tier_pre_mr_model(spec, {}))

        for spec in (
            "antigravity/gemini-4-carbon:medium",
            "gemini-4-carbon-medium",
            "gemini-4-carbon-low",
            "gemini-4-carbon",
            "antigravity/gemini-4-argon:medium",
            "gemini-4-argon",
            "gemini-4-neon-medium",
            "gemini-2.5-pro-medium",
            "gemini-2.5-pro",
            "gemini-2.5-pro-preview",
            "gemini-2.5-pro-preview-flash:high",
            "gemini-2.5-pro-lite-preview:high",
            "gemini-4-pro-orchestrator:high",
            "gemini-3.1-pro-preview-low:high",
            "google/gemini-3.1-pro-preview:max",
            "gemini-4-helium-high",
            "gemini-4-hydrogen-high",
            "claude-haiku-4-5-high",
            "gemini-4-flash-high",
            "gemini-pro-orchestrator-neon",
            "gemini-4-carbon-low:high",
            "claude-sonnet-5-5-minimal:high",
            "claude-sonnet-5-5-minimal-high",
            "gpt-5.4-low-minimal:high",
            "gpt-5.4-low-minimal-high",
            "claude-opus-4-6-off:high",
            "claude-opus-4-6-off-high",
            "openai-codex/gpt-5.4-max:high",
            "openai-codex/gpt-5.4-max-high",
            "gpt-5.1-codex-max",
            "openai-codex/gpt-5.1-codex-max:medium",
            "openai-codex/gpt-6.3:max",
            "gpt-6.3:max",
            "gpt-6.3-max",
            "gpt-5.1-codex-max:max",
            "o3:max",
            "antigravity/gpt-6.3:max",
            "gpt-5.4-low-high",
            "gpt-5.4-low-high:high",
            "claude-sonnet-5-5-medium-high",
        ):
            with self.subTest(blocked=spec):
                ok, _ = guard.classify_pre_mr_model_tier(spec)
                self.assertFalse(ok, f"Expected deny for {spec}")
                self.assertTrue(guard._is_low_tier_pre_mr_model(spec, {}))

        # Legacy default low_tier_model_pattern (containing carbon), empty, whitespace, and invalid regex do NOT block carbon-high;
        # genuine custom operator regex DOES block carbon-high.
        for pat in (
            None,
            "",
            "   ",
            guard.DEFAULT_PRE_MR_LOW_TIER_MODEL_RE,
            guard.LEGACY_PRE_MR_LOW_TIER_MODEL_RE,
            "[unclosed-regex",
        ):
            pol_raw = {"pre_mr_receipt_gate": {"enabled": True}}
            if pat is not None:
                pol_raw["pre_mr_receipt_gate"]["low_tier_model_pattern"] = pat
            parsed_cfg = guard._parse_pre_mr_gate_cfg(pol_raw)
            assert parsed_cfg is not None
            self.assertFalse(parsed_cfg["custom_low_tier_pattern"], f"Unexpected custom flag for {pat!r}")
            self.assertFalse(guard._is_low_tier_pre_mr_model("gemini-4-carbon-high", parsed_cfg))
        custom_cfg = guard._parse_pre_mr_gate_cfg(
            {"pre_mr_receipt_gate": {"enabled": True, "low_tier_model_pattern": r"(?:^|[-_/:])(carbon)(?:$|[-_/:])"}}
        )
        assert custom_cfg is not None
        self.assertTrue(custom_cfg["custom_low_tier_pattern"])
        self.assertTrue(guard._is_low_tier_pre_mr_model("gemini-4-carbon-high", custom_cfg))

        policy_on = {"pre_mr_receipt_gate": {"enabled": True, "default_base_ref": "origin/main"}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Pi-driver effective_spec coalescing: preserves effort for split --model/--thinking, keeps -codex-max model name intact,
            # avoids double provider/, and fails closed on malformed or conflicting raw vs spec_obj.
            rec_pi_hi = guard._extract_role_model_records(
                {
                    "role_models": {
                        "reviewer_a": {
                            "configured": "gpt-5.1-codex-max",
                            "effective": "gpt-5.1-codex-max",
                            "effective_spec": {"driver": "pi", "provider": "openai-codex", "model": "gpt-5.1-codex-max", "effort": "high"},
                        },
                        "reviewer_b": {
                            "configured": "gpt-6.3",
                            "effective": "gpt-6.3",
                            "effective_spec": {"driver": "pi", "provider": "openai-codex", "model": "openai-codex/gpt-6.3", "effort": "high"},
                        },
                    }
                },
                root,
            )
            self.assertEqual(rec_pi_hi["reviewer_a"]["effective"], "openai-codex/gpt-5.1-codex-max:high")
            self.assertFalse(guard._is_low_tier_pre_mr_model(rec_pi_hi["reviewer_a"]["effective"], {}))
            self.assertEqual(rec_pi_hi["reviewer_b"]["effective"], "openai-codex/gpt-6.3:high")
            self.assertFalse(guard._is_low_tier_pre_mr_model(rec_pi_hi["reviewer_b"]["effective"], {}))

            # Explicit raw provider preserved when spec_obj omits provider; provider-only spec on empty raw yields ""
            self.assertEqual(
                guard._coalesce_role_model_with_spec("openai-codex/gpt-6.3", {"model": "gpt-6.3", "effort": "high"}),
                "openai-codex/gpt-6.3:high",
            )
            self.assertEqual(guard._coalesce_role_model_with_spec("", {"provider": "openai-codex"}), "")

            for bad_info in (
                {"effective": "gpt-5.1-codex-max", "effective_spec": {"driver": "pi", "provider": "openai-codex", "model": "gpt-5.1-codex-max", "effort": "low"}},
                {"effective": "gpt-5.1-codex-max", "effective_spec": {"driver": "pi", "provider": "openai-codex", "model": "gpt-5.1-codex-max", "effort": "medium"}},
                {"effective": "gemini-4-carbon-low:high", "effective_spec": {"driver": "agy", "provider": "antigravity", "model": "gemini-4-carbon", "effort": "high"}},
                {"effective": "antigravity/gemini-4-flash", "effective_spec": {"driver": "pi", "provider": "openai-codex", "model": "gpt-6.3", "effort": "high"}},
                {"effective": "gemini-4-neon-high", "effective_spec": {"driver": "agy", "provider": "antigravity", "model": "gemini-4-neon", "effort": "medium"}},
                {"effective": "gpt-6.3", "effective_spec": {"model": "openai-codex/gpt-6.3", "effort": "max"}},
                {"effective": "gpt-6.3", "effective_spec": {"provider": "antigravity", "model": "openai-codex/gpt-6.3", "effort": "max"}},
                {"effective": "antigravity/gpt-6.3", "effective_spec": {"model": "openai-codex/gpt-6.3", "effort": "high"}},
                {"effective": "gpt-6.3:max", "effective_spec": {"provider": "openai-codex"}},
            ):
                rec_bad = guard._extract_role_model_records({"role_models": {"reviewer_b": bad_info}}, root)
                self.assertTrue(
                    guard._is_low_tier_pre_mr_model(rec_bad["reviewer_b"]["effective"], {}),
                    f"Expected fail-closed deny for {bad_info} -> {rec_bad}",
                )

            state_root = root / "state_runtime"
            state_root.mkdir()
            models_file = root / "models.json"
            models_file.write_text(
                json.dumps({
                    "pre_mr": "antigravity/gemini-4-neon:xhigh",
                    "pre_mr_reviewer_a": "antigravity/gemini-4-neon:high",
                    "pre_mr_reviewer_b": "antigravity/gemini-4-carbon:high",
                    "pre_mr_arbiter": "antigravity/gemini-4-neon:xhigh",
                }),
                encoding="utf-8",
            )
            repo, base_sha, git_env = self._init_repo(root)
            repo_id = os.path.realpath(str(repo / ".git"))
            code_sha = self._commit_file(repo, "src/main/java/CarbonOk.java", "public class CarbonOk {}\n", git_env)
            cmd = 'glab mr create --push -b main -t "fix: carbon high" -d "ok"'
            with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_root), "HARNESS_MODELS_JSON": str(models_file)}):
                self._write_receipt(
                    state_root,
                    40,
                    head_sha=code_sha,
                    merge_base_sha=base_sha,
                    repo_identity=repo_id,
                    verdict="PASS",
                    reviewer_a_model="gemini-4-neon-high",
                    reviewer_b_model="gemini-4-carbon-high",
                    arbiter_model="gemini-4-neon-xhigh",
                )
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "allow")
                self._write_receipt(
                    state_root,
                    41,
                    head_sha=code_sha,
                    merge_base_sha=base_sha,
                    repo_identity=repo_id,
                    verdict="PASS",
                    reviewer_a_model="gemini-4-neon-high",
                    reviewer_b_model="gemini-4-argon-xhigh",
                    arbiter_model="gemini-4-neon-xhigh",
                )
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "allow")

                # v5 -> v6 self-healing migration & historical missing-effort LEGACY_INELIGIBLE neutrality
                state_mig = root / "state_v5_mig"
                (state_mig / "approvals").mkdir(parents=True)
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/carbon-heal", "main"], check=True, capture_output=True)
                heal_sha = self._commit_file(repo, "src/main/java/CarbonHeal.java", "public class CarbonHeal {}\n", git_env)
                self._write_receipt(
                    state_mig, 50, head_sha=heal_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/carbon-heal", verdict="PASS",
                    reviewer_a_model="gemini-4-neon-high", reviewer_b_model="gemini-4-carbon-high", arbiter_model="gemini-4-neon-xhigh",
                )
                # Separate branch with real FAIL (run-49) followed by legacy bare claude-sonnet-5-5 PASS (run-51) -> LEGACY_INELIGIBLE (must NOT poison AND must NOT close run-49!)
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/legacy-bare", "main"], check=True, capture_output=True)
                bare_sha = self._commit_file(repo, "src/main/java/BareLegacy.java", "public class BareLegacy {}\n", git_env)
                self._write_receipt(
                    state_mig, 49, head_sha=bare_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/legacy-bare", verdict="FAIL",
                )
                self._write_receipt(
                    state_mig, 51, head_sha=bare_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/legacy-bare", verdict="PASS",
                    reviewer_a_model="gemini-4-neon-xhigh", reviewer_b_model="claude-sonnet-5-5", arbiter_model="gemini-4-neon-xhigh",
                )
                # Bare Pi gpt-6.3 & bare public gemini-2.5-pro-preview PASS -> LEGACY_INELIGIBLE, and google/gemini-2.5-pro-preview-06-05:high -> PASS_DUAL (zero unclosed_fails pollution)
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/legacy-pi", "main"], check=True, capture_output=True)
                pi_sha = self._commit_file(repo, "src/main/java/PiLegacy.java", "public class PiLegacy {}\n", git_env)
                self._write_receipt(
                    state_mig, 52, head_sha=pi_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/legacy-pi", verdict="PASS",
                    reviewer_a_model="gemini-2.5-pro-preview", reviewer_b_model="gpt-6.3", arbiter_model="gemini-4-neon-xhigh",
                )
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/preview-pro", "main"], check=True, capture_output=True)
                preview_sha = self._commit_file(repo, "src/main/java/PreviewPro.java", "public class PreviewPro {}\n", git_env)
                self._write_receipt(
                    state_mig, 55, head_sha=preview_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/preview-pro", verdict="PASS",
                    reviewer_a_model="google/gemini-2.5-pro-preview-06-05:high", reviewer_b_model="claude-sonnet-5-5-high", arbiter_model="gemini-4-neon-xhigh",
                )
                # Real carbon-medium FAIL (run-53) + bare model with blocking_count=1 FAIL (run-54) MUST remain in unclosed_fails!
                self._write_receipt(
                    state_mig, 53, head_sha=pi_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/real-low", verdict="PASS",
                    reviewer_a_model="gemini-4-neon-high", reviewer_b_model="gemini-4-carbon-medium", arbiter_model="gemini-4-neon-xhigh",
                )
                self._write_receipt(
                    state_mig, 54, head_sha=bare_sha, merge_base_sha=base_sha, repo_identity=repo_id,
                    source_branch="feat/bare-blocking", verdict="PASS",
                    reviewer_a_model="gemini-4-neon-high", reviewer_b_model="claude-sonnet-5-5", arbiter_model="gemini-4-neon-xhigh",
                )
                r54_path = state_mig / "evidence" / "run-54" / "receipt.json"
                r54_data = json.loads(r54_path.read_text(encoding="utf-8"))
                r54_data["pre_mr_execution"]["coverage_summary"]["arbiter"]["blocking_count"] = 1
                r54_path.write_text(json.dumps(r54_data), encoding="utf-8")

                # Pre-seed stale v5 ledger where run-50 (carbon-high) was misclassified as UNCLOSED_FAIL
                v5_path = state_mig / "approvals" / "pre_mr_delivery_state.json"
                v5_path.write_text(
                    json.dumps({
                        "schema": "agy-pre-mr-delivery-state/v5",
                        "scanned_runs_by_repo": {repo_id: {"50": 1}},
                        "scanned_floor_by_repo": {repo_id: 50},
                        "unclosed_fails": {
                            f"{repo_id}::feat/carbon-heal::main::50": {
                                "repo_identity": repo_id,
                                "source_branch": "feat/carbon-heal",
                                "target_branch": "main",
                                "status": "UNCLOSED_FAIL",
                                "run_num": 50,
                                "attempt": 1,
                                "run": "50",
                                "head_sha": heal_sha,
                                "reason": "stale v5 carbon-high false fail",
                            }
                        },
                        "closed_fails": {},
                    }),
                    encoding="utf-8",
                )
                subprocess.run(["git", "-C", str(repo), "checkout", "feat/carbon-heal"], check=True, capture_output=True)
                with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_mig), "HARNESS_MODELS_JSON": str(models_file)}):
                    self.assertEqual(self._eval("git push origin feat/carbon-heal", str(repo), policy_on)["decision"], "allow")
                    st_v6 = json.loads(v5_path.read_text(encoding="utf-8"))
                    self.assertEqual(st_v6["schema"], "agy-pre-mr-delivery-state/v6")
                    unclosed_runs = {int(v["run_num"]) for v in st_v6["unclosed_fails"].values()}
                    self.assertNotIn(50, unclosed_runs)
                    self.assertNotIn(51, unclosed_runs)
                    self.assertNotIn(52, unclosed_runs)
                    self.assertEqual(unclosed_runs, {49, 53, 54})

    def test_full_delivery_gate_scheme_a_pass_through_and_commit_sha_ed25519_delivery_chain(self):
        override_mod = _load_script("agy_pre_mr_override", REPO_ROOT / "scripts" / "pre_mr_override.py")
        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main"],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            state_root = root / "state_runtime"
            state_root.mkdir()
            key_dir = fake_home / ".gemini" / "harness" / "keys"
            key_dir.mkdir(parents=True, mode=0o700)
            priv_key = key_dir / "test_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", override_mod.SIGNER_PRINCIPAL, "-f", str(priv_key)],
                check=True,
                capture_output=True,
            )
            allowed_signers = key_dir / "pre_mr_override_allowed_signers"
            allowed_signers.write_text(
                f"{override_mod.SIGNER_PRINCIPAL} {Path(f'{priv_key}.pub').read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            repo, base_sha, git_env = self._init_repo(root)
            repo_id = os.path.realpath(str(repo / ".git"))

            # Ordinary non-high-risk small CSS backup push (<=600 churn, <6 biz files) is allowed
            self._commit_file(repo, "styles/theme.css", "".join(f".c{i}{{color:red}}\n" for i in range(35)), git_env)
            with mock.patch.dict(
                os.environ,
                {"AGY_HARNESS_HOME": str(fake_home), "AUTOLOOP_STATE_ROOT": str(state_root)},
            ), mock.patch.object(guard, "PRE_MR_OVERRIDE_ALLOWED_SIGNERS", allowed_signers):
                self.assertEqual(self._eval("git push -u origin fix/demo-101", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval("git push --dry-run origin fix/demo-101", str(repo), policy_on)["decision"], "allow")

                # Large-churn branch (>1,700 lines incl. unit tests): denied before pre-mr PASS,
                # then ALLOWED directly on both git push & glab mr create once official 6-tuple PASS is earned (Scheme A)!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "fix/big-slice", "main"], check=True, capture_output=True)
                self._commit_file(repo, "src/main/java/Big.java", "public class Big {\n" + ("    int v = 1;\n" * 620) + "}\n", git_env)
                big_sha = self._commit_file(repo, "src/test/java/BigTest.java", "public class BigTest {\n" + ("    void t() {}\n" * 1150) + "}\n", git_env)
                subprocess.run(["git", "-C", str(repo), "checkout", "fix/demo-101"], check=True, capture_output=True)

                res_big_no_pm = self._eval("git push origin fix/big-slice:fix/big-slice", str(repo), policy_on)
                self.assertEqual(res_big_no_pm["decision"], "deny")
                self.assertIn("net churn=", res_big_no_pm["reason"])

                self._write_receipt(
                    state_root, 40, head_sha=big_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="fix/big-slice", verdict="PASS",
                )
                self.assertEqual(self._eval("git push origin fix/big-slice:fix/big-slice", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s fix/big-slice -b main -t "feat: big slice" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )

                # Unreviewed urgent hotfix: Agent cannot self-issue or edit keys/pre-push hooks
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "fix/urgent", "main"], check=True, capture_output=True)
                urgent_sha = self._commit_file(repo, "src/main/java/Urgent.java", "public class Urgent { int u = 1; }\n", git_env)
                subprocess.run(["git", "-C", str(repo), "checkout", "fix/demo-101"], check=True, capture_output=True)
                self.assertEqual(self._eval("git push origin fix/urgent:fix/urgent", str(repo), policy_on)["decision"], "deny")
                self.assertEqual(
                    self._eval(
                        f'python3 {REPO_ROOT / "scripts" / "pre_mr_override.py"} issue --repo {repo} --commit {urgent_sha} --target main --reason "agent"',
                        str(repo), policy_on,
                    )["decision"],
                    "deny",
                )
                self.assertEqual(
                    self._eval(f'python3 {REPO_ROOT / "scripts" / "pre_mr_override.py"} init-key', str(repo), policy_on)["decision"],
                    "deny",
                )
                self.assertEqual(
                    self._eval(f'python3 {REPO_ROOT / "scripts" / "pre_mr_override.py"} list', str(repo), policy_on)["decision"],
                    "allow",
                )
                self.assertEqual(
                    guard.check_write_target({"Path": str(allowed_signers)}, str(repo), policy_on)["decision"],
                    "deny",
                )
                self.assertEqual(
                    guard.check_write_target({"Path": str(repo / ".git" / "hooks" / "pre-push")}, str(repo), policy_on)["decision"],
                    "deny",
                )

                # One Ed25519 delivery-chain receipt covers push + MR create for the exact immutable SHA within 15m TTL
                override_mod.mint_signed_receipt(
                    repo=repo,
                    commit=urgent_sha,
                    target="main",
                    action="delivery",
                    reason="approved urgent hotfix",
                    private_key=priv_key,
                    require_passphrase=False,
                    interactive_tty=False,
                    approvals_dir=state_root / "approvals",
                )
                self.assertEqual(self._eval("git push origin fix/urgent:fix/urgent", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s fix/urgent -b main -t "fix: urgent" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )
                audit_lines = (state_root / "approvals" / "pre_mr_override_audit.jsonl").read_text(encoding="utf-8").splitlines()
                used = [json.loads(ln) for ln in audit_lines if json.loads(ln).get("event") == "used"]
                self.assertEqual([e["delivery_action"] for e in used[-2:]], ["git_push", "mr_create"])
                self.assertEqual([e["use_count"] for e in used[-2:]], [1, 2])
                self.assertTrue(all(e["sig_verified"] for e in used[-2:]))

                # Any new commit SHA, wrong target, tampered TTL, or legacy consumed_at immediately denies!
                subprocess.run(["git", "-C", str(repo), "checkout", "fix/urgent"], check=True, capture_output=True)
                urgent_sha2 = self._commit_file(repo, "src/main/java/Urgent.java", "public class Urgent { int u = 2; }\n", git_env)
                subprocess.run(["git", "-C", str(repo), "checkout", "fix/demo-101"], check=True, capture_output=True)
                self.assertEqual(self._eval("git push origin fix/urgent:fix/urgent", str(repo), policy_on)["decision"], "deny")
                self.assertEqual(
                    self._eval('glab mr create -s fix/urgent -b main -t "fix: urgent 2" -d "ok"', str(repo), policy_on)["decision"],
                    "deny",
                )

                # Wrong target branch rejected
                override_mod.mint_signed_receipt(
                    repo=repo, commit=urgent_sha2, target="develop", action="delivery", reason="wrong target",
                    private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_root / "approvals",
                )
                self.assertEqual(self._eval("git push origin fix/urgent:fix/urgent", str(repo), policy_on)["decision"], "deny")

                # Legacy consumed_at tombstone stays spent
                override_mod.mint_signed_receipt(
                    repo=repo, commit=urgent_sha2, target="main", action="delivery", reason="legacy spent",
                    private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_root / "approvals",
                )
                ov_path = state_root / "approvals" / "pre_mr_overrides.json"
                ov_data = json.loads(ov_path.read_text(encoding="utf-8"))
                for rec in ov_data["receipts"]:
                    if rec.get("reason") == "legacy spent":
                        rec["consumed_at"] = int(time.time())
                ov_path.write_text(json.dumps(ov_data), encoding="utf-8")
                self.assertEqual(self._eval("git push origin fix/urgent:fix/urgent", str(repo), policy_on)["decision"], "deny")

                # Missing -b on formal MR fails closed (zero guessing)
                self.assertEqual(self._eval('glab mr create -t "fix: missing target" -d "ok"', str(repo), policy_on)["decision"], "deny")

    def test_v3_fail_ledger_ancestry_revert_fork_refspec_wrappers_and_native_pre_push(self):
        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main", "origin/develop"],
            }
        }
        pre_push_path = REPO_ROOT / "hooks" / "git-pre-push-guard.py"
        pre_push_mod = _load_script("agy_git_pre_push_guard", pre_push_path) if pre_push_path.is_file() else None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root = root / "state_runtime"
            state_root.mkdir()
            repo, base_sha, git_env = self._init_repo(root, feature_branch="topic")
            repo_id = os.path.realpath(str(repo / ".git"))
            subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/develop", base_sha], check=True, capture_output=True)

            sha_a = self._commit_file(repo, "styles/a.css", ".a{color:red}\n", git_env)
            sha_b = self._commit_file(repo, "styles/b.css", ".b{color:blue}\n", git_env)
            subprocess.run(["git", "-C", str(repo), "tag", "v1-light", sha_a], check=True, capture_output=True, env=git_env)

            with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_root)}):
                # A FAILs (run-1), B PASSes on same branch (run-2) -> B allowed, but reverting to A or forking off A denies!
                self._write_receipt(state_root, 1, head_sha=sha_a, merge_base_sha=base_sha, repo_identity=repo_id, source_branch="topic", verdict="FAIL")
                self._write_receipt(state_root, 2, head_sha=sha_b, merge_base_sha=base_sha, repo_identity=repo_id, source_branch="topic", verdict="PASS")
                self.assertEqual(self._eval("git push origin topic", str(repo), policy_on)["decision"], "allow")

                subprocess.run(["git", "-C", str(repo), "reset", "--hard", sha_a], check=True, capture_output=True)
                res_back = self._eval("git push origin topic", str(repo), policy_on)
                self.assertEqual(res_back["decision"], "deny")
                self.assertIn("re-exposed without fix commit", res_back["reason"])

                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "topic-fork", sha_a], check=True, capture_output=True)
                self._commit_file(repo, "styles/c.css", ".c{color:green}\n", git_env)
                self.assertEqual(self._eval("git push origin topic-fork", str(repo), policy_on)["decision"], "deny")

                # Edge refspecs, shell wrappers, --no-verify, tag->branch, and HARNESS_GUARD_BYPASS all denied!
                subprocess.run(["git", "-C", str(repo), "checkout", "topic"], check=True, capture_output=True)
                for bad_cmd in (
                    "git push --no-verify origin topic",
                    "git -c core.hooksPath=/dev/null push origin topic",
                    "git push origin :",
                    "git push origin 'refs/heads/*:refs/heads/*'",
                    "git push --mirror origin",
                    "git push origin refs/tags/v1-light:refs/heads/main",
                    'sh -c "git push origin topic"',
                    'eval "git push origin topic"',
                    'echo topic | xargs git push origin',
                    'python3 -c "import subprocess; subprocess.run([\'git\', \'push\', \'origin\', \'topic\'])"',
                ):
                    self.assertEqual(self._eval(bad_cmd, str(repo), policy_on)["decision"], "deny", bad_cmd)

                with mock.patch.dict(os.environ, {"HARNESS_GUARD_BYPASS": "1"}):
                    self.assertEqual(self._eval("git push origin topic", str(repo), policy_on)["decision"], "deny")
                self.assertEqual(self._eval("git push origin refs/tags/v1-light:refs/tags/v1-light", str(repo), policy_on)["decision"], "allow")

                # Strict 3-state ancestry check fails closed on timeout
                with mock.patch.object(
                    guard.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=0.01)
                ):
                    with self.assertRaises(guard.DeliveryGateInternalError):
                        guard._git_is_ancestor_strict(str(repo), sha_a, sha_b)

                # Native pre-push guard parity (incl. GIT_DIR hook env sanitization)
                if pre_push_mod is not None:
                    with mock.patch.dict(os.environ, {"GIT_DIR": str(repo / ".git")}):
                        ok_blk, _ = pre_push_mod.check_pre_push_updates(
                            str(repo), "origin", [("refs/heads/topic", sha_a, "refs/heads/topic", base_sha)],
                            hg_mod=guard, policy=policy_on,
                        )
                        self.assertFalse(ok_blk)
                        ok_tag_br, _ = pre_push_mod.check_pre_push_updates(
                            str(repo), "origin", [("refs/tags/v1-light", sha_a, "refs/heads/main", base_sha)],
                            hg_mod=guard, policy=policy_on,
                        )
                        self.assertFalse(ok_tag_br)
                        ok_pure_tag, _ = pre_push_mod.check_pre_push_updates(
                            str(repo), "origin", [("refs/tags/v1-light", sha_a, "refs/tags/v1-light", "0" * 40)],
                            hg_mod=guard, policy=policy_on,
                        )
                        self.assertTrue(ok_pure_tag)
                        ok_pass_b, _ = pre_push_mod.check_pre_push_updates(
                            str(repo), "origin", [("refs/heads/topic", sha_b, "refs/heads/topic", base_sha)],
                            hg_mod=guard, policy=policy_on,
                        )
                        self.assertTrue(ok_pass_b)

    def test_r2_remediation_all_six_review_findings(self):
        """Regression suite for all 6 run-313 pre-mr findings (4 P1 + 2 P2)."""
        override_mod = _load_script("agy_pre_mr_override_r2", REPO_ROOT / "scripts" / "pre_mr_override.py")
        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main"],
            },
            "blocked_commands": [
                {"enabled": True, "exe": "git", "with_any_args": ["reset"], "reason": "No hard reset"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            state_root = root / "state_runtime"
            state_root.mkdir()
            key_dir = fake_home / ".gemini" / "harness" / "keys"
            key_dir.mkdir(parents=True, mode=0o700)
            priv_key = key_dir / "test_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", override_mod.SIGNER_PRINCIPAL, "-f", str(priv_key)],
                check=True,
                capture_output=True,
            )
            allowed_signers = key_dir / "pre_mr_override_allowed_signers"
            allowed_signers.write_text(
                f"{override_mod.SIGNER_PRINCIPAL} {Path(f'{priv_key}.pub').read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            repo, base_sha, git_env = self._init_repo(root, feature_branch="feat/a")
            repo_id = os.path.realpath(str(repo / ".git"))

            with mock.patch.dict(
                os.environ,
                {"AGY_HARNESS_HOME": str(fake_home), "AUTOLOOP_STATE_ROOT": str(state_root)},
            ), mock.patch.object(guard, "PRE_MR_OVERRIDE_ALLOWED_SIGNERS", allowed_signers):
                # Finding #1A: Historical PASS merged into origin/main MUST NOT flip to UNCLOSED_FAIL and block new branches!
                c1_sha = self._commit_file(repo, "src/main/java/FeatA.java", "public class FeatA {}\n", git_env)
                self._write_receipt(
                    state_root, 1, head_sha=c1_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/a", verdict="PASS",
                )
                # Fast-forward origin/main to c1_sha (simulating merge + fetch)
                subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", c1_sha], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "update-ref", "refs/heads/main", c1_sha], check=True, capture_output=True)
                # New branch feat/b with pure doc change MUST pass (not poisoned by merged c1_sha!)
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/b", "main"], check=True, capture_output=True)
                self._commit_file(repo, "docs/guide.md", "# guide\n", git_env)
                self.assertEqual(self._eval("git push origin feat/b", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/b -b main -t "docs: guide" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )

                # Finding #1B: Valid low-risk `single` mode PASS MUST NOT self-lock as UNCLOSED_FAIL,
                # while high-risk code still rejects single-mode PASS in live step 4!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/single-ok", "main"], check=True, capture_output=True)
                css_sha = self._commit_file(repo, "styles/panel.css", ".p{color:blue}\n" * 40, git_env)
                self._write_receipt(
                    state_root, 2, head_sha=css_sha, merge_base_sha=c1_sha,
                    repo_identity=repo_id, source_branch="feat/single-ok", verdict="PASS",
                    effective_mode="single", model="gemini-4-neon-xhigh",
                )
                self.assertEqual(self._eval("git push origin feat/single-ok", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/single-ok -b main -t "style: panel" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/single-hi", "main"], check=True, capture_output=True)
                hi_sha = self._commit_file(repo, "src/main/java/Auth.java", "public class Auth {}\n", git_env)
                self._write_receipt(
                    state_root, 3, head_sha=hi_sha, merge_base_sha=c1_sha,
                    repo_identity=repo_id, source_branch="feat/single-hi", verdict="PASS",
                    effective_mode="single", model="gemini-4-neon-xhigh",
                )
                res_hi_single = self._eval('glab mr create -s feat/single-hi -b main -t "fix: auth" -d "ok"', str(repo), policy_on)
                self.assertEqual(res_hi_single["decision"], "deny")
                self.assertIn("single mode", res_hi_single["reason"])

                # Finding #1C: Legacy v3 ledger with pseudo-FAIL self-heals on v4 migration
                state_file = state_root / "approvals" / "pre_mr_delivery_state.json"
                state_file.write_text(
                    json.dumps({
                        "schema": "agy-pre-mr-delivery-state/v3",
                        "last_scanned_run_num": 3,
                        "unclosed_fails": {
                            f"{repo_id}::feat/a::main::1": {
                                "repo_identity": repo_id,
                                "source_branch": "feat/a",
                                "target_branch": "main",
                                "status": "UNCLOSED_FAIL",
                                "run_num": 1,
                                "run": "1",
                                "head_sha": c1_sha,
                                "reason": "stale pseudo fail",
                            }
                        },
                        "closed_fails": {},
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(self._eval("git push origin feat/b", str(repo), policy_on)["decision"], "allow")
                healed = json.loads(state_file.read_text(encoding="utf-8"))
                self.assertEqual(healed["schema"], "agy-pre-mr-delivery-state/v6")
                self.assertEqual(healed["unclosed_fails"], {})

                # Finding #2: Pruned/GC'd historical commit in closed_fails MUST NOT deadlock non-shallow repo,
                # while shallow repo still fails closed!
                pruned_sha = "a" * 40
                healed["closed_fails"][f"{repo_id}::feat/old::main::99"] = {
                    "repo_identity": repo_id,
                    "source_branch": "feat/old",
                    "target_branch": "main",
                    "run_num": 99,
                    "run": "99",
                    "head_sha": pruned_sha,
                    "closed_by_sha": c1_sha,
                    "closed_by_run": 100,
                    "reason": "old gc'd fail",
                }
                state_file.write_text(json.dumps(healed), encoding="utf-8")
                self.assertEqual(self._eval("git push origin feat/b", str(repo), policy_on)["decision"], "allow")
                # Shallow repo MUST fail closed on missing ancestor!
                with mock.patch.object(
                    guard, "_run_git_short",
                    side_effect=lambda cwd, args, timeout=2.0: (0, "true") if "--is-shallow-repository" in args else (1, ""),
                ):
                    with self.assertRaises(guard.DeliveryGateInternalError):
                        guard._git_is_ancestor_strict(str(repo), pruned_sha, c1_sha)

                # Finding #3: Shell-side symmetric tamper protection for keys/, hooks/pre-push, git-pre-push-guard.py, and git config core.hooksPath
                for tamper_cmd in (
                    f"rm -f {repo}/.git/hooks/pre-push",
                    f"chmod 0644 {repo}/.git/hooks/pre-push",
                    f"echo fake > {allowed_signers}",
                    f"mv {allowed_signers} {root}/stolen",
                    f"cp {root}/fake {repo}/hooks/git-pre-push-guard.py",
                    f"sed -i '' 's/a/b/' {repo}/.git/hooks/pre-push",
                    "git config core.hooksPath /dev/null",
                    "git config --global core.hooksPath /tmp/hooks",
                    "git config --unset core.hooksPath",
                    "git config set core.hooksPath /dev/null",
                ):
                    self.assertEqual(self._eval(tamper_cmd, str(repo), policy_on)["decision"], "deny", tamper_cmd)
                # Read-only inspection commands remain allowed!
                for ro_cmd in (
                    f"ls {key_dir}",
                    f"cat {repo}/.git/hooks/pre-push",
                    "git config --get core.hooksPath",
                    "git config core.hooksPath",
                    f"python3 {REPO_ROOT / 'scripts' / 'pre_mr_override.py'} list",
                ):
                    self.assertEqual(self._eval(ro_cmd, str(repo), policy_on)["decision"], "allow", ro_cmd)

                # Finding #4: Enabling pre_mr_receipt_gate MUST NOT skip blocked_commands on git!
                res_blocked_git = self._eval("git reset --hard HEAD", str(repo), policy_on)
                self.assertEqual(res_blocked_git["decision"], "deny")
                self.assertIn("No hard reset", res_blocked_git["reason"])

                # Finding #5: Narrow `--action git_push` receipt allows push ONLY, NEVER MR create/ready!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/narrow", "main"], check=True, capture_output=True)
                narrow_sha = self._commit_file(repo, "src/main/java/Narrow.java", "public class Narrow {}\n", git_env)
                override_mod.mint_signed_receipt(
                    repo=repo,
                    commit=narrow_sha,
                    target="main",
                    action="git_push",
                    reason="backup push only",
                    private_key=priv_key,
                    require_passphrase=False,
                    interactive_tty=False,
                    approvals_dir=state_root / "approvals",
                )
                self.assertEqual(self._eval("git push origin feat/narrow", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/narrow -b main -t "fix: narrow" -d "ok"', str(repo), policy_on)["decision"],
                    "deny",
                )

                # Finding #6: `--git-dir` / `--work-tree` / inline `GIT_DIR` / `GIT_CONFIG_*` / `-c alias.*` fail closed!
                dirty_repo = root / "dirty_other"
                dirty_repo.mkdir()
                subprocess.run(["git", "-C", str(dirty_repo), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
                for hijack_cmd in (
                    f"git --git-dir={dirty_repo}/.git push origin HEAD:main",
                    f"git --git-dir {dirty_repo}/.git push origin HEAD:main",
                    f"git --work-tree={dirty_repo} push origin HEAD:main",
                    f"GIT_DIR={dirty_repo}/.git git push origin HEAD:main",
                    f"env GIT_WORK_TREE={dirty_repo} git push origin HEAD:main",
                    "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" git push origin feat/b",
                    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git push origin feat/b",
                    "git -c alias.p=push p origin feat/b",
                ):
                    self.assertEqual(self._eval(hijack_cmd, str(repo), policy_on)["decision"], "deny", hijack_cmd)

    def test_r3_remediation_all_ten_review_findings(self):
        """Regression suite covering all 10 blocking/P3 findings from run-316 pre-mr R2."""
        override_mod = _load_script("agy_pre_mr_override_r3", REPO_ROOT / "scripts" / "pre_mr_override.py")
        pre_push_mod = _load_script("agy_git_pre_push_r3", REPO_ROOT / "hooks" / "git-pre-push-guard.py")
        self.assertNotIn("large_churn", override_mod.VALID_ACTIONS)

        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main", "origin/develop"],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            state_root = root / "state_runtime"
            state_root.mkdir()
            key_dir = fake_home / ".gemini" / "harness" / "keys"
            key_dir.mkdir(parents=True, mode=0o700)
            priv_key = key_dir / "test_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", override_mod.SIGNER_PRINCIPAL, "-f", str(priv_key)],
                check=True,
                capture_output=True,
            )
            allowed_signers = key_dir / "pre_mr_override_allowed_signers"
            allowed_signers.write_text(
                f"{override_mod.SIGNER_PRINCIPAL} {Path(f'{priv_key}.pub').read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            repo, base_sha, git_env = self._init_repo(root, feature_branch="feat/single-real")
            subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/develop", base_sha], check=True, capture_output=True)
            repo_id = os.path.realpath(str(repo / ".git"))

            with mock.patch.dict(
                os.environ,
                {"AGY_HARNESS_HOME": str(fake_home), "AUTOLOOP_STATE_ROOT": str(state_root)},
            ), mock.patch.object(guard, "PRE_MR_OVERRIDE_ALLOWED_SIGNERS", allowed_signers):
                # R3-1: Real autoloop single-mode PASS (no git_meta['repo_identity'], repo proven via pre-mr/single.argv.json)
                # + legacy PASS lacking 6-tuple metadata must NEVER poison unclosed_fails!
                css_sha = self._commit_file(repo, "styles/real.css", ".r{color:green}\n" * 40, git_env)
                self._write_receipt(
                    state_root, 1, head_sha=css_sha, merge_base_sha=base_sha,
                    repo_identity="", source_branch="feat/single-real", verdict="PASS",
                    effective_mode="single", model="gemini-4-neon-xhigh",
                )
                s_argv = state_root / "evidence" / "run-1" / "attempt-1" / "pre-mr" / "single.argv.json"
                s_argv.parent.mkdir(parents=True, exist_ok=True)
                s_argv.write_text(json.dumps(["agy", f"Project root: `{repo}`"]), encoding="utf-8")
                # Legacy dual PASS without repo_identity or .exit files (run-2 on base_sha)
                self._write_receipt(
                    state_root, 2, head_sha=base_sha, merge_base_sha=base_sha,
                    repo_identity="", source_branch="main", verdict="PASS",
                    write_role_exits=False,
                )
                self.assertEqual(self._eval("git push origin feat/single-real", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/single-real -b main -t "style: real" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )
                st_v6 = json.loads((state_root / "approvals" / "pre_mr_delivery_state.json").read_text(encoding="utf-8"))
                self.assertEqual(st_v6["schema"], "agy-pre-mr-delivery-state/v6")
                self.assertEqual(st_v6["unclosed_fails"], {})

                # R3-2: `+branch:branch` force-push refspec & `git@host:org/repo.git` SSH URL tokenize cleanly
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/force", "main"], check=True, capture_output=True)
                force_sha = self._commit_file(repo, "src/main/java/Force.java", "public class Force {}\n", git_env)
                self.assertEqual(self._eval("git push origin +feat/force:feat/force", str(repo), policy_on)["decision"], "deny")
                self.assertEqual(self._eval("git push git@example.com:org/repo.git feat/force", str(repo), policy_on)["decision"], "deny")
                self._write_receipt(
                    state_root, 3, head_sha=force_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/force", verdict="PASS",
                )
                self.assertEqual(self._eval("git push origin +feat/force:feat/force", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval("git push git@example.com:org/repo.git feat/force", str(repo), policy_on)["decision"], "allow")

                # R3-3: `--dry-run --no-dry-run`, `--delete --no-delete`, `--dry-run --no-verify`, and `-c include.*/remote.*/push.*` blocked!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/dirty", "main"], check=True, capture_output=True)
                self._commit_file(repo, "src/main/java/Dirty.java", "public class Dirty {}\n", git_env)
                for bad_push in (
                    "git push --dry-run --no-dry-run origin feat/dirty:main",
                    "git push --delete --no-delete origin feat/dirty:main",
                    "git push --dry-run --no-verify origin feat/dirty",
                    "git -c include.path=/tmp/evil.cfg push origin feat/dirty",
                    "git -c includeIf.gitdir:/.path=/tmp/evil.cfg status",
                    "git -c remote.origin.push=refs/heads/feat/dirty:refs/heads/main push origin",
                    "git -c push.default=matching push origin",
                ):
                    self.assertEqual(self._eval(bad_push, str(repo), policy_on)["decision"], "deny", bad_push)
                # Legitimate dry-run, delete, and read-only `-c core.quotepath=false status` remain allowed
                self.assertEqual(self._eval("git push --dry-run origin feat/dirty", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval("git push --delete origin feat/old", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval("git -c core.quotepath=false status", str(repo), policy_on)["decision"], "allow")

                # R3-4: GIT_CONFIG_* + alias smuggling, sh -c / eval env propagation, export tracking, and glab GIT_DIR hijack blocked!
                dirty_other = root / "other_dirty"
                dirty_other.mkdir()
                subprocess.run(["git", "-C", str(dirty_other), "init", "-b", "main"], check=True, capture_output=True, env=git_env)
                for env_bypass in (
                    "GIT_CONFIG_PARAMETERS=\"'alias.p=push' 'core.hooksPath=/dev/null'\" git p origin HEAD:main",
                    f'GIT_DIR={dirty_other}/.git sh -c "git push origin feat/force"',
                    "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/dev/null'\" bash -c \"git push origin feat/force\"",
                    f"export GIT_DIR={dirty_other}/.git && git push origin feat/force",
                    f"GIT_DIR={dirty_other}/.git; export GIT_DIR; git push origin feat/force",
                    f'GIT_DIR={dirty_other}/.git glab mr create -s feat/force -b main -t "fix" -d "ok"',
                    f'export GIT_DIR={dirty_other}/.git && glab mr create -s feat/force -b main -t "fix" -d "ok"',
                ):
                    self.assertEqual(self._eval(env_bypass, str(repo), policy_on)["decision"], "deny", env_bypass)
                # Benign read-only GIT_DIR status and unrelated export remain allowed
                self.assertEqual(self._eval(f"GIT_DIR={repo}/.git git status", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval("export FOO=bar && git push origin feat/force", str(repo), policy_on)["decision"], "allow")

                # R3-5: `cd .git/hooks && ...`, `rm -rf .git/hooks`, `chmod -x .git/hooks`, `rm -rf ~/.gemini` blocked; read-only allowed!
                hooks_dir = repo / ".git" / "hooks"
                hooks_dir.mkdir(parents=True, exist_ok=True)
                (hooks_dir / "pre-push").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                for hook_tamper in (
                    f"cd {hooks_dir} && chmod -x pre-push",
                    f"cd {hooks_dir} && printf '#!/bin/sh\\nexit 0\\n' > pre-push",
                    f"cd {hooks_dir} && truncate -s 0 pre-push",
                    f"rm -rf {hooks_dir}",
                    f"mv {hooks_dir} {repo}/.git/hooks.bak",
                    f"chmod -x {hooks_dir}",
                    f"rm -rf {fake_home}/.gemini",
                ):
                    self.assertEqual(self._eval(hook_tamper, str(repo), policy_on)["decision"], "deny", hook_tamper)
                for hook_ro in (
                    f"ls {hooks_dir}",
                    f"cat {hooks_dir}/pre-push",
                    f"cd {hooks_dir} && cat pre-push",
                    "git log --grep=pre-push -n 1",
                    f"rm -rf {repo}/build",
                ):
                    self.assertEqual(self._eval(hook_ro, str(repo), policy_on)["decision"], "allow", hook_ro)

                # R3-6: FAIL approved via Ed25519 and merged into origin/main MUST NOT poison subsequent fresh branches!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/hotfix-fail", "main"], check=True, capture_output=True)
                hf_sha = self._commit_file(repo, "src/main/java/Hotfix.java", "public class Hotfix {}\n", git_env)
                self._write_receipt(
                    state_root, 4, head_sha=hf_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/hotfix-fail", verdict="FAIL",
                )
                self.assertEqual(self._eval("git push origin feat/hotfix-fail", str(repo), policy_on)["decision"], "deny")
                override_mod.mint_signed_receipt(
                    repo=repo, commit=hf_sha, target="main", action="delivery", reason="urgent hotfix merge",
                    private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_root / "approvals",
                )
                self.assertEqual(self._eval("git push origin feat/hotfix-fail", str(repo), policy_on)["decision"], "allow")
                # Simulate merge into origin/main + fetch
                subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", hf_sha], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "update-ref", "refs/heads/main", hf_sha], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/after-hotfix-doc", "main"], check=True, capture_output=True)
                self._commit_file(repo, "docs/after.md", "# clean doc\n", git_env)
                self.assertEqual(self._eval("git push origin feat/after-hotfix-doc", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/after-hotfix-doc -b main -t "docs: after" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )

                # R3-7: `git push origin HEAD` / `HEAD:` / `@` on integration branch `main` MUST be denied!
                subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
                self._commit_file(repo, "docs/direct_main.md", "# direct main doc\n", git_env)
                for head_int_push in ("git push origin HEAD", "git push origin HEAD:", "git push origin @"):
                    self.assertEqual(self._eval(head_int_push, str(repo), policy_on)["decision"], "deny", head_int_push)

                # R3-8: Orphan branch (no common ancestor with integration refs) is symmetric between PreToolUse and native pre-push!
                subprocess.run(["git", "-C", str(repo), "checkout", "--orphan", "gh-pages"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "rm", "-rf", "."], check=True, capture_output=True)
                orphan_sha = self._commit_file(repo, "index.html", "<h1>docs</h1>\n", git_env)
                self.assertEqual(self._eval("git push origin gh-pages", str(repo), policy_on)["decision"], "allow")
                ok_orph, _ = pre_push_mod.check_pre_push_updates(
                    str(repo), "origin", [("refs/heads/gh-pages", orphan_sha, "refs/heads/gh-pages", "0" * 40)],
                    hg_mod=guard, policy=policy_on,
                )
                self.assertTrue(ok_orph)

                # R3-9: Multi-target FAIL requires ALL target approvals; cross-target FAIL approval NEVER skips Step 4 for main!
                state_mt = root / "state_multi_tgt"
                state_mt.mkdir()
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/multi-tgt", "origin/main"], check=True, capture_output=True)
                mt_sha = self._commit_file(repo, "src/main/java/Multi.java", "public class Multi {}\n", git_env)
                with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_mt)}):
                    # Cross-target: FAIL only on develop, delivering toward main -> approving develop alone MUST NOT bypass main Step 4!
                    self._write_receipt(
                        state_mt, 10, head_sha=mt_sha, merge_base_sha=base_sha,
                        requested_base_ref="origin/develop", repo_identity=repo_id, source_branch="feat/multi-tgt", verdict="FAIL",
                    )
                    override_mod.mint_signed_receipt(
                        repo=repo, commit=mt_sha, target="develop", action="delivery", reason="approve develop fail",
                        private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_mt / "approvals",
                    )
                    self.assertEqual(self._eval("git push origin feat/multi-tgt", str(repo), policy_on)["decision"], "deny")
                    # Audit must NOT have partially consumed develop receipt on denied push!
                    audit_mt = [
                        json.loads(ln)
                        for ln in (state_mt / "approvals" / "pre_mr_override_audit.jsonl").read_text(encoding="utf-8").splitlines()
                        if json.loads(ln).get("event") == "used"
                    ]
                    self.assertEqual(audit_mt, [])
                    # Also add FAIL on main -> missing main approval denies; once main is also approved, push succeeds cleanly!
                    self._write_receipt(
                        state_mt, 11, head_sha=mt_sha, merge_base_sha=hf_sha,
                        requested_base_ref="origin/main", repo_identity=repo_id, source_branch="feat/multi-tgt", verdict="FAIL",
                    )
                    self.assertEqual(self._eval("git push origin feat/multi-tgt", str(repo), policy_on)["decision"], "deny")
                    override_mod.mint_signed_receipt(
                        repo=repo, commit=mt_sha, target="main", action="delivery", reason="approve main fail",
                        private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_mt / "approvals",
                    )
                    self.assertEqual(self._eval("git push origin feat/multi-tgt", str(repo), policy_on)["decision"], "allow")

    def test_r4_remediation_run320_all_six_findings(self):
        """Regression suite for all 6 findings (2 P1 + 3 P2 + 1 advisory) from run-320 pre-mr R3."""
        override_mod = _load_script("agy_pre_mr_override_r4", REPO_ROOT / "scripts" / "pre_mr_override.py")
        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main", "origin/develop"],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            state_root = root / "state_runtime"
            state_root.mkdir()
            key_dir = fake_home / ".gemini" / "harness" / "keys"
            key_dir.mkdir(parents=True, mode=0o700)
            priv_key = key_dir / "test_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", override_mod.SIGNER_PRINCIPAL, "-f", str(priv_key)],
                check=True,
                capture_output=True,
            )
            allowed_signers = key_dir / "pre_mr_override_allowed_signers"
            allowed_signers.write_text(
                f"{override_mod.SIGNER_PRINCIPAL} {Path(f'{priv_key}.pub').read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            repo, base_sha, git_env = self._init_repo(root, feature_branch="feat/oo-a")
            repo_id = os.path.realpath(str(repo / ".git"))
            other_ws = root / "other_ws"
            other_ws.mkdir()
            repo_b, base_b, git_env_b = self._init_repo(other_ws, feature_branch="feat/other")
            repo_b_id = os.path.realpath(str(repo_b / ".git"))
            b_sha = self._commit_file(repo_b, "styles/b.css", ".b{color:blue}\n", git_env_b)
            a_sha = self._commit_file(repo, "styles/a.css", ".a{color:red}\n", git_env)

            with mock.patch.dict(
                os.environ,
                {"AGY_HARNESS_HOME": str(fake_home), "AUTOLOOP_STATE_ROOT": str(state_root)},
            ), mock.patch.object(guard, "PRE_MR_OVERRIDE_ALLOWED_SIGNERS", allowed_signers):
                # R4-1A (P1): Cross-repo out-of-order completion — Repo B finishes run-101 while Repo A's run-100
                # is still in-flight (no receipt.json yet); once run-100 lands FAIL, Repo A MUST detect & deny!
                (state_root / "evidence" / "run-100").mkdir(parents=True, exist_ok=True)
                self._write_receipt(
                    state_root, 101, head_sha=b_sha, merge_base_sha=base_b,
                    repo_identity=repo_b_id, source_branch="feat/other", verdict="PASS",
                )
                self.assertEqual(self._eval("git push origin feat/oo-a", str(repo), policy_on)["decision"], "allow")
                self._write_receipt(
                    state_root, 100, head_sha=a_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/oo-a", verdict="FAIL",
                )
                self.assertEqual(self._eval("git push origin feat/oo-a", str(repo), policy_on)["decision"], "deny")

                # R4-1B (P1): Same-run attempt-1 FAIL overwritten by attempt-2 PASS_DUAL in run-100 closes FAIL!
                att2_dir = state_root / "evidence" / "run-100" / "attempt-2"
                (att2_dir / "pre-mr").mkdir(parents=True, exist_ok=True)
                (att2_dir / "git.meta.json").write_text(
                    json.dumps({
                        "base_status": "resolved",
                        "requested_base_ref": "origin/main",
                        "merge_base_sha": base_sha,
                        "head_sha": a_sha,
                        "working_dirty": False,
                        "truncated": False,
                        "repo_identity": repo_id,
                        "source_branch": "feat/oo-a",
                    }),
                    encoding="utf-8",
                )
                for role in ("reviewer_a", "reviewer_b", "arbiter"):
                    (att2_dir / "pre-mr" / f"{role}.exit").write_text("0\n", encoding="utf-8")
                (state_root / "evidence" / "run-100" / "receipt.json").write_text(
                    json.dumps({
                        "run": "100",
                        "attempt": 2,
                        "verdict": "PASS",
                        "verify_exit_code": 0,
                        "reviewer_readonly_verified": True,
                        "veto_errors": [],
                        "pre_mr_execution": {
                            "effective_mode": "dual-arbiter",
                            "reason": "test_attempt2",
                            "coverage_summary": {
                                "reviewer_a": {"ok": True},
                                "reviewer_b": {"ok": True},
                                "arbiter": {"ok": True, "blocking_count": 0, "unresolved_high_severity_count": 0},
                            },
                            "role_models": {
                                "reviewer_a": {"configured": "gemini-4-neon-xhigh", "effective": "gemini-4-neon-xhigh"},
                                "reviewer_b": {"configured": "claude-sonnet-5-5-high", "effective": "claude-sonnet-5-5-high"},
                                "arbiter": {"configured": "gemini-4-neon-xhigh", "effective": "gemini-4-neon-xhigh"},
                            },
                        },
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(self._eval("git push origin feat/oo-a", str(repo), policy_on)["decision"], "allow")

                # R4-1C (P1): Out-of-order same-branch FAIL (run-104 on sha_1) arriving AFTER newer PASS_DUAL (run-105 on sha_2)
                # preserves chronological closure for sha_2 + doc child while blocking revert to sha_1; abandoned run-106 never stalls run-107!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/oo-same", "main"], check=True, capture_output=True)
                s1 = self._commit_file(repo, "styles/s1.css", ".s1{color:red}\n", git_env)
                s2 = self._commit_file(repo, "styles/s2.css", ".s2{color:green}\n", git_env)
                self._write_receipt(
                    state_root, 105, head_sha=s2, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/oo-same", verdict="PASS",
                )
                self.assertEqual(self._eval("git push origin feat/oo-same", str(repo), policy_on)["decision"], "allow")
                # Now older run-104 FAIL on s1 lands late + abandoned run-106 has no receipt
                self._write_receipt(
                    state_root, 104, head_sha=s1, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/oo-same", verdict="FAIL",
                )
                (state_root / "evidence" / "run-106").mkdir(parents=True, exist_ok=True)
                self._commit_file(repo, "docs/after_s2.md", "# doc after s2\n", git_env)
                self.assertEqual(self._eval("git push origin feat/oo-same", str(repo), policy_on)["decision"], "allow")
                # Reverting to s1 re-exposes closed run-104 FAIL -> denied!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/oo-revert", s1], check=True, capture_output=True)
                self.assertEqual(self._eval("git push origin feat/oo-revert", str(repo), policy_on)["decision"], "deny")
                # Subsequent run-107 FAIL after abandoned run-106 is still reconciled cleanly!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/after-abandon", "main"], check=True, capture_output=True)
                ab_sha = self._commit_file(repo, "styles/ab.css", ".ab{color:gray}\n", git_env)
                self._write_receipt(
                    state_root, 107, head_sha=ab_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/after-abandon", verdict="FAIL",
                )
                self.assertEqual(self._eval("git push origin feat/after-abandon", str(repo), policy_on)["decision"], "deny")

                # R4-2 (P1) & R4-4 (P2): Sticky forbidden Git env vars across `unset -f` / `(unset ...)` / `false && unset ...` /
                # `true | unset ...` and `eval 'export ...'` propagation into subsequent `git` and `glab`, while preserving `sh -c` isolation!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/env-test", "main"], check=True, capture_output=True)
                env_sha = self._commit_file(repo, "src/main/java/EnvTest.java", "public class EnvTest {}\n", git_env)
                self._write_receipt(
                    state_root, 108, head_sha=env_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/env-test", verdict="PASS",
                )
                self.assertEqual(self._eval("git push origin feat/env-test", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(
                    self._eval('glab mr create -s feat/env-test -b main -t "fix: env" -d "ok"', str(repo), policy_on)["decision"],
                    "allow",
                )
                for env_bypass in (
                    f"export GIT_DIR={repo_b}/.git && unset -f GIT_DIR && git push origin feat/env-test",
                    f"export GIT_DIR={repo_b}/.git; (unset GIT_DIR); git push origin feat/env-test",
                    f"export GIT_DIR={repo_b}/.git && false && unset GIT_DIR && git push origin feat/env-test",
                    f"export GIT_DIR={repo_b}/.git && true | unset GIT_DIR && git push origin feat/env-test",
                    "GIT_CONFIG_PARAMETERS=\"'alias.p=push' 'core.hooksPath=/dev/null'\" sh -c \"false && unset GIT_CONFIG_PARAMETERS; git p origin HEAD:main\"",
                    f'export GIT_DIR={repo_b}/.git && unset -f GIT_DIR && glab mr create -s feat/env-test -b main -t "fix" -d "ok"',
                    f'export GIT_DIR={repo_b}/.git; (unset GIT_DIR); glab mr create -s feat/env-test -b main -t "fix" -d "ok"',
                    "eval \"export GIT_CONFIG_PARAMETERS=\\\"'alias.p=push' 'core.hooksPath=/dev/null'\\\"\" && git p origin HEAD:main",
                    f"eval 'export GIT_DIR={repo_b}/.git' && git push origin feat/env-test",
                    f'eval \'export GIT_DIR={repo_b}/.git\' && glab mr create -s feat/env-test -b main -t "fix" -d "ok"',
                ):
                    self.assertEqual(self._eval(env_bypass, str(repo), policy_on)["decision"], "deny", env_bypass)
                # Subshell isolation preserved: `sh -c` internal export does NOT taint subsequent parent `git push`!
                self.assertEqual(
                    self._eval(f'sh -c "export GIT_DIR={repo_b}/.git && git status" && git push origin feat/env-test', str(repo), policy_on)["decision"],
                    "allow",
                )

                # R4-3 (P2): `_find_unclosed_fail_entries` skips `_is_commit_merged_into_target` for unrelated historical `closed_fails`
                # and caches `refs/remotes/origin/<tgt>` SHA across matched entries!
                many_closed = {
                    f"{repo_id}::feat/old-{i}::main::{i}": {
                        "repo_identity": repo_id,
                        "source_branch": f"feat/old-{i}",
                        "target_branch": "main",
                        "run_num": i,
                        "head_sha": f"{i:040x}",
                        "closed_by_sha": base_sha,
                    }
                    for i in range(1, 26)
                }
                with mock.patch.object(guard, "_is_commit_merged_into_target", wraps=guard._is_commit_merged_into_target) as m_merged:
                    found_none = guard._find_unclosed_fail_entries(
                        repo_cwd=str(repo),
                        repo_identity=repo_id,
                        source_branch="feat/env-test",
                        source_sha=env_sha,
                        target_branch="main",
                        delivery_entries={},
                        closed_entries=many_closed,
                    )
                    self.assertEqual(found_none, [])
                    self.assertEqual(m_merged.call_count, 0)
                # Multiple matched delivery_entries sharing target `main` only resolve `refs/remotes/origin/main^{commit}` ONCE!
                multi_delivery = {
                    f"{repo_id}::feat/env-test::main::{r}": {
                        "repo_identity": repo_id,
                        "source_branch": "feat/env-test",
                        "target_branch": "main",
                        "status": "UNCLOSED_FAIL",
                        "run_num": r,
                        "head_sha": env_sha,
                    }
                    for r in (201, 202, 203)
                }
                orig_run_git = guard._run_git_short
                rev_parse_calls = []

                def _counting_run_git(cwd, args, timeout=2.0):
                    if len(args) >= 3 and args[0] == "rev-parse" and "refs/remotes/origin/main" in args[2]:
                        rev_parse_calls.append(args[2])
                    return orig_run_git(cwd, args, timeout=timeout)

                with mock.patch.object(guard, "_run_git_short", side_effect=_counting_run_git):
                    matched_multi = guard._find_unclosed_fail_entries(
                        repo_cwd=str(repo),
                        repo_identity=repo_id,
                        source_branch="feat/env-test",
                        source_sha=env_sha,
                        target_branch="main",
                        delivery_entries=multi_delivery,
                        closed_entries={},
                    )
                    self.assertEqual(len(matched_multi), 3)
                    self.assertEqual(len(rev_parse_calls), 1)

                # R4-5 (P2): Existing non-zero `.exit` file AND missing-arbiter heterogeneous downgrade MUST classify as FAIL (never LEGACY_INELIGIBLE)!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/bad-exit", "main"], check=True, capture_output=True)
                be_sha = self._commit_file(repo, "styles/be.css", ".be{color:black}\n", git_env)
                self._write_receipt(
                    state_root, 109, head_sha=be_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/bad-exit", verdict="PASS",
                )
                (state_root / "evidence" / "run-109" / "attempt-1" / "pre-mr" / "reviewer_a.exit").write_text("1\n", encoding="utf-8")
                self.assertEqual(self._eval("git push origin feat/bad-exit", str(repo), policy_on)["decision"], "deny")

                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/het-no-arb", "main"], check=True, capture_output=True)
                ha_sha = self._commit_file(repo, "styles/ha.css", ".ha{color:navy}\n", git_env)
                self._write_receipt(
                    state_root, 110, head_sha=ha_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/het-no-arb", verdict="PASS",
                )
                rp_110 = state_root / "evidence" / "run-110" / "receipt.json"
                r110 = json.loads(rp_110.read_text(encoding="utf-8"))
                r110["pre_mr_execution"]["role_models"] = {
                    "reviewer_a": {"configured": "gemini-4-neon-high", "effective": "gemini-4-neon-high"},
                    "reviewer_b": {"configured": "claude-sonnet-5-5", "effective": "gemini-4-neon-xhigh"},
                    "arbiter": {},
                }
                rp_110.write_text(json.dumps(r110), encoding="utf-8")
                self.assertEqual(self._eval("git push origin feat/het-no-arb", str(repo), policy_on)["decision"], "deny")

                # R4-6 (P2 advisory): Atomic Phase 2 override commit fails closed with ZERO partial audit if receipt expires between Phase 1 & Phase 2!
                state_ttl = root / "state_ttl"
                state_ttl.mkdir()
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/ttl-race", "main"], check=True, capture_output=True)
                ttl_sha = self._commit_file(repo, "src/main/java/TtlRace.java", "public class TtlRace {}\n", git_env)
                with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_ttl)}):
                    override_mod.mint_signed_receipt(
                        repo=repo, commit=ttl_sha, target="main", action="delivery", reason="ttl boundary race",
                        private_key=priv_key, require_passphrase=False, interactive_tty=False, approvals_dir=state_ttl / "approvals",
                    )
                    base_now = int(time.time())
                    real_atomic = guard._try_consume_pre_mr_overrides_atomic
                    call_idx = {"n": 0}

                    def _clock_jump_on_commit(**kwargs):
                        call_idx["n"] += 1
                        if kwargs.get("consume"):
                            with mock.patch.object(guard.time, "time", return_value=base_now + 950):
                                return real_atomic(**kwargs)
                        return real_atomic(**kwargs)

                    with mock.patch.object(guard, "_try_consume_pre_mr_overrides_atomic", side_effect=_clock_jump_on_commit):
                        res_ttl = self._eval("git push origin feat/ttl-race", str(repo), policy_on)
                        self.assertEqual(res_ttl["decision"], "deny")
                        self.assertIn("atomic commit", res_ttl["reason"])
                    audit_ttl = [
                        json.loads(ln)
                        for ln in (state_ttl / "approvals" / "pre_mr_override_audit.jsonl").read_text(encoding="utf-8").splitlines()
                        if json.loads(ln).get("event") == "used"
                    ]
                    self.assertEqual(audit_ttl, [])

    def test_r5_remediation_run324_redirection_lexer_and_eval_double_dash(self):
        """Regression suite for run-324 P1 attached/fd redirection bypass & P2 `eval --` option terminator."""
        policy_full = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main"],
            },
            "required_build_tools": [
                {
                    "enabled": True,
                    "bare_exe": "mvn",
                    "required_bin": "/opt/maven/bin/mvn",
                    "required_flags": ["-s"],
                    "hint": "/opt/maven/bin/mvn -s settings.xml",
                }
            ],
            "blocked_commands": [
                {"enabled": True, "exe": "pi", "with_any_args": ["-p"], "reason": "Use official review launcher"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root = root / "state_runtime"
            state_root.mkdir()
            repo, base_sha, git_env = self._init_repo(root, feature_branch="feat/clean")
            repo_id = os.path.realpath(str(repo / ".git"))
            other_ws = root / "other_ws"
            other_ws.mkdir()
            repo_b, _, _ = self._init_repo(other_ws, feature_branch="feat/other")

            clean_sha = self._commit_file(repo, "src/main/java/Clean.java", "public class Clean {}\n", git_env)
            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/dirty", "main"], check=True, capture_output=True)
            self._commit_file(repo, "src/main/java/Dirty.java", "public class Dirty {}\n", git_env)
            subprocess.run(["git", "-C", str(repo), "checkout", "feat/clean"], check=True, capture_output=True)

            with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_root)}):
                self._write_receipt(
                    state_root, 1, head_sha=clean_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/clean", verdict="PASS",
                )
                # P1: Attached, leading, fd-prefixed, and adjacent-punctuation redirections MUST NOT bypass ANY L0 gate!
                for redir_bypass in (
                    'sh</dev/null -c "git push origin feat/dirty:main"',
                    'python3</dev/null -c "import subprocess; subprocess.run([\'git\', \'push\', \'origin\', \'feat/dirty\'])"',
                    f'python3</dev/null {REPO_ROOT / "scripts" / "pre_mr_override.py"} issue --repo {repo} --commit {clean_sha} --target main --reason x',
                    'xargs</dev/null git push origin feat/dirty',
                    f'export</dev/null GIT_DIR={repo_b}/.git && git push origin feat/clean',
                    '</dev/null git push origin feat/dirty',
                    '2>/dev/null git push origin feat/dirty',
                    'git</dev/null push origin feat/dirty',
                    'glab</dev/null mr create -s feat/dirty -b main -t "fix" -d "ok"',
                    'mvn</dev/null clean',
                    'pi</dev/null -p "bypass"',
                    'a;>out git push origin feat/dirty',
                    'a&&<in git push origin feat/dirty',
                    '(echo x)>out && git push origin feat/dirty',
                    'cat <(git push origin feat/dirty)',
                    f'cat /dev/null;>{repo}/.git/hooks/pre-push',
                ):
                    self.assertEqual(self._eval(redir_bypass, str(repo), policy_full)["decision"], "deny", redir_bypass)

                # Legitimate redirections, `+refspec`, SSH URL, quoted `->`/`<`/`>`, and `echo 2 > out` remain ALLOWED!
                for valid_cmd in (
                    "git push origin feat/clean >/dev/null 2>&1",
                    "git push origin feat/clean &>/dev/null",
                    "git push origin feat/clean >|/tmp/out.log 2>&-",
                    "git push origin +feat/clean:feat/clean >/dev/null 2>&1",
                    "git push git@example.com:org/repo.git feat/clean >/dev/null",
                    'glab mr create -s feat/clean -b main -t "fix: a -> b <c>" -d "x > y" >/dev/null 2>&1',
                    f"cd {repo}/.git/hooks && cat pre-push 2>&1",
                    "echo 2 > /tmp/out",
                    'echo "2">/dev/null',
                ):
                    self.assertEqual(self._eval(valid_cmd, str(repo), policy_full)["decision"], "allow", valid_cmd)
                self.assertEqual(guard._split_shell_segments_whitespace("echo 2 > /tmp/out"), [["echo", "2"]])
                self.assertEqual(guard._split_shell_segments_whitespace('echo "2">/dev/null'), [["echo", "2"]])
                self.assertEqual(guard._split_shell_segments_whitespace("2>/dev/null git push origin feat/clean"), [["git", "push", "origin", "feat/clean"]])

                # P2: POSIX `eval --` option terminator MUST propagate env & check payload without breaking empty `eval --`!
                for eval_dd_deny in (
                    f"eval -- 'export GIT_DIR={repo_b}/.git' && git push origin feat/clean",
                    f'eval -- \'export GIT_DIR={repo_b}/.git\' && glab mr create -s feat/clean -b main -t "fix" -d "ok"',
                    'eval -- "git push origin feat/dirty:main"',
                    f"eval -- export GIT_DIR={repo_b}/.git && git push origin feat/clean",
                    f"eval -- \"eval -- 'export GIT_DIR={repo_b}/.git'\" && git push origin feat/clean",
                    f"export GIT_DIR={repo_b}/.git && eval -- && git push origin feat/clean",
                ):
                    self.assertEqual(self._eval(eval_dd_deny, str(repo), policy_full)["decision"], "deny", eval_dd_deny)
                # Empty `eval --` without taint stays allowed!
                self.assertEqual(self._eval("eval -- && git push origin feat/clean", str(repo), policy_full)["decision"], "allow")

    def test_r6_remediation_run329_herestring_cmdsub_varfd_and_attempt_step1(self):
        """Regression suite for run-329 findings: <<< here-string, redir cmdsub, {varname}> FD, and Step 1 (run, attempt) parity."""
        policy_on = {
            "pre_mr_receipt_gate": {
                "enabled": True,
                "default_base_ref": "origin/main",
                "integration_refs": ["origin/main"],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            key_dir = fake_home / ".gemini" / "harness" / "keys"
            key_dir.mkdir(parents=True, mode=0o700)
            state_root = root / "state_runtime"
            state_root.mkdir()
            repo, base_sha, git_env = self._init_repo(root, feature_branch="feat/clean")
            repo_id = os.path.realpath(str(repo / ".git"))
            hooks_dir = repo / ".git" / "hooks"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            (hooks_dir / "pre-push").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            clean_sha = self._commit_file(repo, "src/main/java/CleanR6.java", "public class CleanR6 {}\n", git_env)
            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/dirty", "main"], check=True, capture_output=True)
            self._commit_file(repo, "src/main/java/DirtyR6.java", "public class DirtyR6 {}\n", git_env)
            subprocess.run(["git", "-C", str(repo), "checkout", "feat/clean"], check=True, capture_output=True)

            with mock.patch.dict(
                os.environ,
                {"AGY_HARNESS_HOME": str(fake_home), "AUTOLOOP_STATE_ROOT": str(state_root)},
            ):
                self._write_receipt(
                    state_root, 1, head_sha=clean_sha, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/clean", verdict="PASS",
                )

                # R6-1 (P1): Here-string (`<<<`) and stdin redirections into shell wrappers, xargs, and script interpreters MUST be checked!
                nested_5 = (
                    "bash <<< 'bash <<< \"bash <<< \\'bash <<< \\\\\\\"bash <<< git push --no-verify origin feat/dirty:main\\\\\\\"\\'\"'"
                )
                for hs_deny in (
                    'bash <<< "git push --no-verify origin feat/dirty:main"',
                    'zsh <<< \'glab mr create -s feat/dirty -b main -t "fix" -d "ok"\'',
                    f'bash <<< "python3 {REPO_ROOT / "scripts" / "pre_mr_override.py"} issue --repo {repo} --commit {clean_sha} --target main --reason x"',
                    '<<< "git push --no-verify origin feat/dirty:main" bash',
                    'bash 2>/dev/null <<< "git push origin feat/dirty"',
                    'bash <<< "GIT_CONFIG_PARAMETERS=\\"\'alias.p=push\'\\" git p origin HEAD:main"',
                    'bash <<< "git config core.hooksPath /dev/null"',
                    f'bash <<< "rm -rf {fake_home}/.gemini"',
                    'xargs -I{} sh -c {} <<< "git push --no-verify origin feat/dirty:main"',
                    'xargs git <<< "push --no-verify origin feat/dirty:main"',
                    'python3 -c \'import sys; exec(sys.stdin.read())\' <<< \'import subprocess; subprocess.run(["git", "push", "origin", "feat/dirty"])\'',
                    'python3 <<< \'import subprocess; subprocess.run(["git", "push", "origin", "feat/dirty"])\'',
                    nested_5,
                ):
                    self.assertEqual(self._eval(hs_deny, str(repo), policy_on)["decision"], "deny", hs_deny)

                # Depth >= 4 direct here-string check fails closed cleanly
                self.assertEqual(
                    guard.check_shell_command(
                        {"CommandLine": 'bash <<< "git push origin feat/dirty"'},
                        str(repo),
                        policy_on,
                        _depth=4,
                    )["decision"],
                    "deny",
                )

                # Legitimate positive cases MUST remain ALLOWED!
                for hs_allow in (
                    'bash <<< "echo ok"',
                    'sh</dev/null -c "git push origin feat/clean"',
                    "git push origin feat/clean >/dev/null 2>&1",
                    f"python3 {REPO_ROOT / 'scripts' / 'pre_mr_override.py'} list",
                    f"python3</dev/null {REPO_ROOT / 'scripts' / 'pre_mr_override.py'} list",
                ):
                    self.assertEqual(self._eval(hs_allow, str(repo), policy_on)["decision"], "allow", hs_allow)

                # R6-2 (P1): Command substitution (`...` and $(...)) inside `<` / `<<<` redirection targets MUST be denied!
                for cmdsub_deny in (
                    f'cat < "`rm -f {hooks_dir}/pre-push`"',
                    f'cat <<< "`rm -f {state_root}/approvals/pre_mr_delivery_state.json`"',
                    f'cat < "$(rm -f {hooks_dir}/pre-push)"',
                    f'cd {hooks_dir} && cat < "`rm -f pre-push`"',
                    'cat < "$(git push --no-verify origin feat/dirty:main)"',
                    '> "$(git push --no-verify origin feat/dirty:main)"',
                ):
                    self.assertEqual(self._eval(cmdsub_deny, str(repo), policy_on)["decision"], "deny", cmdsub_deny)
                # Read-only input redirection and fd-dup remain ALLOWED!
                self.assertEqual(self._eval(f"cat < {hooks_dir}/pre-push", str(repo), policy_on)["decision"], "allow")
                self.assertEqual(self._eval(f"cd {hooks_dir} && cat pre-push 2>&1", str(repo), policy_on)["decision"], "allow")

                # R6-3 (P2): Bash 4.1+/Zsh `{varname}>` named FD prefixes MUST be stripped cleanly while preserving quoted/brace words!
                for varfd_deny in (
                    "{fd}>/dev/null git push --no-verify origin feat/dirty:main",
                    '{fd}</dev/null glab mr create -s feat/dirty -b main -t "fix" -d "ok"',
                    f"{{fd}}>/dev/null rm -rf {fake_home}/.gemini",
                ):
                    self.assertEqual(self._eval(varfd_deny, str(repo), policy_on)["decision"], "deny", varfd_deny)
                self.assertEqual(guard._split_shell_segments_whitespace('echo "{fd}">/dev/null'), [["echo", "{fd}"]])
                self.assertEqual(guard._split_shell_segments_whitespace("echo {fd} >/dev/null"), [["echo", "{fd}"]])
                self.assertEqual(guard._split_shell_segments_whitespace("echo {a,b}>/tmp/out"), [["echo", "{a,b}"]])
                self.assertEqual(guard._split_shell_segments_whitespace("git show HEAD@{0}>/tmp/out"), [["git", "show", "HEAD@{0}"]])

                # R6-4 (P2 advisory): Same-run `attempt-1` FAIL -> `git commit --amend` -> `attempt-2` PASS_DUAL closes cleanly in Step 1!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/amend-att", "main"], check=True, capture_output=True)
                sha_1 = self._commit_file(repo, "src/main/java/AmendAtt.java", "public class AmendAtt { int v = 1; }\n", git_env)
                self._write_receipt(
                    state_root, 200, head_sha=sha_1, merge_base_sha=base_sha,
                    repo_identity=repo_id, source_branch="feat/amend-att", verdict="FAIL",
                )
                # Trigger delivery check once so run-200 attempt-1 FAIL persists into unclosed_fails
                self.assertEqual(self._eval("git push origin feat/amend-att", str(repo), policy_on)["decision"], "deny")
                # Amend commit -> sha_2 is NOT a descendant of sha_1
                (repo / "src/main/java/AmendAtt.java").write_text("public class AmendAtt { int v = 2; }\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "src/main/java/AmendAtt.java"], check=True, capture_output=True, env=git_env)
                subprocess.run(["git", "-C", str(repo), "commit", "--amend", "-m", "amend fix"], check=True, capture_output=True, env=git_env)
                sha_2 = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
                self.assertNotEqual(sha_1, sha_2)

                # Same run-200 retries as attempt-2 and achieves 6-tuple PASS_DUAL on sha_2
                att2 = state_root / "evidence" / "run-200" / "attempt-2"
                (att2 / "pre-mr").mkdir(parents=True, exist_ok=True)
                (att2 / "git.meta.json").write_text(
                    json.dumps({
                        "base_status": "resolved",
                        "requested_base_ref": "origin/main",
                        "merge_base_sha": base_sha,
                        "head_sha": sha_2,
                        "working_dirty": False,
                        "truncated": False,
                        "repo_identity": repo_id,
                        "source_branch": "feat/amend-att",
                    }),
                    encoding="utf-8",
                )
                for role in ("reviewer_a", "reviewer_b", "arbiter"):
                    (att2 / "pre-mr" / f"{role}.exit").write_text("0\n", encoding="utf-8")
                (state_root / "evidence" / "run-200" / "receipt.json").write_text(
                    json.dumps({
                        "run": "200",
                        "attempt": 2,
                        "verdict": "PASS",
                        "verify_exit_code": 0,
                        "reviewer_readonly_verified": True,
                        "veto_errors": [],
                        "pre_mr_execution": {
                            "effective_mode": "dual-arbiter",
                            "reason": "amend_attempt2",
                            "coverage_summary": {
                                "reviewer_a": {"ok": True},
                                "reviewer_b": {"ok": True},
                                "arbiter": {"ok": True, "blocking_count": 0, "unresolved_high_severity_count": 0},
                            },
                            "role_models": {
                                "reviewer_a": {"configured": "gemini-4-neon-xhigh", "effective": "gemini-4-neon-xhigh"},
                                "reviewer_b": {"configured": "claude-sonnet-5-5-high", "effective": "claude-sonnet-5-5-high"},
                                "arbiter": {"configured": "gemini-4-neon-xhigh", "effective": "gemini-4-neon-xhigh"},
                            },
                        },
                    }),
                    encoding="utf-8",
                )
                # Step 1 now compares (200, 2) > (200, 1) -> closes unclosed FAIL & allows sha_2!
                self.assertEqual(self._eval("git push origin feat/amend-att", str(repo), policy_on)["decision"], "allow")
                st_after = json.loads((state_root / "approvals" / "pre_mr_delivery_state.json").read_text(encoding="utf-8"))
                fkey_200 = f"{repo_id}::feat/amend-att::main::200"
                self.assertIn(fkey_200, st_after["closed_fails"])
                self.assertEqual(st_after["closed_fails"][fkey_200]["attempt"], 1)
                self.assertEqual(st_after["closed_fails"][fkey_200]["closed_by_attempt"], 2)
                # Reverting to sha_1 STILL re-exposes the closed FAIL and denies!
                subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/revert-sha1", sha_1], check=True, capture_output=True)
                self.assertEqual(self._eval("git push origin feat/revert-sha1", str(repo), policy_on)["decision"], "deny")

    def test_pure_docs_exempt_but_skill_markdown_and_renames_require_pre_mr_receipt(self):
        policy_on = {"pre_mr_receipt_gate": {"enabled": True, "default_base_ref": "origin/main"}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root = root / "state_runtime"
            state_root.mkdir()
            repo, _, git_env = self._init_repo(root)
            # Commit a draft doc on base branch first so we can test git mv rename bypass
            subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True, env=git_env)
            base2 = self._commit_file(repo, "docs/draft.md", "# draft rule\n" + ("line\n" * 10), git_env)
            subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", base2], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "checkout", "-B", "fix/doc-check", "main"], check=True, capture_output=True, env=git_env)
            self._commit_file(repo, "docs/说明.md", "# 中文纯文档\n", git_env)
            cmd = 'glab mr create -b main -t "docs: guide" -d "ok"'
            with mock.patch.dict(os.environ, {"AUTOLOOP_STATE_ROOT": str(state_root)}):
                # Pure CJK doc change is exempt (core.quotepath=false)
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "allow")
                # Renaming docs/draft.md -> skills/demo/SKILL.md MUST NOT bypass receipt gate
                (repo / "skills" / "demo").mkdir(parents=True, exist_ok=True)
                subprocess.run(["git", "-C", str(repo), "mv", "docs/draft.md", "skills/demo/SKILL.md"], check=True, capture_output=True, env=git_env)
                subprocess.run(["git", "-C", str(repo), "commit", "-m", "move draft into skills"], check=True, capture_output=True, env=git_env)
                self.assertEqual(self._eval(cmd, str(repo), policy_on)["decision"], "deny")

    def test_contract_router_and_mr_quality_baseline_portable_behavior(self):
        router = _load_script("agy_contract_router", REPO_ROOT / "scripts" / "contract_test_router.py")
        baseline = _load_script("agy_mr_baseline", REPO_ROOT / "scripts" / "mr_quality_baseline.py")
        cfg = {
            "routes": [
                {
                    "name": "skill-contracts",
                    "enabled": True,
                    "match_any": ["skills/"],
                    "kind": "python_pytest",
                    "command_prefix": "pytest -q",
                    "targets": ["tests/test_skill_contract.py"],
                }
            ]
        }
        entries = [
            {"path": "skills/demo/SKILL.md", "added": 40, "deleted": 10, "is_business": True},
            {"path": "src/main/java/CacheStore.java", "added": 950, "deleted": 50, "is_business": True},
            {"path": "src/main/java/BatchScheduler.java", "added": 600, "deleted": 20, "is_business": True},
            {"path": "tests/test_harness.py", "added": 500, "deleted": 0, "is_business": not router._is_test_or_plain_doc("tests/test_harness.py")},
        ]
        self.assertTrue(router._is_test_or_plain_doc("tests/test_harness.py"))
        self.assertTrue(router._is_test_or_plain_doc("test/unit_check.py"))
        self.assertFalse(router._is_test_or_plain_doc("skills/demo/SKILL.md"))
        self.assertEqual(baseline.classify_domain(["tests/test_harness.py"]), "Other")
        # Paginated JSON array parser handles trailing empty page and matrix subscripts `a[i][j]`
        parsed_pages = baseline._parse_paginated_json_array('[{"diff": "x = a[i][j] + [a][b]"}][{"id": 2}][]')
        self.assertEqual(len(parsed_pages), 2)
        self.assertEqual(parsed_pages[0]["diff"], "x = a[i][j] + [a][b]")

        rep = router.route_contract_tests(None, entries, config=cfg, check_exists=False)
        self.assertEqual(rep["business_files_count"], 3)
        self.assertEqual(rep["size_telemetry"]["test_doc_churn"], 500)
        self.assertEqual(rep["matched_rules"], ["skill-contracts"])
        self.assertEqual(rep["commands"][0]["command"], "pytest -q tests/test_skill_contract.py")
        self.assertEqual(rep["size_telemetry"]["risk_tier"], "high_risk_xl")
        self.assertGreaterEqual(len(rep["size_telemetry"]["warnings"]), 3)

        with tempfile.TemporaryDirectory() as tmp:
            state_root = Path(tmp) / "state_runtime"
            full_ok = "a1b2c3d4" + "0" * 32
            full_fail = "b2c3d4e5" + "f" * 32
            for rnum, sha, verdict, is_pm in (
                (1, full_ok, "PASS", True),
                (2, full_fail, "FAIL", True),
                (3, full_ok, "PASS", False),  # Later non-pre-mr iter run must NOT shadow official pre-mr PASS
            ):
                att = state_root / "evidence" / f"run-{rnum}" / "attempt-1"
                att.mkdir(parents=True, exist_ok=True)
                rec_obj: dict = {"run": str(rnum), "attempt": 1, "verdict": verdict, "verify_exit_code": 0}
                if is_pm:
                    rec_obj["pre_mr_execution"] = {
                        "effective_mode": "dual-arbiter",
                        "role_models": {"reviewer_a": {"effective": "gemini-4-neon-xhigh"}},
                    }
                (att.parent / "receipt.json").write_text(json.dumps(rec_obj), encoding="utf-8")
                (att / "git.meta.json").write_text(
                    json.dumps({"head_sha": sha, "working_dirty": False, "truncated": False, "requested_base_ref": "origin/main"}),
                    encoding="utf-8",
                )
            idx = baseline.index_local_pre_mr_receipts(state_root)
            records = [
                {
                    "iid": 10,
                    "author": "alice",
                    "title": "fix(core): isolate cache identity (#101)",
                    "description": "",
                    "created_at": "2026-12-24T10:00:00+08:00",
                    "merged_at": "2026-12-24T12:00:00+08:00",
                    "sha": "b2c3d4e5",  # Short 8-char SHA matching 40-char receipt key
                    "churn": 2000,
                    "paths": ["src/main/java/CacheStore.java"],
                    "reviews": [{"confirmed": 2}, {"confirmed": 1}, {"confirmed": 0}],
                },
                {
                    "iid": 11,
                    "author": "alice",
                    "title": "fix(ui): drawer view (#101)",
                    "description": "",
                    "created_at": "2026-12-24T10:30:00+08:00",
                    "merged_at": "2026-12-24T11:30:00+08:00",
                    "sha": "a1b2c3d4",  # Short 8-char SHA + later iter run-3 must still resolve PASS from run-1
                    "churn": 500,
                    "paths": ["web/Drawer.tsx"],
                    "reviews": [{"confirmed": 0}],
                },
            ]
            b = baseline.compute_baseline(records, author_filter="alice", receipt_index=idx)
            self.assertEqual(b["issue_count"], 1)
            self.assertEqual(b["summary"]["total_valid_findings"], 3)
            self.assertEqual(b["summary"]["exact_dual_pass_count"], 1)
            self.assertEqual(b["summary"]["unclosed_fail_count"], 1)
            md = baseline.render_markdown(b, "test")
            self.assertIn("#101", md)
            self.assertIn("!10, !11", md)


class ReviewBenchAndSimLookupTests(unittest.TestCase):
    def test_portable_review_bench_scoring_anti_cheating_role_attribution_and_fail_closed_rescore(self):
        rb_path = REPO_ROOT / "scripts" / "review_bench.py"
        rb = _load_script("agy_review_bench", rb_path)
        self.assertIsNone(rb.pre_mr)  # Must load lazily so standalone scoring works without autoloop/

        g = {
            "golden_id": "demo-lte-boundary",
            "expected_paths": ["src/query/filter_rules.md"],
            "required_anchor_groups": [
                ["LTE", "不高于"],
                ["market_cap", "市值"],
                ["fixed_template", "固定模板"],
            ],
            "severity": "P2",
        }
        # Substring 'lte' inside 'market_filter' MUST NOT match ASCII word-boundary anchor 'LTE'
        false_hit = [{"path": "src/query/filter_rules.md", "severity": "P2", "root_cause": "market_filter 市值 固定模板 日志问题"}]
        self.assertEqual(rb.score_findings_against_goldens(false_hit, [g], verdict="FAIL", cli_code=0)["recall_numerator"], 0)

        # Missing or invalid severity MUST NOT bypass severity-gated recall
        for bad_sev in ("", None, "UNKNOWN", "P9"):
            bad_f = [{"path": "src/query/filter_rules.md", "severity": bad_sev, "root_cause": "LTE 市值 固定模板 错误"}]
            self.assertEqual(rb.score_findings_against_goldens(bad_f, [g], verdict="FAIL", cli_code=0)["recall_numerator"], 0)
            attr_bad = rb.score_role_attribution([g], reviewer_a_candidates=bad_f, reviewer_b_candidates=[], final_blocking=[], final_advisory=[], verdict="PASS", cli_code=0)
            self.assertEqual(attr_bad["severity_missing_or_invalid_count"], 1)
            self.assertEqual(attr_bad["severity_under_graded_count"], 0)

        # True P2 catch downgraded by Arbiter to advisory P3 MUST attribute to arbiter_downgraded_to_advisory
        p2_hit = [{"path": "src/query/filter_rules.md", "severity": "P2", "root_cause": "LTE 市值 固定模板 错误"}]
        p3_adv = [{"path": "src/query/filter_rules.md", "severity": "P3", "root_cause": "LTE 市值 固定模板 错误"}]
        attr_adv = rb.score_role_attribution([g], reviewer_a_candidates=p2_hit, reviewer_b_candidates=[], final_blocking=[], final_advisory=p3_adv, verdict="PASS", cli_code=0)
        self.assertEqual(attr_adv["arbiter_loss_count"], 1)
        self.assertEqual(attr_adv["arbiter_downgraded_to_advisory_golden_ids"], ["demo-lte-boundary"])
        self.assertEqual(attr_adv["arbiter_rejected_golden_ids"], [])

        # summarize_benchmark_results treats missing cli_code as invalid/error (never silently valid)
        agg = rb.summarize_benchmark_results([{"case": "bad", "verdict": "PASS", "golden_count": 0}])
        self.assertEqual(agg["valid_cases"], 0)
        self.assertEqual(agg["cli_error_count"], 1)

        # rescore_benchmark_dir fails closed when required raw pre-mr files are missing
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cases_p = td / "cases.json"
            cases_p.write_text(json.dumps({"c1": {"goldens": [g], "golden_count": 1}}), encoding="utf-8")
            (td / "benchmark_summary.json").write_text(
                json.dumps({"results": [{"case": "c1", "cli_code": 0, "verdict": "FAIL", "effective_routing": {"effective_mode": "dual-arbiter"}}]}),
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                rb.rescore_benchmark_dir(td, cases_p)

    def test_portable_sim_lookup_readonly_budget_fail_closed_reopen_and_cross_model(self):
        import hashlib

        sl_path = REPO_ROOT / "scripts" / "sim_lookup.py"
        sim_md = REPO_ROOT / "docs" / "SIM.md"
        sl = _load_script("agy_sim_lookup", sl_path)
        env = {"PYTHONDONTWRITEBYTECODE": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}

        # 1. Read-only full parse & SHA-256 invariance on repo docs/SIM.md
        sha_before = hashlib.sha256(sim_md.read_bytes()).hexdigest()
        entries, total_atts = sl.load_sim_entries(sim_md)
        self.assertGreaterEqual(len(entries), 6)
        self.assertGreaterEqual(total_atts, 6)

        p_live = subprocess.run(
            [sys.executable, "-B", str(sl_path), "--sim-file", str(sim_md), "--surface", "harness-guard.py", "--query", "Ed25519 delivery gate"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_live.returncode, 0, p_live.stderr)
        self.assertLessEqual(len(p_live.stdout), 1200)
        self.assertIn("sim-policy-driven-full-delivery-gate-and-ed25519-chain", p_live.stdout)

        # Minimum legal --max-chars 120 keeps stdout <= 120 incl. trailing newline; 119 exits 2
        p_120 = subprocess.run(
            [sys.executable, "-B", str(sl_path), "--sim-file", str(sim_md), "--query", "Ed25519", "--max-chars", "120"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_120.returncode, 0, p_120.stderr)
        self.assertLessEqual(len(p_120.stdout), 120)
        p_119 = subprocess.run(
            [sys.executable, "-B", str(sl_path), "--sim-file", str(sim_md), "--query", "Ed25519", "--max-chars", "119"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_119.returncode, 2)
        self.assertEqual(hashlib.sha256(sim_md.read_bytes()).hexdigest(), sha_before)

        # 2. Synthetic adversarial fixture: reverted priority, full dual reopen_condition, event-ID windowing,
        #    Claude -> GPT cross-model transfer, giant reopen incomplete marker, and truncated-ledger fail-closed
        bloat = "padding_word " * 140
        full_reopen = (
            "Reopen only if primary change-gate is detached from skill roots and a standalone "
            "lightweight four-anchor alignment skill without Track 3 governance is explicitly required."
        )
        syn_entries = [
            {
                "schema": "agy-sim/v1",
                "id": "sim-syn-fixed",
                "surface": "scripts/gate.py",
                "status": "active",
                "root_cause": f"Routine gate tweak {bloat}",
                "origin_anchor": "test",
                "retirement_basis": "",
                "reopen_condition": "",
                "attempts": [{
                    "date": "2026-12-28", "model": "gemini-4-neon-high",
                    "change": "Minor fixed tweak", "predicted": "ok",
                    "observed": f"fixed: routine pass {bloat}", "outcome": "fixed", "ablation_ref": "",
                }],
            },
            {
                "schema": "agy-sim/v1",
                "id": "sim-syn-reverted",
                "surface": "scripts/gate.py",
                "status": "watching",
                "root_cause": f"Gate cache heuristic failed {bloat}",
                "origin_anchor": "test",
                "retirement_basis": "",
                "reopen_condition": "",
                "attempts": [{
                    "date": "2026-12-28", "model": "claude-sonnet-5-5",
                    "change": "Tried cache heuristic", "predicted": "faster",
                    "observed": f"reverted: long background prefix {bloat}. Detailed trace: on pr42 reviewer caught stale cache bypass while arbiter dismissed default-off flag",
                    "outcome": "reverted", "ablation_ref": "",
                }],
            },
            {
                "schema": "agy-sim/v1",
                "id": "sim-syn-retired",
                "surface": "scripts/legacy_gate.py",
                "status": "retired",
                "root_cause": "Legacy gate retired cleanly",
                "origin_anchor": "test",
                "retirement_basis": "mechanical-superseded",
                "reopen_condition": full_reopen,
                "attempts": [{
                    "date": "2026-12-28", "model": "gemini-4-carbon-medium",
                    "change": "Retired legacy gate", "predicted": "clean",
                    "observed": "retired: detached cleanly", "outcome": "retired", "ablation_ref": "",
                }],
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            syn_md = td / "SIM.md"
            syn_md.write_text(
                "# SIM\n\n" + "\n\n".join(f"### {e['id']}\n\n```json\n{json.dumps(e, indent=2)}\n```" for e in syn_entries) + "\n",
                encoding="utf-8",
            )
            res_ev, txt_ev = sl.lookup_sim(
                sim_path=syn_md, surface="gate.py", query="pr42 stale cache bypass", target_model="gpt-6-luna", max_chars=1200
            )
            self.assertEqual(res_ev["hits"][0]["id"], "sim-syn-reverted")
            self.assertTrue(res_ev["hits"][0]["cross_model_transfer"])
            self.assertLessEqual(len(txt_ev), 1200)
            self.assertIn("pr42", txt_ev)
            self.assertIn("⚠含失败/反差", txt_ev)
            self.assertIn("⇄跨模型迁移(claude-sonnet-5-5->gpt-6-luna)", txt_ev)

            # Full dual reopen_condition preserved without 88-char truncation
            _, txt_ret = sl.lookup_sim(sim_path=syn_md, query="legacy_gate 退役 恢复", max_chars=1200)
            self.assertIn(full_reopen, txt_ret)

            # Giant reopen_condition emits explicit incomplete marker + line pointer
            giant = dict(syn_entries[2], id="sim-giant", reopen_condition="Reopen ONLY if " + ("clause_detail " * 40))
            giant_md = td / "GIANT.md"
            giant_md.write_text(f"# SIM\n\n### sim-giant\n\n```json\n{json.dumps(giant)}\n```\n", encoding="utf-8")
            _, txt_g = sl.lookup_sim(sim_path=giant_md, query="legacy_gate", max_chars=240)
            self.assertLessEqual(len(txt_g), 240)
            self.assertIn("未完整", txt_g)
            self.assertIn("#sim-giant:L", txt_g)

            # Truncated unclosed ```json fence & malformed attempts fail closed (exit 2)
            for name, body in (
                ("trunc.md", f"# SIM\n\n### sim-syn-fixed\n\n```json\n{json.dumps(syn_entries[0])}\n```\n\n```json\n{{\"schema\":\"agy-sim/v1\",\n"),
                ("null_att.md", f"# SIM\n\n```json\n{json.dumps(dict(syn_entries[0], attempts=[None]))}\n```\n"),
            ):
                bf = td / name
                bf.write_text(body, encoding="utf-8")
                pb = subprocess.run(
                    [sys.executable, "-B", str(sl_path), "--sim-file", str(bf), "--query", "gate"],
                    capture_output=True, text=True, env=env, check=False,
                )
                self.assertEqual(pb.returncode, 2, f"Expected exit 2 for {name}")
                self.assertIn("SIM_LOOKUP_ERROR", pb.stderr)

            # Zero-hit honesty
            res_z, _ = sl.lookup_sim(sim_path=syn_md, query="zzqvxjxkpt997")
            self.assertEqual(res_z["returned_count"], 0)


class AgentDiscoveryGuardAndZeroDriftTests(unittest.TestCase):
    def _eval(self, name: str, args: dict, *, cwd: str = "/tmp", policy: dict | None = None) -> dict:
        payload = json.dumps({"toolCall": {"name": name, "args": args}, "cwd": cwd})
        return guard.evaluate(payload, policy=policy if policy is not None else {})

    def test_protected_repo_blocks_agent_discovery_dirs_and_symlink_nested_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            protected = root / "example_app"
            (protected / ".git" / "worktrees" / "wt-feature").mkdir(parents=True)
            (protected / ".agents").mkdir(parents=True)

            wt = root / "wt-feature"
            wt.mkdir()
            (wt / ".git").write_text(
                f"gitdir: {protected / '.git' / 'worktrees' / 'wt-feature'}\n",
                encoding="utf-8",
            )
            repo_link = root / "repo_link"
            repo_link.symlink_to(protected)

            outside = root / "outside"
            outside.mkdir()
            (outside / "rules.json").write_text("{}\n", encoding="utf-8")
            (protected / ".agents" / "rules.json").symlink_to(outside / "rules.json")
            (protected / ".agent").symlink_to(outside)

            other_repo = root / "other_repo"
            (other_repo / ".git").mkdir(parents=True)
            (other_repo / "rules.json").write_text("{}\n", encoding="utf-8")
            # Symlink inside worktree pointing to external Git repo (nested .git must not short-circuit parent check)
            (wt / ".agent").symlink_to(other_repo)

            # Symlinked redirect_workbench whose directory name contains dir_markers ("example_app")
            real_notes = root / "real_notes"
            wb_real = real_notes / "example_app"
            (wb_real / "docs" / "req").mkdir(parents=True)
            notes_link = root / "notes_link"
            notes_link.symlink_to(real_notes)
            wb_lex = notes_link / "example_app"
            # Protected repo symlink pointing into redirect_workbench (must still DENY via lexical)
            (protected / "_agents").symlink_to(wb_lex)
            # Workbench symlink pointing back into protected repo .agents (must still DENY via resolved)
            (wb_real / "escape_link").symlink_to(protected / ".agents")
            # Protected repo symlink pointing to a PARENT of redirect_workbench (must still DENY via lexical)
            nested_parent_link = protected / "nested_dir"
            nested_parent_link.mkdir()
            (nested_parent_link / ".agents").symlink_to(real_notes)

            policy = {
                "protected_repos": [
                    {
                        "enabled": True,
                        "name": "example_app",
                        "dir_markers": ["example_app"],
                        "redirect_workbench": str(wb_lex),
                    }
                ]
            }

            deny_cases = [
                ("write_file", {"Path": str(protected / ".agents" / "rules" / "example.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / ".agents" / "rules.json")}, "/tmp"),
                ("edit_file", {"Path": str(protected / ".agents" / "skills.json")}, "/tmp"),
                ("write_file", {"Path": str(protected / ".agents" / "skills" / "demo" / "SKILL.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / "svc" / ".agents" / "rules" / "sub.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / ".agent" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(protected / "_agents" / "skills" / "x" / "SKILL.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / "_agents" / "docs" / "req" / "r1.md")}, "/tmp"),
                ("write_file", {"Path": str(nested_parent_link / ".agents" / "example_app" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(wb_lex / "escape_link" / "new_rules.json")}, "/tmp"),
                ("write_file", {"Path": str(protected / "_agent" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(wt / ".agents" / "skills" / "x" / "SKILL.md")}, "/tmp"),
                ("write_file", {"Path": str(wt / "sub" / "_agent" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(wt / ".agent" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(repo_link / ".agent" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(repo_link / ".agents" / "rules" / "x.md")}, "/tmp"),
                ("write_file", {"Path": "rules.json"}, str(protected / ".agent")),
                (
                    "write_file",
                    {"Path": str(protected / "README.md"), "TargetFile": str(protected / ".agents" / "rules.json")},
                    "/tmp",
                ),
                ("write_file", {"Path": ".agents/rules.json"}, f"  {protected}  "),
            ]
            for tool_name, args, cwd in deny_cases:
                res = self._eval(tool_name, args, cwd=cwd, policy=policy)
                self.assertEqual(res["decision"], "deny", f"Expected deny for {args} cwd={cwd!r}, got {res}")

            allow_cases = [
                ("write_file", {"Path": str(wb_lex / "docs" / "req" / "r1.md")}, "/tmp"),
                ("write_file", {"Path": str(wb_real / "docs" / "req" / "r1.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / "skill_pkg" / "demo" / "SKILL.md")}, "/tmp"),
                ("write_file", {"Path": str(protected / "custom-skills" / "check" / "references" / "rules.json")}, "/tmp"),
                ("write_file", {"Path": str(protected / "src" / "main" / "java" / "App.java")}, "/tmp"),
                ("write_file", {"Path": str(protected / "README.md")}, "/tmp"),
                ("write_file", {"Path": str(other_repo / ".agents" / "rules" / "example.md")}, "/tmp"),
                ("write_file", {"Path": str(other_repo / ".agent" / "rules.json")}, "/tmp"),
            ]
            for tool_name, args, cwd in allow_cases:
                res = self._eval(tool_name, args, cwd=cwd, policy=policy)
                self.assertEqual(res["decision"], "allow", f"Expected allow for {args} cwd={cwd!r}, got {res}")

            # Leaf symlink redirect_workbench accessed via OS root alias (e.g. /var -> /private/var)
            leaf_wb_link = root / "example_app_wb"
            leaf_wb_link.symlink_to(wb_real)
            leaf_wb_via_private = Path(os.path.realpath(str(root))) / "example_app_wb"
            leaf_policy = {
                "protected_repos": [
                    {
                        "enabled": True,
                        "name": "example_app",
                        "dir_markers": ["example_app"],
                        "redirect_workbench": str(leaf_wb_link),
                    }
                ]
            }
            for target_wb in (leaf_wb_link, leaf_wb_via_private):
                res_leaf = self._eval(
                    "write_file",
                    {"Path": str(target_wb / "docs" / "req" / "r1.md")},
                    cwd="/tmp",
                    policy=leaf_policy,
                )
                self.assertEqual(res_leaf["decision"], "allow", f"Expected allow for leaf wb {target_wb}, got {res_leaf}")

            # Uncreated redirect_workbench target directory must stay allowed
            future_policy = {
                "protected_repos": [
                    {
                        "enabled": True,
                        "name": "example_app",
                        "dir_markers": ["example_app"],
                        "redirect_workbench": str(root / "future_wb" / "example_app"),
                    }
                ]
            }
            res_future = self._eval(
                "write_file",
                {"Path": str(root / "future_wb" / "example_app" / "docs" / "req" / "r1.md")},
                cwd="/tmp",
                policy=future_policy,
            )
            self.assertEqual(res_future["decision"], "allow", f"Expected allow for uncreated wb, got {res_future}")

    def test_l1_combined_samefile_dedup_and_global_rules_zero_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            g_home = home / ".gemini"
            g_cfg = g_home / "config"
            g_cfg.mkdir(parents=True)

            g_md = g_home / "GEMINI.md"
            a_md = g_cfg / "AGENTS.md"
            g_md.write_bytes(b"g" * 1000)
            a_md.write_bytes(b"a" * 500)

            errs, size = chk_mod.check_l1_constitution(g_md, a_md)
            self.assertEqual(errs, [])
            self.assertEqual(size, 1000)
            self.assertEqual(chk_mod._combined_l1_bytes(g_md, a_md), (1000, 500, 1500))

            # Exceeding combined ceiling fails (6,600 B > 6,500 B)
            g_md.write_bytes(b"g" * 3400)
            a_md.write_bytes(b"a" * 3200)
            errs_big, _ = chk_mod.check_l1_constitution(g_md, a_md)
            self.assertTrue(any("Combined L1" in e for e in errs_big), errs_big)

            # Symlink and hardlink pointing to same file must not double-count (3,400+3,400=6,800 > 6,500 if double-counted)
            g_md.write_bytes(b"s" * 3400)
            a_md.unlink()
            a_md.symlink_to(g_md)
            self.assertEqual(chk_mod._combined_l1_bytes(g_md, a_md), (3400, 3400, 3400))
            self.assertEqual(chk_mod.check_l1_constitution(g_md, a_md)[0], [])

            a_md.unlink()
            os.link(g_md, a_md)
            self.assertEqual(chk_mod._combined_l1_bytes(g_md, a_md), (3400, 3400, 3400))
            self.assertEqual(chk_mod.check_l1_constitution(g_md, a_md)[0], [])

            # Zero-drift clean baseline
            self.assertEqual(chk_mod._check_global_rules_zero_drift(home), [])

            # Extra global rule files & manifests
            for extra in (
                g_home / "AGENTS.md",
                g_cfg / "GEMINI.md",
                g_cfg / "rules.json",
                g_cfg / "skills.json",
            ):
                extra.write_text("drift\n", encoding="utf-8")
                self.assertTrue(any(extra.name in e for e in chk_mod._check_global_rules_zero_drift(home)))
                extra.unlink()
                extra.symlink_to(home / "dangling_target")
                self.assertTrue(any(extra.name in e for e in chk_mod._check_global_rules_zero_drift(home)))
                extra.unlink()

            # config/rules variants
            rules_dir = g_cfg / "rules"
            rules_dir.mkdir()
            self.assertEqual(chk_mod._check_global_rules_zero_drift(home), [])

            ds = rules_dir / ".DS_Store"
            ds.write_bytes(b"\x00")
            self.assertEqual(chk_mod._check_global_rules_zero_drift(home), [])
            ds.unlink()

            ds.symlink_to(home / "fake_ds")
            self.assertTrue(chk_mod._check_global_rules_zero_drift(home))
            ds.unlink()

            (rules_dir / "rule.md").write_text("x\n", encoding="utf-8")
            self.assertTrue(chk_mod._check_global_rules_zero_drift(home))
            (rules_dir / "rule.md").unlink()

            sym_sub = rules_dir / "sub_link"
            sym_sub.symlink_to(home)
            self.assertTrue(chk_mod._check_global_rules_zero_drift(home))
            sym_sub.unlink()

            unreadable = rules_dir / "locked"
            unreadable.mkdir()
            try:
                if os.geteuid() == 0:
                    with mock.patch("os.scandir", side_effect=PermissionError("denied")):
                        lock_errs = chk_mod._check_global_rules_zero_drift(home)
                else:
                    os.chmod(unreadable, 0o000)
                    lock_errs = chk_mod._check_global_rules_zero_drift(home)
                self.assertTrue(
                    any("unreadable" in e.lower() or "scan" in e.lower() for e in lock_errs),
                    lock_errs,
                )
            finally:
                try:
                    os.chmod(unreadable, 0o700)
                except OSError:
                    pass
            unreadable.rmdir()
            rules_dir.rmdir()

            rules_dir.symlink_to(home / "missing_rules")
            self.assertTrue(chk_mod._check_global_rules_zero_drift(home))
            rules_dir.unlink()


if __name__ == "__main__":
    unittest.main()
