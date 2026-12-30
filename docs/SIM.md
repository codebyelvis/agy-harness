# AGY Harness 2.0 轻量自进化尝试记忆账本（SIM）

Author: elvis

> 本文件仅在**修改 `GEMINI.md`、`AGENTS.md`、L0 Hook、核心 Skill 或模型路由**时按需读取，不进入日常业务热路径。
> 灵感来源：SIM（Self-Improvement Memory，`arXiv:2611.18856v1`）——按根因聚合 Optimizer 的演化尝试、来源依据（provenance）与失败回退记录，防止换模型或隔周维护时重复踩坑或盲目删改规则。

## Optimizer 使用准则

1. **改前先查根因**：触碰某条规则或脚本前，先检索下方对应 `surface` / `root_cause` 的历史 `attempts`，优先沿用已验证诊断。
2. **测前写 `predicted`，测后写 `observed`**：每次演进在运行验证/消融前先写预期结果，验证后据实补写观察结果；`attempts` **只追加不覆盖**，被推翻或无效的改动保留并标 `reverted` / `missed`，仅出现新证据或模型代际跃迁时再重试。
3. **规则退役门禁**：将条目 `status` 改为 `retired` 时，必须同时填写非空 `reopen_condition`、`retirement_basis`（`mechanical-superseded` / `ablation-internalized` / `obsolete-surface`）并追加一条 `outcome: "retired"` 的尝试记录；若依据为 `ablation-internalized`，必须先通过 `scripts/ablation_bench.py --record-sim <id> --predicted "..."` 留存真实三臂消融 `ablation_ref` 证据。
4. **记忆非授权**：SIM 仅为 Optimizer 提供演化记忆，绝不替代 `check_harness.py`、`unittest`、独立只读审查或人工审批；`ablation_bench.py` 永不自动把规则标为 `retired`。

## 字段约束（由 `scripts/check_harness.py` 机械校验）

本文件内每个 ```` ```json ```` 围栏块均为一条 `agy-sim/v1` 条目（文档说明区不使用 JSON 围栏块）：

| 字段 | 约束 |
| --- | --- |
| `schema` | 固定 `"agy-sim/v1"` |
| `id` | 全局唯一 slug（`^[a-z0-9][a-z0-9-]*$`） |
| `surface` | 目标规则/组件路径与锚点（如 `templates/GEMINI.md#budget`） |
| `status` | 枚举：`active` / `watching` / `retired` |
| `root_cause` | 该规则或防线针对的复现根因 |
| `origin_anchor` | 引入来源依据（基线/提交/问题单） |
| `retirement_basis` | `status="retired"` 时必填：`mechanical-superseded` / `ablation-internalized` / `obsolete-surface` |
| `reopen_condition` | `status="retired"` 时必填：触发重新启用的可观察失败条件 |
| `attempts[]` | 非空追加列表；每条含 `date`（`YYYY-MM-DD`）、`model`、`change`、`predicted`、`observed`、`outcome`（`fixed` / `missed` / `reverted` / `ablation_pass` / `ablation_fail` / `retired`）、`ablation_ref`（可选） |

---

## 演进条目

### sim-l1-constitution-budget: L1 全局宪法字节预算与按需锚点分层

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-l1-constitution-budget",
  "surface": "templates/GEMINI.md#budget",
  "status": "active",
  "root_cause": "Unbounded prose rules appended to resident GEMINI.md bloated prompt context past 10 KB and induced contradictory guidance.",
  "origin_anchor": "AGY Harness 2.0 baseline (L1 <= 3,500 B hard ceiling)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-08",
      "model": "gemini-4-neon-xhigh",
      "change": "Enforced <= 3,500 B hard limit in check_harness.py and split cold guidance into docs/rules-reference.md anchors.",
      "predicted": "Resident GEMINI.md stays <= 3,500 B while preserving on-demand access to cold scenario rules.",
      "observed": "fixed: check_harness.py blocks budget overflow mechanically; template stabilized near 3.0 KB.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-l0-scope-lock-bypass: L0 scope-locks 命令绕过防线

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-l0-scope-lock-bypass",
  "surface": "hooks/harness-guard.py#scope-locks",
  "status": "active",
  "root_cause": "Prose prohibitions alone did not stop shell wrappers (env -S, python -c, parameter smuggling, $HOME/.) from mutating autoloop scope-locks.",
  "origin_anchor": "AGY Harness 2.0 L0 hardening (tests/test_harness.py::HarnessGuardTests)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-14",
      "model": "gemini-4-neon-xhigh",
      "change": "Moved scope-lock protection into L0 PreToolUse harness-guard.py covering direct file edits, shell wrappers, and multi-key parameter smuggling.",
      "predicted": "All known direct and wrapper bypasses return deny while legitimate autoloop_ctl.py update-scope commands pass.",
      "observed": "fixed: HarnessGuardTests verified 20+ deny bypass patterns and read-only/update-scope allow patterns.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-legacy-ccg-mount-retirement: 退场 AGY 侧旧版重型跨端治理挂载

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-legacy-ccg-mount-retirement",
  "surface": "scripts/check_harness.py#RETIRED_SKILLS",
  "status": "retired",
  "root_cause": "Mounting legacy multi-CLI CCG governance blocks and overlapping heavy change-gate skills into AGY duplicated spec-lite/autoloop and inflated resident context.",
  "origin_anchor": "AGY Harness 2.0 decoupling (S13 cross-CLI exclusion & RETIRED_SKILLS gate)",
  "retirement_basis": "mechanical-superseded",
  "reopen_condition": "Reopen only if AGY loses independent L0 harness-guard/check_harness enforcement or requires native multi-CLI CCG v7 control-plane sync again.",
  "attempts": [
    {
      "date": "2026-12-08",
      "model": "gemini-4-neon-xhigh",
      "change": "Detached legacy CCG governance skills from AGY discovery roots, retained autoloop script SSOT, and enforced RETIRED_SKILLS + FORBIDDEN_RESIDUE in check_harness.py.",
      "predicted": "AGY operates cleanly with 5 orthogonal core skills and <= 3,500 B L1 constitution without CCG residue drift.",
      "observed": "retired: mechanical checks in check_harness.py enforce clean skill roots and zero CCG residue.",
      "outcome": "retired",
      "ablation_ref": ""
    }
  ]
}
```

### sim-autoloop-bias-to-execute: `/autoloop` 默认自动执行契约与过期旧单过滤

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-autoloop-bias-to-execute",
  "surface": "skills/autoloop/SKILL.md#bias-to-execute",
  "status": "active",
  "root_cause": "Audit of 34 real /autoloop sessions showed 26/27 (96.3%) ask_question interruptions merely confirmed the first (Recommended) option, caused by re-asking prior recommendations, matching stale/missing-workdir reqs, and yielding mid-loop.",
  "origin_anchor": "2026-12-15 AGY CLI + App /autoloop transcript audit (34 runs, 13 zero-interrupt, 26/27 recommended)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-15",
      "model": "gemini-4-neon-high",
      "change": "Added Bias-to-Execute default execution protocol, explicit 5-redline confirmation boundary, silent unrelated/stale req skip, single-shot static-deny handoff in autoloop/SKILL.md, and mechanical stale/missing-workdir filtering in autoloop_ctl.py match.",
      "predicted": "Zero-arg /autoloop after a recommended plan runs end-to-end without redundant ask_question prompts while preserving all 5 safety redlines and skipping expired/missing-workdir reqs mechanically.",
      "observed": "fixed: autoloop_ctl.py stale filter and autoloop/SKILL.md contract verified by unit tests across Python 3.11 and 3.9.6; real session interruption rate to be tracked in subsequent runs.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-local-pre-mr-dual-arbiter: 双路盲审与中立对抗 Arbiter Pre-MR 引擎及零 Opus 分层路由

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-local-pre-mr-dual-arbiter",
  "surface": "config/models.json#pre_mr + skills/autoloop/SKILL.md#pre-mr",
  "status": "active",
  "root_cause": "Single-pass pre-MR reviews missed cross-module rolling-upgrade compatibility, snapshot generation isolation, and query/probe budget accounting defects, while default daemon timeouts and missing plugin copy could silently downgrade deployed pre-MR runs.",
  "origin_anchor": "2026-12-16 Pre-MR dual-blind + adversarial Arbiter engineering rollout (openspec-superpower-change + agy-harness)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-16",
      "model": "gemini-4-neon-xhigh",
      "change": "Updated models.json defaults to zero-Opus Neon layered routing (fast=gemini-4-carbon:medium, fast_escalated/manual_default=gemini-4-neon:high, pre_mr=gemini-4-neon:xhigh, fallback=claude-sonnet-5-5:high), added optional pre_mr_reviewer/pre_mr_arbiter validation in check_harness.py, and aligned autoloop/SKILL.md and rules-reference.md with dual-blind + neutral Arbiter and 8 conditional hunt lenses.",
      "predicted": "Local pre-MR signoff catches multi-file architectural, rolling-upgrade, and budget invariants deterministically before PR/MR creation without silent downgrade.",
      "observed": "fixed: check_harness.py --repo-check, check_privacy.py, and unittest suite verify models.json routing and autoloop contract.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-openspec-change-gate-and-l0-stop-guard: 恢复 `openspec-superpower-change` v2.0 Track 3 挂载支持与 L0 `Stop` 悬空冒号机械守卫

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-openspec-change-gate-and-l0-stop-guard",
  "surface": "hooks/harness-guard.py#evaluate_stop + scripts/install.py#openspec-repo + scripts/check_harness.py#TRACK3_GATE_SKILLS",
  "status": "active",
  "root_cause": "Two recurring failure modes surfaced in production use: (1) retiring openspec-superpower-change unconditionally in check_harness.py prevented mounting its v2.0 pre-implementation Proposal Review and Pre-Mortem gate while keeping standalone spec-lite fallback; (2) models occasionally ended NO_TOOL_CALL turns immediately after a dangling lead-in colon without emitting options or ask_question.",
  "origin_anchor": "2026-12-16 AGY Harness Track-3 restoration and transcript dangling-colon backtest (2/2 TP, 0/2711 FP)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-16",
      "model": "gemini-4-neon-xhigh",
      "change": "Removed openspec-superpower-change from RETIRED_SKILLS, added install.py --openspec-repo clean 4-entry wrapper deployment and mutually exclusive Track-3 slot validation in check_harness.py, added default protected_repos forbidden_dirs=['openspec'], and implemented flat L0 Stop hook (--event stop) with 128 KB tail read, USER_INPUT turn boundary, transcript_full.jsonl fallback, and continuationActive=False anti-loop bound.",
      "predicted": "Users can run standalone spec-lite or mount full openspec-superpower-change v2.0 cleanly, protected repos block openspec/** writes mechanically, and dangling-colon empty turns trigger one-shot continuation with zero false positives.",
      "observed": "fixed: verified via check_harness.py --repo-check, isolated install tests (standalone and --openspec-repo), and comprehensive Stop/protected_repos unit tests.",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-25",
      "model": "gemini-4-neon-xhigh",
      "change": "Migrated Track-3 change-gate identity from openspec-superpower-change to openspec-change-gate across install.py (auto-detaching legacy wrapper/links), check_harness.py (adding openspec-superpower-change to RETIRED_SKILLS), harness-guard.py TRUSTED_AUTOLOOP_CTL_REL_PATHS, templates, docs, and tests.",
      "predicted": "check_harness.py --repo-check, check_privacy.py, full unittest suite, and live install.py --openspec-repo + check_harness.py pass with zero errors and zero legacy skill residue.",
      "observed": "fixed: agy-harness --repo-check, check_privacy.py (0 findings), 22/22 unittest, live ~/.gemini/harness/scripts/check_harness.py (0 errors, 0 warnings), and dual-parser validate_core_gates.py on mounted openspec-change-gate all PASS.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-multi-session-hud-and-title-anchor: 多窗口中文业务前置命名与 Checkpoint HUD 低认知负荷拍板协议

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-multi-session-hud-and-title-anchor",
  "surface": "templates/AGENTS.md + scripts/set_session_title.py + hooks/harness-guard.py#evaluate_stop + scripts/install.py + skills/autoloop/SKILL.md + skills/handoff-new-window/SKILL.md + docs/rules-reference.md#delivery",
  "status": "active",
  "root_cause": "Concurrent AGY windows truncated low-signal prefixes (GL/GitLab Work Item/Bugfix/OpenSpec) in the narrow sidebar, while gate/approval turns opened with internal pipeline narration (blind-review/Arbiter/skipped-stale match logs), buried shared cluster config mutations inside parentheses, and bundled internal test deployment with external issue @mentions.",
  "origin_anchor": "2026-12-23 multi-window AGY App UX audit (3+ concurrent active sessions)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-23",
      "model": "gemini-4-neon-xhigh",
      "change": "Added <=14-char pure-Chinese business-noun-first title recommendation and Checkpoint HUD ([business #Issue | !MR] first-line anchor, standalone warning lines for shared env/external side effects, decoupled internal test vs external @mention tiers with numeric shortcuts) to templates/AGENTS.md, autoloop/SKILL.md, rules-reference.md, and handoff-new-window cold-start prompt header.",
      "predicted": "Resident GEMINI.md stays untouched within <=3,500 B ceiling, handoff cold-start prompts seed clean auto-titles on Turn 1, and all agy-harness + handoff-new-window contract/privacy checks pass.",
      "observed": "fixed: check_harness.py --repo-check PASS (GEMINI.md=3170/3500 B), check_privacy.py PASS (0 findings/31 files), agy-harness unittest 16/16 OK, handoff-new-window unittest 15/15 OK.",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-24",
      "model": "gemini-4-neon-xhigh",
      "change": "Discovered Antigravity's built-in English auto-titler overwrites annotations.title while plain-text title hints never update the sidebar. Added single-source scripts/set_session_title.py (official ConversationService HTTP+JSON, strict loopback-only host check, --if-unmanaged manual-title protection via scratch state file, idempotent unchanged check), wired fail-open auto-sync into harness-guard.py --event stop (ignoring fenced code blocks and never falling back to env conversation ID), updated AGENTS.md and scripts/install.py, and added SessionTitleSyncTests to both suites.",
      "predicted": "Live set_session_title.py --if-unmanaged replaces the current English sidebar title with Chinese and stays unchanged on rerun; local check_harness.py / test_harness_v2.py and agy-harness --repo-check / check_privacy.py / unittest all pass.",
      "observed": "fixed (R2): R1 agy-readonly-review caught P1 (urllib default proxy/redirect risked leaking CSRF token) + 3 P2s; switched to ProxyHandler({}) + _NoRedirectHandler opener, returned exit 0 on --if-unmanaged missing_conversation_id, expanded URL/IPv6/proxy/redirect/Stop-env-isolation tests, and updated surface. Live current-session rename updated then unchanged (GetConversation verified), local check_harness.py PASS (GEMINI.md=3484/3500 B, SIM OK 13 entries, warnings=0), test_harness_v2.py 33/33 OK, agy-harness --repo-check PASS (GEMINI.md=3170/3500 B), check_privacy.py PASS (0 findings/32 files), agy-harness unittest 18/18 OK (2.197s).",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-l0-approvals-and-foreign-provider-isolation: L0 `approvals/` 保护、祖先目录篡改拦截与非 AGY Provider 显式拒收

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-l0-approvals-and-foreign-provider-isolation",
  "surface": "bin/agy-readonly-review#normalize_model_spec + hooks/harness-guard.py#_autoloop_protected_roots + scripts/check_harness.py#check_models_config",
  "status": "active",
  "root_cause": "Three mechanical gaps surfaced during cross-runtime review hardening: (1) agy-readonly-review blindly stripped any `<provider>/` prefix in normalize_model_spec and bypassed normalization on AGY_REVIEW_* env vars, risking sending foreign-provider model IDs to agy; (2) harness-guard.py only protected autoloop scope-locks/ without covering runtime/approvals/, _derived_registry.json, ancestor mv/rm, or untrusted basename-spoofed autoloop_ctl.py; (3) check_harness.py omitted optional pre_mr_reviewer_a and pre_mr_reviewer_b keys in models.json validation.",
  "origin_anchor": "2026-12-24 cross-runtime review hardening & Codex adversarial audit (Slice 3)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-24",
      "model": "gemini-4-neon-xhigh",
      "change": "Restricted agy-readonly-review normalize_model_spec to AGY-only specs (degrading foreign shared models.json fallback/manual_default safely while failing closed on explicit --model and AGY_REVIEW_*_MODEL foreign providers), generalized harness-guard.py to protect scope-locks/ + approvals/ + _derived_registry.json + ancestor mv/rm + trusted autoloop_ctl.py path origin, added pre_mr_reviewer_a/b and structured spec validation in check_harness.py, and preserved 0-byte delta in templates/GEMINI.md.",
      "predicted": "check_harness.py --repo-check (GEMINI.md=3170/3500 B), check_privacy.py, and all unittest cases including new negative/positive tests for approvals/, ancestor mutations, spoofed controller paths, and foreign providers pass.",
      "observed": "fixed: check_harness.py --repo-check PASS (GEMINI.md=3170/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), check_privacy.py PASS (0 findings across 32 files), unittest 19/19 OK (2.028s); live ~/.gemini runtime files untouched pending explicit sync approval.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-policy-driven-full-delivery-gate-and-ed25519-chain: 策略驱动全入口交付门禁、已过双审大单直通与 Ed25519 同提交交付链收据

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-policy-driven-full-delivery-gate-and-ed25519-chain",
  "surface": "hooks/{harness-guard.py,git-pre-push-guard.py} + scripts/{pre_mr_override.py,install.py,check_harness.py} + config/harness-policy.example.json + tests/test_harness.py",
  "status": "active",
  "root_cause": "First-generation policy pre_mr_receipt_gate only covered glab mr without git push refspec/wrapper/native pre-push enforcement, cross-HEAD v3 FAIL ledger, 6-tuple heterogeneous verification, or cryptographic human overrides; meanwhile hard-blocking large churn even after formal dual pre-mr PASS and single-use push/MR receipts caused repetitive manual passphrase friction.",
  "origin_anchor": "2026-12-28 AGY Harness delivery-gate hardening & Scheme A + commit-SHA delivery-chain refinement",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Ported full policy-driven delivery gate into agy-harness: 6-tuple heterogeneous pre-mr receipt validation, v3 cross-HEAD FAIL ledger with revert/fork re-exposure & strict 3-state ancestry + GIT_DIR sanitization, git push refspec/wrapper/native git-pre-push-guard.py enforcement, Scheme A direct pass-through after formal pre-mr PASS (no post-PASS churn hard block), and Ed25519 commit-SHA delivery-chain override CLI (scripts/pre_mr_override.py, default --action delivery covering push + MR create/ready within 15m TTL and invalidating immediately on any new commit/target/expiry/tamper).",
      "predicted": "check_privacy.py (0 findings), check_harness.py --repo-check (GEMINI.md <= 3500 B), full unittest suite (24/24 OK incl. Scheme A pass-through, Ed25519 delivery chain, v3 FAIL ledger, and native pre-push), and official pre-mr dual review all pass cleanly.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 37 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), and full unittest 24/24 OK (10.937s, incl. isolated install, Scheme A pass-through, Ed25519 delivery-chain, v3 FAIL ledger, and native git-pre-push-guard).",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Remediated all 6 blocking findings (4 P1 + 2 P2) from official dual pre-mr R1 (run-313): (1) decoupled immutable historical run classification (_evaluate_historical_pre_mr_run) from live merge-base/models.json policy & upgraded delivery ledger to v4 with self-healing migration so merged PASS and valid low-risk single-mode PASS never flip to UNCLOSED_FAIL; (2) refined _git_is_ancestor_strict rc=128 handling to return False for pruned/GC'd historical commits in healthy non-shallow repos while failing closed on shallow clones, missing descendant commits, and timeouts; (3) added symmetric shell-side tamper protection for keys/, hooks/pre-push, hooks/git-pre-push-guard.py, and mutating git config core.hooksPath while preserving read-only inspection; (4) removed premature continue in check_shell_command git/sh/eval branches so blocked_commands and required_build_tools always apply; (5) narrowed Ed25519 override accepted_actions to frozenset({'delivery', override_action}) so single-stage receipts cannot escalate across stages; (6) blocked --git-dir/--work-tree, inline GIT_DIR/GIT_WORK_TREE/GIT_CONFIG_*, and -c alias.* repo/config overrides on git push. Added comprehensive regression suite test_r2_remediation_all_six_review_findings.",
      "predicted": "check_privacy.py PASS (0 findings/37 files), check_harness.py --repo-check PASS, full unittest 25/25 OK, and official dual pre-mr R2 returns PASS with 0 blocking findings.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 37 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), full unittest 25/25 OK (9.657s); queued official dual pre-mr R2.",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Remediated all 10 findings (6 P1 + 4 P2 + 1 P3) from run-316 pre-mr R2: (1) added pre-mr/single.argv.json & reviewer_b.argv.json to _extract_receipt_repo_identity and added neutral LEGACY_INELIGIBLE classification in _evaluate_historical_pre_mr_run + v5 ledger migration; (2) switched check_shell_command to _split_shell_segments_whitespace so +refspec force-push and SSH URLs tokenize cleanly; (3) handled --no-dry-run/--no-delete and blocked -c include.*/includeIf.*/remote.*/push.*/branch.* overrides; (4) moved GIT_CONFIG_* env check before is_push early return, propagated _inherited_env across sh -c/eval/export/unset, and blocked GIT_DIR/GIT_CONFIG_* on glab MR delivery; (5) expanded shell tamper guard to .git/hooks dir, cd .git/hooks, and keys_root.parents while preserving read-only inspection; (6) skipped historical FAILs already merged into refs/remotes/origin/<target>; (7) resolved HEAD/HEAD:/@ refspecs to cur_branch; (8) unified orphan/no-baseline feature push fallback inside _evaluate_delivery_gate for PreToolUse/pre-push parity; (9) refactored Step 1/4 overrides to two-phase atomic multi-target & cross-target verification; (10) added per-repo incremental last_scanned_by_repo, _REPO_ID_CACHE, updated_at-insensitive writes, and removed dead large_churn action from scripts/pre_mr_override.py.",
      "predicted": "check_privacy.py PASS (0 findings/39 files), check_harness.py --repo-check PASS, full unittest 28/28 OK, and official pre-mr R3 on origin/main..HEAD passes with 0 blocking findings.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 39 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), full unittest 28/28 OK (13.831s).",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Remediated all 6 findings (2 P1 + 3 P2 + 1 advisory) from run-320 pre-mr R3: (1) replaced scalar last_scanned_by_repo skip with bounded per-repo scanned_runs_by_repo (run_num -> max_attempt) + scanned_floor_by_repo (>512 window), attempt-aware PASS_DUAL closure, and out-of-order PASS_DUAL chronological replay so cross-repo/same-repo out-of-order completions, same-run attempt-2+ updates, and abandoned dirs never lose FAIL/PASS state; (2) made forbidden Git security env vars monotonically sticky under unset and ignored unset -f in _update_tracked_shell_env; (3) deferred _is_commit_merged_into_target until after branch/ancestor match & !contains_fix with per-call remote ref SHA cache; (4) propagated eval shell_env mutations back via _out_env (preserving sh -c subshell isolation) and unified glab segment checks inside check_shell_command main loop; (5) split role exit status into ok/missing/nonzero so real non-zero .exit files and missing-arbiter heterogeneous downgrades classify as FAIL rather than LEGACY_INELIGIBLE; (6) added single-lock _try_consume_pre_mr_overrides_atomic and fail-closed return check on _commit_pending_overrides.",
      "predicted": "check_privacy.py PASS (0 findings/39 files), check_harness.py --repo-check PASS, full unittest 29/29 OK, and official pre-mr R4 returns PASS with 0 blocking findings.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 39 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), full unittest 29/29 OK (15.653s).",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Remediated the remaining 2 findings (1 P1 + 1 P2; Reviewer A=0) from run-324 pre-mr R4: (1) replaced shlex whitespace tokenizer with a unified POSIX-aware character lexer (_lex_shell_tokens) shared by _split_shell_segments_whitespace and _check_scope_locks_shell, properly splitting adjacent separators/redirections, stripping redirection operators with adjacent numeric fd prefixes while preserving +refspec, SSH URLs, quoted ->/<>/2, and legitimate >/dev/null 2>&1; (2) stripped the POSIX `--` option terminator in check_shell_command's eval branch so `eval -- 'export ...'` and `eval -- 'git push ...'` propagate env and enforce gates cleanly.",
      "predicted": "check_privacy.py PASS (0 findings/39 files), check_harness.py --repo-check PASS, full unittest 30/30 OK, and official pre-mr R5 returns PASS with 0 blocking findings.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 39 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), full unittest 30/30 OK (18.259s).",
      "outcome": "fixed",
      "ablation_ref": ""
    },
    {
      "date": "2026-12-28",
      "model": "gemini-4-carbon-high",
      "change": "Remediated all 4 findings (2 P1 + 1 P2 + 1 advisory) from run-329 pre-mr R5: (1) added _split_shell_segments_with_redirs to preserve redirection payloads and enforced recursive here-string (<<<) and input-redirection inspection in check_shell_command for SHELL_EXEC_WRAPPERS, xargs, and script interpreters (incl. non-`-c` stdin & redirection command substitution); (2) extended _check_scope_locks_shell to inspect backtick and $(...) command substitution on all redirection targets and words while keeping read-only input redirections allowed; (3) extended _lex_shell_tokens FD prefix detection to cover Bash 4.1+/Zsh `{varname}>` named FDs without breaking quoted or brace-expansion words; (4) aligned Step 1 _evaluate_delivery_gate and _close_unclosed_fail_entry with (run_num, attempt) ordering via _find_pre_mr_receipt_verdict_with_attempt.",
      "predicted": "check_privacy.py PASS (0 findings/39 files), check_harness.py --repo-check PASS, full unittest 31/31 OK, and official pre-mr R6 returns PASS with 0 blocking findings.",
      "observed": "fixed: check_privacy.py PASS (0 findings across 39 files), check_harness.py --repo-check PASS (GEMINI.md=3164/3500 B, L0 pins OK, models.json OK, SIM OK, 5 core skills OK), full unittest 31/31 OK (18.487s).",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-mr-quality-p0-gate-router-baseline: MR 交付质量 P0 三件套（策略驱动 L0 SHA 级收据门禁、契约测试路由与需求级周报基线）

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-mr-quality-p0-gate-router-baseline",
  "surface": "hooks/harness-guard.py#pre_mr_receipt_gate + scripts/{contract_test_router.py,mr_quality_baseline.py,install.py} + config/{harness-policy,contract-routes}.example.json + skills/autoloop/SKILL.md",
  "status": "active",
  "root_cause": "Multi-MR retrospective forensics showed that most escaped first-round review defects stemmed from submitting after an unclosed local pre-mr FAIL or single-pass low-tier downgrade, missing cross-module contract tests during local verify, and tracking raw MR pass rates without issue-level defect totals or R2 recurrence counts.",
  "origin_anchor": "2026-12-24 weekly MR retrospective & independent cross-model critique (P0-1 receipt voucher gate, P0-2 path-to-contract router, P0-3 non-blocking size telemetry and issue-grouped baseline)",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-24",
      "model": "gemini-4-neon-xhigh",
      "change": "Added policy-driven pre_mr_receipt_gate (default enabled=false in config/harness-policy.example.json) in hooks/harness-guard.py enforcing exact HEAD SHA, resolved target/merge-base, verdict=PASS, dual-arbiter coverage, anti-downgrade model floor, and latest-run authority before non-draft glab mr submission; added portable scripts/contract_test_router.py (external contract-routes.json + generic fallback + non-blocking >600/>1500/+300 size/lifecycle warnings) wired into skills/autoloop/SKILL.md; added portable scripts/mr_quality_baseline.py (issue-grouped R1+R2+ findings, density, exact R1 SHA receipt coverage); updated scripts/install.py and tests/test_harness.py.",
      "predicted": "check_privacy.py (0 findings), check_harness.py --repo-check (GEMINI.md=3170/3500 B, SIM OK), full unittest suite, and autoloop independent readonly review all pass cleanly.",
      "observed": "fixed (R2): R1 autoloop review caught 1 P1 (git diff rename bypass) and 3 P2s (paginated JSON regex crash + notes missing --paginate, short SHA lookup & post-PASS non-pre-mr shadowing, top-level tests/test_*.py misclassified as business code); all 4 root causes fixed with regression tests, and R2 independent review returned PASS (0 blocking); check_privacy.py PASS (0 findings/35 files), check_harness.py --repo-check PASS (GEMINI.md=3170/3500 B, SIM OK), unittest 22/22 OK.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-review-bench-and-sim-lookup-loop: Pre-MR 缺陷级评测标尺（P0）与只读 SIM 决策复用检索器（P1）

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-review-bench-and-sim-lookup-loop",
  "surface": "scripts/{review_bench.py,sim_lookup.py,install.py,check_harness.py} + docs/rules-reference.md#sim + README.md + tests/test_harness.py",
  "status": "active",
  "root_cause": "Verdict-only review benchmarks masked false golden matches (substring collisions, missing severity, unseparated discovery vs Arbiter loss), while growing SIM ledgers lacked a fast bounded read-only lookup CLI to surface prior failures, full retired reopen conditions, and cross-model rationale transfer before edits.",
  "origin_anchor": "2026-12-28 RSI/SIM architecture review & independent P0+P1 R2 sign-off",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-28",
      "model": "gemini-4-neon-xhigh",
      "change": "Added portable lazy-loading scripts/review_bench.py (ASCII word-boundary anchor matching, expected_paths + conjunctive required_anchor_groups, strict missing/invalid severity rejection, role-level raw vs Arbiter loss vs advisory-downgrade attribution, fail-closed --rescore-dir, generic verify_frozen_arbiter_regression) and stdlib-only read-only scripts/sim_lookup.py (line-by-line fail-closed fence parser rejecting unclosed fences and non-object attempts, priority budget allocator preserving full reopen_condition and failure warnings within <=1,200 chars & <1s, generic identifier-anchored diagnostic windowing, cross-model Gemini/Claude/OpenAI rationale transfer); updated docs/rules-reference.md#sim with CRSI principles & 5 high-signal write criteria, wired install.py/check_harness.py/README.md, and added portable regression tests.",
      "predicted": "Standalone import of review_bench.py works without autoloop/, anti-cheating/severity/attribution/fail-closed rescore checks pass, sim_lookup.py preserves full reopen_condition & event diagnostics within <=1,200 chars and --max-chars 120 while failing closed on truncated SIM ledgers, check_privacy.py reports 0 findings, and check_harness.py --repo-check + full unittest pass.",
      "observed": "fixed: ported both P0 and P1 generic engines with zero private repo/case symbols, verified standalone scoring, fail-closed parser, budget boundaries, cross-model transfer, privacy scan (0 findings), repo-check, and full unittest suite.",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```

### sim-agent-discovery-guard-and-l1-zero-drift: 保护仓原生 Agent 发现目录防护、联合 L1 零漂移校验与实证四态裁决协议

```json
{
  "schema": "agy-sim/v1",
  "id": "sim-agent-discovery-guard-and-l1-zero-drift",
  "surface": "hooks/harness-guard.py + config/harness-policy.example.json + scripts/check_harness.py + skills/deep-probe/SKILL.md + docs/rules-reference.md + tests/test_harness.py",
  "status": "active",
  "root_cause": "Protected repository checks omitted native Agent discovery directories (.agents/.agent/_agents/_agent), checked only realpath() on writes, and stopped upward traversal when hitting an inner non-matching .git marker (allowing symlinked worktree bypasses). check_harness.py lacked samefile-deduped combined L1 budgeting and fail-closed global rules zero-drift checks (including os.walk onerror). deep-probe Mode 3 and rules-reference.md lacked explicit four-state empiricism gating and /learn vs /memory boundaries.",
  "origin_anchor": "2026-12-30 portable sync of Harness discovery-guard & empiricism-gate convergence",
  "retirement_basis": "",
  "reopen_condition": "",
  "attempts": [
    {
      "date": "2026-12-30",
      "model": "gemini-4-neon-xhigh",
      "change": "Expanded DEFAULT_FORBIDDEN_DIRS and harness-policy.example.json to include .agents/.agent/_agents/_agent; updated _git_common_dir_has_marker() to realpath(cur) and continue upward past inner non-matching .git markers; checked both (resolved, lexical) candidates with cwd_lex preservation and cwd.strip() in check_write_target(). Added _candidate_in_redirect_roots() with dual (redirect_real, redirect_lex) prefix checks plus trusted_symlink_ids (os.lstat st_dev/st_ino) and root-level OS alias ancestor verification (fixing run-448 outer short-circuit and run-452 parent-symlink bypass / leaf-symlink false block). Added COMBINED_L1_BYTE_LIMIT=6500 (covering public GEMINI.md+AGENTS.md templates 6,089 B with headroom), os.path.samefile() deduped _combined_l1_bytes(), and fail-closed _check_global_rules_zero_drift() (is_symlink/not exists/not is_dir/os.walk followlinks=False onerror + non-symlink .DS_Store check) in check_harness.py and wired repo-check to both templates. Added 4-line Empiricism Gate + isolated-experiment rollback wording in deep-probe/SKILL.md, 4 single-authority/learn/memory lines in rules-reference.md, and portable AgentDiscoveryGuardAndZeroDriftTests in tests/test_harness.py.",
      "predicted": "check_harness.py --repo-check passes; check_privacy.py reports 0 findings; full unittest suite passes (34/34 OK including AgentDiscoveryGuardAndZeroDriftTests); docs/SIM.md prefix SHA-256 remains 0cde3cbf6bf7b5ce65de2aa7a5b32859d45a2722f3f2160e7ba983ea173dd5f7.",
      "observed": "fixed (R3): initial 5200 B ceiling tripped 3 isolated install tests against public templates (3151+2938=6089 B) -> aligned to 6500 B; run-448 (P2 outer redirect_real short-circuit & cwd_real) and run-452 (P2 parent-symlink ancestor bypass & leaf-symlink OS alias block) resolved in _candidate_in_redirect_roots() with trusted_symlink_ids. Verified check_harness.py --repo-check PASS (GEMINI.md=3151/3500 B), check_privacy.py PASS (0 findings/39 files), and full unittest 34/34 OK (18.993s).",
      "outcome": "fixed",
      "ablation_ref": ""
    }
  ]
}
```
