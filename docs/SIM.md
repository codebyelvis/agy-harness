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
