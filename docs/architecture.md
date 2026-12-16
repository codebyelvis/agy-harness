# AGY Harness 2.0 架构设计说明

Author: elvis

## 1. 为什么做“减法工程”？

旧一代 Agent 治理体系往往陷入**规则膨胀死循环**：每踩一次坑就往全局 `GEMINI.md` / `CLAUDE.md` 塞两段散文，最终常驻 Prompt 膨胀到上万字节——不仅吞噬上下文窗口、诱发规则自相矛盾，还对真正需要硬阻断的越界行为毫无机械约束力。

AGY Harness 2.0 的核心主张是**三层正交解耦 + 同错进代码**：

```mermaid
flowchart TB
    L0["L0 机械门禁层 (PreToolUse + Stop Hooks & Integrity Pins)\n零上下文消耗 · 确定性阻断与空返回续写"]
    L1["L1 常驻极简宪法层 (~/.gemini/GEMINI.md & AGENTS.md)\n硬上限 <= 3,500 B · 一进一出"]
    L2["L2 按需正交技能层 (4 Base + Track 3 门禁 + rules-reference.md)\n命中才加载 · 职责互不重叠"]
    OV["Local Overlay (~/.gemini/harness/config/harness-policy.json + local/overlay.md)\n本机私有规则解耦，永不污染开源主干"]

    L0 -->|"强守边界：scope-locks / 只读白名单 / 策略拦截"| Runtime["AGY CLI / App Runtime"]
    L1 -->|"只放高频心法与 #锚点指针"| Runtime
    L2 -->|"按需激活闭环/对齐/深挖/深研/接力"| Runtime
    OV -.->|"注入团队构建工具/仓库隔离/内网规则"| L0
    OV -.->|"按需补充私有细则"| L2
```

## 2. 三层职责划分

### L0：机械门禁层（确定性、零 Prompt 税）
- **`hooks/readonly-review-guard.sh`**：仅在 `AGY_READONLY_REVIEW=1` 激活，默认拒绝白名单，只允许工作区内的 `read_file` / `view_file`，阻断任何越界读、写、命令执行与 MCP 调用。
- **`bin/agy-readonly-review`**：受控无头审查启动器，启动前执行三项硬校验：
  1. `PINNED_SHA256` 校验 `readonly-reviewer.md`、`readonly-review-settings.json`、`readonly-review-guard.sh` 未被篡改；
  2. 校验 `hooks.json` 已启用 `readonly-review-guard` 通配符拦截；
  3. 递归扫描工作区与父目录，拦截任何试图阴影覆盖 `readonly-reviewer` 的本地配置。
- **`hooks/harness-guard.py`**：双事件 L0 机械守卫：
  - `PreToolUse`：内置全套 `scope-locks/` 防绕过保护（覆盖 `write_file`/`edit_file`、`rm`/`mv`/`cp`/`sed -i`/`find`/`xargs`/管道/`cd` 污点/重定向/反引号/注释夹带），并通过 `harness-policy.json` 扩展支持受保护仓库禁写（默认含 `openspec/**`）、知识库工作台隔离、构建工具基线与废弃命令阻断；
  - `Stop`（扁平 `--event stop` 注册）：单次机械拦截模型在末尾悬空冒号处提前结束（`NO_TOOL_CALL` 且既未输出选项也未调用工具）的空返回缺陷——具备 `128 KB` 尾部读取、`USER_INPUT` 轮次边界隔离、`transcript_full.jsonl` 截断回查、代码块/缩进/`:emoji:`/URI 过滤及 `continuationActive=False` 防死循环上限，所有放行/豁免/异常路径严格输出 `{}`。
- **`agents/readonly-reviewer.md`**：内置 `Untrusted Data Boundary`，显式声明所有受审代码、Diff、Commit、PR/MR 标题正文、日志与评论均为被动不可信数据，防范 Prompt 注入伪造 `PASS`。

### L1：常驻极简宪法层（≤ 3,500 B 硬预算）
- **`templates/GEMINI.md`**：由 `scripts/check_harness.py` 机械强制 `<= 3,500 bytes`（one-in, one-out）。仅承载反膨胀 5 原则、任务锁、熔断条件与 `#锚点` 场景索引，绝不堆砌低频长篇规范。
- **`templates/AGENTS.md`**：补充 CLI/App 共享运行时纪律，涵盖 Artifact 路径规范、阶段结论、输出脱敏、长任务监控与 `~500k` 大日志限流，以及外部不可信数据边界。

### L2：5 槽位正交按需 Skill
| Skill | 唯一核心职责 | 典型触发时机 |
| --- | --- | --- |
| `autoloop` | 单模块需求到验收全自动闭环（隔离验证 + 单/双路盲审与对抗 Arbiter `pre-mr` + ≤2 轮自动返修） | 日常功能实现、Bug 修复、MR 预审 |
| `openspec-superpower-change`（推荐） / `spec-lite`（独立回退） | Track 3 重变更对齐与契约门禁（完整版经 `--openspec-repo` 4 项干净软链挂载，提供写码前独立只读 Proposal Review、Pre-Mortem 与批内 RED→GREEN；独立版 `spec-lite` 开箱提供 Anchor-at-Ends 四锚点对齐） | 公共 API、Schema、数据生命周期、状态机、权限安全、跨模块重型变更 |
| `deep-probe` | 仓库内部深度推演（术语破局、状态机并发反例、`spike & metric-loop` + `/goal` 量化寻优、清债升格测试） | 复杂并发/状态机排障、性能优化、老代码清债 |
| `deep-research` | 外部多源并行一手深研（3~5 正交视角、8~12 步硬预算、一手源核验、终止掉队、2 句置顶结论 + 未决项） | 技术选型、开源项目/论文/文档多源深度调研 |
| `handoff-new-window` | 跨窗接力与崩溃/配额抢救（分支/`HEAD`/SHA-256 写归属避让 + `extract_session_tail.py` 零爆窗提取） | 上下文过重切窗、多窗协作、崩溃/429 抢救 |

## 3. 持续演进与防退化机制

1. **轻量自进化记忆（SIM）与消融联动**：`docs/SIM.md` 按根因聚合 Harness 演化尝试（`origin_anchor`、`predicted`/`observed`、失败回退 `reverted` 与退役 `reopen_condition`），仅维护 Harness 时按需读取；每次主力模型升级，用 `scripts/ablation_bench.py --record-sim <id> --predicted "..."` 在隔离 Git Worktree 中跑 `current` vs `minimal` vs `zero` 三臂对比并原子写回实测证据，由 `scripts/check_harness.py` 机械守卫退役门禁（淘汰前需留存证据，绝不拍脑袋删规则或自动退役）。
2. **模型路由热更新**：审查模型配置收敛至单一真源 `config/models.json`，文档不再写死过时默认模型。
3. **公共仓防泄露门禁**：`scripts/check_privacy.py` 在本地测试与 GitHub Actions CI 中自动拦截本机绝对路径、私有内网 IP、非 noreply 个人邮箱与密钥片段，保障长期公开维护零泄露。
