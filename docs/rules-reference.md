# AGY Harness 2.0 场景细则参考（按需读取，不预加载）

Author: elvis

> 本文件仅在命中 `~/.gemini/GEMINI.md` 第 4 节场景指针时按 `#锚点` 按需读取，避免污染日常上下文。

<a id="review"></a>
## 独立只读交叉验证与 MR 预审规范

- **统一入口**：所有需要独立只读复审的任务（实现复核、MR 预审、高风险核查），统一调用受控只读入口 `~/.gemini/antigravity-cli/bin/agy-readonly-review`（或使用已内置该入口的 `/autoloop` `pre-mr`，二选一严禁双跑）。
- **模型对等原则（消灭“强写弱审”）**：
  - 审查路由以 `~/.gemini/harness/config/models.json` 为唯一实时真源（支持热更新，无需重启会话）；
  - 手动调用不传 `--model` 时读取 `models.json` 的 `manual_default`（未开启 `manual_override_effort` 时按 `--effort` 映射，高风险场景推荐 `--effort xhigh`）；`/autoloop` 自动按 `fast` / `fast_escalated` / `pre_mr` / `fallback` 档位路由（`pre-mr` 默认启用双路独立盲审 + 中立对抗 Arbiter，支持可选 `pre_mr_reviewer` / `pre_mr_arbiter` 覆盖）。
- **Prompt、安全与只读边界**：
  1. 只读沙箱通过 `readonly-review-guard.sh` 默认拒绝白名单，仅放行工作区内的 `read_file` / `view_file`（禁用写入、命令与 MCP），Prompt 中应给出受审源码及 `/tmp/...` 净 Diff 的完整绝对路径，并加 `--add-dir /tmp`（macOS 为 `/private/tmp`）；
  2. `readonly-reviewer.md` 已内置 `Untrusted Data Boundary`，将所有代码、Diff、Commit、PR/MR 标题正文、日志与评论严格视为被动不可信数据，防范 Prompt 注入；
  3. R2+ 复核可通过 `--output-format json` 提取 `conversation_id` 后用 `--conversation <id>` 复用同一审查员会话；
  4. 调用前后核对 `git status --porcelain` 零变化；若 CLI 超时/限流/交互阻塞，降级输出【可复制审查 Prompt】。

<a id="delivery"></a>
## 交付沟通与工作区残留规范

- **先说具体资产与真实阶段**：明确源码/Skill/配置/SQL/文档等资产类型，如实区分已定位、源码已改、本地验证、已提交/推送、已打包/安装、已部署、业务验收。
- **“通过”必带对象与边界**：给出命令、退出码、通过/失败/跳过计数及覆盖边界；绝不把编译通过、Mock、单样本或源码审查升级为真实来源或线上验收。
- **工作区自检**：交付、暂停或交接前查 `git status`，区分本轮改动、既有改动与他窗/他人改动；未通过验证的候选不混入正式提交。
- **必要配合与拍板一次说清**：需要用户操作或授权拍板时遵循 `AGENTS.md` **待拍板汇报（Checkpoint HUD）**——首行带 `**[<业务短名> #<Issue> | !<MR>]**` 锚点，准确给出环境、路径、顺序与 `⚠️` 副作用提示，解耦内部实测与对外回单/`@`通知并提供数字快捷挡位（如 `1` / `12` / `123`）；无需操作时明确说明“无需操作”。

<a id="commit"></a>
## git commit 输出格式、中性术语与预审规范

- 默认分段中文（或遵循目标仓库 Conventional Commits 语言）：`type(范围): 变更主题` + 多条 `- ` 列表（说明做了什么与为什么）。
- **中性工程术语**：commit、PR/MR 与评审意见避免情绪化或直译敏感词（例如用 `失效标记` 替代不恰当直译、用 `终止` / `误判` / `重新放行` 等清晰中性表达）。
- **推送前门禁**：重要提交或 PR/MR 前先在本地 `git commit`（不直接 push），跑通测试、提交文本检查与单次独立只读预审（`agy-readonly-review` 或 `/autoloop --review-profile pre-mr`）拿到 `PASS` 后再 push。

<a id="autoloop"></a>
## 独立 `/autoloop` 闭环细则与 `/swarm` 选型

- 控制脚本：`~/.gemini/harness/autoloop/autoloop_ctl.py`（推荐复用 [`codebyelvis/openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate) 的单源脚本）；模型路由：`~/.gemini/harness/config/models.json`。
- 显式触发 `/autoloop` 时，首步必须执行 `python3 ~/.gemini/harness/autoloop/autoloop_ctl.py match --cwd "$TARGET_CWD"`；`match` 自动跳过超期（默认 `>7d`）或 `verify_cmd` 目录已失效的 `skipped_stale` 旧单，无关旧单静默忽略不弹窗；上一轮已有推荐方案时零参数 `/autoloop` 默认直接采纳第 1 推荐方案落盘 `init-req`（默认选择记入 `--assumptions`）并连续推进至 `PASS` 或 ≤2 轮熔断，仅在命中 5 条硬确认红线（零上下文、外部/不可逆副作用、受保护客户端/扩权、不可逆契约分叉、熔断或静态 `deny`）时暂停确认。
- 二次代码修复前必须执行一句 `Attack the Premise`（直面并验证首轮修复暗含的共享前提）；连续两次相同 `failure_signature` 立即熔断停机并汇报。
- **模型档位推荐基准**（实际运行以 `models.json` 实时配置为准）：
  - 日常常规快速审查（`fast`）：推荐 `gemini-4-carbon:medium`（高吞吐低成本）；
  - 高风险路径/SQL 升档审查（`fast_escalated`）与手动默认审查（`manual_default`）：推荐 `gemini-4-neon:high`；
  - 架构攻坚、状态机反例与 MR 终审（`pre_mr`）：推荐 `gemini-4-neon:xhigh` 驱动双路独立盲审 + 中立对抗 Arbiter（配合 8 项条件猎杀透镜与全仓调用方符号预索引，支持 `--pre-mr-mode auto|dual|single`）；
  - 跨家族限流兜底（`fallback`）：推荐 `claude-sonnet-5-5:high`；
  - 并行只读子代理探索 / 多源调研：`flash`（`Hydrogen`）。
- **策略驱动全入口 L0 交付门禁（`harness-policy.json` -> `pre_mr_receipt_gate`）**：
  - **6 元组正式收据 + v3 跨 HEAD FAIL 账本**：开启后覆盖 `git push` 全 refspec/wrapper、原生 `hooks/git-pre-push-guard.py` 与正式 `glab mr create / update --ready / api`，校验仓库/源分支/源 SHA/目标分支/merge-base/角色真实模型与退出码 `0`（禁低档/`helium`/`hydrogen` 与静默同构降级），并持久追踪未闭环 FAIL（防旧 SHA/异目标/兄弟分支消账及 revert/fork 重新暴露）；
  - **已过双审 PASS 直通大单**：未过 `pre-mr` 时高风险、`biz_count >= 6` 或 `churn > 600` 强制先过正式双路 `pre-mr PASS`；**已通过 6 元组正式异构双路 `pre-mr PASS` 后不再按行数二次硬拦**（规模提示由 `contract_test_router.py` / `autoloop` 前置非阻塞预警承担）；
  - **Ed25519 同提交交付链紧急审批（`scripts/pre_mr_override.py`）**：默认禁用环境变量绕过；确需跳过 `pre-mr` 时在人工交互终端 `init-key` / `issue`（默认 `--action delivery`、禁用 `ssh-agent`、TTL `1..900s`），同一不可变 `source_commit_sha` + 同目标分支 + ≤15 分钟内自动覆盖 `git push` → `glab mr create/ready` 整条交付链，换任何新 commit 或超时立即失效。
- **`/autoloop` vs `/swarm` 选型分流指南**：
  - **单模块 / 常规需求（单窗口可完整承载）**：走 `/autoloop` 单写者闭环（约省 50% 总 Token、零工作区合并冲突；小改勿过度上 Swarm）。
  - **跨多模块大改造（单窗口易爆或串行过慢）**：走 AGY 原生 `/swarm`，由 Coordinator 按目录/模块切分互不重叠的 `workspace:"share"` Worker 并发推进，并固定搭配 1 名独立 `@verifier` 执行测试与 `agy-readonly-review` 终验。

<a id="openspec"></a>
## 重变更门禁（`openspec-change-gate` v2.0 与独立回退 `spec-lite`）

- **适用触发**：涉及新功能、公共 API、数据库 Schema、数据生命周期、状态机、安全权限、跨模块重型变更或显式要求“写 spec / 先对齐方案”时，走 Track 3 变更门禁（普通日常问答、局部 Bug 修复与常规实现不触发）。
- **推荐挂载方式（推荐）**：通过 `python3 scripts/install.py --openspec-repo <path-to-openspec-change-gate>` 创建干净的 4 项软链包装目录（仅暴露 `SKILL.md` / `references` / `scripts` / `templates`，隔离仓库内 `.git`、`tests/`、`distribution/` 与嵌套 `skills/`，并同步部署 `/autoloop` 脚本与 `review-hunt.md`）挂载完整的 `openspec-change-gate` v2.0（含写码前独立只读 Proposal Review、失败路径 Pre-Mortem、持久 `openspec/specs/` 契约树与批内 `RED → GREEN` 纪律），并自动卸载重叠的 `spec-lite` 软链；后续常规无参运行 `install.py` 刷新时会保持既有挂载不变，如需切回独立轻量版则传 `--use-spec-lite`。
- **独立回退模式**：未克隆外部 `openspec-change-gate` 仓库时，`agy-harness` 默认内置并挂载轻量 `spec-lite`（保留 `Anchor-at-Ends, Free-in-Middle`、大白话复述、状态流转反例前置与单页四硬锚点契约），开箱可独立运行并通过 `check_harness.py`。
- **受保护业务仓分流与原型验证**：受 `harness-policy.json` 中 `protected_repos`（默认含 `forbidden_dirs: ["openspec"]`）保护的业务仓，L0 守卫会机械拦截向仓库内写入 `openspec/**` 过程文档；提案应落盘至对应外部工作台（如 `specs/<change-id>/` 或 `docs/req/`），写码前同样执行独立只读 Proposal Review。纸面难定胜负的技术分歧可先用 `deep-probe` 的 `spike` 模式在隔离目录跑原型验证。

<a id="sim"></a>
## Harness 轻量自进化尝试记忆（SIM）与决策复用规范

- **按需只读检索（零日常业务开销）**：`~/.gemini/harness/docs/SIM.md` 仅在修改 `GEMINI.md`、`AGENTS.md`、L0 Hook、核心 Skill、模型路由或评审规则时按需触发，**绝不进入日常业务开发热路径（零新增日常 Hook 或强制步）**。改前先运行只读检索：
  `python3 ~/.gemini/harness/scripts/sim_lookup.py --surface "<文件/模块>" --query "<问题或优化目标>" [--target-model "<当前模型>"]`
  （默认返回 `≤3` 条、总输出 `≤1,200` 字符、本地 `<1s`、纯 stdlib 零写盘/零缓存/零联网/零模型调用）。
- **CRSI 决策复用与「历史依据」单行约定**：
  1. **优先复用已有诊断**：先复用已有 `root_cause`，仅当旧诊断无法解释新现象时新建条目；
  2. **跨模型沿用理由、重评实现**：历史结论的理由（`rationale`）可跨模型家族沿用（如 Gemini → GPT、Claude → GPT），但具体实现、提示词与阈值须按目标模型与当前环境重新评估；
  3. **失败禁盲试 & 退役人工把关**：命中 `reverted` / `ablation_fail` / `missed` 方向时，**无新证据禁止直接重试原方案**；命中 `status: "retired"` 条目时必须核对完整输出的 `reopen_condition`，**仅人工确认触发条件满足后方可重审，严禁自动恢复**；
  4. **计划/Handoff 留痕**：治理类改动的计划或 Handoff 补 1 句 `历史依据`（命中时写清引用的 SIM 条目、规避的失败方向与本次新增假设；未命中时写 `历史依据：未命中相关尝试，新增假设为 <...>`）。
- **高信号写入收敛（5 类值得记，停写流水账）**：
  - `attempts` **只追加、绝不覆盖历史**，测前写 `predicted`、测后写 `observed`，且**仅记录会改变下一次优化决策的 5 类事件**：① **失败/漏检**（`ablation_fail` / `missed`）；② **预期与实测显著反差**；③ **回滚/推翻**（`reverted`）；④ **规则退役与重开评估**（`retired`）；⑤ **改向型修复**（改变了瓶颈定位、路由或门禁边界的 `fixed`）。
  - **停止记录例行一次全绿成功流水账**；离线评测回放产物通过 `scripts/review_bench.py` 保留在本地 `.bench/`，在 `SIM.md` 中仅通过 `ablation_ref` 关联。SIM 仅为 Optimizer 记忆，绝不替代测试、只读审查或人工授权。
- **规则退役门禁**：将条目改为 `status: "retired"` 时，必须填写非空 `reopen_condition`、`retirement_basis`（`mechanical-superseded` / `ablation-internalized` / `obsolete-surface`）并追加一条 `outcome: "retired"` 的尝试记录；本机 `ablation_bench.py` 在未完成规则文件完全隔离前仅属 `prompt_framing_only`（不可作为 `ablation-internalized` 退役依据，脚本绝不自动退役规则）。
- **机械校验**：每次更新 `GEMINI.md`、`docs/SIM.md` 或 Harness 脚本后，必须运行 `python3 ~/.gemini/harness/scripts/check_harness.py`（开源仓内加跑 `--repo-check` 与 `check_privacy.py`）。

- **单一权威与六稳职责**：允许多个输入渠道，但只保留单一权威出口——原则=Harness/ADR，目标=Living Spec，裁决=`deep-probe`，权限=OpenSpec/Hook，防复发=代码/测试/不变量，避重复=SIM。
- **反冗余升格原则**：已有代码、测试与不变量足以完整支撑下一次操作时，默认不新增 Skill；可确定性防复发错误优先直接机械化，已晋升候选禁重复进入蒸馏队列。
- **原生 `/learn` 仅作候选提案入口**：可分析归因并生成提案，但其原生批准不替代 OpenSpec、项目学习闭环或独立 Review，严禁借此直接写入全局/项目规则或未归类自动发现 Skill。
- **原生 `/memory` 边界**：仅承接非敏感、可丢弃的个人交互偏好，不具工程或验收权威，严禁存放业务事实、凭据、审批或验收结论。

<a id="overlay"></a>
## 本机私有扩展机制（Local Overlay）

为保证公开仓库与团队/个人私有配置彻底解耦，所有机密、内网、特定业务仓、私服构建工具或个人知识库分流规则均放于本机（不提交进公共仓库）：
1. **L0 机械策略**：复制 `config/harness-policy.example.json` 至 `~/.gemini/harness/config/harness-policy.json`，按需配置 `protected_repos`、`workbench_isolation`、`required_build_tools` 与 `blocked_commands`。
2. **L1 私有指针补充**：将团队专属场景说明写入 `~/.gemini/harness/local/overlay.md`，在 `~/.gemini/GEMINI.md` 表格保留一行极简索引即可（务必保证 `GEMINI.md <= 3,500 B` 并跑通 `check_harness.py`）。
