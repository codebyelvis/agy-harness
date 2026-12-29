---
name: autoloop
description: 独立的一键式需求到验收全自动闭环（/autoloop）。自动匹配项目待办 docs/req/*.md（或从当前会话提炼需求与验收标准），完成边界内根因实现、隔离验证、独立只读 AGY 审查（模型路由实时读取 ~/.gemini/harness/config/models.json，支持热切换）与最多 2 轮自动返修闭环。触发词：/autoloop、$autoloop、autoloop闭环。
---

# `/autoloop` — 独立机械闭环引擎

Author: elvis

控制脚本：`CTL="$HOME/.gemini/harness/autoloop/autoloop_ctl.py"`（执行引擎推荐挂载自 [`codebyelvis/openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate)）
模型路由配置：`~/.gemini/harness/config/models.json`（唯一实时真源，包含 `fast` / `fast_escalated` / `pre_mr` / `fallback` 档位，每次调用热加载）

## 强制首步门禁

只要本轮触发 `/autoloop`（含零参数调用，即便上一轮结尾停在切片汇报）：
1. **首条工具调用必须**执行 `python3 "$CTL" match --cwd "$TARGET_CWD"`，严禁跳过直接裸读业务文件。
2. **`$TARGET_CWD` 必须指向实际改代码的活跃目录或 Git Worktree**（若配置了受保护业务仓策略，过程需求文档自动落盘外部工作台，零污染源码仓）。
3. **连续闭环推进（消灭中途“继续”）**：进入闭环后、在拿到最终 `PASS`（或触发 2 轮返修熔断 / 下方 5 条硬红线）之前，任何子阶段完成（本地测试绿、后台任务唤醒、首轮修复完成）都必须在同一轮直接发出下一步工具调用，严禁只发阶段汇报就交回控制权。

## 执行流程

### 1. 匹配或从当前会话自动提炼契约（`match` -> `init-req`）
```bash
python3 "$CTL" match --cwd "$TARGET_CWD"
```
- `"matched": true`：采用返回的 `req_path`、`verify_cmd` 与 `accept`（如有新增补充先更新文档）；**但若命中的旧单主题明显与当前会话刚讨论的新任务无关，直接静默忽略该旧单（不弹 `ask_question` 二选一），按下方 `DISTILL_FROM_CURRENT_SESSION` 针对当前会话目标目录落盘闭环**。
- `"matched": false`（`DISTILL_FROM_CURRENT_SESSION`，含 `match` 自动跳过超期或工作目录已失效的 `skipped_stale` 旧单）：严禁停下让用户手写文档，立即从当前会话提炼 `slug`、`title`、`summary`、`cmd` 与可判定 `accept`，调用 `init-req` 落盘：
  ```bash
  python3 "$CTL" init-req \
    --cwd "$TARGET_CWD" \
    --slug "<slug>" \
    --title "<需求标题>" \
    --summary "<范围、目标文件与非目标>" \
    --user-constraints "<用户原话硬约束，无则填 无>" \
    --assumptions "<Agent 提炼默认假设，无则填 无>" \
    --allowed-path "<可选相对 Git 顶层 glob，可重复>" \
    --verify-mode "<可选 auto|real|unit>" \
    --cmd "<确定性验证命令>" \
    --accept "<可判定 Pass/Fail 验收标准>"
  ```
- `DISTILL_FROM_CURRENT_SESSION` 必须传 `--user-constraints` 与 `--assumptions`；已知修改文件范围时传 `--allowed-path`（落锁于 `STATE_ROOT/scope-locks/`，L0 Hook 禁止直接篡改；确需扩权须先获用户确认再调用 `python3 "$CTL" update-scope --req <path> --allowed-path ... --confirm-reason "<理由>"`）。
- 若验收标准明确要求真实数据源/端到端/真机，或 `verify_mode: real`，`gov_runner.py` 将前置拦空壳/Mock 命令并后置核验 `REAL_CHAIN_EVIDENCE: VERIFIED`。
- **默认自动执行协议（Bias-to-Execute，消除推荐项二次弹窗）**：
  - 上一轮已给出明确推荐方案或下一步清单时，用户发零参数 `/autoloop` **直接视为采纳第 1 推荐方案**，立即 `init-req` 并一路闭环执行到 `PASS`，严禁再发 `ask_question` 复问“是否按推荐执行 / 目标范围 / 常规细节”；
  - 纯本地可逆常规选择（只处理本窗不动他窗、开源仓默认 GitHub noreply 邮箱 + 自动脱敏 + CI、本地隔离分支或 `git init` 不 push）免问直跑，所有默认选择如实写入 `--assumptions` 并在交付摘要回显；
  - **仅命中以下 5 条硬确认红线才允许暂停提问**：
    1. 新会话首句发裸 `/autoloop` 且 `match` 无有效（非 stale）待办；
    2. 外部或不可逆副作用（`git push`、合并/修改远端 MR、生产发版/打 tag、改生产数据、删受保护资产）；
    3. 触及需确认的客户端工程或 `scope_violation` 需 `update-scope` 扩权；
    4. 不可逆 Schema / 公共 API 破坏或两个互斥且无明确推荐的业务口径；
    5. 触发 2 轮返修熔断、连续同签名失败或工具层静态 `deny` 拦截。
  - **门禁暂停汇报格式**：命中红线暂停提问时遵循 `AGENTS.md` **待拍板汇报（Checkpoint HUD）**——首行 `**[<业务短名> #<Issue> | !<MR>]**` 直给结论与阻塞/预演要点（静默省略 `match` 跳过无关旧单、盲审通道等内部流水话术），共享集群/环境配置改动与远端发版风险单列 `⚠️`，将「内部部署/实测」与「对外回单/`@`协作者」分挡解耦并给数字快捷选项（如 `1` / `12` / `123`）。

### 2. 职责边界内根因实现与本地快检
- 严守任务边界不碰无关模块，但在当前职责内**拒绝创可贴式最小改动**：优先直击根因、消除同处死代码、遵守编码反膨胀 5 原则。
- 本地先跑一次 `python3 ~/.gemini/harness/scripts/contract_test_router.py --cwd "$TARGET_CWD" --base-ref "origin/<target_branch>"` 获取按路径命中的最小契约测试命令与变更规模预警（`>600` 提示、`>1500` 高风险标注），将命中契约测试并入 `verify_cmd` 后本地跑绿（开启 `pre_mr_receipt_gate` 策略时，非 Draft `glab mr create` 受 L0 SHA 级 `pre-mr PASS` 收据保护）。

### 3. 后台隔离验证与独立只读审查（`run`）
```bash
# 日常闭环（按 models.json 的 fast 档位审查；触及 .sql/auth/security/permission/migration/mapper/dao/repository/connector/gateway/executor（含 *Impl）或 SQL 变更模式、真实链路验收自动升格至 fast_escalated + 条件猎杀透镜）
python3 "$CTL" run --cwd "$TARGET_CWD"

# 提 MR 前严格预审（已获提交授权时先本地 git commit -F 不推送，默认走 models.json 的 pre_mr 档位双路独立盲审 + 中立对抗 Arbiter + 8 项条件猎杀透镜 + commit 门禁；可用 --pre-mr-mode auto|dual|single 覆盖）
python3 "$CTL" run \
  --cwd "$TARGET_CWD" \
  --base-ref "origin/<target_branch>" \
  --commit-msg-file /tmp/commit_msg.txt \
  --review-profile pre-mr
```
（需要显式换模型可加 `--model <id>`。）
- **Pre-flight 与防空转巡检**：`pre-mr` 发起前自动执行秒级模型档位预检（`models.json` 不合格立即阻断）；`pre-mr` 双路盲审常规耗时 6~12 分钟，依赖后台命令完成事件唤醒并单次挂 `NotificationTimeoutSeconds >= 900` 兜底，**禁 `<600s` 定时轮询或反复 `status` 空转**；仅 `>15m` 超长套件用 `--async` 且查态间隔 `>= 600s`；纯只读检索/探索 Subagent 显式指定 `Model="flash"`（禁默认 `inherit`）。

### 4. 结果收敛与熔断
- **`PASS`**：脚本自动标记需求 `status: passed`；输出精简交付摘要（需求文件、改动资产、验证退出码/计数、非空 `agent_assumptions`、审查报告路径），**严禁对已绿 Diff 自动追加精简/重构 pass**（重构须作为用户新请求切片重跑 `run`）。未获授权不执行额外 Git 写操作。
- **`FAIL`**：先看 `failure_kind`、`failure_signature` 与 `report_path`：
  - `setup_or_env_error`：修命令/环境，不改业务代码；
  - `scope_violation`：撤回或迁回越界改动，严禁自行放宽 `allowed_paths`（确需扩权先获用户确认再走 `update-scope`）；
  - `mock_only_verification`：补齐真实数据源/端到端实测命令与证据，不得用 Mock 冒充通过；
  - 连续两次相同 `failure_signature`：立即熔断停机并汇报；
  - 第 2 轮代码修复前必须执行一句 **`Attack the Premise`**（正面质疑并核查第 1 轮修复暗含的共享前提）；
  - 最多自动返修 **2 轮**，超限或 `BLOCKED` 立即停止并汇报真实阻碍；
  - **静态 `deny` 一次交代**：若工具层返回 `Matches user-configured deny rule`，属客户端静态策略拦截（对话口头授权无法覆盖），首次命中即停手并一次性给出干净可复制的最小终端命令块，禁止重复试探造成二次往返。
