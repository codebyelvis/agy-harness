---
name: handoff-new-window
description: 极简跨窗口/跨端接力与崩溃会话抢救。支持：(1) 单账本快照 HANDOFF.md + ≤12 行冷启动 Prompt；(2) 新窗口严格验快照后按影响面分层冻结/续跑；(3) 历史 session-id 通过 extract_session_tail.py 惰性零爆窗抢救。触发词：新开窗口继续、这个会话要结束了、先写 HANDOFF.md、交接、续跑、上下文太重、handoff、接力 session。
---

# `handoff-new-window` — 极简跨窗接力与崩溃抢救

只传高价值状态事实，`HANDOFF.md` 是唯一详版真源；机械采集、校验与会话尾提取全部走 `<skill-dir>/scripts/` 零依赖脚本。

## 模式与授权边界（三模式）

| 模式 | Sender 停写范围 | Receiver 权限 |
| --- | --- | --- |
| `全权接力` | 停写全部移交文件 | 已授权范围 |
| `局部拆单` | 仅停写支线移交文件，保留主线 | 已授权支线 |
| `只读把关` | 无（保留执行权、不停写） | 固定 `write_authorized=no` |

- **只读把关**：聚焦待裁决点、候选方案、关键文件与行号证据并标明审查基线（`HEAD` / diff），可省略可写文件 SHA 表；Receiver 仅返回发现、证据与建议，不改文件、不提交、不替 Sender 执行。
- **通用治理红线**：上游任务存在待审批、待绑定或只读限制时交接不得扩权；生成交接包或 Prompt 永不推导为执行已授权；独立审查的角色、目的与结果权限按适用项目/宿主规则继承，严禁预填 `PASS`。

## 一、创建交接包（Sender）

1. **事实回验优于记忆**：长会话或经历 `/compact`（压缩）后，写入前须对照当前 `git diff` / `git log` / 测试报告或看板原文核验定案、已完成项、计数与行号；未复核推断显式标 `[待复核]`，禁当定案传递。
2. **生成单账本快照**：对执行权移交模式运行（不靠 `git status` 猜测同事归属）：
   ```bash
   python3 -B <skill-dir>/scripts/handoff_snapshot.py snapshot --repo <repo-or-wt> [--writable <abs-file> ...]
   ```
   将输出的 `<!-- handoff-snapshot:v1 -->` ... `<!-- /handoff-snapshot -->` 原样嵌入正文，仅补填 `Intent` 与未声明脏文件的避让归属依据（未知一律标 `归属未知`）；不另造 JSON/YAML 双账本。
3. **落盘与体量预算**：
   - 优先遵守项目/宿主规则（无约定时调 `handoff_snapshot.py allocate-path --dir <agent-home>/handoffs --topic <slug>` 防同分钟覆盖，写完后调 `handoff_snapshot.py link-latest <file>` 原子替换 symlink `latest.md`；外部工作台交接包不覆写全局 `latest.md`）。
   - 建议 `≤ 120 行 / ≤ 8 KB`（复杂多 MR `≤ 12 KB`），**引用优于复抄**：已有 `specs/`、`plan`、`req`、`report.md` 只引绝对路径与一句话状态。保留 5 节：
     1. **元数据与模式**：模式、`write_authorized: yes|no`、活跃运行态锚点（`req`/审批状态/在审 MR 静默窗/原窗交叉 Review ID，有则填）、停写声明。
     2. **核心目标与防返工双栏**：已对齐定案（附重开条件）+ 已排除死胡同（失败现象、实测证据与正确方向）。
     3. **写归属与避让**：内嵌 `handoff-snapshot:v1` 表格 + 只读参考文件 + 避让文件（严禁修改/格式化/暂存/回滚）。
     4. **进展与唯一 `next_action`**：已完成清单（不重复做）、当前卡点、接手第 1 步精确动作。
     5. **验证与收尾**：已跑验证及计数、接收端必跑命令、适用独立审查要求。
4. **聊天框双交付（≤12 行冷启动块，不重复全文）**：
   先说明落盘路径、模式、`write_authorized`、已停写范围，提示“生成 Prompt 不代表接收端已接管”；再附可复制代码块，与正文权限/路径/模式严格同构：
   首行固定写短标题 `<业务主题>·<当前动作> #<Issue号>`（`≤14` 个汉字、纯中文业务名词前置、编号置底，禁 `GL`/`Bugfix`/`OpenSpec` 等泛词与首行 `@文件`，让新窗口首轮自动生成高辨识度会话名） → 先读 `<abs-handoff-path>` → 跑 `handoff_snapshot.py verify` 核验快照与避让清单 → 仅在 `write_authorized=yes` 且上游授权满足且目标文件通过核验时直接执行 `next_action` → 遵守定案、死胡同与必跑验证命令。
5. 移交后立即按模式停止写入对应文件。

## 二、新窗口接手（Receiver）

1. **显式路径禁回退**：优先读用户给出的显式绝对路径（**不存在直接报错停止，严禁回退 `latest.md`**）；无指定路径时再读项目约定或 `latest.md`。
2. **首改前必验快照**：对含快照块的交接包运行：
   ```bash
   python3 -B <skill-dir>/scripts/handoff_snapshot.py verify <abs-handoff-path>
   ```
   按影响面分层冻结，绝不盲改：
   - `INVALID`（`rc=2`）或权限/上游审批不明 → 冻结全部写入并报告；
   - Worktree 路径/分支/`HEAD` 漂移 → 冻结对应整仓；
   - 单文件 SHA-256 漂移或 `non-existent` 突现 → 仅冻结该文件及依赖操作；
   - 新出现的未声明脏文件 → 自动加入避让范围；
   - 仅可写入通过核验且独立于漂移项的已授权文件。
3. 尊重已对齐定案与死胡同；满足 `write_authorized=yes`、上游授权与目标核验时直接执行 `next_action`，不重复确认。

## 三、原始 `<session-id>` 崩溃/配额抢救（Cold-Takeover）

1. **硬禁令**：**严禁直接 `read_file` 读取原始 `.jsonl` 日志**（易含数 MB Base64/签名致爆窗）；**严禁先跑全盘 `find`**；跳过 `mtime` 早于会话 `last_timestamp` 的陈旧仓内 `HANDOFF.md`。
2. **首步有界提取**（默认支持 Pi、Claude、AGY App/CLI/IDE；`--source auto` 仅对完整 UUID 惰性兜底 Codex 多账号目录，短前缀传 `--source codex`）：
   ```bash
   python3 -B <skill-dir>/scripts/extract_session_tail.py "<session-id>" --cwd "<repo-root>"
   ```
   未记 UUID 时改用 `--list-recent 5 --cwd "<repo-root>"`（默认限当前目录且脱敏，跨项目显式加 `--all-projects`）。
3. **证据分级与不扩权**：按 `observed_modified_paths`（工具回执确认成功）与 `attempted_modified_paths`（未确认）对照实时 `git status --short`，未确认归属脏文件一律避让；历史日志永不单独授予写权限，仅继承明确已获授权。
4. **配额感知路由**：若 `quota_exhausted: true`，后续独立审查切至未受限模型或宿主配置的 `fallback` / 可复制审查 Prompt。

## 四、切窗时机与轻量约定

- 最佳切窗点：① 调研/方案定案后准备写码前；② 经历压缩或上下文变重、将切新子阶段前；③ 切换高低推理档位前。
- 切窗属轻量只读快照与落盘动作，不走重型方案流程。
