---
name: handoff-new-window
description: 极简跨窗口接力与崩溃/配额耗尽会话抢救。支持：(1) 生成精简 HANDOFF.md（含分支/SHA-256 写归属避让、已对齐定案与已排除死胡同双栏）及 ≤12 行冷启动接力 Prompt；(2) 新窗口冷启动核验快照后无缝续跑；(3) 传入历史 session-id 通过 extract_session_tail.py 零爆窗抢救上下文。触发词：新开窗口继续、这个会话要结束了、先写 HANDOFF.md、交接、续跑、上下文太重、handoff、接力 session。
---

# `handoff-new-window` — 极简跨窗接力与崩溃抢救

Author: elvis

只传高价值状态事实，彻底剥离冗余法务表格与重复抄写：`HANDOFF.md` 是唯一详版真源，聊天框只给 ≤12 行极简冷启动索引 Prompt。

## 一、创建交接包（Sender）

1. **采集仓库快照**：在 Git 仓库内执行 `git status --short`、`git rev-parse --abbrev-ref HEAD`、`git rev-parse HEAD`，对本次移交可写文件计算 `shasum -a 256`（未创建标 `non-existent`）。
2. **选择落盘路径**：
   - 优先遵守项目约定或用户指定路径（受保护业务仓按 `harness-policy.json` 落盘至外部工作台）；
   - 无指定时落盘 `~/.gemini/harness/handoffs/YYYY-MM-DD-HHMM-<topic>.md` 并同步更新 `~/.gemini/harness/handoffs/latest.md`。
3. **写入精简 `HANDOFF.md`**（仅保留 5 个必要分节）：
   - **1. 元数据与模式**：模式（`全权接力` / `局部支线拆单` / `方案转交修复`）、`write_authorized: yes|no`、仓库/Worktree 路径、分支、`HEAD`、发送端已停写声明。
   - **2. 核心目标与防返工双栏**：
     - **已对齐定案（附重开条件）**：未经新证据或用户新指令不重议；
     - **已排除死胡同**：失败方案、实测现象与正确方向，防新窗口重踩。
   - **3. 写归属快照（严禁误改他窗/他人代码）**：
     - 移交可写文件（路径 + Git 状态 + SHA-256 + 计划改动）；
     - 只读参考文件；
     - **避让文件**（他窗/同事/归属未知脏文件，明确归属依据，严禁修改、格式化、暂存或回滚）。
   - **4. 进展与唯一 `next_action`**：已完成清单（不重复做）、当前卡点（如有）、接手第 1 步精确动作。
   - **5. 验证与收尾**：已跑验证及计数、接收端必跑命令、是否需要 `/autoloop` 或 `agy-readonly-review` 收口。
4. **聊天框输出极简冷启动块（≤12 行，不重复全文）**：
   给出落盘路径，附一个可直接复制的短代码块：要求新窗口先读 `<absolute-handoff-path>` -> 核对分支/`HEAD`/可写文件 SHA-256 与避让文件 -> 确认 `write_authorized` -> 直接从 `next_action` 推进，遵守已对齐定案与必跑验证命令。
5. 移交后立即停止写入已移交的可写文件。

## 二、新窗口接手（Receiver）

1. 优先读用户指定路径，其次项目约定路径，最后 `~/.gemini/harness/handoffs/latest.md`。
2. **首改前必验快照**：核对 Worktree、分支、`HEAD`、`git status --short` 与可写文件 SHA-256；若可写文件已漂移则暂停冲突文件并汇报，绝不触碰避让文件。
3. 尊重已对齐定案与死胡同记录，在 `write_authorized=yes` 且无漂移时直接执行 `next_action`，不重复确认。

## 三、原始 `<session-id>` 崩溃/配额抢救（Cold-Takeover）

当用户直接提供崩溃或配额耗尽的历史 `<session-id>` 时：
1. **严禁直接用 `read_file` 读取原始 `.jsonl` 会话日志**（易含数 MB Base64 图片与签名导致爆窗卡死）。
2. 并行运行自带脚本与 Git 状态采集：
   ```bash
   python3 -B "$HOME/.gemini/harness/skills/handoff-new-window/scripts/extract_session_tail.py" "<session-id>" --cwd "<repo-root>"
   ```
3. 将提取出的 `modified_paths` 与当前 `git status --short` 对账，未确认归属的脏文件一律列为避让文件；仅继承原会话已明确获得的授权，不扩权。
4. 若提取结果显示 `quota_exhausted: true`，独立审查时切至未受影响的模型或 `models.json` 中的 `fallback` 模型。
