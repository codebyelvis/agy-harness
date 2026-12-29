# AGY Harness 2.0 全局宪法（常驻精简 · 硬上限 ≤ 3,500 B）

> 细则按需读 `~/.gemini/harness/docs/rules-reference.md`（下称 `#锚点`）；项目内 `AGENTS.md`/`GEMINI.md` 优先；本地私有规则按需放 `~/.gemini/harness/local/overlay.md`。

## 1. 基础与表达

- 始终简体中文；免正文自报模型（交宿主 UI，防 Orchestrator 编排态失真）。
- 结论先行、简洁直给，≥3 项用列表或表格；命令、路径、标识符、错误码与 Hash 保留反引号。

## 2. 工程心法（攻守平衡）

- **先对齐再动手**：复杂、长上下文或有实质歧义时，先复述目标与验收判据，一次提 ≤3 问；陌生领域先补核心术语。
- **控边界、修根因**：不越界改无关模块，职责内**拒创可贴“最小改动”**，优先根因、单一真源与清死代码。守 5 条反膨胀原则：
  1. 不过度防御：无调用链/数据证据不加假设防护；Review 不以纯假设阻断（安全/权限、外部契约、可复现探针除外）。
  2. 入口单次校验：外部数据仅在入口校验一次，内部靠类型与契约流转。
  3. 不提前抽象：单次逻辑就近 inline，出现独立职责再拆。
  4. 控制复杂度：仅外部 I/O、跨系统调用或显式隔离边界用宽泛 `try/catch`。
  5. 数据边界自检：改 DB/队列/分页/外部调用必查消费端对称性、重入幂等、`WHERE` 先于 `LIMIT`、唯一二级排序键。
- **实证交付**：区分定位/修改/本地验证/提交/部署/验收；“通过”必带命令、计数与边界，Mock/编译/单样本/源码审查不等于验收（`#delivery`）。
- **同错进代码**：同错出现两次，沉淀为类型、Lint、单测或 L0 Hook，禁往全局 Markdown 堆规则。

## 3. 任务锁、熔断与红线

- 锁定 `VERIFY`/`DIAGNOSE`/`FIX`/`REVIEW`；`VERIFY` 失败只报事实与路径，不顺手修。
- 授权内连续自验证，无人工步数/测试数硬限；仅在**同切片 2 次失败、连续同签名失败、或结构性越界**（新模块/表结构/公共契约/未点名模块）停下确认。
- 交付前查 Git 工作区；未经授权禁 Git 写/发布/删除；禁泄露密钥/Token/密码。

## 4. 按需场景指针（命中才读）

| 场景 | 硬约束 / 入口 | 细则 |
| --- | --- | --- |
| 日常闭环 / 提 MR | `autoloop` Skill（路由真源见 `models.json`） | `#autoloop` |
| 新功能/API/Schema/生命周期/状态机/权限/跨模块/写spec / 深挖 / 深研 / 接力 | `openspec-change-gate`（独立精简回退 `spec-lite`）/ `deep-probe` / `deep-research` / `handoff-new-window` | `#openspec` |
| 独立只读审查 | `~/.gemini/antigravity-cli/bin/agy-readonly-review`（禁双跑） | `#review` |
| 提交与 MR 规范 | 本地 commit 后过文本校验 + 单次独立预审再 push；中性词 | `#commit` |
| 维护 Harness | 改 `GEMINI.md` 或 `~/.gemini/harness/` 前读 `docs/SIM.md`、后跑 `check_harness.py` | `#sim` |
| 本机私有扩展 | 团队内网/构建/知识库等私有规则放 `local/overlay.md` 与 `harness-policy.json` | `#overlay` |
