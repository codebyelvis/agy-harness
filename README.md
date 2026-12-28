# AGY Harness 2.0 (`agy-harness`)

面向前沿强推理模型（如 Gemini 4 Neon / Carbon、Claude Opus 等）的 **Antigravity (AGY) 极简工程治理框架**。

核心理念：**规则做减法、门禁进代码、能力按需正交加载、本机私有配置零侵入解耦**。融合了上下文预算硬上限（`GEMINI.md <= 3,500 B`）、L0 `PreToolUse` + `Stop` 机械门禁、受控无头只读审查沙箱、双路盲审 + 中立对抗 Arbiter `pre-mr` 路由、单指标基准寻优循环（`metric-loop`）、多代理并行一手深研（`deep-research`）与零爆窗跨窗接力体系。

---

## 核心特性

- **L1 极简宪法与硬字节门禁**：[templates/GEMINI.md](templates/GEMINI.md) 常驻规则由 `check_harness.py` 强制限制在 `≤ 3,500 B`（当前模板约 `3.0 KB`），同错出现两次即下沉为代码/单测/L0 Hook，杜绝 Markdown 规则膨胀。
- **L0 机械门禁与只读审查沙箱**：
  - [bin/agy-readonly-review](bin/agy-readonly-review) + [hooks/readonly-review-guard.sh](hooks/readonly-review-guard.sh) + [agents/readonly-reviewer.md](agents/readonly-reviewer.md)：内置 `PINNED_SHA256` 完整性校验、工作区防阴影扫描、默认拒绝工具白名单、`Untrusted Data Boundary` 防 Prompt 注入、`models.json` 实时热加载与限流自动 `fallback`。
  - [hooks/harness-guard.py](hooks/harness-guard.py) + [hooks/git-pre-push-guard.py](hooks/git-pre-push-guard.py) + [scripts/pre_mr_override.py](scripts/pre_mr_override.py)：覆盖 `PreToolUse`、Git 原生 `pre-push` 与扁平 `Stop`（`--event stop`）——内置 `scope-locks/`、`approvals/`、`keys/` 与 `pre-push` 防篡改保护及“悬空冒号 `NO_TOOL_CALL`”单次续写守卫，并通过 `harness-policy.json` 按需启用受保护仓库禁写、知识库防跨写、构建工具基线、废弃命令拦截与**全入口 `pre_mr_receipt_gate` 交付门禁**（6 元组正式异构双路收据校验、v3 跨 HEAD FAIL 账本、已过 `pre-mr PASS` 大单直通不二次卡行数、以及 Ed25519 同提交 SHA 15 分钟交付链紧急审批）。
- **5 槽位正交核心 Skill（按需加载）**：
  - [`autoloop`](skills/autoloop/SKILL.md)：一键需求到验收全自动闭环（内置 `Bias-to-Execute` 与 5 条硬红线，与 [`openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate) 的双路盲审 + 对抗 Arbiter `pre-mr` 及 8 项条件猎杀透镜无缝衔接）。
  - **Track 3 变更门禁（二选一互斥）**：推荐通过 `install.py --openspec-repo <path>` 以干净 4 项软链包装挂载完整 [`openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate) v2.0（写码前独立只读 Proposal Review、Pre-Mortem、持久契约树与批内 RED→GREEN）；未克隆外部仓库时默认开箱挂载内置轻量 [`spec-lite`](skills/spec-lite/SKILL.md)（Anchor-at-Ends 四硬锚点对齐）。
  - [`deep-probe`](skills/deep-probe/SKILL.md)：面向前沿模型的 4 种高杠杆进攻模式（`reframe` / `state-adversary` / `spike & metric-loop` + `/goal` 模板 / `debt-purge`）。
  - [`deep-research`](skills/deep-research/SKILL.md)：改编自 Google Gemini `demolab` v1.0.0 的简体中文并行一手深研工作流（3~5 正交视角、8~12 步硬预算、一手源强核、终止掉队慢任务）。
  - [`handoff-new-window`](skills/handoff-new-window/SKILL.md)：极简跨窗接力（含分支/`HEAD`/SHA-256 写归属避让）与 `extract_session_tail.py` 零爆窗崩溃/配额抢救。
- **动态路由与编排分流**：[config/models.json](config/models.json) 单一真源管理 `fast` / `fast_escalated` / `pre_mr` / `fallback` / `manual_default`（及可选 `pre_mr_reviewer` / `pre_mr_arbiter`，默认零 Opus Neon 分层路由），[docs/rules-reference.md](docs/rules-reference.md) 提供模型档位推荐、Track 3 变更门禁（`#openspec`）与 `/autoloop` vs `/swarm` + 独立 `@verifier` 选型指南。
- **自检、SIM 决策复用、缺陷级评测与隐私工具链**：零第三方依赖（纯 Python 3 标准库），开箱运行 `check_harness.py`（含 `docs/SIM.md` 尝试记忆与规则退役门禁）、`sim_lookup.py`（只读 `<1s` / `≤1,200` 字符预算的 SIM 检索与跨模型 CRSI 决策复用 CLI）、`review_bench.py`（防词法作弊的 Pre-MR 缺陷级 Golden 召回、Reviewer/Arbiter 角色归因与 `--rescore-dir` 离线复算）、`check_privacy.py`、`ablation_bench.py --record-sim` 与完整 `unittest` 回归套件。

---

## 目录结构

```text
agy-harness/
├── templates/
│   ├── GEMINI.md                     # L1 全局宪法模板（<= 3,500 B）
│   └── AGENTS.md                     # CLI/App 共享运行时纪律（含长任务监控与不可信数据红线）
├── config/
│   ├── models.json                   # 单一审查模型路由真源（默认零 Opus Neon 分层路由）
│   ├── readonly-review-settings.json # 无头只读审查权限基线
│   ├── hooks.example.json            # PreToolUse + 扁平 Stop Hook 注册模板
│   └── harness-policy.example.json   # 可选本机 L0 策略模板（含 protected_repos.forbidden_dirs）
├── agents/
│   └── readonly-reviewer.md          # 独立只读审查员（含 Untrusted Data Boundary）
├── bin/
│   └── agy-readonly-review           # 受控无头只读审查启动器
├── hooks/
│   ├── readonly-review-guard.sh      # 默认拒绝白名单 Hook
│   ├── harness-guard.py              # 策略驱动 L0 PreToolUse + Stop 全入口交付门禁
│   └── git-pre-push-guard.py         # 复用 L0 门禁逻辑的 Git 原生 pre-push Hook 引擎
├── skills/
│   ├── autoloop/SKILL.md
│   ├── spec-lite/SKILL.md            # Track 3 独立轻量回退（可通过 --openspec-repo 切换完整版）
│   ├── deep-probe/SKILL.md
│   ├── deep-research/SKILL.md
│   └── handoff-new-window/
│       ├── SKILL.md
│       └── scripts/extract_session_tail.py
├── docs/
│   ├── SIM.md                        # 轻量自进化尝试记忆账本（按根因记录 attempts/provenance/退役依据）
│   ├── architecture.md               # 三层架构与演进设计
│   └── rules-reference.md            # 按需加载场景细则（#review/#delivery/#commit/#autoloop/#openspec/#sim/#overlay）
├── scripts/
│   ├── install.py                    # 一键安装/刷新工具（不覆盖已有私有配置）
│   ├── check_harness.py              # 机械门禁与字节预算自检
│   ├── check_privacy.py              # 公共仓防隐私/内网泄露扫描
│   ├── pre_mr_override.py            # Ed25519 签名同提交 SHA 交付链紧急审批 CLI
│   ├── review_bench.py               # Pre-MR 缺陷级 Golden 评测、角色归因与离线 --rescore-dir 复算
│   ├── sim_lookup.py                 # 只读 SIM 检索与跨模型 CRSI 决策复用 CLI（<=3 条、<=1,200 字符、<1s）
│   └── ablation_bench.py             # 三臂规则消融基准测试
└── tests/
    └── test_harness.py               # 全量行为与端到端安装测试
```

---

## 快速开始

### 1. 克隆并先运行仓库自检与测试

```bash
git clone https://github.com/codebyelvis/agy-harness.git
cd agy-harness

python3 scripts/check_harness.py --repo-check
python3 scripts/check_privacy.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 2. 一键部署到本机 `~/.gemini/`（安全不覆盖已有私有配置）

先用 `--dry-run` 预览所有写入与软链动作：

```bash
python3 scripts/install.py --dry-run
```

确认无误后执行安装（默认保留你已有的 `~/.gemini/GEMINI.md`、`models.json`、`harness-policy.json`，并将 `readonly-review-guard` 与 `harness-guard` 安全合并进 `~/.gemini/config/hooks.json`）：

```bash
python3 scripts/install.py
```

如需同时挂载完整 [`openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate) v2.0（创建干净 4 项软链包装、自动卸下重叠 `spec-lite` 并部署 `/autoloop` 脚本与 `review-hunt.md`）、生成可选 L0 策略模板，并将 `deep-research` 同步挂载至 `~/.agents/skills/`：

```bash
python3 scripts/install.py --openspec-repo ../openspec-change-gate --with-policy --link-agents-shared
```

（后续无参运行 `python3 scripts/install.py` 刷新会自动保留已挂载的 `openspec-change-gate`；如需显式切回独立轻量 `spec-lite`，执行 `python3 scripts/install.py --use-spec-lite`。）

部署完成后验证本机运行态门禁：

```bash
python3 scripts/check_harness.py
```

> **测试隔离安装**：你可以传 `--home /tmp/agy-sandbox` 将整套 Harness 装进临时目录演练，零触碰你真实的 `$HOME`。

---

## 本机私有扩展（Local Overlay）

开源主干严禁出现公司内网、私有项目名、本机用户名绝对路径或个人密钥。你的团队/个人规则通过以下两个本机文件扩展（已被 `.gitignore` 排除）：

1. **`~/.gemini/harness/config/harness-policy.json`**：参考 [config/harness-policy.example.json](config/harness-policy.example.json) 配置受保护源码仓、知识库防跨写、强制构建工具参数或禁调命令。
2. **`~/.gemini/harness/local/overlay.md`**：放置团队专属细则，在 `~/.gemini/GEMINI.md` 的按需场景表保留 1 行索引即可。

### 桌面端长上下文与合规使用建议

长上下文任务优先固定模型，减少规划与执行之间的模型切换；常驻 MCP 仅保留当前任务需要的服务。耗时较长的构建或回归可在独立终端执行，结束后按需提供结果与原始日志路径。仅使用官方客户端与受控配置，不提取 OAuth 凭据、不接入第三方转发网关、不使用空请求保活。

如果你有意修改了 `readonly-reviewer.md`、`readonly-review-settings.json` 或 `readonly-review-guard.sh`，可运行以下命令刷新完整性钉扎并复检：

```bash
python3 scripts/install.py --refresh-pins
python3 scripts/check_harness.py
```

---

## 致谢与生态融合

本项目综合实践并融合了社区与一线工程体系的关键思想：

- **Philipp Schmid / Google Gemini**：极简用户级上下文工程、长任务监控与 `~500k` 输出限流、[`google-gemini/demolab`](https://github.com/google-gemini/demolab) `deep-research` 并行一手深研工作流（Apache-2.0）、`Untrusted Data Boundary` 防注入边界、单指标 `Optimization Loop` 与 `/swarm` 异构 `@verifier` 范式。
- **OpenSpec**：契约驱动变更门禁与 `/autoloop` 机械闭环引擎（配套实现见 [`codebyelvis/openspec-change-gate`](https://github.com/codebyelvis/openspec-change-gate)）。

## License

本项目主体代码与文档采用 [MIT License](LICENSE)；[skills/deep-research/SKILL.md](skills/deep-research/SKILL.md) 改编自 Google Gemini `demolab` 并沿用 Apache License 2.0（完整许可证见 [skills/deep-research/LICENSE](skills/deep-research/LICENSE)，第三方声明见 [NOTICE](NOTICE)）。
