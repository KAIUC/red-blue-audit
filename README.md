# red-blue-audit

面向 AI 编程助手的**通用跨窗口双 Agent 红蓝对抗审查技能（Agent Skill）**——通过「异构双模型零锚定盲审 → 去偏见交叉对抗收敛 → 外科手术式改码 → 改后聚焦复验闭环」，系统性消除单模型盲区、谄媚认账与改后回归风险。

> **纯手动三窗口模式 100% 零依赖开箱即用**；内置脚本零第三方依赖（Python 3.9+ 标准库实现），自带 **143 项**自动化单元测试；参考手册按阶段/通道物理拆分为 4 份按需分片，MCP 首轮必读文档体积较拆分前净降 **51.43%**。

---

## 核心特性

- **真盲审、零泄题与真异步并行**：Agent A 与异构 Agent B 在首轮独立只读审查目标源码，仓外隔离交换目录确保目标项目零污染；MCP 通道（`codexBridge` / 只读 `opencodeBridge` `plan`）支持 `wait_seconds=0` 后台即刻起跑 B + A 同步只读预检与独立盲审，纯手动模式支持两步快发并行。
- **抗偏见、防谄媚与单票解冻权**：
  - 严格将对端输出视为不可信待核验数据（防御间接提示注入）；
  - `E1（实证/复现） > E2（精确源码链路） > E3（推断）` 证据适用范围 3 律与 YAGNI/ROI 反方压测；否定原设计前先 1 句 Steelman 还原作者意图；
  - R2 中 A 对拟合并冻结项须附「1 句合并方案摘要」并显式赋予 B **单票解冻权**，讨论状态（`FROZEN`）与实际处置（`采纳 / 驳回 / 暂缓 / 待拍板`）严格分离。
- **确定性显式 ASCII 令牌协议（零中文自然语言黑名单）**：
  - 确定性脚本只校验显式结构与 ASCII 令牌，语义真实性由异构双模型对抗核验；
  - **高/中危签收依据门槛**：仅认精确源码/符号定位（`file.py:12`、`L12`、`第12行`、`func()`）或以 `[E1-OBS]` 开头且后附 `>=6` 非空白实质实测字符；
  - **终稿变更显式授权与强制吊销**：终稿处置较最近有效双签发生变动时，仅认核对表显式依据列或 `## 用户终审修订` 非缩进具名行的 `[USER-APPROVED]` / `[RE-SIGNED]`；关联行任意位置出现 `[USER-REVOKED]` 立即强制吊销（`revoked_ids` 压倒 `override_ids`）；
  - **单行身份锚点**：R2+ 绑定 `[ID-ANCHOR] task=<slug> | stage=<stage> | round=R<k> | digest=<8位短指纹>`，彻底杜绝跨任务、跨阶段、跨轮串台。
- **统一硬门禁、分层推理与防死循环**：
  - **三通道统一四项硬门禁**：4A / MCP / 4B 共享唯一三终态（通过 / 待核实 / 不通过），保留 `35/35/15/15` 四维 100 分参考评分作辅助评价，E3 推断严禁单独作 P0；
  - **推理强度按阶段/烈度动态分层**：R1 全仓深审与高危分歧守 `xhigh`，普通中危收敛与改后聚焦复验用 `high`，少量低优签收用 `medium`（配 MCP 进展心跳治理与 R2 Delta-Only 内联切片）；
  - **防越改越乱**：设计期默认 2 轮收口（R3 熔断 `USER_DECIDE`）；改后聚焦复验**最多自动返工 2 次（`verify-v3` 封顶）**，若 `verify-v3` 仍不通过、准备进入第 3 轮返工前严格拦截交用户拍板（仅经明确指令「再修一轮」放行 `verify-v4`）。
- **4 种执行通道 + 显式快捷口令**：支持无人值守全自动 MCP 铁三角、半自动 MCP、三窗口纯手动复制以及本窗批准直改；口令包含「只出结论 / 只审不改」时自动跳过无关写码端探测并将选单收敛为 2 项，产出 `final-plan.md` 即停，绝不改码。
- **零依赖高性能工具链**：内置 `audit_state.py`（`init-info` 单进程复合初始化、`baseline.json` 外置摘要化与 `usable_for_diff` 前置分流、Git 提交间与工作区完整变更清单、状态机收敛与 `check-round` 联合校验）与 `sanitize_gate.py`（单次受控 `open()` 管道、无损字符预筛与零切片 CIDR、密钥/凭据/IP/用户路径脱敏与 UTF-8 无 BOM + strict LF 门禁）。

---

## 4 种执行通道一览

启动时输入「`红蓝对抗 <审查目标>`」或 `/red-blue-audit`，Agent 会先静默探测本机可用 MCP 能力并展示选单（可通过环境变量 `RED_BLUE_AUDIT_MODE` 设默认偏好，用户当次显式口令始终最高优先且绝不解除只读限制）：

| 模式 | 适用环境 | 流程简述 |
| :--- | :--- | :--- |
| **1. 三端全自动 MCP 铁三角** | 挂载 `codexBridge` + `opencodeBridge` | A 与 Codex(B) 真并行盲审与对抗定稿 → OpenCode(`build`) 自动改码并自测全绿 → A+Codex 全新只读会话并行复验（最多自动返工 2 次，`verify-v3` 封顶） |
| **2. 半自动 MCP 审 + 主窗口改码** | 挂载 `codexBridge` 或 `opencodeBridge` 之一 | A 与 MCP 只读 B（支持 `codexBridge` 或只读 `opencodeBridge` `plan` 并行）对抗定稿 → 一键输出「主窗口实施提示词」由主窗口改码 → 改后双端并行盲验 |
| **3. 三窗口纯手动一键复制（通用零依赖）** | **任意 AI 客户端 / 网页端** | 侧边窗 A + 外部异构端 B 两步快发盲审对抗 → 主窗口按终审方案改码 → 改后双端盲验与再对抗 |
| **4. 本窗口审查并在批准后直接修改** | 单窗口闭环 | 对抗收敛落盘 `final-plan.md` 后硬停顿，仅在明确发出「在本窗口直接修改」指令后解锁通道 4B 实施 |

> **快捷口令**：消息中包含「`只出结论`」「`只审不改`」「`仅审查不改码`」时，即使选择模式 1，也在落盘 `final-plan.md` 后立即收口，绝不调用改码端。

---

## 工作流闭环

```mermaid
flowchart LR
    S0["启动选单 / init-info 基线外置与前置分流"] --> R1["R1 双端独立盲审（MCP 真并行 / 手动两步快发）"]
    R1 --> R2["R2+ 结构化签收与去偏见对抗（R3 熔断）"]
    R2 --> FP["落盘终审方案 final-plan.md + ledger-check 显式令牌核验"]
    FP -->|"只出结论 / 只审不改"| END0["交付方案收口"]
    FP --> EXEC["改码落地 + 自测全绿硬门禁"]
    EXEC --> V1["verify-v1 全新会话双端聚焦盲验（仅查真变更与调用链）"]
    V1 -->|"满足四项硬门禁（0 阻断）"| DONE["结案输出完成标记"]
    V1 -->|"不通过"| FIX1["第 1 轮自动返工 -> verify-v2"]
    FIX1 -->|"满足四项硬门禁"| DONE
    FIX1 -->|"仍不通过"| FIX2["第 2 轮自动返工 -> verify-v3"]
    FIX2 -->|"满足四项硬门禁"| DONE
    FIX2 -->|"verify-v3 仍不通过"| HUMAN["严格熔断交用户拍板（再修一轮放行 verify-v4 / 豁免 / 回滚）"]
```

---

## 目录结构

```text
red-blue-audit/
├── SKILL.md                                  # 技能精简路由内核与四阶段执行协议（SSOT）
├── references/
│   ├── templates-debate.md                   # 阶段 1–3 核心模板：轻量 00-task、R1/R2 增量提示词、签收表与 final-plan 骨架
│   ├── channel-mcp.md                        # 4 类正交视角库、MCP 铁三角/半自动协议、分层推理与进展心跳治理
│   ├── templates-manual-handoff.md           # 按需加载：仅手动/半自动及模式 4 转主窗口的主窗口实施/拍板/盲验模板
│   └── channel-cli.md                        # 按需加载：仅用户显式要求本机异构 CLI 隔离只读中继时读取
├── scripts/
│   ├── audit_state.py                        # 零依赖状态机：init-info、基线外置与漂移清单、锚点校验、显式令牌账本与 check-round
│   └── sanitize_gate.py                      # 零依赖脱敏与编码门禁：单次 open() 管道、字符预筛、凭据/IP/用户路径扫描 + UTF-8 无 BOM + LF
└── tests/
    ├── test_audit_state.py                   # audit_state.py 单元测试（含实时模板显式令牌契约回归）
    └── test_sanitize_gate.py                 # sanitize_gate.py 单元测试（含单次 open 与 ReDoS 线性回归）
```

---

## 安装与配置

### 1. 安装到 Agent Skill 目录

将本仓库克隆到你的 AI 编程助手自定义技能目录（按所用客户端任选其一）：

```bash
# 例如 Antigravity 自定义技能目录
git clone https://github.com/KAIUC/red-blue-audit.git ~/.gemini/config/skills-custom/red-blue-audit

# 或通用 .agents 技能目录
git clone https://github.com/KAIUC/red-blue-audit.git ~/.agents/skills/red-blue-audit
```

### 2. 自定义仓外交换目录（可选）

为保证审查产物与目标项目物理隔离，脚本按以下优先级自动解析 `<EXCHANGE_ROOT>`：

1. 环境变量 `RED_BLUE_AUDIT_ROOT`（需可写且不位于目标仓库内）
2. 目标项目所在 Git 仓库父目录的 `audit-exchange/`
3. 非 Git 目标目录父目录的 `audit-exchange/`
4. `~/.gemini/audit-exchange/`

如需固定存放到自定义目录，设置环境变量即可（例如在 PowerShell 或 Shell 配置中设置 `RED_BLUE_AUDIT_ROOT`）。

### 3. 触发方式

在对话开头输入以下任一形式即可触发（日常编码与普通提问不会误触发）：

- `红蓝对抗 审查当前项目有没有潜在 Bug 和边界隐患`
- `红蓝对抗 只出结论 审查 auth 模块鉴权边界`
- `/red-blue-audit`

---

## 内置脚本与本地验证

所有脚本均使用 Python 3.9+ 标准库，建议加上 `-B` 参数避免生成 `.pyc` 文件：

```bash
# 1. 运行全量单元测试（143 项用例）
python -B -W default -m unittest discover -s tests -v

# 2. 对规则与文档运行脱敏与编码门禁（严格 UTF-8 无 BOM + LF）
python -B scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references

# 3. 单进程复合初始化（同返仓外根目录、slug、完整基线与轻量摘要）
python -B scripts/audit_state.py init-info --target "<TARGET_PROJECT>" --project "<proj>" --task "<task>"

# 4. 校验交换目录状态、身份锚点与稳定 ID 账本（支持单进程联合检查）
python -B scripts/audit_state.py check-round "<EXCHANGE_DIR>" --expected-round 2
python -B scripts/audit_state.py ledger-check "<EXCHANGE_DIR>"
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
