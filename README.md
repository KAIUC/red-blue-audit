# red-blue-audit

面向 AI 编程助手的**通用跨窗口双 Agent 红蓝对抗审查技能（Agent Skill）**——通过「异构双模型零锚定盲审 → 去偏见交叉对抗收敛 → 外科手术式改码 → 改后聚焦复验闭环」，系统性消除单模型盲区、谄媚认账与改后回归风险。

> **纯手动三窗口模式 100% 零依赖开箱即用**；内置脚本零第三方依赖（Python 3.9+ 标准库实现），自带 126 项自动化单元测试。

---

## 核心特性

- **真盲审、零泄题**：Agent A 与异构 Agent B 在首轮独立只读审查目标源码，仓外隔离交换目录确保目标项目零污染；MCP 模式下支持双端真异步并行起跑（`wait_seconds=0` 后台派 B + A 同步自审）。
- **抗偏见、防谄媚与跨 Agent 安全边界**：
  - 严格将对端输出视为不可信待核验数据（防御间接提示注入）；
  - `E1（实证/复现） > E2（精确源码链路） > E3（推断）` 证据压制，高/中危改口必须附源码或 E1 依据，否定原设计前必须先 1 句 Steelman 还原作者意图；
  - 稳定 ID 账本（`A-01...` / `B-01...`）全程追踪，杜绝静默丢单。
- **高效率、防死循环与务实放行**：
  - **90 分务实放行**：仅存在 P0 阻断项（方案漏改、真实主流程 Bug/崩溃、高危安全/脱敏漏报、既有单测/核心保护点回归）才拦截返工；0 阻断且综合 ≥ 90 分直接签出结案，非阻断低优/极端理论边角统一记入「剩余风险备忘」；
  - **去噪与聚焦**：禁止为凑数构造极端底层 mock/理论边角；R1 若高/中危已达成一致且仅剩零星低优单方建议，直接跳过 R2 定稿；改后复验仅聚焦改动文件及直接调用链，禁止全仓扩面；
  - **防越改越乱**：设计期默认 2 轮收口（R3 熔断）；改后复验最多自动返工 1 次（`verify-v2` 封顶，若仍查出 P0 阻断则严格拦截交人类拍板）；改码端要求自测全绿才许交卷。
- **4 种执行通道 + 显式快捷口令**：支持无人值守全自动 MCP 铁三角、半自动 MCP、三窗口纯手动复制以及本窗批准直改；口令包含「只出结论 / 只审不改」时仅产出终审方案 `final-plan.md` 即停，绝不改码。
- **零依赖确定性工具链**：内置 `audit_state.py`（仓外目录解析、Git/非 Git SHA-256 基线漂移校验、轮次与签收判定、ID 账本覆盖校验）与 `sanitize_gate.py`（密钥/凭据/IP/用户路径脱敏与 UTF-8 无 BOM + LF 编码门禁）。

---

## 4 种执行通道一览

启动时输入「`红蓝对抗 <审查目标>`」或 `/red-blue-audit`，Agent 会先静默探测本机可用 MCP 能力并展示选单：

| 模式 | 适用环境 | 流程简述 |
| :--- | :--- | :--- |
| **1. 三端全自动 MCP 铁三角** | 挂载 `codexBridge` + `opencodeBridge` | A 与 Codex(B) 真并行盲审与对抗定稿 → OpenCode(`build`) 自动改码并自测全绿 → A+Codex 真并行复验（最多自动返工 1 次） |
| **2. 半自动 MCP 审 + 主窗口改码** | 挂载 `codexBridge` 或 `opencodeBridge` 之一 | A 与 MCP 只读 B 对抗定稿 → 一键输出「主窗口实施提示词」由主窗口改码 → 改后双端并行盲验 |
| **3. 三窗口纯手动一键复制（通用零依赖）** | **任意 AI 客户端 / 网页端** | 侧边窗 A + 外部异构端 B 盲审对抗 → 主窗口按终审方案改码 → 改后双端盲验与再对抗 |
| **4. 本窗口审查并在批准后直接修改** | 单窗口闭环 | 对抗收敛落盘 `final-plan.md` 后硬停顿，仅在明确发出「在本窗口直接修改」指令后由当前窗口实施 |

> **快捷口令**：消息中包含「`只出结论`」「`只审不改`」「`仅审查不改码`」时，即使选择模式 1，也在落盘 `final-plan.md` 后立即收口，绝不调用改码端。

---

## 工作流闭环

```mermaid
flowchart LR
    S0["启动选单 / 基线建单 00-task.md"] --> R1["R1 双端独立盲审（MCP 真并行 / 手动并跑）"]
    R1 --> R2["R2+ 去偏见对抗收敛（高/中危零分歧，R3 熔断）"]
    R2 --> FP["落盘终审方案 final-plan.md"]
    FP -->|"只出结论 / 只审不改"| END0["交付方案收口"]
    FP --> EXEC["改码落地 + 自测全绿硬门禁"]
    EXEC --> V1["verify-v1 双端聚焦盲验（仅查改动与调用链）"]
    V1 -->|"0 P0 阻断且 >= 90 分"| DONE["结案输出完成标记"]
    V1 -->|"存在 P0 阻断"| FIX["对抗收敛修正方案 -> 返工 1 次"]
    FIX --> V2["verify-v2 双端聚焦终验"]
    V2 -->|"0 P0 阻断且 >= 90 分"| DONE
    V2 -->|"仍有 P0 阻断"| HUMAN["严格拦截交用户拍板（继续 / 回滚）"]
```

---

## 目录结构

```text
red-blue-audit/
├── SKILL.md                      # 技能总控规则与四阶段执行协议（SSOT）
├── references/
│   ├── lenses-and-cli.md         # 4 类正交审查视角、MCP 铁三角协议与本机 CLI 隔离包装
│   └── prompt-templates.md       # 任务单、R1/R2+ 对抗、主窗口实施/修正/拍板与改后盲验模板
├── scripts/
│   ├── audit_state.py            # 零依赖状态机：仓外根解析、基线指纹、漂移检测、签收与 ID 账本校验
│   └── sanitize_gate.py          # 零依赖脱敏与编码门禁：防泄漏凭据/IP/用户路径 + UTF-8 无 BOM + LF
└── tests/
    ├── test_audit_state.py       # audit_state.py 单元测试
    └── test_sanitize_gate.py     # sanitize_gate.py 单元测试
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
# 1. 运行全量单元测试（126 项用例）
python -B -W default -m unittest discover -s tests -v

# 2. 对规则与文档运行脱敏与编码门禁（严格 UTF-8 无 BOM + LF）
python -B scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references

# 3. 探测目标项目的仓外交换根目录与基线指纹
python -B scripts/audit_state.py resolve-root --target "<TARGET_PROJECT>"
python -B scripts/audit_state.py baseline "<TARGET_PROJECT>"

# 4. 校验交换目录状态与稳定 ID 账本覆盖率
python -B scripts/audit_state.py status "<EXCHANGE_DIR>"
python -B scripts/audit_state.py ledger-check "<EXCHANGE_DIR>"
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
