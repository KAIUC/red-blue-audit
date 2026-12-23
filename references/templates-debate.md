# 阶段 1 建单与 R1 首轮模板（热路径按需加载）

> 触发时机：阶段 1 建 `00-task.md` 与 R1 报告/提示词。阶段 2 R2+、阶段 3 `final-plan.md`、施工图纸与完整 `json:rba-card` 协议见 [`templates-converge.md`](./templates-converge.md)。统一 UTF-8 无 BOM + strict LF；硬红线以 `SKILL.md` / [`protocol-details.md`](./protocol-details.md) 为准。

---

## 一、`00-task.md` 轻量任务单骨架（防泄题 + 基线摘要化）

> 完整基线存 `<EXCHANGE_DIR>/baseline.json`，可用 `init-info --write-dir "<EXCHANGE_DIR>" --write-task` 原子生成并脱敏预检。

````markdown
# 红蓝对抗审查任务单（00-task.md）

protocol=v2
审查端数：2
阶段：design
pending_publish=false
review_tier=standard
fix_used=0

- **目标项目绝对路径**：`<TARGET_PROJECT>`
- **任务标识（Slug）**：`<TASK_SLUG>`
- **交换目录绝对路径**：`<EXCHANGE_DIR>`
- **完整基线文件**：`<EXCHANGE_DIR>/baseline.json`
- **审查范围（Scope）**：`<全仓 / 指定目录 / Git Diff / 文档>`
- **正交视角（可选）**：`<通用代码 / 安全运维 / 前端 / Skill>`
- **目标核心维度（零线索）**：`<速度 / 正确性 / 可维护性>`
- **Agent A 家族**：`<AGENT_A_FAMILY>`｜**建议 Agent B 家族**：`<异构家族>`

## 本次审查目标（原样透传，禁 A 线索；敏感字面量先脱敏）

> <原样粘贴用户原始表述>

### 历史项目保护点备忘（可选；`init-info` 带入，<=8 条）

> <无则留空；防回归参考不替代源码实证；禁 A 结论；单行 <=160 字>

### 用户已确认背景与硬约束（可选，3–6 条客观边界）

> <无则留空；已拍板边界对称透传 A 与 B>

## 客观基线摘要与机械预检

```json
<粘贴 baseline_summary>
```

- **基线可用性**：`usable_for_diff=<true|false>`
- **只读机械预检**：`<命令/通过数/退出码，无则写“未执行”>`
````

---

## 二、首轮报告紧凑格式与自动通道单源规范（`r1-agent-a/b.md`）

- **自动通道单源与手动回退**：自动通道允许「**1 行自证/总表态 + 紧凑 ```` ```json:rba-card ````**」单源（`card_render.py` 按需渲染；坏卡/缺必填必阻断，禁静默零发现通过）；**手动模式 100% 保留 5 列清单与 Markdown 回退**。
- **紧凑 5 列清单**（`A-01...`/`B-01...`，`<=120` 字/条）：`编号 | 严重度 | 文件:行号 | 1 句根因 | 1 句最小改法`（高/中危先 Steelman；标 `E1/E2/E3`）。
- **体积与客观导航**：默认 `<= 8 KB`（大仓 `<= 16 KB`，禁贴大段源码）；仅共享客观元数据导航，**严禁预裁切源码正文替代独立取证**。
- **A（本窗/后台子代理）与 B 对称执行**：无真实可触发阻塞 Bug 即放行；无真阻塞 5 行签过，真阻塞 3–4 行/条；读码与 E1 合批守软上限。

---

## 三、阶段 1 → Agent B 第 1 轮盲审提示词

> 后台子代理 A 复用同等铁律 1/3 与软上限（省 B 自证行、留 3–8 行摘录带证交卷）。

````text
请你担任【Agent B（独立红蓝对抗审查专家）】，聚焦务实只读审查——**无真实可触发阻塞 Bug 即放行**，绝不凑项。

【任务信息】
- 目标项目：<TARGET_PROJECT>｜范围：<SCOPE>
- 客观白名单导航（仅路径/行数/字节元数据，禁漫游无关全仓）：<RELATED_FILES_WHITELIST>
- 核心维度：<CORE_DIMENSIONS>｜基线摘要：<BASELINE_SUMMARY>
- 本次审查目标：<原样透传，严禁夹带 Agent A 线索>
- 用户已确认背景与硬约束（如有）：<客观透传 3–6 条>
- 异构配对：与 Agent A（<AGENT_A_FAMILY>）异构；同族首行提醒后直接盲审。

【铁律红线】
1. **无真实可触发阻塞 Bug 即放行**：仅正常路径稳定触发真阻塞编 `B-01...`（附 `文件:行号`、`E1/E2/E3` 与 Steelman）；三类强制降级「剩余风险备忘」见 `SKILL.md` 与 `protocol-details.md`。
2. 盲审只读：禁列举/读 <EXCHANGE_DIR> 已有文件；禁改 <TARGET_PROJECT> 或跑副作用命令。
3. **E1 隔离只读内存脚本真实函数验证 + 合批**：按白名单自行取证，**1–2 条命令/脚本**合批读码，可疑点合批进 **1–2 个统一只读脚本一次跑完**（体检单直采）。R1 软上限 `<=12`（推 `6–10`）。
4. 脱敏与受阻：禁回显真实密钥/Token/IP（示例 `example.org`/`203.0.113.x`）；无法读源码首行输出 `[REVIEW-INCOMPLETE]`。

【输出交付（<= 8 KB，禁贴大段源码）】
- 首行自证（必填）：`盲审自证：未读取对端交换目录任何已有文件，已直接读取目标项目源码完成独立审查（模型：<你的模型名>）。`
- **无真阻塞**：**5 行内直接签过**（自证 + 放行 + 1–3 行范围/备忘）。
- **有真阻塞**：自动通道可「1 行自证/总表态 + 紧凑 json:rba-card」单源，手动用紧凑 5 列、**每条 3–4 行**，末行重申无真实可触发阻塞 Bug 即放行。
- 末尾附紧凑 ```` ```json:rba-card ```` R1 卡片（**严禁含 `agree_with`**，例：`{"schema_version":1,"round":1,"agent":"b","verdict":"pass","findings":[]}`；详规见 `templates-converge.md`）。
- **二选一**：手动 UTF-8 无 BOM + LF 写 `<EXCHANGE_DIR>/r1-agent-b.md` 仅回确认句；只读/MCP 中继直接回复正文。
````

---

> 阶段 2 R2+、阶段 3 `final-plan.md`、施工图纸与完整 `json:rba-card` 协议见 [`templates-converge.md`](./templates-converge.md)。
