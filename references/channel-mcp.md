# MCP 自动化通道协议与正交审查视角库（按需加载）

> 触发时机：① 选定模式 1（全自动 MCP 铁三角）或模式 2（半自动 MCP 审 + 主窗口改码）；② 需为 `00-task.md` 标注垂直领域正交视角标签。
> **默认降级与写入状态未知红线**：任意 MCP 离线或请求**明确未被受理**（连接被拒、参数预检失败未建会话）时，零报错无缝降级至次优可用通道或纯手动复制模式；凡**写入请求已发出但未获确认或连接中途断开**，一律按受理状态未知处理，**严禁自动重试或重复派单**，须先查 `oc_status` 确认终态，确认不了即暂停报备。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

| 类别标签 | 红方重点深挖维度 | 典型 E1 只读验证方式 |
| :--- | :--- | :--- |
| **通用代码与后端** | 边界输入、空值/类型错配、并发竞态、状态机死锁/漏状态、事务一致性、资源泄漏、错误吞没、性能复杂度退化 | 既有单测、静态类型检查、纯内存边界复现 |
| **安全、运维与配置** | 鉴权绕过、提示注入/信任边界、密钥与 IP 脱敏漏报、路径穿越/外链逃逸、退出码语义漂移、超时风暴、配置漂移 | 脱敏门禁回归集、只读配置校验（`nginx -t` / 纯内存探针） |
| **前端与交互体验** | 状态不同步/竞态覆写、事件与定时器泄漏、表单/模态边界交互、XSS/HTML 注入、可访问性、首屏/重渲染瓶颈 | 组件单测、`tsc --noEmit`、构建静态分析 |
| **Agent Skill 与提示词工程** | 上下文加载过载、违背 SSOT、假渐进披露、防谄媚/防回声室退化、确定性校验缺失、跨 Agent 提示注入、退出条件漏洞 | 文本体积与结构脚本度量、边界用例走查、内置脚本单测 |

> **可选对照实验项（B-13，暂不写死进默认流程）**：如需评估同框架相关性偏差，可在零源码线索前提下试行小规模对照——A 优先正向主业务路径/实现成本与最小改动，B 优先反向异常结果/反例与回归边界（双方仍须覆盖完整审查范围），结合 `final-plan.md` 第 4 节三核心质量指标（有效收敛率 / 独有有效发现率 / 错误放行数）验证净收益后再决定是否转正。

---

## 二、通道 0：三端全自动 MCP 铁三角（反重力 A + `codexBridge` B + `opencodeBridge` 执行）

### 2.1 探测与职责隔离（绝不自写自审）
- **精确探测**：`codex_info()` 判 Codex 在线；`oc_list_models(directory="<TARGET_PROJECT>")` 判 OpenCode 可达与模型选型（**注意：无参 `oc_list_models()` 可能返回空数组 `[]`，务必传 `directory`**）；`oc_list_agents()` 仅作只读 Agent 核对，返回空不得误判离线。**当次口令含「只审不改」且 `codexBridge` 在线时，直接跳过 `opencodeBridge` 探测。**
- **角色锁定**：反重力 A（全程只读总控）↔ `codexBridge` B（强锁 `sandbox="read-only"`，全程零写码）→ `opencodeBridge`（默认 `build` 改码，沿用本机 `variant="high"`；仅在 A+B 零纷争落盘 `final-plan.md` 且非「只审不改」时派单）。

### 2.2 分层推理强度锁定（严禁全局盲降或修改本机全局配置）

| 阶段 / 争议烈度 | Codex `reasoning_effort` | 说明 |
| :--- | :---: | :--- |
| R1 独立全仓盲审 | `xhigh` | 保首轮深挖质量；高危安全/逆向专项可口头升 `ultra`；配 R1 软篇幅预算防过度展开 |
| R2+ 高危 / 架构 / 关键事实分歧 | `xhigh` | 关键分歧不降深度 |
| R2+ 普通中危收敛 | `high` | 显著缩短 R2 思考耗时且不损局部核查质量 |
| R2+ 仅剩少量低优签收 / 纯修订确认 | `medium` | 避免为 1–3 条签收耗费数分钟推理 |
| 阶段 4 改后聚焦复验（`verify-v{V}`） | `high` | 聚焦改动文件及直接调用链，兼顾速度与召回 |

### 2.3 全程无人值守 4 步状态机

1. **阶段 1–2｜真异步并行盲审与增量对抗**：
   - 运行 `audit_state.py init-info` 检查 `usable_for_diff`、落盘 `baseline.json` 与轻量 `00-task.md` 后，**立即先调用** `codex_dispatch(directory="<TARGET_PROJECT>", sandbox="read-only", reasoning_effort="xhigh", task="<填实 R1 提示词，传基线摘要>", wait_seconds=0)`（**省略 `session_id`** 强开新会话，后台即刻起跑）；
   - **同一时间**反重力 A 并发执行耗时 `>3s` 的只读预检（仅记录客观结果）并独立只读深审落盘 `r1-agent-a.md`；
   - A 落盘 `r1-agent-a.md` 后调用 `codex_status(job_id, wait_seconds=45)` 低频收卷，记录 `session_id` 并防覆盖独占落盘 `r1-agent-b.md`；
   - 执行「先 B 后 A 去偏见核验」：R1 零发现或高/中危已完全一致直接按分支 B② 定稿；需进 R2+ 时落盘 `r2-agent-a.md` 并跑 `ledger-check`，再复用同阶段 `session_id` 调 `codex_dispatch(..., sandbox="read-only", reasoning_effort="<按 2.2 表分层>", task="<内联 ID 锚点 + 1 行冻结索引 + 紧凑争议卡 + <=30 行争议切片>", wait_seconds=45)` 收敛（跨账号/会话失效自动省略 `session_id` 新开会话，将目标锚点、基线摘要与当前增量争议卡内联续跑）。
2. **阶段 3｜授权直通派单 OpenCode 改码（仅非「只审不改」）**：
   - 新开独立 OpenCode 会话（**省略 `session_id`**，默认 `build` 代理），派发精简结构化实施指令（含 `final-plan.md` 路径、`baseline.json`、必跑验证与**自测全绿硬门禁**，不套娃人工复制区块），`wait_seconds=45`；
   - 若返回状态异常或 `changedFiles` 为空，**必须执行只读 `audit_state.py diff-baseline` 验证真实落盘状态**，严禁盲信口头回执；
   - **权限审批红线**：仅对 `<TARGET_PROJECT>` 内合法文件编辑与本地只读/测试命令调用 `oc_approve(..., decision="once")`；项目外写盘、破坏性删除、生产/数据库、强推或不明外联一律 `reject` 并暂停报备。
3. **阶段 4｜改后真变更锚定 + 双端全新会话并行盲验（最多自动返工 2 次，`verify-v3` 封顶）**：
   - 运行只读 `audit_state.py diff-baseline "<TARGET_PROJECT>" "<EXCHANGE_DIR>/baseline.json"` 获取 `changed_files` 与 `diff_complete`，写入 `verify-v{V}/00-task.md`；
   - **省略 `session_id` 强开全新 Codex 只读会话**（防沿用设计期记忆脑补）：先调 `codex_dispatch(..., sandbox="read-only", reasoning_effort="high", task="<聚焦改动清单与直接调用链的复验提示词>", wait_seconds=0)`，同一时间 A 独立盲验落盘 `verify-v{V}/r1-agent-a.md`，落盘后再低频 `codex_status(job_id, wait_seconds=45)` 收卷落盘 `r1-agent-b.md`；
   - 按 `SKILL.md` 红线 7 统一三终态（通过 / 待核实 / 不通过）裁决：`verify-v1` 不通过则在 `verify-v1/` 复用复验 `session_id` 对抗出修正方案并复用 OpenCode `exec_session_id` 自动第 1 轮返工进入 `verify-v2/`；`verify-v2` 不通过同理自动第 2 轮返工进入 `verify-v3/`；仅当 `verify-v3` 仍不通过、准备进入第 3 轮返工前，严格拦截不发完成标记，交用户拍板（仅经用户明确指令「再修一轮」才放行 `verify-v4`）。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码（`codexBridge` 或 `opencodeBridge` 只读 `plan` B）

- **选用 `codexBridge` 只读 B**：设计期与复验期完整复用 2.2 分层推理与 2.3 真异步并行流程，落盘 `final-plan.md` 后不派 OpenCode，转读 `templates-manual-handoff.md` 输出主窗口实施提示词（「只审不改」直接结案）。
- **选用 `opencodeBridge` 只读 `plan` B（对齐 `wait_seconds=0` 真并行）**：
  1. 先用 `oc_list_models(directory="<TARGET_PROJECT>")` 判服务可达与异构模型，再用无参 `oc_list_agents()` 核对只读主 Agent（如 `plan`）；严禁退回默认 `build` 写 Agent 做审查；
  2. R1 与每次 `verify-v{V}` 必须**省略 `session_id`**，先调 `oc_dispatch(directory="<TARGET_PROJECT>", agent="plan", task="<盲审提示词>", wait_seconds=0)` 后台起跑，同一时间 A 独立盲审落盘 `r1-agent-a.md`，再用 `oc_status(session_id, wait_seconds=45)` 低频收卷；同阶段 R2+ 复用 `session_id` 并传 `wait_seconds=45`；
  3. 只读审查期遇任何写文件或高危命令权限请求，一律 `oc_approve(..., decision="reject")` 拒绝。

---

## 四、MCP 进展心跳治理、权限优先与额度保护纪律

1. **低频等待**：除 R1 与 `verify-v{V}` 首次并行起跑传 `wait_seconds=0` 外，全部收卷与后续派单保持 `wait_seconds=45`，严禁 1–5 秒高频轮询；`lastAssistantReply` 为空属深度思考中，**严禁仅因回复为空误调 `oc_interrupt` / `codex_interrupt`**。
2. **进展心跳与权限优先（不设过短绝对超时误杀正常长思考）**：
   - 每次检查优先关注 `pendingPermissions`（`oc_permissions`），发现合法权限阻塞立即处置，不死等；
   - 跟踪 `event_count` / `tool_call_count` / `secondsSinceProgress` 的最近有效进展时间：连续 **180–240 秒无任何新事件或工具进展**时作为诊断报备参考，先核查任务终态、错误与权限状态，再决定继续等待、安全中断只读任务或降级；
   - 整阶段累计耗时参考线：设计期单轮超过 **12 分钟**或改后复验单轮超过 **8 分钟**仍未结束时，主动向用户同步阶段进展、累计耗时与 `/compact` 水位提醒；写入任务受理状态未知严禁重派。
3. **互斥交付**：经 MCP 只读沙盒派发的 B 必须在回复中直接返回完整 Markdown 正文，由 A 作为唯一写盘方防覆盖落盘。
4. **待评估备忘（A-10，暂不启用）**：当前仍不向 `oc_dispatch` 传 `origin_conversation_id` / `acceptance`，防止桥接自动验收回调干扰反重力双端盲验状态机；后续查明服务端支持“仅唤醒不抢验收”后再评估启用。
