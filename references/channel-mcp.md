# MCP 自动化通道协议与正交审查视角库（按需加载）

> 触发时机：选定模式 1/2，或需为 `00-task.md` 标注正交视角标签。
> **默认降级与写入状态未知红线**：任意 MCP/后端离线或请求**明确未被受理**（连接被拒、参数预检失败未建会话）时，零报错无缝降级至次优可用通道（无头写码离线 → 桌面版写码 → 模式 2 主窗口改码 → 纯手动）并明确提示；凡**写入请求已发出但未获确认或中途断连**，一律按受理状态未知处理，**严禁自动重试或重复派单**，须先查状态确认终态，确认不了即暂停报备。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

| 类别 | 红方重点深挖 | E1 只读验证 |
| :--- | :--- | :--- |
| **通用代码与后端** | 边界/空值/类型错配、并发竞态、状态机死锁/漏状态、事务一致性、资源泄漏、错误吞没 | 既有单测、静态类型检查、纯内存边界复现 |
| **安全、运维与配置** | 鉴权绕过、提示注入/信任边界、密钥/IP 脱敏漏报、路径穿越/外链逃逸、退出码语义漂移、超时风暴 | 脱敏门禁回归集、只读配置校验（纯内存探针） |
| **前端与交互体验** | 状态不同步/竞态覆写、事件/定时器泄漏、表单/模态边界、XSS/HTML 注入、可访问性、重渲染瓶颈 | 组件单测、`tsc --noEmit`、构建静态分析 |
| **Agent Skill 与提示词工程** | 上下文过载、违背 SSOT、假渐进披露、防谄媚/回声室退化、确定性校验缺失、跨 Agent 提示注入 | 文本体积度量、边界走查、内置脚本单测 |

---

## 二、通道 0：三端全自动 MCP 铁三角（A 只读 + 异构 B 只读 + 无头优先写码端）

### 2.1 探测优先级与三角色自由搭配防呆（不强拦、只提醒 + 强隔离）
- **只读审查 B 探测**：`codex_info()` 判 `codexBridge` 在线；无 Codex 时可选 `opencodeHeadlessBridge`/`opencodeBridge`（`och_info()`/`oc_list_models(directory)` + `agent="plan"`，务必传 `directory`）。**「只审不改」且审查 B 在线时跳过写码端探测。**
- **写码执行端探测（8 项全开放、无头优先）**：① 首选无头 `opencodeHeadlessBridge`（`och_info()` 探可达）；② 次选桌面 `opencodeBridge`（`oc_list_models(directory)`）；③ 亦可在偏好指定 `codexBridge`（写码沙盒）、本机 `cli`、`main_window`、`self_subagent`、`current_window` 或 `manual`；自动降级顺序为无头 → 桌面 → 主窗口提示词，绝不卡死。
- **三角色自由搭配防呆**：
  - **审查 A**：默认 `current_window`（本窗只读）；若预设了 `reviewer_a.model` 且与当前窗口模型不一致，开审前提醒 1 句（请切窗口模型或确认按当前模型继续）。若 A 外派至 `subagent`/`codexBridge`/`opencodeHeadlessBridge`/`opencodeBridge`/`cli`，本窗保持只读轻总控，**外派 A 同样必须带硬只读锁**（`sandbox="read-only"`/`agent="plan"`/只读工具集）。
  - **硬只读锁拦阻**：B 或外派 A 选到无硬只读锁工具时**拦阻提醒**，要求改选只读代理/工具。
  - **同源/潜在自写自审温和提醒与强隔离**：A 与 B 同家族，或 **B 与写码端同工具/同模型** 时，温和提醒同源盲区与额度消耗，用户坚持仍放行，但**强制阶段 4 `verify-v{V}` 省略 `session_id` 重开全新只读会话**（多槽位下切槽隔离）并由异构审查 A 兜底核验。
- **F-06 配置继承与透传**：`user.json` 的 `reviewer_a.*`/`reviewer_b.*`/`executor.*` **空值继承工具默认，非空值原样透传**至派单参数 `model`/`reasoning_effort`/`variant`，勿回写工具默认。
- **F-08 工具状态与热路径**：区分「已安装 / 后端已验可用 / 后端未测 / 忙碌 / 离线」；`重新检测` 传 `och_info(check_backend=True)` 实测后端，勿把「已安装」误判为「可用」。固定模式热路径跳过重复前置探测，优先 `check-round` 核对状态机。

### 2.2 分层推理强度锁定（严禁全局盲降或修改本机全局配置）

| 阶段 / 争议烈度 | Codex `reasoning_effort` | 说明 |
| :--- | :---: | :--- |
| R1 独立全仓盲审 | `high`（默认） | 常规代码默认 `high`；高危安全/复杂架构（或偏好显式 `xhigh`）用 `xhigh`；轻量小改（仅 `<=2` 个文档/配置/极小补丁，或用户指定快审/极速）可降为 `medium`；配 R1 软篇幅预算 |
| R2+ 高危 / 架构 / 关键事实分歧 | `xhigh` | 关键分歧不降深度 |
| R2+ 普通中危收敛 | `high` | 显著缩短 R2 耗时且不损核查质量 |
| R2+ 仅剩少量低优签收 / 纯修订确认 | `medium` | 避免少量签收耗费数分钟 |
| 阶段 4 改后聚焦复验（`verify-v{V}`） | `high` | 聚焦改动及直接调用链（轻量小改/快审同 R1 可降 `medium`），兼顾速度与召回 |

### 2.3 全程无人值守 4 步状态机

1. **阶段 1–2｜真异步并行盲审与增量对抗**：
   - 跑 `audit_state.py init-info --write-dir "<EXCHANGE_DIR>"` 核 `usable_for_diff` 并直写 `baseline.json`，落盘轻量 `00-task.md` 后，**立即先调** `codex_dispatch(directory, sandbox="read-only", reasoning_effort="<2.2 表 R1 档>", reply_file="<EXCHANGE_DIR>/r1-agent-b.md", task="<R1 提示词，附基线摘要与客观「文件相对路径 + 字节/行数清单」（零泄题防盲扫）>", wait_seconds=0)`（**省略 `session_id`** 强开新会话；`reply_file` 支持自动直落盘）；
   - **同时** A 并发跑只读预检（大仓库/大文件优先派 `research` 子 Agent `Model="flash"` 回传 `<=30` 行线索卡）并独立深审落盘 `r1-agent-a.md`，落盘后再 `codex_status(job_id, wait_seconds=75)` 确认/收卷（未用 `reply_file` 或回退时手动落盘 `r1-agent-b.md`）；
   - 执行「先 B 后 A 去偏见核验」：R1 零发现或高/中危全一致走分支 B② 定稿；进 R2+ 时落盘 `r2-agent-a.md` 跑 `ledger-check`，复用 `session_id` 调 `codex_dispatch(..., reasoning_effort="<2.2 表，少量签收可用 medium>", reply_file="<EXCHANGE_DIR>/r2-agent-b.md", task="<ID 锚点 + 1 行冻结索引 + 争议卡 + <=30 行切片>", wait_seconds=75)` 收敛（会话失效则省略 `session_id` 内联续跑）。
2. **阶段 3｜授权直通派单写码端（无头优先，仅非「只审不改」）**：
   - **无头版（首选）**：省略 `session_id` 调 `och_dispatch(directory, agent="build", task="<精简指令 <=15 行纪律 + final-plan.md/baseline.json 路径，严禁复抄全文>", wait_seconds=75)`，后台未完用 `och_status(job_id, wait_seconds=75)` 收卷；
   - **无头本地模型（如 35B 档）防 177K 高上下文发懵纪律**：① `task` 严禁复抄 `final-plan.md` 全文，仅传 `<=15` 行核心纪律与路径，要求写码端直接分段读 `final-plan.md`；② `>400` 行大文件严禁整读，按精确 `文件:行号` 切片读并优先 `apply_edits` 合批修改 + 精简单测输出；③ 涉及 `>=3` 个大文件时由总控按模块拆成 **2 次独立空白无头会话**依次改码后统一全量验证；④ 返工复用原会话若心跳 `token_usage >= 80K` 或出现 `raw_tool_text_warning`（未解析工具文本警告），**强制省略 `session_id` 新开空白会话定点修复**；
   - **桌面版（降级/指定）**：省略 `session_id` 调 `oc_dispatch(directory, agent="build", task=..., wait_seconds=75)`；权限审批仅对 `<TARGET_PROJECT>` 内合法编辑与本地测试调 `oc_approve(..., decision="once")`，项目外写盘/破坏性删除/强推/不明外联一律 `reject` 并暂停报备；
   - **`codexBridge` 写码端（指定）**：省略 `session_id` 调 `codex_dispatch(directory, sandbox="workspace-write", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<精简指令 <=15 行纪律 + final-plan.md/baseline.json 路径 + 硬红线自检表>", wait_seconds=75)`，未完用 `codex_status(job_id, wait_seconds=75)` 收卷；定点返工复用写码 `session_id`（若同时任审查 B，阶段 4 必省略 `session_id` 重开新只读会话并切槽隔离）；
   - **`cli` / `manual` 写码端路由**：`cli` 仅在获授权限定目标项目范围时按 `channel-cli.md` 边界隔离执行；`manual`（及 `main_window`）转 `templates-manual-handoff.md` 输出主窗/外部改码提示词，绝不自动写盘；
   - **B-07/F-05**：落盘 `final-plan.md` 后、派单写码前，优先用 `agy-fast` 的 `run_checks` 将 `check-round` + `sanitize_gate.py` + 写前 `diff-baseline` **打包 1 次并发跑完**（免 3 轮串行往返；有漂移先重定位或暂停，禁盲目覆盖），且派单指令**前置注入硬红线自检表**；返回异常或变更为空时，同样必跑 `diff-baseline` 验证真实落盘状态，严禁盲信口头回执。
3. **阶段 4｜改后真变更锚定 + 独立盲验 + 强制三终态收口**：
   - 跑 `audit_state.py diff-baseline` 得 `changed_files` 与 `diff_complete`，写 `verify-v{V}/00-task.md`；
   - **差异化派单（省略 `session_id` 强开全新只读会话，推理档按 2.2 表，配 `reply_file` 自动直落盘，并行起跑 `wait_seconds=0`，收卷 `wait_seconds=75`）**：`verify-v1` 完整聚焦核验全部真实改动文件及直接调用链；定点修复后 `verify-v2` 仅核修复点与红线（纯回归范围锁，严禁对已核销模块构造新对抗样本充当 P0）。当真实改动总 diff `< 200` 行时，直接将精简机器 diff 切片内联进 B 的盲验提示词（仅缺上下文时再扩读），减少 B 起壳耗时；
   - **F-05 收敛封顶**：`verify-v1` → 真硬红线 FAIL 时至多 1 次定点修复 → `verify-v2` 仅核修复点与红线后强制输出三终态之一结束（**取消 `verify-v3`、取消复验追加对抗、取消复验 R2/R3**）。硬红线与三终态规则以 `SKILL.md` 为唯一权威，此处不重复。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码

- **选用 `codexBridge` 只读 B**：完整复用 2.2 分层与 2.3 真异步并行，落盘 `final-plan.md` 后转读 `templates-manual-handoff.md` 输出主窗口提示词（「只审不改」直接结案）。
- **选用 OpenCode 只读 `plan` B（无头优先，`wait_seconds=0` 真并行）**：优先 `och_info()`/`och_dispatch(directory, agent="plan", wait_seconds=0)` + `och_status(job_id, wait_seconds=75)`；无头不可用时降级 `oc_list_models(directory)`+`oc_list_agents()`+`oc_dispatch(directory, agent="plan", wait_seconds=0)`+`oc_status(session_id, wait_seconds=75)`，严禁退回 `build` 代理做审查。R1 与每次 `verify-v{V}` 省略 `session_id`，同阶段 R2+ 复用 `session_id`；审查期遇任何写文件或高危命令权限请求一律拒绝。

---

## 四、MCP 进展心跳治理、权限优先与额度保护

1. **低频等待**：除 R1 与 `verify-v{V}` 首次起跑 `wait_seconds=0` 外，统一 `wait_seconds=75`，禁 1–5s 高频轮询；回复为空属思考中，严禁仅因回复为空误调 `interrupt`。
2. **进展心跳与权限优先**：每次检查优先处置 `pendingPermissions`（桌面版 `oc_permissions`）；跟踪 `event_count`/`tool_call_count`/最近进展时间，连续 180–240s 零进展先查终态/错误/权限再决策不盲杀；设计期单轮 `>12` 分钟或复验单轮 `>8` 分钟主动同步进展与 `/compact` 水位；写入受理状态未知禁重派。
3. **互斥交付（A-10 暂不启用）**：传 `reply_file` 时由桥接层完成态原子直落盘（A 落盘完成前仍绝不读 B），未传时由 A 独占防覆盖落盘；暂不启用桌面桥接自动回调，防干扰盲验状态机。
