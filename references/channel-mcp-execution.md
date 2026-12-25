# MCP 写码派单、阶段 4 复验细则与心跳治理（按需加载）

> 触发时机：阶段 1 建单与 R1 热路径**免预读**；仅在进入**阶段 3 写码端派单**（含 `self_subagent`、双族 6 档映射明细）、**阶段 4 改后独立盲验**（`verify-v1/v2` 智能分流硬锁与降级链）或**长作业心跳/信号唤醒**时按需加载。

---

## 一、双族 6 档映射、写码端自动配速与派单执行（仅非「只审不改」）

### 1.1 `reviewer_a` 双族 6 档只读并行细则（`reviewer_a.tool="subagent"`）
- 使用 `reviewer_a.model`（常规标准高档只读模型）与 `reviewer_a.heavy_model` 分档（仅菜单展示，不额外弹窗/打断提醒，禁降弱）：
  - 常规轻（小修/文档/单测）→`Medium`、中（单模块/修 Bug）→`High`、重（跨模块非高危）→`XHigh`，映 `<reviewer_a.model> (Medium/High/XHigh)`；
  - 高危安全/凭据/并发锁/核心架构或 `review_tier=heavy` 走 `<reviewer_a.heavy_model> (Medium/High/XHigh)`（轻单点安全复核→`Medium`、高危中默认主力→`High`、重大重构/死锁/R2 硬红线分歧→`XHigh`）。
- 优先级：槽位含完整档位名直传 `Model="<reviewer_a.model>"`（或 `heavy_model`）>`reviewer_a.effort` 显式锁档>自动 2×3 映射；未配 `heavy_model` 或枚举不可用回退同族可用档或 `Model="inherit"`，只读并行、落盘前不互读。

### 1.2 写码端自动配速映射（`executor.variant`）
- `""`/`auto` **严禁直传桥接**，由派单层按三档变速箱解析——`fast` 闪电档 / 小修 / 文档 / 单测→`low`；`standard` 标准档 / 常规→`medium`（DSH 映射实际 `high` 并明示请求档/实际档）；`heavy` 重装甲档 / 高危安全、并发、凭据→`high`；显式锁定 `low`/`medium`/`high`/`xhigh` 时原样透传（全档位均守只读锁、写前 `diff-baseline` 与脱敏门禁）。

### 1.3 写码端派单执行、精准派单要素与施工图纸预打包硬纪律
- **仅派 2.1 仓内清单（`WORKSPACE`）**：禁派 2.2 `PUBLISH` 给写码端；单项目根正向绑定 `<TARGET_PROJECT>`，禁借 `add_dirs` 并入仓外目录；切换/降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`；超时或 `reachable=false` 跳过，缺少 `backend_probe` 返回时不得认定后端已可用），严格按 `executor.fallback_order` 顺序执行，遇 `pause` 或备胎耗尽暂停报备，严禁静默切列表外工具/模型或自动解锁 `current_window`；写入受理未知严禁自动重试或切备胎重派；`reply_file` 绑独占回执（如 `exec-reply.md`）禁覆基线/任务单；含未完成 2.2 项时仓内盲验后禁提前输出 `✅✅✅已完成修改✅✅✅`。
- **精准派单要素与施工图纸预打包硬纪律**：必附精确目标文件路径、关键行号范围/符号双锚点、目标验证命令、本批次独占 `reply_file`，并预打包施工图纸（本批根 `WORKSPACE` / 采纳 ID / 目标文件 / 双锚点 / 改动要点 / 禁动保护点 / 生效推理档（禁传 `""`/`auto`）/ 唯一 1 条聚合最终验证命令 / 独占回执），按图施工禁扩面试错。
- **无头主力派单**：`och_dispatch(directory, agent="build", task="<精简指令 <=15 行 + final-plan/baseline 路径>", wait_seconds=75)` 或 `dsh_dispatch(directory, permission_mode="workspace-write", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<同上 + 硬红线自检表>", wait_seconds=75)`（均省略 `session_id`，未完 `*_status(job_id, wait_seconds=75)`；返工复用写码 `session_id`，若兼任 B 则阶段 4 必省略 `session_id` 隔离）。多目录并发与冷备选写码端（桌面/Codex 写码/`cli`/`manual`）见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第二节。
- **`self_subagent` 后台分身热路径**：`executor.tool="self_subagent"` 不改 §2.2 映射——同主审 A 支持常规 `<executor.model> (Medium/High/XHigh)`（轻小修/文档/单测→`Medium`、中常规→`High`、重跨模块非高危→`XHigh`）与高危/核心重构 `<executor.heavy_model> (Medium/High/XHigh)`（轻→`Medium`、中默认主力→`High`、重→`XHigh`）双族 6 档；优先级：含完整档位名原样采用>`executor.variant` 显式锁 `low/medium/high/xhigh`>`auto`/空自动映射；未配 `executor.heavy_model` 时高危回退 `<executor.model> (XHigh)`，枚举不可用回退同族可用档或走受控备胎。**软隔离红线**：分身继承主窗写工具无进程沙盒，`prompt` 必嵌施工图纸并强声明仅限 `<TARGET_PROJECT>` 内 `2.1 WORKSPACE`（禁碰仓外 `PUBLISH`/无关路径、禁多路并发改同文件），跑完唯一聚合验证命令后回传精简摘要与结果（必要时主窗落盘独占回执）；阶段 4 仍强由新只读会话异构 B 盲验，保「写码 ≠ 盲验」。**受控备胎**：仅派单前配额受限、模型不可用或明确未被受理时，按 `executor.fallback_order` 做 2 秒纯只读探活降级；写入已启动且状态未知严禁自动重试或切备胎重派。

---

## 二、阶段 4 改后独立盲验、智能分流硬锁、`verify-v2` 降级链与跨通道两层安全降级防线

- **阶段 4 首次盲验（`verify-v1`）与阶段 4 回归收口（`verify-v2`）四梯度档位裁决**（直采脚本 `b_verify_v1_effort` / `b_verify_v2_effort`）：
  - `verify-v1`：常规轻（无高危风险的小改/文档/单模块/常规提示词或前端调整）落 `medium`；常规中、常规重与高危轻用 `high`；高危中、高危重用 `xhigh`（涉及安全、凭据、并发锁或复杂架构的 `heavy_medium`/`heavy_heavy` 固定起于 `xhigh`，不自动升 `max`）。
  - `verify-v2`：按裁决顺序：用户显式锁档 > 高危安全/权限保高档 > `diff_complete=false` 禁局部放行 > 纯回归或总 diff `<200` 行（按实际净增删行数统计，严格界定 199/200/201 边界：199 行命中、200/201 行不因行数降档；若内联 diff 已按完整 hunk 截断 `inline_diff_truncated=true` 同样禁按小 diff 降档）强制内联脱敏精简 diff 并默认自动降 `medium`（若上轮存在阻塞 `prev_round_blocked=true`，常规中/常规重 `base_medium`/`base_heavy` 禁止降级并维持 `high`，常规轻 `base_light` 本身起于 `medium` 故保持 `medium`）；高危档默认同 `b_verify_v1_effort`（`heavy_light=high`、`heavy_medium`/`heavy_heavy=xhigh`），仅当**派发前**存在上轮阻塞（`prev_round_blocked=true`）或 `diff_complete=false` 且属于 `heavy_medium`/`heavy_heavy` 时才升至 `max`（且严禁触发 `verify-v3`）；已知有效配额池余量 `<10%` 时死保高危双审并将自动推荐中的 `max` 压回 `xhigh`（用户显式锁定 `reviewer_b.r1_effort`/`r2_effort="max"` 仅附提示告警不强覆写，未知/未接入配额池绝不压级）；DSH 将外部传入的 `medium` 映射为实际 `high`，须明示请求档与实际生效档。
- **跨通道两层安全降级防线（`max` 放行、静态折返与拒参单次重派）**：
  1. **第 1 层 · 派单前静态折返**：原生支持 `max` 的无头桥接通道（`codexBridge` / `dshHeadlessBridge` 传 `reasoning_effort`，`opencodeHeadlessBridge` 传 `variant`）默认放行 `max`；未确认支持 `max` 的通道（桌面 `opencodeBridge`、外置 `cli`）或已知不支持 `max` 的底层模型，必须在派单前静态折返为 `xhigh`（严禁盲传 `max`）。
  2. **第 2 层 · 明确拒参单次重派**：仅当通道明确返回「推理强度参数不支持」且确认任务**尚未启动**时，自动降回 `xhigh` 重派 **1 次**；其他参数错误、超时、断连或回执失败等状态未知情形**严禁自动重派**（死守写入/执行状态未知红线）；若降回 `xhigh` 后通道仍报不支持则直接报错暂停，**严禁无限降级**。
  3. **仅记录双档、严禁回写偏好**：两层降级全程仅在运行摘要与交接记录中明示请求档与实际生效档，**严禁回写用户偏好文件**。
- **一键装包与会话隔离**：优先跑 `diff-baseline --preflight --block-user-paths --write-verify-task "<EXCHANGE_DIR>/verify-v{V}"`（`<1s` 原子写 `verify-v{V}/00-task.md`，内含体检单、脱敏白名单、`<200` 行内联 diff 与元数据头；二次脱敏命中强抑 `inline_diff` 标 `suppressed_due_to_sanitize_findings`；`heavy`/`diff_complete=false` 自动覆写 `verify_mode=dual`）。`verify-v1` 与 `verify-v2` 均**省略 `session_id` 强开全新只读会话**，按 2.2 表依通道显式传参（`codexBridge` / `dshHeadlessBridge` **必须显式传入 `reasoning_effort`**，`opencodeHeadlessBridge` 传 `variant`，严禁省略防回退 `ultra`），`wait_seconds=0` 起跑 / `75` 收卷；`verify-v2` 仅按修复文件行号切片核验（严禁对同一修复点继续构造新的矛盾假样本二次狙击、严禁翻扫已核销模块，纯回归或 `<200` 行默认降 `medium`）。审查端直采体检单与主机单测，**无需重复敲命令核查编码/换行/文件清单与缓存扫描**。
- **改后智能分流与脚本硬锁**：设计期 R1 死守 A + B 双盲；改后 `standard`（及 `fast`）默认走主机全量单测 + 体检单 + 单 B 盲验（`verify_mode=single_b`、`fast_single_b_verify`，强拦 `[REVIEW-INCOMPLETE]` 与盲审自证；A 仅在 B 报真阻塞或门禁异常时点读复核，存真实 `r1-agent-a.md` 自动恢复双端裁决）。命中 3 条红线必升 `verify_mode=dual`：① 高危安全/鉴权/凭据/并发锁/资金或数据迁移或 `review_tier=heavy`；② 缺离线单测基线或无单测证据；③ `diff_complete=false`。①（`heavy`）与 ③（`diff_complete=false`，联合任务单与同级/父级 `baseline.json`）受脚本硬锁 `SINGLE_B_VERIFY_DENIED`；`verify-v3+` 触发 `VERIFY_BUDGET_EXHAUSTED`。
- **放行与合批直写**：首段与结论直写「**无真实可触发阻塞 Bug 即放行**」与「**无真实触发路径不认 P0**」（同 §2.3 第 1 项三类降级入「剩余风险备忘」，禁 `[P0]`/`A-/B-` ID），无真阻塞 **5 行内签过**（首行 `盲审自证` + 前 3 行纯文本 `改后复验通过（0 阻断，XX/100）`），真阻塞每条 **3–4 行**；同 §2.3 保留 E1 实测与合批，软上限 `verify-v1 <=12`（推 `6–10`）/ `verify-v2 <=6`（推 `3–5`）。

---

## 三、MCP 进展心跳治理、权限优先与额度保护

1. **信号文件秒级自动唤醒（长作业首选）**：长作业优先以 `wait_seconds=0` 拿到 `signal_file`（如 `dsh-<id>.signal.json`）→ 后台挂起只读 `python -B scripts/wait_signals.py --interval 0.5 --timeout 900 <SIGNAL_FILE>`（纯只读零落盘，终态退出 `0/1/124/2`）→ 完工后秒级唤醒主窗 → 立即 `*_status(wait_seconds=0)` 收卷并核对终态。
2. **无信号文件兜底与桌面审批心跳**：低频等待与定时器穿插、桌面版 `pendingPermissions` 与长超时心跳治理见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第四节。
3. **互斥交付**：传 `reply_file` 时由桥接层完成态原子直落盘（A 落盘完成前仍绝不读 B），未传时由 A 独占防覆盖落盘；暂不启用桌面桥接自动回调。
