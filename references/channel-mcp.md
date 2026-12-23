# MCP 自动化通道热路径协议（按需加载）

> 触发时机：全自动带任务直跑热路径按需加载（免预读 `ux-menu-and-config.md`、`templates-manual-handoff.md`、`channel-fallback-and-cli.md`、`channel-mcp-execution.md` 与 `templates-converge.md`）；选模式 1/2、选正交视角或显式要求本机异构 CLI 中继（见第五节）。
> **开局探活优化、2 秒探活与写入未知红线**：具等效槽位健康预检与明确失败回报的只读桥（如 `codexBridge`）首派**免单独 2 秒探活**直跑 `codex_dispatch`，失败再降级；其余桥接/切备胎/写码端严守 2 秒纯只读探活（`dsh_info(check_backend=True)`/`och_info(check_backend=True)`/`codex_info(check_backend=True)`；超时或 `reachable=false` 跳过，缺少 `backend_probe` 返回时不得认定后端已可用，零刷新副作用），按 `executor.fallback_order`（空数组走默认链）执行，遇 `pause`/耗尽暂停，**严禁静默切列表外或解锁 `current_window`**。仅明确未受理可降级；写入状态未知（超时/断连/回执失败）**严禁自动重试或切备胎重派**。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

> 见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第一节。

---

## 二、通道 0：三端全自动 MCP 铁三角（A 只读 + 异构 B 只读 + 无头优先写码端）

### 2.1 探测优先级与三角色防呆
- **只读 B**：`codexBridge` 首派免单独 2 秒探活直跑；其余只读桥（`dshHeadlessBridge` `read-only`、`opencodeHeadlessBridge`/`opencodeBridge` `agent="plan"` 必传 `directory`）切换前 2 秒探活。**「只审不改」且 B 在线跳写码探测。**
- **写码端**：9 项全开放、无头优先、受控备胎（含 `self_subagent`），详规见 [`channel-mcp-execution.md`](./channel-mcp-execution.md) 第一节。
- **防呆与后台子代理 Agent A 兼顾主窗协议（`reviewer_a.tool="subagent"`）**：外派 A 须硬只读锁、同源提醒且阶段 4 强开新会话；① **前情客观透传**（3–6 条写 `00-task.md`）；② 双族 6 档用标准高档只读模型 `reviewer_a.model`/`heavy_model` 自动 2×3 映射，不可用回退同族或 `Model="inherit"`（详表见 `channel-mcp-execution.md`）；③ **带证交卷免重读**（精确位置+3–8 行摘录）；④ **A/B 对称瘦身**。
- **自动升降与热路径**：`reviewer_b.r1_effort`/`r2_effort` 留空按 2.2 四梯度（`medium`/`high`/`xhigh`/`max`）**随任务轻重自动升降**（无高危风险的小改/文档/单模块/常规提示词或前端调整→`medium`、跨模块核心业务逻辑→`high`、安全/凭据/并发锁/复杂架构或高危二轮/重→`xhigh`/`max`），**必须显式传入 `reasoning_effort`**（`opencodeHeadlessBridge` 传 `variant`，禁省防回退 `ultra`）。直出 `startup_menu`（`--whitelist-files` 仅客观元数据导航，严禁预裁切源码正文替代独立取证），三关直采 `routing_advice`/`stage_routing_advice`/`verify_routing_advice` 及 `summary_line`；已知池 `<10%` 仅 `heavy_light` 让渡、高危中/重死保双审且自动 `max` 压回 `xhigh`（截断禁降）。

### 2.2 分层推理强度锁定（严禁改本机全局配置）

> `codexBridge`/`dshHeadlessBridge` **必须显式传入 `reasoning_effort`**，`opencodeHeadlessBridge` 传 `variant`（禁省防回退 `ultra`）；跨通道两层安全降级与 `executor.variant` 见 [`channel-mcp-execution.md`](./channel-mcp-execution.md)。

| 阶段 / 烈度 | Agent B 四梯度（`reasoning_effort` / `variant`） |
| :--- | :--- |
| R1 | 无高危风险的小改/文档/单模块/常规提示词或前端调整→`medium`；跨模块核心业务逻辑→`high`；安全/凭据/并发锁/复杂架构→`xhigh`（高危重→`max`） |
| R2+ 收敛 | 常规轻/中→`medium`（分歧抬 `high`）；常规重/高危轻→`xhigh`；高危中/重→`max` |
| `verify-v1`/`v2` | 直采 `b_verify_v1_effort`/`b_verify_v2_effort`（轻 `medium`、常规中/重与高危轻 `high`、高危中/重 `xhigh`；`verify-v2` 常规 `<200` 降 `medium`，高危中/重遇阻塞或 `diff_complete=false` 升 `max`） |

### 2.3 全程无人值守 MCP 派单速查（阶段流程以 `SKILL.md` 为权威）

1. **R1/R2 盲审与增量对抗**：
   - 每次 `codex_dispatch` **必须显式传入 `reasoning_effort`**（严禁省略防回退 `ultra`）。R1：`codex_dispatch(directory, sandbox="read-only", reasoning_effort="<解析档>", reply_file="<EXCHANGE_DIR>/r1-agent-b.md", task="<R1 提示词+基线摘要+客观白名单导航，零泄题>", wait_seconds=0)`（省 `session_id`），A 落盘 `r1-agent-a.md` 后 `codex_status(job_id, wait_seconds=75)` 收卷；R2+ 见 [`templates-converge.md`](./templates-converge.md)；`reply_file` 禁覆既有文件。
   - **R1/R2 热路径 A/B 双端对称硬约束**：对称写「**无真实可触发阻塞 Bug 即放行**」与三类降级「剩余风险备忘」（人工硬拼矛盾入参/内部哨兵字段组合；`>=3` 个独立事件微秒级同刻交错；纯风格/命名/未要求单测）。无真阻塞 **5 行内签过**（B 留首行 `盲审自证`，自动通道允许「1 行自证/总表态+紧凑 `json:rba-card`」单源且坏卡必阻断，手动保留 4 列签收表回退）；真阻塞每条 **3–4 行**；保留隔离只读内存脚本真实函数验证（E1），**1–2 条命令/脚本**合批读码、**1–2 个统一只读脚本一次跑完**，软上限 **R1 `<=12`（推 `6–10`）/ R2 `<=6`（推 `3–5`）**。
2. **写码端派单（无头优先，仅非「只审不改」）**：
   - 仅派 2.1 `WORKSPACE`（禁 2.2 `PUBLISH`），单根绑定禁 `add_dirs`、独占 `reply_file`、切备胎 2 秒探活、写入未知禁重派、未清 `pending_publish` 禁发 `✅✅✅已完成修改✅✅✅`。详规见 [`channel-mcp-execution.md`](./channel-mcp-execution.md) 第一节。
3. **阶段 4 改后独立盲验**：
   - `diff-baseline --preflight --block-user-paths --write-verify-task "<EXCHANGE_DIR>/verify-v{V}"`；`verify-v1`/`verify-v2` 均省 `session_id` 强开新只读会话，按通道传参（`codexBridge`/`dshHeadlessBridge` **必须显式传入 `reasoning_effort`**，`opencodeHeadlessBridge` 传 `variant`）；常规单 B（`verify_mode=single_b`），`review_tier=heavy`/缺离线单测基线/`diff_complete=false` 硬锁 `verify_mode=dual`（`SINGLE_B_VERIFY_DENIED`）。详规见 [`channel-mcp-execution.md`](./channel-mcp-execution.md) 第二节。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码

> 仅模式 2 加载 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第三节。

---

## 四、MCP 进展心跳治理、权限优先与额度保护

> 信号唤醒（`wait_seconds=0` + `scripts/wait_signals.py`）与互斥交付见 [`channel-mcp-execution.md`](./channel-mcp-execution.md) 第三节；无信号兜底见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第四节。

---

## 五、通道 B：本机异构 CLI 隔离只读中继

> 仅显式要求本机异构 CLI 中继时加载 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第五节。
