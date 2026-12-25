# 协议展开细则与低频硬锁（按需加载）

> 本文件承接 [`SKILL.md`](../SKILL.md) 下沉的低频例外、展开细则、硬拦截参数与长说明，**全自动带任务直跑热路径免预读**。遇对应场景（探活降级、仓外写盘拆解、项目记忆、战况卡触发边界、变速箱/配速细则或 `verify-v{V}` 熔断排障）时按节查阅。硬红线与三终态仍以 `SKILL.md` 为唯一权威。

---

## 一、P0 准入展开与三类强制降级明细

- **无真实触发路径不认 P0 铁律（A 含后台子代理 A 与 B 对称执行）**：仅当正常真实业务路径可稳定触发，且导致主流程崩溃、核心业务计算或状态错误、数据损坏/丢失、越权/脱敏泄漏、核心定稿项漏改或阳奉阴违、或既有单测/核心保护点回归时，方可标为阻塞并阻断（遵循「无真实可触发阻塞 Bug 即放行」）。
- **三类强制降级为非阻断「剩余风险备忘」**（禁阻断、禁写 `[P0]`、禁编 `A-/B-` ID）：
  1. 须靠人工硬拼矛盾入参或真实外部接口/上游数据根本不存在的内部哨兵字段组合才能复现的极端理论边界；
  2. 需 `>=3` 个独立事件微秒级同刻交错的纯静态脑补并发竞态；
  3. 纯代码风格、命名偏好、未要求的额外测试覆盖挑刺。
- **输出与合批细则**：无真实阻塞时极简签过（5 行内，保机器校验必填结构），有真阻塞精炼写清位置、触发路径、最小摘录与最小改法（每条 3–4 行）；A/B 读码（1–2 条命令）与 E1 隔离只读内存实测（1–2 个统一只读脚本）均须合批并守单轮软上限（R1 `<=12` 推 `6–10` / R2 `<=6` 推 `3–5`）。
- **单份报告体积封顶**：R1/R2 报告默认 `<= 8 KB`（超大型多仓显式放宽 `<= 16 KB`），严禁大段贴源码。

---

## 二、外置偏好、三档变速箱与 2 秒探活降级

1. **外置偏好文件与三角色全自由搭配**：
   - 仅读写 `~/.gemini/red-blue-audit.user.json`（禁写技能/目标项目；零个人路径/私有模型名；向后兼容缺字段按默认补齐），统一走 `audit_state.py prefs show/set/reset`；无该文件首次启动零配置智能一键直跑（随时发 `菜单`/`设置` 微调，旧别名静默兼容）。
   - 三角色全开放：`审查 A`（默认 `current_window` 只读，可外派只读工具/子代理）、`独立审查 B`（无硬只读锁拦阻、同族温和提醒）、`写码端`（9 项全开放；与 B 同源温和提醒并强制阶段 4 新会话隔离；任何偏好严禁解除本窗只读锁或代替模式 4 批准）。
2. **三档变速箱与写码配速映射**：
   - **三档变速箱**：`review_tier` 支持 `fast` 闪电 / `standard` 标准 / `heavy` 重装甲（默认 `standard`，与运行模式 `0–4` 正交）。
   - **档位优先级**：当次口令（`红蓝对抗 闪电/重装甲 <任务>`）> 环境变量 `RED_BLUE_AUDIT_TIER` > `review_tier` 偏好 > 默认 `standard`；高危安全/并发/凭据任务自动升 `heavy`。
   - **写码推理配速**：`executor.variant` 支持 `auto` 自动配速与显式锁档（`""`/`auto` 严禁直传桥接，由派单层按 `fast→low`、`standard→medium`（DSH 映射实际 `high` 并明示）、`heavy→high` 自动解析）。
   - 全档位一律守本窗只读锁、写前 `diff-baseline` 零漂移与脱敏门禁。
3. **默认模式与优先级**：
   - `default_mode` 支持 `smart | ask | auto | semi | manual | single`，无偏好文件默认 `smart`。`ask` 时发「红蓝对抗 <任务>」（未指定模式）先弹选单且不覆盖 `ask`：有 `ask_question` 优先原生点选，无则简洁文本退化；固定模式零弹窗直跑。
   - 当次口令含「只审不改 / 不改 / 别改 / 只出建议 / 只看方案」等明确拒绝改码表述时，最高优先级强制锁定只审不改（桥接在线跳过写码探测，出 `final-plan.md` 即停）。
   - 模式优先级：当次口令 > `RED_BLUE_AUDIT_MODE` > `user.json` > 智能默认（严禁解除只读或代替「在本窗口直接修改」当次批准）。
4. **可控写码备胎与 2 秒探活**：
   - 切换/降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`，超时或 `reachable=false` 直接跳过，零账号刷新副作用；缺少 `backend_probe` 返回时不得认定后端已可用）。
   - 严格按 `executor.fallback_order`（默认空数组沿用默认降级链，非空为有序数组，成员限写码端枚举与末尾 `pause`）顺序执行，遇 `pause` 或耗尽立即暂停报备，严禁静默切出列表或自动解锁模式 4 `current_window`。
   - 写入受理未知/超时/断连/回执失败严禁切备胎重派。

---

## 三、开局菜单档位改显与战况卡触发细则

- **开局总控菜单（`startup_menu`）**：带任务直跑直接输出 `init-info` 返回的 6 行引用块 `startup_menu`（默认自动档下常规任务保留首行 `档位：自动-标准（标准/高危升重装甲）`，当次高危任务自动升档时同步改显为 `档位：自动-重装甲（标准/高危升重装甲）`，当次口令显式指定闪电或重装甲时改显 `闪电（fast）` / `重装甲（heavy）`），无需预读 `ux-menu-and-config.md`（完整细则见 `ux-menu-and-config.md` 2.1）。
- **动态战况卡触发时机**：除纯等待心跳豁免外，阶段切换、每次子批次派单、单批次独立收卷与异常排查/权限处置顶部均必须重打下方 4 行动态三端战况卡，保留「只审不改」隐藏第 4 行例外。

---

## 四、阶段 1–4 低频执行细则与硬拦截

### 阶段 1：建单与项目记忆带入
- `init-info --write-dir "<EXCHANGE_DIR>"` 支持可选 `--whitelist-files` 参数获白名单行号/字节摘要。
- `init-info` 返回的 `project_guardrails` 若存在，自动带入 `00-task.md` 目标标题后的可选「历史项目保护点备忘」区（至多 8 条，仅作历史防回归参考、不替代当前源码实证），向 A/B 对称透传，严禁夹带 A 本轮诊断。
- **设计期 R1 死守 A + B** 异构双盲（`standard`/`heavy` 常规与高危设计期）：立即并行起跑 B 与 A（含后台子代理 A，双方对称执行无真实阻塞即放行、三类强制降级、5 行签过/3–4 行真阻塞、读码与 E1 实测合批及调用软上限），A 独立落盘 `r1-agent-a.md`（落盘前绝不读 B）再收卷；仅 `review_tier=fast`（闪电档）设计期在无任何 `r1-agent-*.md` 且直接落盘非空 `final-plan.md` 时允许账本以 `FAST_SKIPPED_R1` 放行（一旦存在任一 R1 报告或存在处置冲突/异常，立即恢复全量双端账本严审）。

### 阶段 2：R2 纯补充细则免打断直通（`R2_REFINEMENT_READY`）与施工核验闭环
- **适用边界**：仅限设计期 R2+（非 `verify-v{V}`），B 认同主方案方向且仅追加 `<=3` 条明确可落地防漏细则时使用；凡涉及架构路线分歧或方向争议，仍须标 `折中`/`反驳` 与 `仍有 N 项实质纷争待收敛`。
- **5 把脚本级防放水硬锁（必须同时为真，缺一仍触发 `circuit_breaker` → `USER_DECIDE`）**：
  1. 仅限设计期且非复验目录（`not is_verify_dir`）的 R2+ 收敛阶段（`k >= 2`）；
  2. 签收表存在 `补充细则`/`refine` 行且条数为 `1 <= N <= 3`；
  3. 前 3 行含独立总表态头 `同意主方案（附 N 项补充细则）`（拒反引号包裹与纷争头词），且无 `仍有` 纷争头、无 `[DISPUTE]`、有实质正文、无未登记新 `B-` ID；
  4. 4 列签收表完整无缺漏/重号/无效表态或处置/纷争或解冻项/高或中危缺依据/未归档 ID，且 `[ID-ANCHOR]` 锚点通过；
  5. 所有补充细则项处置均为明确可执行动作（`采纳`/`驳回`/`暂缓`，严禁 `待拍板`）。
- **免打断直通与防阳奉阴违闭环**：
  - 全部 5 把锁通过时，`check-round` 返回 `decision="R2_REFINEMENT_READY"` 与 `recommendation="BRANCH_B_ADOPT_REFINE_AND_FINAL_PLAN"`（不熔断），`b_analysis` 输出 `refined_ids` 与 `r2_refinement_auto_adopt=true`；
  - A 全盘吸收全部细则后，须在 `final-plan.md` 终审核对表对应 ID 保持与 B 一致处置并在依据列写 `[ADOPTED-B-REFINE]`（漏标、被 `[USER-REVOKED]` 吊销或无授权篡改处置均触发 `DISPOSITION_MISMATCH` 拦截），免打断直通阶段 3 写码，并将细则要点写入施工图纸「R2 补充细则必落要点」；
  - 阶段 4 `verify-v1` 须同步将上述细则纳入必核清单，由异构 B 对照真实代码 diff 逐条实证核验，防止纸面签收、代码阳奉阴违；
  - **拒吸收红线**：若 A 不认同 B 的任一细则，严禁强行标 `[ADOPTED-B-REFINE]` 或擅自篡改处置，必须暂停转用户拍板（经用户裁决变动时使用 `[USER-APPROVED]`/`[RE-SIGNED]`）。

### 阶段 3：仓外写盘拆解、多根并发与回执绑定
- 逐条标注 `WORKSPACE` / `PUBLISH` / `NO_WRITE`；存在仓外写盘时强制拆为 **2.1 仓内改码与单测（仅 `WORKSPACE`，派给写码端）** 与 **2.2 仓外发布/迁移（仅 `PUBLISH`，严禁派给写码端，留最后一步由主窗征得确认或给出单条命令；表头严禁含「处置」字样）**。
- 仅派 2.1 仓内项给写码端（正向绑定 `<TARGET_PROJECT>` 单项目根，不借扩大 `add_dirs` 把发布目录并入沙箱；`reply_file` 必须绑定 `<EXCHANGE_DIR>` 本轮回执文件名，禁止覆盖基线与任务单）。
- **多根并发写码**：跨 2–3 个无依赖独立 `WORKSPACE` 工作根可按 `channel-mcp.md` 以 `wait_seconds=0` 并行异步派发并各绑独占回执，单批失败不盲杀兄弟批次。
- **未发布恢复标记**：含未完成 2.2 项时在 `00-task.md` 顶部元数据写 `pending_publish=true` 或 `待发布：是`，清标前 `find_active` 仍保留该任务为未完结；仓内盲验 PASS 仅代表仓内通过，不得提前输出完成标记，须待 2.2 发布确认执行或用户书面豁免并清标后再收口。

### 阶段 4：`--preflight`、预算熔断、智能复验与记忆沉淀
- **一键体检打包**：自测全绿后优先一次跑 `diff-baseline --preflight --block-user-paths --write-verify-task "<EXCHANGE_DIR>/verify-v{V}"`（`<1s` 原子落盘 `verify-v{V}/00-task.md`，含结构化体检单、脱敏白名单、`<200` 行内联精简 diff 与元数据头；`diff_complete=false` 禁局部放行，遇 `review_tier=heavy` 或 `diff_complete=false` 自动强覆写 `verify_mode=dual`）。
- **`verify-v2` 自动降档**：纯回归或净增删 `<200` 行强制内联精简 diff 且默认自动降 `medium`，高危安全/权限或用户显式锁档除外。
- **复验预算硬封顶**：脚本级 `MAX_VERIFY_VERSION=2` 硬封顶，任何 `verify-v3+` 立即熔断为 `VERIFY_BUDGET_EXHAUSTED` / `STOP_VERIFY_BUDGET_EXHAUSTED_USER_DECIDE`（`check-round` 退出 1）。
- **改后智能分流与脚本级硬锁**：设计期 R1 死守 A + B 异构双盲；改后 `standard`（及 `fast`）默认走主机全量离线单测 + 体检单 + 全新只读单 B 盲验（`verify_mode=single_b`、`fast_single_b_verify`，仍强拦 `[REVIEW-INCOMPLETE]` 与盲审自证；A 仅在 B 报真实阻塞或机器门禁异常时按行号点读复核，存在真实 `r1-agent-a.md` 自动恢复双端裁决）。命中以下 3 条红线必须升回 `verify_mode=dual` 双端复验：
  1. 高危安全/鉴权/凭据/并发锁/资金或数据迁移或 `review_tier=heavy`；
  2. 目标项目缺乏离线单测基线或本次无单测验证证据；
  3. `diff_complete=false` 改动范围不完整。
  其中 ①（`review_tier=heavy`）与 ③（`diff_complete=false`）受 `audit_state.py` 脚本级硬拦截（`SINGLE_B_VERIFY_DENIED`，拒认单 B 放行）。
- **跨会话项目记忆沉淀**：通过后可经 `audit_state.py prefs memory set --target <TARGET> --point "<条>"` 将本次确认的客观保护点（至多 8 条、单条 `<=160` 字，禁协议令牌/本机路径/真实邮箱）沉淀为跨会话项目记忆（管理入口为 `prefs memory`）。
