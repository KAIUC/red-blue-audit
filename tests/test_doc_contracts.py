"""Documentation & rule contract suite (no-prose hard checks) for red-blue-audit.

Pure stdlib unittest over the repo's own artifacts. Coverage:

- No real personal-path hardcoding in SKILL.md, README.md, references/*.md or
  scripts/*.py: CJK personal drive dirs, the ``DEFAULT_EXCHANGE_ROOT`` literal
  and real ``Users``/``home`` usernames are all forbidden.
- Every local relative Markdown link (``[...](./...)``, ``[...](references/...)``,
  ``[...](scripts/...)``) in any repo ``.md`` must resolve to a real file, and no
  ``.md`` may reference the deleted ``channel-cli.md``.
- ``audit_state.py <subcmd>`` invocations in ``.md`` files may only use the four
  valid subcommands (init-info / diff-baseline / check-round / prefs); the five
  removed legacy ones (resolve-root / slug / baseline / status / ledger-check)
  must never appear as subcommand arguments.
- SKILL.md contract: frontmatter carries the 技能推荐 yield clause and the
  codex账号 trigger word; the body carries the 10 SSOT hard-red-line keywords,
  the P0 three-question admission gate, the three terminal states, the
  ``✅✅✅已完成修改✅✅✅`` completion marker, the 4-line battle-status-card
  skeleton, the window read-only lock, the anti-skip lock, and the zero-config
  one-shot / intent-routing rules.
- ``scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references
  scripts`` exits 0.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]:[\\/][^\s<>\"'`]*)")
USERS_SEG_RE = re.compile(r"(?i)[\\/]Users[\\/]+([^\\/]+)")
POSIX_HOME_RE = re.compile(r"/(?:Users|home)/([^\\/\s,;<>\"'`]+)")
SAFE_USERNAMES = frozenset({
    "user", "username", "youruser", "your-user", "your_user", "alice", "bob",
    "admin", "runner", "example", "placeholder", "redacted",
})

LINK_RE = re.compile(r"\]\(((?:\./|references/|scripts/)[^)\s]+)\)")
AUDIT_SUB_RE = re.compile(r"audit_state\.py\s+([A-Za-z][A-Za-z0-9-]*)")
VALID_SUBCOMMANDS = frozenset({"init-info", "diff-baseline", "check-round", "prefs"})
REMOVED_SUBCOMMANDS = frozenset({
    "resolve-root", "slug", "baseline", "status", "ledger-check",
})
FENCE_TEXT_RE = re.compile(r"```text\n(.*?)```", re.S)

SSOT_REDLINE_KEYWORDS = (
    "修改授权",
    "只读与盲审隔离",
    "基线有效与写前漂移",
    "需求与全历史账本完整",
    "实施范围无越界",
    "必跑验证全绿",
    "核心保护点无回归",
    "脱敏与 UTF-8 LF 合规",
    "独立验收完成",
    "自动修复预算",
)


def _md_files() -> list[pathlib.Path]:
    return sorted(p for p in ROOT.rglob("*.md") if ".git" not in p.parts)


def _contract_files() -> list[pathlib.Path]:
    files = [ROOT / "SKILL.md"]
    if (ROOT / "README.md").is_file():
        files.append(ROOT / "README.md")
    files += sorted((ROOT / "references").glob("*.md"))
    files += sorted((ROOT / "scripts").glob("*.py"))
    return files


def _is_safe_name(name: str) -> bool:
    return name.lower() in SAFE_USERNAMES or (name.startswith("<") and name.endswith(">"))


def _personal_path_hits(text: str) -> list[str]:
    hits: list[str] = []
    if "DEFAULT_EXCHANGE_ROOT" in text:
        hits.append("DEFAULT_EXCHANGE_ROOT literal")
    for m in DRIVE_PATH_RE.finditer(text):
        path = m.group(1)
        if CJK_RE.search(path):
            hits.append(path)
            continue
        um = USERS_SEG_RE.search(path)
        if um and not _is_safe_name(um.group(1)):
            hits.append(path)
    for m in POSIX_HOME_RE.finditer(text):
        if not _is_safe_name(m.group(1)):
            hits.append(m.group(0))
    return hits


class TestNoPersonalPaths(unittest.TestCase):
    def test_no_real_personal_paths_in_contract_files(self) -> None:
        for path in _contract_files():
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(
                    _personal_path_hits(text), [],
                    f"{path.name} hardcodes a real personal path",
                )


class TestMarkdownLinkIntegrity(unittest.TestCase):
    def test_relative_links_resolve_to_real_files(self) -> None:
        for md in _md_files():
            text = md.read_text(encoding="utf-8")
            for m in LINK_RE.finditer(text):
                target = m.group(1).split("#", 1)[0]
                resolved = (md.parent / target).resolve()
                with self.subTest(md=md.relative_to(ROOT).as_posix(), link=target):
                    self.assertTrue(resolved.is_file(), f"broken link: {target}")

    def test_no_reference_to_deleted_channel_cli(self) -> None:
        for md in _md_files():
            text = md.read_text(encoding="utf-8")
            with self.subTest(md=md.relative_to(ROOT).as_posix()):
                self.assertNotIn("channel-cli", text)


class TestSubcommandContract(unittest.TestCase):
    def test_only_four_valid_subcommands_used_in_docs(self) -> None:
        used: set[str] = set()
        for md in _md_files():
            text = md.read_text(encoding="utf-8")
            used.update(AUDIT_SUB_RE.findall(text))
        self.assertTrue(used, "no audit_state.py subcommand found in any .md")
        self.assertEqual(used & REMOVED_SUBCOMMANDS, set())
        self.assertEqual(used - VALID_SUBCOMMANDS, set(), f"unexpected subcommands: {sorted(used - VALID_SUBCOMMANDS)}")


class TestSkillContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = (ROOT / "SKILL.md").read_text(encoding="utf-8")

    def _frontmatter(self) -> str:
        self.assertTrue(self.text.startswith("---"), "SKILL.md must start with frontmatter")
        end = self.text.find("\n---", 3)
        self.assertGreater(end, 0, "SKILL.md frontmatter is not closed")
        return self.text[:end]

    def test_frontmatter_yield_clause_and_trigger(self) -> None:
        fm = self._frontmatter()
        self.assertIn("技能推荐", fm)
        self.assertIn("codex账号", fm)

    def test_ssot_ten_hard_redline_keywords(self) -> None:
        for kw in SSOT_REDLINE_KEYWORDS:
            with self.subTest(keyword=kw):
                self.assertIn(kw, self.text)

    def test_p0_admission_three_questions(self) -> None:
        self.assertIn("P0 真实场景准入三问", self.text)

    def test_three_terminal_states(self) -> None:
        for state in ("三终态", "通过", "待核实", "不通过"):
            with self.subTest(state=state):
                self.assertIn(state, self.text)

    def test_completion_marker(self) -> None:
        self.assertIn("✅✅✅已完成修改✅✅✅", self.text)

    def test_four_line_battle_status_card_skeleton(self) -> None:
        self.assertIn("开局首条回复必先完整展示 1 次", self.text)
        self.assertIn("已完成步骤不再展示", self.text)
        for block in FENCE_TEXT_RE.findall(self.text):
            lines = [ln for ln in block.splitlines() if ln.strip()]
            if any("- Agent A：" in ln for ln in lines):
                self.assertEqual(len(lines), 4, "battle-status-card skeleton must be 4 lines")
                self.assertTrue(any("🔴执行中" in ln for ln in lines))
                self.assertTrue(any("- Agent B：" in ln for ln in lines))
                self.assertTrue(any("- 🛠️ 写码端：" in ln for ln in lines))
                self.assertFalse(any("🔵 Agent A" in ln or "🔴 审查 B" in ln for ln in lines))
                return
        self.fail("no 4-line battle-status-card skeleton with - Agent A： found")

    def test_readonly_and_anti_skip_locks(self) -> None:
        self.assertIn("本窗全程严禁修改", self.text)
        self.assertIn("只读锁", self.text)
        self.assertIn("严禁擅自中断或跳过对抗", self.text)

    def test_mode4_never_auto_unlocked(self) -> None:
        self.assertIn("模式 4 永不自动解锁", self.text)
        self.assertIn("在本窗口直接修改", self.text)
        self.assertIn("严禁解锁", self.text)

    def test_zero_config_oneshot_and_intent_routing(self) -> None:
        self.assertIn("零配置", self.text)
        self.assertIn("一键直跑", self.text)
        self.assertIn("意图分流", self.text)
        self.assertIn("严禁重头双审或本窗裸改", self.text)
        single_line_blocks = [
            b.strip() for b in FENCE_TEXT_RE.findall(self.text)
        ]
        self.assertIn("按刚定稿的方案，继续走阶段 3 派写码端改并做改后盲验", single_line_blocks)

    def test_settings_view_before_edit_contract(self) -> None:
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        self.assertIn("严禁弹出 `ask_question`", ux)
        self.assertIn("仅在设置页回复 `修改`", ux)
        self.assertIn("| 编号 | 设置项 | 当前生效 | 可改为 |", ux)
        self.assertIn("加速模式实时状态", ux)
        self.assertIn("须明示对应菜单 `0–4` 的分流关系", ux)
        self.assertIn("随任务轻重自动升降", ch)

    def test_subagent_reviewer_a_hybrid_contract(self) -> None:
        ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        self.assertIn("后台子代理 Agent A 兼顾主窗协议", ch)
        self.assertIn("前情客观透传", ch)
        self.assertIn('Model="inherit"', ch)
        self.assertIn("带证交卷免重读", ch)
        self.assertIn("用户已确认背景与硬约束", tpl)
        self.assertIn("后台子代理（只读·自动带前情）", ux)
        self.assertIn("后台子代理（省空间·自动带前情）", ux)
        self.assertIn("窗口常用口令速查", ux)
        self.assertIn("各项配置详解", ux)
        self.assertIn("按刚定稿的方案，继续走阶段 3 派写码端改并做改后盲验", ux)
        self.assertIn("在本窗口直接修改", ux)


class TestWorkflowOptimizationContracts(unittest.TestCase):
    def test_fallback_order_and_two_second_probe_contract(self) -> None:
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        readme_path = ROOT / "README.md"
        readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None
        self.assertIn("| 编号 | 设置项 | 当前生效 | 可改为 |", ux)
        self.assertIn("写码备胎顺序", ux)
        self.assertRegex(ux, r"\| `7` \|")
        self.assertIn("9 项全开放", skill)
        self.assertNotIn("8 项全开放", skill)
        docs = [("ux", ux), ("channel", ch), ("skill", skill)]
        if readme is not None:
            docs.append(("readme", readme))
        for label, text in docs:
            with self.subTest(doc=label):
                self.assertIn("executor.fallback_order", text)
                self.assertIn("2 秒", text)
                self.assertIn("pause", text)
                self.assertIn("dsh_info(check_backend=True)", text)
                self.assertIn("och_info(check_backend=True)", text)
                self.assertIn("codex_info(check_backend=True)", text)
                self.assertIn("backend_probe", text)
                self.assertIn("缺少 `backend_probe` 返回时不得认定后端已可用", text)
        reachable_docs = [ch, skill]
        if readme is not None:
            reachable_docs.append(readme)
        for doc in reachable_docs:
            self.assertIn("reachable=false", doc)
        self.assertIn("dsh_info(check_backend=True)", ch)
        self.assertIn("och_info(check_backend=True)", ch)
        self.assertIn("codex_info(check_backend=True)", ch)
        self.assertIn("backend_probe", ch)
        self.assertNotRegex(ch, r"dsh_info\(\)`?\s*探可达")
        self.assertNotRegex(ch, r"och_info\(\)`?\s*探可达")
        self.assertIn("current_window", ch)
        self.assertIn("严禁静默切", ch)
        self.assertIn("写入受理未知", skill)
        if readme is not None:
            self.assertIn("严禁切备胎重派", readme)

    def test_out_of_repo_write_split_and_pending_publish_contract(self) -> None:
        tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        for token in ("WORKSPACE", "PUBLISH", "NO_WRITE", "2.1 仓内改码与单测", "2.2 仓外发布/迁移"):
            with self.subTest(token=token):
                self.assertIn(token, tpl)
        self.assertIn("表头严禁含「处置」字样", tpl)
        header_idx = tpl.find("| 关联编号 |")
        self.assertGreater(header_idx, 0)
        header_end = tpl.find("|`", header_idx)
        self.assertGreater(header_end, header_idx)
        self.assertNotIn("处置", tpl[header_idx:header_end + 1])
        self.assertIn("pending_publish=true", tpl)
        self.assertIn("待发布：是", tpl)
        for doc in (ch, hand, skill):
            with self.subTest(doc=doc[:20]):
                self.assertIn("2.1", doc)
                self.assertIn("2.2", doc)
                self.assertIn("reply_file", doc)
                self.assertIn("add_dirs", doc)
                self.assertIn("✅✅✅已完成修改✅✅✅", doc)
        self.assertIn("pending_publish=true", skill)
        self.assertIn("待发布：是", skill)

    def test_project_guardrails_memory_contract(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        readme_path = ROOT / "README.md"
        readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        self.assertIn("project_guardrails", skill)
        self.assertIn("历史项目保护点备忘", skill)
        self.assertIn("历史项目保护点备忘", tpl)
        goal_idx = tpl.find("## 本次审查目标")
        mem_idx = tpl.find("历史项目保护点备忘")
        self.assertGreater(goal_idx, 0)
        self.assertGreater(mem_idx, goal_idx)
        if readme is not None:
            self.assertIn("_project-memory", readme)
            self.assertIn("prefs memory", readme)
        self.assertIn("prefs memory", ux)
        self.assertIn("prefs memory", skill)

    def test_email_rule_contract(self) -> None:
        sg = (ROOT / "scripts" / "sanitize_gate.py").read_text(encoding="utf-8")
        self.assertIn("[LEAK-EMAIL]", sg)
        self.assertIn("SAFE_EMAIL_DOMAINS", sg)
        self.assertIn("has_real_email", sg)

    def test_phase2_speedup_contracts(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        ch_fb = (ROOT / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8")
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        readme_path = ROOT / "README.md"
        readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None

        skill_contracts = {
            "redline4_battle_card_triggers": (
                "除纯等待心跳豁免外，阶段切换、每次子批次派单、单批次独立收卷与异常排查/权限处置顶部均必须重打下方 4 行动态三端战况卡",
                "「只审不改」隐藏第 4 行例外",
            ),
            "stage3_multi_root_pointer": (
                "跨 2–3 个无依赖独立 `WORKSPACE` 工作根可按 `channel-mcp.md` 以 `wait_seconds=0` 并行异步派发并各绑独占回执，单批失败不盲杀兄弟批次",
            ),
            "stage4_verify_v2_downgrade": (
                "纯回归或净增删 `<200` 行强制内联精简 diff 且默认自动降 `medium`，高危安全/权限或用户显式锁档除外",
            ),
        }
        for group, literals in skill_contracts.items():
            for literal in literals:
                with self.subTest(doc="skill", group=group, literal=literal):
                    self.assertIn(literal, skill)

        cold_channel_contracts = {
            "timer_interleaving": (
                "低频等待与定时器穿插",
                "MAX_WAIT_SECONDS=75",
                "首次 `*_status(wait_seconds=75)`",
                "120–180s",
                "如 `schedule`",
                "优先 `*_status(wait_seconds=0)` 快照不叠加 75s",
                "无定时器回退低频 `wait_seconds=75`",
                "桌面版待审批或零进展告警时不拉长",
                "每阶段仅保留 1 个有效唤醒，收卷即取消",
            ),
            "multi_root_concurrency": (
                "多目录并发写码",
                "默认 `2–3` 个无依赖独立 `WORKSPACE` 工作根",
                "禁借 `add_dirs` 跨根合写或混入 `PUBLISH`",
                "以 `wait_seconds=0` 并行异步派发并各自绑定独占回执",
                "`<EXCHANGE_DIR>/exec-01-reply.md`",
                "`exec-02-reply.md`",
                "严禁盲杀正常推进的兄弟批次",
                "全部收卷后统一汇总处置",
                "每次子批次派单/单批次收卷/异常排查必重打 4 行战况卡",
            ),
        }
        for group, literals in cold_channel_contracts.items():
            for literal in literals:
                with self.subTest(doc="channel-fallback-and-cli", group=group, literal=literal):
                    self.assertIn(literal, ch_fb)

        channel_contracts = {
            "precise_dispatch": (
                "精准派单要素",
                "精确目标文件路径",
                "关键行号范围/符号双锚点",
                "目标验证命令",
                "本批次独占 `reply_file`",
            ),
            "verify_v2_downgrade_chain": (
                "阶段 4 首次盲验（`verify-v1`）",
                "阶段 4 回归收口（`verify-v2`）",
                "用户显式锁档 > 高危安全/权限保高档 > `diff_complete=false` 禁局部放行 > 纯回归或总 diff `<200` 行",
                "严格界定 199/200/201 边界：199 行命中、200/201 行不因行数降档",
                "强制内联脱敏精简 diff 并默认自动降 `medium`",
                "DSH 将外部传入的 `medium` 映射为实际 `high`",
                "`verify-v1` 与 `verify-v2` 均**省略 `session_id` 强开全新只读会话**",
            ),
        }
        for group, literals in channel_contracts.items():
            for literal in literals:
                with self.subTest(doc="channel", group=group, literal=literal):
                    self.assertIn(literal, ch)

        # ux-menu always ships; README may be absent in installed global copies.
        for label, text in [("ux", ux)] + ([("readme", readme)] if readme is not None else []):
            for literal in ("verify-v2", "`medium`", "120–180s", "wait_seconds=0", "2–3"):
                with self.subTest(doc=label, literal=literal):
                    self.assertIn(literal, text)
        self.assertIn("多目录并发写码", ux)
        self.assertIn("定时器唤醒", ux)
        if readme is not None:
            self.assertIn("严禁盲杀正常推进的兄弟批次", readme)
            self.assertIn("强制内联脱敏精简 diff 并默认自动降 `medium`", readme)


class TestBatchW3Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        cls.ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        cls.ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.ch_fb = (ROOT / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8")
        cls.tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")
        readme_path = ROOT / "README.md"
        cls.readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None

    def test_signal_wake_preferred_with_timer_fallback(self) -> None:
        self.assertIn("**信号文件秒级自动唤醒（长作业首选）**", self.ch)
        self.assertIn("scripts/wait_signals.py", self.ch)
        self.assertIn("**低频等待与定时器穿插（无信号文件/旧桥/无后台唤醒兜底）**", self.ch_fb)
        self.assertIn("wait_seconds=0", self.ch)
        if self.readme is not None:
            self.assertIn("信号文件秒级自动唤醒", self.readme)
            self.assertIn("120–180s", self.readme)
            self.assertIn("定时器唤醒", self.readme)

    def test_settings_table_rows_eight_and_nine(self) -> None:
        self.assertRegex(self.ux, r"\| `8` \| 审查强度档位（变速箱） \|")
        self.assertRegex(self.ux, r"\| `9` \| 写码推理配速 \|")
        self.assertIn("标准（推荐） / 闪电 / 重装甲", self.ux)
        self.assertIn(
            "自动配速（推荐） / 锁定 low / 锁定 medium / 锁定 high / 锁定 xhigh",
            self.ux,
        )
        self.assertRegex(self.ux, r"\| `7` \| 写码备胎顺序 \|")
        self.assertRegex(self.ux, r"\| `0` \| 恢复默认设置 \|")
        self.assertIn("`8` 审查强度档位（变速箱）", self.ux)
        self.assertIn("`9` 写码推理配速", self.ux)
        self.assertIn("`review_tier`", self.ux)
        self.assertIn("executor.variant", self.ux)
        self.assertIn("支持 `auto`", self.ux)

    def test_three_tier_gearbox_docs(self) -> None:
        for literal in (
            "三档变速箱",
            "`fast` 闪电 / `standard` 标准 / `heavy` 重装甲",
            "与运行模式 `0–4` 正交",
            "红蓝对抗 闪电/重装甲 <任务>",
            "RED_BLUE_AUDIT_TIER",
        ):
            with self.subTest(doc="skill", literal=literal):
                self.assertIn(literal, self.skill)
        self.assertIn("审查强度档位（变速箱）", self.ux)
        self.assertIn("三档变速箱", self.ch)
        self.assertIn("闪电", self.ux)
        self.assertIn("重装甲", self.ux)
        if self.readme is not None:
            self.assertIn("三档审查变速箱", self.readme)

    def test_write_auto_effort_and_construction_drawing(self) -> None:
        for literal in (
            "写码端自动配速映射",
            "`\"\"`/`auto`",
            "严禁直传桥接",
            "小修 / 文档 / 单测→`low`",
            "`standard` 标准档 / 常规→`medium`",
            "DSH 映射实际 `high`",
            "`heavy` 重装甲档 / 高危",
            "显式锁定 `low`/`medium`/`high`/`xhigh` 时原样透传",
            "施工图纸预打包硬纪律",
            "精准派单要素",
            "唯一 1 条聚合最终验证命令",
        ):
            with self.subTest(doc="channel", literal=literal):
                self.assertIn(literal, self.ch)
        for literal in (
            "review_tier=standard",
            "fix_used=0",
            "写码端施工图纸预打包骨架",
            "行号+符号双锚点",
            "唯一 1 条聚合最终验证命令",
            "本批次独占回执",
        ):
            with self.subTest(doc="templates-debate", literal=literal):
                self.assertIn(literal, self.tpl)
        for literal in (
            "写码端施工图纸要素",
            "本批根（`WORKSPACE` 单项目根）",
            "行号+符号双锚点",
            "唯一 1 条聚合最终验证命令",
        ):
            with self.subTest(doc="manual-handoff", literal=literal):
                self.assertIn(literal, self.hand)

    def test_no_real_trigger_no_p0_contract(self) -> None:
        for doc_label, text in (
            ("skill", self.skill),
            ("channel", self.ch),
            ("manual", self.hand),
        ):
            with self.subTest(doc=doc_label):
                self.assertIn("无真实触发路径不认 P0", text)
                self.assertIn("`>=3` 个独立事件微秒级同刻交错", text)
                self.assertIn("剩余风险备忘", text)
        self.assertIn("剩余风险列表禁写 `[P0]`", self.hand)
        if self.readme is not None:
            self.assertIn("无真实触发路径不认 P0", self.readme)

    def test_preflight_inline_guidance_contract(self) -> None:
        for doc_label, text in (
            ("skill", self.skill),
            ("channel", self.ch),
            ("manual", self.hand),
        ):
            with self.subTest(doc=doc_label):
                self.assertIn("diff-baseline --preflight", text)
        self.assertIn("无需重复敲命令核查编码/换行/文件清单与缓存扫描", self.ch)
        self.assertIn("无需重复敲命令核查编码/换行/文件清单与缓存扫描", self.hand)
        self.assertIn("VERIFY_BUDGET_EXHAUSTED", self.skill)
        self.assertIn("fast_single_b_verify", self.ch)
        if self.readme is not None:
            self.assertIn("diff-baseline --preflight", self.readme)
            self.assertIn("suppressed_due_to_sanitize_findings", self.readme)
            self.assertIn("三期 5 项提速能力", self.readme)

    def test_audit_state_top_level_four_subcommands_only(self) -> None:
        src = (ROOT / "scripts" / "audit_state.py").read_text(encoding="utf-8")
        top_level = set(re.findall(r'(?<![A-Za-z0-9_])sub\.add_parser\("([^"]+)"', src))
        self.assertEqual(top_level, VALID_SUBCOMMANDS)
        self.assertIn('"--preflight"', src)
        self.assertIn('"--block-user-paths"', src)
        self.assertIn('"--allow-private-ip"', src)


class TestPassFirstBatchAndEffortContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        cls.tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")

    @staticmethod
    def _section(text: str, start_heading: str, end_heading: str | None = None) -> str:
        start = text.find(start_heading)
        assert start >= 0, f"missing heading: {start_heading}"
        if end_heading is None:
            return text[start:]
        end = text.find(end_heading, start + len(start_heading))
        assert end > start, f"missing end heading: {end_heading}"
        return text[start:end]

    def test_pass_first_and_three_forced_downgrades(self) -> None:
        for literal in (
            "无真实可触发阻塞 Bug 即放行",
            "人工硬拼矛盾入参",
            "内部哨兵字段组合",
            "`>=3` 个独立事件微秒级同刻交错",
            "纯代码风格、命名偏好、未要求的额外测试覆盖挑刺",
            "剩余风险备忘",
            "极简签过",
        ):
            with self.subTest(doc="skill", literal=literal):
                self.assertIn(literal, self.skill)

        r1_sec = self._section(self.tpl, "## 三、阶段 1", "## 四、阶段 2")
        r2_sec = self._section(self.tpl, "## 四、阶段 2", "## 五、阶段 3")
        for label, sec in (("r1", r1_sec), ("r2", r2_sec)):
            with self.subTest(section=label):
                self.assertGreaterEqual(sec.count("无真实可触发阻塞 Bug 即放行"), 3)
                self.assertIn("人工硬拼矛盾入参", sec)
                self.assertIn("内部哨兵", sec)
                self.assertIn("3–4 行", sec)
        self.assertIn("5 行内直接签过", r1_sec)
        self.assertIn("盲审自证", r1_sec)
        self.assertIn("4 列签收表绝不可省略", r2_sec)
        self.assertIn("[ID-ANCHOR]", r2_sec)
        self.assertIn("全面达成一致（零剩余纷争）", r2_sec)

        sec23 = self._section(self.ch, "### 2.3", "## 三、")
        self.assertGreaterEqual(sec23.count("无真实可触发阻塞 Bug 即放行"), 2)
        for literal in (
            "人工硬拼矛盾入参",
            "内部哨兵字段组合",
            "5 行内签过",
            "3–4 行",
            "盲审自证",
            "4 列签收表",
            "严禁对同一修复点继续构造新的矛盾假样本二次狙击",
            "严禁翻扫已核销模块",
        ):
            with self.subTest(doc="channel-2.3", literal=literal):
                self.assertIn(literal, sec23)

        sec4 = self._section(self.hand, "## 四、阶段 4A")
        self.assertGreaterEqual(sec4.count("无真实可触发阻塞 Bug 即放行"), 3)
        for literal in (
            "人工硬拼矛盾入参",
            "内部哨兵字段组合",
            "5 行内签过",
            "3–4 行",
            "盲审自证",
            "严禁对同一修复点继续构造新的矛盾假样本二次狙击",
            "严禁翻扫已核销模块",
        ):
            with self.subTest(doc="manual-sec4", literal=literal):
                self.assertIn(literal, sec4)

    def test_e1_memory_test_batching_and_soft_call_caps(self) -> None:
        sec23 = self._section(self.ch, "### 2.3", "## 三、")
        sec4 = self._section(self.hand, "## 四、阶段 4A")
        for label, text in (
            ("templates-debate", self.tpl),
            ("channel-2.3", sec23),
            ("manual-sec4", sec4),
        ):
            for literal in (
                "隔离只读内存脚本",
                "真实函数验证",
                "1–2 条命令/脚本",
                "1–2 个统一",
                "一次跑完",
                "<=12",
                "6–10",
                "<=6",
                "3–5",
            ):
                with self.subTest(doc=label, literal=literal):
                    self.assertIn(literal, text)
        self.assertIn("白名单", self._section(self.tpl, "## 三、阶段 1", "## 四、阶段 2"))
        self.assertIn("白名单", sec23)

    def test_effort_routing_and_explicit_reasoning_effort_anti_ultra(self) -> None:
        sec21 = self._section(self.ch, "### 2.1", "### 2.2")
        sec22 = self._section(self.ch, "### 2.2", "### 2.3")
        sec23 = self._section(self.ch, "### 2.3", "## 三、")
        for label, sec in (("2.1", sec21), ("2.2", sec22)):
            for literal in (
                "无高危风险的小改/文档/单模块/常规提示词或前端调整",
                "跨模块核心业务逻辑",
                "并发锁",
                "必须显式传入 `reasoning_effort`",
                "ultra",
            ):
                with self.subTest(section=label, literal=literal):
                    self.assertIn(literal, sec)
        self.assertIn("随任务轻重自动升降", sec21)
        self.assertGreaterEqual(sec23.count("必须显式传入 `reasoning_effort`"), 2)
        self.assertIn("严禁省略", sec23)
        self.assertIn("ultra", sec23)

    def test_conflicting_old_wording_removed(self) -> None:
        self.assertNotIn("每条精炼 6–8 行", self.tpl)
        self.assertNotIn("从零开始的深度只读审查", self.tpl)
        self.assertNotIn("低优 <= 5 条", self.tpl)
        self.assertNotIn("从零开始的改后只读盲验", self.hand)
        self.assertNotIn("R1 独立全仓盲审", self.ch)


class TestSanitizeGateIntegration(unittest.TestCase):
    def test_gate_exits_zero_on_repo_docs_and_scripts(self) -> None:
        args = [sys.executable, "-B", "scripts/sanitize_gate.py", "--block-user-paths", "SKILL.md"]
        if (ROOT / "README.md").is_file():
            args.append("README.md")
        args += ["references", "scripts"]
        proc = subprocess.run(
            args,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestPhase4SpeedupAndColdHotSplitContracts(unittest.TestCase):
    """P4 contracts: hot-path byte cap, Agent A symmetry, smart verify routing, one-shot pack, cold shard."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        cls.ch = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.ch_fb = (ROOT / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8")
        cls.tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")
        cls.src = (ROOT / "scripts" / "audit_state.py").read_text(encoding="utf-8")

    def test_hot_path_byte_budget_locks_at_least_40_percent_reduction(self) -> None:
        # Strip optional global-only Section 6 so both source repo and global copy share a uniform cap.
        sec6_idx = self.ch.find("\n## 六、")
        ch_core = self.ch[:sec6_idx] if sec6_idx > 0 else self.ch
        hot_core_bytes = len(ch_core.encode("utf-8")) + len(self.tpl.encode("utf-8"))
        # Source 3-piece baseline is 60,018 B; <= 36,010 B guarantees >= 40.0% reduction.
        self.assertLessEqual(
            hot_core_bytes,
            36010,
            f"hot-path core docs (channel-mcp sans optional ## 六 + templates-debate) = {hot_core_bytes} B > 36010 B",
        )
        # If optional global-only Section 6 is present, full 3-piece must also be <= 39,616 B (>= 40% vs 66,028 B).
        if sec6_idx > 0:
            hot_full_bytes = len(self.ch.encode("utf-8")) + len(self.tpl.encode("utf-8"))
            self.assertLessEqual(
                hot_full_bytes,
                39616,
                f"global hot-path full docs = {hot_full_bytes} B > 39616 B",
            )

    def test_agent_a_symmetric_slimming_and_subagent_tier_contract(self) -> None:
        self.assertIn("A 含后台子代理 A 与 B 对称执行", self.skill)
        self.assertIn("标准高档只读模型", self.ch)
        self.assertIn('Model="inherit"', self.ch)
        self.assertIn("A/B 对称瘦身", self.ch)
        self.assertIn("R1/R2 热路径 A/B 双端对称硬约束", self.ch)
        self.assertIn("A（本窗/后台子代理）与 B 对称执行", self.tpl)
        self.assertIn("后台子代理 A 复用同等铁律", self.tpl)

    def test_post_fix_smart_verify_routing_and_hard_block_contract(self) -> None:
        for label, text in (
            ("skill", self.skill),
            ("channel", self.ch),
            ("manual", self.hand),
        ):
            for literal in (
                "verify_mode=single_b",
                "verify_mode=dual",
                "review_tier=heavy",
                "diff_complete=false",
                "SINGLE_B_VERIFY_DENIED",
            ):
                with self.subTest(doc=label, literal=literal):
                    self.assertIn(literal, text)
        for label, text in (("skill", self.skill), ("channel", self.ch)):
            self.assertIn("设计期 R1 死守 A + B", text, label)
            self.assertIn("r1-agent-a.md", text, label)
            self.assertIn("离线单测基线", text, label)

    def test_oneshot_verify_task_and_three_line_startup_menu_contract(self) -> None:
        for label, text in (("skill", self.skill), ("channel", self.ch)):
            for literal in (
                "--write-verify-task",
                "startup_menu",
                "--whitelist-files",
                "ux-menu-and-config.md",
                "templates-manual-handoff.md",
                "channel-fallback-and-cli.md",
            ):
                with self.subTest(doc=label, literal=literal):
                    self.assertIn(literal, text)
        self.assertIn('"--write-verify-task"', self.src)
        self.assertIn('"--verify-mode"', self.src)
        self.assertIn('"--whitelist-files"', self.src)
        self.assertIn("startup_menu", self.src)
        self.assertIn("SINGLE_B_VERIFY_DENIED", self.src)
        top_level = set(re.findall(r'(?<![A-Za-z0-9_])sub\.add_parser\("([^"]+)"', self.src))
        self.assertEqual(top_level, VALID_SUBCOMMANDS)

    def test_cold_shard_routing_and_preserved_section_numbers(self) -> None:
        # channel-mcp.md must preserve sections 一..五 in exact order without renumbering.
        headings = [
            "## 一、4 类正交审查视角清单",
            "## 二、通道 0：",
            "## 三、通道 A：",
            "## 四、MCP 进展心跳治理",
            "## 五、通道 B：",
        ]
        positions = [self.ch.find(h) for h in headings]
        for h, pos in zip(headings, positions):
            self.assertGreaterEqual(pos, 0, f"missing preserved section heading: {h}")
        self.assertEqual(positions, sorted(positions), "section numbers reordered in channel-mcp.md")
        self.assertIn("channel-fallback-and-cli.md", self.ch)
        self.assertIn("channel-fallback-and-cli.md", self.skill)
        for cold_h in ("## 一、", "## 二、", "## 三、", "## 四、", "## 五、"):
            self.assertIn(cold_h, self.ch_fb)


if __name__ == "__main__":
    unittest.main()
