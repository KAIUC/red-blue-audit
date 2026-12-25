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

import ast
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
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


def _py_files_under(directory: pathlib.Path) -> list[pathlib.Path]:
    return sorted(
        p for p in directory.rglob("*.py")
        if "__pycache__" not in p.parts and ".git" not in p.parts
    )


def _contract_files() -> list[pathlib.Path]:
    files = [ROOT / "SKILL.md"]
    if (ROOT / "README.md").is_file():
        files.append(ROOT / "README.md")
    files += sorted((ROOT / "references").glob("*.md"))
    files += _py_files_under(ROOT / "scripts")
    if (ROOT / "tools").is_dir():
        files += _py_files_under(ROOT / "tools")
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

    def test_skill_md_byte_budget_and_protocol_details_link(self) -> None:
        raw_bytes = (ROOT / "SKILL.md").read_bytes()
        self.assertLessEqual(
            len(raw_bytes),
            12288,
            f"SKILL.md = {len(raw_bytes)} B > 12288 B cap",
        )
        self.assertIn("./references/protocol-details.md", self.text)
        proto_path = ROOT / "references" / "protocol-details.md"
        self.assertTrue(proto_path.is_file(), "missing references/protocol-details.md")
        proto_bytes = proto_path.read_bytes()
        self.assertFalse(proto_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM in protocol-details.md")
        self.assertNotIn(b"\r", proto_bytes, "CRLF in protocol-details.md")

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
        self.assertIn("正常 Markdown 引用块", self.text)
        self.assertIn("严禁套 `text` 或任何代码块外框", self.text)

        for block in FENCE_TEXT_RE.findall(self.text):
            self.assertNotIn(
                "Agent A",
                block,
                "battle-status-card must not be wrapped inside a fenced text block",
            )

        r4_start = self.text.find("4. **本窗只读闸门")
        r5_start = self.text.find("\n5. ", r4_start)
        self.assertGreater(r4_start, 0, "Redline 4 not found in SKILL.md")
        self.assertGreater(r5_start, r4_start, "Redline 5 boundary not found in SKILL.md")
        runs: list[list[str]] = []
        cur: list[str] = []
        for ln in self.text[r4_start:r5_start].splitlines():
            if ln.lstrip().startswith(">"):
                cur.append(ln.lstrip())
            elif cur:
                runs.append(cur)
                cur = []
        if cur:
            runs.append(cur)

        matched = [run for run in runs if any("Agent A" in ln for ln in run)]
        self.assertEqual(len(matched), 1, "expected exactly 1 battle-status-card blockquote under Redline 4")
        card = matched[0]
        self.assertEqual(len(card), 4, "battle-status-card skeleton must be 4 lines")
        self.assertTrue(any("🔴执行中" in ln for ln in card))
        self.assertTrue(any("Agent A" in ln for ln in card))
        self.assertTrue(any("Agent B" in ln for ln in card))
        self.assertTrue(any("🛠️ 写码端" in ln for ln in card))
        self.assertFalse(any("🔵 Agent A" in ln or "🔴 审查 B" in ln for ln in card))

        codex_acc = (ROOT / "references" / "codex-accounts.md").read_text(encoding="utf-8")
        self.assertIn("正常 Markdown", codex_acc)
        self.assertIn("严禁外层再套 `markdown`/`text` 等任何代码块", codex_acc)

        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        h23_idx = ux.find("### 2.3")
        self.assertGreater(h23_idx, 0, "section 2.3 heading missing in ux-menu-and-config.md")
        h23_line = ux[h23_idx:].splitlines()[0]
        self.assertIn("正常 Markdown", h23_line)
        self.assertIn("严禁外层套 `markdown`/`text` 代码块", h23_line)
        self.assertNotIn("原样输出", h23_line)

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
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        skill_plus_proto = skill + "\n" + proto
        readme_path = ROOT / "README.md"
        readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None
        self.assertIn("| 编号 | 设置项 | 当前生效 | 可改为 |", ux)
        self.assertIn("写码备胎顺序", ux)
        self.assertRegex(ux, r"\| `7` \|")
        self.assertIn("9 项全开放", skill_plus_proto)
        self.assertNotIn("8 项全开放", skill_plus_proto)
        docs = [("ux", ux), ("channel", ch), ("skill+proto", skill_plus_proto)]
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
        reachable_docs = [ch, skill_plus_proto]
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
        self.assertIn("写入受理未知", skill_plus_proto)
        if readme is not None:
            self.assertIn("严禁切备胎重派", readme)

    def test_out_of_repo_write_split_and_pending_publish_contract(self) -> None:
        tpl = (
            (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "references" / "templates-converge.md").read_text(encoding="utf-8")
        )
        ch = (
            (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        )
        hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        skill_plus_proto = skill + "\n" + proto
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
        for doc in (ch, hand, skill_plus_proto):
            with self.subTest(doc=doc[:20]):
                self.assertIn("2.1", doc)
                self.assertIn("2.2", doc)
                self.assertIn("reply_file", doc)
                self.assertIn("add_dirs", doc)
                self.assertIn("✅✅✅已完成修改✅✅✅", doc)
        self.assertIn("pending_publish=true", skill)
        self.assertIn("待发布：是", skill_plus_proto)

    def test_project_guardrails_memory_contract(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        skill_plus_proto = skill + "\n" + proto
        tpl = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        readme_path = ROOT / "README.md"
        readme = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else None
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        self.assertIn("project_guardrails", skill_plus_proto)
        self.assertIn("历史项目保护点备忘", skill_plus_proto)
        self.assertIn("历史项目保护点备忘", tpl)
        goal_idx = tpl.find("## 本次审查目标")
        mem_idx = tpl.find("历史项目保护点备忘")
        self.assertGreater(goal_idx, 0)
        self.assertGreater(mem_idx, goal_idx)
        if readme is not None:
            self.assertIn("_project-memory", readme)
            self.assertIn("prefs memory", readme)
        self.assertIn("prefs memory", ux)
        self.assertIn("prefs memory", skill_plus_proto)

    def test_email_rule_contract(self) -> None:
        sg = (ROOT / "scripts" / "sanitize_gate.py").read_text(encoding="utf-8")
        self.assertIn("[LEAK-EMAIL]", sg)
        self.assertIn("SAFE_EMAIL_DOMAINS", sg)
        self.assertIn("has_real_email", sg)

    def test_phase2_speedup_contracts(self) -> None:
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        skill_plus_proto = skill + "\n" + proto
        ch = (
            (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        )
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
                with self.subTest(doc="skill+proto", group=group, literal=literal):
                    self.assertIn(literal, skill_plus_proto)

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
        cls.proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        cls.skill_plus_proto = cls.skill + "\n" + cls.proto
        cls.ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        cls.ch_hot = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        cls.ch = cls.ch_hot + "\n" + cls.ch_exec
        cls.ch_fb = (ROOT / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8")
        cls.tpl_hot = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.tpl_conv = (ROOT / "references" / "templates-converge.md").read_text(encoding="utf-8")
        cls.tpl = cls.tpl_hot + "\n" + cls.tpl_conv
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
            with self.subTest(doc="skill+proto", literal=literal):
                self.assertIn(literal, self.skill_plus_proto)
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
            ("skill+proto", self.skill_plus_proto),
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
            ("skill+proto", self.skill_plus_proto),
            ("channel", self.ch),
            ("manual", self.hand),
        ):
            with self.subTest(doc=doc_label):
                self.assertIn("diff-baseline --preflight", text)
        self.assertIn("无需重复敲命令核查编码/换行/文件清单与缓存扫描", self.ch)
        self.assertIn("无需重复敲命令核查编码/换行/文件清单与缓存扫描", self.hand)
        self.assertIn("VERIFY_BUDGET_EXHAUSTED", self.skill_plus_proto)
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
        cls.proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        cls.skill_plus_proto = cls.skill + "\n" + cls.proto
        cls.tpl_hot = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.tpl_conv = (ROOT / "references" / "templates-converge.md").read_text(encoding="utf-8")
        cls.tpl = cls.tpl_hot + "\n" + cls.tpl_conv
        cls.ch_hot = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        cls.ch = cls.ch_hot + "\n" + cls.ch_exec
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
        self.assertIn("无真实可触发阻塞 Bug 即放行", self.skill)
        for literal in (
            "无真实可触发阻塞 Bug 即放行",
            "人工硬拼矛盾入参",
            "内部哨兵字段组合",
            "`>=3` 个独立事件微秒级同刻交错",
            "纯代码风格、命名偏好、未要求的额外测试覆盖挑刺",
            "剩余风险备忘",
            "极简签过",
        ):
            with self.subTest(doc="skill+proto", literal=literal):
                self.assertIn(literal, self.skill_plus_proto)

        # Compact 5-column checklist, 8 KB report cap, and json:rba-card protocol in templates-debate.md
        for literal in (
            "编号 | 严重度 | 文件:行号 | 1 句根因 | 1 句最小改法",
            "<= 8 KB",
            "json:rba-card",
        ):
            with self.subTest(doc="templates-debate", literal=literal):
                self.assertIn(literal, self.tpl)

        r1_sec = self._section(self.tpl, "## 三、阶段 1", "## 四、阶段 2")
        r2_sec = self._section(self.tpl, "## 四、阶段 2", "## 五、阶段 3")
        for label, sec in (("r1", r1_sec), ("r2", r2_sec)):
            with self.subTest(section=label):
                self.assertGreaterEqual(sec.count("无真实可触发阻塞 Bug 即放行"), 3)
                self.assertIn("SKILL.md", sec)
                self.assertIn("protocol-details.md", sec)
                self.assertIn("3–4 行", sec)
        self.assertIn("5 行内直接签过", r1_sec)
        self.assertIn("盲审自证", r1_sec)
        self.assertIn("4 列签收表绝不可省略", r2_sec)
        self.assertIn("[ID-ANCHOR]", r2_sec)
        self.assertIn("全面达成一致（零剩余纷争）", r2_sec)

        sec23 = self._section(self.ch_hot, "### 2.3", "## 三、") + "\n" + self.ch_exec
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
        sec23 = self._section(self.ch_hot, "### 2.3", "## 三、") + "\n" + self.ch_exec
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
        sec21 = self._section(self.ch_hot, "### 2.1", "### 2.2")
        sec22 = self._section(self.ch_hot, "### 2.2", "### 2.3")
        sec23 = self._section(self.ch_hot, "### 2.3", "## 三、") + "\n" + self.ch_exec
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
        import contextlib
        import io
        scripts_dir = str(ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import sanitize_gate as sg  # noqa: E402
        args = ["--block-user-paths", "SKILL.md"]
        if (ROOT / "README.md").is_file():
            args.append("README.md")
        args += ["references", "scripts"]
        if (ROOT / "tools").is_dir():
            args.append("tools")
        out_buf, err_buf = io.StringIO(), io.StringIO()
        old_cwd = os.getcwd()
        try:
            os.chdir(ROOT)
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = sg.main(args)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 2)
        finally:
            os.chdir(old_cwd)
        self.assertEqual(rc, 0, out_buf.getvalue() + err_buf.getvalue())


class TestPhase4SpeedupAndColdHotSplitContracts(unittest.TestCase):
    """P4 contracts: hot-path byte cap, Agent A symmetry, smart verify routing, one-shot pack, cold shard."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        cls.proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        cls.skill_plus_proto = cls.skill + "\n" + cls.proto
        cls.ch_hot = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        cls.ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        cls.ch = cls.ch_hot + "\n" + cls.ch_exec
        cls.ch_fb = (ROOT / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8")
        cls.tpl_hot = (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
        cls.tpl_conv = (ROOT / "references" / "templates-converge.md").read_text(encoding="utf-8")
        cls.tpl = cls.tpl_hot + "\n" + cls.tpl_conv
        cls.hand = (ROOT / "references" / "templates-manual-handoff.md").read_text(encoding="utf-8")
        cls.src = (ROOT / "scripts" / "audit_state.py").read_text(encoding="utf-8")

    def test_hot_path_byte_budget_locks_at_least_40_percent_reduction(self) -> None:
        # Strip optional global-only Section 6 and Redline 10 so both source repo and global copy share a uniform cap.
        sec6_idx = self.ch_hot.find("\n## 六、")
        ch_core = self.ch_hot[:sec6_idx] if sec6_idx > 0 else self.ch_hot
        ch_core = re.sub(r"\n4\. \*\*内容安全标记拒答处置\*\*：[\s\S]*?(?=\n---)", "", ch_core)
        ch_core = re.sub(r"，或(?:(?!，或)[^\n。])*（见第六节）。", "。", ch_core)
        skill_core = re.sub(r"\n10\. \*\*内容安全标记拒答兜底\*\*：[^\n]*", "", self.skill)
        hot_three_bytes = (
            len(skill_core.encode("utf-8"))
            + len(ch_core.encode("utf-8"))
            + len(self.tpl_hot.encode("utf-8"))
        )
        # Hard gate: SKILL.md + channel-mcp.md + templates-debate.md <= 24,500 B (>= 40% drop vs 41,273 B).
        self.assertLessEqual(
            hot_three_bytes,
            24500,
            f"hot-path 3-piece core docs = {hot_three_bytes} B > 24500 B",
        )
        for cold_rel in ("references/channel-mcp-execution.md", "references/templates-converge.md"):
            cold_path = ROOT / cold_rel
            self.assertTrue(cold_path.is_file(), f"missing cold shard: {cold_rel}")
            raw = cold_path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {cold_rel}")
            self.assertNotIn(b"\r", raw, f"CRLF in {cold_rel}")
        self.assertIn("免单独 2 秒探活", self.ch_hot)
        self.assertIn("codexBridge", self.ch_hot)
        self.assertIn("严禁预裁切源码正文替代独立取证", self.ch_hot)
        self.assertIn("严禁预裁切源码正文替代独立取证", self.tpl_hot)
        self.assertIn("手动模式 100% 保留", self.tpl_hot)

    def test_agent_a_symmetric_slimming_and_subagent_tier_contract(self) -> None:
        self.assertIn("A 含后台子代理 A 与 B 对称执行", self.skill_plus_proto)
        self.assertIn("标准高档只读模型", self.ch)
        self.assertIn('Model="inherit"', self.ch)
        self.assertIn("A/B 对称瘦身", self.ch)
        self.assertIn("R1/R2 热路径 A/B 双端对称硬约束", self.ch)
        self.assertIn("A（本窗/后台子代理）与 B 对称执行", self.tpl)
        self.assertIn("后台子代理 A 复用同等铁律", self.tpl)

    def test_post_fix_smart_verify_routing_and_hard_block_contract(self) -> None:
        for label, text in (
            ("skill+proto", self.skill_plus_proto),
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
        for label, text in (("skill+proto", self.skill_plus_proto), ("channel", self.ch)):
            self.assertIn("设计期 R1 死守 A + B", text, label)
            self.assertIn("r1-agent-a.md", text, label)
            self.assertIn("离线单测基线", text, label)

    def test_oneshot_verify_task_and_three_line_startup_menu_contract(self) -> None:
        self.assertIn("startup_menu", self.skill)
        for label, text in (("skill+proto", self.skill_plus_proto), ("channel", self.ch)):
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
        positions = [self.ch_hot.find(h) for h in headings]
        for h, pos in zip(headings, positions):
            self.assertGreaterEqual(pos, 0, f"missing preserved section heading: {h}")
        self.assertEqual(positions, sorted(positions), "section numbers reordered in channel-mcp.md")
        self.assertIn("channel-fallback-and-cli.md", self.ch_hot)
        self.assertIn("channel-mcp-execution.md", self.ch_hot)
        self.assertIn("channel-mcp-execution.md", self.skill)
        self.assertIn("templates-converge.md", self.tpl_hot)
        self.assertIn("templates-converge.md", self.skill)
        self.assertIn("channel-fallback-and-cli.md", self.skill)
        for cold_h in ("## 一、", "## 二、", "## 三、", "## 四、", "## 五、"):
            self.assertIn(cold_h, self.ch_fb)


def _find_bytecode_artifacts(roots: list[pathlib.Path]) -> list[str]:
    hits: list[str] = []
    for base in roots:
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            cur = pathlib.Path(dirpath)
            if "__pycache__" in dirnames:
                hits.append((cur / "__pycache__").relative_to(ROOT).as_posix())
            for fname in filenames:
                if fname.endswith(".pyc"):
                    hits.append((cur / fname).relative_to(ROOT).as_posix())
    return sorted(hits)


def _rmtree_force(path: pathlib.Path) -> None:
    def _on_err(func, p, _exc_info) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if path.exists():
        shutil.rmtree(path, onerror=_on_err)


def _snapshot_file(path: pathlib.Path) -> tuple[bool, int | None, str | None]:
    if not path.is_file():
        return (False, None, None)
    st_info = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (True, st_info.st_mtime_ns, digest)


class TestAuditStateModularStructure(unittest.TestCase):
    """Structural regression suite for thin audit_state.py + 11 acyclic submodules."""

    MODULE_LINE_LIMITS = {
        "scripts/audit_state.py": 300,
        "scripts/_audit_state/common.py": 650,
        "scripts/_audit_state/memory.py": 400,
        "scripts/_audit_state/prefs.py": 750,
        "scripts/_audit_state/baseline.py": 900,
        "scripts/_audit_state/round_parse.py": 750,
        "scripts/_audit_state/round_ledger.py": 650,
        "scripts/_audit_state/round_status.py": 900,
        "scripts/_audit_state/verify_pack.py": 450,
        "scripts/_audit_state/preflight.py": 750,
        "scripts/_audit_state/risk_scan.py": 300,
        "scripts/_audit_state/risk_router.py": 620,
        "scripts/_audit_state/task_writer.py": 350,
        "scripts/_audit_state/card_parse.py": 350,
        "scripts/_audit_state/card_render.py": 350,
        "scripts/_audit_state/diff_helpers.py": 250,
        "scripts/_audit_state/risk_helpers.py": 250,
        "scripts/_audit_state/status_helpers.py": 250,
        "scripts/_audit_state/dir_snapshot.py": 150,
        "scripts/_audit_state/baseline_helpers.py": 250,
    }

    SUBMODULES = (
        "common",
        "memory",
        "prefs",
        "baseline",
        "baseline_helpers",
        "dir_snapshot",
        "round_parse",
        "round_ledger",
        "round_status",
        "verify_pack",
        "preflight",
        "risk_scan",
        "risk_router",
        "task_writer",
        "card_parse",
        "card_render",
        "diff_helpers",
        "risk_helpers",
        "status_helpers",
    )

    ALLOWED_TOP_LEVEL_DEPS = {
        "common": frozenset(),
        "memory": frozenset({"common"}),
        "prefs": frozenset({"common"}),
        "baseline": frozenset({"common", "baseline_helpers"}),
        "baseline_helpers": frozenset({"common"}),
        "dir_snapshot": frozenset(),
        "round_parse": frozenset({"common"}),
        "round_ledger": frozenset({"common", "round_parse", "dir_snapshot"}),
        "round_status": frozenset({"common", "round_parse", "round_ledger", "status_helpers", "dir_snapshot"}),
        "verify_pack": frozenset({"common", "round_parse", "prefs"}),
        "preflight": frozenset({"common", "baseline", "diff_helpers"}),
        "risk_scan": frozenset({"common", "risk_helpers"}),
        "risk_router": frozenset({"common", "risk_scan", "risk_helpers"}),
        "task_writer": frozenset({"common"}),
        "card_parse": frozenset({"dir_snapshot"}),
        "card_render": frozenset({"card_parse", "dir_snapshot"}),
        "diff_helpers": frozenset({"common"}),
        "risk_helpers": frozenset({"common"}),
        "status_helpers": frozenset({"common", "round_parse", "round_ledger"}),
    }

    @staticmethod
    def _extract_internal_imports(tree: ast.AST, *, top_level_only: bool) -> tuple[set[str], bool]:
        nodes = tree.body if top_level_only else list(ast.walk(tree))
        deps: set[str] = set()
        imports_entry = False
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "audit_state" or alias.name.startswith("audit_state."):
                        imports_entry = True
                    elif alias.name.startswith("_audit_state."):
                        deps.add(alias.name.split(".", 1)[1].split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "audit_state" or mod.startswith("audit_state."):
                    imports_entry = True
                elif mod == "_audit_state":
                    for alias in node.names:
                        deps.add(alias.name)
                elif mod.startswith("_audit_state."):
                    deps.add(mod.split(".", 1)[1].split(".", 1)[0])
        return deps, imports_entry

    def test_module_line_limits_independent_imports_and_acyclic_dag(self) -> None:
        self.assertTrue((ROOT / "scripts" / "_audit_state" / "__init__.py").is_file())
        for rel_path, limit in self.MODULE_LINE_LIMITS.items():
            full = ROOT / rel_path
            with self.subTest(module=rel_path):
                self.assertTrue(full.is_file(), f"missing module: {rel_path}")
                raw = full.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {rel_path}")
                self.assertNotIn(b"\r", raw, f"CRLF in {rel_path}")
                line_count = len(raw.decode("utf-8").splitlines())
                self.assertLessEqual(
                    line_count,
                    limit,
                    f"{rel_path} has {line_count} lines > limit {limit}",
                )

        # Entry file must have zero top-level _audit_state imports.
        entry_tree = ast.parse((ROOT / "scripts" / "audit_state.py").read_text(encoding="utf-8"))
        entry_top_deps, _ = self._extract_internal_imports(entry_tree, top_level_only=True)
        self.assertEqual(entry_top_deps, set(), f"audit_state.py must not top-level import: {entry_top_deps}")

        # Verify top-level DAG constraints, zero back-import of audit_state, and full-graph acyclicity.
        full_graph: dict[str, set[str]] = {}
        for mod in self.SUBMODULES:
            path = ROOT / "scripts" / "_audit_state" / f"{mod}.py"
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            top_deps, _ = self._extract_internal_imports(tree, top_level_only=True)
            all_deps, imports_entry = self._extract_internal_imports(tree, top_level_only=False)
            self.assertFalse(imports_entry, f"_audit_state.{mod} must never import audit_state")
            self.assertTrue(
                top_deps.issubset(self.ALLOWED_TOP_LEVEL_DEPS[mod]),
                f"_audit_state.{mod} unexpected top-level deps: {top_deps - self.ALLOWED_TOP_LEVEL_DEPS[mod]}",
            )
            full_graph[mod] = all_deps - {mod}

        # Kahn topological sort over full graph (top-level + local lazy edges) proves 0 cycles.
        indeg = {m: 0 for m in self.SUBMODULES}
        adj: dict[str, list[str]] = {m: [] for m in self.SUBMODULES}
        for src, dsts in full_graph.items():
            for dst in dsts:
                self.assertIn(dst, indeg, f"unknown internal dep {dst} in {src}")
                adj[dst].append(src)
                indeg[src] += 1
        queue = [m for m, d in indeg.items() if d == 0]
        visited = 0
        while queue:
            cur = queue.pop()
            visited += 1
            for nxt in adj[cur]:
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    queue.append(nxt)
        self.assertEqual(visited, len(self.SUBMODULES), f"cycle detected in _audit_state graph: {full_graph}")

        # Every submodule must be independently importable without loading audit_state
        # (single isolated subprocess clears sys.modules between each module check).
        scripts_dir = str(ROOT / "scripts")
        mods_json = json.dumps(list(self.SUBMODULES))
        probe = "\n".join([
            "import importlib, json, sys",
            f"sys.path.insert(0, {scripts_dir!r})",
            f"mods = {mods_json}",
            "results = {}",
            "for mod in mods:",
            "    for k in list(sys.modules):",
            "        if k == 'audit_state' or k == '_audit_state' or k.startswith('_audit_state.'):",
            "            sys.modules.pop(k, None)",
            "    importlib.import_module(f'_audit_state.{mod}')",
            "    results[mod] = ('audit_state' in sys.modules)",
            "print(json.dumps(results))",
        ])
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        results = json.loads(proc.stdout)
        for mod in self.SUBMODULES:
            with self.subTest(independent_import=mod):
                self.assertIn(mod, results)
                self.assertFalse(results[mod], f"importing _audit_state.{mod} loaded audit_state")

    def test_true_lazy_dispatch_prefs_show_excludes_heavy_submodules(self) -> None:
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rba_lazy_"))
        try:
            fake_home = tmp / "home"
            fake_home.mkdir(parents=True, exist_ok=True)
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["USERPROFILE"] = str(fake_home)
            env["RED_BLUE_AUDIT_ROOT"] = str(tmp / "exchange")
            env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            env.pop("RED_BLUE_AUDIT_MODE", None)
            env.pop("RED_BLUE_AUDIT_TIER", None)
            scripts_dir = str(ROOT / "scripts")
            driver = "\n".join([
                "import contextlib, io, json, sys",
                f"sys.path.insert(0, {scripts_dir!r})",
                "import audit_state as st",
                "before = sorted(m for m in sys.modules if m == '_audit_state' or m.startswith('_audit_state.'))",
                "buf = io.StringIO()",
                "with contextlib.redirect_stdout(buf):",
                "    rc = st.main(['prefs', 'show'])",
                "after = sorted(m for m in sys.modules if m == '_audit_state' or m.startswith('_audit_state.'))",
                "parsed = json.loads(buf.getvalue())",
                "print(json.dumps({'rc': rc, 'before': before, 'after': after, 'has_effective': 'effective' in parsed}))",
            ])
            proc = subprocess.run(
                [sys.executable, "-B", "-c", driver],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            res = json.loads(proc.stdout)
            self.assertEqual(res["rc"], 0)
            self.assertTrue(res["has_effective"])
            self.assertEqual(res["before"], [], f"import audit_state eagerly loaded: {res['before']}")
            loaded = set(res["after"])
            self.assertIn("_audit_state.prefs", loaded)
            self.assertIn("_audit_state.common", loaded)
            forbidden = {
                "_audit_state.baseline",
                "_audit_state.verify_pack",
                "_audit_state.preflight",
                "_audit_state.round_parse",
                "_audit_state.round_ledger",
                "_audit_state.round_status",
                "_audit_state.risk_scan",
                "_audit_state.risk_router",
                "_audit_state.task_writer",
                "_audit_state.card_parse",
                "_audit_state.card_render",
                "_audit_state.diff_helpers",
                "_audit_state.risk_helpers",
                "_audit_state.status_helpers",
                "_audit_state.dir_snapshot",
                "_audit_state.baseline_helpers",
            }
            self.assertEqual(loaded & forbidden, set(), f"eagerly loaded heavy modules: {sorted(loaded & forbidden)}")
        finally:
            _rmtree_force(tmp)

    def test_external_cwd_no_minus_b_zero_pycache_and_home_isolation(self) -> None:
        cache_roots = [ROOT / "scripts"]
        if (ROOT / "tools").is_dir():
            cache_roots.append(ROOT / "tools")
        self.assertEqual(_find_bytecode_artifacts(cache_roots), [], "pre-existing bytecode artifacts found")

        real_prefs = pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"
        before_real = _snapshot_file(real_prefs)

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rba_nob_"))
        try:
            ext_cwd = tmp / "outside_cwd"
            fake_home = tmp / "fake_home"
            ext_cwd.mkdir(parents=True, exist_ok=True)
            fake_home.mkdir(parents=True, exist_ok=True)

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["USERPROFILE"] = str(fake_home)
            env["RED_BLUE_AUDIT_ROOT"] = str(tmp / "exchange")
            env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            env.pop("RED_BLUE_AUDIT_MODE", None)
            env.pop("RED_BLUE_AUDIT_TIER", None)

            # Deliberately invoke WITHOUT -B from an external cwd.
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "audit_state.py"), "prefs", "show"],
                cwd=ext_cwd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIsInstance(payload, dict)
            resolved_prefs = pathlib.Path(payload["prefs_path"]).resolve()
            self.assertTrue(
                str(resolved_prefs).startswith(str(fake_home.resolve())),
                f"prefs_path escaped isolated home: {resolved_prefs}",
            )
            self.assertEqual(_snapshot_file(real_prefs), before_real, "real user prefs file was touched")
            self.assertEqual(
                _find_bytecode_artifacts(cache_roots),
                [],
                "running without -B created __pycache__ or .pyc artifacts",
            )
        finally:
            _rmtree_force(tmp)

    def test_cross_dir_sanitize_gate_and_redirected_user_prefs_isolation(self) -> None:
        real_prefs = pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"
        before_real = _snapshot_file(real_prefs)

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rba_cross_"))
        try:
            ext_cwd = tmp / "outside_cwd"
            fake_home = tmp / "fake_home"
            repo_dir = tmp / "mini-repo"
            ex_dir = tmp / "exchange-dir"
            ext_cwd.mkdir(parents=True, exist_ok=True)
            fake_home.mkdir(parents=True, exist_ok=True)
            repo_dir.mkdir(parents=True, exist_ok=True)

            # Part A: diff-baseline --preflight from external cwd loads sanitize_gate.py via SCRIPTS_DIR
            # and triggers secondary sanitization on a deleted private-IP line in unified diff.
            git_env = dict(os.environ)
            git_env["GIT_AUTHOR_NAME"] = "Test"
            git_env["GIT_AUTHOR_EMAIL"] = "test@example.com"
            git_env["GIT_COMMITTER_NAME"] = "Test"
            git_env["GIT_COMMITTER_EMAIL"] = "test@example.com"
            git_env["GIT_CONFIG_NOSYSTEM"] = "1"
            git_env["GIT_CONFIG_GLOBAL"] = os.devnull
            empty_tpl = tmp / "empty_git_tpl"
            empty_tpl.mkdir(parents=True, exist_ok=True)
            for git_cmd in (
                ["git", "init", "-q", f"--template={empty_tpl}"],
            ):
                p = subprocess.run(git_cmd, cwd=repo_dir, env=git_env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            synthetic_ip = "10.20." + "30.40"
            (repo_dir / "app.py").write_bytes(f'HOST = "{synthetic_ip}"\nVAL = 1\n'.encode("utf-8"))
            for git_cmd in (
                ["git", "add", "app.py"],
                ["git", "commit", "-q", "-m", "init"],
            ):
                p = subprocess.run(git_cmd, cwd=repo_dir, env=git_env, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

            iso_env = dict(os.environ)
            iso_env["HOME"] = str(fake_home)
            iso_env["USERPROFILE"] = str(fake_home)
            iso_env["RED_BLUE_AUDIT_ROOT"] = str(tmp / "exchange-root")
            iso_env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            iso_env.pop("RED_BLUE_AUDIT_MODE", None)
            iso_env.pop("RED_BLUE_AUDIT_TIER", None)
            iso_env.pop("PYTHONDONTWRITEBYTECODE", None)

            entry = str(ROOT / "scripts" / "audit_state.py")
            init_p = subprocess.run(
                [sys.executable, entry, "init-info", "--target", str(repo_dir), "--project", "demo", "--task", "gate", "--write-dir", str(ex_dir)],
                cwd=ext_cwd,
                env=iso_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(init_p.returncode, 0, init_p.stdout + init_p.stderr)

            # Remove the private IP line so working file is clean, while unified diff carries the deleted IP.
            (repo_dir / "app.py").write_bytes(b'HOST = "placeholder"\nVAL = 2\n')
            diff_p = subprocess.run(
                [sys.executable, entry, "diff-baseline", str(repo_dir), str(ex_dir / "baseline.json"), "--preflight"],
                cwd=ext_cwd,
                env=iso_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(diff_p.returncode, 1, diff_p.stdout + diff_p.stderr)
            diff_data = json.loads(diff_p.stdout)
            pf = diff_data["preflight"]
            self.assertTrue(pf["sanitize"]["ok"])
            self.assertEqual(pf["sanitize"]["scanned_files"], 1)
            self.assertIsNone(pf["inline_diff"])
            self.assertEqual(pf["inline_diff_omitted_reason"], "suppressed_due_to_sanitize_findings")

            # Part B: redirecting audit_state.USER_PREFS_PATH routes resolve_exchange_root,
            # init-info, and prefs (show/set) exclusively to fake_prefs with zero touch to real prefs.
            custom_ex_root = tmp / "redirected-exchange-root"
            custom_ex_root.mkdir(parents=True, exist_ok=True)
            iso_proj = tmp / "iso-proj"
            iso_proj.mkdir(parents=True, exist_ok=True)
            (iso_proj / "app.py").write_bytes(b"VAL = 1\n")
            fake_prefs = tmp / "redirected.user.json"
            fake_prefs.write_bytes(
                (json.dumps({
                    "exchange_root": str(custom_ex_root),
                    "default_mode": "semi",
                    "review_tier": "heavy",
                }, indent=2) + "\n").encode("utf-8")
            )
            import contextlib
            import io
            from unittest import mock as _mock
            scripts_dir = str(ROOT / "scripts")
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import audit_state as st  # noqa: E402
            env_clear = {
                k: v for k, v in os.environ.items()
                if k not in ("RED_BLUE_AUDIT_ROOT", "RED_BLUE_AUDIT_PREFS_PATH", "RED_BLUE_AUDIT_MODE", "RED_BLUE_AUDIT_TIER")
            }
            with _mock.patch.dict(os.environ, env_clear, clear=True), \
                 _mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                root_path, root_src, _ = st.resolve_exchange_root(iso_proj)
                b1, b2, b3 = io.StringIO(), io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(b1):
                    rc_show = st.main(["prefs", "show"])
                with contextlib.redirect_stdout(b2):
                    rc_init = st.main(["init-info", "--target", str(iso_proj), "--project", "demo", "--task", "iso"])
                with contextlib.redirect_stdout(b3):
                    rc_set = st.main(["prefs", "set", "review_tier", "fast"])
            res = {
                "root_path": str(root_path), "root_src": root_src,
                "rc_show": rc_show, "show": json.loads(b1.getvalue()),
                "rc_init": rc_init, "init": json.loads(b2.getvalue()),
                "rc_set": rc_set, "set_out": json.loads(b3.getvalue()),
            }
            self.assertEqual(res["root_src"], "user-pref:exchange_root")
            self.assertEqual(pathlib.Path(res["root_path"]).resolve(), custom_ex_root.resolve())
            self.assertEqual(res["rc_show"], 0)
            self.assertEqual(pathlib.Path(res["show"]["prefs_path"]).resolve(), fake_prefs.resolve())
            self.assertEqual(res["show"]["effective"]["default_mode"], "semi")
            self.assertEqual(res["show"]["effective"]["review_tier"], "heavy")
            self.assertEqual(res["rc_init"], 0)
            self.assertEqual(res["init"]["source"], "user-pref:exchange_root")
            self.assertEqual(pathlib.Path(res["init"]["exchange_root"]).resolve(), custom_ex_root.resolve())
            self.assertEqual(res["init"]["startup_menu_meta"]["review_tier"], "heavy")
            self.assertEqual(res["rc_set"], 0)
            updated_fake = json.loads(fake_prefs.read_text(encoding="utf-8"))
            self.assertEqual(updated_fake["review_tier"], "fast")
            self.assertEqual(_snapshot_file(real_prefs), before_real, "real user prefs file was modified")
        finally:
            _rmtree_force(tmp)


class TestSelfSubagentAndReviewerATierContract(unittest.TestCase):
    """Contracts for self_subagent executor hot path and reviewer_a tiered routing."""

    def test_self_subagent_and_reviewer_a_contracts(self) -> None:
        ch_hot = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        ch = ch_hot + "\n" + ch_exec
        ux = (ROOT / "references" / "ux-menu-and-config.md").read_text(encoding="utf-8")
        # reviewer_a dual-family 6-tier parallel routing (decoupled from main window)
        for token in (
            'reviewer_a.tool="subagent"',
            "reviewer_a.model",
            "reviewer_a.heavy_model",
            "标准高档只读模型",
            "<reviewer_a.model> (Medium/High/XHigh)",
            "<reviewer_a.heavy_model> (Medium/High/XHigh)",
            "高危中默认主力",
            'Model="<reviewer_a.model>"',
            "reviewer_a.effort",
            "自动 2×3 映射",
            "不额外弹窗/打断提醒",
            "review_tier=heavy",
            'Model="inherit"',
        ):
            with self.subTest(group="reviewer_a", token=token):
                self.assertIn(token, ch)

        # self_subagent executor hot path, dual-family 6-tier mapping, soft isolation, fallback
        for token in (
            'executor.tool="self_subagent"',
            "executor.variant",
            "executor.model",
            "executor.heavy_model",
            "<executor.model> (Medium/High/XHigh)",
            "<executor.heavy_model> (Medium/High/XHigh)",
            "<executor.model> (XHigh)",
            "→`Medium`",
            "→`High`",
            "→`XHigh`",
            "<TARGET_PROJECT>",
            "2.1 WORKSPACE",
            "PUBLISH",
            "写码 ≠ 盲验",
            "executor.fallback_order",
            "2 秒纯只读探活降级",
            "状态未知严禁自动重试或切备胎重派",
        ):
            with self.subTest(group="self_subagent", token=token):
                self.assertIn(token, ch)

        # ux-menu-and-config.md Section 3 documents both heavy_model keys
        for token in (
            "reviewer_a.{tool,model,heavy_model,effort}",
            "executor.{tool,model,heavy_model,variant,fallback_order}",
        ):
            with self.subTest(group="ux_keys", token=token):
                self.assertIn(token, ux)

        # §2.3 keeps exactly numbered items 1..3 in source (no item 4 added);
        # global copy preserves its intentional 4th item (`channel_sec23_item4`) alongside `## 六、`.
        m = re.search(r"### 2\.3 .*?\n(.*?)\n---", ch_hot, re.S)
        self.assertIsNotNone(m)
        numbered = re.findall(r"(?m)^(\d+)\.\s+\*\*", m.group(1))
        expected_numbered = ["1", "2", "3", "4"] if "\n## 六、" in ch_hot else ["1", "2", "3"]
        self.assertEqual(numbered, expected_numbered)

        # Three-gate risk routing contract tokens in channel-mcp.md
        for token in (
            "routing_advice",
            "stage_routing_advice",
            "verify_routing_advice",
            "summary_line",
        ):
            with self.subTest(group="risk_router_tokens", token=token):
                self.assertIn(token, ch)

        # Reverse assertion: zero hardcoded private host model names in SKILL.md, references/*.md, prefs.py & risk_router.py
        # Build patterns via concatenation so this test file itself holds no continuous literal.
        g_prefix = "gem" + "ini"
        forbidden_patterns = (
            (g_prefix + r"\s+" + "hel" + "ium", "private_model_family_tier_h"),
            (g_prefix + r"\s+" + "ne" + "on", "private_model_family_tier_n"),
            (g_prefix + r"\s+" + "car" + "bon", "private_model_family_tier_c"),
            (g_prefix + r"\s+" + "hydro" + "gen", "private_model_family_tier_hy"),
            (r"\b" + "hel" + "ium" + r"\b", "private_model_h"),
            (r"\b" + "ne" + "on" + r"\b", "private_model_n"),
            (r"\b" + "car" + "bon" + r"\b", "private_model_c"),
            (r"\b" + "hydro" + "gen" + r"\b", "private_model_hy"),
            (r"\b" + "son" + "net" + r"\b", "private_model_s"),
            (r"\b" + "op" + "us" + r"\b", "private_model_o"),
            (r"\b" + "g" + "pt" + r"(?:-\d|\b)", "private_model_g"),
        )
        checked_files = (
            [ROOT / "SKILL.md"]
            + sorted((ROOT / "references").glob("*.md"))
            + [
                ROOT / "scripts" / "_audit_state" / "prefs.py",
                ROOT / "scripts" / "_audit_state" / "risk_scan.py",
                ROOT / "scripts" / "_audit_state" / "risk_router.py",
                ROOT / "scripts" / "_audit_state" / "task_writer.py",
                ROOT / "scripts" / "_audit_state" / "card_parse.py",
                ROOT / "scripts" / "_audit_state" / "card_render.py",
            ]
        )
        for doc in checked_files:
            content = doc.read_text(encoding="utf-8")
            for pat, label in forbidden_patterns:
                with self.subTest(doc=doc.name, forbidden=label):
                    self.assertIsNone(re.search(pat, content, re.I), f"hardcoded model name ({label}) in {doc.name}")


class TestIdeationDebateContract(unittest.TestCase):
    """Contracts for the cold ideation-debate shard and SKILL.md routing pointer."""

    def test_skill_routing_and_byte_budget(self) -> None:
        raw = (ROOT / "SKILL.md").read_bytes()
        self.assertLessEqual(len(raw), 12288, f"SKILL.md = {len(raw)} B > 12288 B cap")
        text = raw.decode("utf-8")
        end = text.find("\n---", 3)
        self.assertGreater(end, 0, "SKILL.md frontmatter is not closed")
        fm = text[:end]
        self.assertIn("红蓝跳跃性思维", fm)
        self.assertIn("红蓝跳跃", fm)
        self.assertIn("./references/ideation-debate.md", text)

    def test_ideation_debate_shard_contracts(self) -> None:
        shard_path = ROOT / "references" / "ideation-debate.md"
        self.assertTrue(shard_path.is_file(), "missing references/ideation-debate.md")
        raw = shard_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM in ideation-debate.md")
        self.assertNotIn(b"\r", raw, "CRLF/CR in ideation-debate.md")
        text = raw.decode("utf-8")
        for token in (
            "红蓝跳跃性思维",
            "红蓝跳跃",
            "当前发言窗口亲自担任（严格只读）",
            'reviewer_a.tool="subagent"',
            "read_file",
            "~/.gemini/red-blue-audit.user.json",
            "reviewer_b",
            "prefs show",
            "codexBridge",
            "codex_dispatch",
            "免单独一轮 2 秒探活",
            "reasoning_effort",
            "dshHeadlessBridge",
            "opencodeHeadlessBridge",
            "opencodeBridge",
            "audit-exchange",
            "baseline.json",
            "reply_file",
            "/btw",
            "init-info",
            "--whitelist-files",
            "严禁传 `--write-dir`",
            "--compact",
            "routing_advice",
            "用户锁档优先",
            "b_r1_effort",
            "b_r2_effort",
            "max",
            "variant",
            "ultra",
            "channel-mcp-execution.md",
            "跨通道两层安全降级防线",
            "自主沿调用链深挖",
            "E1 实测",
            "<= 8 KB",
            "R2 聚焦碰撞 `<= 4 KB`",
            "<= 4 KB",
            "无真实可触发阻塞 Bug 即放行",
            "三类强制降级非阻断备忘",
            "纯脑暴模式：零读盘、零调命令行，直接纯输出方案",
            "严禁读取目标项目磁盘或调任何命令行/脚本",
            "仅基于已有对话上下文直接纯脑暴输出方案",
            "绝不要求 A 做磁盘实测摸底",
            "纯内存人工粘贴提示词中转",
            "严禁硬套异步 `session_id`",
            "颠覆性替代路径",
            "3 个隐藏死穴",
            "至多 1 轮定点质询（R2）",
            "严禁拍脑袋写死未验证细节",
            "--help",
            "外部 B 只读逻辑挑刺",
            "外部 B 逻辑挑刺门禁",
            "PASS",
            "经外部 B 逻辑挑刺修正 N 项硬伤并本窗复核",
            "严禁冒称外部二次 PASS",
            "停止交付提示词",
            "豁免磁盘取证与文件指纹锚点",
            "一步直出",
            "只聊方案",
            "先不出提示词",
            "出提示词",
            "提示词",
            "一、二、三层方案 + 第 4 节全部防坑护栏",
            "1 个完整版本",
            "禁写废补丁",
            "严禁留新旧双轨",
            "核心止血 → 架构主干 → 状态闭环",
            "可调默认项",
            "灰度观察 1 天",
            "代码内可配置安全开关",
            "回退至已全绿的上一阶段",
            "红队 6 项闭环",
            "正文中立不锁执行模式",
            "独立 `text` 代码块",
            "实证定位锚点",
            "遵循与正常路径一致的交付开关",
            "保留豁免、仅输出 4 块方案结论",
            "本窗多轮排雷",
            "严禁伪造 B 结论",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)
        for retired in ("`3–6` 个核心文件白名单", "<= 1500", "<= 800"):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, text)


class TestR2RefineDocContracts(unittest.TestCase):
    """Doc contract anchors for R2 pure-refinement auto-adopt and anti-lip-service loop."""

    def test_templates_debate_r2_refine_anchors(self) -> None:
        tpl = (
            (ROOT / "references" / "templates-debate.md").read_text(encoding="utf-8")
            + "\n"
            + (ROOT / "references" / "templates-converge.md").read_text(encoding="utf-8")
        )
        for token in (
            "同意主方案（附 N 项补充细则）",
            "补充细则",
            "[ADOPTED-B-REFINE]",
            "R2_REFINEMENT_READY",
            "R2 补充细则必落要点",
        ):
            with self.subTest(doc="templates-debate.md", token=token):
                self.assertIn(token, tpl)

    def test_protocol_details_r2_refine_anchors(self) -> None:
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        for token in (
            "R2_REFINEMENT_READY",
            "[ADOPTED-B-REFINE]",
            "补充细则",
            "verify-v1",
        ):
            with self.subTest(doc="protocol-details.md", token=token):
                self.assertIn(token, proto)


class TestFourGradientAndSafeFallbackDocContracts(unittest.TestCase):
    """Doc contracts for four-gradient reviewer_b routing, two-layer safe fallback, and untouched ux-menu."""

    def test_channel_mcp_four_gradient_and_pointer_contracts(self) -> None:
        ch_hot = (ROOT / "references" / "channel-mcp.md").read_text(encoding="utf-8")
        for token in (
            "四梯度",
            "`medium`/`high`/`xhigh`/`max`",
            "codexBridge",
            "dshHeadlessBridge",
            "opencodeHeadlessBridge",
            "reasoning_effort",
            "variant",
            "ultra",
            "b_verify_v1_effort",
            "b_verify_v2_effort",
            "跨通道两层安全降级",
            "channel-mcp-execution.md",
            "压回 `xhigh`",
        ):
            with self.subTest(doc="channel-mcp.md", token=token):
                self.assertIn(token, ch_hot)
        # §2.3 item 3 must distinguish channel-specific effort parameters (not codex-only)
        sec23_item3 = ch_hot[ch_hot.index("3. **阶段 4 改后独立盲验**"):ch_hot.index("\n---", ch_hot.index("3. **阶段 4 改后独立盲验**"))]
        for token in ("codexBridge", "dshHeadlessBridge", "reasoning_effort", "opencodeHeadlessBridge", "variant"):
            with self.subTest(doc="channel-mcp.md#2.3.3", token=token):
                self.assertIn(token, sec23_item3)

    def test_channel_mcp_execution_verify_and_two_layer_fallback_contracts(self) -> None:
        ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        for token in (
            "b_verify_v1_effort",
            "b_verify_v2_effort",
            "prev_round_blocked=true",
            "diff_complete=false",
            "严禁触发 `verify-v3`",
            "跨通道两层安全降级防线",
            "第 1 层 · 派单前静态折返",
            "opencodeHeadlessBridge",
            "opencodeBridge",
            "外置 `cli`",
            "静态折返为 `xhigh`",
            "第 2 层 · 明确拒参单次重派",
            "推理强度参数不支持",
            "尚未启动",
            "重派 **1 次**",
            "严禁自动重派",
            "严禁无限降级",
            "严禁回写用户偏好文件",
        ):
            with self.subTest(doc="channel-mcp-execution.md", token=token):
                self.assertIn(token, ch_exec)
        pack_line = next(ln for ln in ch_exec.splitlines() if "一键装包与会话隔离" in ln)
        for token in ("codexBridge", "dshHeadlessBridge", "reasoning_effort", "opencodeHeadlessBridge", "variant"):
            with self.subTest(doc="channel-mcp-execution.md#pack", token=token):
                self.assertIn(token, pack_line)

    def test_ux_menu_untouched_and_line_limits_preserved(self) -> None:
        ux_sha16 = hashlib.sha256((ROOT / "references" / "ux-menu-and-config.md").read_bytes()).hexdigest()[:16]
        self.assertEqual(ux_sha16, "78a7e17c8b4f841d")
        self.assertEqual(TestAuditStateModularStructure.MODULE_LINE_LIMITS["scripts/_audit_state/prefs.py"], 750)
        self.assertEqual(TestAuditStateModularStructure.MODULE_LINE_LIMITS["scripts/_audit_state/risk_router.py"], 620)


if __name__ == "__main__":
    unittest.main()
