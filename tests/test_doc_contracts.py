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


if __name__ == "__main__":
    unittest.main()
