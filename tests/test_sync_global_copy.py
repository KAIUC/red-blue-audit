"""Offline unit tests for tools/sync_global_copy.py using temporary mock repos."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "sync_global_copy.py"
REAL_SANITIZE_GATE = REPO_ROOT / "scripts" / "sanitize_gate.py"

if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import sync_global_copy as sync_tool  # noqa: E402


DIFF_1_LINE = (
    "10. **内容安全标记拒答兜底**：任一端派发遭拒答时按第 6 节换词重问（至多 2 次），严禁原样重发。"
)
DIFF_2_SUFFIX = "，或任一端派发遭内容安全标记拒答需换词重问（见第六节）。"
DIFF_3_ITEM = (
    "4. **内容安全标记拒答处置**：派发返回拒答签名时按第六节换词重问（至多 2 次），严禁原样重发。"
)
DIFF_4_SECTION = (
    "## 六、内容安全标记拒答 → 换词重问（反拒答兜底）\n\n"
    "> 触发时机：任一端派发遭服务端内容安全标记拒答或打断时按本节处置。\n\n"
    "### 6.1 拒答签名判定\n\n"
    "- 整篇拒答或生成被打断才算。\n"
)


def _write_lf(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.replace("\r\n", "\n").encode("utf-8")
    path.write_bytes(data)


def _make_source_skill(extra_before_redlines: str = "", extra_item8: str = "") -> str:
    return (
        "---\n"
        "name: red-blue-audit\n"
        "description: mock skill\n"
        "---\n\n"
        "# Mock Skill\n\n"
        f"{extra_before_redlines}"
        "## 二、操作红线（不可豁免）\n\n"
        "1. **仓外基线建单**：基线建单。\n"
        f"{extra_item8}"
        "8. **R1 受阻标记**：标记处理。\n"
        "9. **脱敏门禁**：外发前跑脱敏门禁。\n\n"
        "---\n\n"
        "## 三、四阶段精简执行流程\n\n"
        "正文内容。\n"
    )


def _make_target_skill(extra_before_redlines: str = "", extra_item8: str = "") -> str:
    src = _make_source_skill(extra_before_redlines, extra_item8)
    anchor = "9. **脱敏门禁**：外发前跑脱敏门禁。\n"
    return src.replace(anchor, anchor + DIFF_1_LINE + "\n", 1)


def _make_source_channel(extra_sec1: str = "", extra_sec5: str = "") -> str:
    return (
        "# MCP 自动化通道协议（按需加载）\n\n"
        "> 触发时机：选定模式 1/2，或需标注正交视角，或用户显式要求本机异构 CLI 隔离只读中继（见第五节）。\n"
        "> **默认降级**：按红线执行。\n\n"
        "---\n\n"
        "## 一、4 类正交审查视角清单\n\n"
        f"{extra_sec1}"
        "> 视角说明。\n\n"
        "---\n\n"
        "## 二、通道 0：三端全自动 MCP 铁三角\n\n"
        "### 2.3 全程无人值守 MCP 派单速查\n\n"
        "1. **R1/R2 盲审**：说明。\n"
        "2. **写码端派单**：说明。\n"
        "3. **阶段 4 改后独立盲验**：说明。\n\n"
        "---\n\n"
        "## 三、通道 A\n\n"
        "> 说明。\n\n"
        "---\n\n"
        "## 五、通道 B：本机异构 CLI 隔离只读中继\n\n"
        f"{extra_sec5}"
        "> 仅用户显式要求时按需加载。\n"
    )


def _make_target_channel(extra_sec1: str = "", extra_sec5: str = "") -> str:
    src = _make_source_channel(extra_sec1, extra_sec5)
    t1 = src.replace("（见第五节）。\n", "（见第五节）" + DIFF_2_SUFFIX + "\n", 1)
    t2 = t1.replace(
        "3. **阶段 4 改后独立盲验**：说明。\n",
        "3. **阶段 4 改后独立盲验**：说明。\n" + DIFF_3_ITEM + "\n",
        1,
    )
    return t2 + DIFF_4_SECTION


SMOKE_TEST_PY = (
    "from __future__ import annotations\n"
    "import unittest\n\n"
    "class TestMockSmoke(unittest.TestCase):\n"
    "    def test_ok(self) -> None:\n"
    "        self.assertEqual(1 + 1, 2)\n"
)


def _create_mock_pair(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    src = root / "mock_source"
    dst = root / "mock_target"

    # Source files
    _write_lf(src / "SKILL.md", _make_source_skill())
    _write_lf(src / "README.md", "# Mock README\n")
    _write_lf(src / "LICENSE", "MIT\n")
    _write_lf(src / ".gitignore", "__pycache__/\n*.pyc\n")
    _write_lf(src / "references" / "channel-mcp.md", _make_source_channel())
    _write_lf(src / "references" / "ux-menu-and-config.md", "# UX\n")
    _write_lf(src / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 1\n")
    _write_lf(
        src / "scripts" / "_audit_state" / "core.py",
        "from __future__ import annotations\nCORE = 1\n",
    )
    shutil.copyfile(REAL_SANITIZE_GATE, src / "scripts" / "sanitize_gate.py")
    _write_lf(src / "tools" / "sync_global_copy.py", "# excluded tool\n")
    _write_lf(src / "tests" / "test_smoke.py", SMOKE_TEST_PY)
    _write_lf(src / "tests" / "test_sync_global_copy.py", "# excluded self test\n")

    # Target files (initially synced with the 4 diffs preserved)
    _write_lf(dst / "SKILL.md", _make_target_skill())
    _write_lf(dst / "references" / "channel-mcp.md", _make_target_channel())
    _write_lf(dst / "references" / "ux-menu-and-config.md", "# UX\n")
    _write_lf(dst / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 1\n")
    _write_lf(
        dst / "scripts" / "_audit_state" / "core.py",
        "from __future__ import annotations\nCORE = 1\n",
    )
    shutil.copyfile(REAL_SANITIZE_GATE, dst / "scripts" / "sanitize_gate.py")
    _write_lf(dst / "tests" / "test_smoke.py", SMOKE_TEST_PY)

    return src, dst


def _find_cache_entries(root: pathlib.Path) -> list[str]:
    hits: list[str] = []
    for dirpath, dirnames, filenames in os.walk(str(root)):
        cur = pathlib.Path(dirpath)
        for d in dirnames:
            if d == "__pycache__":
                hits.append((cur / d).relative_to(root).as_posix())
        for f in filenames:
            if f.endswith((".pyc", ".pyo")):
                hits.append((cur / f).relative_to(root).as_posix())
    return hits


class TestSyncGlobalCopy(unittest.TestCase):
    def _run_cli(
        self,
        args: list[str],
        *,
        cwd: pathlib.Path,
        no_b_flag: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if no_b_flag:
            cmd = [sys.executable, str(TOOL_PATH), *args]
            return subprocess.run(
                cmd,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        import contextlib
        import io
        out_buf, err_buf = io.StringIO(), io.StringIO()
        old_cwd = os.getcwd()
        try:
            os.chdir(cwd)
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = sync_tool.main(args)
        except SystemExit as exc:
            code = exc.code
            rc = code if isinstance(code, int) else (0 if code is None else 2)
        finally:
            os.chdir(old_cwd)
        return subprocess.CompletedProcess(
            args=[str(TOOL_PATH), *args],
            returncode=rc,
            stdout=out_buf.getvalue(),
            stderr=err_buf.getvalue(),
        )

    def test_dry_run_preview_does_not_modify_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            _write_lf(src / "references" / "channel-fallback-and-cli.md", "# Cold shard\n")
            _write_lf(src / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 2\n")
            _write_lf(dst / "scripts" / "_audit_state" / "orphan.py", "ORPHAN = True\n")

            before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
            before_mtime = (dst / "scripts" / "audit_state.py").stat().st_mtime_ns

            proc = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--dry-run"],
                cwd=root,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertFalse(payload["sync"]["applied"])
            self.assertIn("references/channel-fallback-and-cli.md", payload["sync"]["created"])
            self.assertIn("scripts/audit_state.py", payload["sync"]["updated"])
            self.assertIn("scripts/_audit_state/orphan.py", payload["sync"]["deleted_orphans"])

            # Target remains untouched
            self.assertFalse((dst / "references" / "channel-fallback-and-cli.md").exists())
            self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)
            self.assertEqual((dst / "scripts" / "audit_state.py").stat().st_mtime_ns, before_mtime)
            self.assertTrue((dst / "scripts" / "_audit_state" / "orphan.py").is_file())

    def test_apply_sync_shared_and_restricted_orphan_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            # New / modified shared files
            _write_lf(src / "references" / "channel-fallback-and-cli.md", "# Cold shard\n")
            _write_lf(src / "scripts" / "_audit_state" / "new_mod.py", "NEW_MOD = 1\n")
            _write_lf(src / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 9\n")
            _write_lf(src / "tests" / "test_extra.py", SMOKE_TEST_PY)
            # Restricted orphan inside scripts/_audit_state/ ONLY
            _write_lf(dst / "scripts" / "_audit_state" / "obsolete.py", "OLD = 1\n")
            # Extra custom files outside scripts/_audit_state/ MUST NEVER be deleted
            _write_lf(dst / "references" / "local-custom.md", "# Keep me\n")
            _write_lf(dst / "scripts" / "local_helper.py", "KEEP = True\n")
            _write_lf(dst / "tests" / "test_local_custom.py", SMOKE_TEST_PY)

            proc = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--apply"],
                cwd=root,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ok")
            parity = sync_tool._check_parity_and_diffs(src, dst)
            self.assertTrue(parity["ok"], parity)

            self.assertEqual(
                (dst / "references" / "channel-fallback-and-cli.md").read_text(encoding="utf-8"),
                "# Cold shard\n",
            )
            self.assertEqual(
                (dst / "scripts" / "_audit_state" / "new_mod.py").read_text(encoding="utf-8"),
                "NEW_MOD = 1\n",
            )
            self.assertEqual(
                (dst / "scripts" / "audit_state.py").read_text(encoding="utf-8"),
                "from __future__ import annotations\nVAL = 9\n",
            )
            self.assertTrue((dst / "tests" / "test_extra.py").is_file())

            # Restricted orphan deleted; other custom files untouched
            self.assertFalse((dst / "scripts" / "_audit_state" / "obsolete.py").exists())
            self.assertTrue((dst / "references" / "local-custom.md").is_file())
            self.assertTrue((dst / "scripts" / "local_helper.py").is_file())
            self.assertTrue((dst / "tests" / "test_local_custom.py").is_file())

            # Explicit exclusions never copied
            self.assertFalse((dst / "tools").exists())
            self.assertFalse((dst / "tests" / "test_sync_global_copy.py").exists())
            self.assertFalse((dst / "README.md").exists())
            self.assertFalse((dst / "LICENSE").exists())
            self.assertFalse((dst / ".gitignore").exists())

    def test_unchanged_diff_docs_skip_rewrite_and_preserve_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            # Touch a shared file so apply actually runs, while diff docs stay identical
            _write_lf(src / "references" / "ux-menu-and-config.md", "# UX v2\n")

            skill_dst = dst / "SKILL.md"
            ch_dst = dst / "references" / "channel-mcp.md"
            mtime_skill_before = skill_dst.stat().st_mtime_ns
            mtime_ch_before = ch_dst.stat().st_mtime_ns
            time.sleep(0.015)

            proc = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--apply"],
                cwd=root,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn("SKILL.md", payload["sync"]["skipped_unchanged"])
            self.assertIn("references/channel-mcp.md", payload["sync"]["skipped_unchanged"])
            self.assertEqual(skill_dst.stat().st_mtime_ns, mtime_skill_before)
            self.assertEqual(ch_dst.stat().st_mtime_ns, mtime_ch_before)

    def test_changed_diff_docs_with_shifted_line_numbers_preserve_all_four_diffs_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)

            # Extract baseline SHA-256 of the 4 diffs
            _, base_d1 = sync_tool.extract_and_strip_skill_md(
                (dst / "SKILL.md").read_text(encoding="utf-8")
            )
            _, base_ch_diffs = sync_tool.extract_and_strip_channel_mcp(
                (dst / "references" / "channel-mcp.md").read_text(encoding="utf-8")
            )
            expected_hashes = {base_d1.key: base_d1.sha256}
            for d in base_ch_diffs:
                expected_hashes[d.key] = d.sha256

            # Heavily shift line numbers in source SKILL.md and channel-mcp.md
            pad_lines = "".join(f"- 新增说明行 {i}\n" for i in range(1, 35))
            pad_items = "".join(f"{i}. **新增红线前导项 {i}**：说明。\n" for i in range(2, 8))
            new_src_skill = _make_source_skill(
                extra_before_redlines=pad_lines + "\n",
                extra_item8=pad_items,
            )
            new_src_ch = _make_source_channel(
                extra_sec1=pad_lines + "\n",
                extra_sec5=pad_lines + "\n",
            )
            _write_lf(src / "SKILL.md", new_src_skill)
            _write_lf(src / "references" / "channel-mcp.md", new_src_ch)

            unchanged_shared_mtime = (dst / "scripts" / "audit_state.py").stat().st_mtime_ns
            time.sleep(0.015)

            proc = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--apply"],
                cwd=root,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertIn("SKILL.md", payload["sync"]["updated"])
            self.assertIn("references/channel-mcp.md", payload["sync"]["updated"])
            self.assertEqual(
                (dst / "scripts" / "audit_state.py").stat().st_mtime_ns,
                unchanged_shared_mtime,
            )

            # Verify SHA-256 of all 4 diffs and exact stripped body parity
            parity = sync_tool._check_parity_and_diffs(src, dst)
            self.assertTrue(parity["ok"], parity)
            actual_hashes = {d["key"]: d["sha256"] for d in parity["diffs"]}
            self.assertEqual(actual_hashes, expected_hashes)

            new_dst_skill = (dst / "SKILL.md").read_text(encoding="utf-8")
            stripped_skill, _ = sync_tool.extract_and_strip_skill_md(new_dst_skill)
            self.assertEqual(stripped_skill, new_src_skill)

            new_dst_ch = (dst / "references" / "channel-mcp.md").read_text(encoding="utf-8")
            stripped_ch, _ = sync_tool.extract_and_strip_channel_mcp(new_dst_ch)
            self.assertEqual(stripped_ch, new_src_ch)
            self.assertIn(DIFF_2_SUFFIX, new_dst_ch)

    def test_broken_or_ambiguous_anchors_refuse_write_and_preserve_target(self) -> None:
        scenarios = ("missing_skill_10", "missing_trigger_suffix", "missing_sec23_4", "missing_sec6", "source_conflict_10")
        for case in scenarios:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    src, dst = _create_mock_pair(root)
                    _write_lf(src / "references" / "ux-menu-and-config.md", "# Changed UX\n")

                    if case == "missing_skill_10":
                        _write_lf(dst / "SKILL.md", _make_source_skill())
                    elif case == "missing_trigger_suffix":
                        bad_ch = _make_target_channel().replace(DIFF_2_SUFFIX, "。")
                        _write_lf(dst / "references" / "channel-mcp.md", bad_ch)
                    elif case == "missing_sec23_4":
                        bad_ch = _make_target_channel().replace("\n" + DIFF_3_ITEM, "")
                        _write_lf(dst / "references" / "channel-mcp.md", bad_ch)
                    elif case == "missing_sec6":
                        bad_ch = _make_target_channel().replace(DIFF_4_SECTION, "")
                        _write_lf(dst / "references" / "channel-mcp.md", bad_ch)
                    elif case == "source_conflict_10":
                        conflict_src = _make_source_skill().replace(
                            "9. **脱敏门禁**：外发前跑脱敏门禁。\n",
                            "9. **脱敏门禁**：外发前跑脱敏门禁。\n10. **上游冲突项**：冲突。\n",
                        )
                        _write_lf(src / "SKILL.md", conflict_src)

                    before_skill = (dst / "SKILL.md").read_bytes()
                    before_ch = (dst / "references" / "channel-mcp.md").read_bytes()
                    before_ux = (dst / "references" / "ux-menu-and-config.md").read_bytes()

                    proc = self._run_cli(
                        ["--source", str(src), "--target", str(dst), "--apply"],
                        cwd=root,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    # Atomic refusal: zero partial writes even to unrelated shared files
                    self.assertEqual((dst / "SKILL.md").read_bytes(), before_skill)
                    self.assertEqual((dst / "references" / "channel-mcp.md").read_bytes(), before_ch)
                    self.assertEqual((dst / "references" / "ux-menu-and-config.md").read_bytes(), before_ux)

    def test_rejects_invalid_targets_and_mutually_exclusive_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)

            # Target equals source
            p_same = self._run_cli(["--source", str(src), "--target", str(src)], cwd=root)
            self.assertNotEqual(p_same.returncode, 0)

            # Target inside source
            inside = src / "sub_target"
            inside.mkdir()
            p_inside = self._run_cli(["--source", str(src), "--target", str(inside)], cwd=root)
            self.assertNotEqual(p_inside.returncode, 0)

            # Target contains source
            p_parent = self._run_cli(["--source", str(src), "--target", str(root)], cwd=root)
            self.assertNotEqual(p_parent.returncode, 0)

            # Mutually exclusive --dry-run and --apply
            p_mutex = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--dry-run", "--apply"],
                cwd=root,
            )
            self.assertNotEqual(p_mutex.returncode, 0)

    def test_verify_detects_target_skipped_and_excluded_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            skipped_test = (
                "from __future__ import annotations\n"
                "import unittest\n\n"
                "class TestSkipped(unittest.TestCase):\n"
                "    @unittest.skip('not allowed in target')\n"
                "    def test_skip(self) -> None:\n"
                "        self.fail('skipped')\n"
            )
            _write_lf(src / "tests" / "test_smoke.py", skipped_test)
            _write_lf(dst / "tests" / "test_smoke.py", skipped_test)

            res_skip = sync_tool._run_unittest(dst, require_zero_skipped=True)
            self.assertFalse(res_skip["ok"])
            self.assertTrue(res_skip["has_skipped"])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            _write_lf(dst / "tests" / "test_sync_global_copy.py", "# leaked\n")
            res_leaked = sync_tool._check_parity_and_diffs(src, dst)
            self.assertFalse(res_leaked["ok"])

    def test_run_without_minus_b_produces_zero_pycache_or_pyc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = _create_mock_pair(root)
            run_cwd = root / "external_cwd"
            run_cwd.mkdir()

            proc = self._run_cli(
                ["--source", str(src), "--target", str(dst), "--apply", "--verify"],
                cwd=run_cwd,
                no_b_flag=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(_find_cache_entries(src), [])
            self.assertEqual(_find_cache_entries(dst), [])
            self.assertEqual(_find_cache_entries(REPO_ROOT / "tools"), [])
            self.assertEqual(_find_cache_entries(run_cwd), [])


if __name__ == "__main__":
    unittest.main()
