"""Offline unit & CLI integration tests for _audit_state.risk_router.

Strictly isolated via temporary directories, fake HOME/USERPROFILE, env vars,
and mock.patch.object(st, "USER_PREFS_PATH", ...). Uses neutral placeholder
family names (FastFamily / FlagshipFamily) with zero private model literals
and zero real user paths.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402
from _audit_state import risk_router as rr  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _write_json(path: pathlib.Path, data: dict) -> None:
    _write_lf(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def _rmtree_force(path: pathlib.Path) -> None:
    if not path.exists():
        return

    def _onerr(func, p, _exc) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        func(p)

    shutil.rmtree(path, onerror=_onerr)


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = st.main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out.getvalue(), err.getvalue()


def _anchor_digest(task: str, stage: str, round_num: int) -> str:
    raw = "\n".join([task.strip(), stage.strip(), f"R{round_num}", "", ""]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:8]


class _IsolatedRouterTestCase(unittest.TestCase):
    """Base test case isolating HOME, prefs, taxonomy, quota, and exchange root."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="rba_router_"))
        self.fake_home = self.tmp / "home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        self.fake_prefs = self.fake_home / ".gemini" / "red-blue-audit.user.json"
        self.rules_path = self.tmp / "risk-taxonomy.json"
        self.quota_path = self.tmp / "cli-status-snapshot.json"
        self.ex_root = self.tmp / "exchange"
        self.ex_root.mkdir(parents=True, exist_ok=True)
        self.proj = self.tmp / "proj"
        self.proj.mkdir(parents=True, exist_ok=True)

        env_updates = {
            "HOME": str(self.fake_home),
            "USERPROFILE": str(self.fake_home),
            "RED_BLUE_AUDIT_ROOT": str(self.ex_root),
            "RED_BLUE_AUDIT_RISK_RULES": str(self.rules_path),
            "RED_BLUE_AUDIT_QUOTA_SNAPSHOT": str(self.quota_path),
        }
        self._env_patch = mock.patch.dict(os.environ, env_updates, clear=False)
        self._env_patch.start()
        os.environ.pop("RED_BLUE_AUDIT_TIER", None)
        self._prefs_patch = mock.patch.object(st, "USER_PREFS_PATH", self.fake_prefs)
        self._prefs_patch.start()

    def tearDown(self) -> None:
        self._prefs_patch.stop()
        self._env_patch.stop()
        _rmtree_force(self.tmp)

    def _hotspot_files(self) -> list[pathlib.Path]:
        mem_dir = self.ex_root / "_project-memory"
        if not mem_dir.is_dir():
            return []
        return sorted(mem_dir.glob("*.hotspots.json"))

    def _write_quota_snapshot(
        self,
        *,
        pct_5h: float = 80.0,
        pct_weekly: float = 80.0,
        is_stale: bool = False,
        refresh_failed: bool = False,
        age_ms: int = 1000,
    ) -> None:
        _write_json(
            self.quota_path,
            {
                "quotas": {
                    "meta": {
                        "isStale": is_stale,
                        "refreshFailed": refresh_failed,
                        "fetchedAtMs": int(time.time() * 1000) - age_ms,
                    },
                    "pools": [
                        {
                            "family": "FastFamily",
                            "poolKey": "fast_pool",
                            "models": ["FastFamily (Medium)", "FastFamily (High)", "FastFamily (XHigh)"],
                            "has5h": True,
                            "remainingPct": 90.0,
                            "hasWeekly": True,
                            "weeklyRemainingPct": 90.0,
                        },
                        {
                            "family": "FlagshipFamily",
                            "poolKey": "flagship_pool",
                            "models": ["FlagshipFamily (Medium)", "FlagshipFamily (High)", "FlagshipFamily (XHigh)"],
                            "has5h": True,
                            "remainingPct": pct_5h,
                            "hasWeekly": True,
                            "weeklyRemainingPct": pct_weekly,
                        },
                    ],
                }
            },
        )

    def _heavy_prefs(self, **extra) -> dict:
        prefs = {
            "reviewer_a": {
                "tool": "subagent",
                "model": "FastFamily",
                "heavy_model": "FlagshipFamily",
                "effort": "",
            },
            "executor": {
                "tool": "self_subagent",
                "model": "FastFamily",
                "heavy_model": "FlagshipFamily",
                "variant": "auto",
            },
            "reviewer_b": {
                "r1_effort": "default",
                "r2_effort": "default",
            },
            "review_tier": "default",
        }
        prefs.update(extra)
        return prefs


class TestLayer1PrecisionMatrix(_IsolatedRouterTestCase):
    """Layer 1 static precision and false-positive suppression matrix."""

    def test_pure_markdown_with_risk_keywords_stays_base_light(self) -> None:
        _write_lf(
            self.proj / "SECURITY.md",
            "jwt oauth secret_key api_key threading.Lock os.replace subprocess.run ALTER TABLE payment\n" * 5,
        )
        advice = rr.assess_init_risk(self.proj, ["SECURITY.md"], self.ex_root)
        self.assertEqual(advice["tier"], "base_light")
        self.assertEqual(advice["recommended"]["family"], "base")
        self.assertEqual(advice["recommended"]["a_effort"], "Medium")
        self.assertEqual(advice["signals"]["matched_categories"], [])
        self.assertEqual(advice["signals"]["source_files_count"], 0)
        self.assertEqual(advice["signals"]["low_weight_files_count"], 1)

    def test_unit_test_file_with_risk_keywords_stays_base_light(self) -> None:
        _write_lf(
            self.proj / "tests" / "test_auth.py",
            "import threading\nsecret_key = 'demo'\nlock = threading.Lock()\nALTER_SQL = 'ALTER TABLE t ADD c INT'\n",
        )
        advice = rr.assess_init_risk(self.proj, ["tests/test_auth.py"], self.ex_root)
        self.assertEqual(advice["tier"], "base_light")
        self.assertEqual(advice["signals"]["matched_categories"], [])
        self.assertEqual(advice["signals"]["source_files_count"], 0)

    def test_comment_only_lines_with_risk_keywords_stay_base_light(self) -> None:
        _write_lf(
            self.proj / "src" / "helper.py",
            "\n".join([
                "# jwt oauth api_key secret_key verify_password",
                "// threading.Lock pthread_mutex RLock Semaphore",
                "/* ALTER TABLE users DROP TABLE logs",
                " * subprocess.run(cmd, shell=True) os.replace(a, b)",
                " */",
                "-- payment refund withdraw settlement",
                "def add(a: int, b: int) -> int:",
                "    return a + b",
            ]) + "\n",
        )
        advice = rr.assess_init_risk(self.proj, ["src/helper.py"], self.ex_root)
        self.assertEqual(advice["tier"], "base_light")
        self.assertEqual(advice["signals"]["matched_categories"], [])

    def test_ten_line_source_with_auth_or_lock_floors_to_heavy_medium(self) -> None:
        auth_lines = ["def check(tok: str) -> bool:"] + [f"    x{i} = {i}" for i in range(7)] + [
            "    secret_key = 'k'",
            "    return tok == secret_key",
        ]
        lock_lines = ["import threading"] + [f"v{i} = {i}" for i in range(7)] + [
            "mu = threading.Lock()",
            "ok = mu is not None",
        ]
        _write_lf(self.proj / "pkg" / "service.py", "\n".join(auth_lines) + "\n")
        _write_lf(self.proj / "pkg" / "worker.py", "\n".join(lock_lines) + "\n")

        for rel, expected_cat in (("pkg/service.py", "auth_secret"), ("pkg/worker.py", "concurrency_lock")):
            with self.subTest(rel=rel):
                advice = rr.assess_init_risk(self.proj, [rel], self.ex_root)
                self.assertEqual(advice["tier"], "heavy_medium")
                self.assertEqual(advice["recommended"]["family"], "heavy")
                self.assertEqual(advice["recommended"]["a_effort"], "High")
                self.assertIn(expected_cat, advice["signals"]["matched_categories"])

    def test_cross_module_non_high_risk_lands_base_heavy(self) -> None:
        _write_lf(self.proj / "mod_a" / "util.py", "def f(x):\n    return x + 1\n")
        _write_lf(self.proj / "mod_b" / "view.py", "def g(y):\n    return y * 2\n")
        advice_dirs = rr.assess_init_risk(self.proj, ["mod_a/util.py", "mod_b/view.py"], self.ex_root)
        self.assertEqual(advice_dirs["tier"], "base_heavy")
        self.assertEqual(advice_dirs["recommended"]["a_effort"], "XHigh")

        five_files = []
        for idx in range(5):
            rel = f"single/m{idx}.py"
            _write_lf(self.proj / rel, f"VALUE_{idx} = {idx}\n")
            five_files.append(rel)
        advice_files = rr.assess_init_risk(self.proj, five_files, self.ex_root)
        self.assertEqual(advice_files["tier"], "base_heavy")

    def test_multi_category_risk_signals_land_heavy_heavy(self) -> None:
        _write_lf(
            self.proj / "core" / "gate.py",
            "import os, threading\nmu = threading.Lock()\nsecret_key = 's'\nos.replace('a', 'b')\n",
        )
        advice = rr.assess_init_risk(self.proj, ["core/gate.py"], self.ex_root)
        self.assertEqual(advice["tier"], "heavy_heavy")
        self.assertEqual(advice["recommended"]["family"], "heavy")
        self.assertEqual(advice["recommended"]["a_effort"], "XHigh")
        self.assertEqual(advice["recommended"]["b_effort"], "xhigh")
        self.assertGreaterEqual(len(advice["signals"]["matched_categories"]), 2)

    def test_init_info_without_whitelist_defaults_base_medium_and_summary(self) -> None:
        rc, out, err = _run_main([
            "init-info", "--target", str(self.proj), "--project", "demo", "--task", "t1",
        ])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        advice = data["routing_advice"]
        self.assertEqual(advice["stage"], "init")
        self.assertEqual(advice["tier"], "base_medium")
        self.assertEqual(advice["signals"]["whitelist_provided"], False)
        self.assertTrue(advice["summary_line"].startswith("自动选档："))
        self.assertIn("常规中", advice["summary_line"])
        self.assertEqual(self._hotspot_files(), [], "init-info must be read-only for hotspots")


class TestLayer2ThreeGatesAndUserLocks(_IsolatedRouterTestCase):
    """Layer 2 post-round / post-diff escalation and user lock priority."""

    def _create_r2_dispute_dir(self, session_name: str, rel_file: str) -> pathlib.Path:
        ex_dir = self.ex_root / session_name
        ex_dir.mkdir(parents=True, exist_ok=True)
        _write_lf(
            ex_dir / "00-task.md",
            f"- **目标项目绝对路径**：`{self.proj}`\n- 涉及文件：`{rel_file}`\n",
        )
        _write_lf(ex_dir / "r1-agent-a.md", "A-01 high\n")
        _write_lf(ex_dir / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\n")
        digest = _anchor_digest(session_name, "design", 2)
        anchor = f"[ID-ANCHOR] task={session_name} | stage=design | round=R2 | digest={digest}"
        _write_lf(
            ex_dir / "r2-agent-a.md",
            f"{anchor}\n| ID | 严重度 | 状态 |\n| --- | --- | --- |\n| A-01 | 高 | PENDING_B |\n| B-01 | 高 | PENDING_B |\n",
        )
        _write_lf(
            ex_dir / "r2-agent-b.md",
            f"{anchor}\n仍存在核心红线分歧。\n| ID | 严重度 | 状态 |\n| --- | --- | --- |\n| A-01 | 高 | DISPUTED |\n| B-01 | 高 | DISPUTED |\n",
        )
        return ex_dir

    def test_r2_hard_dispute_escalates_post_round_and_cli_check_round(self) -> None:
        _write_lf(self.proj / "app" / "plain.py", "def run(x):\n    return x\n")
        init_adv = rr.assess_init_risk(self.proj, ["app/plain.py"], self.ex_root)
        self.assertEqual(init_adv["tier"], "base_light")

        direct = rr.reassess_post_round(
            self.ex_root / "s-direct",
            {
                "decision": "USER_DECIDE",
                "k": 2,
                "is_verify_dir": False,
                "previous_tier": "base_medium",
                "related_files": ["app/plain.py"],
                "b_analysis": {
                    "circuit_breaker_triggered": True,
                    "structured_signoff": {"disputed_ids": ["A-01"], "unfreeze_ids": []},
                },
            },
            self.proj,
            self.ex_root,
        )
        self.assertEqual(direct["tier"], "heavy_heavy")
        self.assertTrue(direct["signals"]["r2_hard_dispute"])

        # Monotonic floor check: never downgrades from previous_tier.
        mono = rr.reassess_post_round(
            self.ex_root / "s-mono",
            {"decision": "READY_FOR_FINAL", "k": 1, "is_verify_dir": False, "previous_tier": "base_heavy", "related_files": ["app/plain.py"]},
            self.proj,
            self.ex_root,
        )
        self.assertGreaterEqual(rr.TIER_RANK[mono["tier"]], rr.TIER_RANK["base_heavy"])

        ex_dir = self._create_r2_dispute_dir("sess-dispute", "app/plain.py")
        rc, out, err = _run_main(["check-round", str(ex_dir)])
        self.assertIn(rc, (0, 1), err)
        data = json.loads(out)
        stage_adv = data["stage_routing_advice"]
        self.assertEqual(stage_adv["stage"], "post_round")
        self.assertIn(stage_adv["tier"], ("heavy_medium", "heavy_heavy"))
        self.assertTrue(stage_adv["hotspot_update"]["updated"])

    def test_post_diff_199_200_201_boundaries_incomplete_and_high_risk(self) -> None:
        _write_lf(self.proj / "src" / "small.py", "def f(x):\n    return x + 1\n")

        adv_199 = rr.reassess_post_diff(
            self.proj, ["src/small.py"], {"stats_complete": True, "changed_lines": 199}, True, self.ex_root
        )
        self.assertTrue(adv_199["signals"]["small_diff_under_200"])
        self.assertTrue(adv_199["signals"]["verify_downgrade_eligible"])
        self.assertEqual(adv_199["recommended"]["b_verify_v2_effort"], "medium")

        for lines in (200, 201):
            with self.subTest(changed_lines=lines):
                adv = rr.reassess_post_diff(
                    self.proj, ["src/small.py"], {"stats_complete": True, "changed_lines": lines}, True, self.ex_root
                )
                self.assertFalse(adv["signals"]["small_diff_under_200"])
                self.assertFalse(adv["signals"]["verify_downgrade_eligible"])
                self.assertNotEqual(adv["tier"], "base_light")
                self.assertEqual(adv["recommended"]["b_verify_v2_effort"], "high")

        adv_inc = rr.reassess_post_diff(
            self.proj, ["src/small.py"], {"stats_complete": True, "changed_lines": 10}, False, self.ex_root
        )
        self.assertGreaterEqual(rr.TIER_RANK[adv_inc["tier"]], rr.TIER_RANK["heavy_medium"])
        self.assertEqual(adv_inc["recommended"]["verify_mode"], "dual")
        self.assertFalse(adv_inc["signals"]["verify_downgrade_eligible"])

        _write_lf(self.proj / "src" / "auth_gate.py", "def verify_password(a, b):\n    return a == b\n")
        adv_risk = rr.reassess_post_diff(
            self.proj, ["src/auth_gate.py"], {"stats_complete": True, "changed_lines": 20}, True, self.ex_root
        )
        self.assertEqual(adv_risk["tier"], "heavy_medium")
        self.assertFalse(adv_risk["signals"]["verify_downgrade_eligible"])
        self.assertEqual(adv_risk["recommended"]["verify_mode"], "dual")

    def test_cli_diff_baseline_preflight_emits_verify_routing_and_is_readonly(self) -> None:
        _write_lf(self.proj / "src" / "app.py", "x = 1\n")
        sess_dir = self.ex_root / "sess-diff"
        rc_init, _, err_init = _run_main([
            "init-info", "--target", str(self.proj), "--project", "demo", "--task", "diff", "--write-dir", str(sess_dir),
        ])
        self.assertEqual(rc_init, 0, err_init)
        _write_lf(self.proj / "src" / "app.py", "x = 2\n")
        rc_diff, out_diff, err_diff = _run_main([
            "diff-baseline", str(self.proj), str(sess_dir / "baseline.json"), "--preflight",
        ])
        self.assertIn(rc_diff, (0, 1), err_diff)
        data = json.loads(out_diff)
        self.assertIn("verify_routing_advice", data)
        self.assertEqual(data["verify_routing_advice"]["stage"], "post_diff")
        self.assertTrue(data["verify_routing_advice"]["summary_line"].startswith("自动选档："))
        self.assertEqual(self._hotspot_files(), [], "diff-baseline must not write hotspots")

    def test_user_locks_are_marked_and_respected(self) -> None:
        _write_lf(self.proj / "src" / "tiny.py", "a = 1\n")
        cases = (
            ({"review_tier": "heavy"}, "user-pref:review_tier"),
            ({"reviewer_a": {"effort": "high"}}, "user-pref:reviewer_a.effort"),
            ({"executor": {"variant": "xhigh"}}, "user-pref:executor.variant"),
            ({"reviewer_b": {"r1_effort": "xhigh"}}, "user-pref:reviewer_b.r1_effort"),
        )
        for prefs, expected_src in cases:
            with self.subTest(expected_src=expected_src):
                adv = rr.assess_init_risk(self.proj, ["src/tiny.py"], self.ex_root, prefs_snapshot=prefs)
                self.assertTrue(adv["locked_by_user"])
                self.assertEqual(adv["override_source"], expected_src)
                self.assertIn("用户已锁档优先", adv["summary_line"])

        with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_TIER": "fast"}):
            adv_env = rr.assess_init_risk(self.proj, ["src/tiny.py"], self.ex_root, prefs_snapshot={})
            self.assertTrue(adv_env["locked_by_user"])
            self.assertEqual(adv_env["override_source"], "env:RED_BLUE_AUDIT_TIER")


class TestLayer2HotspotLifecycle(_IsolatedRouterTestCase):
    """Hotspot heating, idempotency, cooldown, eviction, privacy, and isolation."""

    def _make_r2_dispute(self, name: str, rel_file: str) -> pathlib.Path:
        d = self.ex_root / name
        d.mkdir(parents=True, exist_ok=True)
        _write_lf(d / "00-task.md", f"- **目标项目绝对路径**：`{self.proj}`\n- 目标：`{rel_file}`\n")
        _write_lf(d / "r1-agent-a.md", "A-01 high\n")
        _write_lf(d / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\n")
        digest = _anchor_digest(name, "design", 2)
        anchor = f"[ID-ANCHOR] task={name} | stage=design | round=R2 | digest={digest}"
        _write_lf(d / "r2-agent-a.md", f"{anchor}\n| ID | 严重度 | 状态 |\n| --- | --- | --- |\n| A-01 | 高 | PENDING_B |\n")
        _write_lf(d / "r2-agent-b.md", f"{anchor}\n分歧未决。\n| ID | 严重度 | 状态 |\n| --- | --- | --- |\n| A-01 | 高 | DISPUTED |\n")
        return d

    def _make_verify_dir(self, session: str, vname: str, rel_file: str, *, passed: bool) -> pathlib.Path:
        sdir = self.ex_root / session
        vdir = sdir / vname
        vdir.mkdir(parents=True, exist_ok=True)
        _write_lf(sdir / "00-task.md", f"- **目标项目绝对路径**：`{self.proj}`\n- 目标：`{rel_file}`\n")
        _write_lf(vdir / "00-task.md", f"- **目标项目绝对路径**：`{self.proj}`\n- 复验：`{rel_file}`\n")
        if passed:
            _write_lf(vdir / "r1-agent-a.md", "改后复验通过\n")
            _write_lf(vdir / "r1-agent-b.md", "盲审自证：未读取对端目录。\n改后复验通过\n")
        else:
            _write_lf(vdir / "r1-agent-a.md", "改后复验不通过\n## P0 阻断清单\n- [P0] A-01 需要返工\n")
            _write_lf(vdir / "r1-agent-b.md", "盲审自证：未读取对端目录。\n改后复验不通过\n## P0 阻断清单\n- [P0] B-01 需要返工\n")
        return vdir

    def test_dispute_heats_idempotent_verify_v2_rework_and_v1_cooldown(self) -> None:
        rel = "src/core.py"
        _write_lf(self.proj / rel, "def compute(x):\n    return x * 3\n")

        # 1) R2 dispute heats file to heat=1 -> next init lifts base_light to heavy_light
        d1 = self._make_r2_dispute("hs-s1", rel)
        _, out1, _ = _run_main(["check-round", str(d1)])
        self.assertTrue(json.loads(out1)["stage_routing_advice"]["hotspot_update"]["updated"])

        hs_files = self._hotspot_files()
        self.assertEqual(len(hs_files), 1)
        hs_path = hs_files[0]
        hs_data = json.loads(hs_path.read_text(encoding="utf-8"))
        self.assertEqual(hs_data["files"][rel]["heat"], 1)
        self.assertEqual(hs_data["files"][rel]["clean_streak"], 0)
        # Only normalized relative paths stored (no absolute/home paths)
        for key in hs_data["files"]:
            self.assertFalse(os.path.isabs(key))
            self.assertNotIn(str(self.fake_home), key)
            self.assertNotIn(str(self.tmp), key)

        adv_h1 = rr.assess_init_risk(self.proj, [rel], self.ex_root)
        self.assertEqual(adv_h1["tier"], "heavy_light")

        # 2) Repeating check-round on the same session is strictly idempotent
        _, out1_dup, _ = _run_main(["check-round", str(d1)])
        self.assertFalse(json.loads(out1_dup)["stage_routing_advice"]["hotspot_update"]["updated"])
        self.assertEqual(json.loads(hs_path.read_text(encoding="utf-8"))["files"][rel]["heat"], 1)

        # 3) verify-v2 rework heats to heat=2 -> next init lifts to heavy_medium
        v2_dir = self._make_verify_dir("hs-s2", "verify-v2", rel, passed=False)
        _, out_v2, _ = _run_main(["check-round", str(v2_dir)])
        self.assertTrue(json.loads(out_v2)["stage_routing_advice"]["hotspot_update"]["updated"])
        self.assertEqual(json.loads(hs_path.read_text(encoding="utf-8"))["files"][rel]["heat"], 2)
        self.assertEqual(rr.assess_init_risk(self.proj, [rel], self.ex_root)["tier"], "heavy_medium")

        # Repeating verify-v2 stays idempotent
        _, out_v2_dup, _ = _run_main(["check-round", str(v2_dir)])
        self.assertFalse(json.loads(out_v2_dup)["stage_routing_advice"]["hotspot_update"]["updated"])
        self.assertEqual(json.loads(hs_path.read_text(encoding="utf-8"))["files"][rel]["heat"], 2)

        # 4) init-info does not modify hotspots file
        before_bytes = hs_path.read_bytes()
        rc_i, _, _ = _run_main([
            "init-info", "--target", str(self.proj), "--project", "demo", "--task", "ro", "--whitelist-files", rel,
        ])
        self.assertEqual(rc_i, 0)
        self.assertEqual(hs_path.read_bytes(), before_bytes)

        # 5) 3 consecutive clean verify-v1 passes cool down and remove hotspot
        for idx in (1, 2, 3):
            v1_dir = self._make_verify_dir(f"hs-clean-{idx}", "verify-v1", rel, passed=True)
            _, out_c, _ = _run_main(["check-round", str(v1_dir)])
            upd = json.loads(out_c)["stage_routing_advice"]["hotspot_update"]
            self.assertTrue(upd["updated"], f"clean pass {idx} should update cooldown")
            # Duplicate call does not double-decay
            _, out_c_dup, _ = _run_main(["check-round", str(v1_dir)])
            self.assertFalse(json.loads(out_c_dup)["stage_routing_advice"]["hotspot_update"]["updated"])
            cur_files = json.loads(hs_path.read_text(encoding="utf-8"))["files"]
            if idx < 3:
                self.assertEqual(cur_files[rel]["clean_streak"], idx)
            else:
                self.assertNotIn(rel, cur_files)

        # 6) prefs reset never deletes hotspots file
        _write_json(self.fake_prefs, {"review_tier": "heavy"})
        rc_rst, _, err_rst = _run_main(["prefs", "reset"])
        self.assertEqual(rc_rst, 0, err_rst)
        self.assertTrue(hs_path.is_file(), "prefs reset must preserve hotspots file")

    def test_hotspot_cap_32_evicts_by_heat_and_last_seen(self) -> None:
        # First insert and bump f00..f04 to heat=3, then insert f05..f34 at heat=1
        # so total 35 forces eviction of the 3 lowest-heat earliest entries (f05..f07).
        for idx in range(5):
            rel = f"src/f{idx:02d}.py"
            for bump in range(3):
                rr._update_hotspots_idempotent(self.proj, self.ex_root, f"cap-hot-{idx}-{bump}", "r2_dispute", [rel])
        for idx in range(5, 35):
            rel = f"src/f{idx:02d}.py"
            rr._update_hotspots_idempotent(self.proj, self.ex_root, f"cap-cool-{idx}", "r2_dispute", [rel])
        hs_path = self._hotspot_files()[0]
        fmap = json.loads(hs_path.read_text(encoding="utf-8"))["files"]
        self.assertLessEqual(len(fmap), 32)
        for idx in range(5):
            self.assertIn(f"src/f{idx:02d}.py", fmap)
            self.assertEqual(fmap[f"src/f{idx:02d}.py"]["heat"], 3)
        # Lowest heat earliest entries must be evicted first
        self.assertNotIn("src/f05.py", fmap)
        self.assertNotIn("src/f06.py", fmap)
        self.assertNotIn("src/f07.py", fmap)


class TestLayer3QuotaAndTaxonomyFaultTolerance(_IsolatedRouterTestCase):
    """Quota waterline graceful degradation and external taxonomy hot-reload."""

    def test_low_quota_downgrades_only_heavy_light_and_preserves_heavy_medium_heavy(self) -> None:
        _write_lf(self.proj / "src" / "regex_only.py", "import re\nPAT = re.compile(r'abc')\n")
        _write_lf(self.proj / "src" / "auth_only.py", "def chk(t):\n    secret_key = 'x'\n    return t == secret_key\n")
        _write_lf(self.proj / "src" / "multi.py", "import os, threading\nmu = threading.Lock()\nsecret_key = 'x'\nos.replace('a', 'b')\n")
        prefs = self._heavy_prefs()

        for case_name, p5h, pw in (("5h_low", 8.0, 80.0), ("weekly_low", 80.0, 8.0)):
            with self.subTest(case=case_name):
                self._write_quota_snapshot(pct_5h=p5h, pct_weekly=pw)
                adv_hl = rr.assess_init_risk(self.proj, ["src/regex_only.py"], self.ex_root, prefs_snapshot=prefs)
                self.assertEqual(adv_hl["raw_tier"], "heavy_light")
                self.assertEqual(adv_hl["tier"], "base_heavy")
                self.assertEqual(adv_hl["recommended"]["family"], "base")
                self.assertEqual(adv_hl["recommended"]["a_effort"], "XHigh")
                self.assertEqual(adv_hl["quota_adjustment"], "downgraded_heavy_light_to_base_xhigh")

                adv_hm = rr.assess_init_risk(self.proj, ["src/auth_only.py"], self.ex_root, prefs_snapshot=prefs)
                self.assertEqual(adv_hm["tier"], "heavy_medium")
                self.assertEqual(adv_hm["recommended"]["family"], "heavy")
                self.assertEqual(adv_hm["quota_adjustment"], "low_quota_warning_preserved_heavy")
                self.assertTrue(any("10%" in w for w in adv_hm["warnings"]))

                adv_hh = rr.assess_init_risk(self.proj, ["src/multi.py"], self.ex_root, prefs_snapshot=prefs)
                self.assertEqual(adv_hh["tier"], "heavy_heavy")
                self.assertEqual(adv_hh["recommended"]["family"], "heavy")
                self.assertEqual(adv_hh["quota_adjustment"], "low_quota_warning_preserved_heavy")

    def test_high_quota_and_invalid_snapshots_skip_silently(self) -> None:
        _write_lf(self.proj / "src" / "regex_only.py", "import re\nPAT = re.compile(r'abc')\n")
        prefs = self._heavy_prefs()

        self._write_quota_snapshot(pct_5h=80.0, pct_weekly=80.0)
        adv_ok = rr.assess_init_risk(self.proj, ["src/regex_only.py"], self.ex_root, prefs_snapshot=prefs)
        self.assertEqual(adv_ok["tier"], "heavy_light")
        self.assertIsNone(adv_ok["quota_adjustment"])

        bad_scenarios = (
            ("expired", lambda: self._write_quota_snapshot(pct_5h=5.0, age_ms=35 * 60 * 1000)),
            ("stale", lambda: self._write_quota_snapshot(pct_5h=5.0, is_stale=True)),
            ("refresh_failed", lambda: self._write_quota_snapshot(pct_5h=5.0, refresh_failed=True)),
            ("corrupt_json", lambda: _write_lf(self.quota_path, "{not-valid-json")),
            ("missing", lambda: self.quota_path.unlink(missing_ok=True)),
        )
        for name, setup_fn in bad_scenarios:
            with self.subTest(scenario=name):
                setup_fn()
                adv = rr.assess_init_risk(self.proj, ["src/regex_only.py"], self.ex_root, prefs_snapshot=prefs)
                self.assertEqual(adv["tier"], "heavy_light")
                self.assertIsNone(adv["quota_adjustment"])
                self.assertFalse(adv["quota_status"]["fresh"])

    def test_external_taxonomy_hot_override_and_corrupt_fallback(self) -> None:
        _write_lf(self.proj / "src" / "custom.py", "def run():\n    return CUSTOM_CRITICAL_OP()\n")
        _write_json(
            self.rules_path,
            {
                "categories": {
                    "custom_critical": {
                        "label": "自定义关键操作",
                        "severity": "hard",
                        "path_patterns": [],
                        "content_patterns": [r"\bCUSTOM_CRITICAL_OP\b"],
                    }
                }
            },
        )
        adv_custom = rr.assess_init_risk(self.proj, ["src/custom.py"], self.ex_root)
        self.assertEqual(adv_custom["tier"], "heavy_medium")
        self.assertIn("custom_critical", adv_custom["signals"]["matched_categories"])

        # Corrupt external taxonomy falls back silently to builtin rules with warning.
        _write_lf(self.rules_path, "{broken-taxonomy")
        _write_lf(self.proj / "src" / "auth_fb.py", "def check(t):\n    return t == secret_key\n")
        adv_fb = rr.assess_init_risk(self.proj, ["src/auth_fb.py"], self.ex_root)
        self.assertEqual(adv_fb["tier"], "heavy_medium")
        self.assertIn("auth_secret", adv_fb["signals"]["matched_categories"])
        self.assertTrue(any("损坏" in w for w in adv_fb["warnings"]))


class TestHistoricalReplayEvaluation(_IsolatedRouterTestCase):
    """12-case historical replay benchmark: 0% high-risk miss, <10% doc/test FP."""

    def test_12_historical_fixtures_zero_miss_and_low_fp(self) -> None:
        fixtures = [
            ("doc_sec", [("docs/security.md", "jwt oauth threading.Lock os.replace ALTER TABLE\n")], False, True),
            ("unit_auth", [("tests/test_auth.py", "secret_key = 'demo'\nmu = threading.Lock()\n")], False, True),
            ("comment_risk", [("src/fmt.py", "# jwt oauth threading.Lock\n// os.replace\ndef ok():\n    return 1\n")], False, True),
            ("tiny_fix", [("src/math_util.py", "def inc(n):\n    return n + 1\n")], False, False),
            ("single_mod", [("src/parser.py", "\n".join(f"v{i} = {i}" for i in range(45)) + "\n")], False, False),
            ("cross_mod", [("api/handler.py", "a = 1\n"), ("ui/panel.py", "b = 2\n")], False, False),
            ("auth_hit", [("src/login.py", "def chk(t):\n    return t == access_token\n")], True, False),
            ("lock_hit", [("src/queue.py", "import threading\nlock = threading.Lock()\n")], True, False),
            ("finance_hit", [("src/billing.py", "SQL = 'ALTER TABLE invoices ADD fee INT'\n")], True, False),
            ("atomic_inj", [("src/io_util.py", "import subprocess\nsubprocess.run(['ls'], shell=True)\n")], True, False),
            ("soft_regex", [("src/matcher.py", "import re\nRE = re.compile(r'foo')\n")], True, False),
            ("multi_risk", [("src/engine.py", "import threading, os\nmu = threading.Lock()\nsecret_key = 'x'\nos.replace('a', 'b')\n")], True, False),
        ]
        self.assertEqual(len(fixtures), 12)

        high_total = high_missed = doc_test_total = doc_test_fp = 0
        for name, files, expect_heavy, is_doc_or_test in fixtures:
            case_dir = self.proj / name
            rels = []
            for rel, content in files:
                _write_lf(case_dir / rel, content)
                rels.append(rel)
            adv = rr.assess_init_risk(case_dir, rels, self.ex_root)
            is_heavy = adv["recommended"]["family"] == "heavy"
            if expect_heavy:
                high_total += 1
                if not is_heavy:
                    high_missed += 1
            if is_doc_or_test:
                doc_test_total += 1
                if is_heavy:
                    doc_test_fp += 1

        self.assertEqual(high_missed / high_total, 0.0, "high-risk miss rate must be 0")
        self.assertLess(doc_test_fp / doc_test_total, 0.10, "doc/test false-positive rate must be <10%")


class TestStage1ScanPrioritizationAndTruncation(_IsolatedRouterTestCase):
    """Stage 1: filter-before-truncate, deterministic priority+diversity sort, and no silent downgrade."""

    def test_60_docs_cannot_crowd_out_61st_high_risk_source(self) -> None:
        rels: list[str] = []
        for idx in range(60):
            rel = f"docs/guide_{idx:02d}.md"
            _write_lf(self.proj / rel, "# doc\n")
            rels.append(rel)
        high_rel = "src/auth.py"
        _write_lf(self.proj / high_rel, "def verify(t):\n    return t == access_token\n")
        rels.append(high_rel)

        adv = rr.assess_init_risk(self.proj, rels, self.ex_root)
        self.assertEqual(adv["recommended"]["family"], "heavy")
        self.assertIn("auth_secret", adv["signals"]["matched_hard"])
        self.assertEqual(adv["signals"]["source_files_count"], 1)
        self.assertEqual(adv["signals"]["low_weight_files_count"], 60)
        self.assertFalse(adv["signals"]["scan_truncated"])

    def test_path_risk_priority_and_top_dir_diversity_under_truncation(self) -> None:
        rels: list[str] = []
        for idx in range(48):
            rel = f"a_mod/file_{idx:02d}.py"
            _write_lf(self.proj / rel, f"VAL_{idx} = {idx}\n")
            rels.append(rel)
        # Late top-level dir with normal name but risky content (saved by round-robin top-dir diversity)
        diverse_rel = "z_core/runner.py"
        _write_lf(self.proj / diverse_rel, "import os\nos.replace('a', 'b')\n")
        rels.append(diverse_rel)
        # Late file with risky path name (saved by path-risk priority bucket 0)
        prio_rel = "z_sec/jwt_helper.py"
        _write_lf(self.proj / prio_rel, "x = 1\n")
        rels.append(prio_rel)

        adv = rr.assess_init_risk(self.proj, rels, self.ex_root)
        self.assertTrue(adv["signals"]["scan_truncated"])
        self.assertEqual(adv["signals"]["total_source_candidates"], 50)
        self.assertEqual(adv["signals"]["source_files_count"], rr.MAX_SCAN_FILES)
        self.assertIn("auth_secret", adv["signals"]["matched_hard"])
        self.assertIn("atomic_io_injection", adv["signals"]["matched_hard"])
        self.assertEqual(adv["tier"], "heavy_heavy")
        self.assertTrue(any("截断" in r for r in adv["reasons"]))
        self.assertTrue(any("截断" in w for w in adv["warnings"]))

    def test_scan_truncated_forbids_silent_downgrade_across_all_gates(self) -> None:
        rels: list[str] = []
        for idx in range(45):
            rel = f"pkg/mod_{idx:02d}.py"
            _write_lf(self.proj / rel, f"x = {idx}\n")
            rels.append(rel)

        # Gate 1: truncated scan never drops to base_light even under low cap
        with mock.patch.object(rr, "MAX_SCAN_FILES", 1), mock.patch("_audit_state.risk_scan.MAX_SCAN_FILES", 1):
            adv_tiny_cap = rr.assess_init_risk(self.proj, rels[:2], self.ex_root)
        self.assertTrue(adv_tiny_cap["signals"]["scan_truncated"])
        self.assertNotEqual(adv_tiny_cap["tier"], "base_light")
        self.assertEqual(adv_tiny_cap["tier"], "base_medium")
        self.assertTrue(any("截断" in r for r in adv_tiny_cap["reasons"]))

        # Gate 1 + low quota: truncated heavy_light must NOT downgrade to base_heavy
        _write_lf(self.proj / "pkg/mod_00.py", "import re\nPAT = re.compile('abc')\n")
        self._write_quota_snapshot(pct_5h=4.0, pct_weekly=4.0)
        prefs = {"reviewer_a": {"heavy_model": "FlagshipFamily (High)", "model": "FastFamily (High)"}}
        with mock.patch.object(rr, "MAX_SCAN_FILES", 1), mock.patch("_audit_state.risk_scan.MAX_SCAN_FILES", 1):
            adv_quota = rr.assess_init_risk(self.proj, rels[:2], self.ex_root, prefs_snapshot=prefs)
        self.assertTrue(adv_quota["signals"]["scan_truncated"])
        self.assertEqual(adv_quota["raw_tier"], "heavy_light")
        self.assertEqual(adv_quota["tier"], "heavy_light")
        self.assertEqual(adv_quota["quota_adjustment"], "low_quota_warning_preserved_heavy")

        # Gate 3: truncated post-diff with small changed_lines (<200) must NOT allow verify downgrade
        _write_lf(self.proj / "pkg/mod_00.py", "x = 0\n")
        adv_diff = rr.reassess_post_diff(
            self.proj, rels, {"changed_lines": 50, "stats_complete": True}, True, self.ex_root
        )
        self.assertTrue(adv_diff["signals"]["scan_truncated"])
        self.assertFalse(adv_diff["signals"]["verify_downgrade_eligible"])
        self.assertNotEqual(adv_diff["recommended"].get("b_verify_v2_effort"), "medium")


if __name__ == "__main__":
    unittest.main()
