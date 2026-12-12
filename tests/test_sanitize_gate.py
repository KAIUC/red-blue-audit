"""Zero-dependency regression test suite for scripts/sanitize_gate.py."""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sanitize_gate as sg  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    """Python 3.9-compatible LF write (Path.write_text's newline kwarg needs 3.10+)."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _scan_text(
    text: str,
    *,
    allow_private_ip: bool = False,
    block_user_paths: bool = False,
) -> list[str]:
    # F-14: call pure in-memory line scanner directly so 200+ text/perf tests stay
    # free of temp-directory disk jitter while file-level tests cover I/O & encoding.
    return sg._scan_text_lines(
        text,
        "sample.md",
        allow_private_ip=allow_private_ip,
        block_user_paths=block_user_paths,
    )


class TestIPv4AndVersionContext(unittest.TestCase):
    def test_ipv4_false_negatives_caught(self) -> None:
        must_flag = [
            "生产节点45.33.12.88存在暴露",
            "内网主机192.168.1.100未鉴权",
            "ssh -v 45.33.12.88",
            "curl -v 10.20.30.40:8080/health",
            "hk-45.33.12.88",
            "aliyun-47.98.12.34",
            "nginx_192.168.1.50",
            "k8s-45.33.12.88",
            "node-10.0.0.5",
            "node-192.168.1.1",
            "k8s-node-10.0.0.5",
            "node1-1.2.3.4",
            "db_host_192.168.1.1",
            "app_server-1.2.3.4",
            "myword-1.2.3.4",
            "release-host-10.0.0.5",
        ]
        for line in must_flag:
            with self.subTest(line=line):
                res = _scan_text(line)
                self.assertTrue(
                    any("LEAK-PUB-IP" in f or "LEAK-PRIV-IP" in f for f in res),
                    f"Expected IP leak flag for: {line}, got: {res}",
                )

    def test_ipv4_versions_and_doc_cidrs_exempt(self) -> None:
        must_pass = [
            "v1.2.3.4",
            "version 1.2.3.4",
            "firmware: 1.2.3.4",
            "固件 1.2.3.4",
            "release 1.2.3.4",
            "kernel 4.19.0.7",
            "RELEASE-1.2.3.4",
            "Release_1.2.3.4",
            "python-3.12.1.0",
            "openssl-3.0.12.1",
            "nodejs-22.1.0.0",
            "app1.2.3.4",
            "RFC 1918: 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16",
            "RFC 6598 CGNAT supernet: 100.64.0.0/10",
            "Test net: 203.0.113.10 and DNS 8.8.8.8 / 1.1.1.1",
        ]
        for line in must_pass:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], f"Unexpected flag for: {line}")


class TestPasswordAndHashes(unittest.TestCase):
    def test_password_and_hash_leaks_caught(self) -> None:
        must_flag = [
            "DB_PASSWORD=P@ss.word123",
            "password = Passw0rd.2026",
            "password = \"abc'def\"",
            "password = 'abc\"def'",
            'password = "correct horse battery staple"',
            "client-secret: RealSecretValue12345",
            "--password=SuperRealPassword99",
            "api_key=9f8e7d6c5b4a3210fedcba98",
            "api_token: \"abc123def456\"",
            "credential: abc123def456",
            "private_key = \"abc123def456\"",
            "apikey = \"abc123def456\"",
            "access_key_id = \"abc123def456\"",
            "token = abc123def456",
            "password_hash=$2b$12$eImiTXuWVxfM37uY4JANjQ.abcdef123456",
            "password=$2b$12$eImiTXuWVxfM37uY4JANjQ.abcdef123456",
            "password=$2b$12$eImiTXuWVxfM37uY4JANjQabcdef123456",
            "argon2_hash=$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        ]
        for line in must_flag:
            with self.subTest(line=line):
                res = _scan_text(line)
                self.assertTrue(
                    any("LEAK-PASSWORD" in f for f in res),
                    f"Expected LEAK-PASSWORD for: {line}, got: {res}",
                )

    def test_code_expressions_and_placeholders_exempt(self) -> None:
        must_pass = [
            "password = cfg.password",
            'secret = os.getenv("JWT_SECRET")',
            "secret = self._get_secret()",
            'password = settings["db"]["password"]',
            "password = config/app.json",
            "password = app.yaml",
            "password = <PLACEHOLDER>",
            "token = $TOKEN",
            "api_key: <PLACEHOLDER>",
            "token = 4096",
            "token = next_token",
            "token = my_long_identifier_name",
            "pwd = current_dir",
            "pass = password_validator_fn",
        ]
        for line in must_pass:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], f"Unexpected flag for: {line}")


class TestUrlProxyTokensAndIPv6(unittest.TestCase):
    def test_url_proxy_and_cloud_tokens_caught(self) -> None:
        must_flag = [
            ("LEAK-URL-CRED", "https://alice@corp.com:SuperSecret99@git.corp.local/repo.git"),
            ("LEAK-URL-CRED", "https://my_raw_secret_token_998877@git.corp.local/repo.git"),
            ("LEAK-URL-CRED", "ssh://root:SuperPass99@git.corp.local:22"),
            ("LEAK-URL-CRED", "https://git:RealPass123@git.corp.local/repo.git"),
            ("LEAK-PROXY-URI", "tuic://uuid-1234:RealPass99@node.corp.io:443"),
            ("LEAK-PROXY-URI", "hysteria://node.corp.io:443?auth=RealSecret123"),
            ("LEAK-TOKEN", "LT" + "AI5tAbCdEfGhIjKlMnOpQr"),
            ("LEAK-TOKEN", "AK" + "ID1234567890abcdef1234567890abcdef"),
            ("LEAK-TOKEN", "123456789:" + "AAHdqTcvCH1vGWJxfSeofSOfS0PqjnnYm"),
            ("LEAK-TOKEN", "DefaultEndpointsProtocol=https;AccountName=x;Account" + "Key=YWJjMTIzZGVmNDU2Z2hpNzg5amtsMDEybW5vMzQ1cHFyNjc4c3R1OTAx=="),
            ("LEAK-PRIV-KEY", "PrivateKey = cGFzc3dvcmRfc2VjcmV0X2tleV8xMjM0NTY3ODkwMTI="),
            ("LEAK-PRIV-KEY", "AGE-SECRET-" + "KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"),
        ]
        for rule, line in must_flag:
            with self.subTest(rule=rule, line=line):
                res = _scan_text(line)
                self.assertTrue(any(rule in f for f in res), f"Expected {rule} for {line}, got {res}")

    def test_url_and_token_safe_samples_exempt(self) -> None:
        must_pass = [
            "https://user:pass@example.org/demo",
            "ssh://git@example.org/org/repo.git",
            "AccountKey=<PLACEHOLDER>",
        ]
        for line in must_pass:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], f"Unexpected flag for: {line}")

    def test_ipv6_ula_dns_and_doc_cidrs(self) -> None:
        # Public IPv6 DNS & doc CIDRs exempt
        self.assertEqual(_scan_text("DNS: 2001:4860:4860::8888 and 2606:4700:4700::1111"), [])
        self.assertEqual(_scan_text("Prefixes: 2000::/3, fc00::/7, 64:ff9b::/96"), [])
        # ULA blocked by default, allowed with allow_private_ip=True
        self.assertTrue(any("LEAK-IPV6" in f for f in _scan_text("fd12:3456:789a::1", allow_private_ip=False)))
        self.assertEqual(_scan_text("fd12:3456:789a::1", allow_private_ip=True), [])
        # Global unicast host still blocked even with allow_private_ip=True
        self.assertTrue(any("LEAK-IPV6" in f for f in _scan_text("2606:4700::1", allow_private_ip=True)))


class TestLinesPathsWalkAndExitCodes(unittest.TestCase):
    def test_lf_line_numbers_ignore_formfeed_and_u2028(self) -> None:
        res = _scan_text("a\fb\npassword = hunter2\n")
        self.assertEqual(len(res), 1)
        self.assertIn(":2 [LEAK-PASSWORD]", res[0])

        res2 = _scan_text("line1\u2028still_line1\npassword = hunter2\n")
        self.assertEqual(len(res2), 1)
        self.assertIn(":2 [LEAK-PASSWORD]", res2[0])

    def test_user_paths_unc_and_spaced_username(self) -> None:
        self.assertTrue(
            any("LEAK-USER-PATH" in f for f in _scan_text(r"\\SERVER01\c$\Users\alice_real\secrets.txt", block_user_paths=True))
        )
        self.assertTrue(
            any("LEAK-USER-PATH" in f for f in _scan_text(r"C:\Users\admin 2\secrets.txt", block_user_paths=True))
        )
        self.assertEqual(_scan_text(r"C:\Users\alice, ok", block_user_paths=True), [])
        self.assertEqual(_scan_text(r"C:\Users\alice and bob ok", block_user_paths=True), [])

    def test_git_dir_pruned_and_exit_code_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            git_obj = root / ".git" / "objects" / "aa"
            git_obj.mkdir(parents=True)
            for i in range(150):
                _write_lf(git_obj / f"obj{i}", "password = hunter2\n")
            clean = root / "clean.md"
            _write_lf(clean, "# Clean\n")

            # Directory scan skips .git completely and exits 0
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = sg.main([str(root)])
            self.assertEqual(rc, 0)
            self.assertIn("Files=1, Skipped=0, Findings=0, IO-Errors=0", out.getvalue())

            # Explicit oversized file returns exit code 2 even with another clean file
            big = root / "big.log"
            big.write_bytes(b"a" * (sg.MAX_FILE_BYTES + 16))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = sg.main([str(clean), str(big)])
            self.assertEqual(rc, 2)
            self.assertIn("Skipped=1", out.getvalue())

            # Directory scan with oversized file skips without blocking (exit 0)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = sg.main([str(root)])
            self.assertEqual(rc, 0)
            self.assertIn("Files=1, Skipped=1, Findings=0, IO-Errors=0", out.getvalue())

            # Findings + missing path => exit code priority 2 > 1
            dirty = root / "dirty.md"
            _write_lf(dirty, "password = hunter2\n")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = sg.main([str(dirty), str(root / "missing.md")])
            self.assertEqual(rc, 2)
            self.assertIn("Findings=1, IO-Errors=1", out.getvalue())
            # Secret literal must never be echoed
            self.assertNotIn("hunter2", out.getvalue() + err.getvalue())

    def test_redos_latency_guard(self) -> None:
        payloads = [
            (sg.PLAINTEXT_PWD_RE, "a_" * 10000 + "x"),
            (sg.PLAINTEXT_PWD_RE, '"a_' * 5000 + "password:x"),
            (sg.IPV6_CANDIDATE_RE, "a:" * 10000),
            (sg.URL_AUTHORITY_RE, "https://" + "a@" * 5000),
        ]
        for rx, payload in payloads:
            t0 = time.perf_counter()
            rx.search(payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self.assertLess(elapsed_ms, 50.0, f"Regex latency regression: {elapsed_ms:.2f} ms")


class TestCjkAdjacentAndPwdBoundaries(unittest.TestCase):
    """F-01: CJK-adjacent credentials + password boundary hardening (paired cases)."""

    def test_cjk_adjacent_credentials_caught(self) -> None:
        must_flag = [
            ("LEAK-PRIV-KEY", "密钥AGE-SECRET-KEY-1" + "Q" * 60 + "泄露"),
            ("LEAK-TOKEN", "令牌ghp_" + "a" * 36 + "贴在中文旁"),
            ("LEAK-TOKEN", "令牌sk-" + "a" * 30 + "中文"),
            ("LEAK-TOKEN", "令牌Bearer " + "a" * 20 + "中文前"),
            ("LEAK-PROXY-URI", "代理vless://uuid:pass@node.corp.io:443中文"),
            ("LEAK-URL-CRED", "连接https://alice:SuperSecret99@git.corp.local/repo中文尾"),
        ]
        for rule, line in must_flag:
            with self.subTest(rule=rule, line=line):
                res = _scan_text(line)
                self.assertTrue(any(rule in f for f in res), f"Expected {rule} for: {line}, got {res}")

    def test_password_boundary_cases_caught(self) -> None:
        must_flag = [
            'password = "Ab123"',                 # 5-char quoted (old floor was 6)
            'password = "a<b>cdef"',              # angle brackets inside quotes
            "password：hunter2x",                  # full-width colon separator
            "?password=hunter2&x=1",               # query-parameter leading boundary
            ";api_key=abc123def456;",              # semicolon-joined string
            "|password=hunter2|",                  # Markdown compact table cell
            "**password**:hunter2",                # Markdown bold key
            "--password SuperRealPassword99",      # double-dash spaced argument
            "password=Abc12345请填写真实密码",     # ASCII credential glued to Chinese
        ]
        for line in must_flag:
            with self.subTest(line=line):
                res = _scan_text(line)
                self.assertTrue(
                    any("LEAK-PASSWORD" in f for f in res),
                    f"Expected LEAK-PASSWORD for: {line}, got {res}",
                )

    def test_password_boundary_cases_exempt(self) -> None:
        must_pass = [
            "password=请填写真实密码",              # pure Chinese explanation
            "api_key=YOUR_KEY_HERE",
            "password = <PLACEHOLDER>",
            'password = "<PLACEHOLDER>"',         # angle-bracket placeholder in quotes
            "token = 4096",
            "pwd = current_dir",
            "password = cfg.password",
            'secret = os.getenv("JWT_SECRET")',
            'password = settings["db"]["password"]',
            "password = config/app.json",
            "token = $TOKEN",
            "mkdir -p build",                     # short -p must stay exempt
            "pytest -p no:warnings",
            "--password <PLACEHOLDER>",           # double-dash with placeholder value
        ]
        for line in must_pass:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], f"Unexpected flag for: {line}")


class TestNetworkLabelAndUserPathHardening(unittest.TestCase):
    """F-11 / F-12: tight network labels, URL punctuation, web routes, user paths."""

    def test_tight_network_labels_not_exempt(self) -> None:
        must_flag = [
            "node192.168.1.1",
            "host10.0.0.5",
            "ip192.168.1.50",
            "vps1.2.3.4",
            "srv10.0.0.5",
            "server192.168.1.1",
            "k8snode10.0.0.5",   # trailing alphabetic word 'node'
            "myhost10.0.0.5",    # word ends with 'host'
        ]
        for line in must_flag:
            with self.subTest(line=line):
                res = _scan_text(line)
                self.assertTrue(
                    any("LEAK-PRIV-IP" in f or "LEAK-PUB-IP" in f for f in res),
                    f"Expected IP leak flag for: {line}, got: {res}",
                )

    def test_version_prefix_exemptions_preserved(self) -> None:
        must_pass = [
            "app1.2.3.4",
            "python3.12.1.0",
            "v1.2.3.4",
            "release1.2.3.4",
        ]
        for line in must_pass:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], f"Unexpected flag for: {line}")

    def test_url_trailing_punctuation_and_example_hosts(self) -> None:
        # Markdown link wrapping: trailing ')' must not defeat example-host exemption
        self.assertEqual(_scan_text("[docs](https://user:pass@example.org)"), [])
        self.assertEqual(_scan_text("see ssh://git@example.org)"), [])
        # stray ']' without '[' is stripped as well
        self.assertEqual(_scan_text("https://user:pass@example.org]"), [])
        # legit IPv6 bracketed host survives punctuation stripping
        self.assertEqual(_scan_text("https://git@[2001:4860:4860::8888]"), [])
        self.assertEqual(_scan_text("https://git@[2001:4860:4860::8888])"), [])
        # high-confidence single credential under example host is NOT exempt
        res = _scan_text("https://my_raw_secret_token_998877@example.org")
        self.assertTrue(any("LEAK-URL-CRED" in f for f in res), res)

    def test_web_route_and_bracket_user_paths(self) -> None:
        # POSIX /users/ /home/ routes inside HTTP(S) URLs are web routes, not OS paths
        self.assertEqual(
            _scan_text("See https://example.org/users/john/profile", block_user_paths=True), [])
        self.assertEqual(
            _scan_text("Open https://example.org/home/charlie/settings", block_user_paths=True), [])
        # Windows path outside the URL span is still flagged
        res = _scan_text(
            r"visit https://example.org/users/bob and copy C:\Users\bob_real\x",
            block_user_paths=True,
        )
        self.assertTrue(any("LEAK-USER-PATH" in f for f in res), res)
        # two safe paths on one line
        self.assertEqual(_scan_text(r"C:\Users\alice and D:\Users\bob", block_user_paths=True), [])
        # bracket-wrapped safe paths
        self.assertEqual(_scan_text("(/users/alice/)", block_user_paths=True), [])
        self.assertEqual(_scan_text("[/users/alice/]", block_user_paths=True), [])
        # real username with parentheses & spaces is flagged
        res2 = _scan_text(r"C:\Users\alice (contractor)\file.txt", block_user_paths=True)
        self.assertTrue(any("LEAK-USER-PATH" in f for f in res2), res2)


class TestWalkIoAndScanTimeGuards(unittest.TestCase):
    """F-06 / F-09 / F-10: non-regular files, walk onerror, scan-time TOCTOU."""

    def test_non_regular_file_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            d = root / "adir"
            d.mkdir()
            status, _detail = sg.inspect_auditability(d)
            self.assertEqual(status, "non-regular")

            fifo = root / "fifo"
            try:
                os.mkfifo(fifo)
            except (AttributeError, OSError):
                self.skipTest("mkfifo not available on this platform")
            try:
                status2, _ = sg.inspect_auditability(fifo)
                self.assertEqual(status2, "non-regular")
            finally:
                os.unlink(fifo)

    def test_walk_permission_error_recorded(self) -> None:
        # F-09: sub-directory read denial must surface as IO-ERROR (exit 2)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write_lf(root / "clean.md", "# ok\n")
            blocked = root / "blocked"
            blocked.mkdir()
            real_scandir = os.scandir

            def fake_scandir(path):
                name = os.path.basename(str(path))
                if name == "blocked":
                    raise PermissionError(13, "Permission denied", str(path))
                return real_scandir(path)

            out, err = io.StringIO(), io.StringIO()
            with mock.patch("os.scandir", fake_scandir):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("Files=1", out.getvalue())
            self.assertIn("IO-Errors=1", out.getvalue())

    def test_scan_time_binary_and_oversized_toctou(self) -> None:
        # F-10: pre-check fooled -> scan-time NUL/oversized detected; explicit=2, dir=0
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            nul_file = root / "nul.md"
            nul_file.write_bytes(b"# clean\x00hidden payload")
            big_file = root / "big.md"
            big_file.write_bytes(b"a" * (sg.MAX_FILE_BYTES + 16))

            def always_ok(_path, _root=None):
                return ("ok", None)

            # explicit NUL file -> scan-time binary -> exit 2
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(nul_file)])
            self.assertEqual(rc, 2)
            self.assertIn("Skipped=1", out.getvalue())

            # explicit oversized -> scan-time oversized -> exit 2
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(big_file)])
            self.assertEqual(rc, 2)

            # directory origin -> scan-time binary skips the only candidate ->
            # V1-06⑤: zero audited files -> exit 2 (no silent clean)
            dir_case = root / "dircase"
            dir_case.mkdir()
            (dir_case / "nul2.md").write_bytes(b"x\x00y")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(dir_case)])
            self.assertEqual(rc, 2)
            self.assertIn("Skipped=1", out.getvalue())

            # directory with one auditable + one scan-time-skipped file -> exit 0
            dir_case2 = root / "dircase2"
            dir_case2.mkdir()
            _write_lf(dir_case2 / "clean.md", "# ok\n")
            (dir_case2 / "nul3.md").write_bytes(b"x\x00y")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(dir_case2)])
            self.assertEqual(rc, 0)
            self.assertIn("Skipped=1", out.getvalue())


class TestPlaintextPwdPerfGrowth(unittest.TestCase):
    """F-13/V1-02④/V1-10②: '--' branch + CJK-tail single scan must stay linear
    on the real scan path (STRONG_PWD_CJK_TAIL_RE was removed)."""

    def test_consecutive_hyphen_no_quadratic_regression(self) -> None:
        # old code measured ~120ms for a--*1024; migrated to the full scan path
        for n in (1024, 4096, 8192):
            payload = "a--" * n
            t0 = time.perf_counter()
            _scan_text(payload)
            ms = (time.perf_counter() - t0) * 1000
            self.assertLess(ms, 200.0, f"payload a--*{n}: {ms:.2f} ms")

    def test_alternating_dash_growth_trend(self) -> None:
        # multi-length growth trend: 8x length must not blow up quadratically
        small = "a--" * 1024
        big = "a--" * 8192
        t0 = time.perf_counter()
        _scan_text(small)
        t_small = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        _scan_text(big)
        t_big = (time.perf_counter() - t0) * 1000
        self.assertLess(
            t_big, max(t_small, 0.1) * 25 + 10.0,
            f"quadratic growth: {t_small:.3f} ms -> {t_big:.3f} ms",
        )

    def test_long_unquoted_value_linear(self) -> None:
        payload = "password=" + "a" * 8192
        t0 = time.perf_counter()
        _scan_text(payload)
        ms = (time.perf_counter() - t0) * 1000
        self.assertLess(ms, 200.0, f"long value latency: {ms:.2f} ms")

    def test_cjk_tail_single_scan_linear(self) -> None:
        # V1-10②: the merged CJK-tail ASCII-prefix check must stay linear with
        # growing unquoted values (old standalone tail regex was a second pass).
        for n in (1024, 8192):
            payload = "password=" + "a" * n + "中文说明"
            t0 = time.perf_counter()
            _scan_text(payload)
            ms = (time.perf_counter() - t0) * 1000
            self.assertLess(ms, 200.0, f"CJK-tail payload *{n}: {ms:.2f} ms")


class TestV1PwdWeakKeyAndSegmentation(unittest.TestCase):
    """V1-02: --token=/--pwd= weak-key gate, field-context segmentation, CJK tail."""

    def test_dd_weak_key_high_confidence_caught(self) -> None:
        for line in ("--token=RealSecretToken123", "--pwd=RealPassWord99"):
            with self.subTest(line=line):
                res = _scan_text(line)
                self.assertTrue(any("LEAK-PASSWORD" in f for f in res), f"{line} -> {res}")

    def test_dd_weak_key_low_confidence_exempt(self) -> None:
        for line in ("--token=next_token", "--pwd=current_dir", "--token=4096"):
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], line)

    def test_query_and_table_segmentation(self) -> None:
        # leading CJK explanation must not swallow later params/cells
        self.assertTrue(any("LEAK-PASSWORD" in f for f in
                            _scan_text("?password=中文说明&api_key=RealKeyValue99")))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in
                            _scan_text("|password=中文说明|api_key=RealKeyValue99|")))
        # plain config values keep their internal & / |
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=ab&RealPass99")))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=ab|RealPass99")))
        # per-field placeholder exemption
        self.assertEqual(_scan_text("?password=REDACTED&foo=bar"), [])

    def test_cjk_tail_prefix_exemptions(self) -> None:
        for line in (
            "password = cfg.password，用于连接数据库",
            "password = REDACTED，请替换",
            "password = $DB_PASS，来自环境",
            "password = NONE，默认关闭",
        ):
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], line)
        # ASCII credential glued to Chinese still flags
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=SuperRealPass99中文说明")))


class TestV1UrlSpanAndUserPathPairing(unittest.TestCase):
    """V1-04: narrowed URL spans, loop punctuation stripping, paren-aware bare group."""

    def test_url_span_and_punctuation_hardening(self) -> None:
        # markdown link + comma + local Windows path: path outside span still flags
        res = _scan_text(r"[docs](https://example.org/users/john),C:\Users\john_doe\x.md",
                         block_user_paths=True)
        self.assertTrue(any("LEAK-USER-PATH" in f for f in res), res)
        # POSIX route after the link closer is NOT swallowed by the URL span
        res2 = _scan_text("[docs](https://example.org/users/john),/srv/users/bob_real/x",
                          block_user_paths=True)
        self.assertTrue(any("LEAK-USER-PATH" in f for f in res2), res2)
        # combined )] / ;] trailing punctuation on example URLs
        self.assertEqual(_scan_text("[link](https://user:pass@example.org)]"), [])
        self.assertEqual(_scan_text("https://user:pass@example.org];"), [])

    def test_user_path_paren_pairing(self) -> None:
        # bare group: unpaired trailing ')' / ']' stripped (safe placeholder exempt)
        self.assertEqual(_scan_text("(C:\\Users\\alice)", block_user_paths=True), [])
        self.assertEqual(_scan_text("[C:\\Users\\alice]", block_user_paths=True), [])
        # spaced group keeps parentheses: real username with ')' still flags
        self.assertTrue(any("LEAK-USER-PATH" in f for f in
                            _scan_text(r"C:\Users\alice)\secrets.txt", block_user_paths=True)))


class TestV1ScanTimeRootGuards(unittest.TestCase):
    """V1-06: origin-root re-verification, explicit-key registration, audited gate."""

    def test_scan_file_root_resolved_outside_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            root = td / "root"
            root.mkdir()
            inside = root / "a.md"
            _write_lf(inside, "# ok\n")
            outside = td / "outside.md"
            _write_lf(outside, "# ok\n")
            # inside file passes with its declared origin root
            f, e = sg.scan_file(inside, allow_private_ip=False, block_user_paths=False,
                                root_resolved=root.resolve())
            self.assertEqual((f, e), ([], []))
            # outside file is rejected when an origin root is declared
            f2, e2 = sg.scan_file(outside, allow_private_ip=False, block_user_paths=False,
                                  root_resolved=root.resolve())
            self.assertEqual(f2, [])
            self.assertTrue(e2 and "[IO-ERROR]" in e2[0], e2)

    def test_explicit_key_registered_when_dir_seen_first(self) -> None:
        # V1-06④: directory argument first, explicit file second -> the explicit
        # key is still registered, so a scan-time skip blocks with exit 2.
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            d = root / "d"
            d.mkdir()
            victim = d / "victim.md"
            _write_lf(victim, "# clean\n")

            targets, _skipped, _io_errors, _inc, explicit_keys = sg.collect_targets([str(d), str(victim)])
            self.assertEqual(len(targets), 1)
            self.assertIn(victim.resolve(), explicit_keys)

            def always_ok(_path, _root=None):
                return ("ok", None)

            # swap to binary after collection -> explicit origin must block
            victim.write_bytes(b"x\x00y")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(d), str(victim)])
            self.assertEqual(rc, 2)

    def test_zero_audited_files_returns_2(self) -> None:
        # V1-06⑤: every candidate skipped at scan time -> exit 2 even via directory
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            d = root / "allskip"
            d.mkdir()
            (d / "nul.md").write_bytes(b"x\x00y")

            def always_ok(_path, _root=None):
                return ("ok", None)

            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sg, "inspect_auditability", always_ok):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(d)])
            self.assertEqual(rc, 2)
            self.assertIn("Files=1", out.getvalue())
            self.assertIn("Skipped=1", out.getvalue())


class TestV1UrlSpanTwoPointerGrowth(unittest.TestCase):
    """V1-10③: url_spans two-pointer sweep stays linear with growing match count."""

    def test_url_span_growth_trend(self) -> None:
        def build(n: int) -> str:
            return " ".join(f"https://example{i}.org/users/u{i}/x" for i in range(n))

        small, big = build(200), build(1600)
        t0 = time.perf_counter()
        self.assertEqual(_scan_text(small, block_user_paths=True), [])
        t_small = (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        self.assertEqual(_scan_text(big, block_user_paths=True), [])
        t_big = (time.perf_counter() - t0) * 1000
        self.assertLess(
            t_big, max(t_small, 0.1) * 20 + 20.0,
            f"quadratic regression: {t_small:.3f} ms -> {t_big:.3f} ms",
        )


class TestV2PwdSegmentationQuoteAware(unittest.TestCase):
    """V2-02: quote-aware context segmentation (no naive whole-line splits)."""

    def test_plain_assignment_internals_never_split(self) -> None:
        # password=a|b|c flags as one value; setting=ab?&cd stays whole/exempt
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=a|b|c")))
        self.assertEqual(_scan_text("setting=ab?&cd"), [])
        # quoted values keep ?/&/| intact (one value, flagged exactly once)
        res = _scan_text('password="ab?cd&ef|gh"')
        self.assertEqual(sum(1 for f in res if "LEAK-PASSWORD" in f), 1, res)

    def test_second_url_query_after_ampersand_split(self) -> None:
        # a preceding & must not hide the second URL's query credentials
        res = _scan_text("?a=1&https://b.com/y?password=中文&api_key=REAL")
        self.assertTrue(any("LEAK-PASSWORD" in f for f in res), res)

    def test_existing_gates_preserved(self) -> None:
        self.assertEqual(_scan_text("?password=REDACTED&foo=bar"), [])
        self.assertEqual(_scan_text("--token=next_token"), [])
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("--token=RealSecretToken123")))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("|password=中文说明|api_key=RealKeyValue99|")))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=ab&RealPass99")))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=ab|RealPass99")))


class TestV2DirOriginRootPrecheck(unittest.TestCase):
    """V2-04: directory-origin candidates are containment-checked before any read."""

    def test_dir_origin_outside_root_never_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            root = td / "root"
            root.mkdir()
            victim = root / "victim.md"
            _write_lf(victim, "# clean\n")
            outside = td / "outside.md"
            _write_lf(outside, "# clean\n")

            real_resolve = pathlib.Path.resolve

            def fake_resolve(self, *a, **kw):
                if self == victim:
                    return outside.resolve()
                return real_resolve(self, *a, **kw)

            inspected: list[pathlib.Path] = []
            real_inspect = sg.inspect_auditability

            def spy_inspect(p, root_resolved=None):
                inspected.append(p)
                return real_inspect(p, root_resolved)

            with mock.patch.object(sg, "inspect_auditability", spy_inspect):
                with mock.patch.object(pathlib.Path, "resolve", fake_resolve):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = sg.main([str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("IO-Errors=1", out.getvalue())
            # the out-of-root candidate was never inspected -> 0-byte read
            self.assertNotIn(victim, inspected)


class TestV2ScanSkipPrefixClassification(unittest.TestCase):
    """V2-08: mutually exclusive type prefixes beat substring confusion."""

    def test_scan_skip_named_file_classified_io_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            tricky = root / "[SCAN-SKIP]ghost.md"
            tricky.write_text("# clean\n", encoding="utf-8")
            tricky.unlink()  # gone before scan -> FileNotFoundError at scan time

            def fake_collect(_paths):
                return ([(tricky, None)], [], [], False, set())

            with mock.patch.object(sg, "collect_targets", fake_collect):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(tricky)])
            self.assertEqual(rc, 2)
            self.assertIn("IO-Errors=1", out.getvalue())
            self.assertIn("Skipped=0", out.getvalue())


class TestV2Ipv6SpanAndCloserStrip(unittest.TestCase):
    """V2-09 / V2-10: bracketed IPv6 hosts, O(N) combined closer stripping."""

    def test_ipv6_bracket_host_web_route_exempt(self) -> None:
        self.assertEqual(_scan_text("http://[2001:db8::1]/users/profile", block_user_paths=True), [])
        self.assertEqual(_scan_text("https://[2001:db8::1]/home/bob/settings", block_user_paths=True), [])

    def test_combined_bracket_closer_exempt(self) -> None:
        self.assertEqual(_scan_text("[(/home/alice)]", block_user_paths=True), [])

    def test_strip_unpaired_closers_linear(self) -> None:
        for n in (4096, 8192, 16384):
            payload = "alice" + ")" * n
            t0 = time.perf_counter()
            r = sg._strip_unpaired_closers(payload)
            ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(r, "alice", f"payload *{n}")
            self.assertLess(ms, 20.0, f"payload *{n}: {ms:.2f} ms")
        # paired-bracket usernames survive; mixed unpaired tails strip fully
        self.assertEqual(sg._strip_unpaired_closers("(alice)"), "(alice)")
        self.assertEqual(sg._strip_unpaired_closers("[alice]"), "[alice]")
        self.assertEqual(sg._strip_unpaired_closers("alice)]"), "alice")
        self.assertEqual(sg._strip_unpaired_closers("a)b]c)"), "a)b]c")


class TestV3UrlQuerySegmentation(unittest.TestCase):
    """V3-03: single-pass O(N) query splitting across every common URL layout."""

    SECRET = "password=中文说明&api_key=AbCd1234Efgh5678"
    SAFE = "password=REDACTED&foo=bar"

    def test_secret_detected_in_every_layout(self) -> None:
        layouts = [
            f"https://example.com?{self.SECRET}",               # line start / host-direct
            f"see https://example.com?{self.SECRET} ok",        # after whitespace
            f"[link](https://example.com?{self.SECRET})",       # Markdown link
            f"|https://example.com?{self.SECRET}|ok|",          # table cell (no leading space)
            f"示例：https://example.com?{self.SECRET}",          # after CJK colon
            f"endpoint=https://example.com?{self.SECRET}",      # assignment right side
            f'"https://example.com?{self.SECRET}"',             # standalone double-quoted URL
            f"'https://example.com?{self.SECRET}'",             # standalone single-quoted URL
            f'url="https://example.com?{self.SECRET}"',         # url="..."
        ]
        for line in layouts:
            with self.subTest(line=line):
                self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text(line)), line)

    def test_safe_query_zero_findings_in_every_layout(self) -> None:
        layouts = [
            f"https://example.com?{self.SAFE}",
            f"see https://example.com?{self.SAFE} ok",
            f"[link](https://example.com?{self.SAFE})",
            f"|https://example.com?{self.SAFE}|ok|",
            f"示例：https://example.com?{self.SAFE}",
            f"endpoint=https://example.com?{self.SAFE}",
            f'"https://example.com?{self.SAFE}"',
        ]
        for line in layouts:
            with self.subTest(line=line):
                self.assertEqual(_scan_text(line), [], line)

    def test_quoted_query_field_ownership(self) -> None:
        # a field name keeps its quoted value in ONE segment; the & after the
        # closing quote splits the next parameter out
        segs = sg._pwd_scan_segments('?title="甲&乙"&lang=zh')
        self.assertIn('?title="甲&乙"', segs)
        segs2 = sg._pwd_scan_segments('?setting="a&b"&password=REALVAL123')
        self.assertIn('?setting="a&b"', segs2)
        # the split-out password piece is independently credential-checked
        self.assertTrue(any("LEAK-PASSWORD" in f for f in
                            _scan_text('?setting="a&b"&password=REALVAL123')))

    def test_guardrails_preserved(self) -> None:
        # non-URL quoted span, plain assignment internals, ternary stay whole
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text('password="ab&RealPass99"')))
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("password=a|b|c")))
        self.assertEqual(_scan_text("setting=ab?&cd"), [])
        self.assertTrue(any("LEAK-PASSWORD" in f for f in _scan_text("cond?password=REDACTED&other=1")))

    def test_linear_complexity_trend(self) -> None:
        # many '?' with no stop char to bound the (old) scan-back: the old code
        # degraded quadratically; the V3 single pass must stay ~linear.
        def make(n: int) -> str:
            return ("?x" * (n // 2 + 1))[:n]

        def timeit(n: int, reps: int) -> float:
            s = make(n)
            t0 = time.perf_counter()
            for _ in range(reps):
                sg._split_query_params(s)
            return (time.perf_counter() - t0) / reps

        small = timeit(512, 200)
        large = timeit(4096, 40)
        # 8x input: linear ~8x, quadratic ~64x. Allow up to 20x (jitter slack).
        self.assertLess(large, max(small * 20.0, 1e-4),
                        f"small={small*1000:.4f}ms large={large*1000:.4f}ms")


class TestV3RelativePrefixClassification(unittest.TestCase):
    """V3-06: prefix classification regression with relative Path objects.

    Production classification code is NOT touched; this only pins the contract
    that a scan-time read failure on a file whose NAME starts with [SCAN-SKIP]
    / [IO-ERROR] is still classified by the leading type prefix, with a normal
    auditable file as a clean control.
    """

    def test_relative_tricky_names_classified_by_prefix_with_control(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            control = td / "ok.md"
            _write_lf(control, "# clean\n")
            # relative Path objects whose names start with the type prefixes;
            # they do NOT exist on disk -> FileNotFoundError at scan_file time
            io_ghost = pathlib.Path("[IO-ERROR]ghost.md")
            skip_ghost = pathlib.Path("[SCAN-SKIP]ghost.md")

            def fake_collect(_paths):
                # control exists & is clean; ghosts fail at scan time
                return ([(control, None), (io_ghost, None), (skip_ghost, None)],
                        [], [], False, set())

            with mock.patch.object(sg, "collect_targets", fake_collect):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(control), str(io_ghost), str(skip_ghost)])
            summary = out.getvalue()
            self.assertIn("Files=3", summary)
            self.assertIn("IO-Errors=2", summary)   # both ghosts -> IO-ERROR
            self.assertIn("Skipped=0", summary)     # neither confused as a skip
            self.assertEqual(rc, 2)
            stderr_text = err.getvalue()
            # the [IO-ERROR]-named ghost is classified IO-ERROR (not skipped)
            self.assertIn("[IO-ERROR] [IO-ERROR]ghost.md:1", stderr_text)
            # the [SCAN-SKIP]-named ghost is ALSO classified IO-ERROR, proving the
            # leading type prefix (not the file name substring) drives routing
            self.assertIn("[IO-ERROR] [SCAN-SKIP]ghost.md:1", stderr_text)
            self.assertNotIn("WARN-SKIP] [SCAN-SKIP]ghost.md", stderr_text)


class TestF12CidrPrefilterAndSingleOpen(unittest.TestCase):
    """F-12: CIDR offset equivalence, IPv6 colon guard, lossless prefilters & single-open batch."""

    def test_cidr_offset_match_equivalent_to_slice(self) -> None:
        legacy_re = re.compile(r"^/(\d{1,3})(?![0-9])")
        suffixes = [f"/{i}" for i in range(1000)] + [f"/{i}x" for i in range(100)] + [
            "/1234", "/8a", "/", "", " /8", "/12/", "/16)", "/24,", "/128", "/9999",
        ]
        self.assertEqual(len(suffixes), 1110)
        for suf in suffixes:
            line = f"prefix 10.0.0.0{suf} tail"
            pos = len("prefix 10.0.0.0")
            m_old = legacy_re.match(line[pos:])
            m_new = sg.CIDR_SUFFIX_RE.match(line, pos)
            self.assertEqual(
                m_old.group(1) if m_old else None,
                m_new.group(1) if m_new else None,
                suf,
            )
        # All 4 documentation CIDRs remain exempt
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
            self.assertEqual(_scan_text(f"文档示例网段 {cidr} 说明"), [], cidr)

    def test_ipv6_regex_zero_matches_without_colon(self) -> None:
        txt = "2026-12-12 A-01 B-02 add bad cafe dead beef feed 100 200 300\n" * 1000
        self.assertEqual(len(list(sg.IPV6_CANDIDATE_RE.finditer(txt))), 0)

    def test_single_open_batch_pipeline_and_encoding_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dp = pathlib.Path(td)
            for i in range(50):
                _write_lf(dp / f"f{i}.md", f"# Report {i}\nClean line 2026 A-01\n")
            opens = [0]
            real_open = pathlib.Path.open

            def counting_open(self, *a, **kw):
                opens[0] += 1
                return real_open(self, *a, **kw)

            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(pathlib.Path, "open", counting_open):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = sg.main([str(dp)])
            self.assertEqual(rc, 0)
            self.assertEqual(opens[0], 50)
            self.assertIn("Files=50, Skipped=0, Findings=0, IO-Errors=0", out.getvalue())

            # Real file encoding checks still work end-to-end
            bad = dp / "bad_enc.md"
            bad.write_bytes(b"\xef\xbb\xbfhello\r\n")
            findings, errs = sg.scan_file(bad, allow_private_ip=False, block_user_paths=False)
            self.assertEqual(errs, [])
            self.assertTrue(any("ENC-BOM" in f for f in findings))
            self.assertTrue(any("ENC-CRLF" in f for f in findings))


if __name__ == "__main__":
    unittest.main()
