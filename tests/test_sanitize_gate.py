"""External-behavior regression suite for scripts/sanitize_gate.py.

100% through the public ``main()`` CLI seam with real temp files/directories:
exit-code priority ``2 > 1 > 0``, secret/token/IP/password/URL/user-path
detection, zero secret echo, UTF-8 BOM/CRLF/invalid-UTF8 encodings, symlink
escape, oversized/NUL binary skips, the ``audited_files == 0`` gate and the
``[SCAN-SKIP] `` strict-prefix anti-spoofing contract. No private-symbol calls
and no ``mock.patch`` of internals.

The fake detection vectors below are stored base64-encoded and decoded only at
runtime (written to a temp file, then scanned). This keeps THIS test source
clean under ``sanitize_gate.py --block-user-paths`` so the whole repo gates to
0 findings; the decoded literals never appear contiguously in the source.
"""

from __future__ import annotations

import base64
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import time
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sanitize_gate as sg  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    """Python 3.9-compatible strict-LF UTF-8 write."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _v(b64: str) -> str:
    """Decode a base64 fake detection vector at runtime."""
    return base64.b64decode(b64).decode("utf-8")


def _run_sg(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = sg.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _scan_text(
    text: str,
    *,
    allow_private_ip: bool = False,
    block_user_paths: bool = False,
    name: str = "sample.md",
) -> tuple[int, str, str]:
    """Write one text file and scan it purely through main(); return (rc, stdout, stderr)."""
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / name
        _write_lf(p, text)
        argv = [str(p)]
        if allow_private_ip:
            argv.append("--allow-private-ip")
        if block_user_paths:
            argv.append("--block-user-paths")
        return _run_sg(argv)


def _scan_bytes(
    raw: bytes,
    *,
    name: str = "sample.bin",
    allow_private_ip: bool = False,
    block_user_paths: bool = False,
) -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / name
        p.write_bytes(raw)
        argv = [str(p)]
        if allow_private_ip:
            argv.append("--allow-private-ip")
        if block_user_paths:
            argv.append("--block-user-paths")
        return _run_sg(argv)


class TestExitCodePriority(unittest.TestCase):
    """Exit codes are strictly 2 (incomplete/IO/zero-audited) > 1 (findings) > 0 (clean)."""

    def test_clean_file_returns_zero(self) -> None:
        rc, out, _err = _scan_text("# Clean report\nNo secrets here.\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("Files=1, Skipped=0, Findings=0, IO-Errors=0", out)

    def test_findings_file_returns_one(self) -> None:
        rc, out, _err = _scan_text("password = " + "SuperRealPass99" + "\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("Findings=1", out)

    def test_missing_path_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "nope.md"
            rc, out, _err = _run_sg([str(missing)])
        self.assertEqual(rc, 2, out)
        self.assertIn("IO-Errors=1", out)

    def test_findings_plus_missing_path_is_two_not_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dirty = pathlib.Path(td) / "dirty.md"
            _write_lf(dirty, "password = " + "hunter2" + "\n")
            missing = pathlib.Path(td) / "missing.md"
            rc, out, _err = _run_sg([str(dirty), str(missing)])
        self.assertEqual(rc, 2, out)
        self.assertIn("Findings=1, IO-Errors=1", out)

    def test_explicit_oversized_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big = pathlib.Path(td) / "big.log"
            big.write_bytes(b"a" * (sg.MAX_FILE_BYTES + 16))
            rc, out, _err = _run_sg([str(big)])
        self.assertEqual(rc, 2, out)
        self.assertIn("Skipped=1", out)

    def test_directory_origin_oversized_is_nonblocking_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write_lf(root / "clean.md", "# ok\n")
            (root / "big.log").write_bytes(b"a" * (sg.MAX_FILE_BYTES + 16))
            rc, out, _err = _run_sg([str(root)])
        self.assertEqual(rc, 0, out)
        self.assertIn("Files=1, Skipped=1, Findings=0, IO-Errors=0", out)


class TestSecretAndTokenDetection(unittest.TestCase):
    """Private keys / tokens / proxy URIs / URL creds / passwords flagged by rule tag."""

    def test_private_key_material_flagged(self) -> None:
        cases = [
            ("LEAK-PRIV-KEY", _v("LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0KYjNCbGJuTnphUQotLS0tLUVORCBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0=")),
            ("LEAK-PRIV-KEY", _v("QUdFLVNFQ1JFVC1LRVktMVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUQ==")),
            ("LEAK-PRIV-KEY", _v("UHJpdmF0ZUtleSA9IGNHRnpjM2R2Y21SZmMyVmpjbVYwWDJ0bGVWOHhNak0wTlRZM09Ea3dNVEk9")),
        ]
        for rule, text in cases:
            with self.subTest(rule=rule):
                rc, out, _err = _scan_text(text + "\n")
                self.assertEqual(rc, 1, out)
                self.assertIn(rule, out)

    def test_token_families_flagged(self) -> None:
        cases = [
            _v("Z2hwX2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ=="),
            _v("QUtJRDEyMzQ1Njc4OTBhYmNkZWYxMjM0NTY3ODkwYWJjZGVm"),
            _v("MTIzNDU2Nzg5OkFBSGRxVGN2Q0gxdkdXSnhmU2VvZlNPZlMwUHFqbm5ZbQ=="),
            _v("RGVmYXVsdEVuZHBvaW50c1Byb3RvY29sPWh0dHBzO0FjY291bnROYW1lPXg7QWNjb3VudEtleT1ZV0pqTVRJelpHVm1ORFUyWjJocE56ZzVhbXRzTURFeWJXNXZNelExY0hGeU5qYzRjM1IxT1RBeD09"),
        ]
        for text in cases:
            with self.subTest():
                rc, out, _err = _scan_text(text + "\n")
                self.assertEqual(rc, 1, out)
                self.assertIn("LEAK-TOKEN", out)

    def test_proxy_uri_and_url_cred_flagged(self) -> None:
        cases = [
            ("LEAK-PROXY-URI", _v("dHVpYzovL3V1aWQtMTIzNDpSZWFsUGFzczk5QG5vZGUuY29ycC5pbzo0NDM=")),
            ("LEAK-PROXY-URI", _v("aHlzdGVyaWE6Ly9ub2RlLmNvcnAuaW86NDQzP2F1dGg9UmVhbFNlY3JldDEyMw==")),
            ("LEAK-URL-CRED", _v("aHR0cHM6Ly9hbGljZUBjb3JwLmNvbTpTdXBlclNlY3JldDk5QGdpdC5jb3JwLmxvY2FsL3JlcG8uZ2l0")),
            ("LEAK-URL-CRED", _v("c3NoOi8vcm9vdDpTdXBlclBhc3M5OUBnaXQuY29ycC5sb2NhbDoyMg==")),
        ]
        for rule, text in cases:
            with self.subTest(rule=rule):
                rc, out, _err = _scan_text(text + "\n")
                self.assertEqual(rc, 1, out)
                self.assertIn(rule, out)

    def test_password_and_hash_flagged(self) -> None:
        cases = [
            _v("cGFzc3dvcmQgPSBTdXBlclJlYWxQYXNzOTk="),
            _v("REJfUEFTU1dPUkQ9UEBzcy53b3JkMTIz"),
            _v("cGFzc3dvcmRfaGFzaD0kMmIkMTIkZUltaVRYdVdWeGZNMzd1WTRKQU5qUS5hYmNkZWYxMjM0NTY="),
            _v("YXJnb24yX2hhc2g9JGFyZ29uMmlkJHY9MTkkbT02NTUzNix0PTMscD00JGMyOXRaWE5oYkhRJFJkZXNjdWR2SkNzZ3QzdWIrYitkV1JXSlRtYWFKT2JH"),
        ]
        for text in cases:
            with self.subTest():
                rc, out, _err = _scan_text(text + "\n")
                self.assertEqual(rc, 1, out)
                self.assertIn("LEAK-PASSWORD", out)

    def test_placeholder_and_code_expressions_exempt(self) -> None:
        cases = [
            "password = cfg.password",
            'secret = os.getenv("JWT_SECRET")',
            "password = <PLACEHOLDER>",
            "token = $TOKEN",
            "token = 4096",
            "pwd = current_dir",
            "https://user:pass@example.org/demo",
            "AccountKey=<PLACEHOLDER>",
        ]
        for text in cases:
            with self.subTest(text=text):
                rc, out, _err = _scan_text(text + "\n")
                self.assertEqual(rc, 0, out)
                self.assertIn("Findings=0", out)


class TestEmailDetection(unittest.TestCase):
    """Real email addresses flagged; RFC example domains and asterisk masks exempt."""

    def test_plain_markdown_and_json_email_flagged(self) -> None:
        real_email = _v("cmVhbC5wZXJzb25AY29ycC1tYWlsLmludmFsaWQ=")
        json_email = _v("anNvbi51c2VyQGNvcnAtbWFpbC5pbnZhbGlk")
        cases = [
            "联系 " + real_email + " 处理\n",
            "[联系](mailto:" + real_email + ")\n",
            '{"email": "' + json_email + '"}\n',
        ]
        for text in cases:
            with self.subTest(text=text[:20]):
                rc, out, _err = _scan_text(text)
                self.assertEqual(rc, 1, out)
                self.assertIn("LEAK-EMAIL", out)
                self.assertIn("Findings=1", out)

    def test_example_domains_localhost_and_asterisk_masks_exempt(self) -> None:
        cases = [
            "示例 a@example.com / b@example.org / c@example.net\n",
            "本地 d@localhost 与 e@sub.example.org\n",
            "脱敏 a***e@corp-mail.invalid 与 ab***c@internal-mail.invalid\n",
            "https://user:pass@example.org/demo\n",
        ]
        for text in cases:
            with self.subTest(text=text[:20]):
                rc, out, _err = _scan_text(text)
                self.assertEqual(rc, 0, out)
                self.assertIn("Findings=0", out)

    def test_email_literal_never_echoed(self) -> None:
        real_email = _v("cmVhbC5wZXJzb25AY29ycC1tYWlsLmludmFsaWQ=")
        rc, out, err = _scan_text("联系 " + real_email + "\n")
        self.assertEqual(rc, 1, out)
        self.assertNotIn(real_email, out + err)
        self.assertIn("LEAK-EMAIL", out)


class TestIPDetection(unittest.TestCase):
    """IPv4 private/public and IPv6 classification honor --allow-private-ip."""

    def test_private_ipv4_flagged_by_default(self) -> None:
        rc, out, _err = _scan_text(_v("5YaF572R5Li75py6MTkyLjE2OC4xLjEwMOacqumJtOadgw==") + "\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("LEAK-PRIV-IP", out)

    def test_public_ipv4_flagged(self) -> None:
        rc, out, _err = _scan_text(_v("55Sf5Lqn6IqC54K5NDUuMzMuMTIuODjlrZjlnKjmmrTpnLI=") + "\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("LEAK-PUB-IP", out)

    def test_allow_private_ip_suppresses_private_but_not_public(self) -> None:
        priv = _v("5YaF572R5Li75py6MTkyLjE2OC4xLjEwMOacqumJtOadgw==")
        pub = _v("55Sf5Lqn6IqC54K5NDUuMzMuMTIuODjlrZjlnKjmmrTpnLI=")
        rc, out, _err = _scan_text(priv + "\n", allow_private_ip=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("Findings=0", out)
        rc2, out2, _err2 = _scan_text(pub + "\n", allow_private_ip=True)
        self.assertEqual(rc2, 1, out2)
        self.assertIn("LEAK-PUB-IP", out2)

    def test_doc_cidrs_exempt(self) -> None:
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
            with self.subTest(cidr=cidr):
                rc, out, _err = _scan_text("文档示例网段 " + cidr + " 说明\n")
                self.assertEqual(rc, 0, out)

    def test_ipv6_ula_blocked_by_default_allowed_with_flag(self) -> None:
        ula = _v("VUxBIGZkMTI6MzQ1Njo3ODlhOjox")
        rc, out, _err = _scan_text(ula + "\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("LEAK-IPV6", out)
        rc2, out2, _err2 = _scan_text(ula + "\n", allow_private_ip=True)
        self.assertEqual(rc2, 0, out2)

    def test_ipv6_global_never_exempt(self) -> None:
        rc, out, _err = _scan_text(_v("RE5TIDI2MDY6NDcwMDo6MSBnbG9iYWw=") + "\n", allow_private_ip=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("LEAK-IPV6", out)

    def test_public_ipv6_dns_exempt(self) -> None:
        rc, out, _err = _scan_text("DNS: 2001:4860:4860::8888 and 2606:4700:4700::1111\n")
        self.assertEqual(rc, 0, out)


class TestUserPathBlocking(unittest.TestCase):
    """--block-user-paths flags local OS username paths; default never does."""

    def test_user_path_flagged_with_block_flag(self) -> None:
        rc, out, _err = _scan_text(_v("c2VlIEM6XFVzZXJzXHJlYWxwZXJzb25cc2VjcmV0cy50eHQ=") + "\n", block_user_paths=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("LEAK-USER-PATH", out)

    def test_user_path_not_flagged_without_block_flag(self) -> None:
        rc, out, _err = _scan_text(_v("c2VlIEM6XFVzZXJzXHJlYWxwZXJzb25cc2VjcmV0cy50eHQ=") + "\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("Findings=0", out)

    def test_web_route_and_placeholder_user_paths_exempt(self) -> None:
        cases = [
            "See https://example.org/users/john/profile",
            "(/users/alice/)",
            "C:\\Users\\alice, ok",
        ]
        for text in cases:
            with self.subTest(text=text):
                rc, out, _err = _scan_text(text + "\n", block_user_paths=True)
                self.assertEqual(rc, 0, out)


class TestEncodingGate(unittest.TestCase):
    """UTF-8 BOM / CRLF / invalid UTF-8 detected end-to-end through main()."""

    def test_bom_detected(self) -> None:
        rc, out, _err = _scan_bytes(b"\xef\xbb\xbf# hello\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("ENC-BOM", out)

    def test_crlf_detected(self) -> None:
        rc, out, _err = _scan_bytes(b"# hello\r\nworld\r\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("ENC-CRLF", out)

    def test_bom_and_crlf_both_detected(self) -> None:
        rc, out, _err = _scan_bytes(b"\xef\xbb\xbfhello\r\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("ENC-BOM", out)
        self.assertIn("ENC-CRLF", out)

    def test_invalid_utf8_detected(self) -> None:
        rc, out, _err = _scan_bytes(b"\xff\xfe\xfd hello\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("ENC-UTF8", out)


class TestZeroSecretEcho(unittest.TestCase):
    """Findings never echo matched secret literals; only path:line [RULE] is printed."""

    def test_secret_literal_never_echoed(self) -> None:
        secret_vec = _v("cGFzc3dvcmQgPSBTdXBlclNlY3JldFp6ejk5OQ==")
        # Extract the fake secret value to assert it is never echoed.
        secret_value = secret_vec.split("=", 1)[1].strip()
        rc, out, err = _scan_text(secret_vec + "\n")
        self.assertEqual(rc, 1)
        combined = out + err
        self.assertNotIn(secret_value, combined)
        self.assertIn("LEAK-PASSWORD", out)

    def test_token_literal_never_echoed(self) -> None:
        token_vec = _v("Z2hwX2JiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYg==")
        rc, out, err = _scan_text(token_vec + "\n")
        self.assertEqual(rc, 1)
        combined = out + err
        self.assertNotIn(token_vec, combined)


class TestBinaryAndOversized(unittest.TestCase):
    """NUL binary and oversized files are scan-time skips; explicit origin blocks with 2."""

    def test_nul_binary_explicit_returns_two(self) -> None:
        rc, out, _err = _scan_bytes(b"# clean\x00hidden payload")
        self.assertEqual(rc, 2, out)
        self.assertIn("Skipped=1", out)

    def test_nul_binary_in_directory_zero_audited_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td) / "allskip"
            d.mkdir()
            (d / "nul.md").write_bytes(b"x\x00y")
            rc, out, _err = _run_sg([str(d)])
        self.assertEqual(rc, 2, out)
        self.assertIn("Skipped=1", out)

    def test_directory_with_one_clean_and_one_binary_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td) / "mixed"
            d.mkdir()
            _write_lf(d / "clean.md", "# ok\n")
            (d / "nul.md").write_bytes(b"x\x00y")
            rc, out, _err = _run_sg([str(d)])
        self.assertEqual(rc, 0, out)
        self.assertIn("Skipped=1", out)


class TestScanSkipPrefixAntiSpoofing(unittest.TestCase):
    """A file NAME starting with [SCAN-SKIP] must never confuse message-prefix routing."""

    def test_clean_file_named_scan_skip_is_audited_not_skipped(self) -> None:
        rc, out, _err = _scan_text("# clean\n", name="[SCAN-SKIP]ghost.md")
        self.assertEqual(rc, 0, out)
        self.assertIn("Files=1, Skipped=0, Findings=0", out)

    def test_missing_file_named_scan_skip_is_io_error_not_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            control = pathlib.Path(td) / "ok.md"
            _write_lf(control, "# clean\n")
            ghost = pathlib.Path(td) / "[SCAN-SKIP]missing.md"
            rc, out, err = _run_sg([str(control), str(ghost)])
        self.assertEqual(rc, 2, out)
        self.assertIn("Skipped=0", out)
        self.assertIn("IO-Errors=1", out)
        self.assertIn("[SCAN-SKIP]missing.md", err)


class TestSymlinkEscape(unittest.TestCase):
    """Directory-origin symlink escaping the root is skipped and never read."""

    def test_external_symlink_skipped_and_unread(self) -> None:
        secret_vec = _v("cGFzc3dvcmQgPSBTdXBlclNlY3JldFp6ejk5OQ==")
        secret_value = secret_vec.split("=", 1)[1].strip()
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            root = td / "root"
            root.mkdir()
            _write_lf(root / "internal.md", "# clean\n")
            outside = td / "outside_secret.md"
            _write_lf(outside, secret_vec + "\n")
            link = root / "escape.md"
            try:
                os.symlink(outside, link, target_is_directory=False)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink not permitted on this platform: {exc}")
            rc, out, err = _run_sg([str(root)])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(secret_value, out + err)
        self.assertIn("Skipped=1", out)


class TestPerfSmokeThroughCli(unittest.TestCase):
    """End-to-end latency smoke guards through main() (no quadratic blowup)."""

    def test_large_clean_file_stays_fast(self) -> None:
        payload = "".join(f"# Report line {i}\nClean content 2026 A-01 B-02\n" for i in range(2000))
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "big.md"
            _write_lf(p, payload)
            t0 = time.perf_counter()
            rc, out, _err = _run_sg([str(p)])
            ms = (time.perf_counter() - t0) * 1000
        self.assertEqual(rc, 0, out)
        self.assertLess(ms, 3000.0, f"large clean file too slow: {ms:.1f} ms")

    def test_large_password_payload_stays_fast(self) -> None:
        payload = "password=" + "a" * 20000 + "\n"
        t0 = time.perf_counter()
        rc, out, _err = _scan_text(payload)
        ms = (time.perf_counter() - t0) * 1000
        self.assertEqual(rc, 1, out)
        self.assertLess(ms, 3000.0, f"large password payload too slow: {ms:.1f} ms")


if __name__ == "__main__":
    unittest.main()
