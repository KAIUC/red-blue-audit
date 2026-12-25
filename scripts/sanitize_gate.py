#!/usr/bin/env python3
"""Optional read-only sanitization & encoding gate for red-blue-audit artifacts.

Zero third-party dependencies, Python 3.9+ compatible.
Checks (UTF-8 without BOM, strict LF line endings, and secret/IP leak rules):
  - [ENC-BOM]        UTF-8 BOM detected
  - [ENC-CRLF]       CR/CRLF line ending detected
  - [ENC-UTF8]       Invalid UTF-8 byte sequence
  - [LEAK-PRIV-IP]   Unredacted RFC1918 / CGNAT IPv4 (unless --allow-rfc1918 / --allow-private-ip)
  - [LEAK-PUB-IP]    Unredacted public IPv4 (excluding RFC5737/loopback/DNS/masks)
  - [LEAK-IPV6]      Unredacted global unicast / ULA / NAT64 / mapped IPv6
  - [LEAK-PRIV-KEY]  PEM / PGP / WireGuard / Age private key material
  - [LEAK-TOKEN]     High-confidence API token / JWT / Bearer / Basic / Cloud secret
  - [LEAK-PROXY-URI] Proxy share URI with embedded credential/payload
  - [LEAK-URL-CRED]  URL with embedded credentials (HTTP/SSH/DB/MQ/FTP/LDAP/SMTP)
  - [LEAK-PASSWORD]  Plaintext password/secret value or password hash
  - [LEAK-EMAIL]     Real email address (RFC example domains & asterisk-masked forms exempt)
  - [LEAK-USER-PATH] Local OS username path (only with --block-user-paths)

Exit codes (priority 2 > 1 > 0):
  - 0: All audited files passed with zero findings and zero IO/skip-incomplete errors
  - 1: Security or encoding findings detected (and no IO/incomplete errors)
  - 2: IO error, missing path, explicit oversized/binary skip, or zero auditable files

Never echoes matched secret literals in stdout/stderr (prints path:line [RULE] only).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import ipaddress
import os
import pathlib
import re
import stat
from typing import Optional

MAX_FILE_BYTES = 5 * 1024 * 1024  # Skip oversized artifacts (>5 MiB)
MAX_WALK_DEPTH = 32
PRUNE_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv"})

SAFE_PUBLIC_IPS = {
    "0.0.0.0",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "114.114.114.114",
    "119.29.29.29",
    "223.5.5.5",
    "223.6.6.6",
    "255.255.255.255",
}

SAFE_PUBLIC_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
]
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# Exact documentation supernet literals only (never exempt host/subnet addresses)
SAFE_IPV4_DOC_CIDRS = frozenset({
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
})

SAFE_IPV6_IPS = frozenset(
    ipaddress.IPv6Address(addr)
    for addr in (
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2620:fe::fe",
        "2620:fe::9",
        "2400:3200::1",
        "2400:3200:baba::1",
    )
)

SAFE_IPV6_DOC_CIDRS = frozenset(
    (net, int(plen))
    for net, plen in (c.split("/", 1) for c in ("2000::/3", "fc00::/7", "64:ff9b::/96"))
)

SAFE_IPV6_NETS = [
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),        # Link-local
    ipaddress.ip_network("ff00::/8"),         # Multicast
    ipaddress.ip_network("2001:db8::/32"),    # RFC 3849 documentation prefix
]
ULA_IPV6_NET = ipaddress.ip_network("fc00::/7")  # RFC 4193 Unique Local Address
GLOBAL_IPV6_NETS = [
    ipaddress.ip_network("2000::/3"),         # Global unicast
    ipaddress.ip_network("64:ff9b::/96"),     # NAT64 well-known prefix
]

IPV4_RE = re.compile(
    r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![0-9]|\.\d)"
)
# F-12: omit leading `^` so .match(line, match_end) works without copying line[match_end:].
CIDR_SUFFIX_RE = re.compile(r"/(\d{1,3})(?![0-9])")

# Single Source of Truth for version/software prefix words (intentionally excludes "node")
VERSION_WORDS = (
    "ver",
    "version",
    "assemblyversion",
    "fileversion",
    "firmware",
    "release",
    "build",
    "kernel",
    "patch",
    "hotfix",
    "milestone",
    "tag",
)
SOFT_VERSION_PREFIX_WORDS = frozenset(VERSION_WORDS) | frozenset({
    "pkg",
    "package",
    "sdk",
    "cli",
    "openssl",
    "glibc",
    "python",
    "nodejs",
    "chrome",
    "chromium",
    "electron",
})
NET_OVERRIDE_SEGMENTS = frozenset({
    "host", "node", "ip", "ipv4", "srv", "server", "proxy", "gw", "gateway",
    "lan", "wan", "vps", "db", "redis", "ssh", "bastion", "relay", "pod", "vm",
})

VERSION_PREFIX_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(VERSION_WORDS) + r")|"
    r"固件"
    r")\s*[\"'`*]?\s*[:=#(-]?\s*[\"'`*]?\s*$",
    re.IGNORECASE,
)
TIGHT_V_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_-])v$", re.IGNORECASE)
OID_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:oid|mib)\s*[:=#(-]?\s*[\"'`]?\s*$",
    re.IGNORECASE,
)
ASCII_AFFIX_TOKEN_RE = re.compile(r"(?:^|[^A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]*)[-_]$")

# F-12: require at least one ':' inside candidate so plain hex words/numbers never trigger classify_ipv6.
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z_])((?=[^:\s]{0,39}:):?[0-9A-Fa-f:]{2,39}(?:\.\d{1,3}){0,3}:?\.?)(?:/(\d{1,3}))?(?![0-9A-Za-z_])"
)
TIMESTAMP_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}$")

PRIV_KEY_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|"
    r"(?<![A-Za-z0-9_])AGE-SECRET-KEY-1[A-Z0-9]{50,}(?![A-Z0-9])|"
    r"(?i:(?:^|[\s,;\"'`])PrivateKey\s*=\s*[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=]))"
    r")"
)

TOKEN_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])ya29\.[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{32,}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-[A-Za-z0-9_-]+-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{25,}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])|"
    r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9_])LTAI[A-Za-z0-9]{16,26}(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9_])AKID[A-Za-z0-9]{32}(?![A-Za-z0-9])|"
    r"(?<![A-Za-z0-9_])\d{8,10}:AA[A-Za-z0-9_-]{31,35}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{8,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])"
    r")"
)
AZURE_ACCOUNT_KEY_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])AccountKey=([A-Za-z0-9+/]{36,}={0,2})(?![A-Za-z0-9+/=])")
BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])Bearer\s+([A-Za-z0-9._~+/-]{16,}=*)(?![A-Za-z0-9._~+/-=])")
BEARER_PLACEHOLDER_RE = re.compile(
    r"^(?:REDACTED|TOKEN|PLACEHOLDER|EXAMPLE|DUMMY|YOUR_[A-Z_]*TOKEN[A-Z_]*|ACCESS_TOKEN(?:_HERE)?)$",
    re.IGNORECASE,
)
BASIC_AUTH_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])Basic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])")
SAFE_BASIC_PAIRS = frozenset({
    "user:pass",
    "username:password",
    "<user>:<pass>",
    "example:example",
    "redacted:redacted",
})

PROXY_URI_RE = re.compile(
    r"(?i)(?:"
    r"(?<![A-Za-z0-9+.-])(?:vless|vmess|trojan|hysteria2|hysteria|hy2|tuic|anytls|snell|ss|ssr)://[^\s<>\"'`]+@[^\s<>\"'`]+|"
    r"(?<![A-Za-z0-9+.-])(?:vmess|ssr|ss)://(?![<*])[A-Za-z0-9+/=_-]{12,}|"
    r"(?<![A-Za-z0-9+.-])hysteria://[^\s<>\"'`]+[?&]auth=(?![<*])[^\s<>\"'`&]{6,}"
    r")"
)
URL_AUTHORITY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])(?:https?|wss?|ftp|sftp|ssh|ldap|ldaps|smtp|smtps|imap|imaps|socks5h?|"
    r"postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqps?|"
    r"clickhouse|nats|kafka)://([^\s/<>\"'`#?]+)"
)
SAFE_EXAMPLE_HOSTS = frozenset({"example.com", "example.org", "example.net"})
SAFE_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-*]{0,63})@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|localhost)"
    r"(?![A-Za-z0-9\-])"
)
SAFE_URL_CRED_WORDS = frozenset({
    "",
    "user",
    "username",
    "pass",
    "password",
    "placeholder",
    "redacted",
    "example",
})
SAFE_SINGLE_URL_USERS = frozenset({
    "git",
    "root",
    "ubuntu",
    "ec2-user",
    "admin",
    "user",
    "username",
    "deploy",
    "ci",
    "anonymous",
    "guest",
    "placeholder",
    "redacted",
    "example",
})

PASSWORD_HASH_RE = re.compile(
    r"(?:"
    r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}|"
    r"\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=_-]{8,}\$[A-Za-z0-9+/=_-]{16,}|"
    r"\$pbkdf2-sha(?:256|512)\$\d+\$[./A-Za-z0-9+/=-]{8,}\$[./A-Za-z0-9+/=-]{16,}|"
    r"\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{4,}\$[./A-Za-z0-9]{24,}"
    r")"
)

COOKIE_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:set-)?cookie[\"'`]*\s*[:=]\s*[\"'`]?(?P<val>[^\"'`\r\n]+)"
)
_COOKIE_PAIR_RE = re.compile(r"(?:^|[;\s,])([A-Za-z0-9_.-]{2,40})\s*=\s*([^\s;,\"'`<>]{8,})")
_COOKIE_AUTH_KEY_RE = re.compile(
    r"(?i)(?:sess(?:ion)?|sid|jsessionid|phpsessid|aspsessionid|connect\.sid|auth|token|jwt|csrf|xsrf|remember|login|access|refresh|ticket|oauth|id_token|sso)"
)
_COOKIE_ATTR_KEYS = frozenset({"path", "domain", "expires", "max-age", "samesite", "priority"})
_SAFE_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HIGH_ENTROPY_SEG_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9_-]{10,}")

STRONG_PWD_KEY_PAT = (
    r"(?:(?:[A-Za-z0-9_-]*[_-]|[A-Za-z][A-Za-z0-9]{0,24})?(?:"
    r"password|passwd|secret|passphrase|credential|"
    r"api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token|"
    r"refresh[_-]?token|bearer[_-]?token|session[_-]?token|csrf[_-]?token|"
    r"oauth[_-]?token|private[_-]?key|signing[_-]?key|"
    r"encryption[_-]?key|master[_-]?key|access[_-]?key(?:[_-]?id|[_-]?secret)?|"
    r"secret[_-]?access[_-]?key|db[_-]?pass|password[_-]?hash|pwd[_-]?hash"
    r")|[A-Za-z0-9_-]+[_-]pwd)"
)
WEAK_PWD_KEY_PAT = r"(?:token|pwd)"
PWD_KEY_PAT = r"(?:" + STRONG_PWD_KEY_PAT + r"|" + WEAK_PWD_KEY_PAT + r")"

# F-01/V1-02①: strong keys get a dedicated assignment branch so quoted values may
# carry `<>` (still exempted precisely by PLACEHOLDER_VAL_RE) with a uniform 4-char
# floor; weak keys keep the high-confidence gate. `[:=：]` separators, query/semicolon
# /pipe/Markdown-bold leading boundaries are supported. V1-02①: the double-dash
# assignment branch now captures the real key name (with `--` removed) so
# `--token=` / `--pwd=` hit the weak-key high-confidence gate, while `--key <val>`
# spaced arguments stay strong-key only.
_PWD_LEAD = r"(?<![A-Za-z0-9_.-])"
_PWD_DD_LEAD = r"(?<![A-Za-z0-9_-])--"

PLAINTEXT_PWD_RE = re.compile(
    r"(?i)(?:"
    r"(?:" + _PWD_LEAD + r"(?!-)(?P<key>" + PWD_KEY_PAT + r")[\"'`*]*\s*[:=：]\s*)"
    r"|(?:" + _PWD_DD_LEAD + r"(?P<key_dd>" + PWD_KEY_PAT + r")[\"'`*]*\s*[:=：]\s*)"
    r"|(?:" + _PWD_DD_LEAD + r"(?P<key_sp>" + STRONG_PWD_KEY_PAT + r")\s+(?!-))"
    r")"
    r"(?:"
    r'"(?P<dq>[^"\r\n]{4,})"'
    r"|'(?P<sq>[^'\r\n]{4,})'"
    r"|`?(?P<uq>[^`\s<>\"',;)]{4,})`?"
    r")"
)
# V1-02③/V1-10②: CJK characters & CJK punctuation that open an explanation tail
# inside an unquoted value. The removed standalone STRONG_PWD_CJK_TAIL_RE is
# replaced by a single-scan check: only the ASCII prefix before the first CJK
# run is credential-checked, so `password = cfg.password，用于连接数据库` /
# `REDACTED，请替换` / `$DB_PASS，来自环境` / `NONE，默认关闭` stay exempted
# while a literal secret followed by CJK explanation text still flags.
CJK_TAIL_SPLIT_RE = re.compile(r"[\u4e00-\u9fff，。；：、（）【】]")
WEAK_KEY_NAMES = frozenset({"token", "pwd"})


def _split_outside_quotes(text: str, delim: str) -> list[str]:
    """V2-02③: split on `delim` characters that sit outside single/double quotes;
    quoted spans (including unterminated tails) are kept intact."""
    parts: list[str] = []
    buf: list[str] = []
    quote = ""
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            continue
        if ch == delim:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


_URL_SCHEME_RE = re.compile(r"(?i)https?://")
_QUERY_KEY_RE = re.compile(r"[A-Za-z0-9_-]+=")
# V3-03: query-run terminators -- whitespace, <>)] and backtick. Inner quotes
# are tracked separately (a quoted field value stays whole); the outer closing
# quote of a quoted URL span is handled via `enclosing_quote` below.
_QUERY_RUN_END_RE = re.compile(r"[\s<>)\]`]")
# boundary chars that reset the O(1) URL-scheme token start (V3-03)
_QUERY_TOKEN_STOP = " \t`<>"


def _find_query_run_end(seg: str, start: int, enclosing_quote: str = "") -> int:
    """V3-03: index where the query run beginning just before `start` ends.
    One forward pass tracking inner single/double quotes so a `&` inside a
    quoted field value neither splits nor terminates the run. Returns the
    index of the first terminator, or len(seg). When `enclosing_quote` is set
    (the query lives inside a quoted URL span), the matching closing quote also
    terminates the run."""
    n = len(seg)
    i = start
    inner_quote = ""
    while i < n:
        ch = seg[i]
        if inner_quote:
            if ch == inner_quote:
                inner_quote = ""
        elif ch in ("'", '"'):
            if ch == enclosing_quote:
                return i
            inner_quote = ch
        elif _QUERY_RUN_END_RE.match(ch):
            return i
        i += 1
    return n


def _emit_query_pieces(out: list[str], seg: str, qs: int, qe: int) -> None:
    """V3-03: split seg[qs:qe] (qs points at the `?`) on `&` outside inner
    quotes; each piece is appended to `out`. A field name keeps its quoted
    value intact -- a `&` inside quotes never splits."""
    piece_start = qs
    i = qs + 1
    inner_quote = ""
    while i < qe:
        ch = seg[i]
        if inner_quote:
            if ch == inner_quote:
                inner_quote = ""
        elif ch in ("'", '"'):
            inner_quote = ch
        elif ch == "&":
            out.append(seg[piece_start:i])
            piece_start = i + 1
        i += 1
    out.append(seg[piece_start:qe])


def _split_query_params(seg: str) -> list[str]:
    """V3-03: strict single-pass O(N) query splitting.

    Splits the `?query` part of complete HTTP/HTTPS URLs and standalone query
    strings on quote-aware `&` boundaries so each `key=value` pair is checked
    independently (a leading CJK explanation can no longer swallow later
    parameters). URL spans are recognized in every common layout: line start,
    after whitespace, after a CJK colon, on the right of an assignment, inside
    Markdown links / table cells, and wrapped in quotes (a standalone quoted
    URL or `url="https://..."`).

    Ordinary assignment internals (`val=a|b|c`, `setting=ab?&cd`), ternary
    expressions (`cond?password=...`), non-URL quoted spans
    (`val="ab&<secret>"`) and quoted field values stay untouched. There
    is no backward re-scan per `?`: the URL-scheme check is O(1) via a tracked
    token start, so 192->384->768 inputs grow linearly.
    """
    n = len(seg)
    if "?" not in seg:
        return [seg]
    out: list[str] = []
    pos = 0
    i = 0
    last_stop = -1  # index of the last token-boundary char seen
    scheme_pos = -1  # V3-03: index of the active URL scheme in the current token
    while i < n:
        ch = seg[i]
        if ch in ("'", '"'):
            # boundary char; if this opens a quoted URL span, process its query
            is_url = _URL_SCHEME_RE.match(seg, i + 1) is not None
            j = i + 1
            while j < n and seg[j] != ch:
                j += 1
            close = j  # closing-quote index (n when the quote is unterminated)
            # the closing quote is a token boundary: reset the active scheme
            last_stop = close
            scheme_pos = -1
            if is_url:
                qi = seg.find("?", i + 1, close)
                if qi != -1:
                    if qi > pos:
                        out.append(seg[pos:qi])
                    qe = _find_query_run_end(seg, qi + 1, enclosing_quote=ch)
                    _emit_query_pieces(out, seg, qi, qe)
                    pos = qe if qe < close else close + 1
                    i = close + 1 if close < n else n
                    continue
                # no query inside the quoted URL: skip the span verbatim
                i = close + 1 if close < n else n
                continue
            # non-URL quoted span: skip verbatim (guardrail: key="ab&<val>")
            i = close + 1 if close < n else n
            continue
        # V3-03: track the active URL scheme within the current token so the
        # `?` check stays O(1) (no backward scan). A scheme preceded only by
        # non-boundary chars (`[link](`, `示例：`, `endpoint=`) still counts,
        # which is exactly what the old scan-back could not reach in O(1).
        if scheme_pos == -1 and (ch == "h" or ch == "H") and _URL_SCHEME_RE.match(seg, i):
            scheme_pos = i
        if ch == "?":
            url_start = scheme_pos != -1
            standalone = (
                i == 0 or seg[i - 1].isspace() or not seg[i - 1].isalnum()
            ) and _QUERY_KEY_RE.match(seg, i + 1) is not None
            if url_start or standalone:
                if i > pos:
                    out.append(seg[pos:i])
                qe = _find_query_run_end(seg, i + 1)
                _emit_query_pieces(out, seg, i, qe)
                pos = qe
                i = qe
                last_stop = qe
                scheme_pos = -1
                continue
        else:
            if ch in _QUERY_TOKEN_STOP:
                last_stop = i
                scheme_pos = -1
        i += 1
    if pos < n:
        out.append(seg[pos:])
    return out


def _pwd_scan_segments(line: str) -> list[str]:
    """V2-02: quote-aware context segmentation -- only three explicit contexts
    are split, everything else (plain assignment `?`/`&`/`|`, quoted spans)
    stays intact so `val=ab&<secret>`, `val=a|b|c` and
    `setting=ab?&cd` keep their values whole:
    ① Markdown table rows: lines starting with `|` (after leading whitespace)
       carrying >=2 `|` are split into cells on unquoted `|`;
    ② complete HTTP/HTTPS URLs: their `?query` part is split on `&`;
    ③ standalone query strings (`?key=...` at line start or after
       whitespace/punctuation) are split on `&`.
    This keeps a leading CJK explanation or placeholder from swallowing later
    parameters/cells, while `?password=REDACTED&foo=bar` stays exempt per field."""
    stripped = line.lstrip()
    if stripped.startswith("|") and stripped.count("|") >= 2:
        segments = _split_outside_quotes(stripped, "|")
    else:
        segments = [line]
    result: list[str] = []
    for seg in segments:
        result.extend(_split_query_params(seg))
    return result

PLACEHOLDER_VAL_RE = re.compile(
    r"^(?:<[^>]+>|\*+|REDACTED|CHANGEME|PLACEHOLDER|EXAMPLE|NONE|NULL|TRUE|FALSE|OFF|ON|"
    r"EMPTY|DISABLED|ENABLED|REQUIRED|OPTIONAL|UNSET|MASKED|HIDDEN|PROMPT|SSH|PUBKEY|PUBLICKEY|"
    r"STRING|STR|BYTES|NUMBER|BOOLEAN|BOOL|INT|FLOAT|UNDEFINED|ANY|UNKNOWN|OBJECT|ARRAY|SECRETSTR|"
    r"YOUR_[A-Z0-9_]+)$",
    re.IGNORECASE,
)
ENV_REF_RE = re.compile(r"^\$(?:\{[A-Z0-9_]+\}|[A-Z_][A-Z0-9_]*)$")
PATH_VAL_RE = re.compile(r"^(?:/|\./|\.\./|~/|[A-Za-z]:[\\/])")
SAFE_FILENAME_VAL_RE = re.compile(
    r"^\S+\.(?:md|txt|json|ya?ml|ini|env|cfg|conf|toml|py|js|ts|sh|ps1|pem|key|crt|pub)$",
    re.IGNORECASE,
)
CODE_DOT_CHAIN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
CODE_CALL_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\(")
CODE_IDX_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\[")
PURE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z_]*$")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")

USER_PATH_RE = re.compile(
    r"(?i)(?:"
    r"[A-Z]:[\\/]+Users[\\/]+|"
    r"\\\\[^\\/\s<>\"'`]+[\\/]+[^\\/\s<>\"'`]+[\\/]+Users[\\/]+|"
    r"\\\\Users[\\/]+|"
    r"/(?:Users|home)/"
    r")(?:"
    # F-12: exclude ':' in `spaced` to avoid cross-drive stitching (keep legal
    # username parentheses & spaces); bare keeps full charset, trailing unpaired
    # ')' / ']' is stripped contextually in scan_file before placeholder compare.
    r"(?P<spaced>[^\\/,;<>\"'`:\r\n]{1,40})(?=[\\/])|"
    r"(?P<bare>[^\\/\s,;<>\"'`\r\n]+)"
    r")"
)
# F-12/V1-04①/V2-09: HTTP(S) URL spans are excluded from POSIX /users/ /home/
# web-route false positives; the span stops at Markdown closers/commas/semicolons
# so a comma right after a link closer cannot swallow a following independent
# local user path. V2-09: a bracketed IPv6 literal host (`[2001:db8::1]`) is a
# valid first segment so such URLs keep full span coverage.
HTTP_URL_SPAN_RE = re.compile(
    r"(?i)https?://(?:\[[0-9A-Fa-f:.]+\]|[^\s<>()\[\]`,;]+)[^\s<>()\[\]`,;]*"
)


def _strip_unpaired_closers(text: str) -> str:
    """V2-10: O(N) pair-aware strip of unpaired trailing ')' / ']' closers.

    One counting pass establishes opener totals; a single tail-pointer rewind
    removes trailing closers whose matching opener is missing inside the
    segment (mixed ')' / ']' tails such as 'alice)]' included); one final
    slice. Paired-bracket real usernames (e.g. '(alice)' / '[alice]') survive.
    Replaces the old per-char loop whose repeated .count()/slicing degraded
    quadratically on long tails (16384+ chars).
    """
    n = len(text)
    close_paren = text.count(")")
    open_paren = text.count("(")
    close_brack = text.count("]")
    open_brack = text.count("[")
    end = n
    while end > 0:
        ch = text[end - 1]
        if ch == ")":
            if close_paren > open_paren:
                close_paren -= 1
                end -= 1
            else:
                break
        elif ch == "]":
            if close_brack > open_brack:
                close_brack -= 1
                end -= 1
            else:
                break
        else:
            break
    return text[:end] if end < n else text
SAFE_USER_PLACEHOLDERS = frozenset({
    "user",
    "username",
    "youruser",
    "your-user",
    "your_user",
    "alice",
    "bob",
    "admin",
    "runner",
    "example",
    "placeholder",
    "redacted",
})


def is_subnet_mask(addr: ipaddress.IPv4Address) -> bool:
    """Return True if addr is a valid contiguous 32-bit IPv4 subnet mask."""
    val = int(addr)
    if val == 0:
        return False
    inverted = (~val) & 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0


def classify_ipv4(ip_str: str) -> str:
    if ip_str in SAFE_PUBLIC_IPS:
        return "safe"
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return "safe"
    if is_subnet_mask(addr):
        return "safe"
    for net in SAFE_PUBLIC_NETS:
        if addr in net:
            return "safe"
    if addr.is_private or addr in CGNAT_NET:
        return "private"
    return "public"


def is_ipv4_ignored_context(line: str, match_start: int, match_end: int, ip_str: str) -> bool:
    cm = CIDR_SUFFIX_RE.match(line, match_end)
    if cm and f"{ip_str}/{cm.group(1)}" in SAFE_IPV4_DOC_CIDRS:
        return True

    prefix = line[max(0, match_start - 48):match_start]
    if VERSION_PREFIX_RE.search(prefix) or TIGHT_V_PREFIX_RE.search(prefix) or OID_PREFIX_RE.search(prefix):
        return True

    # Skip only directly attached ASCII letters (never skip CJK characters like 节点<IP>)
    if prefix and prefix[-1].isascii() and prefix[-1].isalpha():
        # F-11: tight network-label prefixes (node/host/ip/vps/srv/server glued
        # directly to a private IPv4) must NOT be exempted; app-version &
        # SOFT_VERSION_PREFIX_WORDS exemptions stay.
        wm = re.search(r"[A-Za-z]+$", prefix)
        if wm:
            word = wm.group(0).lower()
            if word in NET_OVERRIDE_SEGMENTS or any(
                word.endswith(seg) for seg in NET_OVERRIDE_SEGMENTS
            ):
                return False
        return True

    # Default-block <word>[-_]<ip>; exempt only when first segment matches software/version allowlist
    am = ASCII_AFFIX_TOKEN_RE.search(prefix)
    if am:
        parts = [p.lower() for p in re.split(r"[-_]+", am.group(1)) if p]
        if parts and parts[0] in SOFT_VERSION_PREFIX_WORDS:
            if not any(seg in NET_OVERRIDE_SEGMENTS for seg in parts[1:]):
                return True
        return False

    return False


def classify_ipv6(
    raw_token: str,
    prefix_len_str: Optional[str],
    *,
    allow_private_ip: bool,
) -> Optional[str]:
    tok = raw_token.rstrip(".")
    if tok.startswith(":") and not tok.startswith("::"):
        tok = tok[1:]
    if tok.endswith(":") and not tok.endswith("::"):
        tok = tok[:-1]
    if tok.count(":") < 2 or TIMESTAMP_RE.match(tok):
        return None
    if "::" not in tok:
        if "." in tok:
            if tok.count(":") < 6 or tok.count(".") != 3:
                return None
        elif tok.count(":") != 7:
            return None
    try:
        addr = ipaddress.IPv6Address(tok)
    except ValueError:
        return None

    if prefix_len_str is not None:
        try:
            plen = int(prefix_len_str)
            if (addr.compressed, plen) in SAFE_IPV6_DOC_CIDRS:
                return None
        except ValueError:
            pass

    if addr in SAFE_IPV6_IPS:
        return None

    if addr.ipv4_mapped is not None:
        v4_kind = classify_ipv4(str(addr.ipv4_mapped))
        if v4_kind == "public" or (v4_kind == "private" and not allow_private_ip):
            return "LEAK-IPV6"
        return None

    for net in SAFE_IPV6_NETS:
        if addr in net:
            return None

    if addr in ULA_IPV6_NET:
        return None if allow_private_ip else "LEAK-IPV6"

    for net in GLOBAL_IPV6_NETS:
        if addr in net:
            return "LEAK-IPV6"
    return None


def has_azure_account_key(line: str) -> bool:
    for m in AZURE_ACCOUNT_KEY_RE.finditer(line):
        tok = m.group(1)
        if not PLACEHOLDER_VAL_RE.match(tok):
            return True
    return False


def has_bearer_token(line: str) -> bool:
    for m in BEARER_RE.finditer(line):
        tok = m.group(1)
        if not BEARER_PLACEHOLDER_RE.match(tok):
            return True
    return False


def has_basic_auth_secret(line: str) -> bool:
    for m in BASIC_AUTH_RE.finditer(line):
        tok = m.group(1)
        rem = len(tok) % 4
        if rem == 1:
            continue
        padded = tok + ("=" * ((4 - rem) % 4))
        try:
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except Exception:
            continue
        if ":" not in decoded or decoded == ":":
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
            continue
        if decoded.lower() in SAFE_BASIC_PAIRS:
            continue
        return True
    return False


def _is_high_confidence_secret_value(val: str) -> bool:
    if len(val) < 12:
        return False
    if PURE_IDENT_RE.match(val) or val.isdigit():
        return False
    has_alpha = any(c.isascii() and c.isalpha() for c in val)
    has_digit = any(c.isdigit() for c in val)
    has_sym = any(not c.isalnum() and not c.isspace() for c in val)
    return (has_alpha and (has_digit or has_sym)) or (has_digit and has_sym)


def has_url_cred_leak(line: str) -> bool:
    for m in URL_AUTHORITY_RE.finditer(line):
        authority = m.group(1)
        # V1-04②: loop-strip trailing `),;` and unpaired `]` so combined
        # `)]` / `;]` Markdown/sentence punctuation cannot defeat the example-host
        # exemption (legit IPv6 `[...]` hosts are preserved).
        while True:
            before = authority
            authority = authority.rstrip("),;")
            if authority.endswith("]") and "[" not in authority:
                authority = authority.rstrip("]")
            if authority == before:
                break
        if "@" not in authority:
            continue
        userinfo, host_port = authority.rsplit("@", 1)
        if not userinfo or not host_port:
            continue
        if host_port.startswith("["):
            host = host_port[1:].split("]", 1)[0].strip().lower()
        else:
            host = host_port.split(":", 1)[0].strip().lower()

        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            user_l = user.strip().lower()
            pwd_s = pwd.strip()
            pwd_l = pwd_s.lower()
            if not pwd_s or PLACEHOLDER_VAL_RE.match(pwd_s):
                continue
            # Never exempt non-placeholder passwords even for git/root/ubuntu users
            if host in SAFE_EXAMPLE_HOSTS and user_l in SAFE_URL_CRED_WORDS and pwd_l in SAFE_URL_CRED_WORDS:
                continue
            return True
        else:
            token_s = userinfo.strip()
            token_l = token_s.lower()
            if PLACEHOLDER_VAL_RE.match(token_s) or "@" in token_s:
                continue
            if token_l in SAFE_SINGLE_URL_USERS or token_l in SAFE_URL_CRED_WORDS:
                continue
            # F-12: high-confidence single credential is never exempted, even under
            # SAFE_EXAMPLE_HOSTS (only safe usernames / cred words / placeholders exempt).
            if _is_high_confidence_secret_value(token_s):
                return True
    return False


def has_real_email(line: str) -> bool:
    for m in EMAIL_RE.finditer(line):
        local = m.group(1)
        domain = m.group(2).lower()
        # Explicit asterisk masking (e.g. ab***c@domain) is considered redacted.
        if "*" in local or "*" in domain:
            continue
        if domain == "localhost" or domain.endswith(".localhost"):
            continue
        if any(domain == d or domain.endswith("." + d) for d in SAFE_EMAIL_DOMAINS):
            continue
        return True
    return False


def has_cookie_secret(line: str) -> bool:
    for m in COOKIE_HEADER_RE.finditer(line):
        val = m.group("val")
        for pm in _COOKIE_PAIR_RE.finditer(val):
            ckey, cval = pm.group(1), pm.group(2)
            if ckey.lower() in _COOKIE_ATTR_KEYS:
                continue
            if PLACEHOLDER_VAL_RE.match(cval) or ENV_REF_RE.match(cval):
                continue
            if _COOKIE_AUTH_KEY_RE.search(ckey) and (
                not PURE_IDENT_RE.match(cval) or _is_high_confidence_secret_value(cval)
            ):
                return True
            if len(cval) >= 16 and _is_high_confidence_secret_value(cval):
                return True
    return False


def _is_safe_path_value(val: str, *, quoted: bool) -> bool:
    if not PATH_VAL_RE.match(val) or any(ch.isspace() for ch in val):
        return False
    bare_slash = val.startswith("/") and not val.startswith("//")
    rest = re.sub(r"^(?:[A-Za-z]:[\\/]+|~/|\.\./|\./|/+)", "", val)
    segs = [s for s in re.split(r"[\\/]+", rest) if s]
    if not segs:
        return not quoted
    for seg in segs:
        if not _SAFE_PATH_SEG_RE.fullmatch(seg):
            return False
        if _HIGH_ENTROPY_SEG_RE.search(seg):
            return False
    if quoted and bare_slash:
        if len(segs) == 1:
            return bool(SAFE_FILENAME_VAL_RE.match(segs[0])) and not _is_high_confidence_secret_value(segs[0])
    return True


def is_safe_password_value(val: str, *, quoted: bool, weak_key: bool = False) -> bool:
    if PLACEHOLDER_VAL_RE.match(val):
        return True
    if _is_safe_path_value(val, quoted=quoted):
        return True
    if ENV_REF_RE.match(val):
        return True
    if not quoted:
        if CJK_RE.search(val):
            return True
        if SAFE_FILENAME_VAL_RE.match(val):
            return True
        if CODE_DOT_CHAIN_RE.match(val):
            return True
        if CODE_CALL_PREFIX_RE.match(val) or CODE_IDX_PREFIX_RE.match(val):
            return True
    if weak_key and not _is_high_confidence_secret_value(val):
        return True
    return False


def _scan_text_lines(
    text: str,
    path_label: Any,
    *,
    allow_private_ip: bool,
    block_user_paths: bool,
) -> list[str]:
    """F-12/F-14: pure in-memory line scanner with lossless O(1) character prefilters.

    Shared by scan_file() and pure-text unit/perf tests so matching logic stays
    100% identical while decoupling text-matching benchmarks from disk I/O.
    """
    findings: list[str] = []
    for lineno, line in enumerate(text.split("\n"), start=1):
        if not line:
            continue
        line_l = line.lower()
        has_colon = ":" in line
        has_scheme = "://" in line if has_colon else False

        if ("private" in line_l or "age-secret-key-1" in line_l) and PRIV_KEY_RE.search(line):
            findings.append(f"{path_label}:{lineno} [LEAK-PRIV-KEY] Private key material detected")

        if (
            TOKEN_RE.search(line)
            or ("accountkey=" in line_l and has_azure_account_key(line))
            or ("bearer" in line_l and has_bearer_token(line))
            or ("basic" in line_l and has_basic_auth_secret(line))
            or ("cookie" in line_l and has_cookie_secret(line))
        ):
            findings.append(f"{path_label}:{lineno} [LEAK-TOKEN] API token / JWT / Bearer / Basic / Cloud secret detected")

        if has_scheme:
            if PROXY_URI_RE.search(line):
                findings.append(f"{path_label}:{lineno} [LEAK-PROXY-URI] Proxy share URI with credential detected")
            if has_url_cred_leak(line):
                findings.append(f"{path_label}:{lineno} [LEAK-URL-CRED] URL with embedded credentials detected")

        pwd_flagged = False
        if "$" in line and PASSWORD_HASH_RE.search(line):
            findings.append(f"{path_label}:{lineno} [LEAK-PASSWORD] Password hash detected")
            pwd_flagged = True
        if not pwd_flagged and (has_colon or "=" in line or "：" in line or "--" in line):
            plaintext_flagged = False
            for seg in _pwd_scan_segments(line):
                for m in PLAINTEXT_PWD_RE.finditer(seg):
                    key_l = (
                        m.group("key") or m.group("key_dd") or m.group("key_sp") or ""
                    ).lower()
                    weak_key = key_l in WEAK_KEY_NAMES
                    if m.group("dq") is not None:
                        quoted, val = True, m.group("dq").strip()
                    elif m.group("sq") is not None:
                        quoted, val = True, m.group("sq").strip()
                    else:
                        quoted, val = False, m.group("uq").strip()
                    if not val:
                        continue
                    if not quoted:
                        cm = CJK_TAIL_SPLIT_RE.search(val)
                        if cm is not None:
                            ascii_prefix = val[:cm.start()]
                            if ascii_prefix and not is_safe_password_value(ascii_prefix, quoted=False, weak_key=weak_key):
                                findings.append(f"{path_label}:{lineno} [LEAK-PASSWORD] Possible plaintext password/secret literal")
                                plaintext_flagged = True
                                break
                            continue
                    if not is_safe_password_value(val, quoted=quoted, weak_key=weak_key):
                        findings.append(f"{path_label}:{lineno} [LEAK-PASSWORD] Possible plaintext password/secret literal")
                        plaintext_flagged = True
                        break
                if plaintext_flagged:
                    break

        seen_ip_tags: set[str] = set()
        if has_colon and line.count(":") >= 2:
            for m in IPV6_CANDIDATE_RE.finditer(line):
                tag = classify_ipv6(m.group(1), m.group(2), allow_private_ip=allow_private_ip)
                if tag and tag not in seen_ip_tags:
                    seen_ip_tags.add(tag)
                    findings.append(f"{path_label}:{lineno} [{tag}] Unredacted global/ULA/mapped IPv6 address detected")

        if "@" in line and has_real_email(line):
            findings.append(f"{path_label}:{lineno} [LEAK-EMAIL] Real email address detected")

        if line.count(".") >= 3:
            for m in IPV4_RE.finditer(line):
                ip_str = m.group(1)
                if is_ipv4_ignored_context(line, m.start(1), m.end(1), ip_str):
                    continue
                kind = classify_ipv4(ip_str)
                if kind == "private" and not allow_private_ip and "LEAK-PRIV-IP" not in seen_ip_tags:
                    seen_ip_tags.add("LEAK-PRIV-IP")
                    findings.append(f"{path_label}:{lineno} [LEAK-PRIV-IP] Unredacted private/CGNAT IPv4 detected")
                elif kind == "public" and "LEAK-PUB-IP" not in seen_ip_tags:
                    seen_ip_tags.add("LEAK-PUB-IP")
                    findings.append(f"{path_label}:{lineno} [LEAK-PUB-IP] Unredacted public IPv4 detected")

        if block_user_paths and ("/" in line or "\\" in line):
            if has_scheme:
                span_iter = HTTP_URL_SPAN_RE.finditer(line)
                span_next = next(span_iter, None)
            else:
                span_iter = None
                span_next = None
            for m in USER_PATH_RE.finditer(line):
                if span_iter is not None:
                    while span_next is not None and span_next.end() <= m.start():
                        span_next = next(span_iter, None)
                if (
                    m.group(0).startswith("/")
                    and span_next is not None
                    and span_next.start() <= m.start() < span_next.end()
                ):
                    continue
                raw_u = m.group("spaced") if m.group("spaced") is not None else m.group("bare")
                if m.group("spaced") is None:
                    raw_u = _strip_unpaired_closers(raw_u)
                uname = raw_u.strip().lower()
                if uname and uname not in SAFE_USER_PLACEHOLDERS and not (uname.startswith("<") and uname.endswith(">")):
                    findings.append(f"{path_label}:{lineno} [LEAK-USER-PATH] Local OS username path detected")
                    break

    return findings


def scan_file(
    path: pathlib.Path,
    *,
    allow_private_ip: bool,
    block_user_paths: bool,
    root_resolved: Optional[pathlib.Path] = None,
) -> tuple[list[str], list[str]]:
    """Return (findings, io_errors).

    F-10/V1-06: single-open TOCTOU hardening -- containment re-check for
    directory-origin candidates, lstat/fstat S_ISREG + (st_dev, st_ino) identity
    check, st_size pre-check + bounded MAX_FILE_BYTES+1 read, then NUL/encoding
    & lossless prefiltered sanitization scanning.
    """
    findings: list[str] = []
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            path = path.resolve()
            lst = os.lstat(path)
            if root_resolved is not None and not _is_within_root(path, root_resolved):
                return [], [f"[IO-ERROR] {path}:1 Link target outside origin root (skipped)"]
        elif root_resolved is not None:
            try:
                cur = path.resolve()
            except OSError as exc:
                return [], [f"[IO-ERROR] {path}:1 Unable to resolve path ({exc.__class__.__name__})"]
            if not _is_within_root(cur, root_resolved):
                return [], [f"[IO-ERROR] {path}:1 Resolved outside origin root (skipped)"]
        if not stat.S_ISREG(lst.st_mode):
            return [], [f"[IO-ERROR] {path}:1 Not a regular file (skipped)"]
        pre_identity = (lst.st_dev, lst.st_ino)
        with path.open("rb") as fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode):
                return [], [f"[IO-ERROR] {path}:1 Not a regular file after open (skipped)"]
            if root_resolved is not None and (fst.st_dev, fst.st_ino) != pre_identity:
                return [], [f"[IO-ERROR] {path}:1 File identity changed between collect and scan (skipped)"]
            if fst.st_size > MAX_FILE_BYTES:
                return [], [f"[SCAN-SKIP] {path}:1 oversized (> {MAX_FILE_BYTES} bytes at scan time)"]
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return [], [f"[IO-ERROR] {path}:1 Unable to read file ({exc.__class__.__name__})"]

    if len(raw) > MAX_FILE_BYTES:
        return [], [f"[SCAN-SKIP] {path}:1 oversized (> {MAX_FILE_BYTES} bytes at scan time)"]
    if b"\x00" in raw:
        return [], [f"[SCAN-SKIP] {path}:1 binary (NUL byte detected at scan time)"]

    if raw.startswith(b"\xef\xbb\xbf"):
        findings.append(f"{path}:1 [ENC-BOM] UTF-8 BOM detected (must be UTF-8 without BOM)")
    if b"\r" in raw:
        findings.append(f"{path}:1 [ENC-CRLF] CR/CRLF detected (must be strict LF)")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        findings.append(f"{path}:1 [ENC-UTF8] Invalid UTF-8 encoding")
        return findings, []

    findings.extend(
        _scan_text_lines(
            text,
            path,
            allow_private_ip=allow_private_ip,
            block_user_paths=block_user_paths,
        )
    )
    return findings, []


def _precheck_file(
    path: pathlib.Path,
    root_resolved: Optional[pathlib.Path] = None,
) -> tuple[str, Optional[str]]:
    """F-04: single merged zero-open precheck for the batch single-open pipeline.

    lstat + symlink resolve + origin-root containment re-check, S_ISREG and
    st_size pre-check only. NUL/binary detection and the fstat (st_dev, st_ino)
    TOCTOU identity re-check happen inside the single-open scan_file pipeline.
    Returns ('ok'|'oversized'|'non-regular'|'io-error', detail).
    """
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            # F-06: follow symlinks (internal/explicit) but re-check the target
            # with lstat so FIFOs/devices/external special files never get opened.
            path = path.resolve()
            lst = os.lstat(path)
        if root_resolved is not None:
            try:
                cur = path.resolve()
            except OSError as exc:
                return "io-error", f"resolve-{exc.__class__.__name__}"
            if not _is_within_root(cur, root_resolved):
                return "io-error", "outside-origin-root"
        if not stat.S_ISREG(lst.st_mode):
            return "non-regular", "not a regular file"
        if lst.st_size > MAX_FILE_BYTES:
            return "oversized", f">{MAX_FILE_BYTES} bytes"
        return "ok", None
    except OSError as exc:
        return "io-error", exc.__class__.__name__


def inspect_auditability(
    path: pathlib.Path,
    root_resolved: Optional[pathlib.Path] = None,
) -> tuple[str, Optional[str]]:
    """Return ('ok'|'oversized'|'non-regular'|'io-error', detail).

    V2-04②: when root_resolved is given (directory-origin callers must pass it;
    direct calls keep the compatible single-argument signature), the path is
    re-checked to resolve inside the origin root BEFORE any read happens.
    F-04: thin public wrapper over the single merged zero-open precheck; binary
    (NUL) files are rejected at scan time by scan_file's single-open pipeline.
    """
    return _precheck_file(path, root_resolved)


def _is_within_root(target_resolved: pathlib.Path, root_resolved: pathlib.Path) -> bool:
    try:
        target_resolved.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _collect_targets_impl(
    paths: list[str],
    *,
    inspector: Any,
) -> tuple[list[tuple[pathlib.Path, Optional[pathlib.Path]]], list[str], list[str], bool, set[pathlib.Path]]:
    targets: list[tuple[pathlib.Path, Optional[pathlib.Path]]] = []
    seen_files: set[pathlib.Path] = set()
    skipped: list[str] = []
    io_errors: list[str] = []
    explicit_incomplete = False
    explicit_keys: set[pathlib.Path] = set()

    def add_candidate(p: pathlib.Path, *, explicit: bool, root_resolved: Optional[pathlib.Path]) -> None:
        nonlocal explicit_incomplete
        try:
            key = p.resolve()
        except OSError as exc:
            io_errors.append(f"{p}:1 [IO-ERROR] Unable to resolve path ({exc.__class__.__name__})")
            return
        if key in seen_files:
            if explicit:
                explicit_keys.add(key)
            return
        if not explicit and root_resolved is not None and not _is_within_root(key, root_resolved):
            if p.is_symlink():
                skipped.append(f"[WARN-SKIP] {p} (external symlink)")
            else:
                io_errors.append(f"{p}:1 [IO-ERROR] Resolved outside origin root (not inspected)")
            return

        status, detail = inspector(p, root_resolved)
        if status == "io-error":
            io_errors.append(f"{p}:1 [IO-ERROR] Unable to inspect file ({detail})")
            return
        if status in ("oversized", "binary", "non-regular"):
            skipped.append(f"[WARN-SKIP] {p} ({status}: {detail})")
            if explicit:
                explicit_incomplete = True
            return

        seen_files.add(key)
        targets.append((p, root_resolved))
        if explicit:
            explicit_keys.add(key)

    for item in paths:
        p = pathlib.Path(item)
        try:
            exists = p.exists()
        except OSError as exc:
            io_errors.append(f"{p}:1 [IO-ERROR] Unable to access path ({exc.__class__.__name__})")
            continue
        if not exists:
            io_errors.append(f"Path not found: {p}")
            continue
        if p.is_file():
            add_candidate(p, explicit=True, root_resolved=None)
        elif p.is_dir():
            try:
                root_resolved = p.resolve()
            except OSError as exc:
                io_errors.append(f"{p}:1 [IO-ERROR] Unable to resolve directory ({exc.__class__.__name__})")
                continue
            visited_dirs: set[pathlib.Path] = {root_resolved}
            root_parts = len(p.parts)

            def _on_walk_error(exc: OSError) -> None:
                bad = getattr(exc, "filename", None)
                bad_s = str(bad) if bad is not None else str(p)
                io_errors.append(f"{bad_s}:1 [IO-ERROR] Directory unreadable ({exc.__class__.__name__})")

            for dirpath, dirnames, filenames in os.walk(p, topdown=True, followlinks=False, onerror=_on_walk_error):
                cur_dir = pathlib.Path(dirpath)
                depth = len(cur_dir.parts) - root_parts
                if depth >= MAX_WALK_DEPTH:
                    if dirnames:
                        skipped.append(f"[WARN-SKIP] {cur_dir} (max depth {MAX_WALK_DEPTH} reached)")
                    dirnames[:] = []
                else:
                    kept_dirs: list[str] = []
                    for dname in sorted(dirnames):
                        if dname in PRUNE_DIRS:
                            continue
                        sub = cur_dir / dname
                        if sub.is_symlink():
                            skipped.append(f"[WARN-SKIP] {sub} (symlink directory)")
                            continue
                        try:
                            sub_resolved = sub.resolve()
                        except OSError as exc:
                            io_errors.append(f"{sub}:1 [IO-ERROR] Unable to resolve dir ({exc.__class__.__name__})")
                            continue
                        if sub_resolved in visited_dirs or not _is_within_root(sub_resolved, root_resolved):
                            skipped.append(f"[WARN-SKIP] {sub} (cycle or external junction)")
                            continue
                        visited_dirs.add(sub_resolved)
                        kept_dirs.append(dname)
                    dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    child = cur_dir / fname
                    add_candidate(child, explicit=False, root_resolved=root_resolved)
        else:
            io_errors.append(f"{p}:1 [IO-ERROR] Not a regular file or directory")
    return targets, skipped, io_errors, explicit_incomplete, explicit_keys


def collect_targets(
    paths: list[str],
) -> tuple[list[tuple[pathlib.Path, Optional[pathlib.Path]]], list[str], list[str], bool, set[pathlib.Path]]:
    """Return (targets, skipped_msgs, io_errors, explicit_incomplete, explicit_keys)."""
    return _collect_targets_impl(paths, inspector=inspect_auditability)


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        description=(
            "Red-Blue-Audit sanitization & LF/UTF-8 gate. "
            "Tip: enable --block-user-paths on externally shared files (all r*-agent-a/b.md and final-plan.md), "
            "not on 00-task.md which stores local workspace paths."
        )
    )
    parser.add_argument("paths", nargs="+", help="File(s) or exchange directory to audit.")
    parser.add_argument(
        "--allow-rfc1918",
        "--allow-private-ip",
        dest="allow_private_ip",
        action="store_true",
        help="Allow RFC1918/CGNAT IPv4 and RFC4193 IPv6 ULA private addresses (default: disallowed).",
    )
    parser.add_argument(
        "--block-user-paths",
        action="store_true",
        help="Flag local OS home paths containing real usernames (use for externally shared reports).",
    )
    args = parser.parse_args(argv)

    # F-04: single safe single-open scan pipeline for every path (no runtime mock
    # branches); all safety defenses live in _precheck_file + scan_file.
    targets, skipped, io_errors, explicit_incomplete, explicit_keys = collect_targets(args.paths)

    all_findings: list[str] = []
    all_io_errors: list[str] = list(io_errors)
    audited_files = 0
    for fpath, origin_root in targets:
        f_list, e_list = scan_file(
            fpath,
            allow_private_ip=args.allow_private_ip,
            block_user_paths=args.block_user_paths,
            root_resolved=origin_root,
        )
        all_findings.extend(f_list)
        for e in e_list:
            # V2-08: mutually exclusive type prefixes always lead the message, so
            # a relative filename starting with '[SCAN-SKIP]' can never confuse
            # the classification (strict startswith, never substring).
            if e.startswith("[SCAN-SKIP] "):
                # F-10: scan-time oversized/binary -- explicit origin blocks with 2,
                # directory origin stays a non-blocking skip (exit 0 contract).
                skipped.append(f"[WARN-SKIP] {e}")
                try:
                    key = fpath.resolve()
                except OSError:
                    key = fpath
                if key in explicit_keys:
                    explicit_incomplete = True
            elif e.startswith("[IO-ERROR] "):
                # strip the duplicate prefix; the final print adds exactly one
                # [IO-ERROR] marker, keeping the path:line locatable format.
                all_io_errors.append(e[len("[IO-ERROR] "):])
            else:
                all_io_errors.append(e)
        # V1-06⑤: only files that completed scanning count as audited
        # (scan-time skips and IO errors do not).
        if not e_list:
            audited_files += 1

    max_skip_lines = 20
    for msg in skipped[:max_skip_lines]:
        print(msg, file=sys.stderr)
    if len(skipped) > max_skip_lines:
        print(f"[WARN-SKIP] ... and {len(skipped) - max_skip_lines} more skipped entries", file=sys.stderr)

    for err in all_io_errors:
        print(f"[IO-ERROR] {err}", file=sys.stderr)
    for item in all_findings:
        print(f"[ERROR] {item}")

    if not targets and not all_io_errors and not explicit_incomplete:
        print("[IO-ERROR] No auditable text files found.", file=sys.stderr)

    print(
        f"=== Red-Blue-Audit Sanitize Gate: "
        f"Files={len(targets)}, Skipped={len(skipped)}, "
        f"Findings={len(all_findings)}, IO-Errors={len(all_io_errors)} ==="
    )

    # Exit code priority: 2 (incomplete/IO/zero audited files) > 1 (findings) > 0 (clean)
    if all_io_errors or explicit_incomplete or audited_files == 0:
        return 2
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
