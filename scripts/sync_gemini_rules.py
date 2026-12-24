#!/usr/bin/env python3
"""Sync and validate Gemini.list (Surge RULE-SET) from v2fly/domain-list-community.

Uses Python standard library only. Output is deterministic (no volatile timestamps)
so scheduled daily runs produce zero commits when upstream has not changed.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "Gemini.list"
DEFAULT_EXTRA = ROOT / "custom" / "extra-rules.list"

UPSTREAM_BASE = (
    "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
)
PRIMARY_UPSTREAM = "google-deepmind"
SAFE_INCLUDES: Set[str] = {"google-deepmind"}

HTTP_TIMEOUT = 20
MAX_INCLUDE_DEPTH = 4
MAX_RESPONSE_BYTES = 1024 * 1024

RULE_TYPE_ORDER = {
    "DOMAIN-SUFFIX": 0,
    "DOMAIN": 1,
    "DOMAIN-KEYWORD": 2,
    "IP-CIDR": 3,
    "IP-CIDR6": 4,
    "IP-ASN": 5,
}

ALLOWED_PREFIXES = set(RULE_TYPE_ORDER.keys())
DOMAIN_FLAGS = {"extended-matching"}
IP_FLAGS = {"no-resolve"}

# Broad Google/Alphabet domains that must NEVER enter Gemini.list so upstream
# changes cannot hijack general Search, YouTube, Gmail, or shared static assets.
BROAD_DOMAIN_DENYLIST: Set[str] = {
    "google.com",
    "google.cn",
    "googleapis.com",
    "googleapis.cn",
    "gstatic.com",
    "gstatic.cn",
    "googleusercontent.com",
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "gmail.com",
    "accounts.google.com",
    "clients.google.com",
    "clients6.google.com",
    "withgoogle.com",
    "gvt1.com",
    "gvt2.com",
    "ggpht.com",
    "google.dev",
}

BROAD_KEYWORD_DENYLIST: Set[str] = {
    "google",
    "googleapis",
    "gstatic",
    "googleusercontent",
    "googlevideo",
    "youtube",
    "gmail",
    "clients",
    "withgoogle",
}
MIN_KEYWORD_LEN = 6

REQUIRED_CORE_HOSTS: Tuple[str, ...] = (
    "gemini.google.com",
    "gemini.google",
    "bard.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "ai.google.dev",
    "generativeai.google",
    "generativelanguage.googleapis.com",
    "alkalicore-pa.clients6.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "waa-pa.clients6.google.com",
    "robinfrontend-pa.googleapis.com",
    "geller-pa.googleapis.com",
    "proactivebackend-pa.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "deepmind.com",
    "deepmind.google",
    "labs.google",
    "labs.google.com",
    "notebooklm.google",
    "notebooklm.google.com",
    "notebook.google.com",
    "jules.google",
    "jules.google.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "cloudaicompanion.googleapis.com",
    "opal.google",
    "opal.withgoogle.com",
    "stitch.withgoogle.com",
)

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
KEYWORD_RE = re.compile(r"^[a-z0-9_-]+$")
ASN_RE = re.compile(r"^(?:as)?\d+$", re.IGNORECASE)
INCLUDE_NAME_RE = re.compile(r"^[a-z0-9._!-]+$")

HEADER = """\
# Google Gemini / AI Studio / NotebookLM / Labs / Code Assist Surge RULE-SET
# Sources:
#   - https://github.com/v2fly/domain-list-community (data/google-deepmind)
#   - custom/extra-rules.list
# Managed automatically by scripts/sync_gemini_rules.py (do not edit by hand).
# Usage: RULE-SET,https://raw.githubusercontent.com/jun9100/gemini-surge-rules/main/Gemini.list,<Policy>
"""

Rule = Tuple[str, str, Tuple[str, ...]]


def normalize_host(raw_host: str) -> str:
    return raw_host.strip().lower().strip(".")


def is_denylisted(rule_type: str, value: str) -> bool:
    if rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}:
        return value.strip(".").lower() in BROAD_DOMAIN_DENYLIST
    if rule_type == "DOMAIN-KEYWORD":
        kw = value.strip().lower()
        if len(kw) < MIN_KEYWORD_LEN or "." in kw:
            return True
        for token in BROAD_KEYWORD_DENYLIST:
            if kw in token or token in kw:
                return True
        for host in BROAD_DOMAIN_DENYLIST:
            if kw in host or host in kw:
                return True
    return False


def validate_rule_value(rule_type: str, value: str) -> Optional[str]:
    if not value:
        return f"{rule_type} 缺少匹配值"
    if rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}:
        if len(value) > 253 or DOMAIN_RE.fullmatch(value) is None:
            return f"域名格式无效：{value!r}"
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            return f"域名不能是纯 IP 地址：{value!r}"
    elif rule_type == "DOMAIN-KEYWORD":
        if len(value) < MIN_KEYWORD_LEN or KEYWORD_RE.fullmatch(value) is None:
            return f"关键词格式无效：{value!r}"
    elif rule_type == "IP-CIDR":
        try:
            ipaddress.IPv4Network(value, strict=False)
        except ValueError:
            return f"IPv4 CIDR 格式无效：{value!r}"
    elif rule_type == "IP-CIDR6":
        try:
            ipaddress.IPv6Network(value, strict=False)
        except ValueError:
            return f"IPv6 CIDR 格式无效：{value!r}"
    elif rule_type == "IP-ASN":
        if ASN_RE.fullmatch(value) is None:
            return f"ASN 格式无效：{value!r}"
    else:
        return f"未知规则类型：{rule_type!r}"
    return None


def fetch_upstream(
    name: str,
    timeout: int = HTTP_TIMEOUT,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> str:
    if (
        name in {".", ".."}
        or INCLUDE_NAME_RE.fullmatch(name) is None
        or name not in SAFE_INCLUDES
    ):
        raise ValueError(f"非法或未在白名单内的上游规则名：{name!r}")
    url = UPSTREAM_BASE + name
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "gemini-surge-rules-sync/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"上游规则文件超出大小上限（>{max_bytes} bytes）：{name!r}")
    return raw.decode("utf-8")


def parse_v2fly_content(
    content: str,
    *,
    source_name: str = PRIMARY_UPSTREAM,
    fetcher=None,
    safe_includes: Optional[Set[str]] = None,
    _visited: Optional[Set[str]] = None,
    _depth: int = 0,
    warnings: Optional[List[str]] = None,
) -> List[Rule]:
    """Parse v2fly domain-list-community syntax into Surge Rule tuples."""
    if safe_includes is None:
        safe_includes = SAFE_INCLUDES
    if _visited is None:
        _visited = {source_name}
    if warnings is None:
        warnings = []

    rules: List[Rule] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        parts = line.split()
        body = parts[0]
        attrs = {tok.lower() for tok in parts[1:] if tok.startswith("@")}
        if "@cn" in attrs:
            continue

        if body.startswith("include:"):
            inc_name = body.split(":", 1)[1].strip()
            if (
                not inc_name
                or inc_name in {".", ".."}
                or INCLUDE_NAME_RE.fullmatch(inc_name) is None
            ):
                warnings.append(f"跳过非法 include：{body!r}")
                continue
            if inc_name not in safe_includes:
                warnings.append(f"跳过未在白名单内的 include：{inc_name!r}")
                continue
            if inc_name in _visited:
                continue
            if _depth >= MAX_INCLUDE_DEPTH:
                warnings.append(f"达到最大 include 深度，跳过：{inc_name!r}")
                continue
            if fetcher is None:
                warnings.append(f"离线模式跳过 include：{inc_name!r}")
                continue
            _visited.add(inc_name)
            inc_content = fetcher(inc_name)
            rules.extend(
                parse_v2fly_content(
                    inc_content,
                    source_name=inc_name,
                    fetcher=fetcher,
                    safe_includes=safe_includes,
                    _visited=_visited,
                    _depth=_depth + 1,
                    warnings=warnings,
                )
            )
            continue

        if body.startswith("regexp:"):
            warnings.append(f"跳过 Surge 不支持的 regexp：{body!r}")
            continue

        if body.startswith("keyword:"):
            warnings.append(f"跳过上游 keyword 规则（防宽泛劫持）：{body!r}")
            continue

        if body.startswith("full:"):
            rule_type = "DOMAIN"
            value = normalize_host(body.split(":", 1)[1])
        elif body.startswith("domain:"):
            rule_type = "DOMAIN-SUFFIX"
            value = normalize_host(body.split(":", 1)[1])
        elif ":" in body:
            warnings.append(f"跳过未知 v2fly 前缀：{body!r}")
            continue
        else:
            rule_type = "DOMAIN-SUFFIX"
            value = normalize_host(body)

        if is_denylisted(rule_type, value):
            warnings.append(f"安全拦截宽泛规则：{rule_type},{value}")
            continue

        err = validate_rule_value(rule_type, value)
        if err:
            warnings.append(f"跳过无效规则（{err}）：{body!r}")
            continue

        rules.append((rule_type, value, ()))

    return rules


def parse_surge_ruleset(content: str) -> Tuple[List[Rule], List[str]]:
    """Parse a Surge RULE-SET text file into Rule tuples and validation errors."""
    rules: List[Rule] = []
    errors: List[str] = []

    for lineno, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue

        upper_line = line.upper()
        if upper_line.startswith("FINAL"):
            errors.append(f"line {lineno}: RULE-SET 不允许出现 FINAL -> {line}")
            continue

        fields = [f.strip() for f in line.split(",")]
        rule_type = fields[0].upper()
        if rule_type not in ALLOWED_PREFIXES:
            errors.append(f"line {lineno}: 未知或不支持的规则类型 {fields[0]!r} -> {line}")
            continue
        if len(fields) < 2 or not fields[1]:
            errors.append(f"line {lineno}: {rule_type} 缺少匹配值 -> {line}")
            continue

        raw_value = fields[1]
        value = raw_value.lower()
        if rule_type in {"DOMAIN", "DOMAIN-SUFFIX"}:
            if raw_value != raw_value.strip("."):
                errors.append(f"line {lineno}: 域名不应包含首尾点号 -> {line}")
                continue
        if fields[0] != rule_type or raw_value != value:
            errors.append(f"line {lineno}: 规则未规范化（前缀大写、值小写） -> {line}")
            continue

        flags = tuple(f.lower() for f in fields[2:])
        if "pre-matching" in flags:
            errors.append(f"line {lineno}: RULE-SET 不允许出现 pre-matching -> {line}")
            continue
        allowed_flags = DOMAIN_FLAGS if rule_type.startswith("DOMAIN") else IP_FLAGS
        bad_flags = [f for f in flags if f not in allowed_flags]
        if bad_flags:
            errors.append(
                f"line {lineno}: RULE-SET 不能写策略名，{rule_type} 只允许 {sorted(allowed_flags)}，发现 {bad_flags!r}"
            )
            continue

        err = validate_rule_value(rule_type, value)
        if err:
            errors.append(f"line {lineno}: {err} -> {line}")
            continue

        if is_denylisted(rule_type, value):
            errors.append(f"line {lineno}: 禁止包含宽泛域名/关键词 -> {line}")
            continue

        rules.append((rule_type, value, flags))

    return rules, errors


def is_subsumed_by_suffix(host: str, suffixes: Set[str], *, allow_equal: bool) -> bool:
    if allow_equal and host in suffixes:
        return True
    idx = host.find(".")
    while idx != -1:
        parent = host[idx + 1 :]
        if parent in suffixes:
            return True
        idx = host.find(".", idx + 1)
    return False


def deduplicate_and_sort(rules: Iterable[Rule]) -> List[Rule]:
    """Deduplicate, prune suffix-subsumed rules, and sort deterministically."""
    unique: Set[Rule] = set()
    for rule_type, value, flags in rules:
        if is_denylisted(rule_type, value):
            continue
        unique.add((rule_type, value, tuple(sorted(set(flags)))))

    suffixes: Set[str] = {
        value for rule_type, value, flags in unique if rule_type == "DOMAIN-SUFFIX" and not flags
    }

    pruned: List[Rule] = []
    for rule_type, value, flags in unique:
        if rule_type == "DOMAIN" and not flags:
            if is_subsumed_by_suffix(value, suffixes, allow_equal=True):
                continue
        elif rule_type == "DOMAIN-SUFFIX" and not flags:
            if is_subsumed_by_suffix(value, suffixes, allow_equal=False):
                continue
        pruned.append((rule_type, value, flags))

    pruned.sort(key=lambda r: (RULE_TYPE_ORDER.get(r[0], 99), r[1], r[2]))
    return pruned


def format_ruleset(rules: Sequence[Rule]) -> str:
    lines = [HEADER.rstrip("\n")]
    for rule_type, value, flags in rules:
        if flags:
            lines.append(f"{rule_type},{value},{','.join(flags)}")
        else:
            lines.append(f"{rule_type},{value}")
    return "\n".join(lines) + "\n"


def host_is_covered(host: str, rules: Sequence[Rule]) -> bool:
    target = normalize_host(host)
    for rule_type, value, _ in rules:
        if rule_type == "DOMAIN" and value == target:
            return True
        if rule_type == "DOMAIN-SUFFIX" and (target == value or target.endswith("." + value)):
            return True
    return False


def validate_ruleset_text(
    content: str,
    *,
    required_hosts: Sequence[str] = REQUIRED_CORE_HOSTS,
) -> List[str]:
    rules, errors = parse_surge_ruleset(content)
    if errors:
        return errors

    canonical = deduplicate_and_sort(rules)
    if len(canonical) != len(rules):
        raw_counts = Counter(rules)
        dups = [r for r, c in raw_counts.items() if c > 1]
        for r in dups:
            errors.append(f"存在重复规则：{r[0]},{r[1]}")
        subsumed = set(rules) - set(canonical)
        for r in sorted(subsumed):
            errors.append(f"存在被 DOMAIN-SUFFIX 覆盖的冗余规则：{r[0]},{r[1]}")

    if rules != canonical:
        errors.append("规则未按规范顺序排列（请重新运行 scripts/sync_gemini_rules.py）")

    expected_text = format_ruleset(canonical)
    if content != expected_text:
        errors.append("文件内容与规范输出不完全一致（头注释或换行有差异）")

    for host in required_hosts:
        if not host_is_covered(host, rules):
            errors.append(f"缺少核心 Gemini 域名覆盖：{host}")

    return errors


def atomic_write_text(path: Path, content: str) -> None:
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def sync_rules(output_path: Path, extra_path: Path, *, fetcher=fetch_upstream) -> Tuple[int, List[str]]:
    warnings: List[str] = []
    upstream_content = fetcher(PRIMARY_UPSTREAM)
    upstream_rules = parse_v2fly_content(
        upstream_content,
        source_name=PRIMARY_UPSTREAM,
        fetcher=fetcher,
        warnings=warnings,
    )

    if not extra_path.exists():
        raise FileNotFoundError(f"找不到补充规则文件：{extra_path}")
    extra_rules, extra_errors = parse_surge_ruleset(
        extra_path.read_text(encoding="utf-8")
    )
    if extra_errors:
        raise ValueError("补充规则校验失败：\n" + "\n".join(extra_errors))

    merged = deduplicate_and_sort([*upstream_rules, *extra_rules])
    rendered = format_ruleset(merged)

    validation_errors = validate_ruleset_text(rendered)
    if validation_errors:
        raise ValueError("生成结果校验失败：\n" + "\n".join(validation_errors))

    atomic_write_text(output_path, rendered)
    return len(merged), warnings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sync or validate Gemini.list")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate existing Gemini.list offline without network access",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--extra", type=Path, default=DEFAULT_EXTRA)
    args = parser.parse_args(argv)

    if args.check:
        if not args.output.exists():
            print(f"✗ 找不到规则集文件：{args.output}", file=sys.stderr)
            return 1
        content = args.output.read_text(encoding="utf-8")
        errors = validate_ruleset_text(content)
        if errors:
            print(f"✗ 校验失败（{len(errors)} 个问题）：", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        rules, _ = parse_surge_ruleset(content)
        counts = Counter(r[0] for r in rules)
        print(f"✓ {args.output.name} 校验通过，共 {len(rules)} 条规则")
        for rtype, num in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  {rtype:<16} {num}")
        return 0

    try:
        count, warnings = sync_rules(args.output, args.extra)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        TimeoutError,
        ValueError,
        FileNotFoundError,
    ) as exc:
        print(f"✗ 同步失败：{exc}", file=sys.stderr)
        return 1

    for warn in warnings:
        print(f"⚠ {warn}", file=sys.stderr)
    print(f"✓ 已生成 {args.output.name}，共 {count} 条规范化规则")
    return 0


if __name__ == "__main__":
    sys.exit(main())
