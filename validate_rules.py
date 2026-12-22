#!/usr/bin/env python3
"""
Snort 3 Local Rules Syntax Validator (stdlib-only)
Author: Mathesh T
"""
import argparse
import re
import sys
from pathlib import Path
from typing import List, Set, Tuple

VALID_ACTIONS = {"alert", "log", "pass", "drop", "reject", "sdrop", "block"}
VALID_PROTOS = {"ip", "icmp", "tcp", "udp", "http", "dns", "tls", "ftp", "ssh"}
HEADER_RE = re.compile(
    r"^(?P<action>\S+)\s+(?P<proto>\S+)\s+\S+\s+\S+\s+(?:->|<>)\s+\S+\s+\S+\s*\((?P<opts>.*)\)\s*$"
)
MSG_RE = re.compile(r'\bmsg\s*:\s*"[^"]+"\s*;')
SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
REV_RE = re.compile(r"\brev\s*:\s*(\d+)\s*;")


def validate_rules(content: str) -> Tuple[bool, List[str], int]:
    """Validate Snort rules text. Returns (is_valid, errors, rule_count)."""
    errors: List[str] = []
    seen_sids: Set[int] = set()
    rule_count = 0

    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        rule_count += 1
        match = HEADER_RE.match(line)
        if not match:
            errors.append(f"Line {lineno}: invalid Snort rule header or unbalanced parentheses")
            continue

        action = match.group("action").lower()
        proto = match.group("proto").lower()
        opts = match.group("opts")

        if action not in VALID_ACTIONS:
            errors.append(f"Line {lineno}: unsupported action '{action}'")
        if proto not in VALID_PROTOS:
            errors.append(f"Line {lineno}: unsupported protocol '{proto}'")
        if not MSG_RE.search(opts):
            errors.append(f"Line {lineno}: missing quoted msg option")

        sid_match = SID_RE.search(opts)
        if not sid_match:
            errors.append(f"Line {lineno}: missing numeric sid option")
        else:
            sid = int(sid_match.group(1))
            if sid < 1:
                errors.append(f"Line {lineno}: sid must be positive ({sid})")
            elif sid in seen_sids:
                errors.append(f"Line {lineno}: duplicate sid {sid}")
            seen_sids.add(sid)

        rev_match = REV_RE.search(opts)
        if not rev_match or int(rev_match.group(1)) < 1:
            errors.append(f"Line {lineno}: missing or non-positive rev option")

    if rule_count == 0:
        errors.append("No active Snort rules found")

    return len(errors) == 0, errors, rule_count


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate Snort local.rules syntax.")
    parser.add_argument("path", nargs="?", default="local.rules", help="Path to Snort rules file.")
    args = parser.parse_args(argv)

    rules_path = Path(args.path)
    if not rules_path.is_file():
        print(f"[!] Rules file not found: {rules_path}", file=sys.stderr)
        return 2

    ok, errors, count = validate_rules(rules_path.read_text(encoding="utf-8"))
    if ok:
        print(f"[+] VALID: {rules_path} ({count} rules)")
        return 0

    print(f"[!] INVALID: {rules_path}", file=sys.stderr)
    for err in errors:
        print(f"    - {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
