"""Scan files for leaked credentials."""

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

RULES = [
    ("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe-live-key", "Stripe live secret key", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{24,}\b")),
    ("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("private-key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("generic-secret", "Hard-coded secret", re.compile(
        r"""(?i)(?:\b|_)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['"]([^'"\s]{8,})['"]""")),
]

QUOTED = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{24,})['"]""")
PLACEHOLDERS = re.compile(r"(?i)(example|changeme|your[_-]|xxxx|dummy|placeholder|\$\{|<.*>)")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_BYTES = 2_000_000
ALLOW_MARKER = "leakscan:allow"


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    description: str
    match: str


def shannon_entropy(text):
    """Bits per character; random base64 is around 6, English words around 3-4."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def redact(secret):
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]


def looks_random(candidate):
    if PLACEHOLDERS.search(candidate) or candidate.isdigit():
        return False
    has_mix = sum(bool(re.search(p, candidate)) for p in ("[a-z]", "[A-Z]", "[0-9]")) >= 2
    hex_only = re.fullmatch(r"[0-9a-fA-F]+", candidate) is not None
    threshold = 3.0 if hex_only else 4.5
    return has_mix and shannon_entropy(candidate) >= threshold


def scan_text(text, path="<text>"):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARKER in line:
            continue
        flagged = set()
        for rule, description, pattern in RULES:
            for match in pattern.finditer(line):
                value = match.group(1) if match.groups() else match.group(0)
                if rule == "generic-secret" and PLACEHOLDERS.search(value):
                    continue
                findings.append(Finding(path, number, rule, description, redact(value)))
                flagged.add(value)
        for match in QUOTED.finditer(line):
            value = match.group(1)
            if value not in flagged and not any(value in f for f in flagged) and looks_random(value):
                findings.append(Finding(path, number, "high-entropy", "Random-looking string", redact(value)))
    return findings


def is_binary(path):
    with open(path, "rb") as fh:
        return b"\0" in fh.read(4096)


def load_ignore(root):
    path = Path(root) / ".leakscanignore"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [l.strip() for l in lines if l.strip() and not l.startswith("#")]


def iter_files(paths):
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield path
        elif path.is_dir():
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    yield Path(dirpath) / name


def scan_paths(paths, ignore=()):
    findings = []
    for path in iter_files(paths):
        rel = path.as_posix()
        if any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(path.name, p) for p in ignore):
            continue
        try:
            if path.stat().st_size > MAX_BYTES or is_binary(path):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(scan_text(text, rel))
    return findings


def format_findings(findings):
    if not findings:
        return "No secrets found."
    lines = [f"{f.path}:{f.line}: [{f.rule}] {f.description}: {f.match}" for f in findings]
    lines.append(f"\n{len(findings)} potential secret(s). Remove them, rotate any real ones, "
                 f"or mark false positives with '{ALLOW_MARKER}'.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find leaked credentials in files.")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--stdin-paths", action="store_true", help="read file paths from stdin")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    paths = [l.strip() for l in sys.stdin if l.strip()] if args.stdin_paths else args.paths
    findings = scan_paths(paths, load_ignore("."))
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(format_findings(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
