"""Secrets in image layers: tokens and keys with a recognisable format, in every file of every layer.

A file deleted in a later layer is still inside the image (anyone who pulls it can extract the old layer), so files
are scanned layer by layer and a finding says whether the file is still visible in the final image.

Each rule is a format with a fixed prefix or structure; a quick substring test picks the files worth a regular
expression. Known documentation examples (the example keys in AWS's documentation and similar) are ignored.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    hints: tuple[bytes, ...]  # the file must contain one of these
    pattern: re.Pattern[bytes]
    group: int = 0
    min_entropy: float = 0.0
    path_suffix: str = ""


RULES: tuple[Rule, ...] = (
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        "HIGH",
        (b"AKIA", b"ASIA"),
        re.compile(rb"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b"),
        1,
    ),
    Rule(
        "aws-secret-access-key",
        "AWS secret access key",
        "CRITICAL",
        (b"aws", b"AWS"),
        re.compile(rb"(?i)aws.{0,20}?(?:secret|access).{0,20}?[\"'=: ]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
        1,
        4.0,
    ),
    Rule(
        "github-token",
        "GitHub token",
        "CRITICAL",
        (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"),
        re.compile(rb"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        1,
        3.0,
    ),
    Rule(
        "github-fine-grained-token",
        "GitHub fine-grained token",
        "CRITICAL",
        (b"github_pat_",),
        re.compile(rb"\b(github_pat_[A-Za-z0-9_]{82})\b"),
        1,
    ),
    Rule(
        "gitlab-token",
        "GitLab personal access token",
        "CRITICAL",
        (b"glpat-",),
        re.compile(rb"\b(glpat-[A-Za-z0-9_-]{20})\b"),
        1,
        3.0,
    ),
    Rule(
        "slack-token", "Slack token", "HIGH", (b"xox",), re.compile(rb"\b(xox[baprs]-[0-9]{8,}-[A-Za-z0-9-]{8,})\b"), 1
    ),
    Rule(
        "slack-webhook",
        "Slack webhook URL",
        "MEDIUM",
        (b"hooks.slack.com",),
        re.compile(rb"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"),
        1,
    ),
    Rule(
        "stripe-secret-key",
        "Stripe live secret key",
        "CRITICAL",
        (b"_live_",),
        re.compile(rb"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        1,
        3.0,
    ),
    Rule(
        "google-api-key",
        "Google API key",
        "HIGH",
        (b"AIza",),
        re.compile(rb"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
        1,
        3.0,
    ),
    Rule("npm-token", "npm access token", "CRITICAL", (b"npm_",), re.compile(rb"\b(npm_[A-Za-z0-9]{36})\b"), 1, 3.0),
    Rule(
        "pypi-token",
        "PyPI upload token",
        "CRITICAL",
        (b"pypi-AgE",),
        re.compile(rb"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
        1,
    ),
    Rule(
        "private-key",
        "Private key",
        "HIGH",
        (b"PRIVATE KEY",),
        re.compile(
            rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----\r?\n"
            rb"(?:[A-Za-z0-9-]+: [^\r\n]*\r?\n)*\r?\n?[A-Za-z0-9+/=]{64}"
        ),
        1,
    ),
    Rule(
        "docker-registry-auth",
        "Registry credentials in a Docker config",
        "HIGH",
        (b'"auth"',),
        re.compile(rb'"auth"\s*:\s*"([A-Za-z0-9+/]{8,}={0,2})"'),
        1,
        path_suffix=".docker/config.json",
    ),
)

EXAMPLES = (b"EXAMPLE", b"example", b"XXXXXXXX", b"xxxxxxxx", b"0000000000")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class Secret:
    rule: str
    title: str
    severity: str
    path: str
    layer: int
    line: int
    match: str  # redacted
    visible: bool  # still in the final image (False: deleted or replaced by a later layer, but still in this layer)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def redact(value: bytes) -> str:
    text = value.decode("ascii", "replace")
    return text[:4] + "*" * min(len(text) - 4, 16) if len(text) > 8 else "*" * len(text)


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan(path: str, layer: int, data: bytes) -> list[tuple[Rule, int, bytes]]:
    """(rule, line, matched value) for every secret in one file."""
    if is_binary(data):
        return []
    found: list[tuple[Rule, int, bytes]] = []
    for rule in RULES:
        if rule.path_suffix and not path.endswith(rule.path_suffix):
            continue
        if not any(h in data for h in rule.hints):
            continue
        for m in rule.pattern.finditer(data):
            value = m.group(rule.group)
            if any(x in value for x in EXAMPLES) or entropy(value) < rule.min_entropy:
                continue
            found.append((rule, data.count(b"\n", 0, m.start()) + 1, value))
    return found


TEST_DIRS = frozenset({"test", "tests", "testdata", "__tests__", "fixtures", "examples"})


def is_test_path(path: str) -> bool:
    """Test data and examples shipped with a language or library (Go's crypto tests carry private keys, for one)."""
    parts = path.split("/")
    name = parts[-1]
    return any(p in TEST_DIRS for p in parts[:-1]) or "_test." in name or name.startswith("test_")


class Collector:
    """Gathers secrets while the image is read (`visit` callback), then marks which are still visible.

    Files under test and example folders are skipped unless `all_paths` is set: they are where languages and
    libraries keep their sample keys, and a secret there is almost never a leak."""

    def __init__(self, skip: tuple[str, ...] = (), all_paths: bool = False) -> None:
        self.skip = skip
        self.all_paths = all_paths
        self.raw: list[tuple[Rule, str, int, int, bytes]] = []
        self.files = 0
        self.bytes = 0
        self.test_files = 0

    def visit(self, layer: int, path: str, data: bytes) -> None:
        if self.skip and path.startswith(self.skip):
            return
        if not self.all_paths and is_test_path(path):
            self.test_files += 1
            return
        self.files += 1
        self.bytes += len(data)
        for rule, line, value in scan(path, layer, data):
            self.raw.append((rule, path, layer, line, value))

    def results(self, final_layers: dict[str, int]) -> list[Secret]:
        seen: set[tuple[str, str, int, bytes]] = set()
        out: list[Secret] = []
        for rule, path, layer, line, value in self.raw:
            k = (rule.id, path, layer, value)
            if k in seen:
                continue
            seen.add(k)
            out.append(
                Secret(
                    rule.id,
                    rule.title,
                    rule.severity,
                    path,
                    layer,
                    line,
                    redact(value),
                    final_layers.get(path) == layer,
                )
            )
        return out
