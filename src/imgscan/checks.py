"""Risky configuration, read from the image config, its build history and the merged file system."""

from __future__ import annotations

import re
import stat
from dataclasses import asdict, dataclass, field
from typing import Any

from .image import Image
from .secrets import Secret


@dataclass
class Check:
    id: str
    title: str
    severity: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


SECRET_NAME = re.compile(r"(?i)(pass(?:word|wd)?|secret|token|api_?key|private_?key|credential|access_?key)")
SECRET_ASSIGN = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)[A-Z0-9_]*)=(\S+)"
)
PIPE_TO_SHELL = re.compile(r"(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
REMOTE_ADD = re.compile(r"^\s*ADD\s+(?:--\S+\s+)*https?://", re.IGNORECASE)
SENSITIVE_PORTS = {"22": "SSH", "23": "Telnet", "2375": "Docker API without TLS", "3389": "RDP", "5900": "VNC"}
CACHES = (
    ("var/lib/apt/lists/", "apt package lists"),
    ("var/cache/apt/archives/", "apt downloaded packages"),
    ("var/cache/apk/", "apk cache"),
    ("root/.cache/pip/", "pip cache"),
    ("root/.npm/_cacache/", "npm cache"),
)
PLACEHOLDER = re.compile(r"^(?:\$\{?\w+\}?|<[^>]*>|changeme|\*+|x+|)$", re.IGNORECASE)
MAX_EVIDENCE = 20


def _limited(items: list[str]) -> list[str]:
    if len(items) <= MAX_EVIDENCE:
        return items
    return [*items[:MAX_EVIDENCE], f"... and {len(items) - MAX_EVIDENCE} more"]


def _history_line(created_by: str) -> str:
    text = re.sub(r"^/bin/sh -c (#\(nop\)\s*)?", "", created_by.strip())
    return text if len(text) <= 160 else text[:157] + "..."


def run(img: Image, secrets: list[Secret]) -> list[Check]:
    cfg = img.config.get("config") or {}
    history = [str(h.get("created_by", "")) for h in img.config.get("history", [])]
    out: list[Check] = []

    user = str(cfg.get("User") or "")
    if user.split(":")[0] in ("", "0", "root"):
        out.append(Check("IS001", "Runs as root", "MEDIUM", [f"User is {user!r}" if user else "no USER is set"]))

    env_hits = []
    for item in cfg.get("Env") or []:
        name, _, value = str(item).partition("=")
        if SECRET_NAME.search(name) and value and not PLACEHOLDER.match(value) and not value.startswith("/"):
            env_hits.append(f"{name} is set in the image environment")
    if env_hits:
        out.append(Check("IS002", "Secret-like value in an environment variable", "HIGH", env_hits))

    hist_hits = []
    for h in history:
        for m in SECRET_ASSIGN.finditer(h):
            if not PLACEHOLDER.match(m.group(2).strip("\"'")):
                hist_hits.append(f"{m.group(1)}=... in: {_history_line(h)}")
    if hist_hits:
        out.append(Check("IS003", "Secret-like value in the build history", "HIGH", _limited(hist_hits)))

    adds = [_history_line(h) for h in history if REMOTE_ADD.match(_history_line(h))]
    if adds:
        out.append(Check("IS004", "ADD downloads from a URL", "LOW", adds))

    pipes = [_history_line(h) for h in history if PIPE_TO_SHELL.search(h)]
    if pipes:
        out.append(Check("IS005", "Script downloaded and piped to a shell", "MEDIUM", pipes))

    ports = []
    for p in cfg.get("ExposedPorts") or {}:
        num = str(p).split("/")[0]
        if num in SENSITIVE_PORTS:
            ports.append(f"{p} ({SENSITIVE_PORTS[num]})")
    if ports:
        out.append(Check("IS006", "Sensitive port exposed", "MEDIUM", ports))

    if not cfg.get("Healthcheck"):
        out.append(Check("IS007", "No HEALTHCHECK", "LOW", ["the image defines no health check"]))

    setuid = sorted(
        f"/{e.path} ({'setuid' if e.mode & stat.S_ISUID else 'setgid'})"
        for e in img.files.values()
        if e.kind == "file" and e.mode & (stat.S_ISUID | stat.S_ISGID)
    )
    if setuid:
        out.append(Check("IS008", "Setuid or setgid files", "LOW", _limited(setuid)))

    writable = sorted(
        f"/{e.path}"
        for e in img.files.values()
        if e.kind in ("file", "dir") and e.mode & stat.S_IWOTH and not (e.kind == "dir" and e.mode & stat.S_ISVTX)
    )
    if writable:
        out.append(Check("IS009", "World-writable files or folders", "MEDIUM", _limited(writable)))

    caches = []
    for prefix, what in CACHES:
        sizes = [e.size for p, e in img.files.items() if p.startswith(prefix) and e.kind == "file"]
        if sizes and sum(sizes) > 0:
            caches.append(f"/{prefix} ({what}): {len(sizes)} files, {sum(sizes):,} bytes")
    if caches:
        out.append(Check("IS010", "Package manager cache left in the image", "LOW", caches))

    hidden = sorted({f"/{s.path} (layer {s.layer}): {s.title}" for s in secrets if not s.visible})
    if hidden:
        out.append(Check("IS011", "Secret in a file deleted by a later layer", "HIGH", _limited(hidden)))
    return out
