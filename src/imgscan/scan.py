"""One image, end to end: read it, list what is installed, match the advisories, look for secrets and risky settings."""

from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__, checks, image, inventory, osv, secrets

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def scan(
    path: str | Path,
    db: osv.Database | None,
    find_secrets: bool = True,
    visit_limit: int = 1 << 20,
    all_paths: bool = False,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    collector = secrets.Collector(all_paths=all_paths)
    img = image.read(
        path, keep=inventory.wanted, visit=collector.visit if find_secrets else None, visit_limit=visit_limit
    )
    t_read = time.perf_counter()
    os_ = inventory.detect_os(img)
    pkgs = inventory.packages(img)
    findings: list[osv.Finding] = []
    invalid = 0
    if db is not None:
        findings, invalid = osv.match(db, pkgs, os_.ecosystems if os_ else ())
    t_match = time.perf_counter()
    final_layers = {p: e.layer for p, e in img.files.items() if e.kind == "file"}
    found = collector.results(final_layers)
    risky = checks.run(img, found)
    t_end = time.perf_counter()

    kinds = Counter(p.kind for p in pkgs)
    by_sev = Counter(f.severity for f in findings)
    return {
        "kind": "scan",
        "tool": f"imgscan {__version__}",
        "image": {
            "source": Path(path).name,
            "tags": img.tags,
            "config_digest": img.config_digest,
            "os": {"id": os_.id, "version": os_.version, "name": os_.name} if os_ else None,
            "ecosystems": list(os_.ecosystems) if os_ else [],
            "architecture": img.config.get("architecture", ""),
            "created": img.config.get("created", ""),
            "layers": [
                {
                    "index": la.index,
                    "digest": la.digest,
                    "created_by": la.created_by[:300],
                    "files": la.files,
                    "bytes": la.bytes,
                    "deleted": la.deleted,
                }
                for la in img.layers
            ],
            "files": sum(1 for e in img.files.values() if e.kind == "file"),
            "bytes": img.size,
        },
        "database": {"source": db.source, "records": db.records, "modified": db.modified, "ecosystems": db.ecosystems}
        if db
        else None,
        "packages": [p.as_dict() for p in pkgs],
        "vulnerabilities": [f.as_dict() for f in findings],
        "secrets": [s.as_dict() for s in found],
        "checks": [c.as_dict() for c in risky],
        "summary": {
            "packages": len(pkgs),
            "packages_by_kind": dict(sorted(kinds.items())),
            "vulnerabilities": len(findings),
            "vulnerable_packages": len({(f.package, f.version) for f in findings}),
            "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
            "fixable": sum(1 for f in findings if f.fixed),
            "invalid_versions": invalid,
            "os_advisories": None if db is None or not os_ else any(db.has(e) for e in os_.ecosystems),
            "secrets": len(found),
            "secrets_hidden": sum(1 for s in found if not s.visible),
            "checks": [c.id for c in risky],
            "scanned_files": collector.files,
            "skipped_test_files": collector.test_files,
            "scanned_bytes": collector.bytes,
        },
        "seconds": {
            "read": round(t_read - t0, 3),
            "match": round(t_match - t_read, 3),
            "total": round(t_end - t0, 3),
        },
    }


def worst(report: dict[str, Any]) -> str | None:
    """The highest severity among vulnerabilities, secrets and checks (None: nothing found)."""
    present = {v["severity"] for v in report["vulnerabilities"]}
    present |= {s["severity"] for s in report["secrets"]}
    present |= {c["severity"] for c in report["checks"]}
    for s in SEVERITIES:
        if s in present:
            return s
    return None


def at_least(report: dict[str, Any], threshold: str) -> bool:
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    w = worst(report)
    return w is not None and w != "UNKNOWN" and rank[w] <= rank[threshold]
