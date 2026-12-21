"""The measurement over many images: imgscan, Trivy and Grype on each, plus the trap image with planted problems.

Input: a results folder written by `tools/run_real.ps1`, with `images.json` (what was scanned, digests, timings,
tool and database versions) and one folder per image holding `imgscan.json`, `trivy.json` and `grype.json`.
"""

from __future__ import annotations

import statistics
from pathlib import Path
from typing import Any

from . import __version__
from .compare import IN_SCOPE, Report, compare, from_grype, from_imgscan, from_trivy, load_json, vuln_keys

FAMILIES = (
    ("aws-secret", "aws-secret"),
    ("aws-access", "aws-key-id"),
    ("github", "github"),
    ("stripe", "stripe"),
    ("slack", "slack"),
    ("private-key", "private-key"),
    ("docker", "docker-auth"),
)


def family(rule: str) -> str:
    r = rule.lower()
    for needle, fam in FAMILIES:
        if needle in r:
            return fam
    return r


def trap_recall(expected: dict[str, Any], reports: dict[str, Report], ours: dict[str, Any]) -> dict[str, Any]:
    """What each tool found of what was planted in the trap image."""
    out: dict[str, Any] = {}
    keys = vuln_keys(list(reports.values()))
    for tool, rep in reports.items():
        row: dict[str, Any] = {}
        found_pkgs = {(k, n) for k, n, _ in keys[tool]}
        planted = [(p["kind"], p["name"]) for p in expected["vulnerable_packages"]]
        row["vulnerable_packages"] = [sum(1 for p in planted if p in found_pkgs), len(planted)]
        if tool != "grype":
            got = {(family(r), p) for r, p in rep.secrets}
            planted_s = [(s["family"], s["path"]) for s in expected["secrets"]]
            row["secrets"] = [sum(1 for s in planted_s if s in got), len(planted_s)]
            hidden = [(s["family"], s["path"]) for s in expected["secrets"] if not s["visible"]]
            row["deleted_secrets"] = [sum(1 for s in hidden if s in got), len(hidden)]
            row["missed_secrets"] = [f"{f} {p}" for f, p in planted_s if (f, p) not in got]
        out[tool] = row
    ids = {c["id"] for c in ours["checks"]}
    out["imgscan"]["checks"] = [sum(1 for c in expected["checks"] if c in ids), len(expected["checks"])]
    out["imgscan"]["missed_checks"] = [c for c in expected["checks"] if c not in ids]
    return out


def measure(root: str | Path, expected: dict[str, Any] | None = None) -> dict[str, Any]:
    root = Path(root)
    meta = load_json(root / "images.json")
    rows: list[dict[str, Any]] = []
    trap: dict[str, Any] | None = None
    skipped: list[dict[str, Any]] = []
    for item in meta["images"]:
        folder = root / item["slug"]
        missing = [t for t in ("imgscan", "trivy", "grype") if not (folder / f"{t}.json").exists()]
        if missing:  # a scanner failed on this image: it is listed, not compared
            skipped.append({"image": item["image"], "missing": missing, "exit_codes": item.get("exit_codes", [])})
            continue
        ours_doc = load_json(folder / "imgscan.json")
        ours = from_imgscan(ours_doc)
        trivy = from_trivy(load_json(folder / "trivy.json"))
        grype = from_grype(load_json(folder / "grype.json"))
        cmp = compare(ours, [trivy, grype])
        row = {
            "image": item["image"],
            "slug": item["slug"],
            "digest": item.get("digest", ""),
            "trap": bool(item.get("trap")),
            "os": (ours_doc["image"].get("os") or {}).get("name", "unknown"),
            "size": item.get("size", ours_doc["image"]["bytes"]),
            "layers": len(ours_doc["image"]["layers"]),
            "seconds": item.get("seconds", {}),
            "imgscan_seconds": ours_doc["seconds"],
            "summary": ours_doc["summary"],
            "compare": cmp,
        }
        rows.append(row)
        if row["trap"] and expected is not None:
            trap = trap_recall(expected, {"imgscan": ours, "trivy": trivy, "grype": grype}, ours_doc)
    return {
        "kind": "measure",
        "version": __version__,
        "tools": meta.get("tools", {}),
        "databases": meta.get("databases", {}),
        "date": meta.get("date", ""),
        "machine": meta.get("machine", ""),
        "images": rows,
        "skipped": skipped,
        "totals": totals([r for r in rows if not r["trap"]]),
        "trap": trap,
    }


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def totals(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def s(key: str) -> int:
        return sum(int(r["compare"]["vulnerabilities"].get(key, 0)) for r in rows)

    ours, trivy, grype = s("imgscan"), s("trivy"), s("grype")
    both_t, both_g, tg, all3 = s("imgscan&trivy"), s("imgscan&grype"), s("trivy&grype"), s("all_three")
    pk = [r["compare"]["packages"] for r in rows if r["compare"]["packages"]]
    by_kind: dict[str, list[int]] = {k: [0, 0, 0] for k in IN_SCOPE}
    for r in rows:
        for k, (a, b, c) in r["compare"]["vulnerabilities"]["by_kind_vs_trivy"].items():
            by_kind[k] = [by_kind[k][0] + a, by_kind[k][1] + b, by_kind[k][2] + c]
    times = {
        t: [float(r["seconds"].get(t, 0)) for r in rows if r["seconds"].get(t)] for t in ("imgscan", "trivy", "grype")
    }
    out_scope = {}
    for t in ("trivy", "grype"):
        out_scope[t] = sum(sum(r["compare"]["out_of_scope"][t].values()) for r in rows)
    return {
        "images": len(rows),
        "packages": {
            "imgscan": sum(p["imgscan"] for p in pk),
            "trivy": sum(p["trivy"] for p in pk),
            "same_name_and_version": sum(p["same_name_and_version"] for p in pk),
            "same_name": sum(p["same_name"] for p in pk),
        },
        "vulnerabilities": {
            "imgscan": ours,
            "trivy": trivy,
            "grype": grype,
            "imgscan&trivy": both_t,
            "imgscan&grype": both_g,
            "trivy&grype": tg,
            "all_three": all3,
            "jaccard_imgscan_trivy": _ratio(both_t, ours + trivy - both_t),
            "jaccard_imgscan_grype": _ratio(both_g, ours + grype - both_g),
            "jaccard_trivy_grype": _ratio(tg, trivy + grype - tg),
            "by_kind_vs_trivy": by_kind,
        },
        "out_of_scope": out_scope,
        "seconds": {
            t: {"median": round(statistics.median(v), 2), "total": round(sum(v), 1)} for t, v in times.items() if v
        },
    }
