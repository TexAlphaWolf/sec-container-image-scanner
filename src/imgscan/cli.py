"""Command line: imgscan scan | db | compare | measure | demo | render | cmp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, compare, demo, measure, osv, report, scan, versions
from .image import ImageError


def write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def summary_line(rep: dict[str, Any]) -> str:
    s, img = rep["summary"], rep["image"]
    name = img["tags"][0] if img["tags"] else img["source"]
    os_name = img["os"]["name"] if img["os"] else "unknown OS"
    sev = s["by_severity"]
    return (
        f"{name}: {os_name}, {s['packages']} packages, {s['vulnerabilities']} vulnerabilities "
        f"({sev['CRITICAL']} critical, {sev['HIGH']} high), {s['secrets']} secrets ({s['secrets_hidden']} in deleted files), "
        f"{len(rep['checks'])} configuration findings"
    )


def _progress(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def cmd_scan(a: argparse.Namespace) -> int:
    db = osv.load(a.db, progress=_progress) if a.db else None
    if db is not None:
        print(
            f"OSV database: {db.records:,} records ({', '.join(f'{k} {v:,}' for k, v in sorted(db.ecosystems.items()))})",
            file=sys.stderr,
        )
    failed = False
    for path in a.images:
        rep = scan.scan(path, db, find_secrets=not a.no_secrets, visit_limit=a.max_file_size, all_paths=a.all_paths)
        print(summary_line(rep))
        stem = Path(path).name.removesuffix(".tar")
        if a.json:
            write_json(Path(a.json) if len(a.images) == 1 else Path(a.json) / f"{stem}.json", rep)
        if a.out:
            write_json(Path(a.out) / f"{stem}.json", rep)
            write_text(Path(a.out) / f"{stem}.md", report.render_scan(rep))
        if a.fail_on and scan.at_least(rep, a.fail_on):
            failed = True
    return 1 if failed else 0


def cmd_db(a: argparse.Namespace) -> int:
    db = osv.load(a.folder, progress=_progress)
    print(f"{db.records:,} records, last modified {db.modified[:10] or 'unknown'}")
    releases = db.releases()
    for k, v in sorted(db.ecosystems.items()):
        mine = [r.split(":", 1)[1] for r in releases if r.startswith(k + ":")]
        print(f"  {k}: {v:,} affected packages" + (f" ({', '.join(mine)})" if mine else ""))
    for release in a.release or []:
        s = osv.release_stats(db, release)
        prefixes = ", ".join(f"{k} {v:,}" for k, v in s["prefixes"].items())
        print(
            f"{release}: {s['advisories']:,} advisories on {s['packages']:,} packages; "
            f"{s['unfixed']:,} with no fixed version; records: {prefixes or 'none'}"
        )
    return 0


def cmd_compare(a: argparse.Namespace) -> int:
    ours = compare.from_imgscan(compare.load_json(Path(a.imgscan)))
    others = []
    if a.trivy:
        others.append(compare.from_trivy(compare.load_json(Path(a.trivy))))
    if a.grype:
        others.append(compare.from_grype(compare.load_json(Path(a.grype))))
    if not others:
        raise SystemExit("give --trivy and/or --grype")
    print(json.dumps(compare.compare(ours, others), indent=1))
    return 0


def cmd_measure(a: argparse.Namespace) -> int:
    expected = compare.load_json(Path(a.expected)) if a.expected else None
    m = measure.measure(a.results, expected)
    out = Path(a.out or a.results)
    write_json(out / "measure.json", m)
    write_text(out / "measure.md", report.render_measure(m))
    report.figure(m, out / "measure.png")
    v = m["totals"]["vulnerabilities"]
    print(
        f"{m['totals']['images']} images: imgscan {v['imgscan']:,}, Trivy {v['trivy']:,}, Grype {v['grype']:,} findings; "
        f"imgscan and Trivy share {v['imgscan&trivy']:,} (Jaccard {report.pct(v['jaccard_imgscan_trivy'])}), "
        f"imgscan and Grype {v['imgscan&grype']:,} (Jaccard {report.pct(v['jaccard_imgscan_grype'])})"
    )
    print(f"written: {out / 'measure.json'}, {out / 'measure.md'}, {out / 'measure.png'}")
    return 0


def cmd_demo(a: argparse.Namespace) -> int:
    paths = demo.write(a.folder)
    for k, p in paths.items():
        print(f"{k}: {p}")
    return 0


def cmd_render(a: argparse.Namespace) -> int:
    doc = compare.load_json(Path(a.json))
    text = report.render_measure(doc) if doc.get("kind") == "measure" else report.render_scan(doc)
    if a.output:
        write_text(Path(a.output), text)
    else:
        sys.stdout.write(text)
    return 0


def cmd_cmp(a: argparse.Namespace) -> int:
    r = versions.COMPARATORS[a.scheme](a.a, a.b)
    print(f"{a.a} {'<' if r < 0 else '>' if r > 0 else '='} {a.b}")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="imgscan", description="Container image scanner: packages, OSV vulnerabilities, secrets, configuration."
    )
    p.add_argument("--version", action="version", version=f"imgscan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan images saved with docker save")
    s.add_argument("images", nargs="+", help="image archives (.tar from docker save)")
    s.add_argument(
        "--db", help="OSV database folder (Debian/all.zip, PyPI/all.zip, ...); without it, no vulnerabilities"
    )
    s.add_argument("--json", help="JSON report (a file for one image, a folder for several)")
    s.add_argument("--out", help="folder for <image>.json and <image>.md")
    s.add_argument("--no-secrets", action="store_true", help="skip the secret scan")
    s.add_argument("--all-paths", action="store_true", help="look for secrets in test and example folders too")
    s.add_argument("--max-file-size", type=int, default=1 << 20, help="largest file read for secrets (bytes)")
    s.add_argument(
        "--fail-on", choices=scan.SEVERITIES[:-1], help="exit 1 when anything at this severity or above is found"
    )
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("db", help="load an OSV database folder, build its index and show what it holds")
    s.add_argument("folder")
    s.add_argument("--release", action="append", help="details of one ecosystem, e.g. Debian:11 (repeatable)")
    s.set_defaults(fn=cmd_db)

    s = sub.add_parser("compare", help="compare an imgscan report with Trivy and Grype reports of the same image")
    s.add_argument("imgscan")
    s.add_argument("--trivy")
    s.add_argument("--grype")
    s.set_defaults(fn=cmd_compare)

    s = sub.add_parser("measure", help="summarise a results folder written by tools/run_real.ps1")
    s.add_argument("results")
    s.add_argument("--expected", help="what was planted in the trap image (bench/trap/expected.json)")
    s.add_argument("--out", help="folder for measure.json, measure.md and measure.png (default: the results folder)")
    s.set_defaults(fn=cmd_measure)

    s = sub.add_parser("demo", help="write invented images and an invented OSV database")
    s.add_argument("folder")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("render", help="Markdown from a scan or measure JSON")
    s.add_argument("json")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_render)

    s = sub.add_parser("cmp", help="compare two versions in a package scheme")
    s.add_argument("scheme", choices=sorted(versions.COMPARATORS))
    s.add_argument("a")
    s.add_argument("b")
    s.set_defaults(fn=cmd_cmp)
    return p


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        return int(a.fn(a))
    except (ImageError, FileNotFoundError, versions.BadVersion, KeyError, ValueError) as e:
        print(f"imgscan: {e}", file=sys.stderr)
        return 2
