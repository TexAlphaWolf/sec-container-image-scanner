"""README and docs quote measured results: the numbers are checked against docs/results."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from imgscan import __version__, report

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
RESULTS = DOCS / "results"
README = (ROOT / "README.md").read_text(encoding="utf-8")
ANALYSIS = (DOCS / "analysis.md").read_text(encoding="utf-8")


def load(name: str) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((RESULTS / name).read_text(encoding="utf-8-sig"))
    return doc


M = load("measure.json")


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%"


def test_reports_are_rendered_from_their_json() -> None:
    assert report.render_measure(M) == (RESULTS / "measure.md").read_text(encoding="utf-8")
    assert report.render_scan(load("trap.json")) == (RESULTS / "trap.md").read_text(encoding="utf-8")


def test_totals_quoted_in_readme_and_analysis() -> None:
    v = M["totals"]["vulnerabilities"]
    for text in (README, ANALYSIS):
        for n in (v["imgscan"], v["trivy"], v["grype"], v["imgscan&trivy"], v["imgscan&grype"]):
            assert f"{n:,}" in text
        assert report.pct(v["jaccard_imgscan_trivy"]) in text and report.pct(v["jaccard_imgscan_grype"]) in text
    assert f"{v['trivy&grype']:,} findings (Jaccard {report.pct(v['jaccard_trivy_grype'])})" in ANALYSIS
    assert f"all three agree on {v['all_three']:,}" in ANALYSIS
    p = M["totals"]["packages"]
    assert f"{p['imgscan']:,} ({p['same_name_and_version']:,} same) | {p['trivy']:,}" in README
    s = M["totals"]["seconds"]
    assert f"| {s['imgscan']['median']} s | {s['trivy']['median']} s | {s['grype']['median']} s |" in README
    for tool in ("imgscan", "trivy", "grype"):
        assert f"| {s[tool]['median']} s | {s[tool]['total']} s |" in ANALYSIS
    for kind, (a, b, c) in v["by_kind_vs_trivy"].items():
        assert f"| {a:,} | {b:,} | {c:,} |" in ANALYSIS, kind
    assert f"Trivy reports {M['totals']['out_of_scope']['trivy']:,} findings" in ANALYSIS
    assert f"and\\nGrype {M['totals']['out_of_scope']['grype']}" in ANALYSIS.replace("and\nGrype", "and\\nGrype")


def test_without_debian_11() -> None:
    rows = [r for r in M["images"] if not r["trap"] and "bullseye" not in r["os"]]
    assert len(rows) == 18

    def s(k: str) -> int:
        return sum(r["compare"]["vulnerabilities"][k] for r in rows)

    i, t, g, it, ig, tg = s("imgscan"), s("trivy"), s("grype"), s("imgscan&trivy"), s("imgscan&grype"), s("trivy&grype")
    assert f"| {i:,} | {t:,} | {g:,} |" in ANALYSIS
    for a, b, both in ((i, t, it), (i, g, ig), (t, g, tg)):
        share = pct(both, a + b - both)
        assert share in README and share in ANALYSIS
    deb11 = [r for r in M["images"] if "bullseye" in r["os"]]
    assert [r["image"] for r in deb11] == ["debian:11-slim", "nginx:1.24"]
    slim, nginx = (r["compare"]["vulnerabilities"] for r in deb11)
    assert slim["imgscan"] == 0 and f"reports {slim['trivy']} findings and Grype {slim['grype']}" in ANALYSIS
    assert nginx["imgscan"] == nginx["imgscan&trivy"] == 234
    assert f"Trivy reports {nginx['trivy']:,},\nGrype {nginx['grype']}" in ANALYSIS


def test_trap_and_measure_line() -> None:
    tr = M["trap"]
    assert tr["imgscan"]["secrets"] == [7, 7] and tr["imgscan"]["deleted_secrets"] == [3, 3]
    assert tr["imgscan"]["checks"] == [9, 9] and tr["imgscan"]["vulnerable_packages"] == [3, 3]
    assert tr["trivy"]["secrets"] == [6, 7] and tr["trivy"]["missed_secrets"] == [
        "docker-auth /root/.docker/config.json"
    ]
    assert tr["grype"]["vulnerable_packages"] == [3, 3]
    v = M["totals"]["vulnerabilities"]
    line = (
        f"{M['totals']['images']} images: imgscan {v['imgscan']:,}, Trivy {v['trivy']:,}, Grype {v['grype']:,} findings; "
        f"imgscan and Trivy share {v['imgscan&trivy']:,} (Jaccard {report.pct(v['jaccard_imgscan_trivy'])}), "
        f"imgscan and Grype {v['imgscan&grype']:,} (Jaccard {report.pct(v['jaccard_imgscan_grype'])})"
    )
    assert line in README
    assert M["tools"] == {"imgscan": __version__, "trivy": "0.77.0", "grype": "0.124.0"}
    assert f"Trivy {M['tools']['trivy']}, Grype {M['tools']['grype']}" in README


def test_links_point_to_files() -> None:
    for page in [ROOT / "README.md", *DOCS.glob("*.md")]:
        for target in re.findall(r"\]\(([^)#]+)\)", page.read_text(encoding="utf-8")):
            if not target.startswith(("http://", "https://")):
                assert (page.parent / target).exists(), f"{page.name}: {target}"


def test_figure_and_versions() -> None:
    assert (DOCS / "measure.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    images = load("images.json")
    assert len(images["images"]) == 21 and all(i["digest"] or i["trap"] for i in images["images"])
