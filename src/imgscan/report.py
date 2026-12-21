"""Markdown and a figure from the JSON results; nothing here reads an image, so a report can be rebuilt any time."""

from __future__ import annotations

from pathlib import Path
from typing import Any

SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"  # pragma: no cover


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def clean(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def table(head: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(clean(c) for c in r) + " |" for r in rows]
    return out


def render_scan(rep: dict[str, Any], limit: int = 50) -> str:
    img, s = rep["image"], rep["summary"]
    name = ", ".join(img["tags"]) or img["source"]
    os_name = img["os"]["name"] if img["os"] else "unknown operating system"
    lines = [
        f"# {name}",
        "",
        f"{os_name}, {len(img['layers'])} layers, {img['files']:,} files, {size(img['bytes'])}; scanned by {rep['tool']} "
        f"in {rep['seconds']['total']:.2f} s.",
        "",
    ]
    if rep["database"]:
        db = rep["database"]
        lines += [f"OSV database: {db['records']:,} records, last modified {db['modified'][:10] or 'unknown'}.", ""]
    kinds = ", ".join(f"{n} {k}" for k, n in s["packages_by_kind"].items()) or "none"
    sev = ", ".join(f"{n} {k.lower()}" for k, n in s["by_severity"].items() if n) or "none"
    lines += [
        f"**{s['packages']} packages** ({kinds}). **{s['vulnerabilities']} vulnerabilities** in {s['vulnerable_packages']} "
        f"packages ({sev}); {s['fixable']} have a fixed version. **{s['secrets']} secrets** "
        f"({s['secrets_hidden']} in files a later layer deleted). **{len(rep['checks'])} configuration findings.**",
        "",
    ]
    if rep["vulnerabilities"]:
        vs = sorted(rep["vulnerabilities"], key=lambda v: (SEV_ORDER.index(v["severity"]), v["package"], v["key"]))
        lines += ["## Vulnerabilities", ""]
        lines += table(
            ["Severity", "Package", "Installed", "Fixed in", "Vulnerability", "Record"],
            [
                [v["severity"], v["package"], v["version"], v["fixed"] or "not fixed", v["key"], v["id"]]
                for v in vs[:limit]
            ],
        )
        if len(vs) > limit:
            lines += ["", f"... and {len(vs) - limit} more in the JSON report."]
        lines.append("")
    if rep["secrets"]:
        lines += ["## Secrets", ""]
        lines += table(
            ["Severity", "Secret", "File", "Layer", "Line", "Still visible"],
            [
                [
                    x["severity"],
                    x["title"],
                    "/" + x["path"],
                    x["layer"],
                    x["line"],
                    "yes" if x["visible"] else "no, deleted later",
                ]
                for x in rep["secrets"][:limit]
            ],
        )
        lines.append("")
    if rep["checks"]:
        lines += ["## Configuration", ""]
        lines += table(
            ["Id", "Severity", "Finding", "Evidence"],
            [[c["id"], c["severity"], c["title"], "; ".join(c["evidence"][:3])] for c in rep["checks"]],
        )
        lines.append("")
    lines += ["## Layers", ""]
    lines += table(
        ["#", "Created by", "Files", "Size", "Deleted"],
        [
            [la["index"], la["created_by"][:90] or "-", la["files"], size(la["bytes"]), la["deleted"]]
            for la in img["layers"]
        ],
    )
    return "\n".join(lines) + "\n"


def render_measure(m: dict[str, Any]) -> str:
    t = m["totals"]
    v = t["vulnerabilities"]
    tools = ", ".join(f"{k} {val}" for k, val in m["tools"].items())
    lines = [
        "# imgscan, Trivy and Grype on the same images",
        "",
        f"{t['images']} public images scanned on {m['date']} ({m['machine']}); tools: {tools}.",
        "",
    ]
    if m["databases"]:
        lines += ["Databases: " + "; ".join(f"{k}: {val}" for k, val in m["databases"].items()) + ".", ""]
    lines += [
        "## Vulnerabilities (Debian, Ubuntu, Alpine, Python and npm packages)",
        "",
        *table(
            ["", "imgscan", "Trivy", "Grype"],
            [
                ["Findings (package, vulnerability)", f"{v['imgscan']:,}", f"{v['trivy']:,}", f"{v['grype']:,}"],
                ["Shared with imgscan", "-", f"{v['imgscan&trivy']:,}", f"{v['imgscan&grype']:,}"],
                ["Jaccard with imgscan", "-", pct(v["jaccard_imgscan_trivy"]), pct(v["jaccard_imgscan_grype"])],
            ],
        ),
        "",
        f"Trivy and Grype share {v['trivy&grype']:,} findings (Jaccard {pct(v['jaccard_trivy_grype'])}); all three "
        f"agree on {v['all_three']:,}. Out of scope (other package kinds): Trivy {t['out_of_scope']['trivy']:,}, "
        f"Grype {t['out_of_scope']['grype']:,} findings.",
        "",
        "By package kind, imgscan against Trivy:",
        "",
        *table(
            ["Kind", "imgscan", "Trivy", "Both"],
            [[k, a, b, c] for k, (a, b, c) in v["by_kind_vs_trivy"].items()],
        ),
        "",
        "## Packages (imgscan against Trivy's package list)",
        "",
        f"imgscan {t['packages']['imgscan']:,}, Trivy {t['packages']['trivy']:,}; same name and version "
        f"{t['packages']['same_name_and_version']:,}, same name {t['packages']['same_name']:,}.",
        "",
        "## Time",
        "",
        *table(
            ["Tool", "Median per image (s)", "Total (s)"],
            [[k, val["median"], val["total"]] for k, val in t["seconds"].items()],
        ),
        "",
        "## Per image",
        "",
    ]
    rows = []
    for r in m["images"]:
        c = r["compare"]["vulnerabilities"]
        p = r["compare"]["packages"]
        rows.append(
            [
                r["image"] + (" (trap)" if r["trap"] else ""),
                r["os"],
                size(r["size"]),
                f"{p.get('imgscan', '-')}/{p.get('trivy', '-')}",
                c["imgscan"],
                c["trivy"],
                c["grype"],
                c["imgscan&trivy"],
                c["imgscan&grype"],
                r["summary"]["secrets"],
                r["compare"]["secrets"]["trivy"],
                " ".join(f"{k} {r['seconds'].get(k, '-')}" for k in ("imgscan", "trivy", "grype")),
            ]
        )
    lines += table(
        [
            "Image",
            "OS",
            "Size",
            "Packages i/T",
            "imgscan",
            "Trivy",
            "Grype",
            "i&T",
            "i&G",
            "Secrets i",
            "Secrets T",
            "Seconds",
        ],
        rows,
    )
    if m.get("trap"):
        lines += ["", "## Trap image (planted problems)", ""]
        tr = m["trap"]
        trows = []
        for tool, row in tr.items():
            trows.append(
                [
                    tool,
                    "{}/{}".format(*row["vulnerable_packages"]),
                    "{}/{}".format(*row["secrets"]) if "secrets" in row else "not scanned",
                    "{}/{}".format(*row["deleted_secrets"]) if "deleted_secrets" in row else "not scanned",
                    "{}/{}".format(*row["checks"]) if "checks" in row else "-",
                ]
            )
        lines += table(
            ["Tool", "Vulnerable packages", "Secrets", "Secrets in deleted files", "Configuration checks"], trows
        )
    lines += ["", "## Differences, by image", ""]
    for r in m["images"]:
        c = r["compare"]["vulnerabilities"]
        lines += [f"### {r['image']}", ""]
        for tool in ("trivy", "grype"):
            if c[f"only_{tool}"] or c[f"only_imgscan_vs_{tool}"]:
                lines.append(f"- only {tool} ({c[f'only_{tool}_count']}): " + ", ".join(c[f"only_{tool}"]))
                lines.append(
                    f"- only imgscan, not {tool} ({c[f'only_imgscan_vs_{tool}_count']}): "
                    + ", ".join(c[f"only_imgscan_vs_{tool}"])
                )
        p = r["compare"]["packages"]
        if p and (p["only_imgscan"] or p["only_trivy"] or p["version_differs"]):
            lines.append(f"- packages only imgscan ({p['only_imgscan_count']}): " + ", ".join(p["only_imgscan"]))
            lines.append(f"- packages only Trivy ({p['only_trivy_count']}): " + ", ".join(p["only_trivy"]))
            if p["version_differs"]:
                lines.append("- version differs: " + ", ".join(p["version_differs"]))
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def figure(m: dict[str, Any], out: str | Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = [r for r in m["images"] if not r["trap"]]
    names = [r["image"] for r in rows]
    fig, ax = plt.subplots(figsize=(11, max(4, 0.42 * len(rows) + 1.5)))
    ys = list(range(len(rows)))
    h = 0.26
    colors = {"imgscan": "#2a6f97", "trivy": "#e07a5f", "grype": "#81b29a"}
    for i, tool in enumerate(("imgscan", "trivy", "grype")):
        vals = [r["compare"]["vulnerabilities"][tool] for r in rows]
        ax.barh([y + (i - 1) * h for y in ys], vals, height=h, color=colors[tool], label=tool)
    shared = [r["compare"]["vulnerabilities"]["all_three"] for r in rows]
    ax.scatter(shared, ys, marker="|", s=180, color="#222222", label="found by all three", zorder=3)
    ax.set_yticks(ys, names, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("vulnerability findings (package, vulnerability), Debian/Ubuntu/Alpine/Python/npm")
    ax.set_title("Same images, three scanners")
    ax.legend(loc="lower right", fontsize=8)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out, dpi=150, metadata={"Software": None})
    plt.close(fig)
