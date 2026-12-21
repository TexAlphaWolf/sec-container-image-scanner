"""imgscan next to Trivy and Grype: the same image, three reports, put in the same terms.

A vulnerability is identified across tools by its package and by any of its ids: OSV records carry their aliases
(a GHSA id with its CVE, a Debian record with its upstream CVE), Grype lists related ids, Trivy names one id and
sometimes vendor ids. All ids seen together are merged (union-find), so `GHSA-x` in one report and `CVE-y` in
another count as the same finding when any record links them.

Only the package kinds all three read are compared (Debian and Ubuntu packages, Alpine packages, Python, npm);
what Trivy or Grype find elsewhere (Go binaries, Java archives, ...) is counted separately as out of scope.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .inventory import normalise_python

IN_SCOPE = ("deb", "apk", "python", "npm")
TRIVY_KINDS = {
    "debian": "deb",
    "ubuntu": "deb",
    "alpine": "apk",
    "python-pkg": "python",
    "pip": "python",
    "pipenv": "python",
    "poetry": "python",
    "uv": "python",
    "node-pkg": "npm",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
}
GRYPE_KINDS = {"deb": "deb", "apk": "apk", "python": "python", "npm": "npm"}


def name_key(kind: str, name: str) -> str:
    if kind == "python":
        return normalise_python(name)
    return name.lower() if kind == "npm" else name


@dataclass(frozen=True)
class Pkg:
    kind: str
    name: str
    version: str


@dataclass(frozen=True)
class Vuln:
    kind: str
    name: str
    version: str
    ids: frozenset[str]


@dataclass
class Report:
    tool: str
    packages: set[Pkg] | None = None  # None: the tool's report has no package list
    vulns: list[Vuln] = field(default_factory=list)
    other: Counter[str] = field(default_factory=Counter)  # findings on package kinds out of scope
    secrets: list[tuple[str, str]] = field(default_factory=list)  # (rule, path)


# --- readers -----------------------------------------------------------------------------------------------------


def from_imgscan(doc: dict[str, Any]) -> Report:
    r = Report("imgscan", packages=set())
    assert r.packages is not None
    for p in doc["packages"]:
        r.packages.add(Pkg(p["kind"], name_key(p["kind"], p["name"]), p["version"]))
    for v in doc["vulnerabilities"]:
        # one finding per CVE: keep its CVE, and the record's other ids only when the record names a single CVE
        cves = [i for i in v["ids"] if i.startswith("CVE-")]
        extra = {i for i in v["ids"] if not i.startswith("CVE-")} if len(cves) <= 1 else set()
        r.vulns.append(Vuln(v["kind"], name_key(v["kind"], v["package"]), v["version"], frozenset({v["key"], *extra})))
    r.secrets = [(s["rule"], "/" + s["path"].lstrip("/")) for s in doc["secrets"]]
    return r


def _trivy_version(p: dict[str, Any]) -> str:
    v = str(p.get("Version", ""))
    if p.get("Release"):
        v = f"{v}-{p['Release']}"
    if p.get("Epoch"):
        v = f"{p['Epoch']}:{v}"
    return v


def from_trivy(doc: dict[str, Any]) -> Report:
    r = Report("trivy", packages=set())
    assert r.packages is not None
    for res in doc.get("Results") or []:
        kind = TRIVY_KINDS.get(str(res.get("Type", "")), "")
        for p in res.get("Packages") or []:
            if kind:
                r.packages.add(Pkg(kind, name_key(kind, p["Name"]), _trivy_version(p)))
        for v in res.get("Vulnerabilities") or []:
            if not kind:
                r.other[str(res.get("Type", "other"))] += 1
                continue
            ids = {str(v["VulnerabilityID"])}
            r.vulns.append(Vuln(kind, name_key(kind, v["PkgName"]), str(v.get("InstalledVersion", "")), frozenset(ids)))
        for s in res.get("Secrets") or []:
            r.secrets.append((str(s.get("RuleID", "")), "/" + str(res.get("Target", "")).lstrip("/")))
    if not r.packages:
        r.packages = None
    return r


def from_grype(doc: dict[str, Any]) -> Report:
    r = Report("grype")
    for m in doc.get("matches") or []:
        art = m.get("artifact") or {}
        kind = GRYPE_KINDS.get(str(art.get("type", "")), "")
        if not kind:
            r.other[str(art.get("type", "other"))] += 1
            continue
        vuln = m.get("vulnerability") or {}
        ids = {str(vuln.get("id", ""))} | {str(x.get("id", "")) for x in m.get("relatedVulnerabilities") or []}
        r.vulns.append(
            Vuln(kind, name_key(kind, str(art.get("name", ""))), str(art.get("version", "")), frozenset(ids - {""}))
        )
    return r


# --- comparison --------------------------------------------------------------------------------------------------


class Ids:
    """Union-find over vulnerability ids."""

    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, ids: Iterable[str]) -> None:
        ids = list(ids)
        for other in ids[1:]:
            a, b = self.find(ids[0]), self.find(other)
            if a != b:
                self.parent[max(a, b)] = min(a, b)

    def label(self, x: str) -> str:
        """A readable name for x's group: its CVE id when it has one."""
        root = self.find(x)
        members = [k for k in self.parent if self.find(k) == root]
        cves = _cves(members)
        return cves[0] if cves else min(members)


def _cves(ids: Iterable[str]) -> list[str]:
    return sorted(i for i in ids if i.startswith("CVE-"))


def vuln_keys(reports: list[Report]) -> dict[str, set[tuple[str, str, str]]]:
    """For each tool, its findings as (kind, package, vulnerability) with one name per vulnerability across tools.

    Ids are merged only within a finding that names at most one CVE, so two CVEs never become one vulnerability;
    a finding that names several CVEs counts once per CVE."""
    ids = Ids()
    for rep in reports:
        for v in rep.vulns:
            if len(_cves(v.ids)) <= 1:
                ids.union(sorted(v.ids))
    labels: dict[str, str] = {}

    def label(i: str) -> str:
        root = ids.find(i)
        if root not in labels:
            labels[root] = ids.label(i)
        return labels[root]

    out: dict[str, set[tuple[str, str, str]]] = {}
    for rep in reports:
        keys: set[tuple[str, str, str]] = set()
        for v in rep.vulns:
            if not v.ids:
                continue
            for i in _cves(v.ids) or [sorted(v.ids)[0]]:
                keys.add((v.kind, v.name, label(i)))
        out[rep.tool] = keys
    return out


def _examples(items: Iterable[tuple[str, ...]], n: int = 8) -> list[str]:
    return [" ".join(x) for x in sorted(items)[:n]]


def _version_differs(a: set[Pkg], b: set[Pkg]) -> list[str]:
    """Packages both tools list under the same name but with different sets of versions."""
    va: dict[tuple[str, str], set[str]] = {}
    vb: dict[tuple[str, str], set[str]] = {}
    for p in a:
        va.setdefault((p.kind, p.name), set()).add(p.version)
    for p in b:
        vb.setdefault((p.kind, p.name), set()).add(p.version)
    return _examples(
        (k, n, ",".join(sorted(va[(k, n)])), "vs", ",".join(sorted(vb[(k, n)])))
        for k, n in va.keys() & vb.keys()
        if va[(k, n)] != vb[(k, n)]
    )


def compare(ours: Report, others: list[Report]) -> dict[str, Any]:
    reports = [ours, *others]
    keys = vuln_keys(reports)
    out: dict[str, Any] = {"vulnerabilities": {}, "packages": {}, "out_of_scope": {}, "secrets": {}}
    vs = out["vulnerabilities"]
    for rep in reports:
        vs[rep.tool] = len(keys[rep.tool])
        out["out_of_scope"][rep.tool] = dict(rep.other)
        out["secrets"][rep.tool] = len(set(rep.secrets)) if rep.tool != "grype" else None
    a = keys[ours.tool]
    for rep in others:
        b = keys[rep.tool]
        vs[f"imgscan&{rep.tool}"] = len(a & b)
        vs[f"only_imgscan_vs_{rep.tool}"] = _examples(a - b)
        vs[f"only_{rep.tool}"] = _examples(b - a)
        vs[f"only_{rep.tool}_count"] = len(b - a)
        vs[f"only_imgscan_vs_{rep.tool}_count"] = len(a - b)
        by_kind = {}
        for k in IN_SCOPE:
            ak = {x for x in a if x[0] == k}
            bk = {x for x in b if x[0] == k}
            by_kind[k] = [len(ak), len(bk), len(ak & bk)]
        vs[f"by_kind_vs_{rep.tool}"] = by_kind
    if len(others) >= 2:
        sets = [keys[r.tool] for r in reports]
        vs["all_three"] = len(set.intersection(*sets))
        vs[f"{others[0].tool}&{others[1].tool}"] = len(keys[others[0].tool] & keys[others[1].tool])
    for rep in others:
        if ours.packages is not None and rep.packages is not None:
            a_p, b_p = ours.packages, rep.packages
            same_name = {(p.kind, p.name) for p in a_p} & {(p.kind, p.name) for p in b_p}
            out["packages"] = {
                "imgscan": len(a_p),
                rep.tool: len(b_p),
                "same_name_and_version": len(a_p & b_p),
                "same_name": len(same_name),
                "only_imgscan": _examples(
                    (p.kind, p.name, p.version) for p in a_p - b_p if (p.kind, p.name) not in same_name
                ),
                "only_imgscan_count": sum(1 for p in a_p if (p.kind, p.name) not in same_name),
                f"only_{rep.tool}": _examples(
                    (p.kind, p.name, p.version) for p in b_p - a_p if (p.kind, p.name) not in same_name
                ),
                f"only_{rep.tool}_count": sum(1 for p in b_p if (p.kind, p.name) not in same_name),
                "version_differs": _version_differs(a_p, b_p),
            }
    return out


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8-sig") as f:
        doc: dict[str, Any] = json.load(f)
    return doc


_SLUG = re.compile(r"[^a-z0-9.]+")


def slug(image: str) -> str:
    return _SLUG.sub("-", image.lower()).strip("-")
