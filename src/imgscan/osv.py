"""Known vulnerabilities from OSV (https://osv.dev), matched against the inventory.

The database is OSV's own export: one `all.zip` per ecosystem (`Debian/all.zip`, `Alpine/all.zip`, `Ubuntu/all.zip`,
`PyPI/all.zip`, `npm/all.zip`), or a folder of OSV JSON files. Loading the zips takes a while, so the parts this
scanner needs are written once to an `index` folder next to them (one file per ecosystem, loaded only when an image
needs it) and reused while the zips do not change.

A package version is affected when it falls inside one of the record's ranges for that ecosystem and package name
(the OSV rules: `introduced` opens a range, `fixed` closes it before the fixed version, `last_affected` closes it after),
or when it is listed in `versions`.
"""

from __future__ import annotations

import gzip
import json
import math
import shutil
import zipfile
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import cmp_to_key
from pathlib import Path
from typing import Any

from .inventory import Package, normalise_python
from .versions import COMPARATORS, BadVersion

INDEX = "index"  # folder of the index: meta.json and one shard per ecosystem
INDEX_FORMAT = 3


LANGUAGE = {"python": ("PyPI",), "npm": ("npm",)}


def scheme(ecosystem: str) -> str | None:
    base = ecosystem.split(":")[0]
    return {"Debian": "dpkg", "Ubuntu": "dpkg", "Alpine": "apk", "PyPI": "pep440", "npm": "semver"}.get(base)


def name_key(ecosystem: str, name: str) -> str:
    return normalise_python(name) if ecosystem == "PyPI" else name


def shard_file(ecosystem: str) -> str:
    return ecosystem.replace(":", "_").replace("/", "_") + ".jsonl.gz"


@dataclass(frozen=True)
class Affected:
    id: str
    ids: tuple[str, ...]  # the record id, its aliases and upstream ids
    summary: str
    severity: str
    ranges: tuple[tuple[tuple[str, str], ...], ...]  # each range: (event, version) pairs
    versions: frozenset[str]

    def to_list(self) -> list[Any]:
        return [
            self.id,
            list(self.ids),
            self.summary,
            self.severity,
            [list(map(list, r)) for r in self.ranges],
            sorted(self.versions),
        ]

    @classmethod
    def from_list(cls, x: list[Any]) -> Affected:
        i, ids, s, sev, rs, vs = x
        return cls(i, tuple(ids), s, sev, tuple(tuple((e, v) for e, v in r) for r in rs), frozenset(vs))


@dataclass
class Database:
    """Advisories by ecosystem (`Debian:12`, `PyPI`, ...) and package name. Read from an index, an ecosystem is
    loaded the first time a package of it is looked up, so a Debian 12 image never loads Ubuntu's advisories."""

    shards: dict[str, dict[str, list[Affected]]] = field(default_factory=dict)
    records: int = 0
    ecosystems: dict[str, int] = field(default_factory=dict)
    source: str = ""
    modified: str = ""
    index: Path | None = None
    available: frozenset[str] = frozenset()
    loaded: dict[str, set[str]] = field(default_factory=dict)  # names read from each index shard so far

    def add(self, rec: dict[str, Any]) -> None:
        if rec.get("withdrawn"):
            return
        self.records += 1
        self.modified = max(self.modified, str(rec.get("modified", "")))
        for eco, name, entry in entries(rec):
            self.shards.setdefault(eco, {}).setdefault(name, []).append(entry)
            base = eco.split(":")[0]
            self.ecosystems[base] = self.ecosystems.get(base, 0) + 1

    def has(self, ecosystem: str) -> bool:
        """Whether the database has any advisory for this ecosystem (OSV drops releases at their end of life)."""
        return ecosystem in self.available or (ecosystem in self.shards and bool(self.shards[ecosystem]))

    def releases(self) -> list[str]:
        return sorted(self.available | {k for k, v in self.shards.items() if v})

    def prefetch(self, ecosystem: str, names: Iterable[str]) -> None:
        """Read the advisories of these packages from the index, in one pass over the shard. Only the lines of the
        wanted packages are parsed: an image has a few hundred packages, an Ubuntu shard has advisories for
        thousands."""
        if self.index is None or ecosystem not in self.available:
            return
        seen = self.loaded.setdefault(ecosystem, set())
        missing = {name_key(ecosystem, n) for n in names} - seen
        if not missing:
            return
        shard = self.shards.setdefault(ecosystem, {})
        with gzip.open(self.index / shard_file(ecosystem), "rt", encoding="utf-8") as f:
            for line in f:
                end = line.find('"', 2)
                pkg = line[2:end]
                if "\\" in pkg:  # an escaped name: parse it properly
                    pkg = json.loads(line)[0]
                if pkg in missing:
                    shard.setdefault(pkg, []).append(Affected.from_list(json.loads(line)[1]))
        seen |= missing

    def candidates(self, ecosystem: str, name: str) -> list[Affected]:
        self.prefetch(ecosystem, [name])
        return self.shards.get(ecosystem, {}).get(name_key(ecosystem, name), [])


def release_stats(db: Database, ecosystem: str) -> dict[str, Any]:
    """How many advisories one ecosystem has, how many have no fixed version, and which kinds of records."""
    if db.index is not None and ecosystem in db.available:
        names: set[str] = set()
        with gzip.open(db.index / shard_file(ecosystem), "rt", encoding="utf-8") as f:
            for line in f:
                names.add(json.loads(line)[0])
        db.prefetch(ecosystem, names)
    shard = db.shards.get(ecosystem, {})
    advisories = [a for v in shard.values() for a in v]
    prefixes = Counter(a.id.split("-")[0] for a in advisories)
    unfixed = sum(1 for a in advisories if not any(k == "fixed" for r in a.ranges for k, _ in r))
    return {
        "packages": len(shard),
        "advisories": len(advisories),
        "unfixed": unfixed,
        "prefixes": dict(prefixes.most_common()),
    }


def entries(rec: dict[str, Any]) -> Iterator[tuple[str, str, Affected]]:
    """(ecosystem, package name, advisory) for each package of an OSV record this scanner can match.

    The explicit `versions` list is kept only when the record has no ECOSYSTEM or SEMVER range for that package: OSV
    enumerates every affected version next to the ranges for some ecosystems (Ubuntu's export is mostly that), and the
    ranges already say the same thing."""
    ids = tuple(dict.fromkeys([rec["id"], *rec.get("aliases", []), *rec.get("upstream", [])]))
    sev = severity(rec)
    summary = str(rec.get("summary", ""))[:200]
    for aff in rec.get("affected", []):
        pkg = aff.get("package") or {}
        eco, name = pkg.get("ecosystem", ""), pkg.get("name", "")
        if not eco or not name or scheme(eco) is None:
            continue
        ranges = tuple(
            tuple((k, str(v)) for ev in r.get("events", []) for k, v in ev.items())
            for r in aff.get("ranges", [])
            if r.get("type") in ("ECOSYSTEM", "SEMVER") and r.get("events")
        )
        versions = frozenset() if ranges else frozenset(map(str, aff.get("versions", [])))
        yield eco, name_key(eco, name), Affected(rec["id"], ids, summary, sev, ranges, versions)


def build_index(root: Path, folder: Path, progress: Any = None) -> None:
    """Write the index in one pass over the records, one compressed shard per ecosystem, without holding the
    database in memory (OSV's Ubuntu export alone is close to 1 GB compressed)."""
    tmp = folder.with_name(folder.name + ".tmp")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir()
    writers: dict[str, Any] = {}
    records, modified, counts = 0, "", Counter[str]()
    current = ""
    try:
        for source, rec in _records(root, with_source=True):
            if progress is not None and source != current:
                if current:
                    progress(f"  {current}: {records:,} records so far")
                current = source
            if rec.get("withdrawn"):
                continue
            records += 1
            modified = max(modified, str(rec.get("modified", "")))
            for eco, name, entry in entries(rec):
                w = writers.get(eco)
                if w is None:
                    w = writers[eco] = gzip.open(tmp / shard_file(eco), "wt", encoding="utf-8", compresslevel=5)  # noqa: SIM115 - closed below
                w.write(json.dumps([name, entry.to_list()], separators=(",", ":")) + "\n")
                counts[eco.split(":")[0]] += 1
    finally:
        for w in writers.values():
            w.close()
    meta = {
        "format": INDEX_FORMAT,
        "records": records,
        "ecosystems": dict(sorted(counts.items())),
        "modified": modified,
        "shards": sorted(writers),
    }
    (tmp / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    if folder.exists():
        shutil.rmtree(folder) if folder.is_dir() else folder.unlink()
    tmp.rename(folder)
    if progress is not None and current:
        progress(f"  {current}: {records:,} records in all")


def _records(root: Path, with_source: bool = False) -> Iterator[Any]:
    for z in sorted(root.glob("*/all.zip")):
        with zipfile.ZipFile(z) as zf:
            for name in zf.namelist():
                if name.endswith(".json"):
                    rec = json.loads(zf.read(name))
                    yield (z.parent.name, rec) if with_source else rec
    for f in sorted(root.rglob("*.json")):
        if f.parent.name in (INDEX, INDEX + ".tmp"):
            continue
        doc = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "id" in doc:
            yield (f.parent.name, doc) if with_source else doc


def _from_index(root: Path) -> Database | None:
    meta_file = root / INDEX / "meta.json"
    zips = list(root.glob("*/all.zip"))
    if not zips or not meta_file.exists() or meta_file.stat().st_mtime < max(z.stat().st_mtime for z in zips):
        return None
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    if meta.get("format") != INDEX_FORMAT:
        return None
    return Database(
        records=meta["records"],
        ecosystems=meta["ecosystems"],
        modified=meta["modified"],
        source=str(root),
        index=root / INDEX,
        available=frozenset(meta["shards"]),
    )


def load(root: str | Path, use_index: bool = True, progress: Any = None) -> Database:
    """The database in `root`: from its index when the index is newer than every zip; else the index is built first
    (when the folder holds zips and is writable); else everything is read into memory."""
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"no OSV database folder at {root}")
    if use_index:
        db = _from_index(root)
        if db is not None:
            return db
        if any(root.glob("*/all.zip")):
            try:
                build_index(root, root / INDEX, progress)
            except OSError:  # a read-only mount: read without an index
                pass
            else:
                db = _from_index(root)
                if db is not None:
                    return db
    db = Database(source=str(root))
    for rec in _records(root):
        db.add(rec)
    return db


# --- matching ----------------------------------------------------------------------------------------------------


def _sorted_events(events: Iterable[tuple[str, str]], cmp: Any) -> list[tuple[str, str]]:
    def key(a: tuple[str, str], b: tuple[str, str]) -> int:
        if a[1] == b[1]:
            return 0
        if a[1] == "0":
            return -1
        if b[1] == "0":
            return 1
        r: int = cmp(a[1], b[1])
        return r

    return sorted(events, key=cmp_to_key(key))


def affected_by(version: str, a: Affected, compare: Any) -> tuple[bool, str]:
    """(affected, the first fixed version after it, or '')."""
    fixed_after: list[str] = []
    for r in a.ranges:
        try:
            events = _sorted_events(r, compare)
            hit = False
            for kind, v in events:
                if kind == "introduced":
                    if v == "0" or compare(version, v) >= 0:
                        hit = True
                elif kind == "fixed":
                    if compare(version, v) >= 0:
                        hit = False
                elif kind == "last_affected":
                    if compare(version, v) > 0:
                        hit = False
                elif kind == "limit" and compare(version, v) >= 0:
                    hit = False
            fixed = [v for k, v in events if k == "fixed" and compare(v, version) > 0]
            if hit:
                return True, fixed[0] if fixed else ""
            fixed_after += fixed[:1]
        except BadVersion:
            continue
    if version in a.versions:  # listed explicitly (OSV lists every affected version for PyPI, npm, ...)
        return True, min(fixed_after, key=cmp_to_key(compare)) if fixed_after else ""
    return False, ""


@dataclass(frozen=True)
class Finding:
    id: str
    ids: tuple[str, ...]
    key: str  # what other scanners call it: a CVE id, else a GHSA id, else the record id
    package: str
    version: str
    kind: str
    fixed: str
    severity: str
    summary: str
    path: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ids": list(self.ids),
            "key": self.key,
            "package": self.package,
            "version": self.version,
            "kind": self.kind,
            "fixed": self.fixed,
            "severity": self.severity,
            "summary": self.summary,
            "path": self.path,
        }


def keys_of(ids: Iterable[str]) -> tuple[str, ...]:
    ids = list(ids)
    for prefix in ("CVE-", "GHSA-"):
        got = sorted({i for i in ids if i.startswith(prefix)})
        if got:
            return tuple(got)
    return (ids[0],)


def match(db: Database, packages: list[Package], os_ecosystems: tuple[str, ...]) -> tuple[list[Finding], int]:
    """Findings, and the number of package versions that could not be compared (invalid in their scheme)."""
    out: dict[tuple[str, str, str], Finding] = {}
    bad = 0
    wanted: dict[str, set[str]] = {}
    for p in packages:
        for eco in LANGUAGE.get(p.kind, os_ecosystems):
            wanted.setdefault(eco, set()).add(p.advisory_name)
    for eco, names in wanted.items():
        db.prefetch(eco, names)
    for p in packages:
        ecosystems = LANGUAGE.get(p.kind, os_ecosystems)
        for eco in ecosystems:
            s = scheme(eco)
            if s is None:  # pragma: no cover - ecosystems come from known OS ids
                continue
            compare = COMPARATORS[s]
            candidates = db.candidates(eco, p.advisory_name)
            if not candidates:
                continue
            try:
                compare(p.advisory_version, p.advisory_version)
            except BadVersion:
                bad += 1
                continue
            for a in candidates:
                hit, fixed = affected_by(p.advisory_version, a, compare)
                if not hit:
                    continue
                for k in keys_of(a.ids):
                    slot = (p.name, p.version, k)
                    if slot not in out:
                        out[slot] = Finding(
                            a.id, a.ids, k, p.name, p.version, p.kind, fixed, a.severity, a.summary, p.path
                        )
    return sorted(out.values(), key=lambda f: (f.kind, f.package, f.key)), bad


# --- severity ------------------------------------------------------------------------------------------------------

_V3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS 3.x base score from its vector (FIRST's specification, including its rounding)."""
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        w = {k: _V3_WEIGHTS[k][m[k]] for k in _V3_WEIGHTS}
    except KeyError:
        return None
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * w["AV"] * w["AC"] * pr * w["UI"]
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def label(score: float) -> str:
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


_LABELS = {"LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"}


def severity(rec: dict[str, Any]) -> str:
    ds = rec.get("database_specific") or {}
    s = str(ds.get("severity", "")).upper() if isinstance(ds, dict) else ""
    if s in _LABELS:
        return "MEDIUM" if s == "MODERATE" else s
    for sev in rec.get("severity", []) or []:
        score = cvss3_score(str(sev.get("score", "")))
        if score is not None:
            return label(score)
    return "UNKNOWN"
