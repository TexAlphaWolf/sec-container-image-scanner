"""Check imgscan's version comparators against the reference implementations.

- dpkg: random pairs of Debian versions, each compared by `dpkg --compare-versions` (needs dpkg: Debian or Ubuntu).
- apk: every comparison in apk-tools' own test file `test/unit/version.data` (downloaded by the caller).
- semver: random pairs compared by the `semver` package that npm itself uses (needs node and `npm install semver`).

    python tools/check_versions.py --apk version.data --semver-dir /tmp/semver --pairs 3000

Exits 1 on any difference. CI runs it; the numbers it prints are quoted in docs/method.md.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

from imgscan import versions as V


def check_apk(path: Path) -> tuple[int, list[str]]:
    failures, n = [], 0
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) == 3:
            a, op, b = parts
            invert = op.startswith("!")
            op = op.lstrip("!")
            if "~" in op:  # fuzzy matching is not a comparison: not used for advisories
                continue
            r = V.apk(a, b)
            ok = {"<": r < 0, ">": r > 0, "=": r == 0, "<=": r <= 0, ">=": r >= 0}[op]
        else:
            invert = parts[0].startswith("!")
            ok = V.apk_valid(parts[0].lstrip("!"))
        n += 1
        if ok == invert:
            failures.append(line)
    return n, failures


def _dpkg_version(rng: random.Random) -> str:
    alphabet = "0123456789abc.+~"
    v = rng.choice("0123456789") + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))
    if rng.random() < 0.5:
        v += "-" + "".join(rng.choice("0123456789a.+~") for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.2:
        v = f"{rng.randint(0, 2)}:{v}"
    return v


def check_dpkg(pairs: int, seed: int) -> tuple[int, list[str]]:
    rng = random.Random(seed)
    failures = []
    for _ in range(pairs):
        a, b = _dpkg_version(rng), _dpkg_version(rng)
        lt = subprocess.run(["dpkg", "--compare-versions", a, "lt", b], capture_output=True).returncode == 0
        eq = subprocess.run(["dpkg", "--compare-versions", a, "eq", b], capture_output=True).returncode == 0
        want = -1 if lt else 0 if eq else 1
        r = V.dpkg(a, b)
        if (r > 0) - (r < 0) != want:
            failures.append(f"{a} vs {b}: dpkg says {want}")
    return pairs, failures


def check_semver(pairs: int, seed: int, module_dir: Path) -> tuple[int, list[str]]:
    rng = random.Random(seed)
    ids = ["alpha", "beta", "rc", "0", "1", "2", "10", "x-y", "a1"]

    def version() -> str:
        v = f"{rng.randint(0, 3)}.{rng.randint(0, 3)}.{rng.randint(0, 12)}"
        if rng.random() < 0.5:
            v += "-" + ".".join(rng.choice(ids) for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.2:
            v += f"+b{rng.randint(0, 9)}"
        return v

    items = [(version(), version()) for _ in range(pairs)]
    js = (
        "const s=require('semver');const p=JSON.parse(require('fs').readFileSync(0));"
        "console.log(JSON.stringify(p.map(([a,b])=>s.compare(a,b))))"
    )
    out = subprocess.run(
        ["node", "-e", js], input=json.dumps(items), capture_output=True, text=True, cwd=module_dir, check=True
    )
    failures = []
    for (a, b), want in zip(items, json.loads(out.stdout), strict=True):
        r = V.semver(a, b)
        if (r > 0) - (r < 0) != want:
            failures.append(f"{a} vs {b}: semver says {want}")
    return pairs, failures


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--apk", type=Path, help="apk-tools test/unit/version.data")
    p.add_argument("--semver-dir", type=Path, help="a folder where `npm install semver` was run")
    p.add_argument("--pairs", type=int, default=3000)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    bad = 0
    checks = []
    if a.apk:
        checks.append(("apk (apk-tools version.data)", lambda: check_apk(a.apk)))
    if shutil.which("dpkg"):
        checks.append(("dpkg (dpkg --compare-versions)", lambda: check_dpkg(a.pairs, a.seed)))
    if a.semver_dir:
        checks.append(("semver (npm semver)", lambda: check_semver(a.pairs * 5, a.seed, a.semver_dir)))
    for name, fn in checks:
        n, failures = fn()
        bad += len(failures)
        print(f"{name}: {n:,} comparisons, {len(failures)} differences")
        for f in failures[:10]:
            print(f"  {f}")
    if not checks:
        print("nothing to check: give --apk or --semver-dir, or run where dpkg exists")
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
