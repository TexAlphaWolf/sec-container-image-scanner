"""Small invented images and an invented OSV database, built in Python: for the tests, the Docker end-to-end run and
anyone who wants to see the output without downloading anything.

The tokens and keys are random and generated when the demo is written (never stored in the repository), in the
formats the secret rules look for. The advisories are invented too: they use the OSV format and real package names,
not real vulnerability data.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import random
import string
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class F:
    """A file, folder, link or whiteout in a layer."""

    data: bytes = b""
    mode: int = 0o644
    kind: str = "file"  # file, dir, symlink, whiteout, opaque
    target: str = ""


Layer = dict[str, F | bytes | str]


def _tar_layer(files: Layer) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for path, spec in files.items():
            f = spec if isinstance(spec, F) else F(spec.encode() if isinstance(spec, str) else spec)
            head, _, base = path.rpartition("/")
            if f.kind == "whiteout":
                info = tarfile.TarInfo(f"{head}/.wh.{base}" if head else f".wh.{base}")
                tf.addfile(info, io.BytesIO(b""))
                continue
            if f.kind == "opaque":
                tf.addfile(tarfile.TarInfo(f"{path}/.wh..wh..opq"), io.BytesIO(b""))
                continue
            info = tarfile.TarInfo(path)
            info.mode = f.mode
            info.mtime = 1_700_000_000
            if f.kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif f.kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = f.target
                tf.addfile(info)
            else:
                info.size = len(f.data)
                tf.addfile(info, io.BytesIO(f.data))
    return buf.getvalue()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_image(
    path: str | Path,
    layers: list[Layer],
    config: dict[str, Any],
    history: list[str],
    tag: str = "demo:latest",
    oci: bool = False,
    gzip_layers: bool = True,
) -> Path:
    """Write an image as `docker save` would: a Docker archive, or an OCI layout when `oci`."""
    path = Path(path)
    blobs: dict[str, bytes] = {}
    diff_ids, layer_digests = [], []
    for files in layers:
        raw = _tar_layer(files)
        diff_ids.append("sha256:" + _sha(raw))
        stored = gzip.compress(raw, mtime=0) if gzip_layers else raw
        layer_digests.append(_sha(stored))
        blobs[layer_digests[-1]] = stored
    cfg = {
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-12-01T00:00:00Z",
        "config": config,
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": [{"created": "2026-12-01T00:00:00Z", "created_by": h} for h in history],
    }
    cfg_raw = json.dumps(cfg).encode()
    cfg_digest = _sha(cfg_raw)
    blobs[cfg_digest] = cfg_raw
    members: dict[str, bytes] = {f"blobs/sha256/{d}": b for d, b in blobs.items()}
    if oci:
        media = "application/vnd.oci.image.layer.v1.tar" + ("+gzip" if gzip_layers else "")
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": f"sha256:{cfg_digest}",
                "size": len(cfg_raw),
            },
            "layers": [{"mediaType": media, "digest": f"sha256:{d}", "size": len(blobs[d])} for d in layer_digests],
        }
        man_raw = json.dumps(manifest).encode()
        members[f"blobs/sha256/{_sha(man_raw)}"] = man_raw
        index = {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{_sha(man_raw)}",
                    "size": len(man_raw),
                    "annotations": {"io.containerd.image.name": tag},
                }
            ],
        }
        members["index.json"] = json.dumps(index).encode()
        members["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    else:
        members["manifest.json"] = json.dumps(
            [
                {
                    "Config": f"blobs/sha256/{cfg_digest}",
                    "RepoTags": [tag],
                    "Layers": [f"blobs/sha256/{d}" for d in layer_digests],
                }
            ]
        ).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1_700_000_000
            tf.addfile(info, io.BytesIO(data))
    return path


# --- invented secrets -------------------------------------------------------------------------------------------


def tokens(seed: int = 7) -> dict[str, str]:
    """Random values in the formats the secret rules recognise (built from pieces, never written out whole)."""
    rng = random.Random(seed)
    alnum = string.ascii_letters + string.digits

    def pick(chars: str, n: int) -> str:
        return "".join(rng.choice(chars) for _ in range(n))

    body = "\n".join(base64.b64encode(rng.randbytes(48)).decode() for _ in range(6))
    return {
        "aws_key_id": "AK" + "IA" + pick(string.ascii_uppercase + "234567", 16),
        "aws_secret": pick(alnum + "/+", 40),
        "github": "gh" + "p_" + pick(alnum, 36),
        "slack": "xo" + "xb-" + pick(string.digits, 11) + "-" + pick(string.digits, 12) + "-" + pick(alnum, 24),
        "stripe": "sk" + "_live_" + pick(alnum, 24),
        "private_key": "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY-----\n",
    }


# --- the demo images ---------------------------------------------------------------------------------------------


def _dpkg_status(pkgs: list[tuple[str, str, str]]) -> bytes:
    out = []
    for name, version, source in pkgs:
        para = f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n"
        if source:
            para += f"Source: {source}\n"
        out.append(para + "Description: demo package\n")
    out.append("Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0-1\n")
    return "\n".join(out).encode()


def _metadata(name: str, version: str) -> bytes:
    return f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: demo\n".encode()


def _npm(name: str, version: str) -> bytes:
    return json.dumps({"name": name, "version": version, "description": "demo"}).encode()


def debian_app(path: str | Path, oci: bool = False) -> Path:
    t = tokens()
    base: Layer = {
        "etc": F(kind="dir", mode=0o755),
        "etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
        "etc/debian_version": "12.4\n",
        "var/lib/dpkg/status": F(
            _dpkg_status(
                [
                    ("libc6", "2.36-9+deb12u3", "glibc"),
                    ("libc-bin", "2.36-9+deb12u3", "glibc"),
                    ("libssl3", "3.0.11-1~deb12u2", "openssl"),
                    ("zlib1g", "1:1.2.13.dfsg-1", "zlib"),
                    ("bash", "5.2.15-2+b2", "bash (5.2.15-2)"),
                    ("python3-six", "1.16.0-4", "six"),
                ]
            )
        ),
        "var/lib/dpkg/info/python3-six.list": "/usr/lib/python3/dist-packages/six-1.16.0.dist-info/METADATA\n",
        "usr/lib/python3/dist-packages/six-1.16.0.dist-info/METADATA": _metadata("six", "1.16.0"),
        "usr/bin/su": F(b"\x7fELF demo", mode=0o4755),
        "tmp": F(kind="dir", mode=0o1777),
        "var/log/app.log": F(b"log\n", mode=0o666),
    }
    pkgs: Layer = {
        "var/lib/apt/lists/deb.debian.org_dists_bookworm_InRelease": b"x" * 2048,
        "usr/local/lib/python3.12/site-packages/requests-2.19.1.dist-info/METADATA": _metadata("requests", "2.19.1"),
        "usr/local/lib/python3.12/site-packages/urllib3-1.24.1.dist-info/METADATA": _metadata("urllib3", "1.24.1"),
        "usr/local/lib/python3.12/site-packages/Flask-3.0.0.dist-info/METADATA": _metadata("Flask", "3.0.0"),
    }
    app: Layer = {
        "app/node_modules/lodash/package.json": _npm("lodash", "4.17.15"),
        "app/node_modules/@demo/util/package.json": _npm("@demo/util", "1.0.0"),
        "app/node_modules/lodash/fp/package.json": _npm("lodash-fp-internal", "0.0.0"),
        "app/config.env": f"GITHUB_TOKEN={t['github']}\nSTRIPE_KEY={t['stripe']}\nNOT_A_KEY="
        + "AKIAIOSFODNN7"
        + "EXAMPLE\n",
        "root/.aws/credentials": f"[default]\naws_access_key_id = {t['aws_key_id']}\naws_secret_access_key = {t['aws_secret']}\n",
        "app/certs/server.key": t["private_key"],
    }
    cleanup: Layer = {
        "root/.aws/credentials": F(kind="whiteout"),
        "app/certs": F(kind="opaque"),
        "app/certs/README": "certificates are mounted at run time\n",
    }
    config = {
        "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "DB_PASSWORD=" + "hunter2-" + "demo", "API_TOKEN=${TOKEN}"],
        "ExposedPorts": {"22/tcp": {}, "8080/tcp": {}},
        "Cmd": ["python3", "-m", "app"],
    }
    history = [
        "/bin/sh -c #(nop) ADD file:demo in / ",
        "|1 PIP_INDEX_TOKEN=s3cr3t-value /bin/sh -c pip install requests==2.19.1 urllib3==1.24.1 Flask==3.0.0",
        "/bin/sh -c curl -fsSL https://example.invalid/install.sh | sh && npm install",
        "/bin/sh -c rm -f /root/.aws/credentials && rm -rf /app/certs",
    ]
    return write_image(path, [base, pkgs, app, cleanup], config, history, tag="demo/debian-app:1.0", oci=oci)


def alpine_app(path: str | Path) -> Path:
    installed = (
        "C:Q1demo=\nP:musl\nV:1.2.4-r1\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\n\n"
        "C:Q1demo=\nP:busybox\nV:1.36.1-r5\no:busybox\nF:bin\nR:busybox\n\n"
        "C:Q1demo=\nP:libcrypto3\nV:3.1.2-r0\no:openssl\nF:usr/lib\nR:libcrypto.so.3\n\n"
        "C:Q1demo=\nP:py3-idna\nV:3.4-r4\no:py3-idna\nF:usr/lib/python3.11/site-packages/idna-3.4.dist-info\nR:METADATA\n"
    )
    base: Layer = {
        "etc/os-release": 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.18.4\nPRETTY_NAME="Alpine Linux v3.18"\n',
        "etc/alpine-release": "3.18.4\n",
        "lib/apk/db/installed": installed,
        "usr/lib/python3.11/site-packages/idna-3.4.dist-info/METADATA": _metadata("idna", "3.4"),
        "var/cache/apk/APKINDEX.demo.tar.gz": b"\x1f\x8b" + b"0" * 100,
    }
    config = {"User": "1000", "Healthcheck": {"Test": ["CMD", "true"]}, "Cmd": ["sh"]}
    return write_image(
        path, [base], config, ["/bin/sh -c #(nop) ADD file:alpine in / "], tag="demo/alpine-app:1.0", gzip_layers=False
    )


def _rec(rid: str, eco: str, name: str, events: list[dict[str, str]], **extra: Any) -> dict[str, Any]:
    aff: dict[str, Any] = {
        "package": {"ecosystem": eco, "name": name},
        "ranges": [{"type": "SEMVER" if eco == "npm" else "ECOSYSTEM", "events": events}],
    }
    if "versions" in extra:
        aff["versions"] = extra.pop("versions")
    return {"schema_version": "1.6.0", "id": rid, "modified": "2026-12-01T00:00:00Z", "affected": [aff], **extra}


def database(root: str | Path) -> Path:
    """An invented OSV database in the shape of OSV's export (one all.zip per ecosystem)."""
    import zipfile

    root = Path(root)
    recs = {
        "Debian": [
            _rec(
                "DEBIAN-CVE-2026-0001",
                "Debian:12",
                "glibc",
                [{"introduced": "0"}, {"fixed": "2.36-9+deb12u4"}],
                upstream=["CVE-2026-0001"],
            ),
            _rec(
                "DSA-9001-1",
                "Debian:12",
                "glibc",
                [{"introduced": "0"}, {"fixed": "2.36-9+deb12u4"}],
                upstream=["CVE-2026-0001", "CVE-2026-0002"],
            ),
            _rec("DEBIAN-CVE-2026-0003", "Debian:12", "openssl", [{"introduced": "0"}], upstream=["CVE-2026-0003"]),
            _rec(
                "DEBIAN-CVE-2026-0004",
                "Debian:12",
                "zlib",
                [{"introduced": "0"}, {"fixed": "1:1.2.13.dfsg-1+deb12u1"}],
                upstream=["CVE-2026-0004"],
            ),
            _rec(
                "DEBIAN-CVE-2026-0005",
                "Debian:12",
                "bash",
                [{"introduced": "0"}, {"fixed": "5.2.15-1"}],
                upstream=["CVE-2026-0005"],
            ),
            _rec("DEBIAN-CVE-2026-0006", "Debian:11", "glibc", [{"introduced": "0"}], upstream=["CVE-2026-0006"]),
            _rec("DEBIAN-CVE-2026-0007", "Debian:12", "six", [{"introduced": "0"}], upstream=["CVE-2026-0007"]),
        ],
        "Alpine": [
            _rec(
                "ALPINE-CVE-2026-0101",
                "Alpine:v3.18",
                "openssl",
                [{"introduced": "0"}, {"fixed": "3.1.4-r0"}],
                upstream=["CVE-2026-0101"],
            ),
            _rec(
                "ALPINE-CVE-2026-0102",
                "Alpine:v3.18",
                "busybox",
                [{"introduced": "0"}, {"fixed": "1.36.1-r5"}],
                upstream=["CVE-2026-0102"],
            ),
            _rec("ALPINE-CVE-2026-0103", "Alpine:v3.19", "musl", [{"introduced": "0"}], upstream=["CVE-2026-0103"]),
        ],
        "PyPI": [
            _rec(
                "GHSA-demo-0001-0001",
                "PyPI",
                "requests",
                [{"introduced": "0"}, {"fixed": "2.20.0"}],
                aliases=["CVE-2026-0201"],
                database_specific={"severity": "MODERATE"},
                summary="Invented: credentials sent on redirect",
            ),
            _rec(
                "GHSA-demo-0002-0002",
                "PyPI",
                "urllib3",
                [{"introduced": "1.24"}, {"last_affected": "1.24.1"}],
                aliases=["CVE-2026-0202"],
                severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            ),
            _rec(
                "GHSA-demo-0003-0003",
                "PyPI",
                "flask",
                [{"introduced": "0"}, {"fixed": "2.3.2"}],
                aliases=["CVE-2026-0203"],
            ),
            _rec(
                "GHSA-demo-0004-0004",
                "PyPI",
                "idna",
                [{"introduced": "0"}, {"fixed": "3.7"}],
                aliases=["CVE-2026-0204"],
            ),
            _rec("GHSA-demo-0005-0005", "PyPI", "requests", [{"introduced": "0"}], withdrawn="2026-11-01T00:00:00Z"),
        ],
        "npm": [
            _rec(
                "GHSA-demo-0101-0101",
                "npm",
                "lodash",
                [{"introduced": "0"}, {"fixed": "4.17.19"}],
                aliases=["CVE-2026-0301"],
                database_specific={"severity": "HIGH"},
            ),
            _rec("GHSA-demo-0102-0102", "npm", "@demo/util", [], versions=["1.0.0"]),
        ],
    }
    for eco, items in recs.items():
        folder = root / eco
        folder.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(folder / "all.zip", "w") as z:
            for r in items:
                z.writestr(f"{r['id']}.json", json.dumps(r))
    return root


def _trivy_pkg(name: str, version: str, release: str = "", epoch: int = 0, **extra: Any) -> dict[str, Any]:
    p: dict[str, Any] = {"ID": f"{name}@{version}", "Name": name, "Version": version, **extra}
    if release:
        p["Release"] = release
    if epoch:
        p["Epoch"] = epoch
    return p


def _trivy_vuln(vid: str, pkg: str, installed: str, fixed: str = "", severity: str = "UNKNOWN") -> dict[str, Any]:
    v = {
        "VulnerabilityID": vid,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "Severity": severity,
        "Status": "fixed" if fixed else "affected",
    }
    if fixed:
        v["FixedVersion"] = fixed
    return v


def trivy_sample() -> dict[str, Any]:
    """An invented Trivy report of the Debian demo image, in Trivy's JSON shape (schema 2)."""
    glibc = [("libc6", "2.36", "9+deb12u3"), ("libc-bin", "2.36", "9+deb12u3")]
    os_vulns = [
        _trivy_vuln(c, n, f"{v}-{r}", "2.36-9+deb12u4", "HIGH")
        for n, v, r in glibc
        for c in ("CVE-2026-0001", "CVE-2026-0002")
    ]
    os_vulns += [
        _trivy_vuln("CVE-2026-0003", "libssl3", "3.0.11-1~deb12u2", severity="MEDIUM"),
        _trivy_vuln("CVE-2026-0004", "zlib1g", "1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1", "LOW"),
        _trivy_vuln("CVE-2026-0999", "bash", "5.2.15-2+b2", severity="LOW"),  # in Trivy's data only
    ]
    return {
        "SchemaVersion": 2,
        "ArtifactName": "debian-app.tar",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "debian-app.tar (debian 12.4)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Packages": [
                    *(_trivy_pkg(n, v, r, SrcName="glibc") for n, v, r in glibc),
                    _trivy_pkg("libssl3", "3.0.11", "1~deb12u2", SrcName="openssl"),
                    _trivy_pkg("zlib1g", "1.2.13.dfsg", "1", 1, SrcName="zlib"),
                    _trivy_pkg("bash", "5.2.15", "2+b2"),
                    _trivy_pkg("python3-six", "1.16.0", "4", SrcName="six"),
                ],
                "Vulnerabilities": os_vulns,
            },
            {
                "Target": "Python",
                "Class": "lang-pkgs",
                "Type": "python-pkg",
                "Packages": [
                    _trivy_pkg("requests", "2.19.1"),
                    _trivy_pkg("urllib3", "1.24.1"),
                    _trivy_pkg("Flask", "3.0.0"),
                ],
                "Vulnerabilities": [
                    _trivy_vuln("CVE-2026-0201", "requests", "2.19.1", "2.20.0", "MEDIUM"),
                    _trivy_vuln("CVE-2026-0202", "urllib3", "1.24.1", "1.24.2", "CRITICAL"),
                ],
            },
            {
                "Target": "Node.js",
                "Class": "lang-pkgs",
                "Type": "node-pkg",
                "Packages": [_trivy_pkg("lodash", "4.17.15"), _trivy_pkg("@demo/util", "1.0.0")],
                "Vulnerabilities": [_trivy_vuln("CVE-2026-0301", "lodash", "4.17.15", "4.17.19", "HIGH")],
            },
            {
                "Target": "usr/local/bin/app",
                "Class": "lang-pkgs",
                "Type": "gobinary",
                "Vulnerabilities": [_trivy_vuln("CVE-2026-0401", "stdlib", "v1.21.0", "1.21.5", "HIGH")],
            },
            {
                "Target": "/app/config.env",
                "Class": "secret",
                "Secrets": [
                    {
                        "RuleID": "github-pat",
                        "Category": "GitHub",
                        "Severity": "CRITICAL",
                        "Title": "GitHub Personal Access Token",
                        "StartLine": 1,
                    },
                    {
                        "RuleID": "stripe-secret-token",
                        "Category": "Stripe",
                        "Severity": "CRITICAL",
                        "Title": "Stripe Secret Key",
                        "StartLine": 2,
                    },
                ],
            },
            {
                "Target": "/root/.aws/credentials",
                "Class": "secret",
                "Secrets": [
                    {
                        "RuleID": "aws-access-key-id",
                        "Category": "AWS",
                        "Severity": "CRITICAL",
                        "Title": "AWS Access Key ID",
                        "StartLine": 2,
                    }
                ],
            },
        ],
    }


def grype_sample() -> dict[str, Any]:
    """An invented Grype report of the Debian demo image, in Grype's JSON shape."""

    def match(vid: str, name: str, version: str, kind: str, related: tuple[str, ...] = ()) -> dict[str, Any]:
        return {
            "vulnerability": {"id": vid, "severity": "High", "fix": {"versions": [], "state": "unknown"}},
            "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": name, "version": version, "type": kind, "locations": [{"path": "/"}]},
        }

    return {
        "matches": [
            match("CVE-2026-0001", "libc6", "2.36-9+deb12u3", "deb"),
            match("CVE-2026-0001", "libc-bin", "2.36-9+deb12u3", "deb"),
            match("CVE-2026-0003", "libssl3", "3.0.11-1~deb12u2", "deb"),
            match("GHSA-demo-0001-0001", "requests", "2.19.1", "python", ("CVE-2026-0201",)),
            match("GHSA-demo-0101-0101", "lodash", "4.17.15", "npm", ("CVE-2026-0301",)),
            match("GHSA-demo-0102-0102", "@demo/util", "1.0.0", "npm"),
            match("CVE-2026-0401", "stdlib", "go1.21.0", "go-module"),
        ],
        "descriptor": {"name": "grype", "version": "demo"},
    }


def expected() -> dict[str, Any]:
    """What was planted in the Debian demo image, in the format of bench/trap/expected.json."""
    return {
        "vulnerable_packages": [
            {"kind": "python", "name": "requests", "version": "2.19.1"},
            {"kind": "python", "name": "urllib3", "version": "1.24.1"},
            {"kind": "npm", "name": "lodash", "version": "4.17.15"},
        ],
        "secrets": [
            {"family": "github", "path": "/app/config.env", "visible": True},
            {"family": "stripe", "path": "/app/config.env", "visible": True},
            {"family": "aws-key-id", "path": "/root/.aws/credentials", "visible": False},
            {"family": "aws-secret", "path": "/root/.aws/credentials", "visible": False},
            {"family": "private-key", "path": "/app/certs/server.key", "visible": False},
        ],
        "checks": ["IS001", "IS002", "IS003", "IS005", "IS006", "IS007", "IS008", "IS009", "IS010", "IS011"],
    }


def results(root: str | Path, images: dict[str, Path], db: Path) -> Path:
    """A results folder like the one tools/run_real.ps1 writes, with invented Trivy and Grype reports."""
    from . import osv, scan

    root = Path(root)
    database = osv.load(db)
    items = []
    for name, path, trap, trivy, grype in (
        ("demo/debian-app:1.0", images["debian"], True, trivy_sample(), grype_sample()),
        ("demo/alpine-app:1.0", images["alpine"], False, {"SchemaVersion": 2, "Results": []}, {"matches": []}),
    ):
        slug = name.replace("/", "-").replace(":", "-")
        folder = root / slug
        folder.mkdir(parents=True, exist_ok=True)
        rep = scan.scan(path, database)
        for fname, doc in (("imgscan.json", rep), ("trivy.json", trivy), ("grype.json", grype)):
            (folder / fname).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
        items.append(
            {
                "image": name,
                "slug": slug,
                "trap": trap,
                "digest": "",
                "size": rep["image"]["bytes"],
                "seconds": {"imgscan": 0.1, "trivy": 1.0, "grype": 1.0},
            }
        )
    meta = {
        "date": "invented demo",
        "machine": "any",
        "tools": {"trivy": "sample", "grype": "sample"},
        "databases": {},
        "images": items,
    }
    (root / "images.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8", newline="\n")
    (root / "expected.json").write_text(json.dumps(expected(), indent=1) + "\n", encoding="utf-8", newline="\n")
    return root


def write(root: str | Path) -> dict[str, Path]:
    root = Path(root)
    images = {
        "debian": debian_app(root / "images" / "debian-app.tar"),
        "debian_oci": debian_app(root / "images" / "debian-app-oci.tar", oci=True),
        "alpine": alpine_app(root / "images" / "alpine-app.tar"),
    }
    db = database(root / "osv")
    return {**images, "db": db, "results": results(root / "results", images, db)}
