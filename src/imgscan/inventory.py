"""What is installed in an image: the operating system and the packages, from the package managers' own records.

- Debian and Ubuntu: `/var/lib/dpkg/status` (and the `status.d` files of distroless images); the source package and its
  version are kept, because advisories are written against source packages.
- Alpine: `/lib/apk/db/installed`; the origin (source) package is kept for the same reason.
- Python: `*.dist-info/METADATA` and `*.egg-info` anywhere under `site-packages` or `dist-packages`, including the
  copies that pip and setuptools vendor inside themselves (`setuptools/_vendor/...`, and the list in
  `pip/_vendor/vendor.txt`), as Trivy and Grype count them.
- npm: `package.json` directly inside a `node_modules` folder.

A Python or npm package whose metadata file belongs to an OS package (installed by apt or apk) is left out: its
vulnerabilities are the OS package's, and counting it twice would report them twice.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from email.parser import HeaderParser
from typing import Any

from .image import Image

OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
DPKG_STATUS = "var/lib/dpkg/status"
DPKG_STATUS_D = "var/lib/dpkg/status.d/"
DPKG_INFO = "var/lib/dpkg/info/"
APK_INSTALLED = "lib/apk/db/installed"
_PY_META = re.compile(
    r"(?:^|/)(?:site|dist)-packages/(?:.+/)?[^/]+\.(?:dist-info/METADATA|egg-info/PKG-INFO|egg-info)$"
)
_PIP_VENDOR = re.compile(r"(?:^|/)(?:site|dist)-packages/pip/_vendor/vendor\.txt$")
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#]+)")
_NPM = re.compile(r"(?:^|/)node_modules/(?:@[^/]+/)?[^/@][^/]*/package\.json$")


@dataclass(frozen=True)
class OS:
    id: str  # debian, ubuntu, alpine, ...
    version: str  # VERSION_ID as written
    name: str  # PRETTY_NAME

    @property
    def ecosystems(self) -> tuple[str, ...]:
        """OSV ecosystem names for this release."""
        if self.id == "debian" and self.version:
            return (f"Debian:{self.version.split('.')[0]}",)
        if self.id == "alpine" and self.version:
            return ("Alpine:v" + ".".join(self.version.split(".")[:2]),)
        if self.id == "ubuntu" and self.version:
            return (f"Ubuntu:{self.version}", f"Ubuntu:{self.version}:LTS")
        return ()


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    kind: str  # deb, apk, python, npm
    path: str
    layer: int
    source: str = ""  # source package (deb, apk)
    source_version: str = ""

    @property
    def advisory_name(self) -> str:
        return self.source or self.name

    @property
    def advisory_version(self) -> str:
        return self.source_version or self.version

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def wanted(path: str) -> bool:
    """The files whose content the inventory needs."""
    return (
        path in OS_RELEASE
        or path in (DPKG_STATUS, APK_INSTALLED, "etc/alpine-release", "etc/debian_version")
        or path.startswith(DPKG_STATUS_D)
        or (path.startswith(DPKG_INFO) and path.endswith(".list"))
        or _PY_META.search(path) is not None
        or _PIP_VENDOR.search(path) is not None
        or _NPM.search(path) is not None
    )


def _key_values(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def detect_os(img: Image) -> OS | None:
    for p in OS_RELEASE:
        text = img.text(p)
        if text is not None:
            kv = _key_values(text)
            os_id, version = kv.get("ID", ""), kv.get("VERSION_ID", "")
            if os_id == "debian" and not version:  # testing and unstable have no VERSION_ID
                deb = (img.text("etc/debian_version") or "").strip()
                version = deb.split(".")[0] if deb[:1].isdigit() else ""
            return OS(os_id, version, kv.get("PRETTY_NAME", os_id))
    alpine = img.text("etc/alpine-release")
    if alpine is not None:
        return OS("alpine", alpine.strip(), f"Alpine Linux v{alpine.strip()}")
    return None


def _paragraphs(text: str) -> list[dict[str, str]]:
    """RFC 822-style paragraphs (dpkg status); continuation lines are appended to the field."""
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    last = ""
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
            cur, last = {}, ""
        elif line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
        else:
            k, _, v = line.partition(":")
            last = k.strip()
            cur[last] = v.strip()
    if cur:
        out.append(cur)
    return out


def _dpkg(img: Image) -> tuple[list[Package], set[str]]:
    sources = [p for p in (DPKG_STATUS,) if p in img.contents]
    sources += sorted(p for p in img.contents if p.startswith(DPKG_STATUS_D) and not p.endswith(".md5sums"))
    pkgs: list[Package] = []
    for path in sources:
        layer, raw = img.contents[path]
        for para in _paragraphs(raw.decode("utf-8", "replace")):
            name, version = para.get("Package", ""), para.get("Version", "")
            status = para.get("Status", "install ok installed")
            if not name or not version or not status.endswith(" installed"):
                continue
            src, src_version = name, version
            if para.get("Source"):
                m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?", para["Source"])
                if m:
                    src = m.group(1)
                    src_version = m.group(2) or version
            pkgs.append(Package(name, version, "deb", path, layer, src, src_version))
    owned: set[str] = set()
    for p in img.contents:
        if p.startswith(DPKG_INFO) and p.endswith(".list"):
            owned.update(
                line.strip().lstrip("/") for line in img.contents[p][1].decode("utf-8", "replace").splitlines()
            )
        elif p.startswith(DPKG_STATUS_D) and p.endswith(".md5sums"):
            for line in img.contents[p][1].decode("utf-8", "replace").splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    owned.add(parts[1].strip().lstrip("/"))
    return pkgs, owned


def _apk(img: Image) -> tuple[list[Package], set[str]]:
    got = img.contents.get(APK_INSTALLED)
    if got is None:
        return [], set()
    layer, raw = got
    pkgs: list[Package] = []
    owned: set[str] = set()
    for block in raw.decode("utf-8", "replace").split("\n\n"):
        fields: dict[str, str] = {}
        folder = ""
        for line in block.splitlines():
            if len(line) < 2 or line[1] != ":":
                continue
            k, v = line[0], line[2:]
            if k == "F":
                folder = v
            elif k == "R":
                owned.add(f"{folder}/{v}" if folder else v)
            else:
                fields.setdefault(k, v)
        if fields.get("P") and fields.get("V"):
            name, version = fields["P"], fields["V"]
            pkgs.append(Package(name, version, "apk", APK_INSTALLED, layer, fields.get("o", name), version))
    return pkgs, owned


def normalise_python(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _python(img: Image, owned: set[str]) -> list[Package]:
    pkgs: list[Package] = []
    for path in sorted(img.contents):
        if not _PY_META.search(path) or path in owned:
            continue
        layer, raw = img.contents[path]
        headers = HeaderParser().parsestr(raw.decode("utf-8", "replace"), headersonly=True)
        name, version = headers.get("Name"), headers.get("Version")
        if name and version:
            pkgs.append(Package(str(name), str(version), "python", path, layer))
    for path in sorted(p for p in img.contents if _PIP_VENDOR.search(p) and p not in owned):
        layer, raw = img.contents[path]
        for line in raw.decode("utf-8", "replace").splitlines():
            m = _REQUIREMENT.match(line)
            if m:
                pkgs.append(Package(m.group(1), m.group(2), "python", path, layer))
    return pkgs


def _npm(img: Image, owned: set[str]) -> list[Package]:
    pkgs: list[Package] = []
    for path in sorted(img.contents):
        if not _NPM.search(path) or path in owned:
            continue
        layer, raw = img.contents[path]
        try:
            doc = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("name"), str) and isinstance(doc.get("version"), str):
            pkgs.append(Package(doc["name"], doc["version"], "npm", path, layer))
    return pkgs


def packages(img: Image) -> list[Package]:
    deb, deb_owned = _dpkg(img)
    apk, apk_owned = _apk(img)
    owned = deb_owned | apk_owned
    return deb + apk + _python(img, owned) + _npm(img, owned)
