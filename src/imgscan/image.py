"""Read a container image saved with `docker save` (Docker archive or OCI layout, in one tar file).

Layers are read in order and merged the way a container runtime merges them: a file in a later layer replaces the
same path, a whiteout (`.wh.name`) deletes a path and everything under it, an opaque whiteout (`.wh..wh..opq`) hides
what the lower layers had in that directory. Everything is streamed; only the files a caller asks for are kept in
memory, and a callback can look at every regular file of every layer, including files a later layer deleted.
"""

from __future__ import annotations

import gzip
import io
import json
import posixpath
import tarfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

WHITEOUT = ".wh."
OPAQUE = ".wh..wh..opq"
GZIP_MAGIC = b"\x1f\x8b"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class ImageError(Exception):
    """The file is not an image this tool can read."""


@dataclass
class Entry:
    path: str
    layer: int
    kind: str  # file, dir, symlink, hardlink, other
    size: int
    mode: int
    uid: int
    gid: int
    link: str = ""


@dataclass
class Layer:
    index: int
    digest: str
    created_by: str = ""
    files: int = 0
    bytes: int = 0
    deleted: int = 0


@dataclass
class Image:
    source: str
    config_digest: str
    config: dict[str, Any]
    tags: list[str]
    layers: list[Layer]
    files: dict[str, Entry] = field(default_factory=dict)
    contents: dict[str, tuple[int, bytes]] = field(default_factory=dict)
    children: dict[str, set[str]] = field(default_factory=dict, repr=False)

    @property
    def size(self) -> int:
        return sum(e.size for e in self.files.values() if e.kind == "file")

    def text(self, path: str) -> str | None:
        got = self.contents.get(path)
        return got[1].decode("utf-8", "replace") if got else None

    def find(self, prefix: str = "", suffix: str = "") -> Iterator[str]:
        for p in self.contents:
            if p.startswith(prefix) and p.endswith(suffix):
                yield p


Visit = Callable[[int, str, bytes], None]


def norm(name: str) -> str:
    p = posixpath.normpath("/" + name.replace("\\", "/")).lstrip("/")
    return "" if p == "." else p


def _kind(m: tarfile.TarInfo) -> str:
    if m.isreg():
        return "file"
    if m.isdir():
        return "dir"
    if m.issym():
        return "symlink"
    if m.islnk():
        return "hardlink"
    return "other"


def _open_blob(raw: IO[bytes]) -> IO[bytes]:
    """A layer as a plain tar stream, whatever its compression."""
    head = raw.read(4)
    stream: IO[bytes] = io.BufferedReader(_Prefixed(head, raw), 1 << 20)
    if head[:2] == GZIP_MAGIC:
        return gzip.GzipFile(fileobj=stream)  # type: ignore[return-value]
    if head == ZSTD_MAGIC:
        try:
            from compression import zstd  # type: ignore[import-not-found,unused-ignore]
        except ImportError:  # pragma: no cover - Python < 3.14
            raise ImageError("this layer is compressed with zstd, which needs Python 3.14 or later") from None
        return zstd.ZstdFile(stream)  # type: ignore[no-any-return,unused-ignore]
    return stream


class _Prefixed(io.RawIOBase):
    """A stream with its first bytes already read put back in front."""

    def __init__(self, head: bytes, rest: IO[bytes]) -> None:
        self._head = head
        self._rest = rest

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        if self._head:
            n = min(len(b), len(self._head))
            b[:n] = self._head[:n]
            self._head = self._head[n:]
            return n
        data = self._rest.read(len(b))
        b[: len(data)] = data
        return len(data)


def _manifest(outer: tarfile.TarFile) -> tuple[str, list[str], list[str]]:
    """(config member, layer members, tags) from a Docker archive or an OCI layout."""
    names = set(outer.getnames())

    def load(name: str) -> Any:
        f = outer.extractfile(name)
        if f is None:
            raise ImageError(f"{name} is not a file")
        return json.load(f)

    def blob(digest: str) -> str:
        algo, _, hexd = digest.partition(":")
        return f"blobs/{algo}/{hexd}"

    if "manifest.json" in names:
        m = load("manifest.json")
        if not isinstance(m, list) or not m:
            raise ImageError("manifest.json lists no image")
        first = m[0]
        return (
            str(first["Config"]),
            [str(x) for x in first["Layers"]],
            [str(t) for t in first.get("RepoTags") or []],
        )
    if "index.json" in names:
        index = load("index.json")
        desc = index["manifests"][0]
        tags = [desc.get("annotations", {}).get("io.containerd.image.name", "")]
        man = load(blob(desc["digest"]))
        if "manifests" in man:  # an index of platforms: the first one
            man = load(blob(man["manifests"][0]["digest"]))
        return (
            blob(man["config"]["digest"]),
            [blob(x["digest"]) for x in man["layers"]],
            [t for t in tags if t],
        )
    raise ImageError("no manifest.json or index.json: not a docker save archive")


def read(
    path: str | Path,
    keep: Callable[[str], bool] = lambda p: False,
    visit: Visit | None = None,
    visit_limit: int = 1 << 20,
) -> Image:
    """Read an image. `keep(path)` selects files whose content is kept (the last version that is not deleted);
    `visit(layer, path, data)` sees every regular file up to `visit_limit` bytes in every layer."""
    try:
        outer = tarfile.open(path)  # noqa: SIM115 - closed by the with below
    except (tarfile.TarError, OSError) as e:
        raise ImageError(f"{path}: {e}") from None
    with outer:
        config_name, layer_names, tags = _manifest(outer)
        cf = outer.extractfile(config_name)
        if cf is None:
            raise ImageError(f"config {config_name} missing")
        raw_config = cf.read()
        config = json.loads(raw_config)
        history = [h for h in config.get("history", []) if not h.get("empty_layer")]
        diff_ids = config.get("rootfs", {}).get("diff_ids", [])
        img = Image(
            source=str(path),
            config_digest=_sha256(raw_config),
            config=config,
            tags=tags,
            layers=[],
        )
        for i, name in enumerate(layer_names):
            layer = Layer(
                index=i,
                digest=diff_ids[i] if i < len(diff_ids) else name,
                created_by=str(history[i].get("created_by", "")) if i < len(history) else "",
            )
            img.layers.append(layer)
            blob = outer.extractfile(name)
            if blob is None:
                raise ImageError(f"layer {name} missing")
            _apply(img, layer, _open_blob(blob), keep, visit, visit_limit)
    return img


def _sha256(data: bytes) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(data).hexdigest()


def _parent(path: str) -> str:
    return posixpath.dirname(path)


def _add(img: Image, entry: Entry) -> None:
    img.files[entry.path] = entry
    p = entry.path
    while p:  # register the path under its parent, and the parents under theirs (tar files often omit folders)
        parent = _parent(p)
        kids = img.children.setdefault(parent, set())
        if p in kids:
            break
        kids.add(p)
        p = parent


def _remove(img: Image, path: str, below: int | None = None) -> int:
    """Delete a path and everything under it; with `below` (an opaque whiteout), only what is under the folder and
    comes from a layer lower than `below`."""
    removed = 0
    stack = list(img.children.get(path, ())) if below is not None else [path]
    while stack:
        p = stack.pop()
        stack.extend(img.children.get(p, ()))
        e = img.files.get(p)
        if e is None or (below is not None and e.layer >= below):
            continue
        del img.files[p]
        img.contents.pop(p, None)
        removed += 1
    if below is None:
        img.children.get(_parent(path), set()).discard(path)
    return removed


def _apply(
    img: Image,
    layer: Layer,
    stream: IO[bytes],
    keep: Callable[[str], bool],
    visit: Visit | None,
    limit: int,
) -> None:
    try:
        tf = tarfile.open(fileobj=stream, mode="r|")  # noqa: SIM115 - closed by the with below
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        raise ImageError(f"layer {layer.index}: {e}") from None
    try:
        with tf:
            for m in tf:
                p = norm(m.name)
                if not p:
                    continue
                d, base = posixpath.split(p)
                if base == OPAQUE:
                    layer.deleted += _remove(img, d, below=layer.index)
                    continue
                if base.startswith(WHITEOUT):
                    layer.deleted += _remove(img, posixpath.join(d, base[len(WHITEOUT) :]))
                    continue
                old = img.files.get(p)
                if old is not None and old.kind == "dir" and not m.isdir():
                    _remove(img, p)  # a file replacing a directory hides what was in it
                _add(
                    img,
                    Entry(
                        path=p,
                        layer=layer.index,
                        kind=_kind(m),
                        size=m.size if m.isreg() else 0,
                        mode=m.mode,
                        uid=m.uid,
                        gid=m.gid,
                        link=norm(m.linkname) if m.islnk() else m.linkname if m.issym() else "",
                    ),
                )
                img.contents.pop(p, None)
                if m.islnk() and keep(p) and norm(m.linkname) in img.contents:
                    img.contents[p] = img.contents[norm(m.linkname)]
                if not m.isreg():
                    continue
                layer.files += 1
                layer.bytes += m.size
                wanted = keep(p)
                if not wanted and (visit is None or m.size > limit):
                    continue
                f = tf.extractfile(m)
                data = f.read() if f is not None else b""
                if wanted:
                    img.contents[p] = (layer.index, data)
                if visit is not None and m.size <= limit:
                    visit(layer.index, p, data)
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        raise ImageError(f"layer {layer.index}: {e}") from None
