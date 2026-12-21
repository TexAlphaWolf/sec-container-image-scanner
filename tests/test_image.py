import io
import json
import sys
import tarfile
from pathlib import Path

import pytest

from imgscan import image
from imgscan.demo import F, write_image


def build(tmp_path: Path, layers: list, **kw: object) -> Path:
    return write_image(tmp_path / "img.tar", layers, {"User": "app"}, ["layer"] * len(layers), **kw)  # type: ignore[arg-type]


def test_layers_merge_with_whiteouts(tmp_path: Path) -> None:
    p = build(
        tmp_path,
        [
            {"etc/a": "1", "etc/b": "2", "opt/x/one": "1", "opt/x/two": "2", "var/old": "x", "var/sub/f": "y"},
            {
                "etc/a": "changed",
                "etc/b": F(kind="whiteout"),
                "opt/x": F(kind="opaque"),
                "opt/x/three": "3",
                "var": F(kind="whiteout"),
            },
        ],
    )
    seen: list[tuple[int, str]] = []
    img = image.read(p, keep=lambda q: q.startswith("etc/"), visit=lambda la, q, d: seen.append((la, q)))
    assert sorted(img.files) == ["etc/a", "opt/x/three"]
    assert img.text("etc/a") == "changed" and img.text("etc/b") is None
    assert img.files["etc/a"].layer == 1
    assert (0, "etc/b") in seen and (0, "var/sub/f") in seen  # deleted files are still visited
    assert [la.deleted for la in img.layers] == [0, 5]
    assert img.layers[1].created_by == "layer"
    assert img.tags == ["demo:latest"] and img.config_digest.startswith("sha256:")


def test_opaque_whiteout_keeps_files_of_its_own_layer(tmp_path: Path) -> None:
    p = build(tmp_path, [{"d/old": "1"}, {"d/new": "2", "d": F(kind="opaque")}])
    assert sorted(image.read(p).files) == ["d/new"]


def test_oci_layout_and_uncompressed_layers(tmp_path: Path) -> None:
    p = build(tmp_path, [{"a": "1"}, {"b": F(kind="symlink", target="a")}], oci=True, gzip_layers=False, tag="x/y:1")
    img = image.read(p, keep=lambda q: True)
    assert img.tags == ["x/y:1"]
    assert img.files["b"].kind == "symlink" and img.files["b"].link == "a"
    assert img.text("a") == "1" and img.size == 1


def test_oci_index_of_platforms(tmp_path: Path) -> None:
    p = build(tmp_path, [{"a": "1"}], oci=True)
    with tarfile.open(p) as tf:
        members = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}  # type: ignore[union-attr]
    index = json.loads(members["index.json"])
    nested = {"schemaVersion": 2, "manifests": index["manifests"]}
    raw = json.dumps(nested).encode()
    import hashlib

    digest = hashlib.sha256(raw).hexdigest()
    members[f"blobs/sha256/{digest}"] = raw
    members["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{digest}"}]}).encode()
    out = tmp_path / "multi.tar"
    with tarfile.open(out, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    assert sorted(image.read(out).files) == ["a"]
    assert image.read(out).tags == []


def test_a_file_replacing_a_folder_hides_its_contents(tmp_path: Path) -> None:
    p = build(tmp_path, [{"d": F(kind="dir"), "d/x": "1"}, {"d": "now a file"}])
    img = image.read(p)
    assert sorted(img.files) == ["d"] and img.files["d"].kind == "file"


def test_hard_links_share_kept_content(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("var/lib/dpkg/status")
        info.size = 2
        tf.addfile(info, io.BytesIO(b"ok"))
        link = tarfile.TarInfo("var/lib/dpkg/status-copy")
        link.type = tarfile.LNKTYPE
        link.linkname = "var/lib/dpkg/status"
        tf.addfile(link)
    p = tmp_path / "l.tar"
    with tarfile.open(p, "w") as tf:
        for name, data in (
            ("layer.tar", buf.getvalue()),
            ("config.json", json.dumps({"rootfs": {"diff_ids": []}}).encode()),
            ("manifest.json", json.dumps([{"Config": "config.json", "Layers": ["layer.tar"]}]).encode()),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    img = image.read(p, keep=lambda q: q.startswith("var/"))
    assert img.text("var/lib/dpkg/status-copy") == "ok"
    assert img.files["var/lib/dpkg/status-copy"].kind == "hardlink"
    assert img.layers[0].digest == "layer.tar"


@pytest.mark.skipif(sys.version_info < (3, 14), reason="zstd is in the standard library from Python 3.14")
def test_zstd_layers(tmp_path: Path) -> None:  # pragma: no cover - depends on the Python version
    from compression import zstd  # type: ignore[import-not-found,unused-ignore]

    p = build(tmp_path, [{"a": "1"}], gzip_layers=False)
    with tarfile.open(p) as tf:
        members = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}  # type: ignore[union-attr]
    manifest = json.loads(members["manifest.json"])
    layer = manifest[0]["Layers"][0]
    members[layer] = zstd.compress(members[layer])
    out = tmp_path / "z.tar"
    with tarfile.open(out, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    assert sorted(image.read(out).files) == ["a"]


def test_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"not a tar file at all")
    with pytest.raises(image.ImageError):
        image.read(bad)
    with pytest.raises(image.ImageError):
        image.read(tmp_path / "missing.tar")
    empty = tmp_path / "empty.tar"
    with tarfile.open(empty, "w") as tf:
        info = tarfile.TarInfo("hello.txt")
        tf.addfile(info, io.BytesIO(b""))
    with pytest.raises(image.ImageError, match=r"no manifest\.json"):
        image.read(empty)
    nolist = tmp_path / "nolist.tar"
    with tarfile.open(nolist, "w") as tf:
        data = b"[]"
        info = tarfile.TarInfo("manifest.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(image.ImageError, match="lists no image"):
        image.read(nolist)
    p = build(tmp_path, [{"a": "1"}])
    with tarfile.open(p) as tf:
        members = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}  # type: ignore[union-attr]
    manifest = json.loads(members["manifest.json"])
    members[manifest[0]["Layers"][0]] = b"\x1f\x8bbroken gzip data"
    broken = tmp_path / "broken.tar"
    with tarfile.open(broken, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with pytest.raises(image.ImageError, match="layer 0"):
        image.read(broken)


def test_norm() -> None:
    assert image.norm("./etc/../etc/os-release") == "etc/os-release"
    assert image.norm("/") == "" and image.norm(".") == ""
    assert image.norm("../../etc/passwd") == "etc/passwd"
