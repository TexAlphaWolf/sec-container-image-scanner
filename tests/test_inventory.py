from pathlib import Path

from imgscan import image, inventory
from imgscan.demo import write_image


def read(tmp_path: Path, files: dict) -> image.Image:
    p = write_image(tmp_path / "i.tar", [files], {}, ["x"])
    return image.read(p, keep=inventory.wanted)


def test_operating_systems(tmp_path: Path) -> None:
    deb = read(
        tmp_path,
        {
            "etc/os-release": 'ID=debian\nPRETTY_NAME="Debian GNU/Linux trixie/sid"\n',
            "etc/debian_version": "trixie/sid\n",
        },
    )
    os_ = inventory.detect_os(deb)
    assert os_ is not None and os_.version == "" and os_.ecosystems == ()
    deb13 = read(tmp_path, {"usr/lib/os-release": 'ID=debian\nVERSION_ID="13"\n'})
    assert inventory.detect_os(deb13).ecosystems == ("Debian:13",)  # type: ignore[union-attr]
    testing = read(tmp_path, {"etc/os-release": "ID=debian\n", "etc/debian_version": "13.1\n"})
    assert inventory.detect_os(testing).ecosystems == ("Debian:13",)  # type: ignore[union-attr]
    ubuntu = read(tmp_path, {"etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n'})
    assert inventory.detect_os(ubuntu).ecosystems == ("Ubuntu:24.04", "Ubuntu:24.04:LTS")  # type: ignore[union-attr]
    alpine = read(tmp_path, {"etc/alpine-release": "3.20.3\n"})
    a = inventory.detect_os(alpine)
    assert a is not None and a.ecosystems == ("Alpine:v3.20",) and a.name == "Alpine Linux v3.20.3"
    assert inventory.detect_os(read(tmp_path, {"hello": "x"})) is None
    other = read(tmp_path, {"etc/os-release": "ID=fedora\nVERSION_ID=41\n"})
    assert inventory.detect_os(other).ecosystems == ()  # type: ignore[union-attr]


def test_dpkg_status_and_distroless(tmp_path: Path) -> None:
    status = (
        "Package: libfoo1\nStatus: install ok installed\nVersion: 1.2-3\nSource: foo (1.2-2)\nDescription: x\n more text\n\n"
        "Package: bar\nStatus: hold ok installed\nVersion: 2.0\n\n"
        "Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\n"
        "Package: noversion\nStatus: install ok installed\n"
    )
    img = read(
        tmp_path,
        {
            "var/lib/dpkg/status": status,
            "var/lib/dpkg/status.d/base": "Package: base-files\nVersion: 12.4\nSource: base-files\n",
            "var/lib/dpkg/status.d/base.md5sums": "abc  usr/lib/python3/dist-packages/x-1.dist-info/METADATA\n",
            "usr/lib/python3/dist-packages/x-1.dist-info/METADATA": "Name: x\nVersion: 1\n",
            "usr/local/lib/python3.11/site-packages/y.egg-info": "Metadata-Version: 1.0\nName: y\nVersion: 0.1\n",
            "usr/local/lib/python3.11/site-packages/broken-1.dist-info/METADATA": "Summary: no name\n",
            "usr/local/lib/python3.11/site-packages/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA": "Name: jaraco.context\nVersion: 5.3.0\n",
            "usr/local/lib/python3.11/site-packages/pip/_vendor/vendor.txt": "CacheControl==0.14.4  # comment\n# a comment\nurllib3==2.8.0\nweird line\n",
        },
    )
    pkgs = {(p.kind, p.name): p for p in inventory.packages(img)}
    assert sorted(pkgs) == [
        ("deb", "bar"),
        ("deb", "base-files"),
        ("deb", "libfoo1"),
        ("python", "CacheControl"),
        ("python", "jaraco.context"),
        ("python", "urllib3"),
        ("python", "y"),
    ]
    foo = pkgs[("deb", "libfoo1")]
    assert (foo.advisory_name, foo.advisory_version, foo.version) == ("foo", "1.2-2", "1.2-3")
    assert pkgs[("deb", "bar")].advisory_name == "bar"
    assert pkgs[("deb", "base-files")].path == "var/lib/dpkg/status.d/base"
    assert pkgs[("python", "y")].as_dict()["kind"] == "python"


def test_apk_and_npm(tmp_path: Path) -> None:
    img = read(
        tmp_path,
        {
            "lib/apk/db/installed": "P:musl\nV:1.2.4-r1\no:musl\nF:lib\nR:a.so\n\nP:noversion\n\nbad line\nP:ssl\nV:3.1-r0\n",
            "app/node_modules/a/package.json": '{"name": "a", "version": "1.0.0"}',
            "app/node_modules/@s/b/package.json": '{"name": "@s/b", "version": "2.0.0"}',
            "app/node_modules/a/node_modules/c/package.json": '{"name": "c", "version": "3.0.0"}',
            "app/node_modules/bad/package.json": "{not json",
            "app/node_modules/nover/package.json": '{"name": "nover"}',
            "app/node_modules/list/package.json": "[]",
            "app/package.json": '{"name": "app", "version": "0.0.1"}',
        },
    )
    names = sorted((p.kind, p.name, p.version, p.source) for p in inventory.packages(img))
    assert names == [
        ("apk", "musl", "1.2.4-r1", "musl"),
        ("apk", "ssl", "3.1-r0", "ssl"),
        ("npm", "@s/b", "2.0.0", ""),
        ("npm", "a", "1.0.0", ""),
        ("npm", "c", "3.0.0", ""),
    ]


def test_normalise_python() -> None:
    assert inventory.normalise_python("Foo_Bar.baz") == "foo-bar-baz"
