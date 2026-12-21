import json
import os
import zipfile
from pathlib import Path

import pytest

from imgscan import osv
from imgscan.inventory import Package
from imgscan.versions import dpkg, pep440, semver


def aff(events: list, versions: tuple = ()) -> osv.Affected:
    return osv.Affected(
        "X-1", ("X-1",), "", "UNKNOWN", (tuple((k, v) for e in events for k, v in e.items()),), frozenset(versions)
    )


@pytest.mark.parametrize(
    ("version", "events", "hit", "fixed"),
    [
        ("1.0", [{"introduced": "0"}, {"fixed": "1.1"}], True, "1.1"),
        ("1.1", [{"introduced": "0"}, {"fixed": "1.1"}], False, ""),
        ("0.9", [{"introduced": "1.0"}, {"fixed": "1.1"}], False, ""),
        ("1.0.5", [{"introduced": "1.0"}, {"last_affected": "1.0.5"}], True, ""),
        ("1.0.6", [{"introduced": "1.0"}, {"last_affected": "1.0.5"}], False, ""),
        ("2.5", [{"fixed": "3.0"}, {"introduced": "2.0"}, {"fixed": "1.5"}, {"introduced": "0"}], True, "3.0"),
        ("1.7", [{"fixed": "3.0"}, {"introduced": "2.0"}, {"fixed": "1.5"}, {"introduced": "0"}], False, ""),
        ("1.0", [{"introduced": "0"}, {"limit": "1.0"}], False, ""),
        ("5.0", [{"introduced": "0"}], True, ""),
    ],
)
def test_ranges(version: str, events: list, hit: bool, fixed: str) -> None:
    assert osv.affected_by(version, aff(events), pep440) == (hit, fixed)


def test_versions_list_and_bad_range_versions() -> None:
    assert osv.affected_by("1.0.0", aff([], ("1.0.0",)), semver) == (True, "")
    # listed explicitly but outside the ranges: still affected, and the next fixed version is given
    assert osv.affected_by("0.9", aff([{"introduced": "1.0"}, {"fixed": "1.5"}], ("0.9",)), pep440) == (True, "1.5")
    # an OSV record's version list is kept only when the package has no range
    rec = {
        "id": "A",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "a"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "versions": ["1"],
            },
            {"package": {"ecosystem": "PyPI", "name": "b"}, "versions": ["1"]},
        ],
    }
    assert [(n, a.versions) for _, n, a in osv.entries(rec)] == [("a", frozenset()), ("b", frozenset({"1"}))]
    assert osv.affected_by("1.0.0", aff([{"introduced": "not-semver"}]), semver) == (False, "")
    assert osv.affected_by("1:1.0-1", aff([{"introduced": "0"}, {"fixed": "1:1.0-2"}]), dpkg) == (True, "1:1.0-2")


def test_load_index_and_match(demo_root: dict, tmp_path: Path) -> None:
    db = osv.load(demo_root["db"])
    assert db.records == 16 and db.ecosystems == {"Alpine": 3, "Debian": 7, "PyPI": 4, "npm": 2}
    index = Path(demo_root["db"]) / osv.INDEX
    assert (index / "meta.json").exists() and (index / "Debian_12.jsonl.gz").exists()
    again = osv.load(demo_root["db"])  # from the index: nothing loaded until asked
    assert again.index == index and again.shards == {} and again.modified == db.modified
    assert again.candidates("Debian:12", "glibc") == db.candidates("Debian:12", "glibc") != []
    assert list(again.shards) == ["Debian:12"]
    assert (
        again.candidates("Ubuntu:24.04", "glibc") == []
        and again.candidates("PyPI", "Requests")[0].id == "GHSA-demo-0001-0001"
    )
    assert osv.load(demo_root["db"], use_index=False).records == 16
    pkgs = [
        Package("libc6", "2.36-9+deb12u3", "deb", "s", 0, "glibc", "2.36-9+deb12u3"),
        Package("Requests", "2.19.1", "python", "p", 0),
        Package("weird", "not a version", "python", "p", 0),
        Package("requests", "not a version", "python", "p", 0),
    ]
    found, bad = osv.match(db, pkgs, ("Debian:12",))
    assert bad == 1
    assert [(f.package, f.key, f.fixed) for f in found] == [
        ("libc6", "CVE-2026-0001", "2.36-9+deb12u4"),
        ("libc6", "CVE-2026-0002", "2.36-9+deb12u4"),
        ("Requests", "CVE-2026-0201", "2.20.0"),
    ]
    assert found[2].severity == "MEDIUM" and found[2].as_dict()["ids"] == ["GHSA-demo-0001-0001", "CVE-2026-0201"]


def test_loose_json_files_and_missing_folder(tmp_path: Path) -> None:
    rec = {
        "id": "PYSEC-1",
        "modified": "2026-01-01",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "a"}, "ranges": [{"type": "GIT", "events": []}]}],
    }
    (tmp_path / "PYSEC-1.json").write_text(json.dumps(rec))
    (tmp_path / "notes.json").write_text("[]")
    other = {"id": "X", "affected": [{"package": {"ecosystem": "Maven", "name": "x"}}, {"package": {}}]}
    (tmp_path / "X.json").write_text(json.dumps(other))
    db = osv.load(tmp_path)
    assert db.records == 2 and db.candidates("PyPI", "A")[0].ranges == ()
    with pytest.raises(FileNotFoundError):
        osv.load(tmp_path / "nope")


def test_index_is_rebuilt_when_a_zip_changes_and_skipped_when_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "PyPI"
    folder.mkdir()
    rec = {"id": "A", "modified": "2026-01-01", "affected": [{"package": {"ecosystem": "PyPI", "name": "a"}}]}
    with zipfile.ZipFile(folder / "all.zip", "w") as z:
        z.writestr("A.json", json.dumps(rec))
    assert osv.load(tmp_path).records == 1
    meta = tmp_path / osv.INDEX / "meta.json"
    old = meta.stat().st_mtime
    os.utime(meta, (old - 100, old - 100))  # the zip is now newer than the index
    db = osv.load(tmp_path)
    assert db.index is not None and db.records == 1 and meta.stat().st_mtime >= old - 1  # rebuilt from the zip
    meta.write_text('{"format": 0}')  # an index of another format is rebuilt
    assert osv.load(tmp_path).index is not None and '"format": 3' in meta.read_text()
    import shutil

    shutil.rmtree(tmp_path / osv.INDEX)
    (tmp_path / osv.INDEX).write_text("not a folder")  # replaced by the index
    assert osv.load(tmp_path).index == tmp_path / osv.INDEX
    shutil.rmtree(tmp_path / osv.INDEX)

    def read_only(*a: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(osv, "build_index", read_only)
    db = osv.load(tmp_path)  # cannot be written: everything in memory
    assert db.index is None and db.records == 1 and db.candidates("PyPI", "a")


def test_cvss_and_severity() -> None:
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert osv.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert osv.cvss3_score("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H") == 9.9
    assert osv.cvss3_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N") == 0.0
    assert osv.cvss3_score("CVSS:4.0/AV:N") is None and osv.cvss3_score("CVSS:3.1/AV:N") is None
    assert [osv.label(x) for x in (0, 3.9, 4.0, 7.0, 9.0)] == ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert osv.severity({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert (
        osv.severity({"database_specific": "x", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]})
        == "UNKNOWN"
    )
    assert osv.keys_of(["GHSA-1", "PYSEC-2"]) == ("GHSA-1",) and osv.keys_of(["X-1"]) == ("X-1",)
    assert osv.scheme("Ubuntu:24.04:LTS") == "dpkg" and osv.scheme("Maven") is None


def test_prefetch_reads_only_the_wanted_packages(tmp_path: Path) -> None:
    folder = tmp_path / "npm"
    folder.mkdir()
    recs = [
        {
            "id": f"N-{i}",
            "modified": "2026-01-01",
            "affected": [{"package": {"ecosystem": "npm", "name": name}, "versions": ["1.0.0"]}],
        }
        for i, name in enumerate(["left-pad", "café", "other"])
    ]
    with zipfile.ZipFile(folder / "all.zip", "w") as z:
        for r in recs:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    db = osv.load(tmp_path)
    db.prefetch("npm", ["café"])
    assert list(db.shards["npm"]) == ["café"] and db.loaded["npm"] == {"café"}
    assert db.candidates("npm", "left-pad")[0].id == "N-0"  # read on demand, in a second pass
    assert sorted(db.shards["npm"]) == ["café", "left-pad"]
    db.prefetch("Debian:12", ["x"])  # not in this database: nothing to read
    assert db.candidates("npm", "missing") == []
