import json
from pathlib import Path

import pytest

from imgscan import cli, report


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    rc = cli.main(list(args))
    out, err = capsys.readouterr()
    return rc, out, err


def test_scan_writes_reports(demo_root: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out, err = run(
        capsys,
        "scan",
        str(demo_root["debian"]),
        "--db",
        str(demo_root["db"]),
        "--out",
        str(tmp_path),
        "--json",
        str(tmp_path / "one.json"),
    )
    assert rc == 0
    assert out == (
        "demo/debian-app:1.0: Debian GNU/Linux 12 (bookworm), 11 packages, 11 vulnerabilities (1 critical, 1 high), "
        "5 secrets (3 in deleted files), 10 configuration findings\n"
    )
    assert "16 records (Alpine 3, Debian 7, PyPI 4, npm 2)" in err
    doc = json.loads((tmp_path / "debian-app.json").read_text())
    assert doc["summary"]["os_advisories"] is True
    assert doc == json.loads((tmp_path / "one.json").read_text())
    assert (tmp_path / "debian-app.md").read_text() == report.render_scan(doc)
    rc, out, _ = run(capsys, "render", str(tmp_path / "debian-app.json"))
    assert out == report.render_scan(doc)


def test_fail_on_and_no_database(demo_root: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, "scan", str(demo_root["debian"]), "--db", str(demo_root["db"]), "--fail-on", "CRITICAL")[0] == 1
    rc, out, _ = run(capsys, "scan", str(demo_root["alpine"]), "--db", str(demo_root["db"]), "--fail-on", "MEDIUM")
    assert rc == 0 and "1 vulnerabilities (0 critical, 0 high)" in out
    rc, out, _ = run(
        capsys,
        "scan",
        str(demo_root["alpine"]),
        str(demo_root["debian_oci"]),
        "--no-secrets",
        "--json",
        str(tmp_path / "many"),
    )
    assert rc == 0 and "0 vulnerabilities" in out and "0 secrets" in out
    assert sorted(p.name for p in (tmp_path / "many").iterdir()) == ["alpine-app.json", "debian-app-oci.json"]


def test_measure_db_compare_cmp_and_demo(demo_root: dict, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    res = demo_root["results"]
    rc, out, _ = run(capsys, "measure", str(res), "--expected", str(res / "expected.json"), "--out", str(tmp_path))
    assert rc == 0 and out.startswith("1 images: imgscan 1, Trivy 0, Grype 0 findings")
    m = json.loads((tmp_path / "measure.json").read_text())
    assert (tmp_path / "measure.md").read_text() == report.render_measure(m)
    assert (tmp_path / "measure.png").read_bytes()[:4] == b"\x89PNG"
    trap = m["trap"]
    assert trap["imgscan"] == {
        "vulnerable_packages": [3, 3],
        "secrets": [5, 5],
        "deleted_secrets": [3, 3],
        "missed_secrets": [],
        "checks": [10, 10],
        "missed_checks": [],
    }
    assert trap["trivy"]["secrets"] == [3, 5] and trap["grype"] == {"vulnerable_packages": [2, 3]}
    rc, out, _ = run(capsys, "render", str(tmp_path / "measure.json"), "-o", str(tmp_path / "again.md"))
    assert (tmp_path / "again.md").read_text() == (tmp_path / "measure.md").read_text()
    rc, out, _ = run(capsys, "db", str(demo_root["db"]), "--release", "Debian:12", "--release", "Debian:9")
    assert "Debian:12: 6 advisories on 5 packages; 2 with no fixed version; records: DEBIAN 5, DSA 1\n" in out
    assert "Debian:9: 0 advisories on 0 packages; 0 with no fixed version; records: none\n" in out
    assert out.startswith(
        "16 records, last modified 2026-12-01\n  Alpine: 3 affected packages (v3.18, v3.19)\n  Debian: 7 affected packages (11, 12)"
    )
    folder = res / "demo-debian-app-1.0"
    rc, out, _ = run(
        capsys,
        "compare",
        str(folder / "imgscan.json"),
        "--trivy",
        str(folder / "trivy.json"),
        "--grype",
        str(folder / "grype.json"),
    )
    c = json.loads(out)
    assert c["vulnerabilities"]["imgscan&trivy"] == 9 and c["vulnerabilities"]["only_trivy"] == [
        "deb bash CVE-2026-0999"
    ]
    assert c["packages"]["same_name_and_version"] == 11
    with pytest.raises(SystemExit):
        cli.main(["compare", str(folder / "imgscan.json")])
    assert run(capsys, "cmp", "apk", "1.2.3_rc1-r0", "1.2.3-r0")[1] == "1.2.3_rc1-r0 < 1.2.3-r0\n"
    assert run(capsys, "cmp", "semver", "1.0.0", "1.0.0+b")[1] == "1.0.0 = 1.0.0+b\n"
    assert run(capsys, "cmp", "dpkg", "2", "1")[1] == "2 > 1\n"
    rc, out, _ = run(capsys, "demo", str(tmp_path / "d"))
    assert rc == 0 and "results:" in out


def test_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, _, err = run(capsys, "scan", str(tmp_path / "missing.tar"))
    assert rc == 2 and err.startswith("imgscan: ")
    rc, _, err = run(capsys, "scan", str(tmp_path / "x.tar"), "--db", str(tmp_path / "nodb"))
    assert rc == 2 and "no OSV database folder" in err
    rc, _, err = run(capsys, "cmp", "dpkg", "x:1", "1")
    assert rc == 2


def test_report_helpers() -> None:
    assert report.size(10) == "10 B" and report.size(2048) == "2.0 KB" and report.size(3 * 1024**3) == "3.0 GB"
    assert report.pct(None) == "n/a" and report.pct(0.5) == "50.0%"
    assert report.clean("a|b\nc") == "a\\|b c"
