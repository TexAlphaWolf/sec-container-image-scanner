from pathlib import Path

from imgscan import checks, image
from imgscan.demo import F, write_image


def run(tmp_path: Path, files: dict, config: dict, history: list[str]) -> dict[str, list[str]]:
    p = write_image(tmp_path / "c.tar", [files], config, history)
    return {c.id: c.evidence for c in checks.run(image.read(p), [])}


def test_a_careful_image_has_no_findings(tmp_path: Path) -> None:
    got = run(
        tmp_path,
        {"tmp": F(kind="dir", mode=0o1777), "app/run": F(b"x", mode=0o755)},
        {
            "User": "app",
            "Healthcheck": {"Test": ["CMD", "true"]},
            "Env": ["PASSWORD_FILE=/run/secrets/db", "TOKEN=", "API_KEY=${KEY}"],
            "ExposedPorts": {"8080/tcp": {}},
        },
        ["/bin/sh -c #(nop) ADD file:abc in / ", "|1 TOKEN= /bin/sh -c make"],
    )
    assert got == {}


def test_each_finding(tmp_path: Path) -> None:
    files = {f"bin/s{i}": F(b"x", mode=0o4755) for i in range(25)}
    files["bin/g"] = F(b"x", mode=0o2755)
    files["root/.cache/pip/x"] = F(b"cache")
    files["var/cache/apk/empty"] = F(b"")
    got = run(
        tmp_path,
        files,
        {"User": "0:0", "Env": ["AWS_SECRET_ACCESS_KEY=abc123"], "ExposedPorts": {"22/tcp": {}, "3389/tcp": {}}},
        [
            "ADD https://example.invalid/x.tgz /opt/",
            "/bin/sh -c wget -qO- https://x.invalid | sudo bash",
            "|1 GITHUB_TOKEN=abc /bin/sh -c " + "y" * 200,
        ],
    )
    assert sorted(got) == ["IS001", "IS002", "IS003", "IS004", "IS005", "IS006", "IS007", "IS008", "IS010"]
    assert got["IS001"] == ["User is '0:0'"]
    assert got["IS006"] == ["22/tcp (SSH)", "3389/tcp (RDP)"]
    assert len(got["IS008"]) == 21 and got["IS008"][-1] == "... and 6 more" and "/bin/g (setgid)" in got["IS008"]
    assert got["IS003"][0].startswith("GITHUB_TOKEN=... in: |1 GITHUB_TOKEN=abc") and got["IS003"][0].endswith("...")
    assert got["IS010"] == ["/root/.cache/pip/ (pip cache): 1 files, 5 bytes"]
