import pytest

from imgscan import versions as V


def sign(x: int) -> int:
    return (x > 0) - (x < 0)


@pytest.mark.parametrize(
    ("a", "b", "want"),
    [
        ("1.0", "1.0", 0),
        ("1.0-1", "1.0-2", -1),
        ("1:1.0", "2.0", 1),
        ("1.0~rc1", "1.0", -1),
        ("1.0~rc1-1", "1.0-1", -1),
        ("1.0+deb12u1", "1.0", 1),
        ("2.36-9+deb12u3", "2.36-9+deb12u4", -1),
        ("3.0.11-1~deb12u2", "3.0.11-1", -1),
        ("1.2a", "1.2", 1),
        ("1.02", "1.2", 0),
        ("0:1.0", "1.0", 0),
        ("1.0-1ubuntu0.1", "1.0-1", 1),
    ],
)
def test_dpkg(a: str, b: str, want: int) -> None:
    assert sign(V.dpkg(a, b)) == want
    assert sign(V.dpkg(b, a)) == -want


def test_dpkg_rejects_bad_versions() -> None:
    with pytest.raises(V.BadVersion):
        V.dpkg("x:1.0", "1.0")
    with pytest.raises(V.BadVersion):
        V.dpkg("-1", "1.0")


@pytest.mark.parametrize(
    ("a", "b", "want"),
    [
        ("1.2.3-r0", "1.2.3-r1", -1),
        ("1.2.3_rc1-r0", "1.2.3-r0", -1),
        ("1.2.3_p1-r0", "1.2.3-r0", 1),
        ("1.2.3a", "1.2.3", 1),
        ("1.2.3_alpha", "1.2.3_beta", -1),
        ("1.10", "1.9", 1),
        ("1.01", "1.1", -1),  # a leading zero: compared as text
        ("3.1.2-r0", "3.1.4-r0", -1),
        ("1.0~abc", "1.0", 1),
        ("1.0_git20260101", "1.0", 1),
        ("2.0", "2.0", 0),
        ("1.0", "1.0bc", -1),  # invalid after the letter: the valid one is smaller
    ],
)
def test_apk(a: str, b: str, want: int) -> None:
    assert sign(V.apk(a, b)) == want
    assert sign(V.apk(b, a)) == -want


def test_apk_validity() -> None:
    assert V.apk_valid("1.2.3_rc1-r4")
    assert V.apk_valid("1.0~abcdef")
    for bad in (
        "1.0-x",
        "1.0_foo",
        "abc",
        "1.0.",
        "1.0_rc1.2",
        "1.0-r1-r2",
        "1.0~xyz",
        "1.0~",
        "1.0a.1",
        "1.0~ab~cd",
        "1.0_",
    ):
        assert not V.apk_valid(bad), bad


def test_pep440() -> None:
    assert V.pep440("2.19.1", "2.20.0") < 0
    assert V.pep440("1.0rc1", "1.0") < 0
    assert V.pep440("1.0.post1", "1.0") > 0
    assert V.pep440("1.0", "1.0.0") == 0
    with pytest.raises(V.BadVersion):
        V.pep440("not a version", "1.0")


@pytest.mark.parametrize(
    ("a", "b", "want"),
    [
        ("1.0.0", "1.0.0", 0),
        ("1.0.0-alpha", "1.0.0", -1),
        ("1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
        ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("1.0.0-rc.1", "1.0.0", -1),
        ("1.0.0+build.1", "1.0.0", 0),
        ("v4.17.15", "4.17.19", -1),
        ("10.0.0", "9.9.9", 1),
    ],
)
def test_semver(a: str, b: str, want: int) -> None:
    assert sign(V.semver(a, b)) == want
    assert sign(V.semver(b, a)) == -want


def test_semver_rejects_loose_versions() -> None:
    for bad in ("1.0", "01.0.0", "1.0.0-", "latest"):
        with pytest.raises(V.BadVersion):
            V.semver(bad, "1.0.0")
