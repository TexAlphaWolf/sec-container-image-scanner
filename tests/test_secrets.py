import random
import string

import pytest

from imgscan import secrets
from imgscan.demo import tokens

RNG = random.Random(3)
ALNUM = string.ascii_letters + string.digits


def pick(chars: str, n: int) -> str:
    return "".join(RNG.choice(chars) for _ in range(n))


def found(text: str, path: str = "app/x") -> list[str]:
    return [r.id for r, _, _ in secrets.scan(path, 0, text.encode())]


def test_every_rule_finds_its_format() -> None:
    t = tokens(11)
    assert found(f"key={t['aws_key_id']}") == ["aws-access-key-id"]
    assert found(f"aws_secret_access_key = {t['aws_secret']}") == ["aws-secret-access-key"]
    assert found(f"token: {t['github']}") == ["github-token"]
    assert found("x " + "github_" + "pat_" + pick(ALNUM + "_", 82)) == ["github-fine-grained-token"]
    assert found("gl" + "pat-" + pick(ALNUM, 20)) == ["gitlab-token"]
    assert found(t["slack"]) == ["slack-token"]
    assert found(
        "https://hooks.slack.com/services/T"
        + pick("ABCDEF0123", 8)
        + "/B"
        + pick("ABCDEF0123", 8)
        + "/"
        + pick(ALNUM, 24)
    ) == ["slack-webhook"]
    assert found(t["stripe"]) == ["stripe-secret-key"]
    assert found("AI" + "za" + pick(ALNUM + "_-", 35)) == ["google-api-key"]
    assert found("np" + "m_" + pick(ALNUM, 36)) == ["npm-token"]
    assert found("py" + "pi-AgEIcHlwaS5vcmc" + pick(ALNUM, 60)) == ["pypi-token"]
    assert found(t["private_key"]) == ["private-key"]
    assert found('{"auths": {"r": {"auth": "ZGVwbG95OnNlY3JldA=="}}}', ".docker/config.json") == [
        "docker-registry-auth"
    ]
    assert found('{"auth": "ZGVwbG95OnNlY3JldA=="}', "app/config.json") == []


def test_what_is_not_a_secret() -> None:
    assert found("AKIAIOSFODNN7" + "EXAMPLE") == []
    assert found("aws_secret_access_key = " + "a" * 40) == []  # too regular
    assert found("-----BEGIN RSA PRIVATE KEY-----\nparsing code mentions the header\n") == []
    assert found("token = ghp_" + "x" * 36) == []
    assert secrets.scan("bin/x", 0, b"\x00\x01" + tokens()["github"].encode()) == []


def test_private_key_rule_is_linear() -> None:
    import time

    evil = b"-----BEGIN PRIVATE KEY-----\n-: " + b"\r\n-: " * 20000
    t0 = time.perf_counter()
    assert secrets.scan("app/k", 0, evil) == []
    assert time.perf_counter() - t0 < 1.0
    header = "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,AB\r\n\r\n"
    assert found(header + "A" * 30 + "b" * 40) == ["private-key"]


def test_collector_dedupes_and_marks_deleted_files() -> None:
    c = secrets.Collector(skip=("usr/share/",))
    t = tokens(5)
    c.visit(0, "app/a", t["github"].encode())
    c.visit(0, "app/a", t["github"].encode())
    c.visit(1, "app/a", t["github"].encode())
    c.visit(0, "usr/share/doc/x", t["github"].encode())
    c.visit(0, "usr/local/go/src/crypto/tls/testdata/key.pem", t["private_key"].encode())
    c.visit(0, "app/main_test.go", t["private_key"].encode())
    got = c.results({"app/a": 1})
    assert c.test_files == 2
    every = secrets.Collector(all_paths=True)
    every.visit(0, "app/tests/k.pem", t["private_key"].encode())
    assert (
        len(every.results({})) == 1
        and secrets.is_test_path("src/test_x.py")
        and not secrets.is_test_path("app/latest/x")
    )
    assert [(s.layer, s.visible) for s in got] == [(0, False), (1, True)]
    assert c.files == 3 and got[0].as_dict()["match"].startswith("ghp_")


@pytest.mark.parametrize(("value", "want"), [(b"abcd", "****"), (b"abcdefghij", "abcd******")])
def test_redact(value: bytes, want: str) -> None:
    assert secrets.redact(value) == want


def test_entropy() -> None:
    assert secrets.entropy(b"") == 0.0
    assert secrets.entropy(b"aaaa") == 0.0
    assert round(secrets.entropy(b"abcd"), 3) == 2.0
