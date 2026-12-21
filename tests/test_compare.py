from imgscan import compare
from imgscan.demo import grype_sample, trivy_sample


def test_trivy_and_grype_readers() -> None:
    t = compare.from_trivy(trivy_sample())
    assert t.packages is not None
    assert compare.Pkg("deb", "zlib1g", "1:1.2.13.dfsg-1") in t.packages
    assert compare.Pkg("python", "flask", "3.0.0") in t.packages
    assert t.other == {"gobinary": 1}
    assert ("aws-access-key-id", "/root/.aws/credentials") in t.secrets
    g = compare.from_grype(grype_sample())
    assert g.packages is None and g.other == {"go-module": 1}
    assert compare.Vuln("python", "requests", "2.19.1", frozenset({"GHSA-demo-0001-0001", "CVE-2026-0201"})) in g.vulns
    empty = compare.from_trivy({"Results": None})
    assert empty.packages is None and empty.vulns == []


def test_ids_are_merged_but_two_cves_never_become_one() -> None:
    ours = compare.Report("imgscan", packages=set())
    ours.vulns = [
        compare.Vuln("python", "a", "1", frozenset({"GHSA-1", "CVE-1"})),
        compare.Vuln("deb", "b", "1", frozenset({"DSA-1", "CVE-2", "CVE-3"})),
    ]
    trivy = compare.Report("trivy")
    trivy.vulns = [
        compare.Vuln("python", "a", "1", frozenset({"GHSA-1"})),
        compare.Vuln("deb", "b", "1", frozenset({"CVE-3"})),
    ]
    keys = compare.vuln_keys([ours, trivy])
    assert keys["imgscan"] == {("python", "a", "CVE-1"), ("deb", "b", "CVE-2"), ("deb", "b", "CVE-3")}
    assert keys["trivy"] == {("python", "a", "CVE-1"), ("deb", "b", "CVE-3")}
    ids = compare.Ids()
    ids.union(["B", "A"])
    assert ids.label("B") == "A"


def test_name_keys_and_slug() -> None:
    assert compare.name_key("python", "Flask_Login") == "flask-login"
    assert compare.name_key("npm", "React") == "react"
    assert compare.name_key("deb", "libC6") == "libC6"
    assert compare.slug("docker.io/library/Python:3.9-slim") == "docker.io-library-python-3.9-slim"
