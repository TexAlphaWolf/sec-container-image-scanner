# Method

## Questions

1. Does imgscan list the same packages as an established scanner, and read their versions the way the package
   managers do?
2. On real images, how close are its vulnerability findings to Trivy's and Grype's, and why do they differ?
3. On an image where the answer is known, what does each tool find?
4. How long does each tool take on the same input?

## Images

Twenty public images from Docker Hub ([`bench/images.txt`](../bench/images.txt)): Alpine, Debian, Ubuntu, Python,
Node.js, nginx, Redis, PostgreSQL, httpd, Memcached, HAProxy and Go. Some tags are deliberately old (`alpine:3.18`,
`debian:11-slim`, `python:3.9-slim`, `node:18-alpine`, `nginx:1.24`, `redis:7.0`, `golang:1.22-alpine`) because they carry
known, fixed vulnerabilities. Tags move, so the digest each tag pointed to on the day is recorded in
[`results/images.json`](results/images.json); the operating systems turned out to be Alpine 3.18 to 3.25, Debian 11 to 13
and Ubuntu 22.04 and 24.04.

The **trap image** ([`bench/trap`](../bench/trap)) is built from `python:3.12-slim-bookworm` with problems planted on
purpose, listed in [`bench/trap/expected.json`](../bench/trap/expected.json):

- three packages with published vulnerabilities: `requests 2.19.1`, `urllib3 1.23` (Python) and `lodash 4.17.15` (npm,
  only its `package.json`);
- seven secrets in real formats, random and generated during the build: a GitHub token and a Stripe key in `/app/.env`,
  an RSA private key, a registry login in `/root/.docker/config.json`, and an AWS key pair and a Slack token written in
  one layer and deleted in the next;
- nine configuration problems: no `USER`, a password in `ENV`, a token in a build argument (kept in the history), SSH
  exposed, a setuid binary, a world-writable file, apt lists left behind, no `HEALTHCHECK`, secrets in deleted files.

## Procedure

`tools/get_data.ps1` downloads OSV's exports (one `all.zip` per ecosystem: Debian, Ubuntu, Alpine, PyPI, npm) and
builds imgscan's index. `tools/run_real.ps1` then, on the same day:

1. builds imgscan and the trap image, pulls Trivy 0.77.0 and Grype 0.124.0, and lets both download their databases
   (Trivy's vulnerability and Java databases, Grype's database): the only step with network for the scanners;
2. for each image: `docker pull`, `docker save` to a tar file, then runs the three tools on that file, one after the
   other, each in its own container with `--network none`:
   - `imgscan scan /images/x.tar --db /osv --json ...`
   - `trivy image --input /images/x.tar --scanners vuln,secret --list-all-pkgs --offline-scan --skip-db-update ...`
   - `grype docker-archive:/images/x.tar -o json` with database updates off;
3. times each run with `Measure-Command` (container start included, the same for all three);
4. summarises with `imgscan measure`.

## Comparing three reports

Each report is reduced to findings `(package kind, package name, vulnerability)`:

- **kinds** compared: Debian and Ubuntu packages, Alpine packages, Python, npm, the four kinds imgscan reads. What Trivy
  and Grype report for other kinds (Go binaries, Java archives, unidentified binaries) is counted separately as out of
  scope;
- **names** are compared as the ecosystem does: Python names normalised (PEP 503), npm names in lower case, OS package
  names as they are (all three tools report the binary package, `libc6`, not the source, `glibc`);
- **vulnerabilities** have several ids (an OSV Debian record `DEBIAN-CVE-2024-1234` with its upstream CVE, a GitHub
  advisory `GHSA-...` with its CVE alias, Grype's related ids). All ids that appear together in one finding are merged
  (union-find), except that two different CVEs are never merged: a Debian announcement that fixes three CVEs counts as
  three findings. A finding is named by its CVE when it has one.

Agreement between two tools is the Jaccard index of their finding sets: shared findings divided by all findings of
either. Packages are compared with Trivy's full list (`--list-all-pkgs`) by kind, name and version; Grype's JSON does
not list packages without findings.

For the trap image, a planted package counts as found when the tool reports at least one vulnerability on it; a
planted secret when the tool reports a secret of the same kind (GitHub, Stripe, AWS key id, AWS secret, Slack, private
key, registry login) in the same file.

## Version ordering

A package is affected when its version falls in an advisory's range, so the order of versions decides everything.
imgscan implements the four orders itself, and `tools/check_versions.py` compares them with the reference tools (CI
runs it on every push):

| Scheme | Reference | Comparisons | Differences |
|---|---|---|---|
| dpkg (Debian, Ubuntu) | `dpkg --compare-versions`, random versions with epochs, revisions and `~` | 3,000 | 0 |
| apk (Alpine) | every case of apk-tools' own `test/unit/version.data` | 769 | 0 |
| semver (npm) | npm's `semver` package 7.8.6, random versions with pre-releases and build metadata | 15,000 | 0 |
| PEP 440 (Python) | `packaging.version`, the reference implementation itself | - | - |

The scanner's own image is a further check, run by `tools/docker_e2e.ps1` on every build: imgscan must count exactly
as many Debian packages as `dpkg-query` and as many Python packages as `importlib.metadata` (87 and 13).
