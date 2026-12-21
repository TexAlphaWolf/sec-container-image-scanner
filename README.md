# sec-container-image-scanner

[![CI](https://github.com/TexAlphaWolf/sec-container-image-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-container-image-scanner/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TexAlphaWolf/sec-container-image-scanner/actions/workflows/codeql.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-container-image-scanner/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%E2%80%933.14-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

`imgscan` reads a container image saved with `docker save` and reports what is in it: the packages (Debian, Ubuntu,
Alpine, Python, npm), their known vulnerabilities from [OSV](https://osv.dev), secrets in every layer (including files
a later layer deleted, which are still in the image), and risky configuration (root user, secrets in the environment
or the build history, SSH exposed, setuid files...).

Then it is measured against the two scanners people actually use, [Trivy](https://trivy.dev) and
[Grype](https://github.com/anchore/grype): 20 public images and one trap image with planted problems, all three tools
on the same `docker save` archives, offline, with databases downloaded the same day.

![Vulnerability findings per image for imgscan, Trivy and Grype](docs/measure.png)

## Results

Measured on 2026-12-21 (Intel i7-12700H, 32 GB RAM, Docker Desktop) with Trivy 0.77.0, Grype 0.124.0, the OSV export of
2026-12-20 and Trivy's and Grype's databases of the same day.

| | imgscan | Trivy | Grype |
|---|---|---|---|
| Vulnerability findings (package, vulnerability) on 20 images | 3,341 | 4,625 | 3,838 |
| Shared with imgscan (Jaccard) | - | 3,197 (67.0%) | 3,222 (81.4%) |
| Same, without the two Debian 11 images (18 images) | - | 91.3% | 95.7% |
| Packages listed, same name and version as Trivy | 1,900 (1,860 same) | 1,863 | - |
| Trap image: vulnerable packages found | 3 of 3 | 3 of 3 | 3 of 3 |
| Trap image: secrets found (in deleted files) | 7 of 7 (3 of 3) | 6 of 7 (3 of 3) | not scanned |
| Trap image: configuration problems found | 9 of 9 | not compared | not compared |
| Median time per image, container start included | 1.47 s | 1.89 s | 3.56 s |

What the run printed (`tools/run_real.ps1`):

```text
Debian:11: 1,592 advisories on 598 packages; 0 with no fixed version; records: DLA 886, DSA 706
Debian:12: 69,423 advisories on 3,599 packages; 12,698 with no fixed version; records: DEBIAN 68,284, DSA 806, DLA 333
Alpine:v3.18: 7,547 advisories on 590 packages; 0 with no fixed version; records: ALPINE 7,547
20 images: imgscan 3,341, Trivy 4,625, Grype 3,838 findings; imgscan and Trivy share 3,197 (Jaccard 67.0%), imgscan and Grype 3,222 (Jaccard 81.4%)
```

### What the numbers say

- **Where OSV has the data, the three tools agree.** On the 18 images that are not Debian 11, imgscan and Grype share
  95.7% of their findings and imgscan and Trivy 91.3%; Trivy and Grype share 92.7% with each other.
- **OSV has no unfixed vulnerabilities for Debian 11.** Its Debian 11 advisories are the 1,592 security announcements
  (DSA, DLA), all with a fix; Debian 12 has 12,698 advisories with no fix yet. On the fully updated `debian:11-slim`
  imgscan therefore reports nothing and Trivy 471 findings, most of them "affected, no fix"; on `nginx:1.24`, built on
  Debian 11 and missing later fixes, imgscan reports 234 (all also in Trivy) and Trivy 1,052. 1,289 of the 1,428
  findings only Trivy has come from these two images.
- **Trivy also counts Debian's temporary ids** (`TEMP-0841856-B18BAF`, 174 findings): issues the Debian tracker has not
  matched to a CVE yet, which OSV does not export.
- **On Ubuntu, imgscan finds what Grype finds** (188 and 180 findings, 176 shared); Trivy finds fewer (125, all of them
  also in imgscan).
- **imgscan reads pip's vendored libraries** (`pip/_vendor/vendor.txt`) in every image; Trivy listed them only for the
  newest pip, so 43 Python findings are imgscan's alone.
- **Alpine's security database records only fixed issues** (none of the 7,547 advisories for v3.18 lacks a fix), so
  a current image shows little: 12 findings on `alpine:3`, the same in all three tools. On `alpine:3.18` Grype alone
  reports 15.
- **The trap's only miss** among the tools is Trivy's: a registry password in `/root/.docker/config.json`.

Details in [docs/analysis.md](docs/analysis.md); per-image differences in [docs/results/measure.md](docs/results/measure.md);
imgscan's full report of the trap image in [docs/results/trap.md](docs/results/trap.md).

## Quick start (Docker)

```powershell
git clone https://github.com/TexAlphaWolf/sec-container-image-scanner.git
cd sec-container-image-scanner
docker build -t imgscan .

# scan an image of your own: save it, then read it with no network
docker pull python:3.12-slim
docker save -o python.tar python:3.12-slim
docker run --rm --network none --read-only -v "${PWD}:/data" imgscan scan /data/python.tar --out /data/report
```

Without `--db` the report lists packages, secrets and configuration; for vulnerabilities, download the OSV database:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
& .\tools\get_data.ps1        # OSV exports for Debian, Ubuntu, Alpine, PyPI and npm (1.3 GB), then the index
docker run --rm --network none -v "${PWD}:/data" imgscan scan /data/python.tar --db /data/data/osv --out /data/report
& .\tools\run_real.ps1        # the whole measurement: 20 images, the trap, imgscan, Trivy and Grype
```

`tools/docker_e2e.ps1` (and `tools/docker_e2e.sh`) checks every command of the image on invented images, and scans the
scanner's own image: its package counts must equal what `dpkg-query` and Python's metadata report.

## Local install

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
imgscan demo demo-out                # invented images and an invented OSV database
imgscan scan demo-out/images/debian-app.tar --db demo-out/osv
pytest --cov
```

Python 3.11 to 3.14; the dependencies are `packaging` (PEP 440 versions) and matplotlib (the figure).

## Commands

| Command | What it does |
|---|---|
| `imgscan scan IMAGE.tar... [--db DIR] [--out DIR] [--fail-on HIGH]` | Packages, vulnerabilities, secrets, configuration; exit 1 at or above a severity |
| `imgscan db DIR [--release Debian:12]` | Build the index of an OSV export and show what it holds |
| `imgscan compare imgscan.json --trivy t.json --grype g.json` | One image's three reports in the same terms |
| `imgscan measure RESULTS [--expected bench/trap/expected.json]` | The summary, the figure and the trap's score from `run_real.ps1`'s folder |
| `imgscan cmp dpkg\|apk\|pep440\|semver A B` | Compare two versions the way the package manager does |
| `imgscan demo DIR` / `imgscan render FILE.json` | Invented test data / Markdown from any JSON result |

## How it works

- **Layers** are streamed from the archive (Docker or OCI layout, gzip, zstd or plain) and merged as a container
  runtime does, with whiteouts and opaque folders; nothing is extracted to disk.
- **Packages** come from the package managers' own records (`/var/lib/dpkg/status` and `status.d`,
  `/lib/apk/db/installed`, `*.dist-info`, `node_modules/*/package.json`); Python or npm packages that belong to an OS
  package are not counted twice.
- **Vulnerabilities**: OSV advisories are matched by ecosystem (`Debian:12`, `Alpine:v3.21`, `Ubuntu:24.04:LTS`,
  `PyPI`, `npm`), source package and version range. The four version orders are implemented here and checked in CI
  against the real thing: 3,000 random pairs against `dpkg --compare-versions`, all 769 cases of apk-tools' own test
  file, 15,000 pairs against npm's `semver`; zero differences.
- **Secrets**: 13 rules for formats with a fixed shape (AWS, GitHub, GitLab, Slack, Stripe, Google, npm, PyPI keys,
  private keys, registry logins), with an entropy check and the documentation examples ignored. Every file of every
  layer is read, so a key deleted in a later layer is still found, and marked as such.
- **Configuration**: 11 checks on the image config, the build history and the merged file system.

More in [docs/method.md](docs/method.md), [docs/architecture.md](docs/architecture.md) and
[docs/limitations.md](docs/limitations.md).

## Data and licences

Nothing third-party is stored here. The OSV exports are downloaded by `tools/get_data.ps1` into `data/`, which git
ignores; each source publishes its data under its own licence
([list](https://google.github.io/osv.dev/data/)): CC-BY 4.0 for the GitHub and PyPI advisory databases and OSV's
conversion of Debian's, CC-BY-SA 4.0 for Alpine's and Ubuntu's. The public images are pulled by
`tools/run_real.ps1` and deleted after the scan; their digests are in [docs/results/images.json](docs/results/images.json).
The trap image's secrets are random, generated at build time, and the image is never pushed.

The code is under the [MIT licence](LICENSE).
