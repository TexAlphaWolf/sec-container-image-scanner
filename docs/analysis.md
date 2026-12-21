# Analysis

All numbers come from [`results/measure.json`](results/measure.json), written by `imgscan measure` from the reports of
the run of 2026-12-21; [`results/measure.md`](results/measure.md) lists every image and its differences.

## Overall

| | imgscan | Trivy | Grype |
|---|---|---|---|
| Findings on 20 images | 3,341 | 4,625 | 3,838 |
| Shared with imgscan | - | 3,197 | 3,222 |
| Jaccard with imgscan | - | 67.0% | 81.4% |
| Findings on the 18 images that are not Debian 11 | 3,107 | 3,102 | 3,027 |
| Jaccard with imgscan there | - | 91.3% | 95.7% |

Trivy and Grype share 3,748 findings (Jaccard 79.5%) on all 20 images and 92.7% on the 18; all three agree on 3,169.
Outside the compared package kinds Trivy reports 1,566 findings, all on Go binaries (redis, postgres, golang), and
Grype 443 (Go modules and binaries it identifies by their content); imgscan does not read Go or Java.

By package kind, against Trivy:

| Kind | imgscan | Trivy | Both |
|---|---|---|---|
| Debian and Ubuntu packages | 2,902 | 4,227 | 2,801 |
| Alpine packages | 268 | 270 | 268 |
| Python | 63 | 20 | 20 |
| npm | 108 | 108 | 108 |

## Why they differ

**1. OSV has no unfixed advisories for Debian 11.** The `imgscan db --release` lines of the run:

```text
Debian:11: 1,592 advisories on 598 packages; 0 with no fixed version; records: DLA 886, DSA 706
Debian:12: 69,423 advisories on 3,599 packages; 12,698 with no fixed version; records: DEBIAN 68,284, DSA 806, DLA 333
```

For Debian 12, OSV converts the whole security tracker (`DEBIAN-CVE-...` records, fixed or not); for Debian 11 only the
security announcements (DSA, and DLA from the long-term support team), which by definition carry a fix. On a fully
updated Debian 11 image none of those fixes is missing: on `debian:11-slim` imgscan reports nothing, while Trivy
reports 471 findings and Grype 211, most of them "affected, no fix yet". `nginx:1.24` is built on Debian 11 and misses
later fixes: imgscan reports the 234 that announcements cover, all of them also in Trivy, and Trivy reports 1,052,
Grype 600. These two images account for 1,289 of the 1,428 findings only Trivy has. It is a limit of the data, not of the
matching: the same code finds 202 vulnerabilities on `debian:12-slim`, 198 of them also in Trivy.

**2. Debian's temporary ids.** Trivy reports 174 findings named `TEMP-...` (for example `TEMP-0841856-B18BAF` on bash):
issues the Debian tracker has recorded but not tied to a CVE. OSV's Debian export leaves them out; so does Grype.

**3. Disputed or not-yet-triaged CVEs.** `CVE-2025-8941` (Linux-PAM) is in OSV's Debian 12 and 13 data with no fix, and
imgscan reports it on the four PAM packages of every Debian 12 and 13 image; neither Trivy nor Grype does. `zlib1g`
`CVE-2023-45853` is in imgscan and Trivy but not in Grype. Each database applies Debian's triage (`unimportant`,
`not-affected`, `ignored`) its own way.

**4. Ubuntu.** imgscan finds 188 vulnerabilities on the two Ubuntu images, Grype 180 (176 shared), Trivy 125, all of
them also found by imgscan. The extra findings are old, unfixed issues such as `coreutils CVE-2016-2781`, which
Ubuntu's data lists as affected.

**5. Python libraries inside pip and setuptools.** pip carries its own copies of requests, urllib3, certifi, idna and
others in `pip/_vendor`, listed in `vendor.txt`; setuptools carries some as full `.dist-info` folders. imgscan reads
both in every image (75 vendored packages across the 20 images). Trivy listed pip's for `python:3.14-slim` (pip 26.3)
but not for `python:3.9-slim` and `python:3.12-alpine`, so 43 Python findings, all on these vendored copies, are
imgscan's alone. They are real copies of vulnerable code; whether pip ever runs the vulnerable part is another
question.

**6. Alpine.** Alpine's security database records only fixed issues (all 7,547 advisories for v3.18, all 9,159 for
v3.21 have a fix), so a current Alpine image shows little and the three tools agree almost exactly: 268 of 270
findings shared with Trivy. Grype adds a few by other means (15 on `alpine:3.18`, 3 on the images with `busybox
CVE-2025-60876`); `krb5-libs CVE-2026-155441` is in Trivy and Grype but not in the OSV export.

## Packages

imgscan lists 1,900 packages, Trivy 1,863; 1,860 are the same name and version. The difference is the vendored Python
copies above (imgscan reads `vendor.txt` for every pip) and two `package.json` files outside `node_modules` that Trivy
counts as packages (`yarn 1.22.22` in the two Node images, `d3-pprof` in Go's source tree).

## The trap image

| Planted | imgscan | Trivy | Grype |
|---|---|---|---|
| Vulnerable packages (requests 2.19.1, urllib3 1.23, lodash 4.17.15) | 3 of 3 | 3 of 3 | 3 of 3 |
| Secrets | 7 of 7 | 6 of 7 | not scanned |
| Secrets in files deleted by a later layer | 3 of 3 | 3 of 3 | not scanned |
| Configuration problems | 9 of 9 | not compared | not compared |

Trivy missed the registry login in `/root/.docker/config.json`. Both secret scanners read every layer, so the AWS key
pair and the Slack token deleted by a later `RUN rm` were found: deleting a file in a later layer does not remove it
from the image. imgscan also says that they are no longer visible, which is exactly the case a reviewer would miss by
looking inside a running container. imgscan's full report of the trap image is in [`results/trap.md`](results/trap.md).

## False positives in the secret scan

On the 20 public images imgscan reports one secret: `/usr/local/go/src/crypto/x509/platform_root_key.pem` in
`golang:1.22-alpine`, a private key Go ships for its own tests outside a `testdata` folder. Trivy reports none. Before
test and example folders were skipped, the Go image alone gave three findings, all test keys.

## Time

| Tool | Median per image | All 20 images |
|---|---|---|
| imgscan | 1.47 s | 30.1 s |
| Trivy | 1.89 s | 46.0 s |
| Grype | 3.56 s | 81.5 s |

Each run includes starting a container and opening a database. imgscan reads only the advisories of the packages in the
image; on the first runs, when it still loaded whole ecosystems, an Ubuntu image took 10 to 12 seconds.
