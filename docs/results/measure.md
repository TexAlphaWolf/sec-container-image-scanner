# imgscan, Trivy and Grype on the same images

20 public images scanned on 2026-12-21 (12th Gen Intel(R) Core(TM) i7-12700H, 32 GB RAM, Docker Desktop); tools: imgscan 1.0.0, trivy 0.77.0, grype 0.124.0.

Databases: osv: export of 2026-12-20T15:15:39Z; trivy: updated 2026-12-20T19:07:01.685488516Z; grype: built 2026-12-20T06:18:31Z.

## Vulnerabilities (Debian, Ubuntu, Alpine, Python and npm packages)

|  | imgscan | Trivy | Grype |
|---|---|---|---|
| Findings (package, vulnerability) | 3,341 | 4,625 | 3,838 |
| Shared with imgscan | - | 3,197 | 3,222 |
| Jaccard with imgscan | - | 67.0% | 81.4% |

Trivy and Grype share 3,748 findings (Jaccard 79.5%); all three agree on 3,169. Out of scope (other package kinds): Trivy 1,566, Grype 443 findings.

By package kind, imgscan against Trivy:

| Kind | imgscan | Trivy | Both |
|---|---|---|---|
| deb | 2902 | 4227 | 2801 |
| apk | 268 | 270 | 268 |
| python | 63 | 20 | 20 |
| npm | 108 | 108 | 108 |

## Packages (imgscan against Trivy's package list)

imgscan 1,900, Trivy 1,863; same name and version 1,860, same name 1,834.

## Time

| Tool | Median per image (s) | Total (s) |
|---|---|---|
| imgscan | 1.47 | 30.1 |
| trivy | 1.89 | 46.0 |
| grype | 3.56 | 81.5 |

## Per image

| Image | OS | Size | Packages i/T | imgscan | Trivy | Grype | i&T | i&G | Secrets i | Secrets T | Seconds |
|---|---|---|---|---|---|---|---|---|---|---|---|
| alpine:3.18 | Alpine Linux v3.18 | 3.4 MB | 15/15 | 0 | 0 | 15 | 0 | 0 | 0 | 0 | imgscan 0.6 trivy 0.63 grype 2.24 |
| alpine:3 | Alpine Linux v3.25 | 3.8 MB | 16/16 | 12 | 12 | 12 | 12 | 12 | 0 | 0 | imgscan 0.61 trivy 0.55 grype 2.27 |
| debian:11-slim | Debian GNU/Linux 11 (bullseye) | 31.4 MB | 96/96 | 0 | 471 | 211 | 0 | 0 | 0 | 0 | imgscan 1.26 trivy 1.97 grype 3.55 |
| debian:12-slim | Debian GNU/Linux 12 (bookworm) | 29.2 MB | 88/88 | 202 | 213 | 197 | 198 | 197 | 0 | 0 | imgscan 1.12 trivy 1.22 grype 3.01 |
| debian:13-slim | Debian GNU/Linux 13 (trixie) | 30.5 MB | 78/78 | 187 | 198 | 183 | 183 | 183 | 0 | 0 | imgscan 1.12 trivy 1.61 grype 3.17 |
| ubuntu:22.04 | Ubuntu 22.04.5 LTS | 30.4 MB | 101/101 | 113 | 74 | 111 | 74 | 107 | 0 | 0 | imgscan 1.54 trivy 1.27 grype 3.08 |
| ubuntu:24.04 | Ubuntu 24.04.5 LTS | 30.3 MB | 92/92 | 75 | 51 | 69 | 51 | 69 | 0 | 0 | imgscan 1.47 trivy 1.58 grype 3.48 |
| python:3.9-slim | Debian GNU/Linux 13 (trixie) | 45.0 MB | 127/105 | 611 | 597 | 579 | 581 | 579 | 0 | 0 | imgscan 1.68 trivy 1.56 grype 3.92 |
| python:3.14-slim | Debian GNU/Linux 13 (trixie) | 43.9 MB | 106/106 | 194 | 205 | 187 | 190 | 187 | 0 | 0 | imgscan 1.62 trivy 3.14 grype 3.94 |
| python:3.12-alpine | Alpine Linux v3.25 | 17.9 MB | 57/39 | 36 | 20 | 20 | 19 | 19 | 0 | 0 | imgscan 1.06 trivy 1.23 grype 3.15 |
| node:18-alpine | Alpine Linux v3.21 | 43.2 MB | 209/210 | 160 | 160 | 162 | 160 | 159 | 0 | 0 | imgscan 2.26 trivy 2.81 grype 5.76 |
| node:22-slim | Debian GNU/Linux 12 (bookworm) | 78.9 MB | 274/275 | 253 | 264 | 248 | 249 | 248 | 0 | 0 | imgscan 2.38 trivy 3.93 grype 6.84 |
| nginx:1.24 | Debian GNU/Linux 11 (bullseye) | 57.4 MB | 142/142 | 234 | 1052 | 600 | 234 | 222 | 0 | 0 | imgscan 1.6 trivy 7.75 grype 4.32 |
| nginx:alpine | Alpine Linux v3.24 | 28.4 MB | 72/72 | 19 | 19 | 19 | 19 | 19 | 0 | 0 | imgscan 1.17 trivy 1.86 grype 4.03 |
| redis:7.0 | Debian GNU/Linux 12 (bookworm) | 42.5 MB | 89/89 | 395 | 407 | 386 | 391 | 386 | 0 | 0 | imgscan 1.59 trivy 1.91 grype 3.58 |
| postgres:15-alpine | Alpine Linux v3.25 | 113.4 MB | 45/45 | 12 | 13 | 13 | 12 | 12 | 0 | 0 | imgscan 2.44 trivy 4.57 grype 8.17 |
| httpd:2.4 | Debian GNU/Linux 13 (trixie) | 45.6 MB | 112/112 | 347 | 356 | 341 | 341 | 341 | 0 | 0 | imgscan 1.47 trivy 2.51 grype 3.98 |
| memcached:1.6 | Debian GNU/Linux 13 (trixie) | 32.9 MB | 82/82 | 193 | 204 | 189 | 189 | 189 | 0 | 0 | imgscan 1.24 trivy 1.35 grype 3.33 |
| haproxy:2.8 | Debian GNU/Linux 13 (trixie) | 40.2 MB | 83/83 | 189 | 200 | 185 | 185 | 185 | 0 | 0 | imgscan 1.36 trivy 2.15 grype 3.49 |
| golang:1.22-alpine | Alpine Linux v3.21 | 70.2 MB | 16/17 | 109 | 109 | 111 | 109 | 108 | 1 | 0 | imgscan 2.54 trivy 2.38 grype 6.2 |
| imgscan-trap:1.0 (trap) | Debian GNU/Linux 12 (bookworm) | 62.0 MB | 130/112 | 411 | 414 | 397 | 398 | 397 | 7 | 6 | imgscan 2.24 trivy 2.88 grype 4.31 |

## Trap image (planted problems)

| Tool | Vulnerable packages | Secrets | Secrets in deleted files | Configuration checks |
|---|---|---|---|---|
| imgscan | 3/3 | 7/7 | 3/3 | 9/9 |
| trivy | 3/3 | 6/7 | 3/3 | - |
| grype | 3/3 | not scanned | not scanned | - |

## Differences, by image

### alpine:3.18

- only grype (15): apk busybox CVE-2024-58251, apk busybox CVE-2025-46394, apk busybox CVE-2025-60876, apk busybox-binsh CVE-2024-58251, apk busybox-binsh CVE-2025-46394, apk busybox-binsh CVE-2025-60876, apk musl CVE-2026-40200, apk musl CVE-2026-6042
- only imgscan, not grype (0): 

### alpine:3


### debian:11-slim

- only trivy (471): deb apt CVE-2011-3374, deb apt CVE-2026-109518, deb bash CVE-2022-3715, deb bash TEMP-0841856-B18BAF, deb bsdutils CVE-2022-0563, deb bsdutils CVE-2025-14104, deb bsdutils CVE-2026-13595, deb bsdutils CVE-2026-27456
- only imgscan, not trivy (0): 
- only grype (211): deb apt CVE-2011-3374, deb bash CVE-2022-3715, deb bsdutils CVE-2022-0563, deb bsdutils CVE-2025-14104, deb bsdutils CVE-2026-13595, deb bsdutils CVE-2026-27456, deb bsdutils CVE-2026-3184, deb bsdutils CVE-2026-53613
- only imgscan, not grype (0): 

### debian:12-slim

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (5): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb zlib1g CVE-2023-45853

### debian:13-slim

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941

### ubuntu:22.04

- only trivy (0): 
- only imgscan, not trivy (39): deb coreutils CVE-2016-2781, deb gcc-12-base CVE-2026-114690, deb gcc-12-base CVE-2026-114691, deb gcc-12-base CVE-2026-115455, deb gcc-12-base CVE-2026-115456, deb gcc-12-base CVE-2026-125709, deb gpgv CVE-2022-3219, deb libacl1 CVE-2026-54369
- only grype (4): deb libgssapi-krb5-2 CVE-2025-57736, deb libk5crypto3 CVE-2025-57736, deb libkrb5-3 CVE-2025-57736, deb libkrb5support0 CVE-2025-57736
- only imgscan, not grype (6): deb libgnutls30 CVE-2026-95209, deb perl-base CVE-2017-20230, deb perl-base CVE-2025-15649, deb perl-base CVE-2025-40909, deb perl-base CVE-2026-15534, deb perl-base CVE-2026-40558

### ubuntu:24.04

- only trivy (0): 
- only imgscan, not trivy (24): deb bsdutils CVE-2026-78410, deb coreutils CVE-2016-2781, deb gpgv CVE-2022-3219, deb libacl1 CVE-2026-54369, deb libacl1 CVE-2026-54370, deb libblkid1 CVE-2026-78410, deb libc-bin CVE-2016-20013, deb libc-bin CVE-2026-148716
- only grype (0): 
- only imgscan, not grype (6): deb libgnutls30t64 CVE-2026-95209, deb perl-base CVE-2017-20230, deb perl-base CVE-2025-15649, deb perl-base CVE-2025-40909, deb perl-base CVE-2026-15534, deb perl-base CVE-2026-40558

### python:3.9-slim

- only trivy (16): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb liblzma5 TEMP-1147318-639065, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F
- only imgscan, not trivy (30): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, python certifi CVE-2023-37920, python certifi CVE-2024-39689, python certifi CVE-2026-144304, python idna CVE-2024-3651
- only grype (0): 
- only imgscan, not grype (32): deb ca-certificates DSA-6572-1, deb liblzma5 DSA-6549-1, deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, python certifi CVE-2023-37920, python certifi CVE-2024-39689
- packages only imgscan (18): python cachecontrol 0.12.11, python certifi 2022.12.7, python chardet 5.1.0, python colorama 0.4.6, python distlib 0.3.6, python distro 1.8.0, python idna 3.4, python msgpack 1.0.4
- packages only Trivy (0): 
- version differs: python packaging 21.3,24.2 vs 24.2, python platformdirs 2.6.2,4.2.2 vs 4.2.2, python setuptools 44.0.0,79.0.1 vs 79.0.1, python typing-extensions 4.12.2,4.4.0 vs 4.12.2

### python:3.14-slim

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (7): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, python setuptools CVE-2025-47273, python setuptools CVE-2026-59890, python setuptools GHSA-xmj3-9gf7-h52w

### python:3.12-alpine

- only trivy (1): apk krb5-libs CVE-2026-155441
- only imgscan, not trivy (17): python certifi CVE-2026-144304, python idna CVE-2026-45409, python msgpack CVE-2026-114613, python msgpack CVE-2026-57585, python pygments CVE-2026-4539, python requests CVE-2024-47081, python requests CVE-2026-25645, python setuptools CVE-2025-47273
- only grype (1): apk krb5-libs CVE-2026-155441
- only imgscan, not grype (17): python certifi CVE-2026-144304, python idna CVE-2026-45409, python msgpack CVE-2026-114613, python msgpack CVE-2026-57585, python pygments CVE-2026-4539, python requests CVE-2024-47081, python requests CVE-2026-25645, python setuptools CVE-2025-47273
- packages only imgscan (18): python cachecontrol 0.14.1, python certifi 2024.8.30, python distlib 0.3.9, python distro 1.9.0, python idna 3.10, python msgpack 1.1.0, python packaging 24.2, python platformdirs 4.3.6
- packages only Trivy (0): 

### node:18-alpine

- only grype (3): apk busybox CVE-2025-60876, apk busybox-binsh CVE-2025-60876, apk ssl_client CVE-2025-60876
- only imgscan, not grype (1): apk zlib CVE-2026-22184
- packages only imgscan (0): 
- packages only Trivy (1): npm yarn 1.22.22

### node:22-slim

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (5): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb zlib1g CVE-2023-45853
- packages only imgscan (0): 
- packages only Trivy (1): npm yarn 1.22.22

### nginx:1.24

- only trivy (818): deb apt CVE-2011-3374, deb apt CVE-2026-109518, deb bash CVE-2022-3715, deb bash TEMP-0841856-B18BAF, deb bsdutils CVE-2022-0563, deb bsdutils CVE-2025-14104, deb bsdutils CVE-2026-13595, deb bsdutils CVE-2026-27456
- only imgscan, not trivy (0): 
- only grype (378): deb apt CVE-2011-3374, deb bash CVE-2022-3715, deb bsdutils CVE-2022-0563, deb bsdutils CVE-2025-14104, deb bsdutils CVE-2026-13595, deb bsdutils CVE-2026-27456, deb bsdutils CVE-2026-3184, deb bsdutils CVE-2026-53613
- only imgscan, not grype (12): deb ca-certificates DLA-4485-1, deb ca-certificates DLA-4726-1, deb curl CVE-2025-9086, deb curl DLA-4213-1, deb libcurl4 CVE-2025-9086, deb libcurl4 DLA-4213-1, deb tzdata DLA-3972-1, deb tzdata DLA-4085-1

### nginx:alpine


### redis:7.0

- only trivy (16): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb liblzma5 TEMP-1147318-639065, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (9): deb liblzma5 DLA-4783-1, deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb tzdata DLA-4792-1, deb tzdata DLA-4854-1, deb tzdata DLA-4867-1

### postgres:15-alpine

- only trivy (1): apk krb5-libs CVE-2026-155441
- only imgscan, not trivy (0): 
- only grype (1): apk krb5-libs CVE-2026-155441
- only imgscan, not grype (0): 

### httpd:2.4

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (6): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb librtmp1 CVE-2026-112060, deb librtmp1 CVE-2026-112061
- only grype (0): 
- only imgscan, not grype (6): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb librtmp1 CVE-2026-112060, deb librtmp1 CVE-2026-112061

### memcached:1.6

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941

### haproxy:2.8

- only trivy (15): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941
- only grype (0): 
- only imgscan, not grype (4): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941

### golang:1.22-alpine

- only grype (3): apk busybox CVE-2025-60876, apk busybox-binsh CVE-2025-60876, apk ssl_client CVE-2025-60876
- only imgscan, not grype (1): apk zlib CVE-2026-22184
- packages only imgscan (0): 
- packages only Trivy (1): npm d3-pprof 2.0.0

### imgscan-trap:1.0

- only trivy (16): deb bash TEMP-0841856-B18BAF, deb liblzma5 TEMP-0000000-071C74, deb liblzma5 TEMP-0000000-6EAC3E, deb liblzma5 TEMP-0000000-BA0480, deb libseccomp2 TEMP-0000000-402D17, deb libseccomp2 TEMP-0000000-414660, deb libseccomp2 TEMP-0000000-43231F, deb libseccomp2 TEMP-0000000-AE2C66
- only imgscan, not trivy (13): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, python certifi CVE-2026-144304, python msgpack CVE-2026-114613, python msgpack CVE-2026-57585, python pygments CVE-2026-4539
- only grype (0): 
- only imgscan, not grype (14): deb libpam-modules CVE-2025-8941, deb libpam-modules-bin CVE-2025-8941, deb libpam-runtime CVE-2025-8941, deb libpam0g CVE-2025-8941, deb zlib1g CVE-2023-45853, python certifi CVE-2026-144304, python msgpack CVE-2026-114613, python msgpack CVE-2026-57585
- packages only imgscan (14): python cachecontrol 0.14.1, python distlib 0.3.9, python distro 1.9.0, python msgpack 1.1.0, python packaging 24.2, python platformdirs 4.3.6, python pygments 2.18.0, python pyproject-hooks 1.2.0
- packages only Trivy (0): 
- version differs: python certifi 2024.8.30,2026.11.20 vs 2026.11.20, python idna 2.7,3.10 vs 2.7, python requests 2.19.1,2.32.3 vs 2.19.1, python urllib3 1.23,1.26.20 vs 1.23
