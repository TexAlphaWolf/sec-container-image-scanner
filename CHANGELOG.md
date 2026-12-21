# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-21

### Added

- `imgscan scan`: reads images saved with `docker save` (Docker archive or OCI layout; gzip, zstd or plain layers),
  merging layers with whiteouts and opaque folders, without extracting anything.
- Inventory of Debian and Ubuntu packages (dpkg status and distroless `status.d`, with source packages), Alpine
  packages, Python packages (including vendored copies in pip and setuptools) and npm packages, without counting a
  package twice when an OS package owns it.
- Vulnerability matching against OSV's exports for Debian, Ubuntu, Alpine, PyPI and npm, with an index built in one
  pass at constant memory and read only for the packages present; version ordering for dpkg, apk, PEP 440 and semver,
  checked in CI against dpkg, apk-tools' test data and npm's semver.
- Secret scan of every file of every layer (13 rules), marking secrets in files deleted by a later layer.
- 11 configuration checks on the image config, the build history and the file system.
- `imgscan compare` and `imgscan measure`: imgscan, Trivy and Grype reports in the same terms; a trap image with
  planted problems; `tools/run_real.ps1` runs the whole measurement offline in Docker.
- Docker image (non-root, read-only root, no network), end-to-end scripts for PowerShell and bash that also check the
  scanner's own image against dpkg and Python, CI on Linux, Windows and macOS with Python 3.11 to 3.14, CodeQL.
- Measured on 20 public images: Jaccard agreement with Grype 81.4% (95.7% without the two Debian 11 images, for which
  OSV has no unfixed advisories) and with Trivy 67.0% (91.3%); 7 of 7 planted secrets found.

[1.0.0]: https://github.com/TexAlphaWolf/sec-container-image-scanner/releases/tag/v1.0.0
