# Limitations

## What imgscan does not read

- **Go, Java, Rust and .NET.** Binaries and archives are not opened, so Go modules compiled into a binary, JARs and
  similar are not inventoried. On the measured images this is where most of what Trivy (1,566 findings on Go
  binaries) and Grype (443) report beyond the compared kinds comes from.
- **Other Linux distributions.** RPM-based images (Red Hat, Fedora, Amazon Linux, Rocky), Wolfi and Chainguard images
  are detected as an operating system but their packages are not read.
- **Lock files and application manifests.** Only installed packages count: `requirements.txt`, `package-lock.json`,
  `poetry.lock` and the `package.json` of an application are not read, nor a `package.json` outside `node_modules`.
- **Images that are not saved archives.** imgscan reads what `docker save` writes; it does not pull from a registry or
  talk to a Docker daemon.

## Limits of the data

- **Unfixed vulnerabilities exist only where OSV exports them.** For Debian 11 and older, OSV has the security
  announcements only, all with a fix, so unfixed issues are invisible (see the [analysis](analysis.md)); Alpine's own
  database records only fixed issues in every release. Trivy's and Grype's databases add other sources and report
  more on those images.
- **No Debian `TEMP-` ids**: issues not yet tied to a CVE are not in OSV.
- **Severity** is often `UNKNOWN` for OS packages: OSV's Debian and Alpine records carry no severity of their own, and
  imgscan does not look up NVD. It computes the CVSS 3 base score when the record has a vector; CVSS 4 vectors are not
  scored.
- **The database is a snapshot.** Results depend on the day of the OSV export; the measurement downloaded the three
  databases the same day, still a few hours apart.

## Limits of the matching

- **Source packages.** Debian, Ubuntu and Alpine advisories name the source package; imgscan maps each binary package
  to its source as dpkg and apk record it. A binary built from a source with a different version (binNMU, `+b1`) is
  matched on the source version, as the advisories intend.
- **Triage.** Debian's `unimportant`, `not-affected` and `ignored` decisions reach imgscan only as far as OSV encodes
  them; some disputed CVEs (`CVE-2025-8941` on Linux-PAM) are reported where Trivy and Grype do not report them.
- **Vendored copies** of Python libraries inside pip and setuptools are reported like installed packages, although pip
  may never run the vulnerable code.

## Limits of the secret scan

- Rules exist for 13 well-defined formats only. Generic passwords in configuration files, database URLs with
  credentials, JWTs and keys without a recognisable prefix are not searched; a format-specific scanner trades recall
  for very few false alarms.
- Files over 1 MB (configurable) and binary files are skipped, and so are test and example folders (`test`, `tests`,
  `testdata`, `__tests__`, `fixtures`, `examples`, files named `*_test.*` or `test_*`) unless `--all-paths` is given.
- A secret is reported with its first four characters only; the tool does not check whether it is still valid.

## Limits of the measurement

- **20 images** chosen to cover the common bases and some old tags; they are not a random sample of what runs in
  production, and application images (with lock files, Go or Java) would favour Trivy and Grype.
- **Agreement is not correctness.** Where the tools disagree the analysis explains the cause, but nobody checked each
  finding by hand; the trap image is the only ground truth, and it is small.
- **Timing** includes starting a container for every run, the same for all three tools, on one PC.
