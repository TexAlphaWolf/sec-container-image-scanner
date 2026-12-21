# Architecture

```text
image.tar ──► image.py ──► merged file system + kept files ──► inventory.py ──► packages ──┐
 (docker save:  layers streamed, whiteouts applied                (dpkg, apk, Python, npm)   │
  Docker or OCI)      │                                                                      ▼
                      └─ every file of every layer ──► secrets.py              osv.py ◄── index of OSV exports
                                                       (13 rules)              (versions.py: dpkg, apk, PEP 440, semver)
                                                           │                         │
                                          checks.py ◄──────┘                         │
                                          (config, history, files)                   │
                                                           └──────► scan.py ◄────────┘ ──► JSON, Markdown

trivy.json, grype.json, imgscan.json ──► compare.py ──► measure.py ──► report.py (Markdown, figure)
```

## Reading an image (`image.py`)

`docker save` writes a tar holding either a Docker archive (`manifest.json`) or an OCI layout (`index.json` and
`blobs/`, possibly an index of platforms, of which the first is read). Each layer is opened as a stream; its
compression is recognised by its first bytes (gzip, zstd with Python 3.14, or none). Entries are applied in order:

- a file replaces the same path; a file replacing a folder hides the folder's contents;
- `.wh.name` deletes `name` and everything under it;
- `.wh..wh..opq` hides what lower layers had in its folder, but not what the same layer adds;
- paths are normalised (`../../etc/passwd` becomes `etc/passwd`), and nothing is written to disk.

A parent-to-children index makes whiteouts cost the size of what they delete rather than the size of the image. Two
callbacks see the stream: `keep(path)` selects the files whose content the inventory needs (the last version that is
not deleted), and `visit(layer, path, data)` sees every regular file up to 1 MB in every layer, for the secret scan.

## Inventory (`inventory.py`)

The operating system comes from `os-release` (with `debian_version` for Debian testing and `alpine-release` as a
fallback) and decides the OSV ecosystems: `Debian:12`, `Alpine:v3.21`, `Ubuntu:24.04` and `Ubuntu:24.04:LTS`.

| Source | Gives |
|---|---|
| `var/lib/dpkg/status`, `var/lib/dpkg/status.d/*` (distroless) | binary package, version, source package and source version |
| `var/lib/dpkg/info/*.list`, `status.d/*.md5sums` | files that belong to Debian packages |
| `lib/apk/db/installed` | package, version, origin (source) package, files |
| `*.dist-info/METADATA`, `*.egg-info` under `site-packages`/`dist-packages`, at any depth | Python packages, including those vendored inside setuptools |
| `pip/_vendor/vendor.txt` | the libraries pip carries inside itself |
| `node_modules/<name>/package.json`, `node_modules/@scope/<name>/package.json` | npm packages |

A Python or npm package whose metadata file belongs to an OS package is skipped: its vulnerabilities come with the OS
package's.

## Advisories (`osv.py`)

OSV's export is one zip per ecosystem holding one JSON file per advisory: 430,025 advisories, 1.3 GB compressed, almost
1 GB of it Ubuntu's. The first run turns it into an index in one pass with constant memory: each advisory is reduced
to its ids, severity, summary and, per affected package, its ranges, and appended to one compressed shard per
ecosystem (`Debian_12.jsonl.gz`, `Ubuntu_24.04_LTS.jsonl.gz`, ...). The explicit list of affected versions is dropped
when the package has ranges, because the ranges say the same thing (Ubuntu's export is mostly such lists). Building
the index took 189 s.

A scan reads only the shards of its ecosystems, and of those only the lines of the packages present in the image (the
package name is read from the start of each line without parsing the JSON). An image is matched in about a second.

Matching follows the OSV specification: for each range, sorted by version, `introduced` opens it, `fixed` closes it
before that version, `last_affected` after it, `limit` before it; a version listed explicitly is affected too. The
first `fixed` version above the installed one is reported. Severity is the advisory's own label (GitHub's) or the
CVSS 3 base score computed from the vector, else `UNKNOWN`.

## Version ordering (`versions.py`)

- **dpkg**: epoch, then upstream and revision compared by Debian's algorithm (runs of non-digits by character, with
  letters before symbols and `~` before everything, even the end; runs of digits as numbers).
- **apk**: apk-tools' tokens (digits, a letter, suffixes `_alpha` `_beta` `_pre` `_rc` `_cvs` `_svn` `_git` `_hg`
  `_p` with numbers, a `~hash`, an `-rN` revision), compared in order; a number with a leading zero compares as text.
- **PEP 440**: `packaging.version.Version`.
- **semver**: semantic versioning 2.0 (a pre-release sorts before its release, numeric identifiers before
  alphanumeric ones, build metadata ignored).

## Secrets (`secrets.py`) and configuration (`checks.py`)

Each secret rule is a pattern plus cheap substring hints: a file is searched with a regular expression only if it
contains a hint (`AKIA`, `ghp_`, `PRIVATE KEY`...). Binary files (a NUL byte in the first 8 KB) and files in test and
example folders are skipped; matches made of the documentation's example values, or with too little entropy for
their kind, are dropped. Each finding keeps the layer and whether the file is still visible in the final image.

The 11 configuration checks read the image config (`User`, `Env`, `ExposedPorts`, `Healthcheck`), the build history
(build arguments, `ADD` from URLs, `curl | sh`), the merged file system (setuid and setgid files, world-writable paths
outside sticky folders, package manager caches) and the secrets found in deleted files.

## Measuring (`compare.py`, `measure.py`, `report.py`)

`compare.py` reads the three JSON formats into one shape and merges vulnerability ids across tools (see the
[method](method.md)). `measure.py` walks the results folder, scores the trap against `expected.json` and adds up the
totals; `report.py` writes the Markdown and the figure from that JSON only, so `imgscan render` rebuilds any report.
