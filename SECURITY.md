# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/TexAlphaWolf/sec-container-image-scanner/security/advisories/new)
for this repository instead. Describe the problem, how to reproduce it and the version you used; you will get an
answer within a week.

## What this tool does with your images

- `imgscan` reads image archives written by `docker save`. Layers are streamed and never extracted to disk, so a
  crafted path inside a layer (`../../etc/passwd`) cannot write anywhere; paths are normalised before use.
- It makes no network connection. `tools/get_data.ps1` downloads OSV's database exports and `tools/run_real.ps1`
  pulls the public images and lets Trivy and Grype update their databases, only when you run them; every scan runs
  in a container with `--network none`.
- Secrets found in an image are written to reports redacted: the first four characters, then asterisks.
- The Docker image runs as an unprivileged user (uid 10001) and works with a read-only root and read-only inputs.

The trap image (`bench/trap`) contains random tokens and keys in real formats, generated during its build: none is
stored in this repository and none is a working credential. It is built locally and never pushed.
