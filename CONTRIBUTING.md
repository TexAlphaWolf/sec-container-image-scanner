# Contributing

Thank you for taking the time to help.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
```

All four must pass; CI runs the same on Python 3.11 to 3.14, on Linux, Windows and macOS, checks the version
comparators against dpkg, apk-tools and npm's semver (`tools/check_versions.py`), and runs the Docker image end to end.

## Version ordering

A change to `src/imgscan/versions.py` must keep `tools/check_versions.py` at zero differences:

```bash
curl -fsSL -o version.data https://raw.githubusercontent.com/alpinelinux/apk-tools/84f46aecf4100b943c55eeab327da9ba28aff1d1/test/unit/version.data
mkdir semver && npm install --prefix semver semver@7.8.6
python tools/check_versions.py --apk version.data --semver-dir semver   # dpkg is used when installed
```

## Secret rules

A new rule in `src/imgscan/secrets.py` needs a test that builds a matching value at run time. Never commit a token or
key, not even a fake one in a real format: GitHub's push protection blocks it, and it teaches scanners to ignore
this repository.

## Commit messages

Short imperative subject line in English ("Add GitLab token rule"), with a body when the reason is not obvious.
