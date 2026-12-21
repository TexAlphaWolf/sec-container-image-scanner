"""Version ordering for the four package worlds the scanner reads.

Each comparator returns a negative number, zero or a positive number, like C's `strcmp`.

- `dpkg`: Debian and Ubuntu (epoch, upstream, revision; `~` sorts before everything, even the end of the string).
- `apk`: Alpine (`1.2.3_rc1-r0`: digits, a letter, suffixes such as `_alpha` or `_p`, a commit hash, a revision).
- `pep440`: Python packages, through `packaging.version`.
- `semver`: npm (semantic versioning 2.0, pre-releases sort before the release, build metadata is ignored).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import cache

from packaging.version import InvalidVersion, Version


class BadVersion(ValueError):
    """The text is not a version in that scheme."""


# --- dpkg ------------------------------------------------------------------------------------------------------------

_DIGITS = frozenset("0123456789")
_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _order(c: str) -> int:
    if c in _DIGITS:
        return 0
    if c in _LETTERS:
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and a[i] not in _DIGITS) or (j < len(b) and b[j] not in _DIGITS):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and a[i] in _DIGITS and j < len(b) and b[j] in _DIGITS:
            if not first:
                first = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i] in _DIGITS:
            return 1
        if j < len(b) and b[j] in _DIGITS:
            return -1
        if first:
            return first
    return 0


@cache
def _dpkg_parse(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isdigit():
            raise BadVersion(f"bad epoch in {e}:{v}")
        epoch = int(e)
    upstream, _, revision = v.rpartition("-") if "-" in v else (v, "", "")
    if not upstream:
        raise BadVersion(f"empty version: {v!r}")
    return epoch, upstream, revision


def dpkg(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_parse(a)
    eb, ub, rb = _dpkg_parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# --- apk -------------------------------------------------------------------------------------------------------------

# token kinds, in the order apk-tools uses them: a later kind may only follow an earlier one
INITIAL, DIGIT, LETTER, SUFFIX, SUFFIX_NO, HASH, REVISION, END, INVALID = range(9)
_SUFFIXES = {"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "": 4, "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9}
_NONE = _SUFFIXES[""]
_HEX = frozenset("0123456789abcdefABCDEF")


def _apk_tokens(v: str) -> list[tuple[int, int, str]]:
    """(kind, number, text) for every token, ending with END or INVALID."""
    out: list[tuple[int, int, str]] = []
    i = 0

    def digits(kind: int) -> None:
        nonlocal i
        start = i
        while i < len(v) and v[i] in _DIGITS:
            i += 1
        text = v[start:i]
        out.append((kind, int(text), text) if text else (INVALID, 0, ""))

    digits(INITIAL)
    while out[-1][0] < END:
        last = out[-1][0]
        if i >= len(v):
            out.append((END, 0, ""))
            break
        c = v[i]
        if "a" <= c <= "z":
            if last > DIGIT:
                out.append((INVALID, 0, ""))
            else:
                out.append((LETTER, ord(c), c))
                i += 1
        elif c == "." or c in _DIGITS:
            if c == "." and last > DIGIT:
                out.append((INVALID, 0, ""))
                continue
            if c == ".":
                i += 1
            if last in (INITIAL, DIGIT):
                digits(DIGIT)
            elif last == SUFFIX:
                digits(SUFFIX_NO)
            else:
                out.append((INVALID, 0, ""))
        elif c == "_":
            if last > SUFFIX_NO:
                out.append((INVALID, 0, ""))
                continue
            i += 1
            start = i
            while i < len(v) and "a" <= v[i] <= "z":
                i += 1
            name = v[start:i]
            if not name or name not in _SUFFIXES or name == "":
                out.append((INVALID, 0, ""))
            else:
                out.append((SUFFIX, _SUFFIXES[name], name))
        elif c == "~":
            if last >= HASH:
                out.append((INVALID, 0, ""))
                continue
            i += 1
            start = i
            while i < len(v) and v[i] in _HEX:
                i += 1
            text = v[start:i]
            out.append((HASH, 0, text) if text else (INVALID, 0, ""))
        elif c == "-":
            if last >= REVISION or not v.startswith("-r", i):
                out.append((INVALID, 0, ""))
                continue
            i += 2
            digits(REVISION)
        else:
            out.append((INVALID, 0, ""))
    return out


def _apk_token_cmp(kind: int, an: int, at: str, bn: int, bt: str) -> int:
    if kind == DIGIT and (at.startswith("0") or bt.startswith("0")):
        return (at > bt) - (at < bt)  # a leading zero: compare as text, like Gentoo
    if kind in (INITIAL, DIGIT, SUFFIX_NO, REVISION, LETTER, SUFFIX):
        return (an > bn) - (an < bn)
    return (at > bt) - (at < bt)


@cache
def _apk_cached(v: str) -> tuple[tuple[int, int, str], ...]:
    return tuple(_apk_tokens(v))


def apk_valid(v: str) -> bool:
    return _apk_cached(v)[-1][0] == END


def apk(a: str, b: str) -> int:
    ta, tb = _apk_cached(a), _apk_cached(b)
    n = 0
    while True:
        ka, na, xa = ta[n]
        kb, nb, xb = tb[n]
        if ka != kb or ka >= END:
            break
        r = _apk_token_cmp(ka, na, xa, nb, xb)
        if r:
            return r
        n += 1
    if ka == kb:
        return 0
    # the common part is equal: the longer version is greater, unless what follows is a pre-release suffix
    if ka == SUFFIX and na < _NONE:
        return -1
    if kb == SUFFIX and nb < _NONE:
        return 1
    if ka > kb:
        return -1
    return 1


# --- PEP 440 ---------------------------------------------------------------------------------------------------------


@cache
def _pep440(v: str) -> Version:
    try:
        return Version(v)
    except InvalidVersion as e:
        raise BadVersion(str(e)) from None


def pep440(a: str, b: str) -> int:
    va, vb = _pep440(a), _pep440(b)
    return (va > vb) - (va < vb)


# --- SemVer (npm) ----------------------------------------------------------------------------------------------------

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$"
)


@cache
def _semver(v: str) -> tuple[tuple[int, int, int], tuple[str, ...]]:
    m = _SEMVER.match(v.strip())
    if not m:
        raise BadVersion(f"not a semantic version: {v!r}")
    pre = tuple(m.group(4).split(".")) if m.group(4) else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), pre


def _pre_cmp(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    if not a or not b:
        return (not a) - (not b)  # no pre-release is greater
    for x, y in zip(a, b, strict=False):
        if x == y:
            continue
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            return (int(x) > int(y)) - (int(x) < int(y))
        if xn != yn:
            return -1 if xn else 1  # numeric identifiers sort first
        return (x > y) - (x < y)
    return (len(a) > len(b)) - (len(a) < len(b))


def semver(a: str, b: str) -> int:
    (ca, pa), (cb, pb) = _semver(a), _semver(b)
    if ca != cb:
        return (ca > cb) - (ca < cb)
    return _pre_cmp(pa, pb)


COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "dpkg": dpkg,
    "apk": apk,
    "pep440": pep440,
    "semver": semver,
}
