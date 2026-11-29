"""Version comparison per package manager and version range filters.

``compare(manager, a, b)`` follows the native algorithm of each package manager:

- dpkg:   epoch, upstream, revision with dpkg's verrevcmp (``~`` sorts before everything)
- rpm:    epoch, version, release with rpmvercmp (incl. ``~`` and ``^``)
- pacman: epoch, version, pkgrel with alpm's vercmp
- apk:    apk-tools token comparison (``_alpha`` < ``_rc`` < none < ``_p``, ``-r<N>``)

``VersionSpec`` parses filters like ``<3.0.15`` or ``>=1.24,<1.26.3``. Parts that the filter
version leaves out are not compared: ``<3.13.0`` ignores the epoch and the Debian revision/RPM
release of the installed version, so it behaves like a comparison of upstream versions.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


def _isdigit(c: str) -> bool:
    return "0" <= c <= "9"


def _isalpha(c: str) -> bool:
    return "a" <= c <= "z" or "A" <= c <= "Z"


# --------------------------------------------------------------------------------------- dpkg


def _dpkg_order(c: str) -> int:
    if c == "" or _isdigit(c):
        return 0
    if _isalpha(c):
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def dpkg_verrevcmp(a: str, b: str) -> int:
    """Port of verrevcmp() from dpkg lib/dpkg/version.c."""
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not _isdigit(a[i])) or (j < lb and not _isdigit(b[j])):
            ac = _dpkg_order(a[i] if i < la else "")
            bc = _dpkg_order(b[j] if j < lb else "")
            if ac != bc:
                return _sign(ac - bc)
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and j < lb and _isdigit(a[i]) and _isdigit(b[j]):
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and _isdigit(a[i]):
            return 1
        if j < lb and _isdigit(b[j]):
            return -1
        if first_diff:
            return _sign(first_diff)
    return 0


# ---------------------------------------------------------------------------------------- rpm


def _isalnum(c: str) -> bool:
    return _isdigit(c) or _isalpha(c)


def rpmvercmp(a: str, b: str) -> int:
    """Port of rpmvercmp() from rpm rpmio/rpmvercmp.c (with ``~`` and ``^``)."""
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _isalnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _isalnum(b[j]) and b[j] not in "~^":
            j += 1

        # "~" sorts before everything, even the end of the string
        a_tilde, b_tilde = i < la and a[i] == "~", j < lb and b[j] == "~"
        if a_tilde or b_tilde:
            if not a_tilde:
                return 1
            if not b_tilde:
                return -1
            i += 1
            j += 1
            continue

        # "^" sorts after the end of the string but before everything else
        a_caret, b_caret = i < la and a[i] == "^", j < lb and b[j] == "^"
        if a_caret or b_caret:
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if not a_caret:
                return 1
            if not b_caret:
                return -1
            i += 1
            j += 1
            continue

        if not (i < la and j < lb):
            break

        si, sj = i, j
        if _isdigit(a[i]):
            while i < la and _isdigit(a[i]):
                i += 1
            while j < lb and _isdigit(b[j]):
                j += 1
            isnum = True
        else:
            while i < la and _isalpha(a[i]):
                i += 1
            while j < lb and _isalpha(b[j]):
                j += 1
            isnum = False

        seg_a, seg_b = a[si:i], b[sj:j]
        if not seg_b:
            # numeric segments are always newer than alpha segments
            return 1 if isnum else -1
        if isnum:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1

    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


# ------------------------------------------------------------------------------------- pacman


def alpm_rpmvercmp(a: str, b: str) -> int:
    """Port of rpmvercmp() from pacman lib/libalpm/version.c (older rpm variant without ~/^)."""
    if a == b:
        return 0
    one = two = 0  # start of the current segment
    la, lb = len(a), len(b)
    p1 = p2 = 0
    while one < la and two < lb:
        while one < la and not _isalnum(a[one]):
            one += 1
        while two < lb and not _isalnum(b[two]):
            two += 1
        if not (one < la and two < lb):
            break
        # different separator lengths decide
        if (one - p1) != (two - p2):
            return -1 if (one - p1) < (two - p2) else 1
        p1, p2 = one, two
        if _isdigit(a[p1]):
            while p1 < la and _isdigit(a[p1]):
                p1 += 1
            while p2 < lb and _isdigit(b[p2]):
                p2 += 1
            isnum = True
        else:
            while p1 < la and _isalpha(a[p1]):
                p1 += 1
            while p2 < lb and _isalpha(b[p2]):
                p2 += 1
            isnum = False
        seg_a, seg_b = a[one:p1], b[two:p2]
        if not seg_b:
            return 1 if isnum else -1
        if isnum:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1
        one, two = p1, p2

    if one >= la and two >= lb:
        return 0
    # a remaining alpha string never beats an empty string
    if (one >= la and not (two < lb and _isalpha(b[two]))) or (one < la and _isalpha(a[one])):
        return -1
    return 1


# ---------------------------------------------------------------------------------------- apk

_T_INVALID, _T_DIGIT_OR_ZERO, _T_DIGIT, _T_LETTER, _T_SUFFIX, _T_SUFFIX_NO, _T_REVISION_NO, _T_END = (
    -1, 0, 1, 2, 3, 4, 5, 6
)
_APK_PRE = ("alpha", "beta", "pre", "rc")
_APK_POST = ("cvs", "svn", "git", "hg", "p")


class _Blob:
    __slots__ = ("s", "pos")

    def __init__(self, s: str):
        self.s, self.pos = s, 0


def _apk_next_token(t: int, b: _Blob) -> int:
    n = _T_INVALID
    if b.pos >= len(b.s):
        n = _T_END
    else:
        c = b.s[b.pos]
        if t in (_T_DIGIT, _T_DIGIT_OR_ZERO) and "a" <= c <= "z":
            n = _T_LETTER
        elif t == _T_LETTER and _isdigit(c):
            n = _T_DIGIT
        elif t == _T_SUFFIX and _isdigit(c):
            n = _T_SUFFIX_NO
        else:
            if c == ".":
                n = _T_DIGIT_OR_ZERO
            elif c == "_":
                n = _T_SUFFIX
            elif c == "-":
                if len(b.s) - b.pos > 1 and b.s[b.pos + 1] == "r":
                    n = _T_REVISION_NO
                    b.pos += 1
            b.pos += 1
    if n < t and not (
        (n == _T_DIGIT_OR_ZERO and t == _T_DIGIT)
        or (n == _T_SUFFIX and t == _T_SUFFIX_NO)
        or (n == _T_DIGIT and t == _T_LETTER)
    ):
        n = _T_INVALID
    return n


def _apk_get_token(t: int, b: _Blob) -> tuple[int, int]:
    """Returns (value, next token type)."""
    rest = b.s[b.pos:]
    if not rest:
        return 0, _T_END
    v, i, nt = 0, 0, _T_INVALID
    if t == _T_DIGIT_OR_ZERO and rest[0] == "0":
        # leading zeros: compared like a decimal fraction (the last zero is read as a digit)
        while i + 1 < len(rest) and rest[i + 1] == "0":
            i += 1
        nt, v = _T_DIGIT, -i
    elif t in (_T_DIGIT_OR_ZERO, _T_DIGIT, _T_SUFFIX_NO, _T_REVISION_NO):
        while i < len(rest) and _isdigit(rest[i]):
            v = v * 10 + ord(rest[i]) - 48
            i += 1
    elif t == _T_LETTER:
        v, i = ord(rest[0]), 1
    elif t == _T_SUFFIX:
        for k, suffix in enumerate(_APK_PRE):
            if rest.startswith(suffix):
                v, i = k - len(_APK_PRE), len(suffix)
                break
        else:
            for k, suffix in enumerate(_APK_POST):
                if rest.startswith(suffix):
                    v, i = k, len(suffix)
                    break
            else:
                return -1, _T_INVALID
    else:
        return -1, _T_INVALID
    b.pos += i
    if b.pos >= len(b.s):
        t = _T_END
    elif nt != _T_INVALID:
        t = nt
    else:
        t = _apk_next_token(t, b)
    return v, t


_APK_HASH = re.compile(r"~[0-9a-f]+(?=-r\d+$|$)")


def apk_vercmp(a: str, b: str) -> int:
    """Port of apk_version_compare_blob() from apk-tools 2.x src/version.c."""
    ba, bb = _Blob(_APK_HASH.sub("", a)), _Blob(_APK_HASH.sub("", b))
    at = bt = _T_DIGIT
    av = bv = 0
    while at == bt and at not in (_T_END, _T_INVALID) and av == bv:
        av, at = _apk_get_token(at, ba)
        bv, bt = _apk_get_token(bt, bb)
    if av != bv:
        return -1 if av < bv else 1
    if at == bt:
        return 0
    # equal so far: the longer version is newer unless it continues with a pre-release suffix
    if at == _T_SUFFIX and _apk_get_token(at, ba)[0] < 0:
        return -1
    if bt == _T_SUFFIX and _apk_get_token(bt, bb)[0] < 0:
        return 1
    if at > bt:
        return -1
    if bt > at:
        return 1
    return 0


# ----------------------------------------------------------------------------- EVR handling


@dataclass(frozen=True)
class Evr:
    epoch: str | None
    version: str
    release: str | None


_APK_REV = re.compile(r"^(.*)-r(\d+)$")


def parse_evr(manager: str, v: str) -> Evr:
    if manager == "apk":
        m = _APK_REV.match(v)
        return Evr(None, m.group(1), m.group(2)) if m else Evr(None, v, None)
    epoch = None
    head, sep, tail = v.partition(":")
    if sep and head.isascii() and head.isdigit():
        epoch, v = head, tail
    version, sep, release = v.rpartition("-")
    return Evr(epoch, version, release) if sep else Evr(epoch, v, None)


def _format_evr(manager: str, e: Evr) -> str:
    if manager == "apk":
        return e.version + (f"-r{e.release}" if e.release is not None else "")
    return (f"{e.epoch}:" if e.epoch is not None else "") + e.version + (
        f"-{e.release}" if e.release is not None else ""
    )


def _cmp_epoch(a: str | None, b: str | None) -> int:
    return _sign(int(a or 0) - int(b or 0))


def _cmp_dpkg(a: str, b: str) -> int:
    ea, eb = parse_evr("dpkg", a), parse_evr("dpkg", b)
    return (
        _cmp_epoch(ea.epoch, eb.epoch)
        or dpkg_verrevcmp(ea.version, eb.version)
        or dpkg_verrevcmp(ea.release or "", eb.release or "")
    )


def _evr_cmp(vercmp: Callable[[str, str], int], missing_release_is_older: bool) -> Callable[[str, str], int]:
    """rpm/pacman: epoch, version, release.

    A missing release sorts before any release in rpm (labelCompare); pacman ignores the
    release if one side has none (alpm_pkg_vercmp).
    """

    def cmp(a: str, b: str) -> int:
        ea, eb = parse_evr("rpm", a), parse_evr("rpm", b)
        rc = _cmp_epoch(ea.epoch, eb.epoch) or vercmp(ea.version, eb.version)
        if rc == 0:
            if missing_release_is_older:
                rc = vercmp(ea.release or "", eb.release or "")
            elif ea.release and eb.release:
                rc = vercmp(ea.release, eb.release)
        return _sign(rc)

    return cmp


_COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "dpkg": _cmp_dpkg,
    "rpm": _evr_cmp(rpmvercmp, missing_release_is_older=True),
    "pacman": _evr_cmp(alpm_rpmvercmp, missing_release_is_older=False),
    "apk": apk_vercmp,
}


def compare(manager: str, a: str, b: str) -> int:
    """-1, 0 or 1 according to the native ordering of ``manager`` (rpm rules for unknown managers)."""
    return _COMPARATORS.get(manager, _COMPARATORS["rpm"])(a, b)


def compare_to(manager: str, installed: str, wanted: str) -> int:
    """Like ``compare``, but epoch/release missing in ``wanted`` are not compared."""
    w = parse_evr(manager, wanted)
    i = parse_evr(manager, installed)
    if w.epoch is None or w.release is None:
        i = Evr(i.epoch if w.epoch is not None else None, i.version,
                i.release if w.release is not None else None)
        installed = _format_evr(manager, i)
    return compare(manager, installed, wanted)


# ------------------------------------------------------------------------------ range filter

_OPS: dict[str, Callable[[int], bool]] = {
    "<": lambda c: c < 0,
    "<=": lambda c: c <= 0,
    ">": lambda c: c > 0,
    ">=": lambda c: c >= 0,
    "=": lambda c: c == 0,
    "==": lambda c: c == 0,
    "!=": lambda c: c != 0,
}
_CONSTRAINT = re.compile(r"^(<=|>=|==|!=|<|>|=)\s*([^\s<>=!,]\S*)$")


@dataclass(frozen=True)
class VersionSpec:
    """A list of constraints that must all match, e.g. ``>=1.24,<1.26.3``."""

    constraints: tuple[tuple[str, str], ...]

    @classmethod
    def parse(cls, text: str) -> VersionSpec | None:
        """``None`` if ``text`` has no operator (= exact string match). Raises ValueError if invalid."""
        text = text.strip()
        if not text or text[0] not in "<>=!":
            return None
        constraints = []
        for part in text.split(","):
            m = _CONSTRAINT.match(part.strip())
            if not m:
                raise ValueError(f"invalid version constraint {part.strip()!r}")
            constraints.append((m.group(1), m.group(2)))
        return cls(tuple(constraints))

    def matches(self, manager: str, version: str | None) -> bool:
        if version is None:
            return False
        return all(_OPS[op](compare_to(manager, version, wanted)) for op, wanted in self.constraints)
