"""Package version comparison, one function per package manager.

Each distro orders versions differently ("1.0a" is older than "1.0" for
pacman but newer for RPM; "~" sorts before everything for dpkg), so a
generic comparison would get real cases wrong. These follow the reference
implementations:

* dpkg:   verrevcmp() in dpkg's lib/dpkg/version.c (Debian, Ubuntu)
* rpm:    rpmvercmp() in rpm's rpmio/rpmvercmp.c (RHEL, Fedora, SUSE)
* pacman: alpm_pkg_vercmp() in pacman's lib/libalpm/version.c (Arch)
* apk:    apk_version_compare() in apk-tools (Alpine)

compare(fmt, a, b) returns a negative number, 0 or a positive number, like
the C functions. Only ASCII letters and digits count as such, as in C.
"""
import re
from collections.abc import Callable

DIGITS = frozenset("0123456789")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _isdigit(c: str) -> bool:
    return c in DIGITS


def _isalpha(c: str) -> bool:
    return c in LETTERS


def _isalnum(c: str) -> bool:
    return c in DIGITS or c in LETTERS


def _sign(n: int) -> int:
    return (n > 0) - (n < 0)


# --- dpkg ------------------------------------------------------------------

def _dpkg_order(c: str) -> int:
    if c == "":
        return 0
    if _isdigit(c):
        return 0
    if _isalpha(c):
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not _isdigit(a[i])) or (j < lb and not _isdigit(b[j])):
            ac = _dpkg_order(a[i] if i < la else "")
            bc = _dpkg_order(b[j] if j < lb else "")
            if ac != bc:
                return ac - bc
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
            return first_diff
    return 0


def _dpkg_parse(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    upstream, revision = (v.rsplit("-", 1) if "-" in v else (v, ""))
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_parse(a)
    eb, ub, rb = _dpkg_parse(b)
    if ea != eb:
        return _sign(ea - eb)
    return _sign(_verrevcmp(ua, ub)) or _sign(_verrevcmp(ra, rb))


# --- rpm -------------------------------------------------------------------

def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _isalnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _isalnum(b[j]) and b[j] not in "~^":
            j += 1
        ca, cb = (a[i] if i < la else ""), (b[j] if j < lb else "")
        # "~" sorts before everything, even the end of the string.
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i += 1
            j += 1
            continue
        # "^" sorts after the end of the string but before anything else.
        if ca == "^" or cb == "^":
            if ca == "":
                return -1
            if cb == "":
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (ca and cb):
            break
        si, sj = i, j
        if _isdigit(ca):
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
        sa, sb = a[si:i], b[sj:j]
        if not sb:  # different segment types: numbers beat letters
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    if i >= la and j >= lb:
        return 0
    return 1 if i < la else -1


def _evr(v: str) -> tuple[str, str, str | None]:
    v = v.strip()
    epoch = "0"
    m = re.match(r"^(\d+):(.*)$", v)
    if m:
        epoch, v = m.group(1), m.group(2)
    if "-" in v:
        version, release = v.rsplit("-", 1)
        return epoch, version, release
    return epoch, v, None


def rpm_compare(a: str, b: str) -> int:
    ea, va, ra = _evr(a)
    eb, vb, rb = _evr(b)
    if int(ea) != int(eb):
        return 1 if int(ea) > int(eb) else -1
    # A version given without a release ("3.0.7") matches any release of it,
    # as in RPM dependency checks.
    return rpmvercmp(va, vb) or (rpmvercmp(ra, rb) if ra is not None and rb is not None else 0)


# --- pacman ----------------------------------------------------------------

def _alpm_vercmp(a: str, b: str) -> int:
    """libalpm's copy of an older rpmvercmp: no "~"/"^", and a trailing
    letter segment marks a pre-release ("1.0a" < "1.0")."""
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la and j < lb:
        pi, pj = i, j
        while i < la and not _isalnum(a[i]):
            i += 1
        while j < lb and not _isalnum(b[j]):
            j += 1
        if i >= la or j >= lb:
            break
        if (i - pi) != (j - pj):  # different separator lengths
            return -1 if (i - pi) < (j - pj) else 1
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
        sa, sb = a[si:i], b[sj:j]
        if not sb:
            return 1 if isnum else -1
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    ra, rb = a[i:], b[j:]
    if not ra and not rb:
        return 0
    if (not ra and not _isalpha(rb[:1])) or _isalpha(ra[:1]):
        return -1
    return 1


def pacman_compare(a: str, b: str) -> int:
    if a == b:
        return 0
    ea, va, ra = _evr(a)
    eb, vb, rb = _evr(b)
    return (_alpm_vercmp(ea, eb) or _alpm_vercmp(va, vb)
            or (_alpm_vercmp(ra, rb) if ra is not None and rb is not None else 0))


# --- apk -------------------------------------------------------------------

_APK = re.compile(
    r"^(?P<nums>\d+(?:\.\d+)*)(?P<letter>[a-z])?(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:~[0-9a-f]+)?(?:-r(?P<rev>\d+))?$")
_APK_SUFFIX = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)")
# Pre-release suffixes sort before "no suffix" (0), post-release after it.
_APK_SUFFIX_RANK = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _apk_num_cmp(a: str, b: str, first: bool) -> int:
    # After the first component, a leading zero on either side means both
    # are compared as strings, like decimal fractions: 1.01 < 1.1 < 1.10.
    if not first and (a.startswith("0") or b.startswith("0")):
        return (a > b) - (a < b)
    return _sign(int(a) - int(b))


def apk_compare(a: str, b: str) -> int:
    ma, mb = _APK.match(a.strip()), _APK.match(b.strip())
    if not ma or not mb:  # not a valid apk version: best effort
        return rpmvercmp(a, b)
    na, nb = ma["nums"].split("."), mb["nums"].split(".")
    for k, (x, y) in enumerate(zip(na, nb)):
        if c := _apk_num_cmp(x, y, k == 0):
            return c
    if len(na) != len(nb):
        return 1 if len(na) > len(nb) else -1
    la, lb = ma["letter"] or "", mb["letter"] or ""
    if la != lb:
        return 1 if la > lb else -1
    sa = [(_APK_SUFFIX_RANK[s], int(n or 0)) for s, n in _APK_SUFFIX.findall(ma["suffixes"])]
    sb = [(_APK_SUFFIX_RANK[s], int(n or 0)) for s, n in _APK_SUFFIX.findall(mb["suffixes"])]
    for x, y in zip(sa, sb):
        if x != y:
            return 1 if x > y else -1
    if len(sa) != len(sb):
        # The longer list's next suffix decides: "_rc" makes it older, "_p" newer.
        extra = (sa if len(sa) > len(sb) else sb)[min(len(sa), len(sb))]
        older = extra[0] < 0
        return (-1 if older else 1) * (1 if len(sa) > len(sb) else -1)
    return _sign(int(ma["rev"] or 0) - int(mb["rev"] or 0))


COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "dpkg": dpkg_compare,
    "rpm": rpm_compare,
    "pacman": pacman_compare,
    "apk": apk_compare,
}


def compare(fmt: str, a: str, b: str) -> int:
    return COMPARATORS[fmt](a, b)
