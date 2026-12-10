"""Version comparison cases, mostly taken from each tool's own test suite."""
import pytest

from app.versions import apk_compare, dpkg_compare, pacman_compare, rpm_compare

# (a, b, expected sign of compare(a, b))
DPKG = [
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.0-1", "1.0-2", -1),
    ("1:1.0", "2.0", 1), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1),
    ("1.0", "1.0+b1", -1), ("1.0a", "1.0", 1), ("1.0-1ubuntu1", "1.0-1", 1),
    ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", -1), ("2.36.1-8+deb12u1", "2.36.1-8", 1),
    ("1.2.3~~", "1.2.3~", -1), ("1.002", "1.2", 0), ("0:1.0", "1.0", 0),
    ("1.0-0+esm1", "1.0-0", 1), ("7.81.0-1ubuntu1.20", "7.81.0-1ubuntu1.3", 1),
]

RPM = [
    ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1", "2.0", 1), ("5.5p1", "5.5p2", -1),
    ("10xyz", "10.1xyz", -1), ("xyz10", "xyz10.1", -1), ("1.0a", "1.0", 1),
    ("1.0~rc1", "1.0", -1), ("1.0~rc1~git123", "1.0~rc1", -1), ("1.0^", "1.0", 1),
    ("1.0^git1", "1.0", 1), ("1.0^git1", "1.01", -1), ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1:3.0.7-27.el9", "1:3.0.7-28.el9", -1), ("1:3.0.7-27.el9", "3.0.7-99.el9", 1),
    ("3.0.7-27.el9_4", "3.0.7-27.el9", 1), ("1.0", "1.0-1", 0), ("2a", "2.0", -1),
]

PACMAN = [
    ("1.5.0", "1.5.0", 0), ("1.5.1", "1.5.0", 1), ("1.5.1", "1.5", 1), ("1.5", "1.5.0", -1),
    ("1.5-1", "1.5-2", -1), ("1.5", "1.5-1", 0), ("1.0a", "1.0", -1), ("1.0alpha", "1.0", -1),
    ("1.0a", "1.0b", -1), ("1.0rc", "1.0", -1), ("1.0", "1.0.a", -1), ("1.0.1", "1.0.a", 1),
    ("1:1.0", "2.0", 1), ("2:1.0-1", "1:2.0-1", 1), ("1.5..1", "1.5.1", 1),
    ("3.4.0-1", "3.4.0-2", -1), ("1:3.4.0-1", "3.4.0-1", 1), ("6.12.1.arch1-1", "6.12.2.arch1-1", -1),
]

APK = [
    ("1.0", "1.0", 0), ("1.0-r1", "1.0-r0", 1), ("1.0", "1.0.1", -1), ("1.0a", "1.0", 1),
    ("1.0_rc1", "1.0", -1), ("1.0_alpha", "1.0_beta", -1), ("1.0_p1", "1.0", 1),
    ("1.0_rc1", "1.0_rc2", -1), ("1.01", "1.1", -1), ("1.010", "1.01", 1),
    ("3.3.2-r1", "3.3.2-r2", -1), ("3.3.10-r0", "3.3.9-r5", 1), ("2.38-r0", "2.38_git20240101-r0", -1),
]


@pytest.mark.parametrize("a,b,want", DPKG)
def test_dpkg(a, b, want):
    assert (dpkg_compare(a, b) > 0) - (dpkg_compare(a, b) < 0) == want
    assert (dpkg_compare(b, a) > 0) - (dpkg_compare(b, a) < 0) == -want


@pytest.mark.parametrize("a,b,want", RPM)
def test_rpm(a, b, want):
    assert rpm_compare(a, b) == want
    assert rpm_compare(b, a) == -want


@pytest.mark.parametrize("a,b,want", PACMAN)
def test_pacman(a, b, want):
    assert pacman_compare(a, b) == want
    assert pacman_compare(b, a) == -want


@pytest.mark.parametrize("a,b,want", APK)
def test_apk(a, b, want):
    assert apk_compare(a, b) == want
    assert apk_compare(b, a) == -want
