"""Version comparison per package manager.

The implementation was cross-checked against dpkg --compare-versions, rpm.labelCompare (rpm 6),
vercmp (pacman) and apk version -t (apk-tools 2.14) with ~50,000 generated pairs. These cases
are a selection of the interesting ones; the expected values come from the real tools.
"""

import pytest

from lighthouse.services.versions import VersionSpec, compare, compare_to

CASES = [
    # dpkg
    ("dpkg", "1.0", "1.0-1", -1),
    ("dpkg", "1.0~rc1", "1.0", -1),
    ("dpkg", "1.0~", "1.0", -1),
    ("dpkg", "1:1.0", "2.0", 1),
    ("dpkg", "1.0+b1", "1.0", 1),
    ("dpkg", "1.0a", "1.0", 1),
    ("dpkg", "0.9", "0.10", -1),
    ("dpkg", "1.02", "1.2", 0),
    ("dpkg", "3.0.15-1~deb12u1", "3.0.15-1", -1),
    ("dpkg", "2.36-9+deb12u8", "2.36-9+deb12u10", -1),
    ("dpkg", "2.36-9+deb12u8+b1", "2.36-9+deb12u8", 1),
    ("dpkg", "0:1.0", "1.0", 0),
    # rpm
    ("rpm", "1.0", "1.0.1", -1),
    ("rpm", "1.0~rc1", "1.0", -1),
    ("rpm", "1.0^git1", "1.0", 1),
    ("rpm", "1.0^git1", "1.0.1", -1),
    ("rpm", "1.0~rc1^git1", "1.0~rc1", 1),
    ("rpm", "1.0^git1~pre", "1.0^git1", -1),
    ("rpm", "1.0a", "1.0", 1),
    ("rpm", "1.0010", "1.9", 1),
    ("rpm", "1.05", "1.5", 0),
    ("rpm", "1b", "1", 1),
    ("rpm", "a", "1", -1),
    ("rpm", "1.0_1", "1.0.1", 0),
    ("rpm", "1:3.2.2-9.el10", "3.13.0-1.fc41", 1),
    ("rpm", "3.2.2-9.el10", "3.2.2-10.el10", -1),
    ("rpm", "3.2.2-9.el10_1", "3.2.2-9.el10", 1),
    ("rpm", "3.2.2", "3.2.2-9.el10", -1),
    # pacman
    ("pacman", "1.5.1", "1.5", 1),
    ("pacman", "1.0a", "1.0", -1),
    ("pacman", "1.0alpha", "1.0", -1),
    ("pacman", "1.0.a", "1.0", 1),
    ("pacman", "1.5.1", "1.5.b", 1),
    ("pacman", "1.5..1", "1.5.1", 1),
    ("pacman", "1:1.0", "2.0", 1),
    ("pacman", "3.4.0-1", "3.4.0-2", -1),
    ("pacman", "3.4.0-1", "3.4.0", 0),
    ("pacman", "3.4.0rc1-1", "3.4.0-1", -1),
    # apk
    ("apk", "0.1.0_alpha", "0.1.0", -1),
    ("apk", "1.0_rc1", "1.0", -1),
    ("apk", "1.0_rc1", "1.0_rc2", -1),
    ("apk", "1.0_alpha1", "1.0_beta", -1),
    ("apk", "1.0_p1", "1.0", 1),
    ("apk", "1.0_git20240101", "1.0", 1),
    ("apk", "1.0a", "1.0", 1),
    ("apk", "1.0.1", "1.0_rc1", 1),
    ("apk", "1.2", "1.1.5", 1),
    ("apk", "1.0-r1", "1.0-r0", 1),
    ("apk", "1.0", "1.0-r0", -1),
    ("apk", "1.01", "1.1", -1),
    ("apk", "1.0", "1.00", 1),
    ("apk", "3.3.2_rc1-r0", "3.3.2-r0", -1),
]


@pytest.mark.parametrize(("manager", "a", "b", "expected"), CASES)
def test_compare(manager, a, b, expected):
    assert compare(manager, a, b) == expected
    assert compare(manager, b, a) == -expected


@pytest.mark.parametrize(("manager", "installed", "wanted", "expected"), [
    # parts missing in the filter are not compared
    ("rpm", "1:3.2.2-9.el10", "3.13.0", -1),
    ("rpm", "1:3.2.2-9.el10", "3.2.2", 0),
    ("rpm", "1:3.2.2-9.el10", "1:3.2.2", 0),
    ("rpm", "1:3.2.2-9.el10", "1:3.2.2-10.el10", -1),
    ("rpm", "1:3.2.2-9.el10", "2:1.0", -1),
    ("dpkg", "3.0.15-1~deb12u1", "3.0.15", 0),
    ("dpkg", "3.0.15-1~deb12u1", "3.0.15-1", -1),
    ("dpkg", "1:11.4.3+maria~ubu2404", "11.4.3", 1),
    ("dpkg", "1:11.4.3+maria~ubu2404", "11.4.4", -1),
    ("apk", "3.3.2-r1", "3.3.2", 0),
    ("apk", "3.3.2-r1", "3.3.2-r2", -1),
    ("pacman", "1:3.4.0-1", "3.4.0", 0),
])
def test_compare_to_ignores_missing_parts(manager, installed, wanted, expected):
    assert compare_to(manager, installed, wanted) == expected


def test_spec_parse():
    assert VersionSpec.parse("3.0.15-1") is None  # no operator -> exact match
    assert VersionSpec.parse(">=1.24, <1.26.3").constraints == ((">=", "1.24"), ("<", "1.26.3"))
    for bad in ("<", "<1.0,", "<1.0,2.0", "<>1.0", "< 1.0 2.0"):
        with pytest.raises(ValueError):
            VersionSpec.parse(bad)


def test_spec_matches():
    spec = VersionSpec.parse(">=1.24,<1.26.3")
    assert spec.matches("dpkg", "1.24.0-2")
    assert spec.matches("dpkg", "1.26.2-1~deb12u1")
    assert not spec.matches("dpkg", "1.26.3-1")
    assert not spec.matches("dpkg", "1.22.1-9")
    assert not spec.matches("dpkg", None)
    assert VersionSpec.parse("!=1.0").matches("rpm", "1.1-1")
    assert VersionSpec.parse("=1.0").matches("rpm", "1.0-3.fc41")
