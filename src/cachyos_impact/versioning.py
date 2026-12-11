"""Pure-Python Arch/ALPM version parser, comparator (vercmp), and change classifier."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AlpmVersion:
    """Parsed `[epoch:]pkgver[-pkgrel]` tuple."""

    epoch: int
    pkgver: str
    pkgrel: str | None


_SEGMENT_RE = re.compile(r"([0-9]+|[A-Za-z]+|[^0-9A-Za-z]+)")
_NUMERIC_PREFIX_RE = re.compile(r"^([0-9]+)")


def parse_alpm_version(version: str) -> AlpmVersion:
    """Parse an ALPM version string into epoch, upstream pkgver, and pkgrel."""
    raw = version.strip()
    epoch = 0
    if ":" in raw:
        epoch_str, rest = raw.split(":", 1)
        if epoch_str.isdigit():
            epoch = int(epoch_str)
            raw = rest

    if "-" in raw:
        pkgver, pkgrel = raw.rsplit("-", 1)
    else:
        pkgver, pkgrel = raw, None

    return AlpmVersion(epoch=epoch, pkgver=pkgver, pkgrel=pkgrel)


def upstream_base(version: str) -> str:
    """Return the upstream pkgver without epoch or pkgrel."""
    return parse_alpm_version(version).pkgver


def _rpm_vercmp_segment(a: str, b: str) -> int:
    """Compare two version/pkgrel component strings using ALPM's rpmvercmp rules."""
    if a == b:
        return 0

    tokens_a = _SEGMENT_RE.findall(a)
    tokens_b = _SEGMENT_RE.findall(b)

    idx_a = 0
    idx_b = 0

    while idx_a < len(tokens_a) and idx_b < len(tokens_b):
        # Skip non-alphanumeric separators, tracking if one side had separators
        while idx_a < len(tokens_a) and not tokens_a[idx_a].isalnum():
            idx_a += 1
        while idx_b < len(tokens_b) and not tokens_b[idx_b].isalnum():
            idx_b += 1

        if idx_a >= len(tokens_a) or idx_b >= len(tokens_b):
            break

        seg_a = tokens_a[idx_a]
        seg_b = tokens_b[idx_b]
        idx_a += 1
        idx_b += 1

        is_num_a = seg_a.isdigit()
        is_num_b = seg_b.isdigit()

        if is_num_a and is_num_b:
            # Strip leading zeros; longer remaining string is larger
            stripped_a = seg_a.lstrip("0")
            stripped_b = seg_b.lstrip("0")
            if len(stripped_a) != len(stripped_b):
                return 1 if len(stripped_a) > len(stripped_b) else -1
            if stripped_a != stripped_b:
                return 1 if stripped_a > stripped_b else -1
        elif is_num_a != is_num_b:
            # In ALPM/rpmvercmp, numeric segments are newer than alpha segments
            return 1 if is_num_a else -1
        else:
            if seg_a != seg_b:
                return 1 if seg_a > seg_b else -1

    # Drain trailing separators
    while idx_a < len(tokens_a) and not tokens_a[idx_a].isalnum():
        idx_a += 1
    while idx_b < len(tokens_b) and not tokens_b[idx_b].isalnum():
        idx_b += 1

    if idx_a >= len(tokens_a) and idx_b >= len(tokens_b):
        return 0
    if idx_a >= len(tokens_a):
        # Remaining alpha token (e.g. rc/beta) on b makes b older than a
        next_b = tokens_b[idx_b]
        return 1 if next_b.isalpha() else -1
    next_a = tokens_a[idx_a]
    return -1 if next_a.isalpha() else 1


def vercmp(ver1: str, ver2: str) -> int:
    """Compare two ALPM versions. Returns -1 if ver1 < ver2, 0 if equal, 1 if ver1 > ver2."""
    if ver1 == ver2:
        return 0

    parsed1 = parse_alpm_version(ver1)
    parsed2 = parse_alpm_version(ver2)

    if parsed1.epoch != parsed2.epoch:
        return 1 if parsed1.epoch > parsed2.epoch else -1

    res = _rpm_vercmp_segment(parsed1.pkgver, parsed2.pkgver)
    if res != 0:
        return res

    if parsed1.pkgrel is not None and parsed2.pkgrel is not None:
        return _rpm_vercmp_segment(parsed1.pkgrel, parsed2.pkgrel)
    if parsed1.pkgrel is None and parsed2.pkgrel is None:
        return 0
    return 1 if parsed1.pkgrel is not None else -1


def _extract_numeric_tuple(pkgver: str) -> list[int]:
    """Extract leading dot/plus-separated numeric version components for change classification."""
    # Ignore git/commit suffixes like +r78+gfcfb867c or .r123.gabc
    clean = re.split(r"\+g|\+r|\.r\d+\.g", pkgver, maxsplit=1)[0]
    parts = re.split(r"[.+_]", clean)
    nums: list[int] = []
    for part in parts:
        match = _NUMERIC_PREFIX_RE.match(part)
        if match:
            nums.append(int(match.group(1)))
        elif not nums:
            continue
        else:
            break
    return nums


def classify_version_change(old_version: str, new_version: str) -> str:
    """Classify an update transition into a semantic change type."""
    cmp_val = vercmp(old_version, new_version)
    if cmp_val == 0:
        return "unchanged"
    if cmp_val > 0:
        return "downgrade"

    old_parsed = parse_alpm_version(old_version)
    new_parsed = parse_alpm_version(new_version)

    if new_parsed.epoch > old_parsed.epoch:
        return "epoch_bump"

    if old_parsed.pkgver == new_parsed.pkgver:
        return "rebuild_only"

    old_nums = _extract_numeric_tuple(old_parsed.pkgver)
    new_nums = _extract_numeric_tuple(new_parsed.pkgver)

    if not old_nums or not new_nums:
        return "minor"

    if old_nums[0] != new_nums[0]:
        return "major"

    old_minor = old_nums[1] if len(old_nums) > 1 else 0
    new_minor = new_nums[1] if len(new_nums) > 1 else 0
    if old_minor != new_minor:
        return "minor"

    return "patch"
