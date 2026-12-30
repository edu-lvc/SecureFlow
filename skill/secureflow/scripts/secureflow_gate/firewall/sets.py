"""Address and port sets with an explicit "unknown" part.

A firewall object can be impossible to evaluate from an export (a remote block list, a
geography object, a missing alias).  :class:`FuzzySet` keeps two bounds so that every
question has three answers: ``True``, ``False`` or ``None`` (cannot be known).

* ``certain``: values that are in the set for sure.
* ``possible``: values that may be in the set.  Always a superset of ``certain``.
"""

from __future__ import annotations

import bisect
import functools
import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

Interval = Tuple[int, int, int]  # (space, low, high), inclusive
Intervals = Tuple[Interval, ...]

# Address spaces: 4 and 6 are IP versions.  Space 0 holds one symbolic value per firewall
# interface whose address is assigned at run time (DHCP, PPPoE).
DYNAMIC = 0
_LIMITS = {DYNAMIC: 65535, 4: 2**32 - 1, 6: 2**128 - 1}
_HIGHEST = 2**130
ALL_ADDRESSES: Intervals = tuple((space, 0, high) for space, high in sorted(_LIMITS.items()))
ALL_PORTS: Intervals = ((1, 0, 65535),)


def merge(items: Iterable[Interval]) -> Intervals:
    result: list = []
    for space, low, high in sorted(items):
        if result and result[-1][0] == space and low <= result[-1][2] + 1:
            result[-1] = (space, result[-1][1], max(result[-1][2], high))
        else:
            result.append((space, low, high))
    return tuple(result)


def intersection(left: Intervals, right: Intervals) -> Intervals:
    """Both sides must be sorted and merged, which every constructor here guarantees."""
    result = []
    i = j = 0
    while i < len(left) and j < len(right):
        (space, low, high), (other, other_low, other_high) = left[i], right[j]
        if space == other:
            start, end = max(low, other_low), min(high, other_high)
            if start <= end:
                result.append((space, start, end))
        if (space, high) < (other, other_high):
            i += 1
        else:
            j += 1
    return tuple(result)


def complement(items: Intervals, universe: Intervals) -> Intervals:
    result = []
    for space, start, end in universe:
        cursor = start
        for other, low, high in merge(items):
            if other != space:
                continue
            if low > cursor:
                result.append((space, cursor, low - 1))
            cursor = max(cursor, high + 1)
        if cursor <= end:
            result.append((space, cursor, end))
    return tuple(result)


def is_subset(inner: Intervals, outer: Intervals) -> bool:
    for space, low, high in inner:
        # The interval that starts last at or before ``low`` is the only one that can hold it.
        index = bisect.bisect_right(outer, (space, low, _HIGHEST)) - 1
        if index < 0 or outer[index][0] != space or outer[index][2] < high:
            return False
    return True


@dataclass(frozen=True)
class FuzzySet:
    certain: Intervals = ()
    possible: Intervals = ()
    universe: Intervals = ALL_ADDRESSES
    unknown: Tuple[str, ...] = ()

    @classmethod
    def of(cls, items: Iterable[Interval], universe: Intervals = ALL_ADDRESSES) -> "FuzzySet":
        merged = merge(items)
        return cls(merged, merged, universe)

    @classmethod
    def everything(cls, universe: Intervals = ALL_ADDRESSES) -> "FuzzySet":
        return cls(universe, universe, universe)

    @classmethod
    def unresolved(cls, name: str, universe: Intervals = ALL_ADDRESSES) -> "FuzzySet":
        return cls((), universe, universe, (name,))

    def union(self, other: "FuzzySet") -> "FuzzySet":
        return FuzzySet(
            merge(self.certain + other.certain),
            merge(self.possible + other.possible),
            self.universe,
            tuple(dict.fromkeys(self.unknown + other.unknown)),
        )

    def inverted(self) -> "FuzzySet":
        return FuzzySet(
            complement(self.possible, self.universe), complement(self.certain, self.universe), self.universe, self.unknown
        )

    def minus(self, other: "FuzzySet") -> "FuzzySet":
        outside = other.inverted()
        return FuzzySet(
            intersection(self.certain, outside.certain),
            intersection(self.possible, outside.possible),
            self.universe,
            tuple(dict.fromkeys(self.unknown + other.unknown)),
        )

    @functools.cached_property
    def is_everything(self) -> bool:
        return is_subset(tuple(i for i in self.universe if i[0] != DYNAMIC), self.certain)

    def contains(self, space: int, value: int) -> Optional[bool]:
        point = ((space, value, value),)
        if is_subset(point, self.certain):
            return True
        return None if is_subset(point, self.possible) else False

    def covers(self, other: "FuzzySet") -> Optional[bool]:
        """Whether every value of ``other`` is in this set."""
        if is_subset(other.possible, self.certain):
            return True
        return None if is_subset(other.certain, self.possible) else False

    def intersects(self, other: "FuzzySet") -> Optional[bool]:
        if intersection(self.certain, other.certain):
            return True
        return None if intersection(self.possible, other.possible) else False


def union_of(sets: Iterable[FuzzySet], universe: Intervals = ALL_ADDRESSES) -> FuzzySet:
    result = FuzzySet((), (), universe)
    for item in sets:
        result = result.union(item)
    return result


_RANGE = re.compile(r"^([0-9A-Fa-f.:]+)-([0-9A-Fa-f.:]+)$")


def parse_address(text: str) -> Optional[FuzzySet]:
    """Parse an address, a CIDR network or an ``a-b`` range. ``None`` if it is something else."""
    try:
        match = _RANGE.match(text)
        if match:
            low, high = ipaddress.ip_address(match.group(1)), ipaddress.ip_address(match.group(2))
            if low.version != high.version or int(low) > int(high):
                return None
            return FuzzySet.of([(low.version, int(low), int(high))])
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return FuzzySet.of([(network.version, int(network.network_address), int(network.broadcast_address))])


_PORT = re.compile(r"^(\d{1,5})(?:[-:](\d{1,5}))?$")


def parse_ports(text: str) -> Optional[FuzzySet]:
    match = _PORT.match(text)
    if not match:
        return None
    low, high = int(match.group(1)), int(match.group(2) or match.group(1))
    if max(low, high) > 65535:
        return None
    return FuzzySet.of([(1, min(low, high), max(low, high))], ALL_PORTS)
