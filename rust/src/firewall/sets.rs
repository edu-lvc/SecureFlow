//! Address and port sets with an explicit "unknown" part.
//!
//! A firewall object can be impossible to evaluate from an export (a remote block list, a
//! missing alias). `FuzzySet` keeps two bounds, so every question has three answers:
//! `Some(true)`, `Some(false)` or `None`, which means that it cannot be known.

use crate::re;
use std::net::{Ipv4Addr, Ipv6Addr};

/// (space, low, high), inclusive.
pub type Interval = (u8, u128, u128);

/// Address spaces 4 and 6 are IP versions. Space 0 holds one symbolic value per interface
/// whose address is assigned at run time (DHCP, PPPoE). Ports live in space 1.
pub const DYNAMIC: u8 = 0;
const ADDRESSES: &[Interval] = &[(DYNAMIC, 0, 65535), (4, 0, u32::MAX as u128), (6, 0, u128::MAX)];
const PORTS: &[Interval] = &[(1, 0, 65535)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Universe {
    Addresses,
    Ports,
}

impl Universe {
    pub fn all(self) -> &'static [Interval] {
        match self {
            Universe::Addresses => ADDRESSES,
            Universe::Ports => PORTS,
        }
    }
}

pub fn merge(mut items: Vec<Interval>) -> Vec<Interval> {
    items.sort_unstable();
    let mut result: Vec<Interval> = Vec::with_capacity(items.len());
    for (space, low, high) in items {
        match result.last_mut() {
            Some(last) if last.0 == space && low <= last.2.saturating_add(1) => last.2 = last.2.max(high),
            _ => result.push((space, low, high)),
        }
    }
    result
}

/// Both sides must be sorted and merged, which every constructor here guarantees.
pub fn intersection(left: &[Interval], right: &[Interval]) -> Vec<Interval> {
    let mut result = Vec::new();
    let (mut i, mut j) = (0, 0);
    while let (Some(a), Some(b)) = (left.get(i), right.get(j)) {
        if a.0 == b.0 && a.1.max(b.1) <= a.2.min(b.2) {
            result.push((a.0, a.1.max(b.1), a.2.min(b.2)));
        }
        if (a.0, a.2) < (b.0, b.2) {
            i += 1;
        } else {
            j += 1;
        }
    }
    result
}

fn complement(items: &[Interval], universe: Universe) -> Vec<Interval> {
    let mut result = Vec::new();
    for &(space, start, end) in universe.all() {
        let mut cursor = Some(start);
        for &(_, low, high) in items.iter().filter(|i| i.0 == space) {
            let Some(from) = cursor else { break };
            if low > from {
                result.push((space, from, low - 1));
            }
            cursor = high.checked_add(1).map(|next| next.max(from));
        }
        if let Some(from) = cursor.filter(|from| *from <= end) {
            result.push((space, from, end));
        }
    }
    result
}

pub fn is_subset(inner: &[Interval], outer: &[Interval]) -> bool {
    inner.iter().all(|&(space, low, high)| {
        // The interval that starts last at or before `low` is the only one that can hold it.
        let index = outer.partition_point(|o| (o.0, o.1) <= (space, low));
        index > 0 && outer[index - 1].0 == space && outer[index - 1].2 >= high
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct FuzzySet {
    /// Values that are in the set for sure.
    pub certain: Vec<Interval>,
    /// Values that may be in the set. Always a superset of `certain`.
    pub possible: Vec<Interval>,
    pub universe: Universe,
    /// Names of the objects that could not be read.
    pub unknown: Vec<String>,
}

fn names(left: &[String], right: &[String]) -> Vec<String> {
    let mut result: Vec<String> = Vec::with_capacity(left.len() + right.len());
    for name in left.iter().chain(right) {
        if !result.contains(name) {
            result.push(name.clone());
        }
    }
    result
}

impl FuzzySet {
    pub fn empty(universe: Universe) -> FuzzySet {
        FuzzySet { certain: vec![], possible: vec![], universe, unknown: vec![] }
    }
    pub fn of(items: Vec<Interval>, universe: Universe) -> FuzzySet {
        let merged = merge(items);
        FuzzySet { certain: merged.clone(), possible: merged, universe, unknown: vec![] }
    }
    pub fn everything(universe: Universe) -> FuzzySet {
        FuzzySet { certain: universe.all().to_vec(), possible: universe.all().to_vec(), universe, unknown: vec![] }
    }
    pub fn unresolved(name: &str, universe: Universe) -> FuzzySet {
        FuzzySet { certain: vec![], possible: universe.all().to_vec(), universe, unknown: vec![name.into()] }
    }
    pub fn inverted(&self) -> FuzzySet {
        FuzzySet {
            certain: complement(&self.possible, self.universe),
            possible: complement(&self.certain, self.universe),
            universe: self.universe,
            unknown: self.unknown.clone(),
        }
    }
    pub fn minus(&self, other: &FuzzySet) -> FuzzySet {
        let outside = other.inverted();
        FuzzySet {
            certain: intersection(&self.certain, &outside.certain),
            possible: intersection(&self.possible, &outside.possible),
            universe: self.universe,
            unknown: names(&self.unknown, &other.unknown),
        }
    }
    pub fn is_everything(&self) -> bool {
        self.universe.all().iter().filter(|i| i.0 != DYNAMIC).all(|i| is_subset(&[*i], &self.certain))
    }
    pub fn contains(&self, space: u8, value: u128) -> Option<bool> {
        let point = [(space, value, value)];
        if is_subset(&point, &self.certain) {
            Some(true)
        } else if is_subset(&point, &self.possible) {
            None
        } else {
            Some(false)
        }
    }
    /// Whether every value of `other` is in this set.
    pub fn covers(&self, other: &FuzzySet) -> Option<bool> {
        if is_subset(&other.possible, &self.certain) {
            Some(true)
        } else if is_subset(&other.certain, &self.possible) {
            None
        } else {
            Some(false)
        }
    }
    pub fn intersects(&self, other: &FuzzySet) -> Option<bool> {
        if !intersection(&self.certain, &other.certain).is_empty() {
            Some(true)
        } else if !intersection(&self.possible, &other.possible).is_empty() {
            None
        } else {
            Some(false)
        }
    }
}

pub fn union_of(sets: impl IntoIterator<Item = FuzzySet>, universe: Universe) -> FuzzySet {
    let mut result = FuzzySet::empty(universe);
    for item in sets {
        result.certain.extend(item.certain);
        result.possible.extend(item.possible);
        for name in item.unknown {
            if !result.unknown.contains(&name) {
                result.unknown.push(name);
            }
        }
    }
    result.certain = merge(result.certain);
    result.possible = merge(result.possible);
    result
}

/// One address as (version, value).
pub fn parse_ip(text: &str) -> Option<(u8, u128)> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Some((4, u32::from(v4) as u128));
    }
    let (address, scope) = text.split_once('%').map_or((text, None), |(a, s)| (a, Some(s)));
    if scope.is_some_and(|s| s.is_empty() || s.contains('%')) {
        return None;
    }
    address.parse::<Ipv6Addr>().ok().map(|v6| (6, u128::from(v6)))
}

/// The length of a prefix written as a number, a netmask or a host mask.
fn prefix_length(text: &str, version: u8) -> Option<u32> {
    let bits = if version == 4 { 32 } else { 128 };
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().ok().filter(|n| *n <= bits);
    }
    if version == 6 {
        return None;
    }
    let mask = u32::from(text.parse::<Ipv4Addr>().ok()?);
    let contiguous = |mask: u32| (mask.leading_ones() + mask.trailing_zeros().min(32) == 32).then(|| mask.leading_ones());
    contiguous(mask).or_else(|| contiguous(!mask))
}

/// The first and last address of a network, whatever host bits are set.
pub fn parse_network(text: &str) -> Option<Interval> {
    let (address, length) = text.split_once('/').map_or((text, None), |(a, l)| (a, Some(l)));
    let (version, value) = parse_ip(address)?;
    let bits = if version == 4 { 32 } else { 128 };
    let length = length.map_or(Some(bits), |l| prefix_length(l, version))?;
    let host = if length == 0 { if version == 4 { u32::MAX as u128 } else { u128::MAX } } else { (1u128 << (bits - length)) - 1 };
    Some((version, value & !host, value | host))
}

/// Parse an address, a CIDR network or an `a-b` range. `None` if it is something else.
pub fn parse_address(text: &str) -> Option<FuzzySet> {
    if let Some(m) = re!(r"^([0-9A-Fa-f.:]+)-([0-9A-Fa-f.:]+)\z").captures(text) {
        let (low, high) = (parse_ip(m.g(1))?, parse_ip(m.g(2))?);
        return (low.0 == high.0 && low.1 <= high.1).then(|| FuzzySet::of(vec![(low.0, low.1, high.1)], Universe::Addresses));
    }
    parse_network(text).map(|network| FuzzySet::of(vec![network], Universe::Addresses))
}

pub fn parse_ports(text: &str) -> Option<FuzzySet> {
    let m = re!(r"^([0-9]{1,5})(?:[-:]([0-9]{1,5}))?\z").captures(text)?;
    let low: u128 = m.g(1).parse().ok()?;
    let high: u128 = m.opt(2).map_or(Some(low), |t| t.parse().ok())?;
    (low.max(high) <= 65535).then(|| FuzzySet::of(vec![(1, low.min(high), low.max(high))], Universe::Ports))
}

/// Whether an address is not reachable on the Internet (IANA special-purpose registries).
pub fn is_private(version: u8, value: u128) -> bool {
    let within = |networks: &[&str]| networks.iter().any(|n| parse_network(n).is_some_and(|(_, low, high)| (low..=high).contains(&value)));
    if version == 4 {
        return within(&[
            "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24",
            "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
        ]) && !within(&["192.0.0.9/32", "192.0.0.10/32"]);
    }
    if value >> 32 == 0xffff {
        return is_private(4, value & 0xffff_ffff);
    }
    within(&[
        "::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7",
        "fe80::/10",
    ]) && !within(&["2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28"])
}
