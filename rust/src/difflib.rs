//! Unified diffs with the same hunks as Python's `difflib`.

use std::collections::HashMap;

type Block = (usize, usize, usize);

struct Matcher {
    a: Vec<u32>,
    b: Vec<u32>,
    /// Positions of each line in `b`, without the lines that are too frequent to be useful.
    places: HashMap<u32, Vec<usize>>,
}

impl Matcher {
    fn new(a: &[&str], b: &[&str]) -> Matcher {
        let mut ids: HashMap<&str, u32> = HashMap::new();
        let mut number = |line| {
            let next = ids.len() as u32;
            *ids.entry(line).or_insert(next)
        };
        let a: Vec<u32> = a.iter().map(|line| number(*line)).collect();
        let b: Vec<u32> = b.iter().map(|line| number(*line)).collect();
        let mut places: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, line) in b.iter().enumerate() {
            places.entry(*line).or_default().push(i);
        }
        if b.len() >= 200 {
            let limit = b.len() / 100 + 1;
            places.retain(|_, found| found.len() <= limit);
        }
        Matcher { a, b, places }
    }

    fn longest(&self, (alo, ahi, blo, bhi): (usize, usize, usize, usize)) -> Block {
        let (mut i, mut j, mut size) = (alo, blo, 0);
        let mut lengths: HashMap<usize, usize> = HashMap::new();
        for x in alo..ahi {
            let mut next = HashMap::new();
            for &y in self.places.get(&self.a[x]).into_iter().flatten().filter(|y| (blo..bhi).contains(*y)) {
                let k = y.checked_sub(1).and_then(|p| lengths.get(&p)).copied().unwrap_or(0) + 1;
                next.insert(y, k);
                if k > size {
                    (i, j, size) = (x + 1 - k, y + 1 - k, k);
                }
            }
            lengths = next;
        }
        while i > alo && j > blo && self.a[i - 1] == self.b[j - 1] {
            (i, j, size) = (i - 1, j - 1, size + 1);
        }
        while i + size < ahi && j + size < bhi && self.a[i + size] == self.b[j + size] {
            size += 1;
        }
        (i, j, size)
    }

    fn matching_blocks(&self) -> Vec<Block> {
        let mut found = Vec::new();
        let mut queue = vec![(0, self.a.len(), 0, self.b.len())];
        while let Some((alo, ahi, blo, bhi)) = queue.pop() {
            let (i, j, k) = self.longest((alo, ahi, blo, bhi));
            if k > 0 {
                found.push((i, j, k));
                if alo < i && blo < j {
                    queue.push((alo, i, blo, j));
                }
                if i + k < ahi && j + k < bhi {
                    queue.push((i + k, ahi, j + k, bhi));
                }
            }
        }
        found.sort_unstable();
        let mut result: Vec<Block> = Vec::new();
        for (i, j, k) in found {
            match result.last_mut() {
                Some(last) if last.0 + last.2 == i && last.1 + last.2 == j => last.2 += k,
                _ => result.push((i, j, k)),
            }
        }
        result.push((self.a.len(), self.b.len(), 0));
        result
    }
}

/// (whether the lines are equal, a from, a to, b from, b to)
type Code = (bool, usize, usize, usize, usize);

fn grouped(blocks: &[Block], context: usize) -> Vec<Vec<Code>> {
    let mut codes: Vec<Code> = Vec::new();
    let (mut i, mut j) = (0, 0);
    for &(ai, bj, size) in blocks {
        if i < ai || j < bj {
            codes.push((false, i, ai, j, bj));
        }
        (i, j) = (ai + size, bj + size);
        if size > 0 {
            codes.push((true, ai, i, bj, j));
        }
    }
    if let Some(first) = codes.first_mut().filter(|c| c.0) {
        *first = (true, first.1.max(first.2.saturating_sub(context)), first.2, first.3.max(first.4.saturating_sub(context)), first.4);
    }
    if let Some(last) = codes.last_mut().filter(|c| c.0) {
        *last = (true, last.1, last.2.min(last.1 + context), last.3, last.4.min(last.3 + context));
    }
    let mut groups = Vec::new();
    let mut group: Vec<Code> = Vec::new();
    for (equal, mut i1, i2, mut j1, j2) in codes {
        if equal && i2 - i1 > 2 * context {
            group.push((true, i1, i2.min(i1 + context), j1, j2.min(j1 + context)));
            groups.push(std::mem::take(&mut group));
            (i1, j1) = (i1.max(i2 - context), j1.max(j2 - context));
        }
        group.push((equal, i1, i2, j1, j2));
    }
    if !(group.is_empty() || (group.len() == 1 && group[0].0)) {
        groups.push(group);
    }
    groups
}

fn range(start: usize, stop: usize) -> String {
    match stop - start {
        1 => (start + 1).to_string(),
        0 => format!("{},0", start),
        length => format!("{},{}", start + 1, length),
    }
}

/// The lines of a unified diff, headers included. Lines keep their own line endings.
pub fn unified_diff(a: &[&str], b: &[&str], from: &str, to: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for group in grouped(&Matcher::new(a, b).matching_blocks(), 3) {
        if lines.is_empty() {
            lines.push(format!("--- {}\n", from));
            lines.push(format!("+++ {}\n", to));
        }
        let (first, last) = (group[0], group[group.len() - 1]);
        lines.push(format!("@@ -{} +{} @@\n", range(first.1, last.2), range(first.3, last.4)));
        for (equal, i1, i2, j1, j2) in group {
            if equal {
                lines.extend(a[i1..i2].iter().map(|line| format!(" {}", line)));
                continue;
            }
            lines.extend(a[i1..i2].iter().map(|line| format!("-{}", line)));
            lines.extend(b[j1..j2].iter().map(|line| format!("+{}", line)));
        }
    }
    lines
}
