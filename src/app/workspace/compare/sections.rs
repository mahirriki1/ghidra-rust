//! Pair uniquely named, loaded sections even when a linker moves the file
//! ranges. Hash only the bytes supplied to the whole-file comparison. Sorting
//! and rejecting overlap bounds the extra hashing to one pass per input.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Default)]
pub(super) struct Capture {
    entries: Vec<(SectionInfo, Sha256)>,
    names: usize,
    next: usize,
    omitted: Option<&'static str>,
}

fn length(s: &SectionInfo) -> u64 {
    s.size.min(s.file_size)
}

impl Capture {
    pub fn capture(&mut self, info: &BinaryInfo, batch: usize, budget: usize) -> bool {
        if self.omitted.is_some() {
            return true;
        }
        if self.entries.len() > info.sections.len() || info.sections.len() > MAX_SECTIONS {
            self.omitted = Some("The section count changed or exceeds the comparison limit.");
            return true;
        }
        let end = (self.entries.len() + batch).min(info.sections.len());
        for section in &info.sections[self.entries.len()..end] {
            self.names = self.names.saturating_add(section.name.len());
            if self.names > budget {
                self.omitted = Some("Section names exceed the comparison limit.");
                return true;
            }
            self.entries.push((section.clone(), Sha256::new()));
        }
        end == info.sections.len()
    }

    pub fn prepare(&mut self, limit: u64) {
        if self.omitted.is_some() {
            return;
        }
        self.entries.sort_unstable_by_key(|(s, _)| s.file_offset);
        let mut through = 0;
        for (s, _) in &self.entries {
            if length(s) == 0 {
                continue;
            }
            let Some(end) = s
                .file_offset
                .checked_add(length(s))
                .filter(|&end| end <= limit)
            else {
                self.omitted = Some("A section extends beyond the input file.");
                return;
            };
            if s.file_offset < through {
                self.omitted = Some("These sections share file bytes. Use File offsets instead.");
                return;
            }
            through = end;
        }
    }

    /// The read loop supplies contiguous pages in increasing file order.
    pub fn page(&mut self, offset: u64, bytes: &[u8]) {
        if self.omitted.is_some() {
            return;
        }
        let until = offset + bytes.len() as u64;
        while let Some((s, digest)) = self.entries.get_mut(self.next) {
            let end = s.file_offset + length(s); // validated by prepare
            if length(s) != 0 {
                let start = s.file_offset.max(offset);
                if start >= until {
                    break;
                }
                digest
                    .update(&bytes[(start - offset) as usize..(end.min(until) - offset) as usize]);
                if end > until {
                    break;
                }
            }
            self.next += 1;
        }
    }
}

#[derive(Default)]
pub(super) struct Report {
    pub rows: Vec<Pair>,
    pub changed: usize,
    pub excluded: usize,
    pub omitted: Option<&'static str>,
}

pub(super) struct Pair {
    pub name: String,
    pub sides: [Option<Site>; 2],
}

pub(super) struct Site {
    pub address: u64,
    pub offset: u64,
    pub len: u64,
    pub size: u64,
    pub executable: bool,
    pub digest: String,
}

impl Pair {
    fn differences(&self) -> (bool, bool) {
        let [Some(a), Some(b)] = &self.sides else {
            return (true, true);
        };
        let bytes = a.len != b.len || a.digest != b.digest;
        let mapping = a.address != b.address
            || a.offset != b.offset
            || a.size != b.size
            || a.executable != b.executable;
        (bytes, mapping)
    }

    pub fn changed(&self) -> bool {
        self.differences() != (false, false)
    }

    pub fn description(&self) -> &'static str {
        match self.sides {
            [None, _] => "Right only",
            [_, None] => "Left only",
            _ => match self.differences() {
                (true, true) => "Bytes and mapping",
                (false, true) => "Mapping only",
                (true, false) => "Bytes changed",
                (false, false) => "Same",
            },
        }
    }
}

#[derive(Default)]
struct Group {
    sides: [Option<Site>; 2],
    exclude: bool,
}

pub(super) fn compare(left: Capture, right: Capture) -> Report {
    let mut report = Report::default();
    let mut names = BTreeMap::<String, Group>::new();
    for (side, capture) in [left, right].into_iter().enumerate() {
        if let Some(reason) = capture.omitted {
            return Report {
                omitted: Some(reason),
                ..Default::default()
            };
        }
        if capture.next != capture.entries.len() {
            return Report {
                omitted: Some("Not all section bytes were read."),
                ..Default::default()
            };
        }
        for (s, digest) in capture.entries {
            let len = length(&s);
            // Metadata can clip at 256 characters or substitute a name.
            // Neither form establishes identity across versions.
            let invalid = s.name.trim().is_empty()
                || s.name == "<unnamed>"
                || s.name.chars().nth(255).is_some()
                || s.name.chars().any(theme::label_control);
            let group = names.entry(s.name).or_default();
            // A second match on either side, even a zero-filled one, makes
            // a name ambiguous. Never turn it into an apparent addition.
            if invalid || len == 0 || group.sides[side].is_some() {
                group.exclude = true;
                continue;
            }
            group.sides[side] = Some(Site {
                address: s.address,
                offset: s.file_offset,
                len,
                size: s.size,
                executable: s.executable,
                digest: format!("{:x}", digest.finalize()),
            });
        }
    }
    for (name, group) in names {
        if group.exclude {
            report.excluded += 1;
        } else {
            report.rows.push(Pair {
                name,
                sides: group.sides,
            });
        }
    }
    // Keep names in order within each group. Filtering then needs no scan
    // and allocates no additional strings on UI frames.
    report.rows.sort_by_key(|p| !p.changed());
    report.changed = report.rows.partition_point(Pair::changed);
    report
}
