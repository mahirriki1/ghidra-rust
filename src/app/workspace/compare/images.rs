//! Compare the exact two images already admitted by the worker. No container
//! parsing, path reopen, whole-image copy or guessed function boundary.
use super::super::*;
use super::{declarations, observed, sections, structure};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};

const PAGE: usize = 64 * 1024;
const MAX_RUNS: usize = 4_096;
const MAX_ENTRIES: usize = 32_768;
const MAX_NAMES: usize = 2 * 1024 * 1024;
const BATCH: usize = 512;
const SAMPLE: usize = 16;

#[derive(Default)]
pub(super) struct Delta {
    pub offset: u64,
    pub len: u64,
    pub left: Vec<u8>,
    pub right: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Report {
    pub sections: sections::Report,
    pub declarations: declarations::Report,
    pub observed: observed::Report,
    pub structure: structure::Report,
    pub changed: u64,
    pub runs: u64,
    previous: Option<(u64, bool, bool)>,
    pub deltas: Vec<Delta>,
    pub names: Vec<Pair>,
    filters: NameIndex,
    pub prefixes: Prefixes,
    pub ambiguous: usize,
    pub omitted: Option<&'static str>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum NameFilter {
    #[default]
    All,
    Changed,
    Moved,
    LeftOnly,
    RightOnly,
}

/// Monotonic indices into the exact-name inventory. Store no additional
/// names or bytes. At most two rows per input entry, even when a function
/// both moved and changed its entry bytes.
#[derive(Default)]
struct NameIndex {
    all: Vec<usize>,
    changed: Vec<usize>,
    moved: Vec<usize>,
    left: Vec<usize>,
    right: Vec<usize>,
}

impl Report {
    fn add_name(&mut self, pair: Pair) {
        let row = self.names.len();
        self.filters.all.push(row);
        match pair.observation() {
            Observation::Pair { moved, changed } => {
                if changed {
                    self.filters.changed.push(row);
                }
                if moved {
                    self.filters.moved.push(row);
                }
            }
            Observation::Left => self.filters.left.push(row),
            Observation::Right => self.filters.right.push(row),
        }
        self.names.push(pair);
    }

    pub fn name_rows(&self, filter: NameFilter, prefix: &str) -> &[usize] {
        let rows = match filter {
            NameFilter::All => &self.filters.all,
            NameFilter::Changed => &self.filters.changed,
            NameFilter::Moved => &self.filters.moved,
            NameFilter::LeftOnly => &self.filters.left,
            NameFilter::RightOnly => &self.filters.right,
        };
        let start = rows.partition_point(|&i| self.names[i].name.as_str() < prefix);
        let rest = &rows[start..];
        &rest[..rest.partition_point(|&i| self.names[i].name.starts_with(prefix))]
    }

    fn difference(&mut self, offset: u64, left: Option<u8>, right: Option<u8>) {
        self.changed += 1;
        let sides = (left.is_some(), right.is_some());
        let previous = self.previous.replace((offset + 1, sides.0, sides.1));
        if previous != Some((offset, sides.0, sides.1)) {
            self.runs += 1;
            if self.runs <= MAX_RUNS as u64 {
                self.deltas.push(Delta {
                    offset,
                    ..Delta::default()
                });
            }
        }
        if self.runs <= MAX_RUNS as u64 {
            let delta = self.deltas.last_mut().expect("started a run");
            delta.len += 1;
            if delta.len <= SAMPLE as u64 {
                delta.left.extend(left);
                delta.right.extend(right);
            }
        }
    }
}

pub(super) struct Pair {
    pub name: String,
    pub left: Option<Site>,
    pub right: Option<Site>,
}

pub(super) struct Site {
    pub address: u64,
    offset: u64,
    pub bytes: Vec<u8>,
}

enum Observation {
    Pair { moved: bool, changed: bool },
    Left,
    Right,
}

impl Pair {
    fn observation(&self) -> Observation {
        match (&self.left, &self.right) {
            (Some(a), Some(b)) => {
                let len = a.bytes.len().min(b.bytes.len());
                Observation::Pair {
                    moved: a.address != b.address,
                    changed: a.bytes[..len] != b.bytes[..len],
                }
            }
            (Some(_), None) => Observation::Left,
            (None, Some(_)) => Observation::Right,
            (None, None) => unreachable!(),
        }
    }

    pub fn description(&self) -> &'static str {
        match self.observation() {
            Observation::Pair { moved, changed } => match (moved, changed) {
                (false, false) => "Same entry prefix",
                (true, false) => "Moved · same prefix",
                (false, true) => "Changed prefix",
                (true, true) => "Moved · changed prefix",
            },
            Observation::Left => "Left only",
            Observation::Right => "Right only",
        }
    }
}

struct Inventory {
    architecture: String,
    entries: Vec<(String, Site)>,
    index: usize,
    budget: usize,
}

pub(super) struct Image {
    sections: sections::Capture,
    declarations: Option<declarations::Capture>,
    observed: observed::Capture,
    structure: structure::Capture,
    protection: BinaryProtection,
    // Dropped after the retained handle, including on error or cancellation.
    _extraction: Option<EmbeddedBinary>,
    hash: String,
    length: u64,
    digest: Sha256,
    inventory: Result<Inventory, &'static str>,
}

const TOO_LARGE: &str =
    "Inventory comparison omitted. An inventory exceeds 32,768 functions or 2 MiB of names.";
const INVALID: &str = "Inventory comparison omitted. A function entry cannot be verified.";

fn eligible(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(theme::label_control)
        && !matches!(name, "entry" | "_start")
        && !["FUN_", "sub_", "LAB_", "thunk_FUN_"].iter().any(|prefix| {
            name.strip_prefix(prefix)
                .is_some_and(|suffix| suffix.bytes().all(|c| c.is_ascii_hexdigit()))
        })
}

impl Image {
    pub fn begin(app: &DesktopApp) -> Result<Self, String> {
        let info = app.info.as_ref().ok_or("Program is no longer open")?;
        let protection = app
            .binary_protection
            .as_ref()
            .ok_or("No verified input file")?;
        protection.verify_identity(info)?;
        protection.ensure_bound(&info.sha256)?;
        if info.file_len > crate::analysis::MAX_IMAGE_BYTES {
            return Err("Comparison exceeds the image limit".into());
        }
        let inventory = if info.functions_truncated {
            Err("Inventory comparison omitted. A function inventory is truncated.")
        } else if info.functions.len() > MAX_ENTRIES {
            Err(TOO_LARGE)
        } else {
            Ok(Inventory {
                architecture: info.architecture.clone(),
                entries: Vec::new(),
                index: 0,
                budget: MAX_NAMES,
            })
        };
        Ok(Self {
            sections: Default::default(),
            declarations: declarations::Capture::new(app),
            observed: observed::Capture::new(app, info),
            structure: structure::Capture::new(app, info),
            protection: protection.clone(),
            _extraction: app.project_binary.clone(),
            hash: info.sha256.clone(),
            length: info.file_len,
            digest: Sha256::new(),
            inventory,
        })
    }

    // Pace name and entry capture over frames. An incomplete inventory cannot
    // prove uniqueness, so a single budget failure omits both entry tables.
    pub fn capture(&mut self, info: &BinaryInfo) -> bool {
        if !self.sections.capture(info, BATCH, MAX_NAMES)
            || !self.observed.capture(info, BATCH)
            || !self.structure.capture(info, BATCH)
        {
            return false;
        }
        let Ok(inventory) = &mut self.inventory else {
            return true;
        };
        let end = (inventory.index + BATCH).min(info.functions.len());
        for i in inventory.index..end {
            let function = &info.functions[i];
            let address = function.address;
            let Some(remaining) = inventory.budget.checked_sub(function.name.len()) else {
                self.inventory = Err(TOO_LARGE);
                return true;
            };
            inventory.budget = remaining;
            if !crate::call_analysis::code_address(info, address) {
                self.inventory = Err(INVALID);
                return true;
            }
            let idx = info.sections.partition_point(|s| s.address <= address);
            let section = &info.sections[idx - 1];
            let Some(offset) = section.file_offset_at(address) else {
                self.inventory = Err(INVALID);
                return true;
            };
            let extent = section.file_size.min(section.size) - (address - section.address);
            let next = info
                .functions
                .get(i + 1)
                .map_or(u64::MAX, |f| f.address.saturating_sub(address));
            let len = extent.min(next).min(SAMPLE as u64);
            if len == 0
                || offset
                    .checked_add(len)
                    .is_none_or(|end| end > info.file_len)
            {
                self.inventory = Err(INVALID);
                return true;
            }
            inventory.entries.push((
                function.name.clone(),
                Site {
                    address,
                    offset,
                    bytes: vec![0; len as usize],
                },
            ));
        }
        inventory.index = end;
        end == info.functions.len()
    }

    fn prepare(&mut self) -> Result<(), String> {
        self.check_length()?;
        self.sections.prepare(self.length);
        self.observed.prepare();
        self.structure.prepare();
        if let Ok(inventory) = &mut self.inventory {
            inventory
                .entries
                .sort_unstable_by_key(|(_, site)| site.offset);
            inventory.index = 0;
        }
        Ok(())
    }

    fn check_length(&self) -> Result<(), String> {
        let length = self
            .protection
            .retained_file()
            .metadata()
            .map_err(|e| e.to_string())?
            .len();
        if length != self.length {
            return Err("The input length changed after analysis. Reopen the program.".into());
        }
        Ok(())
    }

    fn page(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, String> {
        let len = self.length.saturating_sub(offset).min(buffer.len() as u64) as usize;
        let file = self.protection.retained_file();
        let mut filled = 0;
        while filled < len {
            let pos = offset + filled as u64;
            let out = &mut buffer[filled..len];
            #[cfg(unix)]
            let count = std::os::unix::fs::FileExt::read_at(file, out, pos);
            #[cfg(windows)]
            let count = std::os::windows::fs::FileExt::seek_read(file, out, pos);
            #[cfg(not(any(unix, windows)))]
            let count: std::io::Result<usize> = Err(std::io::Error::other("Unsupported platform"));
            match count {
                Ok(0) => return Err("A comparison input was truncated".into()),
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("Could not read comparison input: {e}")),
            }
        }
        self.digest.update(&buffer[..len]);
        self.sections.page(offset, &buffer[..len]);
        self.observed.verify(offset, &buffer[..len]);
        self.structure.verify(offset, &buffer[..len]);
        if let Ok(inventory) = &mut self.inventory {
            let end = offset + len as u64;
            for (_, site) in &mut inventory.entries[inventory.index..] {
                if site.offset >= end {
                    break;
                }
                let start = offset.max(site.offset);
                let stop = end.min(site.offset + site.bytes.len() as u64);
                if start < stop {
                    site.bytes[(start - site.offset) as usize..(stop - site.offset) as usize]
                        .copy_from_slice(
                            &buffer[(start - offset) as usize..(stop - offset) as usize],
                        );
                }
            }
            while inventory
                .entries
                .get(inventory.index)
                .is_some_and(|(_, site)| site.offset + site.bytes.len() as u64 <= end)
            {
                inventory.index += 1;
            }
        }
        Ok(len)
    }

    fn finish(&self) -> Result<(), String> {
        self.check_length()?;
        if format!("{:x}", self.digest.clone().finalize()) != self.hash {
            return Err("An input changed after analysis. Reopen it before comparing.".into());
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Prefixes {
    pub pairs: Vec<PrefixPair>,
    pub repeated: usize,
    pub different_isa: bool,
}

pub(super) struct PrefixPair {
    pub addresses: [u64; 2],
    pub bytes: [u8; SAMPLE],
}

impl PrefixPair {
    pub fn moved(&self) -> bool {
        self.addresses[0] != self.addresses[1]
    }
}

/// Compare full windows at declared entries, including unnamed ones. A
/// duplicate anywhere in either inventory vetoes that window. Do not use
/// clipped windows or fill bytes as evidence. No function extent is inferred.
fn compare_prefixes(
    left: &Inventory,
    right: &Inventory,
    cancel: &AtomicBool,
) -> Result<Prefixes, String> {
    #[derive(Default)]
    struct Group {
        entries: [Option<u64>; 2],
        repeated: bool,
    }

    let mut result = Prefixes::default();
    if left.architecture != right.architecture {
        result.different_isa = true;
        return Ok(result);
    }
    let mut groups = BTreeMap::<[u8; SAMPLE], Group>::new();
    for (side, inventory) in [left, right].into_iter().enumerate() {
        for (_, site) in &inventory.entries {
            if cancel.load(Ordering::Relaxed) {
                return Err("Comparison canceled".into());
            }
            let Ok(bytes) = <[u8; SAMPLE]>::try_from(site.bytes.as_slice()) else {
                continue;
            };
            if bytes.iter().all(|b| *b == bytes[0]) {
                continue;
            }
            let group = groups.entry(bytes).or_default();
            if group.entries[side].replace(site.address).is_some() {
                group.repeated = true;
            }
        }
    }
    for (bytes, group) in groups {
        let [Some(a), Some(b)] = group.entries else {
            continue;
        };
        if group.repeated {
            result.repeated += 1;
        } else {
            result.pairs.push(PrefixPair {
                addresses: [a, b],
                bytes,
            });
        }
    }
    result
        .pairs
        .sort_unstable_by_key(|pair| (!pair.moved(), pair.addresses));
    Ok(result)
}

fn compare_names(
    left: Inventory,
    right: Inventory,
    report: &mut Report,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut names = BTreeMap::<String, (Option<Site>, Option<Site>, bool)>::new();
    for (is_left, inventory) in [(true, left), (false, right)] {
        for (name, site) in inventory.entries {
            if cancel.load(Ordering::Relaxed) {
                return Err("Comparison canceled".into());
            }
            if !eligible(&name) {
                continue;
            }
            let entry = names.entry(name).or_default();
            let side = if is_left { &mut entry.0 } else { &mut entry.1 };
            if side.replace(site).is_some() {
                entry.2 = true;
            }
        }
    }
    for (name, (left, right, duplicate)) in names {
        if cancel.load(Ordering::Relaxed) {
            return Err("Comparison canceled".into());
        }
        if duplicate {
            report.ambiguous += 1;
        } else {
            report.add_name(Pair { name, left, right });
        }
    }
    Ok(())
}

pub(super) fn compare(
    [mut left, mut right]: [Image; 2],
    cancel: &AtomicBool,
) -> Result<Report, String> {
    let mut report = Report::default();
    let (mut a, mut b) = (vec![0; PAGE], vec![0; PAGE]);
    left.prepare()?;
    right.prepare()?;
    for offset in (0..left.length.max(right.length)).step_by(PAGE) {
        if cancel.load(Ordering::Relaxed) {
            return Err("Comparison canceled".into());
        }
        let na = left.page(offset, &mut a)?;
        let nb = right.page(offset, &mut b)?;
        let (a, b) = (&a[..na], &b[..nb]);
        if a == b {
            continue;
        }
        for index in 0..na.max(nb) {
            let (x, y) = (a.get(index).copied(), b.get(index).copied());
            if x != y {
                report.difference(offset + index as u64, x, y);
            }
        }
    }
    left.finish()?;
    right.finish()?;
    report.sections = sections::compare(left.sections, right.sections);
    report.declarations = declarations::compare([left.declarations, right.declarations], cancel)?;
    report.observed = observed::compare(left.observed, right.observed, cancel)?;
    report.structure = structure::compare([left.structure, right.structure], cancel)?;
    match (left.inventory, right.inventory) {
        (Ok(a), Ok(b)) => {
            report.prefixes = compare_prefixes(&a, &b, cancel)?;
            compare_names(a, b, &mut report, cancel)?;
        }
        (Err(reason), _) | (_, Err(reason)) => report.omitted = Some(reason),
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("Comparison canceled".into());
    }
    Ok(report)
}
