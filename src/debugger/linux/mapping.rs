//! Capture the executable mapping containing the stopped instruction. Never
//! follow names from /proc/maps. Device, inode and file offset identify the
//! backing bytes even after a rename or a second load of the same module.
use super::Instruction;
use crate::{
    file_offsets::{self, FileAddress},
    model::{BinaryInfo, FileIdentity},
};
use std::{fs::File, io::Read};

#[derive(Clone, Debug)]
pub struct RuntimePc {
    pub address: u64,
    pub identity: FileIdentity,
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub function_delta: Option<u64>,
}

impl RuntimePc {
    pub(super) fn capture(pid: u32, pc: u64, ins: &Instruction) -> Option<Self> {
        if pc != ins.address || ins.bytes.is_empty() {
            return None;
        }
        let (identity, offset) = locate(&regions(pid)?, pc, ins.bytes.len() as u64)?;
        Some(Self {
            address: pc,
            identity,
            offset,
            bytes: ins.bytes.clone(),
            function_delta: ins.function_delta,
        })
    }
    pub fn static_address(&self, info: &BinaryInfo) -> Option<u64> {
        if info.source_identity != Some(self.identity)
            || info.format != "ELF"
            || info.architecture != "x86-64"
            || self.bytes.is_empty()
            || self.bytes.len() > 15
        {
            return None;
        }
        let len = self.bytes.len() as u64;
        let FileAddress::One(pc) =
            file_offsets::address_at(&info.sections, info.file_len, self.offset)
        else {
            return None;
        };
        if self.offset.checked_add(len)? > info.file_len {
            return None;
        }
        let end = self.offset + len;
        let mut sections = info.sections.iter().filter(|s| {
            s.file_offset < end
                && s.file_offset.saturating_add(s.file_size.min(s.size)) > self.offset
        });
        let s = sections.next()?;
        (sections.next().is_none()
            && s.executable
            && s.backs(pc, len)
            && s.file_offset_at(pc) == Some(self.offset))
        .then_some(pc)
    }
}

struct Region {
    start: u64,
    end: u64,
    offset: u64,
    identity: FileIdentity,
}

fn regions(pid: u32) -> Option<Vec<Region>> {
    const LIMIT: u64 = 2 * 1024 * 1024;
    let mut maps = Vec::new();
    File::open(format!("/proc/{pid}/maps"))
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut maps)
        .ok()?;
    if maps.len() as u64 > LIMIT {
        return None;
    }
    parse(&maps)
}

fn parse(maps: &[u8]) -> Option<Vec<Region>> {
    let hex = |s: &str| u64::from_str_radix(s, 16).ok();
    let mut out = Vec::new();
    let mut last = 0;
    for line in maps.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let mut cols = line
            .split(u8::is_ascii_whitespace)
            .filter(|c| !c.is_empty());
        let mut next = || std::str::from_utf8(cols.next()?).ok();
        let (start, end) = next()?.split_once('-')?;
        let (start, end) = (hex(start)?, hex(end)?);
        if start < last || start >= end {
            return None;
        }
        last = end;
        if next()?.as_bytes().get(2) != Some(&b'x') {
            continue;
        }
        let offset = hex(next()?)?;
        offset.checked_add(end - start)?;
        let (major, minor) = next()?.split_once(':')?;
        let device = libc::makedev(hex(major)?.try_into().ok()?, hex(minor)?.try_into().ok()?);
        let inode = next()?.parse().ok()?;
        if inode != 0 {
            if out.len() >= 4096 {
                return None;
            }
            out.push(Region {
                start,
                end,
                offset,
                identity: FileIdentity {
                    device,
                    inode,
                    inode_high: 0,
                },
            });
        }
    }
    Some(out)
}

fn locate(rows: &[Region], pc: u64, len: u64) -> Option<(FileIdentity, u64)> {
    let row = rows.get(rows.partition_point(|r| r.end <= pc))?;
    if pc < row.start || pc.checked_add(len)? > row.end {
        return None;
    }
    Some((row.identity, row.offset.checked_add(pc - row.start)?))
}

fn relocate(rows: &[Region], identity: FileIdentity, offset: u64) -> Option<u64> {
    let mut addresses = rows
        .iter()
        .filter(|r| r.identity == identity)
        .filter_map(|r| {
            r.start
                .checked_add(offset.checked_sub(r.offset)?)
                .filter(|&a| a < r.end)
        });
    let address = addresses.next()?;
    addresses.next().is_none().then_some(address)
}

#[derive(Clone, PartialEq, Eq)]
struct Image(FileIdentity, u64, i64, i64);
impl Image {
    fn at(path: &std::path::Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).ok()?;
        Some(Self(
            FileIdentity::from_metadata(&m)?,
            m.len(),
            m.ctime(),
            m.ctime_nsec(),
        ))
    }
}

#[derive(Clone)]
enum Location {
    Symbol(String),
    Offset(u64),
}
#[derive(Clone)]
pub(crate) struct Plan {
    image: Image,
    points: Vec<(Location, bool)>,
}

impl Plan {
    pub fn save(pid: u32, points: &[super::Breakpoint]) -> Option<Self> {
        let image = Image::at(std::path::Path::new(&format!("/proc/{pid}/exe")))?;
        let rows = regions(pid)?;
        let points = points
            .iter()
            .map(|p| {
                let location = if p.location.starts_with('*') {
                    let (id, offset) = locate(&rows, p.address?, 1)?;
                    if id != image.0
                        || relocate(&rows, id, offset) != p.address
                        || offset >= image.1
                    {
                        return None;
                    }
                    Location::Offset(offset)
                } else {
                    if !super::valid_symbol(&p.location) {
                        return None;
                    }
                    Location::Symbol(p.location.clone())
                };
                Some((location, p.enabled))
            })
            .collect::<Option<_>>()?;
        Some(Self { image, points })
    }

    pub fn matches(&self, path: &std::path::Path) -> bool {
        Image::at(path).as_ref() == Some(&self.image)
    }

    pub(super) fn restore(&self, gdb: &mut super::mi::Gdb) -> std::io::Result<()> {
        let invalid = || std::io::Error::other("Executable or breakpoint mappings changed");
        let pid = gdb.pid.ok_or_else(invalid)?;
        if !self.matches(std::path::Path::new(&format!("/proc/{pid}/exe"))) {
            return Err(invalid());
        }
        let rows = regions(pid).ok_or_else(invalid)?;
        for (location, enabled) in &self.points {
            let spec = match location {
                Location::Symbol(s) => format!("-f {s}"),
                Location::Offset(o) => format!(
                    "*0x{:x}",
                    relocate(&rows, self.image.0, *o).ok_or_else(invalid)?
                ),
            };
            let disabled = if *enabled { "" } else { "-d " };
            gdb.send(&format!("-break-insert {disabled}{spec}"))?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn mapping(maps: &[u8], pc: u64, len: u64) -> Option<(FileIdentity, u64)> {
        locate(&parse(maps)?, pc, len)
    }
    #[test]
    fn relocated_instances_use_their_own_file_ranges() {
        let maps =
            b"7000-8000 r-xp 2000 08:01 17 /first\xff\nf000-10000 r-xp 2000 08:01 17 /again\n";
        assert_eq!(
            relocate(
                &parse(maps).unwrap(),
                mapping(maps, 0x7020, 1).unwrap().0,
                0x2020
            ),
            None
        );
        assert_eq!(mapping(maps, 0x7020, 3), mapping(maps, 0xf020, 3));
        assert_eq!(mapping(maps, 0xf020, 3).unwrap().1, 0x2020);
        assert!(mapping(maps, 0x7fff, 2).is_none());
        assert!(mapping(b"7000-8000 rw-p 2000 08:01 17", 0x7010, 1).is_none());
        assert!(mapping(b"7000-8000 r-xp 0 00:00 0", 0x7010, 1).is_none());
        assert!(mapping(b"7000-8000 r-xp ffffffffffffffff 00:00 1", 0x7010, 1).is_none());
    }
}
