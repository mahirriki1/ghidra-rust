//! ECMA-335 II.22–24. Compute every table stride from heap flags, row
//! counts and the number of low tag bits before accepting a MethodDef.
use super::*;

const COUNT: usize = 45;
const TYPE: &[usize] = &[2, 1, 27];
const METHOD: &[usize] = &[6, 10];
const MEMBER: &[usize] = &[2, 1, 26, 6, 27];
const SCOPE: &[usize] = &[0, 26, 35, 1];
const IMPLEMENTATION: &[usize] = &[38, 35, 39];

#[derive(Default, Clone, Copy)]
struct Table {
    start: usize,
    rows: usize,
    width: usize,
}

pub(super) struct Tables<'a> {
    bytes: &'a [u8],
    tables: [Table; COUNT],
    strings: &'a [u8],
    blobs: &'a [u8],
    user: &'a [u8],
    string: usize,
    blob: usize,
    guid: usize,
}

pub(super) struct Owners {
    pub methods: Vec<usize>,
    // TypeDef.FieldList is monotone. Keep one starting index per type
    // rather than an additional vector for up to a million field rows.
    field_starts: Vec<usize>,
}

pub(super) struct Definition<'a> {
    pub rva: u32,
    pub flags: u16,
    pub implementation: u16,
    pub name: &'a str,
    pub signature: &'a [u8],
}

fn index(r: &mut Reader<'_>, size: usize) -> Result<usize> {
    if size == 2 {
        Ok(usize::from(r.le16()?))
    } else {
        Ok(r.le32()? as usize)
    }
}

pub(super) fn compressed(r: &mut Reader<'_>) -> Result<u32> {
    let first = u32::from(r.byte()?);
    let n = match first {
        0..=0x7f => first,
        0x80..=0xbf => {
            let n = ((first & 63) << 8) | u32::from(r.byte()?);
            if n < 128 {
                return Err("Non-canonical metadata integer".into());
            }
            n
        }
        0xc0..=0xdf => {
            let n = ((first & 31) << 24) | (u32::from(r.byte()?) << 16) | u32::from(r.be16()?);
            if n < 16384 {
                return Err("Non-canonical metadata integer".into());
            }
            n
        }
        _ => return Err("Reserved metadata integer prefix".into()),
    };
    Ok(n)
}

fn blob_at(heap: &[u8], offset: usize) -> Result<&[u8]> {
    let mut r = Reader::new(heap.get(offset..).ok_or("Invalid metadata blob offset")?);
    let len = compressed(&mut r)? as usize;
    r.take(len)
}

fn nul_text(bytes: &[u8], limit: usize) -> Result<&str> {
    let len = bytes[..bytes.len().min(limit + 1)]
        .iter()
        .position(|&b| b == 0)
        .ok_or("Unterminated metadata string")?;
    let s = std::str::from_utf8(&bytes[..len]).map_err(|_| "Invalid UTF-8 metadata string")?;
    if s.chars().any(char::is_control) {
        return Err("Control byte in metadata string".into());
    }
    Ok(s)
}

impl<'a> Tables<'a> {
    pub(super) fn parse(metadata: &'a [u8]) -> Result<(String, Self)> {
        let mut r = Reader::new(metadata);
        if r.take(4)? != b"BSJB" {
            return Err("Invalid CLI metadata signature".into());
        }
        r.skip(8)?;
        let n = r.le32()? as usize;
        if !(1..=64).contains(&n) || !n.is_multiple_of(4) {
            return Err("Invalid CLI version size".into());
        }
        let version = nul_text(r.take(n)?, 63)?.to_owned();
        if r.le16()? != 0 {
            return Err("Unsupported CLI metadata storage flags".into());
        }
        let streams = usize::from(r.le16()?);
        if !(3..=16).contains(&streams) {
            return Err("Invalid CLI stream count".into());
        }
        let mut ranges = Vec::new();
        let mut streams_by_name = std::collections::BTreeMap::new();
        for _ in 0..streams {
            let start = r.le32()? as usize;
            let length = r.le32()? as usize;
            let name = nul_text(&r.bytes[r.at..], 31)?;
            r.skip((name.len() + 1).next_multiple_of(4))?;
            let end = start.checked_add(length).ok_or("CLI stream overflow")?;
            let data = metadata
                .get(start..end)
                .ok_or("CLI stream exceeds metadata")?;
            if !start.is_multiple_of(4)
                || name.is_empty()
                || streams_by_name.insert(name, data).is_some()
            {
                return Err("Misaligned or duplicate CLI stream".into());
            }
            ranges.push((start, end));
        }
        ranges.sort_unstable();
        if ranges[0].0 < r.at
            || ranges.windows(2).any(|v| v[0].1 > v[1].0)
            || streams_by_name.contains_key("#-")
        {
            return Err("Overlapping or uncompressed CLI metadata streams".into());
        }
        let stream = |name: &str| {
            streams_by_name
                .get(name)
                .copied()
                .ok_or_else(|| format!("Missing CLI stream {name}"))
        };
        let bytes = stream("#~")?;
        let strings = stream("#Strings")?;
        let blobs = stream("#Blob")?;
        if strings.first() != Some(&0) || blobs.first() != Some(&0) {
            return Err("Invalid CLI string or blob heap".into());
        }
        let mut r = Reader::new(bytes);
        r.skip(6)?;
        let flags = r.byte()?;
        r.skip(1)?;
        let valid = r.le64()?;
        r.skip(8)?;
        // The compressed table stream does not admit pointer or edit-and-continue tables.
        let unsupported =
            (1 << 3) | (1 << 5) | (1 << 7) | (1 << 19) | (1 << 22) | (1 << 30) | (1u64 << 31);
        if valid >> COUNT != 0 || valid & unsupported != 0 || flags & !7 != 0 {
            return Err("Unsupported CLI table or heap flags".into());
        }
        let width = |mask: u8| if flags & mask == 0 { 2 } else { 4 };
        let mut result = Self {
            bytes,
            tables: [Table::default(); COUNT],
            strings,
            blobs,
            user: stream("#US").unwrap_or_default(),
            string: width(1),
            guid: width(2),
            blob: width(4),
        };
        let mut total = 0;
        for (i, t) in result.tables.iter_mut().enumerate() {
            if valid & (1 << i) != 0 {
                t.rows = r.le32()? as usize;
                charge(&mut total, t.rows, 1_048_576)?;
            }
        }
        if result.rows(0) != 1
            || !(1..=65_535).contains(&result.rows(2))
            || result.rows(6) > MAX_METHODS
        {
            return Err("Unsupported CLI module, type or method count".into());
        }
        for i in 0..COUNT {
            if result.rows(i) != 0 {
                let width = result.stride(i)?;
                let t = &mut result.tables[i];
                t.start = r.at;
                t.width = width;
                r.skip(
                    t.rows
                        .checked_mul(width)
                        .ok_or("CLI table length overflow")?,
                )?;
            }
        }
        if r.left() > 4 || r.take(r.left())?.iter().any(|&b| b != 0) {
            return Err("Unexpected CLI table stream trailer".into());
        }
        Ok((version, result))
    }

    pub(super) fn rows(&self, id: usize) -> usize {
        self.tables[id].rows
    }

    fn simple(&self, id: usize) -> usize {
        if self.rows(id) < 65536 { 2 } else { 4 }
    }

    fn coded(&self, bits: usize, ids: &[usize]) -> usize {
        if ids.iter().all(|&t| self.rows(t) < (1usize << (16 - bits))) {
            2
        } else {
            4
        }
    }

    fn stride(&self, id: usize) -> Result<usize> {
        let s = self.string;
        let b = self.blob;
        let t = |i| self.simple(i);
        let c = |bits, tables: &[usize]| self.coded(bits, tables);
        Ok(match id {
            0 => 2 + s + 3 * self.guid,
            1 => c(2, SCOPE) + 2 * s,
            2 => 4 + 2 * s + c(2, TYPE) + t(4) + t(6),
            4 => 2 + s + b,
            6 => 8 + s + b + t(8),
            8 => 4 + s,
            9 => t(2) + c(2, TYPE),
            10 => c(3, MEMBER) + s + b,
            11 => 2 + c(2, &[4, 8, 23]) + b,
            12 => {
                c(
                    5,
                    &[
                        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42,
                        44, 43,
                    ],
                ) + c(3, METHOD)
                    + b
            }
            13 => c(1, &[4, 8]) + b,
            14 => 2 + c(2, &[2, 6, 32]) + b,
            15 => 6 + t(2),
            16 => 4 + t(4),
            17 | 27 => b,
            18 => t(2) + t(20),
            20 => 2 + s + c(2, TYPE),
            21 => t(2) + t(23),
            23 => 2 + s + b,
            24 => 2 + t(6) + c(1, &[20, 23]),
            25 => t(2) + 2 * c(1, METHOD),
            26 => s,
            28 => 2 + c(1, &[4, 6]) + s + t(26),
            29 => 4 + t(4),
            32 => 16 + b + 2 * s,
            33 => 4,
            34 => 12,
            35 => 12 + 2 * b + 2 * s,
            36 => 4 + t(35),
            37 => 12 + t(35),
            38 => 4 + s + b,
            39 => 8 + 2 * s + c(2, IMPLEMENTATION),
            40 => 8 + s + c(2, IMPLEMENTATION),
            41 => 2 * t(2),
            42 => 4 + c(1, &[2, 6]) + s,
            43 => c(1, METHOD) + b,
            44 => t(42) + c(2, TYPE),
            _ => return Err("Unsupported CLI table".into()),
        })
    }

    fn row(&self, id: usize, n: usize) -> Result<Reader<'a>> {
        let t = self
            .tables
            .get(id)
            .filter(|t| n != 0 && n <= t.rows)
            .ok_or("Invalid CLI table index")?;
        // parse has already checked the product and the complete table span.
        let offset = t.start + (n - 1) * t.width;
        Ok(Reader::new(&self.bytes[offset..offset + t.width]))
    }

    fn text(&self, r: &mut Reader<'_>) -> Result<&'a str> {
        let offset = index(r, self.string)?;
        nul_text(
            self.strings
                .get(offset..)
                .ok_or("CLI string index outside heap")?,
            MAX_NAME,
        )
    }

    fn blob(&self, r: &mut Reader<'_>) -> Result<&'a [u8]> {
        blob_at(self.blobs, index(r, self.blob)?)
    }

    pub(super) fn module(&self) -> Result<String> {
        let mut module = self.row(0, 1)?;
        module.skip(2)?;
        Ok(self.text(&mut module)?.to_owned())
    }

    pub(super) fn owners(&self) -> Result<Owners> {
        let count = self.rows(6);
        let mut owners = Vec::with_capacity(count);
        let mut field_starts = Vec::with_capacity(self.rows(2));
        let mut previous = 0;
        for i in 1..=self.rows(2) {
            let mut r = self.row(2, i)?;
            r.skip(4 + 2 * self.string + self.coded(2, TYPE))?;
            let field = index(&mut r, self.simple(4))?;
            if field == 0
                || field > self.rows(4) + 1
                || field_starts.last().is_some_and(|&last| last > field)
                || (i == 1 && field != 1)
            {
                return Err("Invalid CLI TypeDef field range".into());
            }
            field_starts.push(field);
            let start = index(&mut r, self.simple(6))?;
            if start == 0 || start > count + 1 || start < previous || (i == 1 && start != 1) {
                return Err("Invalid CLI TypeDef method range".into());
            }
            owners.resize(start - 1, i - 1);
            previous = start;
        }
        owners.resize(count, self.rows(2));
        Ok(Owners {
            methods: owners,
            field_starts,
        })
    }

    pub(super) fn standalone(&self, token: u32) -> Result<&'a [u8]> {
        let (_, n) = self.token(token, &[17])?;
        self.blob(&mut self.row(17, n)?)
    }

    pub(super) fn type_name(&self, id: usize, n: usize) -> Result<String> {
        let mut r = self.row(id, n)?;
        r.skip(if id == 1 { self.coded(2, SCOPE) } else { 4 })?;
        let name = self.text(&mut r)?;
        let ns = self.text(&mut r)?;
        if name.is_empty() {
            return Err("Empty CLI type name".into());
        }
        Ok(if ns.is_empty() {
            name.to_owned()
        } else {
            format!("{ns}.{name}")
        })
    }

    pub(super) fn definition(&self, n: usize) -> Result<Definition<'a>> {
        let mut r = self.row(6, n)?;
        let def = Definition {
            rva: r.le32()?,
            implementation: r.le16()?,
            flags: r.le16()?,
            name: self.text(&mut r)?,
            signature: self.blob(&mut r)?,
        };
        if def.name.is_empty() {
            return Err("Empty CLI method name".into());
        }
        Ok(def)
    }

    pub(super) fn token(&self, token: u32, allowed: &[usize]) -> Result<(usize, usize)> {
        let table = (token >> 24) as usize;
        let row = (token & 0x00ff_ffff) as usize;
        if !allowed.contains(&table) {
            return Err(format!("Invalid CLI token {token:#x}"));
        }
        self.row(table, row)?;
        Ok((table, row))
    }

    pub(super) fn type_token(&self, coded: u32) -> Result<u32> {
        let id = *TYPE
            .get((coded & 3) as usize)
            .ok_or("Invalid CLI signature type tag")?;
        let n = (coded >> 2) as usize;
        self.row(id, n)?;
        Ok(((id as u32) << 24) | n as u32)
    }

    fn member_ref(&self, n: usize, owners: &[usize]) -> Result<(String, &'a str, &'a [u8])> {
        let mut r = self.row(10, n)?;
        let coded = index(&mut r, self.coded(3, MEMBER))?;
        let id = *MEMBER
            .get(coded & 7)
            .ok_or("Invalid CLI MemberRef parent")?;
        let row = coded >> 3;
        self.row(id, row)?;
        let owner = match id {
            1 | 2 => self.type_name(id, row)?,
            6 => self.type_name(2, owners[row - 1])?,
            _ => format!("token({:#x})", (id << 24) + row),
        };
        Ok((owner, self.text(&mut r)?, self.blob(&mut r)?))
    }

    fn field_name(&self, token: u32, owners: &Owners) -> Result<String> {
        let (table, n) = self.token(token, &[4, 10])?;
        let (owner, name, signature) = if table == 4 {
            let owner = owners.field_starts.partition_point(|&start| start <= n);
            let mut r = self.row(4, n)?;
            r.skip(2)?;
            (
                self.type_name(2, owner)?,
                self.text(&mut r)?,
                self.blob(&mut r)?,
            )
        } else {
            self.member_ref(n, &owners.methods)?
        };
        if name.is_empty() {
            return Err("Missing CLI field name".into());
        }
        Ok(format!(
            "{owner}.{name} {}",
            signatures::field(self, signature)?
        ))
    }

    fn method_name(&self, token: u32, owners: &[usize]) -> Result<String> {
        let (mut table, mut n) = self.token(token, &[6, 10, 43])?;
        if table == 43 {
            let mut r = self.row(table, n)?;
            let coded = index(&mut r, self.coded(1, METHOD))?;
            table = METHOD[coded & 1];
            n = coded >> 1;
            self.row(table, n)?;
            if self.blob(&mut r)?.first() != Some(&0x0a) {
                return Err("Invalid CLI MethodSpec".into());
            }
        }
        let (owner, name, signature) = if table == 6 {
            let def = self.definition(n)?;
            (self.type_name(2, owners[n - 1])?, def.name, def.signature)
        } else {
            self.member_ref(n, owners)?
        };
        if name.is_empty() {
            return Err("Missing CLI call name".into());
        }
        Ok(format!(
            "{owner}.{name} {}",
            signatures::method(self, signature)?.text
        ))
    }

    pub(super) fn resolve(&self, op: &mut Operation, owners: &Owners) -> Result<()> {
        let token = op.operand.unwrap_or_default() as u32;
        let allowed: &[usize] = match op.opcode {
            0x27 | 0x28 | 0x6f | 0x73 | 0xfe06 | 0xfe07 => {
                op.reference = self.method_name(token, &owners.methods)?;
                return Ok(());
            }
            0x29 => {
                // calli requires a standalone call-site signature. It cannot
                // name a local-variable list sharing the same metadata table.
                signatures::method(self, self.standalone(token)?)?;
                return Ok(());
            }
            0x72 => {
                if token >> 24 != 0x70
                    || blob_at(self.user, (token & 0xffffff) as usize)?.len() % 2 != 1
                {
                    return Err("Invalid CLI user string token".into());
                }
                return Ok(());
            }
            0x7b..=0x80 => {
                op.reference = self.field_name(token, owners)?;
                return Ok(());
            }
            0xd0 => &[1, 2, 4, 6, 10, 27],
            0x70
            | 0x71
            | 0x74
            | 0x75
            | 0x79
            | 0x81
            | 0x8c
            | 0x8d
            | 0x8f
            | 0xa3..=0xa5
            | 0xc2
            | 0xc6
            | 0xfe15
            | 0xfe16
            | 0xfe1c => TYPE,
            _ => return Ok(()),
        };
        self.token(token, allowed)?;
        Ok(())
    }
}
