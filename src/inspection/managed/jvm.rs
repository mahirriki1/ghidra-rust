//! Single class files. Resolve only structural pool references. No classpath,
//! bootstrap method evaluation, archive traversal or bytecode verification.
use super::*;

#[derive(Clone, Copy, Default)]
struct Constant<'a> {
    tag: u8,
    a: u16,
    b: u16,
    text: &'a [u8],
}

struct Pool<'a>(Vec<Constant<'a>>);

impl<'a> Pool<'a> {
    fn parse(r: &mut Reader<'a>, major: u16) -> Result<Self> {
        let count = usize::from(r.be16()?);
        if count == 0 || count > 1 + r.left() / 2 {
            return Err("Invalid JVM constant pool count".into());
        }
        // Slot zero and the second slots of long and double are unusable.
        let mut entries = vec![Constant::default(); count];
        let mut i = 1;
        while i < count {
            let entry = &mut entries[i];
            entry.tag = r.byte()?;
            let introduced = match entry.tag {
                15 | 16 | 18 => 51,
                19 | 20 => 53,
                17 => 55,
                _ => 45,
            };
            if major < introduced {
                return Err("JVM pool tag unavailable in the declared class version".into());
            }
            match entry.tag {
                1 => {
                    let len = r.be16()? as usize;
                    entry.text = r.take(len)?;
                }
                3 | 4 => r.skip(4)?,
                5 | 6 => {
                    r.skip(8)?;
                    i += 1;
                    if i == count {
                        return Err("Missing JVM wide constant slot".into());
                    }
                }
                7 | 8 | 16 | 19 | 20 => entry.a = r.be16()?,
                9..=12 | 17 | 18 => {
                    entry.a = r.be16()?;
                    entry.b = r.be16()?;
                }
                15 => {
                    entry.a = r.byte()?.into();
                    entry.b = r.be16()?;
                }
                _ => return Err("Unsupported JVM constant pool tag".into()),
            }
            i += 1;
        }
        let pool = Self(entries);
        for c in &pool.0 {
            match c.tag {
                7 | 8 | 16 | 19 | 20 => {
                    pool.get(c.a, &[1])?;
                }
                9..=11 => {
                    pool.get(c.a, &[7])?;
                    pool.get(c.b, &[12])?;
                }
                12 => {
                    pool.get(c.a, &[1])?;
                    pool.get(c.b, &[1])?;
                }
                15 => {
                    let tags: &[u8] = match c.a {
                        1..=4 => &[9],
                        6 | 7 if major >= 52 => &[10, 11],
                        5..=8 => &[10],
                        9 => &[11],
                        _ => return Err("Invalid JVM method handle kind".into()),
                    };
                    pool.get(c.b, tags)?;
                }
                17 | 18 => {
                    pool.get(c.b, &[12])?;
                }
                _ => {}
            }
        }
        Ok(pool)
    }

    fn get(&self, index: u16, tags: &[u8]) -> Result<Constant<'a>> {
        self.0
            .get(usize::from(index))
            .copied()
            .filter(|c| tags.contains(&c.tag))
            .ok_or_else(|| format!("Invalid JVM pool reference #{index}"))
    }

    fn text(&self, index: u16) -> Result<String> {
        modified_utf8(self.get(index, &[1])?.text)
    }

    fn class(&self, index: u16) -> Result<String> {
        self.text(self.get(index, &[7])?.a)
    }

    fn resolve(&self, op: &mut Operation, major: u16) -> Result<()> {
        let index = op.operand.unwrap_or_default() as u16;
        let tags: &[u8] = match op.opcode {
            0x12 | 0x13 => &[3, 4, 7, 8, 15, 16, 17],
            0x14 => &[5, 6, 17],
            0xb2..=0xb5 => &[9],
            0xb7 | 0xb8 if major >= 52 => &[10, 11],
            0xb6..=0xb8 => &[10],
            0xb9 => &[11],
            0xba => &[18],
            0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5 => &[7],
            0xbc if !(4..=11).contains(&index) => {
                return Err("Invalid JVM primitive array type".into());
            }
            _ => return Ok(()),
        };
        let c = self.get(index, tags)?;
        if matches!(c.tag, 9..=11 | 18) {
            let pair = self.get(c.b, &[12])?;
            let owner = if c.tag == 18 {
                "dynamic".to_owned()
            } else {
                self.class(c.a)?
            };
            let descriptor = self.text(pair.b)?;
            if c.tag == 9 {
                field_slots(&descriptor)?;
            } else {
                let slots = parameter_slots(&descriptor)?;
                if op.opcode == 0xb9 && op.extra != Some(1 + i32::from(slots)) {
                    return Err("Invalid JVM invokeinterface argument count".into());
                }
            }
            op.reference = format!("{owner}.{} {descriptor}", self.text(pair.a)?);
        } else if c.tag == 17 {
            let pair = self.get(c.b, &[12])?;
            if (field_slots(&self.text(pair.b)?)? == 2) != (op.opcode == 0x14) {
                return Err("JVM dynamic constant has the wrong load width".into());
            }
        } else if c.tag == 7 {
            op.reference = self.text(c.a)?;
            if op.opcode == 0xc5 {
                field_slots(&op.reference)?;
                let rank = op.reference.bytes().take_while(|&b| b == b'[').count();
                if rank > 255 || op.extra.is_none_or(|n| n as usize > rank) {
                    return Err("JVM multianewarray exceeds the declared array rank".into());
                }
            }
        }
        Ok(())
    }
}

// Names use modified UTF-8 with UTF-16 surrogate pairs. Do not replace bad
// input with a character shared by distinct constant-pool identities.
fn modified_utf8(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() || bytes.len() > MAX_NAME * 3 {
        return Err("Invalid JVM name length".into());
    }
    let mut r = Reader::new(bytes);
    let mut units = Vec::new();
    let continuation = |r: &mut Reader<'_>| -> Result<u16> {
        let b = r.byte()?;
        if b & 0xc0 != 0x80 {
            return Err("Invalid JVM string continuation".into());
        }
        Ok(u16::from(b & 63))
    };
    while r.left() != 0 {
        let b = r.byte()?;
        let unit = match b {
            1..=127 => u16::from(b),
            0xc2..=0xdf => (u16::from(b & 31) << 6) | continuation(&mut r)?,
            0xe0..=0xef => {
                let n = (u16::from(b & 15) << 12)
                    | (continuation(&mut r)? << 6)
                    | continuation(&mut r)?;
                if n < 0x800 {
                    return Err("Overlong JVM string unit".into());
                }
                n
            }
            _ => return Err("Unsupported JVM name encoding".into()),
        };
        units.push(unit);
    }
    let text = String::from_utf16(&units).map_err(|_| "Invalid JVM name surrogate pair")?;
    if text.len() > MAX_NAME || text.chars().any(char::is_control) {
        return Err("Invalid JVM identifier".into());
    }
    Ok(text)
}

fn field(r: &mut Reader<'_>) -> Result<u16> {
    let mut dims = 0;
    let mut tag = r.byte()?;
    while tag == b'[' {
        dims += 1;
        if dims > 255 {
            return Err("Too many JVM array dimensions".into());
        }
        tag = r.byte()?;
    }
    match tag {
        b'L' => {
            let start = r.at;
            while r.byte()? != b';' {}
            if r.at == start + 1 {
                return Err("Empty JVM reference name".into());
            }
        }
        b'D' | b'J' if dims == 0 => return Ok(2),
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => {}
        _ => return Err("Invalid JVM descriptor type".into()),
    }
    Ok(1)
}

fn field_slots(descriptor: &str) -> Result<u16> {
    let mut r = Reader::new(descriptor.as_bytes());
    let result = field(&mut r)?;
    if r.left() != 0 {
        return Err("Trailing JVM field descriptor bytes".into());
    }
    Ok(result)
}

fn parameter_slots(descriptor: &str) -> Result<u16> {
    let mut r = Reader::new(descriptor.as_bytes());
    if r.byte()? != b'(' {
        return Err("Invalid JVM method descriptor".into());
    }
    let mut slots = 0;
    while r.bytes.get(r.at) != Some(&b')') {
        slots += field(&mut r)?;
        if slots > 255 {
            return Err("Too many JVM parameter slots".into());
        }
    }
    r.skip(1)?;
    if r.bytes.get(r.at) == Some(&b'V') {
        r.skip(1)?;
    } else {
        field(&mut r)?;
    }
    if r.left() != 0 {
        return Err("Trailing JVM descriptor bytes".into());
    }
    Ok(slots)
}

struct Attributes<'a> {
    pool: Pool<'a>,
    count: usize,
}

struct Body<'a> {
    data: &'a [u8],
    file_offset: usize,
}

impl<'a> Attributes<'a> {
    fn read(&mut self, r: &mut Reader<'a>, method: bool) -> Result<Option<Body<'a>>> {
        let mut body = None;
        let count = usize::from(r.be16()?);
        charge(&mut self.count, count, 65536)?;
        for _ in 0..count {
            let name = self.pool.get(r.be16()?, &[1])?;
            let length = r.be32()? as usize;
            let file_offset = r.at;
            let data = r.take(length)?;
            if name.text == b"Code" {
                if !method || body.is_some() {
                    return Err("Misplaced or duplicate JVM Code attribute".into());
                }
                body = Some(Body { data, file_offset });
            }
        }
        Ok(body)
    }
}

/// JVMS 4.9.1. A wide prefix changes the index field, not the number
/// of slots occupied by the value. The short forms encode it in the opcode.
fn check_local(op: &Operation, limit: u16) -> Result<()> {
    let opcode = op.opcode as u8;
    let (slot, pair) = match opcode {
        0x15..=0x19 | 0x36..=0x3a | 0x84 | 0xa9 => (
            op.operand.ok_or("Missing JVM local index")?,
            matches!(opcode, 0x16 | 0x18 | 0x37 | 0x39),
        ),
        0x1a..=0x2d | 0x3b..=0x4e => {
            let short = opcode - if opcode < 0x3b { 0x1a } else { 0x3b };
            (i64::from(short % 4), matches!(short / 4, 1 | 3))
        }
        _ => return Ok(()),
    };
    if slot < 0 || slot >= i64::from(limit) - i64::from(pair) {
        return Err("JVM instruction accesses a local outside max_locals".into());
    }
    Ok(())
}

pub(super) fn parse(bytes: &[u8]) -> Result<Managed> {
    if bytes.len() > MAX_METADATA + MAX_CODE {
        return Err("JVM class exceeds the inspection budget".into());
    }
    let mut r = Reader::new(bytes);
    r.skip(4)?;
    let minor = r.be16()?;
    let major = r.be16()?;
    if !(45..=71).contains(&major) || (major >= 56 && !matches!(minor, 0 | 65535)) {
        return Err(format!("Unsupported JVM class version {major}.{minor}"));
    }
    let mut attrs = Attributes {
        pool: Pool::parse(&mut r, major)?,
        count: 0,
    };
    let mut budget = Budget::default();
    let flags = r.be16()?;
    let module = attrs.pool.class(r.be16()?)?;
    budget.label(&module)?;
    let version = format!("{major}.{minor}");
    budget.label(&version)?;
    let superclass = r.be16()?;
    if superclass != 0 {
        attrs.pool.get(superclass, &[7])?;
    } else if module != "java/lang/Object" && flags & 0x8000 == 0 {
        return Err("Missing JVM superclass".into());
    }
    for _ in 0..r.be16()? {
        attrs.pool.get(r.be16()?, &[7])?;
    }
    let mut checked_fields = std::collections::BTreeSet::new();
    for _ in 0..r.be16()? {
        r.skip(2)?;
        attrs.pool.get(r.be16()?, &[1])?;
        let descriptor = r.be16()?;
        if checked_fields.insert(descriptor) {
            field_slots(&attrs.pool.text(descriptor)?)?;
        }
        attrs.read(&mut r, false)?;
    }
    let count = usize::from(r.be16()?);
    if count > MAX_METHODS {
        return Err("Too many JVM methods".into());
    }
    let mut methods = Vec::with_capacity(count);
    for i in 0..count {
        let flags = r.be16()?;
        let name = format!("{module}.{}", attrs.pool.text(r.be16()?)?);
        let signature = attrs.pool.text(r.be16()?)?;
        let slots = parameter_slots(&signature)? + u16::from(flags & 8 == 0);
        if slots > 255 {
            return Err("JVM method argument limit exceeded".into());
        }
        budget.label(&name)?;
        budget.label(&signature)?;
        let mut method = Method {
            id: i as u32 + 1,
            name,
            signature,
            flags,
            file_offset: None,
            length: 0,
            max_stack: 0,
            instructions: Vec::new(),
            handlers: Vec::new(),
        };
        let body = attrs.read(&mut r, true)?;
        if body.is_some() != (flags & 0x0500 == 0) {
            return Err("JVM method Code does not match native or abstract flags".into());
        }
        if let Some(body) = body {
            let mut code = Reader::new(body.data);
            method.max_stack = code.be16()?;
            let locals = code.be16()?;
            if locals < slots {
                return Err("JVM method lacks parameter storage".into());
            }
            method.length = code.be32()?;
            if method.length > 65535 {
                return Err("Invalid JVM code length".into());
            }
            method.file_offset = Some((body.file_offset + code.at) as u64);
            let data = code.take(method.length as usize)?;
            method.instructions = code::decode(data, Runtime::Jvm, &mut budget, |op| {
                check_local(op, locals)?;
                attrs.pool.resolve(op, major)
            })?;
            let n = usize::from(code.be16()?);
            charge(&mut budget.handlers, n, MAX_HANDLERS)?;
            for _ in 0..n {
                let start = code.be16()?.into();
                let end = code.be16()?.into();
                let handler = code.be16()?.into();
                let class = code.be16()?;
                if class != 0 {
                    attrs.pool.get(class, &[7])?;
                }
                method.handlers.push(Handler {
                    kind: if class == 0 {
                        HandlerKind::CatchAll
                    } else {
                        HandlerKind::Catch
                    },
                    start,
                    end,
                    handler,
                    handler_end: None,
                    filter: None,
                    catch: (class != 0).then_some(class.into()),
                });
            }
            attrs.read(&mut code, false)?;
            if code.left() != 0 {
                return Err("Trailing JVM Code data".into());
            }
        }
        methods.push(method);
    }
    attrs.read(&mut r, false)?;
    if r.left() != 0 {
        return Err("Trailing JVM class data".into());
    }
    Ok(Managed {
        runtime: Runtime::Jvm,
        module,
        version,
        methods,
    })
}
