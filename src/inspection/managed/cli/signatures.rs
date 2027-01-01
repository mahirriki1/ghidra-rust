//! Render signatures from their own blobs. Keep generic indices and
//! TypeDefOrRef tokens explicit. Metadata names cannot trigger type loading.
use super::*;
use tables::compressed;

struct Signature<'a, 'b> {
    tables: &'a Tables<'b>,
    input: Reader<'a>,
    output: String,
    remaining: usize,
}

impl Signature<'_, '_> {
    fn push(&mut self, text: &str) -> Result<()> {
        if text.len() > MAX_NAME - self.output.len() {
            return Err("CLI signature text exceeds its limit".into());
        }
        self.output.push_str(text);
        Ok(())
    }

    fn token(&mut self) -> Result<()> {
        let token = self.tables.type_token(compressed(&mut self.input)?)?;
        self.push(&format!("#{token:08x}"))
    }

    fn ty(&mut self, depth: usize, allow_void: bool) -> Result<()> {
        if depth >= 16 || self.remaining == 0 {
            return Err("CLI signature nesting or type count exceeds its limit".into());
        }
        self.remaining -= 1;
        let tag = self.input.byte()?;
        let name = match tag {
            1 if allow_void => "void",
            2 => "bool",
            3 => "char",
            4 => "i8",
            5 => "u8",
            6 => "i16",
            7 => "u16",
            8 => "i32",
            9 => "u32",
            10 => "i64",
            11 => "u64",
            12 => "f32",
            13 => "f64",
            14 => "string",
            0x16 => "typedref",
            0x18 => "native int",
            0x19 => "native uint",
            0x1c => "object",
            0x0f | 0x10 | 0x1d => {
                self.ty(depth + 1, tag == 0x0f)?;
                return self.push(if tag == 0x0f {
                    "*"
                } else if tag == 0x10 {
                    "&"
                } else {
                    "[]"
                });
            }
            0x11 | 0x12 => {
                self.push(if tag == 0x11 { "valuetype " } else { "class " })?;
                return self.token();
            }
            0x13 | 0x1e => {
                let n = compressed(&mut self.input)?;
                self.push(if tag == 0x13 { "!" } else { "!!" })?;
                return self.push(&n.to_string());
            }
            0x15 => {
                if !matches!(self.input.byte()?, 0x11 | 0x12) {
                    return Err("Invalid generic CLI type".into());
                }
                self.token()?;
                let count = compressed(&mut self.input)?;
                self.push("<")?;
                self.list(depth + 1, count)?;
                return self.push(">");
            }
            0x1f | 0x20 => {
                self.push(if tag == 0x1f { "modreq(" } else { "modopt(" })?;
                self.token()?;
                self.push(") ")?;
                return self.ty(depth + 1, allow_void);
            }
            _ => return Err(format!("Unsupported CLI signature type {tag:#x}")),
        };
        self.push(name)
    }

    fn list(&mut self, depth: usize, count: u32) -> Result<()> {
        if count > 256 {
            return Err("Too many CLI signature arguments".into());
        }
        for i in 0..count {
            if i != 0 {
                self.push(", ")?;
            }
            self.ty(depth, false)?;
        }
        Ok(())
    }
}

pub(super) struct MethodSignature {
    pub text: String,
    pub instance: bool,
    pub slots: u32,
}

fn start<'a, 'b>(tables: &'a Tables<'b>, bytes: &'a [u8]) -> Result<Signature<'a, 'b>> {
    if bytes.len() > 4096 {
        return Err("CLI signature exceeds its limit".into());
    }
    Ok(Signature {
        tables,
        input: Reader::new(bytes),
        output: String::new(),
        remaining: 256,
    })
}

pub(super) fn method(tables: &Tables<'_>, bytes: &[u8]) -> Result<MethodSignature> {
    let mut sig = start(tables, bytes)?;
    let flags = sig.input.byte()?;
    if !matches!(flags & 0x8f, 0 | 5) || flags & 0x40 != 0 {
        return Err("Unsupported CLI method signature convention".into());
    }
    if flags & 0x20 != 0 {
        sig.push("instance ")?;
    }
    if flags & 0x10 != 0 {
        let arity = compressed(&mut sig.input)?;
        sig.push(&format!("generic<{arity}> "))?;
    }
    if flags & 0x0f == 5 {
        sig.push("vararg ")?;
    }
    let count = compressed(&mut sig.input)?;
    sig.ty(0, true)?;
    sig.push(" (")?;
    sig.list(0, count)?;
    sig.push(")")?;
    if sig.input.left() != 0 {
        return Err("Trailing CLI method signature data".into());
    }
    let instance = flags & 0x20 != 0;
    Ok(MethodSignature {
        text: sig.output,
        instance,
        slots: count + u32::from(instance),
    })
}

pub(super) fn field(tables: &Tables<'_>, bytes: &[u8]) -> Result<String> {
    let mut sig = start(tables, bytes)?;
    if sig.input.byte()? != 6 {
        return Err("Expected CLI field signature".into());
    }
    sig.ty(0, false)?;
    if sig.input.left() != 0 {
        return Err("Trailing CLI field signature data".into());
    }
    Ok(sig.output)
}

pub(super) fn locals(tables: &Tables<'_>, bytes: &[u8]) -> Result<u32> {
    let mut sig = start(tables, bytes)?;
    if sig.input.byte()? != 7 {
        return Err("Expected CLI local signature".into());
    }
    let count = compressed(&mut sig.input)?;
    if !(1..=256).contains(&count) {
        return Err("Invalid or unsupported CLI local count".into());
    }
    for _ in 0..count {
        // PINNED is a local constraint, never a parameter or field type.
        if sig.input.bytes.get(sig.input.at) == Some(&0x45) {
            sig.input.skip(1)?;
        }
        sig.ty(0, false)?;
        sig.output.clear();
    }
    if sig.input.left() != 0 {
        return Err("Trailing CLI local signature data".into());
    }
    Ok(count)
}
