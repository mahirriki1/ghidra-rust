//! RISC-V psABI 2.1 and 2.2. The compiler spec's automatic allocator
//! misses mixed float/integer records and register/stack splits.
use super::{Class, Location, Register, Stack, Storage, StoragePlan, Value, chunks};

const INT: [&str; 8] = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];
const FLOAT: [&str; 8] = ["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"];

struct Bank {
    word: u32,
    int: usize,
    float: usize,
    stack: Stack,
}

impl Bank {
    fn new(word: u32) -> Self {
        Self {
            word,
            int: 0,
            float: 0,
            stack: Stack::new(0),
        }
    }

    fn hard_float(&mut self, value: Value) -> Result<Option<Storage>, String> {
        let Some(fields) = value.flattened() else {
            return Ok(None);
        };
        let fp = fields.iter().filter(|f| f.class == Class::Float).count();
        let gp = fields.len() - fp;
        // Fall back as a unit when either bank is exhausted. This also
        // handles binary128 (FLEN is 64) and unions.
        if fp == 0
            || self.float + fp > FLOAT.len()
            || self.int + gp > INT.len()
            || fields.iter().any(|f| {
                f.bytes
                    > if f.class == Class::Float {
                        8
                    } else {
                        self.word
                    }
            })
        {
            return Ok(None);
        }
        let mut pieces = Vec::with_capacity(fields.len());
        for (i, field) in fields.iter().enumerate() {
            let end = fields.get(i + 1).map_or(value.size, |next| next.offset);
            let bytes = end
                .checked_sub(field.offset)
                .ok_or("Overlapping RISC-V fields")?;
            let (name, capacity) = if field.class == Class::Float {
                self.float += 1;
                (FLOAT[self.float - 1], 8)
            } else {
                self.int += 1;
                (INT[self.int - 1], self.word)
            };
            // Only represent padding that fits in the unused high bytes of
            // the same register. No synthetic padding register is available.
            if (i == 0 && field.offset != 0) || bytes < field.bytes || bytes > capacity {
                return Err(
                    "RISC-V aggregate padding cannot be represented in the ABI registers".into(),
                );
            }
            pieces.push(Register { name, bytes });
        }
        Ok(Some(Storage::direct(Location::Registers(pieces))))
    }

    fn integer(&mut self, bytes: u32, align: u32) -> Result<Storage, String> {
        let n = bytes.div_ceil(self.word) as usize;
        if self.int == INT.len() {
            return self.stack.take(bytes, align, self.word);
        }
        if self.int + n > INT.len() {
            let rest = bytes - self.word;
            let Location::Stack(offset) = self.stack.take(rest, self.word, self.word)?.location
            else {
                unreachable!()
            };
            self.int += 1;
            return Ok(Storage::direct(Location::Split(
                Register {
                    name: INT[7],
                    bytes: self.word,
                },
                offset,
                rest,
            )));
        }
        let storage = chunks(&INT[self.int..], bytes, self.word);
        self.int += n;
        Ok(storage)
    }

    fn argument(&mut self, value: Value) -> Result<Storage, String> {
        if let Some(storage) = self.hard_float(value)? {
            return Ok(storage);
        }
        if value.size > 2 * self.word {
            return Ok(self.integer(self.word, self.word)?.indirect());
        }
        self.integer(value.size, value.align)
    }
}

pub(super) fn plan(word: u32, result: Value, args: &[Value]) -> Result<StoragePlan, String> {
    let mut bank = Bank::new(word);
    let mut ret = Bank::new(word);
    // A return is classified as the first named argument in fresh banks.
    // An indirect result consumes a0 on input. Its value on return is unspecified.
    let (output, hidden) = if result.size == 0 {
        (Storage::direct(Location::Void), None)
    } else if let Some(storage) = ret.hard_float(result)? {
        (storage, None)
    } else if result.size > 2 * word {
        (
            Storage::direct(Location::Void),
            Some(bank.integer(word, word)?),
        )
    } else {
        (ret.integer(result.size, result.align)?, None)
    };
    Ok(StoragePlan {
        output,
        hidden,
        inputs: args
            .iter()
            .map(|v| bank.argument(*v))
            .collect::<Result<_, _>>()?,
        extra_pop: 0,
    })
}
