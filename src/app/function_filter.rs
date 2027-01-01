//! Function filtering uses cached lowercase labels and the unpadded hex
//! address. Compile both parts once per slice of GUI work.
use memchr::memmem::Finder;

pub(super) const QUANTUM: usize = 1024;

pub(super) struct Matcher<'a> {
    label: Finder<'a>,
    hex: Option<Hex>,
}

struct Hex {
    digits: u64,
    mask: u64,
    minimum: u64,
}

impl<'a> Matcher<'a> {
    pub(super) fn new(query: &'a str) -> Self {
        let len = query.len();
        let hex =
            ((1..=16).contains(&len) && query.bytes().all(|b| b.is_ascii_hexdigit())).then(|| {
                Hex {
                    digits: u64::from_str_radix(query, 16).expect("1 to 16 hex digits"),
                    mask: u64::MAX >> (4 * (16 - len)),
                    minimum: if len == 1 { 0 } else { 1 << (4 * (len - 1)) },
                }
            });
        Self {
            label: Finder::new(query),
            hex,
        }
    }

    pub(super) fn matches(&self, key: &str, mut address: u64) -> bool {
        if self.label.find(key.as_bytes()).is_some() {
            return true;
        }
        let Some(hex) = &self.hex else { return false };
        // Slide over real digits only. E.g. 0x100 matches "00" but
        // neither 0x10 nor 0x0 has a second zero in its spelling.
        while address >= hex.minimum {
            if address & hex.mask == hex.digits {
                return true;
            }
            if address < 16 {
                break;
            }
            address >>= 4;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_unpadded_address_and_full_lowercased_label() {
        let label = "demangled\0raw名";
        for query in [
            "0",
            "00",
            "001",
            "10",
            "f",
            "+1",
            "ffffffffffffffff",
            "fffffffffffffffff",
            "0000000000000000",
            "abc",
            "raw名",
            "draw",
        ] {
            let matcher = Matcher::new(query);
            for address in (0..=0x1fff).chain([u64::MAX, 1 << 63, 0x1000_0abc_0000_0001]) {
                assert_eq!(
                    matcher.matches(label, address),
                    label.contains(query) || format!("{address:x}").contains(query),
                    "{query} at {address:x}"
                );
            }
        }
    }
}
