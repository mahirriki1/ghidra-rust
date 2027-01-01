//! Bounded semantic tokens. Persistent identities contain no engine arena IDs.
use crate::model::SectionInfo;
use crate::selection::ExecutableRanges;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod integer;
mod recovery;
pub use integer::{IntegerToken, MAX_INTEGERS};
pub use recovery::{AccessKind, MAX_RECOVERY_FACTS, RecoveryFact};
pub(crate) use recovery::{MAX_FIELD_END, plausible_layout};

pub const LOCAL_FINGERPRINT: &str = "local-storage-use-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";
pub const SIGNATURE_LOCAL_FINGERPRINT: &str =
    "local-signature-use-v1:268c3a406d8d964bc00ae2ead4d3e1e1373aaa27";

pub fn local_fingerprint(context: &str) -> &'static str {
    local_fingerprint_for_signatures(!context.is_empty())
}

pub(crate) fn local_fingerprint_for_signatures(has_signatures: bool) -> &'static str {
    if has_signatures {
        SIGNATURE_LOCAL_FINGERPRINT
    } else {
        LOCAL_FINGERPRINT
    }
}

pub const MAX_TOKENS: usize = 32_768;
pub const MAX_GLOBAL_TOKENS: usize = 4_096;
pub const MAX_GLOBAL_NAME_BYTES: usize = 256;
pub const MAX_LOCALS: usize = 4096;
pub const MAX_LOCAL_RENAMES: usize = 4096;
pub const MAX_FUNCTION_RENAMES: usize = 64;
pub const MAX_LOCAL_NAME: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalStorage {
    Stack,
    Register,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIdentity {
    pub function: u64,
    pub engine: String,
    pub storage: LocalStorage,
    pub offset: u64,
    pub size: u32,
    /// Hash of storage/use limits, type, and every recovered SSA definition/use.
    pub verification: String,
}
impl LocalIdentity {
    /// A stack displacement is signed at the address width of the program.
    /// Register offsets, in contrast, are unsigned indices in register space.
    pub(crate) fn storage_description(&self, address_bytes: u32) -> String {
        match self.storage {
            LocalStorage::Register => format!("register {:#x}", self.offset),
            LocalStorage::Stack => {
                let offset = if address_bytes == 4 {
                    i64::from(self.offset as i32)
                } else {
                    self.offset as i64
                };
                let sign = if offset < 0 { '-' } else { '+' };
                format!("stack {sign}{:#x}", offset.unsigned_abs())
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.storage == LocalStorage::Register
            && self.offset.checked_add(u64::from(self.size)).is_none()
        {
            return Err("Local register storage range overflows".into());
        }
        if self.engine.len() > 96
            || self.engine.is_empty()
            || !self
                .engine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            || self.size == 0
            || self.size > 256
            || self.verification.len() != 64
            || !self
                .verification
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("Invalid local-variable identity".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRename {
    pub identity: LocalIdentity,
    pub name: String,
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    if name.len() > MAX_LOCAL_NAME
        || !bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("Local names must be C identifiers of 1–64 ASCII bytes".into());
    }
    // Reject names the C printer cannot distinguish from syntax.
    if is_c_keyword(name) {
        return Err("Local name is a reserved C keyword".into());
    }
    Ok(())
}

/// Reserved C words the pseudocode printer cannot use as identifiers.
pub(crate) fn is_c_keyword(name: &str) -> bool {
    [
        "auto",
        "break",
        "case",
        "char",
        "const",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extern",
        "float",
        "for",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "register",
        "restrict",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "struct",
        "switch",
        "typedef",
        "union",
        "unsigned",
        "void",
        "volatile",
        "while",
        "_Bool",
        "_Complex",
        "_Imaginary",
    ]
    .contains(&name)
}

pub fn validate_renames(renames: &[LocalRename], function: Option<u64>) -> Result<(), String> {
    if renames.len()
        > if function.is_some() {
            MAX_FUNCTION_RENAMES
        } else {
            MAX_LOCAL_RENAMES
        }
    {
        return Err("Local rename count exceeds its limit".into());
    }
    let mut identities = BTreeSet::new();
    let mut counts = std::collections::BTreeMap::new();
    for rename in renames {
        rename.identity.validate()?;
        validate_name(&rename.name)?;
        if function.is_some_and(|f| f != rename.identity.function)
            || !identities.insert(&rename.identity)
        {
            return Err("Duplicate or cross-function local rename identity".into());
        }
        let count = counts.entry(rename.identity.function).or_insert(0);
        *count += 1;
        if *count > MAX_FUNCTION_RENAMES {
            return Err("Too many local renames in one function".into());
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalVariable {
    pub identity: LocalIdentity,
    pub name: String,
    /// Ordered engine parameter index when the current signature owns its name.
    #[serde(default)]
    pub signature_parameter: Option<usize>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TokenKind {
    Call {
        target: u64,
    },
    /// None means the engine printed a local but cannot provide a supported identity.
    Local {
        local: Option<usize>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticToken {
    pub start: usize,
    pub end: usize,
    #[serde(flatten)]
    pub kind: TokenKind,
}

/// A printed data symbol and the base of its unique global mapping.
/// The byte range covers the name, excluding any member expression.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GlobalToken {
    pub start: usize,
    pub end: usize,
    pub address: u64,
}

/// Check the ordering required for logarithmic range queries, including
/// zero-filled tails. Used when accepting project and worker metadata.
pub(crate) fn validate_data_sections(sections: &[SectionInfo]) -> Result<(), String> {
    if sections.len() > crate::model::MAX_SECTIONS {
        return Err("Too many sections for data types".into());
    }
    let mut end = 0;
    for section in sections {
        if section.address < end || section.file_size > section.size {
            return Err("Invalid or unordered section mapping for data types".into());
        }
        end = section
            .address
            .checked_add(section.size)
            .ok_or("Section address overflows")?;
    }
    Ok(())
}

/// Whether the entire object fits in one data section of a checked image.
pub(crate) fn mapped_data_span(sections: &[SectionInfo], base: u64, size: u64) -> bool {
    let index = sections.partition_point(|s| s.address <= base);
    let Some(section) = index.checked_sub(1).and_then(|i| sections.get(i)) else {
        return false;
    };
    size != 0
        && !section.executable
        && base
            .checked_add(size)
            .is_some_and(|end| base >= section.address && end - section.address <= section.size)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrototypeSource {
    #[default]
    Inferred,
    DebugInfo,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticInfo {
    #[serde(default)]
    pub prototype_source: PrototypeSource,
    #[serde(default)]
    pub prototype: Option<crate::signatures::InferredSignature>,
    #[serde(
        default,
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_TOKENS }>"
    )]
    pub tokens: Vec<SemanticToken>,
    // Keep this optional and separate so readers of older projects can
    // still decode all local and call tokens even when globals are present.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_GLOBAL_TOKENS }>"
    )]
    pub globals: Vec<GlobalToken>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_INTEGERS }>"
    )]
    pub integers: Vec<IntegerToken>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_RECOVERY_FACTS }>"
    )]
    pub recovery: Vec<RecoveryFact>,
    #[serde(
        default,
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_LOCALS }>"
    )]
    pub locals: Vec<LocalVariable>,
    #[serde(
        default,
        deserialize_with = "crate::bounded::vec::<_, _, { MAX_FUNCTION_RENAMES }>"
    )]
    pub warnings: Vec<String>,
}
impl SemanticInfo {
    pub fn token_at(&self, byte: usize) -> Option<&SemanticToken> {
        self.tokens
            .get(self.tokens.partition_point(|t| t.end <= byte))
            .filter(|t| t.start <= byte && byte < t.end)
    }
    pub fn global_at(&self, byte: usize) -> Option<&GlobalToken> {
        self.globals
            .get(self.globals.partition_point(|t| t.end <= byte))
            .filter(|t| t.start <= byte && byte < t.end)
    }

    pub fn validate(
        &self,
        text: &str,
        function: u64,
        sections: &[SectionInfo],
    ) -> Result<(), String> {
        self.validate_in_image(text, function, sections, None)
    }

    /// The worker reader and project loader also have the target ABI. Use
    /// it to reject a corrupted access size or misaligned operation PC
    /// before a candidate can be displayed or copied into a type draft.
    pub(crate) fn validate_in_image(
        &self,
        text: &str,
        function: u64,
        sections: &[SectionInfo],
        architecture: Option<&str>,
    ) -> Result<(), String> {
        if self.globals.len() > MAX_GLOBAL_TOKENS
            || self.integers.len() > MAX_INTEGERS
            || self.tokens.len()
                > MAX_TOKENS.saturating_sub(self.globals.len() + self.integers.len())
            || self.locals.len() > MAX_LOCALS
            || self.warnings.len() > MAX_FUNCTION_RENAMES
            || self.warnings.iter().any(|w| w.len() > 256)
        {
            return Err("Semantic metadata exceeds its limits".into());
        }
        if let Some(prototype) = &self.prototype {
            prototype.validate()?;
        }
        let executable = ExecutableRanges::new(sections)?;
        if !executable.contains(function) {
            return Err("Invalid semantic function address".into());
        }
        let mut identities = BTreeSet::new();
        for local in &self.locals {
            local.identity.validate()?;
            if local.identity.function != function
                || ![LOCAL_FINGERPRINT, SIGNATURE_LOCAL_FINGERPRINT]
                    .contains(&local.identity.engine.as_str())
                || local
                    .signature_parameter
                    .is_some_and(|p| p >= crate::signatures::MAX_PARAMETERS)
                || local.name.len() > 256
                || local.name.is_empty()
                || !identities.insert(&local.identity)
            {
                return Err("Invalid, incompatible, or duplicate semantic local identity".into());
            }
        }
        let mut previous = 0;
        for token in &self.tokens {
            if token.start < previous
                || token.start >= token.end
                || token.end > text.len()
                || !text.is_char_boundary(token.start)
                || !text.is_char_boundary(token.end)
            {
                return Err("Invalid or overlapping semantic token byte range".into());
            }
            match token.kind {
                TokenKind::Call { target } if !executable.contains(target) => {
                    return Err("Unmapped semantic call target".into());
                }
                TokenKind::Local { local: Some(index) } => {
                    let local = self
                        .locals
                        .get(index)
                        .ok_or("Invalid semantic local reference")?;
                    if text[token.start..token.end] != local.name {
                        return Err("Semantic local token differs from its symbol name".into());
                    }
                }
                _ => (),
            }
            previous = token.end;
        }
        if !self.globals.is_empty() {
            validate_data_sections(sections)?;
            let mut previous = 0;
            let mut tokens = self.tokens.iter().peekable();
            for global in &self.globals {
                while tokens.peek().is_some_and(|t| t.end <= global.start) {
                    tokens.next();
                }
                if global.start < previous
                    || global.start >= global.end
                    || global.end - global.start > MAX_GLOBAL_NAME_BYTES
                    || tokens.peek().is_some_and(|t| t.start < global.end)
                    || text
                        .get(global.start..global.end)
                        .is_none_or(|name| name.chars().any(char::is_control))
                {
                    return Err("Invalid or overlapping global name span".into());
                }
                if !mapped_data_span(sections, global.address, 1) {
                    return Err("Global name does not point into mapped data".into());
                }
                previous = global.end;
            }
        }
        self.validate_recovery(&executable, architecture)?;
        self.validate_integers(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> LocalIdentity {
        LocalIdentity {
            function: 0x1000,
            engine: LOCAL_FINGERPRINT.into(),
            storage: LocalStorage::Stack,
            offset: u64::MAX - 7,
            size: 4,
            verification: "a".repeat(64),
        }
    }

    #[test]
    fn stack_access_witnesses_cannot_claim_bytes_outside_a_verified_slot() {
        use AccessKind::*;
        let sections = [SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: 0x1000,
            size: 8,
            file_size: 8,
            file_offset: 0,
            executable: true,
        }];
        let make = |kind, bytes, offset| RecoveryFact {
            local: 0,
            offset,
            kind,
            bytes,
            pc: 0x1004,
        };
        let mut info = SemanticInfo {
            locals: vec![LocalVariable {
                identity: identity(),
                name: "samples".into(),
                signature_parameter: None,
            }],
            recovery: vec![
                make(StackDefinition, 2, 0),
                make(StackUse, 1, 0),
                make(StackAddress, 4, 0),
            ],
            ..Default::default()
        };
        info.validate("", 0x1000, &sections).unwrap();
        for bad in [
            make(StackDefinition, 0, 0),
            make(StackUse, 5, 0),
            make(StackDefinition, u32::MAX, 0),
            make(StackUse, 2, 1),
            make(StackAddress, 2, 0),
        ] {
            info.recovery = vec![bad];
            assert!(info.validate("", 0x1000, &sections).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn global_names_are_distinct_mapped_utf8_spans_including_zero_fill() {
        let sections = [
            SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 16,
                file_size: 16,
                file_offset: 0,
                executable: true,
            },
            SectionInfo {
                arm_mode: None,
                name: ".data".into(),
                address: 0x2000,
                size: 8,
                file_size: 4,
                file_offset: 16,
                executable: false,
            },
        ];
        let text = "p += 界.right;";
        let global = GlobalToken {
            start: 5,
            end: 8,
            address: 0x2004,
        };
        let mut info = SemanticInfo {
            tokens: vec![SemanticToken {
                start: 0,
                end: 1,
                kind: TokenKind::Local { local: None },
            }],
            globals: vec![global],
            ..Default::default()
        };
        info.validate(text, 0x1000, &sections).unwrap();
        assert_eq!(info.global_at(5), Some(&global));
        assert!(info.global_at(4).is_none() && info.global_at(8).is_none());
        let encoded = serde_json::to_vec(&info).unwrap();
        assert_eq!(
            serde_json::from_slice::<SemanticInfo>(&encoded).unwrap(),
            info
        );
        for address in [0x1000, 0x1fff, 0x2008, u64::MAX] {
            info.globals[0].address = address;
            assert!(info.validate(text, 0x1000, &sections).is_err());
        }
        for (start, end) in [(0, 1), (6, 8), (5, 7), (8, 8), (5, usize::MAX)] {
            info.globals[0] = GlobalToken {
                start,
                end,
                ..global
            };
            assert!(info.validate(text, 0x1000, &sections).is_err());
        }
        info.globals = vec![global; 2];
        assert!(info.validate(text, 0x1000, &sections).is_err());
        info.globals.clear();
        let legacy = serde_json::to_value(&info).unwrap();
        assert!(legacy.get("globals").is_none());
        assert_eq!(
            serde_json::from_value::<SemanticInfo>(legacy).unwrap(),
            info
        );
        assert!(mapped_data_span(&sections, 0x2000, 8));
        assert!(!mapped_data_span(&sections, 0x2001, 8));
        assert!(!mapped_data_span(&sections, 0x2001, u64::MAX));
        assert!(!mapped_data_span(&sections, 0x1000, 1));
    }

    #[test]
    fn global_metadata_is_bounded_at_decode_and_shares_the_token_budget() {
        let mut info = SemanticInfo {
            globals: vec![
                GlobalToken {
                    start: 0,
                    end: 1,
                    address: 1
                };
                MAX_GLOBAL_TOKENS + 1
            ],
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&info).unwrap();
        assert!(serde_json::from_slice::<SemanticInfo>(&bytes).is_err());
        info.globals.truncate(1);
        info.tokens = vec![
            SemanticToken {
                start: 0,
                end: 1,
                kind: TokenKind::Local { local: None }
            };
            MAX_TOKENS
        ];
        assert!(info.validate("x", 1, &[]).unwrap_err().contains("limits"));
    }

    #[test]
    fn tokens_reject_overlap_utf8_misbound_variables_and_unmapped_targets() {
        let sections = vec![SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: 0x1000,
            size: 16,
            file_size: 16,
            file_offset: 0,
            executable: true,
        }];
        let mut info = SemanticInfo {
            prototype_source: Default::default(),
            globals: vec![],
            integers: vec![],
            recovery: vec![],
            tokens: vec![SemanticToken {
                start: 0,
                end: 2,
                kind: TokenKind::Local { local: Some(0) },
            }],
            locals: vec![LocalVariable {
                identity: identity(),
                name: "é".into(),
                signature_parameter: None,
            }],
            warnings: vec![],
            prototype: None,
        };
        info.validate("é call", 0x1000, &sections).unwrap();
        info.tokens[0].end = 1;
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.tokens[0].end = 2;
        info.locals[0].name = "other".into();
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.locals[0].name = "é".into();
        info.locals[0].identity.function = 0x1001;
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.locals[0].identity.function = 0x1000;
        info.locals.push(info.locals[0].clone());
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.locals.pop();
        info.tokens.push(info.tokens[0].clone());
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.tokens = vec![SemanticToken {
            start: 3,
            end: 7,
            kind: TokenKind::Call { target: 0x2000 },
        }];
        assert!(info.validate("é call", 0x1000, &sections).is_err());
        info.tokens[0].kind = TokenKind::Local { local: Some(99) };
        assert!(info.validate("é call", 0x1000, &sections).is_err());
    }
    #[test]
    fn maximum_per_function_replay_fits_the_worker_request_budget() {
        let renames: Vec<_> = (0..MAX_FUNCTION_RENAMES)
            .map(|offset| {
                let mut id = identity();
                id.offset = offset as u64;
                LocalRename {
                    identity: id,
                    name: "a".repeat(MAX_LOCAL_NAME),
                }
            })
            .collect();
        validate_renames(&renames, Some(0x1000)).unwrap();
        let bytes = serde_json::to_vec(&crate::model::WorkerRequest {
            id: u64::MAX,
            request: crate::model::Request::DecompileWithLocals {
                address: 0x1000,
                renames,
            },
        })
        .unwrap();
        assert!(bytes.len() < 60 * 1024);
    }
}
