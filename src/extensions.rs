//! Versioned, data-only search extensions shared by the desktop and tools.
//! Inspection reads only the supplied manifest. Preparing a command creates
//! a first-page query, without opening a program or running the search.

pub mod sdk;

use crate::headless::{self, queries::TextSource};
use crate::search::{MemoryPattern, MemorySearchSpec};
use crate::search_text::{TextSearchSpec, TextSources};
use crate::theme;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;

/// On-disk version of a search extension, independent of console versions.
pub const API_VERSION: u16 = 1;
pub const MAX_MANIFEST: u64 = 16 * 1024;
pub const MAX_COMMANDS: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    api_version: u16,
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_COMMANDS>")]
    pub(crate) commands: Vec<Contribution>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Contribution {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) search: Search,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Search {
    Hex {
        pattern: String,
    },
    Ascii {
        text: String,
        match_case: bool,
    },
    Utf16Le {
        text: String,
        match_case: bool,
    },
    Utf16Be {
        text: String,
        match_case: bool,
    },
    Text {
        query: String,
        match_case: bool,
        source: Source,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    All,
    Names,
    Imports,
    Exports,
    Labels,
    Comments,
    Strings,
}

pub(crate) enum Validated {
    Memory(MemorySearchSpec),
    Text(TextSearchSpec, Option<TextSource>),
}

impl Source {
    // Keep the two surfaces in lockstep. None means all loaded sources.
    fn modes(self) -> (TextSources, Option<TextSource>) {
        match self {
            Self::All => (TextSources::ALL, None),
            Self::Names => (TextSources::NAMES, Some(TextSource::Names)),
            Self::Imports => (TextSources::IMPORTS, Some(TextSource::Imports)),
            Self::Exports => (TextSources::EXPORTS, Some(TextSource::Exports)),
            Self::Labels => (TextSources::LABELS, Some(TextSource::Labels)),
            Self::Comments => (TextSources::COMMENTS, Some(TextSource::Comments)),
            Self::Strings => (TextSources::STRINGS, Some(TextSource::Strings)),
        }
    }
}

/// JSON already quotes newlines and backslashes. Also make directional
/// controls visible, using JSON escapes so the review still round-trips.
pub(crate) fn review(value: &impl Serialize) -> String {
    use std::fmt::Write as _;
    let json =
        serde_json::to_string(value).expect("search and request fields use only JSON primitives");
    if !json.chars().any(theme::label_control) {
        return json;
    }
    let mut preview = String::with_capacity(json.len());
    for ch in json.chars() {
        if theme::label_control(ch) {
            let _ = write!(preview, "\\u{:04x}", u32::from(ch));
        } else {
            preview.push(ch);
        }
    }
    preview
}

impl Search {
    pub(crate) fn review(&self) -> String {
        review(self)
    }

    pub(crate) fn prepare(&self) -> Result<Validated, String> {
        let spec = match self {
            Self::Hex { pattern } => MemorySearchSpec::hex(pattern)?,
            Self::Ascii { text, match_case } => MemorySearchSpec {
                pattern: MemoryPattern::Ascii { text: text.clone() },
                match_case: *match_case,
            },
            Self::Utf16Le { text, match_case } => MemorySearchSpec {
                pattern: MemoryPattern::Utf16Le { text: text.clone() },
                match_case: *match_case,
            },
            Self::Utf16Be { text, match_case } => MemorySearchSpec {
                pattern: MemoryPattern::Utf16Be { text: text.clone() },
                match_case: *match_case,
            },
            Self::Text {
                query,
                match_case,
                source,
            } => {
                let (sources, console_source) = source.modes();
                let spec = TextSearchSpec {
                    query: query.clone(),
                    match_case: *match_case,
                    sources,
                };
                spec.validate()?;
                return Ok(Validated::Text(spec, console_source));
            }
        };
        spec.compile()?;
        Ok(Validated::Memory(spec))
    }
}

pub(crate) fn valid_id(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

pub(crate) fn valid_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.trim() == s
        && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

impl Manifest {
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        let mut bytes = Vec::new();
        crate::session::open_regular_file(path, MAX_MANIFEST)?
            .take(MAX_MANIFEST + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        Self::decode(&bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err("Extension exceeds 16 KiB".into());
        }
        crate::bounded::check_json(bytes, 512, 3 * crate::model::MAX_SEARCH_PATTERN_BYTES)?;
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("Invalid extension: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.api_version != API_VERSION {
            return Err(format!(
                "Unsupported extension API version {}",
                self.api_version
            ));
        }
        if !valid_id(&self.id)
            || !valid_label(&self.name)
            || !(1..=MAX_COMMANDS).contains(&self.commands.len())
        {
            return Err("Invalid extension identifier, name or command count".into());
        }
        for (i, command) in self.commands.iter().enumerate() {
            if !valid_id(&command.id)
                || !valid_label(&command.title)
                || self.commands[..i]
                    .iter()
                    .any(|other| other.id == command.id || other.title == command.title)
            {
                return Err("Invalid or duplicate extension command".into());
            }
            command
                .search
                .prepare()
                .map_err(|e| format!("Invalid search in {}: {e}", command.id))?;
        }
        Ok(())
    }
}

/// An immutable extension that has passed the same preflight as a desktop
/// import. It carries no installation state or authorization to run anything.
#[derive(Debug)]
pub struct Package(Manifest);

impl Package {
    /// Decode a complete UTF-8 manifest, including version and search checks.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, String> {
        Manifest::decode(bytes).map(Self)
    }

    /// Read and validate a bounded, explicitly selected local file.
    /// Run file operations away from an interactive UI thread.
    pub fn load(path: &Path) -> Result<Self, String> {
        Manifest::load(path).map(Self)
    }

    pub fn id(&self) -> &str {
        &self.0.id
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }

    pub fn commands(&self) -> impl ExactSizeIterator<Item = Command<'_>> {
        self.0.commands.iter().map(Command)
    }
}

/// A checked command borrowed from a package. Its ID is local to the package.
#[derive(Clone, Copy, Debug)]
pub struct Command<'a>(&'a Contribution);

impl<'a> Command<'a> {
    pub fn id(self) -> &'a str {
        &self.0.id
    }

    pub fn title(self) -> &'a str {
        &self.0.title
    }

    /// The desktop review text, with direction controls escaped.
    pub fn parameters(self) -> String {
        self.0.search.review()
    }

    /// Translate only to the two existing read-only first-page queries.
    /// The caller controls the analyzer, input, pagination and execution.
    pub fn query(self) -> Result<headless::Command, String> {
        Ok(match self.0.search.prepare()? {
            Validated::Memory(spec) => headless::Command::SearchMemory {
                pattern: spec.pattern,
                match_case: spec.match_case,
                cursor: None,
                limit: None,
            },
            Validated::Text(spec, source) => headless::Command::SearchText {
                query: spec.query,
                match_case: spec.match_case,
                sources: source.map(|s| vec![s]),
                cursor: None,
                limit: None,
            },
        })
    }

    /// Encode a single public console API v1 request without its trailing LF.
    /// Supply a nonzero ID larger than any already used on the stream.
    pub fn request_json(self, id: u64) -> Result<String, String> {
        if id == 0 {
            return Err("Request ID must be positive".to_owned());
        }
        #[derive(Serialize)]
        struct Frame {
            api_version: u16,
            id: u64,
            command: headless::Command,
        }
        let frame = Frame {
            api_version: 1,
            id,
            command: self.query()?,
        };
        let json = review(&frame);
        if json.len() + 1 > headless::protocol::MAX_REQUEST_BYTES {
            return Err("Extension query exceeds the console request limit".into());
        }
        Ok(json)
    }
}
