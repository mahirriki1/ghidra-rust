use super::*;
use crate::extensions::{valid_id, valid_label};

const MAX_PINS: usize = 96;
const MAX_REMOVED: usize = BUNDLED.len();
pub(super) const REVIEW: &str = include_str!("../../../examples/extensions/review_notes.py");
const HEX: &str = include_str!("../../../examples/extensions/hex-patterns.grext");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::app) struct Tool {
    pub api_version: u16,
    pub id: String,
    pub name: String,
    pub title: String,
    pub scope: Scope,
    pub propose_labels: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, 128>"
    )]
    pub python: Vec<String>,
}

impl Tool {
    pub(super) fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let limit = crate::extensions::MAX_MANIFEST;
        let mut bytes = Vec::new();
        crate::session::open_regular_file(path, limit)?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > limit {
            return Err("Analyzer manifest exceeds 16 KiB".into());
        }
        crate::bounded::check_json(&bytes, 512, 256)?;
        let tool: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        tool.validate()?;
        Ok(tool)
    }

    fn validate(&self) -> Result<(), String> {
        if self.api_version != sdk::VERSION
            || !valid_id(&self.id)
            || !valid_label(&self.name)
            || !valid_label(&self.title)
            || self.propose_labels && self.scope != Scope::Strings
            || self.python.iter().any(|line| {
                line.len() > 256 || !line.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            })
            || self.python.iter().map(|l| l.len() + 1).sum::<usize>() > 8192
        {
            return Err("Invalid analyzer API, ID, title, scope or Python source".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub enabled: bool,
    pub manifest: Manifest,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::app) struct Catalog {
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_INSTALLED>")]
    pub(super) entries: Vec<Entry>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_INSTALLED>"
    )]
    pub(super) tools: Vec<Tool>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, 16>"
    )]
    pub(super) disabled: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_REMOVED>"
    )]
    pub(super) removed: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, 16>"
    )]
    pub(super) denied: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::bounded::vec::<_, _, MAX_PINS>"
    )]
    pub(super) pins: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Op {
    Desktop(Command),
    Referenced,
    Unreferenced,
    Labels,
    Callers,
    Callees,
    Tasks,
    Bookmarks,
    Markers,
    Wide,
    Structures,
    Prototypes,
    Symbols,
    Comments,
    Search,
    Tool,
}

#[derive(Clone, Copy)]
pub(super) struct Package<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub runtime: &'a str,
    pub description: &'a str,
    pub access: &'a str,
    pub labels: bool,
    pub commands: &'a [(&'a str, &'a str, Op)],
}

use Op::{
    Bookmarks, Callees, Callers, Comments, Labels, Markers, Prototypes, Referenced, Structures,
    Symbols, Tasks, Unreferenced, Wide,
};
pub(super) const BUNDLED: [Package<'static>; 8] = [
    Package {
        id: "@lens",
        name: "String Lens",
        kind: "Analyzer",
        runtime: "Rust",
        description: "Trace exact string references and suggest labels for unnamed data.",
        access: "Strings and loaded references",
        labels: true,
        commands: &[
            ("refs", "List referenced strings", Referenced),
            ("unused", "Find unreferenced strings", Unreferenced),
            ("labels", "Suggest data labels", Labels),
        ],
    },
    Package {
        id: "@flow",
        name: "Call Paths",
        kind: "Graph",
        runtime: "Rust",
        description: "Follow direct calls into or out of the selected function.",
        access: "Functions and call sites",
        labels: false,
        commands: &[
            ("callers", "Show callers", Callers),
            ("callees", "Show callees", Callees),
        ],
    },
    Package {
        id: "@notes",
        name: "Review Notes",
        kind: "Script",
        runtime: "Python",
        description: "Find TODO and FIXME comments or browse analyst bookmarks. Select a trusted Python 3 interpreter for each run.",
        access: "Comments and bookmarks",
        labels: false,
        commands: &[
            ("tasks", "List open tasks", Tasks),
            ("bookmarks", "List bookmarks", Bookmarks),
        ],
    },
    Package {
        id: "@hex",
        name: "Hex Patterns",
        kind: "Search",
        runtime: "GREXT",
        description: "Search mapped bytes for wildcard markers or UTF-16 text in the sample fixture.",
        access: "Program bytes",
        labels: false,
        commands: &[
            ("markers", "Find message markers", Markers),
            ("wide", "Find UTF-16 text", Wide),
        ],
    },
    Package {
        id: "@types",
        name: "Type Explorer",
        kind: "Inspector",
        runtime: "Rust",
        description: "Open structure layouts or find functions with saved prototypes.",
        access: "Project types and signatures",
        labels: false,
        commands: &[
            ("structures", "List structure types", Structures),
            ("prototypes", "List function prototypes", Prototypes),
        ],
    },
    Package {
        id: "@bridge",
        name: "Ghidra Bridge",
        kind: "Adapter",
        runtime: "XML",
        description: "Preview primary user symbols and comments from a selected Ghidra XML export. Addresses are not rebased or verified against this program.",
        access: "Selected XML export",
        labels: false,
        commands: &[
            ("symbols", "Preview exported symbols", Symbols),
            ("comments", "Preview exported comments", Comments),
        ],
    },
    Package {
        id: "@decode",
        name: "Decode",
        kind: "Workspace",
        runtime: "Rust",
        description: "Decode selected bytes or pasted input. Save a result as an annotation on request.",
        access: "Selected bytes, explicit worker reads and manual annotations",
        labels: false,
        commands: &[("open", "Open Decode", Op::Desktop(Command::Decode))],
    },
    Package {
        id: "@crypto",
        name: "FindCrypt",
        kind: "Workspace",
        runtime: "Rust",
        description: "Inspect saved candidates or request a worker scan. Auto analysis remains opt-in.",
        access: "Program bytes in the analysis worker and saved scan results",
        labels: false,
        commands: &[
            ("open", "Open FindCrypt", Op::Desktop(Command::Crypto)),
            ("scan", "Scan constants", Op::Desktop(Command::FindCrypto)),
        ],
    },
];

pub(super) struct Item<'a> {
    pub meta: Package<'a>,
    pub commands: Vec<(&'a str, &'a str, Op)>,
    pub enabled: bool,
    pub manifest: Option<&'a Manifest>,
    pub tool: Option<&'a Tool>,
}
impl Item<'_> {
    pub fn source(&self) -> String {
        if let Some(m) = self.manifest {
            return crate::extensions::review(m);
        }
        if let Some(tool) = self.tool {
            return crate::extensions::review(tool);
        }
        let m = self.meta;
        if m.id == "@hex" {
            return HEX.into();
        }
        let commands = self
            .commands
            .iter()
            .map(|(id, title, _)| serde_json::json!({"id":id,"title":title}))
            .collect::<Vec<_>>();
        serde_json::to_string_pretty(&serde_json::json!({
            "api_version":1, "id":m.id, "name":m.name, "runtime":m.runtime,
            "read":m.access, "propose_labels":m.labels, "commands":commands
        }))
        .unwrap()
    }
    pub fn python(&self) -> Option<String> {
        if self.meta.id == "@notes" {
            Some(REVIEW.into())
        } else {
            self.tool
                .filter(|t| !t.python.is_empty())
                .map(|t| t.python.join("\n"))
        }
    }
    pub fn matches(&self, query: &str, filter: usize) -> bool {
        let m = self.meta;
        (filter == 0 || self.enabled == (filter == 1))
            && ([m.name, m.kind, m.runtime, m.id]
                .iter()
                .any(|v| v.to_ascii_lowercase().contains(query))
                || self
                    .commands
                    .iter()
                    .any(|(_, title, _)| title.to_ascii_lowercase().contains(query)))
    }
}

pub(super) fn toggle(list: &mut Vec<String>, key: &str) {
    if let Some(i) = list.iter().position(|k| k == key) {
        list.remove(i);
    } else {
        list.push(key.into())
    }
}

impl Catalog {
    pub(super) fn packages(&self) -> Vec<Item<'_>> {
        let mut list: Vec<_> = BUNDLED
            .iter()
            .filter(|m| !self.removed.iter().any(|s| s == m.id))
            .map(|&meta| Item {
                meta,
                enabled: self.enabled(meta.id),
                commands: meta.commands.to_vec(),
                manifest: None,
                tool: None,
            })
            .collect();
        for entry in &self.entries {
            let m = &entry.manifest;
            list.push(Item {
                enabled: entry.enabled,
                meta: Package {
                    id: &m.id,
                    name: &m.name,
                    kind: "Search",
                    runtime: "GREXT",
                    description: "Run a reviewed, data-only search in the active program.",
                    access: "Search only · see exact sources in Manifest",
                    labels: false,
                    commands: &[],
                },
                commands: m
                    .commands
                    .iter()
                    .map(|c| (c.id.as_str(), c.title.as_str(), Op::Search))
                    .collect(),
                manifest: Some(m),
                tool: None,
            })
        }
        for t in &self.tools {
            let access = match t.scope {
                Scope::Notes => "Comments and bookmarks",
                Scope::Strings => "String previews",
                Scope::Functions => "Function addresses and names",
            };
            let meta = Package {
                id: &t.id,
                name: &t.name,
                kind: "Analyzer",
                runtime: if t.python.is_empty() {
                    "External"
                } else {
                    "Python"
                },
                description: "Choose and trust an executable for each run. Results are restricted to supplied addresses.",
                access,
                labels: t.propose_labels,
                commands: &[],
            };
            list.push(Item {
                enabled: self.enabled(&t.id),
                meta,
                commands: vec![("run", &t.title, Op::Tool)],
                manifest: None,
                tool: Some(t),
            })
        }
        list
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() + self.tools.len() > MAX_INSTALLED {
            return Err("At most eight local extensions can be installed".into());
        }
        let mut ids = BTreeSet::new();
        let mut count = self.tools.len();
        for entry in &self.entries {
            entry.manifest.validate()?;
            if !ids.insert(&entry.manifest.id) {
                return Err("Duplicate extension ID".into());
            }
            count += entry.manifest.commands.len();
        }
        for tool in &self.tools {
            tool.validate()?;
            if !ids.insert(&tool.id) {
                return Err("Duplicate extension ID".into());
            }
        }
        let packages = self.packages();
        let unique =
            |values: &[String]| values.iter().collect::<BTreeSet<_>>().len() == values.len();
        if ![&self.removed, &self.disabled, &self.denied, &self.pins]
            .iter()
            .all(|l| unique(l))
            || self
                .removed
                .iter()
                .any(|id| !BUNDLED.iter().any(|m| m.id == id))
            || self.disabled.iter().any(|id| {
                !packages
                    .iter()
                    .any(|p| p.meta.id == id && p.manifest.is_none())
            })
            || self
                .denied
                .iter()
                .any(|id| !packages.iter().any(|p| p.meta.id == id && p.meta.labels))
            || self.pins.iter().any(|k| {
                !packages.iter().any(|p| {
                    p.commands
                        .iter()
                        .any(|(id, _, _)| *k == format!("{}/{id}", p.meta.id))
                })
            })
        {
            return Err("Invalid extension preferences".into());
        }
        if count > MAX_TOTAL
            || serde_json::to_vec_pretty(self)
                .map_err(|e| e.to_string())?
                .len()
                > MAX_CATALOG_BYTES
        {
            return Err("Extensions exceed the 64-command or 40 KiB catalog limit".into());
        }
        Ok(())
    }
    pub(super) fn remove(&mut self, id: &str) {
        self.entries.retain(|e| e.manifest.id != id);
        self.tools.retain(|t| t.id != id);
        self.pins
            .retain(|k| k.split_once('/').is_none_or(|(pkg, _)| pkg != id));
        self.disabled.retain(|s| s != id);
        self.denied.retain(|s| s != id);
        if id.starts_with('@') {
            self.removed.push(id.into())
        }
    }
    pub(super) fn with(&self, manifest: Manifest) -> Result<Self, String> {
        if self.tools.iter().any(|t| t.id == manifest.id) {
            return Err("Remove the analyzer with this ID first".into());
        }
        let mut next = self.clone();
        next.remove(&manifest.id);
        next.entries.push(Entry {
            enabled: true,
            manifest,
        });
        next.validate()?;
        Ok(next)
    }
    pub(super) fn with_tool(&self, tool: Tool) -> Result<Self, String> {
        if self.entries.iter().any(|e| e.manifest.id == tool.id) {
            return Err("Remove the search package with this ID first".into());
        }
        let mut next = self.clone();
        next.remove(&tool.id);
        next.tools.push(tool);
        next.validate()?;
        Ok(next)
    }
    pub fn actions(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.packages()
            .into_iter()
            .filter(|p| p.enabled)
            .flat_map(move |p| {
                let m = p.meta;
                p.commands
                    .into_iter()
                    .filter(move |(_, _, op)| {
                        !self.denied.iter().any(|s| s == m.id) || !matches!(op, Labels | Op::Tool)
                    })
                    .map(move |(id, title, _)| {
                        (
                            format!("{}/{id}", m.id),
                            format!("Extension · {} · {title} [{}]", m.name, m.id),
                        )
                    })
            })
    }
    pub(super) fn resolve(&self, key: &str) -> Option<&Search> {
        let (package, id) = key.split_once('/')?;
        self.entries
            .iter()
            .find(|e| e.enabled && e.manifest.id == package)?
            .manifest
            .commands
            .iter()
            .find(|c| c.id == id)
            .map(|c| &c.search)
    }
    pub(super) fn search(&self, key: &str) -> Result<Validated, String> {
        let (pkg, cmd) = key.split_once('/').ok_or("Missing command")?;
        if pkg == "@hex" {
            let m: Manifest = serde_json::from_str(HEX).map_err(|e| e.to_string())?;
            m.validate()?;
            return m
                .commands
                .iter()
                .find(|c| c.id == cmd)
                .ok_or("Missing pattern")?
                .search
                .prepare();
        }
        self.resolve(key).ok_or("Missing search")?.prepare()
    }
    pub fn pinned(&self, key: &str) -> bool {
        self.pins.iter().any(|s| s == key)
    }
}
