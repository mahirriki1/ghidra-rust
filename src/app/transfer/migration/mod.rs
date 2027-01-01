//! Migration is staged independently of the open image. No paths in XML are followed.
use super::*;
use crate::{model::SectionInfo, selection::MappedRanges, type_store::Abi};
use std::sync::atomic::{AtomicBool, Ordering};

mod bridge;
mod mapping;
mod types;
mod ui;
mod variables;

#[derive(Clone, Default)]
struct Element {
    tag: String,
    attrs: BTreeMap<String, String>,
    children: Vec<Element>,
}
impl Element {
    fn get(&self, key: &str) -> &str {
        self.attrs.get(key).map_or("", String::as_str)
    }
    fn num(&self, key: &str) -> Option<u64> {
        let s = self.get(key);
        if s.starts_with("0x") || s.starts_with("0X") {
            ghidra::address(s)
        } else {
            s.parse().ok()
        }
    }
    fn pc(&self, key: &str) -> Option<u64> {
        ghidra::address(self.get(key))
    }
    fn all<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children.iter().filter(move |e| e.tag == tag)
    }
    fn one(&self, tag: &str) -> Result<&Self, String> {
        let mut items = self.children.iter().filter(|e| e.tag == tag);
        let first = items.next().ok_or_else(|| format!("Missing {tag}"))?;
        if items.next().is_some() {
            return Err(format!("Duplicate {tag}"));
        }
        Ok(first)
    }
}

#[derive(Default)]
pub(super) struct Document {
    stack: Vec<Element>,
    root: Element,
    count: usize,
    bytes: usize,
}
impl Document {
    pub(super) fn start(
        &mut self,
        name: &str,
        a: &[xml::attribute::OwnedAttribute],
    ) -> Result<(), String> {
        let parent = self.stack.last().map_or("", |e| e.tag.as_str());
        let keep = matches!(
            (parent, name),
            ("", "PROGRAM")
                | (
                    "PROGRAM",
                    "PROCESSOR" | "MEMORY_MAP" | "DATATYPES" | "FUNCTIONS" | "MARKUP" | "COLOR"
                )
                | ("MEMORY_MAP", "MEMORY_SECTION")
                | ("MEMORY_SECTION", "BIT_MAPPED" | "BYTE_MAPPED")
                | ("MARKUP", "MEMORY_REFERENCE")
                | ("FUNCTIONS", "FUNCTION")
                | (
                    "FUNCTION",
                    "TAGS"
                        | "PROTOTYPE"
                        | "LOCAL"
                        | "STACK_FRAME"
                        | "REGISTER_VAR"
                        | "TYPEINFO_CMT"
                        | "RETURN_TYPE"
                        | "PARAMETER"
                )
                | (
                    "DATATYPES",
                    "STRUCTURE" | "UNION" | "TYPE_DEF" | "ENUM" | "FUNCTION_DEF"
                )
                | ("STRUCTURE" | "UNION", "MEMBER")
                | ("ENUM", "ENUM_ENTRY")
                | ("PROTOTYPE" | "FUNCTION_DEF", "RETURN_TYPE" | "PARAMETER")
        ) || name == "SKIPPED";
        let mut node = Element::default();
        if keep {
            self.count += 1 + a.len();
            self.bytes += a
                .iter()
                .map(|x| x.value.len() + x.name.local_name.len())
                .sum::<usize>();
            if self.count > 120_000 || self.bytes > 8 * 1024 * 1024 {
                return Err("Too many Ghidra migration records or attributes".into());
            }
            node.tag = name.into();
            node.attrs = a
                .iter()
                .map(|x| (x.name.local_name.clone(), x.value.clone()))
                .collect();
        }
        self.stack.push(node);
        Ok(())
    }
    pub(super) fn end(&mut self) {
        if let Some(node) = self.stack.pop().filter(|n| !n.tag.is_empty()) {
            if let Some(parent) = self.stack.last_mut() {
                parent.children.push(node)
            } else {
                self.root = node
            }
        }
    }
}

struct Target {
    architecture: String,
    abi: Option<Abi>,
    sections: Vec<SectionInfo>,
    hash: String,
}
impl Target {
    fn new(info: &BinaryInfo) -> Self {
        Self {
            architecture: info.architecture.clone(),
            abi: crate::signatures::layout_abi(info).ok(),
            sections: info.sections.clone(),
            hash: info.sha256.clone(),
        }
    }
}
struct Preview {
    root: Element,
    input: Incoming,
    digest: String,
    delta: String,
    verified: bool,
    abi: Option<Abi>,
    anchors: usize,
}
#[derive(Default)]
struct Plan {
    notes: Option<Incoming>,
    catalog: Option<crate::type_library::Catalog>,
    variables: Vec<variables::Change>,
    definitions: types::Definitions,
    skips: BTreeMap<String, usize>,
    index: usize,
}
impl Plan {
    fn skip(&mut self, why: &str) {
        let mut key = crop(why, 180);
        if self.skips.len() >= 64 && !self.skips.contains_key(&key) {
            key = "Additional skipped fields".into();
        }
        *self.skips.entry(key).or_default() += 1;
    }
}
enum Step {
    Consent(PathBuf, bool),
    Choose(bridge::Project),
    Map(Preview),
    Review(Box<Plan>),
}
pub(in crate::app) struct Migration {
    pub(in crate::app) visible: bool,
    id: u64,
    generation: u64,
    step: Step,
}
impl Step {
    fn stage(self, v: &Version) -> Stage {
        Stage::Migrate(Box::new(Migration {
            visible: true,
            id: v.id,
            generation: v.generation,
            step: self,
        }))
    }
}

#[cfg(test)]
mod tests;
