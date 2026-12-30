//! Declaration reader with a separate, opt-in preprocessing pass. Absolute
//! limits apply to the batch, not once per member.
mod constant;
mod declarator;
mod lex;
mod preprocess;
mod specifier;

use super::{Catalog, graph};
use crate::type_store::{
    Abi, BuiltinId, CategoryId, Kind, MAX_TYPE_NAME, MAX_TYPE_RECORDS, OpaqueTag, Ty, TypeId,
    TypeRecord, TypeRef, TypeStore,
    conflict::ConflictNames,
    history::ProjectTypes,
    sources::{self, Provenance, Source, SourceKind, Sources},
};
use constant::Integer;
use lex::Token;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_HEADERS: usize = 32;
pub const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOKENS: usize = 200_000;
const MAX_TOKEN_BYTES: usize = MAX_TYPE_NAME;
const MAX_WARNINGS: usize = 64;
const MAX_DECLARATION_DEPTH: usize = 16;

/// Supply UTF-8 text and the basename only, never a path to resolve.
#[derive(Clone, Debug)]
pub struct Header {
    pub name: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug)]
struct Site {
    file: usize,
    line: u32,
    column: u32,
}

impl Site {
    fn error(self, name: &str, message: &str) -> String {
        format!("{name}:{}:{}: {message}", self.line, self.column)
    }
}

#[derive(Default)]
struct Warnings {
    messages: Vec<String>,
    seen: BTreeSet<(usize, &'static str)>,
}

impl Warnings {
    fn add(&mut self, site: Site, name: &str, message: &'static str) {
        if !self.seen.insert((site.file, message)) {
            return;
        }
        if self.messages.len() < MAX_WARNINGS {
            self.messages.push(site.error(name, message));
        } else if self.messages.len() == MAX_WARNINGS {
            self.messages
                .push("Additional header warnings omitted".into());
        }
    }
}

/// Parse the supplied bytes only. Header names are used for diagnostics and
/// provenance. References to existing project types are pinned to this snapshot.
pub fn parse_headers(
    headers: &[Header],
    abi: Abi,
    project: &ProjectTypes,
    destination: CategoryId,
) -> Result<Catalog, String> {
    parse(headers, abi, project, destination, None, false)
}

/// Parse the first header as a translation unit. Its includes can only
/// reference the supplied, uniquely named files. No implicit input sources.
pub fn parse_preprocessed_headers(
    headers: &[Header],
    abi: Abi,
    project: &ProjectTypes,
    destination: CategoryId,
) -> Result<Catalog, String> {
    parse(headers, abi, project, destination, None, true)
}

pub(super) fn parse(
    headers: &[Header],
    abi: Abi,
    project: &ProjectTypes,
    destination: CategoryId,
    standard: Option<(&str, &str)>,
    preprocess: bool,
) -> Result<Catalog, String> {
    project.check_abi(abi)?;
    if !(1..=MAX_HEADERS).contains(&headers.len()) {
        return Err(format!("Choose 1 to {MAX_HEADERS} C headers"));
    }
    let mut left = MAX_HEADER_BYTES;
    for header in headers {
        sources::check_name(&header.name)?;
        left = left
            .checked_sub(header.text.len())
            .ok_or("C headers exceed the 2 MiB batch limit")?;
    }
    let mut existing = BTreeMap::new();
    for r in project.store().records() {
        existing
            .entry(r.name.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(r.id));
    }
    let mut warnings = Warnings::default();
    let expanded = preprocess
        .then(|| preprocess::run(headers, abi, &mut warnings))
        .transpose()?;
    let files = expanded
        .as_ref()
        .map_or(headers, |e| std::slice::from_ref(&e.header));
    let map = expanded.as_ref().map(|e| (headers, e.lines.as_slice()));
    let mut parser = Parser {
        abi,
        headers,
        tokens: Vec::new(),
        index: 0,
        definitions: Vec::new(),
        names: BTreeMap::new(),
        parameter_names: Vec::new(),
        tags: BTreeMap::new(),
        project,
        destination,
        existing,
        borrowed: BTreeMap::new(),
        borrowed_ids: Vec::new(),
        adjustment_budget: MAX_TOKENS,
        constants: BTreeMap::new(),
        warnings,
    };
    let mut remaining = MAX_TOKENS;
    for (i, header) in files.iter().enumerate() {
        parser.tokens = lex::lex(header, i, &mut remaining, &mut parser.warnings, map)?;
        parser.index = 0;
        while !parser.peek().is_empty() {
            if !parser.eat(";") {
                parser.declaration(None, 0)?;
            }
        }
    }
    parser.finish(standard, expanded.as_ref().map(|e| e.digest.as_str()))
}

struct Definition {
    record: TypeRecord,
    site: Site,
    // A prototype creates a reusable function record, but its C identifier
    // is an ordinary function name, not a typedef-name.
    prototype: bool,
    defining: bool,
    // Only a tag reference, not a stand-alone declaration or a definition.
    implicit: bool,
    anonymous: bool,
    // Deferred naming lets a containing anonymous typedef take its final name.
    parent: Option<(TypeId, String)>,
}

struct Parser<'a> {
    abi: Abi,
    headers: &'a [Header],
    tokens: Vec<Token<'a>>,
    index: usize,
    definitions: Vec<Definition>,
    // A C tag is independent of an ordinary typedef of the same spelling.
    // Only an explicit "typedef struct T T" joins the two identities.
    names: BTreeMap<String, TypeId>,
    // Each active prototype has at most MAX_FUNCTION_PARAMETERS names.
    // Earlier parameters hide typedefs through nested parameter lists.
    parameter_names: Vec<String>,
    tags: BTreeMap<String, TypeId>,
    project: &'a ProjectTypes,
    destination: CategoryId,
    existing: BTreeMap<&'a str, Option<TypeId>>,
    // Project ID -> temporary reference, disjoint from declaration IDs.
    borrowed: BTreeMap<TypeId, TypeId>,
    borrowed_ids: Vec<TypeId>,
    adjustment_budget: usize,
    constants: BTreeMap<String, Integer>,
    warnings: Warnings,
}

impl<'a> Parser<'a> {
    fn token(&self) -> Token<'a> {
        self.tokens[self.index]
    }

    fn peek(&self) -> &'a str {
        self.token().text
    }

    fn advance(&mut self) {
        if !self.peek().is_empty() {
            self.index += 1;
        }
    }

    fn eat(&mut self, text: &str) -> bool {
        if self.peek() != text {
            return false;
        }
        self.advance();
        true
    }

    fn expect(&mut self, text: &str) -> Result<(), String> {
        if self.eat(text) {
            Ok(())
        } else {
            let found = if self.peek().is_empty() {
                "end of header"
            } else {
                self.peek()
            };
            Err(self.error(&format!("Expected '{text}', found '{found}'")))
        }
    }

    fn at(&self, site: Site, message: &str) -> String {
        site.error(&self.headers[site.file].name, message)
    }

    fn error(&self, message: &str) -> String {
        self.at(self.token().site, message)
    }

    fn warn(&mut self, message: &'static str) {
        let site = self.token().site;
        self.warnings
            .add(site, &self.headers[site.file].name, message);
    }

    fn check_depth(&self, depth: usize) -> Result<(), String> {
        if depth >= MAX_DECLARATION_DEPTH {
            return Err(self.error("C declaration nesting limit exceeded"));
        }
        Ok(())
    }

    fn name(&mut self) -> Result<&'a str, String> {
        let name = self.peek();
        if !lex::identifier(name) || crate::semantic::is_c_keyword(name) {
            return Err(self.error("Expected a C identifier"));
        }
        self.advance();
        Ok(name)
    }

    fn definition(&self, id: TypeId) -> &Definition {
        &self.definitions[id.0 as usize - 1]
    }

    fn definition_mut(&mut self, id: TypeId) -> &mut Definition {
        &mut self.definitions[id.0 as usize - 1]
    }

    fn reserve(&mut self, name: &str, kind: Kind, site: Site) -> Result<TypeId, String> {
        if self.definitions.len() >= MAX_TYPE_RECORDS {
            return Err(self.at(site, "C header exceeds the type record limit"));
        }
        let id = TypeId(self.definitions.len() as u32 + 1);
        if !name.is_empty()
            && matches!(
                kind,
                Kind::Struct(_) | Kind::Union(_) | Kind::Opaque(_) | Kind::Enum { .. }
            )
        {
            self.tags.insert(name.into(), id);
        } else if !name.is_empty() {
            self.bind(name, id, site)?;
        }
        let mut record = TypeRecord::new(name, kind);
        record.id = id;
        self.definitions.push(Definition {
            record,
            site,
            prototype: false,
            implicit: false,
            defining: false,
            anonymous: name.is_empty(),
            parent: None,
        });
        Ok(id)
    }

    fn bind(&mut self, name: &str, id: TypeId, site: Site) -> Result<(), String> {
        if BuiltinId::from_name(name).is_some() {
            return Err(self.at(site, &format!("{name} is a reserved built-in type name")));
        }
        if self.names.contains_key(name) || self.constants.contains_key(name) {
            return Err(self.at(
                site,
                &format!("Duplicate or conflicting declaration of {name}"),
            ));
        }
        self.names.insert(name.to_owned(), id);
        Ok(())
    }

    fn project_name(&self, name: &str, site: Site) -> Result<Option<TypeId>, String> {
        if let Some(local) = self.project.store().find(self.destination, name) {
            return Ok(Some(local.id));
        }
        match self.existing.get(name) {
            Some(None) => Err(self.at(site, &format!(
                "Ambiguous project type {name}. Select its category as the destination or declare it in the header."
            ))),
            Some(id) => Ok(*id),
            None => Ok(None),
        }
    }

    fn borrow(&mut self, id: TypeId) -> TypeId {
        *self.borrowed.entry(id).or_insert_with(|| {
            self.borrowed_ids.push(id);
            TypeId((MAX_TYPE_RECORDS + self.borrowed_ids.len()) as u32)
        })
    }

    fn parameter_hides_type(&self, name: &str) -> bool {
        self.parameter_names.iter().rev().any(|p| p == name)
    }

    fn named_type(&mut self) -> Result<Ty, String> {
        let token = self.token();
        let name = self.name()?;
        if self.parameter_hides_type(name) {
            return Err(self.at(
                token.site,
                &format!("{name} names a parameter in this scope"),
            ));
        }
        if let Some(&id) = self.names.get(name) {
            return Ok(Ty::user(id));
        }
        if let Some(id) = BuiltinId::from_name(name) {
            return Ok(Ty::builtin(id));
        }
        if let Some(id) = self.project_name(name, token.site)? {
            return Ok(Ty::user(self.borrow(id)));
        }
        match name {
            "size_t" => Ok(Ty::builtin(BuiltinId::UIntPtr)),
            "ptrdiff_t" => Ok(Ty::builtin(BuiltinId::IntPtr)),
            _ => Err(self.at(token.site, &format!(
                "Unknown type {name}. Supply the declaration before use and check the preprocessing settings."
            ))),
        }
    }

    fn name_records(&mut self) -> Result<(), String> {
        let mut names =
            ConflictNames::new(|n| self.names.contains_key(n) || self.tags.contains_key(n));
        let mut ordinals = BTreeMap::new();
        for i in 0..self.definitions.len() {
            let decl = &self.definitions[i];
            let literal = &decl.record.name;
            let kind = match decl.record.kind {
                Kind::Struct(_) | Kind::Opaque(OpaqueTag::Struct) => "struct",
                Kind::Union(_) | Kind::Opaque(OpaqueTag::Union) => "union",
                Kind::Enum { .. } => "enum",
                _ => continue,
            };
            let mut name = if !decl.anonymous {
                if self.tags.get(literal) != Some(&decl.record.id)
                    || !(BuiltinId::from_name(literal).is_some()
                        || self
                            .names
                            .get(literal)
                            .is_some_and(|id| *id != decl.record.id))
                {
                    continue;
                }
                self.warnings.add(decl.site, &self.headers[decl.site.file].name,
                    "A tag and an ordinary type share a name. The tag has a struct_, union_ or enum_ prefix in the manager.");
                format!("{kind}_{literal}")
            } else if let Some((parent, field)) = &decl.parent {
                let base = &self.definition(*parent).record.name;
                if field.is_empty() {
                    let n = ordinals.entry((*parent, kind)).or_insert(0);
                    *n += 1;
                    format!("{base}_anon_{kind}_{n}")
                } else {
                    format!("{base}_{field}")
                }
            } else {
                let n = ordinals.entry((TypeId(0), kind)).or_insert(0);
                *n += 1;
                format!("anon_{kind}_{n}")
            };
            name.truncate(MAX_TYPE_NAME);
            let assigned = names.assign(&name)?;
            self.definitions[i].record.name = assigned.display;
            self.definitions[i].record.conflict_base = assigned.conflict_base;
        }
        Ok(())
    }

    /// An explicit forward normally stays selectable. If the batch also
    /// embeds it by value, only an existing complete definition can supply
    /// its layout. Follow typedef chains once, without chasing pointers.
    fn required_objects(&self) -> BTreeSet<TypeId> {
        fn visit(ty: &Ty, required: bool, pending: &mut Vec<TypeId>) {
            match ty {
                Ty::Ref(TypeRef::User(id)) if required => pending.push(*id),
                Ty::Ref(_) => (),
                Ty::Pointer { to, .. } => visit(to, false, pending),
                Ty::Array { element, .. } => visit(element, true, pending),
                Ty::Function(shape) => {
                    visit(&shape.ret, true, pending);
                    for param in &shape.params {
                        visit(&param.ty, true, pending);
                    }
                }
            }
        }
        let mut pending = Vec::new();
        for d in &self.definitions {
            match &d.record.kind {
                Kind::Struct(c) | Kind::Union(c) => {
                    for field in &c.fields {
                        visit(&field.ty, true, &mut pending);
                    }
                }
                Kind::FunctionDef(shape) => {
                    visit(&shape.ret, true, &mut pending);
                    for param in &shape.params {
                        visit(&param.ty, true, &mut pending);
                    }
                }
                Kind::Typedef(alias) => visit(&alias.ty, false, &mut pending),
                _ => (),
            }
        }
        let mut required = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if id.0 as usize <= self.definitions.len()
                && required.insert(id)
                && let Kind::Typedef(alias) = &self.definition(id).record.kind
                && let Ty::Ref(TypeRef::User(other)) = alias.ty
            {
                pending.push(other);
            }
        }
        required
    }

    fn finish(
        mut self,
        standard: Option<(&str, &str)>,
        preprocessed: Option<&str>,
    ) -> Result<Catalog, String> {
        self.name_records()?;
        let project = self.project.store();
        let objects = self.required_objects();
        let mut imports = BTreeMap::new();
        let mut external: BTreeMap<_, _> =
            self.borrowed.iter().map(|(&id, &key)| (key, id)).collect();
        for decl in &self.definitions {
            let r = &decl.record;
            if matches!(r.kind, Kind::Opaque(_))
                && (decl.implicit || objects.contains(&r.id))
                && let Some(id) = self.project_name(&r.name, decl.site)?
            {
                let previous = &project.get(id).expect("indexed project type").kind;
                if matches!(
                    (&r.kind, previous),
                    (
                        Kind::Opaque(OpaqueTag::Struct),
                        Kind::Struct(_) | Kind::Opaque(OpaqueTag::Struct)
                    ) | (
                        Kind::Opaque(OpaqueTag::Union),
                        Kind::Union(_) | Kind::Opaque(OpaqueTag::Union)
                    )
                ) {
                    if !decl.implicit {
                        self.warnings.add(decl.site, &self.headers[decl.site.file].name,
                            "A forward declaration used by value needs the matching project definition. It is included as a project dependency.");
                    }
                    external.insert(r.id, id);
                    continue;
                }
            }
            imports.insert(r.id, TypeId(imports.len() as u32 + 1));
        }
        if imports.is_empty() {
            return Err("No new declarations found. Supply a typedef, tag declaration or function prototype.".into());
        }
        // Materialize only the project dependency closure for layout and
        // comparison. These records are pinned, never installed as new types.
        let dependencies = graph::closure(project, &external.values().copied().collect())?;
        if dependencies.len() + imports.len() > MAX_TYPE_RECORDS {
            return Err("Header and project dependencies exceed the type record limit".into());
        }
        let locals: BTreeMap<_, _> = dependencies
            .iter()
            .enumerate()
            .map(|(i, &id)| (id, TypeId((imports.len() + i + 1) as u32)))
            .collect();
        for (&key, id) in &external {
            imports.insert(key, locals[id]);
        }
        let mut store = TypeStore::new();
        let mut provenance = Sources::new();
        let mut sites = BTreeMap::new();
        let origins: Vec<_> = self
            .headers
            .iter()
            .map(|h| Source {
                kind: if standard.is_some() {
                    SourceKind::Standard
                } else if preprocessed.is_some() {
                    SourceKind::Preprocessed
                } else {
                    SourceKind::Header
                },
                name: standard.map_or_else(|| h.name.clone(), |(name, _)| name.to_owned()),
                version: standard.map(|(_, release)| release.to_owned()),
                sha256: preprocessed
                    .filter(|_| standard.is_none())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{:x}", Sha256::digest(h.text.as_bytes()))),
                line: None,
            })
            .collect();
        for decl in self.definitions {
            let mut r = decl.record;
            if external.contains_key(&r.id) {
                continue;
            }
            let site = decl.site;
            let mut source = origins[site.file].clone();
            source.line = Some(site.line);
            graph::remap(&mut r.kind, &imports)?;
            let id = store
                .insert(r)
                .map_err(|e| site.error(&self.headers[site.file].name, &e))?;
            sites.insert(id, site);
            provenance.insert(id, Provenance::copied(None, 0, source, 0)?);
        }
        let mut groups = BTreeMap::new();
        let mut pinned = BTreeMap::new();
        for (&original, &id) in &locals {
            let mut record = project.get(original).expect("dependency closure").clone();
            record.category = match groups.get(&record.category) {
                Some(group) => *group,
                None => {
                    let group = store.add_category(
                        CategoryId::ROOT,
                        &format!("Project {}", record.category.0),
                    )?;
                    groups.insert(record.category, group);
                    group
                }
            };
            graph::remap(&mut record.kind, &locals)?;
            let installed = store.insert(record)?;
            debug_assert_eq!(id, installed);
            pinned.insert(id, original);
        }
        store.validate_reporting(&crate::type_store::NoArchives, self.abi, |r, error| {
            let message = format!("Invalid layout for {:?} in {}: {error}", self.abi, r.name);
            match sites.get(&r.id) {
                Some(site) => site.error(&self.headers[site.file].name, &message),
                None => message,
            }
        })?;
        let label = match standard {
            Some((name, version)) => format!("{name} v{version}"),
            None if preprocessed.is_some() => format!("Preprocessed · {}", self.headers[0].name),
            None if self.headers.len() == 1 => self.headers[0].name.clone(),
            None => format!("{} headers", self.headers.len()),
        };
        Ok(Catalog {
            abi: self.abi,
            label,
            store,
            sources: provenance,
            diagnostics: self.warnings.messages,
            binding: standard
                .is_none()
                .then(|| (self.project.clone(), self.destination)),
            pinned,
        })
    }
}
