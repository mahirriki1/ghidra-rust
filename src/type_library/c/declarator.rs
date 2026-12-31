//! C declarators are read outwards from the identifier. Applying the
//! layers in reverse preserves grouping in e.g. T *a[N] versus T (*a)[N].
use super::{Parser, Site, graph, lex::identifier};
use crate::type_store::{
    Abi, BitField, BuiltinId, Convention, Field, FunctionShape, Kind, MAX_BITFIELD_WIDTH,
    MAX_FIELDS, MAX_FUNCTION_PARAMETERS, MAX_NESTING, MAX_TY_DEPTH, MAX_TYPE_RECORDS, Param, Ty,
    TypeId, TypeRef, Typedef, check_ty, for_each_ref, walk_ty,
};
use std::collections::BTreeMap;

/// A typedef can hide a function, an array needing parameter adjustment,
/// or a scalar used in an enum or a fixed-width redeclaration.
pub(super) enum Base<'a> {
    Builtin(BuiltinId),
    Array { element: &'a Ty, project: bool },
    Function,
    Other,
}

enum Layer {
    Pointer,
    Array(u32),
    Function(Vec<Param>, bool),
}

#[derive(Default)]
struct Declarator {
    name: String,
    layers: Vec<Layer>,
    convention: Option<Convention>,
}

impl Declarator {
    fn build(self, base: Ty) -> Result<(String, Ty), String> {
        let mut ty = base;
        let mut convention = self.convention;
        let mut function = false;
        for layer in self.layers.into_iter().rev() {
            ty = match layer {
                Layer::Pointer => Ty::pointer(ty),
                Layer::Array(count) => Ty::array(ty, count),
                Layer::Function(params, varargs) => {
                    if function && self.convention.is_some() {
                        return Err(
                            "Ambiguous calling convention on nested function declarator".into()
                        );
                    }
                    function = true;
                    if varargs
                        && !matches!(
                            convention,
                            None | Some(Convention::Default | Convention::Cdecl)
                        )
                    {
                        return Err("ABI mismatch. Use the default or cdecl convention for a variadic function.".into());
                    }
                    Ty::Function(Box::new(FunctionShape {
                        ret: ty,
                        params,
                        varargs,
                        convention: convention.take().unwrap_or(Convention::Default),
                    }))
                }
            };
        }
        if convention.is_some() {
            return Err("A calling convention needs a function declaration".into());
        }
        Ok((self.name, ty))
    }
}

fn convention(name: &str) -> Option<Convention> {
    Some(match name {
        "__cdecl" | "_cdecl" => Convention::Cdecl,
        "__stdcall" | "_stdcall" | "WINAPI" | "CALLBACK" | "APIENTRY" | "NTAPI" => {
            Convention::Stdcall
        }
        "__fastcall" | "_fastcall" => Convention::Fastcall,
        "__thiscall" => Convention::Thiscall,
        "__vectorcall" => Convention::Vectorcall,
        _ => return None,
    })
}

impl Parser<'_> {
    pub(super) fn declaration(
        &mut self,
        parent: Option<TypeId>,
        depth: usize,
    ) -> Result<Vec<Field>, String> {
        self.check_depth(depth)?;
        let site = self.token().site;
        let alias = parent.is_none() && self.eat("typedef");
        let external = parent.is_none() && !alias && self.eat("extern");
        let spec = self.specifier(depth)?;
        if self.eat(";") {
            let Some(id) = spec.tag.filter(|_| !alias && !external) else {
                return Err(self.at(site, "Missing declarator or typedef name"));
            };
            if parent.is_none() && spec.align.is_some() {
                return Err(self.at(site, "Alignment before a tag needs a declarator. Put record alignment after struct or union."));
            }
            let record = self.definition_mut(id);
            record.implicit = false;
            if let Some(parent) = parent {
                if !record.anonymous
                    || !matches!(record.record.kind, Kind::Struct(_) | Kind::Union(_))
                {
                    return Err(self.at(
                        site,
                        "Only an anonymous struct or union can be an unnamed member",
                    ));
                }
                record.parent = Some((parent, String::new()));
                let mut field = Field::new("", spec.ty);
                field.align = spec.align;
                return Ok(vec![field]);
            }
            return Ok(Vec::new());
        }
        let mut fields = Vec::new();
        loop {
            let decl_site = self.token().site;
            let declarator = self.declarator(depth, parent.is_some() && self.peek() == ":")?;
            let (name, ty) = declarator
                .build(spec.ty.clone())
                .map_err(|e| self.at(decl_site, &e))?;
            let attrs = self.attributes()?;
            if attrs.packed {
                return Err(self.error("Individual packed members and typedefs are unsupported"));
            }
            let align = spec.align.max(attrs.align);
            if let Some(parent) = parent {
                if fields.len() == MAX_FIELDS {
                    return Err(self.error("Too many fields"));
                }
                let mut field = Field::new(&name, ty);
                field.align = align;
                if self.eat(":") {
                    let width = self.constant()?;
                    if !(0..=i128::from(MAX_BITFIELD_WIDTH)).contains(&width) {
                        return Err(self.at(decl_site, "Bitfield width must be between 0 and 64"));
                    }
                    field.bits = Some(BitField {
                        width: width as u8,
                        first: 0,
                    });
                } else if name.is_empty() {
                    return Err(self.at(decl_site, "Missing field name"));
                }
                if let Some(id) = spec.tag
                    && self.definition(id).anonymous
                {
                    self.definition_mut(id).parent.get_or_insert((parent, name));
                }
                fields.push(field);
            } else if let Ty::Function(shape) = ty {
                if align.is_some() {
                    return Err(self.error("Function alignment is unsupported"));
                }
                if !alias {
                    self.warn("Function prototypes become named function types only. No functions or addresses are assigned.");
                }
                let id = self.reserve(&name, Kind::FunctionDef(*shape), site)?;
                self.definition_mut(id).prototype = !alias;
            } else if alias {
                self.alias(&name, ty, align, site)?;
            } else {
                return Err(self.at(decl_site, "Object declarations and initializers are unsupported. Use a typedef or a tag definition."));
            }
            if !self.eat(",") {
                break;
            }
        }
        if self.peek() == "{" {
            return Err(self.error("Function bodies are unsupported. Supply prototypes only."));
        }
        self.expect(";")?;
        Ok(fields)
    }

    fn alias(&mut self, name: &str, ty: Ty, align: Option<u32>, site: Site) -> Result<(), String> {
        if let Ty::Ref(TypeRef::User(id)) = ty
            && id.0 as usize <= self.definitions.len()
        {
            let tag = self.definition(id);
            if align.is_none() && tag.anonymous {
                self.bind(name, id, site)?;
                let tag = self.definition_mut(id);
                tag.record.name = name.into();
                tag.anonymous = false;
                return Ok(());
            }
            // C tag and ordinary identifiers occupy separate namespaces.
            // 'typedef struct Node Node' needs just one local record.
            if tag.record.name == name
                && align.is_none()
                && matches!(
                    tag.record.kind,
                    Kind::Struct(_) | Kind::Union(_) | Kind::Enum { .. } | Kind::Opaque(_)
                )
            {
                if self.names.get(name) != Some(&id) {
                    self.bind(name, id, site)?;
                }
                self.definition_mut(id).implicit = false;
                return Ok(());
            }
        }
        let builtin = BuiltinId::from_name(name);
        let expected = match name {
            "size_t" => Some(BuiltinId::UIntPtr),
            "ptrdiff_t" => Some(BuiltinId::IntPtr),
            _ => builtin,
        };
        if let Some(expected) = expected {
            let org = self.abi.organization();
            let compatible = align.is_none()
                && match self.base(&ty)? {
                    Base::Builtin(b) if b == expected => true,
                    Base::Builtin(b) => {
                        let integer = match expected {
                            BuiltinId::WChar => Some((
                                org.wchar_size() as u8,
                                !org.is_ms() && self.abi != Abi::Aarch64Default,
                            )),
                            _ => self.integer_base(expected),
                        };
                        integer.is_some()
                            && integer == self.integer_base(b)
                            && expected.layout(org) == b.layout(org)
                    }
                    _ => false,
                };
            if !compatible {
                return Err(self.at(
                    site,
                    &format!(
                        "ABI mismatch or unsupported redefinition of built-in {name} on {:?}",
                        self.abi
                    ),
                ));
            }
            if builtin.is_some() {
                self.warnings.add(
                    site,
                    &self.headers[site.file].name,
                    "Compatible built-in integer redeclarations use the target's existing types.",
                );
                return Ok(());
            }
        }
        self.reserve(name, Kind::Typedef(Typedef { ty, align }), site)?;
        Ok(())
    }

    fn calling_convention(&mut self) -> Result<Option<Convention>, String> {
        let Some(mut value) = convention(self.peek()) else {
            return Ok(None);
        };
        match (self.abi, value) {
            (Abi::X86Windows, _) => (),
            (
                Abi::X64Windows | Abi::Aarch64Windows,
                Convention::Cdecl | Convention::Stdcall | Convention::Fastcall,
            ) => {
                self.warn("Windows 64-bit callbacks use the platform convention for cdecl, stdcall and fastcall.");
                value = Convention::Default;
            }
            (_, Convention::Cdecl) => value = Convention::Default,
            _ => {
                return Err(self.error(&format!(
                    "ABI mismatch. {} is unsupported on {:?}",
                    self.peek(),
                    self.abi
                )));
            }
        }
        self.advance();
        Ok(Some(value))
    }

    /// At the start of a parameter declarator, `int (T)` declares an unnamed
    /// function when T is a type. An ordinary identifier names a grouped
    /// scalar instead. Leave a function's '(' for the suffix parser below.
    fn starts_abstract_function(&self) -> bool {
        let Some(next) = self.tokens.get(self.index + 1) else {
            return false;
        };
        let word = next.text;
        if word == ")" {
            return true;
        }
        if !identifier(word) || convention(word).is_some() || self.parameter_hides_type(word) {
            return false;
        }
        if let Some(&id) = self.names.get(word) {
            return !self.definition(id).prototype;
        }
        crate::semantic::is_c_keyword(word)
            || matches!(
                word,
                "size_t"
                    | "ptrdiff_t"
                    | "__int8"
                    | "__int16"
                    | "__int32"
                    | "__int64"
                    | "__const"
                    | "__const__"
                    | "__restrict"
                    | "__restrict__"
                    | "__attribute__"
                    | "__attribute"
                    | "__declspec"
                    | "_Alignas"
                    | "alignas"
            )
            || BuiltinId::from_name(word).is_some()
            || self.existing.contains_key(word)
    }

    fn declarator(&mut self, depth: usize, abstract_ok: bool) -> Result<Declarator, String> {
        self.check_depth(depth)?;
        let mut prefix = self.calling_convention()?;
        let mut pointers = 0;
        while self.eat("*") {
            pointers += 1;
            if pointers >= MAX_TY_DEPTH {
                return Err(self.error("Pointer nesting exceeds the type depth limit"));
            }
            self.qualifiers();
            if let Some(c) = self.calling_convention()?
                && prefix.replace(c).is_some()
            {
                return Err(self.error("Duplicate calling convention"));
            }
        }
        let mut decl = if abstract_ok && self.peek() == "(" && self.starts_abstract_function() {
            Declarator::default()
        } else if self.eat("(") {
            let nested = self.declarator(depth + 1, abstract_ok)?;
            self.expect(")")?;
            nested
        } else if identifier(self.peek()) {
            Declarator {
                name: self.name()?.into(),
                ..Default::default()
            }
        } else if abstract_ok {
            Declarator::default()
        } else {
            return Err(self.error("Expected a declarator name or parenthesized pointer"));
        };
        if let Some(c) = prefix
            && decl.convention.replace(c).is_some()
        {
            return Err(self.error("Duplicate calling convention"));
        }
        loop {
            if decl.layers.len() + pointers >= MAX_TY_DEPTH {
                return Err(self.error("Declarator exceeds the type depth limit"));
            }
            if self.eat("[") {
                let count = if self.eat("]") {
                    0
                } else {
                    let n = self.constant()?;
                    if !(1..=i128::from(u32::MAX)).contains(&n) {
                        return Err(
                            self.error("Use a positive array bound or [] for a flexible member")
                        );
                    }
                    self.expect("]")?;
                    n as u32
                };
                decl.layers.push(Layer::Array(count));
            } else if self.eat("(") {
                let outer = self.parameter_names.len();
                let (params, varargs) = self.parameters(depth + 1)?;
                self.parameter_names.truncate(outer);
                decl.layers.push(Layer::Function(params, varargs));
            } else {
                break;
            }
        }
        decl.layers.extend((0..pointers).map(|_| Layer::Pointer));
        Ok(decl)
    }

    fn parameters(&mut self, depth: usize) -> Result<(Vec<Param>, bool), String> {
        self.check_depth(depth)?;
        let mut params = Vec::new();
        if self.eat(")") {
            self.warn("An empty parameter list is interpreted as (void), not a pre-C23 unspecified prototype.");
            return Ok((params, false));
        }
        loop {
            if !params.is_empty() && self.eat("...") {
                self.expect(")")?;
                return Ok((params, true));
            }
            if params.len() == MAX_FUNCTION_PARAMETERS {
                return Err(self.error("Too many function parameters"));
            }
            let spec = self.specifier(depth)?;
            if spec.align.is_some() {
                return Err(self.error("Parameter alignment attributes are unsupported"));
            }
            if params.is_empty()
                && self.peek() == ")"
                && matches!(self.base(&spec.ty)?, Base::Builtin(BuiltinId::Void))
            {
                self.advance();
                return Ok((params, false));
            }
            let decl = self.declarator(depth, true)?;
            let (name, ty) = decl.build(spec.ty).map_err(|e| self.error(&e))?;
            let ty = self.adjust(ty)?;
            check_ty(&ty, false).map_err(|e| self.error(&e))?;
            if !name.is_empty() {
                self.parameter_names.push(name.clone());
            }
            params.push(Param { name, ty });
            if !self.eat(",") {
                self.expect(")")?;
                return Ok((params, false));
            }
        }
    }

    pub(super) fn base<'a>(&'a self, ty: &'a Ty) -> Result<Base<'a>, String> {
        let mut current = ty;
        let mut project = false;
        let mut aligned = false;
        for _ in 0..=MAX_NESTING {
            match current {
                Ty::Array { element, .. } => return Ok(Base::Array { element, project }),
                Ty::Function(_) => return Ok(Base::Function),
                Ty::Ref(TypeRef::Builtin(b)) if !aligned => return Ok(Base::Builtin(*b)),
                Ty::Ref(TypeRef::User(id)) => {
                    let mut id = *id;
                    if !project && id.0 as usize > MAX_TYPE_RECORDS {
                        id = self.borrowed_ids[id.0 as usize - MAX_TYPE_RECORDS - 1];
                        project = true;
                    }
                    let record = if project {
                        self.project.store().get(id).ok_or("Missing project type")?
                    } else {
                        &self.definition(id).record
                    };
                    match &record.kind {
                        Kind::Typedef(alias) => {
                            aligned |= alias.align.is_some();
                            current = &alias.ty;
                        }
                        Kind::FunctionDef(_) => return Ok(Base::Function),
                        _ => return Ok(Base::Other),
                    }
                }
                _ => return Ok(Base::Other),
            }
        }
        Err(self.error("Typedef chain exceeds the nesting limit"))
    }

    /// Adjust a parameter declared through an array/function typedef too.
    /// A short name may expand a large array element repeatedly, so charge
    /// every copied expression node against one budget across all headers.
    fn adjust(&mut self, ty: Ty) -> Result<Ty, String> {
        let (element, project) = match self.base(&ty)? {
            Base::Array { element, project } => (element, project),
            Base::Function => return Ok(Ty::pointer(ty)),
            _ => return Ok(ty),
        };
        let mut nodes = 0;
        walk_ty(element, &mut |_| nodes += 1);
        let budget = self
            .adjustment_budget
            .checked_sub(nodes)
            .ok_or_else(|| self.error("Array parameter adjustment budget exceeded"))?;
        let mut adjusted = Kind::typedef(Ty::pointer(element.clone()));
        self.adjustment_budget = budget;
        if project {
            let mut ids = BTreeMap::new();
            for_each_ref(&adjusted, &mut |r| {
                if let TypeRef::User(id) = r {
                    ids.insert(id, self.borrow(id));
                }
            });
            graph::remap(&mut adjusted, &ids)?;
        }
        let Kind::Typedef(alias) = adjusted else {
            unreachable!()
        };
        Ok(alias.ty)
    }
}
