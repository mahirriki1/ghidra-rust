//! Declaration specifiers, tags, and record layout attributes.
use super::{Integer, Parser, declarator::Base, lex::identifier};
use crate::type_store::{
    Alignment, BuiltinId as B, Composite, EnumValue, Kind, MAX_ALIGNMENT, MAX_ENUM_VALUES,
    MAX_FIELDS, OpaqueTag, Packing, Ty, TypeId,
};

#[derive(Default)]
pub(super) struct Attributes {
    pub align: Option<u32>,
    pub packed: bool,
}

impl Attributes {
    pub fn merge(&mut self, other: Self) {
        self.packed |= other.packed;
        self.align = self.align.max(other.align);
    }
}

pub(super) struct Spec {
    pub ty: Ty,
    pub tag: Option<TypeId>,
    pub align: Option<u32>,
}

#[derive(Clone, Copy)]
enum Tag {
    Struct,
    Union,
    Enum,
}

impl Tag {
    fn matches(self, kind: &Kind) -> bool {
        matches!(
            (self, kind),
            (
                Self::Struct,
                Kind::Struct(_) | Kind::Opaque(OpaqueTag::Struct)
            ) | (Self::Union, Kind::Union(_) | Kind::Opaque(OpaqueTag::Union))
                | (Self::Enum, Kind::Enum { .. })
        )
    }
}

impl Parser<'_> {
    pub(super) fn qualifiers(&mut self) {
        while matches!(
            self.peek(),
            "const"
                | "volatile"
                | "restrict"
                | "__restrict"
                | "__restrict__"
                | "__const"
                | "__const__"
        ) {
            self.warn("The type store omits const, volatile and restrict qualifiers.");
            self.advance();
        }
    }

    pub(super) fn attributes(&mut self) -> Result<Attributes, String> {
        let mut attrs = Attributes::default();
        while matches!(
            self.peek(),
            "__attribute__" | "__attribute" | "__declspec" | "_Alignas" | "alignas"
        ) {
            let attribute = self.peek();
            self.advance();
            self.expect("(")?;
            let gnu = matches!(attribute, "__attribute__" | "__attribute");
            if gnu {
                self.expect("(")?;
            }
            loop {
                if gnu && (self.eat("packed") || self.eat("__packed__")) {
                    attrs.packed = true;
                } else {
                    let nested = !matches!(attribute, "alignas" | "_Alignas");
                    if nested {
                        if !(gnu && (self.eat("aligned") || self.eat("__aligned__"))
                            || attribute == "__declspec" && self.eat("align"))
                        {
                            return Err(self.error("Unsupported attribute. Only record packing and explicit alignment are supported."));
                        }
                        self.expect("(")?;
                    }
                    let n = self.constant()?;
                    if !(1..=i128::from(MAX_ALIGNMENT)).contains(&n)
                        || !(n as u32).is_power_of_two()
                    {
                        return Err(self.error("Expected a supported power-of-two alignment"));
                    }
                    attrs.align = attrs.align.max(Some(n as u32));
                    if nested {
                        self.expect(")")?;
                    }
                }
                if !gnu || !self.eat(",") {
                    break;
                }
            }
            if gnu {
                self.expect(")")?;
            }
            self.expect(")")?;
        }
        Ok(attrs)
    }

    pub(super) fn specifier(&mut self, depth: usize) -> Result<Spec, String> {
        self.check_depth(depth)?;
        self.qualifiers();
        let attrs = self.attributes()?;
        self.qualifiers();
        let token = self.token();
        let tag = match token.text {
            "struct" => Some(Tag::Struct),
            "union" => Some(Tag::Union),
            "enum" => Some(Tag::Enum),
            "class" | "namespace" | "template" | "using" => {
                return Err(self.error("C++ declarations are unsupported. Supply C declarations."));
            }
            "_Atomic" | "_Complex" | "_Imaginary" | "typeof" | "__typeof__" => {
                return Err(self.error("Unsupported C type specifier"));
            }
            _ => None,
        };
        let spec = if let Some(tag) = tag {
            self.advance();
            self.tag(tag, attrs, depth, token.site, token.pack)?
        } else {
            if attrs.packed {
                return Err(self.error("packed requires a structure or union definition"));
            }
            let ty = match self.primitive()? {
                Some(b) => Ty::builtin(b),
                None => self.named_type()?,
            };
            Spec {
                ty,
                tag: None,
                align: attrs.align,
            }
        };
        self.qualifiers();
        Ok(spec)
    }

    fn primitive(&mut self) -> Result<Option<B>, String> {
        let site = self.token().site;
        let mut signed = None;
        let mut short = false;
        let mut longs = 0;
        let mut base = "";
        let mut words = 0;
        loop {
            match self.peek() {
                "unsigned" | "signed" if signed.is_none() => signed = Some(self.peek() == "signed"),
                "short" if !short => short = true,
                "long" if longs < 2 => longs += 1,
                s @ ("int" | "char" | "float" | "double" | "void" | "_Bool" | "__int8"
                | "__int16" | "__int32" | "__int64")
                    if base.is_empty() =>
                {
                    base = s
                }
                _ => break,
            }
            words += 1;
            self.advance();
            self.qualifiers();
        }
        if words == 0 {
            return Ok(None);
        }
        let unsigned = signed == Some(false);
        Ok(Some(match (base, short, longs) {
            ("" | "int", false, 0) => {
                if unsigned {
                    B::UInt
                } else {
                    B::Int
                }
            }
            ("" | "int", true, 0) => {
                if unsigned {
                    B::UShort
                } else {
                    B::Short
                }
            }
            ("" | "int", false, 1) => {
                if unsigned {
                    B::ULong
                } else {
                    B::Long
                }
            }
            ("" | "int", false, 2) => {
                if unsigned {
                    B::ULongLong
                } else {
                    B::LongLong
                }
            }
            ("char", false, 0) => match signed {
                None => B::Char,
                Some(true) => B::SChar,
                Some(false) => B::UChar,
            },
            ("__int8", false, 0) => {
                if unsigned {
                    B::UInt8
                } else {
                    B::Int8
                }
            }
            ("__int16", false, 0) => {
                if unsigned {
                    B::UInt16
                } else {
                    B::Int16
                }
            }
            ("__int32", false, 0) => {
                if unsigned {
                    B::UInt32
                } else {
                    B::Int32
                }
            }
            ("__int64", false, 0) => {
                if unsigned {
                    B::UInt64
                } else {
                    B::Int64
                }
            }
            ("float", false, 0) if signed.is_none() => B::Float,
            ("double", false, 0) if signed.is_none() => B::Double,
            ("double", false, 1) if signed.is_none() => B::LongDouble,
            ("void", false, 0) if signed.is_none() => B::Void,
            ("_Bool", false, 0) if signed.is_none() => B::Bool,
            _ => return Err(self.at(site, "Invalid combination of C type specifiers")),
        }))
    }

    fn tag(
        &mut self,
        tag: Tag,
        prefix: Attributes,
        depth: usize,
        site: super::Site,
        pack: Packing,
    ) -> Result<Spec, String> {
        let mut attrs = self.attributes()?;
        let name = if identifier(self.peek()) {
            self.name()?
        } else {
            ""
        };
        attrs.merge(self.attributes()?);
        let underlying = if matches!(tag, Tag::Enum) && self.eat(":") {
            Some(self.enum_base()?)
        } else {
            None
        };
        let body = self.eat("{");
        if !body && name.is_empty() {
            return Err(self.error("A declaration without a tag needs a definition"));
        }
        if !body && (attrs.packed || attrs.align.is_some() || prefix.packed || underlying.is_some())
        {
            return Err(self.error("Attributes and enum bases require a complete tag definition"));
        }
        if let Some(&id) = self.tags.get(name) {
            let decl = self.definition(id);
            if !tag.matches(&decl.record.kind) {
                return Err(self.at(site, &format!("Mismatched tag or alias for {name}")));
            }
            if body && (decl.defining || !matches!(decl.record.kind, Kind::Opaque(_))) {
                return Err(self.at(site, &format!("Duplicate definition of {name}")));
            }
        } else if matches!(tag, Tag::Enum) && !body {
            let Some(project_id) = self.project_name(name, site)? else {
                return Err(self.at(site, "Forward enums need a complete definition first"));
            };
            if !matches!(
                self.project.store().get(project_id).unwrap().kind,
                Kind::Enum { .. }
            ) {
                return Err(self.at(site, "Expected a project enum"));
            }
            let key = self.borrow(project_id);
            return Ok(Spec {
                ty: Ty::user(key),
                tag: None,
                align: prefix.align,
            });
        }
        let id = if let Some(&id) = self.tags.get(name) {
            id
        } else {
            let kind = match tag {
                Tag::Struct => Kind::Opaque(OpaqueTag::Struct),
                Tag::Union => Kind::Opaque(OpaqueTag::Union),
                Tag::Enum => Kind::Enum {
                    size: 4,
                    signed: true,
                    values: vec![],
                },
            };
            let id = self.reserve(name, kind, site)?;
            self.definition_mut(id).implicit = !body;
            id
        };
        if !body {
            return Ok(Spec {
                ty: Ty::user(id),
                tag: Some(id),
                align: prefix.align,
            });
        }
        self.definition_mut(id).defining = true;
        // Alignment before the specifier belongs to the declarator (e.g.
        // a field), not to a tag type that happens to be defined inline.
        attrs.packed |= prefix.packed;
        let kind = match tag {
            Tag::Enum => {
                let kind = self.enumerators(underlying)?;
                attrs.merge(self.attributes()?);
                if attrs.align.is_some() || attrs.packed {
                    return Err(self.at(
                        site,
                        "Enum attributes are unsupported. Specify an explicit integer base.",
                    ));
                }
                kind
            }
            Tag::Struct | Tag::Union => {
                let mut fields = Vec::new();
                while !self.eat("}") {
                    if self.peek().is_empty() {
                        return Err(self.at(site, "Unterminated structure or union"));
                    }
                    let members = self.declaration(Some(id), depth + 1)?;
                    if fields.len() + members.len() > MAX_FIELDS {
                        return Err(self.at(site, "Composite exceeds the field limit"));
                    }
                    fields.extend(members);
                }
                if fields.is_empty() {
                    return Err(self.at(
                        site,
                        "Empty composites are unsupported. Use a forward declaration.",
                    ));
                }
                attrs.merge(self.attributes()?);
                let mut c = Composite::packed(fields);
                c.packing = if attrs.packed {
                    if self.abi.organization().is_ms() {
                        return Err(self.at(site, "ABI mismatch. GNU packed is unavailable on MSVC targets. Use #pragma pack instead."));
                    }
                    if pack != Packing::Default {
                        return Err(
                            self.at(site, "Combining GNU packed and #pragma pack is unsupported")
                        );
                    }
                    Packing::GnuPacked
                } else {
                    pack
                };
                if let Some(n) = attrs.align {
                    c.alignment = Alignment::Explicit(n);
                }
                if matches!(tag, Tag::Struct) {
                    Kind::Struct(c)
                } else {
                    Kind::Union(c)
                }
            }
        };
        let decl = self.definition_mut(id);
        decl.record.kind = kind;
        decl.defining = false;
        decl.implicit = false;
        decl.site = site;
        Ok(Spec {
            ty: Ty::user(id),
            tag: Some(id),
            align: prefix.align,
        })
    }

    fn enum_base(&mut self) -> Result<(u8, bool), String> {
        let ty = match self.primitive()? {
            Some(b) => b,
            None => {
                let ty = self.named_type()?;
                let Base::Builtin(b) = self.base(&ty)? else {
                    return Err(self.error("Use an integer type as the enum base"));
                };
                b
            }
        };
        self.integer_base(ty)
            .ok_or_else(|| self.error("Expected an integer enum base with explicit signedness"))
    }

    pub(super) fn integer_base(&self, ty: B) -> Option<(u8, bool)> {
        if !ty.is_integer() || matches!(ty, B::Bool | B::Char | B::WChar) {
            return None;
        }
        let size = ty.size(self.abi.organization())? as u8;
        let signed = matches!(
            ty,
            B::SChar
                | B::Short
                | B::Int
                | B::Long
                | B::LongLong
                | B::Int8
                | B::Int16
                | B::Int32
                | B::Int64
                | B::IntPtr
        );
        Some((size, signed))
    }

    fn enumerators(&mut self, underlying: Option<(u8, bool)>) -> Result<Kind, String> {
        let mut items = Vec::new();
        let mut next = 0;
        let mut min = 0;
        let mut max = 0;
        while !self.eat("}") {
            if items.len() == MAX_ENUM_VALUES {
                return Err(self.error("Enum exceeds the enumerator limit"));
            }
            let site = self.token().site;
            let name = self.name()?;
            let value = if self.eat("=") {
                self.constant()?
            } else {
                next
            };
            if !(i64::MIN as i128..=u64::MAX as i128).contains(&value) {
                return Err(self.at(site, "Enumerator exceeds 64 bits"));
            }
            let constant = match underlying {
                Some((size, signed)) => {
                    Integer::fixed(value, size, signed).map_err(|e| self.at(site, &e))?
                }
                None => Integer::enumerator(value),
            };
            if self.names.contains_key(name)
                || self.constants.insert(name.to_owned(), constant).is_some()
            {
                return Err(self.at(site, &format!("Duplicate name for enumerator {name}")));
            }
            min = min.min(value);
            max = max.max(value);
            next = value + 1;
            items.push(EnumValue {
                name: name.into(),
                value: value as i64,
            });
            if !self.eat(",") {
                self.expect("}")?;
                break;
            }
        }
        if items.is_empty() {
            return Err(self.error("Empty enum"));
        }
        let (size, signed) = if let Some(base) = underlying {
            base
        } else {
            let ms = self.abi.organization().is_ms();
            let signed = min < 0 || (ms && max <= i32::MAX as i128);
            let wide = min < i32::MIN as i128
                || max
                    > if signed {
                        i32::MAX as i128
                    } else {
                        u32::MAX as i128
                    };
            if wide && ms {
                return Err(self.error("Specify an explicit 64-bit base for a wide Windows enum"));
            }
            (if wide { 8 } else { 4 }, signed)
        };
        let bits = u32::from(size) * 8;
        let range = if signed {
            1_i128 << (bits - 1)
        } else {
            1_i128 << bits
        };
        if min < (if signed { -range } else { 0 }) || max >= range {
            return Err(self.error("An enumerator does not fit its integer base"));
        }
        Ok(Kind::Enum {
            size,
            signed,
            values: items,
        })
    }
}
