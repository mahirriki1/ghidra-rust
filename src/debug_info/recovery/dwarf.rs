//! Read only validated offsets in uncompressed DWARF sections. A linear
//! traversal of the certified DIE list collects direct children without
//! rescanning the same subtree for every nested declaration.
use super::graph::{Bits, Dimension, Graph, Id, MAX_NODES, Member, Node, Record, Tag};
use crate::debug_info::{DebugIndex, R, assembler_unit, encodings, g, units};
use crate::type_store::{
    BuiltinId as B, EnumValue, MAX_ENUM_VALUES, MAX_FIELDS, MAX_FUNCTION_PARAMETERS, MAX_TY_DEPTH,
};
use gimli::Reader;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Die<'a> = g::DebuggingInformationEntry<R<'a>>;
type Unit<'a> = units::CheckedUnit<'a>;
const MAX_NAME: usize = 256;
const TRUNCATED: &str = "The DWARF type budget was reached. Remaining declarations were skipped.";

// An enum may precede its base type. Keep numeric forms until both the
// declaration and any alias chain have supplied consistent signedness.
struct PendingEnum<'a> {
    base: Option<Id>,
    signed: Option<bool>,
    values: Vec<(String, g::AttributeValue<R<'a>>)>,
}

pub(super) fn collect(index: &DebugIndex, graph: &mut Graph) -> Result<(), String> {
    let bytes = index.image.as_deref().ok_or("No DWARF snapshot")?;
    let mut dwarf = g::Dwarf::load(|id| {
        let data = index
            .section_ranges
            .iter()
            .find(|(section, _)| *section == id)
            .and_then(|(_, range)| bytes.get(range.clone()))
            .unwrap_or_default();
        Ok::<_, g::Error>(R::new(data, g::LittleEndian))
    })
    .map_err(|_| "Invalid DWARF sections")?;
    index.abbreviations.attach(&mut dwarf);
    let mut budget = encodings::Budget::lazy();
    let mut aliases = BTreeMap::new();
    let mut enums = BTreeMap::new();
    let mut signed_bases = BTreeSet::new();
    let mut decoded = 0;
    'units: for (&offset, validated) in &index.validated {
        let Ok(header) = dwarf
            .debug_info
            .header_from_offset(g::DebugInfoOffset(offset))
        else {
            graph.notice("Invalid compilation unit offset".into());
            continue;
        };
        let Ok(unit) =
            units::prototype_unit_cached(&dwarf, header, &mut budget, Some(Arc::clone(validated)))
        else {
            graph.notice(format!("Could not read DWARF unit at {offset:#x}"));
            continue;
        };
        if assembler_unit(&unit) || !unit.dies.has_types {
            continue;
        }
        if u32::from(unit.encoding().address_size) != graph.abi.organization().pointer_size() {
            graph.notice(format!("Incompatible address size in unit at {offset:#x}"));
            continue;
        }
        let mut ancestors = [0; 256];
        let mut scopes: Vec<(u8, String)> = Vec::new();
        for meta in unit.dies.iter() {
            let depth = usize::from(meta.depth);
            let Some(key) = offset
                .checked_add(meta.offset as usize)
                .and_then(|v| Id::try_from(v).ok())
            else {
                return Err("DWARF type offset overflow".into());
            };
            let parent = depth.checked_sub(1).map_or(0, |d| ancestors[d]);
            ancestors[depth] = key;
            while scopes.last().is_some_and(|(d, _)| *d >= meta.depth) {
                scopes.pop();
            }
            let callback_arg = matches!(
                meta.tag,
                g::DW_TAG_formal_parameter | g::DW_TAG_unspecified_parameters
            ) && matches!(graph.nodes.get(&parent), Some(Node::Callback { .. }));
            if !callback_arg
                && !matches!(
                    meta.tag,
                    g::DW_TAG_structure_type
                        | g::DW_TAG_class_type
                        | g::DW_TAG_union_type
                        | g::DW_TAG_namespace
                        | g::DW_TAG_enumeration_type
                        | g::DW_TAG_enumerator
                        | g::DW_TAG_member
                        | g::DW_TAG_inheritance
                        | g::DW_TAG_variant_part
                        | g::DW_TAG_pointer_type
                        | g::DW_TAG_subroutine_type
                        | g::DW_TAG_base_type
                        | g::DW_TAG_typedef
                        | g::DW_TAG_const_type
                        | g::DW_TAG_volatile_type
                        | g::DW_TAG_restrict_type
                        | g::DW_TAG_array_type
                        | g::DW_TAG_subrange_type
                )
            {
                continue;
            }
            // Do not stop midway through a declaration and present it as complete.
            if graph.full() || decoded >= MAX_NODES * 2 {
                for &id in &ancestors[..depth] {
                    if let Some(r) = graph.records.get_mut(&id) {
                        r.problem = Some("truncated by type budget");
                    }
                    if matches!(
                        graph.nodes.get(&id),
                        Some(Node::Array { .. } | Node::Callback { .. })
                    ) {
                        graph.nodes.remove(&id);
                    }
                }
                graph.notice(TRUNCATED.into());
                break 'units;
            }
            decoded += 1;
            let die = unit
                .decoded(meta.offset as usize)
                .ok_or("Invalid verified DWARF record")?;
            let name = || {
                die.attr_value(g::DW_AT_name)
                    .and_then(|v| encodings::name(&dwarf, &unit, v, MAX_NAME))
            };
            let qualified = || {
                let name = name().unwrap_or_default();
                if let Some((_, outer)) = scopes.last().filter(|_| !name.is_empty()) {
                    let text = format!("{outer}::{name}");
                    if text.len() <= MAX_NAME {
                        return text;
                    }
                }
                name
            };
            let target = || reference(&unit, offset, &die);
            let size = || number(&die, g::DW_AT_byte_size);
            let node = match meta.tag {
                g::DW_TAG_namespace => {
                    scopes.push((meta.depth, qualified()));
                    None
                }
                g::DW_TAG_structure_type
                | g::DW_TAG_class_type
                | g::DW_TAG_union_type
                | g::DW_TAG_enumeration_type => {
                    let tag = match meta.tag {
                        g::DW_TAG_class_type => Tag::Class,
                        g::DW_TAG_union_type => Tag::Union,
                        g::DW_TAG_enumeration_type => Tag::Enum,
                        _ => Tag::Struct,
                    };
                    let mut r = Record::new(qualified(), parent, tag);
                    if !r.name.is_empty() {
                        scopes.push((meta.depth, r.name.clone()));
                    }
                    r.size = size();
                    r.declaration = flag(&die, g::DW_AT_declaration);
                    r.alignment = number(&die, g::DW_AT_alignment);
                    if (die.attr_value(g::DW_AT_alignment).is_some() && r.alignment.is_none())
                        || !ordinary_storage(&die)
                    {
                        r.problem = Some("unsupported record alignment, byte order or stride");
                    }
                    if tag == Tag::Enum {
                        let signed = integer_sign(&die);
                        let underlying = target();
                        if (die.attr_value(g::DW_AT_type).is_some() && underlying.is_none())
                            || (die.attr_value(g::DW_AT_encoding).is_some() && signed.is_none())
                        {
                            r.problem = Some("invalid enum base reference or encoding");
                        }
                        enums.insert(
                            key,
                            PendingEnum {
                                base: underlying,
                                signed,
                                values: vec![],
                            },
                        );
                    }
                    graph.records.insert(key, r);
                    None
                }
                g::DW_TAG_variant_part => {
                    if let Some(r) = graph.records.get_mut(&parent) {
                        r.problem = Some("variant layout");
                    }
                    None
                }
                g::DW_TAG_member | g::DW_TAG_inheritance => {
                    if flag(&die, g::DW_AT_external) || flag(&die, g::DW_AT_declaration) {
                        continue;
                    }
                    if !graph.member_available() {
                        return Err(TRUNCATED.into());
                    }
                    if let Some(r) = graph.records.get_mut(&parent) {
                        if r.members.len() >= MAX_FIELDS {
                            r.problem = Some("too many fields");
                        } else if let Some(field) =
                            member(&die, name(), target(), r.tag == Tag::Union)
                        {
                            r.members.push(field);
                        } else {
                            r.problem =
                                Some("dynamic, missing or unsupported member location or type");
                        }
                    }
                    None
                }
                g::DW_TAG_enumerator => {
                    if !graph.member_available() {
                        return Err(TRUNCATED.into());
                    }
                    if let Some(r) = graph.records.get_mut(&parent)
                        && let Some(pending) = enums.get_mut(&parent)
                    {
                        if let (Some(name), Some(value)) =
                            (name(), die.attr_value(g::DW_AT_const_value))
                            && pending.values.len() < MAX_ENUM_VALUES
                        {
                            pending.values.push((name, value));
                        } else {
                            r.problem = Some("invalid or excessive enumerators");
                        }
                    }
                    None
                }
                g::DW_TAG_base_type => {
                    // The display type `char` alone does not say whether the
                    // producer used signed or unsigned plain characters.
                    let base = scalar(&die, size(), name().as_deref(), graph.abi);
                    if base.is_some() && integer_sign(&die) == Some(true) {
                        signed_bases.insert(key);
                    }
                    base.map(Node::Scalar)
                }
                g::DW_TAG_subroutine_type => callback(&unit, &die, graph.abi, target()),
                g::DW_TAG_formal_parameter | g::DW_TAG_unspecified_parameters => {
                    if !graph.member_available() {
                        return Err(TRUNCATED.into());
                    }
                    if let Some(Node::Callback { args, .. }) = graph.nodes.get_mut(&parent) {
                        if meta.tag == g::DW_TAG_formal_parameter
                            && args.len() < MAX_FUNCTION_PARAMETERS
                            && !flag(&die, g::DW_AT_artificial)
                            && !flag(&die, g::DW_AT_variable_parameter)
                            && !flag(&die, g::DW_AT_is_optional)
                            && let Some(to) = target()
                        {
                            args.push(to);
                        } else {
                            graph.nodes.remove(&parent);
                        }
                    }
                    None
                }
                g::DW_TAG_pointer_type => {
                    let width = graph.abi.organization().pointer_size();
                    if (die.attr_value(g::DW_AT_byte_size).is_some() && size() != Some(width))
                        || !ordinary_storage(&die)
                        || (die.attr_value(g::DW_AT_alignment).is_some()
                            && number(&die, g::DW_AT_alignment)
                                != Some(graph.abi.organization().pointer_alignment(width)))
                        || die.attr_value(g::DW_AT_address_class).is_some()
                        || (die.attr_value(g::DW_AT_type).is_some() && target().is_none())
                    {
                        None
                    } else {
                        Some(Node::Pointer(target()))
                    }
                }
                g::DW_TAG_typedef => {
                    if let (Some(to), Some(name)) = (target(), name()) {
                        aliases.entry(to).or_insert(name);
                    }
                    if die.attr_value(g::DW_AT_alignment).is_some() {
                        None
                    } else {
                        target().map(Node::Alias)
                    }
                }
                g::DW_TAG_const_type | g::DW_TAG_volatile_type | g::DW_TAG_restrict_type => {
                    target().map(Node::Alias)
                }
                g::DW_TAG_array_type => {
                    if !ordinary_storage(&die)
                        || die.attr_value(g::DW_AT_alignment).is_some()
                        || (die.attr_value(g::DW_AT_byte_size).is_some() && size().is_none())
                        || !matches!(
                            die.attr_value(g::DW_AT_ordering),
                            None | Some(g::AttributeValue::Ordering(g::DW_ORD_row_major))
                        )
                    {
                        None
                    } else {
                        target().map(|element| Node::Array {
                            element,
                            dimensions: vec![],
                            bytes: size(),
                        })
                    }
                }
                g::DW_TAG_subrange_type => {
                    if let Some(Node::Array { dimensions, .. }) = graph.nodes.get_mut(&parent) {
                        if let Some(count) = count(&die)
                            && dimensions.len() < MAX_TY_DEPTH
                        {
                            dimensions.push(Dimension::Count(count));
                        } else {
                            graph.nodes.remove(&parent);
                        }
                    }
                    None
                }
                _ => None,
            };
            if let Some(node) = node {
                graph.nodes.insert(key, node);
            }
        }
    }
    for (key, alias) in aliases {
        if let Some(r) = graph.records.get_mut(&key)
            && r.name.is_empty()
        {
            r.name = alias;
        }
    }
    for (key, pending) in enums {
        let Some(record) = graph.records.get_mut(&key) else {
            continue;
        };
        let underlying = pending.base.and_then(|mut key| {
            for _ in 0..=MAX_TY_DEPTH {
                match graph.nodes.get(&key)? {
                    Node::Alias(next) => key = *next,
                    Node::Scalar(b) if b.is_integer() => {
                        if b.size(graph.abi.organization()) != record.size {
                            return None;
                        }
                        return Some(signed_bases.contains(&key));
                    }
                    _ => return None,
                }
            }
            None
        });
        if (pending.base.is_none() || underlying.is_some())
            && let Some(signed) = pending.signed.or(underlying)
            && underlying.is_none_or(|n| n == signed)
            && let Some(size) = record.size
        {
            let values = pending
                .values
                .into_iter()
                .map(|(name, raw)| {
                    let value = enum_value(raw, signed, size)?;
                    Some(EnumValue { name, value })
                })
                .collect::<Option<Vec<_>>>();
            if let Some(values) = values {
                record.enumeration = Some((signed, values));
            } else {
                record.problem = Some("invalid enum value encoding");
            }
        } else {
            record.problem = Some("unknown or inconsistent enum underlying type");
        }
    }
    Ok(())
}

fn integer_sign(die: &Die<'_>) -> Option<bool> {
    match die.attr_value(g::DW_AT_encoding)? {
        g::AttributeValue::Encoding(g::DW_ATE_signed | g::DW_ATE_signed_char) => Some(true),
        g::AttributeValue::Encoding(g::DW_ATE_unsigned | g::DW_ATE_unsigned_char) => Some(false),
        _ => None,
    }
}

fn enum_value(raw: g::AttributeValue<R<'_>>, signed: bool, size: u32) -> Option<i64> {
    // The project stores the bit pattern of unsigned 64-bit enumerators.
    // Signed/unsigned LEB128 forms have explicit signs. A fixed form can
    // hold the full underlying representation or a shorter positive value.
    if !signed {
        return raw.udata_value().map(|n| n as i64);
    }
    let width = match raw {
        g::AttributeValue::Data1(_) => 1,
        g::AttributeValue::Data2(_) => 2,
        g::AttributeValue::Data4(_) => 4,
        _ => return raw.sdata_value(),
    };
    if width < size {
        i64::try_from(raw.udata_value()?).ok()
    } else {
        raw.sdata_value()
    }
}

fn callback(
    unit: &Unit<'_>,
    die: &Die<'_>,
    abi: crate::type_store::Abi,
    ret: Option<Id>,
) -> Option<Node> {
    // An unspecified parameter list in C is not a no-argument callback.
    let prototyped = match die.attr_value(g::DW_AT_prototyped) {
        Some(g::AttributeValue::Flag(true)) => true,
        None => matches!(
            unit.root().attr_value(g::DW_AT_language),
            Some(g::AttributeValue::Language(
                g::DW_LANG_C_plus_plus
                    | g::DW_LANG_C_plus_plus_03
                    | g::DW_LANG_C_plus_plus_11
                    | g::DW_LANG_C_plus_plus_14
                    | g::DW_LANG_C_plus_plus_17
                    | g::DW_LANG_C_plus_plus_20
            ))
        ),
        _ => false,
    };
    if !prototyped
        || (die.attr_value(g::DW_AT_type).is_some() && ret.is_none())
        || [
            g::DW_AT_object_pointer,
            g::DW_AT_abstract_origin,
            g::DW_AT_specification,
            g::DW_AT_address_class,
        ]
        .iter()
        .any(|&attribute| die.attr_value(attribute).is_some())
    {
        return None;
    }
    let cc = match die.attr_value(g::DW_AT_calling_convention) {
        None => g::DW_CC_normal,
        Some(g::AttributeValue::CallingConvention(cc)) => cc,
        _ => return None,
    };
    Node::callback(abi, cc, ret, Vec::new())
}

fn reference(unit: &Unit<'_>, offset: usize, die: &Die<'_>) -> Option<Id> {
    let off = match die.attr_value(g::DW_AT_type)? {
        g::AttributeValue::UnitRef(to) => {
            // Unit-relative references must not escape into an adjacent CU.
            unit.position(to.0)?;
            offset.checked_add(to.0)?
        }
        // Only certified DIE starts will ever be entered into the graph.
        g::AttributeValue::DebugInfoRef(to) => to.0,
        _ => return None,
    };
    off.try_into().ok()
}

fn number(die: &Die<'_>, attr: g::DwAt) -> Option<u32> {
    die.attr_value(attr)?.udata_value()?.try_into().ok()
}
fn flag(die: &Die<'_>, attr: g::DwAt) -> bool {
    matches!(die.attr_value(attr), Some(g::AttributeValue::Flag(true)))
}
fn has_stride(die: &Die<'_>) -> bool {
    [g::DW_AT_bit_stride, g::DW_AT_byte_stride]
        .iter()
        .any(|&a| die.attr_value(a).is_some())
}
fn native_order(die: &Die<'_>) -> bool {
    matches!(
        die.attr_value(g::DW_AT_endianity),
        None | Some(g::AttributeValue::Endianity(
            g::DW_END_default | g::DW_END_little
        ))
    )
}

// These values must be directly representable by the project's little-endian,
// byte-addressed types. Bitfield positions are checked separately on members.
fn ordinary_storage(die: &Die<'_>) -> bool {
    native_order(die)
        && !has_stride(die)
        && [
            g::DW_AT_bit_size,
            g::DW_AT_bit_offset,
            g::DW_AT_data_bit_offset,
        ]
        .iter()
        .all(|&attr| die.attr_value(attr).is_none())
}

fn count(die: &Die<'_>) -> Option<u32> {
    if has_stride(die)
        || (die.attr_value(g::DW_AT_lower_bound).is_some()
            && number(die, g::DW_AT_lower_bound) != Some(0))
    {
        return None;
    }
    if die.attr_value(g::DW_AT_count).is_some() {
        if die.attr_value(g::DW_AT_upper_bound).is_some() {
            return None;
        }
        number(die, g::DW_AT_count)
    } else {
        number(die, g::DW_AT_upper_bound)?.checked_add(1)
    }
}

fn member(die: &Die<'_>, name: Option<String>, ty: Option<Id>, union: bool) -> Option<Member> {
    if !native_order(die) || has_stride(die) {
        return None;
    }
    let base = die.tag() == g::DW_TAG_inheritance;
    if base
        && !matches!(
            die.attr_value(g::DW_AT_virtuality),
            None | Some(g::AttributeValue::Virtuality(g::DW_VIRTUALITY_none))
        )
    {
        return None;
    }
    let bits = match (
        die.attr_value(g::DW_AT_bit_size),
        die.attr_value(g::DW_AT_data_bit_offset),
        die.attr_value(g::DW_AT_bit_offset),
    ) {
        (None, None, None) => None,
        (Some(width), Some(start), None) => Some(Bits::Absolute {
            width: width.udata_value()?.try_into().ok()?,
            start: start.udata_value()?.try_into().ok()?,
        }),
        (Some(width), None, Some(high)) => Some(Bits::Legacy {
            width: width.udata_value()?.try_into().ok()?,
            high: high.udata_value()?.try_into().ok()?,
            bytes: match die.attr_value(g::DW_AT_byte_size) {
                None => None,
                Some(bytes) => Some(bytes.udata_value()?.try_into().ok()?),
            },
        }),
        _ => return None,
    };
    let location = die.attr_value(g::DW_AT_data_member_location);
    if (base && bits.is_some())
        || (matches!(bits, Some(Bits::Absolute { .. })) && location.is_some())
    {
        return None;
    }
    let offset = match location {
        None if union || matches!(bits, Some(Bits::Absolute { .. })) => 0,
        // The only supported location expression is a single constant
        // adjustment to the implicit object address. Never evaluate code.
        Some(g::AttributeValue::Exprloc(g::Expression(mut bytes))) => {
            if bytes.read_u8().ok()? != g::DW_OP_plus_uconst.0 {
                return None;
            }
            let value = encodings::leb(&mut bytes, false).ok()?.try_into().ok()?;
            if !bytes.is_empty() {
                return None;
            }
            value
        }
        Some(value) => value.udata_value()?.try_into().ok()?,
        _ => return None,
    };
    Some(Member {
        name: name.unwrap_or_default(),
        ty: ty?,
        offset,
        // The legacy bit offset has its own storage unit width.
        bytes: match die.attr_value(g::DW_AT_byte_size) {
            Some(bytes) if !matches!(bits, Some(Bits::Legacy { .. })) => {
                Some(bytes.udata_value()?.try_into().ok()?)
            }
            _ => None,
        },
        alignment: match die.attr_value(g::DW_AT_alignment) {
            None => None,
            Some(value) => Some(value.udata_value()?.try_into().ok()?),
        },
        bits,
        base,
    })
}

fn scalar(
    die: &Die<'_>,
    size: Option<u32>,
    name: Option<&str>,
    abi: crate::type_store::Abi,
) -> Option<B> {
    let g::AttributeValue::Encoding(encoding) = die.attr_value(g::DW_AT_encoding)? else {
        return None;
    };
    if !ordinary_storage(die) {
        return None;
    }
    let bytes = size?;
    let value = match (encoding, bytes) {
        (g::DW_ATE_boolean, 1) => B::Bool,
        (g::DW_ATE_signed_char | g::DW_ATE_unsigned_char, 1) if name == Some("char") => B::Char,
        (g::DW_ATE_signed_char, 1) => B::SChar,
        (g::DW_ATE_unsigned_char, 1) => B::UChar,
        (g::DW_ATE_signed, 1) => B::Int8,
        (g::DW_ATE_signed, 2) => B::Int16,
        (g::DW_ATE_signed, 4) => B::Int32,
        (g::DW_ATE_signed, 8) => B::Int64,
        (g::DW_ATE_unsigned | g::DW_ATE_UTF, 1) => B::UInt8,
        (g::DW_ATE_unsigned | g::DW_ATE_UTF, 2) => B::UInt16,
        (g::DW_ATE_unsigned | g::DW_ATE_UTF, 4) => B::UInt32,
        (g::DW_ATE_unsigned, 8) => B::UInt64,
        (g::DW_ATE_float, 4) => B::Float,
        (g::DW_ATE_float, 8) => B::Double,
        (g::DW_ATE_float, _) if name == Some("long double") => B::LongDouble,
        _ => return None,
    };
    let layout = value.layout(abi.organization())?;
    if die.attr_value(g::DW_AT_alignment).is_some()
        && number(die, g::DW_AT_alignment) != Some(layout.align)
    {
        return None;
    }
    (layout.size == bytes).then_some(value)
}
