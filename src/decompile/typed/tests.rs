use super::*;
use crate::{
    decompile::{PRINT_FAILURE, render, render_full},
    model::SectionInfo,
    semantic::{LocalRename, LocalStorage, TokenKind},
    type_store::{BuiltinId, Composite, Field, Kind, Ty, TypeRecord, history::ProjectTypes},
};
use std::sync::Arc;

const ABI: Abi = Abi::X64Gcc;
const ADDRESS: u64 = 0x1000;
const GLOBAL: u64 = 0x2000;

// Read two adjacent 32-bit fields through the first parameter and sum them.
const PAIR_READ: &[u8] = &[0x8b, 0x47, 0x04, 0x03, 0x07, 0xc3];

fn fixture(code: &[u8]) -> (Program, Vec<SectionInfo>) {
    let program = Program::from_raw_bytes(code.to_vec(), ABI.language(), ADDRESS).unwrap();
    let sections = vec![
        SectionInfo {
            arm_mode: None,
            name: ".text".into(),
            address: ADDRESS,
            file_offset: 0,
            file_size: code.len() as u64,
            size: code.len() as u64,
            executable: true,
        },
        SectionInfo {
            arm_mode: None,
            name: ".bss".into(),
            address: GLOBAL,
            file_offset: 0,
            file_size: 0,
            size: 256,
            executable: false,
        },
    ];
    (program, sections)
}

fn pair() -> TypeRecord {
    let word = Ty::builtin(BuiltinId::UInt32);
    TypeRecord::new(
        "Pair",
        Kind::Struct(Composite::packed(vec![
            Field::new("left", word.clone()),
            Field::new("right", word),
        ])),
    )
}

fn installed(program: &mut Program, local: LocalIdentity) -> Arc<AppliedTypes> {
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let id = edit.insert(pair())?;
            edit.set_local_type(local, Some(Ty::pointer(Ty::user(id))))
        })
        .unwrap();
    Arc::new(install_types(program, project.store(), ABI).unwrap())
}

#[test]
fn pointer_assignment_drives_fields_and_retains_identity_across_renames_and_reanalysis() {
    let (mut program, sections) = fixture(PAIR_READ);
    let (before, _, original) = render(&mut program, ADDRESS, &sections).unwrap();
    let target = original
        .locals
        .iter()
        .find(|v| v.identity.size == 8)
        .unwrap_or_else(|| panic!("{before}\n{original:?}"));
    let identity = target.identity.clone();
    let types = installed(&mut program, identity.clone());
    let rename = LocalRename {
        identity: identity.clone(),
        name: "record".into(),
    };
    for _ in 0..2 {
        let result = render_full(
            &mut program,
            ADDRESS,
            &sections,
            std::slice::from_ref(&rename),
            "",
            false,
            None,
            false,
            Some(types.clone()),
        )
        .unwrap();
        let text = &result.text;
        assert!(
            result.semantics.warnings.is_empty(),
            "{text}\n{:?}",
            result.semantics
        );
        assert!(
            text.contains("Pair *record")
                && text.contains("record->left")
                && text.contains("record->right"),
            "{text}"
        );
        let index = result
            .semantics
            .locals
            .iter()
            .position(|var| var.identity == identity)
            .unwrap();
        let tokens = result
            .semantics
            .tokens
            .iter()
            .filter(|t| matches!(t.kind, TokenKind::Local { local: Some(i) } if i == index));
        assert_eq!(tokens.count(), 3);
        assert!(!result.mappings.is_empty());
        crate::selection::validate_mappings(text, &result.mappings, &sections).unwrap();
        assert_eq!(render(&mut program, ADDRESS, &sections).unwrap().0, before);
    }
}

#[test]
fn a_manual_pointer_type_and_name_supersede_observed_field_widths() {
    use crate::type_store::Packing;
    // One byte and one dword read from the same pointer, with a gap.
    let (mut program, sections) = fixture(&[0x0f, 0xb6, 7, 3, 0x47, 4, 0xc3]);
    let (before, _, observed) = render(&mut program, ADDRESS, &sections).unwrap();
    let local = observed
        .recovery
        .iter()
        .find(|f| f.kind.field())
        .expect("inferred layout")
        .local;
    let identity = observed.locals[local].identity.clone();
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let mut layout = Composite::packed(vec![
                Field::new("active", Ty::builtin(BuiltinId::UInt8)),
                Field::new("count", Ty::builtin(BuiltinId::UInt32)),
            ]);
            layout.packing = Packing::Disabled;
            layout.size = 8;
            layout.fields[1].offset = 4;
            let id = edit.insert(TypeRecord::new("Reading", Kind::Struct(layout)))?;
            edit.set_local_type(identity.clone(), Some(Ty::pointer(Ty::user(id))))
        })
        .unwrap();
    let types = Arc::new(install_types(&mut program, project.store(), ABI).unwrap());
    let rename = LocalRename {
        identity: identity.clone(),
        name: "verified_reading".into(),
    };
    let result = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[rename],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert!(
        result.semantics.warnings.is_empty(),
        "{:?}",
        result.semantics.warnings
    );
    assert!(
        result.text.contains("Reading *verified_reading")
            && result.text.contains("verified_reading->active")
            && result.text.contains("verified_reading->count"),
        "{}",
        result.text
    );
    assert!(
        result
            .semantics
            .locals
            .iter()
            .any(|l| l.identity == identity && l.name == "verified_reading")
    );
    assert!(!result.semantics.recovery.iter().any(|f| f.kind.field()));
    crate::selection::validate_mappings(&result.text, &result.mappings, &sections).unwrap();
    let (restored, _, untyped) = render(&mut program, ADDRESS, &sections).unwrap();
    assert_eq!(restored, before);
    assert_eq!(untyped.recovery, observed.recovery);
}

#[test]
fn stack_typedef_drives_local_declaration_without_leaking_between_renders() {
    // A loop accumulating a sum in a stack slot at entry SP - 12.
    let (mut program, sections) = fixture(&[
        0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xec, 0xc7, 0x45, 0xfc, 0, 0, 0, 0, 0xeb, 0x0a, 0x8b,
        0x45, 0xec, 0x01, 0x45, 0xfc, 0x83, 0x6d, 0xec, 0x01, 0x83, 0x7d, 0xec, 0, 0x7f, 0xf0,
        0x8b, 0x45, 0xfc, 0x5d, 0xc3,
    ]);
    let before = render(&mut program, ADDRESS, &sections).unwrap();
    let identity = before
        .2
        .locals
        .iter()
        .find(|v| v.identity.storage == LocalStorage::Stack && v.identity.offset as i64 == -12)
        .expect("verified stack slot")
        .identity
        .clone();
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let id = edit.insert(TypeRecord::new(
                "Total",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))?;
            edit.set_local_type(identity.clone(), Some(Ty::user(id)))
        })
        .unwrap();
    let types = Arc::new(install_types(&mut program, project.store(), ABI).unwrap());
    let rename = LocalRename {
        identity,
        name: "sum".into(),
    };
    for _ in 0..2 {
        let result = render_full(
            &mut program,
            ADDRESS,
            &sections,
            std::slice::from_ref(&rename),
            "",
            false,
            None,
            false,
            Some(types.clone()),
        )
        .unwrap();
        assert!(
            result.semantics.warnings.is_empty(),
            "{}\n{:?}",
            result.text,
            result.semantics
        );
        assert!(
            result.text.contains("Total sum") && result.text.contains("return sum"),
            "{}",
            result.text
        );
        assert!(
            result
                .semantics
                .locals
                .iter()
                .any(|v| v.identity == rename.identity)
        );
        assert_eq!(render(&mut program, ADDRESS, &sections).unwrap(), before);
    }
}

#[test]
fn two_parameter_overlays_and_unrepresentable_memory_have_independent_results() {
    // pair->right + scale + pair->left
    let (mut program, sections) = fixture(&[0x8b, 0x47, 0x04, 0x01, 0xf0, 0x03, 0x07, 0xc3]);
    let before = render(&mut program, ADDRESS, &sections).unwrap();
    let parameter = |size| {
        before
            .2
            .locals
            .iter()
            .find(|v| v.identity.storage == LocalStorage::Register && v.identity.size == size)
            .unwrap_or_else(|| panic!("{}\n{:?}", before.0, before.2))
            .identity
            .clone()
    };
    let pointer = parameter(8);
    let scale = parameter(4);
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let pair = edit.insert(pair())?;
            let word = Ty::builtin(BuiltinId::UInt32);
            let factor = edit.insert(TypeRecord::new("Factor", Kind::typedef(word.clone())))?;
            let packed = edit.insert(TypeRecord::new(
                "Packed",
                Kind::Union(Composite::packed(vec![
                    Field::new("all", word.clone()),
                    Field::bitfield("low", word, 5),
                ])),
            ))?;
            edit.set_memory_type(GLOBAL, Some(Ty::user(packed)))?;
            edit.set_local_type(pointer.clone(), Some(Ty::pointer(Ty::user(pair))))?;
            edit.set_local_type(scale.clone(), Some(Ty::user(factor)))
        })
        .unwrap();
    let types = Arc::new(install_types(&mut program, project.store(), ABI).unwrap());
    let typed = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert!(
        typed.text.contains("Pair *")
            && typed.text.contains("->right")
            && typed.text.contains("->left")
            && typed.text.contains("Factor "),
        "{}",
        typed.text
    );
    for id in [pointer, scale] {
        assert!(typed.semantics.locals.iter().any(|v| v.identity == id));
    }
    assert_eq!(
        typed.semantics.warnings.len(),
        1,
        "{:?}",
        typed.semantics.warnings
    );
    assert!(typed.semantics.warnings[0].contains("union bitfields"));
    typed
        .semantics
        .validate(&typed.text, ADDRESS, &sections)
        .unwrap();
    assert_eq!(render(&mut program, ADDRESS, &sections).unwrap(), before);
}

#[test]
fn propagated_loop_local_does_not_offer_a_non_replayable_edit() {
    // Read the first field, then subtract the second while positive. The
    // signed temporary becomes unsigned when the engine sees Pair's fields.
    let (mut program, sections) = fixture(&[
        0x8b, 0x07, 0x85, 0xc0, 0x7e, 0x10, 0x8b, 0x57, 4, 0x0f, 0x1f, 0x80, 0, 0, 0, 0, 0x29,
        0xd0, 0x85, 0xc0, 0x7f, 0xfa, 0xc3,
    ]);
    let before = render(&mut program, ADDRESS, &sections).unwrap();
    assert_eq!(before.2.locals.len(), 2);
    let pointer = before
        .2
        .locals
        .iter()
        .find(|v| v.identity.size == 8)
        .unwrap()
        .identity
        .clone();
    let types = installed(&mut program, pointer.clone());
    let typed = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[LocalRename {
            identity: pointer.clone(),
            name: "record".into(),
        }],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert!(
        typed.text.contains("record->left") && typed.text.contains("record->right"),
        "{}",
        typed.text
    );
    assert!(typed.semantics.warnings.is_empty());
    assert_eq!(typed.semantics.locals.len(), 1);
    assert_eq!(typed.semantics.locals[0].identity, pointer);
    let unresolved = typed
        .semantics
        .tokens
        .iter()
        .filter(|t| matches!(t.kind, TokenKind::Local { local: None }))
        .count();
    assert!(unresolved >= 2, "{}", typed.text);
    assert_eq!(render(&mut program, ADDRESS, &sections).unwrap(), before);
}

#[test]
fn retyping_one_parameter_keeps_the_other_parameters_existing_rename() {
    // In pointer arithmetic the engine swaps the addition's operand order.
    // Both symbols come from the retained parameter group.
    let (mut program, sections) = fixture(&[
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0, 0x48, 0x8b, 0x55,
        0xf8, 0x48, 0x8b, 0x45, 0xf0, 0x48, 0x01, 0xd0, 0x5d, 0xc3,
    ]);
    let before = render(&mut program, ADDRESS, &sections).unwrap();
    let identity = |offset| {
        before
            .2
            .locals
            .iter()
            .find(|v| v.identity.offset == offset)
            .unwrap()
            .identity
            .clone()
    };
    let types = installed(&mut program, identity(56));
    let other = identity(48);
    let typed = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[LocalRename {
            identity: other.clone(),
            name: "addend".into(),
        }],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert!(
        typed.semantics.warnings.is_empty(),
        "{:?}",
        typed.semantics.warnings
    );
    assert!(
        typed
            .semantics
            .locals
            .iter()
            .any(|v| v.identity == other && v.name == "addend")
    );
    assert!(
        typed.text.contains("Pair *") && typed.text.matches("addend").count() == 2,
        "{}",
        typed.text
    );
    assert_eq!(render(&mut program, ADDRESS, &sections).unwrap(), before);
}

#[test]
fn stale_storage_does_not_match_by_size_or_offset() {
    let (mut program, sections) = fixture(PAIR_READ);
    let (before, _, original) = render(&mut program, ADDRESS, &sections).unwrap();
    let mut id = original
        .locals
        .iter()
        .find(|v| v.identity.size == 8)
        .unwrap()
        .identity
        .clone();
    id.verification = "f".repeat(64);
    let types = installed(&mut program, id);
    let after = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert_eq!(after.text, before);
    assert!(
        after
            .semantics
            .warnings
            .iter()
            .any(|s| s.contains("incompatible identity"))
    );
}

#[test]
fn printer_failure_restores_parameter_types_and_input_locks() {
    let (mut program, sections) = fixture(PAIR_READ);
    let (before, _, original) = render(&mut program, ADDRESS, &sections).unwrap();
    let id = original
        .locals
        .iter()
        .find(|v| v.identity.storage == LocalStorage::Register && v.identity.size == 8)
        .unwrap()
        .identity
        .clone();
    let types = installed(&mut program, id);
    for failure in [1, 2] {
        PRINT_FAILURE.set(failure);
        assert!(
            render_full(
                &mut program,
                ADDRESS,
                &sections,
                &[],
                "",
                false,
                None,
                false,
                Some(types.clone())
            )
            .is_err()
        );
        assert_eq!(PRINT_FAILURE.get(), 0);
        let (text, _, actual) = render(&mut program, ADDRESS, &sections).unwrap();
        assert_eq!(text, before);
        assert_eq!(actual, original);
    }
}

#[test]
fn untyped_global_can_be_selected_before_any_assignment() {
    // RIP-relative byte load at 0x1000 + 7 + 0xff9 = 0x2000.
    for name in [Some("état"), None] {
        let (mut program, sections) = fixture(&[0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0, 0, 0xc3]);
        if let Some(name) = name {
            program.set_data_name(GLOBAL, name).unwrap();
        }
        let (text, _, semantics) = render(&mut program, ADDRESS, &sections).unwrap();
        assert_eq!(semantics.globals.len(), 1, "{text}\n{semantics:?}");
        let token = semantics.globals[0];
        assert_eq!(token.address, GLOBAL);
        assert_eq!(semantics.global_at(token.start), Some(&token));
        if let Some(name) = name {
            assert_eq!(&text[token.start..token.end], name);
        }
    }
}

#[test]
fn read_modify_write_and_return_link_every_copy_of_the_same_global() {
    // Load a word, xor with the first parameter, store it, then read it
    // again. The printer can use a register instance for the write/result.
    let (mut program, sections) = fixture(&[
        0x8b, 0x05, 0xfa, 0x0f, 0, 0, // mov eax, [0x2000]
        0x31, 0xf8, // xor eax, edi
        0x89, 0x05, 0xf2, 0x0f, 0, 0, // mov [0x2000], eax
        0x8b, 0x05, 0xec, 0x0f, 0, 0, // mov eax, [0x2000]
        0xc3,
    ]);
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let cell = edit.insert(TypeRecord::new(
                "WordCell",
                Kind::Struct(Composite::packed(vec![Field::new(
                    "payload",
                    Ty::builtin(BuiltinId::UInt32),
                )])),
            ))?;
            edit.set_memory_type(GLOBAL, Some(Ty::user(cell)))
        })
        .unwrap();
    let types = install_types(&mut program, project.store(), ABI).unwrap();
    assert!(types.warnings().is_empty());
    let (text, _, semantics) = render(&mut program, ADDRESS, &sections).unwrap();
    let expected: Vec<_> = text
        .match_indices("DAT_00002000.payload")
        .map(|(start, _)| crate::semantic::GlobalToken {
            start,
            end: start + "DAT_00002000".len(),
            address: GLOBAL,
        })
        .collect();
    assert_eq!(expected.len(), 3, "{text}");
    assert_eq!(semantics.globals, expected, "{text}");
}

#[test]
fn typed_global_member_is_recovered_by_the_engine_before_printing() {
    // RIP-relative load at 0x1000 + 6 + 0xffe = 0x2004.
    let (mut program, sections) = fixture(&[0x8b, 0x05, 0xfe, 0x0f, 0, 0, 0xc3]);
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let id = edit.insert(pair())?;
            edit.set_memory_type(GLOBAL, Some(Ty::user(id)))
        })
        .unwrap();
    project
        .store()
        .validate_assignments("x86-64", &sections)
        .unwrap();
    let types = install_types(&mut program, project.store(), ABI).unwrap();
    assert!(types.warnings().is_empty(), "{:?}", types.warnings());
    let (text, mappings, semantics) = render(&mut program, ADDRESS, &sections).unwrap();
    assert!(text.contains("DAT_00002000.right"), "{text}");
    let start = text.find("DAT_00002000").unwrap();
    let token = semantics.global_at(start).unwrap();
    assert_eq!(token.address, GLOBAL);
    assert_eq!(&text[token.start..token.end], "DAT_00002000");
    assert!(semantics.global_at(text.find("right").unwrap()).is_none());
    crate::selection::validate_mappings(&text, &mappings, &sections).unwrap();

    // The symbol's base is in range in both images, but the full object
    // must be mapped in a single data section for the link to be offered.
    for (size, executable) in [(4, false), (256, true)] {
        let mut sections = sections.clone();
        sections[1].size = size;
        sections[1].executable = executable;
        let (again, _, semantics) = render(&mut program, ADDRESS, &sections).unwrap();
        assert_eq!(again, text);
        assert!(semantics.globals.is_empty());
    }
}

#[test]
fn parameter_overlay_leaves_the_explicit_function_signature_intact() {
    use crate::signatures::{
        self, FunctionSignature, SignatureBase, SignatureParameter, SignatureType,
    };
    let (mut program, sections) = fixture(PAIR_READ);
    render(&mut program, ADDRESS, &sections).unwrap();
    let signature = FunctionSignature {
        convention: Default::default(),
        arguments: Default::default(),
        type_context: String::new(),
        function: ADDRESS,
        engine: signatures::SIGNATURE_FINGERPRINT.into(),
        abi: ABI.language().into(),
        return_type: SignatureType {
            base: SignatureBase::U32,
            pointer_depth: 0,
        },
        parameters: vec![SignatureParameter {
            name: "input".into(),
            ty: SignatureType {
                base: SignatureBase::U32,
                pointer_depth: 1,
            },
        }],
    };
    let signatures = [signature];
    signatures::apply(&mut program, &signatures, ABI.language()).unwrap();
    let context = signatures::state_digest(&signatures);
    let plain = |program: &mut Program| {
        crate::decompile::render_with_context(program, ADDRESS, &sections, &[], &context, true)
            .unwrap()
    };
    let before = plain(&mut program);
    let param = before
        .2
        .locals
        .iter()
        .find(|v| v.signature_parameter == Some(0))
        .expect("verified parameter");
    let types = installed(&mut program, param.identity.clone());
    let typed = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[],
        &context,
        true,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert!(
        typed.text.contains("Pair *input") && typed.text.contains("input->right"),
        "{} {:?}",
        typed.text,
        typed.semantics.warnings
    );
    assert_eq!(typed.semantics.prototype, before.2.prototype);
    assert_eq!(plain(&mut program), before);
}

#[test]
fn recursive_pointer_and_manual_field_offsets_survive_factory_import() {
    use crate::type_store::Packing;
    let (mut program, _) = fixture(PAIR_READ);
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let node = edit.store().next_type_id();
            let mut c = Composite::packed(vec![
                Field::new("tag", Ty::builtin(BuiltinId::UInt8)),
                Field::new("next", Ty::pointer(Ty::user(node))),
            ]);
            c.size = 12;
            c.packing = Packing::Disabled;
            c.fields[1].offset = 4;
            let id = edit.insert(TypeRecord::new("Node", Kind::Struct(c)))?;
            edit.set_memory_type(GLOBAL, Some(Ty::array(Ty::user(id), 2)))
        })
        .unwrap();
    let applied = install_types(&mut program, project.store(), ABI).unwrap();
    assert!(applied.warnings().is_empty(), "{:?}", applied.warnings());
    let arch = program.architecture();
    let addr = Address::new(arch.manager.get_default_data_space().unwrap(), GLOBAL);
    let db = arch.symboltab_ref().unwrap();
    let entry = db.entry(
        db.scope_find_addr(db.get_global_scope().unwrap(), &addr, &Address::invalid())
            .unwrap(),
    );
    let factory = arch.types.as_deref().unwrap();
    let array = factory.get(db.symbol(entry.symbol).tp.unwrap());
    assert_eq!(array.get_size(), 24);
    let node = array.get_base();
    let fields = factory.get(node).get_fields();
    assert_eq!((fields[0].name.as_str(), fields[0].offset), ("tag", 0));
    assert_eq!((fields[1].name.as_str(), fields[1].offset), ("next", 4));
    assert_eq!(factory.get(fields[1].tp).get_ptr_to(), node);
}

#[test]
fn recursive_typedef_can_be_the_first_imported_type() {
    use crate::type_store::TypeId;
    let (mut program, _) = fixture(PAIR_READ);
    let mut store = TypeStore::new();
    let alias = store
        .insert(TypeRecord::new("List", Kind::typedef(Ty::user(TypeId(2)))))
        .unwrap();
    store
        .insert(TypeRecord::new(
            "ListNode",
            Kind::Struct(Composite::packed(vec![
                Field::new("next", Ty::pointer(Ty::user(alias))),
                Field::new("value", Ty::builtin(BuiltinId::UInt32)),
            ])),
        ))
        .unwrap();
    let arch = program.architecture();
    let id = registry::Registry::new(&store, ABI)
        .object(arch, &Ty::user(alias))
        .unwrap();
    let types = arch.types.as_deref().unwrap();
    let list = types.get(id);
    assert_eq!(list.get_name(), "List");
    assert_eq!(list.get_fields().len(), 2);
    assert_eq!(types.get(list.get_fields()[0].tp).get_ptr_to(), id);
}

#[test]
fn failed_recursive_tag_invalidates_its_alias_and_enclosing_record_only() {
    use crate::type_store::TypeId;

    let (mut program, _) = fixture(PAIR_READ);
    let mut store = TypeStore::new();
    let pair = store.insert(pair()).unwrap();
    let bad = store
        .insert(TypeRecord::new(
            "Unsupported",
            Kind::Union(Composite::packed(vec![Field::bitfield(
                "flag",
                Ty::builtin(BuiltinId::UInt32),
                1,
            )])),
        ))
        .unwrap();
    // Link and List are imported against Node's provisional tag. Pair
    // is complete independently, before the unsupported field is reached.
    let node = store.next_type_id();
    let link = TypeId(node.0 + 1);
    let list = TypeId(node.0 + 2);
    store
        .insert(TypeRecord::new(
            "Node",
            Kind::Struct(Composite::packed(vec![
                Field::new("data", Ty::user(pair)),
                Field::new("link", Ty::user(link)),
                Field::new("bad", Ty::user(bad)),
            ])),
        ))
        .unwrap();
    store
        .insert(TypeRecord::new(
            "Link",
            Kind::Struct(Composite::packed(vec![Field::new(
                "next",
                Ty::pointer(Ty::user(list)),
            )])),
        ))
        .unwrap();
    store
        .insert(TypeRecord::new("List", Kind::typedef(Ty::user(node))))
        .unwrap();
    store.validate(ABI).unwrap();
    let arch = program.architecture();
    let mut registry = registry::Registry::new(&store, ABI);
    let reason = registry.object(arch, &Ty::user(node)).unwrap_err();
    assert!(reason.contains("union bitfields"), "{reason}");
    assert!(registry.object(arch, &Ty::user(list)).is_err());
    assert!(registry.object(arch, &Ty::user(link)).is_err());
    let id = registry.object(arch, &Ty::user(pair)).unwrap();
    assert_eq!(arch.types_mut().unwrap().get(id).get_fields().len(), 2);
}

#[test]
fn undefined_scalars_stay_unlocked_but_work_as_members_elements_and_pointees() {
    let (mut program, sections) = fixture(PAIR_READ);
    let (text, _, original) = render(&mut program, ADDRESS, &sections).unwrap();
    let parameter = original
        .locals
        .iter()
        .find(|v| v.identity.size == 8)
        .unwrap()
        .identity
        .clone();
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let raw = edit.insert(TypeRecord::new(
                "RawWord",
                Kind::typedef(Ty::builtin(BuiltinId::Undefined4)),
            ))?;
            let cell = edit.insert(TypeRecord::new(
                "Cell",
                Kind::Struct(Composite::packed(vec![Field::new("raw", Ty::user(raw))])),
            ))?;
            edit.set_local_type(parameter, Some(Ty::builtin(BuiltinId::Undefined8)))?;
            edit.set_memory_type(GLOBAL, Some(Ty::user(raw)))?;
            edit.set_memory_type(GLOBAL + 8, Some(Ty::user(cell)))?;
            edit.set_memory_type(GLOBAL + 16, Some(Ty::array(Ty::user(raw), 2)))?;
            edit.set_memory_type(GLOBAL + 24, Some(Ty::pointer(Ty::user(raw))))
        })
        .unwrap();
    let types = Arc::new(install_types(&mut program, project.store(), ABI).unwrap());
    assert_eq!(types.warnings().len(), 1);
    let arch = program.architecture();
    let space = arch.manager.get_default_data_space().unwrap();
    let db = arch.symboltab_ref().unwrap();
    let scope = db.get_global_scope().unwrap();
    let symbol = |offset| {
        let addr = Address::new(space.clone(), offset);
        db.scope_find_addr(scope, &addr, &Address::invalid())
            .map(|id| db.symbol(db.entry(id).symbol))
    };
    assert!(symbol(GLOBAL).is_none());
    for offset in [8, 16, 24] {
        let sym = symbol(GLOBAL + offset).unwrap();
        assert!(sym.is_type_locked() && !sym.is_size_type_locked());
    }
    let rendered = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &[],
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert_eq!(rendered.text, text);
    assert_eq!(rendered.semantics.locals, original.locals);
    assert_eq!(rendered.semantics.warnings.len(), 2);
    assert!(
        rendered
            .semantics
            .warnings
            .iter()
            .all(|w| w.contains("size hints"))
    );
}

#[test]
fn exact_global_with_an_alias_or_interior_symbol_stays_untouched() {
    use ghidra_decompiler::types::TypeMetatype;

    for (offset, size) in [(GLOBAL, 8), (GLOBAL + 4, 4)] {
        let (mut program, _) = fixture(PAIR_READ);
        let arch = program.architecture();
        let space = arch.manager.get_default_data_space().unwrap();
        let scope = arch.symboltab_ref().unwrap().get_global_scope().unwrap();
        let mut insert = |name: &str, address, size| {
            let ty = arch
                .types_mut()
                .unwrap()
                .get_base(size, TypeMetatype::Uint)
                .unwrap();
            let entry = Database::scope_add_symbol_at(
                arch,
                scope,
                name,
                Some(ty),
                &Address::new(space.clone(), address),
                &Address::invalid(),
            )
            .unwrap();
            (arch.symboltab_ref().unwrap().entry(entry).symbol, ty)
        };
        let original = insert("whole_word", GLOBAL, 8);
        let other = insert("overlap", offset, size);
        let mut project = ProjectTypes::default();
        project
            .commit(ABI, |edit| {
                let id = edit.insert(pair())?;
                edit.set_memory_type(GLOBAL, Some(Ty::user(id)))
            })
            .unwrap();
        let applied = install_types(&mut program, project.store(), ABI).unwrap();
        assert!(applied.warnings().iter().any(|w| w.contains("conflicts")));
        let db = program.architecture().symboltab_ref().unwrap();
        for (id, ty) in [original, other] {
            assert_eq!(db.symbol(id).tp, Some(ty));
            assert!(!db.symbol(id).is_type_locked());
            assert!(crate::decompile::globals::unique_span(db, &space, id).is_none());
        }
    }
}

#[test]
fn conflicting_memory_does_not_replace_a_smaller_existing_symbol() {
    let (mut program, _) = fixture(PAIR_READ);
    program.set_data_name(GLOBAL, "existing_label").unwrap();
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            let id = edit.insert(pair())?;
            edit.set_memory_type(GLOBAL, Some(Ty::user(id)))
        })
        .unwrap();
    let applied = install_types(&mut program, project.store(), ABI).unwrap();
    assert!(
        applied
            .warnings()
            .iter()
            .any(|s| s.contains("0x2000") && s.contains("conflicts"))
    );
    let arch = program.architecture();
    let addr = Address::new(arch.manager.get_default_data_space().unwrap(), GLOBAL);
    let db = arch.symboltab_ref().unwrap();
    let entry = db.entry(
        db.scope_find_addr(db.get_global_scope().unwrap(), &addr, &Address::invalid())
            .unwrap(),
    );
    assert_eq!(entry.size, 1);
    assert_eq!(db.symbol(entry.symbol).name, "existing_label");
}

#[test]
fn comparison_bounds_shared_alternatives_without_expanding_ordinary_arrays() {
    let (mut program, _) = fixture(PAIR_READ);
    let mut store = TypeStore::new();
    let mut view = Ty::builtin(BuiltinId::UInt32);
    for level in 0..4 {
        let fields = (0..20)
            .map(|i| Field::new(&format!("item_{i}"), view.clone()))
            .collect();
        let id = store
            .insert(TypeRecord::new(
                &format!("Layer{level}"),
                Kind::Union(Composite::packed(fields)),
            ))
            .unwrap();
        view = Ty::user(id);
    }
    let buffer = store
        .insert(TypeRecord::new(
            "Buffer",
            Kind::Struct(Composite::packed(vec![Field::new(
                "bytes",
                Ty::array(Ty::builtin(BuiltinId::UInt8), 100_000),
            )])),
        ))
        .unwrap();
    store.validate(ABI).unwrap();
    // Eighty field declarations would require comparing 160,000
    // leaves, despite occupying just one word of mapped storage.
    assert_eq!(store.assignment_layout(ABI, &view).unwrap().size, 4);
    let arch = program.architecture();
    let mut registry = registry::Registry::new(&store, ABI);
    let reason = registry.assignment(arch, &view).unwrap_err();
    assert!(reason.contains("aggregate comparison"), "{reason}");
    let id = registry.assignment(arch, &Ty::user(buffer)).unwrap();
    assert_eq!(arch.types_mut().unwrap().get(id).get_size(), 100_000);
}

#[test]
fn callback_abi_bounds_shared_union_arrays_but_stops_at_pointers() {
    use crate::type_store::{Convention, FunctionShape, Param};

    let (mut program, _) = fixture(PAIR_READ);
    let mut store = TypeStore::new();
    let mut view = Ty::builtin(BuiltinId::UInt8);
    for level in 0..12 {
        let fields = vec![
            Field::new("first", view.clone()),
            Field::new("second", view),
        ];
        view = Ty::user(
            store
                .insert(TypeRecord::new(
                    &format!("View{level}"),
                    Kind::Union(Composite::packed(fields)),
                ))
                .unwrap(),
        );
    }
    // Each one-byte view accounts for 8,191 visits. The two arrays
    // share the same definition and storage, but ABI classification
    // expands all sixteen uses before combining the alternatives.
    let array = Ty::array(view, 8);
    let views = store
        .insert(TypeRecord::new(
            "Views",
            Kind::Union(Composite::packed(vec![
                Field::new("left", array.clone()),
                Field::new("right", array),
            ])),
        ))
        .unwrap();
    let alias = store
        .insert(TypeRecord::new("Packet", Kind::typedef(Ty::user(views))))
        .unwrap();
    store.validate(ABI).unwrap();
    let packet = Ty::user(alias);
    assert_eq!(store.assignment_layout(ABI, &packet).unwrap().size, 8);
    let callback = |ret, ty| {
        Ty::pointer(Ty::Function(Box::new(FunctionShape {
            ret,
            params: vec![Param {
                name: "item".into(),
                ty,
            }],
            varargs: false,
            convention: Convention::Default,
        })))
    };
    let word = Ty::builtin(BuiltinId::UInt32);
    let arch = program.architecture();
    let mut registry = registry::Registry::new(&store, ABI);
    for ty in [
        callback(word.clone(), packet.clone()),
        callback(packet.clone(), word.clone()),
    ] {
        let reason = registry.assignment(arch, &ty).unwrap_err();
        assert!(reason.contains("callback ABI expansion"), "{reason}");
    }
    let indirect = callback(word, Ty::pointer(packet));
    assert!(registry.assignment(arch, &indirect).is_ok());
}

#[test]
fn factory_preserves_abi_widths_bit_positions_and_callback_members() {
    use crate::type_store::{Convention, EnumValue, FunctionShape, Param};
    let mut store = TypeStore::new();
    let status = store
        .insert(TypeRecord::new(
            "Status",
            Kind::Enum {
                size: 4,
                signed: true,
                values: vec![EnumValue {
                    name: "Error".into(),
                    value: -1,
                }],
            },
        ))
        .unwrap();
    let shape = FunctionShape {
        ret: Ty::user(status),
        params: vec![Param {
            name: "count".into(),
            ty: Ty::builtin(BuiltinId::UInt32),
        }],
        varargs: false,
        convention: Convention::Default,
    };
    let callback = store
        .insert(TypeRecord::new(
            "Callback",
            Kind::FunctionDef(shape.clone()),
        ))
        .unwrap();
    let id = store
        .insert(TypeRecord::new(
            "Config",
            Kind::Struct(Composite::packed(vec![
                Field::bitfield("count", Ty::builtin(BuiltinId::UInt32), 3),
                Field::bitfield("mode", Ty::builtin(BuiltinId::UInt32), 5),
                Field::new("on_start", Ty::pointer(Ty::user(callback))),
                Field::new("on_stop", Ty::pointer(Ty::Function(Box::new(shape)))),
            ])),
        ))
        .unwrap();
    for abi in Abi::ALL {
        let mut program = Program::from_raw_bytes(vec![0; 4], abi.language(), ADDRESS).unwrap();
        let arch = program.architecture();
        let mut registry = registry::Registry::new(&store, abi);
        for builtin in BuiltinId::ALL {
            if let Some(size) = builtin.size(abi.organization()) {
                let tp = registry
                    .object(arch, &Ty::builtin(builtin))
                    .unwrap_or_else(|e| panic!("{abi:?}: {builtin:?}: {e}"));
                assert_eq!(arch.types_mut().unwrap().get(tp).get_size(), size as i32);
            }
        }
        let config = registry.object(arch, &Ty::user(id)).unwrap();
        let factory = arch.types.as_deref().unwrap();
        let dt = factory.get(config);
        assert_eq!(dt.num_bit_fields(), 2);
        assert_eq!(dt.get_bit_field(1).bits.least_sig_bit, 3);
        for field in dt.get_fields() {
            let pointer = factory.get(field.tp);
            assert_eq!(pointer.get_size(), abi.organization().pointer_size() as i32);
            assert!(factory.get(pointer.get_ptr_to()).get_prototype().is_some());
        }
    }
}

#[test]
fn combined_stale_renames_and_types_preserve_a_valid_bounded_result() {
    let (mut program, sections) = fixture(PAIR_READ);
    let (before, _, original) = render(&mut program, ADDRESS, &sections).unwrap();
    let id = original
        .locals
        .iter()
        .find(|v| v.identity.size == 8)
        .unwrap()
        .identity
        .clone();
    let mut project = ProjectTypes::default();
    let mut renames = Vec::new();
    project
        .commit(ABI, |edit| {
            for i in 0..crate::semantic::MAX_FUNCTION_RENAMES {
                let mut stale = id.clone();
                stale.verification = format!("{i:064x}");
                edit.set_local_type(stale.clone(), Some(Ty::builtin(BuiltinId::UInt64)))?;
                renames.push(LocalRename {
                    identity: stale,
                    name: format!("stale_{i}"),
                });
            }
            Ok(())
        })
        .unwrap();
    let types = Arc::new(install_types(&mut program, project.store(), ABI).unwrap());
    let result = render_full(
        &mut program,
        ADDRESS,
        &sections,
        &renames,
        "",
        false,
        None,
        false,
        Some(types),
    )
    .unwrap();
    assert_eq!(result.text, before);
    assert_eq!(
        result.semantics.warnings.len(),
        crate::semantic::MAX_FUNCTION_RENAMES
    );
    assert!(result.semantics.warnings.last().unwrap().contains("more"));
}
