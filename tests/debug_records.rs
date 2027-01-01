//! Original C++ declarations through the production worker. The Windows
//! script supplies PE, PDB, Mach-O and ELF fixtures. Linux x86-64 builds
//! the same declarations with GCC to cover another DWARF producer.
#![cfg(any(windows, target_os = "linux"))]

#[allow(dead_code)]
mod common;
#[path = "support/debug_image.rs"]
mod debug_image;
#[path = "support/mixed_debug_pe.rs"]
mod mixed_debug_pe;

use ghidra_rust::{
    client::{WorkerClient, WorkerEvent},
    debug_info::{
        DebugFormat, DebugStatus, DebugSummary,
        recovery::{Binding, Source},
    },
    model::{BinaryInfo, Request, Response},
    project::ProjectData,
    session::Session,
    type_library::{Catalog, Decision},
    type_store::{
        Abi, BuiltinId, CategoryId, Composite, Kind, OpaqueTag, Ty, TypeRecord, TypeRef,
        sources::SourceKind,
    },
};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn fixture(key: &str) -> Option<PathBuf> {
    let Some(path) = std::env::var_os(key) else {
        eprintln!("Set {key} to the original compiled debug fixture to enable this test");
        return None;
    };
    let path = PathBuf::from(path);
    assert!(
        path.is_file(),
        "Missing {key} fixture at {}",
        path.display()
    );
    Some(path)
}

fn request(client: &mut WorkerClient, request: Request) -> Response {
    let id = client.send(request).unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match client.poll() {
            Some(WorkerEvent::Reply(reply)) => {
                assert_eq!(reply.id, id);
                if !matches!(reply.response, Response::Progress { .. }) {
                    return reply.response;
                }
            }
            Some(WorkerEvent::Failed(error)) => panic!("Worker failed: {error}"),
            None if Instant::now() >= deadline => panic!("Debug reader timed out"),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn open(path: &Path, source: Option<&Path>) -> (WorkerClient, BinaryInfo, Option<DebugSummary>) {
    let mut client = WorkerClient::start_using_executable_and_debug(
        eframe::egui::Context::default(),
        path,
        Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        source,
    )
    .unwrap();
    let reply = request(
        &mut client,
        Request::Open {
            loader: Default::default(),
            path: path.to_string_lossy().into_owned(),
            debug: Default::default(),
        },
    );
    let Response::Opened { info, debug, .. } = reply else {
        panic!("Open failed: {reply:?}");
    };
    (client, info, debug)
}

fn project(info: BinaryInfo, debug: DebugSummary) -> ProjectData {
    ProjectData {
        definitions: Default::default(),
        types: Default::default(),
        debug_source: debug.source,
        debug_state: debug.state,
        use_debug_info: true,
        debug_skip: vec![],
        session: Session::new(info.sha256.clone()),
        info,
        view: None,
        decompiled: None,
        mappings: vec![],
        semantics: Default::default(),
        strings: vec![],
        strings_truncated: false,
        crypto: vec![],
        crypto_truncated: false,
        selected_address: None,
        discovery: None,
        function_results: vec![],
    }
}

const ROOT: CategoryId = CategoryId::ROOT;
fn row<'a>(catalog: &'a Catalog, name: &str) -> &'a TypeRecord {
    catalog.store().find(ROOT, name).unwrap_or_else(|| {
        panic!(
            "No {name}. Candidates {:?}, diagnostics {:?}",
            catalog
                .store()
                .records()
                .map(|r| &r.name)
                .collect::<Vec<_>>(),
            catalog.diagnostics()
        )
    })
}

fn structure<'a>(catalog: &'a Catalog, name: &str) -> &'a Composite {
    let r = row(catalog, name);
    let Kind::Struct(c) = &r.kind else {
        panic!("Incomplete {name}: {r:?}. {:?}", catalog.diagnostics());
    };
    c
}

fn check_layout(catalog: &Catalog) {
    let packet = structure(catalog, "Packet");
    let pointer = catalog.abi().organization().pointer_size();
    let size = if pointer == 4 { 36 } else { 40 };
    assert_eq!(packet.size, size);
    assert_eq!(
        packet
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.offset))
            .collect::<Vec<_>>(),
        [
            ("marker", 0),
            ("mode", 2),
            ("value", 4),
            ("point", 8),
            ("flags", 12),
            ("head", 16),
            ("bytes", 16 + pointer)
        ]
    );
    assert_eq!(
        packet.fields[5].ty,
        Ty::pointer(Ty::user(row(catalog, "Link").id))
    );
    let Ty::Array { count: 3, element } = &packet.fields[6].ty else {
        panic!("Expected byte rows")
    };
    assert!(matches!(**element, Ty::Array { count: 5, .. }));
    let link = structure(catalog, "Link");
    assert_eq!(link.size, 3 * pointer);
    assert_eq!(link.fields[1].ty, packet.fields[5].ty);
    assert_eq!(
        link.fields[2].ty,
        Ty::pointer(Ty::user(row(catalog, "Queue").id))
    );
    assert_eq!(
        structure(catalog, "Queue").fields[0].ty,
        packet.fields[5].ty
    );
    let coordinates = structure(catalog, "Coordinates");
    assert_eq!(coordinates.fields.len(), 2);
    assert_eq!(coordinates.fields[1].name, "y");
    assert_eq!(coordinates.fields[1].offset, 2);
    assert!(matches!(row(catalog, "Value").kind, Kind::Union(_)));
    assert!(
        matches!(&row(catalog, "Mode").kind, Kind::Enum {size:2, signed:false, values} if values[1].value == 257)
    );
    let flags = structure(catalog, "Flags");
    assert_eq!(
        flags
            .fields
            .iter()
            .map(|f| {
                let b = f.bits.unwrap();
                (f.offset, b.first, b.width)
            })
            .collect::<Vec<_>>(),
        [(0, 0, 1), (0, 1, 11), (1, 4, 4)]
    );
    let packed = structure(catalog, "Packed");
    assert_eq!(packed.size, 5);
    assert_eq!(packed.fields[1].offset, 1);
    let envelope = structure(catalog, "Envelope");
    assert_eq!(envelope.fields[0].ty, Ty::user(row(catalog, "Header").id));
    assert_eq!(envelope.fields[1].offset, pointer);
    let layout = catalog
        .store()
        .layouts(catalog.abi())
        .record(TypeRef::User(row(catalog, "Packet").id))
        .unwrap();
    assert_eq!(layout.layout.size, size);
    assert_eq!(layout.layout.align, pointer);
}

fn check_callbacks(catalog: &Catalog, mut data: ProjectData) {
    use ghidra_rust::type_store::{Convention, Field, FunctionShape};
    fn signature(field: &Field) -> &FunctionShape {
        let Ty::Pointer { to, .. } = &field.ty else {
            panic!("Expected a function pointer: {field:?}");
        };
        let Ty::Function(shape) = to.as_ref() else {
            panic!("Expected a function: {field:?}");
        };
        shape
    }

    let dispatcher = row(catalog, "Dispatcher");
    let callbacks = structure(catalog, "Dispatcher");
    let pointer = catalog.abi().organization().pointer_size();
    assert_eq!(callbacks.size, 2 * pointer);
    assert_eq!(callbacks.fields.len(), 2);
    assert_eq!(callbacks.fields[1].offset, pointer);
    let apply = signature(&callbacks.fields[0]);
    assert_eq!(
        apply.convention,
        if catalog.abi() == Abi::X86Windows {
            Convention::Cdecl
        } else {
            Convention::Default
        }
    );
    assert!(!apply.varargs);
    assert_eq!(apply.params.len(), 3);
    assert_eq!(apply.params[0].ty, Ty::pointer(Ty::user(dispatcher.id)));
    let link = row(catalog, "Link");
    assert_eq!(apply.params[1].ty, Ty::pointer(Ty::user(link.id)));
    assert_eq!(apply.params[2].ty, apply.ret);
    let clear = signature(&callbacks.fields[1]);
    assert_eq!(clear.ret, Ty::builtin(BuiltinId::Void));
    assert_eq!(clear.params, apply.params[..1]);
    assert!(matches!(row(catalog, "MessageSink").kind, Kind::Opaque(_)));

    // Selecting the table alone must remap both callback self-references
    // and the Link / Queue cycle, even when local IDs collide.
    data.edit_types(|edit| edit.insert(TypeRecord::new("Link", Kind::Opaque(OpaqueTag::Struct))))
        .unwrap();
    let mut choices = catalog.all(ROOT);
    choices.selected = [dispatcher.id].into();
    let plan = catalog
        .preview(&data.types, catalog.abi(), &choices)
        .unwrap();
    assert_eq!(plan.changes(), 3);
    let local = |id| plan.rows.iter().find(|r| r.incoming == id).unwrap().local;
    let table = local(dispatcher.id);
    let Kind::Struct(copied) = &plan.result().store().get(table).unwrap().kind else {
        panic!("Lost callback table");
    };
    let callback = signature(&copied.fields[0]);
    assert_eq!(callback.params[0].ty, Ty::pointer(Ty::user(table)));
    assert_eq!(callback.params[1].ty, Ty::pointer(Ty::user(local(link.id))));
    let expected = copied.clone();
    plan.apply(&mut data).unwrap();
    assert!(data.undo_types().unwrap());
    assert!(data.types.store().get(table).is_none());
    assert!(data.redo_types().unwrap());
    assert_eq!(
        data.types.store().get(table).unwrap().kind,
        Kind::Struct(expected)
    );
}

#[test]
fn clang_pdb_records_use_the_pe_machine_for_pointer_width_and_callback_storage() {
    for (variable, abi) in [
        ("GHIDRA_RUST_TEST_RECORDS_X86", Abi::X86Windows),
        ("GHIDRA_RUST_TEST_RECORDS_ARM64", Abi::Aarch64Windows),
    ] {
        let Some(path) = fixture(variable) else {
            continue;
        };
        let pdb = path.with_extension("pdb");
        let (mut client, info, debug) = open(&path, Some(&pdb));
        let summary = debug.unwrap_or_else(|| panic!("{abi:?}: {:?}", info.warnings));
        assert_eq!(summary.format, DebugFormat::Pdb);
        assert!(
            summary.names.iter().any(|n| n.name == "plus_weight"),
            "{summary:?}"
        );
        let catalog = recover(&mut client, &info, &summary, Source::Companion, abi);
        check_layout(&catalog);
        check_callbacks(&catalog, project(info, summary));
    }
}

#[test]
fn compiled_callbacks_recover_recursive_parameters_and_exclude_variadics() {
    for (variable, abi, companion) in [
        ("GHIDRA_RUST_TEST_RECORDS", Abi::X64Windows, true),
        ("GHIDRA_RUST_TEST_RECORDS_DWARF", Abi::X64Windows, false),
        ("GHIDRA_RUST_TEST_RECORDS_ELF", Abi::X64Gcc, false),
    ] {
        let Some(path) = fixture(variable) else {
            continue;
        };
        let pdb = companion.then(|| fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap());
        let (mut client, info, summary) = open(&path, pdb.as_deref());
        let source = if companion {
            Source::Companion
        } else {
            Source::Embedded
        };
        let summary = summary.unwrap();
        let catalog = recover(&mut client, &info, &summary, source, abi);
        check_callbacks(&catalog, project(info, summary));
    }
}

fn recover(
    client: &mut WorkerClient,
    info: &BinaryInfo,
    summary: &DebugSummary,
    source: Source,
    abi: Abi,
) -> Catalog {
    let binding = Binding::new(
        &info.sha256,
        &summary.state,
        summary.source.as_ref(),
        source,
    )
    .unwrap();
    let mut stale = binding.clone();
    stale.source_sha256 = "0".repeat(64);
    assert!(matches!(
        request(
            client,
            Request::DebugTypes {
                binding: stale.clone()
            }
        ),
        Response::Error { .. }
    ));
    let response = request(
        client,
        Request::DebugTypes {
            binding: binding.clone(),
        },
    );
    let Response::DebugTypes { recovered } = response else {
        panic!("Recovery failed: {response:?}");
    };
    assert!(Catalog::from_debug(recovered.clone(), &stale, abi).is_err());
    Catalog::from_debug(recovered, &binding, abi).unwrap()
}

fn exercise(path: &Path, pdb: Option<&Path>) {
    let (mut client, info, summary) = open(path, pdb);
    let debug = summary.unwrap_or_else(|| panic!("Missing debug info: {:?}", info.warnings));
    let (source, kind) = if pdb.is_some() {
        assert_eq!(debug.format, DebugFormat::Pdb);
        let file = debug.source.as_ref().unwrap();
        assert!(file.pdb_age.is_some_and(|v| v > 0));
        assert!(
            debug.names.iter().any(|n| n.name == "plus_weight"),
            "{debug:?}"
        );
        assert!(debug.functions > 0);
        (Source::Companion, SourceKind::Pdb)
    } else {
        assert_eq!(debug.format, DebugFormat::Dwarf);
        assert!(debug.source.is_none());
        (Source::Embedded, SourceKind::Dwarf)
    };
    let catalog = recover(&mut client, &info, &debug, source, Abi::X64Windows);
    check_layout(&catalog);
    let protection = client.protection().bind_snapshot(&info).unwrap();
    let mut data = project(info, debug);
    let previous = data
        .edit_types(|e| e.insert(TypeRecord::new("Packet", Kind::Opaque(OpaqueTag::Struct))))
        .unwrap();
    data.decompiled = Some("stale".into());
    let original = row(&catalog, "Packet").id;
    let mut options = catalog.all(ROOT);
    options.selected = [original].into_iter().collect();
    let plan = catalog
        .preview(&data.types, Abi::X64Windows, &options)
        .unwrap();
    let packet = plan.rows.iter().find(|r| r.incoming == original).unwrap();
    assert_eq!(packet.decision, Decision::Rename);
    assert!(plan.rows.iter().any(|r| r.dependency));
    let copied = packet.local;
    assert_ne!(copied, previous);
    plan.apply(&mut data).unwrap();
    assert!(data.decompiled.is_none());
    assert!(matches!(
        data.types.store().get(previous).unwrap().kind,
        Kind::Opaque(_)
    ));
    assert!(data.undo_types().unwrap());
    assert_eq!(data.types.store().len(), 1);
    assert!(data.types.provenance(copied).is_none());
    assert!(data.redo_types().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("debug.grproj");
    data.save(&project, &protection, true).unwrap();
    if let Some(pdb) = pdb {
        let alias = directory.path().join("debug-alias.grproj");
        std::fs::hard_link(pdb, &alias).unwrap();
        assert!(data.save(&alias, &protection, false).is_err());
    }
    let mut loaded = ProjectData::load(&project).unwrap();
    assert_eq!(
        loaded.data.types.provenance(copied),
        data.types.provenance(copied)
    );
    let provenance = &loaded.data.types.provenance(copied).unwrap().sources[0];
    assert_eq!(provenance.kind, kind);
    assert_eq!(
        &provenance.sha256,
        data.debug_source
            .as_ref()
            .map_or(&data.info.sha256, |s| &s.sha256)
    );
    loaded.data.decompiled = Some("cached".into());
    loaded.accept_debug("");
    assert!(loaded.data.decompiled.is_none());
    assert!(matches!(
        loaded.data.types.store().get(copied).unwrap().kind,
        Kind::Struct(_)
    ));
}

#[test]
fn real_embedded_dwarf_records_survive_review_and_replay() {
    if let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS_DWARF") {
        exercise(&path, None);
    }
}

#[test]
fn real_pdb_records_survive_review_and_replay() {
    if let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS") {
        exercise(
            &path,
            Some(&fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap()),
        );
    }
}

fn check_lp64(catalog: &Catalog) {
    check_layout(catalog);
    let native = structure(catalog, "NativeLayout");
    assert_eq!(
        native.fields.iter().map(|f| f.offset).collect::<Vec<_>>(),
        [0, 8, 16, 32]
    );
    let id = row(catalog, "NativeLayout").id;
    let layout = catalog
        .store()
        .layouts(catalog.abi())
        .record(TypeRef::User(id))
        .unwrap()
        .layout;
    assert_eq!((layout.size, layout.align), (48, 16));
}

#[test]
fn real_dwarf5_elf_records_retain_lp64() {
    let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS_ELF") else {
        return;
    };
    check_elf(&path);
}

#[test]
fn real_dwarf5_elf_rejects_dynamic_offsets_and_loses_only_the_bad_unit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.elf");
    let image = debug_image::elf();
    std::fs::write(&path, &image).unwrap();
    let (mut client, info, debug) = open(&path, None);
    let summary = debug.unwrap();
    assert_eq!(summary.status, DebugStatus::Partial);
    assert_eq!(summary.functions, 0);
    let catalog = recover(
        &mut client,
        &info,
        &summary,
        Source::Embedded,
        Abi::Aarch64Default,
    );
    let shelf = structure(&catalog, "Shelf");
    assert_eq!(shelf.size, 32);
    assert_eq!(shelf.fields[0].offset, 16);
    assert_eq!(shelf.fields[0].align, Some(16));
    let layout = catalog
        .store()
        .layouts(catalog.abi())
        .record(TypeRef::User(row(&catalog, "Shelf").id))
        .unwrap();
    assert_eq!(layout.layout.align, 16);
    assert_eq!(structure(&catalog, "Counter").fields[0].offset, 8);
    assert_eq!(
        structure(&catalog, "Rows").fields[0].ty,
        Ty::array(Ty::array(Ty::builtin(BuiltinId::UInt32), 3), 2)
    );
    let invoke = &structure(&catalog, "Handler").fields[0].ty;
    let Ty::Pointer { to, .. } = invoke else {
        panic!("Expected a pointer: {invoke:?}");
    };
    let Ty::Function(shape) = to.as_ref() else {
        panic!("Expected a callback: {to:?}");
    };
    assert_eq!(shape.ret, Ty::builtin(BuiltinId::UInt32));
    assert_eq!(shape.params.len(), 1);
    assert_eq!(shape.params[0].ty, shape.ret);
    assert!(!shape.varargs);
    for (name, width, sign, number) in [
        ("SignedByte", 1, true, -1),
        ("UnsignedByte", 1, false, 255),
        ("ShortPositive", 4, true, 255),
        ("SignedMinusOne", 8, true, -1),
        ("UnsignedMax", 8, false, u64::MAX as i64),
    ] {
        let Kind::Enum {
            size,
            signed,
            values,
        } = &row(&catalog, name).kind
        else {
            panic!("Expected enum {name}");
        };
        assert_eq!(
            (*size, *signed, values[0].value),
            (width, sign, number),
            "{name}"
        );
    }
    for name in [
        "VarArgs",
        "Unspecified",
        "InvalidAlignment",
        "InsideAttribute",
        "WrongBase",
        "ConflictingSign",
        "NegativeUnsigned",
        "SignedOverflow",
        "Indirect",
        "ExtraOp",
        "Swapped",
        "ColumnMajor",
        "BadArraySize",
        "BadMemberSize",
        "AmbiguousBits",
    ] {
        assert!(
            matches!(row(&catalog, name).kind, Kind::Opaque(_)),
            "{name}"
        );
    }
    assert!(catalog.store().find(ROOT, "Unfinished").is_none());
    assert!(catalog.diagnostics().iter().any(|s| s.contains("partial")));
    assert_eq!(std::fs::read(&path).unwrap(), image);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn gcc_dwarf4_and_dwarf5_retain_lp64_and_both_bit_offset_encodings() {
    let dir = tempfile::tempdir().unwrap();
    for version in ["-gdwarf-4", "-gdwarf-5"] {
        let path = dir.path().join(format!("records{version}"));
        let output = std::process::Command::new("g++")
            .args([
                "-std=c++17",
                "-O0",
                "-g",
                version,
                "-ffreestanding",
                "-fno-exceptions",
                "-fno-stack-protector",
                "-fno-rtti",
                "-fno-eliminate-unused-debug-types",
                "-nostdlib",
                "-no-pie",
                "-Wl,-e,plus_weight",
            ])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/debug_records.cpp"
            ))
            .arg("-o")
            .arg(&path)
            .output()
            .expect("Linux C++ debug tests require G++");
        assert!(
            output.status.success(),
            "{version}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        check_elf(&path);
    }
}

fn check_elf(path: &Path) {
    let (mut client, info, debug) = open(path, None);
    assert_eq!(info.format, "ELF");
    check_lp64(&recover(
        &mut client,
        &info,
        &debug.unwrap(),
        Source::Embedded,
        Abi::X64Gcc,
    ));
}

// Build a *synthetic*, type-only dSYM from the original Clang .o. Keep
// its LC_SEGMENT_64 and all the original section data and offsets, replace
// the other load commands with LC_UUID. There are no linked addresses in
// the fixture's DWARF. No function mappings are asserted from this data.
fn darwin_companion(path: &Path) -> (Vec<u8>, usize) {
    use object::{Object, macho};
    let bytes = std::fs::read(path).unwrap();
    let uuid = object::File::parse(&*bytes)
        .unwrap()
        .mach_uuid()
        .unwrap()
        .unwrap();
    let mut obj = std::fs::read(path.with_extension("o")).unwrap();
    let word = |at: usize| u32::from_le_bytes(obj[at..at + 4].try_into().unwrap());
    assert_eq!(word(0), macho::MH_MAGIC_64);
    assert_eq!(word(32), macho::LC_SEGMENT_64);
    let length = word(36);
    assert!(length + 24 <= word(20));
    let cmd = 32 + length as usize;
    obj[12..16].copy_from_slice(&macho::MH_DSYM.to_le_bytes());
    obj[16..20].copy_from_slice(&2u32.to_le_bytes());
    obj[20..24].copy_from_slice(&(length + 24).to_le_bytes());
    obj[cmd..cmd + 4].copy_from_slice(&macho::LC_UUID.to_le_bytes());
    obj[cmd + 4..cmd + 8].copy_from_slice(&24u32.to_le_bytes());
    obj[cmd + 8..cmd + 24].copy_from_slice(&uuid);
    (obj, cmd + 8)
}

#[test]
fn real_x64_macho_verifies_companion_and_replays_lp64() {
    use ghidra_rust::{
        headless::{Analyzer, Command, Input, Options, Output},
        signatures::*,
    };
    use object::{Object, ObjectSymbol};
    let Some(path) = fixture("GHIDRA_RUST_TEST_X64_MACHO") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let dsym = dir.path().join("debug");
    let (mut bytes, uuid) = darwin_companion(&path);
    for offset in [uuid, 8] {
        let dsym = dir.path().join(format!("bad-{offset}"));
        bytes[offset] ^= 1;
        std::fs::write(&dsym, &bytes).unwrap();
        bytes[offset] ^= 1;
        assert!(open(&path, Some(&dsym)).2.is_none());
    }
    std::fs::write(&dsym, bytes).unwrap();
    let (mut client, info, debug) = open(&path, Some(&dsym));
    assert_eq!(info.format, "Mach-O");
    let debug = debug.unwrap_or_else(|| panic!("{:?}", info.warnings));
    assert_eq!(debug.source.as_ref().unwrap().pdb_age, None);
    let catalog = recover(
        &mut client,
        &info,
        &debug,
        Source::Companion,
        Abi::X64Darwin,
    );
    check_lp64(&catalog);
    let protection = client.protection().bind_snapshot(&info).unwrap();
    let mut data = project(info, debug);
    let options = catalog.all(ROOT);
    assert!(
        catalog
            .preview(&data.types, Abi::Aarch64Apple, &options)
            .is_err()
    );
    let plan = catalog
        .preview(&data.types, Abi::X64Darwin, &options)
        .unwrap();
    plan.apply(&mut data).unwrap();
    let name = dir.path().join("mach.grproj");
    data.save(&name, &protection, true).unwrap();
    let loaded = ProjectData::load(&name).unwrap();
    let store = loaded.data.types.store();
    let id = store.find(ROOT, "NativeLayout").unwrap().id;
    let native = store
        .layouts(Abi::X64Darwin)
        .record(TypeRef::User(id))
        .unwrap();
    assert_eq!((native.layout.size, native.layout.align), (48, 16));
    // The companion was built from an unlinked object. Only the linked
    // image supplies the actual executable address for this prototype.
    let linked = std::fs::read(&path).unwrap();
    let entry = object::File::parse(&*linked)
        .unwrap()
        .symbols()
        .find(|s| s.name().ok() == Some("_read_native"))
        .unwrap()
        .address();
    assert!(data.info.functions.iter().any(|f| f.address == entry));
    let mut prototype = FunctionSignature {
        function: entry,
        engine: SIGNATURE_FINGERPRINT.into(),
        abi: current_abi(&loaded.data.info).unwrap(),
        convention: CallingConvention::SystemV,
        arguments: Default::default(),
        type_context: String::new(),
        return_type: SignatureType {
            base: SignatureBase::I64,
            pointer_depth: 0,
        },
        parameters: vec![SignatureParameter {
            name: "record".into(),
            ty: SignatureType {
                base: SignatureBase::Project(id),
                pointer_depth: 1,
            },
        }],
    };
    prototype.bind_types(&loaded.data.types).unwrap();
    let plan = StoragePlan::for_signature(&prototype, &loaded.data.types, Abi::X64Darwin).unwrap();
    assert!(
        plan.parameter_storage(0)
            .unwrap()
            .to_uppercase()
            .contains("RDI")
    );
    assert!(plan.return_storage().to_uppercase().contains("RAX"));
    data.set_signature(entry, Some(prototype.clone())).unwrap();
    prototype.convention = CallingConvention::MicrosoftX64;
    assert!(StoragePlan::for_signature(&prototype, &loaded.data.types, Abi::X64Darwin).is_err());
    assert!(data.set_signature(entry, Some(prototype)).is_err());

    let typed = dir.path().join("typed.grproj");
    data.save(&typed, &protection, true).unwrap();
    drop(client);
    let mut analyzer = Analyzer::open(
        Input::Project {
            path: typed,
            external_binary: None,
        },
        Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
        Options::default(),
    )
    .unwrap();
    let Output::Info {
        unapplied_signatures,
        type_warnings,
        ..
    } = analyzer.execute(Command::Info {}).unwrap()
    else {
        panic!("Missing reopened Mach-O inventory");
    };
    assert!(unapplied_signatures.is_empty(), "{unapplied_signatures:?}");
    assert!(type_warnings.is_empty(), "{type_warnings:?}");
    let Output::Function { analysis } = analyzer
        .execute(Command::Function {
            address: entry,
            refresh: false,
        })
        .unwrap()
    else {
        panic!("Missing Mach-O function");
    };
    assert_eq!(analysis.view.address, entry);
    assert!(
        analysis.text.contains("record") && analysis.text.contains("NativeLayout"),
        "{}",
        analysis.text
    );
    assert_ne!(
        analysis.semantics.prototype_source,
        ghidra_rust::semantic::PrototypeSource::DebugInfo
    );
}

#[test]
fn real_pdb_project_pointer_prototype_replays_during_import_and_without_the_companion() {
    use ghidra_rust::{
        headless::{Analyzer, Command, Input, Options, Output},
        signatures::*,
    };
    let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("before.grproj");
    let second = dir.path().join("after.grproj");
    let (mut client, info, debug) = open(&path, Some(&pdb));
    let debug = debug.unwrap();
    let entry = debug
        .names
        .iter()
        .find(|n| n.name == "read_queue")
        .unwrap()
        .entry;
    let catalog = recover(
        &mut client,
        &info,
        &debug,
        Source::Companion,
        Abi::X64Windows,
    );
    let mut options = catalog.all(ROOT);
    options.selected = [row(&catalog, "Queue").id].into();
    let protection = client.protection().bind_snapshot(&info).unwrap();
    let mut data = project(info, debug);
    catalog
        .preview(&data.types, Abi::X64Windows, &options)
        .unwrap()
        .apply(&mut data)
        .unwrap();
    let queue = data.types.store().find(ROOT, "Queue").unwrap().id;
    let mut prototype = FunctionSignature {
        function: entry,
        engine: SIGNATURE_FINGERPRINT.into(),
        abi: current_abi(&data.info).unwrap(),
        convention: CallingConvention::MicrosoftX64,
        arguments: Default::default(),
        type_context: String::new(),
        return_type: SignatureType {
            base: SignatureBase::U32,
            pointer_depth: 0,
        },
        parameters: vec![SignatureParameter {
            name: "reviewed_queue".into(),
            ty: SignatureType {
                base: SignatureBase::Project(queue),
                pointer_depth: 1,
            },
        }],
    };
    prototype.bind_types(&data.types).unwrap();
    data.set_signature(entry, Some(prototype.clone())).unwrap();
    let provenance = data.types.provenance(queue).unwrap().clone();
    assert!(
        data.undo_types().is_err(),
        "A bound prototype must veto an undo that removes its target"
    );
    assert!(data.types.can_undo() && !data.types.can_redo());
    assert_eq!(data.types.provenance(queue), Some(&provenance));
    data.edit_types(|edit| edit.rename(queue, "ChosenQueue"))
        .unwrap();
    data.session.signatures[0].check_types(&data.types).unwrap();
    assert!(data.undo_types().unwrap());
    assert_eq!(data.session.signatures, [prototype.clone()]);
    assert_eq!(data.types.provenance(queue), Some(&provenance));
    data.save(&first, &protection, true).unwrap();
    drop(client);
    let open_project = |path: &Path, source: Option<PathBuf>, output_project: Option<PathBuf>| {
        Analyzer::open(
            Input::Project {
                path: path.to_owned(),
                external_binary: None,
            },
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options {
                allow_debug_type_imports: true,
                debug_info: source,
                output_project,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let check = |analyzer: &mut Analyzer, cached: bool| {
        let Output::Info {
            unapplied_signatures,
            type_warnings,
            ..
        } = analyzer.execute(Command::Info {}).unwrap()
        else {
            panic!()
        };
        assert!(unapplied_signatures.is_empty(), "{unapplied_signatures:?}");
        assert!(type_warnings.is_empty(), "{type_warnings:?}");
        let Output::Function { analysis } = analyzer
            .execute(Command::Function {
                address: entry,
                refresh: false,
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(analysis.cache_hit, cached);
        assert!(
            analysis.text.contains("reviewed_queue"),
            "{}",
            analysis.text
        );
        assert_ne!(
            analysis.semantics.prototype_source,
            ghidra_rust::semantic::PrototypeSource::DebugInfo
        );
    };
    let mut analyzer = open_project(&first, Some(pdb), Some(second.clone()));
    check(&mut analyzer, false);
    check(&mut analyzer, true);
    let Output::DebugTypes(page) = analyzer
        .execute(Command::DebugTypes {
            source: Source::Companion,
            selected: vec![row(&catalog, "Packet").id],
            cursor: None,
            limit: None,
        })
        .unwrap()
    else {
        panic!()
    };
    let result = analyzer
        .execute(Command::ImportDebugTypes {
            token: page.token.unwrap(),
        })
        .unwrap();
    assert!(matches!(result, Output::DebugTypesImported {changes} if changes > 0));
    check(&mut analyzer, false);
    analyzer
        .execute(Command::SaveProject { embed_binary: true })
        .unwrap();
    drop(analyzer);
    let saved = ProjectData::load(&second).unwrap();
    assert_eq!(saved.data.session.signatures, [prototype]);
    assert_eq!(saved.data.types.provenance(queue), Some(&provenance));
    assert!(saved.data.types.store().find(ROOT, "Packet").is_some());
    let mut offline = open_project(&second, None, None);
    let Output::DebugInfo(page) = offline
        .execute(Command::DebugInfo {
            start: 0,
            limit: None,
        })
        .unwrap()
    else {
        panic!()
    };
    assert!(page.companion.is_none());
    check(&mut offline, false);
}

#[test]
fn explicit_signature_keeps_priority_over_pdb_and_debug_type_review() {
    use ghidra_rust::signatures::*;
    let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let (mut worker, info, summary) = open(&path, Some(&pdb));
    let debug = summary.unwrap();
    let entry = debug
        .names
        .iter()
        .find(|n| n.name == "plus_weight")
        .unwrap()
        .entry;
    let ty = SignatureType {
        base: SignatureBase::U32,
        pointer_depth: 0,
    };
    let signatures = vec![FunctionSignature {
        function: entry,
        engine: SIGNATURE_FINGERPRINT.into(),
        abi: current_abi(&info).unwrap(),
        convention: CallingConvention::Default,
        arguments: Default::default(),
        type_context: String::new(),
        return_type: ty,
        parameters: ["manual_amount", "manual_scale"]
            .map(|name| SignatureParameter {
                name: name.into(),
                ty,
            })
            .into(),
    }];
    let sync = request(
        &mut worker,
        Request::SyncSignatures {
            binary_sha256: info.sha256.clone(),
            context: state_digest(&signatures),
            signatures,
        },
    );
    assert!(
        matches!(&sync, Response::SignaturesSynced {unapplied, ..} if unapplied.is_empty()),
        "{sync:?}"
    );
    let _ = recover(
        &mut worker,
        &info,
        &debug,
        Source::Companion,
        Abi::X64Windows,
    );
    let reply = request(&mut worker, Request::Decompile { address: entry });
    let Response::Decompiled {
        text, semantics, ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    assert!(
        text.contains("manual_amount") && text.contains("manual_scale"),
        "{text}"
    );
    assert_ne!(
        semantics.prototype_source,
        ghidra_rust::semantic::PrototypeSource::DebugInfo
    );
}

#[test]
fn pdb_requires_explicit_selection_and_both_identity_fields() {
    let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("records.dll");
    let automatic = ghidra_rust::debug_info::companion::automatic(&binary).unwrap();
    std::fs::create_dir_all(automatic.parent().unwrap()).unwrap();
    std::fs::copy(&pdb, &automatic).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    std::fs::write(&binary, &bytes).unwrap();
    // A usable path in RSDS and even PDB data in the conventional dSYM
    // location cannot authorize an implicit PDB load.
    assert!(open(&binary, None).2.is_none());
    let rsds = bytes.windows(4).position(|s| s == b"RSDS").unwrap();
    for (offset, reason) in [(4, "PE CodeView GUID"), (20, "PE CodeView age")] {
        bytes[rsds + offset] ^= 0x40;
        let altered = dir.path().join(format!("changed-{offset}.dll"));
        std::fs::write(&altered, &bytes).unwrap();
        bytes[rsds + offset] ^= 0x40;
        let (mut client, info, debug) = open(&altered, Some(&pdb));
        assert!(debug.is_none());
        assert!(
            info.warnings.iter().any(|s| s.contains(reason)),
            "{:?}",
            info.warnings
        );
        let address = info.functions[0].address;
        assert!(matches!(
            request(&mut client, Request::Graph { address }),
            Response::Graph { .. }
        ));
    }
    let short = dir.path().join("truncated.pdb");
    let bytes = std::fs::read(pdb).unwrap();
    std::fs::write(&short, &bytes[..bytes.len() - 1]).unwrap();
    let (_, info, summary) = open(&binary, Some(&short));
    assert!(summary.is_none());
    assert!(info.warnings.iter().any(|s| s.contains("MSF 7")));
}

#[test]
fn real_pdb_stream_failures_preserve_only_verified_evidence() {
    let Some(path) = fixture("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let original = fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bytes = std::fs::read(original).unwrap();
    // MSVC's tiny original fixture has a single directory page. Inspect
    // just that page to damage one stream without changing the PE or GUID.
    let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
    let block = word(32);
    assert!(word(44) <= block);
    let directory = word(word(52) * block) * block;
    let n = word(directory);
    let first = |stream: usize| {
        let prev = (0..stream)
            .map(|i| word(directory + (1 + i) * 4))
            .filter(|&size| size != u32::MAX as usize)
            .map(|size| size.div_ceil(block))
            .sum::<usize>();
        word(directory + (1 + n + prev) * 4) * block
    };
    let dbi = first(3);
    let tpi = first(2);
    assert_eq!(word(tpi), 20040203);
    let damaged = |offset: usize| {
        let mut data = bytes.clone();
        data[offset] ^= 0x80;
        let damaged = dir.path().join(format!("{offset}.pdb"));
        std::fs::write(&damaged, data).unwrap();
        damaged
    };
    for (offset, reason) in [(dbi + 8, "debug stream age"), (dbi + 58, "machine type")] {
        let damaged = damaged(offset);
        let (client, info, summary) = open(&path, Some(&damaged));
        assert!(summary.is_none());
        assert!(
            info.warnings.iter().any(|s| s.contains(reason)),
            "{:?}",
            info.warnings
        );
        let protection = client.protection().bind_snapshot(&info).unwrap();
        let alias = damaged.with_extension("json");
        std::fs::hard_link(&damaged, &alias).unwrap();
        let error = Session::new(info.sha256)
            .save(&alias, &protection)
            .unwrap_err();
        assert!(error.contains("input binary"), "{error}");
    }
    let tpi_error = damaged(tpi);
    let (mut client, info, summary) = open(&path, Some(&tpi_error));
    let mut summary = summary.unwrap();
    assert_eq!(summary.status, DebugStatus::Partial);
    assert_eq!(summary.functions, 0);
    assert!(summary.names.iter().any(|n| n.name == "plus_weight"));
    let binding = Binding::new(
        &info.sha256,
        &summary.state,
        summary.source.as_ref(),
        Source::Companion,
    )
    .unwrap();
    assert!(matches!(
        request(&mut client, Request::DebugTypes { binding }),
        Response::Error { .. }
    ));
    summary.source.as_mut().unwrap().pdb_age = Some(77);
    assert!(summary.validate().is_err());

    // Break the final procedure terminator after several good records.
    // An incomplete module scan cannot rule out another record for an
    // earlier entry. Keep complete names, never bind an ambiguous type.
    let module = first(u16::from_le_bytes(bytes[dbi + 98..dbi + 100].try_into().unwrap()) as usize);
    let symbols = word(dbi + 100);
    assert!(symbols <= block);
    let mut position = 4;
    let mut end = None;
    while position < symbols {
        let at = module + position;
        let size = u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
        let kind = u16::from_le_bytes(bytes[at + 2..at + 4].try_into().unwrap());
        if matches!(kind, 0x110f | 0x1110) {
            end = Some(word(at + 8));
        }
        position += 2 + size;
    }
    let terminator = module + end.unwrap() + 2;
    assert_eq!(&bytes[terminator..terminator + 2], &[6, 0]);
    let truncated = damaged(terminator);
    let (mut client, info, summary) = open(&path, Some(&truncated));
    let summary = summary.unwrap();
    assert_eq!(summary.status, DebugStatus::Partial);
    assert_eq!(summary.functions, 0);
    assert!(summary.names.iter().any(|n| n.name == "inspect_packet"));
    check_layout(&recover(
        &mut client,
        &info,
        &summary,
        Source::Companion,
        Abi::X64Windows,
    ));
    let symbol_error = damaged(dbi + 24);
    let (mut client, info, summary) = open(&path, Some(&symbol_error));
    let summary = summary.unwrap();
    assert_eq!(summary.status, DebugStatus::Partial);
    assert!(summary.names.is_empty());
    check_layout(&recover(
        &mut client,
        &info,
        &summary,
        Source::Companion,
        Abi::X64Windows,
    ));
}
