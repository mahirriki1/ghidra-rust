//! Carry a real recovered local from a header through a second project's
//! library import and into the worker's type replay. Check both header
//! and local PDB imports with the native desktop when explicitly enabled.
use super::*;
use ghidra_rust::{
    semantic::LocalStorage,
    session::{BinaryProtection, fingerprint},
    type_library,
    type_store::{Abi, CategoryId, Ty, sources::SourceKind},
};
use std::collections::BTreeSet;

const ROOT: CategoryId = CategoryId::ROOT;

fn imported_project(f: &Fixture) -> PathBuf {
    let dir = f._directory.path();
    let seed = dir.join("seed.grproj");
    let mut api = Analyzer::open(
        Input::Binary(f.path.clone()),
        executable(),
        Options {
            output_project: Some(seed.clone()),
            use_debug_info: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    let inferred = analyze(&mut api, f.a, false);
    let local = inferred
        .semantics
        .locals
        .iter()
        .filter(|v| v.identity.size == 4)
        .min_by_key(|v| v.identity.storage != LocalStorage::Stack)
        .expect("branch_loop has a 32-bit variable")
        .identity
        .clone();
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);

    let mut author = editable_project(f, &seed);
    let format = match author.info.format.as_str() {
        "ELF" => object::BinaryFormat::Elf,
        "PE" => object::BinaryFormat::Pe,
        other => panic!("unexpected fixture format {other}"),
    };
    let abi = Abi::for_container(&author.info.architecture, format).unwrap();
    let headers = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/type_import");
    let files =
        ["shared.h", "frame.h"].map(|n| type_library::read_header(&headers.join(n)).unwrap());
    let source = type_library::parse_headers(&files, abi, &author.types, ROOT).unwrap();
    source
        .preview(&author.types, abi, &source.all(ROOT))
        .unwrap()
        .apply(&mut author)
        .unwrap();
    let queue = author.types.store().find(ROOT, "Queue").unwrap().id;
    let export = type_library::export(
        &author.types,
        abi,
        &BTreeSet::from([queue]),
        "Queue ABI",
        "1.2.0",
    )
    .unwrap();
    let guard = BinaryProtection::open(&f.path)
        .unwrap()
        .bind_snapshot(&author.info)
        .unwrap();
    let library = dir.join("queue.grtypes");
    export.save(&library, &guard, &f.path, &[]).unwrap();

    let mut receiver = editable_project(f, &seed);
    let catalog = type_library::load(&library, abi).unwrap();
    std::fs::remove_file(library).unwrap();
    catalog
        .preview(&receiver.types, abi, &catalog.all(ROOT))
        .unwrap()
        .apply(&mut receiver)
        .unwrap();
    assert!(receiver.undo_types().unwrap());
    assert!(receiver.types.store().is_empty());
    assert!(receiver.redo_types().unwrap());
    let ticket = receiver.types.store().find(ROOT, "Ticket").unwrap().id;
    receiver
        .edit_types(|edit| edit.set_local_type(local, Some(Ty::user(ticket))))
        .unwrap();
    // Make each host navigate to a fresh view with the imported assignment.
    receiver.view = None;
    receiver.selected_address = None;
    let path = dir.join("imported.grproj");
    write_project(f, &path, &receiver);
    path
}

fn check_resaved(f: &Fixture, path: &Path) {
    let saved = ProjectData::load(path).unwrap();
    assert!(saved.binary.is_some());
    let data = &saved.data;
    assert_eq!(data.info.sha256, fingerprint(&f.path).unwrap());
    assert_eq!(data.view.as_ref().unwrap().address, f.a);
    assert!(data.decompiled.as_deref().unwrap().contains("Ticket"));
    let store = data.types.store();
    let ticket = store.find(ROOT, "Ticket").unwrap().id;
    assert!(
        store
            .local_types()
            .values()
            .any(|ty| *ty == Ty::user(ticket))
    );
    assert!(store.find(ROOT, "Queue").is_some());
    assert!(store.find(ROOT, "Attributes").is_none());
    let frame = store.find(ROOT, "Frame").unwrap();
    let sources = &data.types.provenance(frame.id).unwrap().sources;
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].kind, SourceKind::Header);
    assert_eq!(sources[0].name, "frame.h");
    assert_eq!(sources[0].line, Some(6));
    assert_eq!(sources[1].kind, SourceKind::Library);
    assert_eq!(sources[1].name, "Queue ABI");
    assert_eq!(sources[1].version.as_deref(), Some("1.2.0"));
}

#[test]
fn imported_alias_reaches_pseudocode_and_survives_a_worker_checkpoint() {
    let Some(f) = fixture() else { return };
    let path = imported_project(&f);
    let saved = f._directory.path().join("worker.grproj");
    let mut api = Analyzer::open(
        Input::Project {
            path,
            external_binary: None,
        },
        executable(),
        Options {
            output_project: Some(saved.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let fresh = analyze(&mut api, f.a, true);
    assert_eq!(fresh.decompiled_origin, Origin::Computed);
    assert!(fresh.text.contains("Ticket"), "{}", fresh.text);
    assert!(
        fresh.semantics.warnings.is_empty(),
        "{:?}",
        fresh.semantics.warnings
    );
    api.execute(ApiCommand::SaveProject { embed_binary: true })
        .unwrap();
    drop(api);
    check_resaved(&f, &saved);
}

#[cfg(feature = "capture")]
#[test]
#[ignore = "requires a native OpenGL desktop and the compiled sample fixture"]
fn desktop_reopens_imported_types_during_navigation_and_worker_restart() {
    let f = fixture().expect("compile the sample fixture before running the desktop check");
    let path = imported_project(&f);
    let scratch = tempfile::tempdir_in(f._directory.path()).unwrap();
    let saved = capture_project(
        scratch.path(),
        &path,
        "GHIDRA_RUST_CAPTURE_CACHE_CHECK",
        format!("{:x},{:x}", f.a, f.b),
    );
    check_resaved(&f, &saved);
}

#[cfg(feature = "capture")]
#[test]
#[ignore = "requires a native OpenGL desktop and the matching MSVC debug record fixtures"]
fn desktop_imports_selected_pdb_types_and_reopens_without_debug_names() {
    let fixture = |key| std::path::absolute(std::env::var_os(key).expect(key)).unwrap();
    let image = fixture("GHIDRA_RUST_TEST_RECORDS");
    let pdb = fixture("GHIDRA_RUST_TEST_RECORDS_PDB");
    let original = fingerprint(&image).unwrap();
    let digest = fingerprint(&pdb).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let saved = capture_project(
        scratch.path(),
        &image,
        "GHIDRA_RUST_CAPTURE_PDB_CHECK",
        &pdb,
    );
    let checkpoint = ProjectData::load(&saved).unwrap();
    assert!(checkpoint.binary.is_some());
    assert_eq!(checkpoint.data.info.sha256, original);
    let source = checkpoint.data.debug_source.as_ref().unwrap();
    assert!(source.pdb_age.is_some());
    assert_eq!(source.sha256, digest);
    let types = &checkpoint.data.types;
    let packet = types.store().find(ROOT, "Packet").unwrap();
    let origin = &types.provenance(packet.id).unwrap().sources[0];
    assert_eq!(origin.kind, SourceKind::Pdb);
    assert_eq!(origin.sha256, digest);
    assert_eq!(fingerprint(&image).unwrap(), original);
    assert_eq!(fingerprint(&pdb).unwrap(), digest);
}

#[cfg(feature = "capture")]
fn capture_project(
    scratch: &Path,
    input: &Path,
    option: &str,
    value: impl AsRef<std::ffi::OsStr>,
) -> PathBuf {
    // Exercise normal viewport shutdown in a private directory. Do not load
    // a developer's layouts, key bindings, profiles or other fixture modes.
    let saved = scratch.join("desktop.grproj");
    let frame = scratch.join("desktop.ppm");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ghidra-rust"))
        .arg(input)
        .env("TEMP", scratch)
        .env("TMP", scratch)
        .env("TMPDIR", scratch)
        .env("LOCALAPPDATA", scratch)
        .env("APPDATA", scratch)
        .env("XDG_CONFIG_HOME", scratch)
        .env("XDG_DATA_HOME", scratch)
        .env("GHIDRA_RUST_CAPTURE_TO", &frame)
        .env("GHIDRA_RUST_CAPTURE_DELAY", "0.25")
        .env("GHIDRA_RUST_CAPTURE_SIZE", "1000x640")
        .env("GHIDRA_RUST_CAPTURE_PROJECT", &saved)
        .env_remove("GHIDRA_RUST_CAPTURE_GOTO")
        .env_remove("GHIDRA_RUST_CAPTURE_PDB_CHECK")
        .env_remove("GHIDRA_RUST_CAPTURE_CACHE_CHECK")
        .env_remove("GHIDRA_RUST_CAPTURE_LISTING_PROJECT")
        .env_remove("GHIDRA_RUST_CAPTURE_LISTING_EXTERNAL")
        .env_remove("GHIDRA_RUST_CAPTURE_DECOMPILER")
        .env_remove("GHIDRA_RUST_CAPTURE_TAB")
        .env_remove("GHIDRA_RUST_CAPTURE_SELECT")
        .env_remove("GHIDRA_RUST_CAPTURE_ANALYZE")
        .env_remove("GHIDRA_RUST_CAPTURE_UPDATES")
        .env(option, value)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "desktop capture failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("native desktop did not complete the project check");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(frame.metadata().unwrap().len() > 1024);
    assert!(
        std::fs::read_dir(scratch).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".tmp")
        }),
        "a private project image or temporary output survived desktop exit"
    );
    saved
}
