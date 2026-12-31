//! Exercise the real chooser, file-task queue, modal input and undo stack.
use super::*;
use crate::{
    model::FileIdentity,
    session::BinaryProtection,
    type_store::{Ty, TypeRecord, sources::SourceKind},
};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

const ROOT: CategoryId = CategoryId::ROOT;

#[cfg(windows)]
fn settle_debug_worker(ctx: &egui::Context, app: &mut DesktopApp) {
    let until = Instant::now() + crate::model::WORKER_REQUEST_TIMEOUT;
    loop {
        app.poll_worker(ctx);
        app.analyze_prompt = None;
        frame(ctx, app, vec![]);
        if app.worker_idle() && app.file_job.is_none() {
            break;
        }
        assert!(
            Instant::now() < until,
            "Worker failed to settle: {}",
            app.status
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    settle(ctx, app);
}

#[cfg(windows)]
#[test]
fn debug_transfer_uses_local_chooser_active_worker_and_a_single_undo() {
    let Some(binary) = std::env::var_os("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = std::env::var_os("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.dll");
    fs::copy(binary, &path).unwrap();
    fs::copy(pdb, dir.path().join("chosen.pdb")).unwrap();
    let ctx = context();
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = false;
    app.start_open(path, false, None, &ctx);
    settle_debug_worker(&ctx, &mut app);
    assert!(app.debug_names.is_empty() && app.debug_source.is_none());
    app.choose_debug_info(&ctx);
    open(&ctx, &mut app, "chosen.pdb");
    settle_debug_worker(&ctx, &mut app);
    let source = app.debug_source.as_ref().expect("Matching PDB selected");
    assert!(source.pdb_age.is_some());
    let hash = source.sha256.clone();
    let entry = app
        .debug_names
        .iter()
        .find(|n| n.name == "plus_weight")
        .unwrap()
        .entry;
    assert_eq!(app.pdb_name(entry), Some("plus_weight"));
    let client = app.worker_epoch;
    let selected = app.selected;
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Debug info");
    click(&ctx, &mut app, "Review loaded companion");
    assert!(matches!(
        app.pending.as_ref().map(|p| &p.request),
        Some(Request::DebugTypes { .. })
    ));
    settle_debug_worker(&ctx, &mut app);
    assert!(app.types.pristine());
    select_only(&ctx, &mut app, "Packet");
    click(&ctx, &mut app, "Apply import");
    settle(&ctx, &mut app);
    let id = app.types.store().find(ROOT, "Packet").unwrap().id;
    assert_eq!(app.worker_epoch, client);
    assert_eq!(app.selected, selected);
    let source = &app.types.provenance(id).unwrap().sources[0];
    assert_eq!(source.kind, SourceKind::Pdb);
    assert_eq!(source.sha256, hash);
    assert!(app.types.store().find(ROOT, "Link").is_some());
    click(&ctx, &mut app, "Undo");
    settle(&ctx, &mut app);
    assert!(app.types.store().is_empty());
    click(&ctx, &mut app, "Redo");
    settle(&ctx, &mut app);
    assert_eq!(app.types.provenance(id).unwrap().sources[0].sha256, hash);
    assert_eq!(app.pdb_name(entry), Some("plus_weight"));
}

#[cfg(windows)]
#[test]
fn debug_transfer_discards_a_reply_when_the_selection_changes() {
    let Some(binary) = std::env::var_os("GHIDRA_RUST_TEST_RECORDS_DWARF") else {
        return;
    };
    let ctx = context();
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = false;
    app.start_open(binary.into(), false, None, &ctx);
    settle_debug_worker(&ctx, &mut app);
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Debug info");
    click(&ctx, &mut app, "Review embedded DWARF");
    assert!(matches!(
        app.pending.as_ref().map(|p| &p.request),
        Some(Request::DebugTypes { .. })
    ));
    app.selection_generation = app.selection_generation.wrapping_add(1);
    settle_debug_worker(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().transfer.is_none());
    assert!(app.types.pristine() && app.file_job.is_none());
    assert!(app.client.is_some());
}

#[cfg(windows)]
#[test]
fn debug_transfer_retires_a_finished_preview_with_its_worker() {
    let Some(binary) = std::env::var_os("GHIDRA_RUST_TEST_RECORDS_DWARF") else {
        return;
    };
    let ctx = context();
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = false;
    app.start_open(binary.into(), false, None, &ctx);
    settle_debug_worker(&ctx, &mut app);
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Debug info");
    click(&ctx, &mut app, "Review embedded DWARF");
    settle_debug_worker(&ctx, &mut app);
    assert!(labels(&ctx, &mut app).iter().any(|s| s == "Apply import"));
    app.stop_worker();
    frame(&ctx, &mut app, vec![]);
    assert!(app.type_manager.as_ref().unwrap().transfer.is_none());
    assert!(app.types.pristine() && app.file_job.is_none());
    assert!(!labels(&ctx, &mut app).iter().any(|s| s == "Apply import"));
}

fn labels(ctx: &egui::Context, app: &mut DesktopApp) -> Vec<String> {
    rendered_text(&frame(ctx, app, vec![]))
}

fn wait_for(ctx: &egui::Context, app: &mut DesktopApp, label: &str) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let text = labels(ctx, app);
        if text.iter().any(|s| s == label) {
            return;
        }
        assert!(Instant::now() < until, "waiting for {label:?} in {text:?}");
        std::thread::yield_now();
    }
}

fn open(ctx: &egui::Context, app: &mut DesktopApp, name: &str) {
    wait_for(ctx, app, name);
    assert!(app.file_dialogs.is_open());
    click(ctx, app, name);
    click(ctx, app, "Open");
    settle(ctx, app);
    assert!(!app.file_dialogs.is_open());
}

fn import(ctx: &egui::Context, app: &mut DesktopApp) {
    app.begin_type_manager();
    frame(ctx, app, vec![]);
    click(ctx, app, "Import…");
    frame(ctx, app, vec![]);
}

fn paste(ctx: &egui::Context, app: &mut DesktopApp, source: &str) {
    let output = frame(ctx, app, vec![]);
    let editor = output
        .shapes
        .iter()
        .find_map(|shape| {
            if let egui::epaint::Shape::Text(t) = &shape.shape
                && t.galley.text().starts_with("typedef struct Node")
            {
                Some(t.pos + vec2(10., 5.))
            } else {
                None
            }
        })
        .expect("empty C declaration editor");
    frame(ctx, app, pointer_events(editor));
    frame(ctx, app, vec![Event::Paste(source.into())]);
    click(ctx, app, "Parse and preview");
    settle(ctx, app);
}

fn select_only(ctx: &egui::Context, app: &mut DesktopApp, query: &str) {
    click(ctx, app, "None");
    click(ctx, app, "Filter name or kind");
    frame(ctx, app, vec![Event::Text(query.into())]);
    click(ctx, app, "Select visible");
    assert!(!labels(ctx, app).iter().any(|t| t == "Apply import"));
    click(ctx, app, "Update preview");
    settle(ctx, app);
}

#[test]
fn preprocessing_uses_the_existing_review_and_restores_batch_provenance() {
    let ctx = context();
    let mut app = semantic_app();
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Preprocess selected headers");
    paste(
        &ctx,
        &mut app,
        "#define WORDS 3\nstruct Sample { uint32_t data[WORDS]; };",
    );
    assert!(app.types.pristine());
    click(&ctx, &mut app, "Apply import");
    settle(&ctx, &mut app);
    let id = app.types.store().find(ROOT, "Sample").unwrap().id;
    let history = app.types.provenance(id).unwrap().clone();
    assert_eq!(history.sources[0].kind, SourceKind::Preprocessed);
    assert_eq!(history.sources[0].line, Some(2));
    click(&ctx, &mut app, "Undo");
    settle(&ctx, &mut app);
    assert!(app.types.store().is_empty());
    click(&ctx, &mut app, "Redo");
    settle(&ctx, &mut app);
    assert_eq!(app.types.provenance(id), Some(&history));
}

#[test]
fn standard_subset_is_reviewed_and_undoable_as_one_project_edit() {
    let ctx = context();
    let mut app = semantic_app();
    let initial = app.revision;
    let selected = app.selected;
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Standard types");
    click(&ctx, &mut app, "Windows SDK subset");
    assert!(
        app.file_job.is_none(),
        "a PE collection is disabled for ELF"
    );
    click(&ctx, &mut app, "Common C");
    settle(&ctx, &mut app);
    select_only(&ctx, &mut app, "CCompare");
    click(&ctx, &mut app, "Result");
    assert!(
        labels(&ctx, &mut app)
            .iter()
            .any(|s| s.contains("returns int"))
    );
    assert!(app.types.pristine() && !app.dirty());
    click(&ctx, &mut app, "Apply import");
    settle(&ctx, &mut app);
    let id = app.types.store().find(ROOT, "CCompare").unwrap().id;
    assert_eq!(app.types.store().len(), 1);
    assert_eq!(app.revision, initial + 1);
    assert_eq!(app.selected, selected);
    assert!(app.code.is_none() && app.dirty());
    let history = app.types.provenance(id).unwrap().clone();
    assert_eq!(history.sources[0].kind, SourceKind::Standard);
    click(&ctx, &mut app, "Undo");
    settle(&ctx, &mut app);
    assert!(app.types.store().is_empty() && app.types.provenance(id).is_none());
    click(&ctx, &mut app, "Redo");
    settle(&ctx, &mut app);
    assert_eq!(app.types.provenance(id), Some(&history));
}

#[test]
fn pasted_conflicts_need_a_fresh_preview_and_cannot_resize_past_the_section() {
    let ctx = context();
    let mut app = data_app();
    let (id, _) = app
        .types
        .commit(Abi::X64Gcc, |edit| {
            let id = edit.insert(TypeRecord::new(
                "Word",
                Kind::typedef(Ty::builtin(BuiltinId::UInt32)),
            ))?;
            edit.set_memory_type(0x203c, Some(Ty::user(id)))?;
            Ok(id)
        })
        .unwrap();
    let before = app.types.clone();
    import(&ctx, &mut app);
    paste(
        &ctx,
        &mut app,
        "typedef uint64_t Word; struct Entry { Word tag; };",
    );
    click(&ctx, &mut app, "Project");
    let current = labels(&ctx, &mut app);
    assert!(
        current.iter().any(|s| s.contains("Size 4 B")),
        "{current:?}"
    );
    click(&ctx, &mut app, "Result");
    let result = labels(&ctx, &mut app);
    assert!(result.iter().any(|s| s.contains("Size 8 B")), "{result:?}");
    assert!(
        result.iter().any(|s| s.contains("/Word_conflict2")),
        "{result:?}"
    );
    click(&ctx, &mut app, "Complete forwards or rename");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Replace project");
    click(&ctx, &mut app, "Update preview");
    settle(&ctx, &mut app);
    let text = labels(&ctx, &mut app);
    assert!(text.iter().any(|s| s.contains("data section")), "{text:?}");
    assert!(!text.iter().any(|s| s.starts_with("Apply")));
    assert!(before.same_snapshot(&app.types));
    click(&ctx, &mut app, "Replace project");
    frame(&ctx, &mut app, vec![]);
    click(&ctx, &mut app, "Keep project");
    click(&ctx, &mut app, "Update preview");
    settle(&ctx, &mut app);
    click(&ctx, &mut app, "Apply import");
    settle(&ctx, &mut app);
    assert_eq!(app.types.store().memory_at(0x203f).unwrap().2, 4);
    let entry = app.types.store().find(ROOT, "Entry").unwrap();
    assert!(entry.refers_to(id));
    assert_eq!(
        app.types.provenance(entry.id).unwrap().sources[0].name,
        "Pasted.h"
    );
    assert!(app.types.provenance(id).is_none());
}

#[test]
fn cancel_invalid_input_and_stale_reviews_leave_the_project_untouched() {
    let ctx = context();
    let mut app = keyboard_app();
    import(&ctx, &mut app);
    click(&ctx, &mut app, "Add header…");
    wait_for(&ctx, &mut app, "Add a local C header");
    click(&ctx, &mut app, "Cancel");
    settle(&ctx, &mut app);
    paste(&ctx, &mut app, "typedef int Draft;\n#define SIZE 5");
    let text = labels(&ctx, &mut app);
    assert!(text.iter().any(|s| s.contains("Pasted.h:2:1")), "{text:?}");
    click(&ctx, &mut app, "Back to manager");
    click(&ctx, &mut app, "Import…");
    paste(&ctx, &mut app, "typedef int Draft;");
    assert!(labels(&ctx, &mut app).iter().any(|s| s == "Apply import"));
    app.selection_generation += 1;
    frame(&ctx, &mut app, vec![]);
    let manager = app.type_manager.as_ref().unwrap();
    assert!(manager.transfer.is_none());
    assert!(
        manager
            .checks
            .error
            .as_deref()
            .unwrap()
            .contains("selection changed")
    );
    click(&ctx, &mut app, "Import…");
    click(&ctx, &mut app, "Standard types");
    click(&ctx, &mut app, "ELF");
    app.revision += 1;
    settle(&ctx, &mut app);
    assert!(app.type_manager.as_ref().unwrap().transfer.is_none());
    assert!(app.types.pristine() && !app.types.can_undo());
}

#[test]
fn explicit_files_preview_dependencies_and_transfer_between_independent_projects() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/type_import");
    let image = dir.path().join("image");
    let bytes = [0x42; 256];
    fs::write(&image, bytes).unwrap();
    let ctx = context();
    let mut first = keyboard_app();
    first.binary_path = Some(image.clone());
    let info = first.info.as_mut().unwrap();
    info.path = image.display().to_string();
    info.sha256 = format!("{:x}", Sha256::digest(bytes));
    info.source_identity = FileIdentity::from_file(&fs::File::open(&image).unwrap());
    first.binary_protection = Some(
        BinaryProtection::open(&image)
            .unwrap()
            .bind_snapshot(info)
            .unwrap(),
    );
    import(&ctx, &mut first);
    for name in ["shared.h", "frame.h"] {
        let path = dir.path().join(name);
        fs::copy(fixtures.join(name), &path).unwrap();
        click(&ctx, &mut first, "Add header…");
        open(&ctx, &mut first, name);
        fs::remove_file(&path).unwrap();
    }
    click(&ctx, &mut first, "Parse and preview");
    settle(&ctx, &mut first);
    select_only(&ctx, &mut first, "Queue");
    click(&ctx, &mut first, "Apply import");
    settle(&ctx, &mut first);
    let count = first.types.store().len();
    assert!(count >= 4 && first.types.store().find(ROOT, "inspect").is_none());
    assert_eq!(first.type_manager.as_ref().unwrap().draft.name(), "Queue");
    click(&ctx, &mut first, "Export…");
    click(&ctx, &mut first, "Preview export");
    settle(&ctx, &mut first);
    let text = labels(&ctx, &mut first);
    assert!(text.iter().any(|s| s == "Dependency"), "{text:?}");
    assert!(text.iter().any(|s| s == "Visitor"));
    click(&ctx, &mut first, "Save library…");
    wait_for(&ctx, &mut first, "types.grtypes");
    click(&ctx, &mut first, "Save");
    settle(&ctx, &mut first);
    let file = dir.path().join("types.grtypes");
    assert!(file.is_file(), "{:?}", labels(&ctx, &mut first));
    assert_eq!(fs::read(&image).unwrap(), bytes);
    drop(first);

    let ctx = context();
    let mut second = keyboard_app();
    second.binary_path = Some(image);
    import(&ctx, &mut second);
    click(&ctx, &mut second, "Type library");
    click(&ctx, &mut second, "Open .grtypes…");
    open(&ctx, &mut second, "types.grtypes");
    fs::remove_file(file).unwrap();
    click(&ctx, &mut second, "Apply import");
    settle(&ctx, &mut second);
    assert_eq!(second.types.store().len(), count);
    let frame = second.types.store().find(ROOT, "Frame").unwrap();
    let history = &second.types.provenance(frame.id).unwrap().sources;
    assert_eq!(history[0].name, "frame.h");
    assert_eq!(history[1].kind, SourceKind::Library);
    click(&ctx, &mut second, "Undo");
    settle(&ctx, &mut second);
    assert!(second.types.store().is_empty());
}
