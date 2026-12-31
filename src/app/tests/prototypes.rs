use super::*;
use crate::type_store::{
    Abi, BuiltinId, Composite, Convention, Field, FunctionShape, Kind, Param, Ty, TypeRecord,
};

#[cfg(windows)]
#[path = "../../../tests/support/prototype_image.rs"]
mod prototype_image;

fn context() -> egui::Context {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    ctx
}

fn frame(app: &mut DesktopApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000., 640.),
            )),
            events,
            ..Default::default()
        },
        |_| app.signature_window(ctx),
    );
    output.textures_delta.clear();
    output
}

fn click(app: &mut DesktopApp, ctx: &egui::Context, label: &str) {
    let output = frame(app, ctx, vec![]);
    let pos = text_position(&output, label, 0) + egui::vec2(5., 4.);
    frame(app, ctx, pointer_events(pos));
}

fn populate(app: &mut DesktopApp) {
    let abi = signatures::layout_abi(app.info.as_ref().unwrap()).unwrap();
    app.types
        .commit(abi, |tx| {
            let object = tx.insert(TypeRecord::new(
                "RefinedMeter",
                Kind::Struct(Composite::packed(vec![
                    Field::new("reading", Ty::builtin(BuiltinId::Int)),
                    Field::new("adjustment", Ty::builtin(BuiltinId::Int)),
                ])),
            ))?;
            tx.insert(TypeRecord::new(
                "LookupMeter",
                Kind::FunctionDef(FunctionShape {
                    ret: Ty::pointer(Ty::user(object)),
                    params: vec![
                        Param {
                            name: "samples".into(),
                            ty: Ty::pointer(Ty::user(object)),
                        },
                        Param {
                            name: "ordinal".into(),
                            ty: Ty::builtin(BuiltinId::Int32),
                        },
                    ],
                    convention: Convention::Default,
                    varargs: false,
                }),
            ))
        })
        .unwrap();
}

fn edit(app: &mut DesktopApp, ctx: &egui::Context) {
    app.begin_signature_editor();
    assert!(app.signature_editor.is_some(), "{}", app.status);
    frame(app, ctx, vec![]);
    click(app, ctx, "Use definition…");
    frame(app, ctx, vec![]);
    click(app, ctx, "LookupMeter");
    frame(app, ctx, vec![]);
    let registers = match app.signature_editor.as_ref().unwrap().abi {
        Abi::X64Windows => ["RAX:8", "RCX:8", "RDX:4"],
        Abi::X64Gcc => ["RAX:8", "RDI:8", "RSI:4"],
        other => panic!("unexpected fixture ABI {other:?}"),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let output = frame(app, ctx, vec![]);
        let text = rendered_text(&output);
        if registers
            .iter()
            .all(|label| text.iter().any(|t| t == label))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "preview did not settle: {text:?}"
        );
        std::thread::yield_now();
    }
}

#[test]
fn picker_edits_the_draft_and_only_the_current_storage_preview_enables_apply() {
    let ctx = context();
    let mut app = semantic_app();
    populate(&mut app);
    edit(&mut app, &ctx);
    click(&mut app, &ctx, "Image default");
    frame(&mut app, &ctx, vec![]);
    click(&mut app, &ctx, "Microsoft x64");
    frame(&mut app, &ctx, vec![]);
    let before = app
        .signature_editor
        .as_ref()
        .unwrap()
        .signature(&app.types)
        .unwrap();
    assert_eq!(
        before.convention,
        signatures::CallingConvention::MicrosoftX64
    );
    assert_eq!(before.parameters[0].name, "samples");
    click(&mut app, &ctx, "int32_t");
    frame(&mut app, &ctx, vec![]);
    // Leave the search field distinct from the matching row we will click.
    frame(&mut app, &ctx, vec![egui::Event::Text("doub".into())]);
    click(&mut app, &ctx, "double");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = rendered_text(&frame(&mut app, &ctx, vec![]));
        if text.iter().any(|t| t == "XMM1:8") {
            assert!(!text.iter().any(|t| t == "RSI:4"));
            break;
        }
        assert!(Instant::now() < deadline, "wrong preview: {text:?}");
        std::thread::yield_now();
    }
    let editor = app.signature_editor.as_mut().unwrap();
    assert_eq!(
        editor.parameters[1].ty.unwrap().base,
        signatures::SignatureBase::F64
    );
    editor.parameters[0].ty = None;
    frame(&mut app, &ctx, vec![]);
    click(&mut app, &ctx, "Apply");
    assert!(app.signature_editor.is_some() && app.signature_change.is_none());
    click(&mut app, &ctx, "Cancel");
    assert!(app.signature_editor.is_none() && app.session.as_ref().unwrap().signatures.is_empty());
    assert!(!app.dirty());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn real_desktop_replay_refreshes_manual_code_and_undo_restores_the_selected_caller() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let Some(binary) = prototype_image::build(dir.path(), "x86_64-pc-windows-msvc") else {
        return;
    };
    #[cfg(target_os = "linux")]
    let binary = dir.path().join("signature");
    #[cfg(target_os = "linux")]
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-O0",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-pie",
                "-no-pie",
                "-nostdlib",
                "-Wl,-e,fixture_entry",
                "tests/fixtures/prototype_abi.c",
                "-o"
            ])
            .arg(&binary)
            .status()
            .unwrap()
            .success()
    );
    let ctx = context();
    let mut app = DesktopApp::empty(None);
    app.auto_decompile = true;
    app.program.scope = program_listing::ListingScope::Function;
    let wait = |app: &mut DesktopApp, ready: &dyn Fn(&DesktopApp) -> bool| {
        let until = Instant::now() + DEADLINE;
        loop {
            app.poll_graph_preparation(&ctx);
            app.poll_worker(&ctx);
            app.analyze_prompt = None;
            if ready(app) {
                break;
            }
            assert!(
                Instant::now() < until && app.signature_error.is_none(),
                "status={} error={:?} opening={} pending={:?} graph={:?} code={}",
                app.status,
                app.signature_error,
                app.opening.is_some(),
                app.pending.as_ref().map(|p| &p.request),
                app.view().map(|v| v.address),
                app.decompiled()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    app.start_open(binary, false, None, &ctx);
    wait(&mut app, &|a| a.code.is_some());
    let address = |name| {
        app.info
            .as_ref()
            .unwrap()
            .functions
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .address
    };
    let callee = address("next_meter");
    let caller = address("read_next");
    let rendered = |app: &DesktopApp, entry| {
        app.code
            .as_ref()
            .is_some_and(|code| code.address() == entry)
    };
    app.navigate(caller, true, &ctx);
    wait(&mut app, &|a| rendered(a, caller));
    let original = app.decompiled().to_owned();
    app.navigate(callee, true, &ctx);
    wait(&mut app, &|a| rendered(a, callee));
    app.auto_decompile = false;
    let selected = app.selected;
    let old_epoch = app.worker_epoch;
    populate(&mut app);
    edit(&mut app, &ctx);
    click(&mut app, &ctx, "Apply");
    assert!(
        app.signature_change.is_some() && app.file_job.is_some(),
        "{}",
        app.status
    );
    assert!(app.session.as_ref().unwrap().signatures.is_empty());
    wait(&mut app, &|a| {
        rendered(a, callee) && a.signature_change.is_none()
    });
    assert_ne!(app.worker_epoch, old_epoch);
    assert_eq!(app.selected, selected);
    assert_eq!(app.session.as_ref().unwrap().version, 4);
    assert_eq!(app.undo.len(), 1);
    assert!(app.decompiled().contains("samples"), "{}", app.decompiled());
    app.auto_decompile = true;
    app.navigate(caller, true, &ctx);
    wait(&mut app, &|a| rendered(a, caller));
    assert!(
        app.decompiled().contains("adjustment"),
        "{}",
        app.decompiled()
    );
    let site = app
        .view()
        .unwrap()
        .calls
        .iter()
        .find(|c| c.target == Some(callee))
        .unwrap()
        .address;
    app.select_instruction(site);
    app.auto_decompile = false;
    app.undo(&ctx);
    assert!(app.signature_change.is_some(), "{}", app.status);
    wait(&mut app, &|a| {
        rendered(a, caller) && a.signature_change.is_none()
    });
    assert_eq!(app.selected, Some(site));
    assert_eq!(app.decompiled(), original);
    assert!(app.session.as_ref().unwrap().signatures.is_empty() && app.undo.is_empty());
    app.client.take().unwrap().stop_and_wait().unwrap();
}
