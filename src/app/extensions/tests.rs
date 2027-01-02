use super::*;
use crate::app::tests::keyboard_app;
use crate::extensions::{MAX_COMMANDS, MAX_MANIFEST, Source};
use crate::search_text::TextSources;

const EXAMPLE: &str = include_str!("../../../examples/extensions/fixture-inspection.grext");

fn example() -> Manifest {
    serde_json::from_str(EXAMPLE).unwrap()
}

#[test]
fn review_escapes_direction_controls_without_changing_the_query() {
    let text = "from\u{202e}to\u{2028}é\\u202e";
    let search = Search::Text {
        query: text.into(),
        match_case: true,
        source: Source::Labels,
    };
    let preview = search.review();
    assert!(!preview.chars().any(theme::label_control));
    assert!(preview.contains("from\\u202eto\\u2028é\\\\u202e"));
    let Search::Text { query, .. } = serde_json::from_str(&preview).unwrap() else {
        panic!("expected a text query");
    };
    assert_eq!(query, text);
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl DesktopApp {
    /// Only the native test's own example can pass this confirmation.
    pub(in crate::app) fn accept_fixture_extension(
        &mut self,
        ctx: &egui::Context,
    ) -> Result<(), String> {
        let manifest = self
            .extensions
            .preview
            .as_ref()
            .ok_or("No extension preview")?;
        if serde_json::to_value(manifest).unwrap() != serde_json::to_value(example()).unwrap() {
            return Err("Wrong manifest in the extension preview".into());
        }
        let catalog = self
            .preferences
            .catalog()
            .ok_or("No preferences")?
            .with(manifest.clone())?;
        self.extensions = Default::default();
        self.save_extensions(catalog, ctx);
        Ok(())
    }
}

#[test]
fn the_manager_can_review_and_disable_an_installed_package_without_running_it() {
    use crate::app::tests::{pointer_events, rendered_text, text_position};
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let frame = |app: &mut DesktopApp, events| {
        crate::app::tests::test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000., 860.),
                )),
                events,
                ..Default::default()
            },
            |_| app.extension_dialog(&ctx),
        )
    };
    let click = |app: &mut DesktopApp, text: &str| {
        frame(app, vec![]);
        frame(app, vec![]);
        let out = frame(app, vec![]);
        let pos = text_position(&out, text, 1);
        frame(app, pointer_events(pos));
    };
    let mut app = keyboard_app();
    app.review_extension(Ok(Some(example())));
    for _ in 0..3 {
        frame(&mut app, vec![]);
    }
    let preview = rendered_text(&frame(&mut app, vec![]));
    assert!(
        preview.iter().any(|s| s.contains("D9 6E A5 ?? B7 C8")),
        "{preview:?}"
    );
    click(&mut app, "Install and enable");
    assert_eq!(
        app.preferences
            .catalog()
            .unwrap()
            .actions()
            .filter(|(key, _)| key.starts_with("fixture.tools/"))
            .count(),
        3
    );
    assert!(app.extensions.open);
    click(&mut app, "Manifest");
    for _ in 0..10 {
        frame(&mut app, vec![]);
    }
    let text = rendered_text(&frame(&mut app, vec![]));
    assert!(text.iter().any(|s| s == "fixture.tools/marker"), "{text:?}");
    assert!(
        text.iter().any(|s| s.contains("D9 6E A5 ?? B7 C8")),
        "{text:?}"
    );
    let id = egui::Id::unique(("extension-enabled", "fixture.tools"));
    let button = ctx.read_response(id).expect("enabled switch");
    let point = button.rect.center();
    assert!(
        ctx.content_rect().contains(point) && button.interact_rect.contains(point),
        "{button:?}"
    );
    frame(&mut app, vec![egui::Event::PointerMoved(point)]);
    frame(&mut app, pointer_events(point));
    assert_eq!(
        app.preferences
            .catalog()
            .unwrap()
            .actions()
            .filter(|(key, _)| key.starts_with("fixture.tools/"))
            .count(),
        0
    );
    assert!(app.searches.current.is_none());
}

#[test]
fn reviewed_commands_follow_active_search_guards_and_never_auto_run() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.grext");
    std::fs::write(&path, EXAMPLE).unwrap();
    let manifest = Manifest::load(&path).unwrap();
    app.review_extension(Ok(Some(manifest.clone())));
    assert!(
        app.preferences
            .catalog()
            .unwrap()
            .actions()
            .all(|(key, _)| !key.starts_with("fixture.tools/"))
    );
    app.execute_extension("fixture.tools/branches", &ctx);
    assert!(app.searches.current.is_none());
    app.extensions = Default::default();
    let mut catalog = Catalog::default().with(manifest).unwrap();
    app.save_extensions(catalog.clone(), &ctx);
    assert_eq!(
        app.preferences
            .catalog()
            .unwrap()
            .actions()
            .filter(|(key, _)| key.starts_with("fixture.tools/"))
            .count(),
        3
    );
    assert!(app.searches.current.is_none());
    app.execute_extension("fixture.tools/branches", &ctx);
    assert_eq!(app.tab, Tab::Search);
    let generation = app.generation;
    let text = app.text_search_mut().unwrap();
    assert_eq!(text.binding.generation, generation);
    assert_eq!(text.spec.sources, TextSources::NAMES);
    assert_eq!(text.spec.query, "branch_loop");
    let (sender, receiver) = mpsc::sync_channel(1);
    app.file_job = Some(receiver);
    app.execute_extension("fixture.tools/marker", &ctx);
    assert!(app.text_search_mut().is_some());
    drop(sender);
    app.file_job = None;
    app.execute_extension("fixture.tools/marker", &ctx);
    let view = app.searches.current.as_ref().unwrap();
    let id = view.id;
    let SearchKind::Memory(search) = &view.kind else {
        panic!("expected memory search")
    };
    assert!(search.session.is_some());
    assert!(search.pattern.contains("??"));
    catalog.entries[0].enabled = false;
    app.save_extensions(catalog, &ctx);
    app.execute_extension("fixture.tools/branches", &ctx);
    assert_eq!(app.searches.current.as_ref().unwrap().id, id);
    assert!(
        app.preferences
            .catalog()
            .unwrap()
            .actions()
            .all(|(key, _)| !key.starts_with("fixture.tools/"))
    );
}

#[test]
fn strict_extension_files_reject_unknown_operations_fields_budgets_and_versions() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("commands.grext");
    for bad in [
        EXAMPLE.replace(": 1,", ": 2,"),
        EXAMPLE.replace("branch_loop", ""),
        EXAMPLE.replace("Fixture tools", "Fixture\\ntools"),
        EXAMPLE.replace("fixture.tools", "../tools"),
        EXAMPLE.replace("marker\"", "branches\""),
        EXAMPLE.replace("D9 6E A5 ?? B7 C8", "??"),
        EXAMPLE.replace("\"hex\"", "\"exec\""),
        EXAMPLE.replace("\"hex\"", "\"hex\", \"script\":\"ignored\""),
        EXAMPLE.replace("\"commands\":", "\"activate\":true, \"commands\":"),
        format!("{EXAMPLE}{}", " ".repeat(MAX_MANIFEST as usize)),
    ] {
        std::fs::write(&file, &bad).unwrap();
        assert!(Manifest::load(&file).is_err(), "{bad}");
    }
    let mut m = example();
    m.commands = vec![m.commands.remove(0); MAX_COMMANDS + 1];
    assert!(serde_json::from_slice::<Manifest>(&serde_json::to_vec(&m).unwrap()).is_err());
}

#[test]
fn replacing_a_package_is_atomic_and_limits_include_disabled_entries() {
    let mut catalog = Catalog::default().with(example()).unwrap();
    let mut replacement = example();
    replacement.commands.remove(0);
    catalog = catalog.with(replacement).unwrap();
    assert!(catalog.resolve("fixture.tools/branches").is_none());
    assert_eq!(
        catalog
            .actions()
            .filter(|(key, _)| key.starts_with("fixture.tools/"))
            .count(),
        2
    );
    for i in 1..MAX_INSTALLED {
        let mut m = example();
        m.id = format!("fixture.{i}");
        catalog = catalog.with(m).unwrap();
    }
    catalog.entries[0].enabled = false;
    let mut extra = example();
    extra.id = "over".into();
    assert!(catalog.with(extra).is_err());
    let restored: Catalog = serde_json::from_slice(&serde_json::to_vec(&catalog).unwrap()).unwrap();
    restored.validate().unwrap();
    assert!(restored.resolve("fixture.tools/marker").is_none());
    assert!(restored.resolve("fixture.1/marker").is_some());
}

fn strings_app() -> (tempfile::TempDir, DesktopApp) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.bin");
    let mut bytes = vec![0u8; 512];
    for i in [256, 288, 320] {
        bytes[i..i + 5].copy_from_slice(b"hello");
    }
    std::fs::write(&path, bytes).unwrap();
    let mut app = keyboard_app();
    let info = app.info.as_mut().unwrap();
    let guard = BinaryProtection::open(&path).unwrap();
    info.path = path.display().to_string();
    info.file_len = 512;
    info.source_identity = FileIdentity::from_file(guard.retained_file());
    info.sha256 = crate::session::fingerprint(&path).unwrap();
    info.sections.push(SectionInfo {
        address: 0x2000,
        size: 256,
        file_offset: 256,
        file_size: 256,
        executable: false,
        name: ".data".into(),
        arm_mode: None,
    });
    app.session = Some(Session::new(info.sha256.clone()));
    app.binary_protection = Some(guard.bind_snapshot(info).unwrap());
    app.strings_scanned = true;
    for address in [0x1000, 0x2000, 0x2020, 0x2040, 0x20fe] {
        app.strings.push(StringEntry {
            address,
            length: Some(5),
            encoding: "ASCII".into(),
            text: "hello".into(),
        });
    }
    (dir, app)
}

fn finish(app: &mut DesktopApp, ctx: &egui::Context) {
    let event = app
        .file_job
        .take()
        .expect("job")
        .recv_timeout(Duration::from_secs(15))
        .unwrap();
    app.apply_file_event(event, ctx);
}

#[test]
fn selected_labels_are_one_protected_edit_and_preserve_analyst_records() {
    let (_dir, mut app) = strings_app();
    let ctx = egui::Context::default();
    app.edit_annotation(
        0x2000,
        Annotation {
            label: "owned".into(),
            ..Default::default()
        },
    )
    .unwrap();
    app.edit_annotation(
        0x2020,
        Annotation {
            comment: "keep".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let before = app.session.as_ref().unwrap().annotations.clone();
    app.execute_extension("@lens/labels", &ctx);
    finish(&mut app, &ctx);
    let rows = &mut app.extensions.output.as_mut().unwrap().output.rows;
    assert_eq!(rows.len(), 2);
    assert!(matches!(rows[0].link, Link::Address(0x2020)));
    rows[1].checked = false;
    app.extensions.close();
    app.apply_selected(&ctx).unwrap();
    finish(&mut app, &ctx);
    let after = &app.session.as_ref().unwrap().annotations;
    assert_eq!(after[&0x2020].comment, "keep");
    assert_eq!(after[&0x2020].label, "s_hello_2020");
    assert!(!after.contains_key(&0x2040));
    assert_eq!(after[&0x2000].label, "owned");
    app.extensions.close();
    app.undo(&ctx);
    assert_eq!(app.session.as_ref().unwrap().annotations, before);
    app.redo(&ctx);
    assert_eq!(
        app.session.as_ref().unwrap().annotations[&0x2020].label,
        "s_hello_2020"
    );
}

#[test]
fn cancellation_permission_revocation_selection_and_late_edits_veto_publication() {
    let (_dir, mut app) = strings_app();
    let ctx = egui::Context::default();
    app.execute_extension("@lens/labels", &ctx);
    app.extensions
        .stop
        .as_ref()
        .unwrap()
        .store(true, Ordering::Relaxed);
    finish(&mut app, &ctx);
    assert!(app.extensions.output.is_none());
    app.extensions.close();
    app.execute_extension("@lens/labels", &ctx);
    app.selected = Some(0x1040);
    finish(&mut app, &ctx);
    assert!(app.extensions.output.is_none());
    app.extensions.close();
    app.execute_extension("@lens/labels", &ctx);
    finish(&mut app, &ctx);
    app.extensions.close();
    let mut denied = Catalog::default();
    denied.denied.push("@lens".into());
    app.save_extensions(denied, &ctx);
    assert!(app.apply_selected(&ctx).is_err());
    assert!(app.run_command("@lens/labels", &ctx).is_err());
    app.save_extensions(Catalog::default(), &ctx);
    app.execute_extension("@lens/labels", &ctx);
    finish(&mut app, &ctx);
    app.extensions.close();
    app.apply_selected(&ctx).unwrap();
    app.edit_annotation(
        0x2000,
        Annotation {
            label: "manual".into(),
            ..Default::default()
        },
    )
    .unwrap();
    finish(&mut app, &ctx);
    let notes = &app.session.as_ref().unwrap().annotations;
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[&0x2000].label, "manual");
    assert!(app.extensions.undo.is_none());
}

#[test]
fn direct_call_and_exact_string_sites_do_not_link_nearby_addresses() {
    let (_dir, mut app) = strings_app();
    let ctx = egui::Context::default();
    app.call_index = Some(Arc::new(crate::call_analysis::CallIndex::new(
        CallAnalysis {
            references: vec![CallReference {
                caller: 0x1000,
                address: 0x1005,
                target: 0x1040,
            }],
            data: Some(DataAnalysis {
                references: vec![
                    DataReference {
                        function: 0x1000,
                        address: 0x1002,
                        target: 0x2001,
                        size: 1,
                        access: DataAccess::Read,
                        provenance: Default::default(),
                    },
                    DataReference {
                        function: 0x1000,
                        address: 0x1003,
                        target: 0x2020,
                        size: 1,
                        access: DataAccess::Read,
                        provenance: Default::default(),
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        },
    )));
    app.execute_extension("@flow/callees", &ctx);
    let rows = &app.extensions.output.as_ref().unwrap().output.rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text, "next");
    assert_eq!(rows[0].sites, [0x1005]);
    app.extensions.close();
    app.execute_extension("@lens/refs", &ctx);
    finish(&mut app, &ctx);
    let rows = &app.extensions.output.as_ref().unwrap().output.rows;
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0].link, Link::Address(0x2020)));
    assert_eq!(rows[0].sites, [0x1003]);
}

#[test]
fn pins_permissions_and_removal_round_trip_without_crossing_package_kinds() {
    let mut cat = Catalog::default().with(example()).unwrap();
    let tool = Tool::load(Path::new("examples/extensions/assignment-labels.grtool")).unwrap();
    cat = cat.with_tool(tool.clone()).unwrap();
    let mut bad = tool.clone();
    bad.scope = Scope::Notes;
    assert!(cat.with_tool(bad).is_err());
    let mut bad = tool;
    bad.id = "fixture.tools".into();
    assert!(cat.with_tool(bad).is_err());
    cat.pins.push("@lens/refs".into());
    cat.denied.push("@lens".into());
    cat.disabled.push("@flow".into());
    cat.remove("@hex");
    let mut restored: Catalog = serde_json::from_slice(&serde_json::to_vec(&cat).unwrap()).unwrap();
    restored.validate().unwrap();
    assert!(restored.pinned("@lens/refs"));
    assert!(restored.packages().iter().any(|p| p.matches("callees", 2)));
    assert!(restored.actions().any(|(k, _)| k == "@lens/refs"));
    assert!(
        !restored
            .actions()
            .any(|(k, _)| k == "@lens/labels" || k.starts_with("@flow/") || k.starts_with("@hex/"))
    );
    restored.remove("@lens");
    assert!(!restored.pinned("@lens/refs"));
    restored.validate().unwrap();
}

#[test]
fn bridge_only_previews_matching_fields_from_selected_xml() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("selected.xml");
    std::fs::write(&path,r#"<PROGRAM NAME="test"><SYMBOL_TABLE><SYMBOL ADDRESS="1000" NAME="user" PRIMARY="y" SOURCE_TYPE="USER_DEFINED"/><SYMBOL ADDRESS="2000" NAME="auto" PRIMARY="y" SOURCE_TYPE="DEFAULT"/></SYMBOL_TABLE><COMMENTS><COMMENT TYPE="pre" ADDRESS="1001">review</COMMENT></COMMENTS><MEMORY_MAP><MEMORY_CONTENTS FILE_NAME="ignored"/></MEMORY_MAP></PROGRAM>"#).unwrap();
    let preview = |comments| {
        transfer::preview_xml(
            &path,
            "x86-64",
            &"ab".repeat(32),
            comments,
            &AtomicBool::new(false),
        )
        .unwrap()
    };
    assert_eq!(preview(false), [(0x1000, "user".into())]);
    assert_eq!(preview(true), [(0x1001, "Pre · review".into())]);
}

#[test]
fn project_structure_rows_open_the_exact_record() {
    use crate::type_store::{BuiltinId, Composite, Field, Kind, Ty, TypeRecord};
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    let abi = crate::project::type_abi(app.info.as_ref().unwrap()).unwrap();
    let (id, _) = app
        .types
        .commit(abi, |edit| {
            edit.insert(TypeRecord::new(
                "Measurement",
                Kind::Struct(Composite::packed(vec![Field::new(
                    "count",
                    Ty::builtin(BuiltinId::UInt32),
                )])),
            ))
        })
        .unwrap();
    app.execute_extension("@types/structures", &ctx);
    finish(&mut app, &ctx);
    let rows = &app.extensions.output.as_ref().unwrap().output.rows;
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0].link,Link::Record(record) if record==id));
    assert_eq!(rows[0].detail, "4 B");
    app.extensions.close();
    app.inspect_record(id);
    assert!(app.type_manager.is_some());
}

#[test]
fn chooser_preview_uses_only_selected_xml_and_never_applies_it() {
    let (tmp, mut app) = strings_app();
    let path = tmp.path().join("data.xml");
    std::fs::write(&path,r#"<PROGRAM NAME="preview"><COMMENTS><COMMENT TYPE="pre" ADDRESS="2000">note</COMMENT><COMMENT TYPE="pre" ADDRESS="9000">outside</COMMENT></COMMENTS></PROGRAM>"#).unwrap();
    let ctx = egui::Context::default();
    app.execute_extension("@bridge/comments", &ctx);
    app.file_dialogs
        .choose_extension_fixture(FileDialogKind::ExtensionXml, path);
    finish(&mut app, &ctx);
    let output = &app.extensions.output.as_ref().unwrap().output;
    assert!(matches!(output.rows[0].link, Link::Address(0x2000)));
    assert!(matches!(output.rows[1].link, Link::Unmapped(0x9000)));
    assert!(!output.labels);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
}

#[test]
#[ignore = "requires explicitly selected Python 3"]
fn script_install_requires_consent_each_time_and_can_only_propose_supplied_strings() {
    let (dir, mut app) = strings_app();
    let path = dir.path().join("labels.grtool");
    std::fs::write(&path,r#"{"api_version":1,"id":"example.labels","name":"Identify strings","title":"Label","scope":"strings","propose_labels":true,"python":["def scan(r):","    assert r['scope'] == 'strings'","    for row in r['records']:","        assert row['text'] == 'hello'","        yield row['address'], 'hello_' + str(row['address'])","serve(scan)"]}"#).unwrap();
    let ctx = egui::Context::default();
    app.choose_extension(&ctx);
    app.file_dialogs
        .choose_extension_fixture(FileDialogKind::OpenExtension, path);
    finish(&mut app, &ctx);
    let tool = app.extensions.tool.take().unwrap();
    app.extensions.close();
    app.save_extensions(Catalog::default().with_tool(tool).unwrap(), &ctx);
    assert!(app.file_job.is_none() && app.extensions.trust.is_none());
    let choose = |app: &mut DesktopApp| {
        app.execute_extension("example.labels/run", &ctx);
        app.file_dialogs.choose_extension_fixture(
            FileDialogKind::ExtensionTool,
            PathBuf::from(std::env::var_os("P6_TEST_PYTHON").unwrap()),
        );
        finish(app, &ctx);
        assert!(app.extensions.trust.is_some(), "{:?}", app.extensions.error);
        assert!(app.extensions.output.is_none());
    };
    choose(&mut app);
    app.extensions.close();
    choose(&mut app);
    app.extensions.open = false;
    app.trust_once(&ctx).unwrap();
    finish(&mut app, &ctx);
    assert!(app.extensions.error.is_none(), "{:?}", app.extensions.error);
    let out = &app.extensions.output.as_ref().unwrap().output;
    assert!(out.labels);
    assert_eq!(out.rows.len(), 3);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
}

#[test]
fn narrow_manager_switches_between_package_list_and_detail_and_opens_palette() {
    use crate::app::tests::{key_event, pointer_events, rendered_text, test_ui, text_position};
    let mut app = keyboard_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let frame = |app: &mut DesktopApp, events| {
        test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400., 760.),
                )),
                events,
                ..Default::default()
            },
            |_| app.extension_dialog(&ctx),
        )
    };
    app.extensions.open = true;
    app.extensions.browse = true;
    for _ in 0..4 {
        frame(&mut app, vec![]);
    }
    let list = frame(&mut app, vec![]);
    let pos = text_position(&list, "Call Paths", 1);
    assert!(pos.x < 400.);
    frame(&mut app, pointer_events(pos));
    for _ in 0..4 {
        frame(&mut app, vec![]);
    }
    let labels = rendered_text(&frame(&mut app, vec![]));
    assert!(labels.iter().any(|s| s == "Show callers"), "{labels:?}");
    assert!(!labels.iter().any(|s| s == "String Lens"));
    frame(
        &mut app,
        vec![key_event(
            egui::Key::P,
            egui::Modifiers::CTRL | egui::Modifiers::SHIFT,
        )],
    );
    assert!(app.commands.open() && !app.extensions.open);
}

#[test]
fn proposals_cannot_duplicate_an_analyst_name_or_each_other() {
    let (_dir, mut app) = strings_app();
    app.edit_annotation(
        0x1000,
        Annotation {
            label: "prior".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let prepare = |names: Vec<(u64, String)>| {
        transfer::prepare_labels(
            app.info.clone().unwrap(),
            app.session.clone().unwrap(),
            names,
        )
    };
    assert!(prepare(vec![(0x2000, "prior".into())]).is_err());
    assert!(prepare(vec![(0x2000, "same".into()), (0x2020, "same".into())]).is_err());
    assert!(prepare(vec![(0x2000, "first".into()), (0x2000, "second".into())]).is_err());
    assert!(prepare(vec![(0x1000, "replace".into())]).is_err());
}

#[test]
fn analyzer_review_rejects_project_inputs_and_changed_executables() {
    let (dir, app) = strings_app();
    let alias = dir.path().join("alias.exe");
    std::fs::hard_link(dir.path().join("fixture.bin"), &alias).unwrap();
    let mut guards = crate::save_guards::Capture::default();
    guards.binary(app.binary_protection.as_ref(), app.info.as_ref());
    assert!(runner::Executable::inspect(alias, &guards.resolve().unwrap()).is_err());
    let path = dir.path().join("tool.exe");
    std::fs::write(&path, b"first").unwrap();
    let exe = runner::Executable::inspect(path.clone(), &Default::default()).unwrap();
    std::fs::write(&path, b"different").unwrap();
    let request = sdk::Request {
        api_version: 1,
        scope: Scope::Functions,
        command: "run".into(),
        records: vec![],
        truncated: false,
    };
    let error = runner::execute(
        exe,
        Default::default(),
        None,
        &request,
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert!(
        error.contains("replaced") || error.contains("changed"),
        "{error}"
    );
}

#[test]
fn pin_promotes_the_right_enabled_command_in_the_real_palette() {
    use crate::app::tests::{key_event, test_ui};
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = keyboard_app();
    let mut cat = Catalog::default();
    cat.pins.push("@hex/wide".into());
    app.save_extensions(cat, &ctx);
    app.run_action(commands::Action::Palette, &ctx);
    for events in [
        vec![],
        vec![],
        vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
    ] {
        test_ui(
            &ctx,
            egui::RawInput {
                events,
                ..Default::default()
            },
            |_| app.handle_shortcuts(&ctx),
        );
    }
    let SearchKind::Memory(search) = &app.searches.current.as_ref().unwrap().kind else {
        panic!("Expected pinned memory command")
    };
    assert!(matches!(search.mode, MemoryMode::Utf16Le));
}

#[test]
fn label_review_clicks_commit_and_reverse_only_the_checked_rows() {
    use crate::app::tests::{pointer_events, rendered_text, test_ui};
    let (_dir, mut app) = strings_app();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let frame = |app: &mut DesktopApp, events| {
        test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1060., 810.),
                )),
                events,
                ..Default::default()
            },
            |_| app.extension_dialog(&ctx),
        )
    };
    let click = |app: &mut DesktopApp, label: &str| {
        for _ in 0..4 {
            frame(app, vec![]);
        }
        let out = frame(app, vec![]);
        let pos = out
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::Shape::Text(t) = &shape.shape
                    && t.galley.text() == label
                {
                    let point = t.pos + 0.5 * t.galley.size();
                    if ctx.content_rect().contains(point) && shape.clip_rect.contains(point) {
                        return Some(point);
                    }
                }
                None
            })
            .unwrap_or_else(|| panic!("Missing or clipped {label} in {:?}", rendered_text(&out)));
        frame(app, vec![egui::Event::PointerMoved(pos)]);
        frame(app, pointer_events(pos));
    };
    app.extensions.open = true;
    click(&mut app, "Suggest data labels");
    finish(&mut app, &ctx);
    click(&mut app, "s_hello_2020");
    click(&mut app, "Apply 2 selected");
    finish(&mut app, &ctx);
    let notes = &app.session.as_ref().unwrap().annotations;
    assert_eq!(notes.len(), 2);
    assert!(!notes.contains_key(&0x2020));
    click(&mut app, "Undo labels");
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
}
