use super::*;
use crate::app::tests::{
    key_event, keyboard_app, pointer_events, rendered_text, test_ui, text_position,
};

#[test]
fn tabs_are_on_demand_and_closing_keeps_the_workspace() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = keyboard_app();
    for tab in [
        Tab::Listing,
        Tab::Graph,
        Tab::Strings,
        Tab::Hex,
        Tab::References,
    ] {
        assert!(app.tab_belongs_to(tab, None));
    }
    for tab in [Tab::Crypto, Tab::Decode] {
        assert!(!app.tab_belongs_to(tab, None));
    }
    app.decode_loaded_bytes(0x1000, vec![0x41, 0x42]);
    app.execute_extension("@crypto/open", &ctx);
    assert_eq!(app.tab, Tab::Crypto);
    assert!(app.tab_belongs_to(Tab::Decode, None));
    assert!(app.pending.is_none() && app.queue.is_empty());
    app.tool_control(Tab::Decode, TabAction::Close, &ctx);
    assert!(!app.tab_belongs_to(Tab::Decode, None));
    assert_eq!(app.tab, Tab::Crypto);
    app.tool_control(Tab::Crypto, TabAction::Close, &ctx);
    assert_eq!(app.tab, Tab::Listing);
    app.execute_extension("@decode/open", &ctx);
    assert_eq!(app.tab, Tab::Decode);
    let output = test_ui(&ctx, Default::default(), |ui| app.main_panel(ui));
    assert!(rendered_text(&output).iter().any(|s| s.contains("41 42")));
}

#[test]
fn removed_or_disabled_packages_gate_shortcuts_queued_work_and_auto_analysis() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    let mut keys = app.commands.bindings.clone();
    keys.set(Command::Decode, Some(commands::Chord::ctrl(egui::Key::J)))
        .unwrap();
    app.save_bindings(keys, &ctx);
    let key = key_event(egui::Key::J, egui::Modifiers::CTRL);
    assert_eq!(app.shortcut(&key), Some(Command::Decode));
    app.run_action(Command::Decode, &ctx);
    app.tool_control(Tab::Decode, TabAction::Pin, &ctx);
    let mut cat = app.preferences.catalog().unwrap().clone();
    assert!(cat.pinned("@decode/open"));
    assert!(!app.analysis_options.crypto);
    app.analysis_options.crypto = true;
    app.start_auto_analysis();
    app.queue.push_back(Request::Crypto.into());
    cat.disabled.push("@decode".into());
    cat.remove("@crypto");
    cat.validate().unwrap();
    app.save_extensions(cat.clone(), &ctx);
    assert_eq!(app.tab, Tab::Listing);
    assert!(app.queue.is_empty());
    assert_eq!(app.shortcut(&key), None);
    assert!(
        !app.active_shortcuts()
            .iter()
            .any(|(_, label)| *label == "String Decoder")
    );
    assert!(
        !cat.actions()
            .any(|(key, _)| Catalog::desktop_action(&key).is_some())
    );
    for action in [Command::Decode, Command::Crypto, Command::FindCrypto] {
        app.run_action(action, &ctx);
        assert_eq!(app.tab, Tab::Listing);
    }
    app.decode_loaded_bytes(0x1000, vec![0x42]);
    app.request(
        Request::Bytes {
            address: 0x1000,
            length: 1,
        },
        &ctx,
    );
    assert!(app.pending.is_none() && app.discovery_bytes.is_none() && app.opening.is_none());
    assert!(!app.tool_visible(Tab::Decode));
    assert!(app.analysis_options.crypto);
    for _ in 0..2 {
        assert_eq!(
            app.analysis_plan.as_ref().unwrap().steps,
            [AnalysisStep::Strings, AnalysisStep::Functions]
        );
        app.start_auto_analysis();
    }
    toggle(&mut cat.disabled, "@decode");
    toggle(&mut cat.removed, "@crypto");
    let restored: Catalog = serde_json::from_slice(&serde_json::to_vec(&cat).unwrap()).unwrap();
    restored.validate().unwrap();
    app.save_extensions(restored, &ctx);
    assert_eq!(app.shortcut(&key), Some(Command::Decode));
    assert!(app.tool_visible(Tab::Decode));
    assert!(!app.tool_visible(Tab::Crypto));
    app.start_auto_analysis();
    assert!(
        app.analysis_plan
            .unwrap()
            .steps
            .contains(&AnalysisStep::Crypto)
    );
}

#[test]
fn late_scan_is_retained_without_reviving_a_closed_or_disabled_tab() {
    for disable in [true, false] {
        let ctx = egui::Context::default();
        let mut app = keyboard_app();
        app.run_action(Command::Crypto, &ctx);
        let pending = Pending::new(
            1,
            Request::Crypto,
            Instant::now(),
            app.request_origin(),
            None,
        );
        if disable {
            let mut cat = Catalog::default();
            cat.disabled.push("@crypto".into());
            app.save_extensions(cat, &ctx);
        } else {
            app.tool_control(Tab::Crypto, TabAction::Close, &ctx);
        }
        app.receive(
            pending,
            Response::Crypto {
                matches: vec![],
                truncated: true,
            },
            &ctx,
        );
        assert!(app.crypto_truncated);
        assert_eq!(app.tab, Tab::Listing);
        assert!(!app.tool_visible(Tab::Crypto));
        assert!(app.action_enabled(Command::Decode));
    }
}

#[test]
fn puzzle_menu_filters_packages_and_opens_the_existing_manager_at_narrow_width() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.all_styles_mut(|s| s.animation_time = 0.);
    let mut app = keyboard_app();
    let mut cat = Catalog::default();
    cat.disabled.push("@crypto".into());
    app.save_extensions(cat, &ctx);
    let frame = |app: &mut DesktopApp, events| {
        test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(360., 480.),
                )),
                events,
                ..Default::default()
            },
            |ui| {
                ui.horizontal(|ui| app.puzzle_menu(ui));
            },
        )
    };
    frame(&mut app, vec![]);
    frame(&mut app, pointer_events(egui::pos2(14., 12.)));
    frame(&mut app, vec![]);
    let out = frame(&mut app, vec![]);
    let labels = rendered_text(&out);
    assert!(labels.iter().any(|s| s == "Decode"), "{labels:?}");
    assert!(!labels.iter().any(|s| s == "FindCrypt"));
    let point = text_position(&out, "Call Paths", 1);
    frame(&mut app, pointer_events(point));
    assert!(app.extensions.open);
    assert_eq!(app.extensions.selected, "@flow");
}

#[test]
fn all_bundles_round_trip_and_local_manifests_cannot_claim_desktop_commands() {
    let mut cat = Catalog::default();
    for package in BUNDLED {
        cat.remove(package.id);
    }
    let mut restored: Catalog = serde_json::from_slice(&serde_json::to_vec(&cat).unwrap()).unwrap();
    restored.validate().unwrap();
    assert!(restored.actions().next().is_none());
    toggle(&mut restored.removed, "@decode");
    assert!(restored.actions().any(|(key, _)| key == "@decode/open"));
    let mut manifest: Manifest = serde_json::from_str(include_str!(
        "../../../../examples/extensions/fixture-inspection.grext"
    ))
    .unwrap();
    manifest.id = "@decode".into();
    assert!(restored.with(manifest).is_err());
    assert!(Catalog::desktop_action("local/open").is_none());
}

#[test]
fn legacy_layout_keeps_core_members_of_a_removed_tool_stack() {
    let ctx = egui::Context::default();
    let mut app = keyboard_app();
    let mut saved = serde_json::to_value(docks::Layouts::default()).unwrap();
    saved["active"]["panels"] = serde_json::json!([
        null,null,null,{"dock":"bottom"},{"dock":"right"},null,null,null
    ]);
    saved["active"]["tabs"] = serde_json::json!({
        "order": ["decode","graph","strings","crypto","listing","hex","references","search"],
        "with": [null,null,"crypto",null,null,null,null,null]
    });
    let layouts: docks::Layouts = serde_json::from_value(saved).unwrap();
    app.save_layouts(layouts, &ctx);
    let stack = Some(theme::DockPane::Tab(Tab::Crypto));
    assert!(app.tab_belongs_to(Tab::Crypto, stack));
    assert!(app.tab_belongs_to(Tab::Decode, Some(theme::DockPane::Tab(Tab::Decode))));
    app.run_action(Command::Crypto, &ctx);
    let mut cat = Catalog::default();
    cat.remove("@crypto");
    app.save_extensions(cat, &ctx);
    assert_eq!(app.tab, Tab::Listing);
    assert_eq!(app.panel_selection(stack).unwrap().0, Tab::Strings);
    assert!(!app.tab_belongs_to(Tab::Crypto, stack));
    app.save_extensions(Catalog::default(), &ctx);
    app.run_action(Command::Crypto, &ctx);
    assert_eq!(app.panel_selection(stack).unwrap().0, Tab::Crypto);
    assert_eq!(app.docks.tab_order()[0], Tab::Decode);
}

#[test]
fn a_pending_read_never_reopens_a_disabled_decoder_or_loses_valid_bytes() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = keyboard_app();
    let pending = Pending {
        id: 1,
        request: Request::Bytes {
            address: 0x1020,
            length: 2,
        },
        started: Instant::now(),
        selection: app.selection_generation,
        revision: app.revision,
        byte_origin: (app.selected, app.tab),
        bytes: Some(ByteBinding {
            generation: app.generation,
            intent: app.byte_intent,
            destination: ByteDestination::Decode,
        }),
        result: None,
    };
    let mut cat = Catalog::default();
    cat.disabled.push("@decode".into());
    app.save_extensions(cat, &ctx);
    app.receive(
        pending,
        Response::Bytes {
            address: 0x1020,
            bytes: vec![0x41, 0x42],
        },
        &ctx,
    );
    assert_eq!(app.tab, Tab::Listing);
    assert!(!app.tool_visible(Tab::Decode));
    app.save_extensions(Catalog::default(), &ctx);
    assert!(!app.tool_visible(Tab::Decode));
    app.run_action(Command::Decode, &ctx);
    let output = test_ui(&ctx, Default::default(), |ui| app.main_panel(ui));
    assert!(
        rendered_text(&output)
            .iter()
            .any(|s| s.contains("Source: 0x1020, 2 bytes"))
    );
}

#[test]
fn pinned_tab_has_one_palette_entry_and_disabled_tool_has_none() {
    for disabled in [false, true] {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut app = keyboard_app();
        let mut cat = Catalog::default();
        cat.pins.push("@decode/open".into());
        if disabled {
            cat.disabled.push("@decode".into());
        }
        app.save_extensions(cat, &ctx);
        app.run_action(Command::Palette, &ctx);
        let frame = |app: &mut DesktopApp, events| {
            test_ui(
                &ctx,
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |_| app.handle_shortcuts(&ctx),
            )
        };
        frame(&mut app, vec![]);
        frame(&mut app, vec![egui::Event::Text("decode".into())]);
        let out = frame(&mut app, vec![]);
        let labels = rendered_text(&out);
        assert_eq!(
            labels
                .iter()
                .filter(|s| s.contains("Decoder") || s.contains("Open Decode"))
                .count(),
            usize::from(!disabled),
            "{labels:?}"
        );
        frame(
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert_eq!(app.tab == Tab::Decode, !disabled);
    }
}

fn raw_data_at_zero(ctx: &egui::Context) -> DesktopApp {
    let mut app = keyboard_app();
    let mut cat = Catalog::default();
    cat.disabled.push("@decode".into());
    app.save_extensions(cat, ctx);
    app.history = vec![crate::linkage_ui::Place::Code(0x1000)];

    let info = app.info.as_mut().unwrap();
    info.loader = crate::loader::Loader::raw(
        "x86-64",
        "0x1000",
        "data bytes 0 0 0x40\ncode rom 0x40 0x1000 0xc0",
    )
    .unwrap();
    info.sections = info.loader.raw_layout(info.file_len).unwrap().2;
    info.format = "Raw".into();
    app
}

#[test]
fn null_linkage_stays_inert_even_when_annotations_can_open_mapped_zero() {
    use crate::linkage_ui::{LinkageItem, Place};
    let ctx = egui::Context::default();
    let mut app = raw_data_at_zero(&ctx);
    for target in [&mut keyboard_app(), &mut app] {
        target.open_linkage_place(
            LinkageItem::Import(0),
            Place::Data {
                address: 0,
                length: 4,
            },
            &ctx,
        );
        assert_eq!(target.tab, Tab::Listing);
        assert_eq!(target.selected, Some(0x1000));
        assert_eq!(target.data_location, None);
    }
    assert_eq!(app.history, [Place::Code(0x1000)]);
    app.navigate_annotation(0, true, &ctx);
    assert_eq!(app.hex.focused_span(), Some((0, 0x40)));
    app.history_step(false, &ctx);
    app.history_step(true, &ctx);
    assert_eq!(app.data_location, Some((0, 128)));
    assert_eq!(app.hex.focused_span(), Some((0, 0x40)));
}

#[test]
fn disabled_decoder_preserves_match_and_tree_spans_at_zero_in_hex_history() {
    use crate::linkage_ui::Place;
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut app = raw_data_at_zero(&ctx);
    let hit = Place::Data {
        address: 0,
        length: 4,
    };
    app.crypto.push(CryptoMatch {
        address: 0,
        length: 4,
        algorithm: "fixture".into(),
        signature: "candidate".into(),
    });
    app.cached_crypto = true;
    app.run_action(Command::Crypto, &ctx);
    let frame = |app: &mut DesktopApp, events| {
        test_ui(
            &ctx,
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ui| app.main_panel(ui),
        )
    };
    frame(&mut app, vec![]);
    let out = frame(&mut app, vec![]);
    let row = text_position(&out, "fixture", 1);
    frame(&mut app, pointer_events(row));
    assert_eq!(app.tab, Tab::Hex);
    assert_eq!(app.selected, Some(0));
    assert_eq!(app.hex.focused_span(), Some((0, 4)));
    assert_eq!(app.history, [Place::Code(0x1000), hit]);
    app.history_step(false, &ctx);
    assert_eq!(app.selected, Some(0x1000));
    app.history_step(true, &ctx);
    assert_eq!(app.hex.focused_span(), Some((0, 4)));
    assert!(app.cached_crypto && app.crypto.len() == 1 && !app.tool_visible(Tab::Decode));

    app.history_step(false, &ctx);
    ctx.all_styles_mut(|style| style.animation_time = 0.);
    app.strings_scanned = true;
    app.strings.push(StringEntry {
        address: 0,
        length: Some(6),
        text: "sample".into(),
        encoding: "ASCII".into(),
    });
    let tree = |app: &mut DesktopApp, events| {
        test_ui(
            &ctx,
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ui| app.symbol_tree(ui),
        )
    };
    tree(&mut app, vec![]);
    let out = tree(&mut app, vec![]);
    tree(
        &mut app,
        pointer_events(text_position(&out, "Strings (1)", 1)),
    );
    let out = tree(&mut app, vec![]);
    tree(&mut app, pointer_events(text_position(&out, "sample", 1)));
    assert_eq!(app.tab, Tab::Hex);
    assert_eq!(app.hex.focused_span(), Some((0, 6)));
    assert_eq!(
        app.history,
        [
            Place::Code(0x1000),
            Place::Data {
                address: 0,
                length: 6
            }
        ]
    );
    assert!(!app.tool_visible(Tab::Decode));
}
