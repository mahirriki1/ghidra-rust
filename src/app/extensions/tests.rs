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
    assert_eq!(app.preferences.catalog().unwrap().actions().count(), 3);
    assert!(!app.extensions.open);
    app.extensions.open = true;
    click(&mut app, "fixture.tools · 3 commands");
    // The expanding content changes the modal height and clipped region.
    for _ in 0..10 {
        frame(&mut app, vec![]);
    }
    let text = rendered_text(&frame(&mut app, vec![]));
    assert!(text.iter().any(|s| s == "fixture.tools/marker"), "{text:?}");
    assert!(
        text.iter().any(|s| s.contains("D9 6E A5 ?? B7 C8")),
        "{text:?}"
    );
    click(&mut app, "Fixture tools");
    assert_eq!(app.preferences.catalog().unwrap().actions().count(), 0);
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
            .next()
            .is_none()
    );
    app.execute_extension("fixture.tools/branches", &ctx);
    assert!(app.searches.current.is_none());
    app.extensions = Default::default();
    let mut catalog = Catalog::default().with(manifest).unwrap();
    app.save_extensions(catalog.clone(), &ctx);
    assert_eq!(app.preferences.catalog().unwrap().actions().count(), 3);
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
            .next()
            .is_none()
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
    assert_eq!(catalog.actions().count(), 2);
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
