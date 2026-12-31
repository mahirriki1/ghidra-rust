use super::*;
use crate::debugger::{live_panel::LivePanel, trace::sample_trace};

fn opened(trace: Trace, compare: bool) -> Result<Option<FileResult>, String> {
    Ok(Some(FileResult::Opened {
        trace: Arc::new(trace),
        path: "offline.grtrace".into(),
        compare,
    }))
}

impl Timeline {
    pub(crate) fn observe_fixture(&mut self, epoch: u64) -> Arc<Trace> {
        let trace = Arc::new(sample_trace());
        let mut recording = Recording::default();
        recording.trace = Some(trace.clone());
        self.observe(epoch, &recording);
        trace
    }
}

#[test]
fn export_acknowledges_only_its_snapshot_and_keeps_the_other_recording_pending() {
    let mut history = Timeline::default();
    history.finish_file(opened(sample_trace(), false));
    assert!(!history.needs_export(None));
    let export = |trace| {
        Ok(Some(FileResult::Exported {
            path: "saved.grtrace".into(),
            snapshot: Arc::downgrade(trace),
        }))
    };
    let first = history.observe_fixture(1);
    assert!(history.needs_export(None));
    history.finish_file(export(&first));
    assert!(!history.needs_export(Some(&first)));
    let later = Arc::new(sample_trace());
    assert!(history.needs_export(Some(&later)));

    let updated = history.observe_fixture(1);
    history.finish_file(export(&first));
    assert!(history.needs_export(Some(&updated)));
    let second = history.observe_fixture(2);
    history.finish_file(export(&second));
    assert!(history.needs_export(None));
    history.finish_file(export(&updated));
    assert!(!history.needs_export(Some(&second)));

    history.observe_fixture(3);
    history.finish_file(Err("fixture export failed".into()));
    assert!(history.needs_export(None));
    history.forget();
    assert!(!history.needs_export(None));
}

#[test]
fn offline_traces_supply_no_file_capabilities_and_forgetting_releases_live_ones() {
    let mut timeline = Timeline::default();
    timeline.finish_file(opened(sample_trace(), false));
    assert_eq!(timeline.recorded_inputs().count(), 0);
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("recorded.exe");
    std::fs::write(&exe, b"owned fixture").unwrap();
    let file = BinaryProtection::open(&exe).unwrap();
    timeline.current.as_mut().unwrap().binary = Some(file.clone());
    timeline.finish_file(opened(sample_trace(), true));
    assert!(
        timeline
            .recorded_inputs()
            .any(|source| source.same_source(&file))
    );
    timeline.verified.requested = true;
    assert!(timeline.verifying());
    timeline.forget();
    assert!(!timeline.verifying());
    assert_eq!(timeline.recorded_inputs().count(), 0);
}

#[test]
fn opening_a_trace_after_a_collapsed_session_reveals_the_stop_list() {
    let mut panel = LivePanel::default();
    // "New session" keeps the debugger open after dropping the ended session.
    panel.collapsed = true;
    panel.open = true;
    panel.history.finish_file(opened(sample_trace(), false));
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        panel.toolbar(ui, true);
        if panel.expanded() {
            panel.dock(ui, true);
        }
    });
    output.textures_delta.clear();
    assert!(output.shapes.iter().any(|s| matches!(
        &s.shape, egui::Shape::Text(t) if t.galley.text().starts_with("#3 ")
    )));
    panel.history.forget();
    assert!(!panel.expanded());
}

#[test]
fn offline_history_keeps_its_selection_and_baseline_on_a_failed_comparison() {
    let mut panel = LivePanel::default();
    let history = &mut panel.history;
    history.finish_file(opened(sample_trace(), false));
    assert!(history.open);
    assert_eq!(history.selected, 2);
    history.selected = 0;
    let mut other = sample_trace();
    other.header.pid += 1;
    other.stops.truncate(2);
    history.finish_file(opened(other.clone(), true));
    assert_eq!(history.baseline, Baseline::Other(1));
    for change in [
        |t: &mut Trace| t.header.sha256 = "cd".repeat(32),
        |t: &mut Trace| t.header.image_size += 1,
        |t: &mut Trace| t.header.format = crate::debugger::trace::TraceFormat::Pe,
    ] {
        let mut foreign = sample_trace();
        change(&mut foreign);
        history.finish_file(opened(foreign, true));
        assert!(history.notice.is_some());
        assert_eq!(history.baseline, Baseline::Other(1));
        assert_eq!(history.compatible().unwrap().trace.as_ref(), &other);
        assert_eq!(history.selected, 0);
    }
    panel.open = true;
    let ctx = egui::Context::default();
    theme::install(&ctx);
    for tab in [
        Tab::Stop,
        Tab::Registers,
        Tab::Memory,
        Tab::Stack,
        Tab::Modules,
        Tab::Coverage,
    ] {
        panel.history.tab = tab;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(940., 560.),
                )),
                ..Default::default()
            },
            |ui| {
                panel.toolbar(ui, true);
                panel.dock(ui, true);
            },
        );
        output.textures_delta.clear();
        assert!(
            output
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t)
            if t.galley.text().contains("File · untrusted")))
        );
        assert!(panel.snapshot().is_none());
        assert!(panel.history.jump.is_none());
        assert_eq!(panel.history.selected, 0);
    }
    let prior = Arc::downgrade(&panel.history.current.as_ref().unwrap().trace);
    let baseline = Arc::downgrade(&panel.history.other.as_ref().unwrap().trace);
    panel.history.forget();
    assert!(!panel.history.open);
    assert!(prior.upgrade().is_none() && baseline.upgrade().is_none());
}

#[test]
fn a_pinned_sample_does_not_follow_the_selected_stop() {
    let trace = sample_trace();
    let ctx = egui::Context::default();
    let mut mode = Baseline::Pinned(1);
    for selected in [0, 1, 2] {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let (_, stop) = baseline_picker(ui, &trace, selected, None, &mut mode).unwrap();
            assert_eq!(stop.seq, 2);
        });
        output.textures_delta.clear();
    }
    let mut stop = (*trace.stops[0]).clone();
    stop.rip = 0x7fff_0012_1234;
    let short = stop_caption(&stop, 13);
    assert!(short.ends_with("1234") && short.chars().count() <= 13);
    stop.rip += 1;
    assert_ne!(short, stop_caption(&stop, 13));
}
