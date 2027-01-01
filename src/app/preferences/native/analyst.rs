//! Exercise the same controls an analyst uses on the original PE fixture.
//! Program actions and the chooser go through the normal desktop paths.
use super::*;
use crate::app::tests::pointer_events;

#[derive(Debug, Clone, Copy)]
pub(super) enum Workflow {
    ClickMapped(u64),
    Linked(u64),
    Pre(u64),
    Type(u64),
    Apply(u64),
    ShowPreview(u64),
    Preview(u64),
    ReturnToEdit(u64),
    SaveInline(u64),
    Note(u64),
    HexPage(u64, Option<(u64, egui::Pos2)>),
    HexClick(u64, Option<u64>),
    HexComment(u64),
    FocusHex(u64, u8),
    CancelHex,
    BackToMarks,
    ShowMarks(u8),
    Mark(usize),
    Detached,
    History,
    CloseHistory,
    OpenAppearance,
    SaveColors,
    NameTheme,
    TypeTheme,
    AddTheme,
    ThemeResize,
    Theme,
    Structure,
    PairResize,
    LocatePair,
    FilterPair,
    FilterResize,
    Transfer,
    Review(bool),
    ApplyReview(bool),
    CheckTransfer,
    UndoTransfer,
    Saved,
    Import,
    MapXml,
    PlanXml,
    CheckXml,
    Interval,
    Include,
    Accept,
    Due,
    Copy,
    ChooseCopy,
    Recovered,
    ConfirmRecoveryClose,
    Restore,
    Finish,
}

fn dialog(ctx: &egui::Context) -> bool {
    ctx.memory(|m| m.top_modal_layer().is_some())
}

// Locate an actual glyph after the instruction selection has revealed it.
// No assumptions about monitor scaling, header heights or a particular font.
fn mapped_glyph(app: &DesktopApp, ctx: &egui::Context) -> Option<egui::Pos2> {
    let byte = app.semantic.ranges.first()?.start;
    let lines = code_lines(&app.code);
    let &(start, end) = lines.get(lines.partition_point(|&(_, end)| end <= byte))?;
    let source = &app.decompiled()[start..end];
    let line = source.trim_end_matches(['\n', '\r']);
    let column = line.get(..byte.checked_sub(start)?)?.chars().count();
    let mut layers = ctx.memory(|memory| memory.layer_ids().collect::<Vec<_>>());
    layers.push(egui::LayerId::background());
    ctx.graphics(|graphics| {
        layers.into_iter().find_map(|id| {
            graphics.get(id)?.all_entries().find_map(|clipped| {
                let egui::epaint::Shape::Text(text) = &clipped.shape else {
                    return None;
                };
                if text.galley.text() != line {
                    return None;
                }
                let cursor = |offset| {
                    text.galley
                        .pos_from_cursor(egui::text::CCursor::new(offset))
                        .center()
                };
                let center = text.pos + cursor(column).lerp(cursor(column + 1), 0.5).to_vec2();
                clipped.clip_rect.contains(center).then_some(center)
            })
        })
    })
}

impl Run {
    fn click_control(&mut self, ctx: &egui::Context, label: &str) -> Result<(), String> {
        self.events
            .extend(pointer_events(super::docking::label(ctx, label)?));
        Ok(())
    }

    fn apply_mark_input(&mut self, ctx: &egui::Context, index: usize) -> Result<bool, String> {
        enum Input {
            Click(&'static str),
            Type(&'static str),
            Settle,
        }
        use Input::*;
        let steps = [
            Click("Plate"),
            Type("Iteration"),
            Click("Apply comment"),
            Settle,
            Click("Post"),
            Type("Continue"),
            Click("Apply comment"),
            Settle,
            Click("Bookmark"),
            Settle,
            Click("Bookmark description"),
            Type("safe fixture"),
            Click("Address color"),
            Settle,
            Click("Function color"),
            Settle,
            Click("reviewed, parser"),
            Type("counter"),
            Click("Apply markings"),
        ];
        match steps.get(index) {
            Some(Click(label)) => self.click_control(ctx, label)?,
            Some(Type(value)) => self.events.push(Event::Text((*value).into())),
            Some(Settle) => {}
            None => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn check_markup(&self) -> Result<(), String> {
        let note = self
            .app
            .note_at(self.entry)
            .ok_or("Lost the function record")?;
        if note.plate_comment != "Iteration"
            || note.post_comment != "Continue"
            || note.marks.tags != ["counter"]
            || note.marks.address_color != Some([77, 183, 201])
            || note.marks.function_color != Some([77, 183, 201])
            || note
                .marks
                .bookmark
                .as_ref()
                .is_none_or(|b| b.category != "Review" || b.text != "safe fixture")
        {
            return Err("Missing markup on the fixture entry".into());
        }
        Ok(())
    }

    pub(super) fn workflow(
        &mut self,
        stage: Workflow,
        ctx: &egui::Context,
    ) -> Result<Step, String> {
        use Workflow::*;
        let wait = Step::Workflow(stage);
        let next = match stage {
            ClickMapped(pc) => {
                let target =
                    mapped_glyph(&self.app, ctx).ok_or("Mapped source glyph is not visible")?;
                self.events.extend(pointer_events(target));
                Linked(pc)
            }
            Linked(pc) => {
                let CommentOrigin::CodeLine(Some(anchor)) = self.app.comment_origin else {
                    return Err("Click did not establish a mapped line comment target".into());
                };
                if !self.app.semantic.addresses.contains(&pc)
                    || !self.app.semantic.addresses.contains(&anchor)
                {
                    return Err("Pseudocode click lost the linked instruction".into());
                }
                self.app.pin_decompiler();
                if !self.app.can_unpin_decompiler() {
                    return Err("Pin was not retained".into());
                }
                self.edit("left comment");
                self.tap(Key::Semicolon, Modifiers::SHIFT);
                Pre(anchor)
            }
            Pre(pc) => {
                if !self.app.annotations_open
                    || self.app.analyst.kind != CommentKind::Pre
                    || self.app.current_comment_address() != Some(pc)
                    || !self.app.semantic.addresses.contains(&pc)
                {
                    return Err("Shift+; did not open the anchor from the mapped token".into());
                }
                Type(pc)
            }
            Type(pc) => {
                self.events
                    .push(Event::Text("check this expression".into()));
                Apply(pc)
            }
            Apply(pc) => {
                if self.app.comment_edit != "check this expression" {
                    return Err("Pre comment did not receive text input".into());
                }
                self.click_control(ctx, "Preview")?;
                ShowPreview(pc)
            }
            // The click changes the mode after the control's caption is painted.
            ShowPreview(pc) => Preview(pc),
            Preview(pc) => {
                self.click_control(ctx, "Write")?;
                ReturnToEdit(pc)
            }
            ReturnToEdit(pc) => SaveInline(pc),
            SaveInline(pc) => {
                self.tap(Key::Enter, Modifiers::CTRL);
                Note(pc)
            }
            Note(pc) => {
                if self
                    .app
                    .note_at(pc)
                    .is_none_or(|a| a.pre_comment != "check this expression")
                {
                    return Err("Pre comment was not applied to the clicked anchor".into());
                }
                let section = self
                    .app
                    .info
                    .as_ref()
                    .and_then(|info| {
                        info.sections
                            .iter()
                            .position(|s| s.file_offset_at(self.entry).is_some())
                    })
                    .ok_or("Missing section for the selected entry")?;
                self.app.annotations_open = false;
                ctx.memory_mut(|m| m.stop_text_input());
                self.app.open_hex_section(section, ctx);
                HexPage(pc, None)
            }
            HexPage(pc, previous) => {
                if self.app.hex.is_loading() {
                    return Ok(wait);
                }
                if self.app.current_comment_address() != Some(pc) {
                    return Err("The Hex page read stole the pseudocode target".into());
                }
                self.app.hex.loaded_page().ok_or("Missing Hex page")?;
                let (address, center, hovered) = self
                    .app
                    .hex
                    .first_visible_cell
                    .ok_or("No visible Hex cell")?;
                // A fast page read can finish while the closed annotation
                // window still intercepts input. Require the byte cell itself
                // to receive a real hover at its settled position first.
                if previous != Some((address, center)) || !hovered {
                    self.events.push(Event::PointerMoved(center));
                    return Ok(Step::Workflow(HexPage(pc, Some((address, center)))));
                }
                self.events.extend(pointer_events(center));
                HexClick(address, self.app.selected)
            }
            HexClick(base, selection) => {
                if self.app.hex.focused_span() != Some((base, 1))
                    || self.app.current_comment_address() != Some(base)
                    || self.app.selected != selection
                {
                    return Err(format!(
                        "Expected Hex {base:#x}, got {:?}, target {:?}, listing {:?}",
                        self.app.hex.focused_span(),
                        self.app.current_comment_address(),
                        self.app.selected,
                    ));
                }
                self.tap(Key::Semicolon, Modifiers::NONE);
                HexComment(base)
            }
            HexComment(base) => {
                if !self.app.annotations_open
                    || self.app.current_comment_address() != Some(base)
                    || self.app.analyst.kind != CommentKind::EndOfLine
                {
                    return Err("The comment shortcut did not follow the clicked byte".into());
                }
                FocusHex(base, 0)
            }
            FocusHex(base, attempt) => {
                if attempt < 8
                    && self.app.current_comment_address() == Some(base)
                    && self.app.notes.editing()
                    && !ctx.text_edit_focused()
                {
                    return Ok(Step::Workflow(FocusHex(base, attempt + 1)));
                }
                if self.app.current_comment_address() != Some(base) || !ctx.text_edit_focused() {
                    return Err(format!(
                        "No focused Hex editor at {base:#x} after layout. Active {}, focus pending {}, widget {:?}",
                        self.app.notes.editing(),
                        self.app.focus_comment,
                        ctx.memory(|m| m.focused())
                    ));
                }
                self.events.push(Event::Text("unsaved byte draft".into()));
                CancelHex
            }
            CancelHex => {
                if !self.app.comment_edit.contains("unsaved byte draft") {
                    return Err("Hex draft did not receive input".into());
                }
                self.tap(Key::Escape, Modifiers::NONE);
                BackToMarks
            }
            BackToMarks => {
                if self.app.notes.has_drafts() || self.app.notes.editing() {
                    return Err("Escape did not cancel the Hex draft".into());
                }
                self.app.tab = Tab::Listing;
                self.app.open_comment(self.entry);
                ShowMarks(0)
            }
            ShowMarks(attempt) => {
                // Manage opens a new window after Escape closes the Hex editor.
                // Wait for a visible, stable button before sending the click.
                if attempt < 8 && (attempt == 0 || super::docking::label(ctx, "Plate").is_err()) {
                    return Ok(Step::Workflow(ShowMarks(attempt + 1)));
                }
                self.apply_mark_input(ctx, 0)?;
                Mark(1)
            }
            Mark(index) => {
                if self.apply_mark_input(ctx, index)? {
                    return Ok(Step::Workflow(Mark(index + 1)));
                }
                self.check_markup()?;
                ctx.memory_mut(|m| m.stop_text_input());
                self.app.docks.detach_fixture();
                Detached
            }
            Detached => {
                if !self.app.docks.rendered_fixture()
                    || !self.app.can_unpin_decompiler()
                    || !self.entry_ready()
                {
                    return Err(
                        "The detached decompiler and annotations did not render the pinned program"
                            .into(),
                    );
                }
                let preferences = self.app.preferences.current.as_ref().ok_or("No layouts")?;
                self.app.annotations_open = false;
                self.app.docks.restore(&preferences.layouts);
                self.app.run_action(commands::Action::History, ctx);
                History
            }
            History => {
                if self.app.history_dialog.is_none() {
                    return Err("History did not open".into());
                }
                if !dialog(ctx) {
                    return Ok(wait);
                }
                super::docking::label(ctx, "Navigation history")?;
                self.events.push(Event::Text("branch_loop".into()));
                CloseHistory
            }
            CloseHistory => {
                self.click_control(ctx, "Close")?;
                OpenAppearance
            }
            OpenAppearance => {
                if dialog(ctx) {
                    return Ok(wait);
                }
                self.app.run_action(commands::Action::Appearance, ctx);
                SaveColors
            }
            SaveColors => {
                if !dialog(ctx) {
                    return Ok(wait);
                }
                self.click_control(ctx, "Ocean")?;
                NameTheme
            }
            NameTheme => {
                self.click_control(ctx, "Theme name")?;
                TypeTheme
            }
            TypeTheme => {
                self.events.push(Event::Text("Workspace colors".into()));
                AddTheme
            }
            AddTheme => {
                self.click_control(ctx, "Add theme")?;
                ThemeResize
            }
            ThemeResize => Theme,
            Theme => {
                if self.app.preferences.editing_appearance() {
                    super::docking::label(ctx, "Workspace colors")?;
                    self.click_control(ctx, "Apply and save")?;
                    return Ok(wait);
                }
                if self.app.preferences.appearance() == Appearance::default()
                    || self
                        .app
                        .preferences
                        .current
                        .as_ref()
                        .is_none_or(|s| s.themes.is_empty())
                {
                    return Err("The new syntax palette did not take effect".into());
                }
                if dialog(ctx) {
                    return Ok(wait);
                }
                self.tap(Key::K, Modifiers::CTRL);
                return Ok(Step::MarkerPalette);
            }
            Structure => {
                self.click_control(ctx, "Structure")?;
                PairResize
            }
            PairResize => LocatePair,
            LocatePair => {
                self.click_control(ctx, "Name or address on either side")?;
                FilterPair
            }
            FilterPair => {
                self.events.push(Event::Text("branch_loop".into()));
                FilterResize
            }
            FilterResize => Transfer,
            Transfer => {
                self.click_control(ctx, "Review annotations from right → left")?;
                Review(false)
            }
            Review(xml) => {
                if self.app.transfer.is_none() {
                    return Err("Missing annotation review".into());
                }
                // When one modal replaces another the previous layer can
                // still own input during the new review's sizing pass.
                let review = egui::Id::unique("review-annotation-transfer");
                if !ctx.memory(|m| m.top_modal_layer().is_some_and(|layer| layer.id == review)) {
                    return Ok(wait);
                }
                self.click_control(ctx, "Select additions")?;
                ApplyReview(xml)
            }
            ApplyReview(xml) => {
                self.click_control(
                    ctx,
                    if xml {
                        "Apply 3 fields"
                    } else {
                        "Apply 7 fields"
                    },
                )?;
                if xml { CheckXml } else { CheckTransfer }
            }
            CheckTransfer => {
                if dialog(ctx) {
                    return Ok(wait);
                }
                self.check_markup()?;
                if self.comment() != Some("right comment") {
                    return Err("The transfer replaced a conflicting note".into());
                }
                self.tap(Key::Z, Modifiers::CTRL);
                UndoTransfer
            }
            UndoTransfer => {
                if self.comment() != Some("right comment")
                    || self
                        .app
                        .note_at(self.entry)
                        .is_none_or(|a| !a.marks.is_empty() || !a.plate_comment.is_empty())
                {
                    return Err("Undo did not restore the target".into());
                }
                self.tap(Key::S, Modifiers::CTRL);
                Saved
            }
            Saved => {
                if self.app.dirty() {
                    return Err("Saving after transfer undo failed".into());
                }
                return Ok(Step::SwitchLeft);
            }
            Import => {
                self.app.run_action(commands::Action::ImportGhidra, ctx);
                MapXml
            }
            MapXml | PlanXml => {
                let id = egui::Id::unique("ghidra-migration");
                if !ctx.memory(|m| m.top_modal_layer().is_some_and(|layer| layer.id == id)) {
                    return Ok(wait);
                }
                if matches!(stage, MapXml) {
                    self.click_control(ctx, "Prepare review")?;
                    PlanXml
                } else {
                    self.click_control(ctx, "Review annotations and mappings")?;
                    Review(true)
                }
            }
            CheckXml => {
                if dialog(ctx) {
                    return Ok(wait);
                }
                if self.app.note_at(self.entry).is_none_or(|a| {
                    a.plate_comment != "Recovered from XML"
                        || a.region.is_none()
                        || a.analyst_refs.len() != 1
                }) {
                    return Err("XML proposal was not applied".into());
                }
                self.app.run_action(commands::Action::Recovery, ctx);
                Interval
            }
            Interval => {
                if !dialog(ctx) {
                    return Ok(wait);
                }
                self.click_control(ctx, "1 min")?;
                Include
            }
            Include => {
                self.click_control(ctx, "Include binary in recovery copy")?;
                Accept
            }
            Accept => {
                self.click_control(ctx, "Apply")?;
                Due
            }
            Due => {
                if dialog(ctx) {
                    return Ok(wait);
                }
                self.app.recovery.expire_fixture_interval()?;
                Copy
            }
            Copy => {
                if self.app.recovery.fixture_copy()?.is_none() {
                    return Ok(wait);
                }
                if !self.app.dirty()
                    || self.app.project_path != Some(self.root.join("external.grproj"))
                {
                    return Err("Autosave changed the primary project".into());
                }
                self.app.run_action(commands::Action::Recovery, ctx);
                ChooseCopy
            }
            ChooseCopy => {
                if !dialog(ctx) {
                    return Ok(wait);
                }
                self.click_control(ctx, "Recover a copy…")?;
                Recovered
            }
            Recovered => {
                if self.app.recovery.source.is_none()
                    || !self.app.dirty()
                    || self.app.project_path.is_some()
                    || self.app.project_binary.is_none()
                    || self.comment() != Some("right comment")
                    || self.app.note_at(self.entry).is_none_or(|a| {
                        a.plate_comment != "Recovered from XML"
                            || a.region.is_none()
                            || a.analyst_refs.len() != 1
                    })
                {
                    return Err("Autosave did not reopen as an independent unsaved copy".into());
                }
                if self.app.program_switchable().is_err() || dialog(ctx) {
                    return Ok(wait);
                }
                self.tap(Key::W, Modifiers::CTRL);
                ConfirmRecoveryClose
            }
            ConfirmRecoveryClose => {
                if !matches!(self.app.intent, Some(Intent::Close)) {
                    return Err("The recovered project did not prompt before closing".into());
                }
                if !dialog(ctx) {
                    return Ok(wait);
                }
                self.click_control(ctx, "Discard changes")?;
                Restore
            }
            Restore => {
                if dialog(ctx) {
                    return Ok(wait);
                }
                if self.app.project_path != Some(self.root.join("external.grproj")) {
                    return Err("Recovery did not preserve the active project".into());
                }
                self.tap(Key::Z, Modifiers::CTRL);
                Finish
            }
            Finish => {
                if self
                    .app
                    .note_at(self.entry)
                    .is_none_or(|a| !a.plate_comment.is_empty())
                {
                    return Err("Post-recovery undo failed".into());
                }
                self.tap(Key::O, Modifiers::CTRL);
                return Ok(Step::Mixed(architectures::Mixed::OpenRv));
            }
        };
        Ok(Step::Workflow(next))
    }
}

#[test]
fn original_annotation_controls_receive_pointer_and_keyboard_edits() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let root = tempfile::tempdir().unwrap();
    let (sender, _receiver) = mpsc::sync_channel(1);
    let mut run = Run::new(
        crate::app::tests::semantic_app(),
        root.path().to_owned(),
        sender,
    );
    run.entry = 0x1000;
    run.edit("left comment");
    run.app.open_comment(run.entry);
    let mut step = 0;
    let mut done = false;
    for index in 0..40 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1160., 760.),
            )),
            events: std::mem::take(&mut run.events),
            ..Default::default()
        };
        let mut first = true;
        let _ = crate::app::tests::test_ui(&ctx, input, |ui| {
            run.app.draw(ui);
            if std::mem::take(&mut first) && index >= 3 {
                done = !run
                    .apply_mark_input(&ctx, step)
                    .unwrap_or_else(|err| panic!("step {step}: {err}"));
                step += 1;
            }
        });
        if done {
            run.check_markup().unwrap();
            assert_eq!(run.comment(), Some("left comment"));
            return;
        }
    }
    panic!("Annotation input did not finish at step {step}");
}
