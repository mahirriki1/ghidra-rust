use super::*;

pub(super) struct Choices {
    items: Vec<(String, String)>,
    cursor: usize,
    opened: bool,
    reveal: bool,
}

fn prompt_id(mode: Mode) -> egui::Id {
    egui::Id::unique(("analysis-console", mode))
}
fn filter_id() -> egui::Id {
    egui::Id::unique("analysis-console-filter")
}

impl DesktopApp {
    pub(in crate::app) fn console_toggle(&mut self, ui: &mut egui::Ui) {
        if Icon::Terminal
            .button(
                ui,
                &self.commands.tooltip(Command::Console),
                !self.navigation_commands_blocked(),
                self.console.open,
            )
            .clicked()
        {
            self.run_action(Command::Console, ui.ctx());
        }
    }

    pub(in crate::app) fn console_panel(&mut self, ui: &mut egui::Ui) -> bool {
        let ctx = ui.ctx().clone();
        let program = (self.active_program_id(), self.generation);
        if self.console.program.is_some_and(|p| p != program) {
            self.console.program_changed();
        }
        self.console.program = Some(program);
        self.console_activity();
        self.poll_python(&ctx);
        self.scan_console(&ctx);
        if !self.console.open {
            return false;
        }
        let enabled =
            !self.navigation_commands_blocked() && !ctx.memory(|m| m.top_modal_layer().is_some());
        let mut submit = false;
        if enabled && !egui::Popup::is_any_open(&ctx) {
            submit = self.console_keys(&ctx);
        }
        if !self.console.open {
            return false;
        }
        let max = self.console.maximized;
        let height = ui.available_height().max(0.);
        let upper = (height - 110.).max(height * 0.55);
        let panel = if max {
            egui::Panel::bottom("console-max").exact_size(height)
        } else {
            egui::Panel::bottom("console-panel")
                .resizable(true)
                .default_size(294.)
                .size_range(145f32.min(upper)..=upper)
        };
        let mut jump = None;
        panel
            .frame(
                egui::Frame::NONE
                    .fill(theme::CHROME)
                    .inner_margin(egui::Margin::symmetric(6, 3)),
            )
            .show(ui, |ui| {
                if !enabled {
                    ui.disable();
                }
                ui.spacing_mut().item_spacing = egui::vec2(3., 3.);
                let hint = self.commands.tooltip(Command::Console);
                self.console.header(ui, &hint);
                if self.console.mode == Mode::Debug {
                    ui.add(
                        egui::Label::new(
                            RichText::new(self.debugger_status()).color(theme::DATA_POINTER),
                        )
                        .truncate(),
                    );
                }
                self.console.finder(ui);
                ui.separator();
                let prompt = self.console.mode != Mode::Output;
                let height = (ui.available_height() - if prompt { 35. } else { 0. }).max(1.);
                let mode = self.console.mode;
                let log = self.console.buffer();
                log.filter();
                let mut reuse = None;
                ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                    ui.set_min_height(height);
                    ui.set_clip_rect(ui.clip_rect().intersect(ui.max_rect()));
                    if log.lines.is_empty() {
                        ui.weak(match mode {
                            Mode::Output => "Extension activity and findings appear here.",
                            Mode::Python => "Use help() to explore the read-only helpers.",
                            _ => "Type help or press Tab to browse commands.",
                        });
                    } else if log.visible.is_empty() {
                        ui.weak("No matching output");
                    } else {
                        ui.spacing_mut().item_spacing.y = 0.;
                        ScrollArea::both()
                            .id_salt(("console-log", mode))
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show_rows(ui, theme::ROW_HEIGHT, log.visible.len(), |ui, range| {
                                for i in range {
                                    let row = &log.lines[log.visible[i]];
                                    ui.horizontal(|ui| {
                                        ui.set_height(theme::ROW_HEIGHT);
                                        ui.spacing_mut().item_spacing.x = 8.;
                                        for span in &row.spans {
                                            let text = RichText::new(&span.text)
                                                .monospace()
                                                .color(span.color);
                                            if let Some(link) = span.link {
                                                if ui
                                                    .link(text)
                                                    .on_hover_text("Go to address")
                                                    .clicked()
                                                {
                                                    jump = Some(link);
                                                }
                                            } else if let Some(command) = &row.reuse {
                                                if ui
                                                    .add(egui::Button::new(text).frame(false))
                                                    .on_hover_text("Reuse command")
                                                    .clicked()
                                                {
                                                    reuse = Some(command.clone());
                                                }
                                            } else {
                                                ui.add(egui::Label::new(text).extend());
                                            }
                                        }
                                    });
                                }
                            });
                    }
                });
                if let Some(text) = reuse {
                    self.console.reuse(text);
                }
                if prompt {
                    submit |= self.console.prompt(ui, self.info.is_some(), enabled);
                }
            });
        if let Some(link) = jump
            && let Err(e) = self.console_go(link, &ctx)
        {
            self.console.error(&e);
        }
        if submit && enabled {
            self.submit_console(&ctx);
            ctx.request_repaint();
        }
        max
    }

    fn console_keys(&mut self, ctx: &egui::Context) -> bool {
        let mode = self.console.mode;
        let prompt = prompt_id(mode);
        let in_prompt = ctx.memory(|m| m.has_focus(prompt));
        let in_filter = ctx.memory(|m| m.has_focus(filter_id()));
        if !in_prompt && !in_filter {
            return false;
        }
        let mut submit = false;
        let mut filter = false;
        let mut blur = false;
        let mut keep_focus = false;
        ctx.input_mut(|input| {
            input.events.retain(|event| {
                let Some(chord) = commands::Chord::pressed(event) else {
                    return true;
                };
                use commands::Chord;
                let c = &mut self.console;
                if self.commands.bindings.lookup(event) == Some(Command::Console)
                    && let egui::Event::Key { modifiers, .. } = event
                    && (modifiers.ctrl || modifiers.command)
                {
                    c.toggle();
                } else if chord == Chord::ctrl(Key::L) {
                    c.clear();
                } else if chord == Chord::ctrl(Key::F) {
                    c.buffer().query.get_or_insert_default();
                    c.choices = None;
                    filter = true;
                } else if chord == Chord::plain(Key::Escape) {
                    if c.choices.take().is_none() {
                        if c.buffer().query.take().is_some() {
                            c.buffer().dirty = true;
                            c.focus = true;
                        } else {
                            blur = true;
                        }
                    }
                } else if !in_prompt {
                    return true;
                } else if chord == Chord::plain(Key::Tab) {
                    keep_focus = true;
                    c.suggest(false);
                } else if chord == Chord::plain(Key::Enter) {
                    if let Some(menu) = c.choices.take() {
                        c.reuse(menu.items[menu.cursor].0.clone());
                    } else {
                        submit = true;
                    }
                } else if chord == Chord::plain(Key::ArrowUp)
                    || chord == Chord::plain(Key::ArrowDown)
                {
                    keep_focus = true;
                    let up = chord == Chord::plain(Key::ArrowUp);
                    if let Some(menu) = &mut c.choices {
                        menu.reveal = true;
                        let len = menu.items.len();
                        menu.cursor = (menu.cursor + if up { len - 1 } else { 1 }) % len;
                    } else {
                        c.buffer().recall(up);
                        c.focus = true;
                    }
                } else {
                    return true;
                }
                false
            });
        });
        // egui schedules directional focus before the dock consumes events.
        // Cancel the move even on the first frame after a focus request.
        if keep_focus {
            ctx.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }
        if filter {
            ctx.memory_mut(|m| m.request_focus(filter_id()));
        }
        if blur {
            ctx.memory_mut(|m| m.surrender_focus(prompt));
        }
        submit
    }
}

impl Console {
    fn clear(&mut self) {
        if self.mode == Mode::Native {
            self.scan = None;
        }
        self.buffer().clear();
        self.choices = None;
        self.focus = true;
    }
    fn reuse(&mut self, text: String) {
        self.buffer().draft = text;
        self.buffer().cursor = None;
        self.choices = None;
        self.focus = true;
    }
    fn suggest(&mut self, all: bool) {
        let prefix = if all {
            String::new()
        } else {
            self.buffer().draft.trim().to_lowercase()
        };
        let items: Vec<_> = self
            .mode
            .commands()
            .iter()
            .filter(|(cmd, _)| cmd.starts_with(&prefix))
            .map(|(cmd, desc)| (cmd.to_string(), desc.to_string()))
            .collect();
        if items.len() == 1 {
            self.reuse(items[0].0.clone());
        } else {
            self.choices = (!items.is_empty()).then_some(Choices {
                items,
                cursor: 0,
                opened: true,
                reveal: true,
            });
            self.focus = true;
        }
    }
    fn header(&mut self, ui: &mut egui::Ui, hint: &str) {
        ui.horizontal_wrapped(|ui| {
            let narrow = ui.available_width() < 440.;
            for (mode, icon, label) in [
                (self.language, Icon::Terminal, "Console"),
                (Mode::Debug, Icon::Debug, "Debugger"),
                (Mode::Output, Icon::Inspector, "Output"),
            ] {
                let mut selected = self.mode;
                let response = if narrow {
                    icon.button(ui, label, true, mode == self.mode)
                } else {
                    theme::tab(ui, &mut selected, mode, label)
                };
                if response.clicked() {
                    self.select(mode);
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Icon::Close.button(ui, hint, true, false).clicked() {
                    self.toggle();
                }
                let (icon, label) = if self.maximized {
                    (Icon::Restore, "Restore panel")
                } else {
                    (Icon::Maximize, "Maximize panel")
                };
                if icon.button(ui, label, true, false).clicked() {
                    self.maximized = !self.maximized;
                }
                if Icon::Clear
                    .button(ui, "Clear output (Ctrl+L)", true, false)
                    .clicked()
                {
                    self.clear();
                }
                let filter = self.buffer().query.is_some();
                if Icon::Filter
                    .button(ui, "Filter output (Ctrl+F)", true, filter)
                    .clicked()
                {
                    self.buffer().query = (!filter).then(String::new);
                    self.buffer().dirty = true;
                    if !filter {
                        ui.memory_mut(|m| m.request_focus(filter_id()));
                    }
                }
                if self.mode != Mode::Output
                    && Icon::History
                        .button(
                            ui,
                            "Command history",
                            !self.buffer().history.is_empty(),
                            false,
                        )
                        .clicked()
                {
                    let items = self
                        .buffer()
                        .history
                        .iter()
                        .map(|c| (c.clone(), String::new()))
                        .collect();
                    self.choices = Some(Choices {
                        items,
                        cursor: 0,
                        opened: true,
                        reveal: true,
                    });
                    self.focus = true;
                }
                if self.python.running()
                    && Icon::Stop
                        .button(ui, "Stop Python and discard interpreter state", true, false)
                        .clicked()
                {
                    self.python.stop();
                    self.buffers[Mode::Python as usize].append(Line::note("Python stopped"));
                }
            });
        });
    }
    fn finder(&mut self, ui: &mut egui::Ui) {
        let mut close = false;
        let log = self.buffer();
        if let Some(query) = &mut log.query {
            ui.horizontal(|ui| {
                if ui
                    .add(
                        TextEdit::singleline(query)
                            .id(filter_id())
                            .event_filter(egui::EventFilter {
                                escape: true,
                                horizontal_arrows: true,
                                vertical_arrows: true,
                                ..Default::default()
                            })
                            .char_limit(128)
                            .hint_text("Filter output")
                            .desired_width((ui.available_width() - 110.).max(40.)),
                    )
                    .changed()
                {
                    log.dirty = true;
                }
                ui.weak(format!("{} rows", log.visible.len()));
                if Icon::Close
                    .button(ui, "Close filter", true, false)
                    .clicked()
                {
                    close = true;
                }
            });
        }
        if close {
            log.query = None;
            log.dirty = true;
            self.focus = true;
        }
    }
    fn prompt(&mut self, ui: &mut egui::Ui, loaded: bool, enabled: bool) -> bool {
        let mut run = false;
        ui.separator();
        let row = ui.horizontal(|ui| {
            let python = self.mode == Mode::Python;
            if self.mode == Mode::Debug {
                ui.strong("Debug");
            } else {
                ui.menu_button(if python { "Python" } else { "Native" }, |ui| {
                    if ui.button("Native").clicked() {
                        self.select(Mode::Native);
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            loaded,
                            egui::Button::new(if self.python.running() {
                                "Python"
                            } else {
                                "Start Python…"
                            }),
                        )
                        .on_disabled_hover_text("Open a program first")
                        .clicked()
                    {
                        if self.python.running() {
                            self.select(Mode::Python);
                        } else {
                            self.python.review();
                        }
                        ui.close();
                    }
                });
            }
            if python && !self.python.running() && ui.button("Start…").clicked() {
                self.python.review();
            }
            if python && self.python.busy || self.mode == Mode::Native && self.scan.is_some() {
                ui.spinner();
            }
            ui.colored_label(theme::ACCENT, if python { ">>>" } else { "›" });
            let mode = self.mode;
            let id = prompt_id(mode);
            let mut edit = TextEdit::singleline(&mut self.buffer().draft)
                .desired_width((ui.available_width() - 68.).max(16.))
                .font(egui::TextStyle::Monospace)
                .hint_text("Type a command or press Tab")
                .id(id)
                .event_filter(egui::EventFilter {
                    tab: true,
                    vertical_arrows: true,
                    horizontal_arrows: true,
                    escape: true,
                })
                .char_limit(INPUT_LIMIT)
                .show(ui);
            if edit.response.changed() {
                self.buffer().cursor = None;
                self.choices = None;
            }
            if enabled && std::mem::take(&mut self.focus) {
                if !edit.response.has_focus() {
                    edit.response.request_focus();
                }
                let end = egui::text::CCursor::new(self.buffer().draft.chars().count());
                edit.state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(end)));
                edit.state.store(ui.ctx(), id);
            }
            if ui
                .small_button("?")
                .on_hover_text("Browse commands (Tab)")
                .clicked()
            {
                self.suggest(true);
            }
            run = Icon::Resume
                .button(
                    ui,
                    "Run command (Enter)",
                    !python || self.python.running() && !self.python.busy,
                    false,
                )
                .clicked();
        });
        if enabled && let Some(menu) = &mut self.choices {
            let mut choice = None;
            let popup = egui::Area::new(egui::Id::unique("console-choices"))
                .order(egui::Order::Foreground)
                .pivot(egui::Align2::LEFT_BOTTOM)
                .fixed_pos(row.response.rect.left_top())
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_width((row.response.rect.width() - 20.).clamp(130., 420.));
                        ScrollArea::vertical().max_height(190.).show(ui, |ui| {
                            for (i, (cmd, desc)) in menu.items.iter().enumerate() {
                                let response = ui
                                    .add(
                                        egui::Button::new(RichText::new(cmd).monospace())
                                            .selected(i == menu.cursor)
                                            .truncate(),
                                    )
                                    .on_hover_text(desc);
                                if i == menu.cursor && menu.reveal {
                                    response.scroll_to_me(None);
                                }
                                if response.clicked() {
                                    choice = Some(cmd.clone());
                                }
                            }
                        });
                    });
                });
            menu.reveal = false;
            let opened = std::mem::take(&mut menu.opened);
            if let Some(choice) = choice {
                self.reuse(choice);
            } else if popup.response.clicked_elsewhere() && !row.response.clicked() && !opened {
                self.choices = None;
            }
        }
        run
    }
}
