use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Target {
    Desktop(Action),
    Program(u64),
    Layout(String),
    Extension(String),
}

struct Row {
    target: Target,
    label: String,
    keys: String,
    pinned: bool,
    available: Result<(), String>,
}

#[derive(Default)]
pub(super) struct Dialog {
    filter: String,
    selected: Option<Target>,
    focus: bool,
    edit: Option<Bindings>,
    listening: Option<Action>,
    error: Option<String>,
}

impl Dialog {
    pub(super) fn palette() -> Self {
        Self {
            focus: true,
            ..Self::default()
        }
    }

    pub(super) fn editor(bindings: Bindings) -> Self {
        Self {
            edit: Some(bindings),
            ..Self::palette()
        }
    }

    fn capture(&mut self, context: &egui::Context) {
        let Some(action) = self.listening else { return };
        let press = context.input_mut(|input| {
            let key = input.events.iter().find_map(Chord::pressed);
            input.events.retain(|event| {
                !matches!(
                    event,
                    egui::Event::Key { pressed: true, .. } | egui::Event::Text(_)
                )
            });
            key
        });
        let Some(key) = press else { return };
        self.listening = None;
        if key != Chord::plain(Key::Escape) {
            self.error = self.edit.as_mut().unwrap().set(action, Some(key)).err();
        }
    }

    fn binding(&mut self, ui: &mut egui::Ui, action: Action) {
        let edit = self.edit.as_mut().unwrap();
        let key = edit.get(action);
        ui.horizontal(|ui| {
            let label = if self.listening == Some(action) {
                "Press a key…".into()
            } else {
                key.map_or_else(|| "Unbound".into(), |_| edit.label(action))
            };
            if ui
                .add_sized([174., 22.], egui::Button::new(label))
                .clicked()
            {
                ui.memory_mut(|m| m.stop_text_input());
                self.listening = Some(action);
                self.error = None;
            }
            if ui
                .add_enabled(key.is_some(), egui::Button::new("Clear"))
                .clicked()
            {
                self.error = edit.set(action, None).err();
                self.listening = None;
            }
            if ui
                .add_enabled(key != action.default_key(), egui::Button::new("Reset"))
                .clicked()
            {
                self.error = edit.set(action, action.default_key()).err();
                self.listening = None;
            }
            ui.add(egui::Label::new(action.label()).truncate())
                .on_hover_text(action.group());
        });
    }

    fn matches(&self, row: &Row) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let pin = if row.pinned { "pinned" } else { "" };
        let text = format!("{} {} {pin}", row.label, row.keys).to_lowercase();
        self.filter
            .split_whitespace()
            .all(|part| text.contains(&part.to_lowercase()))
    }
}

impl DesktopApp {
    pub(super) fn command_dialog(&mut self, context: &egui::Context) {
        let Some(mut dialog) = self.commands.dialog.take() else {
            return;
        };
        let editing = dialog.edit.is_some();
        let mut next = None;
        let mut close = false;
        let mut apply = false;
        let modal = egui::Modal::new(egui::Id::unique("desktop-commands")).show(context, |ui| {
            ui.set_width((context.content_rect().width() - 48.).clamp(280., 560.));
            ui.horizontal(|ui| {
                ui.heading(if editing {
                    "Configure shortcuts"
                } else {
                    "Command palette"
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.button("×").on_hover_text("Close (Escape)").clicked();
                });
            });
            dialog.capture(context);
            let take = |key| {
                context.input_mut(|input| {
                    let Some(index) = input
                        .events
                        .iter()
                        .position(|event| Chord::pressed(event) == Some(Chord::plain(key)))
                    else {
                        return false;
                    };
                    input.events.remove(index);
                    true
                })
            };
            let up = !editing && take(Key::ArrowUp);
            let down = !editing && take(Key::ArrowDown);
            let enter = !editing && take(Key::Enter);
            let field = ui.add_enabled(
                dialog.listening.is_none(),
                TextEdit::singleline(&mut dialog.filter)
                    .id(egui::Id::unique("desktop-command-filter"))
                    .desired_width(f32::INFINITY)
                    .char_limit(96)
                    .hint_text("Search actions or shortcuts"),
            );
            let opened = std::mem::take(&mut dialog.focus);
            if opened || up || down {
                field.request_focus();
            }
            if field.changed() {
                dialog.selected = None;
            }
            let bindings = dialog.edit.as_ref().unwrap_or(&self.commands.bindings);
            let mut rows: Vec<_> = Action::all()
                .filter(|&a| editing || (a != Action::Palette && self.action_enabled(a)))
                .map(|a| Row {
                    target: Target::Desktop(a),
                    label: format!("{}  ·  {}", a.group(), a.label()),
                    keys: bindings.label(a),
                    pinned: self
                        .preferences
                        .catalog()
                        .is_some_and(|cat| cat.action_pinned(a)),
                    available: self.action_available(a),
                })
                .collect();
            if !editing {
                // Dynamic rows use the same identities as their own menus.
                // Names can be identical, and sorting changes as jobs finish.
                if self.multiple_programs() {
                    rows.extend(self.other_program_names().map(|(id, name)| Row {
                        target: Target::Program(id),
                        label: format!("Navigation  ·  Switch to program {name}"),
                        keys: String::new(),
                        pinned: false,
                        available: self.action_available(Action::NextProgram),
                    }));
                }
                rows.extend(self.preferences.layout_names().map(|name| Row {
                    target: Target::Layout(name.to_owned()),
                    label: format!("View  ·  Apply layout  ·  {name}"),
                    keys: String::new(),
                    pinned: false,
                    available: self.action_available(Action::Layouts),
                }));
                if let Some(catalog) = self.preferences.catalog() {
                    rows.extend(
                        catalog
                            .actions()
                            .filter(|(key, _)| extensions::Catalog::desktop_action(key).is_none())
                            .map(|(key, label)| Row {
                                pinned: catalog.pinned(&key),
                                keys: String::new(),
                                target: Target::Extension(key),
                                label,
                                available: self.action_available(Action::SearchMemory),
                            }),
                    );
                }
            }
            rows.retain(|row| dialog.matches(row));
            if !editing {
                rows.sort_by_key(|row| (row.available.is_err(), !row.pinned));
            }
            let count = rows.iter().take_while(|row| row.available.is_ok()).count();
            // A worker can change availability while this modal is open.
            // Keep both pointer capture and the highlighted row tied to the
            // command. Never deliver Enter to a replacement at the same index.
            let previous = dialog
                .selected
                .as_ref()
                .and_then(|target| rows[..count].iter().position(|row| &row.target == target));
            let enter = enter && (dialog.selected.is_none() || previous.is_some());
            let mut selected_index = previous.unwrap_or(0);
            let last = count.saturating_sub(1);
            if up {
                selected_index = selected_index.checked_sub(1).unwrap_or(last);
            }
            if down {
                selected_index = if selected_index == last {
                    0
                } else {
                    selected_index + 1
                };
            }
            dialog.selected = rows[..count]
                .get(selected_index)
                .map(|row| row.target.clone());
            let max_height = (context.content_rect().height() * 0.55).clamp(90., 390.);
            let mut list = ScrollArea::vertical()
                .id_salt(("command-list", editing))
                .max_height(max_height)
                .auto_shrink([false, false]);
            // The scroll widget persists across dialog instances. A fresh
            // query starts at the top, where Enter will act on the first row.
            if opened || field.changed() {
                list = list.vertical_scroll_offset(0.);
            }
            list.show(ui, |ui| {
                if rows.is_empty() {
                    ui.weak("No matching commands");
                }
                for (index, row) in rows.into_iter().enumerate() {
                    let id = ui.scope_id().with(&row.target);
                    ui.push_id(id, |ui| {
                        if editing {
                            if let Target::Desktop(action) = row.target {
                                dialog.binding(ui, action);
                            }
                            return;
                        }
                        let selected = index == selected_index && row.available.is_ok();
                        let button = egui::Button::new(&row.label)
                            .selected(selected)
                            .min_size(egui::vec2(ui.available_width() - 2., 24.))
                            .shortcut_text(if row.pinned {
                                format!("Pinned  {}", row.keys).trim_end().to_string()
                            } else {
                                row.keys
                            });
                        let response = ui.add_enabled(row.available.is_ok(), button);
                        if let Err(reason) = row.available {
                            response.on_disabled_hover_text(reason);
                        } else if response.clicked() || (selected && enter) {
                            next = Some(row.target);
                        } else if selected && (down || up || previous.is_none()) {
                            response.scroll_to_me(None);
                        }
                    });
                }
            });
            if let Some(error) = &dialog.error {
                ui.colored_label(theme::WARNING, error);
            }
            ui.separator();
            if editing {
                ui.horizontal(|ui| {
                    if ui.button("Restore defaults").clicked() {
                        dialog = Dialog::editor(Bindings::default());
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                    if ui
                        .add_enabled(dialog.listening.is_none(), egui::Button::new("Apply"))
                        .clicked()
                    {
                        apply = true;
                    }
                });
                ui.weak(
                    "Select a shortcut, then press the new combination. Escape cancels capture.",
                );
            } else {
                ui.weak("↑ ↓  Select     Enter  Run     Esc  Close");
            }
        });
        if close || modal.should_close() {
            context.memory_mut(|m| m.stop_text_input());
        } else if let Some(action) = next {
            context.memory_mut(|m| m.stop_text_input());
            match action {
                Target::Desktop(action) => self.run_action(action, context),
                Target::Program(id) => self.activate_program(id, context),
                Target::Layout(name) => self.apply_named_layout(&name, context),
                Target::Extension(key) => self.execute_extension(&key, context),
            }
        } else if apply {
            context.memory_mut(|m| m.stop_text_input());
            self.save_bindings(dialog.edit.take().unwrap(), context);
        } else {
            self.commands.dialog = Some(dialog);
        }
    }
}
