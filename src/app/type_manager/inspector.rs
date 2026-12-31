use super::{Action, Draft, Item, Manager, New, kind_label, other, picker};
use crate::theme;
use crate::type_store::{
    Abi, BuiltinId, CategoryId, Composite, Kind, MAX_COMMENT, MAX_TYPE_NAME, OpaqueTag, TypeId,
    TypeStore,
};
use eframe::egui::{self, TextEdit, Ui};

impl Manager {
    pub(super) fn inspector(&mut self, ui: &mut Ui, action: &mut Option<Action>) -> bool {
        let store = self.types.store();
        let preview = self.checks.ready.as_ref().and_then(|p| p.preview.as_ref());
        let mut changed = false;
        match &mut self.draft {
            Draft::Home => {
                ui.heading("Project types");
                overview(ui, self.browser.counts(CategoryId::ROOT), action);
                ui.add_space(12.);
                ui.weak("Close the manager, select a variable, global or data address, then choose Edit → Set data type… Save the project to keep changes.");
                if store.has_assignments() {
                    super::assignment::overview(
                        ui,
                        store,
                        self.abi,
                        &mut self.applied,
                        &self.warnings,
                        action,
                    );
                }
                let records = self.browser.records(CategoryId::ROOT);
                if let Some(item) = contents(ui, store, records, self.abi) {
                    *action = Some(Action::Select(item));
                }
            }
            Draft::Builtin(id) => {
                ui.horizontal(|ui| {
                    ui.heading(id.name());
                    ui.weak("Built-in · Read only");
                });
                ui.separator();
                ui.label(format!("C spelling   {}", id.c_spelling()));
                if let Some(layout) = id.layout(self.abi.organization()) {
                    ui.label(format!(
                        "Size   {} B     Alignment   {} B",
                        layout.size, layout.align
                    ));
                } else {
                    ui.weak("This type has no storage layout.");
                }
                if ui.button("Create typedef…").clicked() {
                    *action = Some(Action::New(New::Typedef));
                }
            }
            Draft::Category { name, parent, id } => {
                ui.horizontal(|ui| {
                    ui.strong("Category");
                    changed |= name_input(ui, name, &mut self.focus_name);
                    ui.label("Parent");
                    changed |= self.browser.category_picker(ui, parent);
                });
                if let Some(id) = id {
                    overview(ui, self.browser.counts(*id), action);
                    let records = self.browser.records(*id);
                    if records.is_empty() {
                        ui.weak("This category contains no direct type definitions.");
                    } else if let Some(item) = contents(ui, store, records, self.abi) {
                        *action = Some(Action::Select(item));
                    }
                } else {
                    ui.weak("Apply the category to start adding types here.");
                }
            }
            Draft::Record(r) => {
                ui.horizontal(|ui| {
                    ui.colored_label(theme::SYNTAX_TYPE, kind_label(&r.kind));
                    changed |= name_input(ui, &mut r.name, &mut self.focus_name);
                    ui.label("Category");
                    changed |= self.browser.category_picker(ui, &mut r.category);
                });
                if let Some(entry) = self.types.provenance(r.id) {
                    super::transfer::provenance(ui, entry, r.revision);
                }
                ui.horizontal(|ui| {
                    changed |= ui
                        .add(
                            TextEdit::singleline(&mut r.comment)
                                .char_limit(MAX_COMMENT)
                                .desired_width(ui.available_width() - 166.)
                                .hint_text("Type comment"),
                        )
                        .changed();
                    if let Some(ready) = &self.checks.ready
                        && let Some(item) = ready.links.show(ui, store)
                    {
                        *action = Some(Action::Select(item));
                    }
                });
                ui.separator();
                if matches!(r.kind, Kind::Struct(_) | Kind::Union(_)) {
                    changed |= self.composite.edit(ui, self.abi, r, store, preview);
                } else {
                    // Keep row positions and text-edit IDs stable during validation.
                    if matches!(r.kind, Kind::Enum { .. } | Kind::Typedef(_)) {
                        let summary = match preview {
                            Some(p) => format!(
                                "Size   {} B     Alignment   {} B",
                                p.layout.layout.size, p.layout.layout.align
                            ),
                            None if self.checks.pending() => "Checking layout…".into(),
                            None => "No object layout".into(),
                        };
                        ui.weak(summary);
                    }
                    changed |=
                        other::edit(ui, &mut r.kind, store, (r.id, &r.name), &mut self.other);
                    if let Kind::Opaque(tag) = r.kind {
                        ui.horizontal(|ui| {
                            for (label, union) in
                                [("Define structure", false), ("Define union", true)]
                            {
                                if (tag == OpaqueTag::Unknown || union == (tag == OpaqueTag::Union))
                                    && ui.button(label).clicked()
                                {
                                    let empty = Composite::packed(Vec::new());
                                    r.kind = if union {
                                        Kind::Union(empty)
                                    } else {
                                        Kind::Struct(empty)
                                    };
                                    changed = true;
                                }
                            }
                        });
                    }
                }
            }
        }
        changed
    }
}

fn name_input(ui: &mut Ui, name: &mut String, focus: &mut bool) -> bool {
    let input = TextEdit::singleline(name)
        .hint_text("Name")
        .char_limit(MAX_TYPE_NAME)
        .desired_width((ui.available_width() - 270.).clamp(145., 320.));
    edit_name(ui, input, std::mem::take(focus))
}

/// Select the generated name on creation so typing replaces it immediately.
pub(super) fn edit_name(ui: &mut Ui, edit: TextEdit<'_>, focus: bool) -> bool {
    let mut input = edit.show(ui);
    if focus {
        input.response.request_focus();
        input
            .state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::select_all(&input.galley)));
        input.state.store(ui.ctx(), input.response.id);
    }
    input.response.changed()
}

fn overview(ui: &mut Ui, (types, categories): (usize, usize), action: &mut Option<Action>) {
    let type_label = if types == 1 { "type" } else { "types" };
    let category_label = if categories == 1 {
        "category"
    } else {
        "categories"
    };
    ui.weak(format!(
        "{types} {type_label}   ·   {categories} {category_label}"
    ));
    ui.separator();
    ui.add_space(9.);
    ui.strong("Create a definition");
    ui.horizontal_wrapped(|ui| {
        for kind in New::ALL {
            if ui
                .add_sized(egui::vec2(77., 25.), egui::Button::new(kind.label()))
                .clicked()
            {
                *action = Some(Action::New(kind));
            }
        }
    });
}

// An empty project doubles as a reference for the target's built-in layouts.
// Once types exist, show their qualified locations and comments instead.
fn contents(ui: &mut Ui, store: &TypeStore, records: &[TypeId], abi: Abi) -> Option<Item> {
    let builtins = records.is_empty();
    ui.add_space(10.);
    ui.strong(if builtins {
        "Built-in layouts"
    } else {
        "Definitions"
    });
    let width = ui.available_width() - 12.;
    let (labels, n) = if builtins {
        (
            ["Type", "C spelling", "Size", "Alignment"],
            BuiltinId::ALL.len(),
        )
    } else {
        (["Type", "Kind", "Category", "Comment"], records.len())
    };
    let columns = [
        (labels[0], 0.),
        (labels[1], width * 0.29),
        (labels[2], width * 0.55),
        (labels[3], width * 0.77),
    ];
    theme::column_header(ui, &columns, 0.);
    theme::rows(
        ui,
        "category-contents",
        n,
        theme::ROW_HEIGHT,
        0.,
        None,
        |ui, i, rect| {
            let (item, cells) = if builtins {
                let id = BuiltinId::ALL[i];
                let layout = id.layout(abi.organization());
                (
                    Item::Builtin(id),
                    [
                        id.name().into(),
                        id.c_spelling().into(),
                        layout.map_or_else(|| "—".into(), |l| format!("{} B", l.size)),
                        layout.map_or_else(|| "—".into(), |l| format!("{} B", l.align)),
                    ],
                )
            } else {
                let r = store.get(records[i])?;
                (
                    Item::Record(r.id),
                    [
                        r.name.clone(),
                        kind_label(&r.kind).into(),
                        picker::path(store, r.category),
                        r.comment.clone(),
                    ],
                )
            };
            let response = theme::row_response(ui, ui.scope_id().with(item), rect, false, false);
            for (j, cell) in cells.iter().enumerate() {
                let left = rect.left() + columns[j].1;
                let right = columns
                    .get(j + 1)
                    .map_or(rect.right(), |column| rect.left() + column.1);
                theme::cell_text(
                    ui,
                    rect.with_min_x(left).with_max_x(right),
                    cell,
                    if j == 0 {
                        theme::SYNTAX_TYPE
                    } else {
                        theme::TEXT
                    },
                );
            }
            response
                .on_hover_ui(|ui| {
                    ui.label(cells.join("   ·   "));
                })
                .clicked()
                .then_some(item)
        },
    )
    .0
}
