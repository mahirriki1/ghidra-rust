//! Direct dependencies of one validated record. The preview worker computes
//! both directions. The inspector only resolves IDs for rows in the viewport.
use super::{Item, kind_label, picker};
use crate::theme;
use crate::type_store::{TypeId, TypeRef, TypeStore, for_each_ref};
use eframe::egui::{self, RichText, Ui};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Links {
    uses: Vec<TypeId>,
    used_by: Vec<TypeId>,
}

impl Links {
    pub(super) fn new(store: &TypeStore, id: TypeId) -> Self {
        let Some(record) = store.get(id) else {
            return Self::default();
        };
        let mut targets = BTreeSet::new();
        for_each_ref(&record.kind, &mut |r| {
            if let TypeRef::User(target) = r {
                targets.insert(target);
            }
        });
        // Keep one temporary path per category, even for thousands of links
        // to types in the same deep folder. A mutual link appears in both lists.
        let mut paths = BTreeMap::new();
        let mut rows = Vec::new();
        for r in store.records().filter(|r| r.id != id) {
            let uses = targets.contains(&r.id);
            let used_by = r.refers_to(id);
            if uses || used_by {
                paths
                    .entry(r.category)
                    .or_insert_with(|| picker::path(store, r.category));
                rows.push((r, uses, used_by));
            }
        }
        rows.sort_by_cached_key(|&(r, ..)| (&r.name, &paths[&r.category], r.id));
        let mut links = Self::default();
        for (r, uses, used_by) in rows {
            if uses {
                links.uses.push(r.id);
            }
            if used_by {
                links.used_by.push(r.id);
            }
        }
        links
    }

    pub(super) fn show(&self, ui: &mut Ui, store: &TypeStore) -> Option<Item> {
        let n = self.uses.len();
        let total = n + self.used_by.len();
        let title = format!("Uses {n} · Used by {}", self.used_by.len());
        let button = ui
            .add_enabled_ui(total > 0, |ui| {
                ui.add_sized(
                    [150., theme::ROW_HEIGHT],
                    egui::Button::new(RichText::new(title).size(11.)).truncate(),
                )
            })
            .inner
            .on_hover_text("Go to a directly linked project type")
            .on_disabled_hover_text("No direct links to other project types");
        let popup = ui.make_persistent_id("type-links");
        if !button.enabled() {
            egui::Popup::close_id(ui.ctx(), popup);
            return None;
        }
        egui::Popup::from_toggle_button_response(&button)
            .id(popup)
            .width(430.)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_width(416.);
                let mut reveal = button.clicked().then_some(0);
                if total > 12 && n > 0 && n < total {
                    ui.horizontal(|ui| {
                        ui.weak("Jump to");
                        if ui.small_button("Uses").clicked() {
                            reveal = Some(0);
                        }
                        if ui.small_button("Used by").clicked() {
                            reveal = Some(n);
                        }
                    });
                }
                let height = theme::ROW_HEIGHT * total.min(12) as f32;
                let picked = ui
                    .allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                        theme::rows(
                            ui,
                            "links",
                            total,
                            theme::ROW_HEIGHT,
                            0.,
                            reveal,
                            |ui, i, rect| self.row(ui, store, i, rect),
                        )
                        .0
                    })
                    .inner;
                if picked.is_some() {
                    ui.close();
                }
                picked
            })
            .and_then(|popup| popup.inner)
    }

    fn row(&self, ui: &mut Ui, store: &TypeStore, i: usize, rect: egui::Rect) -> Option<Item> {
        let (direction, id) = if i < self.uses.len() {
            ("Uses", self.uses[i])
        } else {
            ("Used by", self.used_by[i - self.uses.len()])
        };
        let r = store.get(id)?;
        let key = ui.scope_id().with((direction, id));
        let response = theme::row_response(ui, key, rect, false, false);
        let path = picker::path(store, r.category);
        let name = rect
            .with_min_x(rect.left() + 68.)
            .with_max_x(rect.left() + 226.);
        theme::cell_text(ui, rect.with_max_x(name.left()), direction, theme::MUTED);
        theme::cell_text(ui, name, &r.name, theme::SYNTAX_TYPE);
        theme::cell_text(ui, rect.with_min_x(name.right()), &path, theme::MUTED);
        response
            .on_hover_text(format!(
                "{}  ·  {}/{}",
                kind_label(&r.kind),
                path.trim_end_matches('/'),
                r.name
            ))
            .clicked()
            .then_some(Item::Record(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_store::{
        BuiltinId, CategoryId, Convention, FunctionShape, Kind, Param, Ty, TypeRecord,
    };

    #[test]
    fn links_are_direct_unique_sorted_by_path_and_exclude_self() {
        let mut store = TypeStore::new();
        let [z, a] = ["Z", "A"].map(|folder| {
            let mut r = TypeRecord::new("Value", Kind::typedef(Ty::builtin(BuiltinId::Int)));
            r.category = store.add_category(CategoryId::ROOT, folder).unwrap();
            store.insert(r).unwrap()
        });
        let next = store.next_type_id();
        let callback = Ty::pointer(Ty::Function(Box::new(FunctionShape {
            ret: Ty::user(z),
            params: [a, z, next]
                .map(|id| Param {
                    name: String::new(),
                    ty: Ty::pointer(Ty::user(id)),
                })
                .into(),
            varargs: false,
            convention: Convention::Default,
        })));
        let id = store
            .insert(TypeRecord::new(
                "Callbacks",
                Kind::typedef(Ty::array(callback, 2)),
            ))
            .unwrap();
        let user = store
            .insert(TypeRecord::new(
                "Table",
                Kind::typedef(Ty::pointer(Ty::user(id))),
            ))
            .unwrap();
        let links = Links::new(&store, id);
        assert_eq!(links.uses, [a, z]);
        assert_eq!(links.used_by, [user]);
        assert_eq!(Links::new(&store, z).used_by, [id]);
    }
}
