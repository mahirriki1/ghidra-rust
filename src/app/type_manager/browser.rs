//! A pre-order index of the project tree. Retain paths once per category,
//! and only ask egui to lay out the rows intersecting the viewport.
use super::{Item, kind_label, picker};
use crate::theme;
use crate::type_store::{BuiltinId, CategoryId, Kind, MAX_TYPE_NAME, TypeId, TypeStore};
use eframe::egui::{self, RichText, Ui};
use std::collections::{BTreeMap, BTreeSet};

const ROOT: CategoryId = CategoryId::ROOT;

struct Row {
    /// None is the read-only built-ins group heading.
    item: Option<Item>,
    depth: usize,
    key: String,
}

enum Action {
    Select(Item),
    Toggle(CategoryId),
    Builtins,
}

struct FolderInfo {
    path: String,
    position: usize,
    counts: (usize, usize),
    records: std::ops::Range<usize>,
}

/// Computed from a single validated snapshot, independently of UI state.
#[derive(Default)]
pub(super) struct Index {
    tree: Vec<Row>,
    records: Vec<TypeId>,
    folders: Vec<CategoryId>,
    info: BTreeMap<CategoryId, FolderInfo>,
}

impl Index {
    pub(super) fn new(store: &TypeStore) -> Self {
        let mut children: BTreeMap<CategoryId, Vec<Row>> = BTreeMap::new();
        for c in store.categories() {
            children.entry(c.parent).or_default().push(Row {
                item: Some(Item::Folder(c.id)),
                depth: 0,
                key: c.name.to_lowercase(),
            });
        }
        for r in store.records() {
            children.entry(r.category).or_default().push(Row {
                item: Some(Item::Record(r.id)),
                depth: 0,
                key: format!("{} {}", r.name, kind_label(&r.kind)).to_ascii_lowercase(),
            });
        }
        let mut index = Self::default();
        index.tree.push(Row {
            item: Some(Item::Folder(ROOT)),
            depth: 0,
            key: "project".into(),
        });
        index.append_folder(store, &mut children, ROOT, 1);
        index.tree.push(Row {
            item: None,
            depth: 0,
            key: "built-ins".into(),
        });
        let mut builtins = BuiltinId::ALL;
        builtins.sort_unstable_by_key(|id| id.name());
        index.tree.extend(builtins.into_iter().map(|id| Row {
            item: Some(Item::Builtin(id)),
            depth: 1,
            key: format!("{} {} builtin built-in", id.name(), id.c_spelling()).to_ascii_lowercase(),
        }));
        index
    }

    // Nesting is bounded by TypeStore validation.
    fn append_folder(
        &mut self,
        store: &TypeStore,
        children: &mut BTreeMap<CategoryId, Vec<Row>>,
        id: CategoryId,
        depth: usize,
    ) {
        let position = self.folders.len();
        self.folders.push(id);
        let mut rows = children.remove(&id).unwrap_or_default();
        rows.sort_by(|a, b| {
            let key = |r: &Row| matches!(r.item, Some(Item::Record(_)));
            key(a).cmp(&key(b)).then_with(|| a.key.cmp(&b.key))
        });
        let mut counts = (0, 0);
        for mut row in rows {
            row.depth = depth;
            let item = row.item;
            self.tree.push(row);
            if let Some(Item::Folder(child)) = item {
                counts.1 += 1;
                self.append_folder(store, children, child, depth + 1);
            } else if let Some(Item::Record(id)) = item {
                self.records.push(id);
                counts.0 += 1;
            }
        }
        if id == ROOT {
            counts = (store.len(), self.folders.len() - 1);
        }
        self.info.insert(
            id,
            FolderInfo {
                path: picker::path(store, id),
                position,
                counts,
                // Child categories are visited before the direct records.
                records: self.records.len() - counts.0..self.records.len(),
            },
        );
    }
}

#[derive(Default)]
pub(super) struct Browser {
    index: Index,
    visible: Vec<usize>,
    collapsed: BTreeSet<CategoryId>,
    builtins_open: bool,
    query: String,
    scroll_to: Option<usize>,
}

impl Browser {
    pub(super) fn rebuild(&mut self, store: &TypeStore) {
        self.install(Index::new(store));
    }

    pub(super) fn install(&mut self, index: Index) {
        let first = self.index.tree.is_empty();
        self.collapsed.retain(|id| index.info.contains_key(id));
        self.index = index;
        if first && self.counts(ROOT) == (0, 0) {
            self.builtins_open = true;
        }
        self.filter();
    }

    /// Project totals at the root, direct types and subcategories elsewhere.
    pub(super) fn counts(&self, category: CategoryId) -> (usize, usize) {
        self.index.info.get(&category).map_or((0, 0), |f| f.counts)
    }

    pub(super) fn records(&self, category: CategoryId) -> &[TypeId] {
        self.index
            .info
            .get(&category)
            .map_or(&[], |f| &self.index.records[f.records.clone()])
    }

    fn expanded(&self, item: Option<Item>) -> bool {
        match item {
            None => self.builtins_open,
            Some(Item::Folder(id)) => !self.collapsed.contains(&id),
            _ => false,
        }
    }

    fn filter(&mut self) {
        self.visible.clear();
        let query = self.query.trim().to_lowercase();
        if query.is_empty() {
            let mut depth = 0;
            for (index, row) in self.index.tree.iter().enumerate() {
                if row.depth <= depth {
                    depth = row.depth + usize::from(self.expanded(row.item));
                    self.visible.push(index);
                }
            }
        } else {
            // Walking backwards keeps each hit's ancestors, even in collapsed
            // folders. The original expansion state survives clearing a search.
            let mut depth = 0;
            for (index, row) in self.index.tree.iter().enumerate().rev() {
                if row.depth < depth || row.key.contains(&query) {
                    self.visible.push(index);
                    depth = row.depth;
                }
            }
            self.visible.reverse();
        }
    }

    pub(super) fn reveal(&mut self, store: &TypeStore, item: Item) {
        let mut folder = match item {
            Item::Folder(id) => store.category(id).map(|c| c.parent),
            Item::Record(id) => store.get(id).map(|r| r.category),
            Item::Builtin(_) => {
                self.builtins_open = true;
                None
            }
        };
        while let Some(id) = folder {
            self.collapsed.remove(&id);
            folder = store.category(id).map(|c| c.parent);
        }
        let locate = |browser: &Self| {
            browser
                .visible
                .iter()
                .position(|&i| browser.index.tree[i].item == Some(item))
        };
        self.scroll_to = locate(self).or_else(|| {
            self.query.clear();
            self.filter();
            locate(self)
        });
    }

    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        store: &TypeStore,
        selected: Option<Item>,
    ) -> Option<Item> {
        let mut enter = false;
        ui.horizontal(|ui| {
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Search name or kind…")
                    .char_limit(MAX_TYPE_NAME)
                    .desired_width((ui.available_width() - 56.0).max(50.0)),
            );
            let clear = ui
                .add_enabled(!self.query.is_empty(), egui::Button::new("Clear"))
                .clicked();
            if clear {
                self.query.clear();
            }
            if input.changed() || clear {
                self.filter();
                self.scroll_to = Some(0);
            }
            enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        });
        if self.visible.is_empty() {
            ui.weak("No matching types or categories.");
            return None;
        }
        let searching = !self.query.trim().is_empty();
        let action = theme::rows(
            ui,
            "type-browser",
            self.visible.len(),
            theme::ROW_HEIGHT,
            0.,
            self.scroll_to.take(),
            |ui, i, rect| self.show_row(ui, store, selected, i, rect),
        )
        .0;
        match action {
            Some(Action::Select(item)) => return Some(item),
            Some(Action::Toggle(id)) => {
                if !self.collapsed.remove(&id) {
                    self.collapsed.insert(id);
                }
                self.filter();
            }
            Some(Action::Builtins) => {
                self.builtins_open = !self.builtins_open;
                self.filter();
            }
            None => {}
        }
        if enter && searching {
            let query = self.query.trim().to_lowercase();
            return self
                .visible
                .iter()
                .map(|&i| &self.index.tree[i])
                .find(|r| r.item.is_some() && r.key.contains(&query))
                .and_then(|r| r.item);
        }
        None
    }

    fn show_row(
        &self,
        ui: &mut Ui,
        store: &TypeStore,
        selected: Option<Item>,
        i: usize,
        rect: egui::Rect,
    ) -> Option<Action> {
        let index = self.visible[i];
        let row = &self.index.tree[index];
        let toggle = self.query.trim().is_empty()
            && self
                .index
                .tree
                .get(index + 1)
                .is_some_and(|next| next.depth > row.depth);
        let response = theme::row_response(
            ui,
            ui.scope_id().with(("type-row", row.item)),
            rect,
            selected.is_some() && row.item == selected,
            false,
        );
        let mut marker = rect;
        marker.min.x += row.depth.min(9) as f32 * 11.;
        marker.max.x = marker.min.x + 22.;
        let arrow = if self.expanded(row.item) {
            "▼"
        } else {
            "▶"
        };
        let (name, icon, color) = match row.item {
            None => ("Built-ins", if toggle { arrow } else { "" }, theme::MUTED),
            Some(Item::Builtin(id)) => (id.name(), "B", theme::DATA_POINTER),
            Some(Item::Folder(id)) => {
                let title = store.category(id).map_or("Project", |c| c.name.as_str());
                (title, if toggle { arrow } else { "·" }, theme::ACCENT)
            }
            Some(Item::Record(id)) => {
                let record = store.get(id)?;
                let (icon, color) = match &record.kind {
                    Kind::Struct(_) => ("S", theme::SYNTAX_TYPE),
                    Kind::Union(_) => ("U", theme::SYNTAX_KEYWORD),
                    Kind::Enum { .. } => ("E", theme::EDGE_TRUE),
                    Kind::Typedef(_) => ("T", theme::BLUE),
                    Kind::FunctionDef(_) => ("F", theme::SYNTAX_FUNCTION),
                    Kind::Opaque(_) => ("?", theme::MUTED),
                };
                (record.name.as_str(), icon, color)
            }
        };
        theme::cell_text(
            ui,
            marker,
            RichText::new(icon).color(color).strong().size(12.),
            color,
        );
        let mut cell = rect;
        cell.min.x = marker.right();
        theme::cell_text(
            ui,
            cell,
            RichText::new(name).text_style(egui::TextStyle::Body),
            theme::TEXT,
        );
        let response = response.on_hover_ui(|ui| match row.item {
            None => {
                ui.label("Read-only built-in types");
            }
            Some(Item::Builtin(id)) => {
                ui.label(format!("Built-in  ·  {}", id.c_spelling()));
            }
            Some(Item::Folder(id)) => {
                ui.label(&self.index.info[&id].path);
            }
            Some(Item::Record(id)) => {
                if let Some(r) = store.get(id) {
                    ui.label(format!(
                        "{}  ·  {}/{}",
                        kind_label(&r.kind),
                        self.index.info[&r.category].path.trim_end_matches('/'),
                        r.name
                    ));
                }
            }
        });
        if !response.clicked() {
            return None;
        }
        let on_arrow = toggle
            && response
                .interact_pointer_pos()
                .is_some_and(|p| marker.contains(p));
        match row.item {
            Some(Item::Folder(id)) if on_arrow => Some(Action::Toggle(id)),
            Some(item) => Some(Action::Select(item)),
            None => toggle.then_some(Action::Builtins),
        }
    }

    pub(super) fn category_picker(&self, ui: &mut Ui, category: &mut CategoryId) -> bool {
        let folder = self.index.info.get(category);
        let path = folder.map_or("Unknown category", |f| f.path.as_str());
        let button = ui
            .add_sized(
                [ui.available_width().min(185.), theme::ROW_HEIGHT],
                egui::Button::new(path).right_text("▼").truncate(),
            )
            .on_hover_text(path);
        let mut changed = false;
        egui::Popup::from_toggle_button_response(&button)
            .width(320.)
            .show(|ui| {
                ui.set_width(306.);
                let reveal = if button.clicked() {
                    folder.map(|f| f.position)
                } else {
                    None
                };
                ui.set_height(theme::ROW_HEIGHT * self.index.folders.len().clamp(3, 10) as f32);
                let (picked, _) = theme::rows(
                    ui,
                    "type-categories",
                    self.index.folders.len(),
                    theme::ROW_HEIGHT,
                    0.,
                    reveal,
                    |ui, i, rect| {
                        let id = self.index.folders[i];
                        let path = &self.index.info[&id].path;
                        let row = theme::row_response(
                            ui,
                            ui.scope_id().with(("category-row", id)),
                            rect,
                            id == *category,
                            false,
                        );
                        theme::cell_text(ui, rect, path, theme::TEXT);
                        row.on_hover_text(path).clicked().then_some(id)
                    },
                );
                if let Some(id) = picked {
                    changed = id != *category;
                    *category = id;
                    ui.close();
                }
            });
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{pointer_events, rendered_text, text_position};
    use crate::type_store::{Ty, TypeRecord};

    fn alias(name: &str) -> TypeRecord {
        TypeRecord::new(name, Kind::typedef(Ty::builtin(BuiltinId::Int)))
    }

    fn visible(browser: &Browser) -> Vec<Item> {
        browser
            .visible
            .iter()
            .filter_map(|&i| browser.index.tree[i].item)
            .collect()
    }

    #[test]
    fn installing_a_snapshot_refreshes_counts_and_keeps_valid_browser_choices() {
        let mut store = TypeStore::new();
        let parent = store.add_category(ROOT, "Headers").unwrap();
        let mut record = alias("Tag");
        record.category = parent;
        let tag = store.insert(record).unwrap();
        let original = Index::new(&store);
        let child = store.add_category(parent, "Internal").unwrap();
        let mut record = alias("Counter");
        record.category = child;
        let counter = store.insert(record).unwrap();

        let mut browser = Browser::default();
        browser.rebuild(&store);
        assert_eq!(browser.counts(ROOT), (2, 2));
        assert_eq!(browser.counts(parent), (1, 1));
        assert_eq!(browser.counts(child), (1, 0));
        assert_eq!(browser.records(ROOT), &[counter, tag]);
        assert_eq!(browser.records(parent), &[tag]);
        assert_eq!(browser.records(child), &[counter]);
        browser.collapsed.extend([parent, child]);
        browser.builtins_open = true;
        browser.query = "counter".into();
        browser.install(original);
        assert_eq!(browser.counts(ROOT), (1, 1));
        assert_eq!(browser.counts(parent), (1, 0));
        assert_eq!(browser.collapsed, BTreeSet::from([parent]));
        assert!(browser.builtins_open && browser.visible.is_empty());
        assert_eq!(browser.query, "counter");
    }

    #[test]
    fn search_keeps_ancestors_and_reveal_opens_only_the_selected_branch() {
        let mut store = TypeStore::new();
        let z = store.add_category(ROOT, "Zed").unwrap();
        let a = store.add_category(ROOT, "alpha").unwrap();
        let child = store.add_category(a, "nested").unwrap();
        let mut record = alias("Counter");
        record.category = child;
        let target = Item::Record(store.insert(record).unwrap());
        let mut browser = Browser::default();
        browser.collapsed.extend([ROOT, a, z]);
        browser.rebuild(&store);
        assert_eq!(browser.index.folders, [ROOT, a, child, z]);
        assert_eq!(browser.index.info[&child].path, "/alpha/nested");
        assert_eq!(visible(&browser), [Item::Folder(ROOT)]);

        for query in ["cOUNTER", kind_label(&alias("x").kind)] {
            browser.query = query.into();
            browser.filter();
            assert_eq!(
                visible(&browser),
                [
                    Item::Folder(ROOT),
                    Item::Folder(a),
                    Item::Folder(child),
                    target
                ]
            );
        }
        assert!(browser.collapsed.contains(&a));

        browser.query = "unsigned short".into();
        browser.filter();
        assert_eq!(visible(&browser), [Item::Builtin(BuiltinId::UShort)]);
        browser.reveal(&store, target);
        assert!(browser.query.is_empty());
        assert_eq!(browser.collapsed, BTreeSet::from([z]));
        assert_eq!(
            browser.index.tree[browser.visible[browser.scroll_to.unwrap()]].item,
            Some(target)
        );
        browser.reveal(&store, Item::Builtin(BuiltinId::Void));
        assert!(visible(&browser).contains(&Item::Builtin(BuiltinId::Void)));
    }

    #[test]
    fn narrow_browser_renders_only_the_viewport_and_scrolls_to_a_new_type_once() {
        let mut store = TypeStore::new();
        for i in 0..512 {
            store.insert(alias(&format!("Value_{i:03}"))).unwrap();
        }
        let target = Item::Record(store.find(ROOT, "Value_511").unwrap().id);
        let mut browser = Browser::default();
        browser.rebuild(&store);
        browser.reveal(&store, target);
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(225., 370.),
                )),
                ..Default::default()
            },
            |ui| {
                let width = ui.available_width();
                browser.show(ui, &store, Some(target));
                assert!(ui.min_rect().width() <= width + 1.);
            },
        );
        output.textures_delta.clear();
        let painted = rendered_text(&output);
        assert!(painted.iter().any(|name| name == "Value_511"));
        assert!(painted.iter().filter(|s| s.starts_with("Value_")).count() < 20);
        assert!(browser.scroll_to.is_none());
    }

    #[test]
    fn category_picker_distinguishes_identical_names_by_path() {
        let mut store = TypeStore::new();
        let a = store.add_category(ROOT, "alpha").unwrap();
        let b = store.add_category(ROOT, "beta").unwrap();
        let target = store.add_category(a, "data").unwrap();
        let mut category = store.add_category(b, "data").unwrap();
        let mut browser = Browser::default();
        browser.rebuild(&store);
        let ctx = egui::Context::default();
        theme::install(&ctx);
        ctx.all_styles_mut(|style| style.animation_time = 0.);
        let mut draw = |events| {
            let mut changed = false;
            let mut out = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    ui.horizontal(|ui| changed |= browser.category_picker(ui, &mut category));
                },
            );
            out.textures_delta.clear();
            (out, changed)
        };
        let button = text_position(&draw(vec![]).0, "/beta/data", 4);
        assert!(!draw(pointer_events(button)).1);
        let option = text_position(&draw(vec![]).0, "/alpha/data", 4);
        assert!(draw(pointer_events(option)).1);
        assert_eq!(category, target);
    }
}
