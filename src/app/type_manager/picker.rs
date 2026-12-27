//! A type is built from the inside out. Picking another base retains every
//! enclosing pointer and array. Only edits to the draft change the stored Ty.
use super::number::NumberInput;
use crate::theme;
use crate::type_store::{
    BuiltinId, CategoryId, MAX_CATEGORY_DEPTH, MAX_TY_DEPTH, MAX_TYPE_NAME, MAX_TYPE_SIZE, Ty,
    TypeId, TypeRef, TypeStore,
};
use eframe::egui::{self, ComboBox, RichText, Ui};

type Current<'a> = Option<(TypeId, &'a str)>;

pub(super) fn path(store: &TypeStore, mut id: CategoryId) -> String {
    let mut parts = Vec::new();
    while let Some(category) = store.category(id) {
        parts.push(category.name.as_str());
        if parts.len() == MAX_CATEGORY_DEPTH {
            break;
        }
        id = category.parent;
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

fn label(r: TypeRef, store: &TypeStore, current: Current<'_>) -> (String, String) {
    match r {
        TypeRef::Builtin(id) => (id.name().into(), "Built-in".into()),
        TypeRef::User(id) => {
            if let Some((_, name)) = current.filter(|(draft, _)| *draft == id) {
                let name = if name.is_empty() { "(unnamed)" } else { name };
                (name.into(), "This type".into())
            } else if let Some(record) = store.get(id) {
                (record.name.clone(), path(store, record.category))
            } else {
                (format!("#{}", id.0), "Unknown type".into())
            }
        }
        TypeRef::Archive(a) => (format!("{}:{:#x}", a.slot, a.key), "Archive".into()),
    }
}

/// C abstract declarator order. For example, T*[2] is an array of pointers
/// while T(*)[2] is a pointer to an array. An explicit pointer width is in bits.
pub(super) fn describe(mut ty: &Ty, store: &TypeStore, current: Current<'_>) -> String {
    let mut suffix = String::new();
    loop {
        match ty {
            Ty::Pointer { to, size } => {
                if let Some(bytes) = size {
                    suffix.insert_str(0, &format!("*{}", u16::from(*bytes) * 8));
                } else {
                    suffix.insert(0, '*');
                }
                ty = to;
            }
            Ty::Array { count, element } => {
                if suffix.starts_with('*') {
                    suffix = format!("({suffix})");
                }
                suffix.push('[');
                if *count > 0 {
                    suffix.push_str(&count.to_string());
                }
                suffix.push(']');
                ty = element;
            }
            Ty::Ref(r) => {
                let (name, folder) = label(*r, store, current);
                return if folder.starts_with('/') {
                    format!("{}/{name}{suffix}", folder.trim_end_matches('/'))
                } else {
                    format!("{name}{suffix}")
                };
            }
            Ty::Function(_) => return format!("fn{suffix}"),
        }
    }
}

#[derive(Default, Clone)]
struct Search {
    query: String,
    results: Vec<TypeRef>,
}

impl Search {
    fn refresh(&mut self, store: &TypeStore, current: Current<'_>) {
        let q = self.query.trim().to_ascii_lowercase();
        let matches = |s: &str| q.is_empty() || s.to_ascii_lowercase().contains(&q);
        self.results.clear();
        if let Some((id, name)) = current
            && (matches(name) || q == "self")
        {
            self.results.push(TypeRef::User(id));
        }
        self.results.extend(
            BuiltinId::ALL
                .into_iter()
                .filter(|id| matches(id.name()) || matches(id.c_spelling()))
                .map(TypeRef::Builtin),
        );
        let mut project: Vec<_> = store
            .records()
            .filter(|r| current.is_none_or(|(id, _)| id != r.id) && matches(&r.name))
            .collect();
        project.sort_unstable_by_key(|r| (&r.name, r.category));
        self.results
            .extend(project.into_iter().map(|r| TypeRef::User(r.id)));
    }

    // A bare name may occur in several folders. Enter must not silently
    // pick a different type with the same name.
    fn submit(&self, store: &TypeStore, current: Current<'_>) -> Option<TypeRef> {
        if let [only] = self.results.as_slice() {
            return Some(*only);
        }
        let mut exact = self.results.iter().filter(|&&r| {
            let name = match r {
                TypeRef::Builtin(id) => id.name(),
                TypeRef::User(id) => current
                    .filter(|(draft, _)| *draft == id)
                    .map(|(_, name)| name)
                    .or_else(|| store.get(id).map(|r| r.name.as_str()))
                    .unwrap_or_default(),
                TypeRef::Archive(_) => return false,
            };
            name.eq_ignore_ascii_case(self.query.trim())
        });
        let r = *exact.next()?;
        exact.next().is_none().then_some(r)
    }

    fn show(
        &mut self,
        ui: &mut Ui,
        opened: bool,
        base: &Ty,
        store: &TypeStore,
        current: Current<'_>,
    ) -> Option<TypeRef> {
        if opened {
            self.query.clear();
        }
        ui.set_width(366.0);
        let input = ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Find a type by name…")
                .char_limit(MAX_TYPE_NAME)
                .desired_width(f32::INFINITY),
        );
        if opened {
            input.request_focus();
        }
        if input.changed() || opened {
            self.refresh(store, current);
        }
        if input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            if let Some(r) = self.submit(store, current) {
                return Some(r);
            }
            input.request_focus();
        }
        if self.results.is_empty() {
            ui.weak("No matching types");
            return None;
        }
        let reveal = if input.changed() {
            Some(0)
        } else if opened {
            Some(
                self.results
                    .iter()
                    .position(|r| Ty::Ref(*r) == *base)
                    .unwrap_or(0),
            )
        } else {
            None
        };
        ui.allocate_ui(
            egui::vec2(ui.available_width(), theme::ROW_HEIGHT * 10.0),
            |ui| {
                theme::rows(
                    ui,
                    "base-results",
                    self.results.len(),
                    theme::ROW_HEIGHT,
                    0.,
                    reveal,
                    |ui, row, rect| {
                        let r = self.results[row];
                        let (name, folder) = label(r, store, current);
                        let id = ui.scope_id().with(r);
                        let response =
                            theme::row_response(ui, id, rect, Ty::Ref(r) == *base, false);
                        theme::cell_text(
                            ui,
                            rect.with_max_x(rect.center().x),
                            &name,
                            theme::SYNTAX_TYPE,
                        );
                        theme::cell_text(
                            ui,
                            rect.with_min_x(rect.center().x),
                            &folder,
                            theme::MUTED,
                        );
                        response
                            .on_hover_text(format!("{name}  ·  {folder}"))
                            .clicked()
                            .then_some(r)
                    },
                )
                .0
            },
        )
        .inner
    }
}

fn choose_base(
    ui: &mut Ui,
    ty: &Ty,
    base: &Ty,
    store: &TypeStore,
    current: Current<'_>,
) -> Option<TypeRef> {
    let text = describe(ty, store, current);
    let button = ui
        .add_sized(
            [(ui.available_width() - 155.0).max(90.0), theme::ROW_HEIGHT],
            egui::Button::new(RichText::new(&text).monospace().color(theme::SYNTAX_TYPE))
                .right_text("▼")
                .truncate(),
        )
        .on_hover_text(format!(
            "{text}\nChoose a base type. Pointers and arrays are retained."
        ));
    let popup_id = ui.make_persistent_id("base-type");
    if !button.enabled() {
        egui::Popup::close_id(ui.ctx(), popup_id);
        return None;
    }
    let mut picked = None;
    egui::Popup::from_toggle_button_response(&button)
        .id(popup_id)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(380.0)
        .show(|ui| {
            // Popups are mutually exclusive. Retain one list of IDs, never
            // a copy per field or an expanded category path per stored type.
            let id = egui::Id::unique("type-manager-base-search");
            let mut search = ui
                .data_mut(|d| d.remove_temp::<Search>(id))
                .unwrap_or_default();
            picked = search.show(ui, button.clicked(), base, store, current);
            if picked.is_some() {
                ui.close();
            } else {
                ui.data_mut(|d| d.insert_temp(id, search));
            }
        });
    picked
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layer {
    Pointer(Option<u8>),
    Array(u32),
}

fn split(mut ty: &Ty) -> (Vec<Layer>, &Ty) {
    let mut layers = Vec::new();
    loop {
        match ty {
            Ty::Pointer { to, size } => {
                layers.push(Layer::Pointer(*size));
                ty = to;
            }
            Ty::Array { element, count } => {
                layers.push(Layer::Array(*count));
                ty = element;
            }
            _ => return (layers, ty),
        }
    }
}

fn assemble(layers: &[Layer], base: Ty) -> Ty {
    layers.iter().rev().fold(base, |ty, layer| match layer {
        Layer::Pointer(size) => Ty::Pointer {
            to: Box::new(ty),
            size: *size,
        },
        Layer::Array(count) => Ty::array(ty, *count),
    })
}

fn can_wrap(ty: &Ty, layers: &[Layer], base: &Ty) -> bool {
    // Inline function signatures may themselves be at the depth or node cap.
    layers.len() + 1 < MAX_TY_DEPTH
        && !matches!(ty, Ty::Array { count: 0, .. })
        && (!matches!(base, Ty::Function(_))
            || crate::type_store::check_ty(&Ty::pointer(ty.clone()), false).is_ok())
}

fn layer_label(index: usize, layer: Layer) -> String {
    let kind = match layer {
        Layer::Array(_) => "Array",
        Layer::Pointer(_) => "Pointer",
    };
    format!("{}. {kind}", index + 1)
}

#[derive(Default)]
pub(super) struct State {
    active: usize,
    serial: u64,
    count: NumberInput,
}

impl State {
    pub(super) fn error(&self) -> Option<&'static str> {
        self.count.invalid.then_some(if self.active == 0 {
            "Enter an array count in decimal or 0x hexadecimal within the type size limit."
        } else {
            "Nested arrays need a positive count in decimal or 0x hexadecimal within the type size limit."
        })
    }

    fn select(&mut self, active: usize) {
        self.active = active;
        // The same index may now refer to a new layer. Give its numeric
        // editor a fresh text undo history on every switch or replacement.
        self.serial = self.serial.wrapping_add(1);
        self.count = NumberInput::default();
    }
}

fn edit_layers(ui: &mut Ui, layers: &mut Vec<Layer>, state: &mut State, inline_fn: bool) -> bool {
    let last = layers.len() - 1;
    let mut active = state.active.min(last);
    ui.add_enabled_ui(!state.count.invalid, |ui| {
        ComboBox::from_id_salt("layer")
            .width(95.0)
            .show_index(ui, &mut active, layers.len(), |i| layer_label(i, layers[i]))
            .on_hover_text("Layers are numbered from the outside in.")
            .on_disabled_hover_text("Correct or reset the array count first.");
    });
    if active != state.active {
        state.select(active);
    }
    let before = layers[active];
    let mut edited = false;
    match &mut layers[active] {
        Layer::Pointer(size) => {
            ui.label("Width");
            ComboBox::from_id_salt("pointer-width")
                .width(85.0)
                .selected_text(size.map_or_else(|| "Native".into(), |n| format!("{n} B")))
                .show_ui(ui, |ui| {
                    ui.selectable_value(size, None, "Native");
                    for bytes in 1..=8 {
                        ui.selectable_value(size, Some(bytes), format!("{bytes} B"));
                    }
                });
        }
        Layer::Array(count) => {
            let min = u32::from(active != 0);
            ui.label("Count").on_hover_text(if min == 0 {
                "Set to 0 for a flexible array at the end of a structure."
            } else {
                "Nested arrays must contain at least one element."
            });
            edited = ui
                .push_id(("count", state.serial), |ui| {
                    state.count.edit(ui, count, min..=MAX_TYPE_SIZE, false, 80.)
                })
                .inner;
            if state.count.invalid {
                if ui
                    .button("Reset count")
                    .on_hover_text("Restore the last valid count")
                    .clicked()
                {
                    state.select(active);
                    return true;
                }
                return edited;
            }
            if *count == 0 {
                ui.weak("Flexible");
            }
        }
    }
    if ui
        .add_enabled(
            !inline_fn || active < last,
            egui::Button::new("Remove layer"),
        )
        .on_disabled_hover_text("An inline function requires a pointer.")
        .clicked()
    {
        layers.remove(active);
        state.select(active.min(layers.len().saturating_sub(1)));
        return true;
    }
    edited || before != layers[active]
}

/// Call in a unique UI scope for each inspector. The active layer and popup
/// query are presentation state only, and do not count as draft edits.
pub(super) fn edit(
    ui: &mut Ui,
    ty: &mut Ty,
    store: &TypeStore,
    current: Current<'_>,
    state: &mut State,
) -> bool {
    let (mut layers, base) = split(ty);
    let mut wrapped = false;
    let picked = ui
        .horizontal(|ui| {
            let picked = choose_base(ui, ty, base, store, current);
            let enabled = !state.count.invalid && can_wrap(ty, &layers, base);
            for (label, layer, hint) in [
                (
                    "+ Pointer",
                    Layer::Pointer(None),
                    "Make a pointer to the current type",
                ),
                (
                    "+ Array",
                    Layer::Array(4),
                    "Make an array of the current type",
                ),
            ] {
                if ui
                    .add_enabled(enabled, egui::Button::new(label))
                    .on_hover_text(hint)
                    .on_disabled_hover_text(
                        state.error().unwrap_or(
                            "Cannot nest a flexible array or exceed the type depth limit.",
                        ),
                    )
                    .clicked()
                {
                    layers.insert(0, layer);
                    state.select(0);
                    wrapped = true;
                }
            }
            picked
        })
        .inner;
    let modified = !layers.is_empty()
        && ui
            .horizontal(|ui| edit_layers(ui, &mut layers, state, matches!(base, Ty::Function(_))))
            .inner;
    if modified || wrapped || picked.is_some_and(|r| Ty::Ref(r) != *base) {
        *ty = assemble(&layers, picked.map_or_else(|| base.clone(), Ty::Ref));
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{key_event, pointer_events, text_position};
    use crate::type_store::{Convention, FunctionShape, Kind, Param, TypeRecord};

    #[test]
    fn duplicate_names_need_explicit_selection_and_drafts_replace_the_old_name() {
        let mut store = TypeStore::new();
        let root = CategoryId::ROOT;
        let network = store.add_category(root, "Network").unwrap();
        let nested = store.add_category(network, "v2").unwrap();
        let mut record = TypeRecord::new("Packet", Kind::typedef(Ty::builtin(BuiltinId::UInt32)));
        let a = store.insert(record.clone()).unwrap();
        record.category = nested;
        let b = store.insert(record).unwrap();
        let mut search = Search {
            query: "pAcKeT".into(),
            ..Default::default()
        };
        search.refresh(&store, None);
        assert_eq!(search.results.len(), 2);
        assert_eq!(search.submit(&store, None), None);
        assert_eq!(describe(&Ty::user(a), &store, None), "/Packet");
        assert_eq!(describe(&Ty::user(b), &store, None), "/Network/v2/Packet");
        let renamed = Some((b, "Frame"));
        search.refresh(&store, renamed);
        assert_eq!(search.submit(&store, renamed), Some(TypeRef::User(a)));
        assert_eq!(describe(&Ty::user(b), &store, renamed), "Frame");
    }

    #[test]
    fn declarators_distinguish_indirection_and_multiple_array_dimensions() {
        let store = TypeStore::new();
        let show = |ty| describe(&ty, &store, None);
        let int = Ty::builtin(BuiltinId::Int);
        assert_eq!(show(Ty::pointer(Ty::array(int.clone(), 8))), "int(*)[8]");
        assert_eq!(show(Ty::array(Ty::pointer(int.clone()), 8)), "int*[8]");
        let nested = Ty::array(
            Ty::Pointer {
                size: Some(4),
                to: Box::new(Ty::array(Ty::array(int, 8), 2)),
            },
            0,
        );
        let (layers, base) = split(&nested);
        assert_eq!(assemble(&layers, base.clone()), nested);
        assert!(!can_wrap(&nested, &layers, base));
        assert_eq!(show(nested), "int(*32[])[2][8]");
    }

    #[test]
    fn inline_function_prototypes_survive_layer_changes_and_count_toward_depth() {
        let mut ty = Ty::pointer(Ty::Function(Box::new(FunctionShape {
            ret: Ty::builtin(BuiltinId::Int),
            params: vec![Param {
                name: "msg".into(),
                ty: Ty::pointer(Ty::builtin(BuiltinId::Char)),
            }],
            varargs: false,
            convention: Convention::Cdecl,
        })));
        loop {
            let (layers, base) = split(&ty);
            assert_eq!(assemble(&layers, base.clone()), ty);
            if !can_wrap(&ty, &layers, base) {
                break;
            }
            ty = Ty::array(ty, 1);
        }
        crate::type_store::check_ty(&ty, false).unwrap();
        assert!(crate::type_store::check_ty(&Ty::pointer(ty), false).is_err());
    }

    #[test]
    fn invalid_count_blocks_layer_changes_and_undo_stays_with_its_dimension() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let store = TypeStore::new();
        let matrix = |inner| Ty::array(Ty::array(Ty::builtin(BuiltinId::Int), inner), 9);
        let mut ty = matrix(3);
        let mut state = State::default();
        state.select(1);
        let mut frame = |state: &mut State, events| {
            let mut changed = false;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    ui.set_width(430.);
                    changed |= edit(ui, &mut ty, &store, None, state);
                },
            );
            output.textures_delta.clear();
            (output, changed, ty.clone())
        };
        let click = |output: &egui::FullOutput, text: &str| {
            let point = output
                .shapes
                .iter()
                .find_map(|shape| {
                    if let egui::Shape::Text(t) = &shape.shape
                        && t.galley.text() == text
                    {
                        Some(t.pos + 0.5 * t.galley.size())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| panic!("missing {text}"));
            pointer_events(point)
        };
        let replace = |text: &str| {
            vec![
                key_event(egui::Key::A, egui::Modifiers::COMMAND),
                egui::Event::Text(text.into()),
            ]
        };
        let (out, ..) = frame(&mut state, vec![]);
        frame(&mut state, click(&out, "3"));
        let (_, changed, result) = frame(&mut state, replace("0"));
        assert!(changed && state.error().is_some());
        assert_eq!(result, matrix(3));
        for button in ["+ Array", "+ Pointer", "2. Array"] {
            let (out, ..) = frame(&mut state, vec![]);
            let (_, changed, result) = frame(&mut state, click(&out, button));
            assert!(!changed && state.error().is_some());
            assert_eq!(result, matrix(3));
            assert!(!egui::Popup::is_any_open(&ctx));
        }
        let (out, ..) = frame(&mut state, vec![]);
        frame(&mut state, click(&out, "0"));
        let (_, changed, result) = frame(&mut state, replace("0x10"));
        assert!(changed && state.error().is_none());
        assert_eq!(result, matrix(16));

        state.select(0);
        let (out, ..) = frame(&mut state, vec![]);
        frame(&mut state, click(&out, "9"));
        let (_, _, result) = frame(
            &mut state,
            vec![key_event(egui::Key::Z, egui::Modifiers::COMMAND)],
        );
        assert_eq!(result, matrix(16));
    }

    #[test]
    fn search_selects_a_new_self_reference_without_losing_pointer_or_array() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        ctx.all_styles_mut(|s| s.animation_time = 0.0);
        let store = TypeStore::new();
        let draft = store.next_type_id();
        let mut ty = Ty::builtin(BuiltinId::UInt8);
        let mut state = State::default();
        let mut frame = |events| {
            let mut changed = false;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(430.0, 480.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    changed |= edit(ui, &mut ty, &store, Some((draft, "NewNode")), &mut state);
                },
            );
            output.textures_delta.clear();
            (output, changed, ty.clone())
        };
        for (text, changed) in [("+ Pointer", true), ("+ Array", true), ("uint8_t", false)] {
            let (output, _, _) = frame(vec![]);
            let point = text_position(&output, text, 2);
            assert_eq!(frame(pointer_events(point)).1, changed, "{text}");
        }
        frame(vec![]);
        let (output, changed, _) = frame(vec![egui::Event::Text("newnode".into())]);
        assert!(!changed);
        assert!(
            crate::app::tests::rendered_text(&output)
                .iter()
                .any(|s| s == "This type")
        );
        let (_, changed, result) = frame(vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)]);
        assert!(changed);
        assert_eq!(result, Ty::array(Ty::pointer(Ty::user(draft)), 4));
        assert!(!egui::Popup::is_any_open(&ctx));
    }
}
