use super::{
    super::{kind_label, layout_view::Map},
    message,
};
use crate::{
    theme,
    type_store::{
        Abi, FunctionShape, Kind, Layout, Ty, TypeId, TypeRecord, TypeRef, TypeStore,
        display::path, sources::Provenance,
    },
};
use eframe::egui::{self, Ui};
use std::collections::BTreeMap;

/// Build once off the UI thread. Even when many aliases share a large
/// composite, only the actual composite retains a field placement table.
pub(super) struct Details {
    layout: Layout,
    map: Option<Map>,
}

pub(super) type Index = BTreeMap<TypeId, Details>;

pub(super) fn index(store: &TypeStore, abi: Abi, ids: impl Iterator<Item = TypeId>) -> Index {
    let mut layouts = store.layouts(abi);
    let mut result = Index::new();
    for id in ids {
        if result.contains_key(&id) {
            continue;
        }
        let Ok(layout) = layouts.record(TypeRef::User(id)) else {
            continue;
        };
        let kind = &store.get(id).expect("validated record").kind;
        let map = matches!(kind, Kind::Struct(_) | Kind::Union(_))
            .then(|| Map::new(&layout, matches!(kind, Kind::Union(_))));
        result.insert(
            id,
            Details {
                layout: layout.layout,
                map,
            },
        );
    }
    result
}

pub(in crate::app::type_manager) fn provenance(ui: &mut Ui, entry: &Provenance, revision: u32) {
    let Some(latest) = entry.sources.last() else {
        return;
    };
    let edited = if revision != entry.revision {
        " · edited locally"
    } else if entry.previously_edited {
        " · edited before export"
    } else {
        ""
    };
    let title = format!("Source   {}{edited}", latest.label());
    let button = ui
        .add(egui::Button::new(&title).right_text("▼").truncate())
        .on_hover_text(&title);
    egui::Popup::from_toggle_button_response(&button)
        .width(420.)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(405.);
            ui.strong("Source history");
            ui.weak("Recorded labels and SHA-256 digests. No external link is required.");
            egui::ScrollArea::vertical()
                .max_height(290.)
                .show(ui, |ui| {
                    for source in &entry.sources {
                        ui.separator();
                        ui.label(format!("{:?}  ·  {}", source.kind, source.label()));
                        if source.kind == crate::type_store::sources::SourceKind::Preprocessed {
                            ui.weak("The line identifies the original declaration or macro invocation. The digest covers the target ABI and all selected inputs in order.");
                        }
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&source.sha256).monospace().small(),
                            )
                            .wrap()
                            .selectable(true),
                        );
                    }
                });
        });
}

pub(super) fn show(
    ui: &mut Ui,
    store: &TypeStore,
    r: &TypeRecord,
    details: Option<&Details>,
    origin: Option<&Provenance>,
    member: &mut Option<usize>,
) {
    let label = format!(
        "{}   {}/{}",
        kind_label(&r.kind),
        path(store, r.category).trim_end_matches('/'),
        r.name
    );
    message(ui, &label, theme::SYNTAX_TYPE);
    if let Some(entry) = origin {
        provenance(ui, entry, r.revision);
    }
    if !r.comment.is_empty() {
        message(ui, &r.comment, theme::MUTED);
    }
    if let Some(details) = details {
        let layout = details.layout;
        let packing = match &r.kind {
            Kind::Struct(c) | Kind::Union(c) => format!("   ·   Packing {:?}", c.packing),
            _ => String::new(),
        };
        ui.label(format!(
            "Size {} B   ·   Align {} B{packing}",
            layout.size, layout.align
        ));
    }
    match &r.kind {
        Kind::Struct(c) | Kind::Union(c) => {
            if let Some(map) = details.and_then(|d| d.map.as_ref()) {
                map.show(
                    ui,
                    c,
                    store,
                    (r.id, &r.name),
                    member,
                    false,
                    (ui.available_height() - 4.).max(86.),
                );
            }
        }
        Kind::Typedef(alias) => {
            message(
                ui,
                &format!("Alias of {}", store.describe_type(&alias.ty)),
                theme::TEXT,
            );
            let mut ty = &alias.ty;
            while let Ty::Array { element: next, .. } | Ty::Pointer { to: next, .. } = ty {
                ty = next;
            }
            if let Ty::Function(f) = ty {
                signature(ui, store, f);
            }
        }
        Kind::FunctionDef(f) => signature(ui, store, f),
        Kind::Opaque(tag) => {
            ui.weak(format!(
                "Forward declaration ({tag:?}) · use through a pointer"
            ));
        }
        Kind::Enum {
            size,
            signed,
            values,
        } => {
            ui.label(format!(
                "{}-bit {} enum",
                *size * 8,
                if *signed { "signed" } else { "unsigned" }
            ));
            let width = ui.available_width() * 0.55;
            theme::column_header(ui, &[("Enumerator", 0.), ("Value", width)], 0.);
            theme::rows(
                ui,
                "import-values",
                values.len(),
                theme::ROW_HEIGHT,
                0.,
                None,
                |ui, i, rect| {
                    let value = &values[i];
                    let number = if *signed {
                        value.value.to_string()
                    } else {
                        (value.value as u64).to_string()
                    };
                    let split = rect.left() + width;
                    theme::cell_text(ui, rect.with_max_x(split), &value.name, theme::TEXT);
                    theme::cell_text(ui, rect.with_min_x(split), &number, theme::DATA_POINTER);
                    ui.interact(rect, ui.scope_id().with(i), egui::Sense::hover())
                        .on_hover_text(format!("{} = {number}", value.name));
                    None::<()>
                },
            );
        }
    }
}

fn signature(ui: &mut Ui, store: &TypeStore, shape: &FunctionShape) {
    message(
        ui,
        &format!(
            "{}   ·   returns {}",
            shape.convention.engine_name().unwrap_or("Default ABI"),
            store.describe_type(&shape.ret)
        ),
        theme::TEXT,
    );
    if shape.params.is_empty() {
        ui.weak("(void)");
    }
    egui::ScrollArea::vertical()
        .id_salt("import-signature")
        .show(ui, |ui| {
            for (i, param) in shape.params.iter().enumerate() {
                message(
                    ui,
                    &format!(
                        "{}   {}   {}",
                        i + 1,
                        store.describe_type(&param.ty),
                        param.name
                    ),
                    theme::TEXT,
                );
            }
            if shape.varargs {
                ui.label("…");
            }
        });
}
