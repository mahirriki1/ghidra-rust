use super::*;
use crate::app::tests::{pointer_events, text_position};
use crate::type_store::{BuiltinId::*, TypeRef};

fn layout(c: &Composite, abi: Abi) -> RecordLayout {
    let mut store = TypeStore::new();
    let id = store
        .insert(TypeRecord::new("Header", Kind::Struct(c.clone())))
        .unwrap();
    (*store.layouts(abi).record(TypeRef::User(id)).unwrap()).clone()
}

fn header() -> Composite {
    Composite::packed(vec![
        Field::new("tag", Ty::builtin(UInt8)),
        Field::bitfield("version", Ty::builtin(UInt32), 3),
        Field::bitfield("length", Ty::builtin(UInt32), 12),
        Field::new("body", Ty::array(Ty::builtin(UInt8), 6)).aligned(16),
    ])
}

#[test]
fn manual_freezes_abi_offsets_bit_positions_and_alignment() {
    for abi in [Abi::X64Gcc, Abi::X64Windows] {
        let mut state = State::default();
        let mut c = header();
        let computed = layout(&c, abi);
        assert!(state.set_packing(&mut c, Packing::Disabled, Some(&computed)));
        assert_eq!(c.fields[2].bits.unwrap().first, 3);
        assert_eq!(c.align_floor, if abi == Abi::X64Windows { 16 } else { 1 });
        assert_eq!(layout(&c, abi), computed);
        assert!(state.set_packing(&mut c, Packing::Value(1), None));
        assert_eq!(
            c,
            Composite {
                packing: Packing::Value(1),
                ..header()
            }
        );
        assert!(!state.set_packing(&mut c, Packing::Value(1), None));
        assert!(state.set_packing(&mut c, Packing::Default, None));
        assert_eq!(layout(&c, abi), computed);
    }
}

#[test]
fn manual_rejects_missing_or_incomplete_placements_without_mutating_the_draft() {
    let mut state = State::default();
    let mut c = header();
    let stale = layout(&c, Abi::X64Gcc);
    c.fields
        .insert(2, Field::bitfield("", Ty::builtin(UInt32), 0));
    let with_barrier = layout(&c, Abi::X64Gcc);
    let before = c.clone();
    for preview in [None, Some(&stale), Some(&with_barrier)] {
        assert!(!state.set_packing(&mut c, Packing::Disabled, preview));
        assert_eq!(c, before);
    }
}

#[test]
fn toggling_manual_keeps_alignment_and_appending_is_independent_of_preview_timing() {
    let abi = Abi::X64Windows;
    let mut c = Composite::packed(vec![Field::new("index", Ty::builtin(UInt32))]);
    c.alignment = Alignment::Explicit(16);
    let initial = c.clone();
    let mut state = State::default();
    let computed = layout(&c, abi);
    assert!(state.set_packing(&mut c, Packing::Disabled, Some(&computed)));
    let frozen = c.clone();
    assert!(state.set_packing(&mut c, Packing::Default, None));
    assert_eq!(c, initial);
    for preview in [None, Some(&computed)] {
        let mut manual = frozen.clone();
        state.append(&mut manual, abi, false, None, preview);
        assert_eq!(manual.fields[1].offset, 16);
        assert_eq!(layout(&manual, abi).layout.size, 32);
    }
}

// The inspector's share of a 1000 × 640 desktop, after the sidebar and metadata.
fn draw(
    ctx: &egui::Context,
    state: &mut State,
    record: &mut TypeRecord,
    events: Vec<egui::Event>,
) -> (egui::FullOutput, bool) {
    let abi = Abi::X64Windows;
    let Kind::Struct(c) = &record.kind else {
        unreachable!()
    };
    let layout = layout(c, abi);
    let preview = Preview {
        map: Some(layout_view::Map::new(&layout, false)),
        layout,
    };
    let mut changed = false;
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000., 640.),
            )),
            events,
            ..Default::default()
        },
        |ui| {
            let bounds = egui::Rect::from_min_size(egui::pos2(280., 130.), egui::vec2(680., 426.));
            ui.scope_builder(egui::UiBuilder::new().max_rect(bounds), |ui| {
                changed |= state.edit(ui, abi, record, &TypeStore::new(), Some(&preview));
                assert!(
                    bounds.expand(1.).contains_rect(ui.min_rect()),
                    "editor overflowed to {:?}",
                    ui.min_rect()
                );
            });
        },
    );
    output.textures_delta.clear();
    (output, changed)
}

#[test]
fn manual_bit_controls_fit_with_large_offsets_and_msvc_floor() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut state = State::default();
    let mut c = header();
    let computed = layout(&c, Abi::X64Windows);
    assert!(state.set_packing(&mut c, Packing::Disabled, Some(&computed)));
    for field in &mut c.fields {
        field.offset += MAX_TYPE_SIZE - c.size;
    }
    c.size = MAX_TYPE_SIZE;
    let mut record = TypeRecord::new("Header", Kind::Struct(c));
    state.select(Some(2), true);
    let (output, changed) = draw(&ctx, &mut state, &mut record, vec![]);
    assert!(!changed);
    for text in ["Floor", "Start bit", "Field comment"] {
        text_position(&output, text, 1);
    }
}

#[test]
fn field_actions_follow_selection_and_keep_the_flexible_tail_last() {
    let ctx = egui::Context::default();
    theme::install(&ctx);
    let mut state = State::default();
    let mut first = Field::new("ids", Ty::array(Ty::builtin(UInt16), 4));
    first.comment = "Known identifiers".into();
    let tail = Field::new("bytes", Ty::array(Ty::builtin(UInt8), 0));
    let mut record = TypeRecord::new(
        "Packet",
        Kind::Struct(Composite::packed(vec![first.clone(), tail.clone()])),
    );
    let mut click = |label: &str, expected| {
        let (output, changed) = draw(&ctx, &mut state, &mut record, vec![]);
        assert!(!changed);
        let pos = text_position(&output, label, label.len() - 1);
        assert!(
            draw(&ctx, &mut state, &mut record, pointer_events(pos)).1,
            "{label}"
        );
        assert_eq!(state.selected, Some(expected), "{label}");
        let Kind::Struct(c) = &record.kind else {
            unreachable!()
        };
        assert_eq!(c.fields.last(), Some(&tail));
        c.fields.clone()
    };
    let duplicate = click("Duplicate", 1)[1].clone();
    assert_ne!(duplicate.name, first.name);
    assert_eq!(duplicate.ty, first.ty);
    assert_eq!(duplicate.comment, first.comment);
    let added = click("+ Field", 2)[2].clone();
    assert_eq!(added.ty, Ty::builtin(UInt32));
    assert_eq!(click("↑ Up", 1)[1], added);
    assert_eq!(click("↓ Down", 2)[2], added);
    assert_eq!(click("Remove", 2), [first, duplicate, tail.clone()]);
}
