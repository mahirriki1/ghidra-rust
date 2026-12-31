use super::*;
use crate::type_store::Packing;

const ROOT: CategoryId = CategoryId::ROOT;
const ABI: Abi = Abi::X64Gcc;

fn apply(types: &ProjectTypes, change: Change) -> Prepared {
    change.prepare(types.clone(), ABI).unwrap()
}

fn reject(types: &ProjectTypes, change: Change, reason: &str) {
    let Err(error) = change.prepare(types.clone(), ABI) else {
        panic!("expected rejection for {reason}");
    };
    assert!(error.contains(reason), "{error}");
}

fn node(types: &ProjectTypes, folder: CategoryId) -> Draft {
    let Draft::Record(mut r) = New::Structure.create(types.store(), folder) else {
        unreachable!()
    };
    r.name = "Node".into();
    r.kind = Kind::Struct(Composite::packed(vec![
        Field::new("tag", Ty::builtin(BuiltinId::UInt8)),
        Field::new("next", Ty::pointer(Ty::user(r.id))),
    ]));
    Draft::Record(r)
}

#[test]
fn first_apply_previews_a_self_pointer_for_the_binary_abi() {
    let live = ProjectTypes::default();
    for abi in Abi::ALL {
        let width = match abi {
            Abi::X86Gcc | Abi::X86Darwin | Abi::X86Windows | Abi::Riscv32D => 4,
            _ => 8,
        };
        let draft = node(&live, ROOT);
        let id = live.store().next_type_id();
        let prepared = Change::Edit(draft).prepare(live.clone(), abi).unwrap();
        assert_eq!(prepared.selected, Item::Record(id));
        assert!(prepared.types.store().get(id).unwrap().refers_to(id));
        let preview = prepared.preview.unwrap();
        assert!(preview.map.is_some());
        let next = preview.layout.members[1].unwrap();
        assert_eq!((next.offset, next.length), (width, width), "{abi:?}");
        assert_eq!(preview.layout.layout.size, 2 * width, "{abi:?}");
    }
    assert!(live.store().is_empty() && !live.can_undo());
}

#[test]
fn changing_a_typedef_rechecks_every_explicit_consumer_before_apply() {
    let empty = ProjectTypes::default();
    let word = New::Typedef.create(empty.store(), ROOT);
    let applied = apply(&empty, Change::Edit(word));
    let Item::Record(id) = applied.selected else {
        unreachable!()
    };
    let Draft::Record(mut packet) = New::Structure.create(applied.types.store(), ROOT) else {
        unreachable!()
    };
    let packet_id = packet.id;
    let mut tail = Field::new("tail", Ty::builtin(BuiltinId::UInt32));
    tail.offset = 4;
    packet.kind = Kind::Struct(Composite {
        packing: Packing::Disabled,
        size: 8,
        ..Composite::packed(vec![Field::new("value", Ty::user(id)), tail])
    });
    let types = apply(&applied.types, Change::Edit(Draft::Record(packet))).types;
    let redefine = |ty| {
        let Draft::Record(mut r) = Draft::load(types.store(), applied.selected) else {
            unreachable!()
        };
        r.kind = Kind::typedef(ty);
        Change::Edit(Draft::Record(r))
    };
    reject(&types, redefine(Ty::user(packet_id)), "itself");
    reject(&types, redefine(Ty::builtin(BuiltinId::UInt64)), "overlap");

    let smaller = apply(&types, redefine(Ty::builtin(BuiltinId::UInt16)));
    let width = |t: &ProjectTypes| {
        let p = preview(t.store(), ABI, packet_id).unwrap().unwrap();
        p.layout.members[0].unwrap().length
    };
    assert_eq!(width(&types), 4);
    assert_eq!(width(&smaller.types), 2);
}

#[test]
fn delete_names_external_users_and_history_restores_selection_and_preview() {
    let empty = ProjectTypes::default();
    let folder = apply(
        &empty,
        Change::Edit(New::Category.create(empty.store(), ROOT)),
    );
    let Item::Folder(parent) = folder.selected else {
        unreachable!()
    };
    let inserted = apply(&folder.types, Change::Edit(node(&folder.types, parent)));
    let Item::Record(id) = inserted.selected else {
        unreachable!()
    };
    let Draft::Record(mut alias) = New::Typedef.create(inserted.types.store(), ROOT) else {
        unreachable!()
    };
    alias.name = "Links".into();
    alias.kind = Kind::typedef(Ty::array(Ty::pointer(Ty::user(id)), 3));
    let linked = apply(&inserted.types, Change::Edit(Draft::Record(alias)));
    reject(&linked.types, Change::Delete(inserted.selected), "Links");

    // A self reference alone does not block deletion. Deleting selects the parent.
    let unlinked = apply(&linked.types, Change::Delete(linked.selected));
    let deleted = apply(&unlinked.types, Change::Delete(inserted.selected));
    assert_eq!(deleted.selected, folder.selected);
    assert!(deleted.preview.is_none());
    let restored = apply(&deleted.types, Change::Undo(inserted.selected));
    assert_eq!(restored.selected, inserted.selected);
    assert!(restored.preview.unwrap().map.is_some());

    let unchanged = Draft::load(restored.types.store(), restored.selected);
    let checked = apply(&restored.types, Change::Edit(unchanged.clone()));
    assert!(checked.types.same_snapshot(&restored.types));
    assert!(checked.types.can_redo());
    let redone = apply(&checked.types, Change::Redo(checked.selected));
    assert_eq!(redone.selected, Item::ROOT);
    assert!(redone.preview.is_none());
    reject(&redone.types, Change::Edit(unchanged), "no longer exists");
}

#[test]
fn moving_and_renaming_a_category_preserves_the_selected_folder() {
    let mut types = ProjectTypes::default();
    let mut add = || {
        let draft = New::Category.create(types.store(), ROOT);
        assert!(draft.item().is_none());
        let prepared = apply(&types, Change::Edit(draft));
        types = prepared.types;
        let Item::Folder(id) = prepared.selected else {
            unreachable!()
        };
        id
    };
    let parent = add();
    let id = add();
    let moved = Draft::Category {
        id: Some(id),
        parent,
        name: "protocol".into(),
    };
    let result = apply(&types, Change::Edit(moved));
    assert_eq!(result.selected, Item::Folder(id));
    let current = Draft::load(result.types.store(), result.selected);
    assert_eq!(current.name(), "protocol");
    assert_eq!(current.category(), id);
    let removed = apply(&result.types, Change::Delete(result.selected));
    assert_eq!(removed.selected, Item::Folder(parent));
    assert!(matches!(
        Draft::load(removed.types.store(), result.selected),
        Draft::Home
    ));
}
