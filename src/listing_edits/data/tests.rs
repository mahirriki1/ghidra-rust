use super::*;
use crate::listing_edits::{Change, Definitions, tests::info};
use crate::type_store::{
    CategoryId, Composite, Field, Kind, TypeRecord, TypeRef, history::ProjectTypes,
};

fn object(format: Format, length: usize) -> Formatted {
    Formatted {
        format,
        span: Span::new(0x2000, length as u64).unwrap(),
    }
}

fn string(encoding: Encoding, terminated: bool, bytes: &[u8]) -> Result<Text, String> {
    let item = object(
        Format::String {
            encoding,
            terminated,
        },
        bytes.len(),
    );
    let Value::String(text) = item.read(bytes)? else {
        unreachable!()
    };
    Ok(text)
}

#[test]
fn terminators_are_whole_units_and_fixed_text_preserves_embedded_nuls() {
    use Encoding::*;
    for (encoding, bytes, length) in [
        (Ascii, &b"A\0z"[..], 2),
        (Utf8, &b"A\0\xff"[..], 2),
        (Utf16Le, &[65, 0, 0, 0, 0, 0xd8][..], 4),
        (Utf16Be, &[0, 65, 0, 0, 0xd8, 0][..], 4),
        (Utf32Le, &[65, 0, 0, 0, 0, 0, 0, 0][..], 8),
        (Utf32Be, &[0, 0, 0, 65, 0, 0, 0, 0][..], 8),
    ] {
        let text = string(encoding, true, bytes).unwrap();
        assert_eq!((text.text.as_str(), text.length), ("A", length));
    }
    assert_eq!(
        string(Utf16Le, true, &[65, 0, 0, 1, 0, 0]).unwrap().text,
        "AĀ"
    );
    assert_eq!(string(Utf8, false, b"a\0b\n").unwrap().text, r"a\0b\n");
    assert_eq!(string(Latin1, false, b"\xe9").unwrap().text, "é");
    assert_eq!(
        string(Utf16Be, false, &[0xd8, 0x3d, 0xde, 0]).unwrap().text,
        "😀"
    );
    assert_eq!(string(Utf32Le, false, &[0, 0xf6, 1, 0]).unwrap().text, "😀");
    assert_eq!(string(Utf8, true, b"\0").unwrap().length, 1);
    for (encoding, bytes) in [
        (Ascii, &b"\xc0"[..]),
        (Utf8, &b"\xf0\x90\x80"[..]),
        (Utf16Le, &[1, 0, 0][..]),
        (Utf16Be, &[0xdc, 0][..]),
        (Utf32Be, &[0, 0, 0xd8, 0][..]),
        (Utf32Le, &[0, 0, 17, 0][..]),
    ] {
        assert!(string(encoding, false, bytes).is_err());
    }
    assert!(string(Utf16Le, true, &[65, 0, 0, 1]).is_err());
    assert!(string(Utf8, true, b"not terminated").is_err());
    let mut long = vec![b'A'; MAX_BYTE_READ];
    assert!(string(Utf8, false, &long).unwrap().text.ends_with('…'));
    *long.last_mut().unwrap() = 0xff;
    assert!(string(Utf8, false, &long).is_err());
    assert!(
        string(Utf8, false, "\u{202e}a".as_bytes())
            .unwrap()
            .text
            .is_ascii()
    );
}

#[test]
fn pointer_slots_keep_width_order_duplicates_and_only_mapped_references() {
    let mut image = vec![0; 0x180];
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for width in [2, 4, 8] {
            let item = object(Format::Pointer { width, order }, width as usize * 5);
            for (i, word) in [0x1000u64, 0x200c, 0x1000, 0, 0x9000]
                .into_iter()
                .enumerate()
            {
                let start = 0x100 + i * width as usize;
                let width = width as usize;
                let out = &mut image[start..start + width];
                match order {
                    ByteOrder::Little => out.copy_from_slice(&word.to_le_bytes()[..width]),
                    ByteOrder::Big => out.copy_from_slice(&word.to_be_bytes()[8 - width..]),
                }
            }
            let info = info();
            let saved = Definitions::default()
                .prepare(
                    info.clone(),
                    ProjectTypes::default(),
                    Change::Formatted(item),
                    &[],
                    std::iter::empty(),
                    None,
                )
                .unwrap();
            let element = if order == ByteOrder::Little {
                Ty::Pointer {
                    to: Box::new(Ty::builtin(BuiltinId::Void)),
                    size: (width != 8).then_some(width),
                }
            } else {
                Ty::builtin(match width {
                    2 => BuiltinId::UInt16,
                    4 => BuiltinId::UInt32,
                    _ => BuiltinId::UInt64,
                })
            };
            assert_eq!(
                saved.types.store().memory_at(item.span.end - 1),
                Some((
                    item.span.start,
                    &Ty::array(element, 5),
                    5 * u32::from(width)
                ))
            );
            let reply = Replay::decode(&[item], &info, &image).unwrap();
            let mut corrupted = serde_json::to_value(&reply).unwrap();
            corrupted["order"][1] = corrupted["order"][0].clone();
            assert!(
                serde_json::from_value::<Replay>(corrupted)
                    .unwrap()
                    .check(&[item], &info)
                    .is_err()
            );
            let values = reply.check(&[item], &info).unwrap();
            assert_eq!(
                values.pointer(0x2000 + u64::from(width) - 1),
                Some((0x2000, 0x1000))
            );
            assert_eq!(
                values.incoming(0x1000),
                &[(0x1000, 0x2000), (0x1000, 0x2000 + 2 * u64::from(width))]
            );
            assert_eq!(values.incoming(0x200c).len(), 1);
            assert!(values.incoming(0).is_empty());
            assert!(values.incoming(0x9000).is_empty());
            assert!(values.at(item.span.end).is_none());
        }
    }
    for width in [0, 1, 3, 5, 9, 255] {
        assert!(
            object(
                Format::Pointer {
                    width,
                    order: ByteOrder::Big
                },
                4
            )
            .decode(&info(), &image)
            .is_err()
        );
    }
    let item = object(
        Format::Pointer {
            width: 4,
            order: ByteOrder::Little,
        },
        4,
    );
    assert!(
        item.resolved(
            &info(),
            &Value::Pointers {
                values: vec![1u64 << 32]
            }
        )
        .is_err()
    );
    assert!(
        item.resolved(&info(), &Value::Pointers { values: vec![] })
            .is_err()
    );
    let number = 0x1234_5678_9abc_def0u64;
    let wide = object(
        Format::Pointer {
            width: 8,
            order: ByteOrder::Big,
        },
        8,
    );
    assert_eq!(
        wide.read(&number.to_be_bytes()).unwrap(),
        Value::Pointers {
            values: vec![number]
        }
    );
}

#[test]
fn definition_replay_rejects_truncation_padded_spans_and_forged_lengths() {
    let format = Format::String {
        encoding: Encoding::Utf8,
        terminated: true,
    };
    let item = object(format, 12);
    let mut image = vec![0; 0x180];
    image[0x100..0x104].copy_from_slice(b"xy\0z");
    let info = info();
    let text = item.decode(&info, &image).unwrap();
    let actual = item.resolved(&info, &text).unwrap();
    assert_eq!(actual.span.end, 0x2003);
    for (length, text) in [
        (3, ""),
        (1, "x"),
        (3, "\u{2028}"),
        (3, "\u{2066}"),
        (3, "x\n"),
    ] {
        let forged = Value::String(Text {
            length,
            text: text.into(),
        });
        assert!(actual.resolved(&info, &forged).is_err());
    }
    let empty = item.read(&[0]).unwrap();
    assert_eq!(item.resolved(&info, &empty).unwrap().span.length(), 1);
    assert!(Replay::decode(&[item], &info, &image).is_err());
    assert!(Replay::decode(&[actual], &info, &image).is_ok());
    assert!(actual.decode(&info, &image[..0x102]).is_err());
    assert!(object(format, 0x81).decode(&info, &image).is_err());
    assert!(check_formats(&[actual, actual], &info).is_err());
    let mut forged = actual;
    forged.span.end = forged.span.start;
    assert!(forged.validate(&info).is_err());
    let mut overflow = info.clone();
    overflow.sections[1].file_offset = u64::MAX;
    assert!(actual.decode(&overflow, &image).is_err());
    let mut wide = object(
        Format::String {
            encoding: Encoding::Utf16Le,
            terminated: true,
        },
        4,
    );
    assert!(wide.resolved(&info, &text).is_err());
    wide.span.end -= 1;
    assert!(wide.validate(&info).is_err());
}

#[test]
fn nested_arrays_use_abi_stride_and_user_records_and_do_not_consume_extra_bytes() {
    let info = info();
    let abi = crate::project::type_abi(&info).unwrap();
    let mut types = ProjectTypes::default();
    let (id, _) = types
        .commit(abi, |edit| {
            let mut pair = TypeRecord::new(
                "Pair",
                Kind::Struct(Composite::packed(vec![
                    Field::new("tag", Ty::builtin(BuiltinId::UInt8)),
                    Field::new("code", Ty::builtin(BuiltinId::UInt32)),
                ])),
            );
            pair.category = CategoryId::ROOT;
            edit.insert(pair)
        })
        .unwrap();
    let range = Span::new(0x2000, 48).unwrap();
    let apply = |dimensions| {
        Definitions::default().prepare(
            info.clone(),
            types.clone(),
            Change::Array {
                span: range,
                element: TypeRef::User(id),
                dimensions,
            },
            &[],
            std::iter::empty(),
            None,
        )
    };
    for dimensions in [vec![0], vec![6, 2], vec![1; 9], vec![u32::MAX, 6]] {
        assert!(apply(dimensions).is_err());
    }
    assert!(apply(Vec::new()).is_ok());
    let array = apply(vec![2, 3]).unwrap();
    assert_eq!(
        array.types.store().memory_at(0x202f),
        Some((0x2000, &Ty::array(Ty::array(Ty::user(id), 3), 2), 48))
    );
    assert!(array.types.store().memory_at(0x2030).is_none());
    let (base, ty, size) = array.types.store().memory_at(0x202f).unwrap();
    let mut indices = Vec::new();
    let (leaf, stride) =
        crate::program_listing::array_element(array.types.store(), ty, size, 47, |i| {
            indices.push(i)
        })
        .unwrap();
    assert_eq!((base, leaf, stride), (0x2000, &Ty::user(id), 8));
    assert_eq!(indices, [1, 2]);
    assert!(types.store().memory_types().is_empty());
}

#[test]
fn formatted_objects_require_whole_clear_and_undefined_ranges_survive_analysis() {
    let info = info();
    let item = object(
        Format::String {
            encoding: Encoding::Utf16Le,
            terminated: false,
        },
        8,
    );
    let apply = |defs: &Definitions, types: &ProjectTypes, action| {
        defs.prepare(
            info.clone(),
            types.clone(),
            action,
            &[],
            std::iter::empty(),
            None,
        )
    };
    let saved = apply(
        &Definitions::default(),
        &ProjectTypes::default(),
        Change::Formatted(item),
    )
    .unwrap();
    let bytes = saved.definitions.encode().unwrap();
    let defs = Definitions::decode(&bytes, &info).unwrap();
    assert_eq!(defs.formats(), &[item]);
    assert!(check_storage(defs.formats(), &TypeStore::default(), 8).is_err());
    for action in [
        Change::Formatted(item),
        Change::Clear(Span::new(0x2001, 7).unwrap()),
        Change::Clear(Span::new(0x2000, 7).unwrap()),
        Change::AllowAnalysis(item.span),
    ] {
        assert!(apply(&defs, &saved.types, action).is_err());
    }
    let removed = apply(&defs, &saved.types, Change::Clear(item.span)).unwrap();
    assert!(removed.definitions.formats().is_empty());
    assert!(removed.definitions.suppresses(0x1fff, 0x2001));
    let release = apply(
        &removed.definitions,
        &removed.types,
        Change::AllowAnalysis(Span::new(0x2002, 4).unwrap()),
    )
    .unwrap();
    assert!(release.definitions.suppresses(0x2000, 0x2002));
    assert!(!release.definitions.suppresses(0x2002, 0x2006));
    assert!(release.definitions.suppresses(0x2006, 0x2007));
    let restored = removed.undo.unwrap().undo(info, removed.types).unwrap();
    assert_eq!(restored.definitions.encode().unwrap(), bytes);
    assert!(restored.types.store().memory_at(0x2007).is_some());
}
