use super::*;

// Original three-record TPI stream for int evaluate(T). The argument
// points to the record under test. No separate compiler is needed.
fn prototype(kind: u16, body: &[u8]) -> Option<Prototype> {
    let mut bytes = vec![0; 56];
    for (leaf, payload) in [
        (kind, body),
        (LF_ARGLIST, &[1, 0, 0, 0, 0, 0x10, 0, 0]),
        (LF_PROCEDURE, &[0x74, 0, 0, 0, 0, 0, 1, 0, 1, 0x10, 0, 0]),
    ] {
        let size = payload.len().next_multiple_of(4);
        bytes.extend(((size + 2) as u16).to_le_bytes());
        bytes.extend(leaf.to_le_bytes());
        bytes.extend(payload);
        for i in (1..=size - payload.len()).rev() {
            bytes.push(0xf0 + i as u8);
        }
    }
    let length = (bytes.len() - 56) as u32;
    for (i, word) in [20040203, 56, 0x1000, 0x1003, length]
        .into_iter()
        .enumerate()
    {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let types = Types::parse(bytes, Abi::X64Windows).unwrap();
    assert!(types.complete());
    types.prototype(&Procedure {
        ty: 0x1002,
        name: "evaluate".into(),
        parameters: vec![(0x1000, "input".into())],
        homes: BTreeMap::new(),
    })
}

#[test]
fn enum_parameter_needs_a_complete_header_and_an_integral_base() {
    // Forward declaration of Mode with a known unsigned 16-bit base.
    let valid = b"\x00\x00\x80\x00\x21\0\0\0\0\0\0\0Mode\0";
    let result = prototype(LF_ENUM, valid).unwrap();
    assert!(matches!(
        result.inputs[0].1,
        Ty::Base(2, TypeMetatype::Uint, false)
    ));
    for length in [0, 8, 12, 16] {
        assert!(prototype(LF_ENUM, &valid[..length]).is_none());
    }
    for base in [0x03, 0x40, 0x674, 0x1000_u32] {
        let mut invalid = *valid;
        invalid[4..8].copy_from_slice(&base.to_le_bytes());
        assert!(prototype(LF_ENUM, &invalid).is_none());
    }
    let mut missing_unique = *valid;
    missing_unique[3] = 2;
    assert!(prototype(LF_ENUM, &missing_unique).is_none());
}

#[test]
fn ordinary_pointer_qualifiers_do_not_authorize_managed_or_member_pointers() {
    let parameter = |attributes: u32| {
        let mut body = 0x74_u32.to_le_bytes().to_vec();
        body.extend(attributes.to_le_bytes());
        prototype(LF_POINTER, &body)
    };
    assert!(parameter(0x1040c).is_some()); // const ordinary x64 pointer
    for unsupported in [0x1004c, 0x1080c, 0x9000c, 0x11000c, 0x8001000c] {
        assert!(parameter(unsupported).is_none(), "{unsupported:x}");
    }
}

#[test]
fn field_padding_must_reach_the_next_aligned_leaf() {
    let next = [0x0d, 0x15, 0, 0];
    for prefix in [&[0xf1][..], &[0xf2, 0xf1], &[0xf3, 0xf2, 0xf1]] {
        let bytes = [prefix, &next].concat();
        let mut cursor = Reader(&bytes);
        cursor.padding().unwrap();
        assert_eq!(cursor.0, next);
    }
    for prefix in [&[0][..], &[0xf1, 0], &[0xf3, 0xf1, 0xf2]] {
        let bytes = [prefix, &next].concat();
        assert!(Reader(&bytes).padding().is_none());
    }
}
