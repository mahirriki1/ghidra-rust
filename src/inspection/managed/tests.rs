use super::*;
use crate::inspection::{Details, Report};
use crate::model::{FileIdentity, Response, WorkerResponse};

fn method(runtime: Runtime, bytes: &[u8]) -> Result<Method> {
    let instructions = code::decode(bytes, runtime, &mut Budget::default(), |_| Ok(()))?;
    Ok(Method {
        id: if runtime == Runtime::Jvm {
            1
        } else {
            0x06000001
        },
        name: "Test.f".into(),
        signature: if runtime == Runtime::Jvm {
            "()V"
        } else {
            "void ()"
        }
        .into(),
        flags: 8,
        file_offset: Some(16),
        length: bytes.len() as u32,
        max_stack: 0,
        instructions,
        handlers: vec![],
    })
}

fn managed(runtime: Runtime, bytes: &[u8]) -> Result<Managed> {
    let result = Managed {
        runtime,
        module: "Test".into(),
        version: "61.0".into(),
        methods: vec![method(runtime, bytes)?],
    };
    result.validate(16 + bytes.len() as u64)?;
    Ok(result)
}

#[test]
fn class_magic_is_disjoint_from_admissible_fat_counts_and_requires_a_complete_class() {
    for n in 0..=super::super::MAX_SLICES as u32 {
        let mut header = vec![0xca, 0xfe, 0xba, 0xbe];
        header.extend(n.to_be_bytes());
        assert!(!is_class(&header));
        assert!(crate::inspection::inspect(&header).is_err());
    }
    let bytes = [
        0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 2, 5, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(is_class(&bytes));
    for size in 4..=bytes.len() {
        assert!(crate::inspection::inspect(&bytes[..size]).is_err());
    }
    assert!(
        crate::inspection::inspect(&bytes)
            .unwrap_err()
            .contains("wide constant")
    );
}

#[test]
fn wide_instructions_signed_jumps_and_untrusted_worker_spans() {
    let mut jvm = managed(
        Runtime::Jvm,
        &[0xc4, 0x84, 1, 2, 0xff, 0xfe, 0xa7, 0xff, 0xfa],
    )
    .unwrap();
    let ops = &jvm.methods[0].instructions;
    assert_eq!((ops[0].operand, ops[0].extra), (Some(258), Some(-2)));
    assert_eq!(ops[1].targets, [0]);
    assert!(jvm.validate(24).is_err());
    jvm.methods[0].instructions[1].targets[0] = 1;
    assert!(jvm.validate(25).is_err());
    let mut cli = managed(Runtime::Dotnet, &[0xfe, 9, 1, 0, 0x2b, 0xfa]).unwrap();
    assert_eq!(cli.methods[0].instructions[1].targets, [0]);
    cli.methods[0].instructions[0].length = 3;
    assert!(cli.validate(22).is_err());
    assert!(managed(Runtime::Dotnet, &[0x2b, 0xff]).is_err());
    assert!(managed(Runtime::Jvm, &[0xc4, 0x60, 0, 0]).is_err());
}

#[test]
fn cli_prefix_chains_are_indivisible_at_flow_and_exception_boundaries() {
    // br.s -> unaligned. 1 / volatile. / ldind.i4 / ret
    let mut body = [0x2b, 0, 0xfe, 0x12, 1, 0xfe, 0x13, 0x4a, 0x2a];
    let mut result = managed(Runtime::Dotnet, &body).unwrap();
    for delta in [3, 5] {
        body[1] = delta;
        assert!(managed(Runtime::Dotnet, &body).is_err());
    }
    body[1] = 0;
    body[4] = 3;
    assert!(managed(Runtime::Dotnet, &body).is_err());
    assert!(managed(Runtime::Dotnet, &[0xfe, 0x13]).is_err());
    result.methods[0].handlers.push(Handler {
        kind: HandlerKind::Finally,
        start: 0,
        end: 2,
        handler: 7,
        handler_end: Some(9),
        filter: None,
        catch: None,
    });
    assert!(result.validate(25).is_err());
}

#[test]
fn untrusted_operands_cannot_synthesize_a_call_or_exceed_the_encoded_width() {
    let mut result = managed(Runtime::Jvm, &[0x10, 0xff, 0xb1]).unwrap();
    result.methods[0].instructions[0].operand = Some(255);
    assert!(result.validate(19).is_err());
    result.methods[0].instructions[0].operand = Some(-1);
    result.methods[0].instructions[1].reference = "other.method ()V".into();
    assert!(result.validate(19).is_err());
}

#[test]
fn switches_without_cases_preserve_default_or_fallthrough() {
    // An empty lookupswitch still has a default. The return starts after
    // the padded opcode, four-byte displacement and zero pair count.
    let jvm = managed(
        Runtime::Jvm,
        &[0xab, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0xb1],
    )
    .unwrap();
    let ops = &jvm.methods[0].instructions;
    assert!(ops[0].keys.is_empty());
    assert_eq!(ops[0].targets, [12]);
    assert_eq!(ops[1].offset, 12);

    let cli = managed(Runtime::Dotnet, &[0x45, 0, 0, 0, 0, 0x2a]).unwrap();
    let ops = &cli.methods[0].instructions;
    assert!(ops[0].keys.is_empty() && ops[0].targets.is_empty());
    assert_eq!(ops[1].offset, 5);
}

#[test]
fn switches_bound_counts_before_allocating_and_validate_all_keys_and_targets() {
    let mut bytes = vec![0xaa, 0, 0, 0];
    for n in [24i32, -1, 0, 24, 24] {
        bytes.extend(n.to_be_bytes());
    }
    bytes.push(0xb1);
    let jvm = managed(Runtime::Jvm, &bytes).unwrap();
    assert_eq!(jvm.methods[0].instructions[0].keys, [-1, 0]);
    for pos in [1, 7, 11, 15, 19, 23] {
        let mut invalid = bytes.clone();
        invalid[pos] = 0xff;
        if pos == 11 {
            invalid[8] = 0x80;
        }
        assert!(managed(Runtime::Jvm, &invalid).is_err(), "{pos}");
    }
    assert!(managed(Runtime::Dotnet, &[0x45, 255, 255, 255, 255]).is_err());
    assert!(
        managed(
            Runtime::Jvm,
            &[0xab, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]
        )
        .is_err()
    );
}

#[test]
fn reply_limit_covers_maximum_total_instruction_count_and_rejects_multiplication() {
    let mut inventory = managed(Runtime::Jvm, &vec![0; MAX_OPS]).unwrap();
    let report = Report {
        sha256: "b".repeat(64),
        file_len: 16 + MAX_OPS as u64,
        details: Details::Managed {
            inventory: inventory.clone(),
        },
    };
    let reply = WorkerResponse {
        id: 2,
        response: Response::Inspected {
            report: Box::new(report),
            identity: FileIdentity {
                device: 1,
                inode: 2,
                inode_high: 0,
            },
        },
    };
    let bytes = serde_json::to_vec(&reply).unwrap();
    assert!(bytes.len() < crate::model::MAX_REPLY_BYTES);
    crate::bounded::check_reply(&bytes).unwrap();
    let restored: WorkerResponse = serde_json::from_slice(&bytes).unwrap();
    let Response::Inspected { report, .. } = restored.response else {
        unreachable!()
    };
    report.validate().unwrap();
    let mut second = method(Runtime::Jvm, &[0xb1]).unwrap();
    second.file_offset = Some(16 + MAX_OPS as u64);
    second.id = 2;
    inventory.methods.push(second);
    assert!(
        inventory
            .validate(17 + MAX_OPS as u64)
            .unwrap_err()
            .contains("budget")
    );
    assert!(managed(Runtime::Jvm, &vec![0; MAX_OPS + 1]).is_err());
}
