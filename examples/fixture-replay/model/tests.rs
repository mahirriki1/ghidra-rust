use super::*;
use ghidra_rust::debugger::trace::{TraceConfig, TraceHeader};
use std::sync::Arc;

fn observation(base: u64) -> Trace {
    let expected = [
        (0, 7, 4),
        (2, 11, 4),
        (4, 11, 3),
        (0, 11, 3),
        (2, 14, 3),
        (4, 14, 2),
        (0, 14, 2),
        (2, 16, 2),
        (4, 16, 1),
        (0, 16, 1),
        (2, 17, 1),
        (4, 17, 0),
        (6, 17, 0),
        (9, 42, 0),
    ];
    Trace {
        header: TraceHeader {
            sha256: "a".repeat(64),
            image_size: 8192,
            format: TraceFormat::Pe,
            pid: 200,
            started_ms: 1,
            attached: false,
            config: TraceConfig {
                max_stops: STOPS,
                ranges: vec![],
            },
        },
        stops: expected
            .into_iter()
            .enumerate()
            .map(|(i, (pc, sum, counter))| {
                let rip = base + pc;
                let bytes = match pc {
                    0 => vec![1, 200],
                    2 => vec![255, 201],
                    4 => vec![117, 250],
                    6 => vec![131, 192, 25],
                    9 => vec![195],
                    _ => unreachable!(),
                };
                Arc::new(RecordedStop {
                    seq: i as u64 + 1,
                    stop: i as u64 + 4,
                    elapsed_us: i as u64,
                    tid: 10,
                    rip,
                    reason: "Fixture observation".into(),
                    registers: vec![
                        ("rip".into(), format!("{rip:#x}")),
                        ("rax".into(), format!("{sum:#x}")),
                        ("rcx".into(), format!("{counter:#x}")),
                    ],
                    frames: vec![],
                    modules: vec![],
                    modules_truncated: true,
                    memory: vec![],
                    instruction: String::new(),
                    bytes,
                    image: Some(ImagePc::PeEntryDelta(pc as i64 - 32)),
                    function_delta: None,
                    stepped_from_previous: i > 0,
                })
            })
            .collect(),
    }
}

#[test]
fn portable_captures_allow_relocation_but_reject_a_different_image_or_site() {
    let first = observation(0x401000);
    let mut second = observation(0x7fff1000);
    assert_eq!(check(&first).unwrap()[13].sum, 42);
    second.header.pid = 201;
    compare(&first, &second).unwrap();
    second.header.sha256 = "b".repeat(64);
    assert!(compare(&first, &second).is_err());
    second.header.sha256.clone_from(&first.header.sha256);
    for stop in &mut second.stops {
        let Some(ImagePc::PeEntryDelta(delta)) = stop.image else {
            unreachable!()
        };
        Arc::make_mut(stop).image = Some(ImagePc::PeEntryDelta(delta + 8));
    }
    assert!(compare(&first, &second).is_err());
}

#[test]
fn revisiting_a_branch_uses_the_requested_iteration_and_checks_the_whole_run() {
    let mut trace = observation(0x401000);
    Arc::make_mut(&mut trace.stops[2]).instruction = "untrusted display text".into();
    for (stop, counter, next_pc, description) in [
        (12, 0, 6, "jne loop (fall through)"),
        (3, 3, 0, "jne loop (taken)"),
        (9, 1, 0, "jne loop (taken)"),
    ] {
        let (before, after) = transition(&trace, stop).unwrap();
        assert_eq!((before.pc, before.counter), (4, counter));
        assert_eq!(before.operation(), description);
        assert_eq!(after.unwrap().pc, next_pc);
    }
    let (last, end) = transition(&trace, STOPS).unwrap();
    assert_eq!(last.sum, 42);
    assert_eq!(end, None);
    for invalid in [0, STOPS + 1, usize::MAX] {
        assert!(transition(&trace, invalid).is_err());
    }
    trace.stops.pop();
    assert!(transition(&trace, 1).is_err());
}

#[test]
fn reject_discontinuous_changed_and_incomplete_observations() {
    let original = observation(0x401000);
    for fault in 0..6 {
        let mut trace = original.clone();
        let step = Arc::make_mut(&mut trace.stops[7]);
        match fault {
            0 => step.stepped_from_previous = false,
            1 => step.registers[1].1 = "0x100".into(),
            2 => step.registers[2].1 = "0x0".into(),
            3 => step.bytes[0] = 0,
            4 => step.image = None,
            _ => {
                trace.stops.pop();
            }
        }
        trace.validate().unwrap();
        assert!(check(&trace).is_err());
    }
    let mut attached = original;
    attached.header.attached = true;
    assert!(check(&attached).is_err());
}
