use super::*;

fn branch_bytes(value: u8) -> [u8; 16] {
    [
        0x85, 0xc9, 0x74, 0x06, 0xb8, value, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3,
    ]
}

fn graph(entry: u64, value: u8, reorder: bool) -> FunctionView {
    let bytes = branch_bytes(value);
    let op = |pos: usize, len: usize, mnemonic: &str, operands: String| Instruction {
        address: entry + pos as u64,
        bytes: bytes[pos..pos + len].to_vec(),
        mnemonic: mnemonic.into(),
        operands,
    };
    let mut blocks = vec![
        BasicBlock {
            address: entry,
            instructions: vec![
                op(0, 2, "test", "ecx, ecx".into()),
                op(2, 2, "je", format!("{:#x}", entry + 10)),
            ],
        },
        BasicBlock {
            address: entry + 4,
            instructions: vec![
                op(4, 5, "mov", format!("eax, {value}")),
                op(9, 1, "ret", "".into()),
            ],
        },
        BasicBlock {
            address: entry + 10,
            instructions: vec![
                op(10, 5, "mov", "eax, 1".into()),
                op(15, 1, "ret", "".into()),
            ],
        },
    ];
    let mut edges = vec![
        Edge {
            source: entry,
            target: Some(entry + 10),
            kind: EdgeKind::True,
            evidence: None,
        },
        Edge {
            source: entry,
            target: Some(entry + 4),
            kind: EdgeKind::False,
            evidence: None,
        },
    ];
    if reorder {
        blocks.swap(1, 2);
        edges.reverse();
    }
    FunctionView {
        address: entry,
        blocks,
        edges,
        calls: Vec::new(),
        warnings: Vec::new(),
    }
}

fn variant(path: &Path, offset: usize, value: u8, duplicate: bool) -> DesktopApp {
    let entry = 0x1000 + offset as u64;
    let mut bytes = vec![0x90; offset];
    bytes.extend(branch_bytes(value));
    let mut names = vec![(entry, if value == 3 { "left_name" } else { "unrelated" })];
    if duplicate {
        bytes.extend(branch_bytes(9));
        names.push((entry + 16, "another"));
    }
    let mut app = fixture(path, &bytes, &names);
    app.result_scope = Some(entry);
    app.selected = Some(entry);
    app.results.open(&app.info.as_ref().unwrap().sha256, &[]);
    crate::app::tests::show_view(&mut app, graph(entry, value, value == 5));
    if duplicate {
        let binding = app.results.binding(entry + 16, String::new()).unwrap();
        app.results.admit_graph(
            Some(&binding),
            PreparedGraph::new(graph(entry + 16, 9, false)),
            ResultOrigin::Computed,
            None,
        );
    }
    app
}

fn comparison(app: &DesktopApp) -> Comparison {
    let mut view = Comparison {
        ids: [0, 1],
        ..Default::default()
    };
    view.bound = view.versions(app);
    let left = image(app);
    let right = image(app.program_by_id(1).unwrap());
    let report = images::compare([left, right], &AtomicBool::new(false)).unwrap();
    view.stage = Stage::Ready(Box::new(report));
    view
}

#[test]
fn relocated_graphs_match_independently_of_names_block_order_and_changed_immediates() {
    let dir = tempfile::tempdir().unwrap();
    let mut left = variant(&dir.path().join("first"), 65_533, 3, false);
    let mut right = variant(&dir.path().join("second"), 128, 5, false);
    let a = left.selected.unwrap();
    let b = right.selected.unwrap();
    left.edit_annotation(
        a,
        Annotation {
            comment: "old note".into(),
            marks: crate::session::Markings {
                tags: vec!["review".into()],
                function_color: Some([4, 6, 8]),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    left.edit_annotation(
        a + 2,
        Annotation {
            pre_comment: "check flag".into(),
            ..Default::default()
        },
    )
    .unwrap();
    left.edit_annotation(
        a + 4,
        Annotation {
            post_comment: "value 3".into(),
            ..Default::default()
        },
    )
    .unwrap();
    right
        .edit_annotation(
            b,
            Annotation {
                comment: "keep this".into(),
                ..Default::default()
            },
        )
        .unwrap();
    left.workspace.parked.push(Parked::new(1, right));
    let view = comparison(&left);
    let Stage::Ready(report) = &view.stage else {
        unreachable!()
    };
    assert_eq!(report.structure.pairs.len(), 1);
    let pair = &report.structure.pairs[0];
    assert_eq!(pair.entries, [a, b]);
    assert_eq!(pair.identical, 5);
    assert_eq!(pair.blocks, 3);
    assert!(pair.matches("left_name", false));
    assert!(pair.matches("unrelated", true));
    assert!(pair.matches(&format!("{a:#x}"), false));
    assert!(!pair.matches("unseen", true));
    assert!(pair.sites.contains(&[a + 4, b + 4]));
    assert_eq!(Arc::strong_count(left.graph.as_ref().unwrap()), 1);
    let ctx = egui::Context::default();
    view.follow(&mut left, 1, Destination::Transfer(0), &ctx)
        .unwrap();
    assert_eq!(left.active_program_id(), 1);
    assert_eq!(left.note_at(b).unwrap().comment, "keep this");
    assert!(left.note_at(b + 2).is_none());
    left.apply_review_additions_for_test(&ctx).unwrap();
    let event = left
        .file_job
        .take()
        .unwrap()
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    left.apply_file_event(event, &ctx);
    assert_eq!(left.note_at(b).unwrap().marks.tags, ["review"]);
    assert_eq!(
        left.note_at(b).unwrap().marks.function_color,
        Some([4, 6, 8])
    );
    assert_eq!(left.note_at(b).unwrap().comment, "keep this");
    assert_eq!(left.note_at(b + 2).unwrap().pre_comment, "check flag");
    assert!(
        left.note_at(b + 4).is_none(),
        "changed bytes require individual review"
    );
    assert_eq!(
        left.program_by_id(0).unwrap().note_at(a).unwrap().comment,
        "old note"
    );
    left.undo(&ctx);
    assert!(left.note_at(b).unwrap().marks.is_empty());
    assert!(left.note_at(b + 2).is_none());
    assert_eq!(left.note_at(b).unwrap().comment, "keep this");
}

#[test]
fn duplicate_saved_changed_or_stale_graphs_cannot_supply_transfer_locations() {
    let dir = tempfile::tempdir().unwrap();
    let mut left = variant(&dir.path().join("left"), 0, 3, false);
    let right = variant(&dir.path().join("right"), 16, 5, true);
    left.workspace.parked.push(Parked::new(1, right));
    let view = comparison(&left);
    let Stage::Ready(report) = &view.stage else {
        unreachable!()
    };
    assert!(report.structure.pairs.is_empty());
    assert_eq!(report.structure.ambiguous, 1);
    left.workspace.parked.clear();
    left.workspace.parked.push(Parked::new(
        1,
        variant(&dir.path().join("third"), 16, 5, false),
    ));
    left.cached_graph = true;
    let Stage::Ready(report) = comparison(&left).stage else {
        unreachable!()
    };
    assert!(report.structure.pairs.is_empty());
    left.cached_graph = false;
    let view = comparison(&left);
    let ctx = egui::Context::default();
    crate::app::tests::show_view(&mut left, graph(0x1000, 6, false));
    assert!(
        view.follow(&mut left, 1, Destination::Transfer(0), &ctx)
            .is_err()
    );
    assert_eq!(left.active_program_id(), 0);
    let Stage::Ready(report) = comparison(&left).stage else {
        unreachable!()
    };
    assert!(report.structure.reason.unwrap().contains("retained image"));
    assert!(report.structure.pairs.is_empty());
}

#[test]
fn unknown_control_flow_or_different_registers_never_match() {
    let dir = tempfile::tempdir().unwrap();
    let mut left = variant(&dir.path().join("left"), 0, 3, false);
    let right = variant(&dir.path().join("right"), 16, 5, false);
    left.workspace.parked.push(Parked::new(1, right));
    let mut unknown = graph(0x1000, 3, false);
    unknown.edges[0].kind = EdgeKind::Unknown;
    let mut changed = graph(0x1000, 3, false);
    changed.blocks[0].instructions[0].operands = "edx, edx".into();
    let mut missing = graph(0x1000, 3, false);
    missing.edges.clear();
    for view in [unknown, changed, missing] {
        crate::app::tests::show_view(&mut left, view);
        let Stage::Ready(report) = comparison(&left).stage else {
            unreachable!()
        };
        assert!(report.structure.pairs.is_empty());
    }
}
