use super::*;
use crate::app::tests::keyboard_app;
use sha2::{Digest, Sha256};
use std::fs;

mod structural;

#[cfg(all(any(windows, target_os = "linux"), target_arch = "x86_64"))]
mod declared;

#[cfg(any(windows, target_os = "linux"))]
impl DesktopApp {
    #[cfg(target_arch = "x86_64")]
    pub(in crate::app::workspace) fn check_comparison_shutdown(&mut self, ctx: &egui::Context) {
        let slot = &self.workspace.parked[0];
        let id = slot.id;
        let private = slot
            .program
            .project_binary
            .as_ref()
            .unwrap()
            .path()
            .to_owned();
        assert!(private.is_file());
        let mut dialog = Comparison {
            ids: [self.workspace.active, id],
            ..Default::default()
        };
        dialog.start(self).unwrap();
        let deadline = Instant::now() + DEADLINE;
        while matches!(dialog.stage, Stage::Capturing(_)) {
            assert!(Instant::now() < deadline);
            dialog.advance(self, ctx);
        }
        assert!(matches!(dialog.stage, Stage::Reading(_)));
        // Dismissing the dialog requests cancellation. Quit before another
        // frame can poll the reader. The extraction must already be gone
        // on return from on_exit, even while the desktop is still alive.
        dialog.clear();
        self.workspace.comparison = dialog;
        self.activate_program(id, ctx);
        assert_eq!(self.workspace.active, id);
        self.close_program(ctx);
        self.finish_program_workers();
        assert!(!self.workspace.comparison.busy());
        assert!(!private.exists());
    }

    /// Both tabs have just reloaded a previously interrupted graph through
    /// their own worker. The two images differ by a single immediate bit.
    pub(in crate::app::workspace) fn check_reloaded_difference(
        &mut self,
        entry: u64,
        offset: u64,
        ctx: &egui::Context,
    ) {
        let mut dialog = Comparison {
            ids: [0, 1],
            ..Default::default()
        };
        dialog.start(self).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while dialog.busy() {
            dialog.advance(self, ctx);
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let Stage::Ready(report) = &dialog.stage else {
            panic!("Comparison failed: {:?}", dialog.message)
        };
        assert_eq!((report.changed, report.runs), (1, 1));
        assert_eq!(report.sections.changed, 1);
        assert_eq!(report.sections.rows[0].description(), "Bytes changed");
        let delta = &report.deltas[0];
        assert_eq!(delta.offset, offset);
        assert_eq!(delta.left, [0x01]);
        assert_eq!(delta.right, [0x21]);
        let pair = report
            .names
            .iter()
            .find(|p| p.name == "fixture_sum")
            .unwrap();
        assert_eq!(pair.description(), "Changed prefix");
        // The worker decoded the same loop with a different starting sum.
        // The entry encoding must remain distinguishable from the six
        // instructions where the machine code really is unchanged.
        let structure = &report.structure;
        let sum = structure
            .pairs
            .iter()
            .find(|pair| pair.entries == [entry; 2])
            .unwrap_or_else(|| {
                panic!(
                    "Missing loop candidate: {:?}, examined {:?}, skipped {:?}",
                    structure.reason, structure.examined, structure.skipped
                )
            });
        assert_eq!(sum.identical, 6);
        let mut sites = sum.sites.clone();
        sites.sort_unstable();
        assert_eq!(
            sites,
            (0..7).map(|i| [entry + i * 4; 2]).collect::<Vec<_>>()
        );
        assert!(sum.matches("fixture_sum", true));
        assert!(report.observed.current(self, dialog.ids));
        assert_eq!(report.observed.entries, [entry; 2]);
        assert_eq!(report.observed.rows.len(), 1);
        let changed = &report.observed.rows[0];
        assert_eq!(changed.offset, 0);
        assert!(report.observed.unchanged > 0);
        for side in [1, 0] {
            let site = changed.sides[side].as_ref().unwrap();
            assert_eq!(site.address, entry);
            dialog
                .follow(
                    self,
                    side,
                    Destination::Instruction {
                        function: entry,
                        pc: site.address,
                    },
                    ctx,
                )
                .unwrap();
            assert_eq!(self.workspace.active, side as u64);
            assert_eq!(self.selected, Some(entry));
            assert_eq!(
                self.view().unwrap().blocks[0].instructions[0].bytes,
                site.bytes
            );
            assert!(self.client.is_none() && self.file_job.is_none());
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl DesktopApp {
    pub(in crate::app) fn start_fixture_comparison(&mut self) -> Result<(), String> {
        self.open_comparison();
        let mut dialog = std::mem::take(&mut self.workspace.comparison);
        let result = dialog.start(self);
        self.workspace.comparison = dialog;
        result
    }

    pub(in crate::app) fn fixture_comparison_ready(
        &self,
        entry: u64,
        tail: &[u8],
    ) -> Result<bool, String> {
        let dialog = &self.workspace.comparison;
        if !dialog.open || dialog.bound != dialog.versions(self) {
            return Err("Comparison detached from the active programs".into());
        }
        let Stage::Ready(report) = &dialog.stage else {
            return if dialog.busy() {
                Ok(false)
            } else {
                Err(dialog
                    .message
                    .clone()
                    .unwrap_or("Comparison did not run".into()))
            };
        };
        let size = self.info.as_ref().ok_or("No second program")?.file_len;
        if report.changed != tail.len() as u64
            || report.runs != 1
            || !report.deltas.first().is_some_and(|run| {
                run.offset + run.len == size
                    && run.len == report.changed
                    && !run.left.is_empty()
                    && tail.starts_with(&run.left)
                    && run.right.is_empty()
            })
        {
            return Err("Comparison did not isolate the second build's appended bytes".into());
        }
        use crate::linkage_ui::Table as Declarations;
        let exports = report.declarations.view(Declarations::Exports)?;
        let imports = report.declarations.view(Declarations::Imports)?;
        if imports.matching(false, "").is_empty()
            || !imports.matching(true, "").is_empty()
            || !exports.matching(true, "").is_empty()
            || exports.matching(false, "branch_loop").len() != 1
        {
            return Err("An appended tail must preserve the fixture's declarations".into());
        }
        if report.sections.changed != 0
            || !report.sections.rows.iter().any(|pair| pair.name == ".text")
        {
            return Err("Appended bytes changed the shared loaded sections".into());
        }
        if !report.names.iter().any(|pair| {
            pair.name.ends_with("branch_loop")
                && pair.left.as_ref().is_some_and(|site| site.address == entry)
                && pair
                    .right
                    .as_ref()
                    .is_some_and(|site| site.address == entry)
                && pair.description() == "Same entry prefix"
        }) {
            return Err("Comparison lost the shared branch_loop entry".into());
        }
        if report.prefixes.different_isa
            || report.prefixes.pairs.iter().any(images::PrefixPair::moved)
        {
            return Err("Appending a tail cannot move the shared program entries".into());
        }
        if !report
            .structure
            .pairs
            .iter()
            .any(|p| p.entries == [entry; 2] && p.identical == p.sites.len())
        {
            return Err(format!(
                "Expected the fixture entry as a unique structural pair ({:?} examined, {:?} skipped, {:?})",
                report.structure.examined, report.structure.skipped, report.structure.reason
            ));
        }
        if report.observed.entries != [entry; 2]
            || report.observed.unchanged == 0
            || !report.observed.rows.is_empty()
            || !report.observed.current(self, dialog.ids)
        {
            return Err(format!(
                "The two observed branch_loop listings did not agree: {:?}",
                report.observed.reason
            ));
        }
        Ok(true)
    }
}

fn fixture(path: &Path, bytes: &[u8], functions: &[(u64, &str)]) -> DesktopApp {
    let mut app = keyboard_app();
    fs::write(path, bytes).unwrap();
    let protection = BinaryProtection::open(path).unwrap();
    let info = app.info.as_mut().unwrap();
    info.source_identity = FileIdentity::from_file(protection.retained_file());
    info.path = path.to_string_lossy().into_owned();
    info.sha256 = format!("{:x}", Sha256::digest(bytes));
    info.file_len = bytes.len() as u64;
    info.sections[0].size = info.file_len;
    info.sections[0].file_size = info.file_len;
    info.functions = functions
        .iter()
        .map(|&(address, name)| FunctionInfo {
            address,
            name: name.to_owned(),
        })
        .collect();
    app.binary_protection = Some(protection.bind_snapshot(info).unwrap());
    app.session = Some(Session::new(info.sha256.clone()));
    app.rebuild_filter();
    app
}

fn image(app: &DesktopApp) -> Image {
    let mut input = Image::begin(app).unwrap();
    while !input.capture(app.info.as_ref().unwrap()) {}
    input
}

fn section(name: &str, address: u64, file_offset: u64, len: u64) -> SectionInfo {
    SectionInfo {
        arm_mode: None,
        name: name.into(),
        address,
        size: len,
        file_offset,
        file_size: len,
        executable: name == ".text",
    }
}

#[test]
fn section_digests_follow_relocated_bytes_across_pages_and_skip_padding() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = vec![0; 65_568];
    let mut b = a.clone();
    // A moved section crosses the 64 KiB read boundary in the left file.
    let code = b"12345678";
    a[65_532..65_540].copy_from_slice(code);
    b[65_548..65_556].copy_from_slice(code);
    a[..8].copy_from_slice(b"bluebird");
    b[..8].copy_from_slice(b"bluebell");
    a[64..72].copy_from_slice(b"tile..x.");
    b[64..72].copy_from_slice(b"tile..y.");
    let mut left = fixture(&dir.path().join("first"), &a, &[(0x1000, "named")]);
    let mut right = fixture(&dir.path().join("other"), &b, &[(0x2000, "named")]);
    for (program, address, offset) in [(&mut left, 0x1000, 65_532), (&mut right, 0x2000, 65_548)] {
        program.info.as_mut().unwrap().sections = vec![
            section(".text", address, offset, 8),
            section(".data", 0x3000, 0, 8),
            SectionInfo {
                arm_mode: None,
                size: 4,
                ..section(".tile", 0x4000, 64, 8)
            },
            section(".bss", 0x5000, 0, 0),
        ];
    }
    right
        .info
        .as_mut()
        .unwrap()
        .sections
        .push(section(".extra", 0x6000, 72, 8));
    let report = images::compare([image(&left), image(&right)], &AtomicBool::new(false)).unwrap();
    let sections = &report.sections;
    assert_eq!(sections.omitted, None);
    assert_eq!(sections.excluded, 1);
    assert_eq!(sections.changed, 3);
    assert_eq!(
        sections
            .rows
            .iter()
            .map(|s| (s.name.as_str(), s.description()))
            .collect::<Vec<_>>(),
        [
            (".data", "Bytes changed"),
            (".extra", "Right only"),
            (".text", "Mapping only"),
            (".tile", "Same")
        ]
    );
    let sides = &sections.rows[2].sides;
    assert_eq!(
        sides[0].as_ref().unwrap().digest,
        format!("{:x}", Sha256::digest(code))
    );
    assert_eq!(sides[1].as_ref().unwrap().offset, 65_548);
    let tile = sections.rows[3].sides[0].as_ref().unwrap();
    assert_eq!(tile.len, 4);
    assert_eq!(tile.digest, format!("{:x}", Sha256::digest(b"tile")));
    assert_eq!(fs::read(dir.path().join("first")).unwrap(), a);
    assert_eq!(fs::read(dir.path().join("other")).unwrap(), b);
}

#[test]
fn section_comparison_omits_ambiguous_names_and_fails_closed_on_bad_file_extents() {
    let (_dir, mut app) = programs();
    let compare = |app: &DesktopApp| {
        images::compare(
            [image(app), image(&app.workspace.parked[0].program)],
            &AtomicBool::new(false),
        )
        .unwrap()
    };
    app.info
        .as_mut()
        .unwrap()
        .sections
        .push(section(".text", 0x2000, 0, 0));
    let info = app.info.as_mut().unwrap();
    info.sections[0].file_size = 4;
    info.sections.extend([
        section("<unnamed>", 0x3000, 4, 1),
        section(&"A".repeat(256), 0x4000, 5, 1),
        section(".bad\nname", 0x5000, 6, 1),
    ]);
    let names = compare(&app).sections;
    assert!(names.rows.is_empty());
    assert_eq!(names.excluded, 4);
    for offset in [2, 8, u64::MAX] {
        app.info.as_mut().unwrap().sections[1] = section(".data", 0x2000, offset, 4);
        let report = compare(&app);
        assert!(report.sections.omitted.is_some());
        assert!(report.sections.rows.is_empty());
        assert_eq!(report.changed, 1);
    }
}

fn programs() -> (tempfile::TempDir, DesktopApp) {
    let dir = tempfile::tempdir().unwrap();
    let mut left = fixture(&dir.path().join("left"), b"prefix-a", &[(0x1000, "named")]);
    let right = fixture(&dir.path().join("right"), b"prefix-b", &[(0x1000, "named")]);
    left.workspace.parked.push(Parked::new(1, right));
    (dir, left)
}

// Jump to a constant-return block beyond the name table's 16-byte preview.
fn returning_function(path: &Path, offset: usize, value: u8, pad: bool) -> DesktopApp {
    let address = 0x1000 + offset as u64;
    let mut bytes = vec![0x90; offset + 18];
    bytes[offset..offset + 2].copy_from_slice(&[0xeb, 0x10]);
    bytes.extend([0xb0, value]);
    if pad {
        bytes.push(0x90);
    }
    bytes.push(0xc3);
    let mut app = fixture(path, &bytes, &[(address, "constant")]);
    let instruction = |delta: usize, len: usize, mnemonic: &str, operands: String| Instruction {
        address: address + delta as u64,
        bytes: bytes[offset + delta..offset + delta + len].to_vec(),
        mnemonic: mnemonic.into(),
        operands,
    };
    let mut body = vec![instruction(18, 2, "mov", format!("al, {value}"))];
    if pad {
        body.push(instruction(20, 1, "nop", String::new()));
    }
    body.push(instruction(20 + usize::from(pad), 1, "ret", String::new()));
    let view = FunctionView {
        address,
        blocks: vec![
            BasicBlock {
                address,
                instructions: vec![instruction(0, 2, "jmp", format!("{:#x}", address + 18))],
            },
            BasicBlock {
                address: address + 18,
                instructions: body,
            },
        ],
        edges: vec![],
        calls: vec![],
        warnings: vec![],
    };
    app.result_scope = Some(address);
    app.selected = Some(address);
    crate::app::tests::show_view(&mut app, view);
    app
}

#[test]
fn observed_code_matches_relative_starts_beyond_the_prefix_and_jumps_to_live_pcs() {
    let dir = tempfile::tempdir().unwrap();
    // mov al,imm8 crosses a comparison read page on the left.
    let mut app = returning_function(&dir.path().join("left"), 65_517, 8, false);
    let other = returning_function(&dir.path().join("right"), 128, 9, true);
    let entry = other.view().unwrap().address;
    app.workspace.parked.push(Parked::new(1, other));
    let ctx = egui::Context::default();
    let mut view = Comparison {
        ids: [0, 1],
        ..Default::default()
    };
    view.start(&app).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while view.busy() {
        view.advance(&app, &ctx);
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    let Stage::Ready(report) = &view.stage else {
        panic!("{:?}", view.message)
    };
    assert_eq!(report.names[0].description(), "Moved · same prefix");
    let observed = &report.observed;
    assert_eq!(observed.reason, None);
    assert_eq!(observed.unchanged, 1);
    assert_eq!(
        observed
            .rows
            .iter()
            .map(|row| row.offset)
            .collect::<Vec<_>>(),
        [18, 20, 21]
    );
    assert_eq!(observed.rows[0].sides[0].as_ref().unwrap().bytes, [0xb0, 8]);
    assert_eq!(observed.rows[0].sides[1].as_ref().unwrap().bytes, [0xb0, 9]);
    assert!(observed.rows[2].sides[0].is_none());
    assert_eq!(Arc::strong_count(app.graph.as_ref().unwrap()), 1);
    let target = |delta: u64| Destination::Instruction {
        function: entry,
        pc: entry + delta,
    };
    assert!(view.follow(&mut app, 1, target(19), &ctx).is_err());
    assert_eq!(app.workspace.active, 0);
    view.follow(&mut app, 1, target(18), &ctx).unwrap();
    assert_eq!(app.workspace.active, 1);
    assert_eq!(app.selected, Some(entry + 18));
    assert_eq!(app.pending_listing_scroll, Some(1));
    // Same PC and bytes, fresh graph. Older rows may no longer navigate.
    let replacement = app.view().unwrap().clone();
    crate::app::tests::show_view(&mut app, replacement);
    assert!(view.follow(&mut app, 1, target(18), &ctx).is_err());
    view.advance(&app, &ctx);
    let Stage::Ready(report) = &view.stage else {
        panic!("lost independent byte report")
    };
    assert!(!report.deltas.is_empty());
    assert!(report.observed.reason.is_some());
    assert!(report.observed.rows.is_empty());
}

#[test]
fn observed_code_declines_saved_graphs_and_instructions_that_disagree_with_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = returning_function(&dir.path().join("left"), 65_517, 8, false);
    let b = returning_function(&dir.path().join("right"), 65_517, 8, false);
    a.cached_graph = true;
    let compare = |left: &DesktopApp| {
        images::compare([image(left), image(&b)], &AtomicBool::new(false)).unwrap()
    };
    assert!(compare(&a).observed.reason.unwrap().contains("Refresh"));
    a.cached_graph = false;
    let mut wrong = a.view().unwrap().clone();
    wrong.blocks[1].instructions[0].bytes[1] = 9;
    crate::app::tests::show_view(&mut a, wrong);
    let report = compare(&a);
    assert!(report.observed.reason.unwrap().contains("retained image"));
    assert_eq!(report.changed, 0);
    assert!(report.observed.rows.is_empty());
}

#[test]
fn byte_comparison_spans_pages_clips_entry_prefixes_and_preserves_unmatched_tails() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = vec![0; 65_540];
    let mut b = a.clone();
    a[65_534..].fill(11);
    b[65_534..].fill(12);
    b.extend([13, 14]);
    let left = fixture(
        &dir.path().join("old"),
        &a,
        &[(0x1000, "FUN_1000"), (0x10ffe, "boundary")],
    );
    let right = fixture(
        &dir.path().join("new"),
        &b,
        &[(0x10ffe, "boundary"), (0x11004, "new_tail")],
    );
    let report = images::compare([image(&left), image(&right)], &AtomicBool::new(false)).unwrap();
    assert_eq!((report.changed, report.runs), (8, 2));
    assert_eq!(report.deltas[0].offset, 65_534);
    assert_eq!(report.deltas[0].len, 6);
    assert!(report.deltas[1].left.is_empty());
    assert_eq!(report.deltas[1].right, [13, 14]);
    assert_eq!(report.names.len(), 2);
    let prefix = &report.names[0];
    assert_eq!(prefix.name, "boundary");
    assert_eq!(prefix.left.as_ref().unwrap().bytes, [11; 6]);
    assert_eq!(prefix.right.as_ref().unwrap().bytes, [12; 6]);
    assert_eq!(prefix.description(), "Changed prefix");
    assert_eq!(report.names[1].description(), "Right only");
}

pub(super) fn name_fixture() -> Report {
    let dir = tempfile::tempdir().unwrap();
    let original = [0x90; 128];
    let mut updated = original;
    updated[0x11] = 0x55;
    updated[0x30] = 0xc3;
    // After the closest known entry on the left. A longer preview on the
    // right cannot establish whether this byte changed in "clipped".
    updated[0x54] = 0x50;
    let left = fixture(
        &dir.path().join("one"),
        &original,
        &[
            (0x1000, "alpha"),
            (0x1010, "delta_one"),
            (0x1020, "delta_two"),
            (0x1030, "moved"),
            (0x1040, "gone"),
            (0x1050, "clipped"),
            (0x1054, "FUN_1054"),
            (0x1060, "ambiguous"),
            (0x1070, "ambiguous"),
        ],
    );
    let right = fixture(
        &dir.path().join("two"),
        &updated,
        &[
            (0x1000, "alpha"),
            (0x1010, "delta_one"),
            (0x1020, "new"),
            (0x1030, "delta_two"),
            (0x1040, "moved"),
            (0x1050, "clipped"),
            (0x1058, "FUN_1058"),
            (0x1060, "ambiguous"),
        ],
    );
    images::compare([image(&left), image(&right)], &AtomicBool::new(false)).unwrap()
}

#[test]
fn name_filters_combine_prefixes_with_movement_and_observed_byte_changes() {
    use images::NameFilter::*;
    let report = name_fixture();
    let names = |filter, prefix: &str| {
        report
            .name_rows(filter, prefix)
            .iter()
            .map(|&i| report.names[i].name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(report.ambiguous, 1);
    assert_eq!(
        names(All, ""),
        [
            "alpha",
            "clipped",
            "delta_one",
            "delta_two",
            "gone",
            "moved",
            "new"
        ]
    );
    assert_eq!(names(Changed, ""), ["delta_one", "delta_two"]);
    assert_eq!(names(Moved, ""), ["delta_two", "moved"]);
    assert_eq!(names(Changed, "delta_t"), ["delta_two"]);
    assert_eq!(names(Moved, "delta"), ["delta_two"]);
    assert!(names(All, "Delta").is_empty());
    assert!(names(Changed, "clipped").is_empty());
    assert_eq!(names(LeftOnly, ""), ["gone"]);
    assert_eq!(names(RightOnly, ""), ["new"]);
}

#[test]
fn exact_entry_windows_pair_moved_unnamed_code_and_veto_short_uniform_and_repeated_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut left = vec![0u8; 65_574];
    let mut right = left.clone();
    // A small original x86-64 sequence with an adjustable immediate. These
    // synthetic inventory samples are only inspected, never executed.
    let sample = |value| {
        [
            0x55, 0x48, 0x89, 0xe5, 0x89, 0xc8, 0x83, 0xc0, value, 0x31, 0xd2, 0x0f, 0xaf, 0xc1,
            0x5d, 0xc3,
        ]
    };
    for (offset, value) in [(0, 1), (32, 2), (64, 2), (96, 3), (65_528, 4)] {
        left[offset..offset + 16].copy_from_slice(&sample(value));
    }
    for (offset, value) in [(0, 1), (32, 2), (64, 3), (192, 4)] {
        right[offset..offset + 16].copy_from_slice(&sample(value));
    }
    left[65_544] = 0xcc; // outside the matched window
    let mut old = fixture(
        &dir.path().join("old"),
        &left,
        &[
            (0x1000, "_start"),
            (0x1020, "a"),
            (0x1040, "b"),
            (0x1060, "clipped"),
            (0x1068, "next"),
            (0x1080, "padding"),
            (0x10ff8, "FUN_10ff8"),
            (0x11020, "tail"),
        ],
    );
    let new = fixture(
        &dir.path().join("new"),
        &right,
        &[
            (0x1000, "entry"),
            (0x1020, "c"),
            (0x1040, "unclipped"),
            (0x1060, "fill"),
            (0x10c0, "renamed"),
            (0x11020, "end"),
        ],
    );
    let compare = |a: &DesktopApp, b: &DesktopApp| {
        images::compare([image(a), image(b)], &AtomicBool::new(false)).unwrap()
    };
    for (a, b, expected) in [
        (&old, &new, [0x10ff8, 0x10c0]),
        (&new, &old, [0x10c0, 0x10ff8]),
    ] {
        let report = compare(a, b);
        assert_eq!(report.prefixes.repeated, 1);
        assert_eq!(report.prefixes.pairs.len(), 2);
        let moved = &report.prefixes.pairs[0];
        assert_eq!(moved.addresses, expected);
        assert_eq!(moved.bytes, sample(4));
        assert_eq!(report.prefixes.pairs[1].addresses, [0x1000; 2]);
        assert!(
            report
                .names
                .iter()
                .all(|p| p.left.is_none() || p.right.is_none())
        );
    }
    old.info.as_mut().unwrap().architecture = "AArch64".into();
    let different = compare(&old, &new);
    assert!(different.prefixes.different_isa && different.prefixes.pairs.is_empty());
    assert!(different.changed > 0 && !different.names.is_empty());
    old.info.as_mut().unwrap().functions_truncated = true;
    let incomplete = compare(&old, &new);
    assert!(incomplete.prefixes.pairs.is_empty() && incomplete.omitted.is_some());
    assert_eq!(incomplete.changed, different.changed);
}

#[test]
fn counts_cover_the_full_input_when_display_is_capped_and_ambiguous_names_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let left = fixture(
        &dir.path().join("a"),
        &[2; 10_000],
        &[
            (0x1000, "duplicate"),
            (0x1001, "duplicate"),
            (0x1002, "unique"),
        ],
    );
    let b: Vec<u8> = [1, 2].into_iter().cycle().take(10_000).collect();
    let right = fixture(
        &dir.path().join("b"),
        &b,
        &[(0x1000, "duplicate"), (0x1003, "unique")],
    );
    let report = images::compare([image(&left), image(&right)], &AtomicBool::new(false)).unwrap();
    assert_eq!(report.runs, 5_000);
    assert_eq!(report.changed, 5_000);
    assert_eq!(report.deltas.len(), 4_096);
    assert_eq!(report.ambiguous, 1);
    assert_eq!(report.names.len(), 1);
    assert_eq!(report.names[0].name, "unique");
    assert_eq!(report.names[0].description(), "Moved · changed prefix");
}

#[test]
fn canceled_changed_and_unbound_sources_never_produce_a_report() {
    let (_dir, mut app) = programs();
    let other = app.program_by_id(1).unwrap();
    let result = images::compare([image(&app), image(other)], &AtomicBool::new(true));
    assert!(result.err().unwrap().contains("canceled"));
    let mut a = image(&app);
    app.info.as_mut().unwrap().functions_truncated = true;
    assert!(a.capture(app.info.as_ref().unwrap()));
    let info = app.info.as_mut().unwrap();
    info.sha256 = "f".repeat(64);
    assert!(Image::begin(&app).is_err());
    // Rebind a fixture descriptor to intentionally wrong worker metadata.
    // Even matching identity and length must not be enough to publish bytes.
    app.binary_protection = Some(
        app.binary_protection
            .take()
            .unwrap()
            .bind_snapshot(app.info.as_ref().unwrap())
            .unwrap(),
    );
    let other = app.program_by_id(1).unwrap();
    let result = images::compare([image(&app), image(other)], &AtomicBool::new(false));
    assert!(result.err().unwrap().contains("changed"));
}

#[test]
fn comparison_follows_only_unique_mapped_offsets_and_rejects_stale_revisions() {
    let (_dir, mut app) = programs();
    let ctx = egui::Context::default();
    let mut view = Comparison {
        ids: [0, 1],
        ..Default::default()
    };
    view.start(&app).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while view.busy() {
        view.advance(&app, &ctx);
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(matches!(view.stage, Stage::Ready(_)), "{:?}", view.message);
    assert!(
        view.follow(&mut app, 1, Destination::Byte(8), &ctx)
            .is_err()
    );
    assert_eq!(app.workspace.active, 0);
    view.follow(&mut app, 1, Destination::Byte(7), &ctx)
        .unwrap();
    assert_eq!(app.workspace.active, 1);
    assert_eq!(app.data_location, Some((0x1007, 1)));
    assert_eq!(app.tab, Tab::Hex);
    app.revision += 1;
    assert!(
        view.follow(&mut app, 0, Destination::Function(0x1000), &ctx)
            .is_err()
    );
    view.advance(&app, &ctx);
    assert!(matches!(view.stage, Stage::Idle));
    assert_eq!(app.workspace.active, 1);
}

#[test]
fn headless_dialog_blocks_tab_shortcuts_and_forgets_canceled_capture() {
    let (_dir, mut app) = programs();
    let ctx = egui::Context::default();
    theme::install(&ctx);
    app.run_action(Command::ComparePrograms, &ctx);
    assert!(app.comparing());
    crate::app::tests::test_ui(&ctx, egui::RawInput::default(), |ui| app.draw(ui));
    app.run_action(Command::NextProgram, &ctx);
    assert_eq!(app.workspace.active, 0);
    let mut dialog = std::mem::take(&mut app.workspace.comparison);
    dialog.start(&app).unwrap();
    assert!(dialog.busy());
    dialog.clear();
    dialog.advance(&app, &ctx);
    assert!(!dialog.busy());
    assert!(dialog.bound.is_none());
}
