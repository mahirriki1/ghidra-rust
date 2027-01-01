use super::*;

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn isolated_project_open_preserves_embedded_external_and_replacement_guards() {
    let dir = tempfile::tempdir().unwrap();
    let (data, guard) = sample(dir.path());
    let path = dir.path().join("selected.grproj");
    let exe = crate::app::test_worker().unwrap();
    let open = || ProjectWriter::load_with_executable(&path, &exe, None);
    for embedded in [false, true] {
        ProjectWriter::default()
            .save(&data, &path, &guard, embedded)
            .unwrap();
        let before = fs::read(&path).unwrap();
        let (project, writer) = open().unwrap();
        assert_eq!(project.binary.is_some(), embedded);
        assert_eq!(project.data.info.sha256, data.info.sha256);
        assert_eq!(project.data.session.annotations, data.session.annotations);
        assert!(
            ProjectWriter::load_with_executable(&path, &path.with_extension("missing"), None)
                .is_err()
        );
        let calls = std::cell::Cell::new(0);
        let cancel = || {
            calls.set(calls.get() + 1);
            calls.get() >= 7
        };
        assert!(
            ProjectWriter::load_with_executable(&path, &exe, Some(&cancel))
                .err()
                .unwrap()
                .contains("cancelled")
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE foreign_data(x)")
            .unwrap();
        let changed = fs::read(&path).unwrap();
        assert!(open().is_err());
        assert!(writer.save(&data, &path, &guard, embedded).is_err());
        assert_eq!(fs::read(&path).unwrap(), changed);
    }
}

#[test]
fn repeated_checkpoints_keep_only_current_records_and_verify_the_exact_source() {
    for embed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut data, protection) = sample(dir.path());
        let path = dir.path().join("progress.grproj");
        let writer = ProjectWriter::default();
        let first = writer.save(&data, &path, &protection, embed).unwrap();
        assert_eq!(first.reused, 0);
        data.session.annotations.get_mut(&0x1000).unwrap().comment = "now changed".into();
        let changed = writer
            .clone()
            .save(&data, &path, &protection, embed)
            .unwrap();
        assert_eq!(changed.written, 1);
        assert_eq!(changed.reused_image, embed);
        assert_eq!(changed.reused + 1, first.written);
        let project = ProjectData::load(&path).unwrap();
        assert_eq!(
            project.data.session.annotations[&0x1000].comment,
            "now changed"
        );
        assert_eq!(project.binary.is_some(), embed);
        data.clear_decompiled_results();
        let retired = writer.save(&data, &path, &protection, embed).unwrap();
        assert_eq!(retired.removed, 1);
        let project = ProjectData::load(&path).unwrap();
        assert!(project.data.decompiled.is_none() && project.data.mappings.is_empty());
        let clean = writer.save(&data, &path, &protection, embed).unwrap();
        assert_eq!((clean.written, clean.removed), (0, 0));
        let switched = writer.save(&data, &path, &protection, !embed).unwrap();
        assert_eq!(switched.reused, 0);
        assert_eq!(ProjectData::load(&path).unwrap().binary.is_some(), !embed);
    }
}

#[test]
fn record_deltas_preserve_exact_versions_when_an_extended_prototype_is_undone() {
    let dir = tempfile::tempdir().unwrap();
    let (original, guard) = sample(dir.path());
    let writer = ProjectWriter::default();
    let path = dir.path().join("versions.grproj");
    let version = || {
        Connection::open(&path)
            .unwrap()
            .pragma_query_value::<i64, _>(None, "user_version", |r| r.get(0))
            .unwrap()
    };
    writer.save(&original, &path, &guard, true).unwrap();
    assert_eq!(version(), 6);
    let mut edited = ProjectData::load(&path).unwrap().data;
    edited.info.source_identity = original.info.source_identity;
    super::prototypes::add(&mut edited);
    assert!(
        writer
            .save(&edited, &path, &guard, true)
            .unwrap()
            .reused_image
    );
    assert_eq!(version(), 9);
    super::prototypes::check(&ProjectData::load(&path).unwrap().data);
    let restored = writer.save(&original, &path, &guard, true).unwrap();
    assert_eq!(restored.removed, 2); // types and prototypes
    assert_eq!(version(), 6);
    let loaded = ProjectData::load(&path).unwrap();
    assert!(loaded.data.session.signatures.is_empty() && loaded.data.types.pristine());
    assert_eq!(loaded.data.decompiled, original.decompiled);
}

#[test]
fn cancelled_background_open_stops_during_snapshot_copy_before_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-a-database.grproj");
    File::create_new(&path)
        .unwrap()
        .set_len(3 * 1024 * 1024)
        .unwrap();
    let checked = std::cell::Cell::new(0);
    let cancelled = || {
        checked.set(checked.get() + 1);
        checked.get() > 2
    };
    let error = ProjectWriter::load_until(&path, Some(&cancelled))
        .err()
        .unwrap();
    assert!(error.contains("cancelled"), "{error}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert_eq!(fs::metadata(path).unwrap().len(), 3 * 1024 * 1024);
}

#[test]
fn opening_is_observed_but_only_locally_published_records_are_reused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample(dir.path());
    let path = dir.path().join("concurrent.grproj");
    data.save(&path, &protection, true).unwrap();
    let (_, writer) = ProjectWriter::load(&path).unwrap();
    let opened_identity = FileIdentity::from_file(&File::open(&path).unwrap()).unwrap();
    let (_, concurrent) = ProjectWriter::load(&path).unwrap();
    data.session.annotations.get_mut(&0x1000).unwrap().comment = "other tab".into();
    let first = writer.save(&data, &path, &protection, true).unwrap();
    assert_eq!(first.reused, 0);
    assert!(
        verify_written_database(&path, opened_identity)
            .unwrap_err()
            .contains("replaced")
    );
    data.session.annotations.get_mut(&0x1000).unwrap().comment = "my edit".into();
    assert!(
        concurrent
            .save(&data, &path, &protection, true)
            .unwrap_err()
            .contains("changed on disk")
    );
    assert_eq!(
        ProjectData::load(&path).unwrap().data.session.annotations[&0x1000].comment,
        "other tab"
    );
    let changed = writer.save(&data, &path, &protection, true).unwrap();
    assert!(changed.reused_image);
    assert_eq!(changed.written, 1);
}

#[test]
fn first_save_rejects_an_in_place_edit_with_the_original_timestamp_but_save_as_works() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample(dir.path());
    let path = dir.path().join("original.grproj");
    let other = dir.path().join("mine.grproj");
    data.save(&path, &protection, true).unwrap();
    let (_, writer) = ProjectWriter::load(&path).unwrap();
    let before = File::open(&path).unwrap();
    let identity = FileIdentity::from_file(&before).unwrap();
    let modified = before.metadata().unwrap().modified().unwrap();
    drop(before);

    let mut concurrent = fs::read(&path).unwrap();
    let at = concurrent
        .windows(b"saved note".len())
        .position(|s| s == b"saved note")
        .unwrap();
    concurrent[at..at + 10].copy_from_slice(b"other note");
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all(&concurrent).unwrap();
    file.sync_all().unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    drop(file);
    let after = File::open(&path).unwrap();
    assert_eq!(FileIdentity::from_file(&after), Some(identity));
    assert_eq!(after.metadata().unwrap().modified().unwrap(), modified);
    assert_eq!(after.metadata().unwrap().len(), concurrent.len() as u64);
    drop(after);
    assert_eq!(
        ProjectData::load(&path).unwrap().data.session.annotations[&0x1000].comment,
        "other note"
    );

    data.session.annotations.get_mut(&0x1000).unwrap().comment = "my new note".into();
    let error = writer.save(&data, &path, &protection, true).unwrap_err();
    assert!(error.contains("changed on disk"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), concurrent);
    let stats = writer.save(&data, &other, &protection, true).unwrap();
    assert_eq!(stats.reused, 0);
    assert_eq!(
        ProjectData::load(&other).unwrap().data.session.annotations[&0x1000].comment,
        "my new note"
    );
    assert_eq!(fs::read(&path).unwrap(), concurrent);
}

#[test]
fn renames_and_aliases_cannot_bypass_the_checkpoint_conflict_guard() {
    for replace in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (mut data, guard) = sample(dir.path());
        let path = dir.path().join("original.grproj");
        let alias = dir.path().join("alias.grproj");
        let writer = ProjectWriter::default();
        writer.save(&data, &path, &guard, true).unwrap();
        let (_, opened) = ProjectWriter::load(&path).unwrap();
        if replace {
            // Another writer publishes a replacement first. Both names now
            // lead to the replacement, which has a new identity.
            data.session.annotations.get_mut(&0x1000).unwrap().comment = "concurrent".into();
            data.save(&path, &guard, true).unwrap();
            fs::hard_link(&path, &alias).unwrap();
        } else {
            // The old name disappeared. The actual observed file changed.
            fs::rename(&path, &alias).unwrap();
            fs::write(&alias, b"other contents").unwrap();
        }
        let expected = fs::read(&alias).unwrap();
        data.session.annotations.get_mut(&0x1000).unwrap().comment = "stale".into();
        for saving in [&writer, &opened] {
            let error = saving.save(&data, &alias, &guard, true).unwrap_err();
            assert!(error.contains("changed on disk"), "{error}");
            assert_eq!(fs::read(&alias).unwrap(), expected);
        }
    }
}

#[test]
fn a_byte_identical_replacement_is_a_conflict_but_a_rename_preserves_the_basis() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, guard) = sample(dir.path());
    let path = dir.path().join("published.grproj");
    let renamed = dir.path().join("moved.grproj");
    let writer = ProjectWriter::default();
    writer.save(&data, &path, &guard, true).unwrap();
    fs::rename(&path, &renamed).unwrap();
    fs::copy(&renamed, &path).unwrap();

    data.session.annotations.get_mut(&0x1000).unwrap().comment = "edit".into();
    let error = writer.save(&data, &path, &guard, true).unwrap_err();
    assert!(error.contains("changed on disk"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), fs::read(&renamed).unwrap());

    let stats = writer.save(&data, &renamed, &guard, true).unwrap();
    assert!(stats.reused_image);
    assert_eq!(stats.written, 1);
    assert_eq!(
        ProjectData::load(&renamed)
            .unwrap()
            .data
            .session
            .annotations[&0x1000]
            .comment,
        "edit"
    );
}

#[test]
fn abrupt_exit_after_sync_keeps_the_last_published_project_and_annotations() {
    const CHILD: &str = "GHIDRA_RUST_TEST_CHECKPOINT_CRASH_PARENT";
    const STOP: i32 = 74;
    if let Some(root) = std::env::var_os(CHILD) {
        let dir = tempfile::tempdir_in(root).unwrap();
        let (mut data, protection) = sample(dir.path());
        let path = dir.path().join("original.grproj");
        let writer = ProjectWriter::default();
        data.session.annotations.get_mut(&0x1000).unwrap().comment = "published".into();
        writer.save(&data, &path, &protection, true).unwrap();
        data.session.annotations.get_mut(&0x1000).unwrap().comment = "staged".into();
        // This test process exits after verifying the complete staged SQLite
        // database, immediately before the final atomic replacement.
        crate::project::incremental::EXIT_AT_PUBLICATION.set(Some(STOP));
        writer.save(&data, &path, &protection, true).unwrap();
        panic!("test did not reach the interruption");
    }
    let root = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "project::tests::incremental::abrupt_exit_after_sync_keeps_the_last_published_project_and_annotations",
            "--test-threads=1",
        ])
        .env(CHILD, root.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(STOP));
    let dir = fs::read_dir(root.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let path = dir.join("original.grproj");
    let (published, _) = ProjectWriter::load(&path).unwrap();
    assert_eq!(
        published.data.session.annotations[&0x1000].comment,
        "published"
    );
    let pending = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path().join("snapshot")))
        .find(|p| p.is_file())
        .unwrap();
    let staged = ProjectData::load(&pending).unwrap();
    assert_eq!(staged.data.session.annotations[&0x1000].comment, "staged");
    assert_eq!(published.data.info.sha256, staged.data.info.sha256);
    assert_eq!(
        fs::read(dir.join("original.bin")).unwrap(),
        b"example binary"
    );
}

#[test]
fn interrupted_or_foreign_saves_do_not_advance_the_checkpoint_or_edit_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    let (mut data, protection) = sample(dir.path());
    let path = dir.path().join("recover.grproj");
    let writer = ProjectWriter::default();
    writer.save(&data, &path, &protection, true).unwrap();
    let saved = fs::read(&path).unwrap();
    let mut guards = crate::save_guards::Capture::default();
    guards.path(Some(&path));
    assert!(
        writer
            .save_with_guards(&data, &path, &protection, true, &guards.resolve().unwrap())
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), saved);
    data.selected_address = Some(u64::MAX);
    assert!(writer.save(&data, &path, &protection, true).is_err());
    assert_eq!(fs::read(&path).unwrap(), saved);
    data.selected_address = None;
    let edit = writer.save(&data, &path, &protection, true).unwrap();
    assert!(edit.reused_image);
    let mut tampered = fs::read(&path).unwrap();
    // Preserve the length and replace a byte in the previous binary.
    let position = tampered
        .windows(14)
        .position(|s| s == b"example binary")
        .unwrap();
    tampered[position] ^= 1;
    fs::write(&path, &tampered).unwrap();
    assert!(
        writer
            .save(&data, &path, &protection, true)
            .unwrap_err()
            .contains("changed on disk")
    );
    assert!(
        writer
            .save(&data, &path, &protection, false)
            .unwrap_err()
            .contains("changed on disk")
    );
    assert_eq!(fs::read(&path).unwrap(), tampered);
    let copy = dir.path().join("separate.grproj");
    assert_eq!(
        writer.save(&data, &copy, &protection, true).unwrap().reused,
        0
    );
    ProjectData::load(&copy).unwrap();
    let alias = dir.path().join("alias.grproj");
    fs::hard_link(protection.path(), &alias).unwrap();
    assert!(writer.save(&data, &alias, &protection, true).is_err());
    assert_eq!(fs::read(protection.path()).unwrap(), b"example binary");
}
