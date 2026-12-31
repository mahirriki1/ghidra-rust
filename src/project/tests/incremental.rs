use super::*;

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
