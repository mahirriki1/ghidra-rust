use super::*;
use crate::semantic::{LOCAL_FINGERPRINT, LocalStorage};
use crate::type_store::{
    Alignment, BuiltinId::*, Composite, Field, OpaqueTag, Packing, TypeRecord,
    history::ProjectTypes,
};
use sha2::{Digest, Sha256};

const ABI: Abi = Abi::X64Gcc;

fn local(function: u64, size: u32) -> LocalIdentity {
    LocalIdentity {
        function,
        engine: LOCAL_FINGERPRINT.into(),
        storage: LocalStorage::Stack,
        offset: (-8_i64) as u64,
        size,
        verification: "a".repeat(64),
    }
}

fn section(address: u64, size: u64, file_size: u64, executable: bool) -> SectionInfo {
    SectionInfo {
        arm_mode: None,
        name: "section".into(),
        address,
        size,
        file_offset: 0,
        file_size,
        executable,
    }
}

fn payload(project: &ProjectTypes) -> Arc<[u8]> {
    let bytes = project.assignment_bytes().expect("assigned snapshot");
    assert_eq!(
        project.assignment_digest(),
        format!("{:x}", Sha256::digest(&bytes))
    );
    assert_eq!(bytes.as_ref(), project.store().encode(ABI).unwrap());
    bytes
}

#[test]
fn assignment_history_keeps_semantic_identities_and_canonical_worker_bytes() {
    let mut project = ProjectTypes::default();
    assert!(project.assignment_bytes().is_none());
    assert!(project.assignment_digest().is_empty());
    let first = local(0x1000, 8);
    let reused = LocalIdentity {
        verification: "b".repeat(64),
        ..first.clone()
    };
    let pointer = Ty::pointer(Ty::builtin(UInt8));
    project
        .commit(ABI, |edit| {
            edit.set_local_type(first.clone(), Some(pointer.clone()))?;
            edit.set_local_type(reused.clone(), Some(Ty::builtin(UInt64)))?;
            edit.set_memory_type(0x8000, Some(pointer.clone()))
        })
        .unwrap();
    let original = project.clone();
    let original_bytes = payload(&original);
    assert!(
        !project.pristine(),
        "built-in assignments have no allocated type ids"
    );
    assert_eq!(project.store().local_types()[&first], pointer);
    assert_eq!(project.store().local_types()[&reused], Ty::builtin(UInt64));
    let (_, changed) = project
        .commit(ABI, |edit| {
            edit.set_local_type(first.clone(), Some(pointer.clone()))
        })
        .unwrap();
    assert!(!changed);
    assert!(project.same_snapshot(&original));
    assert!(Arc::ptr_eq(&original_bytes, &payload(&project)));
    project
        .commit(ABI, |edit| {
            edit.set_local_type(first.clone(), Some(Ty::builtin(Int64)))?;
            edit.set_local_type(reused.clone(), None)?;
            edit.set_memory_type(0x8000, Some(Ty::builtin(UInt8)))
        })
        .unwrap();
    assert_eq!(project.store().local_types().len(), 1);
    assert_eq!(project.store().local_types()[&first], Ty::builtin(Int64));
    assert!(project.store().memory_at(0x8001).is_none());
    let changed = payload(&project);
    assert_ne!(changed, original_bytes);
    assert!(project.undo(ABI).unwrap());
    assert_eq!(payload(&project), original_bytes);
    assert!(!project.same_snapshot(&original));
    assert!(project.redo(ABI).unwrap());
    assert_eq!(payload(&project), changed);
    project
        .commit(ABI, |edit| {
            edit.set_local_type(first.clone(), None)?;
            edit.set_memory_type(0x8000, None)
        })
        .unwrap();
    assert!(project.pristine());
    assert!(project.assignment_bytes().is_none());
    assert_eq!(project.assignment_digest(), "");
    assert!(project.undo(ABI).unwrap());
    assert_eq!(payload(&project), changed);
    let mut reordered: serde_json::Value = serde_json::from_slice(&original_bytes).unwrap();
    reordered["assignments"]["locals"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let loaded =
        ProjectTypes::loaded(&serde_json::to_vec_pretty(&reordered).unwrap(), ABI).unwrap();
    assert_eq!(payload(&loaded), original_bytes);
    assert!(!loaded.can_undo());
}

#[test]
fn width_and_overlap_revalidated_when_referenced_types_change() {
    let mut project = ProjectTypes::default();
    let variable = local(0x1000, 4);
    let ((element, alias), _) = project
        .commit(ABI, |edit| {
            let id = edit.insert(TypeRecord::new("Word", Kind::typedef(Ty::builtin(UInt32))))?;
            let alias = edit.insert(TypeRecord::new("Slot", Kind::typedef(Ty::user(id))))?;
            edit.set_local_type(variable.clone(), Some(Ty::user(alias)))?;
            edit.set_memory_type(0x8000, Some(Ty::array(Ty::user(alias), 2)))?;
            edit.set_memory_type(0x8008, Some(Ty::builtin(UInt32)))?;
            Ok((id, alias))
        })
        .unwrap();
    let snapshot = project.clone();
    let mut bigger = project.store().get(element).unwrap().clone();
    bigger.kind = Kind::typedef(Ty::builtin(UInt64));
    assert!(
        project
            .commit(ABI, |edit| edit.replace(bigger.clone()))
            .unwrap_err()
            .contains("storage")
    );
    assert!(
        project
            .commit(ABI, |edit| {
                edit.set_local_type(variable.clone(), None)?;
                edit.replace(bigger.clone())
            })
            .unwrap_err()
            .contains("overlap")
    );
    assert!(project.commit(ABI, |edit| edit.remove(alias)).is_err());
    assert!(project.same_snapshot(&snapshot));
    // The same resize is legal once all conflicts are removed together.
    project
        .commit(ABI, |edit| {
            edit.replace(bigger)?;
            edit.set_local_type(variable.clone(), None)?;
            edit.set_memory_type(0x8008, None)
        })
        .unwrap();
    assert_eq!(
        project.store().memory_at(0x800f),
        Some((0x8000, &Ty::array(Ty::user(alias), 2), 16))
    );
    assert!(project.store().memory_at(0x8010).is_none());
    assert_eq!(project.store().memory_preceding(0x8010).unwrap().0, 0x8000);
    assert!(project.store().memory_preceding(0x7fff).is_none());
    assert_eq!(snapshot.store().memory_at(0x8008).unwrap().0, 0x8008);
    assert!(project.undo(ABI).unwrap());
    assert_eq!(project.store().memory_at(0x8007).unwrap().2, 8);
    assert!(project.store().local_types().contains_key(&variable));
}

#[test]
fn indexed_placements_follow_aliases_and_arrays_skip_pointers_and_flexible_members() {
    let mut project = ProjectTypes::default();
    let ((id, flex), _) = project
        .commit(ABI, |edit| {
            let mut last = Field::new("last", Ty::builtin(UInt32));
            last.offset = 4;
            let record = Kind::Struct(Composite {
                packing: Packing::Disabled,
                alignment: Alignment::Explicit(4),
                size: 8,
                fields: vec![Field::new("first", Ty::builtin(UInt16)), last],
                align_floor: 1,
            });
            let id = edit.insert(TypeRecord::new("Record", record))?;
            let alias = edit.insert(TypeRecord::new(
                "Rows",
                Kind::typedef(Ty::array(Ty::user(id), 2)),
            ))?;
            edit.set_memory_type(0x8020, Some(Ty::array(Ty::user(alias), 3)))?;
            edit.set_memory_type(0x8000, Some(Ty::user(id)))?;
            let flex = edit.insert(TypeRecord::new(
                "Tail",
                Kind::Struct(Composite::packed(vec![
                    Field::new("tag", Ty::builtin(UInt8)),
                    Field::bitfield("", Ty::builtin(UInt32), 0),
                    Field::new("data", Ty::array(Ty::builtin(UInt8), 0)),
                ])),
            ))?;
            edit.set_memory_type(0x8050, Some(Ty::user(flex)))?;
            Ok((id, flex))
        })
        .unwrap();
    let store = project.store();
    assert_eq!(
        store.memory_at(0x8003).unwrap().0,
        0x8000,
        "internal padding"
    );
    assert_eq!(store.memory_at(0x804f).unwrap().2, 48);
    assert_eq!(
        store.memory_layout(id).unwrap().members[1].unwrap().offset,
        4
    );
    assert_eq!(store.memory_members(id).unwrap(), &[0, 1]);
    assert_eq!(store.memory_members(flex).unwrap(), &[0]);
    project
        .commit(ABI, |edit| {
            edit.set_memory_type(0x8000, None)?;
            edit.set_memory_type(0x8050, Some(Ty::pointer(Ty::user(flex))))
        })
        .unwrap();
    assert!(project.store().memory_layout(flex).is_none());
    assert_eq!(project.store().memory_members(id).unwrap(), &[0, 1]);
    assert!(project.store().validate(Abi::X86Gcc).is_err());
    let mut detached = project.store().clone();
    detached.remove(id);
    assert!(
        detached.memory_at(0x8020).is_none(),
        "no stale spans while editing"
    );
    assert!(detached.validate(ABI).is_err());
}

#[test]
fn object_type_and_address_limits_reject_unusable_assignments_atomically() {
    let mut project = ProjectTypes::default();
    let (forward, _) = project
        .commit(ABI, |edit| {
            edit.insert(TypeRecord::new("Pending", Kind::Opaque(OpaqueTag::Struct)))
        })
        .unwrap();
    let snapshot = project.clone();
    for ty in [
        Ty::user(forward),
        Ty::user(TypeId(12345)),
        Ty::pointer(Ty::user(TypeId(12345))),
        Ty::builtin(Void),
        Ty::array(Ty::builtin(UInt8), 0),
        Ty::array(Ty::builtin(UInt64), u32::MAX),
    ] {
        assert!(project.store().assignment_layout(ABI, &ty).is_err());
        assert!(
            project
                .commit(ABI, |edit| edit.set_memory_type(0x2000, Some(ty)))
                .is_err()
        );
    }
    let pointer = Ty::pointer(Ty::user(forward));
    assert_eq!(
        project
            .store()
            .assignment_layout(ABI, &pointer)
            .unwrap()
            .size,
        8
    );
    assert_eq!(
        project
            .store()
            .assignment_layout(Abi::X86Gcc, &pointer)
            .unwrap()
            .size,
        4
    );
    assert!(
        project
            .commit(ABI, |edit| edit
                .set_local_type(local(0x1000, 4), Some(pointer)))
            .is_err()
    );
    assert!(
        project
            .commit(ABI, |edit| edit
                .set_memory_type(u64::MAX - 2, Some(Ty::builtin(UInt32))))
            .is_err()
    );
    assert!(project.same_snapshot(&snapshot));
    // Rejection must dispose of invalid in-memory type trees iteratively.
    let mut deep = Ty::builtin(Int);
    for _ in 0..20_000 {
        deep = Ty::pointer(deep);
    }
    assert!(
        project
            .commit(ABI, |edit| edit
                .set_local_type(local(0x1000, 0), Some(deep)))
            .is_err()
    );
}

#[test]
fn applied_ranges_are_image_bound_and_local_keys_need_complete_aligned_code() {
    let mut project = ProjectTypes::default();
    let text = section(0x1000, 16, 10, true);
    let data = section(0x2000, 16, 4, false);
    let sections = [text.clone(), data.clone(), section(0x2010, 8, 0, false)];
    project
        .commit(Abi::Aarch64Windows, |edit| {
            edit.set_local_type(local(0x1004, 4), Some(Ty::builtin(UInt32)))?;
            edit.set_memory_type(0x2000, Some(Ty::builtin(UInt64)))?;
            edit.set_memory_type(0x2008, Some(Ty::builtin(UInt64)))?;
            edit.set_memory_type(0x2010, Some(Ty::builtin(UInt64)))
        })
        .unwrap();
    project
        .store()
        .validate_assignments("AArch64", &sections)
        .unwrap();
    assert!(
        project
            .store()
            .validate_assignments("unknown", &sections)
            .is_err()
    );
    for function in [0x1001, 0x1008, 0x100c, 0x2000, 0x5000] {
        let mut invalid = project.clone();
        invalid
            .commit(Abi::Aarch64Windows, |edit| {
                edit.set_local_type(local(function, 4), Some(Ty::builtin(UInt32)))
            })
            .unwrap();
        assert!(
            invalid
                .store()
                .validate_assignments("AArch64", &sections)
                .is_err(),
            "{function:#x}"
        );
    }
    for address in [0, 0x1000, 0x100a, 0x200f, 0x2011] {
        let mut invalid = ProjectTypes::default();
        invalid
            .commit(ABI, |edit| {
                edit.set_memory_type(address, Some(Ty::builtin(UInt64)))
            })
            .unwrap();
        assert!(
            invalid
                .store()
                .validate_assignments("x86-64", &sections)
                .is_err(),
            "{address:#x}"
        );
    }
    assert!(
        project
            .store()
            .validate_assignments("AArch64", &[data, text])
            .is_err()
    );
    let mut high = ProjectTypes::default();
    high.commit(Abi::X86Gcc, |edit| {
        edit.set_memory_type(0xffff_fffc, Some(Ty::builtin(UInt64)))
    })
    .unwrap();
    assert!(
        high.store()
            .validate_assignments("x86", &[section(0xffff_fffc, 8, 8, false)])
            .is_err()
    );
}

#[test]
fn codec_rejects_duplicate_malformed_and_misversioned_assignments() {
    use serde_json::{Value, json};
    let mut project = ProjectTypes::default();
    project
        .commit(ABI, |edit| {
            edit.set_local_type(local(0x1000, 4), Some(Ty::builtin(Int32)))?;
            edit.set_memory_type(0x8000, Some(Ty::builtin(UInt64)))
        })
        .unwrap();
    let bytes = payload(&project);
    let bad = |edit: fn(&mut Value)| {
        let mut value = serde_json::from_slice(&bytes).unwrap();
        edit(&mut value);
        assert!(
            TypeStore::decode(&serde_json::to_vec(&value).unwrap(), ABI).is_err(),
            "accepted invalid store {value}"
        );
    };
    bad(|v| v["version"] = 1.into());
    bad(|v| v["version"] = 3.into());
    bad(|v| v["assignments"] = Value::Null);
    bad(|v| {
        v.as_object_mut().unwrap().remove("assignments");
    });
    bad(|v| {
        v["assignments"].as_object_mut().unwrap().remove("locals");
    });
    bad(|v| v["assignments"] = json!({"locals":[],"memory":[]}));
    bad(|v| v["assignments"]["extra"] = true.into());
    bad(|v| v["assignments"]["locals"][0][0]["size"] = 8.into());
    bad(|v| v["assignments"]["locals"][0][0]["verification"] = "bad".into());
    bad(|v| v["assignments"]["locals"][0][0]["engine"] = "a".repeat(97).into());
    bad(|v| v["assignments"]["locals"][0][0]["storage"] = "unknown".into());
    bad(|v| v["assignments"]["locals"][0][1] = json!({"ref":{"user":99}}));
    bad(|v| v["assignments"]["memory"][0][0] = u64::MAX.into());
    bad(|v| v["assignments"]["memory"][0][1] = json!({"ref":{"builtin":"void"}}));
    bad(|v| {
        let values = v["assignments"]["memory"].as_array_mut().unwrap();
        values.push(values[0].clone());
    });
    bad(|v| {
        let values = v["assignments"]["locals"].as_array_mut().unwrap();
        values.push(values[0].clone());
    });
    bad(|v| {
        let values = v["assignments"]["memory"].as_array_mut().unwrap();
        let mut second = values[0].clone();
        second[0] = 0x8007.into();
        values.push(second);
    });
    let mut legacy: Value = serde_json::from_slice(&TypeStore::new().encode(ABI).unwrap()).unwrap();
    legacy["assignments"] = Value::Null;
    assert!(TypeStore::decode(&serde_json::to_vec(&legacy).unwrap(), ABI).is_err());
}

#[test]
fn assignment_counts_are_limited_per_function_and_globally_even_on_decode() {
    let mut project = ProjectTypes::default();
    let local_at = |i: usize| LocalIdentity {
        offset: (i * 4) as u64,
        ..local(0x1000 + (i / MAX_FUNCTION_LOCAL_TYPES) as u64, 4)
    };
    let extra = LocalIdentity {
        offset: u64::MAX - 100,
        ..local_at(0)
    };
    project
        .commit(ABI, |edit| {
            for i in 0..MAX_FUNCTION_LOCAL_TYPES {
                edit.set_local_type(local_at(i), Some(Ty::builtin(Int32)))?;
            }
            Ok(())
        })
        .unwrap();
    assert!(
        project
            .commit(ABI, |edit| edit
                .set_local_type(extra, Some(Ty::builtin(Int32))))
            .unwrap_err()
            .contains("exceeds")
    );
    project
        .commit(ABI, |edit| {
            for i in MAX_FUNCTION_LOCAL_TYPES..MAX_LOCAL_TYPES {
                edit.set_local_type(local_at(i), Some(Ty::builtin(Int32)))?;
            }
            for i in 0..MAX_MEMORY_TYPES {
                edit.set_memory_type(0x8000 + i as u64, Some(Ty::builtin(UInt8)))?;
            }
            // Replacing the same target at the cap is still valid.
            edit.set_memory_type(0x8000, Some(Ty::builtin(Char)))?;
            edit.set_local_type(local_at(0), Some(Ty::builtin(UInt32)))
        })
        .unwrap();
    assert!(
        project
            .commit(ABI, |edit| edit.set_local_type(
                local_at(MAX_LOCAL_TYPES),
                Some(Ty::builtin(Int32))
            ))
            .is_err()
    );
    assert!(
        project
            .commit(ABI, |edit| edit
                .set_memory_type(0x20000, Some(Ty::builtin(UInt8))))
            .is_err()
    );
    let bytes = payload(&project);
    TypeStore::decode(&bytes, ABI).unwrap();
    for field in ["locals", "memory"] {
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let entries = value["assignments"][field].as_array_mut().unwrap();
        entries.push(entries[0].clone());
        let err = TypeStore::decode(&serde_json::to_vec(&value).unwrap(), ABI).unwrap_err();
        assert!(err.contains("-element limit"), "{err}");
    }
}
