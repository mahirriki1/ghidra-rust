//! Use genuine linked DWARF, independent type layouts and real worker sessions.
use super::*;
use ghidra_rust::{
    debug_info::{DebugFormat, recovery::Source},
    project::ProjectData,
    semantic::PrototypeSource,
    session::BinaryProtection,
    signatures::*,
    type_store::{Kind, sources::SourceKind},
};

fn debug_records(api: &mut Analyzer, word: u32) -> Option<String> {
    let Output::DebugTypes(page) = api
        .execute(Command::DebugTypes {
            source: Source::Embedded,
            selected: vec![],
            cursor: None,
            limit: None,
        })
        .unwrap()
    else {
        unreachable!()
    };
    let row = page
        .rows
        .iter()
        .find(|row| row.name == "RvGauge")
        .unwrap_or_else(|| panic!("No RvGauge in {page:?}"));
    assert_eq!(row.source.kind, SourceKind::Dwarf);
    let Kind::Struct(record) = &row.definition else {
        panic!("{row:?}")
    };
    assert_eq!(record.size, 3 * word);
    let offsets: Vec<_> = record
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.offset))
        .collect();
    assert_eq!(
        offsets,
        [("channel", 0), ("samples", word), ("bias", 2 * word)]
    );
    page.token
}

fn reopen(project: &Path, output: &Path, debug: bool) -> Analyzer {
    open(
        Input::Project {
            path: project.to_owned(),
            external_binary: None,
        },
        Options {
            use_debug_info: Some(debug),
            output_project: Some(output.to_owned()),
            allow_debug_type_imports: debug,
            ..Default::default()
        },
    )
}

fn save(mut api: Analyzer) {
    api.execute(Command::SaveProject { embed_binary: true })
        .unwrap();
}

fn bound_data(project: &Path, meta: &BinaryInfo) -> ProjectData {
    let mut loaded = ProjectData::load(project).unwrap();
    loaded.accept_opened(meta, None).unwrap();
    loaded.data.info.source_identity = meta.source_identity;
    loaded.data.info.path.clone_from(&meta.path);
    loaded.data
}

#[test]
#[ignore = "requires both compiler-generated RV32D and RV64D DWARF images"]
fn debug_state_changes_keep_notes_types_and_user_signatures() {
    for (name, word, base) in [
        ("dwarf32.elf", 4, SignatureBase::I32),
        ("dwarf64.elf", 8, SignatureBase::I64),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = |file| dir.path().join(file);
        let binary = fixture(name);
        let mut api = open(
            Input::Binary(binary.clone()),
            Options {
                use_debug_info: Some(false),
                output_project: Some(path("plain.grproj")),
                ..Default::default()
            },
        );
        let mut meta = info(&mut api);
        let file = std::fs::File::open(&binary).unwrap();
        meta.source_identity = ghidra_rust::model::FileIdentity::from_file(&file);
        meta.path = binary.to_str().unwrap().to_owned();
        let protection = BinaryProtection::open(&binary)
            .unwrap()
            .bind_snapshot(&meta)
            .unwrap();
        let at = |n| meta.functions.iter().find(|f| f.name == n).unwrap().address;
        let entry = at("adjust_tick");
        let fp = at("calibrate");
        assert_eq!(meta.entry, entry);
        assert_eq!(
            function(&mut api, entry).semantics.prototype_source,
            PrototypeSource::Inferred
        );
        save(api);

        let mut old = bound_data(&path("plain.grproj"), &meta);
        assert!(old.debug_state.is_empty() && old.decompiled.is_some());
        old.session.annotations.entry(entry).or_default().comment = "tick unit".into();
        old.save(&path("earlier.grproj"), &protection, true)
            .unwrap();
        // Previous linked RISC-V projects used the global fingerprint and
        // had no DWARF index even when the setting was enabled.
        {
            let db = rusqlite::Connection::open(path("earlier.grproj")).unwrap();
            let bytes: Vec<u8> = db
                .query_row("SELECT value FROM project_data WHERE key='body'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            body["engine"] = ghidra_rust::project::ENGINE_FINGERPRINT.into();
            body["use_debug_info"] = true.into();
            db.execute(
                "UPDATE project_data SET value=?1 WHERE key='body'",
                [serde_json::to_vec(&body).unwrap()],
            )
            .unwrap();
        }
        let mut api = reopen(&path("earlier.grproj"), &path("debug.grproj"), true);
        let Output::DebugInfo(index) = api
            .execute(Command::DebugInfo {
                start: 0,
                limit: None,
            })
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(index.format, Some(DebugFormat::Dwarf));
        assert!(index.prototypes >= 3, "{index:?}");
        let tick = function(&mut api, entry);
        assert_eq!(
            (tick.graph_origin, tick.decompiled_origin),
            (Origin::Saved, Origin::Computed)
        );
        assert_eq!(
            tick.semantics.prototype_source,
            PrototypeSource::DebugInfo,
            "{name}: {}",
            tick.text
        );
        assert!(tick.text.contains("tick") && tick.text.contains("correction"));
        exact_mapping(&tick);
        let token = debug_records(&mut api, word).unwrap();
        assert!(
            matches!(api.execute(Command::ImportDebugTypes {token}).unwrap(), Output::DebugTypesImported {changes} if changes > 0)
        );
        let float = function(&mut api, fp);
        assert_eq!(
            float.semantics.prototype_source,
            PrototypeSource::DebugInfo,
            "{name}: {}",
            float.text
        );
        for param in ["volts", "count", "drift"] {
            assert!(float.text.contains(param), "{}", float.text);
        }
        exact_mapping(&float);
        // The ninth argument is on the stack. Do not lock a partial list.
        assert_eq!(
            function(&mut api, at("ninth")).semantics.prototype_source,
            PrototypeSource::Inferred
        );
        save(api);
        let mut data = bound_data(&path("debug.grproj"), &meta);
        assert_eq!(data.session.annotations[&entry].comment, "tick unit");
        assert!(!data.debug_state.is_empty());
        let ty = SignatureType {
            base,
            pointer_depth: 0,
        };
        let mut manual = FunctionSignature {
            function: entry,
            engine: SIGNATURE_FINGERPRINT.into(),
            abi: current_abi(&meta).unwrap(),
            convention: CallingConvention::Riscv,
            arguments: ArgumentMode::Standard,
            type_context: String::new(),
            return_type: ty,
            parameters: ["analyst_clock", "analyst_adjustment"]
                .map(|n| SignatureParameter { name: n.into(), ty })
                .into(),
        };
        manual.bind_types(&data.types).unwrap();
        data.set_signature(entry, Some(manual.clone())).unwrap();
        data.save(&path("manual.grproj"), &protection, true)
            .unwrap();
        let mut with = reopen(&path("manual.grproj"), &path("with.grproj"), true);
        assert!(
            function(&mut with, entry)
                .text
                .contains("analyst_adjustment")
        );
        assert_eq!(
            function(&mut with, fp).semantics.prototype_source,
            PrototypeSource::DebugInfo
        );
        save(with);
        let mut without = reopen(&path("with.grproj"), &path("without.grproj"), false);
        let fresh = function(&mut without, fp);
        assert_eq!(fresh.graph_origin, Origin::Saved);
        assert_eq!(fresh.decompiled_origin, Origin::Computed);
        assert_eq!(fresh.semantics.prototype_source, PrototypeSource::Inferred);
        assert!(!fresh.text.contains("drift"), "{}", fresh.text);
        assert!(
            function(&mut without, entry)
                .text
                .contains("analyst_adjustment")
        );
        save(without);
        let restored = ProjectData::load(&path("without.grproj")).unwrap();
        assert!(!restored.data.use_debug_info && restored.data.debug_state.is_empty());
        assert_eq!(restored.data.session.signatures, [manual]);
        assert_eq!(
            restored.data.session.annotations[&entry].comment,
            "tick unit"
        );
        let gauge = restored
            .data
            .types
            .store()
            .records()
            .find(|r| r.name == "RvGauge")
            .unwrap();
        let source = &restored.data.types.provenance(gauge.id).unwrap().sources[0];
        assert_eq!(source.kind, SourceKind::Dwarf);
        assert_eq!(source.sha256, meta.sha256);
    }
}

// This parser operates on our own generated fixtures only. Find the exact
// compiler expression for the third parameter rather than pattern-matching
// unrelated bytes in the executable or a line-number table.
fn drift_register(bytes: &[u8]) -> usize {
    use gimli::{AttributeValue, Dwarf, EndianSlice, LittleEndian};
    use object::{Object, ObjectSection};
    let elf = object::File::parse(bytes).unwrap();
    let dwarf = Dwarf::load(|id| {
        let data = elf
            .section_by_name(id.name())
            .map(|s| s.data().unwrap())
            .unwrap_or_default();
        Ok::<_, gimli::Error>(EndianSlice::new(data, LittleEndian))
    })
    .unwrap();
    let file = EndianSlice::new(bytes, LittleEndian);
    let mut units = dwarf.units();
    while let Some(header) = units.next().unwrap() {
        let unit = dwarf.unit(header).unwrap();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs().unwrap() {
            if entry.tag() != gimli::DW_TAG_formal_parameter {
                continue;
            }
            let Some(attr) = entry.attr_value(gimli::DW_AT_name) else {
                continue;
            };
            if dwarf.attr_string(&unit, attr).unwrap().slice() != b"drift" {
                continue;
            }
            let loc = entry.attr_value(gimli::DW_AT_location).unwrap();
            let expr = match loc {
                AttributeValue::Exprloc(e) => e,
                _ => {
                    dwarf
                        .attr_locations(&unit, loc)
                        .unwrap()
                        .unwrap()
                        .next()
                        .unwrap()
                        .unwrap()
                        .data
                }
            };
            assert_eq!(expr.0.slice(), &[gimli::DW_OP_regx.0, 43]);
            return expr.0.offset_from(file);
        }
    }
    panic!("Missing RISC-V drift formal");
}

fn omit_formal_locations(bytes: &mut [u8]) {
    use gimli::{EndianSlice, LittleEndian, Reader};
    use object::{Object, ObjectSection};
    let elf = object::File::parse(&*bytes).unwrap();
    let section = elf.section_by_name(".debug_abbrev").unwrap();
    let mut input = EndianSlice::new(section.data().unwrap(), LittleEndian);
    let file = EndianSlice::new(bytes, LittleEndian);
    let mut offsets = Vec::new();
    while !input.is_empty() {
        if input.read_uleb128().unwrap() == 0 {
            continue;
        }
        let tag = input.read_uleb128().unwrap();
        input.read_u8().unwrap();
        loop {
            let at = input.offset_from(file);
            let name = input.read_uleb128().unwrap();
            let form = input.read_uleb128().unwrap();
            if (name, form) == (0, 0) {
                break;
            }
            assert_ne!(form, u64::from(gimli::DW_FORM_implicit_const.0));
            if tag == u64::from(gimli::DW_TAG_formal_parameter.0)
                && name == u64::from(gimli::DW_AT_location.0)
            {
                offsets.push(at);
            }
        }
    }
    assert!(!offsets.is_empty());
    for at in offsets {
        // Keep the same expression and field sizes but remove DW_AT_location
        // from all formal parameters. Other DIEs, including types, are intact.
        bytes[at] = gimli::DW_AT_segment.0 as u8;
    }
}

#[test]
#[ignore = "requires both compiler-generated RV32D and RV64D DWARF images"]
fn missing_compound_and_conflicting_locations_leave_prototypes_unlocked() {
    for (name, word) in [("dwarf32.elf", 4), ("dwarf64.elf", 8)] {
        let dir = tempfile::tempdir().unwrap();
        let original = std::fs::read(fixture(name)).unwrap();
        let at = drift_register(&original);
        for (description, replacement) in [
            ("missing", None),
            ("conflicting", Some([gimli::DW_OP_regx.0, 42])),
            (
                "compound",
                Some([gimli::DW_OP_lit0.0, gimli::DW_OP_stack_value.0]),
            ),
        ] {
            let mut bytes = original.clone();
            if let Some(expr) = replacement {
                bytes[at..at + 2].copy_from_slice(&expr);
            } else {
                omit_formal_locations(&mut bytes);
            }
            let path = dir.path().join(format!("{description}.elf"));
            std::fs::write(&path, bytes).unwrap();
            let mut api = open(Input::Binary(path), Options::default());
            let entry = info(&mut api)
                .functions
                .iter()
                .find(|f| f.name == "calibrate")
                .unwrap()
                .address;
            let result = function(&mut api, entry);
            assert_eq!(
                result.semantics.prototype_source,
                PrototypeSource::Inferred,
                "{name} {description}: {}",
                result.text
            );
            assert!(debug_records(&mut api, word).is_none());
        }
    }
}
