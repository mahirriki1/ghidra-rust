use super::*;
use crate::app::tests::keyboard_app;
static RUN: AtomicBool = AtomicBool::new(false);

fn inspect(body: &str) -> Result<(Target, Preview), String> {
    let app = keyboard_app();
    let v = Binding::capture(&app, None).unwrap().target;
    let target = Target::new(app.info.as_ref().unwrap());
    let data = format!(
        r#"<PROGRAM SHA256="{}" IMAGE_BASE="2000"><PROCESSOR LANGUAGE_PROVIDER="x86:LE:64:default:gcc"/>{body}</PROGRAM>"#,
        target.hash
    );
    let Stage::Migrate(m) = mapping::inspect(data, &target, &v, &RUN)? else {
        panic!()
    };
    let Step::Map(p) = m.step else { panic!() };
    Ok((target, p))
}

const MAP: &str = r#"<MEMORY_MAP><MEMORY_SECTION NAME=".code" ORIGINAL_OFFSET="0" START_ADDR="2000" LENGTH="0x100" PERMISSIONS="rx"/></MEMORY_MAP>"#;

#[test]
fn negative_slide_preserves_whole_reference_groups_and_undo() {
    let (t,p)=inspect(&format!(r#"{MAP}
 <COMMENTS><COMMENT ADDRESS="2000" TYPE="plate">Review</COMMENT></COMMENTS>
 <FUNCTIONS><FUNCTION ENTRY_POINT="2040"><TAGS VALUE="done"/></FUNCTION></FUNCTIONS>
 <MARKUP>
 <MEMORY_REFERENCE ADDRESS="2000" TO_ADDRESS="2040" USER_DEFINED="y" OPERAND_INDEX="0x1" PRIMARY="y"/>
 <MEMORY_REFERENCE ADDRESS="2001" TO_ADDRESS="2040" USER_DEFINED="y" TYPE="DATA"/>
 <MEMORY_REFERENCE ADDRESS="2001" TO_ADDRESS="1" USER_DEFINED="y"/>
 <MEMORY_REFERENCE ADDRESS="2002" TO_ADDRESS="2040" USER_DEFINED="n"/>
 </MARKUP>"#)).unwrap();
    assert_eq!(p.delta, "-0x1000");
    let mut plan = p.build(&t, &RUN).unwrap();
    assert_eq!(plan.skips.values().sum::<usize>(), 2);
    let mut app = keyboard_app();
    let binding = Binding::capture(&app, None).unwrap();
    let mut review = Review::new(&app, binding, plan.notes.take().unwrap()).unwrap();
    review.select_additions();
    let batch = Batch::prepare(
        app.info.clone().unwrap(),
        app.session.clone().unwrap(),
        review.proposals(),
    )
    .unwrap();
    let ctx = egui::Context::default();
    let edit = app.swap_annotations(batch, &ctx);
    app.record_edit(edit);
    let notes = &app.session.as_ref().unwrap().annotations;
    assert_eq!(notes[&0x1000].region.as_ref().unwrap().length, 256);
    assert_eq!(notes[&0x1000].plate_comment, "Review");
    assert_eq!(notes[&0x1000].analyst_refs[0].to, 0x1040);
    assert_eq!(notes[&0x1040].marks.tags, ["done"]);
    assert!(!notes.contains_key(&0x1001));
    app.undo(&ctx);
    assert!(app.session.as_ref().unwrap().annotations.is_empty());
}

#[test]
fn reject_inconsistent_mappings_identity_and_overflow() {
    let (t, mut p) = inspect(MAP).unwrap();
    p.delta = "1".into();
    assert!(p.build(&t, &RUN).is_err());
    assert!(inspect(&format!("{MAP}{}", MAP.replace("2000", "2001"))).is_err());
    assert!(inspect(&MAP.replace("0x100", "18446744073709551616")).is_err());
    assert!(mapping::offset("--1").is_err());
    let v = Binding::capture(&keyboard_app(), None).unwrap().target;
    for xml in [
        r#"<PROGRAM SHA256="abcd"/>"#,
        r#"<PROGRAM COMPILER="windows"><PROCESSOR LANGUAGE_PROVIDER="x86:LE:64:default"/></PROGRAM>"#,
    ] {
        assert!(mapping::inspect(xml.into(), &t, &v, &RUN).is_err());
    }
    let (_, mut p) = inspect(
        r#"<COMMENTS><COMMENT ADDRESS="FFFFFFFFFFFFFFFF" TYPE="post">test</COMMENT></COMMENTS>"#,
    )
    .unwrap();
    p.delta = "+1".into();
    assert!(p.build(&t, &RUN).unwrap().notes.is_none());
    assert!(mapping::inspect("<PROGRAM/>".into(), &t, &v, &AtomicBool::new(true)).is_err());
}

#[test]
fn layout_checked_categories_recursive_pointer_array_enum_union_and_callback() {
    let body = r#"<DATATYPES>
 <STRUCTURE NAME="Cell" NAMESPACE="/My/Nodes" SIZE="16" ALIGN="8">
 <MEMBER NAME="next" DATATYPE="Cell *" DATATYPE_NAMESPACE="/My/Nodes" OFFSET="0" SIZE="8"/>
 <MEMBER NAME="words" DATATYPE="word[4]" OFFSET="8" SIZE="8"/></STRUCTURE>
 <ENUM NAME="Mode" SIZE="4"><ENUM_ENTRY NAME="Idle" VALUE="0x1"/></ENUM>
 <UNION NAME="Value" SIZE="4"><MEMBER NAME="mode" DATATYPE="Mode" OFFSET="0" SIZE="4"/><MEMBER NAME="index" DATATYPE="int" OFFSET="0" SIZE="4"/></UNION>
 <TYPE_DEF NAME="Payload" DATATYPE="Value"/>
 <FUNCTION_DEF NAME="Visit" CONVENTION="default"><RETURN_TYPE DATATYPE="int"/><PARAMETER ORDINAL="0" NAME="item" DATATYPE="Cell *" DATATYPE_NAMESPACE="/My/Nodes"/></FUNCTION_DEF>
 </DATATYPES>"#;
    let (t, p) = inspect(body).unwrap();
    let plan = p.build(&t, &RUN).unwrap();
    assert!(plan.catalog.is_some(), "{:?}", plan.skips);
    assert_eq!(plan.catalog.unwrap().store().len(), 5);
    for bad in [
        body.replace("SIZE=\"16\"", "SIZE=\"9\""),
        body.replace("word[4]", "word[3]"),
        body.replace("Value\"/>", "Missing\"/>"),
    ] {
        let (t, p) = inspect(&bad).unwrap();
        let result = p.build(&t, &RUN).unwrap();
        assert!(!result.skips.is_empty());
        assert!(result.catalog.is_none_or(|c| c.store().len() < 5));
    }
}

#[test]
#[ignore = "requires an original Ghidra 12.2 fixture, trusted local JDK and Ghidra"]
fn assisted_programs_agree_with_direct_export() {
    let dir = PathBuf::from(std::env::var_os("GHIDRA_RUST_MIGRATION_FIXTURE").unwrap());
    let reference = ghidra::read_xml(&dir.join("expected.xml")).unwrap();
    let mut app = keyboard_app();
    let info = app.info.as_mut().unwrap();
    info.format = "PE".into();
    info.sections[0].address = 0x140001000;
    info.sections[0].file_offset = 1024;
    info.sha256 = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(
            std::fs::read(std::env::var_os("GHIDRA_RUST_TEST_PE").unwrap()).unwrap()
        )
    );
    let target = Target::new(info);
    let v = Binding::capture(&app, None).unwrap().target;
    let Stage::Migrate(m) = mapping::inspect(reference.clone(), &target, &v, &RUN).unwrap() else {
        panic!()
    };
    let Step::Map(p) = m.step else { panic!() };
    assert_eq!(p.anchors, 1);
    let plan = p.build(&target, &RUN).unwrap();
    let catalog = plan
        .catalog
        .as_ref()
        .unwrap_or_else(|| panic!("{:?}", plan.skips));
    assert!(
        catalog.store().records().any(|r| r.name == "PacketInfo"),
        "{:?}",
        plan.skips
    );
    assert!(plan.notes.is_some());
    assert_eq!(plan.variables.len(), 2, "{:?}", plan.skips);
    let signature = variables::proposed(
        &app,
        0x140001000,
        &plan.variables[0].node,
        &plan.definitions,
    )
    .unwrap();
    assert_eq!(signature.parameters[0].name, "count");
    for (file, packed) in [("fixture.gpr", false), ("fixture.gzf", true)] {
        let project = bridge::Project::open(&dir.join(file), packed, &RUN).unwrap();
        let idx = if packed {
            None
        } else {
            Some(
                project
                    .names
                    .iter()
                    .position(|n| n.ends_with("sample.exe"))
                    .expect("Missing original sample.exe"),
            )
        };
        let data = ghidra::read_xml(&project.convert(idx, &RUN).unwrap()).unwrap();
        assert_eq!(data, reference);
    }
}

#[test]
fn stack_identity_requires_fresh_unique_storage_and_exact_width() {
    use crate::app::tests::{edit_semantics, semantic_app};
    let mut app = semantic_app();
    let mut n = Element::default();
    n.attrs.insert("OFFSET".into(), "ffffffffffffffe0".into());
    n.attrs.insert("SIZE".into(), "4".into());
    let l = crate::semantic::LocalVariable {
        identity: LocalIdentity {
            function: 0x1000,
            engine: crate::semantic::LOCAL_FINGERPRINT.into(),
            storage: crate::semantic::LocalStorage::Stack,
            offset: u64::MAX - 31,
            size: 4,
            verification: "a".repeat(64),
        },
        name: "temp".into(),
        signature_parameter: None,
    };
    edit_semantics(&mut app, |s| s.locals.push(l.clone()));
    assert!(variables::local(&app, 0x1000, &n).is_ok());
    app.saved_analysis = true;
    assert!(variables::local(&app, 0x1000, &n).is_err());
    app.saved_analysis = false;
    n.attrs.insert("SIZE".into(), "8".into());
    assert!(variables::local(&app, 0x1000, &n).is_err());
    n.attrs.insert("SIZE".into(), "4".into());
    edit_semantics(&mut app, |s| s.locals.push(l));
    assert!(variables::local(&app, 0x1000, &n).is_err());
}

#[test]
fn imported_name_requires_exact_transitive_definition_and_category() {
    use crate::type_store::history::ProjectTypes;
    let make = |field: &str| {
        let (t,p)=inspect(&format!(r#"<DATATYPES><TYPE_DEF NAME="Count" NAMESPACE="/Demo" DATATYPE="{field}"/><TYPE_DEF NAME="Total" NAMESPACE="/Demo" DATATYPE_NAMESPACE="/Demo" DATATYPE="Count"/></DATATYPES>"#)).unwrap();
        let plan = p.build(&t, &RUN).unwrap();
        let abi = t.abi.unwrap();
        let bytes = plan.catalog.unwrap().store().encode(abi).unwrap();
        (plan.definitions, ProjectTypes::loaded(&bytes, abi).unwrap())
    };
    let (mut defs, current) = make("int");
    let (_, other) = make("uint");
    defs.bind(&current);
    assert!(defs.base(&current, "/Demo", "Total").is_ok());
    assert!(defs.base(&current, "/Different", "Total").is_err());
    assert!(defs.base(&other, "/Demo", "Total").is_err());
    defs.bind(&other);
    assert!(defs.base(&other, "/Demo", "Total").is_err());
}
