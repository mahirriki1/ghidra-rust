//! Combine the original MSVC DLL and PDB with a small synthetic DWARF 4
//! unit. Preserve every executable byte, section index, RVA and RSDS record.
//! Give the same exported function distinct parameter names in each format.
use super::*;
use ghidra_rust::{
    headless::{Analyzer, Command, Input, Options, Output},
    semantic::PrototypeSource,
};
use object::{Object, ObjectSection, pe};

#[rustfmt::skip]
const ABBREV: &[u8] = &[
    1, 0x11, 1, 0, 0, // compile unit
    2, 0x24, 0, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, // signed int
    3, 0x2e, 1, 0x11, 1, 3, 8, 0x49, 0x13, 0, 0, // subprogram
    4, 5, 0, 3, 8, 0x49, 0x13, 2, 0x18, 0, 0, // parameter
    5, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0, // structure
    6, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0, // member
    0,
];

fn dwarf(entry: u64) -> Vec<u8> {
    let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
    let int = (info.len() as u32).to_le_bytes();
    info.extend([2, 4, 5, 3]);
    info.extend(entry.to_le_bytes());
    info.extend(b"plus_weight\0");
    info.extend(int);
    for (name, register) in [("dwarf_count", 2), ("dwarf_factor", 1)] {
        info.push(4);
        info.extend(name.bytes());
        info.push(0);
        info.extend(int);
        info.extend([1, 0x50 + register]); // DW_OP_reg2 (RCX), DW_OP_reg1 (RDX)
    }
    // An unrelated type with the same spelling as the PDB's recursive Link.
    info.extend(b"\0\x05Link\0\x04\x06generation\0");
    info.extend(int);
    info.extend([0, 0, 0]);
    let size = (info.len() - 4) as u32;
    info[..4].copy_from_slice(&size.to_le_bytes());
    info
}

fn combined(path: &Path) -> (Vec<u8>, u64) {
    fn word(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }
    fn put(data: &mut [u8], at: usize, n: u32) {
        data[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    let mut bytes = std::fs::read(path).unwrap();
    let object = object::File::parse(bytes.as_slice()).unwrap();
    let entry = object
        .exports()
        .unwrap()
        .into_iter()
        .find(|e| e.name() == b"plus_weight")
        .unwrap()
        .address();
    let text = object.section_by_name(".text").unwrap();
    let section = text.index().0 as u16;
    let offset = u32::try_from(entry - text.address()).unwrap();
    assert!(u64::from(offset) < text.size());

    let nt = word(&bytes, 0x3c) as usize;
    let opt = nt + 24;
    assert_eq!(word(&bytes, nt + 12), 0, "expected no COFF table");
    let section_count = usize::from(u16::from_le_bytes(
        bytes[nt + 6..nt + 8].try_into().unwrap(),
    ));
    let headers = opt
        + usize::from(u16::from_le_bytes(
            bytes[nt + 20..nt + 22].try_into().unwrap(),
        ));
    assert!(headers + 40 * (section_count + 2) <= word(&bytes, opt + 60) as usize);
    let image_alignment = word(&bytes, opt + 32);
    let file_alignment = word(&bytes, opt + 36);
    let mut rva = word(&bytes, opt + 56);
    let mut initialized = word(&bytes, opt + 8);
    let mut names = vec![0; 4];
    let unit = dwarf(entry);
    for (i, (name, data)) in [(".debug_info", &unit[..]), (".debug_abbrev", ABBREV)]
        .into_iter()
        .enumerate()
    {
        let at = headers + 40 * (section_count + i);
        let label = format!("/{}", names.len());
        names.extend(name.bytes());
        names.push(0);
        bytes[at..at + 40].fill(0);
        bytes[at..at + label.len()].copy_from_slice(label.as_bytes());
        let raw = bytes.len() as u32;
        assert!(raw.is_multiple_of(file_alignment));
        let len = data.len() as u32;
        let size = len.next_multiple_of(file_alignment);
        put(&mut bytes, at + 8, len);
        put(&mut bytes, at + 12, rva);
        put(&mut bytes, at + 16, size);
        put(&mut bytes, at + 20, raw);
        put(
            &mut bytes,
            at + 36,
            pe::IMAGE_SCN_CNT_INITIALIZED_DATA
                | pe::IMAGE_SCN_MEM_READ
                | pe::IMAGE_SCN_MEM_DISCARDABLE,
        );
        bytes.extend(data);
        bytes.resize((raw + size) as usize, 0);
        rva += len.next_multiple_of(image_alignment);
        initialized += size;
    }
    bytes[nt + 6..nt + 8].copy_from_slice(&((section_count + 2) as u16).to_le_bytes());
    put(&mut bytes, opt + 8, initialized);
    put(&mut bytes, opt + 56, rva);

    // Name corroboration for the subprogram comes from a COFF function
    // symbol for this export, independent of either debug record.
    let symbols = bytes.len();
    put(&mut bytes, nt + 12, symbols as u32);
    put(&mut bytes, nt + 16, 1);
    bytes.resize(symbols + 18, 0);
    put(&mut bytes, symbols + 4, names.len() as u32);
    put(&mut bytes, symbols + 8, offset);
    bytes[symbols + 12..symbols + 14].copy_from_slice(&section.to_le_bytes());
    bytes[symbols + 14] = 0x20; // function
    bytes[symbols + 16] = pe::IMAGE_SYM_CLASS_EXTERNAL;
    names.extend(b"plus_weight\0");
    let size = names.len() as u32;
    put(&mut names, 0, size);
    bytes.extend(names);
    (bytes, entry)
}

#[test]
fn embedded_prototype_precedes_the_matching_pdb_and_both_sources_can_be_reviewed() {
    let Some(binary) = fixture("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = fixture("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let (mut bytes, entry) = combined(&binary);
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("mixed.dll");
    let output = dir.path().join("mixed.grproj");
    let analyze = |file: &Path| {
        Analyzer::open(
            Input::Binary(file.into()),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options {
                debug_info: Some(pdb.clone()),
                allow_debug_type_imports: true,
                output_project: Some(output.clone()),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let check = |analyzer: &mut Analyzer| {
        let Output::Function { analysis } = analyzer
            .execute(Command::Function {
                address: entry,
                refresh: true,
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            analysis.semantics.prototype_source,
            PrototypeSource::DebugInfo,
            "{}",
            analysis.text
        );
        assert!(
            analysis.text.contains("dwarf_count")
                && analysis.text.contains("dwarf_factor")
                && !analysis.text.contains("quantity"),
            "{}",
            analysis.text
        );
    };
    let names = |analyzer: &mut Analyzer| {
        let Output::DebugInfo(page) = analyzer
            .execute(Command::DebugInfo {
                start: 0,
                limit: None,
            })
            .unwrap()
        else {
            panic!()
        };
        page
    };
    let review = |source| Command::DebugTypes {
        source,
        selected: vec![],
        cursor: None,
        limit: None,
    };
    // A rejected PDB leaves the independent embedded evidence available.
    let rsds = bytes.windows(4).position(|w| w == b"RSDS").unwrap();
    bytes[rsds + 4] ^= 1;
    let mismatch = dir.path().join("mismatch.dll");
    std::fs::write(&mismatch, &bytes).unwrap();
    bytes[rsds + 4] ^= 1;
    {
        let mut analyzer = analyze(&mismatch);
        let info = names(&mut analyzer);
        assert_eq!(info.format, Some(DebugFormat::Dwarf));
        assert!(info.companion.is_none() && info.names.is_empty());
        assert!(analyzer.execute(review(Source::Companion)).is_err());
        check(&mut analyzer);
    }

    std::fs::write(&image, bytes).unwrap();
    let mut analyzer = analyze(&image);
    let info = names(&mut analyzer);
    assert_eq!(info.format, Some(DebugFormat::Pdb));
    assert!(
        info.names
            .iter()
            .any(|n| n.entry == entry && n.name == "plus_weight")
    );
    check(&mut analyzer);
    let mut imported = Vec::new();
    for (source, kind, decision) in [
        (Source::Embedded, SourceKind::Dwarf, Decision::Add),
        (Source::Companion, SourceKind::Pdb, Decision::Rename),
    ] {
        let Output::DebugTypes(page) = analyzer.execute(review(source)).unwrap() else {
            panic!()
        };
        let link = page.rows.iter().find(|r| r.name == "Link").unwrap();
        assert_eq!(link.source.kind, kind);
        assert_eq!(link.source.sha256, page.binding.source_sha256);
        assert_eq!(link.decision, decision);
        imported.push((link.local, link.source.clone()));
        analyzer
            .execute(Command::ImportDebugTypes {
                token: page.token.unwrap(),
            })
            .unwrap();
    }
    assert_ne!(imported[0].0, imported[1].0);
    assert_ne!(imported[0].1.sha256, imported[1].1.sha256);
    check(&mut analyzer);
    analyzer
        .execute(Command::SaveProject { embed_binary: true })
        .unwrap();
    drop(analyzer);
    let project = ProjectData::load(&output).unwrap();
    for ((id, source), expected) in imported.into_iter().zip([4, 24]) {
        let types = &project.data.types;
        assert_eq!(types.provenance(id).unwrap().sources, [source]);
        assert!(
            matches!(&types.store().get(id).unwrap().kind, Kind::Struct(c) if c.size == expected)
        );
    }
}
