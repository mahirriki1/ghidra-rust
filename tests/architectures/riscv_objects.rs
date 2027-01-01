//! Cross-check relocation bytes with LLD, without executing either image.
use super::*;
use object::{Object, ObjectSection, ObjectSymbol, RelocationFlags, RelocationTarget, elf::*};

fn read(api: &mut Analyzer, address: u64, length: usize) -> Vec<u8> {
    let Output::Bytes { bytes, .. } = api.execute(Command::Bytes { address, length }).unwrap()
    else {
        unreachable!()
    };
    bytes
}

#[test]
#[ignore = "requires RV32D and RV64D object and linked fixture pairs"]
fn riscv_code_and_data_agree_with_lld_without_relaxation() {
    for width in [32, 64] {
        for family in ["abs", "pcrel"] {
            let dir = tempfile::tempdir().unwrap();
            let path = fixture(&format!("{family}-rv{width}.o"));
            let original = std::fs::read(&path).unwrap();
            let expected = std::fs::read(path.with_extension("elf")).unwrap();
            let input = object::File::parse(original.as_slice()).unwrap();
            let linked = object::File::parse(expected.as_slice()).unwrap();
            let project = dir.path().join("object.grproj");
            let mut api = open(
                Input::Binary(path.clone()),
                Options {
                    output_project: Some(project.clone()),
                    ..Default::default()
                },
            );
            let image = info(&mut api);
            assert_eq!(image.format, "ELF object");
            assert_eq!(image.architecture, format!("RISC-V {width}"));
            assert!(ghidra_rust::signatures::current_abi(&image).is_ok());
            for (name, address) in [(".text", 0x10000), (".data", 0x11000)] {
                let source = input.section_by_name(name).unwrap().data().unwrap();
                let reference = linked.section_by_name(name).unwrap();
                assert_eq!(reference.address(), address);
                let result = read(&mut api, address, source.len());
                assert_ne!(source, result);
                assert_eq!(result, reference.data().unwrap(), "{family} {width} {name}");
            }
            let symbol = |name: &str| linked.symbol_by_name(name).unwrap().address();
            let caller = symbol("read_channel");
            let leaf = symbol("adjust_channel");
            let high = symbol("distant_channel");
            for entry in [leaf, high, symbol("store_channel")] {
                exact_mapping(&function(&mut api, entry));
            }
            let code = function(&mut api, caller);
            exact_mapping(&code);
            let text = input.section_by_name(".text").unwrap();
            let (site, _) = text
                .relocations()
                .find(|(_, r)| {
                    matches!(
                        r.flags(),
                        RelocationFlags::Elf {
                            r_type: R_RISCV_CALL | R_RISCV_CALL_PLT
                        }
                    )
                })
                .unwrap();
            let transfer = site + 0x10000;
            let instructions: Vec<_> = code
                .view
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .collect();
            for pc in [transfer, transfer + 4] {
                assert!(
                    instructions
                        .iter()
                        .any(|i| i.address == pc && i.bytes.len() == 4)
                );
            }
            // A JALR is an indirect transfer. The local pair proves what
            // the linker writes. A jump directly to the JALR could bypass
            // AUIPC, so do not invent a global direct-call target.
            assert!(
                code.view
                    .calls
                    .iter()
                    .any(|c| c.address == transfer + 4 && c.target.is_none()),
                "{:?}",
                code.view.calls
            );
            let pointer_bytes = width / 8;
            assert_eq!(
                read(&mut api, symbol("adjustment"), pointer_bytes),
                leaf.to_le_bytes()[..pointer_bytes]
            );
            assert_eq!(
                read(&mut api, symbol("distant"), pointer_bytes),
                0x11804u64.to_le_bytes()[..pointer_bytes]
            );
            let Output::Discovery { snapshot, .. } = api.execute(Command::Discover {}).unwrap()
            else {
                unreachable!()
            };
            assert!(
                snapshot
                    .report
                    .data
                    .as_ref()
                    .unwrap()
                    .references
                    .iter()
                    .any(|r| r.function == caller && r.target == 0x11004),
                "{family} {width}: {:?}",
                snapshot.report.data
            );
            round_trip(api, project, caller, (width == 32).then(|| path.clone()));
            assert_eq!(std::fs::read(path).unwrap(), original);

            // The second half of a CALL relocation must be JALR using the
            // first instruction's destination register.
            for delta in [0, 4] {
                let mut broken = original.clone();
                let at = text.file_range().unwrap().0 as usize + site as usize + delta;
                broken[at..at + 4].copy_from_slice(&0x13u32.to_le_bytes());
                let path = dir.path().join(format!("missing-{delta}.o"));
                std::fs::write(&path, broken).unwrap();
                let err = Analyzer::open(
                    Input::Binary(path),
                    Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
                    Options::default(),
                )
                .err()
                .expect("invalid CALL pair admitted");
                assert!(
                    err.message.contains("RISC-V instruction relocation"),
                    "{err}"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires RISC-V objects with alignment padding"]
fn alignment_relocations_cannot_silently_shift_instruction_sites() {
    for width in [32, 64] {
        let path = fixture(&format!("aligned-rv{width}.o"));
        let source = std::fs::read(&path).unwrap();
        let obj = object::File::parse(source.as_slice()).unwrap();
        assert!(
            obj.section_by_name(".text")
                .unwrap()
                .relocations()
                .any(|(_, r)| {
                    matches!(
                        r.flags(),
                        RelocationFlags::Elf {
                            r_type: R_RISCV_ALIGN
                        }
                    )
                })
        );
        let error = Analyzer::open(
            Input::Binary(path),
            Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
            Options::default(),
        )
        .err()
        .expect("alignment relocation ignored");
        assert!(
            error.message.contains("Unsupported object relocation"),
            "{error}"
        );
    }
}

#[test]
#[ignore = "requires RISC-V objects with paired PC-relative relocations"]
fn pc_relative_low_fields_require_a_local_unmodified_high_label() {
    for width in [32, 64] {
        let path = fixture(&format!("pcrel-rv{width}.o"));
        let original = std::fs::read(path).unwrap();
        let file = object::File::parse(original.as_slice()).unwrap();
        let table = file.section_by_name(".rela.text").unwrap();
        let step = width / 8;
        // A little-endian RELA record has offset, r_info, then addend.
        // In both ELF classes the low byte of r_info holds these types.
        let row = table
            .data()
            .unwrap()
            .chunks_exact(3 * step)
            .position(|r| u32::from(r[step]) == R_RISCV_PCREL_LO12_I)
            .unwrap();
        let at = table.file_range().unwrap().0 as usize + 3 * step * row;
        let data_symbol = file.symbol_by_name("channels").unwrap().index().0;
        let dir = tempfile::tempdir().unwrap();
        for (case, expected) in [
            ("addend", "cannot add to its label"),
            ("section", "crosses a section boundary"),
        ] {
            let mut changed = original.clone();
            if case == "addend" {
                changed[at + 2 * step] = 1;
            } else {
                let symbol_at = at + step + if width == 32 { 1 } else { 4 };
                let end = at + 2 * step;
                changed[symbol_at..end]
                    .copy_from_slice(&data_symbol.to_le_bytes()[..end - symbol_at]);
            }
            let path = dir.path().join(format!("{case}.o"));
            std::fs::write(&path, changed).unwrap();
            let error = Analyzer::open(
                Input::Binary(path),
                Path::new(env!("CARGO_BIN_EXE_ghidra-rust")),
                Options::default(),
            )
            .err()
            .expect("invalid PC-relative label accepted");
            assert!(error.message.contains(expected), "{error}");
        }
    }
}

#[test]
#[ignore = "requires the RISC-V object fixtures with an undefined external symbol"]
fn unresolved_riscv_calls_remove_the_full_instruction_pair() {
    for width in [32, 64] {
        let path = fixture(&format!("unresolved-rv{width}.o"));
        let source = std::fs::read(&path).unwrap();
        let obj = object::File::parse(source.as_slice()).unwrap();
        let mut api = open(Input::Binary(path), Options::default());
        let image = info(&mut api);
        let mut seen = 0;
        for section in obj.sections() {
            for (offset, reloc) in section.relocations() {
                if !matches!(
                    reloc.flags(),
                    RelocationFlags::Elf {
                        r_type: R_RISCV_CALL | R_RISCV_CALL_PLT
                    }
                ) {
                    continue;
                }
                let RelocationTarget::Symbol(index) = reloc.target() else {
                    unreachable!()
                };
                if obj.symbol_by_index(index).unwrap().name().unwrap() != "other_reading" {
                    continue;
                }
                seen += 1;
                let file = section.file_range().unwrap().0 + offset;
                for index in 0..8 {
                    assert!(!image.sections.iter().any(|s| {
                        (s.file_offset..s.file_offset + s.file_size).contains(&(file + index))
                    }));
                }
            }
        }
        assert_eq!(seen, 1);
        assert!(image.warnings.iter().any(|s| s.contains("1 unresolved")));
    }
}
