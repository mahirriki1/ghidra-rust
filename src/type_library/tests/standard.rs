use super::*;

// Compare independently generated native Windows bindings to the shipped
// declarations. Check padding-sensitive offsets as well as complete sizes.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn windows_models_match_native_bindings() {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME, UNICODE_STRING},
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_STANDARD_INFO,
            WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAA, WIN32_FIND_DATAW,
        },
        System::{
            Diagnostics::{
                Debug::{
                    CREATE_PROCESS_DEBUG_INFO, CREATE_THREAD_DEBUG_INFO, DEBUG_EVENT,
                    EXCEPTION_POINTERS, EXCEPTION_RECORD, IMAGE_COR20_HEADER, IMAGE_DATA_DIRECTORY,
                    IMAGE_DEBUG_DIRECTORY, IMAGE_FILE_HEADER, IMAGE_NT_HEADERS32,
                    IMAGE_NT_HEADERS64, IMAGE_OPTIONAL_HEADER32, IMAGE_OPTIONAL_HEADER64,
                    IMAGE_SECTION_HEADER, LOAD_DLL_DEBUG_INFO, OUTPUT_DEBUG_STRING_INFO,
                    WOW64_CONTEXT, WOW64_FLOATING_SAVE_AREA,
                },
                ToolHelp::{MODULEENTRY32W, PROCESSENTRY32W, THREADENTRY32},
            },
            IO::{IO_STATUS_BLOCK, OVERLAPPED},
            Memory::MEMORY_BASIC_INFORMATION,
            SystemInformation::{MEMORYSTATUSEX, OSVERSIONINFOEXW, OSVERSIONINFOW, SYSTEM_INFO},
            Threading::{PROCESS_INFORMATION, STARTUPINFOA, STARTUPINFOW},
            WindowsProgramming::{
                IMAGE_DELAYLOAD_DESCRIPTOR, IMAGE_THUNK_DATA32, IMAGE_THUNK_DATA64,
            },
        },
        UI::WindowsAndMessaging::MSG,
    };
    let abi = Abi::X64Windows;
    let windows = Standard::Windows.catalog(abi).unwrap();
    let store = windows.store();
    let mut layouts = store.layouts(abi);
    macro_rules! check {
        ($name:ident, $($member:ident),+) => {{
            let record = record(store, stringify!($name));
            let Kind::Struct(composite) = &record.kind else { panic!("expected struct {}", record.name) };
            let layout = layouts.record(TypeRef::User(record.id)).unwrap();
            assert_eq!(layout.layout.size as usize, size_of::<$name>(), "{}", record.name);
            assert_eq!(layout.layout.align as usize, align_of::<$name>(), "{}", record.name);
            $(
                let index = composite.fields.iter().position(|f| f.name == stringify!($member)).unwrap();
                assert_eq!(layout.members[index].unwrap().offset as usize,
                    std::mem::offset_of!($name, $member), "{}.{}", record.name, stringify!($member));
            )+
        }};
    }
    check!(FILETIME, dwHighDateTime);
    check!(SYSTEMTIME, wMilliseconds);
    check!(UNICODE_STRING, Buffer);
    check!(SECURITY_ATTRIBUTES, lpSecurityDescriptor, bInheritHandle);
    check!(
        WIN32_FIND_DATAW,
        ftCreationTime,
        cFileName,
        cAlternateFileName
    );
    check!(IO_STATUS_BLOCK, Information);
    check!(OVERLAPPED, InternalHigh, hEvent);
    check!(PROCESS_INFORMATION, dwProcessId);
    check!(STARTUPINFOW, lpReserved, lpReserved2, hStdInput, hStdError);
    check!(MSG, wParam, pt);
    check!(STARTUPINFOA, lpDesktop, lpReserved2, hStdError);
    check!(
        PROCESSENTRY32W,
        th32DefaultHeapID,
        th32ParentProcessID,
        szExeFile
    );
    check!(THREADENTRY32, th32OwnerProcessID, tpBasePri, dwFlags);
    check!(MODULEENTRY32W, modBaseAddr, hModule, szModule, szExePath);
    check!(
        SYSTEM_INFO,
        lpMinimumApplicationAddress,
        dwActiveProcessorMask,
        wProcessorRevision
    );
    check!(MEMORYSTATUSEX, ullTotalPhys, ullAvailExtendedVirtual);
    check!(MEMORY_BASIC_INFORMATION, PartitionId, RegionSize, Type);
    check!(OSVERSIONINFOW, szCSDVersion);
    check!(
        OSVERSIONINFOEXW,
        szCSDVersion,
        wServicePackMajor,
        wProductType
    );
    check!(WIN32_FIND_DATAA, cFileName, cAlternateFileName);
    check!(WIN32_FILE_ATTRIBUTE_DATA, nFileSizeLow);
    check!(BY_HANDLE_FILE_INFORMATION, ftCreationTime, nFileIndexHigh);
    check!(FILE_BASIC_INFO, ChangeTime, FileAttributes);
    check!(FILE_STANDARD_INFO, NumberOfLinks, DeletePending, Directory);
    check!(
        EXCEPTION_RECORD,
        ExceptionRecord,
        ExceptionAddress,
        ExceptionInformation
    );
    check!(EXCEPTION_POINTERS, ContextRecord);
    check!(WOW64_CONTEXT, FloatSave, Eip, Esp, ExtendedRegisters);
    check!(WOW64_FLOATING_SAVE_AREA, RegisterArea, Cr0NpxState);
    check!(
        CREATE_PROCESS_DEBUG_INFO,
        lpBaseOfImage,
        lpStartAddress,
        fUnicode
    );
    check!(CREATE_THREAD_DEBUG_INFO, lpStartAddress);
    check!(LOAD_DLL_DEBUG_INFO, lpBaseOfDll, lpImageName, fUnicode);
    check!(OUTPUT_DEBUG_STRING_INFO, nDebugStringLength);
    check!(DEBUG_EVENT, dwThreadId, u);
    check!(IMAGE_DATA_DIRECTORY, Size);
    check!(IMAGE_DEBUG_DIRECTORY, Type, PointerToRawData);
    check!(IMAGE_FILE_HEADER, TimeDateStamp, Characteristics);
    check!(
        IMAGE_OPTIONAL_HEADER32,
        BaseOfData,
        ImageBase,
        SizeOfStackCommit,
        DataDirectory
    );
    check!(
        IMAGE_OPTIONAL_HEADER64,
        ImageBase,
        SizeOfStackCommit,
        DataDirectory
    );
    check!(IMAGE_NT_HEADERS32, OptionalHeader);
    check!(IMAGE_NT_HEADERS64, OptionalHeader);
    check!(IMAGE_SECTION_HEADER, PointerToRawData, Characteristics);
    check!(IMAGE_THUNK_DATA32, u1);
    check!(IMAGE_THUNK_DATA64, u1);
    check!(
        IMAGE_DELAYLOAD_DESCRIPTOR,
        Attributes,
        ImportAddressTableRVA,
        TimeDateStamp
    );
    check!(
        IMAGE_COR20_HEADER,
        MajorRuntimeVersion,
        MetaData,
        Resources,
        ManagedNativeHeader
    );
}

// Field offsets and explicit SIMD alignment from the compile-only SDK
// assertions in tests/fixtures/windows_context.cpp. Generated Rust bindings
// alone do not preserve the C declaration's explicit 16-byte alignment.
#[test]
fn windows_register_snapshots_use_the_images_architecture() {
    for abi in [Abi::X86Windows, Abi::X64Windows, Abi::Aarch64Windows] {
        let catalog = Standard::Windows.catalog(abi).unwrap();
        let mut options = catalog.all(ROOT);
        options.selected = ["EXCEPTION_POINTERS", "PWOW64_CONTEXT"]
            .map(|name| id(catalog.store(), name))
            .into();
        let project = ProjectTypes::default();
        let preview = catalog.preview(&project, abi, &options).unwrap();
        let store = preview.result().store();
        let mut layouts = store.layouts(abi);
        let mut check = |name: &str, size, align, offsets: &[(&str, u32)]| {
            let item = record(store, name);
            let Kind::Struct(c) = &item.kind else {
                panic!("{abi:?} expected a structure for {name}")
            };
            let result = layouts.record(TypeRef::User(item.id)).unwrap();
            assert_eq!(result.layout, Layout { size, align }, "{abi:?} {name}");
            for &(member, expected) in offsets {
                let index = c.fields.iter().position(|f| f.name == member).unwrap();
                assert_eq!(
                    result.members[index].unwrap().offset,
                    expected,
                    "{abi:?} {name}.{member}"
                );
            }
        };
        let x86 = [
            ("FloatSave", 28),
            ("Eax", 176),
            ("Eip", 184),
            ("Esp", 196),
            ("ExtendedRegisters", 204),
        ];
        if abi == Abi::X86Windows {
            check("CONTEXT", 716, 4, &x86);
            check("FLOATING_SAVE_AREA", 112, 4, &[("RegisterArea", 28)]);
        } else {
            check("WOW64_CONTEXT", 716, 4, &x86);
        }
        match abi {
            Abi::X64Windows => {
                check(
                    "CONTEXT",
                    1232,
                    16,
                    &[
                        ("ContextFlags", 48),
                        ("Rsp", 152),
                        ("Rip", 248),
                        ("FltSave", 256),
                        ("VectorRegister", 768),
                        ("LastExceptionFromRip", 1224),
                    ],
                );
                check("XSAVE_FORMAT", 512, 16, &[("XmmRegisters", 160)]);
                check("M128A", 16, 16, &[("High", 8)]);
            }
            Abi::Aarch64Windows => {
                check(
                    "CONTEXT",
                    912,
                    16,
                    &[
                        ("X", 8),
                        ("Sp", 256),
                        ("Pc", 264),
                        ("V", 272),
                        ("Fpcr", 784),
                        ("Bvr", 824),
                        ("Wvr", 896),
                    ],
                );
                assert_eq!(
                    layout(store, "ARM64_NT_NEON128", abi),
                    Layout { size: 16, align: 8 }
                );
            }
            _ => {}
        }
        assert_eq!(
            layout(store, "WOW64_CONTEXT", abi),
            Layout {
                size: 716,
                align: 4
            }
        );
    }
}

#[test]
fn pe_directories_use_disk_widths_and_the_selected_programs_callback_abi() {
    use object::pe;
    use std::mem::offset_of;
    for abi in [Abi::X86Windows, Abi::X64Windows, Abi::Aarch64Windows] {
        let catalog = Standard::Windows.catalog(abi).unwrap();
        let store = catalog.store();
        let mut layouts = store.layouts(abi);
        // The object reader stores unaligned words. Compare the file offsets
        // and lengths only. The C layouts also carry ABI-specific alignment.
        macro_rules! position {
            ($name:literal, $index:literal, $disk:ident, $field:ident) => {{
                let layout = layouts.record(TypeRef::User(id(store, $name))).unwrap();
                assert_eq!(layout.layout.size as usize, size_of::<pe::$disk>(), $name);
                assert_eq!(
                    layout.members[$index].unwrap().offset as usize,
                    offset_of!(pe::$disk, $field),
                    $name
                );
            }};
        }
        position!(
            "IMAGE_TLS_DIRECTORY32",
            3,
            ImageTlsDirectory32,
            address_of_call_backs
        );
        position!(
            "IMAGE_TLS_DIRECTORY64",
            3,
            ImageTlsDirectory64,
            address_of_call_backs
        );
        position!(
            "IMAGE_BOUND_IMPORT_DESCRIPTOR",
            2,
            ImageBoundImportDescriptor,
            number_of_module_forwarder_refs
        );
        position!(
            "IMAGE_BOUND_FORWARDER_REF",
            1,
            ImageBoundForwarderRef,
            offset_module_name
        );
        position!(
            "IMAGE_RESOURCE_DIRECTORY",
            5,
            ImageResourceDirectory,
            number_of_id_entries
        );
        position!(
            "IMAGE_RESOURCE_DIRECTORY_ENTRY",
            1,
            ImageResourceDirectoryEntry,
            offset_to_data_or_directory
        );
        position!(
            "IMAGE_RESOURCE_DATA_ENTRY",
            2,
            ImageResourceDataEntry,
            code_page
        );
        let import = layouts
            .record(TypeRef::User(id(store, "IMAGE_IMPORT_BY_NAME")))
            .unwrap();
        assert_eq!(
            import.members[1].unwrap().offset as usize,
            size_of::<pe::ImageImportByName>()
        );
        assert_eq!(layout(store, "IMAGE_TLS_DIRECTORY64", abi).align, 4);
        assert_eq!(layout(store, "IMAGE_THUNK_DATA64", abi).align, 8);
        let tls = callback(store, "PIMAGE_TLS_CALLBACK");
        assert_eq!(tls.params.len(), 3);
        assert_eq!(
            tls.convention,
            if abi == Abi::X86Windows {
                Convention::Stdcall
            } else {
                Convention::Default
            }
        );
    }
}

#[test]
fn collections_roundtrip_for_supported_abis_and_report_platform_mismatches() {
    for abi in Abi::ALL {
        let ptr = abi.organization().pointer_size();
        let sets = match abi {
            Abi::X86Gcc | Abi::X64Gcc | Abi::Aarch64Default | Abi::Riscv32D | Abi::Riscv64D => {
                vec![Standard::Linux, Standard::Elf]
            }
            Abi::X86Darwin | Abi::X64Darwin | Abi::Aarch64Apple => vec![Standard::MachO],
            Abi::X86Windows | Abi::X64Windows | Abi::Aarch64Windows => vec![Standard::Windows],
        };
        let mut project = ProjectTypes::default();
        for set in Standard::ALL {
            if set != Standard::CommonC && !sets.contains(&set) {
                assert!(set.catalog(abi).unwrap_err().contains("ABI mismatch"));
                continue;
            }
            let catalog = set
                .catalog(abi)
                .unwrap_or_else(|e| panic!("{abi:?} {set:?} {e}"));
            for id in catalog.ids() {
                let source = &catalog.provenance(id).unwrap().sources[0];
                assert_eq!(source.kind, SourceKind::Standard);
                assert_eq!(source.version.as_deref(), Some(set.release()));
            }
            project = catalog
                .preview(&project, abi, &catalog.all(ROOT))
                .unwrap()
                .after;
            assert_eq!(
                catalog
                    .preview(&project, abi, &catalog.all(ROOT))
                    .unwrap()
                    .changes(),
                0
            );
        }
        let store = project.store();
        let size = |name| layout(store, name, abi).size;
        assert_eq!(size("size_t"), ptr);
        assert_eq!(size("CCompare"), ptr);
        assert_eq!(callback(store, "CCompare").params.len(), 2);
        assert_eq!(size("ldiv_t"), 2 * abi.organization().long_size());
        assert!(matches!(record(store, "FILE").kind, Kind::Opaque(_)));
        for set in sets {
            match set {
                Standard::Linux => {
                    assert_eq!(size("time_t"), ptr);
                    assert_eq!(size("timespec"), 2 * ptr);
                    assert_eq!(size("sockaddr_in"), 16);
                    assert_eq!(size("sockaddr_in6"), 28);
                    assert_eq!(size("msghdr"), 7 * ptr);
                }
                Standard::Elf => {
                    for (name, bytes) in [
                        ("Elf32_Ehdr", 52),
                        ("Elf64_Ehdr", 64),
                        ("Elf32_Phdr", 32),
                        ("Elf64_Phdr", 56),
                        ("Elf32_Shdr", 40),
                        ("Elf64_Shdr", 64),
                        ("Elf32_Sym", 16),
                        ("Elf64_Sym", 24),
                    ] {
                        assert_eq!(size(name), bytes, "{abi:?} {name}");
                    }
                }
                Standard::MachO => {
                    assert_eq!(size("mach_header"), 28);
                    assert_eq!(size("mach_header_64"), 32);
                    assert_eq!(size("segment_command_64"), 72);
                    assert_eq!(size("section_64"), 80);
                    assert_eq!(size("nlist_64"), 16);
                }
                Standard::Windows => {
                    for (name, x86, wide) in [
                        ("WCHAR", 2, 2),
                        ("LONG", 4, 4),
                        ("HANDLE", 4, 8),
                        ("LARGE_INTEGER", 8, 8),
                        ("GUID", 16, 16),
                        ("FILETIME", 8, 8),
                        ("SYSTEMTIME", 16, 16),
                        ("OVERLAPPED", 20, 32),
                        ("PROCESS_INFORMATION", 16, 24),
                        ("STARTUPINFOW", 68, 104),
                        ("UNICODE_STRING", 8, 16),
                        ("WNDCLASSEXW", 48, 80),
                        ("WIN32_FIND_DATAW", 592, 592),
                        ("MSG", 28, 48),
                        ("IO_STATUS_BLOCK", 8, 16),
                        ("SECURITY_ATTRIBUTES", 12, 24),
                        ("STARTUPINFOA", 68, 104),
                        ("PROCESSENTRY32W", 556, 568),
                        ("THREADENTRY32", 28, 28),
                        ("MODULEENTRY32W", 1064, 1080),
                        ("SYSTEM_INFO", 36, 48),
                        ("MEMORYSTATUSEX", 64, 64),
                        ("MEMORY_BASIC_INFORMATION", 28, 48),
                        ("OSVERSIONINFOEXW", 284, 284),
                        ("WIN32_FIND_DATAA", 320, 320),
                        ("BY_HANDLE_FILE_INFORMATION", 52, 52),
                        ("WIN32_FILE_ATTRIBUTE_DATA", 36, 36),
                        ("FILE_BASIC_INFO", 40, 40),
                        ("FILE_STANDARD_INFO", 24, 24),
                        ("EXCEPTION_RECORD", 80, 152),
                        ("EXCEPTION_POINTERS", 8, 16),
                        ("CREATE_PROCESS_DEBUG_INFO", 40, 72),
                        ("LOAD_DLL_DEBUG_INFO", 24, 40),
                        ("DEBUG_EVENT", 96, 176),
                        ("IMAGE_DOS_HEADER", 64, 64),
                        ("IMAGE_NT_HEADERS", 248, 264),
                        ("IMAGE_OPTIONAL_HEADER", 224, 240),
                        ("IMAGE_SECTION_HEADER", 40, 40),
                        ("IMAGE_DEBUG_DIRECTORY", 28, 28),
                        ("IMAGE_EXPORT_DIRECTORY", 40, 40),
                        ("IMAGE_IMPORT_DESCRIPTOR", 20, 20),
                        ("IMAGE_BASE_RELOCATION", 8, 8),
                        ("IMAGE_IMPORT_BY_NAME", 4, 4),
                        ("IMAGE_THUNK_DATA", 4, 8),
                        ("IMAGE_TLS_DIRECTORY", 24, 40),
                        ("IMAGE_DELAYLOAD_DESCRIPTOR", 32, 32),
                        ("IMAGE_COR20_HEADER", 72, 72),
                    ] {
                        assert_eq!(
                            size(name),
                            if ptr == 4 { x86 } else { wide },
                            "{abi:?} {name}"
                        );
                    }
                    let wnd_proc = callback(store, "WNDPROC");
                    let Kind::Struct(memory) = &record(store, "MEMORY_BASIC_INFORMATION").kind
                    else {
                        panic!()
                    };
                    assert_eq!(
                        memory.fields.iter().any(|m| m.name == "PartitionId"),
                        ptr == 8
                    );
                    assert_eq!(
                        wnd_proc.convention,
                        if ptr == 4 {
                            Convention::Stdcall
                        } else {
                            Convention::Default
                        }
                    );
                    assert_eq!(wnd_proc.params.len(), 4);
                }
                Standard::CommonC => unreachable!(),
            }
        }
        let selected = store.records().map(|r| r.id).collect();
        let file = export(&project, abi, &selected, "Local", "1.0.0").unwrap();
        let copy = Catalog::decode(file.bytes(), abi).unwrap();
        let other = copy
            .preview(&ProjectTypes::default(), abi, &copy.all(ROOT))
            .unwrap()
            .after;
        assert_eq!(
            other.store().content_hashes().unwrap(),
            store.content_hashes().unwrap()
        );
    }
}

#[test]
fn user_headers_can_extend_a_standard_collection_without_flattening_project_types() {
    let abi = Abi::X64Windows;
    let standard = Standard::Windows.catalog(abi).unwrap();
    let mut opts = standard.all(ROOT);
    opts.selected = BTreeSet::from([id(standard.store(), "OVERLAPPED")]);
    let first = standard
        .preview(&ProjectTypes::default(), abi, &opts)
        .unwrap()
        .after;
    assert!(first.store().find(ROOT, "WNDPROC").is_none());
    let extra = parse_headers(
        &[header(
            "#include <windows.h>\nstruct MyRequest { OVERLAPPED async_io; DWORD flags; };",
        )],
        abi,
        &first,
        ROOT,
    )
    .unwrap();
    let plan = extra.preview(&first, abi, &extra.all(ROOT)).unwrap();
    assert_eq!(plan.changes(), 1);
    assert_eq!(layout(plan.result().store(), "MyRequest", abi).size, 40);
    assert_eq!(
        id(first.store(), "OVERLAPPED"),
        id(plan.result().store(), "OVERLAPPED")
    );
}
