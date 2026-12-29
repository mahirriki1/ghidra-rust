use super::*;

// Compare independently generated native Windows bindings to the shipped
// declarations. Check padding-sensitive offsets as well as complete sizes.
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn windows_models_match_native_bindings() {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME, UNICODE_STRING},
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::WIN32_FIND_DATAW,
        System::{
            IO::{IO_STATUS_BLOCK, OVERLAPPED},
            Threading::{PROCESS_INFORMATION, STARTUPINFOW},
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
}

#[test]
fn collections_roundtrip_for_supported_abis_and_report_platform_mismatches() {
    for abi in Abi::ALL {
        let ptr = abi.organization().pointer_size();
        let sets = match abi {
            Abi::X86Gcc | Abi::X64Gcc | Abi::Aarch64Default => vec![Standard::Linux, Standard::Elf],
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
                assert_eq!(source.version.as_deref(), Some(Standard::RELEASE));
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
                    ] {
                        assert_eq!(
                            size(name),
                            if ptr == 4 { x86 } else { wide },
                            "{abi:?} {name}"
                        );
                    }
                    let wnd_proc = callback(store, "WNDPROC");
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
