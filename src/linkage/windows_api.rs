//! A small catalog of declaration hints. DLL names are case-insensitive,
//! export names are case-sensitive. No runtime symbol resolution.
use super::{Import, Library};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsPrototype {
    pub result: &'static str,
    pub parameters: &'static [&'static str],
}

impl Import {
    /// Match a validated PE import to a declaration, independently of user
    /// labels, demangled names, or whatever happens to be in the slot.
    pub fn windows_prototype(
        &self,
        format: &str,
        libraries: &[Library],
    ) -> Option<WindowsPrototype> {
        if format != "PE"
            || self.weak
            || self.scope.is_some()
            || self.version.is_some()
            || self.slot.is_none()
            || self.ordinal.is_some()
        {
            return None;
        }
        let owner = self.library?;
        let library = libraries.get(owner as usize)?;
        if library.id != owner {
            return None;
        }
        let name = self.raw.as_deref()?;
        let (result, parameters): (&str, &[&str]) =
            if library.name.eq_ignore_ascii_case("kernel32.dll") {
                match name {
                    "CloseHandle" => ("BOOL", &["HANDLE object"]),
                    "GetLastError" | "GetCurrentProcessId" | "GetCurrentThreadId" => ("DWORD", &[]),
                    "GetCurrentProcess" | "GetCurrentThread" => ("HANDLE", &[]),
                    "GetStdHandle" => ("HANDLE", &["DWORD selector"]),
                    "ReadFile" => (
                        "BOOL",
                        &[
                            "HANDLE file",
                            "LPVOID buffer",
                            "DWORD size",
                            "LPDWORD bytesRead",
                            "LPOVERLAPPED overlapped",
                        ],
                    ),
                    "WriteFile" => (
                        "BOOL",
                        &[
                            "HANDLE file",
                            "LPCVOID buffer",
                            "DWORD size",
                            "LPDWORD bytesWritten",
                            "LPOVERLAPPED overlapped",
                        ],
                    ),
                    "GetModuleHandleW" => ("HMODULE", &["LPCWSTR moduleName"]),
                    "GetModuleHandleA" => ("HMODULE", &["LPCSTR moduleName"]),
                    "GetProcAddress" => ("FARPROC", &["HMODULE module", "LPCSTR name"]),
                    "ExitProcess" => ("VOID", &["UINT exitCode"]),
                    "Sleep" => ("VOID", &["DWORD milliseconds"]),
                    _ => return None,
                }
            } else if library.name.eq_ignore_ascii_case("user32.dll") {
                match name {
                    "MessageBoxW" => (
                        "int",
                        &[
                            "HWND owner",
                            "LPCWSTR text",
                            "LPCWSTR caption",
                            "UINT flags",
                        ],
                    ),
                    "MessageBoxA" => (
                        "int",
                        &["HWND owner", "LPCSTR text", "LPCSTR caption", "UINT flags"],
                    ),
                    _ => return None,
                }
            } else {
                return None;
            };
        Some(WindowsPrototype { result, parameters })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_the_exact_owner_export_and_slot() {
        let mut import = Import {
            id: 0,
            raw: Some("ReadFile".into()),
            library: Some(0),
            ordinal: None,
            scope: None,
            display: Some("WriteFile".into()),
            version: None,
            weak: false,
            kind: crate::linkage::ImportKind::Normal,
            slot: Some(0x2000),
            stub: None,
        };
        let libs = [
            Library {
                id: 0,
                name: "Kernel32.DLL".into(),
            },
            Library {
                id: 1,
                name: "user32.dll".into(),
            },
        ];
        let lookup = |i: &Import| i.windows_prototype("PE", &libs);
        let read = lookup(&import).unwrap();
        assert_eq!(read.result, "BOOL");
        assert_eq!(read.parameters[1], "LPVOID buffer");
        assert!(import.windows_prototype("ELF", &libs).is_none());
        import.library = Some(1);
        assert!(lookup(&import).is_none());
        import.raw = Some("MessageBoxW".into());
        assert_eq!(lookup(&import).unwrap().parameters[1], "LPCWSTR text");
        import.raw = Some("messageboxw".into());
        assert!(lookup(&import).is_none());
        import.raw = Some("MessageBoxW".into());
        import.slot = None;
        assert!(lookup(&import).is_none());
        import.raw = None;
        import.ordinal = Some(4);
        import.slot = Some(0x2000);
        assert!(lookup(&import).is_none());
    }
}
