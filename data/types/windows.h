/* SPDX-License-Identifier: Apache-2.0
 * Original Ghidra Rust analysis models for public Windows ABI layouts.
 * Names are the public type names. Opaque handles share pointer storage.
 * This is a selected set of layouts, independent of SDK headers and macros.
 */
typedef void VOID, *PVOID, *LPVOID;
typedef const void *LPCVOID;
typedef char CHAR, *PCHAR, *LPSTR;
typedef const CHAR *LPCSTR;
typedef wchar_t WCHAR, *PWCHAR, *PWSTR, *LPWSTR;
typedef const WCHAR *PCWSTR, *LPCWSTR;
typedef uint8_t BYTE, UCHAR, BOOLEAN, *PBYTE, *LPBYTE;
typedef uint16_t WORD, USHORT, ATOM, *PWORD;
typedef int16_t SHORT;
typedef int32_t BOOL, INT, LONG, HRESULT, NTSTATUS, *PLONG;
typedef uint32_t DWORD, UINT, ULONG, COLORREF, *PDWORD, *LPDWORD, *PULONG;
typedef uint64_t DWORD64, ULONG64, ULONGLONG;
typedef int64_t LONG64, LONGLONG;
typedef uintptr_t ULONG_PTR, UINT_PTR, DWORD_PTR, SIZE_T, WPARAM;
typedef intptr_t LONG_PTR, INT_PTR, SSIZE_T, LPARAM, LRESULT;
typedef PVOID HANDLE;
typedef HANDLE HINSTANCE, HMODULE, HWND, HICON, HCURSOR, HBRUSH, HDC, HKEY, *PHANDLE;

typedef struct { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; } GUID;
typedef GUID IID, CLSID, *LPGUID;
typedef struct { DWORD LowPart; LONG HighPart; } LUID;
typedef union {
    LONGLONG QuadPart;
    struct { DWORD LowPart; LONG HighPart; };
} LARGE_INTEGER;
typedef union {
    ULONGLONG QuadPart;
    struct { DWORD LowPart, HighPart; };
} ULARGE_INTEGER;
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef FILETIME *PFILETIME, *LPFILETIME;
typedef struct {
    WORD wYear, wMonth, wDayOfWeek, wDay;
    WORD wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME;
typedef SYSTEMTIME *PSYSTEMTIME;

typedef struct LIST_ENTRY LIST_ENTRY;
struct LIST_ENTRY { LIST_ENTRY *Flink, *Blink; };
typedef LIST_ENTRY *PLIST_ENTRY;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING;
typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } ANSI_STRING;
typedef UNICODE_STRING *PUNICODE_STRING;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;
typedef struct {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;
typedef SECURITY_ATTRIBUTES *LPSECURITY_ATTRIBUTES;
typedef struct {
    ULONG_PTR Internal, InternalHigh;
    union {
        PVOID Pointer;
        struct { DWORD Offset, OffsetHigh; };
    };
    HANDLE hEvent;
} OVERLAPPED;
typedef OVERLAPPED *LPOVERLAPPED;
typedef void (CALLBACK *LPOVERLAPPED_COMPLETION_ROUTINE)(DWORD error, DWORD bytes, LPOVERLAPPED operation);
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[260], cAlternateFileName[14];
} WIN32_FIND_DATAW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
} PROCESS_INFORMATION;
typedef PROCESS_INFORMATION *LPPROCESS_INFORMATION;
typedef struct {
    DWORD cb;
    LPWSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    LPBYTE lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;
typedef STARTUPINFOW *LPSTARTUPINFOW;
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID argument);

typedef struct { LONG x, y; } POINT;
typedef struct { LONG cx, cy; } SIZE;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef RECT *LPRECT;
typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;
typedef LRESULT (CALLBACK *WNDPROC)(HWND window, UINT message, WPARAM w, LPARAM l);
typedef BOOL (CALLBACK *WNDENUMPROC)(HWND window, LPARAM state);
typedef struct {
    UINT cbSize, style;
    WNDPROC lpfnWndProc;
    INT cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    LPCWSTR lpszMenuName, lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

/* v1.1. Public process, system and file layouts. These definitions are
 * selected for field and offset analysis. They do not declare OS APIs. */
typedef SIZE_T *PSIZE_T;
typedef ULONG_PTR *PULONG_PTR;
typedef HANDLE *LPHANDLE;
typedef LARGE_INTEGER *PLARGE_INTEGER;
typedef struct {
    DWORD cb;
    LPSTR lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    LPBYTE lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOA;
typedef STARTUPINFOA *LPSTARTUPINFOA;
typedef struct {
    DWORD dwSize, cntUsage, th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[260];
} PROCESSENTRY32W;
typedef PROCESSENTRY32W *LPPROCESSENTRY32W;
typedef struct {
    DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID;
    LONG tpBasePri, tpDeltaPri;
    DWORD dwFlags;
} THREADENTRY32;
typedef THREADENTRY32 *LPTHREADENTRY32;
typedef struct {
    DWORD dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
    BYTE *modBaseAddr;
    DWORD modBaseSize;
    HMODULE hModule;
    WCHAR szModule[256], szExePath[260];
} MODULEENTRY32W;
typedef MODULEENTRY32W *LPMODULEENTRY32W;
typedef struct {
    union {
        DWORD dwOemId;
        struct { WORD wProcessorArchitecture, wReserved; };
    };
    DWORD dwPageSize;
    LPVOID lpMinimumApplicationAddress, lpMaximumApplicationAddress;
    DWORD_PTR dwActiveProcessorMask;
    DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity;
    WORD wProcessorLevel, wProcessorRevision;
} SYSTEM_INFO;
typedef SYSTEM_INFO *LPSYSTEM_INFO;
typedef struct {
    DWORD dwLength, dwMemoryLoad;
    DWORD64 ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile;
    DWORD64 ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
} MEMORYSTATUSEX;
typedef MEMORYSTATUSEX *LPMEMORYSTATUSEX;
typedef struct {
    PVOID BaseAddress, AllocationBase;
    DWORD AllocationProtect;
#ifdef _WIN64
    WORD PartitionId;
#endif
    SIZE_T RegionSize;
    DWORD State, Protect, Type;
} MEMORY_BASIC_INFORMATION;
typedef MEMORY_BASIC_INFORMATION *PMEMORY_BASIC_INFORMATION;
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW;
typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
    WORD wServicePackMajor, wServicePackMinor, wSuiteMask;
    BYTE wProductType, wReserved;
} OSVERSIONINFOEXW;
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    CHAR cFileName[260], cAlternateFileName[14];
} WIN32_FIND_DATAA;
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks;
    DWORD nFileIndexHigh, nFileIndexLow;
} BY_HANDLE_FILE_INFORMATION;
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA;
typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    DWORD FileAttributes;
} FILE_BASIC_INFO;
typedef struct {
    LARGE_INTEGER AllocationSize, EndOfFile;
    DWORD NumberOfLinks;
    BOOLEAN DeletePending, Directory;
} FILE_STANDARD_INFO;

/* Register snapshots. Use one storage view for overlapping registers.
 * A 32-bit context has the same storage as a WOW64 snapshot on a wide target. */
#if defined(_M_IX86)
#define MODEL_X86_FP FLOATING_SAVE_AREA
#define MODEL_X86_CONTEXT CONTEXT
#else
#define MODEL_X86_FP WOW64_FLOATING_SAVE_AREA
#define MODEL_X86_CONTEXT WOW64_CONTEXT
#endif
typedef struct {
    DWORD ControlWord, StatusWord, TagWord;
    DWORD ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    BYTE RegisterArea[80];
    DWORD Cr0NpxState;
} MODEL_X86_FP;
typedef struct {
    DWORD ContextFlags;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    MODEL_X86_FP FloatSave;
    DWORD SegGs, SegFs, SegEs, SegDs;
    DWORD Edi, Esi, Ebx, Edx, Ecx, Eax;
    DWORD Ebp, Eip, SegCs, EFlags, Esp, SegSs;
    BYTE ExtendedRegisters[512];
} MODEL_X86_CONTEXT;
#undef MODEL_X86_FP
#undef MODEL_X86_CONTEXT

#if defined(_M_X64)
typedef struct __declspec(align(16)) M128A {
    DWORD64 Low;
    LONG64 High;
} M128A;
typedef struct __declspec(align(16)) XSAVE_FORMAT {
    WORD ControlWord, StatusWord;
    BYTE TagWord, Reserved1;
    WORD ErrorOpcode;
    DWORD ErrorOffset;
    WORD ErrorSelector, Reserved2;
    DWORD DataOffset;
    WORD DataSelector, Reserved3;
    DWORD MxCsr, MxCsr_Mask;
    M128A FloatRegisters[8], XmmRegisters[16];
    BYTE Reserved4[96];
} XSAVE_FORMAT;
typedef XSAVE_FORMAT XMM_SAVE_AREA32;
typedef struct __declspec(align(16)) CONTEXT {
    DWORD64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    DWORD ContextFlags, MxCsr;
    WORD SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    DWORD EFlags;
    DWORD64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    DWORD64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    DWORD64 R8, R9, R10, R11, R12, R13, R14, R15, Rip;
    XMM_SAVE_AREA32 FltSave;
    M128A VectorRegister[26];
    DWORD64 VectorControl, DebugControl;
    DWORD64 LastBranchToRip, LastBranchFromRip;
    DWORD64 LastExceptionToRip, LastExceptionFromRip;
} CONTEXT;
#elif defined(_M_ARM64)
typedef union {
    struct { DWORD64 Low; LONG64 High; };
    double D[2];
    float S[4];
    WORD H[8];
    BYTE B[16];
} ARM64_NT_NEON128;
typedef struct __declspec(align(16)) CONTEXT {
    DWORD ContextFlags, Cpsr;
    DWORD64 X[31], Sp, Pc;
    ARM64_NT_NEON128 V[32];
    DWORD Fpcr, Fpsr;
    DWORD Bcr[8];
    DWORD64 Bvr[8];
    DWORD Wcr[2];
    DWORD64 Wvr[2];
} CONTEXT;
typedef CONTEXT ARM64_NT_CONTEXT;
#elif defined(_M_IX86)
typedef FLOATING_SAVE_AREA WOW64_FLOATING_SAVE_AREA;
typedef CONTEXT WOW64_CONTEXT;
#else
#error Unsupported Windows register layout
#endif
typedef CONTEXT *PCONTEXT;
typedef WOW64_CONTEXT *PWOW64_CONTEXT;

typedef struct EXCEPTION_RECORD EXCEPTION_RECORD;
struct EXCEPTION_RECORD {
    DWORD ExceptionCode, ExceptionFlags;
    EXCEPTION_RECORD *ExceptionRecord;
    PVOID ExceptionAddress;
    DWORD NumberParameters;
    ULONG_PTR ExceptionInformation[15];
};
typedef EXCEPTION_RECORD *PEXCEPTION_RECORD;
typedef struct { PEXCEPTION_RECORD ExceptionRecord; CONTEXT *ContextRecord; } EXCEPTION_POINTERS;
typedef LONG (WINAPI *LPTOP_LEVEL_EXCEPTION_FILTER)(EXCEPTION_POINTERS *exception);
typedef struct { EXCEPTION_RECORD ExceptionRecord; DWORD dwFirstChance; } EXCEPTION_DEBUG_INFO;
typedef struct {
    HANDLE hThread;
    LPVOID lpThreadLocalBase;
    LPTHREAD_START_ROUTINE lpStartAddress;
} CREATE_THREAD_DEBUG_INFO;
typedef struct {
    HANDLE hFile, hProcess, hThread;
    LPVOID lpBaseOfImage;
    DWORD dwDebugInfoFileOffset, nDebugInfoSize;
    LPVOID lpThreadLocalBase;
    LPTHREAD_START_ROUTINE lpStartAddress;
    LPVOID lpImageName;
    WORD fUnicode;
} CREATE_PROCESS_DEBUG_INFO;
typedef struct { DWORD dwExitCode; } EXIT_PROCESS_DEBUG_INFO;
typedef struct { DWORD dwExitCode; } EXIT_THREAD_DEBUG_INFO;
typedef struct {
    HANDLE hFile;
    LPVOID lpBaseOfDll;
    DWORD dwDebugInfoFileOffset, nDebugInfoSize;
    LPVOID lpImageName;
    WORD fUnicode;
} LOAD_DLL_DEBUG_INFO;
typedef struct { LPVOID lpBaseOfDll; } UNLOAD_DLL_DEBUG_INFO;
typedef struct { LPSTR lpDebugStringData; WORD fUnicode, nDebugStringLength; } OUTPUT_DEBUG_STRING_INFO;
typedef struct { DWORD dwError, dwType; } RIP_INFO;
typedef struct {
    DWORD dwDebugEventCode, dwProcessId, dwThreadId;
    union {
        EXCEPTION_DEBUG_INFO Exception;
        CREATE_THREAD_DEBUG_INFO CreateThread;
        CREATE_PROCESS_DEBUG_INFO CreateProcessInfo;
        EXIT_THREAD_DEBUG_INFO ExitThread;
        EXIT_PROCESS_DEBUG_INFO ExitProcess;
        LOAD_DLL_DEBUG_INFO LoadDll;
        UNLOAD_DLL_DEBUG_INFO UnloadDll;
        OUTPUT_DEBUG_STRING_INFO DebugString;
        RIP_INFO RipInfo;
    } u;
} DEBUG_EVENT;

/* PE on-disk headers. Width-specific names are available on every Windows
 * target. The unqualified aliases follow the selected program's bitness. */
#pragma pack(push, 2)
typedef struct {
    WORD e_magic, e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    WORD e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    WORD e_res[4], e_oemid, e_oeminfo, e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER;
#pragma pack(pop)
#pragma pack(push, 4)
typedef struct {
    WORD Machine, NumberOfSections;
    DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols;
    WORD SizeOfOptionalHeader, Characteristics;
} IMAGE_FILE_HEADER;
typedef struct { DWORD VirtualAddress, Size; } IMAGE_DATA_DIRECTORY;
typedef struct {
    WORD Magic;
    BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode, BaseOfData, ImageBase;
    DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    WORD MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
    WORD Subsystem, DllCharacteristics;
    DWORD SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER32;
typedef struct {
    WORD Magic;
    BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    WORD MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
    WORD Subsystem, DllCharacteristics;
    ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;
typedef struct {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32;
typedef struct {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;
typedef struct {
    BYTE Name[8];
    union { DWORD PhysicalAddress, VirtualSize; } Misc;
    DWORD VirtualAddress, SizeOfRawData, PointerToRawData;
    DWORD PointerToRelocations, PointerToLinenumbers;
    WORD NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER;
typedef struct {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion;
    DWORD Type, SizeOfData, AddressOfRawData, PointerToRawData;
} IMAGE_DEBUG_DIRECTORY;
typedef struct {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion;
    DWORD Name, Base, NumberOfFunctions, NumberOfNames;
    DWORD AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY;
typedef struct {
    union { DWORD Characteristics, OriginalFirstThunk; };
    DWORD TimeDateStamp, ForwarderChain, Name, FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;
typedef struct { DWORD VirtualAddress, SizeOfBlock; } IMAGE_BASE_RELOCATION;
typedef struct { WORD Hint; CHAR Name[1]; } IMAGE_IMPORT_BY_NAME;
typedef struct {
    DWORD TimeDateStamp;
    WORD OffsetModuleName, NumberOfModuleForwarderRefs;
} IMAGE_BOUND_IMPORT_DESCRIPTOR;
typedef struct {
    DWORD TimeDateStamp;
    WORD OffsetModuleName, Reserved;
} IMAGE_BOUND_FORWARDER_REF;
typedef struct {
    union { DWORD AllAttributes; } Attributes;
    DWORD DllNameRVA, ModuleHandleRVA;
    DWORD ImportAddressTableRVA, ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA, UnloadInformationTableRVA;
    DWORD TimeDateStamp;
} IMAGE_DELAYLOAD_DESCRIPTOR;
typedef struct {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries;
} IMAGE_RESOURCE_DIRECTORY;
typedef struct {
    union {
        DWORD Name;
        WORD Id;
        struct { DWORD NameOffset : 31, NameIsString : 1; };
    };
    union {
        DWORD OffsetToData;
        struct { DWORD OffsetToDirectory : 31, DataIsDirectory : 1; };
    };
} IMAGE_RESOURCE_DIRECTORY_ENTRY;
typedef struct { DWORD OffsetToData, Size, CodePage, Reserved; } IMAGE_RESOURCE_DATA_ENTRY;
typedef struct {
    DWORD StartAddressOfRawData, EndAddressOfRawData;
    DWORD AddressOfIndex, AddressOfCallBacks;
    DWORD SizeOfZeroFill, Characteristics;
} IMAGE_TLS_DIRECTORY32;
typedef struct {
    DWORD64 StartAddressOfRawData, EndAddressOfRawData;
    DWORD64 AddressOfIndex, AddressOfCallBacks;
    DWORD SizeOfZeroFill, Characteristics;
} IMAGE_TLS_DIRECTORY64;
typedef struct {
    DWORD cb;
    WORD MajorRuntimeVersion, MinorRuntimeVersion;
    IMAGE_DATA_DIRECTORY MetaData;
    DWORD Flags;
    union { DWORD EntryPointToken, EntryPointRVA; };
    IMAGE_DATA_DIRECTORY Resources, StrongNameSignature;
    IMAGE_DATA_DIRECTORY CodeManagerTable, VTableFixups;
    IMAGE_DATA_DIRECTORY ExportAddressTableJumps, ManagedNativeHeader;
} IMAGE_COR20_HEADER;
#pragma pack(pop)
/* Thunks use their natural alignment. Encoded addresses remain integers. */
typedef struct {
    union { DWORD ForwarderString, Function, Ordinal, AddressOfData; } u1;
} IMAGE_THUNK_DATA32;
typedef struct {
    union { DWORD64 ForwarderString, Function, Ordinal, AddressOfData; } u1;
} IMAGE_THUNK_DATA64;
typedef void (NTAPI *PIMAGE_TLS_CALLBACK)(PVOID image, DWORD reason, PVOID reserved);
#ifdef _WIN64
typedef IMAGE_NT_HEADERS64 IMAGE_NT_HEADERS;
typedef IMAGE_OPTIONAL_HEADER64 IMAGE_OPTIONAL_HEADER;
typedef IMAGE_THUNK_DATA64 IMAGE_THUNK_DATA;
typedef IMAGE_TLS_DIRECTORY64 IMAGE_TLS_DIRECTORY;
#else
typedef IMAGE_NT_HEADERS32 IMAGE_NT_HEADERS;
typedef IMAGE_OPTIONAL_HEADER32 IMAGE_OPTIONAL_HEADER;
typedef IMAGE_THUNK_DATA32 IMAGE_THUNK_DATA;
typedef IMAGE_TLS_DIRECTORY32 IMAGE_TLS_DIRECTORY;
#endif
typedef IMAGE_FILE_HEADER *PIMAGE_FILE_HEADER;
typedef IMAGE_NT_HEADERS *PIMAGE_NT_HEADERS;
typedef IMAGE_DOS_HEADER *PIMAGE_DOS_HEADER;
typedef IMAGE_SECTION_HEADER *PIMAGE_SECTION_HEADER;
typedef IMAGE_IMPORT_DESCRIPTOR *PIMAGE_IMPORT_DESCRIPTOR;
typedef IMAGE_EXPORT_DIRECTORY *PIMAGE_EXPORT_DIRECTORY;
typedef IMAGE_IMPORT_BY_NAME *PIMAGE_IMPORT_BY_NAME;
typedef IMAGE_THUNK_DATA *PIMAGE_THUNK_DATA;
typedef IMAGE_TLS_DIRECTORY *PIMAGE_TLS_DIRECTORY;
typedef IMAGE_RESOURCE_DIRECTORY *PIMAGE_RESOURCE_DIRECTORY;
typedef IMAGE_RESOURCE_DIRECTORY_ENTRY *PIMAGE_RESOURCE_DIRECTORY_ENTRY;
typedef IMAGE_RESOURCE_DATA_ENTRY *PIMAGE_RESOURCE_DATA_ENTRY;
