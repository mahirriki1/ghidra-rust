// Compile-only checks against the installed Windows SDK. The application
// never needs the SDK or compiles anything supplied by an import.
#include <windows.h>
#include <stddef.h>

#define AT(type, member, n) static_assert(offsetof(type, member) == n, #type "." #member)
#define SIZE(type, n, a) \
    static_assert(sizeof(type) == n && alignof(type) == a, #type " layout")

// PE disk fields have a different packing rule from 64-bit IAT entries.
SIZE(IMAGE_DOS_HEADER, 64, 2);
AT(IMAGE_DOS_HEADER, e_lfanew, 60);
SIZE(IMAGE_NT_HEADERS32, 248, 4);
SIZE(IMAGE_NT_HEADERS64, 264, 4);
AT(IMAGE_OPTIONAL_HEADER32, DataDirectory, 96);
AT(IMAGE_OPTIONAL_HEADER64, DataDirectory, 112);
SIZE(IMAGE_DEBUG_DIRECTORY, 28, 4);
AT(IMAGE_DEBUG_DIRECTORY, PointerToRawData, 24);
SIZE(IMAGE_THUNK_DATA64, 8, 8);
SIZE(IMAGE_TLS_DIRECTORY32, 24, 4);
SIZE(IMAGE_TLS_DIRECTORY64, 40, 4);
AT(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks, 24);
SIZE(IMAGE_RESOURCE_DIRECTORY_ENTRY, 8, 4);

#if defined(_WIN64)
SIZE(EXCEPTION_RECORD, 152, 8);
AT(EXCEPTION_RECORD, ExceptionInformation, 32);
SIZE(DEBUG_EVENT, 176, 8);
AT(DEBUG_EVENT, u, 16);
SIZE(MEMORY_BASIC_INFORMATION, 48, 8);
AT(MEMORY_BASIC_INFORMATION, RegionSize, 24);
#else
SIZE(EXCEPTION_RECORD, 80, 4);
AT(EXCEPTION_RECORD, ExceptionInformation, 20);
SIZE(DEBUG_EVENT, 96, 4);
AT(DEBUG_EVENT, u, 12);
SIZE(MEMORY_BASIC_INFORMATION, 28, 4);
AT(MEMORY_BASIC_INFORMATION, RegionSize, 12);
#endif

SIZE(WOW64_FLOATING_SAVE_AREA, 112, 4);
SIZE(WOW64_CONTEXT, 716, 4);
AT(WOW64_CONTEXT, FloatSave, 28);
AT(WOW64_CONTEXT, Eip, 184);
AT(WOW64_CONTEXT, Esp, 196);
AT(WOW64_CONTEXT, ExtendedRegisters, 204);

#if defined(_M_IX86)
SIZE(CONTEXT, 716, 4);
AT(CONTEXT, Eax, 176);
AT(CONTEXT, Eip, 184);
AT(CONTEXT, Esp, 196);
AT(CONTEXT, ExtendedRegisters, 204);
#elif defined(_M_X64)
SIZE(M128A, 16, 16);
SIZE(XSAVE_FORMAT, 512, 16);
AT(XSAVE_FORMAT, XmmRegisters, 160);
SIZE(CONTEXT, 1232, 16);
AT(CONTEXT, ContextFlags, 48);
AT(CONTEXT, Rsp, 152);
AT(CONTEXT, Rip, 248);
AT(CONTEXT, FltSave, 256);
AT(CONTEXT, VectorRegister, 768);
AT(CONTEXT, LastExceptionFromRip, 1224);
#elif defined(_M_ARM64)
SIZE(ARM64_NT_NEON128, 16, 8);
SIZE(CONTEXT, 912, 16);
AT(CONTEXT, X, 8);
AT(CONTEXT, Sp, 256);
AT(CONTEXT, Pc, 264);
AT(CONTEXT, V, 272);
AT(CONTEXT, Fpcr, 784);
AT(CONTEXT, Bvr, 824);
AT(CONTEXT, Wvr, 896);
#else
#error Unsupported Windows target
#endif
