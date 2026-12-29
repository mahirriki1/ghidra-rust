// Compile-only checks against the installed Windows SDK. The application
// never needs the SDK or compiles anything supplied by an import.
#include <windows.h>
#include <stddef.h>

#define AT(type, member, n) static_assert(offsetof(type, member) == n, #type "." #member)
#define SIZE(type, n, a) \
    static_assert(sizeof(type) == n && alignof(type) == a, #type " layout")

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
