- Groundwork for data types: structure, union, enum and bitfield layouts now
  follow each supported ABI's GCC/Clang or MSVC rules, including
  `#pragma pack`, the GNU `packed` attribute, record, member and typedef
  alignment, zero-width bitfields, flexible array members and fixed-width
  enums. Alignment attributes on bitfields are rejected rather than laid out.
  Bitfields declared through an aligned typedef are rejected too: compilers
  accept them, but GCC and Clang lay them out differently and MSVC is
  unmeasured.
- Flexible array members may follow anonymous structures and unions whose
  members are named, as C11 allows, including nested anonymous members.
  Anonymous members spelled through a typedef, a Microsoft extension that
  GCC and Clang also accept with that extension enabled, count as well.
- Member names promoted from anonymous structures and unions must be unique
  in their containing type, as C11 requires. Each composite supports up to
  8,192 direct and promoted names, regardless of which types were laid out
  earlier.
- Structures imported with explicit offsets keep a separate MSVC
  `#pragma pack` floor, so a by-value member of such a type is placed inside
  a packed structure as MSVC places it. Imports without that evidence assume
  no floor.
- The type layout is chosen from the binary's container as well as its
  architecture, so i386 Mach-O uses Darwin's 16-byte `long double`.
- Layouts are checked against real compilers: Clang for Linux, macOS and
  ARM64 Windows (provisional until a native ARM64 MSVC run), and native MSVC
  `cl` for x86 and x64 Windows, where a `__declspec(align(N))` stays an
  N-byte minimum inside `#pragma pack` even below the natural alignment
  (Clang's MSVC emulation keeps the whole alignment instead).
- Nothing changes in the app yet; the type manager and structure editor
  arrive in later releases.
