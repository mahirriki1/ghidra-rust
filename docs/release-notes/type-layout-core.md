- Groundwork for data types: structure, union, enum and bitfield layouts now
  follow each supported ABI's GCC/Clang or MSVC rules, including
  `#pragma pack`, explicit alignment and zero-width bitfields. The layouts
  are checked against real compilers. Nothing changes in the app yet; the
  type manager and structure editor arrive in later releases.
