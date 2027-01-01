- Review a Ghidra program's address shift, user references, mapped region
  descriptions and supported type definitions before accepting changes.
  Region metadata leaves the original bytes and loader permissions intact.
- Import a local Ghidra project or packed program through an optional
  trusted Ghidra 12.2 installation and JDK. The helper runs on a private
  copy without a sandbox. Standard XML remains available without Java.
- Review supported manual signatures and stack locals from the extended
  exporter. Conflicting storage and unsupported layouts require manual
  editing. Analyst references and region metadata use annotation JSON v7.
- Ghidra imports require the automatic loader. Raw firmware maps and
  selected Mach-O slices cannot be identified by the file hash alone.
