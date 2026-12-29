/* SPDX-License-Identifier: Apache-2.0
 * Original descriptions of little-endian Mach-O records.
 */
typedef int32_t cpu_type_t, cpu_subtype_t, vm_prot_t;
typedef uint32_t mach_port_t;
struct mach_header {
    uint32_t magic;
    cpu_type_t cputype;
    cpu_subtype_t cpusubtype;
    uint32_t filetype, ncmds, sizeofcmds, flags;
};
struct mach_header_64 {
    uint32_t magic;
    cpu_type_t cputype;
    cpu_subtype_t cpusubtype;
    uint32_t filetype, ncmds, sizeofcmds, flags, reserved;
};
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command {
    uint32_t cmd, cmdsize;
    char segname[16];
    uint32_t vmaddr, vmsize, fileoff, filesize;
    vm_prot_t maxprot, initprot;
    uint32_t nsects, flags;
};
struct segment_command_64 {
    uint32_t cmd, cmdsize;
    char segname[16];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    vm_prot_t maxprot, initprot;
    uint32_t nsects, flags;
};
struct section_64 {
    char sectname[16], segname[16];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
};
struct uuid_command { uint32_t cmd, cmdsize; uint8_t uuid[16]; };
struct build_version_command { uint32_t cmd, cmdsize, platform, minos, sdk, ntools; };
struct build_tool_version { uint32_t tool, version; };
struct nlist_64 { uint32_t n_strx; uint8_t n_type, n_sect; uint16_t n_desc; uint64_t n_value; };
