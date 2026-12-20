//! Mach-O format constants and on-disk structures: 64-bit (arm64 /
//! x86-64), plus the 32-bit forms armv7 links use.
//!
//! Disk records are plain, `#[repr(C)]` Pod so the parser can cast mmap'd
//! bytes with bytemuck and the writer can emit structs directly. Field layout
//! and sizes match `<mach-o/loader.h>` and `<mach-o/nlist.h>`; sizes are
//! asserted in the tests at the bottom of this module.

use bytemuck::{Pod, Zeroable};

pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// Header bytes without the 64-bit `reserved` word.
pub const MACH_HEADER_SIZE: usize = 28;
pub const MACH_HEADER_64_SIZE: usize = 32;

pub const CPU_ARCH_ABI64: i32 = 0x0100_0000;
pub const CPU_TYPE_X86_64: i32 = 0x0100_0007; // CPU_ARCH_ABI64 | 7
pub const CPU_TYPE_ARM64: i32 = 0x0100_000c; // CPU_ARCH_ABI64 | 12
/// 32-bit ARM: armv7, armv7s and armv7k differ only by subtype.
pub const CPU_TYPE_ARM: i32 = 12;
pub const CPU_SUBTYPE_ARM_ALL: i32 = 0;
pub const CPU_SUBTYPE_ARM_V7: i32 = 9;
pub const CPU_SUBTYPE_ARM_V7S: i32 = 11;
pub const CPU_SUBTYPE_ARM_V7K: i32 = 12;

/// Whether a cputype names a 64-bit architecture.
pub const fn cputype_is_64(cputype: i32) -> bool {
    cputype & CPU_ARCH_ABI64 != 0
}
/// arm64e: arm64 with pointer authentication. A distinct cpusubtype rather
/// than a distinct cputype, and images built for it must use the
/// authenticated chained-pointer format.
pub const CPU_SUBTYPE_ARM64E: i32 = 2;
/// Versioned arm64e ABI v1 for final userland images, as required by dyld.
pub const CPU_SUBTYPE_ARM64E_ABI_V1: i32 = 0x8100_0002u32 as i32;
pub const CPU_SUBTYPE_X86_64_ALL: i32 = 3;
pub const CPU_SUBTYPE_X86_64_H: i32 = 8;
pub const CPU_SUBTYPE_ARM64_ALL: i32 = 0;

pub const MH_OBJECT: u32 = 0x1;
pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_DYLIB_STUB: u32 = 0x9;
/// A loadable module: dlopen'd rather than linked against, so it needs no
/// install name and nothing records a dependency on it. Python extension
/// modules and most macOS plugins are built this way (`-bundle`).
pub const MH_BUNDLE: u32 = 0x8;
/// A kernel extension: a bundle loadable into the kernel by kmutil, which
/// reads its external relocations against the kernel's symbols rather than
/// dyld binding fixups in a process.
pub const MH_KEXT_BUNDLE: u32 = 0xb;

pub const MH_NOUNDEFS: u32 = 0x1;
pub const MH_DYLDLINK: u32 = 0x4;
pub const MH_TWOLEVEL: u32 = 0x80;
pub const MH_WEAK_DEFINES: u32 = 0x0000_8000;
/// The image has weak-bind information: dyld must resolve those locations
/// against the coalesced definition of the symbol.
pub const MH_BINDS_TO_WEAK: u32 = 0x0001_0000;
pub const MH_PIE: u32 = 0x0020_0000;
/// A dylib with no LC_REEXPORT_DYLIB, so dyld need not look for one.
pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x0010_0000;
/// `-mark_dead_strippable_dylib`: a client that uses nothing from this
/// dylib may drop its load command.
pub const MH_DEAD_STRIPPABLE_DYLIB: u32 = 0x0040_0000;
/// `-application_extension`: the image uses only extension-safe API.
pub const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
/// The image contains thread-local variable descriptors. dyld only walks
/// `__DATA,__thread_vars` and installs the real accessor when this is set;
/// without it every descriptor keeps the `__tlv_bootstrap` placeholder, which
/// aborts (`_tlv_bootstrap_error`) the first time a thread-local is touched.
pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x0080_0000;
/// Every symbol in a section starts an independently-relocatable subsection
/// (the assembler's `.subsections_via_symbols`). Set by clang on every object
/// it emits; without it a section must be kept whole.
pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x2000;

const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SEGMENT_64: u32 = 0x19;
/// 32-bit `LC_ROUTINES`: init address and module, then six reserved words.
pub const LC_ROUTINES: u32 = 0x11;
pub const ROUTINES_CMD_SIZE: u32 = 40;
pub const LC_ENCRYPTION_INFO: u32 = 0x21;
pub const ENCRYPTION_INFO_CMD_SIZE: u32 = 20;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_LOAD_DYLIB: u32 = 0xc;
/// Libraries an object asks to be linked with ("autolinking"). Swift and
/// clang modules emit these instead of making the user name every runtime
/// library; the payload is a count followed by that many NUL-terminated
/// argument strings, e.g. `-lswiftCore` or `-framework`, `IOKit`.
pub const LC_LINKER_OPTION: u32 = 0x2d;
/// ULEB128-encoded ARM64 linker optimization hints in an MH_OBJECT file.
pub const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
pub const LC_LOAD_DYLINKER: u32 = 0xe;
/// A dependency that may be ABSENT at runtime. dyld loads the image anyway
/// and binds every symbol from it to zero, which is what lets a program test
/// `if (&some_api)` for a framework that does not exist on older systems.
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
/// `-rpath`: a directory dyld searches when a dependency's install name
/// starts with `@rpath`. Required by anything that ships its libraries beside
/// itself, which on macOS is most of it.
pub const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
/// `-umbrella`: the framework this dylib is a subframework of.
pub const LC_SUB_FRAMEWORK: u32 = 0x12;
/// `-allowable_client`: an image allowed to link a subframework directly.
pub const LC_SUB_CLIENT: u32 = 0x14;
/// `-dyld_env`: a `NAME=VALUE` dyld sets before it loads anything else.
pub const LC_DYLD_ENVIRONMENT: u32 = 0x27;
/// Ranges of data within code, for disassemblers.
pub const LC_DATA_IN_CODE: u32 = 0x29;
/// The version of the source the image was built from (`-source_version`).
pub const LC_SOURCE_VERSION: u32 = 0x2a;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_ROUTINES_64: u32 = 0x1a;
pub const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
pub const LC_BUILD_VERSION: u32 = 0x32;
/// cmd, cmdsize, minimum OS, SDK: what deployment targets older than
/// LC_BUILD_VERSION (macOS 10.14, iOS and tvOS 12, watchOS 5) read.
pub const VERSION_MIN_CMD_SIZE: u32 = 16;

/// The LC_VERSION_MIN_* command a final image carries instead of
/// LC_BUILD_VERSION for this (platform, minimum OS), as ld64 picks it.
/// Every arm64 image but a pre-12 iOS or tvOS device's carries
/// LC_BUILD_VERSION: an arm64 simulator's LC_VERSION_MIN_* would name the
/// device platform.
pub fn version_min_command(platform: u32, minos: u32, arm64: bool) -> Option<u32> {
    if arm64 && !matches!(platform, 2 | 3) {
        return None;
    }
    let (command, first_build_version) = match platform {
        1 => (0x24, 0x000a_0e00), // LC_VERSION_MIN_MACOSX before 10.14
        2 => (0x25, 0x000c_0000), // LC_VERSION_MIN_IPHONEOS before 12
        3 => (0x2f, 0x000c_0000), // LC_VERSION_MIN_TVOS before 12
        4 => (0x30, 0x0005_0000), // LC_VERSION_MIN_WATCHOS before 5
        // Simulators share their device's command, with later cutoffs.
        7 => (0x25, 0x000d_0000), // iOS simulator before 13
        8 => (0x2f, 0x000d_0000), // tvOS simulator before 13
        9 => (0x30, 0x0006_0000), // watchOS simulator before 6
        _ => return None,
    };
    (minos < first_build_version).then_some(command)
}
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;

/// segment_command_64.flags: dyld applies this segment's fixups and then
/// removes write permission. What makes __DATA_CONST worth having.
pub const SG_READ_ONLY: u32 = 0x10;

pub const VM_PROT_READ: i32 = 0x1;
pub const VM_PROT_WRITE: i32 = 0x2;
pub const VM_PROT_EXECUTE: i32 = 0x4;

pub const SECTION_TYPE: u32 = 0x0000_00ff;
pub const S_REGULAR: u32 = 0x0;
pub const S_ZEROFILL: u32 = 0x1;
pub const S_CSTRING_LITERALS: u32 = 0x2;
pub const S_4BYTE_LITERALS: u32 = 0x3;
pub const S_8BYTE_LITERALS: u32 = 0x4;
pub const S_LITERAL_POINTERS: u32 = 0x5;
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
/// A section of lazily bound pointers, each named by the indirect symbol table.
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
/// `n_desc` of a definition whose code returns the address to use for it.
pub const N_SYMBOL_RESOLVER: u16 = 0x100;
pub const S_SYMBOL_STUBS: u32 = 0x8;
/// Zero-fill on demand for sections over 4 GiB; no file contents, like
/// `S_ZEROFILL`.
pub const S_GB_ZEROFILL: u32 = 0xc;
pub const S_16BYTE_LITERALS: u32 = 0xe;
/// `__DATA,__mod_init_func`: pointers to static initializers.
pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
pub const S_MOD_TERM_FUNC_POINTERS: u32 = 0xa;
/// `__TEXT,__init_offsets`: initialisers as 32-bit offsets from the mach
/// header rather than pointers. What ld64 emits today for both
/// `__attribute__((constructor))` and `-init` — being offsets rather than
/// addresses, they need no rebase and can live in a read-only segment.
pub const S_INIT_FUNC_OFFSETS: u32 = 0x16;
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
pub const S_THREAD_LOCAL_VARIABLE_POINTERS: u32 = 0x14;

/// Whether a section's type (in `flags`) has no file contents: `S_ZEROFILL`,
/// `S_GB_ZEROFILL` or `S_THREAD_LOCAL_ZEROFILL`, as ld64 and ld64.lld treat
/// them.
pub const fn is_zerofill_type(flags: u32) -> bool {
    matches!(flags & SECTION_TYPE, S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL)
}

/// Indirect-symbol-table marker for a slot that holds a pointer to something
/// defined in this image: there is no undefined symbol behind it, so the entry
/// carries this instead of a symbol table index.
pub const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
/// The section must survive dead stripping whether or not anything refers to
/// it (`.no_dead_strip`). Compilers set it on things reached by means the
/// linker cannot see — ObjC metadata, initializers registered at runtime.
pub const S_ATTR_NO_DEAD_STRIP: u32 = 0x1000_0000;
/// Dead stripping keeps the section only if it refers to something live
/// (`live_support`), such as exception tables beside the code they cover.
pub const S_ATTR_LIVE_SUPPORT: u32 = 0x0800_0000;

pub const N_STAB: u8 = 0xe0;
pub const N_PEXT: u8 = 0x10;
pub const N_TYPE: u8 = 0x0e;
pub const N_EXT: u8 = 0x01;

pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_SECT: u8 = 0xe;
pub const N_INDR: u8 = 0xa;
pub const N_PBUD: u8 = 0xc;

/// n_desc reference/weak bits.
pub const N_WEAK_REF: u16 = 0x0040;
pub const N_WEAK_DEF: u16 = 0x0080;
/// n_desc bit: the symbol is reached by name at runtime, so `strip` must keep
/// it. ld64 sets it on the synthesized mach-header symbol.
pub const REFERENCED_DYNAMICALLY: u16 = 0x0010;
/// n_desc bit: this symbol's atom must survive dead stripping.
pub const N_NO_DEAD_STRIP: u16 = 0x0020;
/// n_desc bit: the symbol enters the atom before it rather than starting
/// one, as Swift's type-metadata address points do inside their records.
pub const N_ALT_ENTRY: u16 = 0x0200;

pub const ARM64_RELOC_UNSIGNED: u8 = 0;
/// arm64e: an 8-byte pointer dyld must SIGN. The field carries the addend in
/// its low 32 bits and the signing scheme in its high 32 — discriminator,
/// address-diversity and key — which the linker moves into the chained-fixup
/// record rather than resolving itself.
pub const ARM64_RELOC_AUTHENTICATED_POINTER: u8 = 11;
/// Debug-map stabs. ld64 emits these instead of copying DWARF into the image:
/// N_SO names the source file, N_OSO the object to read DWARF from, and the
/// N_FUN pairs map each function to the address it was linked at. `dsymutil`
/// and lldb read them to find debug info in the original objects.
pub const N_GSYM: u8 = 0x20;
pub const N_FUN: u8 = 0x24;
/// File-static data, named with its address.
pub const N_STSYM: u8 = 0x26;
/// Brackets one function in a debug map: `N_BNSYM` before its `N_FUN` pair
/// and `N_ENSYM` after, both carrying the function's address. ld64's own
/// reader needs them: it crashes on a `-r` output with `N_FUN` entries but
/// no brackets.
pub const N_BNSYM: u8 = 0x2e;
pub const N_ENSYM: u8 = 0x4e;
pub const N_SO: u8 = 0x64;
pub const N_OSO: u8 = 0x66;
/// Swift AST file named by -add_ast_path.
pub const N_AST: u8 = 0x32;

/// Forward limit (exclusive) for a direct arm64 branch.
pub const ARM64_BRANCH_SPAN: u64 = 1 << 27;

pub const ARM64_RELOC_SUBTRACTOR: u8 = 1;
pub const ARM64_RELOC_BRANCH26: u8 = 2;
pub const ARM64_RELOC_PAGE21: u8 = 3;
pub const ARM64_RELOC_PAGEOFF12: u8 = 4;
pub const ARM64_RELOC_GOT_LOAD_PAGE21: u8 = 5;
pub const ARM64_RELOC_GOT_LOAD_PAGEOFF12: u8 = 6;
pub const ARM64_RELOC_POINTER_TO_GOT: u8 = 7;
pub const ARM64_RELOC_TLVP_LOAD_PAGE21: u8 = 8;
pub const ARM64_RELOC_TLVP_LOAD_PAGEOFF12: u8 = 9;
pub const ARM64_RELOC_ADDEND: u8 = 10;

pub const LOH_ARM64_ADRP_ADRP: u8 = 1;
pub const LOH_ARM64_ADRP_LDR: u8 = 2;
pub const LOH_ARM64_ADRP_ADD_LDR: u8 = 3;
pub const LOH_ARM64_ADRP_LDR_GOT_LDR: u8 = 4;
pub const LOH_ARM64_ADRP_ADD_STR: u8 = 5;
pub const LOH_ARM64_ADRP_LDR_GOT_STR: u8 = 6;
pub const LOH_ARM64_ADRP_ADD: u8 = 7;
pub const LOH_ARM64_ADRP_LDR_GOT: u8 = 8;

/// 32-bit ARM relocation types (`<mach-o/arm/reloc.h>`). `PAIR` is the
/// second entry of a difference pair; `HALF`/`HALF_SECTDIFF` encode which
/// 16-bit half of a movw/movt pair they patch in their length bits.
pub const ARM_RELOC_VANILLA: u8 = 0;
pub const ARM_RELOC_PAIR: u8 = 1;
/// Internal marker in a normalized scattered ARM relocation's symbol field,
/// not an on-disk relocation bit. Bit 23 is free there: scattered entries
/// name no symbol or section, and a scattered PAIR also keeps the other
/// immediate half in the low 16 bits. An ordinary non-extern relocation
/// with symbol field 0 is `R_ABS`, so scattered entries must not use 0.
pub const ARM_NORMALIZED_SCATTERED: u32 = 1 << 23;
pub const ARM_RELOC_SECTDIFF: u8 = 2;
pub const ARM_RELOC_LOCAL_SECTDIFF: u8 = 3;
pub const ARM_RELOC_PB_LA_PTR: u8 = 4;
pub const ARM_RELOC_BR24: u8 = 5;
/// n_desc flag identifying a Thumb function definition in 32-bit ARM.
pub const N_ARM_THUMB_DEF: u16 = 0x0008;
pub const ARM_THUMB_RELOC_BR22: u8 = 6;
pub const ARM_THUMB_32BIT_BRANCH: u8 = 7;
pub const ARM_RELOC_HALF: u8 = 8;
pub const ARM_RELOC_HALF_SECTDIFF: u8 = 9;

pub const X86_64_RELOC_UNSIGNED: u8 = 0;
pub const X86_64_RELOC_SIGNED: u8 = 1;
pub const X86_64_RELOC_BRANCH: u8 = 2;
pub const X86_64_RELOC_GOT_LOAD: u8 = 3;
pub const X86_64_RELOC_GOT: u8 = 4;
pub const X86_64_RELOC_SUBTRACTOR: u8 = 5;
pub const X86_64_RELOC_SIGNED_1: u8 = 6;
pub const X86_64_RELOC_SIGNED_2: u8 = 7;
pub const X86_64_RELOC_SIGNED_4: u8 = 8;
pub const X86_64_RELOC_TLV: u8 = 9;

pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
pub const LC_UUID: u32 = 0x1b;
/// `uuid_command`: cmd + cmdsize + 16 raw bytes.
pub const UUID_CMD_SIZE: u32 = 24;

pub const REBASE_TYPE_POINTER: u8 = 1;
pub const REBASE_OPCODE_DONE: u8 = 0x00;
pub const REBASE_OPCODE_SET_TYPE_IMM: u8 = 0x10;
pub const REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB: u8 = 0x20;
pub const REBASE_OPCODE_DO_REBASE_IMM_TIMES: u8 = 0x50;
pub const REBASE_OPCODE_DO_REBASE_ULEB_TIMES: u8 = 0x60;

pub const BIND_TYPE_POINTER: u8 = 1;
pub const BIND_SPECIAL_DYLIB_FLAT_LOOKUP: i8 = -2;
/// Chained-fixups import ordinal for a location that dyld resolves against
/// the coalesced weak definition of the symbol.
pub const BIND_SPECIAL_DYLIB_WEAK_LOOKUP: i8 = -3;
/// Bind to the executable that loads this image (`-bundle_loader`).
pub const BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE: i8 = -1;
pub const BIND_OPCODE_DONE: u8 = 0x00;
pub const BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB: u8 = 0x20;
pub const BIND_OPCODE_SET_DYLIB_SPECIAL_IMM: u8 = 0x30;
pub const BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM: u8 = 0x40;
pub const BIND_SYMBOL_FLAGS_NON_WEAK_DEFINITION: u8 = 0x8;
pub const BIND_OPCODE_SET_TYPE_IMM: u8 = 0x50;
pub const BIND_OPCODE_SET_ADDEND_SLEB: u8 = 0x60;
pub const BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB: u8 = 0x70;
pub const BIND_OPCODE_DO_BIND: u8 = 0x90;

pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_HASHTYPE_SHA256: u8 = 2;
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
pub const CS_PAGE_SIZE_LOG2: u8 = 12; // 4 KiB hashing pages
pub const CODEDIRECTORY_VERSION: u32 = 0x0002_0400;

/// High bits the linker owns in a compact-unwind encoding word.
pub const UNWIND_IS_NOT_FUNCTION_START: u32 = 0x8000_0000;
pub const UNWIND_HAS_LSDA: u32 = 0x4000_0000;
pub const UNWIND_PERSONALITY_MASK: u32 = 0x3000_0000; // bits 28-29 (index 1..3)
pub const UNWIND_PERSONALITY_SHIFT: u32 = 28;

/// Compact-unwind mode, in bits 24-27. The DWARF mode means "the real
/// information is the FDE at this offset into __eh_frame", with the offset in
/// the low 24 bits. Its number differs by architecture: 3 on arm64, 4 on
/// x86-64, where 3 is `UNWIND_X86_64_MODE_STACK_IND`.
pub const UNWIND_MODE_MASK: u32 = 0x0f00_0000;
pub const UNWIND_ARM64_MODE_DWARF: u32 = 0x0300_0000;
pub const UNWIND_X86_64_MODE_DWARF: u32 = 0x0400_0000;
pub const UNWIND_DWARF_OFFSET_MASK: u32 = 0x00ff_ffff;

pub const UNWIND_SECOND_LEVEL_REGULAR: u32 = 2;

pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;
pub const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct MachHeader {
    pub magic: u32,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct MachHeader64 {
    pub magic: u32,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    pub reserved: u32,
}

/// Common prefix of every load command.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct LoadCommand {
    pub cmd: u32,
    pub cmdsize: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct SegmentCommand64 {
    pub cmd: u32,
    pub cmdsize: u32,
    pub segname: [u8; 16],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub nsects: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct SegmentCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub segname: [u8; 16],
    pub vmaddr: u32,
    pub vmsize: u32,
    pub fileoff: u32,
    pub filesize: u32,
    pub maxprot: i32,
    pub initprot: i32,
    pub nsects: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct Section {
    pub sectname: [u8; 16],
    pub segname: [u8; 16],
    pub addr: u32,
    pub size: u32,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct Section64 {
    pub sectname: [u8; 16],
    pub segname: [u8; 16],
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct SymtabCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct DysymtabCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub ilocalsym: u32,
    pub nlocalsym: u32,
    pub iextdefsym: u32,
    pub nextdefsym: u32,
    pub iundefsym: u32,
    pub nundefsym: u32,
    pub tocoff: u32,
    pub ntoc: u32,
    pub modtaboff: u32,
    pub nmodtab: u32,
    pub extrefsymoff: u32,
    pub nextrefsyms: u32,
    pub indirectsymoff: u32,
    pub nindirectsyms: u32,
    pub extreloff: u32,
    pub nextrel: u32,
    pub locreloff: u32,
    pub nlocrel: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct EntryPointCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub entryoff: u64,
    pub stacksize: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct DylibCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    /// Offset of the name string from the start of this load command.
    pub name_off: u32,
    pub timestamp: u32,
    pub current_version: u32,
    pub compatibility_version: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct DylinkerCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub name_off: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct BuildVersionCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub platform: u32,
    pub minos: u32,
    pub sdk: u32,
    pub ntools: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct LinkeditDataCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub dataoff: u32,
    pub datasize: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct DyldInfoCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub weak_bind_off: u32,
    pub weak_bind_size: u32,
    pub lazy_bind_off: u32,
    pub lazy_bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct Nlist64 {
    pub n_strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

impl Nlist64 {
    pub fn is_ext(&self) -> bool {
        self.n_type & N_EXT != 0
    }
    pub fn is_stab(&self) -> bool {
        self.n_type & N_STAB != 0
    }
    pub fn n_type_field(&self) -> u8 {
        self.n_type & N_TYPE
    }
    pub fn is_undef(&self) -> bool {
        self.n_type_field() == N_UNDF && self.n_sect == 0 && self.n_value == 0
    }
    /// A common (tentative) definition: undefined-typed but with a nonzero
    /// n_value giving its size. Allocated in __common at link time.
    pub fn is_common(&self) -> bool {
        self.is_ext() && self.n_type_field() == N_UNDF && self.n_sect == 0 && self.n_value != 0
    }
    /// Alignment (as a power-of-two exponent) of a common symbol, from n_desc.
    pub fn comm_align(&self) -> u32 {
        ((self.n_desc >> 8) & 0x0f) as u32
    }
    pub fn is_defined_sect(&self) -> bool {
        self.n_type_field() == N_SECT
    }
    /// `N_ABS`: defined as `n_value` itself, in no section.
    pub fn is_absolute(&self) -> bool {
        self.n_type_field() == N_ABS
    }
    /// N_WEAK_DEF coalesces section definitions; it has no meaning for N_ABS.
    pub fn is_weak_def(&self) -> bool {
        self.is_defined_sect() && self.n_desc & N_WEAK_DEF != 0
    }
    pub fn is_private_ext(&self) -> bool {
        self.n_type & N_PEXT != 0
    }
}

/// A relocation entry. The second word packs a C bitfield; on the
/// little-endian targets we support, the fields sit at fixed bit offsets.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug, PartialEq, Eq)]
pub struct RelocationInfo {
    pub r_address: i32,
    pub r_info: u32,
}

/// A byte count representable by Mach-O's two-bit relocation length.
/// Kept distinct from offsets, including when a rewrite is deferred.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldWidth(usize);

impl FieldWidth {
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const FOUR: Self = Self(4);
    pub const EIGHT: Self = Self(8);

    #[inline]
    pub const fn bytes(self) -> usize {
        self.0
    }
}

impl RelocationInfo {
    pub fn symbolnum(&self) -> u32 {
        self.r_info & 0x00ff_ffff
    }
    /// An `ARM64_RELOC_ADDEND` record's addend, which `r_symbolnum` holds as
    /// a signed 24-bit value: LLVM writes it so and ld64 and lld read it so.
    pub fn arm64_addend(&self) -> i64 {
        i64::from(((self.symbolnum() << 8) as i32) >> 8)
    }
    pub fn pcrel(&self) -> bool {
        (self.r_info >> 24) & 1 != 0
    }
    /// Log₂ of the field width in bytes.
    pub fn length(&self) -> u8 {
        ((self.r_info >> 25) & 3) as u8
    }
    pub fn is_extern(&self) -> bool {
        (self.r_info >> 27) & 1 != 0
    }
    pub fn r_type(&self) -> u8 {
        ((self.r_info >> 28) & 0xf) as u8
    }
    #[inline]
    pub fn width(&self) -> FieldWidth {
        FieldWidth(1 << self.length())
    }
    /// Byte count for offset arithmetic. Use `width` for field access.
    #[inline]
    pub fn field_width(&self) -> usize {
        self.width().bytes()
    }
}

/// A 12-byte 32-bit `nlist` record holding the same fields as an
/// [`Nlist64`], its value truncated to 32 bits.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Debug)]
pub struct Nlist {
    pub n_strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u32,
}

impl From<&Nlist64> for Nlist {
    fn from(sym: &Nlist64) -> Self {
        Nlist {
            n_strx: sym.n_strx,
            n_type: sym.n_type,
            n_sect: sym.n_sect,
            n_desc: sym.n_desc,
            n_value: sym.n_value as u32,
        }
    }
}

impl From<&Nlist> for Nlist64 {
    fn from(sym: &Nlist) -> Self {
        Nlist64 {
            n_strx: sym.n_strx,
            n_type: sym.n_type,
            n_sect: sym.n_sect,
            n_desc: sym.n_desc,
            n_value: u64::from(sym.n_value),
        }
    }
}

/// Read a fixed-size 16-byte segment/section name, trimmed at NUL.
pub fn name16(bytes: &[u8; 16]) -> Option<&str> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(16);
    std::str::from_utf8(&bytes[..end]).ok()
}

/// Pack a name into a fixed 16-byte field, truncating at a character boundary.
pub fn to_name16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let mut n = b.len().min(16);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    out[..n].copy_from_slice(&b[..n]);
    out
}

#[cfg(test)]
mod name_tests {
    use super::{name16, to_name16};

    #[test]
    fn fixed_names_do_not_hide_or_create_invalid_utf8() {
        let mut invalid = [0u8; 16];
        invalid[0] = 0xff;
        assert_eq!(name16(&invalid), None);

        let packed = to_name16("123456789012345é");
        assert_eq!(name16(&packed), Some("123456789012345"));
    }
}

#[cfg(test)]
mod version_min_tests {
    use super::version_min_command;

    /// ld64.lld's cutoffs: a simulator takes its device's LC_VERSION_MIN_*
    /// command, up to iOS and tvOS 13 and watchOS 6.
    #[test]
    fn simulators_get_their_device_command() {
        assert_eq!(version_min_command(7, 0x000b_0000, false), Some(0x25));
        assert_eq!(version_min_command(7, 0x000c_0000, false), Some(0x25));
        assert_eq!(version_min_command(7, 0x000d_0000, false), None);
        assert_eq!(version_min_command(8, 0x000b_0000, false), Some(0x2f));
        assert_eq!(version_min_command(8, 0x000d_0000, false), None);
        assert_eq!(version_min_command(9, 0x0005_0000, false), Some(0x30));
        assert_eq!(version_min_command(9, 0x0006_0000, false), None);
        assert_eq!(version_min_command(2, 0x000c_0000, false), None);
        // An arm64 simulator keeps LC_BUILD_VERSION; an old arm64 device does not.
        assert_eq!(version_min_command(7, 0x000b_0000, true), None);
        assert_eq!(version_min_command(2, 0x000b_0000, true), Some(0x25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn struct_sizes_match_abi() {
        assert_eq!(size_of::<MachHeader>(), 28);
        assert_eq!(size_of::<MachHeader64>(), 32);
        assert_eq!(size_of::<SegmentCommand>(), 56);
        assert_eq!(size_of::<SegmentCommand64>(), 72);
        assert_eq!(size_of::<Section>(), 68);
        assert_eq!(size_of::<Section64>(), 80);
        assert_eq!(size_of::<Nlist>(), 12);
        assert_eq!(size_of::<SymtabCommand>(), 24);
        assert_eq!(size_of::<DysymtabCommand>(), 80);
        assert_eq!(size_of::<EntryPointCommand>(), 24);
        assert_eq!(size_of::<DylibCommand>(), 24);
        assert_eq!(size_of::<BuildVersionCommand>(), 24);
        assert_eq!(size_of::<LinkeditDataCommand>(), 16);
        assert_eq!(size_of::<DyldInfoCommand>(), 48);
        assert_eq!(size_of::<Nlist64>(), 16);
        assert_eq!(size_of::<RelocationInfo>(), 8);
    }
}

/// FairPlay range metadata for a 64-bit Mach-O image.
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const ENCRYPTION_INFO_64_CMD_SIZE: u32 = 24;

/// A synthetic `$ld$previous` provider and its original explicit input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviousDylib {
    pub provider: usize,
    pub parent: usize,
    pub symbols: Vec<Vec<u8>>,
}

/// The segments a link treats by name: input there is not ordinary code
/// or data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    Text,
    /// `__LD`: linker input, such as compact unwind.
    Ld,
    /// `__LLVM`: embedded bitcode and call-graph profiles.
    Llvm,
    /// `__DWARF`: debug information.
    Dwarf,
    Other,
}

impl Segment {
    /// The segment's name; none for [`Segment::Other`].
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::Text => "__TEXT",
            Self::Ld => "__LD",
            Self::Llvm => "__LLVM",
            Self::Dwarf => "__DWARF",
            Self::Other => return None,
        })
    }
    /// Whether `segname` is this segment's: one comparison for a named one.
    #[inline]
    pub fn is(self, segname: &str) -> bool {
        match self.name() {
            Some(name) => segname == name,
            None => Self::of(segname) == Self::Other,
        }
    }
    #[inline]
    pub fn of(segname: &str) -> Self {
        match segname {
            "__TEXT" => Self::Text,
            "__LD" => Self::Ld,
            "__LLVM" => Self::Llvm,
            "__DWARF" => Self::Dwarf,
            _ => Self::Other,
        }
    }
}

/// The sections a link treats by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionKind {
    CompactUnwind,
    EhFrame,
    ObjcImageInfo,
    ModInitFunc,
    ModTermFunc,
    InitOffsets,
    CgProfile,
    /// The linker's own sections, which it makes and then finds again.
    Stubs,
    StubHelper,
    ObjcStubs,
    Got,
    ThreadPtrs,
    UnwindInfo,
    Other,
}

impl SectionKind {
    /// The section's name; none for [`SectionKind::Other`].
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::CompactUnwind => "__compact_unwind",
            Self::EhFrame => "__eh_frame",
            Self::ObjcImageInfo => "__objc_imageinfo",
            Self::ModInitFunc => "__mod_init_func",
            Self::ModTermFunc => "__mod_term_func",
            Self::InitOffsets => "__init_offsets",
            Self::CgProfile => "__cg_profile",
            Self::Stubs => "__stubs",
            Self::StubHelper => "__stub_helper",
            Self::ObjcStubs => "__objc_stubs",
            Self::Got => "__got",
            Self::ThreadPtrs => "__thread_ptrs",
            Self::UnwindInfo => "__unwind_info",
            Self::Other => return None,
        })
    }
    /// Whether `sectname` is this kind's: one comparison for a named kind,
    /// so hot per-atom checks cost what comparing the name did.
    #[inline]
    pub fn is(self, sectname: &str) -> bool {
        match self.name() {
            Some(name) => sectname == name,
            None => Self::of(sectname) == Self::Other,
        }
    }
    #[inline]
    pub fn of(sectname: &str) -> Self {
        match sectname {
            "__compact_unwind" => Self::CompactUnwind,
            "__eh_frame" => Self::EhFrame,
            "__objc_imageinfo" => Self::ObjcImageInfo,
            "__mod_init_func" => Self::ModInitFunc,
            "__mod_term_func" => Self::ModTermFunc,
            "__init_offsets" => Self::InitOffsets,
            "__cg_profile" => Self::CgProfile,
            "__stubs" => Self::Stubs,
            "__stub_helper" => Self::StubHelper,
            "__objc_stubs" => Self::ObjcStubs,
            "__got" => Self::Got,
            "__thread_ptrs" => Self::ThreadPtrs,
            "__unwind_info" => Self::UnwindInfo,
            _ => Self::Other,
        }
    }
}

/// Whether a later incremental link may place atoms in this output section:
/// plain code, data, C strings, literal pools, zerofill, and thread-local
/// variables with their initial values. dyld sets every thread variable
/// descriptor it finds, so spare zeroed ones are harmless. Sections the runtime
/// walks as arrays of other things (initializers, Objective-C and Swift
/// lists), linker-built tables and unwind sections may not: a change there
/// links in full.
fn incremental_section(segname: &str, sectname: &str, flags: u32) -> bool {
    const REGULAR: u32 = 0;
    const ZEROFILL: u32 = 1;
    const CSTRINGS: u32 = 2;
    const THREAD_LOCAL: [u32; 3] = [0x11, 0x12, 0x13];
    const LITERALS: [u32; 3] = [3, 4, 0xe];
    let kind = flags & SECTION_TYPE;
    // DWARF unwind: a patch adds its changed objects' frames, which
    // `__unwind_info` then names by offset.
    let frames = Segment::Text.is(segname) && SectionKind::EhFrame.is(sectname);
    frames
        || matches!(segname, "__TEXT" | "__DATA" | "__DATA_CONST")
            && (matches!(kind, REGULAR | ZEROFILL | CSTRINGS)
                || LITERALS.contains(&kind)
                || THREAD_LOCAL.contains(&kind))
            && !(sectname.starts_with("__objc")
                || sectname.starts_with("__swift")
                || matches!(sectname, "__cfstring" | "__unwind_info" | "__const_objcinfo"))
}

/// Custom data arrays are enumerated to their advertised end, including read-only ones in __TEXT.
fn exact_data(seg: &str, name: &str, flags: u32) -> bool {
    matches!(seg, "__DATA" | "__DATA_CONST" | "__TEXT")
        && matches!(flags & (SECTION_TYPE | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS), 0 | 1)
        && !matches!(name, "__text" | "__eh_frame" | "__data" | "__bss" | "__common" | "__const")
}

/// Some fixed runtime arrays also require their exact advertised length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SectionPolicy {
    Fixed,
    FixedExact,
    Expandable,
    Exact,
}

impl SectionPolicy {
    #[inline]
    pub fn of(seg: &str, name: &str, flags: u32) -> Self {
        match (incremental_section(seg, name, flags), exact_data(seg, name, flags)) {
            (true, false) => Self::Expandable,
            (true, true) => Self::Exact,
            (false, true) => Self::FixedExact,
            (false, false) => Self::Fixed,
        }
    }
    #[inline]
    pub fn can_place(self) -> bool {
        matches!(self, Self::Expandable | Self::Exact)
    }
    #[inline]
    pub fn exact(self) -> bool {
        matches!(self, Self::Exact | Self::FixedExact)
    }
}
