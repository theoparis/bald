use anyhow::{Context, Result};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_error::implementation::integer_context_message as int_context_message;
use bald_incremental_slots::IncrementalSlack;
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, OutputSectionId};
use bald_macho_names::NameId;
use bald_macho_types::{
    ARM_RELOC_BR24, ARM_RELOC_PB_LA_PTR, ARM_THUMB_32BIT_BRANCH, ARM_THUMB_RELOC_BR22, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL,
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86_64, DylibCommand, FieldWidth, LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_RPATH, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
    X86_64_RELOC_TLV,
};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::{FxHashMap, FxHashSet};
const PAGEZERO_SIZE: u64 = 0x1_0000_0000;
pub const SYMTAB_CMD_SIZE: u32 = 24;
pub const DYSYMTAB_CMD_SIZE: u32 = 80;
pub const BUILD_VERSION_CMD_SIZE: u32 = 24;
pub const DYLD_INFO_CMD_SIZE: u32 = 48;
pub const MAIN_CMD_SIZE: u32 = 24;
pub const ROUTINES_64_CMD_SIZE: u32 = 72;
pub const LINKEDIT_DATA_CMD_SIZE: u32 = 16;
pub const ARM_THREAD_STATE64: u32 = 6;
pub const ARM_THREAD_STATE64_COUNT: u32 = 68; // 34 u64 registers, counted in u32s
pub const X86_THREAD_STATE64: u32 = 4;
pub const X86_THREAD_STATE64_COUNT: u32 = 42; // 21 u64 registers, counted in u32s
pub const ARM_THREAD_STATE: u32 = 1;
pub const ARM_THREAD_STATE_COUNT: u32 = 17; // r0-r12, sp, lr, pc, cpsr
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    Arm64,
    X86_64,
    /// 32-bit ARM (armv7 family): 28-byte headers, 4-byte pointers.
    Arm,
}
/// Architectures with 64-bit load commands and relocation fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch64 {
    Arm64,
    X86_64,
}
impl Arch64 {
    pub const fn arch(self) -> Arch {
        match self {
            Self::Arm64 => Arch::Arm64,
            Self::X86_64 => Arch::X86_64,
        }
    }
}
/// Layout of an architecture's __LD,__compact_unwind records.
#[derive(Clone, Copy)]
pub struct CompactUnwindRecord(u64);
impl CompactUnwindRecord {
    pub const fn bytes(self) -> u64 {
        self.0
    }
    pub const fn index(self, offset: u64) -> usize {
        (offset / self.0) as usize
    }
    pub const fn span(self, count: usize) -> u64 {
        count as u64 * self.0
    }
}
impl Arch {
    pub const fn as_64(self) -> Option<Arch64> {
        match self {
            Arch::Arm64 => Some(Arch64::Arm64),
            Arch::X86_64 => Some(Arch64::X86_64),
            Arch::Arm => None,
        }
    }
    pub fn from_cputype(ct: i32) -> Option<Arch> {
        match ct {
            CPU_TYPE_ARM64 => Some(Arch::Arm64),
            CPU_TYPE_X86_64 => Some(Arch::X86_64),
            CPU_TYPE_ARM => Some(Arch::Arm),
            _ => None,
        }
    }
    /// Page size for VM/file alignment (arm64 is 16 KiB, others 4 KiB).
    pub fn page(self) -> u64 {
        match self {
            Arch::Arm64 => 0x4000,
            Arch::X86_64 | Arch::Arm => 0x1000,
        }
    }
    pub fn cputype(self) -> i32 {
        match self {
            Arch::Arm64 => CPU_TYPE_ARM64,
            Arch::X86_64 => CPU_TYPE_X86_64,
            Arch::Arm => CPU_TYPE_ARM,
        }
    }
    pub fn cpusubtype(self) -> i32 {
        match self {
            Arch::Arm64 => CPU_SUBTYPE_ARM64_ALL,
            Arch::X86_64 => CPU_SUBTYPE_X86_64_ALL,
            Arch::Arm => bald_macho_types::CPU_SUBTYPE_ARM_V7,
        }
    }
    pub fn stub_size(self) -> usize {
        match self {
            Arch::Arm64 => 12, // adrp + ldr + br
            Arch::X86_64 => 6, // jmpq *GOT(%rip)
            Arch::Arm => bald_macho_arm::IMPORT_STUB_SIZE,
        }
    }
    /// Bytes in one `__LD,__compact_unwind` record: five fields, three of
    /// them pointers (start, personality, LSDA).
    pub const fn compact_unwind_record(self) -> CompactUnwindRecord {
        CompactUnwindRecord(3 * self.ptr_size() + 2 * 4)
    }
    /// Whether headers and pointers are the 64-bit forms.
    pub const fn is_64(self) -> bool {
        self.as_64().is_some()
    }
    /// Pointer width in bytes: GOT, thread-pointer and selector slots.
    pub const fn ptr_size(self) -> u64 {
        if self.is_64() { 8 } else { 4 }
    }
    /// Mach-O header size: 32 bytes, or 28 without the reserved word.
    pub const fn header_size(self) -> u64 {
        if self.is_64() { 32 } else { 28 }
    }
    /// Default `__PAGEZERO` span for an executable on this arch.
    pub const fn pagezero_size(self) -> u64 {
        if self.is_64() { PAGEZERO_SIZE } else { 0x1000 }
    }
    /// Size of one segment command with `nsects` section records.
    pub const fn segment_command_size(self, nsects: u32) -> u32 {
        if self.is_64() { 72 + 80 * nsects } else { 56 + 68 * nsects }
    }
}
pub fn validate_architecture<'a>(mut inputs: impl Iterator<Item = (&'a str, i32)>) -> Result<Arch> {
    let (_, first_cputype) =
        inputs.next().ok_or_else(|| bald_error::unsupported("no inputs, or unsupported Mach-O architecture"))?;
    let arch = Arch::from_cputype(first_cputype)
        .ok_or_else(|| bald_error::unsupported("no inputs, or unsupported Mach-O architecture"))?;
    for (name, cputype) in inputs {
        if Arch::from_cputype(cputype) != Some(arch) {
            return Err(bald_error::unsupported(format!(
                "{}: mixed or unsupported architecture (cputype {:#x})",
                name, cputype
            )));
        }
    }
    Ok(arch)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// Self-contained static executable (LC_UNIXTHREAD, no dyld).
    Executable,
    /// Shared library (MH_DYLIB, base 0, LC_ID_DYLIB, exports + rebases).
    Dylib,
    /// Loadable module (MH_BUNDLE): laid out exactly like a dylib, but
    /// dlopen'd rather than linked against, so it carries no LC_ID_DYLIB.
    Bundle,
}
/// `OutputKind::Executable` is a command-line choice; whether it uses dyld is
/// only known after dependency discovery. Carry this enum after that point so
/// impossible combinations of `dylib`, `bundle`, `dynamic_executable`, and
/// `has_dyld` booleans cannot enter layout or emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    StaticExecutable,
    DynamicExecutable,
    Dylib,
    Bundle,
    /// A kernel extension (MH_KEXT_BUNDLE): laid out like a bundle, but
    /// loaded into the kernel, which reads its relocations rather than
    /// dyld applying fixups.
    Kext,
}
impl OutputKind {
    pub fn from_flags(shared: bool, bundle: bool) -> Self {
        if bundle {
            Self::Bundle
        } else if shared {
            Self::Dylib
        } else {
            Self::Executable
        }
    }
    /// The linker-defined symbol at the image's Mach-O header.
    pub const fn header_symbol(self) -> &'static [u8] {
        match self {
            Self::Executable => b"__mh_execute_header",
            Self::Dylib => b"__mh_dylib_header",
            Self::Bundle => b"__mh_bundle_header",
        }
    }
}
/// Permission for dyld-only records, derived from the resolved image mode.
#[derive(Clone, Copy)]
pub struct Dyld(());
impl OutputMode {
    pub const fn dyld(self) -> Option<Dyld> {
        if self.has_dyld() { Some(Dyld(())) } else { None }
    }
    pub const fn header_symbol(self) -> &'static [u8] {
        match self {
            Self::StaticExecutable | Self::DynamicExecutable => OutputKind::Executable,
            Self::Dylib => OutputKind::Dylib,
            Self::Bundle | Self::Kext => OutputKind::Bundle,
        }
        .header_symbol()
    }
    #[inline]
    /// `kext` is `-kext`, which makes the image MH_KEXT_BUNDLE.
    pub const fn resolve(kind: OutputKind, has_dependencies: bool, kext: bool) -> Self {
        match kind {
            OutputKind::Executable if has_dependencies => Self::DynamicExecutable,
            OutputKind::Executable => Self::StaticExecutable,
            OutputKind::Dylib => Self::Dylib,
            OutputKind::Bundle if kext => Self::Kext,
            OutputKind::Bundle => Self::Bundle,
        }
    }
    #[inline]
    pub const fn is_dylib_like(self) -> bool {
        matches!(self, Self::Dylib | Self::Bundle | Self::Kext)
    }
    #[inline]
    pub const fn is_bundle(self) -> bool {
        matches!(self, Self::Bundle | Self::Kext)
    }
    #[inline]
    pub const fn is_kext(self) -> bool {
        matches!(self, Self::Kext)
    }
    #[inline]
    pub const fn is_dynamic_executable(self) -> bool {
        matches!(self, Self::DynamicExecutable)
    }
    #[inline]
    pub const fn has_dyld(self) -> bool {
        !matches!(self, Self::StaticExecutable)
    }
}
/// LC_SOURCE_VERSION: cmd, cmdsize and a packed version.
pub const SOURCE_VERSION_CMD_SIZE: u32 = 16;
/// Device dyld back-deploys them earlier than the corresponding simulator;
/// macOS keeps architecture-specific defaults.
pub fn chained_fixups_by_default(arch: Arch, (platform, minos, _): (u32, u32, u32)) -> bool {
    if arch == Arch::Arm {
        return false;
    }
    let major = minos >> 16;
    match platform {
        // macOS
        1 => major >= if arch == Arch::X86_64 { 13 } else { 12 },
        2 => minos >= 0x000d_0400, // iOS back-deployment to 13.4
        3 => major >= 14,
        4 => major >= 7,
        6 => major >= 15,
        7 | 8 => major >= 16,
        9 => major >= 9,
        _ => true,
    }
}
/// ld64 began emitting source versions for the 2012 deployment targets.
pub fn source_version_by_default((platform, minos, _): (u32, u32, u32)) -> bool {
    match platform {
        1 => minos >= 0x000a_0800,
        2 | 7 => minos >= 6 << 16,
        _ => true,
    }
}
/// Like ld64.lld, `-e` uses the exact symbol spelling. `-e _start` names C `start`, never `__start`.
pub fn entry_candidates(entry: &str, static_executable: bool) -> Vec<String> {
    if entry.is_empty() {
        vec![String::from(if static_executable { "start" } else { "_main" })]
    } else {
        vec![entry.to_string()]
    }
}
/// How the output loads one dylib, as the command line named it.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct DylibUse {
    /// `-weak_library`, `-weak-l`, `-weak_framework`: LC_LOAD_WEAK_DYLIB.
    pub weak: bool,
    /// Made weak because every live import is optional, rather than by an option.
    pub optional: bool,
    /// `-reexport_library`, `-reexport-l`, `-reexport_framework`:
    /// LC_REEXPORT_DYLIB, so clients see its exports as the output's.
    pub reexport: bool,
    /// `-upward_library`, `-upward-l`, `-upward_framework` in a dylib:
    /// LC_LOAD_UPWARD_DYLIB, a dependency that may also depend on it.
    pub upward: bool,
    /// `-needed_library`, `-needed-l`, `-needed_framework`: kept even when
    /// `-dead_strip_dylibs` finds nothing used from it.
    pub needed: bool,
    /// Named only by an object's LC_LINKER_OPTION: loaded only if used, as
    /// Apple `ld` loads auto-linked libraries.
    pub autolinked: bool,
    /// Original input whose re-export exposes this implicit library. Symbol
    /// lookup follows that input, while load commands retain their own order.
    pub reexport_parent: Option<usize>,
}

#[derive(Clone, Default, Debug)]
pub struct HeaderOptions<'a> {
    /// ld64.lld profile-guided atom ordering; enabled by the driver by default.
    pub call_graph_profile_sort: bool,
    /// Arm64 12-byte selector stubs which branch to the dispatcher.
    pub objc_stubs_small: bool,
    pub encryptable: bool,
    pub platform_variant: Option<(u32, u32, u32)>,
    pub keep_icf_stabs: bool,
    pub cpu_subtype: Option<i32>,
    /// `-application_extension`: MH_APP_EXTENSION_SAFE.
    pub app_extension_safe: bool,
    /// `-mark_dead_strippable_dylib`: MH_DEAD_STRIPPABLE_DYLIB.
    pub dead_strippable_dylib: bool,
    /// `-stack_size`: LC_MAIN's stack size; 0 keeps the system default.
    pub stack_size: u64,
    /// `-umbrella`: LC_SUB_FRAMEWORK, naming the umbrella framework.
    pub umbrella: Option<&'a str>,
    /// `-no_uuid`: no LC_UUID.
    pub no_uuid: bool,
    /// `-no_function_starts`: no LC_FUNCTION_STARTS.
    pub no_function_starts: bool,
    /// `-no_adhoc_codesign`: no LC_CODE_SIGNATURE, and no signature.
    pub no_code_signature: bool,
    /// `-pagezero_size`, page-aligned: an executable's __PAGEZERO, and so
    /// its __TEXT address. Zero leaves the segment out.
    pub pagezero_size: Option<u64>,
    /// `-image_base`: a dylib's or bundle's preferred load address.
    pub image_base: u64,
    /// `-segaddr`: segments placed at a fixed address, as a kernel's __HIB
    /// and __TEXT are.
    pub segaddrs: &'a [(String, u64)],
    /// Explicit segment order and segment alignment.
    pub segment_order: &'a [String],
    pub segalign: Option<u64>,
    /// `-source_version`, packed A.B.C.D.E as 24.10.10.10.10 bits.
    pub source_version: u64,
    pub no_source_version: bool,
    pub no_version_command: bool,
    pub no_dysymtab: bool,
    /// `--incremental`: lay the image out with room for a later link to
    /// patch it in place.
    pub incremental: bool,
    /// `-no_pie` for x86-64: no MH_PIE, and so no rebases.
    pub no_pie: bool,
    /// Static executable with loader-applied rebases.
    pub static_pie: bool,
    /// Firmware-style rebases in __TEXT,__thread_starts.
    pub threaded_starts_section: bool,
    /// Initializer tables contain header-relative 32-bit offsets.
    pub init_offsets: bool,
    /// `-no_data_in_code_info`: no LC_DATA_IN_CODE.
    pub no_data_in_code: bool,
    /// Commands holding only a string, as (cmd, string): LC_SUB_CLIENT,
    /// LC_DYLD_ENVIRONMENT.
    pub string_commands: Vec<(u32, String)>,
    /// Segment protection overrides, including the header-bearing __TEXT.
    pub segment_protections: &'a [(String, i32, i32)],
    /// `-data_const` (lld's sections move to __DATA_CONST) or
    /// `-no_data_const` (nothing does); without either, `data_const_default`.
    pub data_const: Option<bool>,
    pub data_const_default: bool,
    /// `-rename_section`, then `-rename_segment`.
    pub section_renames: &'a [[String; 4]],
    pub segment_renames: &'a [(String, String)],
    /// `-export_dynamic`: an executable's globals are dead-strip roots.
    pub export_dynamic: bool,
    /// `--deduplicate-strings` / `--no-deduplicate-strings`, when given.
    pub deduplicate_strings: Option<bool>,
    pub separate_cstring_literals: bool,
    /// `-non_global_symbols_(no_)strip_list`: (keep the matches, patterns).
    pub local_symbols: Option<(bool, &'a [BytePattern])>,
}

impl HeaderOptions<'_> {
    /// Load commands these add to the fixed set, less those they remove.
    pub fn command_count_change(&self, mode: OutputMode) -> i32 {
        i32::from(matches!(mode, OutputMode::Dylib) && self.umbrella.is_some())
            + i32::from(self.platform_variant.is_some() && !self.no_version_command)
            + i32::from(self.encryptable)
            + i32::try_from(self.string_commands.len()).unwrap_or(i32::MAX)
            - i32::from(self.no_data_in_code)
            - i32::from(self.no_uuid)
            - i32::from(self.no_function_starts)
            - i32::from(self.no_code_signature)
            - i32::from(self.no_source_version)
            - i32::from(self.no_version_command)
            - i32::from(self.no_dysymtab)
            // Only an executable has a __PAGEZERO to drop; a bundle never had one.
            - i32::from(!mode.is_dylib_like() && (self.base(mode) == 0 || self.pagezero_size == Some(0)))
    }

    /// Whether a later link may patch the image: not when these options
    /// lay it out or encode it in ways the patcher does not reproduce.
    pub fn patchable(&self) -> bool {
        !self.init_offsets
            && !self.no_pie
            && self.image_base == 0
            && self.segaddrs.is_empty()
            && self.segment_order.is_empty()
            && self.segalign.is_none()
            && !self.export_dynamic
            && self.data_const.is_none()
            && self.deduplicate_strings.is_none()
            && self.local_symbols.is_none()
            && self.section_renames.is_empty()
            && self.segment_renames.is_empty()
    }

    /// The image's base address: an executable's starts after __PAGEZERO.
    pub fn base(&self, mode: OutputMode) -> u64 {
        self.base_for(mode, Arch::Arm64)
    }

    /// [`Self::base`] for a target arch: 32-bit executables default to a
    /// one-page `__PAGEZERO` instead of the 64-bit 4 GiB span. A static
    /// executable (or -no_pie) with an explicit `-image_base` lays its
    /// first segment there instead, with __PAGEZERO spanning up to it.
    pub fn base_for(&self, mode: OutputMode, arch: Arch) -> u64 {
        if let Some((_, addr)) = self.segaddrs.iter().rev().find(|(segment, _)| segment == "__TEXT") {
            return *addr;
        }
        if mode.is_dylib_like() || self.image_base != 0 {
            self.image_base
        } else {
            self.pagezero_size.unwrap_or_else(|| arch.pagezero_size())
        }
    }
}

/// Original IR facts needed to prove native-only incremental edits safe.
#[derive(Clone, Default)]
pub struct LtoFacts {
    pub definitions: Vec<(Vec<u8>, bool)>,
    pub references: Vec<(Vec<u8>, bool)>,
}

#[derive(Clone, Copy)]
pub struct MachoOpts<'a> {
    /// Immutable command-line settings shared across alias and dead-strip passes.
    pub args: &'a bald_args_macho::MachoArgs,
    pub lto_facts: &'a LtoFacts,
    /// Original hidden IR definitions still own their external names after optimization.
    pub lto_hidden_definitions: &'a FxHashSet<Vec<u8>>,
    /// Pre-codegen strong imports affect library use, not emitted dead symbols.
    pub lto_strong_references: &'a [Vec<u8>],
    /// Binding seen before optimization, including references LTO removed.
    pub lto_references: &'a [(Vec<u8>, bool)],
    pub replan: Option<&'a bald_relink_reuse::Session>,
    pub kind: OutputKind,
    pub entry: &'a str,
    /// LC_ID_DYLIB install name for a dylib (defaults to the output path).
    pub install_name: Option<&'a str>,
    /// Emit `LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_EXPORTS_TRIE` instead of the
    /// classic `LC_DYLD_INFO_ONLY` opcode streams (`-no_fixup_chains` clears it).
    pub chained_fixups: bool,
    pub optimize_hints: bool,
    /// `-exported_symbols_list`: when present, only these names are exported.
    /// Entries may end in `*`, which ld64 treats as a prefix wildcard.
    ///
    /// rustc builds every proc-macro dylib with a list naming one symbol:
    /// the plugin is loaded into a rustc that already has its own copy of
    /// std, and exporting everything would put two definitions of the same
    /// names in one flat namespace.
    pub exported_symbols: Option<&'a [BytePattern]>,
    /// `-unexported_symbols_list`: names forced to local, whatever else says.
    pub unexported_symbols: Option<&'a [BytePattern]>,
    /// `-reexported_symbols_list`: dylib symbols the export trie re-exports.
    pub reexported_symbols: Option<&'a [BytePattern]>,
    /// `-order_file`: target-selected symbols and object constraints for atom order.
    pub order_file: Option<&'a [BytePattern]>,
    /// `--icf`: fold identical code atoms. `Safe` folds nothing on Mach-O —
    /// there is no address-significance table to prove it by (see
    /// bald-macho-icf).
    pub icf: bald_macho_atoms::IcfMode,
    /// The opened output, for writing the image's segments while its
    /// symbol table is still being built.
    pub early_output: Option<&'a std::fs::File>,
    /// Leave the link's own structures for process exit to reclaim.
    pub retain_link: bool,
    /// Hand the objects and their placements back with the image, for a
    /// snapshot that lets a later link patch this output.
    pub record_patch: bool,
    /// `-rpath`: directories dyld searches for `@rpath/...` dependencies.
    pub rpaths: &'a [Vec<u8>],
    /// `-x` (or `-s`): omit local symbols from the output symbol table.
    pub discard_locals: bool,
    /// `-sectcreate`: (segment, section, contents) to emit verbatim.
    pub sectcreate: &'a [(String, String, Vec<u8>)],
    /// `-alias`: (existing symbol, new name) pairs.
    pub aliases: &'a [(String, String)],
    /// `-S`: leave the debug map out. The DWARF it points at is unaffected —
    /// this only drops the stabs that say where to find it.
    pub strip_debug: bool,
    /// `-init`: a symbol to run when the image is loaded, besides the initialisers the inputs carry.
    pub init: Option<&'a str>,
    pub emit_map: bool,
    /// `--print-symbol-order`: keep the call-graph profile's symbol order.
    pub print_symbol_order: bool,
    pub header: &'a HeaderOptions<'a>,
    /// `-bundle_loader`: the loading executable's exports (and below, its weak and sorted TLV ones).
    pub loader_exports: &'a [Vec<u8>],
    pub previous_dylibs: &'a [bald_macho_types::PreviousDylib],
    pub loader_weak_exports: &'a [Vec<u8>],
    pub loader_thread_local_exports: &'a [Vec<u8>],
    /// `-u`: names that must be defined; dead stripping keeps them.
    pub undefined: &'a [String],
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<&'a str>,
    /// `-max_default_common_align` as a power of two (ld64's default 15):
    /// a common symbol without an alignment is aligned to its size, to this.
    pub max_default_common_align: u8,
}

#[derive(Clone)]
pub struct SegOut {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    /// segment_command_64.flags, e.g. SG_READ_ONLY for __DATA_CONST.
    pub flags: u32,
    /// Identities within `out_secs`, in emission order.
    pub members: Vec<OutputSectionId>,
}

#[inline]
pub fn section_policy(seg: &str, name: &str, flags: u32) -> bald_macho_types::SectionPolicy {
    bald_macho_types::SectionPolicy::of(seg, name, flags)
}

/// Allocated bytes and the reserve hidden from section_64 readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionExtent {
    size: u64,
    private_tail: u64,
}
impl From<u64> for SectionExtent {
    fn from(size: u64) -> Self {
        Self { size, private_tail: 0 }
    }
}
impl SectionExtent {
    pub fn checked(size: u64, private_tail: u64) -> Option<Self> {
        (private_tail <= size).then_some(Self { size, private_tail })
    }
    /// Publish exactly the bytes consumed by the placement cursor.
    pub fn with_used(self, used: u64) -> Option<Self> {
        Some(Self { private_tail: self.size.checked_sub(used)?, ..self })
    }
    /// Grow a fresh allocation and hide the reserve for exact-sized sections.
    pub fn with_reserve(self, reserve: u64, private: bool) -> Option<Self> {
        Some(Self { size: self.size.checked_add(reserve)?, private_tail: if private { reserve } else { 0 } })
    }
    pub fn allocated(self) -> u64 {
        self.size
    }
    pub fn visible(self) -> u64 {
        self.size - self.private_tail
    }
    pub fn parts(self) -> (u64, u64) {
        (self.size, self.private_tail)
    }
}

/// Code and unwind frames get their configured slack. Large, expandable
/// data atoms get an eighth extra. Shared literals and TLS keep their exact size.
pub fn incremental_atom_slot(segname: &str, sectname: &str, flags: u32, size: u64, slack: IncrementalSlack) -> u64 {
    let frames_slack = slack.frames;
    if flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0 {
        return bald_incremental_slots::incremental_code_slot(size, slack.code);
    }
    // __unwind_info locates each frame by offset, so gaps between atoms are safe.
    if text_eh_frame(segname, sectname) {
        return if frames_slack == 0 { size } else { (size + size * frames_slack / 1000 + 32).next_multiple_of(8) };
    }
    let plain = matches!(flags & bald_macho_types::SECTION_TYPE, 0 | 1);
    if size >= 4096 && plain && section_policy(segname, sectname, flags) == bald_macho_types::SectionPolicy::Expandable
    {
        // A corrupt zero-fill size saturates, for the caller's sum to refuse.
        size.saturating_add(size / 8).checked_next_multiple_of(16).unwrap_or(u64::MAX)
    } else {
        size
    }
}

/// Reserve common section kinds so a first new static or constant can patch.
pub fn add_incremental_sections(sections: &mut Vec<OutSec>) {
    const NAMES: &str =
        "__TEXT__const__cstring__literal4__literal8__literal16__gcc_except_tab__DATA__data__objc_selrefs__bss";
    const COMMON: [(u8, u8, u8, u8, u32, u32); 10] = [
        (0, 6, 6, 13, 0x0, 4),
        (0, 6, 13, 22, 0x2, 0),
        (0, 6, 22, 32, 0x3, 2),
        (0, 6, 32, 42, 0x4, 3),
        (0, 6, 42, 53, 0xe, 4),
        (0, 6, 53, 69, 0x0, 2),
        (69, 75, 75, 81, 0x0, 3),
        (69, 75, 81, 95, 0x1000_0005, 3),
        (69, 75, 6, 13, 0x0, 3),
        (69, 75, 95, 100, 0x1, 3),
    ];
    // A first initialised thread-local beside zero-filled ones.
    let tlv = ("__DATA", "__thread_data", 0x11, 3);
    let thread_data = (sections.iter().any(|s| s.flags & 0xff == 0x12)).then_some(tlv);
    let objc_info = (!sections.iter().any(|s| s.is_section(bald_macho_types::SectionKind::ObjcImageInfo))).then_some((
        "__DATA",
        "__const_objcinfo",
        0,
        2,
    ));
    let name = |a: u8, b: u8| &NAMES[a as usize..b as usize];
    let common = COMMON.into_iter().map(|(a, b, c, d, f, l)| (name(a, b), name(c, d), f, l));
    for (segname, sectname, flags, align_pow2) in common.chain(thread_data).chain(objc_info) {
        let routed = |seg: &str| seg == segname || segname == "__DATA" && seg == "__DATA_CONST";
        if !(sections.iter()).any(|section| routed(&section.segname) && section.sectname == sectname) {
            sections.push(OutSec {
                segname: segname.into(),
                sectname: sectname.into(),
                flags,
                align_pow2,
                extent: 0u64.into(),
                addr: 0,
                offset: 0,
                zerofill: flags == 0x1,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
        }
    }
}

/// The room an incremental image keeps at the end of an output section:
/// a quarter of its size, at least 16 KiB, for atoms a patch moves or adds;
/// and for `__unwind_info`, which a patch re-encodes whole, room for a
/// quarter more entries. Every thread gets a copy of the thread-local
/// values, so those keep less: a quarter, at least 1 KiB; and descriptors
/// stay whole, 24 bytes each.
pub fn incremental_reserve(section: &OutSec) -> u64 {
    if section.in_segment(bald_macho_types::Segment::Text)
        && section.is_section(bald_macho_types::SectionKind::UnwindInfo)
    {
        return (section.extent.allocated() / 4 + 4096).next_multiple_of(4);
    }
    // Frames past the offsets compact unwind can name would be no use.
    if section.in_segment(bald_macho_types::Segment::Text) && section.is_section(bald_macho_types::SectionKind::EhFrame)
    {
        let largest = largest_slot(section);
        let wanted = (section.extent.allocated() / 4).max(16 << 10).max(largest + largest / 8);
        return wanted.min(FRAMES_LIMIT.saturating_sub(section.extent.allocated() + (64 << 10))) / 16 * 16;
    }
    if !section_policy(&section.segname, &section.sectname, section.flags).can_place() {
        return 0;
    }
    match section.flags & bald_macho_types::SECTION_TYPE {
        0x11 | 0x12 => (section.extent.allocated() / 4).max(1 << 10).next_multiple_of(16),
        0x13 => (section.extent.allocated() / 4 / 24 + 32) * 24,
        // Enough, too, for the largest atom to move once: a C or C++
        // object's whole section is one.
        _ => {
            let largest = largest_slot(section);
            let wanted = (section.extent.allocated() / 4).max(16 << 10).max(largest.saturating_add(largest / 8));
            wanted.checked_next_multiple_of(16).unwrap_or(u64::MAX)
        }
    }
}

/// Compact unwind names a function's DWARF frame by a 24-bit offset into
/// `__eh_frame`, which the section must stay within.
const FRAMES_LIMIT: u64 = 1 << 24;

/// The slack, in thousandths, `frames` bytes of DWARF frames get in an
/// incremental image: half the room left under the offsets compact unwind
/// can name, less a margin, and at most a quarter. The other half is the
/// section's reserve.
pub fn eh_frame_slack(frames: u64) -> u64 {
    (FRAMES_LIMIT.saturating_sub(frames + (1 << 20)) / 2 * 1000).checked_div(frames).map_or(250, |slack| slack.min(250))
}

/// The largest room any of a laid-out section's atoms takes.
fn largest_slot(section: &OutSec) -> u64 {
    let mut offsets: Vec<u64> = section.parts.iter().map(|&(_, offset)| offset).collect();
    offsets.sort_unstable();
    offsets.push(section.extent.allocated());
    offsets.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap_or(0)
}

/// A merged output section (all input sections sharing a seg/sect name).
#[derive(Clone)]
pub struct OutSec {
    pub segname: String,
    pub sectname: String,
    pub flags: u32,
    pub align_pow2: u32,
    pub extent: SectionExtent,
    pub addr: u64,
    /// File offset of the section's bytes; 0 for zerofill.
    pub offset: u32,
    pub zerofill: bool,
    /// section_64.reserved1/reserved2: for __stubs/__got these carry the
    /// indirect-symbol-table start index and (stubs) the per-entry size.
    pub reserved1: u32,
    pub reserved2: u32,
    /// (object index, input section index, offset within this out section).
    pub parts: Vec<(AtomId, u64)>,
}

impl OutSec {
    pub fn is_pure_text(&self) -> bool {
        self.segname == "__TEXT"
            && self.sectname == "__text"
            && self.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0
    }
    /// Whether the section is in `segment`, by its segment name.
    #[inline]
    pub fn in_segment(&self, segment: bald_macho_types::Segment) -> bool {
        segment.is(&self.segname)
    }
    /// Whether the section is a `kind` one, by its name.
    #[inline]
    pub fn is_section(&self, kind: bald_macho_types::SectionKind) -> bool {
        kind.is(&self.sectname)
    }
}

/// Where an input section landed: output section index and byte offset.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Placement {
    pub out_sec: OutputSectionId,
    pub offset: u64,
}

const _: [(); std::mem::size_of::<(OutputSectionId, u64)>()] = [(); std::mem::size_of::<Placement>()];

/// Flat per-object placement table for one Mach-O link.
#[repr(transparent)]
pub struct MachoPlacements {
    entries: bald_ragged_table::RaggedTable<Option<Placement>>,
}

impl MachoPlacements {
    pub fn new(section_counts: impl IntoIterator<Item = usize>) -> Self {
        Self { entries: bald_ragged_table::RaggedTable::filled(section_counts, None) }
    }

    #[inline]
    pub fn get(&self, atom: AtomId) -> Option<Placement> {
        self.entries.get(atom.object().index())?.get(atom.section().index()).copied().flatten()
    }

    #[inline]
    pub fn set(&mut self, atom: AtomId, placement: Option<Placement>) {
        self.entries[atom.object().index()][atom.section().index()] = placement;
    }
}

/// A resolved global definition.
#[derive(Clone, Copy)]
pub enum Def {
    /// Defined in an object's section: (object, input section, in-object value).
    Section { obj: ObjectId, sect: InputSectionId, value: u64 },
    /// A common (tentative) symbol, allocated in __common at this final address.
    Common { addr: u64 },
    /// An `N_ABS` symbol: this value, which no slide moves.
    Absolute { value: u64 },
}

/// Canonical output-section ordering: __TEXT first (code before const/cstring),
/// then __DATA (initialized before zerofill). Everything else trails __DATA.
pub fn seg_rank(seg: &str) -> u32 {
    match seg {
        "__TEXT" => 0,
        "__DATA_CONST" => 1,
        "__DATA" => 2,
        _ => 3,
    }
}

#[derive(Clone, Default)]
pub struct Imports {
    pub stub: FxHashMap<NameId, u64>,
    /// ARMv7 B.W destinations, shared by all Thumb tail calls to a stub.
    pub thumb_tails: FxHashMap<NameId, u64>,
    /// A stub for a call to a weak definition of this image that dyld may
    /// coalesce with another image's copy. Its slot is a weak-bound
    /// `local_got` entry, and it exists only for such names.
    pub weak_stub: FxHashMap<NameId, u64>,
    /// arm64 Objective-C selector stub name → synthetic stub address.
    pub objc_stub: FxHashMap<NameId, u64>,
    pub got: FxHashMap<NameId, u64>,
    pub names: FxHashSet<NameId>,
    /// TLV descriptor name → its __thread_ptrs slot address.
    pub tlv: FxHashMap<NameId, u64>,
    /// A GOT slot for a symbol DEFINED in this image, keyed by name.
    ///
    /// GOT slots are usually an import mechanism, but a relocation can ask for
    /// one against a local definition — `ARM64_RELOC_POINTER_TO_GOT` in a C++
    /// LSDA type table is the common case, because the DWARF
    /// `indirect|pcrel|sdata4` encoding requires a slot to indirect through.
    /// Such a slot holds the symbol's linked address and is rebased rather
    /// than bound.
    pub local_got: FxHashMap<NameId, u64>,
    /// `local_got` and `tlv` slots of non-external symbols, by the symbol:
    /// two objects' locals may share a name, but not a slot.
    pub local_got_symbol: FxHashMap<InputSymbolId, u64>,
    pub tlv_symbol: FxHashMap<InputSymbolId, u64>,
}

/// How an import is referenced: a call needs a stub, a GOT load needs a slot.
pub enum ImportRef {
    Call,
    Got,
}

pub fn is_tlvp_reloc(arch: Arch, rtype: u8) -> bool {
    match arch {
        Arch::Arm64 => {
            matches!(rtype, ARM64_RELOC_TLVP_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGEOFF12)
        }
        Arch::X86_64 => rtype == X86_64_RELOC_TLV,
        // No thread-local pointers on 32-bit ARM iOS: clang rejects TLS there.
        Arch::Arm => false,
    }
}

pub fn import_ref_kind(arch: Arch, rtype: u8) -> Option<ImportRef> {
    match arch {
        Arch::Arm64 => match rtype {
            ARM64_RELOC_BRANCH26 => Some(ImportRef::Call),
            ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 | ARM64_RELOC_POINTER_TO_GOT => {
                Some(ImportRef::Got)
            }
            _ => None,
        },
        Arch::X86_64 => match rtype {
            X86_64_RELOC_BRANCH => Some(ImportRef::Call),
            X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT => Some(ImportRef::Got),
            _ => None,
        },
        Arch::Arm => match rtype {
            ARM_RELOC_BR24 | ARM_THUMB_RELOC_BR22 | ARM_THUMB_32BIT_BRANCH => Some(ImportRef::Call),
            ARM_RELOC_PB_LA_PTR => Some(ImportRef::Got),
            _ => None,
        },
    }
}

fn align_command_size(size: u32) -> u32 {
    (size + 8 - 1) & !7
}

/// Size of a load command whose fixed header is followed by a NUL-terminated
/// string and padding to eight bytes.
pub fn command_string_size<const HEADER_SIZE: u32>(len: usize, field: &str) -> Result<u32> {
    let string_size = u32::try_from(len)
        .map_err(|conversion_error| int_context_message(conversion_error, format!("Mach-O {field} exceeds 4 GiB")))?;
    let unaligned = HEADER_SIZE
        .checked_add(string_size)
        .and_then(|size| size.checked_add(1))
        .with_context(|| format!("Mach-O {field} command size exceeds u32"))?;
    unaligned.checked_add(7).map(|size| size & !7).with_context(|| format!("Mach-O {field} command size exceeds u32"))
}

/// One LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB (the dependency may be missing at
/// runtime, and dyld binds its symbols to zero), LC_LOAD_UPWARD_DYLIB or
/// LC_REEXPORT_DYLIB.
pub fn put_load_dylib_kind(
    out: &mut [u8],
    off: &mut usize,
    name: &str,
    dylib_use: DylibUse,
    // The DEPENDENCY's own versions: dyld refuses at load time to satisfy
    // this reference with a library whose compatibility version is lower.
    versions: (u32, u32),
) {
    let n = name.as_bytes();
    let cmdsize = align_command_size(24 + n.len() as u32 + 1);
    let dc = DylibCommand {
        cmd: if dylib_use.reexport {
            LC_REEXPORT_DYLIB
        } else if dylib_use.upward {
            LC_LOAD_UPWARD_DYLIB
        } else if dylib_use.weak {
            LC_LOAD_WEAK_DYLIB
        } else {
            LC_LOAD_DYLIB
        },
        cmdsize,
        name_off: 24,
        timestamp: 2,
        compatibility_version: versions.0,
        current_version: versions.1,
    };
    put(out, off, bytemuck::bytes_of(&dc));
    put(out, off, n);
    for _ in 0..(cmdsize as usize - 24 - n.len()) {
        out[*off] = 0;
        *off += 1;
    }
}

/// One `LC_RPATH`: cmd, cmdsize, the offset of the path, then the path.
pub fn put_rpath(out: &mut [u8], off: &mut usize, n: &[u8]) {
    let cmdsize = align_command_size(12 + n.len() as u32 + 1);
    put(out, off, &LC_RPATH.to_le_bytes());
    put(out, off, &cmdsize.to_le_bytes());
    put(out, off, &12u32.to_le_bytes()); // path offset within the command
    put(out, off, n);
    for _ in 0..(cmdsize as usize - 12 - n.len()) {
        out[*off] = 0;
        *off += 1;
    }
}

pub fn rpaths_size(paths: &[Vec<u8>]) -> Result<u32> {
    paths.iter().try_fold(0u32, |total, path| {
        let size = command_string_size::<12>(path.len(), "rpath")?;
        total.checked_add(size).context("Mach-O rpath load commands exceed u32")
    })
}

/// Match the ld64 glob patterns (`*`, `?`, `[...]`) accepted by Mach-O
/// symbol-list options. Symbol names are byte strings, not necessarily UTF-8.
pub fn matches_symbol_pattern<P: AsRef<[u8]>>(name: &[u8], patterns: &[P]) -> bool {
    patterns.iter().any(|pattern| {
        let bytes = pattern.as_ref();
        if bytes.iter().any(|byte| matches!(byte, b'*' | b'?' | b'[')) {
            bald_symbol_pattern::matches_wildcard_bytes(bytes, name)
        } else {
            bytes == name
        }
    })
}

/// Match compiled byte policies, classifying exact/glob syntax only at ingestion.
#[inline]
pub fn matches_compiled_pattern(name: &[u8], patterns: &[BytePattern]) -> bool {
    patterns.iter().any(|pattern| pattern.matches(name))
}

pub fn put(out: &mut [u8], off: &mut usize, bytes: &[u8]) {
    out[*off..*off + bytes.len()].copy_from_slice(bytes);
    *off += bytes.len();
}

/// Read a relocation field. An offset cannot stand in for a width.
///
/// ```compile_fail,E0308
/// bald_macho_core::read_field(&[0; 8], 0, 3);
/// ```
pub fn read_field(out: &[u8], off: usize, width: FieldWidth) -> u64 {
    match width.bytes() {
        8 => Le::get_at::<u64>(out, off),
        4 => Le::get_at::<u32>(out, off) as u64,
        2 => u64::from(Le::get_at::<u16>(out, off)),
        1 => u64::from(out[off]),
        _ => unreachable!("invalid Mach-O relocation field width"),
    }
}
pub fn write_field(out: &mut [u8], off: usize, width: FieldWidth, v: u64) {
    let bytes = v.to_le_bytes();
    match width.bytes() {
        8 => out[off..off + 8].copy_from_slice(&bytes),
        4 => out[off..off + 4].copy_from_slice(&bytes[..4]),
        2 => out[off..off + 2].copy_from_slice(&bytes[..2]),
        1 => out[off] = bytes[0],
        _ => unreachable!("invalid Mach-O relocation field width"),
    }
}

/// Align a Mach-O offset, address or size; `what` names it in the overflow
/// error. An alignment of 0 or 1 leaves `value` as it is.
pub fn checked_align_up(value: u64, alignment: u64, what: &str) -> Result<u64> {
    if alignment <= 1 {
        return Ok(value);
    }
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .with_context(|| format!("Mach-O {what} overflows while aligning"))
}

/// Mach-O temporary/local-assembly spellings omitted from the output nlist.
#[inline]
pub fn is_temporary_name(name: &[u8]) -> bool {
    name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l")
}

#[inline]
pub fn validate_id_capacities(
    objects: usize,
    sections: usize,
    symbols: usize,
    dylib_exports: usize,
    aliases: usize,
    dylibs: usize,
) -> Result<()> {
    u32::try_from(objects)
        .map_err(|e| bald_error::implementation::integer_context(e, "Mach-O object count exceeds u32"))?;
    // Every merged output section and every section-derived slot is a subset
    // of the input sections. Prove that shared bound before those phases run.
    u32::try_from(sections)
        .map_err(|e| bald_error::implementation::integer_context(e, "aggregate Mach-O section count exceeds u32"))?;
    let name_bound = symbols
        .checked_add(dylib_exports)
        .and_then(|count| aliases.checked_mul(2).and_then(|aliases| count.checked_add(aliases)))
        .and_then(|count| count.checked_add(2))
        .context("Mach-O interned-name bound overflows usize")?;
    u32::try_from(name_bound)
        .map_err(|e| bald_error::implementation::integer_context(e, "Mach-O interned-name count exceeds u32"))?;
    if dylibs >= i64::MAX as usize {
        anyhow::bail!("Mach-O dylib load-command count exceeds i64");
    }
    Ok(())
}

/// Whether the names are `__TEXT,__eh_frame`'s: DWARF unwind information.
fn text_eh_frame(segname: &str, sectname: &str) -> bool {
    bald_macho_types::Segment::Text.is(segname) && bald_macho_types::SectionKind::EhFrame.is(sectname)
}
