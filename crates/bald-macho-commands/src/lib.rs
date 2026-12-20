use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_macho_core::{
    ARM_THREAD_STATE64, ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE, DYSYMTAB_CMD_SIZE,
    LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, OutputMode, SOURCE_VERSION_CMD_SIZE, SYMTAB_CMD_SIZE, SegOut,
    X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT, command_string_size, put, put_load_dylib_kind, put_rpath,
};
use bald_macho_ids::OutputSectionId;
use bald_macho_types::{
    BuildVersionCommand, DyldInfoCommand, DylibCommand, DylinkerCommand, DysymtabCommand, EntryPointCommand,
    LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_DATA_IN_CODE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT_64,
    LC_SOURCE_VERSION, LC_SUB_FRAMEWORK, LC_SYMTAB, LC_UNIXTHREAD, LC_UUID, LinkeditDataCommand, MH_APP_EXTENSION_SAFE,
    MH_BINDS_TO_WEAK, MH_BUNDLE, MH_DEAD_STRIPPABLE_DYLIB, MH_DYLDLINK, MH_DYLIB, MH_EXECUTE, MH_HAS_TLV_DESCRIPTORS,
    MH_MAGIC_64, MH_NO_REEXPORTED_DYLIBS, MH_NOUNDEFS, MH_PIE, MH_TWOLEVEL, MH_WEAK_DEFINES, MachHeader64,
    S_THREAD_LOCAL_VARIABLES, SECTION_TYPE, Section64, SegmentCommand64, SymtabCommand, UUID_CMD_SIZE, VM_PROT_EXECUTE,
    VM_PROT_READ, to_name16,
};

/// 1-based output section number, given the section indices in the order the
/// segments emit them (`text_out` then `data_out`).
///
/// This has to be driven by the emission order rather than recomputed from
/// `out_secs`, because the two differ: the synthetic sections (__stubs, __got,
/// __thread_ptrs) are appended to `out_secs` after the input-derived ones but
/// emitted first within their segment.
pub fn out_sec_number(order: &[OutputSectionId], target: OutputSectionId) -> usize {
    order.iter().position(|&i| i == target).map_or(0, |p| p + 1)
}

pub struct CommandInputs<'a> {
    pub header: CommandHeader<'a>,
    pub segments: CommandSegments,
    pub linkedit: CommandLinkedit,
}

pub struct CommandHeader<'a> {
    pub mode: OutputMode,
    pub install_name: &'a str,
    /// `-flat_namespace`: clears MH_TWOLEVEL in the header flags.
    pub flat_namespace: bool,
    /// LC_ID_DYLIB versions; `None` uses LLD's 0.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// LC_BUILD_VERSION: (platform id, minimum OS, SDK version).
    pub platform_version: (u32, u32, u32),
    /// Parallel to `dylib_names`: how each is loaded.
    pub dylib_uses: Vec<bald_macho_core::DylibUse>,
    /// MH_WEAK_DEFINES; see `DyldBlobs::weak_defines`.
    pub weak_defines: bool,
    /// MH_BINDS_TO_WEAK; see `DyldBlobs::binds_to_weak`.
    pub binds_to_weak: bool,
    pub dylib_names: Vec<String>,
    /// Parallel to `dylib_names`: each dependency's (compatibility, current)
    /// version, taken from its own LC_ID_DYLIB or text stub.
    pub dylib_versions: Vec<(u32, u32)>,
    /// `-rpath` entries, emitted as LC_RPATH.
    pub rpaths: &'a [Vec<u8>],
    /// Emit LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE instead of
    /// LC_DYLD_INFO_ONLY.
    pub chained: bool,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub arch: Arch,
    pub options: &'a bald_macho_core::HeaderOptions<'a>,
}

pub struct CommandSegments {
    pub sizeofcmds: u32,
    pub text_vmsize: u64,
    pub text_filesize: u64,
    /// The data segments, in address order.
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
    pub linkedit_vmaddr: u64,
    pub linkedit_vmsize: u64,
    pub linkedit_size: u64,
    pub entry_addr: u64,
    pub init_routine: Option<u64>,
    pub base: u64,
    pub page: u64,
}

/// Byte range in __LINKEDIT. The tag keeps ranges for different commands distinct.
pub struct Payload<K> {
    offset: u32,
    size: u32,
    kind: core::marker::PhantomData<K>,
}
impl<K> Payload<K> {
    pub const fn new(offset: u32, size: u32) -> Self {
        Self { offset, size, kind: core::marker::PhantomData }
    }

    fn write_command(&self, out: &mut [u8], offset: &mut usize)
    where
        K: LinkeditCommand,
    {
        let cmd = K::COMMAND;
        // These commands retain the planned file offset even for an empty payload.
        let dataoff = match cmd {
            LC_DATA_IN_CODE | LC_CODE_SIGNATURE => self.offset,
            _ => present(self.offset, self.size),
        };
        let command = LinkeditDataCommand { cmd, cmdsize: LINKEDIT_DATA_CMD_SIZE, dataoff, datasize: self.size };
        put(out, offset, bytemuck::bytes_of(&command));
    }
}
pub enum Rebase {}
pub enum Bind {}
pub enum WeakBind {}
pub enum Export {}
pub enum Chained {}
pub enum FuncStarts {}
pub enum DataInCode {}
pub enum CodeSig {}
// Rebase and bind payloads are fields of LC_DYLD_INFO_ONLY, never standalone commands.
trait LinkeditCommand {
    const COMMAND: u32;
}
impl LinkeditCommand for Export {
    const COMMAND: u32 = LC_DYLD_EXPORTS_TRIE;
}
impl LinkeditCommand for Chained {
    const COMMAND: u32 = LC_DYLD_CHAINED_FIXUPS;
}
impl LinkeditCommand for FuncStarts {
    const COMMAND: u32 = LC_FUNCTION_STARTS;
}
impl LinkeditCommand for DataInCode {
    const COMMAND: u32 = LC_DATA_IN_CODE;
}
impl LinkeditCommand for CodeSig {
    const COMMAND: u32 = LC_CODE_SIGNATURE;
}

pub struct CommandLinkedit {
    pub rebase: Payload<Rebase>,
    pub bind: Payload<Bind>,
    pub weak_bind: Payload<WeakBind>,
    pub export: Payload<Export>,
    pub chained: Payload<Chained>,
    pub func_starts: Payload<FuncStarts>,
    pub data_in_code: Payload<DataInCode>,
    pub symoff: u32,
    pub nsyms: u32,
    /// Locals come first in the symbol table; LC_DYSYMTAB's ranges
    /// describe that split and dyld relies on it.
    pub nlocal: u32,
    pub ndef: u32,
    pub nundef: u32,
    pub indirect_off: u32,
    pub nindirect: u32,
    pub stroff: u32,
    pub strsize: u32,
    pub code_sig: Payload<CodeSig>,
}

pub fn write_header_and_commands(
    out: &mut [u8],
    commands: &CommandInputs,
    out_secs: &[OutSec],
    text_out: &[OutputSectionId],
) -> Result<()> {
    let CommandInputs { header, segments, linkedit } = commands;
    let header_size = header.arch.header_size() as usize;
    let commands_end = header_size
        .checked_add(
            usize::try_from(segments.sizeofcmds).map_err(|e| int_context(e, "Mach-O command size exceeds usize"))?,
        )
        .context("Mach-O command range overflows usize")?;
    if commands_end > out.len() {
        anyhow::bail!(
            "Mach-O header reserves commands through {commands_end:#x}, past the {:#x}-byte image",
            out.len()
        );
    }
    command_string_size::<24>(header.install_name.len(), "install name")?;
    for name in &header.dylib_names {
        command_string_size::<24>(name.len(), "dependency name")?;
    }
    for path in header.rpaths {
        command_string_size::<12>(path.len(), "rpath")?;
    }

    let mach_header = build_mach_header(header, segments, linkedit, out_secs)?;
    out[..header_size].copy_from_slice(&bytemuck::bytes_of(&mach_header)[..header_size]);

    let mut offset = header_size;
    write_segment_commands(out, &mut offset, header, segments, out_secs, text_out)?;
    write_dyld_commands(out, &mut offset, header, linkedit);
    write_symbol_commands(out, &mut offset, linkedit, header.options.no_dysymtab, header.mode.is_kext() || !header.mode.has_dyld());
    if let Some(address) = segments.init_routine {
        // dyld adds the image slide and runs this before source constructors.
        // Unlike a pointer section, this needs no writable page or rebase.
        if header.arch.is_64() {
            put(out, &mut offset, &bald_macho_types::LC_ROUTINES_64.to_le_bytes());
            put(out, &mut offset, &bald_macho_core::ROUTINES_64_CMD_SIZE.to_le_bytes());
            put(out, &mut offset, &address.to_le_bytes());
            put(out, &mut offset, &[0u8; 56]);
        } else {
            put(out, &mut offset, &bald_macho_types::LC_ROUTINES.to_le_bytes());
            put(out, &mut offset, &bald_macho_types::ROUTINES_CMD_SIZE.to_le_bytes());
            put(out, &mut offset, &arm_word(address, "initializer address")?.to_le_bytes());
            put(out, &mut offset, &[0u8; 28]);
        }
    }
    write_dylib_identity(out, &mut offset, header)?;
    if matches!(header.mode, OutputMode::Dylib)
        && let Some(umbrella) = header.options.umbrella
    {
        let cmdsize = command_string_size::<12>(umbrella.len(), "umbrella name")?;
        put(out, &mut offset, &LC_SUB_FRAMEWORK.to_le_bytes());
        put(out, &mut offset, &cmdsize.to_le_bytes());
        put(out, &mut offset, &12u32.to_le_bytes());
        put_padded_string::<12>(out, &mut offset, umbrella.as_bytes(), cmdsize);
    }
    for (cmd, string) in &header.options.string_commands {
        let cmdsize = command_string_size::<12>(string.len(), "load-command string")?;
        put(out, &mut offset, &cmd.to_le_bytes());
        put(out, &mut offset, &cmdsize.to_le_bytes());
        put(out, &mut offset, &12u32.to_le_bytes());
        put_padded_string::<12>(out, &mut offset, string.as_bytes(), cmdsize);
    }

    if header.mode.is_dylib_like() {
        write_dependencies(out, &mut offset, header);
    }

    if !header.options.no_function_starts {
        linkedit.func_starts.write_command(out, &mut offset);
    }
    if !header.options.no_data_in_code {
        linkedit.data_in_code.write_command(out, &mut offset);
    }
    if header.options.encryptable {
        let cryptoff = text_out
            .iter()
            .map(|section| u64::from(out_secs[section.index()].offset))
            .min()
            .unwrap_or(segments.text_filesize);
        let cryptsize = segments.text_filesize.checked_sub(cryptoff).context("encrypted text precedes its payload")?;
        let cryptoff = u32::try_from(cryptoff).map_err(|e| int_context(e, "encrypted text offset exceeds u32"))?;
        let cryptsize = u32::try_from(cryptsize).map_err(|e| int_context(e, "encrypted text size exceeds u32"))?;
        let (cmd, size) = if header.arch.is_64() {
            (bald_macho_types::LC_ENCRYPTION_INFO_64, bald_macho_types::ENCRYPTION_INFO_64_CMD_SIZE)
        } else {
            (bald_macho_types::LC_ENCRYPTION_INFO, bald_macho_types::ENCRYPTION_INFO_CMD_SIZE)
        };
        for field in [cmd, size, cryptoff, cryptsize, 0u32] {
            put(out, &mut offset, &field.to_le_bytes());
        }
        if header.arch.is_64() {
            put(out, &mut offset, &[0; 4]);
        }
    }
    write_uuid_and_build_version(out, &mut offset, header);

    if header.mode.is_dynamic_executable() {
        write_dynamic_executable_commands(out, &mut offset, header, segments)?;
    } else if matches!(header.mode, OutputMode::StaticExecutable) {
        write_unix_thread(out, &mut offset, header.arch, segments.entry_addr)?;
    }

    if !header.options.no_code_signature {
        linkedit.code_sig.write_command(out, &mut offset);
    }
    if offset != commands_end {
        anyhow::bail!(
            "Mach-O command plan reserved {} bytes, but the writer emitted {}",
            segments.sizeofcmds,
            offset - header_size
        );
    }
    Ok(())
}

fn build_mach_header(
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
    linkedit: &CommandLinkedit,
    out_secs: &[OutSec],
) -> Result<MachHeader64> {
    // dyld only installs the real thread-local accessor for images advertising
    // descriptors, even when the section contents themselves are correct.
    let has_tlv = out_secs.iter().any(|section| section.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES);
    let dylib = matches!(header.mode, OutputMode::Dylib);
    let tlv_flag = if has_tlv { MH_HAS_TLV_DESCRIPTORS } else { 0 }
        | if header.weak_defines { MH_WEAK_DEFINES } else { 0 }
        | if header.binds_to_weak { MH_BINDS_TO_WEAK } else { 0 }
        | if dylib && header.options.app_extension_safe { MH_APP_EXTENSION_SAFE } else { 0 }
        | if dylib && header.options.dead_strippable_dylib { MH_DEAD_STRIPPABLE_DYLIB } else { 0 };

    // The historical command counts assumed one data segment. The signed
    // adjustment also handles images with no data segment at all.
    let data_segment_count =
        u32::try_from(segments.data_segs.len()).map_err(|e| int_context(e, "Mach-O data-segment count exceeds u32"))?;
    let adjust = |count: u32| -> Result<u32> {
        count
            .checked_sub(1)
            .and_then(|count| count.checked_add(data_segment_count))
            .context("Mach-O load-command count exceeds u32")
    };
    let dependency_count =
        u32::try_from(header.dylib_names.len()).map_err(|e| int_context(e, "Mach-O dependency count exceeds u32"))?;
    let rpath_count =
        u32::try_from(header.rpaths.len()).map_err(|e| int_context(e, "Mach-O rpath count exceeds u32"))?;
    let two_level = if header.flat_namespace { 0 } else { MH_TWOLEVEL };
    let noundefs = if header.flat_namespace && linkedit.nundef > 0 { 0 } else { MH_NOUNDEFS };

    let (filetype, flags, ncmds) = match header.mode {
        OutputMode::Dylib | OutputMode::Bundle | OutputMode::Kext => {
            let bundle = header.mode.is_bundle();
            // Only a flat-namespace image has undefined symbols in ld64's
            // sense: two-level imports each name the dylib to find them in.
            let flags = MH_DYLDLINK
                | two_level
                | noundefs
                | tlv_flag
                | if dylib && !header.dylib_uses.iter().any(|dylib_use| dylib_use.reexport) {
                    MH_NO_REEXPORTED_DYLIBS
                } else {
                    0
                };
            (
                match header.mode {
                    OutputMode::Kext => bald_macho_types::MH_KEXT_BUNDLE,
                    _ if bundle => MH_BUNDLE,
                    _ => MH_DYLIB,
                },
                flags,
                adjust(
                    13u32
                        .checked_sub(u32::from(bundle))
                        .and_then(|count| count.checked_add(u32::from(header.chained)))
                        .and_then(|count| count.checked_add(dependency_count))
                        .and_then(|count| count.checked_add(rpath_count))
                        .context("Mach-O load-command count exceeds u32")?,
                )?,
            )
        }
        OutputMode::DynamicExecutable => (
            MH_EXECUTE,
            MH_DYLDLINK | two_level | noundefs | if header.options.no_pie { 0 } else { MH_PIE } | tlv_flag,
            adjust(
                15u32
                    .checked_add(u32::from(header.chained))
                    .and_then(|count| count.checked_add(dependency_count))
                    .and_then(|count| count.checked_add(rpath_count))
                    .context("Mach-O load-command count exceeds u32")?,
            )?,
        ),
        OutputMode::StaticExecutable => (
            MH_EXECUTE,
            MH_NOUNDEFS | tlv_flag | if header.options.static_pie { MH_PIE } else { 0 },
            adjust(13)?,
        ),
    };
    let ncmds = ncmds
        .checked_add(u32::from(segments.init_routine.is_some()))
        .context("Mach-O load-command count exceeds u32")?
        .checked_add_signed(header.options.command_count_change(header.mode))
        .context("Mach-O load-command count exceeds u32")?;

    Ok(MachHeader64 {
        magic: if header.arch.is_64() { MH_MAGIC_64 } else { bald_macho_types::MH_MAGIC },
        cputype: header.cputype,
        cpusubtype: header.cpusubtype
            | if header.mode.is_dynamic_executable()
                && header.arch == Arch::X86_64
                && header.platform_version.0 == 1
                && header.platform_version.1 >= 0x000a_0500
            {
                i32::MIN
            } else {
                0
            },
        filetype,
        ncmds,
        sizeofcmds: segments.sizeofcmds,
        flags,
        reserved: 0,
    })
}

fn write_segment_commands(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
    out_secs: &[OutSec],
    text_out: &[OutputSectionId],
) -> Result<()> {
    let protections = |name: &str, default| {
        header
            .options
            .segment_protections
            .iter()
            .find(|(segment, _, _)| segment == name)
            .map_or(default, |(_, max, init)| (*max, *init))
    };
    let page_zero_size = header.options.base_for(header.mode, header.arch);
    if !header.mode.is_dylib_like() && page_zero_size > 0 && header.options.pagezero_size != Some(0) {
        let page_zero = SegmentCommand64 {
            cmd: LC_SEGMENT_64,
            cmdsize: 72,
            segname: to_name16("__PAGEZERO"),
            vmaddr: 0,
            vmsize: page_zero_size,
            fileoff: 0,
            filesize: 0,
            maxprot: protections("__PAGEZERO", (0, 0)).0,
            initprot: protections("__PAGEZERO", (0, 0)).1,
            nsects: 0,
            flags: 0,
        };
        write_segment_record(out, offset, header.arch, &page_zero)?;
    }

    write_segment_with_sects(
        out,
        offset,
        out_secs,
        header.arch,
        &SegmentInputs {
            name: "__TEXT",
            vmaddr: segments.base,
            vmsize: segments.text_vmsize,
            fileoff: 0,
            filesize: segments.text_filesize,
            maxprot: protections("__TEXT", (VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE)).0,
            initprot: protections("__TEXT", (VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE)).1,
            flags: 0,
            members: text_out,
        },
    )?;

    for segment in &segments.data_segs {
        write_segment_with_sects(
            out,
            offset,
            out_secs,
            header.arch,
            &SegmentInputs {
                name: &segment.name,
                vmaddr: segment.vmaddr,
                vmsize: segment.vmsize,
                fileoff: segment.fileoff,
                filesize: segment.filesize,
                maxprot: segment.maxprot,
                initprot: segment.initprot,
                flags: segment.flags,
                members: &segment.members,
            },
        )?;
    }

    let linkedit = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72,
        segname: to_name16("__LINKEDIT"),
        vmaddr: segments.linkedit_vmaddr,
        vmsize: segments.linkedit_vmsize.max(segments.page),
        fileoff: segments.linkedit_fileoff,
        filesize: segments.linkedit_size,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        nsects: 0,
        flags: 0,
    };
    write_segment_record(out, offset, header.arch, &linkedit)
}

/// A __LINKEDIT table's offset, or zero when the table is empty.
fn present(offset: u32, size: u32) -> u32 {
    if size > 0 { offset } else { 0 }
}

fn write_dyld_commands(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>, linkedit: &CommandLinkedit) {
    if !header.mode.has_dyld() {
        return;
    }
    if header.chained {
        linkedit.chained.write_command(out, offset);
        linkedit.export.write_command(out, offset);
        return;
    }

    let command = DyldInfoCommand {
        cmd: LC_DYLD_INFO_ONLY,
        cmdsize: DYLD_INFO_CMD_SIZE,
        rebase_off: if header.mode.is_kext() { 0 } else { present(linkedit.rebase.offset, linkedit.rebase.size) },
        rebase_size: if header.mode.is_kext() { 0 } else { linkedit.rebase.size },
        bind_off: if header.mode.is_kext() { 0 } else { present(linkedit.bind.offset, linkedit.bind.size) },
        bind_size: if header.mode.is_kext() { 0 } else { linkedit.bind.size },
        weak_bind_off: present(linkedit.weak_bind.offset, linkedit.weak_bind.size),
        weak_bind_size: linkedit.weak_bind.size,
        lazy_bind_off: 0,
        lazy_bind_size: 0,
        export_off: present(linkedit.export.offset, linkedit.export.size),
        export_size: linkedit.export.size,
    };
    put(out, offset, bytemuck::bytes_of(&command));
}

fn write_symbol_commands(out: &mut [u8], offset: &mut usize, linkedit: &CommandLinkedit, no_dysymtab: bool, relocations: bool) {
    let symtab = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff: linkedit.symoff,
        nsyms: linkedit.nsyms,
        stroff: linkedit.stroff,
        strsize: linkedit.strsize,
    };
    put(out, offset, bytemuck::bytes_of(&symtab));
    if no_dysymtab {
        return;
    }
    let dysymtab = DysymtabCommand {
        cmd: LC_DYSYMTAB,
        cmdsize: DYSYMTAB_CMD_SIZE,
        ilocalsym: 0,
        nlocalsym: linkedit.nlocal,
        iextdefsym: linkedit.nlocal,
        nextdefsym: linkedit.ndef,
        iundefsym: linkedit.nlocal + linkedit.ndef,
        nundefsym: linkedit.nundef,
        tocoff: 0,
        ntoc: 0,
        modtaboff: 0,
        nmodtab: 0,
        extrefsymoff: 0,
        nextrefsyms: 0,
        indirectsymoff: present(linkedit.indirect_off, linkedit.nindirect),
        nindirectsyms: linkedit.nindirect,
        extreloff: if relocations { present(linkedit.bind.offset, linkedit.bind.size) } else { 0 },
        nextrel: if relocations { linkedit.bind.size / 8 } else { 0 },
        locreloff: if relocations { present(linkedit.rebase.offset, linkedit.rebase.size) } else { 0 },
        nlocrel: if relocations { linkedit.rebase.size / 8 } else { 0 },
    };
    put(out, offset, bytemuck::bytes_of(&dysymtab));
}

fn write_dylib_identity(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>) -> Result<()> {
    if !matches!(header.mode, OutputMode::Dylib) {
        return Ok(());
    }
    let cmdsize = command_string_size::<24>(header.install_name.len(), "install name")?;
    let command = DylibCommand {
        cmd: LC_ID_DYLIB,
        cmdsize,
        name_off: 24,
        timestamp: 1,
        current_version: header.current_version.unwrap_or(0),
        compatibility_version: header.compatibility_version.unwrap_or(0),
    };
    put(out, offset, bytemuck::bytes_of(&command));
    put_padded_string::<24>(out, offset, header.install_name.as_bytes(), cmdsize);
    Ok(())
}

fn write_dependencies(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>) {
    for (index, dependency) in header.dylib_names.iter().enumerate() {
        put_load_dylib_kind(
            out,
            offset,
            dependency,
            header.dylib_uses.get(index).copied().unwrap_or_default(),
            header.dylib_versions.get(index).copied().unwrap_or((0x1_0000, 0x1_0000)),
        );
    }
    for rpath in header.rpaths {
        put_rpath(out, offset, rpath);
    }
}

/// A load command's trailing string, zero-padded to the end of a command of
/// `cmdsize` bytes whose fixed part is `header_size`.
fn put_padded_string<const HEADER_SIZE: u32>(out: &mut [u8], offset: &mut usize, value: &[u8], cmdsize: u32) {
    put(out, offset, value);
    for _ in value.len()..(cmdsize - HEADER_SIZE) as usize {
        out[*offset] = 0;
        *offset += 1;
    }
}

fn write_uuid_and_build_version(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>) {
    if !header.options.no_uuid {
        put(out, offset, &LC_UUID.to_le_bytes());
        put(out, offset, &UUID_CMD_SIZE.to_le_bytes());
        put(out, offset, &[0; 16]);
    }

    for (platform, minos, sdk) in [Some(header.platform_version), header.options.platform_variant]
        .into_iter()
        .flatten()
        .filter(|_| !header.options.no_version_command)
    {
        if let Some(command) = bald_macho_types::version_min_command(platform, minos, header.arch == Arch::Arm64)
            .filter(|_| header.options.platform_variant.is_none())
        {
            for field in [command, bald_macho_types::VERSION_MIN_CMD_SIZE, minos, sdk] {
                put(out, offset, &field.to_le_bytes());
            }
        } else {
            let command = BuildVersionCommand {
                cmd: LC_BUILD_VERSION,
                cmdsize: BUILD_VERSION_CMD_SIZE,
                platform,
                minos,
                sdk,
                ntools: 0,
            };
            put(out, offset, bytemuck::bytes_of(&command));
        }
    }
    if !header.options.no_source_version {
        put(out, offset, &LC_SOURCE_VERSION.to_le_bytes());
        put(out, offset, &SOURCE_VERSION_CMD_SIZE.to_le_bytes());
        put(out, offset, &header.options.source_version.to_le_bytes());
    }
}

fn write_dynamic_executable_commands(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
) -> Result<()> {
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let cmdsize = command_string_size::<12>(DYLD_PATH.len(), "dynamic-linker path")?;
    let dylinker = DylinkerCommand { cmd: LC_LOAD_DYLINKER, cmdsize, name_off: 12 };
    put(out, offset, bytemuck::bytes_of(&dylinker));
    put_padded_string::<12>(out, offset, DYLD_PATH.as_bytes(), cmdsize);

    // An absolute entry symbol may lie below the image: LC_MAIN holds an
    // offset into it, which must not wrap.
    let entryoff = (segments.entry_addr.checked_sub(segments.base))
        .with_context(|| format!("entry point address {:#x} is outside the image", segments.entry_addr))?;
    let main =
        EntryPointCommand { cmd: LC_MAIN, cmdsize: MAIN_CMD_SIZE, entryoff, stacksize: header.options.stack_size };
    put(out, offset, bytemuck::bytes_of(&main));
    write_dependencies(out, offset, header);
    Ok(())
}

fn write_unix_thread(out: &mut [u8], offset: &mut usize, arch: Arch, entry_addr: u64) -> Result<()> {
    // The state count is in 32-bit words. The PC is the only nonzero
    // register, at 64-bit slot 32 on arm64 and slot 16 (RIP) on x86-64.
    let (flavor, count, pc) = match arch {
        Arch::Arm64 => (ARM_THREAD_STATE64, ARM_THREAD_STATE64_COUNT, 32),
        Arch::X86_64 => (X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT, 16),
        Arch::Arm => (bald_macho_core::ARM_THREAD_STATE, bald_macho_core::ARM_THREAD_STATE_COUNT, 15),
    };
    let size = 16 + count * 4;
    let thread = &mut out[*offset..*offset + size as usize];
    let mut at = 0;
    for field in [LC_UNIXTHREAD, size, flavor, count] {
        put(thread, &mut at, &field.to_le_bytes());
    }
    thread[at..].fill(0);
    at += pc * arch.ptr_size() as usize;
    if arch.is_64() {
        put(thread, &mut at, &entry_addr.to_le_bytes());
    } else {
        let entry = arm_word(entry_addr, "entry point")?;
        put(thread, &mut at, &entry.to_le_bytes());
    }
    *offset += thread.len();
    Ok(())
}

struct SegmentInputs<'a> {
    name: &'a str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    flags: u32,
    members: &'a [OutputSectionId],
}

fn arm_word(value: u64, field: &'static str) -> Result<u32> {
    u32::try_from(value).with_context(|| format!("32-bit Mach-O {field} exceeds u32"))
}

fn write_segment_record(out: &mut [u8], off: &mut usize, arch: Arch, seg: &SegmentCommand64) -> Result<()> {
    if arch.is_64() {
        put(out, off, bytemuck::bytes_of(seg));
    } else {
        let seg = bald_macho_types::SegmentCommand {
            cmd: bald_macho_types::LC_SEGMENT,
            cmdsize: arch.segment_command_size(seg.nsects),
            segname: seg.segname,
            vmaddr: arm_word(seg.vmaddr, "segment address")?,
            vmsize: arm_word(seg.vmsize, "segment size")?,
            fileoff: arm_word(seg.fileoff, "segment file offset")?,
            filesize: arm_word(seg.filesize, "segment file size")?,
            maxprot: seg.maxprot,
            initprot: seg.initprot,
            nsects: seg.nsects,
            flags: seg.flags,
        };
        put(out, off, bytemuck::bytes_of(&seg));
    }
    Ok(())
}

/// Write one segment command followed by its section records.
fn write_segment_with_sects(
    out: &mut [u8],
    off: &mut usize,
    out_secs: &[OutSec],
    arch: Arch,
    segment: &SegmentInputs<'_>,
) -> Result<()> {
    let &SegmentInputs { name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, flags, members } = segment;
    let nsects = u32::try_from(members.len()).map_err(|e| int_context(e, "too many sections in a Mach-O segment"))?;
    let cmdsize = nsects
        .checked_mul(80)
        .and_then(|size| size.checked_add(72))
        .context("Mach-O segment command size exceeds u32")?;
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize,
        segname: to_name16(name),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        nsects,
        flags,
    };
    write_segment_record(out, off, arch, &seg)?;
    for &i in members {
        let os = out_secs
            .get(i.index())
            .with_context(|| format!("Mach-O segment references missing section {}", i.index()))?;
        let sc = Section64 {
            sectname: to_name16(&os.sectname),
            segname: to_name16(&os.segname),
            addr: os.addr,
            size: os.extent.visible(),
            offset: if os.zerofill { 0 } else { os.offset },
            align: os.align_pow2,
            reloff: 0,
            nreloc: 0,
            flags: os.flags,
            reserved1: os.reserved1, // indirect-symtab start for stubs/GOT
            reserved2: os.reserved2, // stub entry size
            reserved3: 0,
        };
        if arch.is_64() {
            put(out, off, bytemuck::bytes_of(&sc));
        } else {
            let sc = bald_macho_types::Section {
                sectname: sc.sectname,
                segname: sc.segname,
                addr: arm_word(sc.addr, "section address")?,
                size: arm_word(sc.size, "section size")?,
                offset: sc.offset,
                align: sc.align,
                reloff: 0,
                nreloc: 0,
                flags: sc.flags,
                reserved1: sc.reserved1,
                reserved2: sc.reserved2,
            };
            put(out, off, bytemuck::bytes_of(&sc));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_binary_read::endian::{ByteOrder, Le};

    static NO_OPTIONS: bald_par::Lazy<bald_macho_core::HeaderOptions<'static>> =
        bald_par::Lazy::new(bald_macho_core::HeaderOptions::default);

    fn static_commands(sizeofcmds: u32) -> CommandInputs<'static> {
        CommandInputs {
            header: CommandHeader {
                mode: OutputMode::StaticExecutable,
                install_name: "a.out",
                flat_namespace: false,
                compatibility_version: None,
                current_version: None,
                platform_version: (1, 11 << 16, 11 << 16),
                dylib_uses: Vec::new(),
                weak_defines: false,
                binds_to_weak: false,
                dylib_names: Vec::new(),
                dylib_versions: Vec::new(),
                rpaths: &[],
                chained: false,
                cputype: Arch::X86_64.cputype(),
                cpusubtype: Arch::X86_64.cpusubtype(),
                arch: Arch::X86_64,
                options: &NO_OPTIONS,
            },
            segments: CommandSegments {
                sizeofcmds,
                text_vmsize: 0x1000,
                text_filesize: 0x1000,
                data_segs: Vec::new(),
                linkedit_fileoff: 0x1000,
                linkedit_vmaddr: 0x1_0000_1000,
                linkedit_vmsize: 0x1000,
                linkedit_size: 0,
                entry_addr: 0x1_0000_0800,
                init_routine: None,
                base: 0x1_0000_0000,
                page: 0x1000,
            },
            linkedit: CommandLinkedit {
                rebase: Payload::new(0, 0),
                bind: Payload::new(0, 0),
                weak_bind: Payload::new(0, 0),
                export: Payload::new(0, 0),
                chained: Payload::new(0, 0),
                func_starts: Payload::new(0, 0),
                data_in_code: Payload::new(0, 0),
                symoff: 0,
                nsyms: 0,
                nlocal: 0,
                ndef: 0,
                nundef: 0,
                indirect_off: 0,
                nindirect: 0,
                stroff: 0,
                strsize: 0,
                code_sig: Payload::new(0, 0),
            },
        }
    }

    #[test]
    fn writes_and_counts_static_x86_commands() {
        const COMMAND_BYTES: u32 = 616;
        let mut output = vec![0u8; 32 + usize::try_from(COMMAND_BYTES).unwrap()];
        write_header_and_commands(&mut output, &static_commands(COMMAND_BYTES), &[], &[]).unwrap();
        assert_eq!(Le::get_at::<u32>(&output, 16), 12);
        assert_eq!(Le::get_at::<u32>(&output, 20), COMMAND_BYTES);
    }

    #[test]
    fn rejects_short_or_mismatched_command_regions() {
        const COMMAND_BYTES: u32 = 616;
        let error =
            write_header_and_commands(&mut vec![0u8; 647], &static_commands(COMMAND_BYTES), &[], &[]).unwrap_err();
        assert!(error.to_string().contains("past the"), "{error}");

        let error =
            write_header_and_commands(&mut vec![0u8; 1024], &static_commands(COMMAND_BYTES - 1), &[], &[]).unwrap_err();
        assert!(error.to_string().contains("writer emitted"), "{error}");
    }

    #[test]
    fn validates_variable_command_string_sizes() {
        assert_eq!(command_string_size::<12>("/usr/lib/dyld".len(), "path").unwrap(), 32);
        assert_eq!(command_string_size::<24>("libx.dylib".len(), "name").unwrap(), 40);
    }
}

#[cfg(kani)]
mod proofs;
