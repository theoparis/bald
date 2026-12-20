use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_macho_core::{
    ARM_THREAD_STATE_COUNT, ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE,
    DYSYMTAB_CMD_SIZE, LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, OutputMode, SYMTAB_CMD_SIZE, SegOut,
    X86_THREAD_STATE64_COUNT, checked_align_up, command_string_size, rpaths_size, seg_rank,
};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::OutputSectionId;
use bald_macho_input::MachoObject;
use bald_macho_types::{
    CPU_SUBTYPE_ARM64E, ENCRYPTION_INFO_64_CMD_SIZE, ENCRYPTION_INFO_CMD_SIZE, ROUTINES_CMD_SIZE,
    S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL, SECTION_TYPE,
    SG_READ_ONLY, UUID_CMD_SIZE, VERSION_MIN_CMD_SIZE, VM_PROT_READ, VM_PROT_WRITE, version_min_command,
};
use std::path::Path;

pub struct ImageLayout {
    pub text_out: Vec<OutputSectionId>,
    pub data_out: Vec<OutputSectionId>,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub arm64e: bool,
    pub chained: Option<bald_macho_core::Dyld>,
    pub text_vmsize: u64,
    pub text_filesize: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub data_fileoff: u64,
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct LayoutOptions<'a> {
    pub sectalign: &'a [(String, String, u32)],
    pub install_name: Option<&'a str>,
    pub chained_fixups: bool,
    pub init_routine: bool,
    pub rpaths: &'a [Vec<u8>],
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    pub header: &'a bald_macho_core::HeaderOptions<'a>,
    /// Segments `segment$` bounds name: emitted, empty, if nothing fills them.
    pub segments: &'a [String],
    /// Sections whose size must stay their contents: those `section$`
    /// bounds name, whose `section$end$` would take in an incremental
    /// reserve (a registry walked from start to end would read zeros; an
    /// image with such bounds is never patched anyway), and `-sectcreate`
    /// data, which a patch never rewrites and a reader takes whole.
    pub bounded: &'a [OutputSectionId],
    /// (platform, minimum OS, SDK): which version command the image has.
    pub platform_version: (u32, u32, u32),
}

pub struct LayoutRequest<'a> {
    pub output: &'a Path,
    pub options: LayoutOptions<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub out_secs: &'a mut [OutSec],
    pub arch: Arch,
    pub page: u64,
    pub mode: OutputMode,
}

fn segment_command_size(arch: Arch, section_count: usize) -> Result<u32> {
    let nsects =
        u32::try_from(section_count).map_err(|e| int_context(e, "Mach-O segment section count exceeds u32"))?;
    // 72 + 80/section in 64-bit, 56 + 68/section in 32-bit.
    let (fixed, per_section) = if arch.is_64() { (72u32, 80u32) } else { (56, 68) };
    nsects
        .checked_mul(per_section)
        .and_then(|size| size.checked_add(fixed))
        .context("Mach-O segment command size exceeds u32")
}

fn checked_command_sum(total: u32, addition: u32, description: &'static str) -> Result<u32> {
    total.checked_add(addition).context(description)
}

fn validate_output_segment_capacity(dylib: bool, data_segments: usize) -> Result<()> {
    let text_segment_index = usize::from(!dylib);
    u8::try_from(text_segment_index.checked_add(data_segments).context("Mach-O output-segment count overflows usize")?)
        .map_err(|e| int_context(e, "Mach-O output-segment count exceeds u8"))?;
    Ok(())
}

/// Limit the reserve to three sixteenths on large arm64 code sections.
/// Taper the cap below branch reach so crossing it never shrinks the layout.
fn layout_reserve(section: &OutSec, arch: Arch) -> u64 {
    let reserve = bald_macho_core::incremental_reserve(section);
    if arch != Arch::Arm64 || !section.is_pure_text() {
        return reserve;
    }
    let size = section.extent.allocated();
    let cap = bald_macho_types::ARM64_BRANCH_SPAN.saturating_sub(size) + (size / 16 * 3).next_multiple_of(16);
    reserve.min(cap)
}

/// Lay out the output sections and compute the image segment boundaries.
pub fn layout(request: LayoutRequest<'_>) -> Result<ImageLayout> {
    let LayoutRequest { output, options: opts, objects, dylibs, out_secs, arch, page, mode } = request;
    // -segaddr: a fixed address for a segment, as a kernel fixes __HIB and
    // __TEXT. A __TEXT address is the image base; the others place data.
    let segaddr = |name: &str| opts.header.segaddrs.iter().rev().find(|(seg, _)| seg == name).map(|(_, addr)| *addr);
    let base = opts.header.base_for(mode, arch);
    let dylib = mode.is_dylib_like();
    let bundle = mode.is_bundle();
    let dynamic_exe = mode.is_dynamic_executable();
    let routed = !opts.header.section_renames.is_empty() || !opts.header.segment_renames.is_empty();
    let mut tlv_align = 0;
    for sec in out_secs.iter_mut() {
        if sec.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES {
            sec.align_pow2 = sec.align_pow2.max(3);
        }
        if matches!(sec.flags & SECTION_TYPE, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL) {
            tlv_align = tlv_align.max(sec.align_pow2);
        }
        // Explicit placement overrides automatic DATA_CONST classification.
        if !routed
            && !sec.in_segment(bald_macho_types::Segment::Text)
            && bald_macho_section_renames::const_data(
                opts.header.data_const,
                opts.header.data_const_default,
                &sec.segname,
                &sec.sectname,
            )
        {
            sec.segname = "__DATA_CONST".to_string();
        }
    }
    // -sectalign sets a section's alignment, the last one given for it
    // winning as in ld64.lld. ld64.lld can set it below what the section's
    // inputs need, misaligning them; Bald keeps their alignment. It is
    // applied after every section has its output name, before reserves and
    // addresses are assigned.
    if !opts.sectalign.is_empty() {
        for os in out_secs.iter_mut() {
            let last = opts.sectalign.iter().rev().find(|(seg, sect, _)| *seg == os.segname && *sect == os.sectname);
            if let Some((_, _, align)) = last {
                os.align_pow2 = os.align_pow2.max(*align);
                if matches!(os.flags & SECTION_TYPE, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL) {
                    tlv_align = tlv_align.max(os.align_pow2);
                }
            }
        }
    }
    // dyld copies one TLV template; offsets are relative to its first byte.
    if tlv_align != 0 {
        for sec in out_secs
            .iter_mut()
            .filter(|sec| matches!(sec.flags & SECTION_TYPE, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL))
        {
            sec.align_pow2 = tlv_align;
        }
    }
    // An incremental image keeps room at the end of the sections a later
    // link may write into.
    if opts.header.incremental {
        let selector_align =
            out_secs.iter().filter(|s| s.sectname == "__objc_selrefs").map(|s| s.align_pow2).max().unwrap_or(3).max(3);
        for (index, os) in out_secs.iter_mut().enumerate() {
            if opts.bounded.contains(&OutputSectionId::from_usize_unchecked(index)) {
                continue;
            }
            let reserve = layout_reserve(os, arch);
            let exact = bald_macho_core::section_policy(&os.segname, &os.sectname, os.flags).exact();
            os.extent = os.extent.with_reserve(reserve, exact).context("section reserve exceeds u64")?;
            if os.segname == "__DATA" && os.sectname == "__data" {
                os.align_pow2 = os.align_pow2.max(selector_align);
                os.extent = checked_align_up(
                    os.extent.allocated(),
                    1u64.checked_shl(selector_align).context("selector alignment exceeds u64")?,
                    "selector reserve",
                )?
                .into();
            }
        }
    }

    // Order output sections: by segment, then code/data/zerofill within.
    //
    // The thread-local DATA sections are kept adjacent, initialised part
    // first: dyld copies the single span from the first to the last of them
    // into each thread's TLS block, so anything sorted in between (e.g.
    // __thread_ptrs, a neighbour by name) would shift every later variable.
    //
    // Preserve input order within these groups, as ld64.lld does for
    // unranked sections; a name sort can push a valid n_sect beyond u8.
    // Every zerofill section still follows every non-zerofill one, as the
    // file-size computation requires: the only zerofill section in the
    // thread-local group is its last member.
    let selector_anchor = opts
        .header
        .incremental
        .then(|| out_secs.iter().rposition(|s| s.segname == "__DATA" && s.sectname == "__data"))
        .flatten();
    let mut order: Vec<OutputSectionId> = (0..out_secs.len()).map(OutputSectionId::from_usize_unchecked).collect();
    order.sort_by_key(|&i| {
        let s = &out_secs[i.index()];
        let is_code = s.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
        let ty = s.flags & SECTION_TYPE;
        let tls_data = matches!(ty, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL);
        let group = if is_code {
            0u32 // code first within __TEXT
        } else if tls_data {
            2 // the thread-local region, kept whole
        } else if s.zerofill {
            3 // zerofill last within a segment
        } else {
            1
        };
        (
            seg_rank(&s.segname),
            group,
            u32::from(ty == S_THREAD_LOCAL_ZEROFILL), // initialised before zerofill
            if opts.header.incremental && s.sectname == "__objc_selrefs" {
                (selector_anchor.unwrap_or(i.index()), 1u8)
            } else {
                (i.index(), 0)
            },
        )
    });

    // __TEXT begins at the image base with the header and load commands at
    // its front, so the commands are sized first to know where code starts.
    let text_out: Vec<OutputSectionId> =
        order.iter().copied().filter(|&i| out_secs[i.index()].in_segment(bald_macho_types::Segment::Text)).collect();
    // Everything that is not __TEXT, grouped into the segments it will be
    // emitted as, in address order.
    //
    // __DATA_CONST holds what only dyld writes, at load time; it then makes
    // the segment read-only (SG_READ_ONLY below). Membership follows the
    // section's name, which the compiler assigns for exactly this purpose.
    let data_seg_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for &i in &order {
            let n = &out_secs[i.index()].segname;
            // Both are written by the linker alone: a section placed in
            // either would become a second segment of the same name.
            if matches!(n.as_str(), "__LINKEDIT" | "__PAGEZERO") {
                anyhow::bail!("section {n},{} cannot be placed in the {n} segment", out_secs[i.index()].sectname);
            }
            if n != "__TEXT" && !names.iter().any(|x| x == n) {
                names.push(n.clone());
            }
        }
        for n in opts.segments {
            if !matches!(n.as_str(), "__TEXT" | "__PAGEZERO") && !names.contains(n) {
                names.push(n.clone());
            }
        }
        names.sort_by_key(|n| seg_rank(n));
        names
    };
    // A -segaddr'd segment is placed at its address, and the segments are
    // emitted in address order: the kernel's __HIB sits below __TEXT.
    let mut data_groups: Vec<(String, Vec<OutputSectionId>)> = data_seg_names
        .iter()
        .map(|n| {
            (
                n.clone(),
                order.iter().copied().filter(|&i| &out_secs[i.index()].segname == n).collect::<Vec<_>>(),
            )
        })
        .collect();
    if opts.header.segment_order.is_empty() {
        data_groups.sort_by_key(|(n, _)| match segaddr(n) {
            Some(addr) => (0u8, addr, 0u32),
            None => (1, 0, seg_rank(n)),
        });
    } else {
        let position = |name: &str| opts.header.segment_order.iter().position(|n| n == name);
        if let Some(linkedit) = position("__LINKEDIT") {
            for (name, _) in &data_groups {
                if position(name).is_some_and(|index| index > linkedit) {
                    anyhow::bail!("-segment_order places {name} after __LINKEDIT");
                }
            }
            if position("__TEXT").is_some_and(|index| index > linkedit) {
                anyhow::bail!("-segment_order places __TEXT after __LINKEDIT");
            }
        }
        data_groups.sort_by_key(|(name, _)| (position(name).unwrap_or(usize::MAX), seg_rank(name)));
        if let Some(text) = position("__TEXT") {
            for (name, _) in &data_groups {
                if position(name).is_some_and(|index| index < text) && segaddr(name).is_none() {
                    anyhow::bail!("-segment_order: segment {name} before __TEXT requires -segaddr");
                }
            }
        }
    }
    let data_out: Vec<OutputSectionId> = data_groups.iter().flat_map(|(_, group)| group.iter().copied()).collect();

    let text_segment_size = segment_command_size(arch, text_out.len())?;
    let install_name = opts.install_name.map(|s| s.to_string()).unwrap_or_else(|| output.display().to_string());
    let id_dylib_size = command_string_size::<24>(install_name.len(), "install name")?;
    let unixthread_size = 8
        + 8
        + match arch {
            Arch::Arm64 => ARM_THREAD_STATE64_COUNT,
            Arch::X86_64 => X86_THREAD_STATE64_COUNT,
            Arch::Arm => ARM_THREAD_STATE_COUNT,
        } * 4; // cmd + state header + registers
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let dylinker_size = command_string_size::<12>(DYLD_PATH.len(), "dynamic-linker path")?;
    let load_dylibs_size = dylibs.iter().try_fold(0u32, |total, dylib| {
        let size = command_string_size::<24>(dylib.install_name.len(), "dependency name")?;
        checked_command_sum(total, size, "Mach-O dependency load commands exceed u32")
    })?;
    let data_cmds_size = data_groups.iter().try_fold(0u32, |total, (_, group)| {
        checked_command_sum(total, segment_command_size(arch, group.len())?, "Mach-O data-segment commands exceed u32")
    })?;
    let fixed_command_sizes = [
        text_segment_size,              // __TEXT
        data_cmds_size,                 // __DATA_CONST, __DATA
        segment_command_size(arch, 0)?, // __LINKEDIT
        if opts.init_routine {
            if arch.is_64() { bald_macho_core::ROUTINES_64_CMD_SIZE } else { ROUTINES_CMD_SIZE }
        } else {
            0
        },
        if opts.header.encryptable {
            if arch.is_64() { ENCRYPTION_INFO_64_CMD_SIZE } else { ENCRYPTION_INFO_CMD_SIZE }
        } else {
            0
        },
        SYMTAB_CMD_SIZE,
        if opts.header.no_dysymtab { 0 } else { DYSYMTAB_CMD_SIZE },
        if opts.header.no_version_command {
            0
        } else if opts.header.platform_variant.is_some() {
            2 * BUILD_VERSION_CMD_SIZE
        } else {
            match opts.platform_version {
                (platform, minos, _) if version_min_command(platform, minos, matches!(arch, Arch::Arm64)).is_some() => {
                    VERSION_MIN_CMD_SIZE
                }
                _ => BUILD_VERSION_CMD_SIZE,
            }
        },
        if opts.header.no_source_version { 0 } else { bald_macho_core::SOURCE_VERSION_CMD_SIZE },
        if opts.header.no_data_in_code {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_DATA_IN_CODE
        },
        if opts.header.no_uuid { 0 } else { UUID_CMD_SIZE },
        if opts.header.no_function_starts {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_FUNCTION_STARTS
        },
        if opts.header.no_code_signature {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_CODE_SIGNATURE
        },
        match opts.header.umbrella {
            Some(umbrella) if dylib => command_string_size::<12>(umbrella.len(), "umbrella name")?,
            _ => 0,
        },
        (opts.header.string_commands.iter()).try_fold(0u32, |total, (_, string)| {
            let size = command_string_size::<12>(string.len(), "load-command string")?;
            checked_command_sum(total, size, "Mach-O string load commands exceed u32")
        })?,
    ];
    let mut sizeofcmds = fixed_command_sizes
        .into_iter()
        .try_fold(0u32, |total, size| checked_command_sum(total, size, "Mach-O load-command region exceeds u32"))?;
    // arm64e is a cpusubtype of arm64, taken from the inputs; the high byte
    // carries the pointer-auth ABI version and is masked off. Any object
    // settles it: a link mixing arm64 and arm64e is already rejected.
    let arm64e = matches!(arch, Arch::Arm64)
        && opts.header.cpu_subtype.map_or_else(
            || objects.iter().any(|o| o.cpusubtype & 0x00FF_FFFF == CPU_SUBTYPE_ARM64E),
            |subtype| subtype & 0x00FF_FFFF == CPU_SUBTYPE_ARM64E,
        );
    // arm64e's authenticated pointers exist only as chained fixups, which
    // replace LC_DYLD_INFO_ONLY with two linkedit_data_commands.
    let chained = mode.dyld().filter(|_| !mode.is_kext() && arch.is_64() && (opts.chained_fixups || arm64e));
    // iOS and tvOS 12 dyld predates LC_DYLD_CHAINED_FIXUPS; ld64 gives such
    // arm64e images threaded binds, which bald does not write.
    if chained.is_some() && arm64e && matches!(opts.platform_version, (2 | 3 | 7 | 8, minos, _) if minos < 13 << 16) {
        anyhow::bail!("arm64e before iOS and tvOS 13 needs threaded binds, which are not supported");
    }
    let dyld_meta_size = if chained.is_some() { 2 * LINKEDIT_DATA_CMD_SIZE } else { DYLD_INFO_CMD_SIZE };
    let rpaths_sz = rpaths_size(opts.rpaths)?;
    // An explicit zero suppresses __PAGEZERO even with a nonzero image base.
    let page_zero_size = if base == 0 || opts.header.pagezero_size == Some(0) {
        0
    } else {
        segment_command_size(arch, 0)?
    };
    let mode_command_sizes: &[u32] = if dylib {
        &[dyld_meta_size, load_dylibs_size, rpaths_sz, if bundle { 0 } else { id_dylib_size }]
    } else if dynamic_exe {
        // __PAGEZERO, dyld metadata, LC_LOAD_DYLINKER, LC_MAIN, LC_LOAD_DYLIB×n.
        &[page_zero_size, dyld_meta_size, dylinker_size, MAIN_CMD_SIZE, load_dylibs_size, rpaths_sz]
    } else {
        &[page_zero_size, unixthread_size]
    };
    for &size in mode_command_sizes {
        sizeofcmds = checked_command_sum(sizeofcmds, size, "Mach-O load-command region exceeds u32")?;
    }
    // Room between the load commands and the first section, so
    // install_name_tool can lengthen an install name in place.
    //
    // `-headerpad_max_install_names` asks for enough that EVERY name in the
    // image could become a maximum-length path: MAXPATHLEN per dependent
    // dylib plus the image's own LC_ID_DYLIB.
    const MAXPATHLEN: u64 = 1024;
    let headerpad = {
        // ld64 reserves 32 bytes even when nothing asks for it.
        const DEFAULT_HEADERPAD: u64 = 32;
        let explicit = opts.headerpad.unwrap_or(DEFAULT_HEADERPAD);
        let max = if opts.headerpad_max {
            let names = u64::try_from(dylibs.len())
                .map_err(|e| int_context(e, "Mach-O dependency count exceeds u64"))?
                .checked_add(u64::from(dylib && !bundle))
                .context("Mach-O install-name count exceeds u64")?;
            names.checked_mul(MAXPATHLEN).context("Mach-O maximum install-name padding exceeds u64")?
        } else {
            0
        };
        explicit.max(max)
    };
    let header_and_cmds = arch
        .header_size()
        .checked_add(u64::from(sizeofcmds))
        .and_then(|size| size.checked_add(headerpad))
        .context("Mach-O header and command padding exceed u64")?;

    let header_and_cmds = if opts.header.encryptable {
        checked_align_up(header_and_cmds, page, "encrypted text start")?
    } else {
        header_and_cmds
    };
    let mut addr = base.checked_add(header_and_cmds).context("Mach-O image base plus header size exceeds u64")?;
    for &i in &text_out {
        let i = i.index();
        let align =
            1u64.checked_shl(out_secs[i].align_pow2).context("Mach-O section alignment exponent is too large")?;
        let start = checked_align_up(addr, align, "text-section address")?;
        addr = start.checked_add(out_secs[i].extent.allocated()).context("Mach-O text-section addresses exceed u64")?;
        out_secs[i].addr = start;
    }
    let text_size = addr.checked_sub(base).context("Mach-O text section precedes the image base")?;
    let text_vmsize = checked_align_up(text_size, page, "text-segment size")?;
    let text_filesize = text_vmsize; // header+cmds+code all file-backed

    // The data segments follow __TEXT, each starting on a page.
    let text_end = base.checked_add(text_vmsize).context("Mach-O data-segment address exceeds u64")?;
    let mut seg_spans: Vec<(u64, u64, u64)> = Vec::new(); // (vmaddr, vmsize, filesz)
    // Unplaced segments follow __TEXT and every fixed one: a -segaddr'd
    // segment may sit below __TEXT (the kernel's __HIB does), so its end,
    // not its start, raises the running address.
    addr = text_end;
    for (name, g) in &data_groups {
        // A fixed segment may sit below the running end (the kernel's __HIB
        // is below __TEXT); it does not pull later segments down with it.
        let running_end = addr;
        let seg_start = match segaddr(name) {
            Some(fixed) => fixed,
            None => checked_align_up(addr, page, "data-segment address")?,
        };
        addr = seg_start;
        let mut filesz = 0u64;
        for &i in g {
            let i = i.index();
            let align =
                1u64.checked_shl(out_secs[i].align_pow2).context("Mach-O section alignment exponent is too large")?;
            addr = checked_align_up(addr, align, "data-section address")?;
            let end =
                addr.checked_add(out_secs[i].extent.allocated()).context("Mach-O data-section addresses exceed u64")?;
            out_secs[i].addr = addr;
            if !out_secs[i].zerofill {
                filesz = addr
                    .checked_sub(seg_start)
                    .and_then(|size| size.checked_add(out_secs[i].extent.allocated()))
                    .context("Mach-O data-segment file size exceeds u64")?;
            }
            addr = end;
        }
        let segment_size = addr.checked_sub(seg_start).context("Mach-O data segment ends before it starts")?;
        let span = checked_align_up(segment_size, page, "data-segment size")?;
        // A -segaddr'd segment is placed where asked, so a neighbour may
        // run into it; ld64 would just emit overlapping segments, which
        // nothing can load.
        if let Some(&(previous_start, previous_size, _)) = seg_spans.last()
            && previous_start.checked_add(previous_size).is_none_or(|end| end > seg_start)
        {
            anyhow::bail!(
                "segment {name} placed at {seg_start:#x} overlaps the segment before it at {previous_start:#x}"
            );
        }
        let seg_end = seg_start.checked_add(span).context("data-segment end exceeds u64")?;
        if span != 0 && seg_start < text_end && seg_end > base {
            anyhow::bail!("segment {name} overlaps __TEXT");
        }
        if !opts.header.segment_order.is_empty() {
            let position = |n: &str| opts.header.segment_order.iter().position(|s| s == n);
            if let (Some(segment), Some(text)) = (position(name), position("__TEXT")) {
                if (segment < text && seg_end > base) || (segment > text && seg_start < text_end) {
                    anyhow::bail!("-segment_order conflicts with the address of segment {name}");
                }
            }
        }
        seg_spans.push((seg_start, span, filesz));
        // Lay the next segment after this one, but never below where the
        // cursor already was: a fixed segment below __TEXT leaves it at
        // __TEXT's end.
        addr = running_end.max(seg_start.checked_add(span).context("data-segment end exceeds u64")?);
    }
    let data_vmaddr = seg_spans.first().map_or(text_end, |span| span.0);
    let data_end = seg_spans
        .iter()
        .try_fold(data_vmaddr, |end, &(start, size, _)| start.checked_add(size).map(|segment_end| end.max(segment_end)))
        .context("Mach-O data-segment addresses exceed u64")?;
    let data_vmsize = data_end.checked_sub(data_vmaddr).context("Mach-O data segment ends before it starts")?;

    // File offsets: __TEXT at 0, then each data segment's file content in
    // turn, then __LINKEDIT. Zerofill sections come last in their segment
    // and take no file space, as with ld64 and lld: a segment's file size
    // stops at its last initialised section, dyld zero-fills the rest of its
    // vm size, and the next segment's file data follows directly.
    for &i in &text_out {
        let i = i.index();
        let offset = out_secs[i].addr.checked_sub(base).context("Mach-O text section precedes the image base")?;
        out_secs[i].offset =
            u32::try_from(offset).map_err(|e| int_context(e, "Mach-O text-section file offset exceeds u32"))?;
    }
    let data_fileoff = text_filesize;
    let mut fileoff = data_fileoff;
    let mut data_segs: Vec<SegOut> = Vec::with_capacity(data_groups.len());
    for ((name, members), &(vmaddr, vmsize, filesz)) in data_groups.iter().zip(&seg_spans) {
        for &i in members {
            let i = i.index();
            if out_secs[i].zerofill {
                out_secs[i].offset = 0;
                continue;
            }
            let offset = out_secs[i]
                .addr
                .checked_sub(vmaddr)
                .and_then(|offset| fileoff.checked_add(offset))
                .context("Mach-O data-section file offset exceeds u64")?;
            out_secs[i].offset = u32::try_from(offset)
                .map_err(|error| int_context(error, "Mach-O data-section file offset exceeds u32"))?;
        }
        // The CONTENT size, not the vm size: the file backs only the
        // initialised part and dyld zero-fills the rest.
        let filesize = checked_align_up(filesz, page, "data-segment file size")?;
        data_segs.push(SegOut {
            name: name.clone(),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            // SG_READ_ONLY: dyld applies this segment's fixups and then drops
            // write permission. It stays RW in the load command because the
            // fixups have to land first.
            flags: if name == "__DATA_CONST" { SG_READ_ONLY } else { 0 },
            members: members.clone(),
        });
        fileoff = fileoff.checked_add(filesize).context("Mach-O data-segment file offset exceeds u64")?;
    }
    // First -segprot wins, including __DATA_CONST overrides, as in LLD.
    for (name, mx, ip) in opts.header.segment_protections.iter().rev() {
        for sg in data_segs.iter_mut().filter(|s| &s.name == name) {
            sg.maxprot = *mx;
            sg.initprot = *ip;
        }
    }
    validate_output_segment_capacity(dylib, data_segs.len())?;

    // __LINKEDIT follows the last file-backed data. The file padding up to
    // each segment's page-aligned file size is zero, so the part of a page
    // that zerofill shares with initialised data maps as zeros.
    let linkedit_fileoff = fileoff;
    Ok(ImageLayout {
        text_out,
        data_out,
        install_name,
        sizeofcmds,
        arm64e,
        chained,
        text_vmsize,
        text_filesize,
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_segs,
        linkedit_fileoff,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_section(size: u64) -> OutSec {
        OutSec {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: S_ATTR_PURE_INSTRUCTIONS,
            align_pow2: 0,
            extent: size.into(),
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        }
    }

    #[test]
    fn incremental_text_reserve_tapers_at_branch_reach_only_on_arm64() {
        use bald_macho_core::incremental_reserve;
        use bald_macho_types::ARM64_BRANCH_SPAN;
        let mut text = text_section(32 << 20);
        assert_eq!(layout_reserve(&text, Arch::Arm64), incremental_reserve(&text));
        let mut previous = 0;
        for size in ARM64_BRANCH_SPAN - 32..=ARM64_BRANCH_SPAN + 32 {
            text.extent = size.into();
            let total = size + layout_reserve(&text, Arch::Arm64);
            assert!(total >= previous);
            previous = total;
            assert_eq!(layout_reserve(&text, Arch::X86_64), incremental_reserve(&text));
        }
        text.extent = (160_u64 << 20).into();
        assert_eq!(layout_reserve(&text, Arch::Arm64), 30 << 20);
        text.sectname = "__other".into();
        assert_eq!(layout_reserve(&text, Arch::Arm64), incremental_reserve(&text));
    }

    static HEADER: bald_par::Lazy<bald_macho_core::HeaderOptions<'static>> =
        bald_par::Lazy::new(bald_macho_core::HeaderOptions::default);

    fn request<'a>(out_secs: &'a mut [OutSec], headerpad: Option<u64>) -> LayoutRequest<'a> {
        LayoutRequest {
            output: Path::new("a.out"),
            options: LayoutOptions {
                sectalign: &[],
                install_name: None,
                chained_fixups: false,
                init_routine: false,
                rpaths: &[],
                headerpad,
                headerpad_max: false,
                header: &HEADER,
                segments: &[],
                bounded: &[],
                platform_version: (1, 0x000b_0000, 0),
            },
            objects: &[],
            dylibs: &[],
            out_secs,
            arch: Arch::Arm64,
            page: 0x4000,
            mode: OutputMode::StaticExecutable,
        }
    }

    #[test]
    fn segment_order_interleaves_fixed_and_automatic_segments() {
        let names: Vec<String> = ["__TEXT", "__A", "__B", "__C", "__LINKEDIT"]
            .into_iter().map(String::from).collect();
        let fixed = vec![("__B".to_string(), 0x1_0000_8000)];
        let header = bald_macho_core::HeaderOptions {
            segment_order: &names,
            segaddrs: &fixed,
            ..Default::default()
        };
        let mut sections = [text_section(1), text_section(1), text_section(1), text_section(1)];
        for (section, name) in sections[1..].iter_mut().zip(["__C", "__B", "__A"]) {
            section.segname = name.into();
        }
        let mut req = request(&mut sections, None);
        req.options.header = &header;
        let image = layout(req).unwrap();
        assert_eq!(image.data_segs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["__A", "__B", "__C"]);
        assert_eq!(image.data_segs[1].vmaddr, fixed[0].1);
        assert_eq!(image.data_segs[2].vmaddr, fixed[0].1 + 0x4000);
    }

    #[test]
    fn segment_order_rejects_conflicting_fixed_addresses() {
        let names: Vec<String> = ["__TEXT", "__A", "__B"].into_iter().map(String::from).collect();
        let fixed = vec![("__A".to_string(), 0x1_0000_8000), ("__B".to_string(), 0x1_0000_4000)];
        let header = bald_macho_core::HeaderOptions { segment_order: &names, segaddrs: &fixed, ..Default::default() };
        let mut sections = [text_section(1), text_section(1), text_section(1)];
        sections[1].segname = "__A".into();
        sections[2].segname = "__B".into();
        let mut req = request(&mut sections, None);
        req.options.header = &header;
        assert!(layout(req).err().unwrap().to_string().contains("overlaps"));
    }

    #[test]
    fn rejects_overflowing_header_padding() {
        let error = layout(request(&mut [], Some(u64::MAX))).err().unwrap();
        assert!(error.to_string().contains("header and command padding"), "{error}");
    }

    #[test]
    fn rejects_pagezero_that_wraps_following_segments() {
        // Signed hexadecimal sizes can describe the final virtual page.
        // LLD wraps __LINKEDIT to zero here; keep our checked layout contract.
        for (arch, page) in [(Arch::X86_64, 0x1000), (Arch::Arm64, 0x4000)] {
            let header = bald_macho_core::HeaderOptions { pagezero_size: Some(!(page - 1)), ..Default::default() };
            let mut sections = [text_section(1)];
            let mut request = request(&mut sections, None);
            request.options.header = &header;
            request.arch = arch;
            request.page = page;
            let error = layout(request).err().unwrap();
            assert!(error.to_string().contains("exceeds u64"), "{error}");
        }
    }

    #[test]
    fn rejects_overflowing_section_addresses() {
        let mut sections = [text_section(u64::MAX)];
        let error = layout(request(&mut sections, None)).err().unwrap();
        assert!(error.to_string().contains("addresses exceed u64"), "{error}");
    }

    #[test]
    fn rejects_section_offsets_that_do_not_fit_macho() {
        let mut sections = [text_section(1)];
        let error = layout(request(&mut sections, Some(u64::from(u32::MAX)))).err().unwrap();
        assert!(error.to_string().contains("file offset exceeds u32"), "{error}");
    }

    #[test]
    fn compact_segment_id_limit_is_fallible() {
        validate_output_segment_capacity(true, u8::MAX as usize).unwrap();
        assert!(validate_output_segment_capacity(true, u8::MAX as usize + 1).is_err());
        assert!(validate_output_segment_capacity(false, u8::MAX as usize).is_err());
    }
}
