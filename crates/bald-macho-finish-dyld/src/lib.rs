use std::collections::hash_map::Entry;

use anyhow::{Context, Result};
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec, OutputMode};
use bald_macho_dyld::{self as macho_dyld, Bind, Rebase, WeakBind};
use bald_macho_ids::{AtomId, DylibOrdinal, OutputSegmentId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_layout::ImageLayout;
use bald_macho_link_util::{DataPointers, NamedBind, PointerInputs, collect_pointers};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_types::{BIND_SPECIAL_DYLIB_FLAT_LOOKUP, BIND_SPECIAL_DYLIB_WEAK_LOOKUP, S_ATTR_PURE_INSTRUCTIONS};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct DyldContext<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable<'a>,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub import_ordinals: &'a FxHashMap<NameId, DylibOrdinal>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub imported_weak_defs: &'a FxHashSet<NameId>,
    /// Exported weak definitions of this image that dyld may coalesce with
    /// another image's copy: classic references need rebases and weak binds.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// Strong exports replacing dependency weak definitions, for classic dyld.
    pub strong_overrides: &'a [&'a [u8]],
    /// Those of `weak_defs` bound by flat lookup instead (-flat_namespace).
    pub interposable: &'a FxHashSet<NameId>,
}

pub struct DyldImage<'a> {
    pub sections: &'a [OutSec],
    pub layout: &'a ImageLayout,
    pub base: u64,
    pub page: u64,
}

pub struct DyldFixups<'a> {
    pub imports: &'a Imports,
    pub local_got_rebases: &'a [u64],
    pub tlvp_rebases: &'a [(u64, u64)],
    pub tlvp_imports: &'a [(TlvpSlotId, NameId)],
    pub got_names: &'a [NameId],
    pub got_addr: u64,
    pub tlvp_addr: u64,
    /// The compact-unwind personalities, whose GOT slots arm64e signs.
    pub personalities: &'a FxHashMap<bald_macho_names::SymbolKey, bald_macho_ids::PersonalityId>,
}

pub struct DyldMode {
    pub output: OutputMode,
    pub platform_version: (u32, u32, u32),
    pub arch: bald_macho_core::Arch,
    /// `-no_pie`: the image loads where it was linked, so nothing is
    /// rebased; binds still apply.
    pub no_pie: bool,
    pub static_pie: bool,
    pub threaded_starts: bool,
    pub pagezero_present: bool,
}

pub struct DyldInput<'a> {
    pub context: DyldContext<'a>,
    pub image: DyldImage<'a>,
    pub fixups: DyldFixups<'a>,
    pub mode: DyldMode,
}

/// Chained fixups carry weak lookup imports in place of classic weak-bind
/// opcodes. A plan holds the pending chains until the image is relocated.
pub enum FixupBlobs<C> {
    Classic { rebase: Vec<u8>, bind: Vec<u8>, weak_bind: Vec<u8> },
    Chained(C),
    Kext(KextFixups),
    Threaded(KextFixups),
}

/// Kext relocation sites are offsets from the first segment, with import
/// names retained until the output symbol table assigns their indices.
pub struct KextFixups {
    pub base: u64,
    pub locals: Vec<(u32, u64, Option<bald_macho_chain_encoding::Auth>)>,
    pub externals: Vec<(u32, Vec<u8>)>,
}

pub struct DyldBlobs<C = Vec<u8>> {
    pub fixups: FixupBlobs<C>,
    /// MH_BINDS_TO_WEAK: some location is weak-bound, in either format.
    pub binds_to_weak: bool,
    pub function_starts: Vec<u8>,
    pub import_symbols: Vec<NameId>,
    pub import_ordinals: FxHashMap<NameId, DylibOrdinal>,
}

pub struct DyldPlan<'a>(DyldBlobs<Result<ChainedInput<'a>>>);

impl DyldPlan<'_> {
    /// Thread the chained fixups through the relocated image.
    pub fn apply(self, par: &bald_par::Par, output: &mut [u8]) -> Result<DyldBlobs> {
        let DyldBlobs { fixups, binds_to_weak, function_starts, import_symbols, import_ordinals } = self.0;
        let fixups = match fixups {
            FixupBlobs::Classic { rebase, bind, weak_bind } => FixupBlobs::Classic { rebase, bind, weak_bind },
            FixupBlobs::Chained(input) => FixupBlobs::Chained(build_chained(par, output, input?)?),
            FixupBlobs::Threaded(fixups) => FixupBlobs::Threaded(fixups),
            FixupBlobs::Kext(fixups) => {
                for &(_, file_offset, auth) in &fixups.locals {
                    if let Some(auth) = auth {
                        let at = usize::try_from(file_offset)?;
                        let slot = output.get_mut(at..at.checked_add(8).context("kext slot offset overflow")?)
                            .context("kext authenticated slot is outside the image")?;
                        let target = u64::from_le_bytes(slot.try_into()?);
                        if target >> 32 != fixups.base >> 32 {
                            anyhow::bail!("kext authenticated pointer target {target:#x} is outside the image's 4 GiB region");
                        }
                        let value = bald_macho_chain_encoding::pack_arm64e(
                            bald_macho_chain_encoding::PreparedFixupKind::Rebase { target: target & 0xffff_ffff },
                            Some(auth),
                            bald_macho_chain_encoding::Stride::END,
                        ).map_err(anyhow::Error::msg)?;
                        slot.copy_from_slice(&value.to_le_bytes());
                    }
                }
                FixupBlobs::Kext(fixups)
            }
        };
        Ok(DyldBlobs { fixups, binds_to_weak, function_starts, import_symbols, import_ordinals })
    }
}

pub fn plan<'a>(par: &bald_par::Par, input: DyldInput<'a>) -> Result<DyldPlan<'a>> {
    let DyldInput {
        context:
            DyldContext {
                objects,
                placements,
                names,
                object_names,
                globals,
                import_ordinals,
                weak_imports,
                imported_weak_defs,
                weak_defs,
                strong_overrides,
                interposable,
            },
        image: DyldImage { sections, layout, base, page },
        fixups:
            DyldFixups {
                imports,
                local_got_rebases,
                tlvp_rebases,
                tlvp_imports,
                got_names,
                got_addr,
                tlvp_addr,
                personalities,
            },
        mode: DyldMode { output: output_mode, arch, platform_version, no_pie, static_pie, threaded_starts, pagezero_present },
    } = input;
    let chained = layout.chained.is_some() && !output_mode.is_kext();
    let data_segments = &layout.data_segs;
    // libunwind authenticates a personality's slot on arm64e.
    let signed_slots = if layout.arm64e {
        personality_slots(personalities, imports, objects, object_names)
    } else {
        FxHashSet::default()
    };
    let slot_auth =
        |address: u64| signed_slots.contains(&address).then_some(bald_macho_chain_encoding::Auth::FUNCTION_SLOT);
    let dylib = output_mode.is_dylib_like();

    let text_segment = OutputSegmentId::from_usize_unchecked(if dylib || !pagezero_present { 0 } else { 1 });
    // dyld makes only SG_READ_ONLY segments writable while it applies
    // fixups; `-segprot` may map another read-only.
    let segment_of = |address: u64| -> Result<(OutputSegmentId, u64)> {
        for (index, segment) in data_segments.iter().enumerate() {
            if address >= segment.vmaddr && address < segment.vmaddr + segment.vmsize {
                anyhow::ensure!(
                    segment.initprot & bald_macho_types::VM_PROT_WRITE != 0
                        || segment.flags & bald_macho_types::SG_READ_ONLY != 0,
                    "linker-made pointer at {address:#x} needs a fixup, but segment {} is not writable",
                    segment.name
                );
                return Ok((OutputSegmentId::from_usize_unchecked(text_segment.index() + 1 + index), segment.vmaddr));
            }
        }
        Ok((text_segment, base))
    };
    let import_set: FxHashMap<NameId, DylibOrdinal> = imports
        .names
        .iter()
        .map(|name| {
            (
                *name,
                import_ordinals
                    .get(name)
                    .copied()
                    .unwrap_or(DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_FLAT_LOOKUP))),
            )
        })
        .collect();

    let function_starts = build_function_starts(par, objects, placements, sections, base);
    let mut rebase_blob = Vec::new();
    let mut bind_blob = Vec::new();
    let mut weak_bind_blob = Vec::new();
    let mut binds_to_weak = false;
    let mut all_rebases: Vec<Rebase> = Vec::new();
    let mut all_binds: Vec<Bind> = Vec::new();
    let mut import_symbols: Vec<NameId> = Vec::new();
    let mut seen_imports: FxHashSet<NameId> = FxHashSet::default();

    if output_mode.has_dyld() || static_pie {
        let DataPointers { mut rebases, mut weak_binds, direct_binds } = collect_pointers(
            par,
            &PointerInputs {
                names,
                weak_imports,
                out_sections: sections,
                placements,
                objects,
                globals,
                object_names,
                imports: &import_set,
                text_segment_index: text_segment,
                data_segments,
                image_base: base,
                text_vmsize: layout.text_vmsize,
                weak_defs,
                no_pie: no_pie && !output_mode.is_kext() && !static_pie,
                allow_text_fixups: output_mode.is_kext() || static_pie,
            },
        )?;
        // GOT and TLVP slots for coalescible definitions are weak-bound;
        // dyld points them at whichever image's copy wins.
        let mut weak_slots: FxHashMap<u64, NameId> = FxHashMap::default();
        if !weak_defs.is_empty() {
            for (name, address) in imports.local_got.iter().chain(&imports.tlv) {
                if weak_defs.contains(name) {
                    weak_slots.insert(*address, *name);
                }
            }
        }
        for (&address, &name) in &weak_slots {
            let (segment, segment_base) = segment_of(address)?;
            weak_binds.push(WeakBind {
                seg: segment,
                seg_off: address - segment_base,
                name: names[name].to_vec(),
                addend: 0,
                auth: slot_auth(address),
            });
        }
        let slot_rebases = (tlvp_rebases.iter().map(|&(_, address)| address))
            .chain(local_got_rebases.iter().copied())
            .filter(|address| !weak_slots.contains_key(address))
            .filter(|_| !no_pie || output_mode.is_kext() || static_pie);
        for slot_address in slot_rebases {
            let (segment, segment_base) = segment_of(slot_address)?;
            rebases.push(Rebase { seg: segment, seg_off: slot_address - segment_base, auth: slot_auth(slot_address) });
        }
        let mut binds = Vec::new();
        let slot_binds = (got_names.iter().enumerate())
            .map(|(index, name)| (name, got_addr + index as u64 * arch.ptr_size()))
            .chain((tlvp_imports.iter()).map(|(index, name)| (name, tlvp_addr + (index.index() * 8) as u64)));
        for (name, address) in slot_binds {
            push_import(*name, &mut import_symbols, &mut seen_imports);
            let (segment, segment_base) = segment_of(address)?;
            binds.push(Bind {
                seg: segment,
                seg_off: address - segment_base,
                auth: slot_auth(address),
                dylib_ordinal: import_set.get(name).copied().unwrap_or(DylibOrdinal::SELF),
                name: names[*name].to_vec(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        for NamedBind { name, bind } in direct_binds {
            push_import(name, &mut import_symbols, &mut seen_imports);
            binds.push(bind);
        }
        // A flat-namespace dylib's own strong exports are bound by name,
        // not coalesced.
        if !interposable.is_empty() {
            let (flat, weak): (Vec<WeakBind>, Vec<WeakBind>) = weak_binds
                .into_iter()
                .partition(|bind| names.find(&bind.name).is_some_and(|n| interposable.contains(&n)));
            weak_binds = weak;
            binds.extend(flat.into_iter().map(|bind| Bind {
                seg: bind.seg,
                seg_off: bind.seg_off,
                dylib_ordinal: DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_FLAT_LOOKUP)),
                name: bind.name,
                addend: bind.addend,
                weak: false,
                auth: bind.auth,
            }));
        }
        if output_mode.is_kext() || static_pie {
            if !weak_binds.is_empty() {
                anyhow::bail!("kext weak-definition fixups are unsupported");
            }
            all_rebases = rebases;
        } else if chained {
            all_rebases = rebases;
        } else {
            // Coalescing can keep this image's definition without rewriting
            // its weak locations. Slide their linked defaults first.
            if !no_pie {
                rebases.extend(weak_binds.iter().map(|bind| Rebase {
                    seg: bind.seg,
                    seg_off: bind.seg_off,
                    auth: bind.auth,
                }));
            }
            use macho_dyld::PointerWidth;
            let width = if arch.is_64() { PointerWidth::Bits64 } else { PointerWidth::Bits32 };
            rebase_blob = macho_dyld::encode_rebase_for_width(rebases, width)?;
        }
        // Classic dyld keeps the provider bind and additionally coalesces
        // each weak location, without rebasing its initial zero.
        let imported_weak = |bind: &Bind| names.find(&bind.name).is_some_and(|name| imported_weak_defs.contains(&name));
        binds_to_weak = !weak_binds.is_empty() || (!imported_weak_defs.is_empty() && binds.iter().any(imported_weak));
        if !chained && !imported_weak_defs.is_empty() {
            weak_binds.extend(binds.iter().filter(|bind| imported_weak(bind)).map(|bind| WeakBind {
                seg: bind.seg,
                seg_off: bind.seg_off,
                name: bind.name.clone(),
                addend: bind.addend,
                auth: bind.auth,
            }));
        }
        if chained && !imported_weak_defs.is_empty() {
            for bind in binds.iter_mut().filter(|bind| imported_weak(bind)) {
                bind.dylib_ordinal = DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_WEAK_LOOKUP));
            }
        }
        if output_mode.is_kext() || static_pie {
            all_binds = binds;
        } else if chained {
            // A chained import with the weak-lookup ordinal is the analogue
            // of a weak-bind opcode.
            binds.extend(weak_binds.into_iter().map(|weak| Bind {
                seg: weak.seg,
                seg_off: weak.seg_off,
                dylib_ordinal: DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_WEAK_LOOKUP)),
                name: weak.name,
                addend: weak.addend,
                weak: false,
                auth: weak.auth,
            }));
            all_binds = binds;
        } else {
            bind_blob = macho_dyld::encode_bind(&binds)?;
            weak_bind_blob = macho_dyld::encode_weak_bind(weak_binds, strong_overrides)?;
        }
    }

    let fixups = if output_mode.is_kext() || static_pie {
        if !arch.is_64() {
            anyhow::bail!("kext fixups require a 64-bit architecture");
        }
        let location = |seg: OutputSegmentId, offset: u64| -> Result<(u32, u64)> {
            let (vm, file) = if seg == text_segment {
                (base, 0)
            } else {
                segment_address(layout, text_segment, seg)
            };
            let address = vm.checked_add(offset).and_then(|v| v.checked_sub(base))
                .context("kext relocation address overflows")?;
            let address = i32::try_from(address).context("kext relocation offset exceeds i32")? as u32;
            Ok((address, file.checked_add(offset).context("kext file offset overflows")?))
        };
        let mut locals = Vec::with_capacity(all_rebases.len());
        for rebase in all_rebases {
            if static_pie && !threaded_starts && rebase.auth.is_some() {
                anyhow::bail!("authenticated local relocations need threaded starts in a static PIE");
            }
            let (address, file) = location(rebase.seg, rebase.seg_off)?;
            locals.push((address, file, rebase.auth));
        }
        let mut externals = Vec::with_capacity(all_binds.len());
        for bind in all_binds {
            if static_pie {
                anyhow::bail!("static PIE external relocations are unsupported");
            }
            if bind.auth.is_some() || bind.addend != 0 || bind.weak {
                anyhow::bail!("kext imported pointer requires unsupported authentication, addend, or weak binding");
            }
            let (address, _) = location(bind.seg, bind.seg_off)?;
            externals.push((address, bind.name));
        }
        let fixups = KextFixups { base, locals, externals };
        if static_pie && threaded_starts { FixupBlobs::Threaded(fixups) } else { FixupBlobs::Kext(fixups) }
    } else if chained {
        FixupBlobs::Chained(plan_chained(par, all_binds, all_rebases, layout, text_segment, base).map(|planned| {
            ChainedInput {
                planned,
                layout,
                text_segment,
                base,
                page,
                legacy_chained: !offset_chained_pointers(platform_version),
            }
        }))
    } else {
        FixupBlobs::Classic { rebase: rebase_blob, bind: bind_blob, weak_bind: weak_bind_blob }
    };
    Ok(DyldPlan(DyldBlobs { fixups, binds_to_weak, function_starts, import_symbols, import_ordinals: import_set }))
}

fn build_function_starts(
    par: &bald_par::Par,
    objects: &[MachoObject],
    placements: &MachoPlacements,
    sections: &[OutSec],
    base: u64,
) -> Vec<u8> {
    use rayon::prelude::*;
    // Per object in parallel; the encoder's sort then meets sorted input.
    let mut starts: Vec<macho_dyld::FunctionStart> = par
        .iter(objects)
        .enumerate()
        .flat_map_iter(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter_map(move |(symbol_index, symbol)| {
                if symbol.is_stab() || !symbol.is_defined_sect() {
                    return None;
                }
                let section_index = object.sym_sect[symbol_index].index();
                let placement = placements.get(AtomId::from_indices_unchecked(object_index, section_index))?;
                let input_section = &object.sections[section_index];
                // An empty atom (a section-start label of an empty `__text`)
                // starts no function; a patch may place it in the reserve.
                if sections[placement.out_sec.index()].flags & S_ATTR_PURE_INSTRUCTIONS == 0
                    || input_section.size == 0
                    || object.sym_name(symbol).starts_with(b"L")
                {
                    return None;
                }
                // A malformed value outside its section gets no function start.
                let address = sections[placement.out_sec.index()]
                    .addr
                    .checked_add(placement.offset)?
                    .checked_add(symbol.n_value.checked_sub(input_section.addr)?)?;
                // As in ld64, a Thumb function's start carries the Thumb bit,
                // as its export does.
                Some(macho_dyld::FunctionStart::for_symbol(object.cputype, symbol, address.checked_sub(base)?))
            })
        })
        .collect();
    par.sort_unstable(&mut starts);
    macho_dyld::encode_function_starts(starts)
}

fn push_import(name: NameId, imports: &mut Vec<NameId>, seen: &mut FxHashSet<NameId>) {
    if seen.insert(name) {
        imports.push(name);
    }
}

struct ChainedInput<'a> {
    planned: PlannedFixups,
    layout: &'a ImageLayout,
    text_segment: OutputSegmentId,
    base: u64,
    page: u64,
    legacy_chained: bool,
}

/// What the chained fixups need besides the relocated image's rebase
/// targets, planned while the image is relocated.
struct PlannedFixups {
    /// One per bind, in bind order, which numbers the imports.
    binds: Vec<bald_macho_chain_encoding::Fixup>,
    imports: Vec<bald_macho_chain_encoding::Import>,
    rebases: Vec<Rebase>,
    /// Every fixup's runtime offset and index (binds first, then rebases),
    /// in the order the encoder's stable sort by offset puts them.
    order: Vec<(u64, u32)>,
}

/// A segment's address and file offset; segments past the data segments
/// read as the data region.
fn segment_address(layout: &ImageLayout, text_segment: OutputSegmentId, segment: OutputSegmentId) -> (u64, u64) {
    let index = segment.index().saturating_sub(text_segment.index() + 1);
    (layout.data_segs.get(index))
        .map(|segment| (segment.vmaddr, segment.fileoff))
        .unwrap_or((layout.data_vmaddr, layout.data_fileoff))
}

fn plan_chained(
    par: &bald_par::Par,
    binds: Vec<Bind>,
    rebases: Vec<Rebase>,
    layout: &ImageLayout,
    text_segment: OutputSegmentId,
    base: u64,
) -> Result<PlannedFixups> {
    use bald_macho_chain_encoding::{Fixup, FixupKind, Import, ImportId};
    let mut imports = Vec::new();
    let mut import_indices: FxHashMap<&[u8], ImportId> = FxHashMap::default();
    let mut bind_fixups = Vec::with_capacity(binds.len());
    for bind in &binds {
        let import = match import_indices.entry(bind.name.as_slice()) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let import = ImportId::new(u32::try_from(imports.len())?);
                imports.push(Import { name: bind.name.clone(), lib_ordinal: bind.dylib_ordinal, weak: bind.weak });
                entry.insert(import);
                import
            }
        };
        bind_fixups.push(Fixup {
            offset: segment_address(layout, text_segment, bind.seg).0 + bind.seg_off - base,
            kind: FixupKind::Bind { import, addend: bind.addend },
            auth: bind.auth,
        });
    }
    let count = u32::try_from(bind_fixups.len() + rebases.len()).context("too many Mach-O chained fixups")?;
    let rebase_offsets =
        (rebases.iter()).map(|rebase| segment_address(layout, text_segment, rebase.seg).0 + rebase.seg_off - base);
    let mut order: Vec<(u64, u32)> =
        bind_fixups.iter().map(|fixup| fixup.offset).chain(rebase_offsets).zip(0..count).collect();
    par.sort_unstable(&mut order);
    Ok(PlannedFixups { binds: bind_fixups, imports, rebases, order })
}

fn build_chained(par: &bald_par::Par, output: &mut [u8], input: ChainedInput<'_>) -> Result<Vec<u8>> {
    let ChainedInput { planned, layout, text_segment, base, page, legacy_chained } = input;
    let PlannedFixups { binds, imports, rebases, order } = planned;
    let data_segments = &layout.data_segs;
    use bald_macho_chain_encoding::{FileOffset, Fixup, FixupKind, RuntimeOffset, SegmentSpan};
    use rayon::prelude::*;
    let field_offset = |rebase: &Rebase| {
        let (_, segment_fileoff) = segment_address(layout, text_segment, rebase.seg);
        (segment_fileoff + rebase.seg_off) as usize
    };
    // Every target must be inside the output; the first that is not, in
    // rebase order, is the error.
    for rebase in &rebases {
        let file_offset = field_offset(rebase);
        if file_offset.checked_add(8).is_none_or(|end| end > output.len()) {
            anyhow::bail!("Mach-O rebase field at {file_offset:#x} is outside the output");
        }
    }
    let image: &[u8] = output;
    let mut fixups: Vec<Fixup> = par
        .iter(&order)
        .map(|&(offset, index)| match binds.get(index as usize) {
            Some(bind) => bind.clone(),
            None => {
                let rebase = &rebases[index as usize - binds.len()];
                let at = field_offset(rebase);
                let target = u64::from_le_bytes(image[at..at + 8].try_into().expect("an eight-byte field"));
                // Preserve an offset below the image base so the pointer
                // encoder rejects it, rather than silently pointing at the header.
                Fixup { offset, kind: FixupKind::Rebase { target: target.wrapping_sub(base) }, auth: rebase.auth }
            }
        })
        .collect();
    drop((binds, rebases, order));

    let mut spans = Vec::new();
    if text_segment.index() != 0 {
        spans.push(SegmentSpan { offset: RuntimeOffset(0), size: 0, file_offset: FileOffset(0) });
    }
    spans.push(SegmentSpan { offset: RuntimeOffset(0), size: layout.text_vmsize, file_offset: FileOffset(0) });
    spans.extend(data_segments.iter().map(|segment| SegmentSpan {
        offset: RuntimeOffset(segment.vmaddr - base),
        size: segment.vmsize,
        file_offset: FileOffset(segment.fileoff),
    }));
    spans.push(SegmentSpan {
        offset: RuntimeOffset(layout.data_vmaddr - base + layout.data_vmsize),
        size: 0,
        file_offset: FileOffset(
            (data_segments.last()).map_or(layout.data_fileoff, |segment| segment.fileoff + segment.filesize),
        ),
    });
    bald_macho_chained::build_for_target(
        output,
        &spans,
        &mut fixups,
        &imports,
        page,
        layout.arm64e,
        legacy_chained.then_some(base),
    )
    .map_err(anyhow::Error::msg)
}

/// The GOT slots unwind info names personalities by, which libunwind
/// authenticates on arm64e: those of the compact-unwind personality array,
/// and those `__eh_frame` CIEs reach through `ARM64_RELOC_POINTER_TO_GOT`.
fn personality_slots(
    personalities: &FxHashMap<bald_macho_names::SymbolKey, bald_macho_ids::PersonalityId>,
    imports: &Imports,
    objects: &[MachoObject<'_>],
    object_names: &ObjectNames,
) -> FxHashSet<u64> {
    let by_name = |name: &NameId| imports.got.get(name).or_else(|| imports.local_got.get(name));
    let mut slots: FxHashSet<u64> = (personalities.keys())
        .filter_map(|key| match key {
            bald_macho_names::SymbolKey::Name(name) => by_name(name),
            bald_macho_names::SymbolKey::Local(symbol) => imports.local_got_symbol.get(symbol),
        })
        .copied()
        .collect();
    for (index, object) in objects.iter().enumerate() {
        let object_id = bald_macho_ids::ObjectId::from_usize_unchecked(index);
        let frames = object.sections.iter().filter(|s| s.is_section(bald_macho_types::SectionKind::EhFrame));
        for relocation in frames.flat_map(|section| &section.relocs) {
            if !relocation.is_extern() || relocation.r_type() != bald_macho_types::ARM64_RELOC_POINTER_TO_GOT {
                continue;
            }
            let symbol = bald_macho_ids::InputSymbolId::new(
                object_id,
                bald_macho_ids::SymbolId::from_raw(relocation.symbolnum()),
            );
            let slot = imports.local_got_symbol.get(&symbol).or_else(|| by_name(&object_names.get(symbol)));
            slots.extend(slot.copied());
        }
    }
    slots
}

/// Pointer offsets and the wider arm64e import ordinal arrived in 2021: macOS
/// 12, iOS, tvOS, Mac Catalyst and simulators 15, watchOS 8, bridgeOS 6 and
/// DriverKit 21 (ld64's `version2021Fall`). Older dyld knows neither.
fn offset_chained_pointers((platform, minos, _): (u32, u32, u32)) -> bool {
    let major = match platform {
        1 => 12,
        2 | 3 | 6 | 7 | 8 => 15,
        4 | 9 => 8,
        5 => 6,
        10 => 21,
        _ => 0,
    };
    minos >= major << 16
}
