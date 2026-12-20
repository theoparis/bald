use anyhow::{Result, bail};
use bald_binary_read::FixedRecord;
use bald_macho_chain_encoding::Auth;
use bald_macho_core::{Def, MachoPlacements, OutSec, SegOut};
use bald_macho_dyld::{Bind, Rebase, WeakBind};
use bald_macho_ids::{AtomId, DylibOrdinal, InputSymbolId, ObjectId, OutputSegmentId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_loh::import_ord;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_read::pairs::{Pairing, paired_relocations};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_UNSIGNED, RelocationInfo, S_THREAD_LOCAL_VARIABLES,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

#[inline(always)]
fn relocation_field(bytes: &[u8], offset: usize) -> Result<FixedRecord<'_, 8>> {
    // Sections an object lays over one another (a damaged one) can leave a
    // pointer field past the bytes its section has.
    FixedRecord::at(bytes, offset).ok_or_else(|| {
        bald_error::message(
            bald_error_core::ErrorKind::InvalidInput,
            "a Mach-O relocation's pointer field is outside its section's bytes",
        )
        .into_anyhow()
    })
}

/// The data segment holding `address`, and that segment.
fn data_segment(
    data_segments: &[SegOut],
    text_segment_index: OutputSegmentId,
    address: u64,
) -> Option<(OutputSegmentId, &SegOut)> {
    let (k, segment) =
        (data_segments.iter().enumerate()).find(|(_, sg)| address >= sg.vmaddr && address < sg.vmaddr + sg.vmsize)?;
    Some((OutputSegmentId::from_usize_unchecked(text_segment_index.index() + 1 + k), segment))
}

/// Where placed section `si` of object `oi` lands, when dyld fixes up
/// pointers in it at all. Zero-fill holds none. Debug data is not slid at
/// runtime: a debugger applies the slide itself, and ld64 emits no fixups
/// for it. Fixing it up would also corrupt chained fixups, whose `next`
/// counts 4-byte strides that DWARF's unaligned address fields cannot meet.
#[inline]
fn fixup_section_addr(out_sections: &[OutSec], placements: &MachoPlacements, oi: usize, si: usize) -> Option<u64> {
    let pl = placements.get(AtomId::from_indices_unchecked(oi, si))?;
    let out = &out_sections[pl.out_sec.index()];
    if out.zerofill
        || (out.in_segment(bald_macho_types::Segment::Dwarf) || out.in_segment(bald_macho_types::Segment::Llvm))
    {
        return None;
    }
    Some(out.addr + pl.offset)
}

/// An 8-byte data pointer. An authenticated pointer is one too; what differs
/// is that dyld signs it.
#[inline]
fn is_data_pointer(obj: &MachoObject<'_>, r: &RelocationInfo) -> bool {
    if obj.cputype == bald_macho_types::CPU_TYPE_ARM {
        r.r_type() == bald_macho_types::ARM_RELOC_VANILLA && !r.pcrel() && r.field_width() == 4
    } else {
        matches!(r.r_type(), ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER) && r.field_width() == 8
    }
}

/// A movw/movt pair (`ARM_RELOC_HALF`) holds an absolute address that no
/// rebase or bind can patch, so a slidable image may only use it for an
/// absolute value. ld64 refuses the rest.
#[cold]
fn half_needs_fixup(
    obj: &MachoObject<'_>,
    object_id: ObjectId,
    r: &RelocationInfo,
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    imports: &FxHashMap<NameId, DylibOrdinal>,
    sec: &MachoSection,
) -> Result<()> {
    let target = if r.is_extern() {
        let symbol_id = SymbolId::from_raw(r.symbolnum());
        let symbol = &obj.symbols[symbol_id.index()];
        let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
        if symbol.is_absolute()
            || (!symbol.is_defined_sect() && matches!(globals.get(&name), Some(Def::Absolute { .. })))
        {
            return Ok(());
        }
        let imported = import_ord(obj, *r, name, imports).is_some();
        let kind = if imported { "an imported symbol" } else { "a symbol in the image" };
        format!("{kind} `{}`", String::from_utf8_lossy(obj.sym_name(symbol)))
    } else if r.symbolnum() == 0 {
        // Section 0 marks an absolute value (a scattered one sets a high bit).
        return Ok(());
    } else {
        "an address in the image".to_owned()
    };
    bail!(
        "{}: movw/movt in {},{} at offset {:#x} takes the absolute address of {target}, which no \
         dyld fixup can slide; compile without -mdynamic-no-pic or link with -no_pie",
        obj.name,
        sec.segname,
        sec.sectname,
        r.r_address
    )
}

fn pointer_addend(obj: &MachoObject<'_>, sec: &MachoSection, r: &RelocationInfo) -> Result<i64> {
    let bytes = obj.section_bytes(sec);
    let offset = r.r_address as usize;
    if r.field_width() == 4 {
        return Ok(i64::from(i32::from_le_bytes(bytes[offset..offset + 4].try_into()?)));
    }
    Ok(relocation_field(bytes, offset)?.i64_le::<0>())
}

/// An authenticated pointer's signing scheme and addend, lifted from the
/// INPUT's field: relocation has already replaced the output slot with the
/// resolved address.
#[inline]
fn auth_and_addend(obj: &MachoObject<'_>, sec: &MachoSection, r: &RelocationInfo) -> Result<Option<(Auth, i64)>> {
    if r.r_type() != ARM64_RELOC_AUTHENTICATED_POINTER {
        return Ok(None);
    }
    let field = relocation_field(obj.section_bytes(sec), r.r_address as usize)?.u64_le::<0>();
    Ok(Some(bald_macho_chain_encoding::decode_auth(field)))
}

/// Inputs used to find pointers that dyld must fix up.
pub struct PointerInputs<'a> {
    pub names: &'a NameTable<'a>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub out_sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    /// Resolved definitions: a pointer to an absolute one is not slid.
    pub globals: &'a FxHashMap<NameId, Def>,
    pub object_names: &'a ObjectNames,
    pub imports: &'a FxHashMap<NameId, DylibOrdinal>,
    pub text_segment_index: OutputSegmentId,
    pub data_segments: &'a [SegOut],
    pub image_base: u64,
    pub text_vmsize: u64,
    /// Weak definitions of this image that dyld coalesces: their pointers
    /// need weak binds, plus rebases when encoded as classic fixups.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// `-no_pie`: the image loads where it was linked, so a pointer into it
    /// needs no rebase, wherever it is; binds and weak binds still apply.
    pub no_pie: bool,
    /// Kernel loaders can fix pointers in segments that dyld treats as read-only.
    pub allow_text_fixups: bool,
}

/// The pointers dyld fixes up at load time.
#[derive(Default)]
pub struct DataPointers {
    pub direct_binds: Vec<NamedBind>,
    pub rebases: Vec<Rebase>,
    pub weak_binds: Vec<WeakBind>,
}

pub fn collect_pointers(par: &bald_par::Par, input: &PointerInputs<'_>) -> Result<DataPointers> {
    let &PointerInputs {
        names,
        weak_imports,
        out_sections,
        placements,
        objects,
        globals,
        object_names,
        imports,
        text_segment_index,
        data_segments,
        image_base,
        text_vmsize,
        weak_defs,
        no_pie,
        allow_text_fixups,
    } = input;
    let data_vmaddr = image_base + text_vmsize;
    // Each object's entries depend on it alone; keep object order.
    let per_object: Vec<DataPointers> = {
        (par.iter(objects).enumerate().map(|(oi, obj)| -> Result<DataPointers> {
            let mut direct_binds = Vec::new();
            let mut rebases = Vec::new();
            let mut weak_binds = Vec::new();
            let object_id = ObjectId::from_usize_unchecked(oi);
            for (si, sec) in obj.sections.iter().enumerate() {
                if sec.relocs.is_empty() {
                    continue;
                }
                // A thread-local descriptor holds { thunk, key, offset }: the thunk
                // is BOUND (to __tlv_bootstrap) and the offset is rewritten to a
                // region-relative value after relocation — neither is a pointer
                // dyld should slide, so nothing in this section is rebased.
                let descriptor = sec.sect_type() == S_THREAD_LOCAL_VARIABLES;
                let Some(out_addr) = fixup_section_addr(out_sections, placements, oi, si) else {
                    continue;
                };
                // Most sections have no pointer relocation, so ownership is
                // checked only once one is found.
                let mut owned = None;
                for paired in paired_relocations(&sec.relocs, obj.cputype) {
                    let r = &paired.reloc;
                    // The UNSIGNED half of a SUBTRACTOR pair stores a
                    // difference, which no slide changes.
                    if paired.pairing == Pairing::Minuend {
                        continue;
                    }
                    let arm = obj.cputype == bald_macho_types::CPU_TYPE_ARM;
                    if !descriptor && arm && !no_pie && r.r_type() == bald_macho_types::ARM_RELOC_HALF {
                        half_needs_fixup(obj, object_id, r, globals, object_names, imports, sec)?;
                        continue;
                    }
                    let narrow =
                        !descriptor && !arm && r.r_type() == ARM64_RELOC_UNSIGNED && !r.pcrel() && r.field_width() == 4;
                    if !is_data_pointer(obj, r) && !narrow {
                        continue;
                    }
                    if !*owned.get_or_insert_with(|| owns_fixups(out_sections, placements, oi, si)) {
                        break;
                    }
                    let signing = auth_and_addend(obj, sec, r)?;
                    let auth = signing.map(|(auth, _)| auth);
                    let mut weak_name = None;
                    let mut thumb_def = false;
                    let mut bound = None;
                    if r.is_extern() {
                        let symbol_id = SymbolId::from_raw(r.symbolnum());
                        let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                        // An absolute value does not move with the image.
                        let symbol = &obj.symbols[symbol_id.index()];
                        if symbol.is_absolute()
                            || ((!symbol.is_defined_sect() || (symbol.is_weak_def() && symbol.is_ext()))
                                && matches!(globals.get(&name), Some(Def::Absolute { .. })))
                        {
                            continue;
                        }
                        bound = import_ord(obj, *r, name, imports).map(|ord| (name, ord));
                        // A local symbol is its own object's, whatever a
                        // global of the same name coalesces to.
                        if bound.is_none() && symbol.is_ext() && weak_defs.contains(&name) {
                            weak_name = Some(obj.sym_name(symbol));
                            // The field of a pointer to a Thumb definition in
                            // this object carries the Thumb bit, which the
                            // bound address already holds (ld64 drops it).
                            thumb_def = arm
                                && symbol.is_defined_sect()
                                && symbol.n_desc & bald_macho_types::N_ARM_THUMB_DEF != 0;
                        }
                    }
                    if bound.is_none() && (descriptor || (no_pie && weak_name.is_none())) {
                        continue; // written in place, never slid
                    }
                    let field_addr = out_addr + r.r_address as u64;
                    // dyld fixes up 8-byte pointers in writable segments
                    // only. ld64 rejects anything else, as text or 32-bit
                    // relocations.
                    let fixup = if bound.is_some() { "bind" } else { "rebase" };
                    if narrow {
                        bail!(
                            "{}: 32-bit pointer at {field_addr:#x} in {},{} needs a {fixup}, \
                                 which dyld cannot apply to 4 bytes",
                            obj.name,
                            sec.segname,
                            sec.sectname
                        );
                    }
                    // armv7 too: dyld slides text only for i386, and the
                    // signed text pages cannot be written. ld64 turns PIE
                    // off instead, or refuses a dylib; as for movw/movt,
                    // `-no_pie` links it.
                    if !allow_text_fixups && field_addr < data_vmaddr {
                        bail!(
                            "{}: pointer at {field_addr:#x} in read-only {},{} needs a \
                                 {fixup} (a text relocation)",
                            obj.name,
                            sec.segname,
                            sec.sectname
                        );
                    }
                    if allow_text_fixups && field_addr < image_base {
                        bail!(
                            "{}: pointer at {field_addr:#x} in {},{} precedes the first segment",
                            obj.name,
                            sec.segname,
                            sec.sectname
                        );
                    }
                    let (seg, seg_base) = if allow_text_fixups && field_addr < data_vmaddr {
                        (text_segment_index, image_base)
                    } else {
                        let Some((seg, segment)) = data_segment(data_segments, text_segment_index, field_addr) else {
                            continue;
                        };
                        // dyld makes only SG_READ_ONLY segments writable while it
                        // applies fixups; `-segprot` may map another read-only.
                        if segment.initprot & bald_macho_types::VM_PROT_WRITE == 0
                            && segment.flags & bald_macho_types::SG_READ_ONLY == 0
                        {
                            bail!(
                                "{}: pointer at {field_addr:#x} in {},{} needs a {fixup}, but segment {} is \
                                     not writable",
                                obj.name,
                                sec.segname,
                                sec.sectname,
                                segment.name
                            );
                        }
                        (seg, segment.vmaddr)
                    };
                    if let Some((name, ord)) = bound {
                        // dyld overwrites the field, so the bind carries its implicit addend.
                        direct_binds.push(NamedBind {
                            name,
                            bind: Bind {
                                seg,
                                seg_off: field_addr - seg_base,
                                dylib_ordinal: ord,
                                // Use the canonical target of N_INDR and -alias imports.
                                name: names[name].to_vec(),
                                addend: match signing {
                                    Some((_, addend)) => addend,
                                    None => pointer_addend(obj, sec, r)?,
                                },
                                weak: weak_imports.contains(&name),
                                auth,
                            },
                        });
                        continue;
                    }
                    if let Some(name) = weak_name {
                        // Record the input addend; the relocated field
                        // holds the linked definition plus that addend.
                        weak_binds.push(WeakBind {
                            seg,
                            seg_off: field_addr - seg_base,
                            name: name.to_vec(),
                            addend: match signing {
                                Some((_, addend)) => addend,
                                None if thumb_def => pointer_addend(obj, sec, r)? & !1,
                                None => pointer_addend(obj, sec, r)?,
                            },
                            auth,
                        });
                        continue;
                    }
                    rebases.push(Rebase { seg, seg_off: field_addr - seg_base, auth });
                }
            }
            Ok(DataPointers { rebases, weak_binds, direct_binds })
        }))
        .collect::<Result<_>>()
    }?;
    let mut pointers = DataPointers::default();
    for object in per_object {
        pointers.direct_binds.extend(object.direct_binds);
        pointers.rebases.extend(object.rebases);
        pointers.weak_binds.extend(object.weak_binds);
    }
    Ok(pointers)
}

/// A direct dyld bind together with the interned identity of its symbol.
/// Keeping the ID beside the byte-level bind avoids recovering identity from
/// the serialized name in the finish phase.
pub struct NamedBind {
    pub name: NameId,
    pub bind: Bind,
}

// Coalesced atoms share output bytes; only the recorded output part owns
// their runtime fixups.
#[inline]
fn owns_fixups(output: &[OutSec], placements: &MachoPlacements, oi: usize, si: usize) -> bool {
    let atom = AtomId::from_indices_unchecked(oi, si);
    let Some(placement) = placements.get(atom) else {
        return false;
    };
    let parts = &output[placement.out_sec.index()].parts;
    let first = parts.partition_point(|(_, offset)| *offset < placement.offset);
    parts[first..].iter().take_while(|(_, offset)| *offset == placement.offset).any(|(owner, _)| *owner == atom)
}
