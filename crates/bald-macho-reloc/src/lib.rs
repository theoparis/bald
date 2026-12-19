pub mod arm;

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_macho_core::{
    Arch, Def, ImportRef, Imports, MachoPlacements, OutSec, Placement, import_ref_kind, is_tlvp_reloc,
};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_loh::{relocation_field, relocation_field32};
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_read::pairs::{Pairing, paired_relocations};
use bald_macho_reloc_target::{
    RelocTargetContext, check_literal_target, reloc_target, section_in_addr, subtractor_span,
};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26, ARM64_RELOC_GOT_LOAD_PAGE21,
    ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED, CPU_TYPE_X86_64, FieldWidth,
    RelocationInfo, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED,
    X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};

/// Link-wide tables shared by every per-section relocation job.
#[derive(Clone, Copy)]
pub struct RelocContext<'a> {
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub imports: &'a Imports,
    pub demangle: bool,
    pub sections: &'a bald_macho_reloc_target::SectionIndex<'a>,
    pub thunks: &'a bald_macho_thunks::BranchThunks,
}

impl<'a> RelocContext<'a> {
    /// Shared by the once-per-slot preflight and slotless TLV operands.
    pub fn is_tlv_definition(&self, definition: Def) -> bool {
        let kind = match definition {
            Def::Section { obj, sect, .. } => Some(self.objects[obj.index()].sections[sect.index()].sect_type()),
            Def::Absolute { .. } => Some(0),
            Def::Common { addr } => self
                .out_secs
                .iter()
                .find(|section| addr >= section.addr && addr - section.addr < section.extent.allocated())
                .map(|section| section.flags & bald_macho_types::SECTION_TYPE),
        };
        kind.is_none_or(|kind| kind == bald_macho_types::S_THREAD_LOCAL_VARIABLES)
    }

    /// A TLV operand addresses a descriptor, not ordinary data. Undefined
    /// imports have no local section to inspect; resolved local definitions
    /// must already have the descriptor section type.
    pub fn validate_tlv(&self, oi: ObjectId, symbol: SymbolId) -> Result<()> {
        let object = &self.objects[oi.index()];
        let entry = &object.symbols[symbol.index()];
        let own = entry.is_defined_sect().then_some(Def::Section {
            obj: oi,
            sect: object.sym_sect[symbol.index()],
            value: entry.n_value,
        });
        let def = if entry.is_weak_def() {
            self.globals.get(&self.symbol_name(oi, symbol)).copied().or(own)
        } else {
            own.or_else(|| self.globals.get(&self.symbol_name(oi, symbol)).copied())
        };
        // An imported TLVP operand must have its descriptor slot. A body
        // patch can introduce this relocation to a pre-existing ordinary import;
        // decline that patch so the full link validates the dylib's symbol kind.
        if def.is_none() && self.imports.names.contains(&self.symbol_name(oi, symbol)) {
            bail!("{}: TLV relocation requires a thread-local import slot", object.name);
        }
        if def.map_or_else(|| entry.is_absolute(), |def| !self.is_tlv_definition(def)) {
            bail!(
                "{}: TLV relocation requires that symbol {} be thread-local",
                object.name,
                String::from_utf8_lossy(object.sym_name(entry))
            );
        }
        Ok(())
    }

    #[inline]
    fn target_context(&self) -> RelocTargetContext<'a> {
        RelocTargetContext {
            out_secs: self.out_secs,
            placements: self.placements,
            objects: self.objects,
            object_names: self.object_names,
            globals: self.globals,
            demangle: self.demangle,
        }
    }

    #[inline]
    fn symbol_name(&self, oi: ObjectId, symbol: SymbolId) -> NameId {
        self.object_names.get(InputSymbolId::new(oi, symbol))
    }

    /// Apply the field addend and optional ARM64_RELOC_ADDEND of a pair.
    /// Validate its literal target and result before changing the output.
    #[inline]
    fn apply_subtractor(
        &self,
        out: &mut [u8],
        field: usize,
        oi: ObjectId,
        (pair, place): ((RelocationInfo, RelocationInfo), (u64, u64)),
        span: i128,
        explicit_addend: i64,
    ) -> Result<()> {
        let (from, to) = pair;
        let obj = &self.objects[oi.index()];
        let width = from.width();
        let mut output = relocation_field(out, field, width, &obj.name)?;
        let mut addend = i128::from(output.read_signed()) + i128::from(explicit_addend);
        // A section-based target folds its in-object address into the field.
        check_literal_target(self.objects, oi, to, addend + i128::from(section_in_addr(self.objects, oi, from)))?;
        let mut span = span;
        // As for a plain pointer, a C-string symbol plus an addend that
        // reaches another string resolves through the atom holding it. The
        // field holds that addend less the place's offset past the
        // subtrahend when `.` is written as its atom's symbol plus the
        // offset (`l_str - .` inside a descriptor), but all of it for an
        // explicit `l_str - _desc`: the object cannot tell them apart.
        // Either reading that stays in the string's own atom resolves the
        // same without a retarget, so retarget only when both leave it,
        // reading the field as relative to its place.
        let (place, size) = place;
        let subtrahend = obj.symbols.get(from.symbolnum() as usize).filter(|_| from.is_extern());
        let behind = subtrahend.map_or(0, |symbol| i128::from(place) - i128::from(symbol.n_value));
        let behind = if (0..i128::from(size)).contains(&behind) { behind } else { 0 };
        let minuend = Some(SymbolId::from_raw(to.symbolnum()));
        if to.is_extern()
            && let Ok(offset) = i64::try_from(addend + behind)
            && let Some(target) = self.symbol_plus(oi, minuend, offset)
            && (behind == 0 || i64::try_from(addend).is_ok_and(|field| self.symbol_plus(oi, minuend, field).is_some()))
        {
            let own = reloc_target(&self.target_context(), oi, to)?;
            span += i128::from(target) - i128::from(own);
            addend = -behind;
        }
        output.write_signed(subtractor_value(span, addend, width, &obj.name)?);
        Ok(())
    }

    /// The local GOT (`tlv: false`) or `__thread_ptrs` slot for `symbol`:
    /// a non-external symbol's own, else the one for its name.
    #[inline]
    fn slot<const TLV: bool>(&self, oi: ObjectId, symbol: SymbolId) -> Option<u64> {
        let tlv = TLV;
        let sym = &self.objects[oi.index()].symbols[symbol.index()];
        let imports = self.imports;
        if (sym.is_defined_sect() || sym.is_absolute()) && !sym.is_ext() {
            let id = InputSymbolId::new(oi, symbol);
            let by_symbol = if tlv { &imports.tlv_symbol } else { &imports.local_got_symbol };
            return by_symbol.get(&id).copied();
        }
        let by_name = if tlv { &imports.tlv } else { &imports.local_got };
        by_name.get(&self.symbol_name(oi, symbol)).copied()
    }

    /// The name an external symbol binds to when it is undefined here and
    /// one of the image's dylib imports.
    #[inline]
    fn import_name(&self, oi: ObjectId, symbol: SymbolId) -> Option<NameId> {
        let sym = &self.objects[oi.index()].symbols[symbol.index()];
        (!(sym.is_defined_sect() || sym.is_absolute()))
            .then(|| self.symbol_name(oi, symbol))
            .filter(|name| self.imports.names.contains(name))
    }

    /// Only content-split C strings resolve an offset through another piece.
    /// A normal symbol displacement remains relative to its selected atom,
    /// even when it points outside that atom or its original input section.
    #[inline]
    fn symbol_plus(&self, oi: ObjectId, symbol: Option<SymbolId>, addend: i64) -> Option<u64> {
        if addend == 0 {
            return None;
        }
        let object = &self.objects[oi.index()];
        let symbol_id = symbol?;
        let sym = &object.symbols[symbol_id.index()];
        if !sym.is_defined_sect() || (sym.is_ext() && (sym.is_weak_def() || object.cputype == CPU_TYPE_X86_64)) {
            return None;
        }
        let value = sym.n_value.wrapping_add_signed(addend);
        let section = &object.sections[object.sym_sect[symbol_id.index()].index()];
        if section.sect_type() != bald_macho_types::S_CSTRING_LITERALS
            || bald_macho_reloc_target::liveness::within_own_atom(section, value)
        {
            return None;
        }
        self.sections.addr_in_input_section(self.out_secs, self.placements, oi, value, section.input_section)
    }
}

/// A GOT reference must name a symbol: the slot is the symbol's. One named
/// by section has no symbol to hold a slot for, and its field does not say
/// where in the section it points (LLVM writes only the pc-relative bias,
/// for an x86-64 `.cfi_personality` label). lld rejects it the same way;
/// resolving it directly would hand the reader the target where it expects
/// a pointer to it.
fn got_extern(arch: Arch, obj: &MachoObject, sec: &MachoSection, r: RelocationInfo) -> Result<()> {
    if r.is_extern() || !matches!(import_ref_kind(arch, r.r_type()), Some(ImportRef::Got)) {
        return Ok(());
    }
    bail!(
        "{}: GOT relocation must be extern, at offset {:#x} of {},{}",
        obj.name,
        r.r_address,
        sec.segname,
        sec.sectname
    )
}

pub fn apply_relocs_arm64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: ObjectId,
    si: InputSectionId,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let objects = context.objects;
    let imports = context.imports;
    let target_context = context.target_context();
    let obj = &objects[oi.index()];
    let sec = &obj.sections[si.index()];
    let out_base = out_secs[pl.out_sec.index()].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;

    // Process in FILE order: a pair's pseudo-entry (ADDEND, SUBTRACTOR)
    // precedes its partner in array order, not by address. An
    // ARM64_RELOC_ADDEND carries an explicit addend for the *next* relocation.
    for paired in paired_relocations(&sec.relocs, obj.cputype) {
        let (idx, r) = (paired.index, paired.reloc);
        let rtype = r.r_type();
        let pending_addend = paired.addend();
        let minuend = match paired.pairing {
            Pairing::Single => None,
            Pairing::Subtrahend(minuend) => Some(minuend),
            // Applied with its SUBTRACTOR.
            Pairing::Minuend => continue,
        };

        if r.is_extern()
            && is_dtrace_reference(obj, r)
            && dtrace::<true>(out, (out_base as i64 + r.r_address as i64) as usize, obj, r)?
        {
            continue;
        }
        // ARM64_RELOC_SUBTRACTOR is a pair: (SUBTRACTOR from, UNSIGNED to).
        if let Some(minuend) = minuend {
            let r2 = minuend.context("ARM64_RELOC_SUBTRACTOR without its paired relocation")?;
            let span = subtractor_span(&target_context, oi, sec, r, r2)?;
            let field = (out_base as i64 + r.r_address as i64) as usize;
            // The pair's addend lives IN the field. An FDE's pc_begin, for
            // one, is `func - .` against the section-start label, the field
            // holding -(offset of the field within the section).
            let width = r.field_width();
            match width {
                4 | 8 => {}
                w => bail!("{}: SUBTRACTOR width {w}", obj.name),
            }
            let place = (sec.addr.wrapping_add(r.r_address as u64), sec.size);
            context.apply_subtractor(out, field, oi, ((r, r2), place), span, pending_addend)?;
            continue;
        }

        // Dylib imports: a call goes through the symbol's stub, a GOT load
        // through its GOT slot, and a bare 64-bit pointer is bound by dyld at
        // load time (leave the field holding just the addend).
        got_extern(Arch::Arm64, obj, sec, r)?;
        let external_symbol_id = r.is_extern().then(|| SymbolId::from_raw(r.symbolnum()));
        let import_name = external_symbol_id.and_then(|symbol| context.import_name(oi, symbol));
        let import_target = match (import_name, rtype) {
            (Some(n), ARM64_RELOC_BRANCH26) if pending_addend == 0 => Some(imports.stub[&n]),
            (Some(n), ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 | ARM64_RELOC_POINTER_TO_GOT) => {
                Some(imports.got[&n])
            }
            (Some(_), ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER) => {
                // Bound by dyld; leave the field (dyld writes symbol + addend).
                continue;
            }
            _ => None,
        };
        let objc_stub_target = if let Some(symbol_id) = external_symbol_id
            && rtype == ARM64_RELOC_BRANCH26
        {
            imports.objc_stub.get(&context.symbol_name(oi, symbol_id)).copied()
        } else {
            None
        };
        // A call to a weak definition dyld may coalesce goes through its stub,
        // so it reaches whichever image's copy wins.
        let weak_stub_target = if !imports.weak_stub.is_empty()
            && rtype == ARM64_RELOC_BRANCH26
            && pending_addend == 0
            && import_target.is_none()
            && let Some(symbol_id) = external_symbol_id
        {
            imports.weak_stub.get(&context.symbol_name(oi, symbol_id)).copied()
        } else {
            None
        };
        // A GOT-kind relocation against a symbol DEFINED in this image gets a
        // local GOT slot holding that symbol's address (see Imports::local_got).
        let local_got_target = if import_target.is_none()
            && let Some(symbol_id) = external_symbol_id
        {
            match rtype {
                ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 | ARM64_RELOC_POINTER_TO_GOT => {
                    context.slot::<false>(oi, symbol_id)
                }
                _ => None,
            }
        } else {
            None
        };
        // A TLVP reference resolves to the symbol's __thread_ptrs slot, then is
        // applied exactly like the corresponding GOT page/pageoff form.
        let tlv_target = if is_tlvp_reloc(Arch::Arm64, rtype)
            && let Some(symbol_id) = external_symbol_id
        {
            let slot = context.slot::<true>(oi, symbol_id);
            if slot.is_none() {
                context.validate_tlv(oi, symbol_id)?;
            }
            slot
        } else {
            None
        };

        let target = match import_target.or(objc_stub_target).or(weak_stub_target).or(local_got_target).or(tlv_target) {
            Some(t) => t,
            None => reloc_target(&target_context, oi, r)?,
        };
        let addend = pending_addend;
        let field = (out_base as i64 + r.r_address as i64) as usize;
        let p = out_addr + r.r_address as u64; // address of the field being patched
        // `symbol + addend` is resolved through the atom that actually holds
        // the target, not by offsetting the symbol's own address: with
        // sections cut into atoms those differ whenever the addend reaches
        // past the symbol's piece. This covers every relocation kind, whether
        // the addend came from ARM64_RELOC_ADDEND or an UNSIGNED field.
        let symbol_plus = |addend: SectionOffset| context.symbol_plus(oi, external_symbol_id, addend.0 as i64);
        let mut s = target.wrapping_add_signed(addend);
        if addend != 0
            && let Some(a) = symbol_plus(SectionOffset(addend as u64))
        {
            s = a;
        }

        match rtype {
            // Resolved like an 8-byte absolute, except that the addend is
            // the field's LOW half only — the high half is the signing
            // scheme, which the chained record carries instead.
            ARM64_RELOC_AUTHENTICATED_POINTER => {
                let mut output = relocation_field(out, field, FieldWidth::EIGHT, &obj.name)?;
                let f = output.read();
                let (_, addend) = bald_macho_chain_encoding::decode_auth(f);
                // As for UNSIGNED, a section-based relocation's low half
                // holds the target's in-object address: take the section's
                // address off to leave the offset into it.
                let addend = InputBase::for_field(objects, oi, r).offset(addend as u64);
                let value = symbol_plus(addend).unwrap_or_else(|| addend.apply(s));
                output.write(value);
            }
            ARM64_RELOC_UNSIGNED => {
                // The addend is IMPLICIT, in the field (e.g. Swift class
                // metadata's `rodata + 2` flag bit). An extern relocation's
                // field holds just the addend; a section-based one holds the
                // target's in-object ADDRESS, so the section's address comes
                // off to leave the addend.
                let baseline = InputBase::for_field(objects, oi, r);
                let width = unsigned_width(r, &obj.name)?;
                let mut output = relocation_field(out, field, width, &obj.name)?;
                check_literal_target(objects, oi, r, i128::from(output.read_signed()))?;
                // A 4-byte field's addend is signed, as lld reads it.
                let implicit = baseline.offset(output.read_signed().cast_unsigned());
                let mut v = implicit.apply(s);
                if implicit.0 != 0
                    && let Some(a) = symbol_plus(implicit)
                {
                    v = a;
                }
                // The store accepts unsigned addresses and signed 32-bit constants.
                if width == FieldWidth::FOUR && v > u64::from(u32::MAX) && i32::try_from(v as i64).is_err() {
                    bail!(
                        "{}: relocation UNSIGNED at {p:#x} is out of range: {v:#x} does not \
                         fit a 32-bit field",
                        obj.name
                    );
                }
                output.write(v);
            }
            ARM64_RELOC_BRANCH26 => {
                let atom = bald_macho_ids::AtomId::new(oi, si);
                let s = bald_macho_thunks::route(out, out_secs, context.thunks, (atom, idx), p, s)?;
                let disp = difference(s, p);
                if !(-(1 << 27)..(1 << 27)).contains(&disp) || disp & 3 != 0 {
                    bail!("{}: BRANCH26 out of range", obj.name);
                }
                let imm = ((disp >> 2) & 0x03ff_ffff) as u32;
                let mut output = relocation_field32(out, field, &obj.name)?;
                output.write_le(bald_aarch64_encoding::patch_field(output.read_le(), 0, 26, imm));
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGE21 => {
                let page_s = s & !0xfff;
                let page_p = p & !0xfff;
                // ADRP reaches +-4 GiB: 21 signed bits of pages.
                let pages = difference(page_s, page_p) >> 12;
                if !(-(1 << 20)..(1 << 20)).contains(&pages) {
                    bail!("{}: ADRP target out of range", obj.name);
                }
                let mut output = relocation_field32(out, field, &obj.name)?;
                output.write_le(bald_aarch64_encoding::patch_adr(output.read_le(), pages as i64));
            }
            ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                let off = (s & 0xfff) as u32;
                let mut output = relocation_field32(out, field, &obj.name)?;
                let insn = output.read_le();
                // A thread variable defined here with no __thread_ptrs slot (an
                // incremental patch adds none), or a GOT load of a definition here
                // with no slot, is addressed directly: `ldr x` becomes `add x`.
                let direct = match rtype {
                    ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => tlv_target.is_none(),
                    ARM64_RELOC_GOT_LOAD_PAGEOFF12 => import_target.is_none() && local_got_target.is_none(),
                    _ => false,
                };
                if direct && insn & 0xffc0_0000 == 0xf940_0000 {
                    output.write_le(0x9100_0000 | (off << 10) | (insn & 0x3ff));
                } else if direct {
                    // Any other load would read the target, not its address.
                    bail!("{}: GOT or TLV load at {p:#x} is not a 64-bit LDR", obj.name);
                } else {
                    // The imm12 of an unsigned-offset LDR/STR counts ACCESS UNITS,
                    // not bytes, so the byte offset has to be shifted down by the
                    // access size; one between units cannot be encoded, and lld
                    // rejects it too. An ADD immediate counts bytes.
                    let shift = bald_aarch64_encoding::imm12_scale(insn);
                    if off & ((1 << shift) - 1) != 0 {
                        bail!(
                            "{}: {}-bit LDR/STR at {p:#x} to {s:#x} is not {}-byte aligned",
                            obj.name,
                            8 << shift,
                            1 << shift
                        );
                    }
                    output.write_le(bald_aarch64_encoding::patch_field(insn, 10, 12, off >> shift));
                }
            }
            ARM64_RELOC_POINTER_TO_GOT => {
                // The value of the GOT slot itself: pc-relative 32-bit (used in
                // exception/RTTI tables) or an absolute 64-bit pointer. `target`
                // is already the GOT slot address for imports.
                if r.pcrel() {
                    let v = i32::try_from(difference(s, p))
                        .map_err(|_| anyhow::anyhow!("{}: POINTER_TO_GOT out of range", obj.name))?;
                    relocation_field32(out, field, &obj.name)?.write_le(v as u32);
                } else {
                    relocation_field(out, field, FieldWidth::EIGHT, &obj.name)?.write(s);
                }
            }
            other => {
                return Err(bald_error::unsupported(format!("{}: unsupported arm64 reloc type {other}", obj.name)));
            }
        }
    }
    Ok(())
}

pub fn apply_relocs_x86_64(
    out: &mut [u8],
    context: &RelocContext<'_>,
    oi: ObjectId,
    si: InputSectionId,
    pl: Placement,
) -> Result<()> {
    let out_secs = context.out_secs;
    let objects = context.objects;
    let imports = context.imports;
    let target_context = context.target_context();
    let obj = &objects[oi.index()];
    let sec = &obj.sections[si.index()];
    let out_base = out_secs[pl.out_sec.index()].offset as u64 + pl.offset;
    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;
    // File order, for the pairing reason documented in apply_relocs_arm64.
    for paired in paired_relocations(&sec.relocs, obj.cputype) {
        let r = paired.reloc;
        let rtype = r.r_type();
        let field = (out_base as i64 + r.r_address as i64) as usize;
        let minuend = match paired.pairing {
            Pairing::Single => None,
            Pairing::Subtrahend(minuend) => Some(minuend),
            // Applied with its SUBTRACTOR.
            Pairing::Minuend => continue,
        };

        if r.is_extern() && is_dtrace_reference(obj, r) && dtrace::<false>(out, field, obj, r)? {
            continue;
        }
        // SUBTRACTOR pair (SUBTRACTOR from, then UNSIGNED to): to - from.
        if let Some(minuend) = minuend {
            let r2 = minuend.context("X86_64_RELOC_SUBTRACTOR without its paired relocation")?;
            let span = subtractor_span(&target_context, oi, sec, r, r2)?;
            unsigned_width(r, &obj.name)?;
            let place = (sec.addr.wrapping_add(r.r_address as u64), sec.size);
            context.apply_subtractor(out, field, oi, ((r, r2), place), span, 0)?;
            continue;
        }

        // Imports: a call goes through a stub, a GOT load through a GOT slot,
        // a bare pointer is bound by dyld (left for the bind).
        got_extern(Arch::X86_64, obj, sec, r)?;
        let external_symbol_id = r.is_extern().then(|| SymbolId::from_raw(r.symbolnum()));
        let import_name = external_symbol_id.and_then(|symbol| context.import_name(oi, symbol));
        let zero_branch_addend = rtype != X86_64_RELOC_BRANCH
            || import_name.is_none() && imports.weak_stub.is_empty()
            || bald_binary_read::read_i32_le(out, field) == Some(0);
        let mut import_target = match (import_name, rtype) {
            (Some(n), X86_64_RELOC_BRANCH) if zero_branch_addend => Some(imports.stub[&n]),
            (Some(n), X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT) => Some(imports.got[&n]),
            (Some(_), X86_64_RELOC_UNSIGNED) => {
                continue; // bound by dyld
            }
            _ => None,
        };
        // A call to a weak definition dyld may coalesce goes through its stub
        // (see the arm64 twin in apply_relocs_arm64).
        if import_target.is_none()
            && !imports.weak_stub.is_empty()
            && rtype == X86_64_RELOC_BRANCH
            && zero_branch_addend
            && let Some(symbol_id) = external_symbol_id
        {
            import_target = imports.weak_stub.get(&context.symbol_name(oi, symbol_id)).copied();
        }
        // A call to `_objc_msgSend$selector` reaches its selector stub.
        if import_target.is_none()
            && !imports.objc_stub.is_empty()
            && rtype == X86_64_RELOC_BRANCH
            && let Some(symbol_id) = external_symbol_id
        {
            import_target = imports.objc_stub.get(&context.symbol_name(oi, symbol_id)).copied();
        }
        // A GOT relocation against a symbol DEFINED in this image resolves to
        // its local GOT slot (see Imports::local_got and the arm64 twin of
        // this in apply_relocs_arm64) — the C++ LSDA type table case.
        if import_target.is_none()
            && let Some(symbol_id) = external_symbol_id
            && matches!(rtype, X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD)
        {
            import_target = context.slot::<false>(oi, symbol_id);
        }
        if rtype == X86_64_RELOC_TLV && field.checked_sub(2).and_then(|opcode| out.get(opcode)) != Some(&0x8b) {
            bail!("{}: TLV reloc requires MOVQ instruction", obj.name);
        }
        if rtype == X86_64_RELOC_GOT_LOAD && import_target.is_none() && import_name.is_none() {
            match field.checked_sub(2).and_then(|opcode| out.get_mut(opcode)) {
                Some(opcode) if *opcode == 0x8b => *opcode = 0x8d,
                Some(opcode) if *opcode == 0x8d => {}
                _ => bail!("{}: GOT_LOAD reference is not a movq operand", obj.name),
            }
        }
        // TLV reference resolves to the descriptor's __thread_ptrs slot.
        if rtype == X86_64_RELOC_TLV
            && let Some(symbol_id) = external_symbol_id
        {
            import_target = context.slot::<true>(oi, symbol_id);
            if import_target.is_none() {
                context.validate_tlv(oi, symbol_id)?;
            }
        }
        // A thread variable this image defines, with no __thread_ptrs slot
        // (an incremental patch adds none), is addressed directly, as ld64
        // relaxes it: `movq _tv@TLVP(%rip), %reg` becomes `leaq`.
        if rtype == X86_64_RELOC_TLV && import_target.is_none() && import_name.is_none() {
            match field.checked_sub(2).and_then(|opcode| out.get_mut(opcode)) {
                Some(opcode) if *opcode == 0x8b => *opcode = 0x8d,
                Some(opcode) if *opcode == 0x8d => {}
                _ => bail!("{}: TLV reference is not a movq or leaq operand", obj.name),
            }
        }

        match rtype {
            X86_64_RELOC_UNSIGNED => {
                let w = unsigned_width(r, &obj.name)?;
                let s = reloc_target(&target_context, oi, r)?;
                let mut output = relocation_field(out, field, w, &obj.name)?;
                // Non-extern fields hold the target's in-object address; rebase.
                // A 4-byte field's addend is signed, as lld reads it.
                let field_value = output.read_signed().cast_unsigned();
                check_literal_target(objects, oi, r, i128::from(output.read_signed()))?;
                let implicit = if r.is_extern() {
                    field_value // extern: addend is in the field
                } else {
                    field_value.wrapping_sub(section_in_addr(objects, oi, r))
                };
                let v = context
                    .symbol_plus(oi, external_symbol_id, implicit as i64)
                    .unwrap_or_else(|| s.wrapping_add(implicit));
                // A 4-byte field takes an unsigned address or a signed 32-bit
                // constant, such as a negative absolute symbol (as in ld64).
                // A kernel-space address is also accepted: xnu's pre-paging
                // 32-bit code addresses __HIB by the low half of its virtual
                // address (its physical address), which ld64 allows and a
                // plain truncation check would reject.
                if w == FieldWidth::FOUR
                    && v > u64::from(u32::MAX)
                    && i32::try_from(v as i64).is_err()
                    && !is_kernel_address(v)
                {
                    bail!(
                        "{}: relocation UNSIGNED at {:#x} is out of range: {v:#x} does not \
                         fit a 32-bit field",
                        obj.name,
                        out_addr + r.r_address as u64
                    );
                }
                output.write(v);
            }
            X86_64_RELOC_BRANCH
            | X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_GOT
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_TLV => {
                // PC-relative 32-bit. The addend lives in the field; the program
                // counter is the address just past the field plus any trailing
                // immediate bytes (SIGNED_1/2/4).
                let extra = match rtype {
                    X86_64_RELOC_SIGNED_1 => 1i64,
                    X86_64_RELOC_SIGNED_2 => 2,
                    X86_64_RELOC_SIGNED_4 => 4,
                    _ => 0,
                };
                let mut output = relocation_field32(out, field, &obj.name)?;
                let addend = i64::from(output.read_signed_le());
                // Addresses and addends come from the input: compute exactly,
                // so a wrapped sum cannot pass the range check below.
                let next_pc_out = i128::from(out_addr) + i128::from(r.r_address) + 4 + i128::from(extra);
                // With a symbol, the assembler stores the addend already
                // reduced by the trailing immediate's size (-1 for
                // `cmpl $64, sym(%rip)`), so add it back before subtracting
                // the full program counter. Otherwise the reference lands
                // `extra` bytes before the symbol.
                let symbol_addend = i128::from(addend) + i128::from(extra);
                let value = if let Some(t) = import_target {
                    i128::from(t) + symbol_addend - next_pc_out
                } else if r.is_extern() {
                    let s = reloc_target(&target_context, oi, r)?;
                    let target = context.symbol_plus(oi, external_symbol_id, symbol_addend as i64);
                    target.map_or(i128::from(s) + symbol_addend, i128::from) - next_pc_out
                } else {
                    // Non-extern: the field holds a relative displacement built
                    // from in-object addresses; rebase both ends.
                    let next_pc_in = i128::from(sec.addr) + i128::from(r.r_address) + 4 + i128::from(extra);
                    let target_in = i128::from(addend) + next_pc_in;
                    check_literal_target(objects, oi, r, target_in)?;
                    let sec_base = i128::from(section_in_addr(objects, oi, r));
                    let sec_out = i128::from(reloc_target(&target_context, oi, r)?);
                    let target_out = sec_out + (target_in - sec_base);
                    target_out - next_pc_out
                };
                let value = i32::try_from(value)
                    .map_err(|_| anyhow::anyhow!("{}: x86-64 pc-relative relocation out of range", obj.name))?;
                output.write_le(value as u32);
            }
            other => {
                return Err(bald_error::unsupported(format!("{}: unsupported x86-64 reloc type {other}", obj.name)));
            }
        }
    }
    Ok(())
}

/// An implicit addend is a section offset only after removing the input
/// address. An external field already carries a symbol-relative addend.
#[derive(Clone, Copy)]
struct SectionOffset(u64);
struct InputBase(u64);
impl InputBase {
    #[inline]
    fn for_field(objects: &[MachoObject], oi: ObjectId, r: RelocationInfo) -> Self {
        Self(if r.is_extern() { 0 } else { section_in_addr(objects, oi, r) })
    }
    fn offset(self, field: u64) -> SectionOffset {
        SectionOffset(field.wrapping_sub(self.0))
    }
}
impl SectionOffset {
    fn apply(self, output_base: u64) -> u64 {
        output_base.wrapping_add(self.0)
    }
}

/// Whether `value` is a kernel-space address: every bit above the low 32 is
/// set, as on x86-64's 0xffffff80_xxxxxxxx range. Such an address is meant to
/// be truncated into a 32-bit field by code that runs before paging is set up.
fn is_kernel_address(value: u64) -> bool {
    // x86-64 kernel space starts at 0xffff8000_00000000.
    value >> 48 == 0xffff
}

/// The width of an UNSIGNED or SUBTRACTOR field, which holds a 32- or
/// 64-bit value: ld64 and ld64.lld reject the 1- and 2-byte lengths the
/// format can encode, which would otherwise be silently truncated.
fn unsigned_width(r: RelocationInfo, object: &str) -> Result<FieldWidth> {
    let width = r.width();
    match width.bytes() {
        4 | 8 => Ok(width),
        w => bail!(
            "{object}: relocation type {} at {:#x} has a {w}-byte field; it must be 4 or 8 bytes",
            r.r_type(),
            r.r_address
        ),
    }
}

/// `a - b` exactly. The operands are output addresses and targets derived
/// from the input, so a malformed object can make an `i64` difference wrap
/// into a value the range checks would accept.
fn difference(a: u64, b: u64) -> i128 {
    i128::from(a) - i128::from(b)
}

/// A SUBTRACTOR pair's `to - from + addend`, given `to - from` as `span`,
/// which must fit its field: 64-bit fields hold it modulo 2^64, as the pair's
/// arithmetic is defined, and 32-bit ones must hold it exactly.
fn subtractor_value(span: i128, addend: i128, width: FieldWidth, object: &str) -> Result<i64> {
    let value = span + addend;
    if width == FieldWidth::EIGHT {
        return Ok(value as i64);
    }
    i32::try_from(value).map(i64::from).map_err(|_| anyhow::anyhow!("{object}: SUBTRACTOR difference out of range"))
}

/// DTrace probe sites call undefined `___dtrace_` symbols. Testing the
/// symbol type first keeps the name out of ordinary relocations' way.
#[inline]
fn is_dtrace_reference(object: &MachoObject<'_>, r: RelocationInfo) -> bool {
    let symbol = &object.symbols[r.symbolnum() as usize];
    !(symbol.is_defined_sect() || symbol.is_absolute()) && object.sym_name(symbol).starts_with(b"___dtrace_")
}

#[cold]
#[inline(never)]
fn dtrace<const ARM: bool>(out: &mut [u8], field: usize, object: &MachoObject<'_>, r: RelocationInfo) -> Result<bool> {
    let name = object.sym_name(&object.symbols[r.symbolnum() as usize]);
    if !name.starts_with(b"___dtrace_") {
        return Ok(false);
    }
    let enabled = name.starts_with(b"___dtrace_isenabled$");
    if (!enabled && !name.starts_with(b"___dtrace_probe$"))
        || (ARM && r.r_type() != ARM64_RELOC_BRANCH26)
        || (!ARM && r.r_type() != X86_64_RELOC_BRANCH)
    {
        bail!("{}: unsupported DTrace relocation", object.name);
    }
    if ARM {
        relocation_field32(out, field, &object.name)?.write_le(if enabled { 0xd2800000 } else { 0xd503201f });
    } else {
        let start = field.checked_sub(1).context("DTrace call has no opcode")?;
        let bytes = out.get_mut(start..field + 4).context("DTrace call exceeds section")?;
        if bytes[0] != 0xe8 {
            bail!("{}: DTrace branch requires CALL", object.name);
        }
        bytes.copy_from_slice(if enabled { &[0x33, 0xc0, 0x90, 0x90, 0x90] } else { &[0x90, 0x0f, 0x1f, 0x40, 0x00] });
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_do_not_wrap_into_range() {
        assert_eq!(difference(0x2000, 0x1000), 0x1000);
        assert_eq!(difference(0, u64::MAX), -i128::from(u64::MAX));
        // An i64 subtraction would wrap this to 2: inside every range check.
        assert_eq!(difference(1, (1 << 63) + 1), -(1i128 << 63));
    }

    #[test]
    fn narrow_absolute_fields_are_refused() {
        let with_length = |length: u32| RelocationInfo { r_address: 0, r_info: length << 25 };
        assert!(unsigned_width(with_length(0), "o").is_err());
        assert!(unsigned_width(with_length(1), "o").is_err());
        assert_eq!(unsigned_width(with_length(2), "o").unwrap(), FieldWidth::FOUR);
        assert_eq!(unsigned_width(with_length(3), "o").unwrap(), FieldWidth::EIGHT);
    }

    #[test]
    fn subtractor_values_must_fit_their_field() {
        assert_eq!(subtractor_value(0x20, -8, FieldWidth::FOUR, "o").unwrap(), 0x18);
        assert!(subtractor_value(1 << 40, 0, FieldWidth::FOUR, "o").is_err());
        // Eight-byte fields hold the difference modulo 2^64.
        assert_eq!(subtractor_value(-1, 0, FieldWidth::EIGHT, "o").unwrap(), -1);
    }
}
