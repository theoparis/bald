use bald_error::{implementation::integer_context as int_context, resolution};
use bald_macho_link_synthetics::common::Definition as CommonDefinition;
mod atoms;
mod sections;
use bald_macho_symbol_plan as symbols;

use anyhow::{Context, Result};
use bald_macho_core::{Arch, Def, MachoOpts, OutSec, OutputMode, validate_architecture, validate_id_capacities};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::DylibOrdinal;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames, ObjectNamesBuilder};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Prepared<'link> {
    pub warnings: Vec<String>,
    pub init_offsets: bald_macho_init_offsets::Plan,
    pub arch: Arch,
    pub mode: OutputMode,
    pub dylib_uses: Vec<bald_macho_core::DylibUse>,
    pub previous_dylibs: Vec<bald_macho_types::PreviousDylib>,
    pub names: NameTable<'link>,
    pub object_names: ObjectNames,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
    pub flat_ok: bool,
    pub objects: Vec<MachoObject<'link>>,
    pub dylibs: Vec<MachoDylib>,
    pub folds: bald_macho_atoms::Folds,
    pub live: Option<bald_macho_live_state::LiveSections>,
    pub out_secs: Vec<OutSec>,
    pub placements: bald_macho_core::MachoPlacements,
    pub globals: FxHashMap<NameId, Def>,
    /// Referenced `section$start$`/`section$end$` symbols, placed after layout.
    pub section_boundaries: bald_macho_link_synthetics::boundaries::Boundaries,
    pub commons: FxHashMap<NameId, CommonDefinition>,
    pub import_aliases: FxHashMap<NameId, NameId>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub weak_imports: FxHashSet<NameId>,
    pub resolved_imports: Vec<NameId>,
    pub hidden_weak: FxHashSet<NameId>,
    /// `--print-symbol-order`'s text, when asked for.
    pub symbol_order: Option<Vec<u8>>,
}

pub fn prepare<'link>(
    par: &bald_par::Par,
    opts: &MachoOpts<'_>,
    explicit_alias_roots: &[String],
    mut objects: Vec<MachoObject<'link>>,
    dylibs: Vec<MachoDylib>,
    dylib_uses: &[bald_macho_core::DylibUse],
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared<'link>> {
    let args = opts.args;
    let profiled = opts.header.call_graph_profile_sort && bald_macho_profile_chain::present(&objects);
    let splits_atoms = opts.icf.folds_code() || args.dead_strip || opts.order_file.is_some() || profiled;
    let total_sections = objects.iter().try_fold(0usize, |total, object| {
        u32::try_from(object.sections.len()).map_err(|e| int_context(e, "Mach-O object section count exceeds u32"))?;
        let section_bound = if splits_atoms {
            object
                .sections
                .len()
                .checked_add(object.symbols.len())
                .context("Mach-O split-section bound overflows usize")?
        } else {
            object.sections.len()
        };
        u32::try_from(section_bound).map_err(|e| int_context(e, "Mach-O split-section count exceeds u32"))?;
        total.checked_add(section_bound).context("aggregate Mach-O section count overflows usize")
    })?;
    let total_symbols = objects.iter().try_fold(0usize, |total, object| {
        u32::try_from(object.symbols.len()).map_err(|e| int_context(e, "Mach-O object symbol count exceeds u32"))?;
        total.checked_add(object.symbols.len()).context("aggregate Mach-O symbol count overflows usize")
    })?;
    let dylib_exports = dylibs.iter().try_fold(0usize, |total, dylib| {
        total.checked_add(dylib.exports.len()).context("aggregate Mach-O dylib-export count overflows usize")
    })?;
    validate_id_capacities(
        objects.len(),
        total_sections,
        total_symbols,
        dylib_exports,
        opts.aliases.len().checked_add(opts.undefined.len()).context("Mach-O command-line name count exceeds usize")?,
        dylibs.len(),
    )?;
    let arch = validate_architecture(objects.iter().map(|object| (object.name.as_str(), object.cputype)))?;
    let mode = OutputMode::resolve(opts.kind, !dylibs.is_empty() && !args.static_executable, args.kext);
    // As Apple ld: without libSystem an executable is static, which macOS
    // runs only when that is what was asked for.
    if matches!(mode, OutputMode::StaticExecutable) && !args.static_executable {
        anyhow::bail!("an executable must link with libSystem (-lSystem); pass -static for a static executable");
    }
    let dylib = mode.is_dylib_like();
    // kmutil resolves a kext's imports against the kernel, so a name nothing
    // defines is bound by flat lookup, as with -undefined dynamic_lookup.
    let undefined_dynamic = args.undefined.dynamic() || args.kext;
    let base = opts.header.base_for(mode, arch);

    // Interning reads only names, and atom splitting rewrites only sections
    // and each symbol's section index, so the two run concurrently; so do
    // literal folding and the unwind edges, which read only the atoms.
    let symbol_names: Vec<_> = {
        use rayon::prelude::*;
        par.iter(&objects).map(MachoObject::symbol_names).collect()
    };
    // Most symbols repeat a name: half the count bounds a large link's
    // distinct names without regrowing.
    let mut names = NameTable::with_capacity(total_symbols / 2);
    let routing = bald_macho_section_renames::Routing::new(opts.header)?;
    let atom_options = atoms::AtomOptions {
        icf: opts.icf,
        flat_namespace: args.flat_namespace && dylib,
        dead_strip: args.dead_strip,
        entry: (!dylib).then_some(opts.entry),
        static_executable: args.static_executable,
        init: opts.init,
        aliases: opts.aliases,
        explicit_alias_roots,
        why_live: &args.why_live,
        undefined: opts.undefined,
        exported: opts.exported_symbols,
        unexported: opts.unexported_symbols,
        ordered: opts.order_file.is_some() || profiled,
        incremental: opts.header.incremental,
        deduplicate_strings: opts.header.deduplicate_strings,
        separate_cstring_literals: opts.header.separate_cstring_literals,
        routing: &routing,
    };
    let ((mut object_names, mut boundary_names), split) = par.join(
        |_| {
            let mut object_names = ObjectNamesBuilder::with_capacity(symbol_names.len(), total_symbols);
            // Names that may be section$ or segment$ bound references.
            let mut boundary_names = Vec::new();
            for object in &symbol_names {
                let mut row = object_names.start_object();
                for &symbol in object {
                    let id = names.intern_hashed_unchecked(symbol);
                    let name = symbol.bytes();
                    row.push(id);
                    if name.starts_with(b"section$") || name.starts_with(b"segment$") {
                        boundary_names.push((id, name));
                    }
                }
            }
            (object_names.finish(), boundary_names)
        },
        |par| atoms::split(par, atom_options, &mut objects),
    );
    let split = split?;
    drop(symbol_names);
    for (real, alias) in opts.aliases {
        names.intern_unchecked(real.as_bytes());
        names.intern_unchecked(alias.as_bytes());
    }
    for name in opts.undefined {
        let id = names.intern_unchecked(name.as_bytes());
        if name.starts_with("section$") || name.starts_with("segment$") {
            boundary_names.push((id, name.as_bytes()));
        }
    }
    if !dylib {
        for name in bald_macho_core::entry_candidates(opts.entry, args.static_executable) {
            names.intern_unchecked(name.as_bytes());
        }
    }
    names.intern_unchecked(b"___dso_handle");
    names.intern_unchecked(opts.kind.header_symbol());
    let mut dylibs = dylibs;
    if args.flat_namespace {
        bald_macho_dylib_plan::prefer_own_exports(&mut dylibs);
    }
    let mut dylib_plan = bald_macho_dylib_plan::plan_with_previous(
        dylibs,
        dylib_uses,
        (opts.loader_exports, opts.loader_weak_exports, &args.dynamic_lookup),
        &mut names,
        opts.previous_dylibs,
    );

    let atoms::Plan { folds, live } = atoms::plan(
        par,
        atom_options,
        &mut objects,
        split,
        // -export_dynamic: an executable's globals are roots, as a dylib's.
        dylib || opts.header.export_dynamic,
        &names,
        &object_names,
    );
    phase("macho-icf");
    // Only dyld runs __init_offsets, even when -init_offsets is explicit.
    let use_init_offsets = mode.dyld().filter(|_| opts.header.init_offsets || opts.chained_fixups);
    let init_offsets = if let Some(dyld) = use_init_offsets {
        bald_macho_init_offsets::convert(dyld, par, &mut objects, live.as_ref(), arch)?
    } else {
        bald_macho_init_offsets::Plan::default()
    };
    // A `section$end$` bound takes in any room left inside its section.
    let mut bounded: Vec<(&str, &str)> = (boundary_names.iter())
        .filter_map(|&(_, name)| bald_macho_link_synthetics::boundaries::parse(name))
        // Bounds name their inputs' section, which merging routes.
        .map(
            |(segment, section, _)| {
                if routing.active() { routing.input(segment, section) } else { routing.unrouted(segment, section) }
            },
        )
        .chain(opts.sectcreate.iter().map(|(segment, section, _)| {
            if routing.active() { routing.input(segment, section) } else { (segment.as_str(), section.as_str()) }
        }))
        .collect();
    if use_init_offsets.is_some() {
        bounded.push(("__TEXT", "__init_offsets"));
    }
    // Section merging and symbol resolution read only the objects and
    // neither needs the other, so they run together; merging's error, the
    // earlier step's, still wins.
    let (merged, resolved) = par.join(
        |par| {
            sections::merge(
                par,
                (opts.order_file, profiled, opts.print_symbol_order && opts.header.call_graph_profile_sort),
                &objects,
                &folds,
                live.as_ref(),
                (opts.header.incremental, &bounded),
                opts.header,
            )
        },
        |par| {
            symbols::resolve(
                par,
                symbols::ResolveInputs {
                    aliases: opts.aliases,
                    exported: opts.exported_symbols,
                    objects: &objects,
                    base,
                    header_symbol: opts.kind.header_symbol(),
                    dylib_uses: &dylib_plan.uses,
                    import_ordinal: &dylib_plan.import_ordinal,
                    names: &mut names,
                    object_names: &object_names,
                    demangle: args.demangle,
                    live: live.as_ref(),
                    track_resolved_imports: (args.dead_strip || args.dead_strip_dylibs)
                        && !dylib_plan.dylibs.is_empty(),
                    max_default_common_align: opts.max_default_common_align,
                },
            )
        },
    );
    let sections::Plan { output: mut out_secs, placements, symbol_order } = merged?;
    phase("macho-merge");
    let symbols::Plan {
        alias_warnings: mut warnings,
        mut globals,
        commons,
        alias_common_targets,
        import_aliases,
        mut weak_imports,
        mut resolved_imports,
        hidden_weak,
    } = resolved?;
    if !import_aliases.is_empty() {
        object_names.remap(|id| import_aliases.get(&id).copied().unwrap_or(id));
        weak_imports =
            symbols::import_facts(par, &objects, &dylib_plan.uses, &dylib_plan.import_ordinal, &object_names, None)
                .weak_imports;
        // Preserve the pre-GC native/common filtering while applying the
        // same canonical import aliases as the object-name table.
        for name in &mut resolved_imports {
            *name = import_aliases.get(name).copied().unwrap_or(*name);
        }
    }
    let section_boundaries =
        bald_macho_link_synthetics::boundaries::plan(&boundary_names, &mut out_secs, &mut globals, &routing)?;
    // Preserve pre-codegen binding without reviving removed atoms. Process
    // explicit -u roots afterwards so they can strengthen weak IR references.
    for (name, weak) in opts
        .lto_references
        .iter()
        .map(|(name, weak)| (name, *weak))
        .chain(opts.lto_strong_references.iter().map(|name| (name, false)))
    {
        if let Some(id) = names.find(name) {
            let id = import_aliases.get(&id).copied().unwrap_or(id);
            resolved_imports.push(id);
            let forced_weak = dylib_plan
                .import_ordinal
                .get(&id)
                .filter(|ordinal| ordinal.raw() > 0)
                .and_then(|ordinal| dylib_plan.uses.get(ordinal.raw() as usize - 1))
                .is_some_and(|usage| usage.weak);
            if weak || forced_weak {
                weak_imports.insert(id);
            } else {
                weak_imports.remove(&id);
            }
        }
    }
    // Initial undefined names follow the same policy as object references.
    for (name, source) in opts.undefined.iter().map(|name| (name.as_bytes(), "-u")).chain(
        opts.exported_symbols
            .into_iter()
            .flatten()
            .filter(|name| !name.bytes().any(|b| b"*?[".contains(&b)))
            .map(|name| (name.as_bytes(), "-exported_symbol(s_list)")),
    ) {
        let Some(id) = names.find(name) else { continue };
        let target = import_aliases.get(&id).copied().unwrap_or(id);
        // Explicit literal roots are strong even if every object references
        // the name weakly. An explicitly weak-loaded library still wins.
        let forced_weak = dylib_plan
            .import_ordinal
            .get(&target)
            .filter(|ordinal| ordinal.raw() > 0)
            .and_then(|ordinal| dylib_plan.uses.get(ordinal.raw() as usize - 1))
            .is_some_and(|usage| usage.weak);
        if !forced_weak {
            weak_imports.remove(&target);
        }
        if globals.contains_key(&id) || commons.contains_key(&id) {
            continue;
        }
        if name.starts_with(b"___dtrace_") {
            continue;
        }
        // An alias imports its base, which must itself be imported or allowed
        // to stay undefined.
        if let std::collections::hash_map::Entry::Vacant(slot) = dylib_plan.import_ordinal.entry(target) {
            if bald_macho_names::unreported_undefined(name) {
                if undefined_dynamic {
                    slot.insert(DylibOrdinal::from_raw(i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP)));
                }
                continue;
            }
            if !undefined_dynamic {
                let name = String::from_utf8_lossy(name);
                return Err(resolution(format!("undefined symbol {name}, referenced from {source}")));
            }
            if args.undefined == bald_args_macho::UndefinedTreatment::Warning {
                let name = bald_macho_names::diagnostic_symbol(name, args.demangle);
                warnings.push(format!("undefined symbol {name}, referenced from {source}"));
            }
            slot.insert(DylibOrdinal::from_raw(i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP)));
        }
    }
    if matches!(
        args.undefined,
        bald_args_macho::UndefinedTreatment::Error | bald_args_macho::UndefinedTreatment::Warning
    ) {
        let mut warned = FxHashSet::default();
        for name in
            opts.exported_symbols.into_iter().flatten().filter(|name| !name.bytes().any(|b| b"*?[".contains(&b)))
        {
            if !names.find(name.as_bytes()).is_some_and(|id| {
                globals.contains_key(&id)
                    || commons.contains_key(&id)
                    || dylib_plan.import_ordinal.contains_key(&id)
                    || import_aliases.contains_key(&id)
            }) {
                if !undefined_dynamic {
                    let name = bald_macho_names::diagnostic_symbol(name.as_bytes(), args.demangle);
                    return Err(resolution(format!(
                        "undefined symbol {name}, referenced from -exported_symbol(s_list)"
                    )));
                }
                if warned.insert(name.as_bytes()) {
                    let name = bald_macho_names::diagnostic_symbol(name.as_bytes(), args.demangle);
                    warnings.push(format!("undefined symbol {name}, referenced from -exported_symbol(s_list)"));
                }
            }
        }
    }
    // Aliases have remapped object names, and native definitions/commons
    // still win over dylib exports. Keep resolution history only for the
    // undefined references that actually chose an import provider.
    resolved_imports = symbols::keep_imports(par, resolved_imports, |name| {
        !globals.contains_key(name) && !commons.contains_key(name) && dylib_plan.import_ordinal.contains_key(name)
    });
    phase("macho-resolve");

    Ok(Prepared {
        warnings,
        init_offsets,
        arch,
        mode,
        dylib_uses: dylib_plan.uses,
        previous_dylibs: dylib_plan.previous,
        names,
        object_names,
        import_ordinal: dylib_plan.import_ordinal,
        flat_ok: undefined_dynamic,
        objects,
        dylibs: dylib_plan.dylibs,
        folds,
        live,
        out_secs,
        placements,
        globals,
        section_boundaries,
        commons,
        alias_common_targets,
        import_aliases,
        weak_imports,
        resolved_imports,
        hidden_weak,
        symbol_order,
    })
}

#[cfg(test)]
mod tests {
    use super::validate_id_capacities;

    #[test]
    fn id_capacity_validation_reports_each_aggregate_domain() {
        validate_id_capacities(1, 2, 3, 4, 5, 6).unwrap();
        let overflow = u32::MAX as usize + 1;
        assert!(validate_id_capacities(overflow, 0, 0, 0, 0, 0).is_err());
        assert!(validate_id_capacities(0, overflow, 0, 0, 0, 0).is_err());
        assert!(validate_id_capacities(0, 0, overflow, 0, 0, 0).is_err());
    }
}

#[test]
fn ordinary_geometry_follows_the_architecture() {
    for (arch, page, stub) in [(Arch::Arm64, 0x4000, 12), (Arch::X86_64, 0x1000, 6)] {
        assert_eq!((arch.page(), arch.stub_size()), (page, stub));
    }
}
