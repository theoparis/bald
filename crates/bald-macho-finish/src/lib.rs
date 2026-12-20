use anyhow::Result;
use bald_macho_dylib::MachoDylib;
use bald_macho_exports::{ExportInputs, Exports, collect as collect_exports};
use bald_macho_finish_dyld::{DyldContext, DyldFixups, DyldImage, DyldInput, DyldMode, plan as plan_dyld};
use bald_macho_finish_emit::{EmitConfig, EmitContext, EmitInput, EmitOutput, EmitSymbols, IndirectTables, emit};
use bald_macho_finish_relocate::{RelocateInput, UnwindInput, relocate};
use bald_macho_ids::{DylibOrdinal, PersonalityId};
use bald_macho_layout::ImageLayout;
use bald_macho_link_image::{addresses::section_addr, image::BuiltImage};
use bald_macho_names::{NameId, NameTable, SymbolKey};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct FinishInput<'a> {
    pub context: FinishContext<'a>,
    pub config: EmitConfig,
    pub layout: ImageLayout,
    pub image: BuiltImage,
    pub thunks: bald_macho_thunks::BranchThunks,
}

pub struct FinishContext<'a> {
    pub replan: Option<&'a bald_relink_reuse::Session>,
    pub early_output: Option<&'a std::fs::File>,
    pub phase: &'a mut dyn FnMut(&str),
    pub link: EmitContext<'a>,
    pub dynamic: FinishDynamic<'a>,
    pub folds: &'a bald_macho_atoms::Folds,
    pub optimize_hints: bool,
    pub demangle: bool,
}

pub struct FinishDynamic<'a> {
    pub native_weak_overrides: &'a FxHashSet<&'a [u8]>,
    pub loader_weak_exports: &'a [Vec<u8>],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub imported_weak_defs: &'a FxHashSet<NameId>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub indirect: IndirectTables<'a>,
    pub pers_idx: &'a FxHashMap<SymbolKey, PersonalityId>,
    /// Exported weak definitions dyld may coalesce; see
    /// `bald_macho_exports::weak_definitions`.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// Those of `weak_defs` that are a flat-namespace dylib's strong
    /// exports, bound by flat lookup rather than weak-bound.
    pub interposable: &'a FxHashSet<NameId>,
    /// Imports the export trie re-exports from their dylibs.
    pub reexports: &'a [(NameId, NameId)],
    /// Positive load-command ordinals preserved when imports use flat lookup.
    pub reexport_ordinals: Option<&'a FxHashMap<NameId, DylibOrdinal>>,
}

fn write_threaded_starts(
    output: &mut [u8],
    sections: &[bald_macho_core::OutSec],
    base: u64,
    fixups: &bald_macho_finish_dyld::KextFixups,
) -> Result<()> {
    use anyhow::Context;
    use bald_macho_chain_encoding::{Fixup, FixupKind, encode_threaded_starts};

    anyhow::ensure!(fixups.externals.is_empty(), "threaded kernel fixups cannot contain imports");
    let section = sections.iter().find(|section| section.segname == "__TEXT" && section.sectname == "__thread_starts")
        .context("missing synthetic __TEXT,__thread_starts")?;
    let start = usize::try_from(section.offset)?;
    let end = start.checked_add(usize::try_from(section.extent.allocated())?)
        .context("threaded starts section overflows")?;
    anyhow::ensure!(end <= output.len(), "threaded starts section is outside output");
    let mut locations = fixups.locals.clone();
    locations.sort_unstable_by_key(|&(offset, _, _)| offset);
    let mut entries = Vec::with_capacity(locations.len());
    for &(offset, file, auth) in &locations {
        let file = usize::try_from(file)?;
        let bytes = output.get(file..file.checked_add(8).context("threaded fixup offset overflows")?)
            .context("threaded fixup is outside output")?;
        let address = u64::from_le_bytes(bytes.try_into()?);
        entries.push(Fixup {
            offset: u64::from(offset),
            kind: FixupKind::Rebase { target: address.wrapping_sub(base) },
            auth,
        });
    }
    let (starts, words) = encode_threaded_starts(&mut entries, base).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(starts.len() <= end - start, "threaded starts reservation is too small");
    output[start..end].fill(0xff);
    output[start..start + starts.len()].copy_from_slice(&starts);
    for ((offset, word), &(location, file, _)) in words.into_iter().zip(&locations) {
        debug_assert_eq!(offset, u64::from(location));
        let file = usize::try_from(file)?;
        output[file..file + 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(())
}

/// Resolve weakness before flat lookup replaces the chosen provider's ordinal.
pub fn imported_weak_definitions(
    dylibs: &[MachoDylib],
    names: &NameTable<'_>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    loader_weak_exports: &[Vec<u8>],
) -> FxHashSet<NameId> {
    let mut imported_weak_defs: FxHashSet<NameId> = dylibs
        .iter()
        .enumerate()
        .flat_map(|(index, dylib)| {
            dylib.weak_exports.iter().filter_map(move |symbol| {
                let name = names.find(symbol)?;
                let ordinal = import_ordinal.get(&name)?;
                (ordinal.raw() == index as i64 + 1).then_some(name)
            })
        })
        .collect();
    imported_weak_defs.extend(loader_weak_exports.iter().filter_map(|symbol| {
        let name = names.find(symbol)?;
        (import_ordinal
            .get(&name)
            .is_some_and(|ordinal| ordinal.raw() == i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE)))
        .then_some(name)
    }));
    imported_weak_defs
}

pub fn finish(par: &bald_par::Par, input: FinishInput<'_>) -> Result<EmitOutput> {
    let FinishInput { context, config, layout, mut image, thunks } = input;
    let FinishContext { link, dynamic, replan, early_output, phase, folds, optimize_hints, demangle } = context;
    let base = link.options.commands.header.base_for(config.mode, config.arch);

    let dylib_weak_exports: FxHashSet<&[u8]> = link
        .dylibs
        .iter()
        .flat_map(|dylib| dylib.weak_exports.iter().map(Vec::as_slice))
        .chain(dynamic.loader_weak_exports.iter().map(Vec::as_slice))
        .chain(dynamic.native_weak_overrides.iter().copied())
        .collect();
    let imported_weak_defs = dynamic.imported_weak_defs;
    let synthetic = dynamic.indirect.synthetic;
    // Addresses are final, so the exports are known now. Their trie is
    // mostly serial work, so it is encoded on its own thread while the
    // image is relocated and the other dyld blobs are built.
    let Exports { strong_overrides, mut exports, mut weak_exports } = collect_exports(
        par,
        &ExportInputs {
            objects: link.objects,
            placements: link.placements,
            sections: &image.out_secs,
            globals: link.globals,
            hidden_weak: link.hidden_weak,
            object_names: link.object_names,
            common_symbols: &image.common_symbols,
            names: link.names,
            aliases: link.options.symbols.aliases,
            exported: link.options.symbols.exported,
            unexported: link.options.symbols.unexported,
            dylib_weak_exports: &dylib_weak_exports,
            mode: config.mode,
            base,
        },
    );
    // A re-export names its dylib by ordinal, and is weak if the dylib's
    // definition is, which makes the image MH_WEAK_DEFINES, as in ld64.
    let reexport_tlv: FxHashSet<&[u8]> = if dynamic.reexports.is_empty() {
        FxHashSet::default()
    } else {
        link.dylibs.iter().flat_map(|d| d.thread_local_exports.iter().map(Vec::as_slice)).collect()
    };
    let reexport_ordinals = dynamic.reexport_ordinals.unwrap_or(dynamic.import_ordinal);
    for &(name, target) in dynamic.reexports {
        let Some(ordinal) = reexport_ordinals.get(&target) else {
            continue;
        };
        let bytes = &link.names[name];
        let weak = imported_weak_defs.contains(&target);
        weak_exports |= weak;
        exports.push(bald_macho_dyld::Export {
            name: bytes,
            addr: ordinal.raw() as u64,
            weak,
            kind: if reexport_tlv.contains(&link.names[target]) {
                bald_macho_dyld::ExportKind::ThreadLocal
            } else {
                bald_macho_dyld::ExportKind::Regular
            },
            reexport: Some(if name == target { b"" } else { &link.names[target] }),
        });
    }
    // A pool job, not a stage thread: the encoder's parallel calls would
    // otherwise start Rayon's global pool, a thread per CPU.
    let mut export = None;
    // A patch splices an incremental output's trie (bald-macho-trie-splice).
    let slotted = link.options.commands.header.incremental;
    let dyld = par.in_place_scope(|par, scope| {
        let export = &mut export;
        scope.spawn(move |par, _| *export = Some(bald_macho_dyld::encode_exports_reusing(par, exports, replan, slotted)));
        (|| -> Result<_> {
            // Planning the dyld blobs reads only the layout, so it runs while
            // the image is relocated and its unwind info written; only the
            // chained fixups wait for the relocated image.
            let (written, plan) = par.join(
                |par| {
                    relocate(
                        par,
                        RelocateInput {
                            output: &mut image.output,
                            sections: &image.out_secs,
                            placements: link.placements,
                            objects: link.objects,
                            folds,
                            object_names: link.object_names,
                            globals: link.globals,
                            imports: &image.imports,
                            arch: config.arch,
                            optimize_hints,
                            demangle,
                            weak_defs: dynamic.weak_defs,
                            rebased_got: &image.local_got_rebases,
                            thunks: &thunks,
                            unwind: synthetic.unwind.map(|section| UnwindInput {
                                section,
                                personality_indices: dynamic.pers_idx,
                                base,
                                compressed: !slotted,
                            }),
                        },
                    )
                },
                |par| {
                    plan_dyld(
                        par,
                        DyldInput {
                            context: DyldContext {
                                objects: link.objects,
                                placements: link.placements,
                                names: link.names,
                                object_names: link.object_names,
                                globals: link.globals,
                                import_ordinals: dynamic.import_ordinal,
                                weak_imports: dynamic.weak_imports,
                                imported_weak_defs,
                                weak_defs: dynamic.weak_defs,
                                strong_overrides: &strong_overrides,
                                interposable: dynamic.interposable,
                            },
                            image: DyldImage { sections: &image.out_secs, layout: &layout, base, page: config.page },
                            fixups: DyldFixups {
                                imports: &image.imports,
                                local_got_rebases: &image.local_got_rebases,
                                tlvp_rebases: &image.tlvp_rebases,
                                tlvp_imports: &image.tlvp_imports,
                                got_names: dynamic.indirect.got_names,
                                got_addr: section_addr(&image.out_secs, synthetic.got),
                                tlvp_addr: section_addr(&image.out_secs, synthetic.tlvp),
                                personalities: dynamic.pers_idx,
                            },
                            mode: DyldMode {
                                output: config.mode,
                                platform_version: link.options.commands.platform_version,
                                arch: config.arch,
                                no_pie: link.options.commands.header.no_pie,
                                static_pie: link.options.commands.header.static_pie,
                                threaded_starts: link.options.commands.header.threaded_starts_section,
                                pagezero_present: !config.mode.is_dylib_like()
                                    && base != 0
                                    && link.options.commands.header.pagezero_size != Some(0),
                            },
                        },
                    )
                },
            );
            written?;
            phase("macho-relocate");
            let dyld = plan?.apply(par, &mut image.output)?;
            if let bald_macho_finish_dyld::FixupBlobs::Threaded(fixups) = &dyld.fixups {
                write_threaded_starts(&mut image.output, &image.out_secs, base, fixups)?;
            }
            phase("macho-blobs");
            Ok(dyld)
        })()
    });
    let export = export.expect("the scope ran the export trie encoding");
    let mut dyld = dyld?;
    // An import nothing binds, which the command line asked for (`-u`, a
    // re-export), is still an undefined symbol, as in ld64 and ld64.lld.
    // Each bound import is listed once, so most links have none unbound.
    if dyld.import_symbols.len() < image.imports.names.len() {
        let bound: FxHashSet<NameId> = dyld.import_symbols.iter().copied().collect();
        let mut unbound: Vec<NameId> =
            (image.imports.names.iter().copied()).filter(|name| !bound.contains(name)).collect();
        let names = link.names;
        unbound.sort_unstable_by(|&left, &right| names[left].cmp(&names[right]));
        dyld.import_symbols.extend(unbound);
    }

    emit(
        par,
        EmitInput {
            context: link,
            symbols: EmitSymbols {
                dyld,
                export,
                weak_defines: weak_exports || !strong_overrides.is_empty(),
                weak_exports,
                indirect: dynamic.indirect,
                weak_imports: dynamic.weak_imports,
                weak_def_imports: imported_weak_defs,
            },
            layout,
            image,
            config,
        },
        early_output,
        phase,
    )
}
