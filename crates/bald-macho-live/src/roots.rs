use crate::graph::Definitions;
use bald_macho_ids::{AtomId, InputSymbolId, Naming};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{
    MH_SUBSECTIONS_VIA_SYMBOLS, N_NO_DEAD_STRIP, REFERENCED_DYNAMICALLY, S_ATTR_LIVE_SUPPORT, S_ATTR_NO_DEAD_STRIP,
    S_MOD_INIT_FUNC_POINTERS, S_MOD_TERM_FUNC_POINTERS, S_REGULAR, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_VARIABLES,
    S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
};

pub type ExportFilter<'a> = dyn Fn(&[u8]) -> bool + Sync + 'a;

/// Which public definitions root the image, filtered during the symbol scan.
#[derive(Clone, Copy)]
pub struct Globals<'a> {
    pub all: bool,
    pub exported: Option<&'a ExportFilter<'a>>,
}

pub(crate) fn collect(
    par: &bald_par::Par,
    objects: &[MachoObject],
    candidates: &[&[u8]],
    globals: Globals<'_>,
    definitions: &Definitions,
    names: &NameTable,
    object_names: &ObjectNames,
) -> (Vec<AtomId>, Vec<bald_macho_names::NameId>, bool) {
    use rayon::prelude::*;
    // Each object's roots depend on it alone; keep object order.
    let per_object: Vec<(Vec<AtomId>, Vec<bald_macho_names::NameId>, bool)> = par
        .iter(objects)
        .enumerate()
        .map(|(object_index, object)| {
            let mut roots = Vec::new();
            // Marked: named only by losing weak definitions.
            let mut ownership = vec![Naming::Unnamed; object.sections.len()];
            let mut commons = Vec::new();
            let mut private_common = false;
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() {
                    continue;
                }
                if !symbol.is_defined_sect() {
                    private_common |= symbol.is_common() && symbol.is_private_ext();
                    // An exported absolute definition has no atom to keep it;
                    // like a common's, its name is taken.
                    if (symbol.is_common() || (symbol.is_absolute() && symbol.is_ext()))
                        && (symbol.n_desc & N_NO_DEAD_STRIP != 0
                            || (!symbol.is_private_ext()
                                && (globals.all
                                    || globals.exported.is_some_and(|exported| exported(object.sym_name(symbol))))))
                    {
                        let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                        if definitions.get(name).is_none_or(|atoms| atoms.is_empty()) {
                            commons.push(name);
                        }
                    }
                    continue;
                }
                let section = object.sym_sect[symbol_index];
                let atom = AtomId::from_indices_unchecked(object_index, section.index());
                if let Some(owner) = ownership.get_mut(section.index()) {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                    let losing = symbol.is_ext()
                        && symbol.is_weak_def()
                        && definitions.get(name).is_some_and(|selected| !selected.contains(&atom));
                    if losing
                        || symbol.is_ext()
                        || !object.sym_name(symbol).starts_with(b"l")
                        || object.is_lto_weak_anchor(symbol_index)
                    {
                        owner.note(losing);
                    }
                }
                // ld64 and ld64.lld keep a global marked referenced
                // dynamically as they keep a no_dead_strip one.
                let pinned = symbol.n_desc & N_NO_DEAD_STRIP != 0
                    || (symbol.is_ext() && symbol.n_desc & REFERENCED_DYNAMICALLY != 0);
                let exported = symbol.is_ext()
                    && !symbol.is_private_ext()
                    && (globals.all || globals.exported.is_some_and(|p| p(object.sym_name(symbol))));
                let section = object.sym_sect[symbol_index];
                if symbol.is_weak_def() && (exported || (pinned && symbol.is_ext())) {
                    // A public losing copy makes the chosen copy public too.
                    // Root that definition, even if it was private in its input.
                    // A keep annotation on a losing copy also keeps the winner.
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                    // A strong override keeps its own retention policy.
                    let keep = exported || definitions.is_weak(name);
                    if keep && let Some(atoms) = definitions.get(name) {
                        roots.extend_from_slice(atoms);
                    }
                }
                if ((pinned && !(symbol.is_ext() && symbol.is_weak_def())) || (exported && !symbol.is_weak_def()))
                    && section.index() < object.sections.len()
                {
                    roots.push(AtomId::from_indices_unchecked(object_index, section.index()));
                }
            }
            roots.extend(
                object
                    .sections
                    .iter()
                    .enumerate()
                    .filter(|(index, section)| !ownership[*index].only_marked() && is_root(object, section))
                    .map(|(section, _)| AtomId::from_indices_unchecked(object_index, section)),
            );
            (roots, commons, private_common)
        })
        .collect();
    let (mut roots, mut commons) = (Vec::new(), Vec::new());
    let mut private_common = false;
    for (atoms, names, private) in per_object {
        private_common |= private;
        roots.extend(atoms);
        commons.extend(names);
    }
    for candidate in candidates {
        if let Some(name) = names.find(candidate)
            && let Some(atoms) = definitions.get(name)
        {
            roots.extend_from_slice(atoms);
        }
    }
    (roots, commons, private_common)
}

/// The atoms of `live_support` sections, which no root list names: each
/// lives only if it refers to something live.
pub(crate) fn live_support(objects: &[MachoObject]) -> Vec<AtomId> {
    (objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.sections.iter().enumerate())
                .filter(|(_, section)| section.flags & S_ATTR_LIVE_SUPPORT != 0 && !is_root(object, section))
                .map(move |(section, _)| AtomId::from_indices_unchecked(object_index, section))
        })
        .collect()
}

fn is_root(object: &MachoObject, section: &MachoSection) -> bool {
    if object.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 && whole_without_subsections(section) {
        return true;
    }
    // dyld finds initializer/terminator arrays by type, regardless of name.
    if matches!(section.sect_type(), S_MOD_INIT_FUNC_POINTERS | S_MOD_TERM_FUNC_POINTERS) {
        return true;
    }
    // Clang -mkernel emits legacy arrays as regular __TEXT sections.
    // The kernel finds these by name at runtime, so no relocation roots them.
    if section.segname == "__TEXT" && matches!(section.sectname.as_str(), "__constructor" | "__destructor") {
        return true;
    }
    if section.flags & S_ATTR_NO_DEAD_STRIP != 0 || section.in_segment(bald_macho_types::Segment::Ld) {
        return true;
    }
    (section.is_section(bald_macho_types::SectionKind::ObjcImageInfo) && section.segname == "__DATA")
        || (section.is_section(bald_macho_types::SectionKind::ModInitFunc)
            || section.is_section(bald_macho_types::SectionKind::ModTermFunc)
            || section.is_section(bald_macho_types::SectionKind::InitOffsets)
            || section.is_section(bald_macho_types::SectionKind::CompactUnwind)
            || section.is_section(bald_macho_types::SectionKind::EhFrame))
}

/// ld64 strips nothing it parses as symbol-delimited content from an object
/// without `MH_SUBSECTIONS_VIA_SYMBOLS` (`SymboledSection::dontDeadStrip`):
/// without that promise it cannot know what an unreferenced piece is for,
/// such as an `__interpose` table or a section read by name at run time.
/// Literal, pointer, string, unwind and ObjC list sections it splits by their
/// own structure, so those still go when unreferenced.
fn whole_without_subsections(section: &MachoSection) -> bool {
    const S_COALESCED: u32 = 0xb;
    const S_INTERPOSING: u32 = 0xd;
    const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: u32 = 0x15;
    const S_ATTR_DEBUG: u32 = 0x0200_0000;
    if section.flags & S_ATTR_DEBUG != 0
        || !matches!(
            section.sect_type(),
            S_REGULAR
                | S_ZEROFILL
                | S_COALESCED
                | S_INTERPOSING
                | S_THREAD_LOCAL_REGULAR
                | S_THREAD_LOCAL_ZEROFILL
                | S_THREAD_LOCAL_VARIABLES
                | S_THREAD_LOCAL_INIT_FUNCTION_POINTERS
        )
    {
        return false;
    }
    let (segment, name) = (section.segname.as_ref(), section.sectname.as_ref());
    !matches!((segment, name), ("__TEXT", "__eh_frame") | ("__DATA", "__cfstring"))
        && !(segment == "__DATA"
            && ["__objc_classrefs", "__objc_catlist", "__objc_nlcatlist", "__objc_classlist", "__objc_nlclslist"]
                .iter()
                .any(|list| name.starts_with(list)))
}

/// A name, other than a local `l` label at its start, that an atom in `dropped` (by
/// object and atom) holds beside the `losing` weak copies (by object and
/// symbol): dropping the atom would take it along, which the full link's
/// coalescing never does.
pub fn other_name_in_atoms<'o>(
    objects: &'o [MachoObject],
    dropped: &[(usize, usize)],
    losing: &rustc_hash::FxHashSet<(usize, usize)>,
) -> Option<&'o [u8]> {
    let dropped: rustc_hash::FxHashSet<(usize, usize)> = dropped.iter().copied().collect();
    let mut holders: Vec<usize> = losing.iter().map(|&(object, _)| object).collect();
    holders.sort_unstable();
    holders.dedup();
    holders.into_iter().find_map(|object_index| {
        let object = &objects[object_index];
        object.symbols.iter().enumerate().find_map(|(index, symbol)| {
            // An `l` label at the atom's start is an alias of the copy; one
            // inside names more, which the full link keeps if reached.
            let label = !symbol.is_ext()
                && object.sym_name(symbol).starts_with(b"l")
                && !object.is_lto_weak_anchor(index)
                && object.sections.get(object.sym_sect[index].index()).is_some_and(|s| s.addr == symbol.n_value);
            (!symbol.is_stab()
                && symbol.is_defined_sect()
                && !label
                && !losing.contains(&(object_index, index))
                && dropped.contains(&(object_index, object.sym_sect[index].index())))
            .then(|| object.sym_name(symbol))
        })
    })
}

/// Whether a weak copy is hidden: private extern, or auto-hidden.
pub fn hidden_copy(symbol: &bald_macho_types::Nlist64) -> bool {
    symbol.is_private_ext() || symbol.n_desc & bald_macho_types::N_WEAK_REF != 0
}

/// The weak copies `object` holds, as the full link resolves them: by
/// symbol index, and whether the copy is hidden.
pub fn weak_copies<'a>(object: &'a MachoObject<'_>) -> impl Iterator<Item = (usize, bool)> + 'a {
    (object.symbols.iter().enumerate())
        .filter(|(_, symbol)| !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect() && symbol.is_weak_def())
        .map(|(index, symbol)| (index, hidden_copy(symbol)))
}
