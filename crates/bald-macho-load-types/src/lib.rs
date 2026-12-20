use anyhow::Result;
use bald_args_common::CommonArgs;
use bald_args_macho::MachoArgs;
use bald_macho_input as macho_input;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

/// Reuse a name's hash across the extraction table, sets and worklist while
/// retaining byte equality, including on hash collisions.
///
/// ```compile_fail,E0616
/// let mut name = bald_macho_load_types::ArchiveName::new(b"_first");
/// name.bytes = b"_second";
/// ```
#[derive(Clone, Copy, Eq)]
pub struct ArchiveName<'a> {
    bytes: &'a [u8],
    hash: u64,
}

impl<'a> ArchiveName<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, hash: bald_name_table::hash_bytes(bytes) }
    }

    #[inline]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl<'a> From<macho_input::SymbolName<'a>> for ArchiveName<'a> {
    #[inline]
    fn from(symbol: macho_input::SymbolName<'a>) -> Self {
        Self { bytes: symbol.bytes(), hash: symbol.raw_hash() }
    }
}

impl PartialEq for ArchiveName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Hash for ArchiveName<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

/// A parsed member's external definitions and references, which lazy archive
/// extraction iterates to a fixpoint.
pub fn macho_archive_symbols<'a>(
    o: &'a macho_input::MachoObject<'_>,
) -> bald_archive_providers::Symbols<ArchiveName<'a>> {
    let mut symbols = bald_archive_providers::Symbols::default();
    for (index, s) in o.symbols.iter().enumerate() {
        if s.is_stab() || !s.is_ext() || o.is_lto_weak_loser(index) {
            continue;
        }
        if s.is_defined_sect() || s.is_common() || s.is_absolute() || s.n_type_field() == bald_macho_types::N_INDR {
            symbols.defined.push(o.sym_name_hashed(s).into());
        } else if s.is_undef() {
            symbols.undefined.push(o.sym_name_hashed(s).into());
        }
    }
    if o.has_indirect_symbols {
        for symbol in
            o.symbols.iter().filter(|s| !s.is_stab() && s.is_ext() && s.n_type_field() == bald_macho_types::N_INDR)
        {
            // N_INDR carries an implicit reference even when the assembler
            // omitted a separate undefined nlist for its target.
            symbols.undefined.push(ArchiveName::new(o.indirect_target(symbol)));
        }
    }
    symbols
}

pub enum ArchiveMember<'link> {
    Lazy { name: String, data: &'link [u8], symbols: bald_macho_input::archive::ArchiveSymbols<'link> },
    Parsed(macho_input::MachoObject<'link>),
}

#[derive(Clone)]
enum DefinedNames<L, P> {
    Lazy(L),
    Parsed { names: P, started: bool },
}
impl<L: Iterator, P: Iterator<Item = L::Item>> Iterator for DefinedNames<L, P> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Lazy(names) => names.next(),
            Self::Parsed { names, started } => {
                *started = true;
                names.next()
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Lazy(names) => names.size_hint(),
            Self::Parsed { names, started } => {
                if *started {
                    names.size_hint()
                } else {
                    // Unbounded until opened.
                    (0, None)
                }
            }
        }
    }
    fn count(self) -> usize {
        match self {
            Self::Lazy(names) => names.count(),
            Self::Parsed { names, .. } => names.count(),
        }
    }
    fn fold<B, F: FnMut(B, Self::Item) -> B>(self, init: B, f: F) -> B {
        match self {
            Self::Lazy(names) => names.fold(init, f),
            Self::Parsed { names, .. } => names.fold(init, f),
        }
    }
}

impl<'link> ArchiveMember<'link> {
    pub fn scan(name: String, data: &'link [u8]) -> Result<Self> {
        match bald_macho_input::archive::scan_archive_symbols(&name, data)
            .map_err(bald_error_core::Error::into_anyhow)?
        {
            Some(symbols) => Ok(Self::Lazy { name, data, symbols }),
            None => {
                Ok(Self::Parsed(macho_input::parse_bytes(name, data).map_err(bald_error_core::Error::into_anyhow)?))
            }
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Lazy { name, .. } => name,
            Self::Parsed(object) => &object.name,
        }
    }

    pub fn symbols(&self) -> bald_archive_providers::Symbols<ArchiveName<'_>> {
        match self {
            Self::Lazy { symbols, .. } => bald_archive_providers::Symbols {
                defined: symbols.defined.iter().copied().map(ArchiveName::new).collect(),
                undefined: symbols.undefined.iter().copied().map(ArchiveName::new).collect(),
            },
            Self::Parsed(object) => macho_archive_symbols(object),
        }
    }

    /// Definition bytes for an exporter probe, without reference summaries or hashes.
    pub fn defined_names(&self) -> impl Iterator<Item = &[u8]> + Clone {
        match self {
            ArchiveMember::Lazy { symbols, .. } => DefinedNames::Lazy(symbols.defined.iter().copied()),
            ArchiveMember::Parsed(object) => DefinedNames::Parsed {
                names: object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        !symbol.is_stab()
                            && symbol.is_ext()
                            && (symbol.is_defined_sect()
                                || symbol.is_common()
                                || symbol.is_absolute()
                                || symbol.n_type_field() == bald_macho_types::N_INDR)
                    })
                    .map(|symbol| object.sym_name(symbol)),
                started: false,
            },
        }
    }

    pub fn linker_options(&self) -> &[Vec<String>] {
        match self {
            Self::Lazy { .. } => &[],
            Self::Parsed(object) => &object.linker_options,
        }
    }

    pub fn materialize(self) -> Result<macho_input::MachoObject<'link>> {
        match self {
            Self::Lazy { name, data, .. } => {
                macho_input::parse_bytes(name, data).map_err(bald_error_core::Error::into_anyhow)
            }
            Self::Parsed(object) => Ok(object),
        }
    }
}

pub struct LoadRequest<'view, 'arg> {
    pub common: &'view CommonArgs<'arg>,
    pub entry: &'view str,
    /// Record original IR resolution facts only for incremental output.
    pub incremental: bool,
    /// Whether incremental linking was explicitly requested.
    pub incremental_requested: bool,
    pub options: &'view MachoArgs,
    /// `-u`: names to resolve, from archives if need be.
    pub undefined: &'view [String],
    /// Re-exported stubs already located and parsed in this link.
    pub reexports: &'view bald_macho_reexport_memo::Memo,
    /// `--print-symbol-order=FILE`.
    pub print_symbol_order: Option<&'view std::path::Path>,
}

#[derive(Clone, Copy)]
pub enum DylibKind {
    Binary,
    Tbd,
}

pub struct LoadedInputs<'link> {
    pub loader_exports: Vec<Vec<u8>>,
    pub loader_weak_exports: Vec<Vec<u8>>,
    /// The loader's thread-local exports, sorted.
    pub loader_thread_local_exports: Vec<Vec<u8>>,
    pub lto_hidden_definitions: rustc_hash::FxHashSet<Vec<u8>>,
    pub lto_facts: bald_macho_core::LtoFacts,
    pub lto_references: Vec<(Vec<u8>, bool)>,
    pub paths: Vec<PathBuf>,
    pub duplicate_archives: Vec<PathBuf>,
    pub hidden_archives: Vec<PathBuf>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylib_paths: Vec<(PathBuf, DylibKind, bool, &'link [u8])>,
    pub target_cputype: i32,
    pub target_subtype: Option<i32>,
    pub explicit_dylibs: usize,
    pub lto_objects: Vec<(PathBuf, &'link [u8])>,
    /// Strong IR imports remain resolution references even when LTO drops their caller.
    pub lto_strong_references: Vec<Vec<u8>>,
    /// `--lto-emit-llvm`: the optimized bitcode, which is the output.
    pub lto_emitted: Option<&'link [u8]>,
    /// An auto-linked library or framework that was not found, for
    /// `--strict-auto-link` to warn of.
    pub missing_autolinks: Vec<String>,
    /// Warnings for objects left out for being built for another `-arch`.
    pub foreign_objects: Vec<String>,
}
pub enum LoadedInput<'link> {
    Object(macho_input::MachoObject<'link>),
    Dylib(PathBuf, DylibKind, bool, &'link [u8]),
    Archive(Vec<ArchiveMember<'link>>),
    WholeArchive(Vec<macho_input::MachoObject<'link>>),
    ObjcArchive(Vec<macho_input::MachoObject<'link>>, Vec<ArchiveMember<'link>>),
    /// A bitcode input, with its path.
    Bitcode(String, &'link [u8]),
    ArchiveBitcode {
        source_order: Vec<usize>,
        forced: Vec<macho_input::MachoObject<'link>>,
        members: Vec<ArchiveMember<'link>>,
        bitcode: Vec<(String, Option<String>, &'link [u8])>,
        whole: bool,
    },
}

#[derive(Default)]
pub struct LoadedState<'link> {
    pub lto_hidden_definitions: rustc_hash::FxHashSet<Vec<u8>>,
    pub lto_facts: bald_macho_core::LtoFacts,
    pub lto_references: Vec<(Vec<u8>, bool)>,
    pub input_order: Option<Box<rustc_hash::FxHashMap<usize, (usize, usize)>>>,
    pub next_input: usize,
    pub hidden_archives: Vec<PathBuf>,
    pub extra_linker_options: Vec<Vec<String>>,
    pub autolink_seen: rustc_hash::FxHashSet<PathBuf>,
    pub autolink_first: Option<usize>,
    pub autolink_options: rustc_hash::FxHashMap<PathBuf, (bool, String)>,
    pub objects: Vec<macho_input::MachoObject<'link>>,
    pub dylibs: Vec<(PathBuf, DylibKind, bool, &'link [u8])>,
    pub archive_members: Vec<ArchiveMember<'link>>,
    pub bitcode: Vec<bald_llvm_lto::native::NativeInput<'link>>,
    pub lto_objects: Vec<(PathBuf, &'link [u8])>,
    pub lto_strong_references: rustc_hash::FxHashSet<Vec<u8>>,
    /// `--lto-emit-llvm`: the optimized bitcode, which is the output.
    pub lto_emitted: Option<&'link [u8]>,
    pub bitcode_members: Vec<(String, bald_llvm_lto::native::NativeInput<'link>)>,
}

#[cfg(test)]
mod archive_hash_tests {
    use super::*;
    use bald_archive_extract as archive_extract;

    #[test]
    fn equal_names_borrow_distinct_buffers_and_share_a_key() {
        let first = b"_name".to_vec();
        let second = first.clone();
        let key = ArchiveName::new(&first);
        assert_eq!(key.bytes().as_ptr(), first.as_ptr());
        let mut table = rustc_hash::FxHashMap::default();
        table.insert(key, 1);
        assert_eq!(table.get(&ArchiveName::new(&second)), Some(&1));
        assert_eq!(size_of::<ArchiveName<'_>>(), size_of::<(&[u8], u64)>());
    }

    #[test]
    fn colliding_names_keep_distinct_members_and_extraction_order() {
        let names = [b"first".as_slice(), b"second", b"unused"];
        // Deliberately force collisions; equality must still compare bytes.
        let cached = names.map(|bytes| ArchiveName { bytes, hash: 7 });
        let run = |keys: [ArchiveName<'_>; 3]| {
            let mut defines = rustc_hash::FxHashMap::default();
            for (i, key) in keys.into_iter().enumerate() {
                defines.entry(key).or_insert(i);
            }
            defines.entry(keys[0]).or_insert(2);
            let mut order = Vec::new();
            let pulled = archive_extract::extract(Default::default(), [keys[0]], &defines, |i, reason| {
                order.push((i, reason.bytes().to_vec()));
                Ok(bald_archive_providers::Symbols { defined: vec![keys[i]], undefined: vec![keys[1 - i]] })
            })
            .unwrap();
            assert_eq!(pulled.len(), 2);
            assert!(!pulled.contains(&2));
            order
        };
        let expected = vec![(0, b"first".to_vec()), (1, b"second".to_vec())];
        assert_eq!(run(cached), expected);
        assert_eq!(run(names.map(ArchiveName::new)), expected);
    }
    #[test]
    fn lazy_definition_names_borrow_bytes_and_clone_the_current_position() {
        let names = [b"".as_slice(), b"same", b"\xff", b"same"];
        let member = ArchiveMember::Lazy {
            name: "member".into(),
            data: b"",
            symbols: macho_input::archive::ArchiveSymbols { defined: names.to_vec(), undefined: vec![b"unused"] },
        };
        let mut names_iter = member.defined_names();
        assert_eq!(names_iter.size_hint(), (4, Some(4)));
        assert_eq!(names_iter.next(), Some(names[0]));
        assert_eq!(names_iter.clone().count(), 3);
        assert_eq!(names_iter.clone().collect::<Vec<_>>(), names[1..]);
        let folded = names_iter.fold(Vec::new(), |mut result, name| {
            result.push(name);
            result
        });
        assert_eq!(folded, names[1..]);
        assert_eq!(folded[0].as_ptr(), names[1].as_ptr());
    }

    #[test]
    fn parsed_iterator_keeps_optional_flat_map_bounds_and_cloned_filter_state() {
        let names = [b"".as_slice(), b"first", b"", b"\xff", b"first"];
        let predicate = |name: &&[u8]| !name.is_empty();
        let mut old = std::iter::empty()
            .chain(Some(&names).into_iter().flat_map(|names| names.iter().copied().filter(predicate)));
        let mut new = DefinedNames::<std::iter::Empty<&[u8]>, _>::Parsed {
            names: names.iter().copied().filter(predicate),
            started: false,
        };
        loop {
            assert_eq!(old.size_hint(), new.size_hint());
            assert_eq!(old.clone().count(), new.clone().count());
            assert_eq!(old.clone().collect::<Vec<_>>(), new.clone().collect::<Vec<_>>());
            let expected = old.next();
            assert_eq!(expected, new.next());
            if expected.is_none() {
                break;
            }
        }
        assert_eq!(old.size_hint(), new.size_hint());
    }
}
