pub mod obsolete;
pub mod option_policy;
use bald_symbol_pattern::bytes::BytePattern;
use std::path::PathBuf;

/// ld64's `-undefined` treatment of a symbol nothing defines.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum UndefinedTreatment {
    /// The default: fail the link.
    #[default]
    Error,
    /// Bind it at runtime by flat lookup.
    DynamicLookup,
    Suppress,
    Warning,
}
impl UndefinedTreatment {
    pub fn dynamic(self) -> bool {
        match self {
            Self::Error => false,
            Self::DynamicLookup | Self::Suppress | Self::Warning => true,
        }
    }
    /// The spelling of a treatment that requires `-flat_namespace`; the last
    /// `-undefined` option decides, independently of namespace order.
    pub fn flat_only(self) -> Option<&'static str> {
        match self {
            Self::Error | Self::DynamicLookup => None,
            Self::Suppress => Some("suppress"),
            Self::Warning => Some("warning"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PlatformSource {
    #[default]
    Default,
    Legacy,
    Explicit,
}

pub struct PlatformOptions {
    /// `(platform id, minimum OS, SDK)` in `LC_BUILD_VERSION` encoding.
    pub version: (u32, u32, u32),
    pub variant: Option<(u32, u32, u32)>,
    /// `-sdk_version`: the SDK a `-<platform>_version_min` records, which
    /// otherwise records its minimum as the SDK too.
    pub sdk_version: Option<u32>,
    pub source: PlatformSource,
}

impl Default for PlatformOptions {
    fn default() -> Self {
        Self { version: (1, 11 << 16, 11 << 16), variant: None, sdk_version: None, source: PlatformSource::Default }
    }
}

#[derive(Default)]
pub struct MachoArgs {
    /// `-F`: framework search paths, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    /// The `-arch` slice requested from universal inputs.
    pub arch: Option<TargetArch>,
    /// An explicit file list is an input even when all its records are ignored.
    pub filelist_given: bool,
    /// The inputs each `-filelist` named, which the debug-information probe
    /// reads as it reads object operands.
    pub filelist_inputs: Vec<std::ops::Range<usize>>,
    pub dead_strip: bool,
    pub no_call_graph_profile_sort: bool,
    /// Balanced-partitioning ordering requests, refused if one is left.
    pub balanced_order: option_policy::BalancedOrder,
    /// Refused options with a negation, refused if the last asks for them.
    pub negatable_refusals: option_policy::NegatableRefusals,
    pub warn_unused_dylibs: bool,
    pub warn_duplicate_libraries: bool,
    pub bundle: bool,
    /// `-kext`: a kernel extension (MH_KEXT_BUNDLE), which kmutil loads
    /// into the kernel rather than dyld into a process.
    pub kext: bool,
    /// ld64's `-static`, wherever it appears: a static executable.
    pub static_executable: bool,
    pub objc_load: bool,
    pub objc_stubs_small: bool,
    /// The last `-undefined` treatment.
    pub undefined: UndefinedTreatment,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub dependency_info: Option<PathBuf>,
    pub dependency_misses: bald_par::Mutex<Vec<PathBuf>>,
    /// The final universal output name, before the per-slice temporary path.
    pub final_output: Option<String>,
    pub commons: Commons,
    pub sectcreate: Vec<(String, String, Vec<u8>)>,
    pub sectcreate_paths: Vec<PathBuf>,
    pub lto_library: Option<PathBuf>,
    pub lto_adapter: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub object_path_lto: Option<PathBuf>,
    pub ast_paths: Vec<String>,
    pub dylib_files: Vec<(String, PathBuf)>,
    pub aliases: Vec<(String, String)>,
    pub segprot: Vec<(String, i32, i32)>,
    pub sectalign: Vec<(String, String, u32)>,
    pub order_file: Option<Vec<BytePattern>>,
    pub unexported_symbols: Option<Vec<BytePattern>>,
    /// `-reexported_symbols_list`: patterns of dylib symbols a dylib
    /// re-exports through its export trie.
    pub reexported_symbols: Option<Vec<BytePattern>>,
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    /// SDK root used to re-root ld64 search paths.
    pub syslibroot: Vec<PathBuf>,
    pub platform: PlatformOptions,
    /// `-fixup_chains` / `-no_fixup_chains`, when given; otherwise the
    /// deployment target decides.
    pub fixup_chains: Option<bool>,
    /// Emit firmware-style kernel rebase chains in __TEXT,__thread_starts.
    pub threaded_starts_section: bool,
    pub preload: bool,
    /// The `-O<n>` level; ld64 deduplicates from 1.
    pub optimize: u8,
    /// `-deduplicate` / `-no_deduplicate`, when given.
    pub deduplicate: Option<bool>,
    pub ignore_optimization_hints: bool,
    pub exported_symbols: Option<Vec<BytePattern>>,
    /// Explicit prohibition, distinct from an ordinary empty allow list.
    pub no_exported_symbols: bool,
    /// `-why_load`: report the symbol that selected each archive member.
    pub why_load: bool,
    /// ld64's `-d` given where lld's ELF grammar ignores it: defines commons
    /// in `-r` output once the link turns out to be Mach-O.
    pub define_commons: bool,
    /// `-demangle`: render C++ symbol names readably in diagnostics.
    pub demangle: bool,
    /// `-keep_private_externs`: `-r` leaves private externs global.
    pub keep_private_externs: bool,
    /// `-search_dylibs_first`: look for a `-l` library's dylib in every
    /// directory before any archive, instead of both per directory.
    pub search_dylibs_first: bool,
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<String>,
    /// `-add_empty_section`: (segment, section) to create empty.
    pub empty_sections: Vec<(String, String)>,
    pub app_extension_safe: bool,
    pub dead_strippable_dylib: bool,
    /// `-stack_size`: the main thread's stack size, in bytes.
    pub stack_size: Option<u64>,
    /// `-umbrella`: the framework this dylib is a subframework of.
    pub umbrella: Option<String>,
    /// `-no_uuid`: leave out LC_UUID.
    pub no_uuid: bool,
    /// Explicit LC_FUNCTION_STARTS policy; None uses the output-kind default.
    pub no_function_starts: Option<bool>,
    pub keep_icf_stabs: bool,
    pub encryptable: Option<bool>,
    /// `-U`: names left for dyld to find by flat lookup if nothing defines
    /// them.
    pub dynamic_lookup: Vec<String>,
    /// `-dead_strip_dylibs`: drop dylibs nothing is imported from.
    pub dead_strip_dylibs: bool,
    /// Indices into the inputs of the `-needed_*` and `-reexport_*` ones.
    pub needed_inputs: Vec<usize>,
    pub reexport_inputs: Vec<usize>,
    /// Indices into the inputs of the `-upward_*` ones.
    pub upward_inputs: Vec<usize>,
    /// Indices into the inputs of the `-hidden-l` archives.
    pub hidden_inputs: Vec<usize>,
    /// `-bundle_loader`: the executable that loads the bundle, whose
    /// exports its imports may bind to.
    pub bundle_loader: Option<PathBuf>,
    /// `-no_adhoc_codesign`: leave the output unsigned.
    pub no_adhoc_codesign: Option<bool>,
    /// `-all_load`: every archive loaded in full.
    pub all_load: bool,
    /// `-why_live`: symbols to report the reference chains of.
    pub why_live: Vec<String>,
    /// `-no_compact_unwind`: no __unwind_info.
    pub no_compact_unwind: bool,
    /// `-pagezero_size`: an executable's __PAGEZERO size.
    pub pagezero_size: Option<u64>,
    /// `-source_version`, packed as LC_SOURCE_VERSION holds it.
    pub source_version: u64,
    pub source_version_command: Option<bool>,
    pub version_load_command: bool,
    /// Set by `-arch`, `-platform_version` or `-macos_version_min`: the
    /// command line is ld64's, so an unknown single-dash option is an error
    /// rather than a GNU option with a joined value.
    pub ld64_syntax: bool,
    /// `-no_pie`: an x86-64 executable loaded where it was linked.
    pub no_pie: bool,
    /// `-pie` was the last of `-pie` and `-no_pie`.
    pub pie: bool,
    /// A Mach-O output switch that must agree with the detected input format.
    pub output_option: Option<&'static str>,
    /// `-data_const` / `-no_data_const`, when given.
    pub data_const: Option<bool>,
    /// Explicit LC_DATA_IN_CODE policy; None uses the output-kind default.
    pub no_data_in_code: Option<bool>,
    /// `-Z`: no default library or framework search directories.
    pub no_default_search: bool,
    /// `-dyld_env NAME=VALUE`: LC_DYLD_ENVIRONMENT, executables only.
    pub dyld_env: Vec<String>,
    /// `-rename_section`: (segment, section) to (segment, section).
    pub section_renames: Vec<[String; 4]>,
    /// `-rename_segment`: (from, to).
    pub segment_renames: Vec<(String, String)>,
    /// `-allowable_client`: LC_SUB_CLIENT, dylibs only.
    pub allowable_clients: Vec<String>,
    pub client_name: Option<String>,
    /// `-sub_library` / `-sub_umbrella`: (name, is umbrella) of a dylib
    /// input to re-export.
    pub sub_reexports: Vec<(String, bool)>,
    /// `-non_global_symbols_no_strip_list` (true: keep only these locals) or
    /// `-non_global_symbols_strip_list` (false: drop these).
    pub local_symbols: Option<(bool, Vec<BytePattern>)>,
    /// `-ignore_auto_link`: no library an object's LC_LINKER_OPTION names.
    pub ignore_auto_link: bool,
    /// `--ignore-auto-link-option`: libraries and frameworks not auto-linked.
    pub ignore_auto_link_options: Vec<String>,
    /// `--strict-auto-link`: warn for each auto-linked library not found.
    pub strict_auto_link: bool,
    /// `-force_load_swift_libs`: auto-linked `-lswift*` archives load whole.
    pub force_load_swift_libs: bool,
    pub no_warn_duplicate_rpath: bool,
    /// `-arch_errors_fatal`: an object for another architecture than
    /// `-arch` is an error, not skipped with a warning.
    pub arch_errors_fatal: bool,
    pub warn_dylib_install_name: bool,
    pub print_dylib_search: bool,
    /// `-export_dynamic`: an executable's globals are dead-strip and LTO
    /// roots, as a dylib's are.
    pub export_dynamic: bool,
    /// `--deduplicate-strings` / `--no-deduplicate-strings`, when given.
    pub deduplicate_strings: Option<bool>,
    /// Keep Objective-C literal namespaces separate rather than merge into __cstring.
    pub separate_cstring_literals: bool,
    /// `-image_base` / `-seg1addr`: the preferred load address.
    pub image_base: Option<u64>,
    /// `-segaddr <segment> <address>`: fix a segment's address.
    pub segaddr: Vec<(String, u64)>,
    /// `-segment_order`: requested segment order.
    pub segment_order: Vec<String>,
    /// `-segalign`: output segment alignment.
    pub segalign: Option<u64>,
    /// `-no_weak_imports`: a weak import is an error.
    pub no_weak_imports: bool,
    /// `-no_inits`: a static initializer is an error.
    pub no_inits: bool,
    /// Convert constructor pointers to header-relative 32-bit offsets.
    pub init_offsets: bool,
    /// `-max_default_common_align`, as a power of two: the most a common
    /// symbol without an alignment of its own is aligned to its size.
    pub max_default_common_align: Option<u8>,
    /// What to warn of about options accepted without their effect.
    pub warnings: Vec<String>,
    /// ld.lld's LTO options and ld64's LTO cache pruning, in order: each
    /// as given, with the LLVM gold plugin options it stands for.
    pub lld_lto: Vec<(String, Vec<String>)>,
    /// `--lto-CGO<level>` in an ld64 command line: LTO's code-generation
    /// optimization level.
    pub lto_cgo: Option<u8>,
    /// `-no_implicit_dylibs`: bind a re-exported public library's symbols
    /// to the library re-exporting it, with no load command of its own.
    pub no_implicit_dylibs: bool,
}

/// The inputs an ld64 `-filelist path[,dirname]` names: one path per line,
/// each under `dirname` if one is given. SwiftPM and Xcode pass every
/// object this way.
pub enum FilelistPath {
    Text(String),
    Native(PathBuf),
}

pub fn read_filelist(spec: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for_filelist(spec, |path| {
        paths.push(match path {
            FilelistPath::Text(path) => path.into(),
            FilelistPath::Native(path) => path,
        })
    })?;
    Ok(paths)
}

pub fn for_filelist(spec: &str, mut push: impl FnMut(FilelistPath)) -> std::io::Result<()> {
    // ld64 tries the literal path first, then treats the last comma as the
    // optional directory separator. A file list's own path may contain commas.
    let (file, directory) = match std::fs::File::open(spec) {
        Ok(file) => (file, None),
        Err(error) => match spec.rsplit_once(',') {
            Some((path, directory)) => (std::fs::File::open(path)?, Some(directory.trim_end_matches('/'))),
            None => return Err(error),
        },
    };
    use std::io::Read;
    let mut bytes = Vec::new();
    let mut file = file;
    file.read_to_end(&mut bytes)?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        for line in text.lines() {
            let line = line.trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            push(FilelistPath::Text(match directory {
                Some(directory) if !line.starts_with('/') => format!("{directory}/{line}"),
                _ => line.to_owned(),
            }));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        for line in bytes.split(|byte| *byte == b'\n') {
            let padding = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
            let start = line.iter().position(|byte| !padding(byte)).unwrap_or(line.len());
            let line = &line[start..];
            let end = line.iter().rposition(|byte| !padding(byte)).map_or(0, |end| end + 1);
            let line = &line[..end];
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let path = std::path::Path::new(std::ffi::OsStr::from_bytes(line));
            push(FilelistPath::Native(match directory {
                Some(directory) if !path.is_absolute() => {
                    let mut prefixed = std::ffi::OsString::from(directory);
                    prefixed.push("/");
                    prefixed.push(path);
                    prefixed.into()
                }
                _ => path.to_owned(),
            }));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "filelist path is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::read_filelist;

    #[test]
    fn filelist_paths_are_read_in_order_under_an_optional_directory() {
        let directory = std::env::temp_dir().join(format!("bald-filelist-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let list = directory.join("inputs.LinkFileList");
        std::fs::write(&list, "b.o\n/abs/a.o\n\nc.o\n").unwrap();
        let plain = read_filelist(list.to_str().unwrap()).unwrap();
        assert_eq!(plain, ["b.o", "/abs/a.o", "c.o"].map(std::path::PathBuf::from));
        let joined = read_filelist(&format!("{},/objs", list.display())).unwrap();
        assert_eq!(joined, ["/objs/b.o", "/abs/a.o", "/objs/c.o"].map(std::path::PathBuf::from));
        let comma = directory.join("with,comma");
        std::fs::write(&comma, "d.o\n").unwrap();
        assert_eq!(read_filelist(comma.to_str().unwrap()).unwrap(), [std::path::PathBuf::from("d.o")]);
        assert_eq!(
            read_filelist(&format!("{},/objs/", comma.display())).unwrap(),
            [std::path::PathBuf::from("/objs/d.o")]
        );
        #[cfg(unix)]
        {
            std::fs::write(&comma, [0xff]).unwrap();
            assert_eq!(read_filelist(comma.to_str().unwrap()).unwrap()[0].as_os_str().as_encoded_bytes(), &[0xff]);
            assert_eq!(
                read_filelist(&format!("{},/", comma.display())).unwrap()[0].as_os_str().as_encoded_bytes(),
                &[b'/', 0xff]
            );
        }
        std::fs::write(&list, b" \t#comment\r\n \x0b\x0c\n\r a b#c.o \r\n\xc2\xa0unicode.o\xc2\xa0\n\r eof.o\r")
            .unwrap();
        assert_eq!(
            read_filelist(list.to_str().unwrap()).unwrap(),
            ["a b#c.o", "\u{a0}unicode.o\u{a0}", "eof.o"].map(std::path::PathBuf::from)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// How tentative definitions interact with definitions in shared libraries.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Commons {
    #[default]
    IgnoreDylibs,
    UseDylibs,
    Error,
}

impl MachoArgs {
    pub fn uses_macho_options(&self) -> bool {
        self.ld64_syntax || self.output_option.is_some()
    }

    pub fn platform_error(&self, relocatable: bool) -> Option<&'static str> {
        // A partial Mach-O link can infer its target from the object files.
        (!relocatable && !self.has_platform_version()).then_some("must specify -platform_version")
    }

    pub fn selected_platform_error(&self, relocatable: bool) -> Option<&'static str> {
        if self.uses_macho_options() { self.platform_error(relocatable) } else { None }
    }

    pub fn check_undefined_treatment(&self) -> anyhow::Result<()> {
        // A kext's imports resolve against the kernel when kmutil loads it,
        // not against a dylib list, so it links by flat lookup as a bundle
        // with -undefined dynamic_lookup does.
        if !self.flat_namespace && !self.kext
            && let Some(treatment) = self.undefined.flat_only()
        {
            anyhow::bail!("'-undefined {treatment}' only valid with '-flat_namespace'");
        }
        Ok(())
    }

    pub fn created_sections(&self) -> std::borrow::Cow<'_, [(String, String, Vec<u8>)]> {
        if self.empty_sections.is_empty() {
            std::borrow::Cow::Borrowed(&self.sectcreate)
        } else {
            std::borrow::Cow::Owned(
                self.sectcreate
                    .iter()
                    .cloned()
                    .chain(
                        self.empty_sections
                            .iter()
                            .map(|(segment, section)| (segment.clone(), section.clone(), Vec::new())),
                    )
                    .collect(),
            )
        }
    }
}

/// Select a raw order record for the final target, retaining its object
/// qualifier for placement. Symbol-name colons remain part of the record.
fn order_file_record(line: &[u8], arch: TargetArch) -> Option<&[u8]> {
    fn cpu(name: &str) -> Option<&str> {
        match name {
            "arm64" | "arm64e" => Some("arm64"),
            "x86_64" | "x86_64h" => Some("x86_64"),
            "armv7" | "armv7s" | "armv7k" => Some("armv7"),
            "ppc" | "ppc64" | "i386" => Some(name),
            _ => None,
        }
    }
    let mut line = bald_symbol_pattern::bytes::trim_list_space(line);
    if let Some(at) = line.iter().position(|&byte| byte == b':')
        && let Ok(prefix) = std::str::from_utf8(&line[..at])
        && cpu(prefix).is_some()
    {
        if arch.family().name() != prefix {
            return None;
        }
        line = &line[at + 1..];
    }
    (!line.is_empty()).then_some(line)
}

/// Extract only the spelling for API callers; production ranking retains its
/// object constraint in `order_for_arch`.
pub fn order_file_symbol(line: &[u8], arch: TargetArch) -> Option<&[u8]> {
    let mut line = order_file_record(line, arch)?;
    for end in [b".o:".as_slice(), b".o):".as_slice()] {
        if let Some(at) = line.windows(end.len()).position(|part| part == end) {
            line = &line[at + end.len()..];
            break;
        }
    }
    let symbol = bald_symbol_pattern::bytes::trim_list_space(line);
    (!symbol.is_empty()).then_some(symbol)
}

impl MachoArgs {
    pub fn order_for_arch(&self, arch: TargetArch) -> Option<Vec<BytePattern>> {
        self.order_file.as_ref().map(|lines| {
            lines
                .iter()
                .filter_map(|line| {
                    order_file_record(line.as_bytes(), arch).map(|record| BytePattern::new(record.to_vec()))
                })
                .collect()
        })
    }
    /// Retained snapshots currently encode symbol spellings as UTF-8.
    pub fn byte_policies_fit_snapshot(&self) -> bool {
        self.exported_symbols
            .iter()
            .flatten()
            .chain(self.unexported_symbols.iter().flatten())
            .chain(self.reexported_symbols.iter().flatten())
            .all(|name| std::str::from_utf8(name.as_bytes()).is_ok())
    }
}

impl MachoArgs {
    pub fn finish_syslibroots(&mut self) {
        if self.syslibroot.last().is_some_and(|root| root == std::path::Path::new("/")) {
            self.syslibroot.clear();
        }
        if self.platform.source == PlatformSource::Legacy
            && self.platform.sdk_version.is_none()
            && self.platform.version.0 != 6
            && let Some(version) = self.syslibroot.first().and_then(|root| sdk_from_root(root))
        {
            self.platform.version.2 = version;
        }
    }
    pub fn export_patterns(&self) -> impl Iterator<Item = &BytePattern> {
        self.exported_symbols.iter().flatten().chain(self.reexported_symbols.iter().flatten())
    }
}

impl MachoArgs {
    pub fn literal_export_names(&self) -> impl Iterator<Item = &[u8]> {
        self.exported_symbols
            .iter()
            .flatten()
            .map(BytePattern::as_bytes)
            .filter(|name| !name.iter().any(|byte| b"*?[".contains(byte)))
    }
}

impl MachoArgs {
    /// Do not silently drop final-image transformations from an MH_OBJECT.
    pub fn validate_partial_options(&self) -> Result<(), String> {
        if !self.aliases.is_empty()
            || !self.sectcreate.is_empty()
            || !self.empty_sections.is_empty()
            || self.order_file.is_some()
            || !self.section_renames.is_empty()
            || !self.segment_renames.is_empty()
        {
            return Err("Mach-O -r does not support aliases, created sections, ordering or renames".into());
        }
        Ok(())
    }
}

impl MachoArgs {
    pub fn has_platform_version(&self) -> bool {
        self.platform.source != PlatformSource::Default
    }
    pub fn set_legacy_version(&mut self, platform: u32, minos: u32) -> anyhow::Result<()> {
        if self.platform.source != PlatformSource::Explicit {
            let sdk = self.platform.sdk_version.unwrap_or(minos);
            self.set_platform_version((platform, minos, sdk))?;
            self.platform.source = PlatformSource::Legacy;
        }
        Ok(())
    }
    /// The last value per platform wins; zippered output has one macOS primary.
    pub fn set_platform_version(&mut self, version: (u32, u32, u32)) -> anyhow::Result<()> {
        if !self.has_platform_version() || self.platform.version.0 == version.0 {
            self.platform.version = version;
        } else if self.platform.variant.is_some_and(|old| old.0 == version.0) {
            self.platform.variant = Some(version);
        } else if self.platform.variant.is_none() && matches!((self.platform.version.0, version.0), (1, 6) | (6, 1)) {
            if version.0 == 1 {
                self.platform.variant = Some(self.platform.version);
                self.platform.version = version;
            } else {
                self.platform.variant = Some(version);
            }
        } else {
            anyhow::bail!("zippered outputs are supported only for macos and mac-catalyst");
        }
        if self.platform.variant.is_some() && self.platform.sdk_version.is_some() {
            anyhow::bail!("-sdk_version may not be used for zippered binaries");
        }
        self.platform.source = PlatformSource::Explicit;
        Ok(())
    }
}

fn sdk_from_root(root: &std::path::Path) -> Option<u32> {
    let name = root.file_name()?.to_str()?.strip_suffix(".sdk")?;
    let name = name.strip_suffix(".Internal").unwrap_or(name);
    let version = [
        "MacOSX",
        "iPhoneOS",
        "iPhoneSimulator",
        "AppleTVOS",
        "AppleTVSimulator",
        "WatchOS",
        "WatchSimulator",
        "XROS",
        "XRSimulator",
        "DriverKit",
        "BridgeOS",
        "bridgeOS",
    ]
    .iter()
    .find_map(|platform| name.strip_prefix(platform))?;
    if !version.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.') {
        return None;
    }
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u32>().ok().filter(|&n| n <= 0xffff)?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok().filter(|&n| n <= 0xff)?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok().filter(|&n| n <= 0xff)?;
    parts.next().is_none().then_some((major << 16) | (minor << 8) | patch)
}

/// `-arch`: the slice of universal inputs to link, and the output's CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    Arm64,
    Arm64e,
    X86_64,
    X86_64h,
    Armv7,
    Armv7s,
    Armv7k,
}

impl TargetArch {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "arm64" => Self::Arm64,
            "arm64e" => Self::Arm64e,
            "x86_64" => Self::X86_64,
            "x86_64h" => Self::X86_64h,
            "armv7" => Self::Armv7,
            "armv7s" => Self::Armv7s,
            "armv7k" => Self::Armv7k,
            _ => return None,
        })
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Arm64e => "arm64e",
            Self::X86_64 => "x86_64",
            Self::X86_64h => "x86_64h",
            Self::Armv7 => "armv7",
            Self::Armv7s => "armv7s",
            Self::Armv7k => "armv7k",
        }
    }
    /// The architecture without its CPU subtype: `arm64`, `x86_64` or `armv7`.
    pub const fn family(self) -> Self {
        match self {
            Self::Arm64 | Self::Arm64e => Self::Arm64,
            Self::X86_64 | Self::X86_64h => Self::X86_64,
            Self::Armv7 | Self::Armv7s | Self::Armv7k => Self::Armv7,
        }
    }
    pub const fn is_arm64(self) -> bool {
        matches!(self.family(), Self::Arm64)
    }
    /// Whether this is a 32-bit ARM target.
    pub const fn is_armv7(self) -> bool {
        matches!(self.family(), Self::Armv7)
    }
    /// The cputype/cpusubtype pair naming this arch in a Mach-O header.
    pub const fn macho(self) -> (i32, i32) {
        match self {
            Self::Arm64 => (bald_macho_types::CPU_TYPE_ARM64, bald_macho_types::CPU_SUBTYPE_ARM64_ALL),
            Self::Arm64e => (bald_macho_types::CPU_TYPE_ARM64, bald_macho_types::CPU_SUBTYPE_ARM64E),
            Self::X86_64 => (bald_macho_types::CPU_TYPE_X86_64, bald_macho_types::CPU_SUBTYPE_X86_64_ALL),
            Self::X86_64h => (bald_macho_types::CPU_TYPE_X86_64, bald_macho_types::CPU_SUBTYPE_X86_64_H),
            Self::Armv7 => (bald_macho_types::CPU_TYPE_ARM, bald_macho_types::CPU_SUBTYPE_ARM_V7),
            Self::Armv7s => (bald_macho_types::CPU_TYPE_ARM, bald_macho_types::CPU_SUBTYPE_ARM_V7S),
            Self::Armv7k => (bald_macho_types::CPU_TYPE_ARM, bald_macho_types::CPU_SUBTYPE_ARM_V7K),
        }
    }
    /// The arch a header's cputype/cpusubtype names, if a known one.
    pub fn from_macho(cputype: i32, cpusubtype: i32) -> Option<Self> {
        let subtype = cpusubtype & 0x00ff_ffff;
        Some(match (cputype, subtype) {
            (bald_macho_types::CPU_TYPE_ARM64, bald_macho_types::CPU_SUBTYPE_ARM64E) => Self::Arm64e,
            (bald_macho_types::CPU_TYPE_ARM64, _) => Self::Arm64,
            (bald_macho_types::CPU_TYPE_X86_64, bald_macho_types::CPU_SUBTYPE_X86_64_H) => Self::X86_64h,
            (bald_macho_types::CPU_TYPE_X86_64, _) => Self::X86_64,
            (bald_macho_types::CPU_TYPE_ARM, bald_macho_types::CPU_SUBTYPE_ARM_V7S) => Self::Armv7s,
            (bald_macho_types::CPU_TYPE_ARM, bald_macho_types::CPU_SUBTYPE_ARM_V7K) => Self::Armv7k,
            (bald_macho_types::CPU_TYPE_ARM, _) => Self::Armv7,
            _ => return None,
        })
    }
}

impl std::fmt::Display for TargetArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
