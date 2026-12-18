#[cfg(unix)]
use anyhow::Context as _;
use anyhow::{Result, bail};
use bald_args_diagnostics::Diagnostics;
use bald_args_macho::MachoArgs;
use bald_macho_core::{Arch, DylibUse, OutputKind};
use bald_symbol_pattern::bytes::{BytePattern, PatternSet};
use std::path::{Path, PathBuf};

/// Select order-file entries after input inference and `-arch` overrides settle.
pub fn order_file(options: &MachoArgs, cputype: i32) -> Option<Vec<BytePattern>> {
    use bald_args_macho::TargetArch;
    let arch = TargetArch::from_macho(cputype, 0)?;
    options.order_for_arch(arch)
}

pub fn common_roots<'a>(
    treatment: bald_args_macho::Commons,
    objects: &'a [bald_macho_input::MachoObject<'_>],
) -> impl Iterator<Item = &'a [u8]> {
    objects.iter().take(if treatment == bald_args_macho::Commons::IgnoreDylibs { 0 } else { objects.len() }).flat_map(
        move |object| {
            object
                .symbols
                .iter()
                .filter(move |s| treatment != bald_args_macho::Commons::IgnoreDylibs && s.is_common())
                .map(|s| object.sym_name(s))
        },
    )
}

pub fn commons<'a>(
    treatment: bald_args_macho::Commons,
    objects: &mut [bald_macho_input::MachoObject<'_>],
    exports: impl Iterator<Item = &'a [u8]>,
) -> Result<()> {
    if treatment == bald_args_macho::Commons::IgnoreDylibs {
        return Ok(());
    }
    let exports: std::collections::HashSet<_> = exports.collect();
    let defined: std::collections::HashSet<Vec<u8>> = objects
        .iter()
        .flat_map(|o| {
            o.symbols
                .iter()
                .filter(|s| s.is_ext() && (s.is_defined_sect() || s.is_absolute()))
                .map(|s| o.sym_name(s).to_vec())
        })
        .collect();
    for object in objects {
        for i in 0..object.symbols.len() {
            let symbol = &object.symbols[i];
            if !symbol.is_common() {
                continue;
            }
            let name = object.sym_name(symbol);
            if !exports.contains(name) || defined.contains(name) {
                continue;
            }
            if treatment == bald_args_macho::Commons::Error {
                bail!("{}: common symbol {} is also defined in a dylib", object.name, String::from_utf8_lossy(name));
            }
            object.symbols[i].n_value = 0;
            object.symbols[i].n_desc &= !0x0f00;
        }
    }
    Ok(())
}

/// Check after parsing every option: either namespace spelling may follow
/// `-undefined`, and a later treatment replaces an earlier one.
pub fn validate_namespace(args: &MachoArgs, shared: bool) -> Result<()> {
    args.check_undefined_treatment()?;
    if (!shared || args.bundle) && (args.current_version.is_some() || args.compatibility_version.is_some()) {
        bail!("-current_version and -compatibility_version require -dylib");
    }
    // As in ld64.lld, an empty unexported list (say, of comments only) may
    // accompany exported symbols; an empty exported list still conflicts.
    if args.exported_symbols.is_some() && args.unexported_symbols.as_ref().is_some_and(|list| !list.is_empty()) {
        bail!("cannot use both exported and unexported symbol lists");
    }
    Ok(())
}

mod renames;

pub fn validate_renames(args: &MachoArgs, diagnostics: &Diagnostics) -> Result<()> {
    use bald_args_diagnostics::input_errors::{self, Terminal};
    if args.section_renames.is_empty() && args.segment_renames.is_empty() {
        return Ok(());
    }
    let errors = renames::invalid_names(args).map(Err::<(), _>);
    match input_errors::finish(errors, diagnostics.error_limit(), |name| {
        diagnostics.input_error(format_args!("invalid name for segment or section: {name}"));
    }) {
        None => Ok(()),
        Some(Terminal::Error(name)) => bail!("invalid name for segment or section: {name}"),
        Some(Terminal::LimitAfter(_)) => bail!(input_errors::LIMIT_REACHED),
    }
}

/// Report option warnings on full links; retained links replay their diagnostics.
/// They come before loading inputs, as ld64.lld reports them while parsing, so
/// a link that later fails, or that only emits LTO output, still shows them.
pub fn warn_ignored_options(diagnostics: &Diagnostics, args: &MachoArgs, shared: bool) {
    for warning in &args.warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    if args.dead_strippable_dylib && (!shared || args.bundle) {
        diagnostics.warn(format_args!("-mark_dead_strippable_dylib: ignored, only has effect with -dylib"));
    }
    if !args.why_live.is_empty() && !args.dead_strip {
        diagnostics.warn(format_args!("-why_live has no effect without -dead_strip, ignoring"));
    }
    // Only LC_MAIN carries a stack size; a static image starts from a
    // thread state and keeps the default stack.
    if args.stack_size.is_some() && args.static_executable {
        diagnostics.warn(format_args!("-stack_size: ignored with -static, which keeps the default stack"));
    }
}

pub fn warn_dylibs(diagnostics: &Diagnostics, args: &MachoArgs, dylibs: &[bald_macho_dylib::MachoDylib]) {
    for dylib in dylibs {
        if args.app_extension_safe && dylib.app_extension_unsafe {
            diagnostics.warn(format_args!("using '-application_extension' with unsafe dylib: {}", dylib.install_name));
        }
        for warning in &dylib.warnings {
            diagnostics.warn(format_args!("{warning}"));
        }
    }
}

/// Explicit exports cannot make private-extern definitions visible. A public
/// weak copy can make a private weak copy visible, so merge visibility first.
pub fn warn_hidden_exports(diagnostics: &Diagnostics, args: &MachoArgs, objects: &[bald_macho_input::MachoObject<'_>]) {
    let Some(patterns) = args.exported_symbols.as_deref() else {
        return;
    };
    let patterns = PatternSet::new(patterns);
    let mut definitions = std::collections::BTreeMap::new();
    for object in objects {
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() || !(symbol.is_defined_sect() || symbol.is_absolute()) {
                continue;
            }
            let name = object.sym_name(symbol);
            if !patterns.matches(name) {
                continue;
            }
            let weak = symbol.is_weak_def();
            let private = symbol.is_private_ext();
            let definition = definitions.entry(name).or_insert((weak, private, &object.name));
            if definition.0 {
                if weak {
                    definition.1 &= private;
                } else {
                    *definition = (false, private, &object.name);
                }
            }
        }
    }
    let mut count = 0;
    for (name, (_, private, path)) in definitions {
        if !private {
            continue;
        }
        if count < 3 {
            diagnostics.warn(format_args!(
                "cannot export hidden symbol {}\n>>> defined in {path}",
                String::from_utf8_lossy(name)
            ));
        }
        count += 1;
    }
    if count > 3 {
        diagnostics.warn(format_args!("<... {} more similar warnings...>", count - 3));
    }
}

/// `-rpath`s, each once: dyld rejects an image that repeats one. lld drops
/// the repeats and, unless `--no-warn-duplicate-rpath`, says so.
pub fn rpaths(diagnostics: &Diagnostics, args: &MachoArgs, rpaths: &[String]) -> Vec<Vec<u8>> {
    let mut unique: Vec<Vec<u8>> = Vec::with_capacity(rpaths.len());
    for rpath in rpaths {
        let bytes = bald_input_file_name::decode(rpath);
        if unique.iter().any(|seen| seen.as_slice() == bytes.as_ref()) {
            if !args.no_warn_duplicate_rpath {
                diagnostics.warn(format_args!(
                    "duplicate -rpath '{}' ignored [--warn-duplicate-rpath]",
                    String::from_utf8_lossy(&bytes)
                ));
            }
        } else {
            unique.push(bytes.into_owned());
        }
    }
    unique
}

/// What the options make of this output, once its target is known.
pub struct Ld64 {
    /// `-no_pie` on an x86-64 executable.
    pub no_pie: bool,
    /// LC_SUB_CLIENT and LC_DYLD_ENVIRONMENT, as (cmd, string).
    pub string_commands: Vec<(u32, String)>,
    /// `-image_base` for a dylib or bundle with classic fixups; else 0.
    pub image_base: u64,
}

pub fn apply(
    diagnostics: &Diagnostics,
    args: &MachoArgs,
    kind: OutputKind,
    arch: Option<Arch>,
    soname: Option<&str>,
    missing_autolinks: &[String],
    objects: &[bald_macho_input::MachoObject<'_>],
) -> Result<Ld64> {
    let executable = matches!(kind, OutputKind::Executable);
    // As lld: ld64 ignores -no_pie for arm64, which is always PIE, and a
    // dylib or bundle is position-independent whatever is asked.
    let no_pie = args.no_pie && executable && arch != Some(Arch::Arm64);
    if args.no_pie && executable && arch == Some(Arch::Arm64) {
        diagnostics.warn(format_args!("-no_pie ignored for arm64"));
    }
    if args.preload && args.fixup_chains == Some(true) {
        bail!("-fixup_chains is incompatible with -preload");
    }
    if no_pie && args.fixup_chains == Some(true) {
        bail!("-fixup_chains with -no_pie is not supported by bald: chained fixups need a PIE");
    }
    let image_base = match args.image_base {
        Some(base) => image_base(diagnostics, args, kind, no_pie, arch, base)?,
        None => 0,
    };
    // ld64 checks every loaded object, live or not.
    if args.no_inits
        && let Some(object) = objects.iter().find(|object| has_initializer(object))
    {
        bail!("static initializer found in '{}'", object.name);
    }
    if args.reexported_symbols.is_some() && !matches!(kind, OutputKind::Dylib) {
        bail!("-reexported_symbols_list can only be used when creating a dynamic library");
    }
    if args.warn_dylib_install_name
        && !matches!(kind, OutputKind::Dylib)
        && let Some(name) = soname
    {
        diagnostics.warn(format_args!("-install_name {name}: ignored, only has effect with -dylib"));
    }
    // As lld: the layout plans LC_SUB_FRAMEWORK, and the writer writes it,
    // only for a dylib.
    if args.umbrella.is_some() && !matches!(kind, OutputKind::Dylib) {
        diagnostics.warn(format_args!("-umbrella used, but not creating dylib"));
    }
    if args.strict_auto_link {
        for missing in missing_autolinks {
            diagnostics.warn(format_args!("{missing}"));
        }
    }
    // lld lists a dylib's allowable clients and ignores them elsewhere.
    let clients = (args.allowable_clients.iter())
        .filter(|_| matches!(kind, OutputKind::Dylib))
        .map(|client| (bald_macho_types::LC_SUB_CLIENT, client.clone()));
    let environment = (args.dyld_env.iter()).map(|entry| (bald_macho_types::LC_DYLD_ENVIRONMENT, entry.clone()));
    Ok(Ld64 { no_pie, string_commands: clients.chain(environment).collect(), image_base })
}

/// `-image_base`/`-seg1addr`: where a dylib or bundle prefers to load,
/// rounded up to a page as ld64 rounds it. ld64 drops it, warning, for a
/// PIE executable and for an image dyld loads through chained fixups.
/// A static (or `-no_pie`) executable is laid out at the base, as ld64
/// lays out a kernel image; a PIE executable's base is ignored.
fn image_base(
    diagnostics: &Diagnostics,
    args: &MachoArgs,
    kind: OutputKind,
    no_pie: bool,
    arch: Option<Arch>,
    base: u64,
) -> Result<u64> {
    // A non-PIE image has no chained rebases, whatever the target.
    let chained = !args.preload
        && !no_pie
        && args.fixup_chains.unwrap_or_else(|| {
            arch.is_some_and(|arch| bald_macho_core::chained_fixups_by_default(arch, args.platform.version))
        });
    let executable = matches!(kind, OutputKind::Executable);
    if executable && !no_pie && !args.static_executable {
        diagnostics.warn(format_args!("Linking with PIE, -image_base will be ignored"));
    } else if chained && !args.static_executable {
        diagnostics.warn(format_args!("prefered load addresses (-seg1addr) are disabled with chained fixups"));
    } else {
        let page = arch.map_or(0x4000, Arch::page);
        let aligned = base.checked_next_multiple_of(page).unwrap_or(base);
        if aligned != base {
            diagnostics
                .warn(format_args!("base address {base:#X} is not properly aligned. Changing it to {aligned:#X}"));
        }
        return Ok(aligned);
    }
    Ok(0)
}

/// How the output loads each dylib input (`dylibs`: path, weak), from the
/// options naming inputs by their index in `paths`, then each public
/// library one re-exports (`implicit`: the index of that input). Inputs
/// past the `explicit` ones are auto-linked; so, in effect, are the public
/// libraries, kept only if used, and weak if their re-exporter is, as ld64
/// links them.
pub fn dylib_uses<'p>(
    diagnostics: &Diagnostics,
    args: &MachoArgs,
    kind: OutputKind,
    paths: &[PathBuf],
    dylibs: impl Iterator<Item = (&'p Path, bool)> + Clone,
    (explicit, implicit): (usize, &[usize]),
) -> Result<Vec<DylibUse>> {
    // -needed_*, -reexport_* and -upward_* name inputs; a dylib is each by
    // its path.
    let named = |indices: &[usize]| -> Vec<&Path> {
        (indices.iter()).filter_map(|&index| paths.get(index).map(PathBuf::as_path)).collect()
    };
    let (needed, mut reexported, upward) =
        (named(&args.needed_inputs), named(&args.reexport_inputs), named(&args.upward_inputs));
    let sub_reexports = sub_reexports(args, dylibs.clone().map(|(path, _)| path))?;
    reexported.extend(sub_reexports.iter().map(PathBuf::as_path));
    // ld64 makes an upward link (LC_LOAD_UPWARD_DYLIB) only from a dylib.
    let dylib = matches!(kind, OutputKind::Dylib);
    let mut uses: Vec<DylibUse> = (dylibs.enumerate())
        .map(|(index, (path, weak))| {
            let upward = upward.contains(&path);
            if upward && !dylib {
                diagnostics.warn(format_args!("ignoring upward dylib option for {}", path.display()));
            }
            DylibUse {
                optional: false,
                weak,
                reexport: reexported.contains(&path),
                needed: needed.contains(&path),
                upward: upward && dylib,
                autolinked: index >= explicit,
                reexport_parent: None,
            }
        })
        .collect();
    for &parent in implicit {
        let weak = uses.get(parent).is_some_and(|parent| parent.weak);
        uses.push(DylibUse { weak, autolinked: true, reexport_parent: Some(parent), ..DylibUse::default() });
    }
    Ok(uses)
}

/// The dylib inputs `-sub_library` and `-sub_umbrella` re-export, as lld
/// finds them: the file named `<name>` plus `.dylib` or `.tbd` (a library),
/// or `<name>` or `<name>.tbd` (a framework).
fn sub_reexports<'p>(args: &MachoArgs, dylibs: impl Iterator<Item = &'p Path> + Clone) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for (name, umbrella) in &args.sub_reexports {
        let extensions: &[&str] = if *umbrella { &["", ".tbd"] } else { &["", ".dylib", ".tbd"] };
        let path = dylibs.clone().find(|path| {
            let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
            file.strip_prefix(name.as_str()).is_some_and(|rest| extensions.contains(&rest))
        });
        let Some(path) = path else {
            let option = if *umbrella { "-sub_umbrella" } else { "-sub_library" };
            bail!("{option} {name} does not match a supplied dylib");
        };
        found.push(path.to_path_buf());
    }
    Ok(found)
}

/// Whether pointer-bearing constant data (`__const`, `__cfstring`, the
/// Objective-C lists, ...) goes to __DATA_CONST, which dyld makes read-only
/// once fixups are applied, when neither -data_const nor -no_data_const is
/// given: as ld64.lld decides, from the deployment target, and never for an
/// x86-64 executable built with -no_pie.
pub fn data_const_by_default((platform, minos, _): (u32, u32, u32), no_pie: bool) -> bool {
    let (major, minor) = (minos >> 16, (minos >> 8) & 0xFF);
    let at_least = |want: (u32, u32)| (major, minor) >= want;
    !no_pie
        && match platform {
            // macOS
            1 => at_least((10, 15)),
            // iOS, tvOS, Mac Catalyst and their simulators
            2 | 3 | 6 | 7 | 8 => at_least((13, 0)),
            // watchOS and its simulator
            4 | 9 => at_least((6, 0)),
            // bridgeOS
            5 => at_least((4, 0)),
            _ => true,
        }
}

/// Make definitions from `-hidden-l` archives private to the image.
pub fn hide_archives(objects: &mut [bald_macho_input::MachoObject<'_>], archives: &[std::path::PathBuf]) {
    for archive in archives {
        let prefix = format!("{}(", archive.display());
        for object in objects.iter_mut().filter(|object| object.name.starts_with(&prefix)) {
            for symbol in &mut object.symbols {
                if symbol.is_ext() && (symbol.is_defined_sect() || symbol.is_common() || symbol.is_absolute()) {
                    symbol.n_type |= bald_macho_types::N_PEXT;
                }
            }
        }
    }
}

/// Whether an object has any static initializer, even in discarded sections.
pub fn has_initializer(object: &bald_macho_input::MachoObject<'_>) -> bool {
    object.sections.iter().any(|section| {
        section.flags & bald_macho_types::SECTION_TYPE == bald_macho_types::S_MOD_INIT_FUNC_POINTERS
            && section.size != 0
    })
}

/// ld64's rules for a library that names allowable clients. When it also
/// names a parent umbrella, that umbrella (whose install path's leaf names
/// it) and its siblings (`-umbrella` names it) may link it. Otherwise one of
/// its clients must start with `-client_name`, or else with the name the
/// install path's leaf gives: `.../libFoo_debug.A.dylib` and `Foo.framework/Foo`
/// give `Foo`. A library naming only an umbrella stays linkable, as in LLD.
pub fn validate_clients(args: &MachoArgs, install: &str, dylibs: &[bald_macho_dylib::MachoDylib]) -> Result<()> {
    let leaf = install.rsplit_once('/').map_or(install, |(_, leaf)| leaf);
    let inferred = leaf.strip_prefix("lib").unwrap_or(leaf).split(['.', '_']).next().unwrap_or("");
    let client = args.client_name.as_deref().unwrap_or(inferred);
    for dylib in dylibs {
        if dylib.allowable_clients.is_empty() {
            continue;
        }
        if let Some(umbrella) = &dylib.parent_umbrella
            && install.contains('/')
            && (*umbrella == inferred || args.umbrella.as_ref() == Some(umbrella))
        {
            continue;
        }
        if !dylib.allowable_clients.iter().any(|allowed| allowed.starts_with(client)) {
            bail!("cannot link directly with '{}' because {client} is not an allowed client", dylib.install_name);
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn ensure_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        std::fs::metadata(path).with_context(|| format!("cannot inspect output permissions for {}", path.display()))?;
    let mut permissions = metadata.permissions();
    // The execute bits a full link gives it, which the umask may limit.
    let execute = bald_output_stage::output_mode(true) & 0o111;
    let mode = permissions.mode();
    if mode & execute != execute {
        permissions.set_mode(mode | execute);
        std::fs::set_permissions(path, permissions)
            .with_context(|| format!("cannot make linked output {} executable", path.display()))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::ensure_executable;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn executable_repair_preserves_other_permission_bits() {
        let path = std::env::temp_dir().join(format!(
            "bald-macho-permissions-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"output").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        ensure_executable(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640 | (bald_output_stage::output_mode(true) & 0o111)
        );
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn executable_repair_reports_missing_output() {
        let path = std::env::temp_dir().join(format!(
            "bald-missing-macho-output-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        assert!(ensure_executable(&path).is_err());
    }
}

/// ld64 refuses an x86_64h (Haswell) object in a plain x86_64 image: the
/// image would run on CPUs without the instructions it uses. Plain x86_64
/// objects may go into an x86_64h image.
pub fn check_x86_64_subtypes(
    objects: &[bald_macho_input::MachoObject<'_>],
    target_cputype: i32,
    output_subtype: Option<i32>,
) -> Result<()> {
    const CAPABILITY_MASK: i32 = 0xff00_0000_u32 as i32;
    let subtype = |value: i32| value & !CAPABILITY_MASK;
    if target_cputype != bald_macho_types::CPU_TYPE_X86_64
        || output_subtype.is_some_and(|output| subtype(output) == bald_macho_types::CPU_SUBTYPE_X86_64_H)
    {
        return Ok(());
    }
    if let Some(object) = objects.iter().find(|object| {
        object.cputype == target_cputype && subtype(object.cpusubtype) == bald_macho_types::CPU_SUBTYPE_X86_64_H
    }) {
        bail!(
            "object file {} was built for different x86_64 sub-type ({}) than link command line ({})",
            object.name,
            bald_macho_types::CPU_SUBTYPE_X86_64_H,
            output_subtype.map_or(3, subtype)
        );
    }
    Ok(())
}
