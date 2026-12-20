//! ld64's command-line options, claimed before the generic parser's
//! prefix rules can misread them: `-bundle_loader` as `-b undle_loader`,
//! `-macos_version_min` as an `-m` emulation, `-oso_prefix` as `-o`.

use bald_error::implementation::{anyhow_context as context_error_literal, anyhow_context_message as context_error};
pub mod dylib_versions;
mod more;
mod operands;

use anyhow::{Result, bail};
use bald_args_macho::{MachoArgs, UndefinedTreatment};
use bald_args_state::{CommonState, ElfLinkState};
use bald_args_values::{fnv1a, parse_deployment_version, parse_macho_platform, parse_prot};
use bald_driver_options::macho_arity as arity;
use bald_error::implementation::io_context_message as io_msg;
use operands::required_operands;
use std::path::PathBuf;

pub struct State<'state, 'arg> {
    pub common: &'state mut CommonState<'arg>,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
}

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(arg: &str, argv: &mut I, mut state: State<'_, '_>) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "-help" if state.macho.uses_macho_options() => {
            state.common.deferred_print = Some(bald_args_state::PrintRequest::Help);
        }
        "--call-graph-profile-sort" if state.macho.ld64_syntax => state.macho.no_call_graph_profile_sort = false,
        "--no-call-graph-profile-sort" if state.macho.ld64_syntax => state.macho.no_call_graph_profile_sort = true,
        // Mach-O flags beginning with `-m` must be claimed here, ahead of
        // the generic `-m<emulation>` prefix rule.
        // Obsolete: ld64 reads and ignores the treatment.
        "-multiply_defined" | "-multiply_defined_unused" => drop(next(arg)?),
        // The alignment a common symbol without one of its own gets: its
        // size's, up to this (hexadecimal, a power of two up to 0x8000).
        "-max_default_common_align" => {
            let value = next(arg)?;
            let digits = (value.strip_prefix("0x").or(value.strip_prefix("0X"))).unwrap_or(value);
            let align = u64::from_str_radix(digits, 16).ok().filter(|&align| align <= 0x8000).ok_or_else(|| {
                anyhow::anyhow!(
                    "-max_default_common_align {value}: expected a hexadecimal number \
                         up to 0x8000"
                )
            })?;
            if align == 0 {
                (state.macho.warnings).push("zero is not a valid -max_default_common_align".into());
            } else if !align.is_power_of_two() {
                let used = 1u64 << align.max(1).trailing_zeros();
                state.macho.warnings.push(format!(
                    "alignment for -max_default_common_align is not a power of two, using \
                     {used:#x}"
                ));
            }
            state.macho.max_default_common_align = Some(align.max(1).trailing_zeros() as u8);
        }
        // ld64 spells the link map `-map <file>`; GNU spells it `-Map`.
        "-map" => state.common.args.map_file = bald_driver_options::report_path(next(arg)?),
        // ld64 replaces the current output kind with these options.
        "-dylib" | "--dylib" | "-bundle" | "-execute" => {
            state.macho.output_option = Some(match arg {
                "-bundle" => "-bundle",
                "-execute" => "-execute",
                "--dylib" => "--dylib",
                _ => "-dylib",
            });
            state.common.mode.set_macho_output(arg != "-execute");
            state.macho.bundle = arg == "-bundle";
            state.macho.kext = false;
            state.macho.static_executable &= arg == "-execute";
        }
        // A kext loads into the kernel (kmutil), not a process: laid out
        // like a bundle, its filetype is MH_KEXT_BUNDLE.
        "-kext" => {
            state.macho.kext = true;
            state.macho.bundle = true;
            state.macho.output_option = Some("-kext");
            state.common.mode.set_macho_output(true);
            state.macho.static_executable = false;
        }
        "-install_name" | "--install_name" | "-dylib_install_name" | "-dylinker_install_name" => {
            state.common.args.soname = Some(next(arg)?.to_string())
        }
        // Select the Mach-O target and the slice of universal inputs.
        "-arch" => {
            let arch = next(arg)?;
            let Some(arch) = bald_args_macho::TargetArch::parse(arch) else {
                bail!("missing or unsupported -arch {arch}");
            };
            state.macho.arch = Some(arch);
            state.macho.ld64_syntax = true;
        }
        "-platform_version" => {
            state.macho.ld64_syntax = true;
            // clang's Mach-O driver passes: -platform_version <plat> <min> <sdk>
            let platform = parse_macho_platform(next(arg)?)?;
            let minos = parse_deployment_version(next(arg)?)
                .map_err(|e| context_error_literal(e, "-platform_version minimum"))?;
            let sdk =
                parse_deployment_version(next(arg)?).map_err(|e| context_error_literal(e, "-platform_version SDK"))?;
            state.macho.set_platform_version((platform, minos, sdk))?;
        }
        "-soname" | "-h" | "--soname" => state.common.args.soname = Some(next(arg)?.to_string()),
        "-E" | "--export-dynamic" | "-export-dynamic" => state.elf_link.args.export_dynamic = true,
        "--no-export-dynamic" => state.elf_link.args.export_dynamic = false,
        "-syslibroot" => state.macho.syslibroot.push(PathBuf::from(next("-syslibroot")?)),
        "-objc_stubs_small" => state.macho.objc_stubs_small = true,
        "-objc_stubs_fast" => state.macho.objc_stubs_small = false,
        "-dead_strip" => state.macho.dead_strip = true,
        "-demangle" => state.macho.demangle = true,
        "-keep_private_externs" => state.macho.keep_private_externs = true,
        // Driver defaults that bald already follows. Imports are bound at
        // load time, none lazily.
        "-dynamic" | "-no_dead_strip_inits_and_terms" | "-bind_at_load" => {}
        // How a common symbol meets a dylib's definition: the object's
        // common is used, as ld64's default (`ignore_dylibs`) has it.
        "-commons" => {
            state.macho.commons = match next(arg)? {
                "ignore_dylibs" => bald_args_macho::Commons::IgnoreDylibs,
                "use_dylibs" => bald_args_macho::Commons::UseDylibs,
                "error" => bald_args_macho::Commons::Error,
                other => bail!("-commons: unknown treatment {other}"),
            }
        }
        // ld64 deduplicates identical unobservable functions at -O1 and
        // above; clang passes -no_deduplicate at -O0.
        "-no_deduplicate" | "--icf=none" => {
            if arg == "--icf=none" {
                state.macho.warnings.retain(|warning| !warning.starts_with(more::UNKNOWN_ICF));
            }
            state.macho.deduplicate = Some(false);
            state.common.icf = bald_args_state::IcfRequest::Mode(bald_args_common::IcfArg::None);
        }
        "-deduplicate" => state.macho.deduplicate = Some(true),
        s if s.len() == 3 && s.starts_with("-O") && s.as_bytes()[2].is_ascii_digit() => {
            state.macho.optimize = s.as_bytes()[2] - b'0';
        }
        // The library resolver already searches all file types per directory.
        "-search_paths_first" => state.macho.search_dylibs_first = false,
        // Room reserved after the load commands, so install_name_tool can
        // rewrite an install name to a longer path in place.
        "-headerpad" => state.macho.headerpad = Some(hex_size(arg, next(arg)?)?),
        "-headerpad_max_install_names" => state.macho.headerpad_max = true,
        // ld64.lld consumes this compatibility argument without loading it.
        "-lto_library" => {
            next(arg)?;
        }
        "-object_path_lto" => state.macho.object_path_lto = Some(PathBuf::from(next(arg)?)),
        "-add_ast_path" => state.macho.ast_paths.push(next(arg)?.to_string()),
        "-dylib_file" => {
            let value = next(arg)?;
            let (install, path) = value
                .split_once(':')
                .filter(|(install, path)| !install.is_empty() && !path.is_empty())
                .ok_or_else(|| anyhow::anyhow!("-dylib_file requires install_name:path"))?;
            state.macho.dylib_files.push((install.to_string(), PathBuf::from(path)));
        }
        "-cache_path_lto" => state.macho.lto_cache = Some(PathBuf::from(next(arg)?)),
        "-final_output" => state.macho.final_output = Some(next(arg)?.to_owned()),
        // Diagnostics: these ask the linker to report more, not to build
        // anything different. -arch_multiple only prefixes diagnostics with
        // the architecture.
        "-arch_multiple" => {}
        "-warn_duplicate_libraries" => state.macho.warn_duplicate_libraries = true,
        "-no_warn_duplicate_libraries" => state.macho.warn_duplicate_libraries = false,
        "-warn_unused_dylibs" => state.macho.warn_unused_dylibs = true,
        "-no_warn_unused_dylibs" => state.macho.warn_unused_dylibs = false,
        "-print_statistics" => state.common.args.stats = true,
        // Namespace and undefined-symbol treatment are independent. The
        // last namespace option wins without changing the error policy.
        "-twolevel_namespace" => state.macho.flat_namespace = false,
        "-flat_namespace" => state.macho.flat_namespace = true,
        // `-undefined`: `error` (the default), `dynamic_lookup` (bind at runtime
        // by flat lookup, as Python C extensions are linked), or
        // `suppress`/`warning`, both "do not fail", which ld64 accepts only with
        // -flat_namespace.
        "-undefined" | "--undefined-treatment" => match next(arg)? {
            "error" => state.macho.undefined = UndefinedTreatment::Error,
            "dynamic_lookup" => state.macho.undefined = UndefinedTreatment::DynamicLookup,
            "suppress" => state.macho.undefined = UndefinedTreatment::Suppress,
            "warning" => state.macho.undefined = UndefinedTreatment::Warning,
            other => {
                // ld64.lld falls back to the default rather than keep an earlier treatment.
                state.macho.warnings.push(format!("unknown -undefined TREATMENT '{other}', defaulting to 'error'"));
                state.macho.undefined = UndefinedTreatment::Error;
            }
        },
        "-no_exported_symbols" => {
            if state.macho.exported_symbols.as_ref().is_some_and(|names| !names.is_empty()) {
                bail!("cannot use both -exported_symbol* and -no_exported_symbols");
            }
            state.macho.no_exported_symbols = true;
            state.macho.exported_symbols.get_or_insert_default();
        }
        // Xcode passes -dependency_info on every link and reads the file
        // back to decide what to rebuild. See `write_dependency_info`.
        "-dependency_info" => state.macho.dependency_info = bald_driver_options::report_path(next(arg)?),
        // -sectalign <segment> <section> <alignment>: raise a section's
        // alignment, hexadecimal with or without 0x, as ld64 and ld64.lld
        // read it (`1000` is 4096).
        "-sectalign" => {
            let [seg, sect, v] = required_operands::<{ arity::SECTALIGN }>(argv, arg)?;
            let n = hex_size(arg, v)?;
            if n > u64::from(u32::MAX) {
                bail!("-sectalign {seg},{sect}: alignment {v} exceeds 32 bits");
            }
            if n == 0 || !n.is_power_of_two() {
                bail!("-sectalign {seg},{sect}: alignment {v} is not a power of two");
            }
            state.macho.sectalign.push((seg.to_owned(), sect.to_owned(), n.trailing_zeros()));
        }
        "-segment_order" => {
            let value = next(arg)?;
            let mut names = Vec::new();
            for name in value.split(':') {
                if name.is_empty() || names.iter().any(|existing| existing == name) {
                    bail!("-segment_order: empty or duplicate segment name in '{value}'");
                }
                names.push(name.to_owned());
            }
            state.macho.segment_order = names;
        }
        "-segalign" => {
            let value = next(arg)?;
            let alignment = hex_size(arg, value)?;
            if !alignment.is_power_of_two() {
                bail!("-segalign: alignment {value} is not a power of two");
            }
            state.macho.segalign = Some(alignment);
        }
        // -segaddr <segment> <address>: place a segment at a fixed address,
        // as ld64 does for a kernel's __HIB and __TEXT.
        "-segaddr" => {
            let [seg, v] = required_operands::<{ arity::SEGADDR }>(argv, arg)?;
            state.macho.segaddr.push((seg.to_owned(), hex_size(arg, v)?));
        }
        // -alias <symbol> <alias>: a second external name for the same
        // address.
        "-alias" => {
            let [real, alias] = required_operands::<{ arity::ALIAS }>(argv, arg)?;
            state.macho.aliases.push((real.to_owned(), alias.to_owned()));
        }
        // The same pairs from a file, one `<symbol> <alias>` per line.
        "-alias_list" => {
            for line in read_name_list(state.common, arg, next(arg)?)? {
                let mut fields = line.split_whitespace();
                let (Some(real), Some(alias), None) = (fields.next(), fields.next(), fields.next()) else {
                    bail!("-alias_list: expected `<symbol> <alias>`, got `{line}`");
                };
                state.macho.aliases.push((real.to_string(), alias.to_string()));
            }
        }
        // -segprot <segment> <maxprot> <initprot>: override a segment's
        // protections, each spelled with lowercase "rwx" and optional dashes.
        "-segprot" => {
            let seg = next(arg)?.to_string();
            let mx = parse_prot(next(arg)?)?;
            let ip = parse_prot(next(arg)?)?;
            if seg == "__LINKEDIT" {
                bail!("-segprot cannot be used to change __LINKEDIT's protections");
            }
            if ip & !mx != 0 {
                bail!("-segprot: init must not be more permissive than max");
            }
            state.macho.segprot.push((seg, mx, ip));
        }
        // -sectcreate <segment> <section> <file>: put a file's bytes in the
        // output as a section of their own (e.g. __TEXT,__info_plist).
        "-sectcreate" | "-segcreate" => {
            let seg = next(arg)?.to_string();
            // The linker writes these segments itself: a section in either
            // would give the image two of one name, or map __PAGEZERO.
            if matches!(seg.as_str(), "__LINKEDIT" | "__PAGEZERO") {
                bail!("{arg}: cannot add a section to {seg}");
            }
            let sect = next(arg)?.to_string();
            let path = PathBuf::from(next(arg)?);
            // Hash exactly the snapshot the backend emits. Reopening the
            // file there could cache output made from a different version.
            let bytes =
                std::fs::read(&path).map_err(|error| io_msg(error, format!("cannot read {arg} {}", path.display())))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(15) ^ bald_args_values::content_hash(&bytes);
            state.macho.sectcreate_paths.push(path.clone());
            state.common.args.aux_files.push(path);
            state.macho.sectcreate.push((seg, sect, bytes));
        }
        "-exported_symbols_list" => {
            let names = read_pattern_list::<9>(state.common, arg, next(arg)?)?;
            if state.macho.no_exported_symbols && !names.is_empty() {
                bail!("cannot use both -exported_symbol* and -no_exported_symbols");
            }
            state.macho.exported_symbols.get_or_insert_default().extend(names);
        }
        // The names that must not be external.
        "-unexported_symbols_list" => {
            let names = read_pattern_list::<11>(state.common, arg, next(arg)?)?;
            state.macho.unexported_symbols.get_or_insert_default().extend(names);
        }
        // Symbol layout order. Each line names a symbol, optionally prefixed
        // with an architecture and/or the object it came from
        // (`arm64:foo.o:_main`); bald keys on the symbol alone.
        "-order_file" => state.common.orders.macho_order(next(arg)?),
        "-no_fixup_chains" => state.macho.fixup_chains = Some(false),
        "-fixup_chains" => state.macho.fixup_chains = Some(true),
        "-threaded_starts_section" => state.macho.threaded_starts_section = true,
        "-ignore_optimization_hints" => state.macho.ignore_optimization_hints = true,
        "-rpath" | "--rpath" => state.common.args.rpath.push(next(arg)?.to_string()),
        // One name at a time, the same lists as the `_list` files.
        "-exported_symbol" => {
            let name = next(arg)?;
            if state.macho.no_exported_symbols {
                bail!("cannot use both -exported_symbol* and -no_exported_symbols");
            }
            (state.macho.exported_symbols.get_or_insert_default()).push(parse_pattern(name.as_bytes().to_vec())?)
        }
        "-unexported_symbol" => (state.macho.unexported_symbols.get_or_insert_default())
            .push(parse_pattern(next(arg)?.as_bytes().to_vec())?),
        // The pre-LC_BUILD_VERSION spellings of the deployment target,
        // which clang's Darwin driver passes when it does not know the
        // linker takes -platform_version, as on non-Apple hosts. With no
        // -sdk_version given, ld64 records the minimum as the SDK too.
        s if version_min_platform(s).is_some() => {
            state.macho.ld64_syntax = true;
            let platform = version_min_platform(s).unwrap_or(1);
            let minos = parse_deployment_version(next(arg)?).map_err(|e| context_error(e, arg.to_owned()))?;
            state.macho.set_legacy_version(platform, minos)?;
        }
        // ld64 ignores -sdk_version beside -platform_version, which names
        // the SDK itself.
        "-sdk_version" => {
            let sdk = parse_deployment_version(next(arg)?).map_err(|e| context_error(e, arg.to_owned()))?;
            if state.macho.platform.variant.is_some() {
                bail!("-sdk_version may not be used for zippered binaries");
            }
            state.macho.platform.sdk_version = Some(sdk);
            if state.macho.platform.source != bald_args_macho::PlatformSource::Explicit {
                state.macho.platform.version.2 = sdk;
            }
        }
        // Only version 2 exists on 64-bit targets; nothing to choose.
        "-objc_abi_version" => {
            let version = next(arg)?;
            if version != "2" {
                bail!("-objc_abi_version {version}: only version 2 exists for 64-bit targets");
            }
        }
        "-fatal_warnings" => state.common.args.fatal_warnings = true,
        "-stats" => state.common.args.stats = true,
        "-thread_count" => {
            let value = next(arg)?;
            match value.parse::<usize>() {
                Ok(count) if count > 0 => state.common.threads = bald_args_threads::Threads::count(count),
                _ => bail!("-thread_count: expected a positive count, got {value}"),
            }
        }
        "-adhoc_codesign" => state.macho.no_adhoc_codesign = Some(false),
        "-no_adhoc_codesign" => state.macho.no_adhoc_codesign = Some(true),
        "-pagezero_size" => state.macho.pagezero_size = Some(hex_size(arg, next(arg)?)?),
        // A.B.C.D.E, packed 24.10.10.10.10 bits as LC_SOURCE_VERSION holds it.
        "-add_source_version" => state.macho.source_version_command = Some(true),
        "-no_source_version" => state.macho.source_version_command = Some(false),
        "-version_load_command" => state.macho.version_load_command = true,
        "-source_version" => {
            let value = next(arg)?;
            let parts: Vec<&str> = value.split('.').collect();
            let widths = [24, 10, 10, 10, 10];
            if parts.is_empty() || parts.len() > widths.len() {
                bail!("-source_version {value}: expected A.B.C.D.E");
            }
            let mut packed = 0u64;
            for (index, width) in widths.iter().enumerate() {
                let part = match parts.get(index) {
                    Some(part) => part.parse::<u64>().ok().filter(|&n| n < 1 << width),
                    None => Some(0),
                };
                let part = part
                    .ok_or_else(|| anyhow::anyhow!("-source_version {value}: component {} out of range", index + 1))?;
                packed = packed << width | part;
            }
            state.macho.source_version = packed;
        }
        "-no_compact_unwind" => state.macho.no_compact_unwind = true,
        "-why_live" => state.macho.why_live.push(next(arg)?.to_string()),
        "-application_extension" => state.macho.app_extension_safe = true,
        "-no_application_extension" => state.macho.app_extension_safe = false,
        "-mark_dead_strippable_dylib" => state.macho.dead_strippable_dylib = true,
        "-stack_size" => state.macho.stack_size = Some(hex_size(arg, next(arg)?)?),
        "-umbrella" => state.macho.umbrella = Some(next(arg)?.to_string()),
        "-search_dylibs_first" => state.macho.search_dylibs_first = true,
        "-add_empty_section" => {
            let [segment, section] = required_operands::<{ arity::ADD_EMPTY_SECTION }>(argv, arg)?;
            state.macho.empty_sections.push((segment.to_owned(), section.to_owned()));
        }
        "-oso_prefix" => state.macho.oso_prefix = Some(next(arg)?.to_string()),
        "-no_uuid" => state.macho.no_uuid = true,
        "-U" => state.macho.dynamic_lookup.push(next(arg)?.to_string()),
        "-dead_strip_dylibs" => state.macho.dead_strip_dylibs = true,
        "-bundle_loader" => state.macho.bundle_loader = Some(PathBuf::from(next(arg)?)),
        "-no_function_starts" => state.macho.no_function_starts = Some(true),
        _ => {
            if more::handle(arg, argv, &mut state)? {
                return Ok(true);
            }
            more::reject_misread_prefix(arg, state.macho.ld64_syntax)?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// The `LC_BUILD_VERSION` platform a `-<platform>_version_min` option
/// names, with ld64's older aliases.
fn version_min_platform(option: &str) -> Option<u32> {
    Some(match option {
        "-macos_version_min" | "-macosx_version_min" => 1,
        "-ios_version_min" | "-iphoneos_version_min" => 2,
        "-tvos_version_min" => 3,
        "-watchos_version_min" => 4,
        "-bridgeos_version_min" => 5,
        "-maccatalyst_version_min" | "-iosmac_version_min" | "-uikitformac_version_min" => 6,
        "-ios_simulator_version_min" => 7,
        "-tvos_simulator_version_min" => 8,
        "-watchos_simulator_version_min" => 9,
        "-driverkit_version_min" => 10,
        _ => return None,
    })
}

/// ld64 reads sizes as hexadecimal, with or without an 0x prefix.
fn hex_size(option: &str, value: &str) -> Result<u64> {
    let digits = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).unwrap_or(value);
    // LLD strips the radix prefix before reading these two options as signed
    // 64-bit integers. Preserve their bit patterns for checked layout arithmetic;
    // in particular, negative zero is an ordinary zero-sized request.
    if matches!(option, "-headerpad" | "-pagezero_size") {
        return i64::from_str_radix(digits, 16)
            .ok()
            .filter(|_| !digits.starts_with('+'))
            .map(|size| size as u64)
            .ok_or_else(|| anyhow::anyhow!("{option} {value}: not a hexadecimal size"));
    }
    // Keep -stack_size's existing grammar: LLD does not implement it.
    if option != "-stack_size" && digits.starts_with('+') {
        bail!("{option} {value}: not a hexadecimal size");
    }
    u64::from_str_radix(digits, 16).map_err(|_| anyhow::anyhow!("{option} {value}: not a hexadecimal size"))
}

/// The non-empty, `#`-comment-stripped lines of a symbol list file. Its
/// content is folded into the aux hash so edits relink.
fn read_name_list(common: &mut CommonState<'_>, option: &str, path: &str) -> Result<Vec<String>> {
    common.args.aux_files.push(path.into());
    let text = std::fs::read_to_string(path).map_err(|error| io_msg(error, format!("cannot read {option} {path}")))?;
    common.aux_hash = common.aux_hash.rotate_left(15) ^ fnv1a(text.as_bytes());
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// Only files that contributed to the final order affect the cache key.
pub fn finish_order(common: &mut CommonState<'_>, macho: &mut MachoArgs) -> Result<()> {
    use bald_args_state::ordering::MachOrder;
    for request in common.orders.take_macho() {
        let names = match request {
            MachOrder::Global(path) => read_symbol_list(common, "-order_file", &path, 13)?,
            MachOrder::Section(path) => read_symbol_list(common, "-sectorder", &path, 17)?,
        };
        macho.order_file.get_or_insert_default().extend(names);
    }
    Ok(())
}

fn read_symbol_list(
    common: &mut CommonState<'_>,
    flag: &str,
    file: &str,
    rotate: u32,
) -> Result<Vec<bald_symbol_pattern::bytes::BytePattern>> {
    let path = PathBuf::from(file);
    common.args.aux_files.push(path.clone());
    let bytes = std::fs::read(&path).map_err(|error| io_msg(error, format!("cannot read {flag} {file}")))?;
    common.aux_hash = common.aux_hash.rotate_left(rotate) ^ bald_args_values::content_hash(&bytes);
    Ok(bytes
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let name = line.split(|&b| b == b'#').next().unwrap_or_default();
            let name = bald_symbol_pattern::bytes::trim_list_space(name);
            (!name.is_empty()).then(|| bald_symbol_pattern::bytes::BytePattern::new(name.to_vec()))
        })
        .collect())
}

fn parse_pattern(bytes: Vec<u8>) -> Result<bald_symbol_pattern::bytes::BytePattern> {
    bald_symbol_pattern::bytes::BytePattern::parse(bytes)
        .map_err(|error| anyhow::anyhow!("invalid symbol-name pattern: {error}"))
}

fn read_pattern_list<const ROTATE: u32>(
    common: &mut CommonState<'_>,
    flag: &str,
    file: &str,
) -> Result<Vec<bald_symbol_pattern::bytes::BytePattern>> {
    read_symbol_list(common, flag, file, ROTATE)?.into_iter().map(|name| parse_pattern(name.into_bytes())).collect()
}
