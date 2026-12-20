//! The generic parser's prefix rules misread ld64 options unless they are
//! claimed first: `-oso_prefix` as `-o so_prefix`,
//! `-exported_symbol`'s argument as an input, `-macos_version_min` as an
//! `-m` emulation.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_drivers::{CheckedCommand, command_in, uncached};
use bald_test_support_macho::image::{LC_RPATH, c_str, load_commands, section, segments, symbol_table};
use bald_test_support_macho::macho::{
    Md, Sdk, assert_success, exit_code, exports_text, fixups_text, have_arm64_clang, have_tools, ld64, llvm_tool, nm,
    nm_with, objdump, sym_addr,
};
use bald_test_support_macho::tbd::Tbd;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAIN: &str = "int exported_fn(void) { return 42; }
int helper(void) { return 7; }
int main(void) { return exported_fn() + helper(); }";

/// Load commands and header, as llvm-objdump prints them.
fn private_headers(path: &Path) -> String {
    let output = llvm_tool("llvm-objdump").args(["--macho", "--private-headers"]).arg(path).checked_as("llvm-objdump");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The SDK (or a stand-in, these tests only link) when the tools are here
/// too; a skip notice otherwise.
fn tools_and_sdk() -> Option<(Md, Sdk)> {
    with_sdk(Sdk::or_stand_in)
}

fn with_sdk(sdk: impl FnOnce() -> Sdk) -> Option<(Md, Sdk)> {
    if !have_tools() {
        eprintln!("skipping: no arm64 clang or LLVM tools");
        return None;
    }
    let sdk = sdk();
    Some((Md::new(), sdk))
}

/// `-arch arm64 -syslibroot <sdk> -lSystem`.
fn base(sdk: &Sdk) -> [&str; 5] {
    ["-arch", "arm64", "-syslibroot", &sdk.path, "-lSystem"]
}

/// Link `MAIN` (or a library) with `flags`; None when the tools are missing.
fn link(dylib: bool, flags: &[&str]) -> Option<(Md, PathBuf)> {
    link_with(Sdk::or_stand_in, dylib, flags)
}

/// [`link`] against the SDK `sdk` supplies.
fn link_with(sdk: impl FnOnce() -> Sdk, dylib: bool, flags: &[&str]) -> Option<(Md, PathBuf)> {
    let (t, sdk) = with_sdk(sdk)?;
    let object = if dylib { t.cc("lib.c", "int lib_fn(void) { return 1; }") } else { t.cc("main.c", MAIN) };
    let mut all = base(&sdk).to_vec();
    if dylib {
        all.extend(["-dylib", "-install_name", "/x/libq.dylib"]);
    }
    all.extend(flags);
    let out = t.link_to_ok(if dylib { "libq.dylib" } else { "a.out" }, &[&object], &all);
    Some((t, out))
}

fn header_flags(path: &Path) -> String {
    let headers = private_headers(path);
    headers.lines().skip_while(|line| !line.contains("magic")).nth(1).unwrap_or_default().to_string()
}

/// Dylibs `lib<name>.dylib` installed as `/x/lib<name>.dylib`, each defining
/// `<name>_fn`.
fn named_dylibs(t: &Md, sdk: &Sdk, names: &[&str]) -> Vec<PathBuf> {
    names
        .iter()
        .map(|name| {
            let object = t.cc(&format!("{name}.c"), &format!("int {name}_fn(void) {{ return 1; }}"));
            let install = format!("/x/lib{name}.dylib");
            let flags = [&base(sdk)[..], &["-dylib", "-install_name", &install]].concat();
            t.link_to_ok(&format!("lib{name}.dylib"), &[&object], &flags)
        })
        .collect()
}

/// Apple `ld` marks only a dylib extension-safe, and every dylib without a
/// re-export as having none; any two-level image has no undefined symbols
/// in the header's sense.
#[test]
fn header_flags_follow_apple_ld() {
    let Some((_t, dylib)) = link(true, &["-application_extension"]) else {
        return;
    };
    let flags = header_flags(&dylib);
    for flag in ["NOUNDEFS", "NO_REEXPORTED_DYLIBS", "APP_EXTENSION_SAFE"] {
        assert!(flags.contains(flag), "{flag} missing: {flags}");
    }
    let (_t, exe) = link(false, &["-application_extension"]).unwrap();
    let flags = header_flags(&exe);
    assert!(flags.contains("NOUNDEFS"), "{flags}");
    assert!(!flags.contains("APP_EXTENSION_SAFE"), "{flags}");
    let (_t, dylib) = link(true, &["-mark_dead_strippable_dylib"]).unwrap();
    assert!(header_flags(&dylib).contains("DEAD_STRIPPABLE_DYLIB"));
}

#[test]
fn optional_load_commands() {
    let Some((_t, exe)) = link(false, &["-no_uuid", "-no_function_starts"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(!headers.contains("LC_UUID"), "{headers}");
    assert!(!headers.contains("LC_FUNCTION_STARTS"), "{headers}");

    let (_t, exe) = link(false, &["-stack_size", "0x1000000"]).unwrap();
    assert!(private_headers(&exe).contains("stacksize 16777216"), "LC_MAIN stack size");

    let (_t, dylib) = link(true, &["-umbrella", "Foo"]).unwrap();
    let headers = private_headers(&dylib);
    assert!(headers.contains("LC_SUB_FRAMEWORK") && headers.contains("umbrella Foo"), "{headers}");
}

/// `-macos_version_min` sets the deployment target, and with no SDK
/// version given, the SDK too.
#[test]
fn macos_version_min_sets_the_deployment_target() {
    let Some((_t, exe)) = link(false, &["-macos_version_min", "13.0"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(headers.contains("minos 13.0") && headers.contains("sdk 13.0"), "{headers}");
}

/// The other platforms' `-<platform>_version_min` options, which clang's
/// Darwin driver passes on non-Apple hosts, set LC_BUILD_VERSION's platform
/// (simulators included) as ld64 does; `-sdk_version` sets the SDK in
/// either order, and is ignored beside `-platform_version`.
#[test]
fn other_platform_version_min_options_set_the_platform() {
    let cases: &[(&[&str], &str, &str)] = &[
        (&["-iphoneos_version_min", "14.0"], "platform ios sdk 14.0 minos 14.0", "arm64-apple-ios14"),
        (&["-ios_version_min", "14.0"], "platform ios sdk 14.0 minos 14.0", "arm64-apple-ios14"),
        (
            &["-ios_simulator_version_min", "14.0"],
            "platform iossimulator sdk 14.0 minos 14.0",
            "arm64-apple-ios14-simulator",
        ),
        (
            &["-tvos_version_min", "14.0", "-sdk_version", "15.1"],
            "platform tvos sdk 15.1 minos 14.0",
            "arm64-apple-tvos14",
        ),
        (
            &["-tvos_simulator_version_min", "14.0"],
            "platform tvossimulator sdk 14.0 minos 14.0",
            "arm64-apple-tvos14-simulator",
        ),
        (
            &["-sdk_version", "9.1", "-watchos_version_min", "7.0"],
            "platform watchos sdk 9.1 minos 7.0",
            "arm64-apple-watchos7",
        ),
        (
            &["-watchos_simulator_version_min", "7.0"],
            "platform watchossimulator sdk 7.0 minos 7.0",
            "arm64-apple-watchos7-simulator",
        ),
        (&["-maccatalyst_version_min", "14.0"], "platform macCatalyst sdk 14.0 minos 14.0", "arm64-apple-ios14-macabi"),
        (
            &["-platform_version", "ios", "14.0", "16.0", "-sdk_version", "15.1"],
            "platform ios sdk 16.0 minos 14.0",
            "arm64-apple-ios14",
        ),
    ];
    // A macOS SDK's libSystem does not link for these platforms; a stub
    // listing them does.
    let sdk = || {
        Sdk::stand_in_for(&[
            "arm64-ios",
            "arm64-ios-simulator",
            "arm64-tvos",
            "arm64-tvos-simulator",
            "arm64-watchos",
            "arm64-watchos-simulator",
            "arm64-maccatalyst",
        ])
    };
    bald_test_support_host_tools::skip_unless!(have_tools(), "skipping: no arm64 clang or LLVM tools");
    for (flags, expected, target) in cases {
        let sdk = sdk();
        let t = Md::new();
        let object = t.cc_for(target, "main.c", MAIN);
        let mut all = base(&sdk).to_vec();
        all.extend(*flags);
        let exe = t.link_to_ok("a.out", &[&object], &all);
        let headers = private_headers(&exe);
        let build = (headers.split("cmd LC_BUILD_VERSION").nth(1))
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(build.contains(expected), "{flags:?}: {build}");
    }
}

/// One name at a time, as the list files do; a hidden external stays a
/// private extern, as Apple `ld` leaves it.
#[test]
fn single_symbol_export_control() {
    let Some((_t, exe)) = link(false, &["-exported_symbol", "_main"]) else {
        return;
    };
    let exports = exports_text(&exe);
    assert!(exports.contains("_main"), "{exports}");
    assert!(!exports.contains("_exported_fn"), "{exports}");
    let symbols = nm_with(&["-m"], &exe);
    assert!(
        symbols.lines().any(|line| line.contains("was a private external") && line.contains("_exported_fn")),
        "{symbols}"
    );
}

/// `-oso_prefix` trims debug-map object paths, and names no output.
#[test]
fn oso_prefix_trims_object_paths() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.cc_with("main.c", MAIN, &["-g"]);
    // The path as clang was given it, which is how it reaches the map.
    let prefix = format!("{}{}", t.dir.path().display(), std::path::MAIN_SEPARATOR);
    let exe = t.link_ok(&[&object], &["-arch", "arm64", "-static", "-e", "_main", "-oso_prefix", &prefix]);
    let stabs = nm_with(&["-pa"], &exe);
    let oso = stabs.lines().find(|line| line.contains(" OSO ")).unwrap();
    assert!(oso.ends_with(" main.o"), "{oso}");
}

/// The N_OSO entries a `-r` output carries over are written as ld64 writes
/// its own: `-oso_prefix` trims their paths too, and their n_sect is the
/// object's CPU subtype (3 for x86_64), which dsymutil reads.
#[test]
fn carried_over_debug_map_objects_take_the_prefix_and_subtype() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.compile(&["clang", "-target", "x86_64-apple-macos11"], "main.c", MAIN, &["-g"]);
    let partial = t.link_to_ok("partial.o", &[&object], &["-r"]);
    let prefix = format!("{}{}", t.dir.path().display(), std::path::MAIN_SEPARATOR);
    for (name, inputs) in [("direct.exe", &object), ("relinked.exe", &partial)] {
        let exe = t.link_to_ok(name, &[inputs], &["-static", "-e", "_main", "-oso_prefix", &prefix]);
        let symbols = symbol_table(&std::fs::read(&exe).unwrap());
        let oso: Vec<_> = symbols.iter().filter(|symbol| symbol.n_type == 0x66).collect();
        assert_eq!(oso.len(), 1, "{name}: {oso:?}");
        assert_eq!(oso[0].name, "main.o", "{name}");
        assert_eq!(oso[0].n_sect, 3, "{name}");
    }
}

/// `-add_empty_section` creates the section with nothing in it.
#[test]
fn empty_section_is_created() {
    let Some((_t, exe)) = link(false, &["-add_empty_section", "__DATA", "__empty"]) else {
        return;
    };
    let headers = private_headers(&exe);
    let section = headers.split("sectname __empty").nth(1).expect(&headers);
    assert!(section.contains("size 0x0000000000000000"), "{section}");
}

/// `-search_dylibs_first` takes a later directory's dylib over an earlier
/// directory's archive.
#[test]
fn search_dylibs_first_prefers_any_dylib() {
    let Some((t, _)) = link(true, &[]) else {
        return;
    };
    let lib = t.cc("q.c", "int lib_fn(void) { return 1; }");
    let archive_dir = t.path("a");
    let dylib_dir = t.path("d");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::create_dir_all(&dylib_dir).unwrap();
    t.archive("a/libq.a", &[&lib]);
    std::fs::copy(t.path("libq.dylib"), dylib_dir.join("libq.dylib")).unwrap();
    let main = t.cc("use.c", "int lib_fn(void); int main(void) { return lib_fn(); }");
    let sdk = Sdk::or_stand_in();
    for (first, expected) in [(false, false), (true, true)] {
        // A dylib search requires a dynamic output; static images reject
        // dylib inputs rather than demonstrating the search precedence.
        let mut flags = base(&sdk).to_vec();
        flags.extend(["-L", archive_dir.to_str().unwrap(), "-L", dylib_dir.to_str().unwrap(), "-lq"]);
        if first {
            flags.push("-search_dylibs_first");
        }
        let (exe, output) = t.link(&[&main], &flags);
        assert!(output.status.success());
        assert_eq!(private_headers(&exe).contains("/x/libq.dylib"), expected, "search_dylibs_first={first}");
    }
}

/// Accepted as Apple `ld` accepts them.
#[test]
fn accepted_ld64_spellings() {
    link(false, &["-objc_abi_version", "2", "-adhoc_codesign", "-thread_count", "2", "-no_application_extension"]);
}

/// `-dead_strip_dylibs` drops a dylib nothing is imported from, unless it
/// was named with `-needed_library`; libSystem stays, as Apple `ld` keeps it.
#[test]
fn dead_strip_dylibs_keeps_needed_ones() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let dylibs = named_dylibs(&t, &sdk, &["used", "unused"]);
    let (used, unused) = (&dylibs[0], &dylibs[1]);
    let main = t.cc("main.c", "int used_fn(void); int main(void) { return used_fn(); }");
    let flags = [&base(&sdk)[..], &["-dead_strip_dylibs"]].concat();
    let exe = t.link_ok(&[&main, used, unused], &flags);
    let headers = private_headers(&exe);
    assert!(headers.contains("/x/libused.dylib"), "{headers}");
    assert!(!headers.contains("/x/libunused.dylib"), "{headers}");
    assert!(headers.contains("libSystem"), "{headers}");

    let needed = [&flags[..], &["-needed_library", unused.to_str().unwrap()]].concat();
    let exe = t.link_ok(&[&main, used], &needed);
    assert!(private_headers(&exe).contains("/x/libunused.dylib"));
}

/// Needed occurrences at different paths still protect the one load command
/// for their shared install name, regardless of occurrence order.
#[test]
fn needed_duplicate_install_name_survives_dead_strip() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let lib = t.cc("dep.c", "int dep(void) { return 1; }");
    let dep = t.dylib_ok("dep.dylib", &[&lib]);
    let copies = [t.path("copy1.dylib"), t.path("copy2.dylib")];
    for copy in &copies {
        std::fs::copy(&dep, copy).unwrap();
    }
    let paths = [&dep, &copies[0], &copies[1]];
    let object = t.cc("main.c", "int answer(void) { return 42; }");
    for needed in [None, Some(0), Some(1), Some(2)] {
        let mut flags = vec!["-arch", "arm64", "-dylib", "-dead_strip_dylibs"];
        for (i, path) in paths.iter().enumerate() {
            if needed == Some(i) {
                flags.push("-needed_library");
            }
            flags.push(path.to_str().unwrap());
        }
        let out = t.link_to_ok("out.dylib", &[&object], &flags);
        let headers = private_headers(&out);
        assert_eq!(
            headers.matches("/usr/lib/dep.dylib").count(),
            usize::from(needed.is_some()),
            "needed occurrence {needed:?}: {headers}"
        );
    }
}

/// `-reexport_library` loads the dylib with LC_REEXPORT_DYLIB, and the
/// header must not claim MH_NO_REEXPORTED_DYLIBS.
#[test]
fn reexported_dylib_command() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let unused = &named_dylibs(&t, &sdk, &["used", "unused"])[1];
    let object = t.cc("umbrella.c", "int umbrella_fn(void) { return 2; }");
    let dylib = t.link_to_ok(
        "libumbrella.dylib",
        &[&object],
        &[
            &base(&sdk)[..],
            &["-dylib", "-install_name", "/x/libumbrella.dylib", "-reexport_library", unused.to_str().unwrap()],
        ]
        .concat(),
    );
    let headers = private_headers(&dylib);
    let reexport = headers.split("cmd LC_REEXPORT_DYLIB").nth(1).expect(&headers);
    assert!(reexport.contains("/x/libunused.dylib"), "{headers}");
    assert!(!header_flags(&dylib).contains("NO_REEXPORTED_DYLIBS"));
}

/// `-U` lets one name stay undefined, bound by flat lookup at runtime.
#[test]
fn single_dynamic_lookup_name() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let main = t.cc("main.c", "int missing(void); int main(void) { return missing(); }");
    let (_, output) = t.link(&[&main], &base(&sdk));
    assert!(!output.status.success(), "an undefined name must fail without -U");
    let exe = t.link_ok(&[&main], &[&base(&sdk)[..], &["-U", "_missing"]].concat());
    let fixups = fixups_text(&exe);
    assert!(fixups.contains("_missing"), "{fixups}");
}

/// A bundle linked with `-bundle_loader` binds to its loading executable's
/// exports, which dyld resolves when the executable loads it.
#[test]
fn bundle_binds_to_its_loader() {
    let Some((t, sdk)) = Md::with_native_sdk() else { return };
    let host = t.cc_with(
        "host.c",
        r#"#include <dlfcn.h>
int host_value(void) { return 40; }
int main(int argc, char **argv) {
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) return 99;
    int (*plugin)(void) = (int (*)(void))dlsym(handle, "plugin_value");
    return plugin();
}"#,
        &["-isysroot", &sdk.path],
    );
    let plugin = t.cc("plugin.c", "int host_value(void); int plugin_value(void) { return host_value() + 2; }");
    let exe = t.link_ok(&[&host], &[&base(&sdk)[..], &["-export_dynamic"]].concat());
    let bundle = t.link_to_ok(
        "plugin.bundle",
        &[&plugin],
        &[&base(&sdk)[..], &["-bundle", "-bundle_loader", exe.to_str().unwrap()]].concat(),
    );
    let status = Command::new(&exe).arg(&bundle).status().unwrap();
    assert_eq!(status.code(), Some(42));
}

/// `-no_adhoc_codesign` leaves the image unsigned, ending with its string
/// table as Apple `ld` ends it, and still gives it a UUID.
#[test]
fn unsigned_output() {
    let Some((_t, exe)) = link(false, &["-no_adhoc_codesign"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(!headers.contains("LC_CODE_SIGNATURE"), "{headers}");
    assert!(headers.contains("LC_UUID"), "{headers}");
    let field = |name: &str| -> u64 {
        let line = headers.lines().find(|line| line.trim_start().starts_with(name)).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    };
    let size = std::fs::metadata(&exe).unwrap().len();
    assert_eq!(size, field("stroff") + field("strsize"));
}

/// `-why_live` prints, for a symbol dead stripping kept, the references
/// from a root that kept it; for a dead one, nothing.
#[test]
fn why_live_reports_the_reference_chain() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc(
        "main.c",
        "int leaf(void) { return 1; }
int middle(void) { return leaf() + 1; }
int dead(void) { return leaf(); }
int main(void) { return middle(); }",
    );
    let flags = [&base(&sdk)[..], &["-dead_strip", "-why_live", "_leaf", "-why_live", "_dead"]].concat();
    let (_, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines.len(), 3, "{report}");
    assert!(lines[0].starts_with("_leaf from ") && lines[0].ends_with("main.o"));
    assert!(lines[1].starts_with("  _middle from "));
    assert!(lines[2].starts_with("    _main from "));
}

/// ld64.lld explains why a file-local (static) symbol is live, as it does
/// for an external one (`_sfn from main.o`, then the chain up to `_main`).
/// Bald matched only external symbols and printed nothing.
#[test]
fn why_live_reports_static_symbols() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc(
        "main.c",
        "int d1 = 1;
static int sfn(void) { return d1; }
int f1(void) { return sfn(); }
int main(void) { return f1(); }",
    );
    let flags = [&base(&sdk)[..], &["-dead_strip", "-why_live", "_sfn"]].concat();
    let (_, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stderr);
    let first = report.lines().next().unwrap_or_default();
    assert!(first.starts_with("_sfn from ") && first.ends_with("main.o"), "{report}");
    assert!(report.lines().any(|line| line.trim_start().starts_with("_main from ")), "{report}");
}

/// `-no_compact_unwind` leaves out __unwind_info.
#[test]
fn no_unwind_info() {
    let Some((_t, exe)) = link(false, &["-no_compact_unwind"]) else {
        return;
    };
    assert!(!private_headers(&exe).contains("__unwind_info"));
    let (_t, exe) = link(false, &[]).unwrap();
    assert!(private_headers(&exe).contains("__unwind_info"));
}

/// `-pagezero_size` sizes __PAGEZERO, placing __TEXT after it, rounded
/// down to a page with a warning as Apple `ld` rounds it; zero leaves it out.
#[test]
fn pagezero_size_moves_the_text_segment() {
    let Some((_t, exe)) = link(false, &["-pagezero_size", "0x10000000"]) else {
        return;
    };
    let headers = private_headers(&exe);
    let text = headers.split("segname __TEXT\n").nth(1).expect(&headers);
    assert!(text.contains("vmaddr 0x0000000010000000"), "{headers}");

    let (_t, exe) = link(false, &["-pagezero_size", "0"]).unwrap();
    assert!(!private_headers(&exe).contains("__PAGEZERO"));

    let t = Md::new();
    let object = t.cc("main.c", MAIN);
    let sdk = Sdk::or_stand_in();
    let flags = [&base(&sdk)[..], &["-pagezero_size", "0x1000"]].concat();
    let (exe, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("rounded down to: 0x0"));
    let headers = private_headers(&exe);
    let text = headers.split("segname __TEXT\n").nth(1).expect(&headers);
    assert!(text.contains("vmaddr 0x0000000000000000"), "{headers}");
}

/// Objects `lib.c` and `main.c` (calling `lib_fn`), and `lib.c` archived.
fn archive_and_main(t: &Md) -> (PathBuf, PathBuf) {
    let lib = t.cc("lib.c", "int lib_fn(void) { return 3; } int entry2(void) { return 5; }");
    let archive = t.archive("libq.a", &[&lib]);
    let main = t.cc("main.c", "int lib_fn(void); int main(void) { return lib_fn(); }");
    (archive, main)
}

/// `-e` names the entry exactly, as ld64 reads it, and never falls back
/// to `_main`; `-u` pulls its name from an archive, keeps it through dead
/// stripping, and fails when nothing defines it.
#[test]
fn entry_and_forced_undefined_names() {
    let Some((t, sdk)) = Md::with_native_sdk() else { return };
    let (archive, main) = archive_and_main(&t);
    let run = |extra: &[&str], inputs: &[&Path]| {
        let (exe, output) = t.link(inputs, &[&base(&sdk)[..], extra].concat());
        output.status.success().then(|| exit_code(&exe)).flatten()
    };
    assert_eq!(run(&["-e", "_entry2", "-force_load", archive.to_str().unwrap()], &[&main]), Some(5));
    assert_eq!(run(&["-e", "_nothere"], &[&main, &archive]), None);

    let other = t.cc("other.c", "int main(void) { return 0; }");
    let exe = t.link_ok(&[&other, &archive], &[&base(&sdk)[..], &["-u", "_lib_fn", "-dead_strip"]].concat());
    assert!(nm(&exe).contains("_lib_fn"));
    let (_, output) = t.link(&[&other], &[&base(&sdk)[..], &["-u", "_nothere"]].concat());
    assert!(!output.status.success());
}

/// `-order_file` places functions in its order even without dead stripping.
#[test]
fn order_file_without_dead_strip() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc(
        "main.c",
        "int leaf(void) { return 1; } int middle(void) { return leaf() + 1; }
int main(void) { return middle(); }",
    );
    let order = t.path("order.txt");
    std::fs::write(&order, "_main\n_leaf\n_middle\n").unwrap();
    let flags = [&base(&sdk)[..], &["-order_file", order.to_str().unwrap()]].concat();
    let (exe, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    let addresses: Vec<u64> = ["_main", "_leaf", "_middle"].iter().map(|name| sym_addr(&exe, name)).collect();
    assert!(addresses.windows(2).all(|pair| pair[0] < pair[1]), "{addresses:x?}");
}

/// `-hidden-l` links an archive whose globals the image keeps private.
#[test]
fn hidden_archive_symbols() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let (_, main) = archive_and_main(&t);
    let dir = t.path("");
    let flags = [&base(&sdk)[..], &["-export_dynamic", "-L", dir.to_str().unwrap(), "-hidden-lq"]].concat();
    let exe = t.link_ok(&[&main], &flags);
    assert!(!exports_text(&exe).contains("_lib_fn"));
}

/// LC_SOURCE_VERSION carries `-source_version`, 0 without it, as Apple
/// `ld` writes it; LC_DATA_IN_CODE is always present.
#[test]
fn source_version_and_data_in_code_commands() {
    let Some((_t, exe)) = link(false, &["-source_version", "1.2.3.4.5"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(headers.contains("cmd LC_SOURCE_VERSION"), "{headers}");
    assert!(headers.contains("version 1.2.3.4.5"), "{headers}");
    assert!(headers.contains("cmd LC_DATA_IN_CODE"), "{headers}");
    let (_t, exe) = link(false, &[]).unwrap();
    assert!(private_headers(&exe).contains("version 0.0"));
}

/// An input's data-in-code ranges reach the output at their new offsets,
/// less those in atoms dead stripping dropped, as ld64 carries them.
#[test]
fn data_in_code_entries_follow_their_code() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc_for(
        "x86_64-apple-macos11",
        "dic.S",
        "    .text
    .globl _main
_main:
    xorl %eax, %eax
    ret
    .data_region jt32
    .long 1
    .long 2
    .end_data_region
    .globl _dead
_dead:
    ret
    .data_region jt8
    .byte 7
    .end_data_region
    .subsections_via_symbols
",
    );
    let x86_base = ["-arch", "x86_64", "-syslibroot", &sdk.path, "-lSystem"];
    for (extra, entries) in [(&[][..], 2), (&["-dead_strip"][..], 1)] {
        let exe = t.link_ok(&[&object], &[&x86_base[..], extra].concat());
        let headers = private_headers(&exe);
        let command = headers.split("cmd LC_DATA_IN_CODE").nth(1).expect(&headers);
        assert!(command.contains(&format!("datasize {}", entries * 8)), "{extra:?}: {command}");
        // The first range starts 3 bytes into _main (after xor and ret).
        let dataoff: u64 =
            (command.lines()).find_map(|line| line.trim().strip_prefix("dataoff ")).unwrap().parse().unwrap();
        let data = std::fs::read(&exe).unwrap();
        let first = u64::from(Le::get_at::<u32>(&data, dataoff as usize));
        // Offsets count from the mach header's address, as dyld, lldb and
        // llvm-objdump read them, not from the start of the file.
        assert_eq!(first, sym_addr(&exe, "_main") - 0x1_0000_0000 + 3);
    }
    // Code in a segment after a zerofill section sits further from the
    // header in memory than in the file.
    let object = t.cc_for(
        "x86_64-apple-macos11",
        "far.S",
        "    .text
    .globl _main
_main:
    jmp _far
    .zerofill __DATA,__bss,_big,0x100000,4
    .section __ZCODE,__text,regular,pure_instructions
    .globl _far
_far:
    ret
    .data_region jt32
    .long 3
    .end_data_region
    .subsections_via_symbols
",
    );
    let exe = t.link_ok(&[&object], &x86_base);
    let headers = private_headers(&exe);
    let command = headers.split("cmd LC_DATA_IN_CODE").nth(1).expect(&headers);
    let dataoff: u64 =
        (command.lines()).find_map(|line| line.trim().strip_prefix("dataoff ")).unwrap().parse().unwrap();
    let first = u64::from(Le::get_at::<u32>(&std::fs::read(&exe).unwrap(), dataoff as usize));
    assert_eq!(first, sym_addr(&exe, "_far") - 0x1_0000_0000 + 1);
}

/// A 64-bit input's `.indirect_symbol` pointer section keeps its type, so
/// its slots need indirect-table entries of their own: without them it
/// read the stubs' and GOT's entries, and tools named the wrong import.
#[test]
fn input_pointer_sections_get_their_own_indirect_entries() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc_for(
        "x86_64-apple-macos11",
        "nlp.S",
        "    .text
    .globl _main
_main:
    movq L_ext$non_lazy_ptr(%rip), %rax
    movq L_loc$non_lazy_ptr(%rip), %rax
    callq _other
    movq _third@GOTPCREL(%rip), %rax
    ret
_loc:
    ret
    .section __DATA,__nl_symbol_ptr,non_lazy_symbol_pointers
L_ext$non_lazy_ptr:
    .indirect_symbol _ext
    .quad 0
L_loc$non_lazy_ptr:
    .indirect_symbol _loc
    .quad 0
    .subsections_via_symbols
",
    );
    let flags = ["-arch", "x86_64", "-syslibroot", &sdk.path, "-lSystem", "-undefined", "dynamic_lookup"];
    let exe = t.link_ok(&[&object], &flags);
    let table = objdump(&["--macho", "--indirect-symbols"], &exe);
    let pointers = table.split("__nl_symbol_ptr)").nth(1).expect(&table);
    let names: Vec<&str> = (pointers.lines().skip(2))
        .take_while(|line| line.starts_with("0x"))
        .map(|line| line.split_whitespace().last().unwrap())
        .collect();
    assert_eq!(names, ["_ext", "LOCAL"], "{table}");
}

/// An executable that links no dylib is static only when asked, as Apple
/// `ld` requires.
#[test]
fn executable_without_dylibs_needs_static() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.cc("main.c", "int main(void) { return 0; }");
    let (_, output) = t.link(&[&object], &["-arch", "arm64"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("-static"));
    t.link_ok(&[&object], &["-arch", "arm64", "-static", "-e", "_main"]);
}

/// A static PIE must retain a local pointer rebase, in either the traditional
/// local relocation table or the firmware chain consumed by XNU.
#[test]
fn static_pie_preserves_pointer_rebases() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.cc("main.c", "int value; int *pointer = &value; int main(void) { return *pointer; }");
    let flags = [
        "-arch", "arm64", "-e", "_main", "-static", "-pie", "-pagezero_size", "0",
        "-rename_section", "__TEXT", "__text", "__TEXT_EXEC", "__text",
        "-rename_segment", "__DATA", "__KDATA",
    ];
    let ordinary = t.link_to_ok("static-pie", &[&object], &flags);
    let bytes = std::fs::read(&ordinary).unwrap();
    let dysymtab = load_commands(&bytes).into_iter().find(|command| command.cmd == 0xb).unwrap();
    assert_ne!(Le::get_at::<u32>(&bytes, dysymtab.offset + 76), 0, "missing local relocation");

    let threaded = t.link_to_ok("threaded-pie", &[&object], &[&flags[..], &["-threaded_starts_section"]].concat());
    let bytes = std::fs::read(&threaded).unwrap();
    let text = segments(&bytes).into_iter().find(|segment| segment.name == "__TEXT").unwrap();
    let starts = section(&bytes, "__thread_starts").unwrap();
    assert_eq!(starts.segment, "__TEXT");
    assert_eq!(section(&bytes, "__text").unwrap().segment, "__TEXT_EXEC");
    assert_eq!(section(&bytes, "__data").unwrap().segment, "__KDATA");
    let start = starts.file_offset as usize;
    assert_eq!(Le::get_at::<u32>(&bytes, start), 0);
    let pointer = sym_addr(&threaded, "_pointer");
    let target = sym_addr(&threaded, "_value");
    let mut found = false;
    for index in 1..starts.size as usize / 4 {
        let offset = Le::get_at::<u32>(&bytes, start + index * 4);
        if offset == u32::MAX { break; }
        let mut address = text.vmaddr + u64::from(offset);
        loop {
            let word = u64::from_le_bytes(bald_test_support_macho::image::read_at_vmaddr(&bytes, address, 8).unwrap().try_into().unwrap());
            if address == pointer {
                let low = word & ((1u64 << 43) - 1);
                let decoded = ((word & (0xff << 43)) << 13)
                    | ((((low << 21) as i64 >> 21) as u64) & 0x00ff_ffff_ffff_ffff);
                assert_eq!(decoded, target);
                found = true;
            }
            let delta = (word >> 51) & 0x7ff;
            if delta == 0 { break; }
            address += delta * 4;
        }
    }
    assert!(found, "pointer not present in the threaded rebase chains");

    let (_, explicit_incremental) = t.link(&[&object], &[&flags[..], &["--incremental"]].concat());
    assert!(!explicit_incremental.status.success());
    assert!(String::from_utf8_lossy(&explicit_incremental.stderr).contains("incremental Mach-O static PIE"));
}

#[test]
fn threaded_starts_requires_static_pie() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.cc("plain.c", "int main(void) { return 0; }");
    let (_, result) = t.link(&[&object], &["-arch", "arm64", "-e", "_main", "-static", "-threaded_starts_section"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires -static -pie"));
}

#[test]
fn static_threaded_pie_preserves_authenticated_pointer() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object = t.cc_for(
        "arm64e-apple-macos13",
        "kernel-auth.s",
        ".text\n.globl _main, _target\n_main: ret\n_target: ret\n.data\n.p2align 3\n.globl _pointer\n_pointer: .quad _target\n",
    );
    // Some cross assemblers do not emit authentication for @AUTH. Set the
    // documented relocation and signing payload explicitly.
    let mut input = std::fs::read(&object).unwrap();
    let data = section(&input, "__data").unwrap();
    assert_eq!(data.nreloc, 1);
    let reloc = data.reloff as usize + 4;
    let info = Le::get_at::<u32>(&input, reloc);
    input[reloc..reloc + 4].copy_from_slice(&((info & 0x0fff_ffff) | (11 << 28)).to_le_bytes());
    let scheme = (0xbeefu64 << 32) | (1 << 48) | (2 << 49);
    input[data.file_offset as usize..data.file_offset as usize + 8].copy_from_slice(&scheme.to_le_bytes());
    std::fs::write(&object, input).unwrap();
    let image = t.link_to_ok(
        "authenticated-kernel",
        &[&object],
        &["-arch", "arm64e", "-e", "_main", "-static", "-pie", "-pagezero_size", "0", "-threaded_starts_section"],
    );
    let bytes = std::fs::read(&image).unwrap();
    let base = segments(&bytes).into_iter().find(|segment| segment.name == "__TEXT").unwrap().vmaddr;
    let pointer = sym_addr(&image, "_pointer");
    let target = sym_addr(&image, "_target");
    let word = u64::from_le_bytes(bald_test_support_macho::image::read_at_vmaddr(&bytes, pointer, 8).unwrap().try_into().unwrap());
    assert_eq!(word >> 63, 1);
    assert_eq!((word >> 32) & 0x7ffff, scheme >> 32);
    assert_eq!(word & 0xffff_ffff, target - base);
}

/// Chained fixups from macOS 12 on arm64 and 13 on x86_64, as Apple `ld`
/// chooses them; an older dyld cannot load them. `-fixup_chains` and
/// `-no_fixup_chains` override.
#[test]
fn fixup_format_follows_the_deployment_target() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let arm = t.cc("main.c", MAIN);
    let x86 = t.cc_for("x86_64-apple-macos11", "main86.c", MAIN);
    for (object, arch, version, extra, chained) in [
        (&arm, "arm64", "11.0", None, false),
        (&arm, "arm64", "12.0", None, true),
        (&x86, "x86_64", "12.0", None, false),
        (&x86, "x86_64", "13.0", None, true),
        (&arm, "arm64", "11.0", Some("-fixup_chains"), true),
        (&arm, "arm64", "14.0", Some("-no_fixup_chains"), false),
    ] {
        let mut flags =
            vec!["-arch", arch, "-platform_version", "macos", version, "14.0", "-syslibroot", &sdk.path, "-lSystem"];
        flags.extend(extra);
        let exe = t.link_ok(&[object], &flags);
        let headers = private_headers(&exe);
        assert_eq!(headers.contains("LC_DYLD_CHAINED_FIXUPS"), chained, "{arch} {version} {extra:?}");
        assert_eq!(headers.contains("LC_DYLD_INFO_ONLY"), !chained);
    }
}

/// A dylib everything used from which is a weak import loads weakly, and
/// an auto-linked dylib nothing is used from is not loaded, as in Apple
/// `ld`.
#[test]
fn optional_and_unused_dylibs() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    named_dylibs(&t, &sdk, &["opt", "unused"]);
    let main = t.cc(
        "main.c",
        "extern int opt_fn(void) __attribute__((weak_import));
int main(void) { return opt_fn ? opt_fn() : 0; }",
    );
    // An object naming libunused for auto-linking, and nothing from it.
    let autolink =
        t.cc("autolink.S", "    .linker_option \"-lunused\"\n    .text\n    .globl _unrelated\n_unrelated:\n    ret\n");
    let dir = t.path("");
    let exe = t.link_ok(&[&main, &autolink], &[&base(&sdk)[..], &["-L", dir.to_str().unwrap(), "-lopt"]].concat());
    let headers = private_headers(&exe);
    let weak = headers.split("cmd LC_LOAD_WEAK_DYLIB").nth(1).expect(&headers);
    assert!(weak.contains("/x/libopt.dylib"), "{headers}");
    assert!(!headers.contains("/x/libunused.dylib"), "{headers}");
}

/// `-all_load` loads every archive in full wherever it appears, as ld64
/// reads it, so an Objective-C category nothing names still arrives, dead
/// stripping or not.
#[test]
fn all_load_is_not_positional() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let category = t.cc(
        "cat.c",
        "__attribute__((constructor)) static void loaded(void) {}
int category_marker = 7;",
    );
    let archive = t.archive("libcat.a", &[&category]);
    let main = t.cc("main.c", "int main(void) { return 0; }");
    for extra in [&["-all_load"][..], &["-all_load", "-dead_strip"][..]] {
        // The flag after the archive, where a positional reading ignored it.
        let exe = t.link_ok(&[&main, &archive], &[&base(&sdk)[..], extra].concat());
        assert!(nm(&exe).contains("_category_marker") || extra.contains(&"-dead_strip"));
        assert!(nm(&exe).contains("loaded"), "{extra:?}: {}", nm(&exe));
    }
}

// The options below need no SDK: libSystem is a text stub.

const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_SUB_CLIENT: u32 = 0x14;
const LC_DYLD_ENVIRONMENT: u32 = 0x27;
const MH_PIE: u32 = 0x0020_0000;

/// A scratch directory holding a libSystem stub for both architectures.
fn stub_libsystem() -> Option<(Md, PathBuf)> {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return None;
    }
    let t = Md::new();
    let stub = Tbd::new("/usr/lib/libSystem.B.dylib", "_printf, dyld_stub_binder").write(t.path("libSystem.tbd"));
    Some((t, stub))
}

fn stub_object(name: &str, source: &str) -> Option<(Md, PathBuf, PathBuf)> {
    let (t, stub) = stub_libsystem()?;
    let object = t.cc(name, source);
    Some((t, stub, object))
}

/// `bald --no-fork -arch <arch> -platform_version macos 11.0 11.0 -o <out>`
/// with `inputs` and `flags`.
fn ld64_link(t: &Md, arch: &str, out: &str, inputs: &[&Path], flags: &[&str]) -> (PathBuf, std::process::Output) {
    let base = ["--no-fork", "-arch", arch, "-platform_version", "macos", "11.0", "11.0"];
    t.link_to(out, inputs, &[&base[..], flags].concat())
}

fn ld64_link_ok(t: &Md, arch: &str, out: &str, inputs: &[&Path], flags: &[&str]) -> Vec<u8> {
    let (path, output) = ld64_link(t, arch, out, inputs, flags);
    assert_success(&output, &format!("bald {flags:?}"));
    std::fs::read(path).unwrap()
}

fn ld64_link_err(t: &Md, inputs: &[&Path], flags: &[&str]) -> String {
    let (_, output) = ld64_link(t, "arm64", "fails", inputs, flags);
    assert!(!output.status.success(), "bald {flags:?} succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The string of each load command of type `cmd`, at the lc_str offset.
fn command_strings(image: &[u8], cmd: u32) -> Vec<String> {
    (load_commands(image).into_iter())
        .filter(|command| command.cmd == cmd)
        .map(|command| c_str(image, command.offset + Le::get_at::<u32>(image, command.offset + 8) as usize))
        .collect()
}

const POINTERS: &str = "int g = 1; int *p = &g; int main(void) { return *p; }";

/// x86-64 `-no_pie` clears MH_PIE and, the image never sliding, leaves out
/// the rebases, as ld64.lld does; on arm64 ld64 ignores it, warning.
#[test]
fn no_pie_makes_an_x86_64_executable_fixed() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let object = t.cc_for("x86_64-apple-macos11", "pointers.c", POINTERS);
    let rebase_size = |image: &[u8]| {
        let info = load_commands(image).into_iter().find(|c| c.cmd == LC_DYLD_INFO_ONLY).unwrap();
        Le::get_at::<u32>(image, info.offset + 12)
    };
    let pie = ld64_link_ok(&t, "x86_64", "pie", &[&object, &stub], &[]);
    assert!(Le::get_at::<u32>(&pie, 24) & MH_PIE != 0 && rebase_size(&pie) > 0);
    // A fixed image never slides, so nothing is rebased.
    let fixed = ld64_link_ok(&t, "x86_64", "fixed", &[&object, &stub], &["-no_pie"]);
    assert_eq!((Le::get_at::<u32>(&fixed, 24) & MH_PIE, rebase_size(&fixed)), (0, 0));
    let out = t.path("lld-fixed");
    Command::new(ld64())
        .args(["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-no_pie", "-o"])
        .arg(&out)
        .args([&object, &stub])
        .checked_as("ld64.lld");
    let lld = std::fs::read(out).unwrap();
    assert_eq!((Le::get_at::<u32>(&lld, 24) & MH_PIE, rebase_size(&lld)), (0, 0));
    let arm = t.cc("pointers_arm.c", POINTERS);
    let (path, output) = ld64_link(&t, "arm64", "arm", &[&arm, &stub], &["-no_pie"]);
    assert_success(&output, "bald -no_pie");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("-no_pie ignored for arm64"), "{stderr}");
    assert!(Le::get_at::<u32>(&std::fs::read(path).unwrap(), 24) & MH_PIE != 0);
    let error = ld64_link_err(&t, &[&object, &stub], &["-arch", "x86_64", "-no_pie", "-fixup_chains"]);
    assert!(error.contains("not supported by bald"), "{error}");
}

/// A fixed image needs no rebase, so `-no_pie` lets an absolute pointer
/// sit in `__TEXT`, where a rebase would be a text relocation; it holds the
/// link-time address, and a pointer to an import is still bound, as with
/// ld64.lld.
#[test]
fn no_pie_allows_absolute_pointers_in_text() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let object = t.cc_for(
        "x86_64-apple-macos11",
        "text_pointer.s",
        ".section __TEXT,__const\n.globl _tab\n_tab: .quad _main\n\
         .section __DATA,__data\n_dp: .quad _printf\n\
         .text\n.globl _main\n_main: movl $0, %eax\n ret\n",
    );
    let (_, output) = ld64_link(&t, "x86_64", "pie", &[&object, &stub], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("text relocation"),
        "a PIE linked a rebase in __TEXT: {stderr}"
    );
    let (path, output) = ld64_link(&t, "x86_64", "fixed", &[&object, &stub], &["-no_pie"]);
    assert_success(&output, "bald -no_pie");
    let image = std::fs::read(&path).unwrap();
    let tab = section(&image, "__const").expect("no __TEXT,__const");
    assert_eq!(
        u64::from_le_bytes(image[tab.file_offset as usize..][..8].try_into().unwrap()),
        sym_addr(&path, "_main"),
        "_tab does not hold _main's address"
    );
    let fixups = fixups_text(&path);
    assert!(fixups.contains("_printf"), "_dp is not bound:\n{fixups}");
}

/// `-dyld_env` is LC_DYLD_ENVIRONMENT, for executables only, and
/// `-allowable_client` LC_SUB_CLIENT, in a dylib.
#[test]
fn dyld_env_and_allowable_client_commands() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let exe = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-dyld_env", "DYLD_X=1", "-dyld_env", "B=two"]);
    assert_eq!(command_strings(&exe, LC_DYLD_ENVIRONMENT), ["DYLD_X=1", "B=two"]);
    let error = ld64_link_err(&t, &[&main, &stub], &["-dyld_env", "NOVALUE"]);
    assert!(error.contains("expected <ENV_VAR>=<VALUE>"), "{error}");
    let lib = t.cc("lib.c", "int lib(void) { return 1; }");
    let error = ld64_link_err(&t, &[&lib, &stub], &["-dylib", "-dyld_env", "A=1"]);
    assert!(error.contains("only be used when creating executable output"), "{error}");
    let flags = ["-dylib", "-allowable_client", "Foo", "-allowable_client", "Bar"];
    let dylib = ld64_link_ok(&t, "arm64", "lib.dylib", &[&lib, &stub], &flags);
    assert_eq!(command_strings(&dylib, LC_SUB_CLIENT), ["Foo", "Bar"]);
    // lld ignores allowable clients in an executable.
    let exe = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-allowable_client", "Foo"]);
    assert!(command_strings(&exe, LC_SUB_CLIENT).is_empty());
}

/// `-sub_library` and `-sub_umbrella` re-export the dylib input they name,
/// as lld matches it by file name.
#[test]
fn sub_library_and_sub_umbrella_reexport_inputs() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let framework = t.path("fw/Foo.framework");
    std::fs::create_dir_all(&framework).unwrap();
    let tbd = |install: &str, symbol: &str| Tbd::new(install, symbol).targets("[ arm64-macos ]").text();
    std::fs::write(framework.join("Foo.tbd"), tbd("/F/Foo.framework/Foo", "_foo")).unwrap();
    let bar = t.path("libbar.tbd");
    std::fs::write(&bar, tbd("/usr/lib/libbar.dylib", "_bar")).unwrap();
    let lib = t.cc("lib.c", "int lib(void) { return 1; }");
    let fw = t.path("fw");
    let fw = fw.to_str().unwrap();
    let base = ["-dylib", "-F", fw, "-framework", "Foo"];
    let plain = ld64_link_ok(&t, "arm64", "a.dylib", &[&lib, &stub, &bar], &base);
    assert!(command_strings(&plain, LC_REEXPORT_DYLIB).is_empty());
    let flags = [&base[..], &["-sub_umbrella", "Foo", "-sub_library", "libbar"]].concat();
    let both = ld64_link_ok(&t, "arm64", "b.dylib", &[&lib, &stub, &bar], &flags);
    assert_eq!(command_strings(&both, LC_REEXPORT_DYLIB), ["/F/Foo.framework/Foo", "/usr/lib/libbar.dylib"]);
    let error = ld64_link_err(&t, &[&lib, &stub], &["-dylib", "-sub_library", "libnone"]);
    assert!(error.contains("-sub_library libnone does not match a supplied dylib"), "{error}");
}

/// The segment and section names of every section, in order.
fn section_names(image: &[u8]) -> Vec<String> {
    (segments(image).into_iter())
        .flat_map(|segment| segment.sections)
        .map(|section| format!("{},{}", section.segment, section.name))
        .collect()
}

/// `-rename_section` and `-rename_segment` rename output sections, as lld
/// does, and `-data_const`/`-no_data_const` choose what __DATA_CONST holds;
/// without either, a macOS 10.15+ target moves constant pointers there, as
/// ld64.lld does.
#[test]
fn renames_and_data_const_follow_lld() {
    let Some((t, stub, lib)) =
        stub_object("lib.c", "int x = 1; int *const ptrs[] = {&x}; int lib(int i) { return *ptrs[i]; }")
    else {
        return;
    };
    let link = |name: &str, flags: &[&str]| {
        let flags = [&["-dylib"][..], flags].concat();
        section_names(&ld64_link_ok(&t, "arm64", name, &[&lib, &stub], &flags))
    };
    let base = link("base.dylib", &[]);
    assert!(base.contains(&"__DATA_CONST,__const".to_string()), "{base:?}");
    let renamed = link("r.dylib", &["-rename_section", "__DATA", "__data", "__DATA", "__mydata"]);
    assert!(
        renamed.contains(&"__DATA,__mydata".to_string()) && !renamed.contains(&"__DATA,__data".to_string()),
        "{renamed:?}"
    );
    let moved = link("m.dylib", &["-rename_section", "__DATA", "__data", "__NEW", "__data"]);
    assert!(moved.contains(&"__NEW,__data".to_string()), "{moved:?}");
    let segment = link("s.dylib", &["-rename_segment", "__DATA", "__MYDATA"]);
    assert!(segment.iter().all(|name| !name.starts_with("__DATA,")), "{segment:?}");
    assert!(segment.contains(&"__MYDATA,__data".to_string()), "{segment:?}");
    let error = ld64_link_err(&t, &[&lib, &stub], &["-dylib", "-rename_segment", "__TEXT", "__CODE"]);
    assert!(error.contains("cannot rename __TEXT"), "{error}");
    assert_eq!(link("c.dylib", &["-data_const"]), base);
    let no_data_const = link("n.dylib", &["-no_data_const"]);
    assert!(no_data_const.contains(&"__DATA,__const".to_string()), "{no_data_const:?}");
    for flags in
        [&[][..], &["-data_const"], &["-no_data_const"], &["-rename_segment", "__DATA", "__MYDATA", "-no_data_const"]]
    {
        let out = t.path("lld.dylib");
        Command::new(ld64())
            .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-dylib", "-o"])
            .arg(&out)
            .args([&lib, &stub])
            .args(flags)
            .checked_as("ld64.lld");
        let mut lld = section_names(&std::fs::read(out).unwrap());
        let mut ours = link("cmp.dylib", flags);
        lld.sort();
        ours.sort();
        // lld keeps an empty __unwind_info; the data sections must agree.
        lld.retain(|name| !name.starts_with("__TEXT"));
        ours.retain(|name| !name.starts_with("__TEXT"));
        assert_eq!(ours, lld, "{flags:?}");
    }
}

/// `-Z` leaves out the default search directories, which `-syslibroot`
/// re-roots; an explicit `-L` still finds the library.
#[test]
fn z_drops_the_default_search_directories() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::copy(&stub, root.join("usr/lib/libSystem.tbd")).unwrap();
    let root = root.to_str().unwrap();
    let main = t.cc("main.c", POINTERS);
    ld64_link_ok(&t, "arm64", "a", &[&main], &["-syslibroot", root, "-lSystem"]);
    let error = ld64_link_err(&t, &[&main], &["-syslibroot", root, "-Z", "-lSystem"]);
    assert!(error.contains("library -lSystem not found"), "{error}");
    ld64_link_ok(&t, "arm64", "b", &[&main], &["-syslibroot", root, "-Z", "-L/usr/lib", "-lSystem"]);
    // --print-dylib-search reports each path tried.
    let (_, output) = ld64_link(&t, "arm64", "c", &[&main], &["-syslibroot", root, "--print-dylib-search", "-lSystem"]);
    assert_success(&output, "--print-dylib-search");
    // Paths join with the host's separator.
    let stdout = String::from_utf8_lossy(&output.stdout).replace('\\', "/");
    assert!(stdout.contains("usr/lib/libSystem.tbd, found"), "{stdout}");
}

/// ld64.lld traces the dylib search when `RC_TRACE_DYLIB_SEARCHING` is set,
/// to any value, as `--print-dylib-search` does. Bald ignored it.
#[test]
fn rc_trace_dylib_searching_prints_the_dylib_search() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let lib = t.path("lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::copy(&stub, lib.join("libSystem.tbd")).unwrap();
    let main = t.cc("main.c", POINTERS);
    let dir = t.path("");
    let link = |trace: Option<&str>| {
        let mut command = uncached(bald_test_support_base::bald_as(&dir, "ld64.lld"));
        command.current_dir(&dir).env_remove("RC_TRACE_DYLIB_SEARCHING");
        if let Some(value) = trace {
            command.env("RC_TRACE_DYLIB_SEARCHING", value);
        }
        let output = command
            .args(["--no-fork", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-o", "a.out"])
            .arg("-L")
            .arg(&lib)
            .arg("-lSystem")
            .arg(&main)
            .checked_as("ld64.lld");
        String::from_utf8_lossy(&output.stdout).replace('\\', "/")
    };
    assert!(!link(None).contains("searched"), "{}", link(None));
    for value in ["1", "0"] {
        let stdout = link(Some(value));
        assert!(stdout.contains("lib/libSystem.tbd, found"), "{value:?}: {stdout}");
    }
}

/// `-no_data_in_code_info` drops LC_DATA_IN_CODE; `-data_in_code_info`
/// and `-function_starts` are the defaults.
#[test]
fn data_in_code_info_toggles_its_command() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let count = |image: &[u8]| (load_commands(image).iter()).filter(|c| c.cmd == LC_DATA_IN_CODE).count();
    let base = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &[]);
    assert_eq!(count(&base), 1);
    let without = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-no_data_in_code_info"]);
    assert_eq!((count(&without), Le::get_at::<u32>(&without, 16)), (0, Le::get_at::<u32>(&base, 16) - 1));
    let again = ld64_link_ok(
        &t,
        "arm64",
        "a.out",
        &[&main, &stub],
        &["-no_data_in_code_info", "-data_in_code_info", "-function_starts"],
    );
    assert_eq!(again, base);
}

/// Options whose effect is already Bald's behaviour change nothing in the
/// output; options whose effect Bald lacks are refused, never ignored.
#[test]
fn no_op_options_are_byte_identical_and_unsupported_ones_fail() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let base = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &[]);
    for option in [
        &["-no_implicit_dylibs"][..],
        &["-reproducible"],
        &["-no_objc_category_merging"],
        &["-no_objc_relative_method_lists"],
        &["-objc_stubs_fast"],
        &["-no_encryption"],
        &["-noall_load"],
        &["-arch_errors_fatal"],
        &["-no_dtrace_dof"],
        &["-dylinker_install_name", "/usr/lib/dyld"],
        &["-client_name", "Foo"],
        &["--no-tail-merge-strings"],
        // As in ld64.lld, the last of a refused option and its negation wins.
        &["-objc_category_merging", "-no_objc_category_merging"],
        &["-objc_relative_method_lists", "-no_objc_relative_method_lists"],
        &["--tail-merge-strings", "--no-tail-merge-strings"],
        &["--separate-cstring-literal-sections"],
        &["--keep-icf-stabs"],
        &["--no-warn-thin-archive-missing-members"],
        &["--no-warn-duplicate-rpath"],
        &["--read-workers=4"],
        &["-execute"],
        // LTO cache pruning, with no bitcode to compile.
        &["-max_relative_cache_size_lto", "10"],
        &["-prune_after_lto", "10"],
        &["-prune_interval_lto", "-1"],
        // Balanced-partitioning options that order nothing, as ld64.lld
        // reads them: the last of each wins, and the profile is only read
        // for startup ordering.
        &["--bp-compression-sort=none"],
        &["--compression-sort=none"],
        &["--bp-compression-sort=both", "--compression-sort=none"],
        &["--bp-startup-sort=none"],
        &["--bp-compression-sort-startup-functions", "--no-bp-compression-sort-startup-functions"],
        &["--compression-sort-startup-functions", "--no-compression-sort-startup-functions"],
        &["--no-bp-compression-sort-startup-functions"],
        &["--verbose-bp-section-orderer"],
        &["--irpgo-profile=missing.profdata"],
        &["--irpgo-profile", "missing.profdata"],
    ] {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], option);
        assert!(image == base, "{option:?} changed the output");
    }
    for option in [&["-init_offsets"][..], &["-encryptable"], &["-mcpu", "apple-m1"], &["--cs-profile-path=x"]] {
        let (_, output) = ld64_link(&t, "arm64", "accepted.out", &[&main, &stub], option);
        assert_success(&output, &format!("bald {option:?}"));
    }
    for option in [
        &["-interposable"][..],
        &["-multi_module"],
        &["-objc_category_merging"],
        &["--tail-merge-strings"],
        &["--no-tail-merge-strings", "--tail-merge-strings"],
        &["-no_objc_relative_method_lists", "-objc_relative_method_lists"],
        &["--check-category-conflicts"],
        &["--compression-sort=both"],
        &["--bp-compression-sort=function"],
        &["--bp-compression-sort=none", "--bp-compression-sort=data"],
        &["--bp-startup-sort=function", "--irpgo-profile=missing.profdata"],
        &["--irpgo-profile-sort=missing.profdata"],
        &["--bp-compression-sort-startup-functions"],
        &["--no-compression-sort-startup-functions", "--compression-sort-startup-functions"],
        &["-save-temps"],
    ] {
        let error = ld64_link_err(&t, &[&main, &stub], option);
        assert!(
            error.contains(&format!(
                "option {} is not supported by bald",
                option.last().unwrap().split('=').next().unwrap()
            )) || error.contains(&format!("option {} is not supported by bald", option[0].split('=').next().unwrap())),
            "{option:?}: {error}"
        );
    }
}

/// In an ld64 command line an unknown single-dash option is unknown, not a
/// GNU short option with its value joined (`-bogus_option` as `-b`).
#[test]
fn unknown_ld64_options_are_unknown_flags() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    for option in ["-bogus_option", "-mystery", "-obscure", "-everything", "-hfoo", "-zwhat"] {
        let error = ld64_link_err(&t, &[&main, &stub], &[option]);
        assert!(error.contains(&format!("unknown flag: {option}")), "{option}: {error}");
    }
}

/// `-rpath` repeats are dropped, warning unless `--no-warn-duplicate-rpath`:
/// dyld refuses an image that repeats an LC_RPATH.
#[test]
fn duplicate_rpaths_are_dropped() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let flags = ["-rpath", "/a", "-rpath", "/b", "-rpath", "/a"];
    let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], &flags);
    assert_success(&output, "bald -rpath");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("duplicate -rpath '/a' ignored"), "{stderr}");
    let image = std::fs::read(path).unwrap();
    let rpaths = (load_commands(&image).into_iter()).filter(|c| c.cmd == LC_RPATH).count();
    assert_eq!(rpaths, 2);
    let quiet = [&flags[..], &["--no-warn-duplicate-rpath"]].concat();
    let (_, output) = ld64_link(&t, "arm64", "b.out", &[&main, &stub], &quiet);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("duplicate -rpath"));
}

/// The auto-linking options: `-ignore_auto_link` and
/// `--ignore-auto-link-option` skip LC_LINKER_OPTION libraries,
/// `--strict-auto-link` warns of missing ones, `-force_load_swift_libs`
/// loads a `-lswift*` archive whole.
#[test]
fn auto_link_options() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let main = t.cc(
        "main.s",
        ".linker_option \"-lext\"\n.linker_option \"-lmissing\"\n.linker_option \"-lswiftKeep\"\n\
         .text\n.globl _main\n.p2align 2\n_main: b _ext\n",
    );
    let ext = t.cc("ext.c", "int ext(void) { return 0; }");
    t.archive("libext.a", &[&ext]);
    let kept = t.cc("kept.c", "int kept(void) { return 1; }");
    t.archive("libswiftKeep.a", &[&kept]);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let link =
        |out: &str, flags: &[&str]| ld64_link(&t, "arm64", out, &[&main, &stub], &[&["-L", &dir][..], flags].concat());
    let (path, output) = link("a.out", &[]);
    assert_success(&output, "auto-linked");
    assert!(String::from_utf8_lossy(&output.stderr).is_empty());
    assert!(!nm(&path).contains("_kept"));
    for flags in [&["-ignore_auto_link"][..], &["--ignore-auto-link-option", "ext"], &["--ignore-auto-link-option=ext"]]
    {
        let (_, output) = link("b.out", flags);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains("undefined symbol _ext"), "{flags:?}: {stderr}");
    }
    let (_, output) = link("c.out", &["--strict-auto-link"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && stderr.contains("auto-linked library not found for -lmissing"), "{stderr}");
    let (path, output) = link("d.out", &["-force_load_swift_libs"]);
    assert_success(&output, "-force_load_swift_libs");
    assert!(nm(&path).contains("_kept"));
}

/// `-non_global_symbols_strip_list` drops the locals it lists and
/// `-non_global_symbols_no_strip_list` keeps only those.
#[test]
fn non_global_symbol_lists() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let main = t.cc(
        "main.c",
        "static int __attribute__((noinline)) keep_me(int x) { return x + 1; }\n\
         static int __attribute__((noinline)) drop_me(int x) { return x + 2; }\n\
         int main(int c, char **v) { return keep_me(c) + drop_me(c); }",
    );
    let list = t.path("list.txt");
    std::fs::write(&list, "_drop*\n").unwrap();
    let list = list.to_str().unwrap();
    let locals = |flags: &[&str]| {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], flags);
        let mut names: Vec<String> =
            (symbol_table(&image).into_iter()).filter(|s| s.name.ends_with("_me")).map(|s| s.name).collect();
        names.sort();
        names
    };
    assert_eq!(locals(&[]), ["_drop_me", "_keep_me"]);
    assert_eq!(locals(&["-non_global_symbols_strip_list", list]), ["_keep_me"]);
    assert_eq!(locals(&["-non_global_symbols_no_strip_list", list]), ["_drop_me"]);
}

/// `-export_dynamic` keeps an executable's globals through dead stripping,
/// as lld does.
#[test]
fn export_dynamic_keeps_globals_under_dead_strip() {
    let Some((t, stub, main)) =
        stub_object("main.c", "int unused_global(void) { return 7; }\nint main(void) { return 0; }")
    else {
        return;
    };
    let has = |flags: &[&str]| {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], flags);
        symbol_table(&image).iter().any(|s| s.name == "_unused_global")
    };
    assert!(!has(&["-dead_strip"]));
    assert!(has(&["-dead_strip", "-export_dynamic"]));
}

/// `--deduplicate-strings` folds identical C strings even when nothing
/// else splits sections into atoms; `--no-deduplicate-strings` never does.
#[test]
fn deduplicate_strings_options() {
    let Some((t, stub, a)) = stub_object("a.c", "const char *a(void) { return \"hello world\"; }") else { return };
    let b = t.cc("b.c", "const char *b(void) { return \"hello world\"; }\nint main(void) { return 0; }");
    let cstrings = |flags: &[&str]| {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&a, &b, &stub], flags);
        section(&image, "__cstring").unwrap().size
    };
    assert_eq!(cstrings(&["--deduplicate-strings"]), 12);
    assert_eq!(cstrings(&["--no-deduplicate-strings"]), 24);
    assert_eq!(cstrings(&["-dead_strip", "-export_dynamic"]), 12);
    assert_eq!(cstrings(&["-dead_strip", "-export_dynamic", "--no-deduplicate-strings"]), 24);
}

/// Export and unexport patterns are ld64 globs: `*` anywhere, `?` and
/// `[...]` classes, as ld64.lld matches them.
#[test]
fn export_patterns_are_globs() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let lib = t.cc(
        "lib.c",
        "int foo_a_bar(void) { return 1; }\nint foo_bar(void) { return 2; }\n\
         int a_fx(void) { return 3; }\nint a_fxy(void) { return 4; }\n\
         int bar_one(void) { return 5; }\nint car_one(void) { return 6; }",
    );
    let names = ["_foo_a_bar", "_foo_bar", "_a_fx", "_a_fxy", "_bar_one", "_car_one"];
    let exported = |flags: &[&str]| {
        let mut all = vec!["-dylib", "-install_name", "/x/libg.dylib"];
        all.extend(flags);
        let (path, output) = ld64_link(&t, "arm64", "libg.dylib", &[&lib, &stub], &all);
        assert_success(&output, "bald");
        let text = exports_text(&path);
        let mut found: Vec<&str> =
            (names.into_iter()).filter(|name| text.split_whitespace().any(|word| word == *name)).collect();
        found.sort();
        found
    };
    let list = t.path("exp.txt");
    std::fs::write(&list, "_foo_*_bar\n_a_f?\n_[ab]ar_one\n").unwrap();
    assert_eq!(exported(&["-exported_symbols_list", list.to_str().unwrap()]), ["_a_fx", "_bar_one", "_foo_a_bar"]);
    assert_eq!(
        exported(&["-unexported_symbol", "_[!b]*_one", "-unexported_symbol", "_*_bar"]),
        ["_a_fx", "_a_fxy", "_bar_one"]
    );
}

/// A TBD version 5 stub is JSON: its install name, versions and exports
/// (including an inlined library's) link like the YAML forms'.
#[test]
fn json_text_stubs_link() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let tbd = t.path("libv5.tbd");
    std::fs::write(
        &tbd,
        r#"{
  "tapi_tbd_version": 5,
  "main_library": {
    "target_info": [ { "target": "arm64-macos" }, { "target": "x86_64-macos" } ],
    "install_names": [ { "name": "/usr/lib/libv5.dylib" } ],
    "current_versions": [ { "version": "1.2.3" } ],
    "compatibility_versions": [ { "version": "1.1" } ],
    "reexported_libraries": [ { "names": [ "/usr/lib/libv5inner.dylib" ] } ],
    "exported_symbols": [ { "data": { "global": [ "_v5_data" ] }, "text": { "global": [ "_v5_fn" ] } } ]
  },
  "libraries": [ {
    "target_info": [ { "target": "arm64-macos" }, { "target": "x86_64-macos" } ],
    "install_names": [ { "name": "/usr/lib/libv5inner.dylib" } ],
    "exported_symbols": [ { "text": { "global": [ "_v5_inner" ] } } ]
  } ]
}"#,
    )
    .unwrap();
    let main = t.cc(
        "main.c",
        "extern int v5_fn(void), v5_inner(void), v5_data;\n\
         int main(void) { return v5_fn() + v5_inner() + v5_data; }",
    );
    let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main, &tbd, &stub], &[]);
    assert_success(&output, "bald");
    let headers = private_headers(&path);
    assert!(headers.contains("/usr/lib/libv5.dylib"), "{headers}");
    assert!(headers.contains("current version 1.2.3") && headers.contains("compatibility version 1.1.0"), "{headers}");
    let fixups = fixups_text(&path);
    for name in ["_v5_fn", "_v5_inner", "_v5_data"] {
        assert!(fixups.contains(name), "{name}: {fixups}");
    }
}

/// Apple's upward-library contract loads its operands and writes upward
/// dependency commands when producing a dylib.
#[test]
fn upward_library_options_load_their_operands() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let sdk = Sdk::or_stand_in();
    let dylibs = named_dylibs(&t, &sdk, &["up1", "up2"]);
    let main = t.cc("main.c", "int up1_fn(void), up2_fn(void);\nint main(void) { return up1_fn() + up2_fn(); }");
    let lib_dir = t.path("");
    let upward = ["-upward_library", dylibs[0].to_str().unwrap(), "-L", lib_dir.to_str().unwrap(), "-upward-lup2"];
    let (_, missing) = ld64_link(&t, "arm64", "missing", &[&main, &stub], &upward);
    assert_success(&missing, "upward operands supply both libraries");
    let inputs: [&Path; 4] = [&main, &stub, &dylibs[0], &dylibs[1]];
    let (path, output) = ld64_link(&t, "arm64", "a.out", &inputs, &upward);
    assert_success(&output, "bald");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ignored by ld64.lld"), "{stderr}");
    let image = std::fs::read(&path).unwrap();
    let loads = command_strings(&image, 0xc);
    for name in ["/x/libup1.dylib", "/x/libup2.dylib"] {
        assert!(loads.iter().any(|load| load == name), "{name}: {loads:?}");
    }
    let flags = [&["-dylib", "-install_name", "/x/libmain.dylib"][..], &upward].concat();
    let image = ld64_link_ok(&t, "arm64", "libmain.dylib", &inputs, &flags);
    let upward = command_strings(&image, 0x8000_0023);
    for name in ["/x/libup1.dylib", "/x/libup2.dylib"] {
        assert!(upward.iter().any(|load| load == name), "{name}: {upward:?}");
    }
    let loads = command_strings(&image, 0xc);
    assert!(loads.iter().any(|load| load == "/usr/lib/libSystem.B.dylib"), "{loads:?}");
}

/// `_objc_msgSend$<selector>` calls on x86-64 get ld64.lld's 13-byte
/// selector stubs: load the selector reference into %rsi and jump through
/// `_objc_msgSend`'s GOT slot.
#[test]
fn x86_64_objc_selector_stubs() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let objc = t.path("libobjc.tbd");
    std::fs::write(
        &objc,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
         install-name: '/usr/lib/libobjc.A.dylib'\nexports:\n\
         \x20 - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ _objc_msgSend ]\n...\n",
    )
    .unwrap();
    let calls = t.cc_for(
        "x86_64-apple-macos11",
        "calls.s",
        ".globl _main\n_main:\n  pushq %rbp\n  callq \"_objc_msgSend$alpha\"\n\
         \x20 callq \"_objc_msgSend$beta:with:\"\n  popq %rbp\n  retq\n",
    );
    let image = ld64_link_ok(&t, "x86_64", "a.out", &[&calls, &objc, &stub], &[]);
    let stubs = section(&image, "__objc_stubs").expect("__objc_stubs");
    assert_eq!(stubs.size, 26);
    let selrefs = section(&image, "__objc_selrefs").expect("__objc_selrefs");
    let got = section(&image, "__got").expect("__got");
    let at = stubs.file_offset as usize;
    for index in 0..2u64 {
        let code = &image[at + 13 * index as usize..][..13];
        assert_eq!(code[..3], [0x48, 0x8b, 0x35], "{code:x?}");
        assert_eq!(code[7..9], [0xff, 0x25], "{code:x?}");
        let stub = stubs.address + 13 * index;
        let target =
            |end: u64, field: usize| (stub + end).wrapping_add_signed(i64::from(Le::get_at::<u32>(code, field) as i32));
        let selref = target(7, 3);
        assert!((selrefs.address..selrefs.address + selrefs.size).contains(&selref), "{selref:#x}");
        let slot = target(13, 9);
        assert!((got.address..got.address + got.size).contains(&slot), "{slot:#x}");
    }
}

/// An object built for another architecture than `-arch` is skipped with
/// a warning, as ld64 and ld64.lld skip it, rather than linked as is.
#[test]
fn objects_for_another_arch_are_skipped() {
    let Some((t, stub, main)) = stub_object("main.c", "int main(void) { return 0; }") else { return };
    let other = t.cc_for("x86_64-apple-macos11", "other.c", "int other(void) { return 1; }");
    let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main, &other, &stub], &[]);
    assert_success(&output, "bald");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("has architecture x86_64 which is incompatible with target architecture arm64"),
        "{stderr}"
    );
    assert!(!symbol_table(&std::fs::read(path).unwrap()).iter().any(|s| s.name == "_other"));
    let (_, output) = ld64_link(&t, "x86_64", "b.out", &[&main, &stub], &[]);
    assert!(!output.status.success(), "an arm64-only link made an x86_64 output");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("has architecture arm64"), "{stderr}");
}

/// `-arch_errors_fatal` makes an object for another architecture an error,
/// as ld64 does, rather than skipping it.
#[test]
fn arch_errors_fatal_refuses_objects_for_another_arch() {
    let Some((t, stub, main)) = stub_object("main.c", "int main(void) { return 0; }") else { return };
    let other = t.cc_for("x86_64-apple-macos11", "other.c", "int other(void) { return 1; }");
    let fatal = ["-arch_errors_fatal"];
    let (_, output) = ld64_link(&t, "arm64", "a.out", &[&main, &other, &stub], &fatal);
    assert!(!output.status.success(), "a foreign object linked");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error") && stderr.contains("other.o has architecture x86_64 which is incompatible"),
        "{stderr}"
    );
    let (_, output) = ld64_link(&t, "arm64", "b.out", &[&main, &stub], &fatal);
    assert_success(&output, "bald -arch_errors_fatal without foreign objects");
}

/// `-flat_namespace` binds every import by flat lookup (ordinal -2) in both
/// fixup formats, and a flat-namespace dylib reaches its own exports
/// through bound slots so another image can interpose them, as ld64.lld.
#[test]
fn flat_namespace_binds_by_flat_lookup() {
    let Some((t, stub, main)) =
        stub_object("main.c", "int printf(const char *, ...);\nint main(void) { return printf(\"x\"); }")
    else {
        return;
    };
    let lib = t.cc(
        "lib.c",
        "int g(void) { return 7; }\nint gv = 3;\nint *pgv(void) { return &gv; }\n\
         int f(void) { return g(); }",
    );
    for format in ["-fixup_chains", "-no_fixup_chains"] {
        let (exe, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], &["-flat_namespace", format]);
        assert_success(&output, "bald");
        let fixups = fixups_text(&exe);
        assert!(
            fixups.lines().any(|l| l.contains("flat-namespace") && l.contains("_printf"))
                || fixups.contains("lib_ordinal = -2 (flat-namespace)"),
            "{format}: {fixups}"
        );
        assert!(!fixups.contains("(libSystem)"), "{format}: {fixups}");
        let (dylib, output) = ld64_link(
            &t,
            "arm64",
            "libf.dylib",
            &[&lib, &stub],
            &["-dylib", "-install_name", "/x/libf.dylib", "-flat_namespace", format],
        );
        assert_success(&output, "bald");
        let fixups = fixups_text(&dylib);
        assert!(fixups.contains("_g"), "{format}: {fixups}");
        assert!(fixups.contains("flat-namespace"), "{format}: {fixups}");
        // The call from f to g goes through g's stub.
        let image = std::fs::read(&dylib).unwrap();
        let stubs = section(&image, "__stubs").expect("__stubs");
        assert_eq!(stubs.size, 12, "{format}");
    }
}

/// `-r` applies `-exported_symbol(s_list)` and `-unexported_symbol(s_list)`:
/// a global the lists leave out becomes a private extern, which ld64 -r
/// makes static ("was a private external") unless `-keep_private_externs`.
#[test]
fn relocatable_output_applies_export_lists() {
    let Some(t) = Md::with_tools_quiet() else { return };
    let object =
        t.cc("lib.c", "int keep(void) { return 1; }\nint hide(void) { return 2; }\nint also(void) { return 3; }");
    let pext = |flags: &[&str]| {
        let mut all = vec!["-r", "-arch", "arm64"];
        all.extend(flags);
        let keep = flags.contains(&"-keep_private_externs");
        let path = t.link_to_ok("r.o", &[&object], &all);
        let mut hidden: Vec<String> = (symbol_table(&std::fs::read(path).unwrap()).into_iter())
            .filter(|s| s.n_type & 0x11 == if keep { 0x11 } else { 0x10 })
            .map(|s| s.name)
            .collect();
        hidden.sort();
        hidden
    };
    assert!(pext(&[]).is_empty());
    assert_eq!(pext(&["-exported_symbol", "_keep"]), ["_also", "_hide"]);
    assert_eq!(pext(&["-unexported_symbol", "_hid?"]), ["_hide"]);
    assert_eq!(pext(&["-unexported_symbol", "_hid?", "-keep_private_externs"]), ["_hide"]);
}

/// Every input's `__objc_imageinfo` becomes one 8-byte record, final link
/// or `-r`: class properties and class_ro signing only if all inputs have
/// them, and the simulator flag likewise, the Swift version the Swift inputs agree on, and the oldest Swift
/// language version, as ld64 merges them.
#[test]
fn objc_image_info_is_merged() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let info = |name: &str, flags: u32| {
        t.cc(
            name,
            &format!(
                ".section __DATA,__objc_imageinfo,regular,no_dead_strip\n\
                 .long 0\n.long {flags}\n.text\n.globl _f{flags}\n_f{flags}:\n  ret\n"
            ),
        )
    };
    let main = t.cc("main.c", "int main(void) { return 0; }");
    let properties = info("a.s", 0x40);
    let swift = info("b.s", 0x540);
    let plain = info("c.s", 0);
    let other_swift = info("d.s", 0x640);
    let merged = |inputs: &[&Path], relocatable: bool| {
        let image = if relocatable {
            std::fs::read(t.link_to_ok("r.o", inputs, &["-r", "-arch", "arm64"])).unwrap()
        } else {
            let mut all = inputs.to_vec();
            all.push(&main);
            all.push(&stub);
            ld64_link_ok(&t, "arm64", "a.out", &all, &[])
        };
        let info = section(&image, "__objc_imageinfo").expect("__objc_imageinfo");
        assert_eq!(info.size, 8);
        Le::get_at::<u32>(&image, info.file_offset as usize + 4)
    };
    // ld64 also keeps arm64e class_ro signing (0x10) when every input has
    // it, and the oldest Swift language version (bits 16-31).
    let signed = info("e.s", 0x50);
    let signed_swift = info("f.s", 0x0005_0550);
    let older_language = info("g.s", 0x0003_0540);
    let simulated = info("h.s", 0x60);
    let simulated_swift = info("i.s", 0x560);
    for relocatable in [false, true] {
        assert_eq!(merged(&[&properties, &swift], relocatable), 0x540);
        assert_eq!(merged(&[&properties, &swift, &plain], relocatable), 0x500);
        assert_eq!(merged(&[&signed, &signed_swift], relocatable), 0x0005_0550);
        assert_eq!(merged(&[&signed_swift, &older_language], relocatable), 0x0003_0540);
        assert_eq!(merged(&[&signed, &properties], relocatable), 0x40);
        // So is the simulator flag (0x20).
        assert_eq!(merged(&[&simulated, &simulated_swift], relocatable), 0x560);
        assert_eq!(merged(&[&simulated, &properties], relocatable), 0x40);
    }
    let error = ld64_link_err(&t, &[&swift, &other_swift, &main, &stub], &[]);
    assert!(error.contains("Swift version mismatch"), "{error}");
}

/// Order-file lines may name an architecture and an object before the
/// symbol. Matching prefixes constrain selection, while `-[Foo bar:]`-style
/// names keep their colons, as ld64.lld reads them.
#[test]
fn order_file_prefixes() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let main = t.cc(
        "main.c",
        "int a(void) { return 1; }\nint b(void) { return 2; }\nint c(void) { return 3; }\n\
         int m(void) __asm__(\"-[Foo bar:]\");\nint m(void) { return 4; }\n\
         int main(void) { return a() + b() + c() + m(); }",
    );
    let order = t.path("order.txt");
    std::fs::write(&order, "x86_64:_b\n-[Foo bar:]\narm64:main.o:_c\nlib.a(x.o):_a\n").unwrap();
    let (exe, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], &["-order_file", order.to_str().unwrap()]);
    assert_success(&output, "bald");
    let symbols = symbol_table(&std::fs::read(exe).unwrap());
    let [a, b, c, m] = ["_a", "_b", "_c", "-[Foo bar:]"]
        .map(|name| (symbols.iter()).find(|symbol| symbol.name == name).map(|symbol| symbol.n_value).unwrap());
    assert!(m < c && c < a && a < b, "{m:#x} {c:#x} {a:#x} {b:#x}");
}

/// A deployment target older than LC_BUILD_VERSION gets the
/// LC_VERSION_MIN_* command instead, as ld64.lld writes it.
#[test]
fn old_deployment_targets_get_version_min() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let main = t.cc_for("x86_64-apple-macos10.13", "main.c", "int main(void) { return 0; }");
    let version = |target: &str| {
        let (path, output) = t.link_to(
            "a.out",
            &[&main, &stub],
            &["--no-fork", "-arch", "x86_64", "-platform_version", "macos", target, "13.0"],
        );
        assert_success(&output, "bald");
        let image = std::fs::read(path).unwrap();
        let commands: Vec<u32> = load_commands(&image).iter().map(|c| c.cmd).collect();
        (commands.contains(&0x24), commands.contains(&0x32))
    };
    assert_eq!(version("10.13"), (true, false));
    assert_eq!(version("10.14"), (false, true));
}

/// ld64 options bald follows already are accepted: `-bind_at_load`,
/// `-keep_private_externs`, `-commons <treatment>`, and Xcode 15's
/// `-ld_classic`/`-ld_new` (not `-l` libraries); `-alias_list` reads
/// `-alias` pairs from a file.
#[test]
fn bind_at_load_commons_and_alias_list() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let base = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &[]);
    for option in [
        &["-bind_at_load"][..],
        &["-keep_private_externs"],
        &["-commons", "ignore_dylibs"],
        &["-ld_classic"],
        &["-ld_new"],
    ] {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], option);
        assert!(image == base, "{option:?} changed the output");
    }
    let list = t.path("aliases.txt");
    std::fs::write(&list, "# comment\n_main _other_main\n").unwrap();
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-alias_list", list.to_str().unwrap()]);
    let symbols = symbol_table(&image);
    let address = |name: &str| symbols.iter().find(|s| s.name == name).map(|s| s.n_value);
    assert!(address("_other_main").is_some());
    assert_eq!(address("_other_main"), address("_main"));
}

#[test]
fn aliases_root_otherwise_dead_targets() {
    let Some((t, stub, main)) = stub_object("main.c", "int unused(void) { return 7; } int main(void) { return 0; }")
    else {
        return;
    };
    let list = t.path("aliases.txt");
    std::fs::write(&list, "_unused _kept\n").unwrap();
    for flags in
        [vec!["-dead_strip", "-alias", "_unused", "_kept"], vec!["-dead_strip", "-alias_list", list.to_str().unwrap()]]
    {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &flags);
        let symbols = symbol_table(&image);
        assert!(symbols.iter().any(|symbol| symbol.name == "_kept"));
        assert!(symbols.iter().any(|symbol| symbol.name == "_unused"));
    }
}

/// ld64 options ld64.lld accepts with a warning: Bald accepts them too,
/// warning that it ignores them, and links the same image; `-lazy-l` and
/// `-lazy_library` are plain dependencies, `-multiply_defined` takes any
/// treatment, and `-unaligned_pointers` is not `-u naligned_pointers`.
#[test]
fn ignored_ld64_options_warn_and_link_the_same_image() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let list = t.path("list.txt");
    std::fs::write(&list, "_main\n").unwrap();
    let list = list.to_str().unwrap();
    let base = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &[]);
    for option in [
        &["-random_uuid"][..],
        &["-bitcode_bundle"],
        &["-keep_dwarf_unwind"],
        &["-no_keep_dwarf_unwind"],
        &["-warn_compact_unwind"],
        &["-no_eh_labels"],
        &["-merge_zero_fill_sections"],
        &["-dirty_data_list", list],
        &["-order_file_statistics"],
        &["-exported_symbols_order", list],
        &["-allow_dead_duplicates"],
        &["-sectobjectsymbols", "__TEXT", "__text"],
    ] {
        let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], option);
        assert_success(&output, &format!("bald {option:?}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("is ignored by bald"), "{option:?}: {stderr}");
        assert!(std::fs::read(path).unwrap() == base, "{option:?} changed the output");
    }
    for option in [
        &["-not_for_dyld_shared_cache"][..],
        &["-debug_variant"],
        &["-no_warn_inits"],
        &["-no_weak_imports"],
        &["-no_inits"],
        &["-multiply_defined", "warning"],
        &["-multiply_defined_unused", "error"],
        &["-unaligned_pointers", "warning"],
        &["-weak_reference_mismatches", "non-weak"],
    ] {
        let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], option);
        assert_success(&output, &format!("bald {option:?}"));
        assert!(output.stderr.is_empty(), "{option:?}");
        assert!(std::fs::read(path).unwrap() == base, "{option:?} changed the output");
    }
    let stub = stub.to_str().unwrap();
    let dir = Path::new(stub).parent().unwrap().to_str().unwrap();
    for option in [&["-lazy_library", stub][..], &["-L", dir, "-lazy-lSystem"]] {
        let (path, output) = ld64_link(&t, "arm64", "a.out", &[&main], option);
        assert_success(&output, &format!("bald {option:?}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("deprecated"), "{option:?}: {stderr}");
        assert!(std::fs::read(path).unwrap() == base, "{option:?} changed the output");
    }
    let stderr = ld64_link_err(&t, &[&main, Path::new(stub)], &["-ubogus"]);
    assert!(stderr.contains("unknown flag: -ubogus"), "{stderr}");
}

/// `-no_weak_imports` refuses a weak import and `-no_inits` a static
/// initializer, with ld64's messages.
#[test]
fn no_weak_imports_and_no_inits_refuse_what_they_name() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let weak = t.cc(
        "weak.c",
        "extern int printf(const char *, ...) __attribute__((weak_import));\n\
         int main(void) { return printf ? printf(\"x\") : 0; }",
    );
    ld64_link_ok(&t, "arm64", "a.out", &[&weak, &stub], &[]);
    let stderr = ld64_link_err(&t, &[&weak, &stub], &["-no_weak_imports"]);
    assert!(
        stderr.contains("weak import of symbol '_printf' not supported because of option: -no_weak_imports"),
        "{stderr}"
    );
    let init = t.cc("init.c", "__attribute__((constructor)) static void f(void) {}\nint main(void) { return 0; }");
    ld64_link_ok(&t, "arm64", "a.out", &[&init, &stub], &["-no_warn_inits"]);
    let stderr = ld64_link_err(&t, &[&init, &stub], &["-no_inits"]);
    assert!(stderr.contains("static initializer found in"), "{stderr}");
}

#[test]
fn segment_order_and_segalign_place_segments_around_fixed_addresses() {
    let Some((t, _, object)) = stub_object(
        "order.c",
        "__attribute__((section(\"__A,__a\"))) int a = 1;\n\
         __attribute__((section(\"__B,__b\"))) int b = 2;\n\
         __attribute__((section(\"__C,__c\"))) int c = 3;",
    ) else { return };
    let image = ld64_link_ok(
        &t, "arm64", "ordered", &[&object],
        &["-bundle", "-no_fixup_chains", "-segalign", "0x1000",
          "-segment_order", "__TEXT:__C:__B:__A:__LINKEDIT",
          "-segaddr", "__B", "0x100008000"],
    );
    let segments = segments(&image);
    let addr = |name: &str| segments.iter().find(|s| s.name == name).unwrap().vmaddr;
    assert_eq!(addr("__B"), 0x100008000);
    assert_eq!(segments.iter().find(|s| s.name == "__TEXT").unwrap().vmsize, 0x1000);
    assert_eq!(addr("__C"), addr("__TEXT") + 0x1000);
    assert!(addr("__TEXT") < addr("__C") && addr("__C") < addr("__B") && addr("__B") < addr("__A"));
    assert!(segments.iter().filter(|s| ["__C", "__B", "__A"].contains(&s.name.as_str())).all(|s| s.vmaddr % 0x1000 == 0));
}

#[test]
fn text_segaddr_applies_to_header_and_sections() {
    let Some((t, _, object)) = stub_object("bundle.c", "int exported(void) { return 42; }") else { return };
    let image = ld64_link_ok(
        &t,
        "arm64",
        "bundle",
        &[&object],
        &["-bundle", "-segaddr", "__TEXT", "0xfffffff007304000", "-no_fixup_chains"],
    );
    let text = segments(&image).into_iter().find(|segment| segment.name == "__TEXT").unwrap();
    let code = section(&image, "__text").unwrap();
    assert_eq!(text.vmaddr, 0xfffffff007304000);
    assert!(code.address >= text.vmaddr && code.address + code.size <= text.vmaddr + text.vmsize);
}

#[test]
fn kext_relocations_preserve_local_slots_and_name_imports() {
    let Some((t, _, object)) = stub_object(
        "kext-fixups.c",
        "int local = 7; int *local_pointer = &local; extern int imported(void); int call(void) { return imported(); }",
    ) else { return };
    let image = ld64_link_ok(
        &t, "arm64", "kext-fixups", &[&object],
        &["-kext", "-image_base", "0xfffffff007304000", "-undefined", "dynamic_lookup"],
    );
    let dysym = load_commands(&image).into_iter().find(|c| c.cmd == 0xb).unwrap().offset;
    let ext = Le::get_at::<u32>(&image, dysym + 64) as usize;
    let next = Le::get_at::<u32>(&image, dysym + 68) as usize;
    let loc = Le::get_at::<u32>(&image, dysym + 72) as usize;
    let nloc = Le::get_at::<u32>(&image, dysym + 76) as usize;
    let symbols = symbol_table(&image);
    let address = |name: &str| symbols.iter().find(|s| s.name == name).unwrap().n_value;
    let base = segments(&image).iter().map(|s| s.vmaddr).min().unwrap();
    let slot_address = address("_local_pointer");
    let data = section(&image, "__data").unwrap();
    let file = (slot_address - data.address + u64::from(data.file_offset)) as usize;
    assert_eq!(Le::get_at::<u64>(&image, file), address("_local"));
    assert!((0..nloc).any(|i| {
        let at = loc + i * 8;
        u64::from(Le::get_at::<u32>(&image, at)) + base == slot_address
            && Le::get_at::<u32>(&image, at + 4) == 3 << 25
    }));
    assert!((0..next).any(|i| {
        let word = Le::get_at::<u32>(&image, ext + i * 8 + 4);
        word >> 24 == ((3 << 1) | (1 << 3))
            && symbols[(word & 0xffffff) as usize].name == "_imported"
    }));
}

#[test]
fn kext_rejects_import_pointer_with_addend() {
    let Some((t, _)) = stub_libsystem() else { return };
    let object = t.cc_for(
        "arm64-apple-macos11",
        "kext-import-addend.s",
        ".data\n.globl _slot\n_slot: .quad _imported + 8\n",
    );
    let error = ld64_link_err(
        &t, &[&object],
        &["-kext", "-image_base", "0xfffffff007304000", "-undefined", "dynamic_lookup"],
    );
    assert!(error.contains("unsupported authentication, addend, or weak binding"), "{error}");
}

#[test]
fn kext_authenticated_local_pointer_keeps_schema_and_linked_target() {
    let Some((t, _)) = stub_libsystem() else { return };
    let object = t.cc_for(
        "arm64e-apple-macos13",
        "kext-auth.s",
        ".text\n.globl _target\n_target: ret\n\
         .data\n.p2align 3\n.globl _slot\n_slot: .quad _target\n",
    );
    let mut input = std::fs::read(&object).unwrap();
    let data = section(&input, "__data").unwrap();
    assert_eq!(data.nreloc, 1);
    let relocation = data.reloff as usize;
    let info = Le::get_at::<u32>(&input, relocation + 4);
    input[relocation + 4..relocation + 8].copy_from_slice(&((info & 0x0fff_ffff) | (11 << 28)).to_le_bytes());
    let scheme = (0xbeefu64 << 32) | (1 << 48) | (2 << 49);
    input[data.file_offset as usize..data.file_offset as usize + 8].copy_from_slice(&scheme.to_le_bytes());
    std::fs::write(&object, input).unwrap();
    let image = ld64_link_ok(
        &t, "arm64e", "kext-auth", &[&object],
        &["-kext", "-image_base", "0xfffffff007304000"],
    );
    let symbols = symbol_table(&image);
    let address = |name: &str| symbols.iter().find(|s| s.name == name).unwrap().n_value;
    let data = section(&image, "__data").unwrap();
    let file = (address("_slot") - data.address + u64::from(data.file_offset)) as usize;
    assert_eq!(Le::get_at::<u64>(&image, file), (1 << 63) | scheme | (address("_target") & 0xffff_ffff));
    let dysym = load_commands(&image).into_iter().find(|c| c.cmd == 0xb).unwrap().offset;
    let loc = Le::get_at::<u32>(&image, dysym + 72) as usize;
    let nloc = Le::get_at::<u32>(&image, dysym + 76) as usize;
    let base = segments(&image).iter().map(|s| s.vmaddr).min().unwrap();
    assert!((0..nloc).any(|i| u64::from(Le::get_at::<u32>(&image, loc + i * 8)) + base == address("_slot")));
}
/// `-image_base`/`-seg1addr` move a dylib with classic fixups, as ld64
/// does: its segments, symbols and rebased pointers. ld64 ignores them,
/// warning, for a PIE executable and with chained fixups.
#[test]
fn image_base_moves_a_dylib_with_classic_fixups() {
    let Some((t, stub, lib)) = stub_object("lib.c", "int local = 5;\nint *ptr = &local;") else { return };
    let dylib = ["-dylib", "-install_name", "/x/libb.dylib"];
    let moved = |base: &str| {
        let flags = [&dylib[..], &["-image_base", base]].concat();
        ld64_link_ok(&t, "arm64", "libb.dylib", &[&lib, &stub], &flags)
    };
    for image in [moved("0x20000000"), moved("0x1fffc001")] {
        let symbols = symbol_table(&image);
        let address = |name: &str| symbols.iter().find(|s| s.name == name).unwrap().n_value;
        assert_eq!(address("__mh_dylib_header"), 0x2000_0000);
        let data = section(&image, "__data").unwrap();
        let slot = (address("_ptr") - data.address + u64::from(data.file_offset)) as usize;
        let pointer = u64::from_le_bytes(image[slot..slot + 8].try_into().unwrap());
        assert_eq!(pointer, address("_local"));
        assert!(segments(&image).iter().any(|s| s.name == "__TEXT" && s.vmaddr == 0x2000_0000));
    }
    let (_, output) = ld64_link(
        &t,
        "arm64",
        "libb.dylib",
        &[&lib, &stub],
        &[&dylib[..], &["-seg1addr", "0x20000000", "-fixup_chains"]].concat(),
    );
    assert_success(&output, "bald -fixup_chains");
    assert!(String::from_utf8_lossy(&output.stderr).contains("disabled with chained fixups"));
    let main = t.cc("main.c", POINTERS);
    let (_, output) = ld64_link(&t, "arm64", "a.out", &[&main, &stub], &["-image_base", "0x20000000"]);
    assert_success(&output, "bald");
    assert!(String::from_utf8_lossy(&output.stderr).contains("-image_base will be ignored"));
}

/// A non-PIE x86-64 executable has classic fixups, so `-image_base` is not
/// dropped as it is with chained ones: bald lays it out at the chosen base,
/// with __PAGEZERO spanning up to it, as ld64 lays out a kernel image.
#[test]
fn image_base_moves_a_static_executable() {
    let Some(t) = Md::with_tools() else { return };
    let main =
        t.compile(&["clang", "-target", "x86_64-apple-macos11"], "nopie.s", ".globl _main\n_main:\n  ret\n", &[]);
    // From macOS 13 an x86-64 image has chained fixups by default; `-no_pie`
    // turns them off.
    let base = ["--no-fork", "-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0"];
    let image = ld64_link_ok(
        &t,
        "x86_64",
        "nopie",
        &[&main],
        &[&base[..], &["-static", "-e", "_main", "-no_pie", "-image_base", "0x200000000"]].concat(),
    );
    let text = segments(&image).into_iter().find(|s| s.name == "__TEXT").unwrap();
    assert_eq!(text.vmaddr, 0x2_0000_0000);
    assert!(segments(&image).iter().any(|s| s.name == "__PAGEZERO"));
}

/// A common symbol without an alignment of its own is aligned to its size,
/// up to `-max_default_common_align` (ld64's default 0x8000).
#[test]
fn commons_without_alignment_align_to_their_size() {
    let Some((t, stub, commons)) =
        stub_object("commons.s", ".comm _odd, 0x101\n.comm _big, 0x100\n.globl _main\n_main:\n  ret\n")
    else {
        return;
    };
    let address = |flags: &[&str]| {
        let image = ld64_link_ok(&t, "arm64", "a.out", &[&commons, &stub], flags);
        let symbols = symbol_table(&image);
        ["_odd", "_big"].map(|name| symbols.iter().find(|s| s.name == name).unwrap().n_value)
    };
    let [odd, big] = address(&[]);
    assert_eq!((odd % 0x200, big % 0x100), (0, 0), "{odd:#x} {big:#x}");
    let [odd, big] = address(&["-max_default_common_align", "0x2"]);
    assert_eq!((odd % 2, big % 2), (0, 0), "{odd:#x} {big:#x}");
    assert!(odd % 0x200 != 0 || big % 0x100 != 0, "{odd:#x} {big:#x}");
}

/// A public library (in `/usr/lib`, or a top-level framework in
/// `/System/Library/Frameworks`) that a linked dylib re-exports is linked
/// directly, as ld64 and ld64.lld link it: its own LC_LOAD_DYLIB, after the
/// command line's, and binds of its symbols name it. A private one's
/// symbols bind to the re-exporting dylib. An unused public library gets no
/// load command; `-no_implicit_dylibs` binds everything to the umbrella.
#[test]
fn reexported_public_dylibs_are_linked_directly() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let umbrella = t.path("libUmb.tbd");
    std::fs::write(
        &umbrella,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libUmb.dylib'\nreexported-libraries:\n\
         \x20 - targets: [ arm64-macos ]\n\
         \x20   libraries: [ '/usr/lib/libPub.dylib', '/usr/local/lib/libPriv.dylib',\n\
         \x20                '/System/Library/Frameworks/Pubf.framework/Versions/A/Pubf' ]\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _umb ]\n\
         --- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libPub.dylib'\ncurrent-version: 5\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _pub ]\n\
         --- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/local/lib/libPriv.dylib'\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _priv ]\n...\n",
    )
    .unwrap();
    let framework = t.path("sdk/System/Library/Frameworks/Pubf.framework");
    std::fs::create_dir_all(&framework).unwrap();
    std::fs::write(
        framework.join("Pubf.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/System/Library/Frameworks/Pubf.framework/Versions/A/Pubf'\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _framework ]\n...\n",
    )
    .unwrap();
    let sdk = t.path("sdk");
    let syslibroot = ["-syslibroot", sdk.to_str().unwrap()];
    let all = t.cc(
        "all.c",
        "int umb(void), pub(void), priv(void), framework(void);\n\
         int main(void) { return umb() + pub() + priv() + framework(); }",
    );
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&all, &stub, &umbrella], &syslibroot);
    let pubf = "/System/Library/Frameworks/Pubf.framework/Versions/A/Pubf";
    let loads = ["/usr/lib/libSystem.B.dylib", "/usr/lib/libUmb.dylib", pubf, "/usr/lib/libPub.dylib"];
    assert_eq!(command_strings(&image, 0xc), loads);
    let path = t.path("a.out");
    let binds = fixups_text(&path);
    for (symbol, dylib) in [("_umb", "libUmb"), ("_priv", "libUmb"), ("_pub", "libPub"), ("_framework", "Pubf")] {
        assert!(
            binds.lines().any(|line| line.contains(symbol) && line.contains(dylib)),
            "{symbol} from {dylib}: {binds}"
        );
    }
    let some = t.cc("some.c", "int umb(void), priv(void);\nint main(void) { return umb() + priv(); }");
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&some, &stub, &umbrella], &syslibroot);
    assert_eq!(command_strings(&image, 0xc), &loads[..2]);
    let flags = [&syslibroot[..], &["-no_implicit_dylibs"]].concat();
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&all, &stub, &umbrella], &flags);
    assert_eq!(command_strings(&image, 0xc), &loads[..2]);
}

/// The export trie of `image`, as llvm-objdump prints it.
fn exports_trie(image: &Path) -> Vec<String> {
    let output = llvm_tool("llvm-objdump")
        .args(["--macho", "--exports-trie"])
        .arg(image)
        .checked_as("llvm-objdump --exports-trie");
    let mut lines: Vec<String> = (String::from_utf8_lossy(&output.stdout).lines())
        .filter(|line| line.contains('_') && !line.ends_with(':'))
        .map(|line| match line.split_once("  ") {
            // An address differs between linkers; the name does not.
            Some((address, name)) if address.starts_with("0x") => format!("defined {name}"),
            _ => line.trim().to_string(),
        })
        .collect();
    lines.sort();
    lines
}

/// A dylib re-exports a dylib's symbols that `-reexported_symbols_list`
/// names, or an export list does, as ld64 does: an export-trie entry with
/// EXPORT_SYMBOL_FLAGS_REEXPORT and the dylib's ordinal (weak if the
/// dylib's definition is, which makes the image MH_WEAK_DEFINES), and an
/// undefined symbol, with classic and chained fixups alike. ld64.lld 23
/// writes the same for an export list. A listed name the image defines, or
/// nothing defines, is an error, and so is the list outside a dylib.
#[test]
fn reexported_symbols_list_reexports_dylib_symbols() {
    let Some((t, _)) = stub_libsystem() else {
        return;
    };
    let stub = t.path("libSys.tbd");
    std::fs::write(
        &stub,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ arm64-macos ]\n\
         \x20   symbols: [ dyld_stub_binder, _printf, _puts ]\n    weak-symbols: [ _weak ]\n...\n",
    )
    .unwrap();
    let lib = t.cc("lib.c", "int puts(const char *);\nint lib_fn(void) { return puts(\"x\"); }");
    let list = t.path("reexports.txt");
    std::fs::write(&list, "_printf\n_weak\n_pu*\n").unwrap();
    let list = list.to_str().unwrap();
    let dylib = ["-dylib", "-install_name", "/x/libr.dylib"];
    let expected = [
        "[re-export] _printf (from libSystem)",
        "[re-export] _puts (from libSystem)",
        "[re-export] _weak [weak_def] (from libSystem)",
        "defined _lib_fn",
    ];
    for version in ["11.0", "13.0"] {
        let platform = ["-platform_version", "macos", version, version];
        let flags = [&dylib[..], &platform, &["-reexported_symbols_list", list]].concat();
        let image = ld64_link_ok(&t, "arm64", "libr.dylib", &[&lib, &stub], &flags);
        let path = t.path("libr.dylib");
        assert_eq!(exports_trie(&path), expected, "macOS {version}");
        assert!(header_flags(&path).contains("WEAK_DEFINES"), "macOS {version}");
        let undefined: Vec<String> =
            (symbol_table(&image).into_iter()).filter(|symbol| symbol.n_type == 1).map(|symbol| symbol.name).collect();
        assert_eq!(undefined, ["_puts", "_printf", "_weak"], "macOS {version}");
    }
    // An export list re-exports the dylib symbols it names, as ld64.lld 23.
    let exported = [
        "-exported_symbol",
        "_lib_fn",
        "-exported_symbol",
        "_printf",
        "-exported_symbol",
        "_puts",
        "-exported_symbol",
        "_weak",
    ];
    let flags = [&dylib[..], &exported].concat();
    ld64_link_ok(&t, "arm64", "libr.dylib", &[&lib, &stub], &flags);
    let reference = t.path("libr-lld.dylib");
    bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::Ld64Lld)
        .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-o"])
        .arg(&reference)
        .args([&lib, &stub])
        .args(flags)
        .checked_as("ld64.lld");
    assert_eq!(exports_trie(&t.path("libr.dylib")), exports_trie(&reference));
    assert_eq!(exports_trie(&reference), expected);
    for (text, message) in [
        ("_lib_fn\n", "requested re-export symbol _lib_fn is not from a dylib"),
        ("_missing\n", "undefined symbol _missing"),
    ] {
        let bad = t.path("bad.txt");
        std::fs::write(&bad, text).unwrap();
        let flags = [&dylib[..], &["-reexported_symbols_list", bad.to_str().unwrap()]].concat();
        let stderr = ld64_link_err(&t, &[&lib, &stub], &flags);
        assert!(stderr.contains(message), "{stderr}");
    }
    let stderr = ld64_link_err(&t, &[&lib, &stub], &["-reexported_symbols_list", list]);
    assert!(stderr.contains("dynamic library"), "{stderr}");
}

/// `-u` names a dylib's symbol: an undefined symbol of the image, as ld64
/// and ld64.lld list it, rather than an error.
#[test]
fn undefined_option_takes_a_dylib_symbol() {
    let Some((t, stub, main)) = stub_object("main.c", "int main(void) { return 0; }") else { return };
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-u", "_printf"]);
    assert!(symbol_table(&image).iter().any(|symbol| symbol.name == "_printf" && symbol.n_type == 1));
}

/// Apple ld64's alias proxies retain the original dylib import name in the
/// re-export terminal (LinkEdit.hpp, ExportInfoAtom::encode). LLD 23 refuses it.
#[test]
fn aliases_of_dylib_symbols_reexport_the_original_import_name() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let long = format!("_{}", "long_import_".repeat(18));
    std::fs::write(&stub,format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ dyld_stub_binder, _printf, {long} ]\n    weak-symbols: [ _weak ]\n...\n")).unwrap();
    for (arch, target) in [("arm64", "arm64-apple-macos11"), ("x86_64", "x86_64-apple-macos11")] {
        let object = t.cc_for(
            target,
            "alias-use.c",
            "int renamed(const char *, ...); int use_alias(void) { return renamed(\"%d\",42); }",
        );
        for version in ["11.0", "13.0"] {
            let flags = [
                "-dylib",
                "-platform_version",
                "macos",
                version,
                version,
                "-alias",
                "_middle",
                "_renamed",
                "-alias",
                "_printf",
                "_middle",
                "-alias",
                "_weak",
                "_renamed_weak",
                "-alias",
                &long,
                "_long_alias",
                "-u",
                "_renamed",
            ];
            let image = ld64_link_ok(&t, arch, "alias.dylib", &[&object, &stub], &flags);
            let path = t.path("alias.dylib");
            let exports = exports_trie(&path);
            for (alias, real) in [
                ("_renamed", "_printf"),
                ("_middle", "_printf"),
                ("_renamed_weak", "_weak"),
                ("_long_alias", long.as_str()),
            ] {
                let row = exports
                    .iter()
                    .find(|row| row.contains(&format!("[re-export] {alias} ")))
                    .unwrap_or_else(|| panic!("{exports:?}"));
                assert!(row.contains(real), "{row}");
            }
            assert!(header_flags(&path).contains("WEAK_DEFINES"));
            let undefined: Vec<_> =
                symbol_table(&image).into_iter().filter(|s| s.n_type == 1).map(|s| s.name).collect();
            assert!(
                undefined.iter().any(|s| s == "_printf") && !undefined.iter().any(|s| s == "_renamed"),
                "{undefined:?}"
            );
            let fixups = fixups_text(&path);
            assert!(fixups.contains("_printf") && !fixups.contains("_renamed"), "{fixups}");
            let hidden = [&flags[..], &["-unexported_symbol", "_renamed"]].concat();
            ld64_link_ok(&t, arch, "hidden.dylib", &[&object, &stub], &hidden);
            assert!(!exports_trie(&t.path("hidden.dylib")).iter().any(|row| row.contains("[re-export] _renamed ")));
            let list = t.path("alias-reexports.txt");
            std::fs::write(&list, "_renamed\n").unwrap();
            let listed = [&flags[..], &["-reexported_symbols_list", list.to_str().unwrap()]].concat();
            ld64_link_ok(&t, arch, "listed.dylib", &[&object, &stub], &listed);
            assert!(
                exports_trie(&t.path("listed.dylib"))
                    .iter()
                    .any(|row| row.contains("_renamed ") && row.contains("_printf"))
            );
            // A list can expose just the final alias without exposing intermediates.
            let only = [&flags[..], &["-exported_symbol", "_renamed"]].concat();
            ld64_link_ok(&t, arch, "filtered.dylib", &[&object, &stub], &only);
            let exports = exports_trie(&t.path("filtered.dylib"));
            assert_eq!(exports.len(), 1, "{exports:?}");
            assert!(exports[0].contains("_renamed") && exports[0].contains("_printf"), "{exports:?}");
        }
    }
}

/// Strong definitions overriding a dependency's weak exports must participate
/// in classic dyld coalescing even when this image has no weak-bound location.
#[test]
fn classic_weak_stream_announces_strong_overrides_in_symbol_order() {
    let Some((t, system)) = stub_libsystem() else {
        return;
    };
    let dependency = t.path("libweak.tbd");
    std::fs::write(&dependency, "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/x/libweak.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    weak-symbols: [ _aaa, _middle, _zzz, _hidden ]\n...\n").unwrap();
    for (arch, target) in [("arm64", "arm64-apple-macos11"), ("x86_64", "x86_64-apple-macos11")] {
        for locations in [false, true] {
            let source = if locations {
                "int aaa=1,middle=2,zzz=3,hidden=4; __attribute__((weak)) int weak_self=5; int *p=&weak_self; int main(void){return *p;}"
            } else {
                "int aaa=1,middle=2,zzz=3,hidden=4; int main(void){return 42;}"
            };
            let object = t.cc_for(target, "overrides.c", source);
            for dylib in [false, true] {
                let mut flags = vec!["-no_fixup_chains", "-unexported_symbol", "_hidden"];
                if dylib {
                    flags.push("-dylib");
                }
                ld64_link_ok(&t, arch, "overrides", &[&object, &system, &dependency], &flags);
                let reference = t.path("reference");
                bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::Ld64Lld)
                    .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-o"])
                    .arg(&reference)
                    .args([&object, &system, &dependency])
                    .args(&flags)
                    .checked_as("ld64.lld");
                let mut tables = Vec::new();
                for (label, path) in [("bald", t.path("overrides")), ("lld", reference)] {
                    let dump =
                        llvm_tool("llvm-objdump").args(["--macho", "--weak-bind"]).arg(path).checked_as("llvm-objdump");
                    let text = String::from_utf8_lossy(&dump.stdout);
                    let mut names: Vec<_> = text
                        .lines()
                        .filter(|line| line.split_whitespace().next() == Some("strong"))
                        .map(|line| line.split_whitespace().nth(1).unwrap().to_owned())
                        .collect();
                    // LLD also announces the hidden definition; compare public overrides.
                    if label == "lld" {
                        names.retain(|name| name != "_hidden");
                    }
                    assert_eq!(
                        names,
                        ["_aaa", "_middle", "_zzz"],
                        "{arch} locations={locations} dylib={dylib}: {text}"
                    );
                    let order: Vec<_> = text
                        .lines()
                        .filter_map(|line| {
                            let name = line.split_whitespace().last()?;
                            name.starts_with('_').then(|| name.to_owned())
                        })
                        .collect();
                    if label == "bald" {
                        assert!(order.windows(2).all(|pair| pair[0] <= pair[1]), "{text}");
                    }
                    tables.push(names);
                }
                assert_eq!(tables[0], tables[1]);
            }
        }
    }
}

/// `-platform_version` takes a platform by its `PLATFORM_*` number too.
#[test]
fn numeric_platform_version() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    let named = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &[]);
    let numbered = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &["-platform_version", "1", "11.0", "11.0"]);
    assert!(named == numbered);
}

/// Explicit common policies do not reject an image with no common conflict.
#[test]
fn commons_treatments_accept_images_without_conflicts() {
    let Some((t, stub, main)) = stub_object("main.c", POINTERS) else { return };
    for treatment in ["use_dylibs", "error"] {
        ld64_link_ok(&t, "arm64", "common-policy.out", &[&main, &stub], &["-commons", treatment]);
    }
}

/// A one-library text stub exporting `symbols`, for `arm64-macos`.
fn write_stub(path: &Path, install: &str, symbols: &str) {
    Tbd::new(install, symbols).targets("[ arm64-macos ]").write(path);
}

/// `-framework Name,suffix` takes `Name<suffix>` only beside a `Name`
/// binary that resolves, as ld64 and ld64.lld do: with only text stubs,
/// `Name` itself, even when `Name<suffix>.tbd` is there.
#[test]
fn framework_suffix_prefers_the_suffixed_binary() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let fw = t.path("fw");
    write_stub(&fw.join("Foo.framework/Foo.tbd"), "/F/Foo", "_foo_fn");
    write_stub(&fw.join("Foo.framework/Foo_debug.tbd"), "/F/Foo_debug", "_foo_fn");
    let main = t.cc("main.c", "int foo_fn(void); int main(void) { return foo_fn(); }");
    let fw = fw.to_str().unwrap();
    for (framework, load) in [("Foo,_debug", "/F/Foo"), ("Foo,_profile", "/F/Foo"), ("Foo", "/F/Foo")] {
        for option in ["-framework", "-weak_framework"] {
            let flags = ["-F", fw, option, framework];
            let image = ld64_link_ok(&t, "arm64", "a.out", &[&main, &stub], &flags);
            // LC_LOAD_DYLIB, or LC_LOAD_WEAK_DYLIB.
            let mut loads = command_strings(&image, 0xc);
            loads.extend(command_strings(&image, 0x8000_0018));
            assert!(loads.iter().any(|name| name == load), "{flags:?}: {loads:?}");
        }
    }
}

/// A re-exported library not under `-syslibroot` is found at its install
/// name itself, or with `@loader_path` or `@rpath` (the re-exporting
/// library's LC_RPATHs) expanded, as ld64 finds it.
#[test]
fn reexports_outside_the_sdk_are_found_as_ld64_finds_them() {
    let Some((t, stub, inner)) = stub_object("in.c", "int inner(void) { return 1; }") else { return };
    let outer = t.cc("out.c", "int outer(void) { return 2; }");
    let main = t.cc("main.c", "int inner(void), outer(void); int main(void) { return inner() + outer(); }");
    let dir = t.path("lp");
    std::fs::create_dir_all(&dir).unwrap();
    let absolute = dir.join("libabs.dylib");
    let absolute = absolute.to_str().unwrap();
    for (inner_install, rpath) in
        [("@rpath/libin.dylib", Some("@loader_path")), ("@loader_path/libin.dylib", None), (absolute, None)]
    {
        let inner_name = Path::new(inner_install).file_name().unwrap().to_str().unwrap();
        let inner_path = dir.join(inner_name);
        let (_, linked) = ld64_link(
            &t,
            "arm64",
            inner_path.to_str().unwrap(),
            &[&inner, &stub],
            &["-dylib", "-install_name", inner_install],
        );
        assert_success(&linked, "bald (inner)");
        let mut flags =
            vec!["-dylib", "-install_name", "@rpath/libout.dylib", "-reexport_library", inner_path.to_str().unwrap()];
        if let Some(rpath) = rpath {
            flags.extend(["-rpath", rpath]);
        }
        let out_path = dir.join("libout.dylib");
        let (_, linked) = ld64_link(&t, "arm64", out_path.to_str().unwrap(), &[&outer, &stub], &flags);
        assert_success(&linked, "bald (outer)");
        let image = ld64_link_ok(
            &t,
            "arm64",
            "a.out",
            &[&main, &out_path, &stub],
            &["-syslibroot", t.path("no-sdk").to_str().unwrap()],
        );
        let loads = command_strings(&image, 0xc);
        assert!(loads.iter().any(|name| name == "@rpath/libout.dylib"), "{inner_install}: {loads:?}");
    }
}

/// `$ld$` directives in a stub's exports apply for the deployment target
/// (11.0 here) and are not exported themselves: `hide` and `add` change
/// the names, `install_name` the library's, and a `previous` with a symbol
/// binds that symbol to the library it names.
#[test]
fn ld_directives_in_stub_exports() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let ldm = t.path("libldm.tbd");
    write_stub(
        &ldm,
        "/usr/lib/libldm.dylib",
        "_crfn, _crfn2, '$ld$hide$os11.0$_crfn2', \
         '$ld$install_name$os11.0$/usr/lib/libnewname.dylib', '$ld$add$os11.0$_added', \
         '$ld$add$os12.0$_later'",
    );
    let uses = t.cc("uses.c", "int crfn(void), added(void); int main(void) { return crfn() + added(); }");
    let image = ld64_link_ok(&t, "arm64", "a.out", &[&uses, &ldm, &stub], &[]);
    let loads = command_strings(&image, 0xc);
    assert!(loads.iter().any(|name| name == "/usr/lib/libnewname.dylib"), "{loads:?}");
    for name in ["crfn2", "later"] {
        let source = format!("int {name}(void); int main(void) {{ return {name}(); }}");
        let object = t.cc(&format!("{name}.c"), &source);
        let error = ld64_link_err(&t, &[&object, &ldm, &stub], &[]);
        assert!(error.contains(&format!("_{name}")), "{error}");
    }

    let prev = t.path("libprevnew.tbd");
    write_stub(
        &prev,
        "/usr/lib/libprevnew.dylib",
        "_crfn, _crfn2, '$ld$previous$/usr/lib/libprevold.dylib$$1$10.0$12.0$_crfn$'",
    );
    let both = t.cc("both.c", "int crfn(void), crfn2(void); int main(void) { return crfn() + crfn2(); }");
    let image = ld64_link_ok(&t, "arm64", "b.out", &[&both, &prev, &stub], &[]);
    let loads = command_strings(&image, 0xc);
    for load in ["/usr/lib/libprevold.dylib", "/usr/lib/libprevnew.dylib"] {
        assert!(loads.iter().any(|name| name == load), "{loads:?}");
    }
}

/// `-ObjC` loads archive members with Swift code (`__TEXT,__swift*`), as
/// ld64 and lld do.
#[test]
fn objc_flag_loads_swift_members() {
    let Some((t, stub, swift)) =
        stub_object("swift.s", ".section __TEXT,__swift5_types\n.globl _swift_types\n_swift_types: .long 0\n")
    else {
        return;
    };
    let archive = t.archive("libswift.a", &[&swift]);
    let main = t.cc("main.c", "int main(void) { return 0; }");
    let (path, linked) = ld64_link(&t, "arm64", "a.out", &[&main, &archive, &stub], &["-ObjC"]);
    assert_success(&linked, "bald -ObjC");
    assert!(nm(&path).contains("_swift_types"), "{}", nm(&path));
}

/// ld64 searches libraries in command-line order: a dylib before an
/// archive supplies a name both define, and the archive's member stays
/// out; after it, the member is loaded.
#[test]
fn a_dylib_before_an_archive_supplies_names_first() {
    let Some((t, stub)) = stub_libsystem() else {
        return;
    };
    let libx = t.path("libx.tbd");
    write_stub(&libx, "/usr/lib/libx.dylib", "_strlen2");
    let member = t.cc("s.c", "int strlen2(void) { return 9; }");
    let archive = t.archive("libs.a", &[&member]);
    let main = t.cc("m.c", "int strlen2(void); int main(void) { return strlen2(); }");
    let (first, linked) = ld64_link(&t, "arm64", "dylib-first", &[&main, &libx, &archive, &stub], &[]);
    assert_success(&linked, "bald (dylib first)");
    let symbols = nm(&first);
    assert!(symbols.contains("U _strlen2"), "{symbols}");
    let (second, linked) = ld64_link(&t, "arm64", "archive-first", &[&main, &archive, &libx, &stub], &[]);
    assert_success(&linked, "bald (archive first)");
    let symbols = nm(&second);
    assert!(symbols.contains("T _strlen2"), "{symbols}");
}

/// ld64.lld resets an unknown `-undefined` treatment to `error`, so an
/// earlier `dynamic_lookup` no longer lets an undefined call through;
/// bald kept the earlier treatment and linked.
#[test]
fn unknown_undefined_treatment_falls_back_to_error() {
    let Some((t, stub, main)) = stub_object("undefined.c", "extern int foo(void); int main(void) { return foo(); }\n")
    else {
        return;
    };
    let output = uncached(bald_test_support_base::bald_executable())
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0"])
        .args(["-undefined", "dynamic_lookup", "-undefined", "bogus", "-o"])
        .arg(t.path("bogus.out"))
        .args([&main, &stub])
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{error}");
    assert!(error.contains("defaulting to 'error'") && error.contains("_foo"), "{error}");
}

/// ld64.lld reports option warnings while parsing, so a link that then fails
/// to open an input still shows them; Bald reported them only after loading
/// the inputs and dropped them when that failed.
#[test]
fn option_warnings_survive_an_input_failure() {
    let Some((t, stub, main)) = stub_object("warned.c", "int main(void) { return 0; }\n") else {
        return;
    };
    let output = uncached(bald_test_support_base::bald_executable())
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0"])
        .args(["-undefined", "bogus", "--icf=bogus", "-o"])
        .arg(t.path("warned.out"))
        .args([&main, &stub, &t.path("missing.o")])
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{error}");
    assert!(error.contains("unknown -undefined TREATMENT 'bogus'"), "{error}");
    assert!(error.contains("unknown --icf=OPTION `bogus'"), "{error}");
    assert!(error.contains("missing.o"), "{error}");
}

/// ld64 and ld64.lld look for an absolute input that is not a `.o` under
/// each `-syslibroot` in turn and take the first that exists, as a plain
/// input or a `-force_load` value; Bald opened the path as written ("cannot
/// open /bald-reroot/libfoo.a").
#[test]
fn absolute_inputs_are_found_under_syslibroot() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let main = t.cc("main.c", "int foo(void); int main(void) { return foo(); }");
    let foo = t.cc("foo.c", "int foo(void) { return 42; }");
    std::fs::create_dir_all(t.path("root/bald-reroot")).unwrap();
    t.archive("root/bald-reroot/libfoo.a", &[&foo]);
    let root = t.path("root");
    let root = root.to_str().unwrap();
    for input in [&["/bald-reroot/libfoo.a"][..], &["-force_load", "/bald-reroot/libfoo.a"]] {
        let flags = [&base(&sdk)[..], &["-syslibroot", root], input].concat();
        t.link_to_ok("a.out", &[&main], &flags);
    }
}

/// With `--thinlto-index-only` and `-object_path_lto`, ld64.lld still
/// compiles the full-LTO modules and writes their native object under the
/// object path, so a distributed ThinLTO build keeps their code. Bald wrote
/// nothing there.
#[test]
fn index_only_writes_the_full_lto_object() {
    let Some(t) = Md::with_tools() else { return };
    let a = t.cc_with("a.c", "int bar(int);\nint foo(int x) { return bar(x) + 1; }\n", &["-O2", "-flto=thin"]);
    let b = t.cc_with("b.c", "int bar(int x) { return x * 3 + 1; }\n", &["-O2", "-flto=full"]);
    let dir = t.path("");
    command_in(bald_test_support_base::bald_as(&dir, "ld64.lld"), &dir)
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
            "-undefined",
            "dynamic_lookup",
        ])
        .args(["-o", "out.dylib", "--thinlto-index-only=lst", "-object_path_lto", "op"])
        .arg(&a)
        .arg(&b)
        .checked_as("ld64.lld --thinlto-index-only");
    assert!(t.path("op").exists(), "nothing written at the -object_path_lto path");
}

/// `-framework Name,suffix` takes the real path of `Name.framework/Name`
/// and appends the suffix, as ld64 and ld64.lld do, so the usual
/// `Versions/A/Name_debug` (which has no top-level link) is found. Bald
/// probed only `Name.framework/Name_debug` and silently linked `Name`.
#[cfg(unix)]
#[test]
#[cfg(unix)] // Symbolic links, as ld64 frameworks use.
fn framework_suffix_follows_the_versioned_binary() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let main = t.cc("main.c", "extern int ext(void);\nint main(void) { return ext(); }");
    let ext = t.cc("ext.c", "int ext(void) { return 3; }");
    let versions = t.path("fw/Baz.framework/Versions");
    std::fs::create_dir_all(versions.join("A")).unwrap();
    for name in ["Baz", "Baz_debug"] {
        let install = format!("/F/{name}");
        let flags = [&base(&sdk)[..], &["-dylib", "-install_name", &install]].concat();
        t.link_to_ok(&format!("fw/Baz.framework/Versions/A/{name}"), &[&ext], &flags);
    }
    std::os::unix::fs::symlink("A", versions.join("Current")).unwrap();
    std::os::unix::fs::symlink("Versions/Current/Baz", t.path("fw/Baz.framework/Baz")).unwrap();
    let fw = t.path("fw");
    let flags = [&base(&sdk)[..], &["-F", fw.to_str().unwrap(), "-framework", "Baz,_debug"]].concat();
    let exe = t.link_to_ok("a.out", &[&main], &flags);
    let headers = private_headers(&exe);
    assert!(headers.contains("/F/Baz_debug"), "{headers}");
}

/// With `-o -`, ld64.lld names a dylib `-` by default (its install name and
/// code-signature identifier). Bald used the temporary file it wrote before
/// copying to standard output (`/tmp/bald-output-PID-NANOS`), which also
/// made the output differ from run to run.
#[test]
fn standard_output_dylib_does_not_name_a_temporary_file() {
    let Some((t, sdk)) = tools_and_sdk() else { return };
    let object = t.cc("foo.c", "int foo(void) { return 1; }");
    let out = Command::new(bald_test_support_base::bald_as(&t.path(""), "ld64.lld"))
        .args(base(&sdk))
        .args(["-platform_version", "macos", "11", "11", "-dylib", "-o", "-"])
        .arg(&object)
        .checked_as("ld64.lld -o -");
    std::fs::write(t.path("std.dylib"), &out.stdout).unwrap();
    let image = String::from_utf8_lossy(&out.stdout);
    assert!(!image.contains("bald-output"), "temporary name in the image");
    assert!(
        private_headers(&t.path("std.dylib")).contains("name - (offset"),
        "{}",
        private_headers(&t.path("std.dylib"))
    );
}
