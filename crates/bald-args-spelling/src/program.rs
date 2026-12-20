use std::ffi::OsStr;
use std::path::Path;

static CLI_VERSION: bald_par::Once<&'static str> = bald_par::Once::new();

/// Record the executable package's version at CLI startup.
pub fn set_cli_version(version: &'static str) {
    let _ = CLI_VERSION.set(version);
}

pub fn cli_version(fallback: &'static str) -> &'static str {
    CLI_VERSION.get().copied().unwrap_or(fallback)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Elf,
    Coff,
    Macho,
    Wasm,
}

pub fn name(program: Option<&OsStr>) -> Option<&str> {
    let name = Path::new(program?).file_name()?.to_str()?;
    Some(match name.len().checked_sub(4) {
        Some(at) if name.get(at..).is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe")) => &name[..at],
        _ => name,
    })
}

/// The program name as far as it selects an option grammar: a name that
/// selects none of its own (a copy or hard link of bald, as a restored build
/// cache or perf makes) reads arguments as `bald` does.
pub fn grammar_name(program: Option<&OsStr>) -> Option<&OsStr> {
    let plain = name(program).is_none_or(|name| {
        flavor(program).is_none()
            && target(program).is_none()
            && !matches!(name, "ld" | "ld.bfd" | "mold")
            && !name.ends_with("ld.gold")
            && !name.ends_with("ld.mold")
            && !name.starts_with("bald-")
    });
    if plain { Some(OsStr::new("bald")) } else { program }
}

/// Whether `name` ends with `suffix`, ignoring ASCII case as Windows file
/// names do (`LD.BFD.EXE`).
pub fn ends_with_ignore_case(name: &str, suffix: &str) -> bool {
    let (name, suffix) = (name.as_bytes(), suffix.as_bytes());
    name.len() >= suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// LLD's flavor-bearing dash components also cover versioned driver names.
/// A target triple's `gnu` component remains a GNU/BFD convention, while an
/// explicit lld-gnu alias selects LLVM's ELF grammar.
pub fn flavor(program: Option<&OsStr>) -> Option<Flavor> {
    // Canonical drivers need neither UTF-8 validation nor dash-component scans.
    match Path::new(program?).file_name()?.as_encoded_bytes() {
        b"ld64.lld" | b"ld64" => return Some(Flavor::Macho),
        b"lld-link" | b"link" => return Some(Flavor::Coff),
        b"ld.lld" => return Some(Flavor::Elf),
        b"wasm-ld" | b"ld-wasm" => return Some(Flavor::Wasm),
        b"ld" => return None,
        _ => {}
    }
    let name = name(program)?;
    for component in name.split('-') {
        if component.eq_ignore_ascii_case("link") {
            return Some(Flavor::Coff);
        }
        if component.eq_ignore_ascii_case("ld64.lld")
            || component.eq_ignore_ascii_case("ld64")
            || component.eq_ignore_ascii_case("darwin")
        {
            return Some(Flavor::Macho);
        }
        if component.eq_ignore_ascii_case("wasm") {
            return Some(Flavor::Wasm);
        }
        if component.eq_ignore_ascii_case("ld.lld") || component.eq_ignore_ascii_case("gnu") && name.starts_with("lld-")
        {
            return Some(Flavor::Elf);
        }
    }
    None
}

/// Configured GNU cross-linker name, including binutils' tooldir installation.
pub fn target(program: Option<&OsStr>) -> Option<&str> {
    let path = Path::new(program?);
    let name = name(program)?;
    name.strip_suffix("-ld.lld")
        .or_else(|| name.strip_suffix("-ld.bfd"))
        .or_else(|| name.strip_suffix("-ld.gold"))
        .or_else(|| name.strip_suffix("-ld"))
        .or_else(|| {
            if !matches!(name, "ld" | "ld.bfd" | "ld.lld" | "ld.gold" | "ld.mold") {
                return None;
            }
            let bin = path.parent()?;
            (bin.file_name()? == "bin").then_some(())?;
            bin.parent()?.file_name()?.to_str()
        })
}

/// An unambiguous Darwin switch lets the conventional name `ld` serve clang.
pub fn macho_option(arg: &str) -> bool {
    matches!(
        arg,
        "-arch"
            | "-platform_version"
            | "-syslibroot"
            | "-dynamic"
            | "-dylib"
            | "-bundle"
            | "-kext"
            | "-dead_strip"
            | "-all_load"
            | "-search_paths_first"
            | "-no_deduplicate"
            | "-U"
    ) || arg.starts_with('-') && arg.ends_with("_version_min")
}

/// GNU embedded emulations use the target's firmware layout defaults.
pub fn bare_metal_emulation(name: &str) -> bool {
    matches!(name, "armelf" | "armelfb" | "aarch64elf" | "aarch64elfb")
}
