use crate::retained_link_fixture::{RetainedLinks, args};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::LC_SEGMENT_64;
use bald_test_support_macho::lld_pairs::Image;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// An executable object, and flags linking it against a libSystem dylib
/// the reference links from it.
fn fixture(t: &RetainedLinks, arch: &str) -> (PathBuf, Vec<OsString>) {
    let obj = t.asm(arch, ".text\n.globl _main\n_main: ret\n.data\n_value: .quad 7\n");
    let base = ["-arch", arch, "-platform_version", "macos", "11", "11", "-no_uuid"];
    let provider = args(base.iter().chain(&["-dylib", "-install_name", "/usr/lib/libSystem.B.dylib"]));
    let (output, _) = t.link(true, &[&obj], &provider, "libSystem.dylib");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let mut flags = args(base.iter().chain(&["-e", "_main", "-L"]));
    flags.extend([t.md.dir.path().as_os_str().to_owned(), "-lSystem".into()]);
    (obj, flags)
}

/// Option lists and whether ld64.lld accepts them: hexadecimal values, with
/// an optional `0x`, signed but never `+`, padded or overflowing; alignments
/// a power of two up to 2^31, for a section or one that does not exist.
fn cases() -> Vec<(Vec<String>, bool)> {
    let mut rows = Vec::new();
    let mut add = |options: &[&str], good: bool| rows.push((options.iter().map(|o| o.to_string()).collect(), good));
    add(&["-pagezero_size", "+1000"], false);
    add(&["-headerpad", "20", "-headerpad", "+20"], false);
    for (option, value) in [("-headerpad", "20"), ("-pagezero_size", "4000")] {
        let (hex, upper) = (format!("0x{value}"), format!("0X{value}"));
        for spelling in [value, &hex, &upper, "0", "-0", "-00", "0x-0", "0X-00"] {
            add(&[option, spelling], true);
        }
        let padded = [
            format!("+{value}"),
            format!("0x+{value}"),
            format!(" {value}"),
            format!("{value} "),
            format!("\u{a0}{value}"),
        ];
        let fixed = [
            "",
            "0x",
            "10000000000000000",
            "-0x0",
            "-0X0",
            "--0",
            "-+0",
            "0x-+0",
            "0x-",
            "8000000000000000",
            "ffffffffffffffff",
            "-8000000000000001",
        ];
        for spelling in padded.iter().map(String::as_str).chain(fixed) {
            add(&[option, spelling], false);
        }
    }
    for section in ["__text", "__absent"] {
        for value in ["1", "10", "0x10", "0X10", "1000"] {
            add(&["-sectalign", "__TEXT", section, value], true);
        }
        for value in ["+10", "0x+10", "0", "3", "ffffffff", "100000000", "10000000000"] {
            add(&["-sectalign", "__TEXT", section, value], false);
        }
    }
    add(&["-sectalign", "__TEXT", "__absent", "80000000"], true);
    add(&["-sectalign", "__TEXT", "__absent", "100000000", "-sectalign", "__TEXT", "__absent", "10"], false);
    rows
}

/// Each section's alignment by its section and segment names.
fn alignments(image: &Image) -> BTreeMap<Vec<u8>, u32> {
    let mut result = BTreeMap::new();
    for command in image.commands(LC_SEGMENT_64) {
        for i in 0..Le::get_at::<u32>(command, 64) as usize {
            let at = 72 + 80 * i;
            result.insert(command[at..at + 32].to_vec(), Le::get_at::<u32>(command, at + 52));
        }
    }
    result
}

/// `__PAGEZERO`'s `(vmaddr, vmsize)`, when the image has one.
fn pagezero(image: &Image) -> Option<(u64, u64)> {
    image.segment("__PAGEZERO").map(|s| (s.vmaddr, s.vmsize))
}

/// The room between the load commands and the first section's bytes.
fn header_room(image: &Image) -> u64 {
    let end = 32 + u64::from(Le::get_at::<u32>(&image.data, 20));
    let first = image.sections().iter().map(|s| u64::from(s.file_offset)).filter(|&o| o != 0).min().unwrap();
    first - end
}

/// A hexadecimal spelling's value, `0x` and sign allowed.
fn hex(spelling: &str) -> i128 {
    let digits = spelling.strip_prefix("0x").or_else(|| spelling.strip_prefix("0X")).unwrap_or(spelling);
    i128::from_str_radix(digits, 16).unwrap()
}

/// bald accepts and rejects `-headerpad`, `-pagezero_size` and `-sectalign`
/// spellings as ld64.lld does, naming the option and writing nothing when
/// it rejects one, and emits the reference's alignments, `__PAGEZERO` and at
/// least the requested header room.
#[test]
fn size_option_grammar_and_emitted_layout_match_the_reference() {
    let Some(t) = RetainedLinks::with_tools() else { return };
    for arch in ["x86_64", "arm64"] {
        let (obj, flags) = fixture(&t, arch);
        for (options, good) in cases() {
            let all = [args(&flags), args(&options)].concat();
            let (reference, reference_image) = t.link(true, &[&obj], &all, "reference");
            let _ = std::fs::remove_file(t.path("out"));
            let (candidate, image) = t.link(false, &[&obj], &all, "out");
            let stderr = String::from_utf8_lossy(&candidate.stderr);
            assert_eq!(reference.status.success(), good, "ld64.lld {arch} {options:?}");
            assert_eq!(candidate.status.success(), good, "bald {arch} {options:?}: {stderr}");
            if !good {
                assert!(!image.exists(), "{options:?}");
                assert!(stderr.contains(&options[0]), "{options:?}: {stderr}");
                continue;
            }
            let (ours, theirs) = (Image::read(&image), Image::read(&reference_image));
            match options[0].as_str() {
                "-sectalign" => {
                    let (a, b) = (alignments(&ours), alignments(&theirs));
                    for (key, value) in &a {
                        if let Some(expected) = b.get(key) {
                            assert_eq!(value, expected, "{options:?} {}", String::from_utf8_lossy(key));
                        }
                    }
                }
                "-pagezero_size" => assert_eq!(pagezero(&ours), pagezero(&theirs), "{options:?}"),
                _ => {
                    for image in [&ours, &theirs] {
                        assert!(i128::from(header_room(image)) >= hex(&options[1]), "{options:?}");
                    }
                }
            }
        }
    }
}

/// ld64.lld rounds an unaligned `-pagezero_size` down to the page (16 KiB
/// on arm64, 4 KiB on x86_64), wrapping a negative one, and starts
/// `__TEXT` there; bald does the same.
#[test]
fn unaligned_pagezero_sizes_round_down_to_the_page() {
    let Some(t) = RetainedLinks::with_tools() else { return };
    for arch in ["x86_64", "arm64"] {
        let (obj, flags) = fixture(&t, arch);
        let page: u64 = if arch == "arm64" { 0x4000 } else { 0x1000 };
        for value in [0, 1, 0xfff, 0x1000, 0x1001, 0x3fff, 0x4000, 0x4001, i64::MAX, i64::MIN] {
            let spelling = if value < 0 { format!("-{:x}", value.unsigned_abs()) } else { format!("{value:x}") };
            let all = [args(&flags), args(["-pagezero_size", &spelling])].concat();
            let expected = value as u64 / page * page;
            for reference in [true, false] {
                let (output, path) =
                    t.link(reference, &[&obj], &all, if reference { "rounding-reference" } else { "out" });
                assert!(output.status.success(), "{spelling}: {}", String::from_utf8_lossy(&output.stderr));
                let image = Image::read(&path);
                assert_eq!(pagezero(&image).unwrap_or((0, 0)), (0, expected), "reference={reference} {spelling}");
                assert_eq!(image.segment("__TEXT").unwrap().vmaddr, expected, "reference={reference} {spelling}");
            }
        }
    }
}

#[test]
fn zero_pagezero_with_high_image_base_starts_with_text() {
    let Some(t) = RetainedLinks::with_tools() else { return };
    let obj = t.asm("arm64", ".text\n.globl _main\n_main: ret\n");
    let flags = args([
        "-arch", "arm64", "-platform_version", "macos", "11", "11",
        "-static", "-e", "_main", "-pagezero_size", "0",
        "-image_base", "0xfffffe0007004000",
    ]);
    let (output, path) = t.link(false, &[&obj], &flags, "high-image-base");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let image = Image::read(&path);
    assert!(image.segment("__PAGEZERO").is_none());
    assert_eq!(image.segment("__TEXT").unwrap().vmaddr, 0xfffffe0007004000);
    let commands = image.commands(LC_SEGMENT_64);
    let first = commands.first().unwrap();
    assert_eq!(&first[8..14], b"__TEXT");
}

/// Negative `-headerpad` and `-pagezero_size` values are valid signed
/// spellings but unsupported image extents: bald fails without a panic or
/// an output, and a retained failure keeps the previous image, which the
/// next good link restores. The reference is not asked, as it would write
/// an enormous sparse image.
#[test]
fn unsupported_negative_layout_sizes_publish_nothing() {
    let Some(t) = RetainedLinks::with_tools() else { return };
    for arch in ["x86_64", "arm64"] {
        let (obj, flags) = fixture(&t, arch);
        for option in ["-headerpad", "-pagezero_size"] {
            for value in ["-1", "-20"] {
                let options = [args(&flags), args([option, value])].concat();
                let _ = std::fs::remove_file(t.path("out"));
                let (candidate, image) = t.link(false, &[&obj], &options, "out");
                let stderr = String::from_utf8_lossy(&candidate.stderr);
                assert!(candidate.status.code().is_some_and(|code| code > 0), "{option} {value}: {stderr}");
                assert!(!image.exists() && !stderr.contains("panicked"), "{option} {value}: {stderr}");
                t.compare(&[&obj], &flags, true);
                let old = std::fs::read(&image).unwrap();
                t.compare(&[&obj], &options, false);
                let (restored, _) = t.compare(&[&obj], &flags, true);
                assert!(std::fs::read(restored).unwrap() == old, "{option} {value}");
            }
        }
    }
}

/// A size spelling edited in a response file between retained links
/// matches a fresh link, a failed edit leaves the previous output, and a
/// repeated good link is a null link. The spelling matrix is checked on cold
/// links above.
#[test]
fn size_spellings_edited_in_a_response_file_match_fresh_links() {
    let Some(t) = RetainedLinks::with_tools() else { return };
    let response = t.path("sizes.rsp");
    let at = format!("@{}", response.display());
    let null_link = |text: &str, obj: &Path, flags: &[OsString], good: bool| {
        std::fs::write(&response, text).unwrap();
        t.compare(&[obj], flags, good);
        let (_, log) = t.compare(&[obj], flags, good);
        if good {
            assert!(log.contains("null-link:"), "{text}: {log}");
        }
    };
    for arch in ["x86_64", "arm64"] {
        let (obj, flags) = fixture(&t, arch);
        let all = [flags, args([&at])].concat();
        null_link("-pagezero_size 0x4000 -headerpad 0X20\n", &obj, &all, true);
        null_link("-pagezero_size +1000\n", &obj, &all, false);
        null_link("-pagezero_size 1001 -sectalign __TEXT __text 0x10\n", &obj, &all, true);
    }
}
