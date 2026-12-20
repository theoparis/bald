use bald_macho_chain_encoding::{Fixup, FixupKind, decode_auth, encode_threaded_starts};

fn rebase(offset: u64, target: u64) -> Fixup {
    Fixup { offset, kind: FixupKind::Rebase { target }, auth: None }
}

#[test]
fn kernel_threaded_rebases_preserve_targets_and_authentication() {
    let base = 0xffff_fff0_0000_0000u64;
    let (auth, _) = decode_auth((0x1a2bu64 << 32) | (1 << 48) | (2 << 49));
    let mut input = [
        Fixup { offset: 0x3010, kind: FixupKind::Rebase { target: 0x4567 }, auth: Some(auth) },
        rebase(0x1000, 0x1234),
        rebase(0x1008, 0x5678),
    ];
    let (starts, words) = encode_threaded_starts(&mut input, base).unwrap();
    assert_eq!(starts, [0u32, 0x1000, 0x3010].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>());
    let first = words[0].1;
    assert_eq!((first >> 51) & 0x7ff, 2);
    let low = first & ((1u64 << 43) - 1);
    let decoded = ((first & (0xff << 43)) << 13) | ((((low << 21) as i64 >> 21) as u64) & 0x00ff_ffff_ffff_ffff);
    assert_eq!(decoded, base + 0x1234);
    assert_eq!((words[1].1 >> 51) & 0x7ff, 0);
    let signed = words[2].1;
    assert_eq!(signed & 0xffff_ffff, 0x4567);
    assert_eq!((signed >> 32) & 0xffff, 0x1a2b);
    assert_eq!((signed >> 48) & 7, 5);
    assert_eq!(signed >> 63, 1);
}

#[test]
fn kernel_threaded_rejects_unrepresentable_or_overlapping_fields() {
    assert!(encode_threaded_starts(&mut [rebase(4, 1), rebase(8, 2)], 0).is_err());
    assert!(encode_threaded_starts(&mut [rebase(2, 1)], 0).is_err());
    assert!(encode_threaded_starts(&mut [rebase(8, 1 << 44)], 0).is_err());
    assert!(encode_threaded_starts(&mut [rebase(1u64 << 32, 1)], 0).is_err());
}
