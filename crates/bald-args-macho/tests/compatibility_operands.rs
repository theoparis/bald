use bald_args_macho::{obsolete, option_policy};

#[test]
fn ignored_options_consume_the_operand_count_in_the_macho_grammar() {
    // ld64 warnings still own their operands, including values that happen to
    // look like another switch. The generic syntax leaves five names to GNU.
    let grammar = include_str!("../../bald-driver-options/src/macho.txt");
    let mut collisions = Vec::new();
    for line in grammar.lines().filter(|line| !line.starts_with('#')) {
        let (kind, word) = line.split_once(' ').unwrap();
        let ld64 = obsolete::ignored(word, true);
        let generic = obsolete::ignored(word, false);
        if generic != ld64 {
            assert!(generic.is_none());
            collisions.push(word);
        }
        for count in [ld64, generic, option_policy::ignored(word).map(|(n, _)| n)].into_iter().flatten() {
            let expected = match kind {
                "0" | "2" => 0,
                "1" | "3" => 1,
                "6" => 2,
                "7" => 3,
                "8" => 4,
                _ => panic!("unknown option form {kind}"),
            };
            assert_eq!(count, expected, "{word}");
        }
    }
    collisions.sort_unstable();
    assert_eq!(collisions, ["-A", "-X", "-Y", "-b", "-m"]);
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(34)]
fn ignored_macho_options_report_their_operand_span_in_each_syntax() {
    let ld64: bool = kani::any();
    // A literal call per spelling keeps the solver from building a symbolic
    // pointer into the whole option vocabulary for each string comparison.
    macro_rules! check {
        ($expected:expr; $($word:literal),+ $(,)?) => {
            $({
                let found = option_policy::ignored($word)
                    .map(|(arity, _)| arity)
                    .or_else(|| obsolete::ignored($word, ld64));
                assert!(found == $expected, concat!("incorrect operand count for ", $word));
            })+
        };
    }
    check!(ld64.then_some(1); "-A", "-Y");
    check!(Some(1); "-stack_addr", "-dtrace", "-dot", "-read_only_relocs",
           "-sect_diff_relocs", "-force_symbols_not_weak_list", "-force_symbols_weak_list", "-interposable_list");
    check!(Some(2); "-move_to_rw_segment", "-move_to_ro_segment", "-section_order", "-segaddr", "-seg_page_size",
           "-sectobjectsymbols");
    kani::cover!(ld64);
    kani::cover!(!ld64);
}
