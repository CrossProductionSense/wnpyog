// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

#[test]
fn exclude_mnemonic_filters_matching_mnemonics() {
    let filter: AnalysisFilter = serde_json::from_str(
        r#"{
                "instr_filter": {
                    "exclude_mnemonic": ["nop", "push", "pop"]
                }
            }"#,
    )
    .unwrap();

    assert!(!filter.matches_instruction(&test_instruction("nop")));
    assert!(!filter.matches_instruction(&test_instruction("push")));
    assert!(!filter.matches_instruction(&test_instruction("pop")));
    assert!(filter.matches_instruction(&test_instruction("eor")));
}

#[test]
fn exclude_mnemonic_overrides_include_mnemonic() {
    let filter: AnalysisFilter = serde_json::from_str(
        r#"{
                "instr_filter": {
                    "include_mnemonic": ["eor"],
                    "exclude_mnemonic": ["eor"]
                }
            }"#,
    )
    .unwrap();

    assert!(!filter.matches_instruction(&test_instruction("eor")));
}

#[test]
fn include_branch_false_filters_aarch64_branch_mnemonics() {
    let filter: AnalysisFilter = serde_json::from_str(
        r#"{
                "instr_filter": {
                    "include_branch": false
                }
            }"#,
    )
    .unwrap();

    for mnemonic in [
        "b", "b.eq", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz",
    ] {
        assert!(!filter.matches_instruction(&test_instruction(mnemonic)));
    }
    assert!(filter.matches_instruction(&test_instruction("eor")));
}
