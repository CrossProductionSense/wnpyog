// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

#[test]
fn trace_diff_reports_first_register_difference() {
    let mut left = test_trace();
    let mut right = test_trace();
    right.instructions[0].regs[0].value = 0x22;
    let mut output = Vec::new();

    trace_diff(
        &left,
        &right,
        &DiffOptions {
            func: None,
            strategy: DiffStrategy::Sequence,
            compare_regs: true,
            compare_mem: false,
            compare_branches: false,
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("first_diff_index=0"));
    assert!(output.contains("reason=regs"));
    left.instructions[0].regs[0].value = 0x22;
}

#[test]
fn trace_diff_ignores_stack_frame_and_link_register_noise() {
    let mut left = test_trace();
    let mut right = test_trace();
    left.instructions[0].regs = vec![
        RegDelta {
            name: "sp".to_string(),
            value: 0x1000,
        },
        RegDelta {
            name: "x29".to_string(),
            value: 0x2000,
        },
        RegDelta {
            name: "x30".to_string(),
            value: 0x3000,
        },
    ];
    right.instructions[0].regs = vec![
        RegDelta {
            name: "sp".to_string(),
            value: 0x9000,
        },
        RegDelta {
            name: "x29".to_string(),
            value: 0xa000,
        },
        RegDelta {
            name: "x30".to_string(),
            value: 0xb000,
        },
    ];
    let mut output = Vec::new();

    trace_diff(
        &left,
        &right,
        &DiffOptions {
            func: None,
            strategy: DiffStrategy::Sequence,
            compare_regs: true,
            compare_mem: false,
            compare_branches: false,
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("no_diff"));
}

#[test]
fn trace_diff_pc_strategy_matches_same_pc_by_occurrence() {
    let left = Trace {
        header: TraceHeader {
            major: 1,
            minor: 2,
            arch: 1,
            abi: 1,
            max_instruction_size: 4,
            register_schema: 1,
            pointer_width: 8,
            endian: 1,
            flags: 0,
            snapshot_interval: 1000,
        },
        modules: Vec::new(),
        instructions: vec![
            trace_instruction(1, 0x1000, "nop", "", Vec::new()),
            trace_instruction(
                2,
                0x2000,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 1,
                }],
            ),
        ],
        snapshots: Vec::new(),
        memories: Vec::new(),
    };
    let right = Trace {
        header: TraceHeader {
            major: 1,
            minor: 2,
            arch: 1,
            abi: 1,
            max_instruction_size: 4,
            register_schema: 1,
            pointer_width: 8,
            endian: 1,
            flags: 0,
            snapshot_interval: 1000,
        },
        modules: Vec::new(),
        instructions: vec![
            trace_instruction(
                1,
                0x2000,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 2,
                }],
            ),
            trace_instruction(2, 0x1000, "nop", "", Vec::new()),
        ],
        snapshots: Vec::new(),
        memories: Vec::new(),
    };
    let mut output = Vec::new();

    trace_diff(
        &left,
        &right,
        &DiffOptions {
            func: None,
            strategy: DiffStrategy::Pc,
            compare_regs: true,
            compare_mem: false,
            compare_branches: false,
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("strategy=pc"));
    assert!(output.contains("first_diff_pc=raw:0x2000"));
    assert!(output.contains("occurrence=0"));
    assert!(output.contains("reason=regs"));
}
