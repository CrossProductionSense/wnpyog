// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

#[test]
fn read_register_without_reg_prints_full_context() {
    let trace = test_trace();
    let mut output = Vec::new();

    read_register(&trace, None, 2, &mut output).unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.starts_with("t=2\t"));
    assert!(output.contains("\tx8=0x11"));
    assert!(output.contains("\tx9=0x3000"));
}

#[test]
fn read_register_with_reg_keeps_single_register_output() {
    let trace = test_trace();
    let mut output = Vec::new();

    read_register(&trace, Some("x8"), 2, &mut output).unwrap();

    assert_eq!(String::from_utf8(output).unwrap(), "t=2\tx8=0x11\n");
}

#[test]
fn filter_json_rejects_time_range() {
    let error = serde_json::from_str::<AnalysisFilter>(
        r#"{
                "time_range": [1, 2]
            }"#,
    )
    .unwrap_err();

    assert!(error.to_string().contains("unknown field `time_range`"));
}

#[test]
fn module_filter_uses_module_records_offline() {
    let mut trace = test_trace();
    trace.modules = vec![ModuleRecord {
        id: 1,
        base: 0x2000,
        size: 0x100,
        path: "/tmp/c-aes".to_string(),
    }];
    let filter: AnalysisFilter = serde_json::from_str(
        r#"{
                "module": "c-aes"
            }"#,
    )
    .unwrap();
    let mut output = Vec::new();

    list_code(&trace, 0x2000, &filter, ListOptions::default(), &mut output).unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("t=2\tc-aes!+0x0(0x0000000000002000)"));
}

#[test]
fn funcs_filter_uses_full_trace_for_function_stack() {
    let trace = Trace {
        header: TraceHeader {
            major: 1,
            minor: 1,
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
            trace_instruction(1, 0x1000, "bl", "#0x2000", Vec::new()),
            trace_instruction(
                2,
                0x2000,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 0x99,
                }],
            ),
            trace_instruction(3, 0x2004, "bl", "#0x3000", Vec::new()),
            trace_instruction(
                4,
                0x3000,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 0x99,
                }],
            ),
            trace_instruction(5, 0x3004, "ret", "", Vec::new()),
            trace_instruction(
                6,
                0x2008,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 0x99,
                }],
            ),
            trace_instruction(7, 0x200c, "ret", "", Vec::new()),
            trace_instruction(
                8,
                0x1004,
                "mov",
                "x8, x9",
                vec![RegDelta {
                    name: "x8".to_string(),
                    value: 0x99,
                }],
            ),
        ],
        snapshots: vec![RegisterSnapshot {
            t: 0,
            pc: 0x1000,
            regs: vec![RegDelta {
                name: "x9".to_string(),
                value: 0x1,
            }],
        }],
        memories: Vec::new(),
    };
    let filter = serde_json::from_str::<AnalysisFilter>(
        r#"{
                "funcs": ["0x2000"]
            }"#,
    )
    .unwrap()
    .with_time_spec(Some("6:8"))
    .unwrap();
    let mut output = Vec::new();

    find_reg_value(&trace, 0x99, &filter, &mut output).unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(!output.contains("t=2\t"));
    assert!(!output.contains("t=4\t"));
    assert!(output.contains("t=6\t0x0000000000002008"));
    assert!(!output.contains("t=8\t"));
}
