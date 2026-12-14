use super::*;

#[test]
fn list_code_respects_limit_and_json_mode() {
    let trace = Trace {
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
            trace_instruction(1, 0x2000, "nop", "", Vec::new()),
            trace_instruction(2, 0x2000, "nop", "", Vec::new()),
        ],
        snapshots: Vec::new(),
        memories: Vec::new(),
    };
    let mut output = Vec::new();

    list_code(
        &trace,
        0x2000,
        &AnalysisFilter::default(),
        ListOptions {
            limit: Some(1),
            mode: OutputMode::Json,
            ..Default::default()
        },
        &mut output,
    )
    .unwrap();

    let values: Vec<Value> = serde_json::from_slice(&output).unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0]["anchor"]["t"], 1);
}

#[test]
fn parse_address_spec_accepts_module_offset_and_size() {
    let mut trace = test_trace();
    trace.modules = vec![ModuleRecord {
        id: 1,
        base: 0x1000,
        size: 0x1000,
        path: "/tmp/blind-1".to_string(),
    }];

    let addr = parse_address_spec(&trace, "blind-1!+0x234:8").unwrap();

    assert_eq!(addr.addr, 0x1234);
    assert_eq!(addr.size, Some(8));
}

#[test]
fn list_calls_prints_args_return_and_memory_count() {
    let memory = MemoryEvent {
        kind: MemoryKind::Write,
        t: 3,
        pc: 0x2004,
        addr: 0x4000,
        value: 0xaa,
        bytes: memory_bytes(0xaa, 1),
        size: 1,
        value_len: 1,
        flags: 0,
        index: 0,
    };
    let mut insn = trace_instruction(
        3,
        0x2004,
        "mov",
        "x0, x1",
        vec![RegDelta {
            name: "x0".to_string(),
            value: 0x55,
        }],
    );
    insn.memory.push(memory.clone());
    let trace = Trace {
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
            trace_instruction(1, 0x1000, "bl", "#0x2000", Vec::new()),
            trace_instruction(2, 0x2000, "mov", "x2, x3", Vec::new()),
            insn,
            trace_instruction(4, 0x2008, "ret", "", Vec::new()),
            trace_instruction(5, 0x1004, "nop", "", Vec::new()),
        ],
        snapshots: vec![RegisterSnapshot {
            t: 0,
            pc: 0x1000,
            regs: vec![RegDelta {
                name: "x0".to_string(),
                value: 0x11,
            }],
        }],
        memories: vec![memory],
    };
    let mut output = Vec::new();

    list_calls(
        &trace,
        Some(0x2000),
        &AnalysisFilter::default(),
        None,
        OutputMode::Text,
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("func=0x0000000000002000"));
    assert!(output.contains("args=x0=0x11"));
    assert!(output.contains("ret=0x55"));
    assert!(output.contains("changed_mem=1"));
}
