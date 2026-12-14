// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

#[test]
fn list_memory_prints_instruction_context() {
    let trace = test_trace();
    let mut output = Vec::new();

    list_memory(
        &trace,
        0x3000,
        &AnalysisFilter::default(),
        ListOptions::default(),
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("t=2\t0x0000000000002000\tldr x8, [x9]"));
    assert!(output.contains("regs:x8=0x11"));
    assert!(output.contains("operands:x8=0x10,x9=0x3000"));
    assert!(output.contains("mem:READ\taddr=0x0000000000003000\tsize=8\tvalue=0x11"));
}

#[test]
fn read_memory_uses_write_observed_provenance() {
    let mut trace = test_trace();
    trace.memories = vec![MemoryEvent {
        kind: MemoryKind::Write,
        t: 3,
        pc: 0x1004,
        addr: 0x4000,
        value: 0x44434241,
        bytes: memory_bytes(0x44434241, 4),
        size: 4,
        value_len: 4,
        flags: 0,
        index: 7,
    }];
    let mut output = Vec::new();

    read_memory(
        &trace,
        3,
        0x4000,
        4,
        ReadMemoryOptions {
            explain: true,
            ..Default::default()
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("hex=41 42 43 44"));
    assert!(output.contains("kind=write"));
    assert!(output.contains("t=3"));
    assert!(output.contains("pc=0x0000000000001004"));
}

#[test]
fn read_memory_last_read_fallback_is_marked_as_inferred() {
    let mut trace = test_trace();
    trace.memories = vec![MemoryEvent {
        kind: MemoryKind::Read,
        t: 3,
        pc: 0x1004,
        addr: 0x4000,
        value: 0x44434241,
        bytes: memory_bytes(0x44434241, 4),
        size: 4,
        value_len: 4,
        flags: 0,
        index: 8,
    }];
    let mut output = Vec::new();

    read_memory(
        &trace,
        3,
        0x4000,
        4,
        ReadMemoryOptions {
            explain: true,
            debug_provenance: false,
            fallback: ReadMemoryFallback::LastRead,
            mode: OutputMode::Text,
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("hex=r?41 r?42 r?43 r?44"));
    assert!(output.contains("kind=read"));
    assert!(output.contains("t=3"));
    assert!(output.contains("pc=0x0000000000001004"));
}

#[test]
fn read_memory_without_fallback_keeps_read_only_bytes_unknown() {
    let mut trace = test_trace();
    trace.memories = vec![MemoryEvent {
        kind: MemoryKind::Read,
        t: 3,
        pc: 0x1004,
        addr: 0x4000,
        value: 0x44434241,
        bytes: memory_bytes(0x44434241, 4),
        size: 4,
        value_len: 4,
        flags: 0,
        index: 8,
    }];
    let mut output = Vec::new();

    read_memory(
        &trace,
        3,
        0x4000,
        4,
        ReadMemoryOptions {
            explain: true,
            ..Default::default()
        },
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("hex=?? ?? ?? ??"));
    assert!(output.contains("kind=unknown"));
    assert!(output.contains("t=-"));
    assert!(output.contains("pc=-"));
}

#[test]
fn read_memory_json_defaults_to_reverse_engineering_fields() {
    let mut trace = test_trace();
    trace.memories = vec![MemoryEvent {
        kind: MemoryKind::Read,
        t: 3,
        pc: 0x1004,
        addr: 0x4000,
        value: 0x44434241,
        bytes: memory_bytes(0x44434241, 4),
        size: 4,
        value_len: 4,
        flags: 0,
        index: 8,
    }];
    let mut output = Vec::new();

    read_memory(
        &trace,
        3,
        0x4000,
        2,
        ReadMemoryOptions {
            explain: false,
            debug_provenance: false,
            fallback: ReadMemoryFallback::LastRead,
            mode: OutputMode::Json,
        },
        &mut output,
    )
    .unwrap();

    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["t"], 3);
    assert_eq!(value["addr_raw"], 0x4000);
    assert_eq!(value["fallback"], "last-read");
    assert_eq!(value["bytes"][0]["addr"], "0x0000000000004000");
    assert_eq!(value["bytes"][0]["value"], "41");
    assert_eq!(value["bytes"][0]["kind"], "read");
    assert_eq!(value["bytes"][0]["t"], 3);
    assert_eq!(value["bytes"][0]["pc"], "0x0000000000001004");
    assert!(value["bytes"][0].get("addr_raw").is_none());
    assert!(value["bytes"][0].get("confidence").is_none());
    assert!(value["bytes"][0].get("reason").is_none());
    assert!(value["bytes"][0].get("event_t").is_none());
}

#[test]
fn track_buffer_prints_write_after_snapshots() {
    let mut trace = test_trace();
    trace.memories = vec![
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 1,
            pc: 0x1000,
            addr: 0x4000,
            value: 0x44434241,
            bytes: memory_bytes(0x44434241, 4),
            size: 4,
            value_len: 4,
            flags: 0,
            index: 0,
        },
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 3,
            pc: 0x1004,
            addr: 0x4001,
            value: 0x5958,
            bytes: memory_bytes(0x5958, 2),
            size: 2,
            value_len: 2,
            flags: 0,
            index: 0,
        },
    ];
    let mut output = Vec::new();

    track_buffer(
        &trace,
        None,
        Some("ABCD"),
        None,
        None,
        None,
        TrackBufferOptions {
            limit: 10,
            max_gaps: 0,
            gap_threshold: 1000,
            group_by: TrackBufferGroupBy::None,
            mode: OutputMode::Text,
        },
        &AnalysisFilter::default(),
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Track Buffer"));
    assert!(output.contains("t=1\tkind=match\taddr=0x0000000000004000\thex=41424344"));
    assert!(
        output.contains("t=3\t0x0000000000001004\toffsets=1-2\tbefore=41424344\tafter=41585944")
    );
}

#[test]
fn track_buffer_can_start_from_manual_address() {
    let mut trace = test_trace();
    trace.memories = vec![
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 1,
            pc: 0x1000,
            addr: 0x4000,
            value: 0x44434241,
            bytes: memory_bytes(0x44434241, 4),
            size: 4,
            value_len: 4,
            flags: 0,
            index: 0,
        },
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 3,
            pc: 0x1004,
            addr: 0x4002,
            value: 0x5a,
            bytes: memory_bytes(0x5a, 1),
            size: 1,
            value_len: 1,
            flags: 0,
            index: 0,
        },
    ];
    let mut output = Vec::new();

    track_buffer(
        &trace,
        None,
        None,
        Some("0x4000:4"),
        None,
        Some("2:"),
        TrackBufferOptions {
            limit: 10,
            max_gaps: 0,
            gap_threshold: 1000,
            group_by: TrackBufferGroupBy::None,
            mode: OutputMode::Text,
        },
        &AnalysisFilter::default(),
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("mode=addr\tsearch_t=2:\taddr=0x0000000000004000\tsize=4"));
    assert!(output.contains("t=2\tkind=start\taddr=0x0000000000004000\thex=41424344"));
    assert!(output.contains("t=3\t0x0000000000001004\toffsets=2\tbefore=41424344\tafter=41425a44"));
}

#[test]
fn track_buffer_group_by_writer_pc_prints_stage_end_states() {
    let mut trace = test_trace();
    trace.memories = vec![
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 1,
            pc: 0x1000,
            addr: 0x4000,
            value: 0x44434241,
            bytes: memory_bytes(0x44434241, 4),
            size: 4,
            value_len: 4,
            flags: 0,
            index: 0,
        },
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 3,
            pc: 0x1004,
            addr: 0x4001,
            value: 0x5958,
            bytes: memory_bytes(0x5958, 2),
            size: 2,
            value_len: 2,
            flags: 0,
            index: 0,
        },
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 4,
            pc: 0x1004,
            addr: 0x4003,
            value: 0x5a,
            bytes: memory_bytes(0x5a, 1),
            size: 1,
            value_len: 1,
            flags: 0,
            index: 0,
        },
    ];
    let mut output = Vec::new();

    track_buffer(
        &trace,
        None,
        Some("ABCD"),
        None,
        None,
        None,
        TrackBufferOptions {
            limit: 10,
            max_gaps: 0,
            gap_threshold: 1000,
            group_by: TrackBufferGroupBy::WriterPc,
            mode: OutputMode::Text,
        },
        &AnalysisFilter::default(),
        &mut output,
    )
    .unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("time_range=3..4\twriter_pc=0x0000000000001004"));
    assert!(output.contains("state_hex=4158595a"));
    assert!(output.contains("marker_hex=4158595a"));
    assert!(!output.contains("before="));
}

#[test]
fn track_buffer_group_by_writer_pc_can_emit_json_rows() {
    let mut trace = test_trace();
    trace.memories = vec![
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 1,
            pc: 0x1000,
            addr: 0x4000,
            value: 0x44434241,
            bytes: memory_bytes(0x44434241, 4),
            size: 4,
            value_len: 4,
            flags: 0,
            index: 0,
        },
        MemoryEvent {
            kind: MemoryKind::Write,
            t: 3,
            pc: 0x1004,
            addr: 0x4001,
            value: 0x5958,
            bytes: memory_bytes(0x5958, 2),
            size: 2,
            value_len: 2,
            flags: 0,
            index: 0,
        },
    ];
    let mut output = Vec::new();

    track_buffer(
        &trace,
        None,
        Some("ABCD"),
        None,
        None,
        None,
        TrackBufferOptions {
            limit: 10,
            max_gaps: 0,
            gap_threshold: 1000,
            group_by: TrackBufferGroupBy::WriterPc,
            mode: OutputMode::Json,
        },
        &AnalysisFilter::default(),
        &mut output,
    )
    .unwrap();

    let rows: Vec<Value> = serde_json::from_slice(&output).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["time_range"], json!([3, 3]));
    assert_eq!(rows[0]["writer_pc"], "0x0000000000001004");
    assert_eq!(rows[0]["state_hex"], "41585944");
    assert_eq!(rows[0]["marker_hex"], "41585944");
}
