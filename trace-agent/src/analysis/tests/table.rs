// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

#[test]
fn table_access_summarizes_indexed_loads() {
    let memory = MemoryEvent {
        kind: MemoryKind::Read,
        t: 2,
        pc: 0x2000,
        addr: 0x3014,
        value: 0xdeadbeef,
        bytes: memory_bytes(0xdeadbeef, 4),
        size: 4,
        value_len: 4,
        flags: 0,
        index: 0,
    };
    let mut insn = TraceInstruction {
        t: 2,
        pc: 0x2000,
        size: 4,
        flags: 0,
        disasm: "ldr w8, [x10, x11, lsl #2]".to_string(),
        mnemonic: "ldr".to_string(),
        operands: "w8, [x10, x11, lsl #2]".to_string(),
        regs: vec![RegDelta {
            name: "x8".to_string(),
            value: 0xdeadbeef,
        }],
        memory: vec![memory.clone()],
    };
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
        instructions: vec![insn.clone()],
        snapshots: vec![RegisterSnapshot {
            t: 0,
            pc: 0x2000,
            regs: vec![
                RegDelta {
                    name: "x10".to_string(),
                    value: 0x3000,
                },
                RegDelta {
                    name: "x11".to_string(),
                    value: 5,
                },
            ],
        }],
        memories: vec![memory],
    };
    let mut output = Vec::new();

    table_access(&trace, &AnalysisFilter::default(), 5, &mut output).unwrap();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("base=0x0000000000003000"));
    assert!(output.contains("index_range=0x5..0x5"));
    assert!(output.contains("values=0xdeadbeef"));
    insn.regs.clear();
}
