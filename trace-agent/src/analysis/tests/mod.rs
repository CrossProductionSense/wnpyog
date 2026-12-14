// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;
use crate::tracebin::{MemoryEvent, RegDelta, RegisterSnapshot, TraceHeader};

fn memory_bytes(value: u64, size: usize) -> Vec<u8> {
    value.to_le_bytes()[..size.min(8)].to_vec()
}

fn test_instruction(mnemonic: &str) -> TraceInstruction {
    TraceInstruction {
        t: 1,
        pc: 0x1000,
        size: 4,
        flags: 0,
        disasm: mnemonic.to_string(),
        mnemonic: mnemonic.to_string(),
        operands: String::new(),
        regs: Vec::<RegDelta>::new(),
        memory: Vec::new(),
    }
}

fn trace_instruction(
    t: u64,
    pc: u64,
    mnemonic: &str,
    operands: &str,
    regs: Vec<RegDelta>,
) -> TraceInstruction {
    TraceInstruction {
        t,
        pc,
        size: 4,
        flags: 0,
        disasm: if operands.is_empty() {
            mnemonic.to_string()
        } else {
            format!("{mnemonic} {operands}")
        },
        mnemonic: mnemonic.to_string(),
        operands: operands.to_string(),
        regs,
        memory: Vec::new(),
    }
}

fn test_trace() -> Trace {
    let memory = MemoryEvent {
        kind: MemoryKind::Read,
        t: 2,
        pc: 0x2000,
        addr: 0x3000,
        value: 0x11,
        bytes: memory_bytes(0x11, 8),
        size: 8,
        value_len: 8,
        flags: 0,
        index: 0,
    };
    Trace {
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
        instructions: vec![TraceInstruction {
            t: 2,
            pc: 0x2000,
            size: 4,
            flags: 0,
            disasm: "ldr x8, [x9]".to_string(),
            mnemonic: "ldr".to_string(),
            operands: "x8, [x9]".to_string(),
            regs: vec![RegDelta {
                name: "x8".to_string(),
                value: 0x11,
            }],
            memory: vec![memory.clone()],
        }],
        snapshots: vec![RegisterSnapshot {
            t: 0,
            pc: 0x2000,
            regs: vec![
                RegDelta {
                    name: "x8".to_string(),
                    value: 0x10,
                },
                RegDelta {
                    name: "x9".to_string(),
                    value: 0x3000,
                },
            ],
        }],
        memories: vec![memory],
    }
}

mod context;
mod diff;
mod filters;
mod instructions;
mod memory;
mod table;
