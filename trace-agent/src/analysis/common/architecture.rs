// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

pub(in crate::analysis) fn normalize_reg(reg: &str) -> String {
    match reg.to_ascii_lowercase().as_str() {
        "wzr" | "xzr" => "xzr".to_string(),
        "fp" | "x29/fp" => "x29/fp".to_string(),
        "w29" => "x29/fp".to_string(),
        "x30" => "lr".to_string(),
        "w30" => "lr".to_string(),
        reg if reg.starts_with('w') && reg[1..].parse::<u8>().is_ok() => {
            format!("x{}", &reg[1..])
        }
        "eax" | "ax" | "al" | "ah" => "rax".to_string(),
        "ebx" | "bx" | "bl" | "bh" => "rbx".to_string(),
        "ecx" | "cx" | "cl" | "ch" => "rcx".to_string(),
        "edx" | "dx" | "dl" | "dh" => "rdx".to_string(),
        "esi" | "si" | "sil" => "rsi".to_string(),
        "edi" | "di" | "dil" => "rdi".to_string(),
        "ebp" | "bp" | "bpl" => "rbp".to_string(),
        "esp" | "spl" => "rsp".to_string(),
        "eip" | "ip" => "rip".to_string(),
        "eflags" | "flags" => "rflags".to_string(),
        reg if reg.starts_with('r') && reg.len() >= 2 => {
            let base = reg.trim_end_matches(['d', 'w', 'b']);
            if base[1..]
                .parse::<u8>()
                .is_ok_and(|idx| (8..=15).contains(&idx))
            {
                base.to_string()
            } else {
                reg.to_string()
            }
        }
        other => other.to_string(),
    }
}

pub(in crate::analysis) fn compare_register_names(left: &str, right: &str) -> Ordering {
    register_sort_key(left)
        .cmp(&register_sort_key(right))
        .then_with(|| left.cmp(right))
}

pub(in crate::analysis) fn register_sort_key(reg: &str) -> (u8, u16) {
    match reg {
        "rax" => (0, 0),
        "rbx" => (0, 1),
        "rcx" => (0, 2),
        "rdx" => (0, 3),
        "rsi" => (0, 4),
        "rdi" => (0, 5),
        "rbp" => (0, 14),
        "rsp" => (0, 15),
        "rip" => (0, 16),
        "rflags" => (1, 0),
        reg if reg.starts_with('r') => reg[1..].parse::<u16>().map_or((9, 0), |idx| (0, idx)),
        "x29/fp" => (0, 29),
        "lr" => (0, 30),
        "sp" => (0, 31),
        "xzr" => (0, 32),
        reg if reg.starts_with('x') => reg[1..].parse::<u16>().map_or((9, 0), |idx| (0, idx)),
        "nzcv" => (1, 0),
        "pc" => (1, 1),
        "local_monitor_addr" => (1, 2),
        "local_monitor_enable" => (1, 3),
        reg if reg.starts_with('v') => reg[1..].parse::<u16>().map_or((9, 0), |idx| (2, idx)),
        "fpcr" => (3, 0),
        "fpsr" => (3, 1),
        _ => (9, 0),
    }
}

pub(in crate::analysis) fn is_branch_mnemonic(mnemonic: &str) -> bool {
    let mnemonic = mnemonic.to_ascii_lowercase();
    matches!(
        mnemonic.as_str(),
        "b" | "bl"
            | "br"
            | "blr"
            | "ret"
            | "call"
            | "callq"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "loop"
            | "loope"
            | "loopne"
    ) || mnemonic.starts_with("b.")
        || mnemonic.starts_with('j')
}

pub(in crate::analysis) fn is_branch_instruction(insn: &TraceInstruction) -> bool {
    insn.flags & INSN_FLAG_BRANCH != 0 || is_branch_mnemonic(&insn.mnemonic)
}

pub(in crate::analysis) fn is_direct_call_instruction(insn: &TraceInstruction) -> bool {
    insn.flags & INSN_FLAG_CALL != 0
        || matches!(
            insn.mnemonic.to_ascii_lowercase().as_str(),
            "bl" | "call" | "callq"
        )
}

pub(in crate::analysis) fn is_return_instruction(insn: &TraceInstruction) -> bool {
    insn.flags & INSN_FLAG_RETURN != 0
        || matches!(insn.mnemonic.to_ascii_lowercase().as_str(), "ret" | "retq")
}

pub(in crate::analysis) fn instruction_fallthrough(insn: &TraceInstruction) -> u64 {
    insn.pc.saturating_add(u64::from(insn.size.max(1)))
}

pub(in crate::analysis) fn argument_registers(trace: &Trace) -> &'static [&'static str] {
    if trace.header.abi == ABI_SYSV_AMD64 {
        &["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    } else {
        &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    }
}

pub(in crate::analysis) fn return_register(trace: &Trace) -> &'static str {
    if trace.header.abi == ABI_SYSV_AMD64 {
        "rax"
    } else {
        "x0"
    }
}

pub(in crate::analysis) fn direct_branch_target(operands: &str) -> Option<u64> {
    operands
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .find_map(|token| {
            let token = token
                .trim_matches(|ch: char| matches!(ch, '#' | '[' | ']' | '(' | ')' | '{' | '}'));
            parse_u64(token).ok()
        })
}

pub(in crate::analysis) fn is_string_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}
