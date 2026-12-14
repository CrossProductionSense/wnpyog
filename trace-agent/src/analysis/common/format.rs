// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

pub(in crate::analysis) fn fmt_hex(value: u64) -> String {
    format!("0x{value:x}")
}

pub(in crate::analysis) fn format_memory_access(trace: &Trace, mem: &MemoryEvent) -> String {
    format!(
        "mem:{}\taddr={}\tsize={}\tvalue=0x{}\tvalue_len={}\tflags=0x{:x}",
        memory_kind_name(mem.kind),
        fmt_addr(trace, mem.addr),
        mem.size,
        format_hex_bytes(&mem.bytes),
        mem.value_len,
        mem.flags
    )
}

pub(in crate::analysis) fn memory_ranges_overlap(
    addr: u64,
    size: usize,
    event_addr: u64,
    event_size: u16,
) -> bool {
    !overlapping_offsets(addr, size, event_addr, event_size).is_empty()
}

pub(in crate::analysis) fn overlapping_offsets(
    addr: u64,
    size: usize,
    event_addr: u64,
    event_size: u16,
) -> Vec<usize> {
    let mut offsets = Vec::new();
    let event_end = event_addr.saturating_add(event_size as u64);
    for offset in 0..size {
        let byte_addr = addr.saturating_add(offset as u64);
        if byte_addr >= event_addr && byte_addr < event_end {
            offsets.push(offset);
        }
    }
    offsets
}

pub(in crate::analysis) fn format_offsets(offsets: &[usize]) -> String {
    if offsets.is_empty() {
        return "-".to_string();
    }

    let mut ranges = Vec::new();
    let mut start = offsets[0];
    let mut last = offsets[0];
    for &offset in &offsets[1..] {
        if offset == last + 1 {
            last = offset;
        } else {
            ranges.push(format_offset_range(start, last));
            start = offset;
            last = offset;
        }
    }
    ranges.push(format_offset_range(start, last));
    ranges.join(",")
}

pub(in crate::analysis) fn format_offset_range(start: usize, end: usize) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

pub(in crate::analysis) fn operand_registers(operands: &str) -> Vec<String> {
    let mut regs = Vec::new();
    let bytes = operands.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let token = operands[start..i].to_ascii_lowercase();
            if is_register_token(&token) && !regs.iter().any(|reg| reg == &token) {
                regs.push(token);
            }
        } else {
            i += 1;
        }
    }
    regs
}

pub(in crate::analysis) fn is_register_token(token: &str) -> bool {
    matches!(
        token,
        "sp" | "lr"
            | "fp"
            | "wzr"
            | "xzr"
            | "rax"
            | "eax"
            | "ax"
            | "al"
            | "ah"
            | "rbx"
            | "ebx"
            | "bx"
            | "bl"
            | "bh"
            | "rcx"
            | "ecx"
            | "cx"
            | "cl"
            | "ch"
            | "rdx"
            | "edx"
            | "dx"
            | "dl"
            | "dh"
            | "rsi"
            | "esi"
            | "si"
            | "sil"
            | "rdi"
            | "edi"
            | "di"
            | "dil"
            | "rbp"
            | "ebp"
            | "bp"
            | "bpl"
            | "rsp"
            | "esp"
            | "spl"
            | "rip"
            | "eip"
            | "rflags"
            | "eflags"
    ) || token
        .strip_prefix('x')
        .and_then(|suffix| suffix.parse::<u8>().ok())
        .is_some_and(|idx| idx <= 30)
        || token
            .strip_prefix('w')
            .and_then(|suffix| suffix.parse::<u8>().ok())
            .is_some_and(|idx| idx <= 30)
        || (token.starts_with('r')
            && token[1..]
                .trim_end_matches(['d', 'w', 'b'])
                .parse::<u8>()
                .is_ok_and(|idx| (8..=15).contains(&idx)))
}

pub(in crate::analysis) fn memory_covers(base: u64, size: u16, addr: u64) -> bool {
    let end = base.saturating_add(size as u64);
    addr >= base && addr < end
}

pub(in crate::analysis) fn memory_kind_name(kind: MemoryKind) -> &'static str {
    match kind {
        MemoryKind::Read => "READ",
        MemoryKind::Write => "WRITE",
    }
}
