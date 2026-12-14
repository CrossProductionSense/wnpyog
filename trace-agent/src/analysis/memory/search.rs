use super::*;

pub(super) fn memory_access_stats(
    trace: &Trace,
    start: u64,
    end: u64,
    t: u64,
    output_filter: &OutputFilter<'_>,
) -> MemoryAccessStats {
    let instructions = instructions_by_time_and_pc(trace);
    let mut stats = MemoryAccessStats {
        read_count: 0,
        write_count: 0,
        first_t: None,
        last_t: None,
    };

    for event in &trace.memories {
        if event.t > t
            || !memory_ranges_overlap(
                start,
                end.saturating_sub(start) as usize,
                event.addr,
                event.size,
            )
        {
            continue;
        }
        if !output_filter.matches_function(event.t) || !output_filter.matches_module(event.pc) {
            continue;
        }
        if let Some(insn) = instructions.get(&(event.t, event.pc)) {
            if !output_filter.matches_instruction(insn) {
                continue;
            }
        }

        match event.kind {
            MemoryKind::Read => stats.read_count += 1,
            MemoryKind::Write => stats.write_count += 1,
        }
        stats.first_t = Some(stats.first_t.map_or(event.t, |first| first.min(event.t)));
        stats.last_t = Some(stats.last_t.map_or(event.t, |last| last.max(event.t)));
    }

    stats
}

pub(in crate::analysis) fn emit_buffer_match(
    trace: &Trace,
    snapshot_t: u64,
    buffer: &BufferMatch,
    output_filter: &OutputFilter<'_>,
    out: &mut dyn Write,
) -> Result<bool, AnalysisError> {
    if !output_filter.matches_module(buffer.start) {
        return Ok(false);
    }

    let end = buffer.start.saturating_add(buffer.bytes.len() as u64);
    let stats = memory_access_stats(trace, buffer.start, end, snapshot_t, output_filter);
    let bytes = buffer.bytes.iter().copied().map(Some).collect::<Vec<_>>();
    let entropy = entropy(&bytes);
    let ascii_hint = ascii_hint(&bytes);
    let text = buffer
        .text
        .as_ref()
        .map(|text| format!("\ttext={text:?}"))
        .unwrap_or_default();

    writeln!(
        out,
        "snapshot_t={snapshot_t}\tkind={}\taddr_range={}..{}\tsize={}\tread_count={}\twrite_count={}\tfirst_t={}\tlast_t={}\tentropy={:.3}\tascii_hint={}{}",
        buffer.kind,
        fmt_addr(trace, buffer.start),
        fmt_addr(trace, end),
        buffer.bytes.len(),
        stats.read_count,
        stats.write_count,
        format_optional_t(stats.first_t),
        format_optional_t(stats.last_t),
        entropy,
        format_ascii_hint(&ascii_hint),
        text
    )?;
    Ok(true)
}

pub(in crate::analysis) fn find_bytes_in_memory(
    memory: &BTreeMap<u64, u8>,
    pattern: &[u8],
) -> Vec<u64> {
    if pattern.is_empty() {
        return Vec::new();
    }

    memory
        .keys()
        .copied()
        .filter(|&addr| {
            pattern.iter().enumerate().all(|(offset, byte)| {
                memory
                    .get(&addr.saturating_add(offset as u64))
                    .is_some_and(|value| value == byte)
            })
        })
        .collect()
}

pub(in crate::analysis) fn first_buffer_match(
    trace: &Trace,
    pattern: &[u8],
    start: u64,
    end: u64,
    max_gaps: usize,
) -> Option<(u64, u64, Vec<Option<u8>>)> {
    if pattern.is_empty() {
        return None;
    }

    let mut memory = BTreeMap::<u64, u8>::new();
    for event in &trace.memories {
        if event.t > end {
            break;
        }

        for (offset, byte) in event.bytes.iter().copied().enumerate() {
            memory.insert(event.addr + offset as u64, byte);
        }

        if event.t < start {
            continue;
        }
        for addr in candidate_addrs_for_pattern(&memory, pattern) {
            if let Some(bytes) = buffer_match_with_gaps(&memory, addr, pattern, max_gaps) {
                return Some((event.t, addr, bytes));
            }
        }
    }
    None
}

pub(in crate::analysis) fn candidate_addrs_for_pattern(
    memory: &BTreeMap<u64, u8>,
    pattern: &[u8],
) -> Vec<u64> {
    memory
        .iter()
        .filter_map(|(&addr, &byte)| (byte == pattern[0]).then_some(addr))
        .collect()
}

pub(in crate::analysis) fn buffer_match_with_gaps(
    memory: &BTreeMap<u64, u8>,
    addr: u64,
    pattern: &[u8],
    max_gaps: usize,
) -> Option<Vec<Option<u8>>> {
    let mut gaps = 0usize;
    let mut bytes = Vec::with_capacity(pattern.len());
    for (offset, expected) in pattern.iter().enumerate() {
        match memory.get(&(addr + offset as u64)).copied() {
            Some(byte) if byte == *expected => bytes.push(Some(byte)),
            Some(_) => return None,
            None => {
                gaps += 1;
                if gaps > max_gaps {
                    return None;
                }
                bytes.push(None);
            }
        }
    }
    Some(bytes)
}

pub(in crate::analysis) fn read_buffer_from_memory(
    memory: &BTreeMap<u64, u8>,
    addr: u64,
    size: usize,
) -> Vec<Option<u8>> {
    (0..size)
        .map(|offset| memory.get(&(addr + offset as u64)).copied())
        .collect()
}

pub(in crate::analysis) fn find_string_buffers_in_memory(
    memory: &BTreeMap<u64, u8>,
    min_len: usize,
) -> Vec<(u64, Vec<u8>)> {
    let mut buffers = Vec::new();
    let mut current = Vec::<(u64, u8)>::new();
    let mut last_addr = None;

    for (&addr, &byte) in memory {
        if last_addr.is_some_and(|last| addr != last + 1) || !is_string_byte(byte) {
            push_string_buffer(&mut buffers, &current, min_len);
            current.clear();
        }
        if is_string_byte(byte) {
            current.push((addr, byte));
        }
        last_addr = Some(addr);
    }
    push_string_buffer(&mut buffers, &current, min_len);
    buffers
}

pub(in crate::analysis) fn push_string_buffer(
    buffers: &mut Vec<(u64, Vec<u8>)>,
    current: &[(u64, u8)],
    min_len: usize,
) {
    if current.len() < min_len {
        return;
    }
    let start = current[0].0;
    let bytes = current.iter().map(|(_, byte)| *byte).collect::<Vec<_>>();
    buffers.push((start, bytes));
}

pub(in crate::analysis) fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, AnalysisError> {
    let mut hex = value.trim().to_string();
    if let Some(stripped) = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")) {
        hex = stripped.to_string();
    }
    hex.retain(|ch| !ch.is_ascii_whitespace() && ch != '_' && ch != ':');
    if hex.len() % 2 != 0 {
        return Err(AnalysisError::InvalidArgument(format!(
            "hex byte string must have even length: {value}"
        )));
    }

    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for idx in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[idx..idx + 2], 16).map_err(|_| {
            AnalysisError::InvalidArgument(format!("invalid hex byte string: {value}"))
        })?;
        bytes.push(byte);
    }
    Ok(bytes)
}

pub(in crate::analysis) fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

pub(in crate::analysis) fn format_hex_bytes_with_unknowns(bytes: &[Option<u8>]) -> String {
    bytes
        .iter()
        .map(|byte| byte.map_or("??".to_string(), |byte| format!("{byte:02x}")))
        .collect::<Vec<_>>()
        .join("")
}

pub(in crate::analysis) fn ascii_hint_with_unknowns(bytes: &[Option<u8>]) -> String {
    bytes
        .iter()
        .map(|byte| match byte {
            Some(byte) if byte.is_ascii_graphic() || *byte == b' ' => *byte as char,
            Some(_) => '.',
            None => '?',
        })
        .collect()
}

pub(in crate::analysis) fn byte_state_from_event(
    addr: u64,
    event_idx: usize,
    event: &MemoryEvent,
    kind: ByteStateKind,
) -> ByteState {
    let offset = addr.saturating_sub(event.addr) as usize;
    let value = event.bytes.get(offset).copied();
    ByteState {
        addr,
        value,
        kind,
        event_t: Some(event.t),
        event_pc: Some(event.pc),
        event_id: Some(event.index.max(event_idx as u32)),
    }
}

pub(in crate::analysis) fn byte_state_kind_name(kind: ByteStateKind) -> &'static str {
    match kind {
        ByteStateKind::WriteObserved => "write",
        ByteStateKind::ReadObserved => "read",
        ByteStateKind::Unknown => "unknown",
    }
}

pub(in crate::analysis) fn read_memory_fallback_name(fallback: ReadMemoryFallback) -> &'static str {
    match fallback {
        ReadMemoryFallback::None => "none",
        ReadMemoryFallback::LastRead => "last-read",
    }
}

pub(in crate::analysis) fn format_byte_state_marker(byte: &ByteState) -> String {
    match (byte.kind, byte.value) {
        (ByteStateKind::WriteObserved, Some(value)) => format!("{value:02x}"),
        (ByteStateKind::ReadObserved, Some(value)) => format!("r?{value:02x}"),
        _ => "??".to_string(),
    }
}

pub(in crate::analysis) fn byte_state_json(trace: &Trace, byte: &ByteState) -> Value {
    json!({
        "addr": fmt_addr(trace, byte.addr),
        "value": byte.value.map(|value| format!("{value:02x}")),
        "kind": byte_state_kind_name(byte.kind),
        "t": byte.event_t,
        "pc": byte.event_pc.map(|pc| fmt_addr(trace, pc)),
    })
}

pub(in crate::analysis) fn memory_snapshot(trace: &Trace, t: u64) -> BTreeMap<u64, u8> {
    let mut memory = BTreeMap::new();
    for event in trace.memories.iter().filter(|event| event.t <= t) {
        for (offset, byte) in event.bytes.iter().copied().enumerate() {
            memory.insert(event.addr + offset as u64, byte);
        }
    }
    memory
}

pub(in crate::analysis) fn apply_memory_event_to_buffer(
    buffer: &mut [Option<u8>],
    addr: u64,
    event: &MemoryEvent,
) {
    for offset in overlapping_offsets(addr, buffer.len(), event.addr, event.size) {
        let event_offset = addr
            .saturating_add(offset as u64)
            .saturating_sub(event.addr);
        if let Some(byte) = event.bytes.get(event_offset as usize) {
            buffer[offset] = Some(*byte);
        }
    }
}
