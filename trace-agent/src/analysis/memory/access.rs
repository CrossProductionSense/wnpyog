// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn read_memory(
    trace: &Trace,
    t: u64,
    addr: u64,
    size: usize,
    options: ReadMemoryOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let index = TraceIndex::build(trace);
    let resolver = ByteStateResolver::new(&index);
    let bytes = resolver.resolve_range(t, addr, size, options.fallback);

    if options.mode == OutputMode::Json {
        let stats = index.stats();
        let payload = json!({
            "t": t,
            "addr": fmt_addr(trace, addr),
            "addr_raw": addr,
            "size": size,
            "fallback": read_memory_fallback_name(options.fallback),
            "index": {
                "memory_page_queries": stats.memory_page_queries,
                "memory_event_hits": stats.memory_event_hits,
            },
            "bytes": bytes.iter().map(|byte| byte_state_json(trace, byte)).collect::<Vec<_>>(),
        });
        serde_json::to_writer_pretty(&mut *out, &payload)?;
        writeln!(out)?;
        return Ok(());
    }

    let hex = bytes
        .iter()
        .map(format_byte_state_marker)
        .collect::<Vec<_>>()
        .join(" ");
    let ascii = bytes
        .iter()
        .map(|byte| match byte.value {
            Some(value) if value.is_ascii_graphic() || value == b' ' => value as char,
            Some(_) => '.',
            None => '?',
        })
        .collect::<String>();
    writeln!(
        out,
        "t={t}\taddr={}\tsize={size}\thex={hex}\tascii={ascii}",
        fmt_addr(trace, addr)
    )?;
    if options.explain {
        for byte in &bytes {
            write!(
                out,
                "byte\taddr={}\tvalue={}\tkind={}\tt={}\tpc={}",
                fmt_addr(trace, byte.addr),
                byte.value
                    .map_or("??".to_string(), |value| format!("{value:02x}")),
                byte_state_kind_name(byte.kind),
                byte.event_t
                    .map_or("-".to_string(), |event_t| event_t.to_string()),
                byte.event_pc
                    .map_or("-".to_string(), |event_pc| fmt_addr(trace, event_pc)),
            )?;
            if options.debug_provenance {
                write!(
                    out,
                    "\tevent_id={}",
                    byte.event_id
                        .map_or("-".to_string(), |event_id| event_id.to_string()),
                )?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

pub fn list_memory(
    trace: &Trace,
    addr: u64,
    filter: &AnalysisFilter,
    options: ListOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let instructions = instructions_by_time_and_pc(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut items = Vec::<Value>::new();
    let mut emitted = 0usize;
    for mem in &trace.memories {
        if !memory_covers(mem.addr, mem.size, addr) {
            continue;
        }
        if options.around_write && mem.kind != MemoryKind::Write {
            continue;
        }
        if let Some([start, end]) = filter.cli_time_range {
            if mem.t < start || mem.t > end {
                continue;
            }
        }
        if !output_filter.matches_function(mem.t) {
            continue;
        }
        if !output_filter.matches_module(mem.pc) {
            continue;
        }
        if options.limit.is_some_and(|limit| emitted >= limit) {
            break;
        }
        if let Some(insn) = instructions.get(&(mem.t, mem.pc)) {
            if !output_filter.matches_instruction(insn) {
                continue;
            }
            if options.mode == OutputMode::Json {
                items.push(json!({
                    "anchor": instruction_json(trace, insn, register_states.get(&insn.t)),
                    "memory": memory_json(trace, mem),
                    "context": context_json(trace, mem.t, options.before, options.after, &output_filter, &register_states),
                }));
            } else if options.before > 0 || options.after > 0 {
                writeln!(
                    out,
                    "-- anchor t={} memory={} --",
                    mem.t,
                    format_memory_access(trace, mem)
                )?;
                write_instruction_window(
                    trace,
                    mem.t,
                    options.before,
                    options.after,
                    &output_filter,
                    &register_states,
                    out,
                )?;
            } else {
                writeln!(
                    out,
                    "{}\t{}",
                    format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
                    format_memory_access(trace, mem)
                )?;
            }
        } else {
            if options.mode == OutputMode::Json {
                items.push(json!({
                    "anchor": {
                        "t": mem.t,
                        "pc": fmt_addr(trace, mem.pc),
                        "disasm": "<unknown>",
                    },
                    "memory": memory_json(trace, mem),
                    "context": [],
                }));
            } else {
                writeln!(
                    out,
                    "t={}\t{}\t<unknown>\tregs:-\toperands:-\t{}",
                    mem.t,
                    fmt_addr(trace, mem.pc),
                    format_memory_access(trace, mem)
                )?;
            }
        }
        emitted += 1;
    }
    if options.mode == OutputMode::Json {
        serde_json::to_writer_pretty(&mut *out, &items)?;
        writeln!(out)?;
    }
    Ok(())
}

pub fn slice_memory(
    trace: &Trace,
    t: u64,
    addr: u64,
    size: usize,
    options: SliceOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let instructions = instructions_by_time_and_pc(trace);
    let memory = memory_snapshot(trace, t);
    let bytes = (0..size)
        .map(|offset| memory.get(&(addr + offset as u64)).copied())
        .collect::<Vec<_>>();
    let hex = bytes
        .iter()
        .map(|byte| byte.map_or("??".to_string(), |byte| format!("{byte:02x}")))
        .collect::<Vec<_>>()
        .join(" ");

    writeln!(
        out,
        "Slice Memory\nt={t}\taddr={}\tsize={size}\thex={hex}",
        fmt_addr(trace, addr)
    )?;
    writeln!(out)?;
    writeln!(out, "Latest byte write sources")?;

    let mut sources = vec![None::<usize>; size];
    for (event_index, event) in trace.memories.iter().enumerate().rev() {
        if event.t > t || event.kind != MemoryKind::Write {
            continue;
        }
        for offset in overlapping_offsets(addr, size, event.addr, event.size) {
            if sources[offset].is_none() {
                sources[offset] = Some(event_index);
            }
        }
        if sources.iter().all(Option::is_some) {
            break;
        }
    }

    let mut grouped = BTreeMap::<usize, Vec<usize>>::new();
    let mut unresolved = Vec::new();
    for (offset, source) in sources.into_iter().enumerate() {
        if let Some(source) = source {
            grouped.entry(source).or_default().push(offset);
        } else {
            unresolved.push(offset);
        }
    }

    if grouped.is_empty() {
        writeln!(out, "-")?;
    } else {
        for (event_index, offsets) in grouped {
            let event = &trace.memories[event_index];
            let range = format_offsets(&offsets);
            if let Some(insn) = instructions.get(&(event.t, event.pc)) {
                writeln!(
                    out,
                    "offsets:{}\t{}\t{}",
                    range,
                    format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
                    format_memory_access(trace, event)
                )?;
            } else {
                writeln!(
                    out,
                    "offsets:{}\tt={}\t{}\t<unknown>\t{}",
                    range,
                    event.t,
                    fmt_addr(trace, event.pc),
                    format_memory_access(trace, event)
                )?;
            }
        }
    }
    if !unresolved.is_empty() {
        writeln!(out, "unresolved_offsets:{}", format_offsets(&unresolved))?;
    }

    writeln!(out)?;
    writeln!(out, "Recent accesses")?;
    let mut emitted = 0usize;
    for event in trace.memories.iter().rev() {
        if event.t > t || !memory_ranges_overlap(addr, size, event.addr, event.size) {
            continue;
        }
        if let Some(insn) = instructions.get(&(event.t, event.pc)) {
            writeln!(
                out,
                "{}\t{}",
                format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
                format_memory_access(trace, event)
            )?;
        } else {
            writeln!(
                out,
                "t={}\t{}\t<unknown>\t{}",
                event.t,
                fmt_addr(trace, event.pc),
                format_memory_access(trace, event)
            )?;
        }
        emitted += 1;
        if emitted >= options.access_limit {
            break;
        }
    }
    if emitted == 0 {
        writeln!(out, "-")?;
    }
    if options.depth > 0 {
        writeln!(out)?;
        writeln!(out, "Value dependency hints")?;
        let mut emitted_sources = 0usize;
        for event in trace.memories.iter().rev() {
            if event.t > t
                || event.kind != MemoryKind::Write
                || !memory_ranges_overlap(addr, size, event.addr, event.size)
            {
                continue;
            }
            if let Some(insn) = instructions.get(&(event.t, event.pc)) {
                writeln!(
                    out,
                    "source\t{}\t{}",
                    format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
                    format_memory_access(trace, event)
                )?;
                for reg in operand_registers(&insn.operands) {
                    write_register_source(trace, event.t, &reg, options.depth, out)?;
                }
            }
            emitted_sources += 1;
            if emitted_sources >= options.access_limit {
                break;
            }
        }
        if emitted_sources == 0 {
            writeln!(out, "-")?;
        }
    }
    Ok(())
}
