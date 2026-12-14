use super::*;

pub fn list_code(
    trace: &Trace,
    addr: u64,
    filter: &AnalysisFilter,
    options: ListOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut items = Vec::<Value>::new();
    let mut emitted = 0usize;
    for insn in trace
        .instructions
        .iter()
        .filter(|insn| insn.pc == addr)
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        if options.limit.is_some_and(|limit| emitted >= limit) {
            break;
        }
        if options.mode == OutputMode::Json {
            items.push(json!({
                "anchor": instruction_json(trace, insn, register_states.get(&insn.t)),
                "context": context_json(trace, insn.t, options.before, options.after, &output_filter, &register_states),
            }));
        } else if options.before > 0 || options.after > 0 {
            writeln!(out, "-- anchor t={} --", insn.t)?;
            write_instruction_window(
                trace,
                insn.t,
                options.before,
                options.after,
                &output_filter,
                &register_states,
                out,
            )?;
        } else {
            writeln!(
                out,
                "{}",
                format_instruction_with_operands(trace, insn, register_states.get(&insn.t))
            )?;
        }
        emitted += 1;
    }
    if options.mode == OutputMode::Json {
        serde_json::to_writer_pretty(&mut *out, &items)?;
        writeln!(out)?;
    }
    Ok(())
}

pub fn window(
    trace: &Trace,
    t: u64,
    before: u64,
    after: u64,
    filter: &AnalysisFilter,
    mode: OutputMode,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    if mode == OutputMode::Json {
        let items = context_json(trace, t, before, after, &output_filter, &register_states);
        serde_json::to_writer_pretty(&mut *out, &items)?;
        writeln!(out)?;
    } else {
        write_instruction_window(
            trace,
            t,
            before,
            after,
            &output_filter,
            &register_states,
            out,
        )?;
    }
    Ok(())
}

pub fn window_range(
    trace: &Trace,
    start: u64,
    end: u64,
    filter: &AnalysisFilter,
    mode: OutputMode,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut items = Vec::<Value>::new();

    for insn in trace
        .instructions
        .iter()
        .filter(|insn| insn.t >= start && insn.t <= end)
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        if mode == OutputMode::Json {
            items.push(instruction_json(trace, insn, register_states.get(&insn.t)));
        } else {
            writeln!(
                out,
                "{}",
                format_instruction_with_operands(trace, insn, register_states.get(&insn.t))
            )?;
        }
    }
    if mode == OutputMode::Json {
        serde_json::to_writer_pretty(&mut *out, &items)?;
        writeln!(out)?;
    }
    Ok(())
}

pub fn table_access(
    trace: &Trace,
    filter: &AnalysisFilter,
    limit: usize,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut groups = BTreeMap::<(u64, u8, u16), TableAccessStats>::new();
    for insn in trace
        .instructions
        .iter()
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        let Some(state) = register_states.get(&insn.t) else {
            continue;
        };
        let Some((base_reg, index_reg, scale)) = parse_indexed_memory_operand(&insn.operands)
        else {
            continue;
        };
        let (Some(base), Some(index)) = (
            state.get(&normalize_reg(&base_reg)).copied(),
            state.get(&normalize_reg(&index_reg)).copied(),
        ) else {
            continue;
        };
        for mem in insn
            .memory
            .iter()
            .filter(|mem| mem.kind == MemoryKind::Read)
        {
            let expected = base.saturating_add(index.checked_shl(scale as u32).unwrap_or(0));
            if expected != mem.addr {
                continue;
            }
            let stats = groups
                .entry((base, scale, mem.size))
                .or_insert_with(|| TableAccessStats::new(base, scale, mem.size));
            stats.count += 1;
            stats.min_index = Some(stats.min_index.map_or(index, |old| old.min(index)));
            stats.max_index = Some(stats.max_index.map_or(index, |old| old.max(index)));
            stats.pcs.insert(insn.pc);
            if stats.values.len() < 8 {
                stats.values.push(mem.value);
            }
        }
    }

    let mut stats = groups.into_values().collect::<Vec<_>>();
    stats.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.base.cmp(&b.base)));
    writeln!(out, "Table Access")?;
    for stat in stats.into_iter().take(limit) {
        writeln!(
            out,
            "base={}\tcount={}\tscale={}\tsize={}\tindex_range={}..{}\tpcs={}\tvalues={}",
            fmt_addr(trace, stat.base),
            stat.count,
            1u64 << stat.scale,
            stat.size,
            stat.min_index.map_or("-".to_string(), fmt_hex),
            stat.max_index.map_or("-".to_string(), fmt_hex),
            stat.pcs
                .iter()
                .take(4)
                .map(|pc| fmt_addr(trace, *pc))
                .collect::<Vec<_>>()
                .join(","),
            stat.values
                .iter()
                .map(|value| fmt_hex(*value))
                .collect::<Vec<_>>()
                .join(",")
        )?;
    }
    Ok(())
}

pub fn summary(
    trace: &Trace,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let mut mnemonics = HashMap::<String, u64>::new();
    let mut memory_addrs = HashMap::<u64, u64>::new();
    let mut code_addrs = HashMap::<u64, u64>::new();
    let mut registers = HashMap::<String, u64>::new();
    let mut insn_count = 0u64;
    let mut read_count = 0u64;
    let mut write_count = 0u64;
    let output_filter = OutputFilter::new(trace, filter)?;

    for insn in &trace.instructions {
        if !output_filter.matches_instruction(insn) {
            continue;
        }
        insn_count += 1;
        *mnemonics.entry(insn.mnemonic.clone()).or_default() += 1;
        *code_addrs.entry(insn.pc).or_default() += 1;
        for reg in &insn.regs {
            if reg.name == "pc" {
                continue;
            }
            *registers.entry(reg.name.clone()).or_default() += 1;
        }
        for mem in &insn.memory {
            *memory_addrs.entry(mem.addr).or_default() += 1;
            match mem.kind {
                MemoryKind::Read => read_count += 1,
                MemoryKind::Write => write_count += 1,
            }
        }
    }

    writeln!(out, "Trace Summary")?;
    writeln!(out, "=============")?;
    writeln!(
        out,
        "format: TRAGENT v{}.{} arch={} snapshot_interval={}",
        trace.header.major, trace.header.minor, trace.header.arch, trace.header.snapshot_interval
    )?;
    writeln!(out, "scope: instruction_window")?;
    writeln!(out, "time_range: {}", filter_time_range_label(filter))?;
    writeln!(out, "instructions: {insn_count}")?;
    writeln!(out, "modules: {}", trace.modules.len())?;
    writeln!(out, "snapshots: {}", trace.snapshots.len())?;
    writeln!(out, "memory_events: {}", read_count + write_count)?;
    writeln!(out, "memory_reads: {read_count}")?;
    writeln!(out, "memory_writes: {write_count}")?;
    writeln!(out)?;

    write_top_string(out, "Top mnemonics", &mnemonics)?;
    write_top_addr(out, trace, "Top memory addresses", &memory_addrs)?;
    write_top_addr(out, trace, "Top instruction addresses", &code_addrs)?;
    write_top_string(out, "Top changed registers", &registers)?;
    write_modules(out, trace)?;
    Ok(())
}

fn write_top_string(
    out: &mut dyn Write,
    title: &str,
    map: &HashMap<String, u64>,
) -> Result<(), AnalysisError> {
    writeln!(out, "{title}")?;
    for (rank, (key, count)) in top_entries(map).into_iter().enumerate() {
        writeln!(out, "{:>2}. {:<24} {}", rank + 1, key, count)?;
    }
    writeln!(out)?;
    Ok(())
}

fn write_top_addr(
    out: &mut dyn Write,
    trace: &Trace,
    title: &str,
    map: &HashMap<u64, u64>,
) -> Result<(), AnalysisError> {
    writeln!(out, "{title}")?;
    let mut entries = map
        .iter()
        .map(|(key, count)| (*key, *count))
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (rank, (addr, count)) in entries.into_iter().take(10).enumerate() {
        writeln!(
            out,
            "{:>2}. {:<48} {count}",
            rank + 1,
            fmt_addr(trace, addr)
        )?;
    }
    writeln!(out)?;
    Ok(())
}

fn top_entries(map: &HashMap<String, u64>) -> Vec<(&str, u64)> {
    let mut entries = map
        .iter()
        .map(|(key, count)| (key.as_str(), *count))
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    entries.truncate(10);
    entries
}

pub(super) fn top_counter_inline(map: &HashMap<String, u64>, limit: usize) -> String {
    let entries = top_entries(map);
    let values = entries
        .into_iter()
        .take(limit)
        .map(|(key, count)| format!("{key}:{count}"))
        .collect::<Vec<_>>();
    if values.is_empty() {
        "-".to_string()
    } else {
        values.join(",")
    }
}

struct TableAccessStats {
    base: u64,
    scale: u8,
    size: u16,
    count: u64,
    min_index: Option<u64>,
    max_index: Option<u64>,
    pcs: HashSet<u64>,
    values: Vec<u64>,
}

impl TableAccessStats {
    fn new(base: u64, scale: u8, size: u16) -> Self {
        Self {
            base,
            scale,
            size,
            count: 0,
            min_index: None,
            max_index: None,
            pcs: HashSet::new(),
            values: Vec::new(),
        }
    }
}

fn parse_indexed_memory_operand(operands: &str) -> Option<(String, String, u8)> {
    let start = operands.find('[')?;
    let end = operands[start..].find(']')? + start;
    let inside = &operands[start + 1..end];
    if !inside.contains(',') {
        let compact = inside.replace(' ', "").to_ascii_lowercase();
        let parts = compact.split('+').collect::<Vec<_>>();
        let base = parts
            .iter()
            .find(|part| is_register_token(part))?
            .to_string();
        for part in &parts {
            let Some((index, scale_text)) = part.split_once('*') else {
                continue;
            };
            if !is_register_token(index) {
                continue;
            }
            let scale_bytes = scale_text.parse::<u8>().ok()?;
            let scale = match scale_bytes {
                1 => 0,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return None,
            };
            return Some((base, index.to_string(), scale));
        }
        return None;
    }
    let parts = inside
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    if parts.len() < 2 {
        return None;
    }
    let base = parts[0].clone();
    let index = parts[1].trim_start_matches('#').to_string();
    if !is_register_token(&base) || !is_register_token(&index) {
        return None;
    }
    let mut scale = 0u8;
    for part in &parts[2..] {
        if let Some(amount) = part.strip_prefix("lsl #") {
            scale = amount.parse::<u8>().ok()?;
        }
    }
    Some((base, index, scale))
}
