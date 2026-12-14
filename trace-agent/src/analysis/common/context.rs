// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub(in crate::analysis) fn register_context_at(trace: &Trace, t: u64) -> HashMap<String, u64> {
    let mut state = HashMap::<String, u64>::new();
    let mut base_t = None;

    for snapshot in trace.snapshots.iter().filter(|snapshot| snapshot.t <= t) {
        state.clear();
        for reg in &snapshot.regs {
            state.insert(normalize_reg(&reg.name), reg.value);
        }
        base_t = Some(snapshot.t);
    }

    for insn in trace
        .instructions
        .iter()
        .filter(|insn| insn.t <= t && base_t.is_none_or(|base_t| insn.t > base_t))
    {
        for delta in &insn.regs {
            state.insert(normalize_reg(&delta.name), delta.value);
        }
    }

    state
}

pub(in crate::analysis) fn write_register_context(
    out: &mut dyn Write,
    t: u64,
    context: &HashMap<String, u64>,
) -> Result<(), AnalysisError> {
    let mut regs = context.iter().collect::<Vec<_>>();
    regs.sort_by(|(left, _), (right, _)| compare_register_names(left, right));

    write!(out, "t={t}")?;
    if regs.is_empty() {
        write!(out, "\t<empty>")?;
    } else {
        for (reg, value) in regs {
            write!(out, "\t{}={}", reg, fmt_hex(*value))?;
        }
    }
    writeln!(out)?;
    Ok(())
}

pub(in crate::analysis) fn register_states_by_time(
    trace: &Trace,
) -> HashMap<u64, HashMap<String, u64>> {
    let mut states = HashMap::new();
    let mut current = HashMap::<String, u64>::new();
    let mut snapshots = trace.snapshots.iter().peekable();

    for insn in &trace.instructions {
        while snapshots.peek().is_some_and(|snapshot| snapshot.t < insn.t) {
            let snapshot = snapshots.next().unwrap();
            for reg in &snapshot.regs {
                current.insert(normalize_reg(&reg.name), reg.value);
            }
        }
        states.insert(insn.t, current.clone());
        for reg in &insn.regs {
            current.insert(normalize_reg(&reg.name), reg.value);
        }
    }

    states
}

pub(in crate::analysis) fn instructions_by_time_and_pc(
    trace: &Trace,
) -> HashMap<(u64, u64), &TraceInstruction> {
    trace
        .instructions
        .iter()
        .map(|insn| ((insn.t, insn.pc), insn))
        .collect()
}

pub(in crate::analysis) fn write_instruction_window(
    trace: &Trace,
    t: u64,
    before: u64,
    after: u64,
    output_filter: &OutputFilter<'_>,
    register_states: &HashMap<u64, HashMap<String, u64>>,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let start = t.saturating_sub(before);
    let end = t.saturating_add(after);
    for insn in trace
        .instructions
        .iter()
        .filter(|insn| insn.t >= start && insn.t <= end)
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        writeln!(
            out,
            "{}",
            format_instruction_with_operands(trace, insn, register_states.get(&insn.t))
        )?;
    }
    Ok(())
}

pub(in crate::analysis) fn context_json(
    trace: &Trace,
    t: u64,
    before: u64,
    after: u64,
    output_filter: &OutputFilter<'_>,
    register_states: &HashMap<u64, HashMap<String, u64>>,
) -> Vec<Value> {
    let start = t.saturating_sub(before);
    let end = t.saturating_add(after);
    trace
        .instructions
        .iter()
        .filter(|insn| insn.t >= start && insn.t <= end)
        .filter(|insn| output_filter.matches_instruction(insn))
        .map(|insn| instruction_json(trace, insn, register_states.get(&insn.t)))
        .collect()
}

pub(in crate::analysis) fn instruction_json(
    trace: &Trace,
    insn: &TraceInstruction,
    state: Option<&HashMap<String, u64>>,
) -> Value {
    json!({
        "t": insn.t,
        "pc": fmt_addr(trace, insn.pc),
        "pc_raw": insn.pc,
        "size": insn.size,
        "flags": insn.flags,
        "mnemonic": insn.mnemonic,
        "operands": insn.operands,
        "disasm": insn.disasm,
        "regs": changed_register_map(insn),
        "operands_regs": operand_register_map(insn, state),
    })
}

pub(in crate::analysis) fn memory_json(trace: &Trace, mem: &MemoryEvent) -> Value {
    json!({
        "kind": memory_kind_name(mem.kind),
        "t": mem.t,
        "pc": fmt_addr(trace, mem.pc),
        "addr": fmt_addr(trace, mem.addr),
        "addr_raw": mem.addr,
        "size": mem.size,
        "value": mem.value,
        "value_len": mem.value_len,
        "value_hex": format_hex_bytes(&mem.bytes),
        "flags": mem.flags,
    })
}

pub(in crate::analysis) fn format_instruction_with_operands(
    trace: &Trace,
    insn: &TraceInstruction,
    state: Option<&HashMap<String, u64>>,
) -> String {
    format!(
        "t={}\t{}\t{}\tregs:{}\toperands:{}",
        insn.t,
        fmt_addr(trace, insn.pc),
        insn.disasm,
        changed_register_values(insn),
        operand_register_values(insn, state)
    )
}

pub(in crate::analysis) fn changed_register_values(insn: &TraceInstruction) -> String {
    let regs = insn
        .regs
        .iter()
        .filter(|reg| normalize_reg(&reg.name) != "pc")
        .map(|reg| format!("{}={}", reg.name, fmt_hex(reg.value)))
        .collect::<Vec<_>>();
    if regs.is_empty() {
        "-".to_string()
    } else {
        regs.join(",")
    }
}

pub(in crate::analysis) fn changed_register_map(insn: &TraceInstruction) -> BTreeMap<String, u64> {
    insn.regs
        .iter()
        .filter(|reg| normalize_reg(&reg.name) != "pc")
        .map(|reg| (reg.name.clone(), reg.value))
        .collect()
}

pub(in crate::analysis) fn operand_register_values(
    insn: &TraceInstruction,
    state: Option<&HashMap<String, u64>>,
) -> String {
    let Some(state) = state else {
        return "-".to_string();
    };
    let regs = operand_registers(&insn.operands)
        .into_iter()
        .filter_map(|reg| {
            let normalized = normalize_reg(&reg);
            state
                .get(&normalized)
                .map(|value| format!("{reg}={}", fmt_hex(*value)))
        })
        .collect::<Vec<_>>();
    if regs.is_empty() {
        "-".to_string()
    } else {
        regs.join(",")
    }
}

pub(in crate::analysis) fn operand_register_map(
    insn: &TraceInstruction,
    state: Option<&HashMap<String, u64>>,
) -> BTreeMap<String, u64> {
    let Some(state) = state else {
        return BTreeMap::new();
    };
    operand_registers(&insn.operands)
        .into_iter()
        .filter_map(|reg| {
            let normalized = normalize_reg(&reg);
            state.get(&normalized).map(|value| (reg, *value))
        })
        .collect()
}
