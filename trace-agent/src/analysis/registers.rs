// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn find_reg_value(
    trace: &Trace,
    value: u64,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    for insn in trace
        .instructions
        .iter()
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        let matches = insn
            .regs
            .iter()
            .filter(|reg| reg.value == value)
            .map(|reg| reg.name.as_str())
            .collect::<Vec<_>>();
        if matches.is_empty() {
            continue;
        }
        writeln!(
            out,
            "{}\tmatched_regs:{}",
            format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
            matches.join(",")
        )?;
    }
    Ok(())
}

pub fn list_register(
    trace: &Trace,
    reg: &str,
    start: Option<u64>,
    end: Option<u64>,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let wanted = normalize_reg(reg);
    let register_states = register_states_by_time(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    for insn in trace
        .instructions
        .iter()
        .filter(|insn| output_filter.matches_instruction(insn))
    {
        if let Some(start) = start {
            if insn.t < start {
                continue;
            }
        }
        if let Some(end) = end {
            if insn.t > end {
                continue;
            }
        }
        for delta in &insn.regs {
            if normalize_reg(&delta.name) == wanted {
                writeln!(
                    out,
                    "{}\tchanged:{}={}",
                    format_instruction_with_operands(trace, insn, register_states.get(&insn.t)),
                    delta.name,
                    fmt_hex(delta.value)
                )?;
            }
        }
    }
    Ok(())
}

pub fn read_register(
    trace: &Trace,
    reg: Option<&str>,
    t: u64,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let context = register_context_at(trace, t);
    if let Some(reg) = reg {
        let wanted = normalize_reg(reg);
        match context.get(&wanted) {
            Some(value) => writeln!(out, "t={t}\t{}={}", reg, fmt_hex(*value))?,
            None => writeln!(out, "t={t}\t{}=<unknown>", reg)?,
        }
    } else {
        write_register_context(out, t, &context)?;
    }
    Ok(())
}

pub fn slice_value(
    trace: &Trace,
    t: u64,
    reg: &str,
    depth: usize,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    writeln!(out, "Slice Value\nt={t}\treg={reg}")?;
    write_register_source(trace, t, reg, depth, out)
}

pub(super) fn write_register_source(
    trace: &Trace,
    t: u64,
    reg: &str,
    depth: usize,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let register_states = register_states_by_time(trace);
    write_register_source_inner(trace, t, reg, depth, 0, &register_states, out)
}

fn write_register_source_inner(
    trace: &Trace,
    t: u64,
    reg: &str,
    depth: usize,
    indent: usize,
    register_states: &HashMap<u64, HashMap<String, u64>>,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let wanted = normalize_reg(reg);
    let prefix = "  ".repeat(indent);
    let Some(insn) = trace.instructions.iter().rev().find(|insn| {
        insn.t <= t
            && insn
                .regs
                .iter()
                .any(|delta| normalize_reg(&delta.name) == wanted)
    }) else {
        writeln!(out, "{prefix}{reg}: unresolved before t={t}")?;
        return Ok(());
    };

    let value = insn
        .regs
        .iter()
        .find(|delta| normalize_reg(&delta.name) == wanted)
        .map(|delta| delta.value)
        .unwrap_or_default();
    writeln!(
        out,
        "{prefix}{reg}={}\t{}",
        fmt_hex(value),
        format_instruction_with_operands(trace, insn, register_states.get(&insn.t))
    )?;

    if depth == 0 {
        return Ok(());
    }
    for operand_reg in operand_registers(&insn.operands) {
        if normalize_reg(&operand_reg) == wanted {
            continue;
        }
        write_register_source_inner(
            trace,
            insn.t.saturating_sub(1),
            &operand_reg,
            depth - 1,
            indent + 1,
            register_states,
            out,
        )?;
    }
    Ok(())
}
