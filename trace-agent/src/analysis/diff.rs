// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn trace_diff(
    left: &Trace,
    right: &Trace,
    options: &DiffOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let func_key = options.func.map(|func| comparable_addr(left, func));
    let left_insns = comparable_instructions(left, func_key.as_deref());
    let right_insns = comparable_instructions(right, func_key.as_deref());
    match options.strategy {
        DiffStrategy::Sequence => {
            trace_diff_sequence(left, right, &left_insns, &right_insns, options, out)
        }
        DiffStrategy::Pc => trace_diff_by_pc(left, right, &left_insns, &right_insns, options, out),
    }
}

fn trace_diff_sequence(
    left: &Trace,
    right: &Trace,
    left_insns: &[&TraceInstruction],
    right_insns: &[&TraceInstruction],
    options: &DiffOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let max_len = left_insns.len().max(right_insns.len());
    writeln!(out, "Trace Diff")?;
    writeln!(out, "strategy=sequence")?;
    writeln!(
        out,
        "left_insns={}\tright_insns={}",
        left_insns.len(),
        right_insns.len()
    )?;
    for idx in 0..max_len {
        let left_insn = left_insns.get(idx).copied();
        let right_insn = right_insns.get(idx).copied();
        match (left_insn, right_insn) {
            (Some(a), Some(b)) => {
                let mut reasons = Vec::new();
                if comparable_pc(left, a) != comparable_pc(right, b) || a.mnemonic != b.mnemonic {
                    reasons.push("instruction");
                }
                if options.compare_regs
                    && changed_register_map_for_diff(left, a)
                        != changed_register_map_for_diff(right, b)
                {
                    reasons.push("regs");
                }
                if options.compare_mem && memory_signature(left, a) != memory_signature(right, b) {
                    reasons.push("mem");
                }
                if options.compare_branches
                    && branch_signature(left, a) != branch_signature(right, b)
                {
                    reasons.push("branches");
                }
                if !reasons.is_empty() {
                    writeln!(out, "first_diff_index={idx}\treason={}", reasons.join(","))?;
                    writeln!(
                        out,
                        "left\t{}",
                        format_instruction_with_operands(left, a, None)
                    )?;
                    writeln!(
                        out,
                        "right\t{}",
                        format_instruction_with_operands(right, b, None)
                    )?;
                    if options.compare_regs {
                        writeln!(
                            out,
                            "regs_left={}\tregs_right={}",
                            format_json_inline(&changed_register_map_for_diff(left, a)),
                            format_json_inline(&changed_register_map_for_diff(right, b))
                        )?;
                    }
                    if options.compare_mem {
                        writeln!(
                            out,
                            "mem_left={:?}\tmem_right={:?}",
                            memory_signature(left, a),
                            memory_signature(right, b)
                        )?;
                    }
                    return Ok(());
                }
            }
            (Some(a), None) => {
                writeln!(out, "first_diff_index={idx}\treason=right-ended")?;
                writeln!(
                    out,
                    "left\t{}",
                    format_instruction_with_operands(left, a, None)
                )?;
                return Ok(());
            }
            (None, Some(b)) => {
                writeln!(out, "first_diff_index={idx}\treason=left-ended")?;
                writeln!(
                    out,
                    "right\t{}",
                    format_instruction_with_operands(right, b, None)
                )?;
                return Ok(());
            }
            (None, None) => break,
        }
    }
    writeln!(out, "no_diff")?;
    Ok(())
}

fn trace_diff_by_pc(
    left: &Trace,
    right: &Trace,
    left_insns: &[&TraceInstruction],
    right_insns: &[&TraceInstruction],
    options: &DiffOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let mut right_by_pc = HashMap::<String, Vec<&TraceInstruction>>::new();
    for insn in right_insns {
        right_by_pc
            .entry(comparable_pc(right, insn))
            .or_default()
            .push(*insn);
    }

    let mut left_occurrences = HashMap::<String, usize>::new();
    let mut matched_right = HashMap::<String, usize>::new();

    writeln!(out, "Trace Diff")?;
    writeln!(out, "strategy=pc")?;
    writeln!(
        out,
        "left_insns={}\tright_insns={}",
        left_insns.len(),
        right_insns.len()
    )?;

    for left_insn in left_insns {
        let pc = comparable_pc(left, left_insn);
        let occurrence = left_occurrences.entry(pc.clone()).or_default();
        let idx = *occurrence;
        *occurrence += 1;
        matched_right
            .entry(pc.clone())
            .and_modify(|count| *count = (*count).max(idx + 1))
            .or_insert(idx + 1);

        let Some(right_insn) = right_by_pc
            .get(&pc)
            .and_then(|insns| insns.get(idx))
            .copied()
        else {
            writeln!(
                out,
                "first_diff_pc={pc}\toccurrence={idx}\treason=right-missing-pc-occurrence"
            )?;
            writeln!(
                out,
                "left\t{}",
                format_instruction_with_operands(left, left_insn, None)
            )?;
            return Ok(());
        };

        let reasons = diff_instruction_reasons(left, right, left_insn, right_insn, options);
        if !reasons.is_empty() {
            writeln!(
                out,
                "first_diff_pc={pc}\toccurrence={idx}\treason={}",
                reasons.join(",")
            )?;
            writeln!(
                out,
                "left\t{}",
                format_instruction_with_operands(left, left_insn, None)
            )?;
            writeln!(
                out,
                "right\t{}",
                format_instruction_with_operands(right, right_insn, None)
            )?;
            write_diff_details(left, right, left_insn, right_insn, options, out)?;
            return Ok(());
        }
    }

    for (pc, right_items) in right_by_pc {
        let matched = matched_right.get(&pc).copied().unwrap_or(0);
        if matched < right_items.len() {
            let right_insn = right_items[matched];
            writeln!(
                out,
                "first_diff_pc={pc}\toccurrence={matched}\treason=left-missing-pc-occurrence"
            )?;
            writeln!(
                out,
                "right\t{}",
                format_instruction_with_operands(right, right_insn, None)
            )?;
            return Ok(());
        }
    }

    writeln!(out, "no_diff")?;
    Ok(())
}

fn diff_instruction_reasons(
    left: &Trace,
    right: &Trace,
    left_insn: &TraceInstruction,
    right_insn: &TraceInstruction,
    options: &DiffOptions,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if comparable_pc(left, left_insn) != comparable_pc(right, right_insn)
        || left_insn.mnemonic != right_insn.mnemonic
    {
        reasons.push("instruction");
    }
    if options.compare_regs
        && changed_register_map_for_diff(left, left_insn)
            != changed_register_map_for_diff(right, right_insn)
    {
        reasons.push("regs");
    }
    if options.compare_mem
        && memory_signature(left, left_insn) != memory_signature(right, right_insn)
    {
        reasons.push("mem");
    }
    if options.compare_branches
        && branch_signature(left, left_insn) != branch_signature(right, right_insn)
    {
        reasons.push("branches");
    }
    reasons
}

fn write_diff_details(
    left: &Trace,
    right: &Trace,
    left_insn: &TraceInstruction,
    right_insn: &TraceInstruction,
    options: &DiffOptions,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    if options.compare_regs {
        writeln!(
            out,
            "regs_left={}\tregs_right={}",
            format_json_inline(&changed_register_map_for_diff(left, left_insn)),
            format_json_inline(&changed_register_map_for_diff(right, right_insn))
        )?;
    }
    if options.compare_mem {
        writeln!(
            out,
            "mem_left={:?}\tmem_right={:?}",
            memory_signature(left, left_insn),
            memory_signature(right, right_insn)
        )?;
    }
    Ok(())
}

fn comparable_instructions<'a>(
    trace: &'a Trace,
    func_key: Option<&str>,
) -> Vec<&'a TraceInstruction> {
    let functions = func_key.map(|_| FunctionAnalysis::build(trace));
    trace
        .instructions
        .iter()
        .filter(|insn| {
            func_key.is_none_or(|func_key| {
                functions
                    .as_ref()
                    .and_then(|functions| functions.function_at(insn.t))
                    .is_some_and(|func| comparable_addr(trace, func) == func_key)
            })
        })
        .collect()
}

fn comparable_addr(trace: &Trace, addr: u64) -> String {
    module_for_pc(&trace.modules, addr).map_or_else(
        || format!("raw:0x{addr:x}"),
        |module| format!("{}:+0x{:x}", module_label(module), addr - module.base),
    )
}

fn comparable_pc(trace: &Trace, insn: &TraceInstruction) -> String {
    comparable_addr(trace, insn.pc)
}

fn changed_register_map_for_diff(
    trace: &Trace,
    insn: &TraceInstruction,
) -> BTreeMap<String, String> {
    insn.regs
        .iter()
        .filter(|reg| !is_diff_noise_register(&reg.name))
        .map(|reg| (reg.name.clone(), comparable_value(trace, reg.value)))
        .collect()
}

fn is_diff_noise_register(reg: &str) -> bool {
    matches!(
        reg.to_ascii_lowercase().as_str(),
        "pc" | "sp"
            | "fp"
            | "x29"
            | "w29"
            | "x29/fp"
            | "lr"
            | "x30"
            | "w30"
            | "rip"
            | "rsp"
            | "rbp"
    ) || matches!(
        normalize_reg(reg).as_str(),
        "sp" | "x29/fp" | "lr" | "rip" | "rsp" | "rbp"
    )
}

fn memory_signature(
    trace: &Trace,
    insn: &TraceInstruction,
) -> Vec<(String, u16, String, &'static str)> {
    insn.memory
        .iter()
        .map(|mem| {
            (
                module_for_pc(&trace.modules, mem.addr).map_or_else(
                    || "raw".to_string(),
                    |module| format!("{}:+0x{:x}", module_label(module), mem.addr - module.base),
                ),
                mem.size,
                if mem.value_len <= 8 {
                    comparable_value(trace, mem.value)
                } else {
                    format!("bytes:{}", format_hex_bytes(&mem.bytes))
                },
                memory_kind_name(mem.kind),
            )
        })
        .collect()
}

fn comparable_value(trace: &Trace, value: u64) -> String {
    module_for_pc(&trace.modules, value).map_or_else(
        || {
            if value >= 0x1_0000_0000 {
                "rawptr".to_string()
            } else {
                format!("0x{value:x}")
            }
        },
        |module| format!("{}:+0x{:x}", module_label(module), value - module.base),
    )
}

fn branch_signature(trace: &Trace, insn: &TraceInstruction) -> Option<(String, String)> {
    if !is_branch_instruction(insn) {
        return None;
    }
    let target = direct_branch_target(&insn.operands).map(|target| {
        module_for_pc(&trace.modules, target).map_or_else(
            || format!("raw:0x{target:x}"),
            |module| format!("{}:+0x{:x}", module_label(module), target - module.base),
        )
    });
    Some((
        insn.mnemonic.clone(),
        target.unwrap_or_else(|| insn.operands.clone()),
    ))
}

fn format_json_inline<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "<json-error>".to_string())
}
