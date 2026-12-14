// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn list_calls(
    trace: &Trace,
    func: Option<u64>,
    filter: &AnalysisFilter,
    limit: Option<usize>,
    mode: OutputMode,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let calls = build_call_instances(trace);
    let mut items = Vec::<Value>::new();
    let mut emitted = 0usize;
    for call in calls {
        if func.is_some_and(|func| call.entry != func) {
            continue;
        }
        if let Some([start, end]) = filter.cli_time_range {
            if call.t_enter < start || call.t_enter > end {
                continue;
            }
        }
        if limit.is_some_and(|limit| emitted >= limit) {
            break;
        }
        if mode == OutputMode::Json {
            items.push(call_instance_json(trace, &call));
        } else {
            writeln!(
                out,
                "func={}\tt_enter={}\tt_exit={}\tcaller={}\tcallsite={}\targs={}\tret={}\tchanged_mem={}",
                fmt_addr(trace, call.entry),
                call.t_enter,
                format_optional_t(call.t_exit),
                fmt_addr(trace, call.caller),
                fmt_addr(trace, call.callsite),
                format_args(&call.args),
                call.ret.map_or("-".to_string(), fmt_hex),
                call.changed_mem
            )?;
        }
        emitted += 1;
    }
    if mode == OutputMode::Json {
        serde_json::to_writer_pretty(&mut *out, &items)?;
        writeln!(out)?;
    }
    Ok(())
}

pub fn function_summary(
    trace: &Trace,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let functions = FunctionAnalysis::build(trace);
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut summaries = HashMap::<u64, FunctionSummary>::new();
    let mut calls_in_window = HashMap::<u64, u64>::new();

    for insn in &trace.instructions {
        if !output_filter.matches_instruction(insn) {
            continue;
        }
        if is_direct_call_instruction(insn) {
            if let Some(target) = direct_branch_target(&insn.operands) {
                if output_filter.matches_module(target) {
                    *calls_in_window.entry(target).or_default() += 1;
                }
            }
        }
        if let Some(func) = functions.function_at(insn.t) {
            let summary = summaries
                .entry(func)
                .or_insert_with(|| FunctionSummary::new(func));
            summary.insns += 1;
            *summary.mnemonics.entry(insn.mnemonic.clone()).or_default() += 1;
            for reg in &insn.regs {
                if normalize_reg(&reg.name) != "pc" {
                    *summary.registers.entry(reg.name.clone()).or_default() += 1;
                }
            }
            for mem in &insn.memory {
                match mem.kind {
                    MemoryKind::Read => summary.mem_reads += 1,
                    MemoryKind::Write => summary.mem_writes += 1,
                }
            }
        }
    }

    for summary in summaries.values_mut() {
        summary.calls_in_window = calls_in_window.get(&summary.entry).copied().unwrap_or(0);
    }

    let mut summaries = summaries.into_values().collect::<Vec<_>>();
    summaries.sort_by(|a, b| b.insns.cmp(&a.insns).then_with(|| a.entry.cmp(&b.entry)));

    writeln!(out, "Function Summary")?;
    writeln!(out, "================")?;
    for summary in summaries {
        writeln!(
            out,
            "func={}\tcalls_total={}\tcalls_in_window={}\tinsns={}\tmem_r={}\tmem_w={}\tregs={}\ttop_mnemonics={}",
            fmt_addr(trace, summary.entry),
            functions.calls(summary.entry),
            summary.calls_in_window,
            summary.insns,
            summary.mem_reads,
            summary.mem_writes,
            top_counter_inline(&summary.registers, 5),
            top_counter_inline(&summary.mnemonics, 5)
        )?;
    }
    Ok(())
}

pub fn call_tree(
    trace: &Trace,
    fold: bool,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let output_filter = OutputFilter::new(trace, filter)?;
    let mut stack = Vec::<FunctionFrame>::new();
    if let Some(first) = trace.instructions.first() {
        stack.push(FunctionFrame {
            entry: first.pc,
            return_pc: None,
        });
        if output_filter.matches_instruction(first) {
            writeln!(out, "{}", fmt_addr(trace, first.pc))?;
        }
    }

    let mut folded_edges = HashMap::<(u64, u64, usize), u64>::new();
    for insn in &trace.instructions {
        while stack.len() > 1
            && stack
                .last()
                .and_then(|frame| frame.return_pc)
                .is_some_and(|return_pc| return_pc == insn.pc)
        {
            stack.pop();
        }

        if is_direct_call_instruction(insn) {
            if let Some(target) = direct_branch_target(&insn.operands) {
                let depth = stack.len();
                let caller = stack.last().map_or(insn.pc, |frame| frame.entry);
                if output_filter.filter.matches_instruction(insn)
                    && output_filter.matches_function(insn.t)
                    && output_filter.matches_module(target)
                {
                    if fold {
                        *folded_edges.entry((caller, target, depth)).or_default() += 1;
                    } else {
                        writeln!(
                            out,
                            "{}{} <- callsite={} t={}",
                            "  ".repeat(depth),
                            fmt_addr(trace, target),
                            fmt_addr(trace, insn.pc),
                            insn.t
                        )?;
                    }
                }
                stack.push(FunctionFrame {
                    entry: target,
                    return_pc: Some(instruction_fallthrough(insn)),
                });
            }
        } else if is_return_instruction(insn) && stack.len() > 1 {
            stack.pop();
        }
    }

    if fold {
        let mut edges = folded_edges.into_iter().collect::<Vec<_>>();
        edges.sort_by(
            |((caller_a, target_a, depth_a), count_a), ((caller_b, target_b, depth_b), count_b)| {
                depth_a
                    .cmp(depth_b)
                    .then_with(|| caller_a.cmp(caller_b))
                    .then_with(|| target_a.cmp(target_b))
                    .then_with(|| count_b.cmp(count_a))
            },
        );
        for ((caller, target, depth), count) in edges {
            writeln!(
                out,
                "{}{} count={} caller={}",
                "  ".repeat(depth),
                fmt_addr(trace, target),
                count,
                fmt_addr(trace, caller)
            )?;
        }
    }
    Ok(())
}

fn build_call_instances(trace: &Trace) -> Vec<CallInstance> {
    let register_states = register_states_by_time(trace);
    let mut stack = Vec::<CallFrame>::new();
    let mut calls = Vec::<CallInstance>::new();

    for (idx, insn) in trace.instructions.iter().enumerate() {
        while stack
            .last()
            .and_then(|frame| frame.return_pc)
            .is_some_and(|return_pc| return_pc == insn.pc)
        {
            let frame = stack.pop().unwrap();
            let ret = register_states
                .get(&insn.t)
                .and_then(|state| state.get(return_register(trace)).copied());
            calls.push(CallInstance {
                changed_mem: count_memory_events(trace, frame.t_enter, insn.t),
                entry: frame.entry,
                caller: frame.caller,
                callsite: frame.callsite,
                t_enter: frame.t_enter,
                t_exit: Some(insn.t),
                args: frame.args,
                ret,
            });
        }

        if is_direct_call_instruction(insn) {
            if let Some(target) = direct_branch_target(&insn.operands) {
                let args = register_states
                    .get(&insn.t)
                    .map(|state| args_from_state(trace, state))
                    .unwrap_or_default();
                let caller = stack.last().map_or(insn.pc, |frame| frame.entry);
                let t_enter = trace
                    .instructions
                    .get(idx + 1)
                    .filter(|next| next.pc == target)
                    .map_or(insn.t, |next| next.t);
                stack.push(CallFrame {
                    entry: target,
                    caller,
                    callsite: insn.pc,
                    return_pc: Some(instruction_fallthrough(insn)),
                    t_enter,
                    args,
                });
            }
        } else if is_return_instruction(insn) {
            if let Some(frame) = stack.pop() {
                calls.push(CallInstance {
                    changed_mem: count_memory_events(trace, frame.t_enter, insn.t),
                    entry: frame.entry,
                    caller: frame.caller,
                    callsite: frame.callsite,
                    t_enter: frame.t_enter,
                    t_exit: Some(insn.t),
                    args: frame.args,
                    ret: register_states
                        .get(&insn.t)
                        .and_then(|state| state.get(return_register(trace)).copied())
                        .or_else(|| {
                            insn.regs
                                .iter()
                                .find(|reg| normalize_reg(&reg.name) == return_register(trace))
                                .map(|reg| reg.value)
                        }),
                });
            }
        }
    }

    let final_t = trace.instructions.last().map_or(0, |insn| insn.t);
    for frame in stack {
        calls.push(CallInstance {
            changed_mem: count_memory_events(trace, frame.t_enter, final_t),
            entry: frame.entry,
            caller: frame.caller,
            callsite: frame.callsite,
            t_enter: frame.t_enter,
            t_exit: None,
            args: frame.args,
            ret: None,
        });
    }
    calls
}

fn args_from_state(trace: &Trace, state: &HashMap<String, u64>) -> BTreeMap<String, u64> {
    argument_registers(trace)
        .iter()
        .copied()
        .filter_map(|reg| {
            state
                .get(reg)
                .copied()
                .map(|value| (reg.to_string(), value))
        })
        .collect()
}

fn count_memory_events(trace: &Trace, start: u64, end: u64) -> u64 {
    trace
        .memories
        .iter()
        .filter(|mem| mem.t >= start && mem.t <= end)
        .count() as u64
}

fn call_instance_json(trace: &Trace, call: &CallInstance) -> Value {
    json!({
        "func": fmt_addr(trace, call.entry),
        "func_raw": call.entry,
        "t_enter": call.t_enter,
        "t_exit": call.t_exit,
        "caller": fmt_addr(trace, call.caller),
        "callsite": fmt_addr(trace, call.callsite),
        "args": call.args,
        "ret": call.ret,
        "changed_mem": call.changed_mem,
    })
}

fn format_args(args: &BTreeMap<String, u64>) -> String {
    if args.is_empty() {
        return "-".to_string();
    }
    args.iter()
        .map(|(reg, value)| format!("{reg}={}", fmt_hex(*value)))
        .collect::<Vec<_>>()
        .join(",")
}
