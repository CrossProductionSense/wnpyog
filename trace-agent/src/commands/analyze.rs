// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use std::process::ExitCode;

use crate::analysis;
use crate::cli::AnalyzeCommand;
use crate::tracebin;

pub(crate) fn run_analyze(command: AnalyzeCommand) -> ExitCode {
    match run_analyze_inner(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("analysis failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_analyze_inner(command: AnalyzeCommand) -> Result<(), analysis::AnalysisError> {
    match command {
        AnalyzeCommand::Summary { input, t } => {
            let trace = tracebin::load_trace(&input)?;
            let filter = analysis::AnalysisFilter::default().with_time_spec(t.as_deref())?;
            let mut stdout = std::io::stdout();
            analysis::summary(&trace, &filter, &mut stdout)
        }
        AnalyzeCommand::ThreadSummary { input, module } => {
            let rows = tracebin::thread_stats(&input, module.as_deref())?;
            println!("Thread Summary");
            println!("==============");
            println!("module_filter: {}", module.as_deref().unwrap_or("<none>"));
            println!("tid\tinstructions\tmodule_instructions\tfirst_t\tlast_t");
            for row in rows {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    row.tid, row.instructions, row.module_instructions, row.first_t, row.last_t
                );
            }
            Ok(())
        }
        AnalyzeCommand::FunctionSummary {
            input,
            t,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::function_summary(&trace, &filter, &mut out)
        }
        AnalyzeCommand::FindBuffer {
            input,
            hex,
            string,
            t,
            min_len,
            limit,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter = analysis::AnalysisFilter::load(filter.as_deref())?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::find_buffer(
                &trace,
                hex.as_deref(),
                string.as_deref(),
                t.as_deref(),
                min_len,
                limit,
                &filter,
                &mut out,
            )
        }
        AnalyzeCommand::TrackBuffer {
            input,
            hex,
            string,
            addr,
            size,
            t,
            limit,
            max_gaps,
            gap_threshold,
            group_by,
            json,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter = analysis::AnalysisFilter::load(filter.as_deref())?;
            let group_by = parse_track_buffer_group_by(&group_by)?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::track_buffer(
                &trace,
                hex.as_deref(),
                string.as_deref(),
                addr.as_deref(),
                size,
                t.as_deref(),
                analysis::TrackBufferOptions {
                    limit,
                    max_gaps,
                    gap_threshold,
                    group_by,
                    mode: output_mode(json),
                },
                &filter,
                &mut out,
            )
        }
        AnalyzeCommand::CallTree {
            input,
            t,
            fold,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::call_tree(&trace, fold, &filter, &mut out)
        }
        AnalyzeCommand::FindRegValue {
            input,
            value,
            t,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let value = analysis::parse_u64(&value)?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::find_reg_value(&trace, value, &filter, &mut out)
        }
        AnalyzeCommand::ReadMemory {
            input,
            t,
            addr,
            size,
            explain,
            debug_provenance,
            fallback,
            json,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let addr = analysis::parse_address_spec(&trace, &addr)?;
            let size = size.or(addr.size).ok_or_else(|| {
                analysis::AnalysisError::InvalidArgument(
                    "missing --size or :size suffix in --addr".to_string(),
                )
            })?;
            let fallback = parse_read_memory_fallback(fallback.as_deref())?;
            let options = analysis::ReadMemoryOptions {
                explain,
                debug_provenance,
                fallback,
                mode: if json {
                    analysis::OutputMode::Json
                } else {
                    analysis::OutputMode::Text
                },
            };
            let mut out = analysis::open_output(out.as_deref())?;
            for t in analysis::selected_times(&trace, t.as_deref())? {
                analysis::read_memory(&trace, t, addr.addr, size, options, &mut out)?;
            }
            Ok(())
        }
        AnalyzeCommand::SliceMemory {
            input,
            t,
            addr,
            size,
            limit,
            depth,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let addr = analysis::parse_address_spec(&trace, &addr)?;
            let size = size.or(addr.size).ok_or_else(|| {
                analysis::AnalysisError::InvalidArgument(
                    "missing --size or :size suffix in --addr".to_string(),
                )
            })?;
            let mut out = analysis::open_output(out.as_deref())?;
            for t in analysis::selected_times(&trace, t.as_deref())? {
                analysis::slice_memory(
                    &trace,
                    t,
                    addr.addr,
                    size,
                    analysis::SliceOptions {
                        access_limit: limit,
                        depth,
                    },
                    &mut out,
                )?;
            }
            Ok(())
        }
        AnalyzeCommand::SliceValue {
            input,
            t,
            reg,
            depth,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::slice_value(&trace, t, &reg, depth, &mut out)
        }
        AnalyzeCommand::Window {
            input,
            t,
            before,
            after,
            module,
            skip_imports,
            func_current,
            json,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let mut filter = analysis::AnalysisFilter::load(filter.as_deref())?;
            let module = module.or_else(|| {
                if skip_imports {
                    analysis::target_module_query(&trace)
                } else {
                    None
                }
            });
            filter = filter.with_module(module);
            if func_current {
                let t_for_func = match analysis::parse_time_spec(t.as_deref())? {
                    analysis::TimeSpec::Point(t) => Some(t),
                    analysis::TimeSpec::Range(start, _) => Some(start),
                    analysis::TimeSpec::All => None,
                };
                filter = filter
                    .with_func(t_for_func.and_then(|t| analysis::function_at_time(&trace, t)));
            }
            let mut out = analysis::open_output(out.as_deref())?;
            let mode = output_mode(json);
            match analysis::parse_time_spec(t.as_deref())? {
                analysis::TimeSpec::All => {
                    let end = trace.instructions.last().map_or(0, |insn| insn.t);
                    analysis::window_range(&trace, 0, end, &filter, mode, &mut out)
                }
                analysis::TimeSpec::Point(t) => {
                    analysis::window(&trace, t, before, after, &filter, mode, &mut out)
                }
                analysis::TimeSpec::Range(start, end) => {
                    analysis::window_range(&trace, start, end, &filter, mode, &mut out)
                }
            }
        }
        AnalyzeCommand::ListMemory {
            input,
            addr,
            t,
            limit,
            before,
            after,
            around_write,
            json,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let addr = analysis::parse_address_spec(&trace, &addr)?.addr;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::list_memory(
                &trace,
                addr,
                &filter,
                analysis::ListOptions {
                    limit,
                    before,
                    after,
                    around_write,
                    mode: output_mode(json),
                },
                &mut out,
            )
        }
        AnalyzeCommand::ListCode {
            input,
            addr,
            t,
            limit,
            before,
            after,
            json,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let addr = analysis::parse_address_spec(&trace, &addr)?.addr;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::list_code(
                &trace,
                addr,
                &filter,
                analysis::ListOptions {
                    limit,
                    before,
                    after,
                    around_write: false,
                    mode: output_mode(json),
                },
                &mut out,
            )
        }
        AnalyzeCommand::ListCalls {
            input,
            func,
            t,
            limit,
            json,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let func = func
                .as_deref()
                .map(|func| analysis::parse_address_spec(&trace, func).map(|addr| addr.addr))
                .transpose()?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::list_calls(&trace, func, &filter, limit, output_mode(json), &mut out)
        }
        AnalyzeCommand::Diff {
            left,
            right,
            func,
            compare,
            strategy,
            out,
        } => {
            let left_trace = tracebin::load_trace(&left)?;
            let right_trace = tracebin::load_trace(&right)?;
            let func = func
                .as_deref()
                .map(|func| analysis::parse_address_spec(&left_trace, func).map(|addr| addr.addr))
                .transpose()?;
            let options = diff_options(func, &compare, &strategy)?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::trace_diff(&left_trace, &right_trace, &options, &mut out)
        }
        AnalyzeCommand::TableAccess {
            input,
            t,
            limit,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::table_access(&trace, &filter, limit, &mut out)
        }
        AnalyzeCommand::ListRegister {
            input,
            reg,
            t,
            filter,
            out,
        } => {
            let trace = tracebin::load_trace(&input)?;
            let filter =
                analysis::AnalysisFilter::load(filter.as_deref())?.with_time_spec(t.as_deref())?;
            let mut out = analysis::open_output(out.as_deref())?;
            analysis::list_register(&trace, &reg, None, None, &filter, &mut out)
        }
        AnalyzeCommand::ReadRegister { input, reg, t, out } => {
            let trace = tracebin::load_trace(&input)?;
            let mut out = analysis::open_output(out.as_deref())?;
            for t in analysis::selected_times(&trace, t.as_deref())? {
                analysis::read_register(&trace, reg.as_deref(), t, &mut out)?;
            }
            Ok(())
        }
    }
}

fn output_mode(json: bool) -> analysis::OutputMode {
    if json {
        analysis::OutputMode::Json
    } else {
        analysis::OutputMode::Text
    }
}

fn parse_read_memory_fallback(
    fallback: Option<&str>,
) -> Result<analysis::ReadMemoryFallback, analysis::AnalysisError> {
    match fallback
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "none" | "off" => Ok(analysis::ReadMemoryFallback::None),
        "last-read" | "last_read" | "read" => Ok(analysis::ReadMemoryFallback::LastRead),
        other => Err(analysis::AnalysisError::InvalidArgument(format!(
            "unknown read-memory fallback: {other}"
        ))),
    }
}

fn parse_track_buffer_group_by(
    group_by: &str,
) -> Result<analysis::TrackBufferGroupBy, analysis::AnalysisError> {
    match group_by.trim().to_ascii_lowercase().as_str() {
        "none" | "off" => Ok(analysis::TrackBufferGroupBy::None),
        "gap" => Ok(analysis::TrackBufferGroupBy::Gap),
        "call" => Ok(analysis::TrackBufferGroupBy::Call),
        "writer-pc" | "writer_pc" | "pc" => Ok(analysis::TrackBufferGroupBy::WriterPc),
        other => Err(analysis::AnalysisError::InvalidArgument(format!(
            "unknown track-buffer group-by mode: {other}"
        ))),
    }
}

fn diff_options(
    func: Option<u64>,
    compare: &str,
    strategy: &str,
) -> Result<analysis::DiffOptions, analysis::AnalysisError> {
    let parts = compare
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let all = parts.iter().any(|part| part == "all");
    let strategy = match strategy.trim().to_ascii_lowercase().as_str() {
        "sequence" | "seq" => analysis::DiffStrategy::Sequence,
        "pc" | "pc-group" | "pc-grouped" => analysis::DiffStrategy::Pc,
        other => {
            return Err(analysis::AnalysisError::InvalidArgument(format!(
                "unknown diff strategy: {other}"
            )));
        }
    };
    Ok(analysis::DiffOptions {
        func,
        strategy,
        compare_regs: all || parts.iter().any(|part| part == "regs"),
        compare_mem: all || parts.iter().any(|part| part == "mem"),
        compare_branches: all || parts.iter().any(|part| part == "branches"),
    })
}
