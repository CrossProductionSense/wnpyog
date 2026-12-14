// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn find_buffer(
    trace: &Trace,
    hex: Option<&str>,
    string: Option<&str>,
    t: Option<&str>,
    min_len: usize,
    limit: usize,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let query = BufferQuery::new(hex, string, min_len)?;
    let output_filter = OutputFilter::new(trace, filter)?;
    let snapshot_times = selected_snapshot_times(trace, t)?;

    writeln!(
        out,
        "Find Buffer\nsnapshot_t={}\t{}",
        t.unwrap_or("all"),
        query.describe()
    )?;
    let mut emitted = 0usize;
    for snapshot_t in snapshot_times {
        let memory = memory_snapshot(trace, snapshot_t);
        for buffer in query.find_in_memory(&memory) {
            if emit_buffer_match(trace, snapshot_t, &buffer, &output_filter, out)? {
                emitted += 1;
            }
            if emitted >= limit {
                break;
            }
        }
        if emitted >= limit {
            break;
        }
    }
    if emitted == 0 {
        writeln!(out, "-")?;
    }
    Ok(())
}

pub fn track_buffer(
    trace: &Trace,
    hex: Option<&str>,
    string: Option<&str>,
    addr: Option<&str>,
    size: Option<usize>,
    t: Option<&str>,
    options: TrackBufferOptions,
    filter: &AnalysisFilter,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    if options.limit == 0 {
        return Err(AnalysisError::InvalidArgument(
            "limit must be greater than 0".to_string(),
        ));
    }

    let selected = parse_time_spec(t)?;
    let (search_start, search_end) = time_bounds(trace, selected);
    let output_filter = OutputFilter::new(trace, filter)?;
    let target = track_buffer_target(
        trace,
        hex,
        string,
        addr,
        size,
        search_start,
        search_end,
        options.max_gaps,
    )?;
    let Some(target) = target else {
        let query = BufferQuery::new(hex, string, 1)?;
        writeln!(
            out,
            "Track Buffer\n{}\tsearch_t={}\n-",
            query.describe(),
            t.unwrap_or("all")
        )?;
        return Ok(());
    };

    if options.mode == OutputMode::Text {
        writeln!(
            out,
            "Track Buffer\n{}\tsearch_t={}\taddr={}\tsize={}",
            target.description,
            t.unwrap_or("all"),
            fmt_addr(trace, target.addr),
            target.size
        )?;
        writeln!(
            out,
            "t={}\tkind={}\taddr={}\thex={}\tascii={}",
            target.start_t,
            target.kind,
            fmt_addr(trace, target.addr),
            format_hex_bytes_with_unknowns(&target.initial),
            ascii_hint_with_unknowns(&target.initial)
        )?;
    }

    if options.group_by != TrackBufferGroupBy::None {
        return track_buffer_grouped(
            trace,
            &target,
            search_start,
            search_end,
            options,
            &output_filter,
            out,
        );
    }

    let mut current = target.initial;
    let mut emitted = 1usize;
    for mem in trace.memories.iter().filter(|mem| {
        mem.t >= target.start_t
            && mem.t >= search_start
            && mem.t <= search_end
            && mem.kind == MemoryKind::Write
            && memory_ranges_overlap(target.addr, target.size, mem.addr, mem.size)
    }) {
        if !output_filter.matches_function(mem.t) || !output_filter.matches_module(mem.pc) {
            continue;
        }

        let before = current.clone();
        apply_memory_event_to_buffer(&mut current, target.addr, mem);
        if current == before {
            continue;
        }

        writeln!(
            out,
            "t={}\t{}\toffsets={}\tbefore={}\tafter={}\tascii={}",
            mem.t,
            fmt_addr(trace, mem.pc),
            format_offsets(&overlapping_offsets(
                target.addr,
                target.size,
                mem.addr,
                mem.size
            )),
            format_hex_bytes_with_unknowns(&before),
            format_hex_bytes_with_unknowns(&current),
            ascii_hint_with_unknowns(&current)
        )?;
        emitted += 1;
        if emitted >= options.limit {
            break;
        }
    }
    Ok(())
}

pub(super) fn track_buffer_grouped(
    trace: &Trace,
    target: &TrackBufferTarget,
    search_start: u64,
    search_end: u64,
    options: TrackBufferOptions,
    output_filter: &OutputFilter<'_>,
    out: &mut dyn Write,
) -> Result<(), AnalysisError> {
    let functions = if options.group_by == TrackBufferGroupBy::Call {
        Some(FunctionAnalysis::build(trace))
    } else {
        None
    };
    let mut current = target.initial.clone();
    let mut stages = Vec::<TrackBufferStage>::new();
    let mut active_key = None::<String>;
    let mut active = None::<TrackBufferStage>;

    for mem in trace.memories.iter().filter(|mem| {
        mem.t >= target.start_t
            && mem.t >= search_start
            && mem.t <= search_end
            && mem.kind == MemoryKind::Write
            && memory_ranges_overlap(target.addr, target.size, mem.addr, mem.size)
    }) {
        if !output_filter.matches_function(mem.t) || !output_filter.matches_module(mem.pc) {
            continue;
        }

        let before = current.clone();
        apply_memory_event_to_buffer(&mut current, target.addr, mem);
        if current == before {
            continue;
        }

        let key = track_buffer_group_key(mem, options.group_by, functions.as_ref());
        let split_for_gap = options.group_by == TrackBufferGroupBy::Gap
            && active
                .as_ref()
                .is_some_and(|stage| mem.t.saturating_sub(stage.end_t) > options.gap_threshold);
        if split_for_gap || active_key.as_deref() != Some(key.as_str()) {
            if let Some(stage) = active.take() {
                stages.push(stage);
                if stages.len() >= options.limit {
                    break;
                }
            }
            active_key = Some(key);
            active = Some(TrackBufferStage {
                start_t: mem.t,
                end_t: mem.t,
                writer_pc: Some(mem.pc),
                state: current.clone(),
            });
        } else if let Some(stage) = active.as_mut() {
            stage.end_t = mem.t;
            stage.writer_pc = Some(mem.pc);
            stage.state = current.clone();
        }
    }

    if stages.len() < options.limit {
        if let Some(stage) = active {
            stages.push(stage);
        }
    }

    if options.mode == OutputMode::Json {
        let rows = stages
            .iter()
            .map(|stage| track_buffer_stage_json(trace, stage))
            .collect::<Vec<_>>();
        serde_json::to_writer_pretty(&mut *out, &rows)?;
        writeln!(out)?;
        return Ok(());
    }

    for stage in stages {
        writeln!(
            out,
            "time_range={}..{}\twriter_pc={}\tstate_hex={}\tmarker_hex={}",
            stage.start_t,
            stage.end_t,
            stage
                .writer_pc
                .map_or("-".to_string(), |pc| fmt_addr(trace, pc)),
            option_bytes_state_hex(&stage.state),
            format_hex_bytes_with_unknowns(&stage.state)
        )?;
    }
    Ok(())
}

pub(super) fn track_buffer_target(
    trace: &Trace,
    hex: Option<&str>,
    string: Option<&str>,
    addr: Option<&str>,
    size: Option<usize>,
    start: u64,
    end: u64,
    max_gaps: usize,
) -> Result<Option<TrackBufferTarget>, AnalysisError> {
    match (addr, hex, string) {
        (Some(addr), None, None) => {
            let spec = parse_address_spec(trace, addr)?;
            let size = size.or(spec.size).ok_or_else(|| {
                AnalysisError::InvalidArgument(
                    "address mode requires --size or an --addr :size suffix".to_string(),
                )
            })?;
            if size == 0 {
                return Err(AnalysisError::InvalidArgument(
                    "buffer size must be greater than 0".to_string(),
                ));
            }
            let memory = memory_snapshot(trace, start);
            Ok(Some(TrackBufferTarget {
                description: "mode=addr".to_string(),
                kind: "start",
                start_t: start,
                addr: spec.addr,
                size,
                initial: read_buffer_from_memory(&memory, spec.addr, size),
            }))
        }
        (None, _, _) => {
            let query = BufferQuery::new(hex, string, 1)?;
            let BufferQuery::Exact { pattern, .. } = &query else {
                return Err(AnalysisError::InvalidArgument(
                    "track-buffer requires --hex, --string, or --addr".to_string(),
                ));
            };
            Ok(
                first_buffer_match(trace, pattern, start, end, max_gaps).map(
                    |(start_t, addr, initial)| TrackBufferTarget {
                        description: query.describe(),
                        kind: "match",
                        start_t,
                        addr,
                        size: pattern.len(),
                        initial,
                    },
                ),
            )
        }
        _ => Err(AnalysisError::InvalidArgument(
            "use only one track-buffer mode: --hex, --string, or --addr".to_string(),
        )),
    }
}

pub(super) fn track_buffer_group_key(
    mem: &MemoryEvent,
    group_by: TrackBufferGroupBy,
    functions: Option<&FunctionAnalysis>,
) -> String {
    match group_by {
        TrackBufferGroupBy::None => "none".to_string(),
        TrackBufferGroupBy::Gap => "gap".to_string(),
        TrackBufferGroupBy::Call => functions
            .and_then(|functions| functions.function_at(mem.t))
            .map_or_else(
                || "call:unknown".to_string(),
                |func| format!("call:{func:x}"),
            ),
        TrackBufferGroupBy::WriterPc => format!("pc:{:x}", mem.pc),
    }
}

pub(super) fn option_bytes_state_hex(bytes: &[Option<u8>]) -> String {
    bytes
        .iter()
        .map(|byte| byte.map_or("00".to_string(), |byte| format!("{byte:02x}")))
        .collect::<Vec<_>>()
        .join("")
}

pub(super) fn track_buffer_stage_json(trace: &Trace, stage: &TrackBufferStage) -> Value {
    json!({
        "time_range": [stage.start_t, stage.end_t],
        "writer_pc": stage.writer_pc.map(|pc| fmt_addr(trace, pc)),
        "state_hex": option_bytes_state_hex(&stage.state),
        "marker_hex": format_hex_bytes_with_unknowns(&stage.state),
    })
}

pub(super) fn entropy(bytes: &[Option<u8>]) -> f64 {
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    for byte in bytes.iter().flatten() {
        counts[*byte as usize] += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }

    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let p = count as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

pub(super) fn ascii_hint(bytes: &[Option<u8>]) -> String {
    let mut best = String::new();
    let mut current = String::new();

    for byte in bytes {
        match byte {
            Some(byte) if byte.is_ascii_graphic() || *byte == b' ' => {
                current.push(*byte as char);
            }
            _ => {
                if current.len() > best.len() {
                    best = current.clone();
                }
                current.clear();
            }
        }
    }
    if current.len() > best.len() {
        best = current;
    }

    if best.len() >= 4 {
        best
    } else {
        "-".to_string()
    }
}

pub(super) fn format_ascii_hint(hint: &str) -> String {
    if hint == "-" {
        "-".to_string()
    } else {
        format!("{hint:?}")
    }
}

pub(super) struct MemoryAccessStats {
    pub(super) read_count: u64,
    pub(super) write_count: u64,
    pub(super) first_t: Option<u64>,
    pub(super) last_t: Option<u64>,
}
