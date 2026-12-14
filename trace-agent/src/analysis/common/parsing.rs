// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn parse_time_spec(spec: Option<&str>) -> Result<TimeSpec, AnalysisError> {
    let Some(spec) = spec else {
        return Ok(TimeSpec::All);
    };
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("all") {
        return Ok(TimeSpec::All);
    }
    let range = spec.split_once("..").or_else(|| spec.split_once(':'));
    if let Some((start, end)) = range {
        let start = if start.trim().is_empty() {
            0
        } else {
            parse_u64(start)?
        };
        let end = if end.trim().is_empty() {
            u64::MAX
        } else {
            parse_u64(end)?
        };
        if start > end {
            return Err(AnalysisError::InvalidArgument(format!(
                "invalid t range: {spec}"
            )));
        }
        return Ok(TimeSpec::Range(start, end));
    }
    Ok(TimeSpec::Point(parse_u64(spec)?))
}

pub fn selected_times(trace: &Trace, spec: Option<&str>) -> Result<Vec<u64>, AnalysisError> {
    selected_snapshot_times(trace, spec)
}

pub(in crate::analysis) fn selected_snapshot_times(
    trace: &Trace,
    spec: Option<&str>,
) -> Result<Vec<u64>, AnalysisError> {
    let final_t = trace.instructions.last().map_or(0, |insn| insn.t);
    let mut times = trace
        .snapshots
        .iter()
        .map(|snapshot| snapshot.t)
        .collect::<Vec<_>>();
    times.push(final_t);

    match parse_time_spec(spec)? {
        TimeSpec::All => {}
        TimeSpec::Point(t) => {
            times.clear();
            times.push(t);
        }
        TimeSpec::Range(start, end) => {
            let end = end.min(final_t);
            times.retain(|time| *time >= start && *time <= end);
            times.push(start);
            times.push(end);
        }
    }

    times.sort_unstable();
    times.dedup();
    Ok(times)
}

pub fn parse_u64(value: &str) -> Result<u64, AnalysisError> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|_| AnalysisError::InvalidArgument(format!("invalid integer: {value}")))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| AnalysisError::InvalidArgument(format!("invalid integer: {value}")))
    }
}

pub fn parse_address_spec(trace: &Trace, value: &str) -> Result<AddressSpec, AnalysisError> {
    let value = value.trim();
    let value = value
        .split_once('(')
        .map_or(value, |(before_raw_addr, _)| before_raw_addr)
        .trim();
    let (addr_part, size) = split_addr_size(value)?;
    let addr = if let Some((module_query, offset_text)) = addr_part.split_once("!+") {
        let offset = parse_u64(offset_text)?;
        let module = trace
            .modules
            .iter()
            .find(|module| module_matches(module, module_query))
            .ok_or_else(|| {
                AnalysisError::InvalidArgument(format!("unknown module in address: {module_query}"))
            })?;
        module.base.saturating_add(offset)
    } else {
        parse_u64(addr_part)?
    };
    Ok(AddressSpec { addr, size })
}

pub(in crate::analysis) fn split_addr_size(
    value: &str,
) -> Result<(&str, Option<usize>), AnalysisError> {
    let Some((addr, size)) = value.rsplit_once(':') else {
        return Ok((value, None));
    };
    if addr.contains("://") || size.trim().is_empty() {
        return Ok((value, None));
    }
    let size = parse_u64(size)? as usize;
    Ok((addr.trim(), Some(size)))
}

pub fn resolve_module_query(trace: &Trace, query: &str) -> Result<String, AnalysisError> {
    trace
        .modules
        .iter()
        .find(|module| module_matches(module, query))
        .map(module_label)
        .ok_or_else(|| AnalysisError::InvalidArgument(format!("unknown module: {query}")))
}

pub fn target_module_query(trace: &Trace) -> Option<String> {
    let first_pc = trace.instructions.first()?.pc;
    module_for_pc(&trace.modules, first_pc).map(module_label)
}

pub fn function_at_time(trace: &Trace, t: u64) -> Option<u64> {
    FunctionAnalysis::build(trace).function_at(t)
}

pub(in crate::analysis) fn time_bounds(trace: &Trace, spec: TimeSpec) -> (u64, u64) {
    let final_t = trace
        .instructions
        .last()
        .map_or(0, |insn| insn.t)
        .max(trace.memories.last().map_or(0, |mem| mem.t));
    match spec {
        TimeSpec::All => (0, final_t),
        TimeSpec::Point(t) => (t, t),
        TimeSpec::Range(start, end) => (start, end.min(final_t)),
    }
}
