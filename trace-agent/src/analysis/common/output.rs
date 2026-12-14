use super::*;

pub fn open_output(path: Option<&Path>) -> Result<Box<dyn Write>, AnalysisError> {
    Ok(match path {
        Some(path) => Box::new(BufWriter::new(fs::File::create(path)?)),
        None => Box::new(BufWriter::new(io::stdout())),
    })
}

pub(in crate::analysis) fn write_modules(
    out: &mut dyn Write,
    trace: &Trace,
) -> Result<(), AnalysisError> {
    if trace.modules.is_empty() {
        return Ok(());
    }

    writeln!(out, "Modules")?;
    for module in &trace.modules {
        writeln!(
            out,
            "{:>2}. id={} base=0x{:016x} size=0x{:x} path={}",
            module.id, module.id, module.base, module.size, module.path
        )?;
    }
    writeln!(out)?;
    Ok(())
}

pub(in crate::analysis) fn module_for_pc<'a>(
    modules: &'a [ModuleRecord],
    pc: u64,
) -> Option<&'a ModuleRecord> {
    modules.iter().find(|module| module_contains_pc(module, pc))
}

pub(in crate::analysis) fn module_contains_pc(module: &ModuleRecord, pc: u64) -> bool {
    if module.size == 0 {
        return pc == module.base;
    }
    pc >= module.base && pc < module.base.saturating_add(module.size)
}

pub(in crate::analysis) fn module_matches(module: &ModuleRecord, query: &str) -> bool {
    let query = query.trim();
    if query.is_empty() {
        return false;
    }
    if let Ok(value) = parse_u64(query) {
        return module.base == value || module.id == value as u32;
    }

    let query = query.to_ascii_lowercase();
    let path = module.path.to_ascii_lowercase();
    if path.contains(&query) {
        return true;
    }
    Path::new(&module.path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().contains(&query))
}

pub(in crate::analysis) fn fmt_addr(trace: &Trace, addr: u64) -> String {
    if let Some(module) = module_for_pc(&trace.modules, addr) {
        return format!(
            "{}!+0x{:x}(0x{addr:016x})",
            module_label(module),
            addr.saturating_sub(module.base)
        );
    }
    format!("0x{addr:016x}")
}

pub(in crate::analysis) fn module_label(module: &ModuleRecord) -> String {
    Path::new(&module.path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .unwrap_or_else(|| format!("module{}", module.id))
}

pub(in crate::analysis) fn format_optional_t(t: Option<u64>) -> String {
    t.map_or("-".to_string(), |t| t.to_string())
}

pub(in crate::analysis) fn filter_time_range_label(filter: &AnalysisFilter) -> String {
    filter.cli_time_range.map_or_else(
        || "all".to_string(),
        |[start, end]| format!("{start}..{end}"),
    )
}
