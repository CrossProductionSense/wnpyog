// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub fn load_trace(input: &Path) -> Result<Trace, TracebinError> {
    let data = fs::read(input)?;
    let mut reader = Reader::new(&data);
    let header = reader.read_file_header()?;
    let disassembler = Disassembler::new(header.arch)?;

    let mut instructions = Vec::new();
    let mut modules = Vec::new();
    let mut snapshots = Vec::new();
    let mut memories = Vec::new();
    let mut pending_insn: Option<TraceInstruction> = None;

    while !reader.is_empty() {
        let record = reader.read_record()?;
        match record.header.record_type {
            RECORD_INSN_EXEC => {
                if let Some(insn) = pending_insn.take() {
                    instructions.push(insn);
                }
                pending_insn = Some(parse_trace_instruction(&disassembler, &record)?);
            }
            RECORD_MEM_READ => {
                let memory = parse_memory_event(&record, MemoryKind::Read)?;
                if let Some(insn) = pending_insn.as_mut().filter(|insn| insn.t == memory.t) {
                    insn.memory.push(memory.clone());
                }
                memories.push(memory);
            }
            RECORD_MEM_WRITE => {
                let memory = parse_memory_event(&record, MemoryKind::Write)?;
                if let Some(insn) = pending_insn.as_mut().filter(|insn| insn.t == memory.t) {
                    insn.memory.push(memory.clone());
                }
                memories.push(memory);
            }
            RECORD_FULL_REG_SNAPSHOT => {
                snapshots.push(parse_register_snapshot(&record, header.arch)?)
            }
            RECORD_MODULE => modules.push(parse_module_record(&record)?),
            RECORD_PROCESS_EXIT => {}
            _ => {}
        }
    }
    if let Some(insn) = pending_insn {
        instructions.push(insn);
    }

    Ok(Trace {
        header: TraceHeader {
            major: header.major,
            minor: header.minor,
            arch: header.arch,
            abi: header.abi,
            pointer_width: header.pointer_width,
            endian: header.endian,
            max_instruction_size: header.max_instruction_size,
            register_schema: header.register_schema,
            flags: header.flags,
            snapshot_interval: header.snapshot_interval,
        },
        modules,
        instructions,
        snapshots,
        memories,
    })
}

pub fn convert_file(
    input: &Path,
    output: &Path,
    options: ConvertOptions,
) -> Result<(), TracebinError> {
    let data = fs::read(input)?;
    let mut reader = Reader::new(&data);
    let header = reader.read_file_header()?;
    let disassembler = Disassembler::new(header.arch)?;
    let mut writer = BufWriter::new(fs::File::create(output)?);

    write_header(&mut writer, &header)?;

    let mut emitted = 0usize;
    let mut pending_insn: Option<InstructionBlock> = None;
    while !reader.is_empty() {
        if options.limit.is_some_and(|limit| emitted >= limit) {
            flush_instruction(&mut writer, &mut pending_insn)?;
            writeln!(writer, "... truncated after {emitted} records")?;
            break;
        }

        let record = reader.read_record()?;
        match record.header.record_type {
            RECORD_INSN_EXEC => {
                flush_instruction(&mut writer, &mut pending_insn)?;
                pending_insn = Some(parse_instruction(&disassembler, &record)?);
            }
            RECORD_MEM_READ => {
                let mem = parse_memory(&record, "READ")?;
                attach_or_write_memory(&mut writer, &mut pending_insn, mem, &record.header)?;
            }
            RECORD_MEM_WRITE => {
                let mem = parse_memory(&record, "WRITE")?;
                attach_or_write_memory(&mut writer, &mut pending_insn, mem, &record.header)?;
            }
            RECORD_FULL_REG_SNAPSHOT => {
                flush_instruction(&mut writer, &mut pending_insn)?;
                write_snapshot(&mut writer, &record, header.arch)?;
            }
            RECORD_MODULE => {
                flush_instruction(&mut writer, &mut pending_insn)?;
                write_module(&mut writer, &record)?;
            }
            RECORD_PROCESS_EXIT => {
                flush_instruction(&mut writer, &mut pending_insn)?;
                write_exit(&mut writer, &record)?;
            }
            unknown => {
                flush_instruction(&mut writer, &mut pending_insn)?;
                writeln!(writer, "Unknown Record")?;
                writeln!(writer, "  seq     : {}", record.header.seq)?;
                writeln!(writer, "  type    : {}", unknown)?;
                writeln!(writer, "  tid     : {}", record.header.tid_low32)?;
                writeln!(writer, "  payload : {} bytes", record.header.payload_size)?;
                writeln!(writer)?;
            }
        }

        emitted += 1;
    }
    flush_instruction(&mut writer, &mut pending_insn)?;
    writer.flush()?;
    Ok(())
}

pub fn thread_stats(
    input: &Path,
    module_filter: Option<&str>,
) -> Result<Vec<ThreadStats>, TracebinError> {
    let data = fs::read(input)?;
    let mut reader = Reader::new(&data);
    reader.read_file_header()?;

    let mut modules = Vec::<ModuleRecord>::new();
    let mut stats = BTreeMap::<u32, ThreadStats>::new();
    while !reader.is_empty() {
        let record = reader.read_record()?;
        match record.header.record_type {
            RECORD_MODULE => modules.push(parse_module_record(&record)?),
            RECORD_INSN_EXEC => {
                let p = PayloadReader::new(&record.payload);
                if p.len() < 16 {
                    return Err(TracebinError::InvalidFormat(format!(
                        "short INSN_EXEC payload at record seq {}",
                        record.header.seq
                    )));
                }
                let t = p.u64_at(0)?;
                let pc = p.u64_at(8)?;
                let entry = stats.entry(record.header.tid_low32).or_insert(ThreadStats {
                    tid: record.header.tid_low32,
                    instructions: 0,
                    module_instructions: 0,
                    first_t: t,
                    last_t: t,
                });
                entry.instructions += 1;
                entry.first_t = entry.first_t.min(t);
                entry.last_t = entry.last_t.max(t);
                if module_filter.is_some_and(|needle| pc_in_module(&modules, pc, needle)) {
                    entry.module_instructions += 1;
                }
            }
            _ => {}
        }
    }

    let mut rows = stats.into_values().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        right
            .module_instructions
            .cmp(&left.module_instructions)
            .then_with(|| right.instructions.cmp(&left.instructions))
            .then_with(|| left.tid.cmp(&right.tid))
    });
    Ok(rows)
}
