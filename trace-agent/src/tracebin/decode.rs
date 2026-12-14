// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub(super) fn write_header(
    writer: &mut dyn Write,
    header: &FileHeader,
) -> Result<(), TracebinError> {
    writeln!(
        writer,
        "# TRAGENT v{}.{} arch={} abi={} ptr={} endian={} schema={} flags=0x{:x} snapshot_interval={}",
        header.major,
        header.minor,
        arch_name(header.arch),
        abi_name(header.abi),
        header.pointer_width,
        if header.endian == 1 { "le" } else { "unknown" },
        header.register_schema,
        header.flags,
        header.snapshot_interval
    )?;
    writeln!(writer, "# address\tassembly\tchanges")?;
    Ok(())
}

pub(super) fn parse_instruction(
    disassembler: &Disassembler,
    record: &Record,
) -> Result<InstructionBlock, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 48 {
        return Err(TracebinError::InvalidFormat(format!(
            "short INSN_EXEC payload at record seq {}",
            record.header.seq
        )));
    }

    let insn_seq = p.u64_at(0)?;
    let pc = p.u64_at(8)?;
    let inst_size = p.u8_at(16)?;
    let inst_encoding_size = p.u8_at(17)? as usize;
    let reg_delta_count = p.u16_at(18)? as usize;
    let _insn_flags = p.u32_at(20)?;
    let _mem_read_count = p.u32_at(24)?;
    let _mem_write_count = p.u32_at(28)?;
    let encoding = p.slice_at(32, INST_ENCODING_SIZE)?;
    disassembler.validate_instruction_size(inst_size, inst_encoding_size, record.header.seq)?;

    let raw = &encoding[..inst_encoding_size];
    let (entries, end) = parse_reg_entries(&p, 48, reg_delta_count, disassembler.arch)?;
    require_payload_end(&p, end, record)?;
    let regs = entries
        .into_iter()
        .map(|entry| RegDeltaDisplay {
            name: entry.name,
            value: format_reg_value(&entry.value, entry.value.len()),
        })
        .collect();

    Ok(InstructionBlock {
        insn_seq,
        pc,
        disasm: disassembler.disasm(raw, pc),
        regs,
        memory: Vec::new(),
    })
}

pub(super) fn parse_trace_instruction(
    disassembler: &Disassembler,
    record: &Record,
) -> Result<TraceInstruction, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 48 {
        return Err(TracebinError::InvalidFormat(format!(
            "short INSN_EXEC payload at record seq {}",
            record.header.seq
        )));
    }

    let t = p.u64_at(0)?;
    let pc = p.u64_at(8)?;
    let inst_size = p.u8_at(16)?;
    let inst_encoding_size = p.u8_at(17)? as usize;
    let reg_delta_count = p.u16_at(18)? as usize;
    let flags = p.u32_at(20)?;
    let _mem_read_count = p.u32_at(24)?;
    let _mem_write_count = p.u32_at(28)?;
    let encoding = p.slice_at(32, INST_ENCODING_SIZE)?;
    disassembler.validate_instruction_size(inst_size, inst_encoding_size, record.header.seq)?;

    let raw = &encoding[..inst_encoding_size];
    let disasm = disassembler.disasm(raw, pc);
    let (mnemonic, operands) = split_disasm(&disasm);
    let (entries, end) = parse_reg_entries(&p, 48, reg_delta_count, disassembler.arch)?;
    require_payload_end(&p, end, record)?;
    let regs = entries
        .into_iter()
        .filter(|entry| entry.value.len() <= 8)
        .map(|entry| RegDelta {
            name: entry.name,
            value: reg_value_u64(&entry.value, entry.value.len()),
        })
        .collect();

    Ok(TraceInstruction {
        t,
        pc,
        size: inst_size,
        flags,
        disasm,
        mnemonic,
        operands,
        regs,
        memory: Vec::new(),
    })
}

pub(super) fn parse_reg_entries(
    p: &PayloadReader<'_>,
    mut offset: usize,
    count: usize,
    arch: u16,
) -> Result<(Vec<RawRegValue>, usize), TracebinError> {
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let reg_id = p.u16_at(offset)?;
        let _reg_class = p.u8_at(offset + 2)?;
        let value_size = p.u8_at(offset + 3)? as usize;
        let _flags = p.u32_at(offset + 4)?;
        if value_size == 0 || value_size > 32 {
            return Err(TracebinError::InvalidFormat(format!(
                "invalid register value size {value_size} at payload offset {offset}"
            )));
        }
        let value_offset = offset + 8;
        let padded_size = align8(value_size);
        let value = p.slice_at(value_offset, value_size)?.to_vec();
        p.slice_at(value_offset, padded_size)?;
        entries.push(RawRegValue {
            name: reg_name(arch, reg_id),
            value,
        });
        offset = value_offset + padded_size;
    }
    Ok((entries, offset))
}

pub(super) fn require_payload_end(
    p: &PayloadReader<'_>,
    end: usize,
    record: &Record,
) -> Result<(), TracebinError> {
    if end != p.len() {
        return Err(TracebinError::InvalidFormat(format!(
            "bad payload size at record seq {}: got {}, parsed {}",
            record.header.seq,
            p.len(),
            end
        )));
    }
    Ok(())
}

pub(super) fn align8(size: usize) -> usize {
    (size + 7) & !7
}

pub(super) fn parse_module_record(record: &Record) -> Result<ModuleRecord, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 24 {
        return Err(TracebinError::InvalidFormat(format!(
            "short MODULE payload at record seq {}: {}",
            record.header.seq,
            p.len()
        )));
    }

    let base = p.u64_at(0)?;
    let size = p.u64_at(8)?;
    let id = p.u32_at(16)?;
    let path_len = p.u32_at(20)? as usize;
    let expected = 24 + path_len;
    if p.len() != expected {
        return Err(TracebinError::InvalidFormat(format!(
            "bad MODULE payload size at record seq {}: got {}, expected {}",
            record.header.seq,
            p.len(),
            expected
        )));
    }
    let path = String::from_utf8_lossy(p.slice_at(24, path_len)?).into_owned();

    Ok(ModuleRecord {
        id,
        base,
        size,
        path,
    })
}

pub(super) fn parse_memory(
    record: &Record,
    kind: &'static str,
) -> Result<MemoryDisplay, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 40 {
        return Err(TracebinError::InvalidFormat(format!(
            "bad MEM_{kind} payload size at record seq {}: {}",
            record.header.seq,
            p.len()
        )));
    }

    let value_len = p.u16_at(26)? as usize;
    let expected = 40 + align8(value_len);
    if p.len() != expected {
        return Err(TracebinError::InvalidFormat(format!(
            "bad MEM_{kind} value length at record seq {}: value_len={} payload={} expected={}",
            record.header.seq,
            value_len,
            p.len(),
            expected
        )));
    }
    let value_bytes = p.slice_at(40, value_len)?;

    Ok(MemoryDisplay {
        kind,
        insn_seq: p.u64_at(0)?,
        inst_pc: p.u64_at(8)?,
        access_addr: p.u64_at(16)?,
        bytes: value_bytes.to_vec(),
        size: p.u16_at(24)?,
        value_len: value_len as u16,
        flags: p.u32_at(28)?,
        access_index: p.u32_at(32)?,
    })
}

pub(super) fn write_module(writer: &mut dyn Write, record: &Record) -> Result<(), TracebinError> {
    let module = parse_module_record(record)?;
    writeln!(
        writer,
        "# MODULE\tseq={} tid={} id={} base=0x{:016x} size=0x{:x} path={}",
        record.header.seq,
        record.header.tid_low32,
        module.id,
        module.base,
        module.size,
        module.path
    )?;
    Ok(())
}

pub(super) fn parse_memory_event(
    record: &Record,
    kind: MemoryKind,
) -> Result<MemoryEvent, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 40 {
        return Err(TracebinError::InvalidFormat(format!(
            "bad memory payload size at record seq {}: {}",
            record.header.seq,
            p.len()
        )));
    }

    let value_len = p.u16_at(26)? as usize;
    let expected = 40 + align8(value_len);
    if p.len() != expected {
        return Err(TracebinError::InvalidFormat(format!(
            "bad memory value length at record seq {}: value_len={} payload={} expected={}",
            record.header.seq,
            value_len,
            p.len(),
            expected
        )));
    }
    let value_bytes = p.slice_at(40, value_len)?;

    Ok(MemoryEvent {
        kind,
        t: p.u64_at(0)?,
        pc: p.u64_at(8)?,
        addr: p.u64_at(16)?,
        value: reg_value_u64(value_bytes, value_len),
        bytes: value_bytes.to_vec(),
        size: p.u16_at(24)?,
        value_len: value_len as u16,
        flags: p.u32_at(28)?,
        index: p.u32_at(32)?,
    })
}

pub(super) fn parse_register_snapshot(
    record: &Record,
    arch: u16,
) -> Result<RegisterSnapshot, TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() < 16 {
        return Err(TracebinError::InvalidFormat(format!(
            "bad FULL_REG_SNAPSHOT payload size at record seq {}: {}",
            record.header.seq,
            p.len()
        )));
    }

    let t = p.u64_at(0)?;
    let entry_count = p.u16_at(8)? as usize;
    let (entries, end) = parse_reg_entries(&p, 16, entry_count, arch)?;
    require_payload_end(&p, end, record)?;
    let regs = entries
        .into_iter()
        .filter(|entry| entry.value.len() <= 8)
        .map(|entry| RegDelta {
            name: entry.name,
            value: reg_value_u64(&entry.value, entry.value.len()),
        })
        .collect::<Vec<_>>();
    let pc_name = match arch {
        ARCH_AARCH64 => "pc",
        ARCH_X86_64 => "rip",
        _ => unreachable!(),
    };
    let pc = regs
        .iter()
        .find(|reg| reg.name == pc_name)
        .map_or(0, |reg| reg.value);

    Ok(RegisterSnapshot { t, pc, regs })
}

pub(super) fn pc_in_module(modules: &[ModuleRecord], pc: u64, needle: &str) -> bool {
    modules.iter().any(|module| {
        module.path.contains(needle) && pc >= module.base && pc < module.base + module.size
    })
}

pub(super) fn attach_or_write_memory(
    writer: &mut dyn Write,
    pending: &mut Option<InstructionBlock>,
    mem: MemoryDisplay,
    header: &RecordHeader,
) -> Result<(), TracebinError> {
    if let Some(insn) = pending
        .as_mut()
        .filter(|insn| insn.insn_seq == mem.insn_seq)
    {
        insn.memory.push(mem);
        Ok(())
    } else {
        flush_instruction(writer, pending)?;
        write_memory(writer, &mem, header)
    }
}

pub(super) fn flush_instruction(
    writer: &mut dyn Write,
    pending: &mut Option<InstructionBlock>,
) -> Result<(), TracebinError> {
    let Some(insn) = pending.take() else {
        return Ok(());
    };

    writeln!(
        writer,
        "0x{:016x}\t{}\t{}",
        insn.pc,
        insn.disasm,
        instruction_changes(&insn)
    )?;
    Ok(())
}

pub(super) fn write_memory(
    writer: &mut dyn Write,
    mem: &MemoryDisplay,
    header: &RecordHeader,
) -> Result<(), TracebinError> {
    writeln!(
        writer,
        "0x{:016x}\t<orphan-memory-{}>\tseq={} tid={} insn={} {}",
        mem.inst_pc,
        mem.kind,
        header.seq,
        header.tid_low32,
        mem.insn_seq,
        memory_change(mem)
    )?;
    Ok(())
}

pub(super) fn write_snapshot(
    writer: &mut dyn Write,
    record: &Record,
    arch: u16,
) -> Result<(), TracebinError> {
    let snapshot = parse_register_snapshot(record, arch)?;
    let summary_names: &[&str] = match arch {
        ARCH_AARCH64 => &["pc", "sp", "lr", "nzcv", "x0", "x1", "x2", "x3"],
        ARCH_X86_64 => &["rip", "rsp", "rbp", "rflags", "rax", "rdi", "rsi", "rdx"],
        _ => &[],
    };
    let summary = summary_names
        .iter()
        .filter_map(|name| {
            snapshot
                .regs
                .iter()
                .find(|reg| reg.name == *name)
                .map(|reg| format!("{name}=0x{:016x}", reg.value))
        })
        .collect::<Vec<_>>()
        .join(" ");
    writeln!(
        writer,
        "# SNAPSHOT\tseq={} tid={} insn={} {} fpr=present",
        record.header.seq, record.header.tid_low32, snapshot.t, summary
    )?;
    Ok(())
}

pub(super) fn write_exit(writer: &mut dyn Write, record: &Record) -> Result<(), TracebinError> {
    let p = PayloadReader::new(&record.payload);
    if p.len() != 24 {
        return Err(TracebinError::InvalidFormat(format!(
            "bad PROCESS_EXIT payload size at record seq {}: {}",
            record.header.seq,
            p.len()
        )));
    }
    let exit_status = p.u32_at(0)?;
    let final_insn_count = p.u64_at(8)?;
    let final_record_count = p.u64_at(16)?;

    writeln!(
        writer,
        "# EXIT\tseq={} tid={} status={} final_insns={} final_records={}",
        record.header.seq,
        record.header.tid_low32,
        exit_status,
        final_insn_count,
        final_record_count
    )?;
    Ok(())
}
