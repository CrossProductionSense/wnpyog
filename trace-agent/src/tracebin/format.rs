use super::*;

pub(super) fn instruction_changes(insn: &InstructionBlock) -> String {
    let mut parts = Vec::new();

    let regs = insn
        .regs
        .iter()
        .filter(|reg| reg.name != "pc")
        .map(|reg| format!("{}={}", reg.name, reg.value))
        .collect::<Vec<_>>();
    if !regs.is_empty() {
        parts.push(format!("regs:{}", regs.join(",")));
    }

    if !insn.memory.is_empty() {
        let memory = insn
            .memory
            .iter()
            .map(memory_change)
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("mem:{memory}"));
    }

    if parts.is_empty() {
        return "-".to_string();
    }

    parts.join("; ")
}

pub(super) fn memory_change(mem: &MemoryDisplay) -> String {
    let op = match mem.kind {
        "READ" => "R",
        "WRITE" => "W",
        other => other,
    };
    format!(
        "{}{}@0x{:016x}/{}=0x{}:value_len={}:flags=0x{:x}",
        op,
        mem.access_index,
        mem.access_addr,
        mem.size,
        hex_bytes(&mem.bytes),
        mem.value_len,
        mem.flags
    )
}

pub(super) struct PayloadReader<'a> {
    data: &'a [u8],
}

impl<'a> PayloadReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(super) fn len(&self) -> usize {
        self.data.len()
    }

    pub(super) fn slice_at(&self, offset: usize, size: usize) -> Result<&'a [u8], TracebinError> {
        self.data.get(offset..offset + size).ok_or_else(|| {
            TracebinError::InvalidFormat(format!(
                "payload read out of bounds: offset={offset} size={size} len={}",
                self.data.len()
            ))
        })
    }

    pub(super) fn u8_at(&self, offset: usize) -> Result<u8, TracebinError> {
        self.data.get(offset).copied().ok_or_else(|| {
            TracebinError::InvalidFormat(format!(
                "payload read out of bounds: offset={offset} len={}",
                self.data.len()
            ))
        })
    }

    pub(super) fn u16_at(&self, offset: usize) -> Result<u16, TracebinError> {
        Ok(u16::from_le_bytes(
            self.slice_at(offset, 2)?.try_into().unwrap(),
        ))
    }

    pub(super) fn u32_at(&self, offset: usize) -> Result<u32, TracebinError> {
        Ok(u32::from_le_bytes(
            self.slice_at(offset, 4)?.try_into().unwrap(),
        ))
    }

    pub(super) fn u64_at(&self, offset: usize) -> Result<u64, TracebinError> {
        Ok(u64::from_le_bytes(
            self.slice_at(offset, 8)?.try_into().unwrap(),
        ))
    }
}

pub(super) struct Disassembler {
    pub(super) arch: u16,
    capstone: Capstone,
}

impl Disassembler {
    pub(super) fn new(arch: u16) -> Result<Self, TracebinError> {
        let capstone = match arch {
            ARCH_AARCH64 => Capstone::new()
                .arm64()
                .mode(capstone::arch::arm64::ArchMode::Arm)
                .build()?,
            ARCH_X86_64 => Capstone::new()
                .x86()
                .mode(capstone::arch::x86::ArchMode::Mode64)
                .syntax(capstone::arch::x86::ArchSyntax::Intel)
                .build()?,
            _ => {
                return Err(TracebinError::InvalidFormat(format!(
                    "unsupported arch {arch}"
                )));
            }
        };
        Ok(Self { arch, capstone })
    }

    pub(super) fn validate_instruction_size(
        &self,
        inst_size: u8,
        encoding_size: usize,
        record_seq: u64,
    ) -> Result<(), TracebinError> {
        let valid_size = match self.arch {
            ARCH_AARCH64 => inst_size == 4,
            ARCH_X86_64 => (1..=15).contains(&inst_size),
            _ => false,
        };
        if !valid_size || encoding_size > inst_size as usize || encoding_size > 16 {
            return Err(TracebinError::InvalidFormat(format!(
                "invalid instruction size at record seq {record_seq}: arch={} inst_size={} encoding_size={}",
                arch_name(self.arch),
                inst_size,
                encoding_size
            )));
        }
        Ok(())
    }

    pub(super) fn disasm(&self, bytes: &[u8], pc: u64) -> String {
        if bytes.is_empty() {
            return "<empty>".to_string();
        }
        match self.capstone.disasm_all(bytes, pc) {
            Ok(instructions) => instructions
                .iter()
                .next()
                .map(|instruction| {
                    let mnemonic = instruction.mnemonic().unwrap_or("");
                    let op_str = instruction.op_str().unwrap_or("");
                    if op_str.is_empty() {
                        mnemonic.to_string()
                    } else {
                        format!("{mnemonic} {op_str}")
                    }
                })
                .unwrap_or_else(|| "<undecoded>".to_string()),
            Err(error) => format!("<disasm-error:{error}>"),
        }
    }
}

pub(super) fn arch_name(arch: u16) -> &'static str {
    match arch {
        ARCH_AARCH64 => "AARCH64",
        ARCH_X86_64 => "X86_64",
        _ => "UNKNOWN",
    }
}

pub(super) fn abi_name(abi: u16) -> &'static str {
    match abi {
        ABI_AAPCS64 => "AAPCS64",
        ABI_SYSV_AMD64 => "SYSV_AMD64",
        _ => "UNKNOWN",
    }
}

pub(super) fn reg_name(arch: u16, reg_id: u16) -> String {
    match arch {
        ARCH_AARCH64 => match reg_id {
            0..=28 => format!("x{reg_id}"),
            29 => "x29/fp".to_string(),
            30 => "lr".to_string(),
            31 => "sp".to_string(),
            32 => "nzcv".to_string(),
            33 => "pc".to_string(),
            100..=131 => format!("v{}", reg_id - 100),
            132 => "fpcr".to_string(),
            133 => "fpsr".to_string(),
            _ => format!("reg{reg_id}"),
        },
        ARCH_X86_64 => match reg_id {
            0 => "rax".to_string(),
            1 => "rbx".to_string(),
            2 => "rcx".to_string(),
            3 => "rdx".to_string(),
            4 => "rsi".to_string(),
            5 => "rdi".to_string(),
            6..=13 => format!("r{}", reg_id + 2),
            14 => "rbp".to_string(),
            15 => "rsp".to_string(),
            16 => "rip".to_string(),
            17 => "rflags".to_string(),
            18 => "fs".to_string(),
            19 => "gs".to_string(),
            100 => "fcw".to_string(),
            101 => "fsw".to_string(),
            102 => "ftw".to_string(),
            103 => "fop".to_string(),
            104 => "fip".to_string(),
            105 => "fcs".to_string(),
            106 => "fdp".to_string(),
            107 => "fds".to_string(),
            108 => "mxcsr".to_string(),
            109 => "mxcsr_mask".to_string(),
            120..=127 => format!("st{}", reg_id - 120),
            140..=155 => format!("ymm{}", reg_id - 140),
            _ => format!("reg{reg_id}"),
        },
        _ => format!("reg{reg_id}"),
    }
}

pub(super) fn split_disasm(disasm: &str) -> (String, String) {
    let mut parts = disasm.splitn(2, char::is_whitespace);
    let mnemonic = parts.next().unwrap_or("").to_string();
    let operands = parts.next().unwrap_or("").trim().to_string();
    (mnemonic, operands)
}

pub(super) fn format_reg_value(value: &[u8], value_size: usize) -> String {
    if value_size <= 8 {
        format!("0x{:016x}", reg_value_u64(value, value_size))
    } else {
        format!("0x{}", hex_bytes(&value[..value_size.min(value.len())]))
    }
}

pub(super) fn reg_value_u64(value: &[u8], value_size: usize) -> u64 {
    let mut bytes = [0u8; 8];
    let len = value_size.min(8).min(value.len());
    bytes[..len].copy_from_slice(&value[..len]);
    u64::from_le_bytes(bytes)
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
