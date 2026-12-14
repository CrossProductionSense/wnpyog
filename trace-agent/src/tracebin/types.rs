// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use super::*;

pub(super) const MAGIC: &[u8; 8] = b"TRAGENT\0";
pub(super) const FILE_HEADER_SIZE: usize = 64;
pub(super) const RECORD_HEADER_SIZE: usize = 24;
pub(super) const INST_ENCODING_SIZE: usize = 16;

pub(super) const RECORD_INSN_EXEC: u16 = 1;
pub(super) const RECORD_FULL_REG_SNAPSHOT: u16 = 2;
pub(super) const RECORD_MEM_READ: u16 = 3;
pub(super) const RECORD_MEM_WRITE: u16 = 4;
pub(super) const RECORD_PROCESS_EXIT: u16 = 5;
pub(super) const RECORD_MODULE: u16 = 6;

pub const ARCH_AARCH64: u16 = 1;
pub const ARCH_X86_64: u16 = 2;
pub const ABI_AAPCS64: u16 = 1;
pub const ABI_SYSV_AMD64: u16 = 2;

pub const INSN_FLAG_ENCODING_COMPLETE: u32 = 1 << 0;
pub const INSN_FLAG_BRANCH: u32 = 1 << 1;
pub const INSN_FLAG_CALL: u32 = 1 << 2;
pub const INSN_FLAG_RETURN: u32 = 1 << 3;
pub const INSN_FLAG_CONDITIONAL: u32 = 1 << 4;
pub const INSN_FLAG_MAY_LOAD: u32 = 1 << 5;
pub const INSN_FLAG_MAY_STORE: u32 = 1 << 6;

pub const MEM_FLAG_VALUE_TRUNCATED: u32 = 1 << 16;

#[derive(Debug)]
pub enum TracebinError {
    Io(io::Error),
    InvalidFormat(String),
    Capstone(capstone::Error),
}

impl fmt::Display for TracebinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::InvalidFormat(message) => write!(f, "invalid tracebin: {message}"),
            Self::Capstone(error) => write!(f, "capstone error: {error}"),
        }
    }
}

impl std::error::Error for TracebinError {}

impl From<io::Error> for TracebinError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<capstone::Error> for TracebinError {
    fn from(error: capstone::Error) -> Self {
        Self::Capstone(error)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ConvertOptions {
    pub limit: Option<usize>,
}

#[derive(Debug)]
pub struct Trace {
    pub header: TraceHeader,
    pub modules: Vec<ModuleRecord>,
    pub instructions: Vec<TraceInstruction>,
    pub snapshots: Vec<RegisterSnapshot>,
    pub memories: Vec<MemoryEvent>,
}

#[derive(Debug)]
pub struct TraceHeader {
    pub major: u16,
    pub minor: u16,
    pub arch: u16,
    pub abi: u16,
    pub pointer_width: u16,
    pub endian: u32,
    pub max_instruction_size: u8,
    pub register_schema: u32,
    pub flags: u64,
    pub snapshot_interval: u64,
}

#[derive(Debug, Clone)]
pub struct TraceInstruction {
    pub t: u64,
    pub pc: u64,
    pub size: u8,
    pub flags: u32,
    pub disasm: String,
    pub mnemonic: String,
    pub operands: String,
    pub regs: Vec<RegDelta>,
    pub memory: Vec<MemoryEvent>,
}

#[derive(Debug, Clone)]
pub struct RegDelta {
    pub name: String,
    pub value: u64,
}

#[derive(Debug, Clone)]
pub struct ModuleRecord {
    pub id: u32,
    pub base: u64,
    pub size: u64,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct MemoryEvent {
    pub kind: MemoryKind,
    pub t: u64,
    pub pc: u64,
    pub addr: u64,
    pub value: u64,
    pub bytes: Vec<u8>,
    pub size: u16,
    pub value_len: u16,
    pub flags: u32,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct RegisterSnapshot {
    pub t: u64,
    pub pc: u64,
    pub regs: Vec<RegDelta>,
}

#[derive(Debug, Clone)]
pub struct ThreadStats {
    pub tid: u32,
    pub instructions: u64,
    pub module_instructions: u64,
    pub first_t: u64,
    pub last_t: u64,
}
