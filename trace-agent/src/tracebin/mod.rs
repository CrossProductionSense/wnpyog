// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use capstone::prelude::*;

mod decode;
mod format;
mod operations;
mod records;
mod types;

use decode::*;
use format::*;
use records::*;
use types::*;

pub use operations::{convert_file, load_trace, thread_stats};
pub use types::{
    ABI_AAPCS64, ABI_SYSV_AMD64, ARCH_AARCH64, ARCH_X86_64, ConvertOptions, INSN_FLAG_BRANCH,
    INSN_FLAG_CALL, INSN_FLAG_CONDITIONAL, INSN_FLAG_ENCODING_COMPLETE, INSN_FLAG_MAY_LOAD,
    INSN_FLAG_MAY_STORE, INSN_FLAG_RETURN, MEM_FLAG_VALUE_TRUNCATED, MemoryEvent, MemoryKind,
    ModuleRecord, RegDelta, RegisterSnapshot, ThreadStats, Trace, TraceHeader, TraceInstruction,
    TracebinError,
};

#[cfg(test)]
mod tests;
