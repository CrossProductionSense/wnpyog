// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
//! Offline trace analysis.
//!
//! User-facing operations live in focused modules. Shared parsing, formatting,
//! context, and architecture helpers are exposed only within this module tree,
//! while the public API is re-exported from here.

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::tracebin::{
    ABI_SYSV_AMD64, INSN_FLAG_BRANCH, INSN_FLAG_CALL, INSN_FLAG_RETURN, MemoryEvent, MemoryKind,
    ModuleRecord, Trace, TraceInstruction, TracebinError,
};

mod common;
mod control_flow;
mod diff;
mod instructions;
mod memory;
mod registers;
mod types;

use common::*;
use instructions::*;
use memory::*;
use registers::*;
use types::*;

pub use common::{
    function_at_time, open_output, parse_address_spec, parse_time_spec, parse_u64,
    resolve_module_query, selected_times, target_module_query,
};
pub use control_flow::{call_tree, function_summary, list_calls};
pub use diff::trace_diff;
pub use instructions::{list_code, summary, table_access, window, window_range};
pub use memory::{
    ByteState, ByteStateKind, ByteStateResolver, TraceIndex, TraceIndexStats, find_buffer,
    list_memory, read_memory, slice_memory, track_buffer,
};
pub use registers::{find_reg_value, list_register, read_register, slice_value};
pub use types::{
    AddressSpec, AnalysisError, AnalysisFilter, DiffOptions, DiffStrategy, ListOptions, OutputMode,
    ReadMemoryFallback, ReadMemoryOptions, SliceOptions, TimeSpec, TrackBufferGroupBy,
    TrackBufferOptions,
};

#[cfg(test)]
mod tests;
