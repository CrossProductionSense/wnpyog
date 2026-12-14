// free signals: https://194-242-56-10.sslip.io/m/gh
use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(author, version, about = "Rust CLI scaffold for QBDI-based tracing")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[command(about = "QBDI integration commands")]
    Qbdi {
        #[command(subcommand)]
        command: QbdiCommand,
    },
    #[command(about = "Run target binaries under the QBDI tracer")]
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
    #[command(about = "Convert trace binary formats")]
    Format {
        #[command(subcommand)]
        command: FormatCommand,
    },
    #[command(about = "Analyze trace-agent binary traces")]
    Analyze {
        #[command(subcommand)]
        command: AnalyzeCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum QbdiCommand {
    #[command(about = "Print QBDI path configuration")]
    Status,
    #[command(name = "vm-smoke", about = "Create and destroy a QBDI VM")]
    VmSmoke,
}

#[derive(Debug, Subcommand)]
pub(crate) enum TraceCommand {
    #[command(about = "Inject the preload tracer and run a target binary")]
    Run {
        #[arg(value_name = "TARGET")]
        target: PathBuf,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 1000)]
        snapshot_interval: u64,
        #[arg(
            value_name = "ARGS",
            trailing_var_arg = true,
            allow_hyphen_values = true
        )]
        args: Vec<OsString>,
    },
    #[command(
        name = "android-inject",
        about = "Inject Android tracer into a running process and hook module+offset"
    )]
    AndroidInject {
        #[arg(long, conflicts_with = "process")]
        pid: Option<u32>,
        #[arg(long, conflicts_with = "pid")]
        process: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            default_value = "/data/local/tmp/trace-agent"
        )]
        remote_agent_dir: String,
        #[arg(long, value_name = "NAME")]
        module: String,
        #[arg(long, required = true)]
        offset: String,
        #[arg(long, value_name = "PATH", required = true)]
        out: String,
        #[arg(
            long,
            value_name = "PATH",
            default_value = "/data/local/tmp/trace-agent/inject.conf"
        )]
        config: String,
        #[arg(long, value_name = "PATH")]
        status: Option<String>,
        #[arg(long, value_name = "PACKAGE")]
        run_as_package: Option<String>,
        #[arg(long, default_value_t = 5000)]
        status_timeout_ms: u64,
        #[arg(long, default_value_t = 1000)]
        snapshot_interval: u64,
        #[arg(long)]
        self_test: bool,
        #[arg(long, default_value = "hook")]
        stage: String,
        #[arg(long, default_value = "adb")]
        adb: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum FormatCommand {
    #[command(about = "Convert trace-agent binary trace to human-readable text")]
    Convert {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long, value_name = "PATH", required = true)]
        out: PathBuf,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AnalyzeCommand {
    #[command(
        name = "summary",
        about = "Print summary for instructions selected by --t and filters"
    )]
    Summary {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
    },
    #[command(
        name = "thread-summary",
        about = "Print instruction counts grouped by trace record thread id"
    )]
    ThreadSummary {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long, value_name = "MODULE")]
        module: Option<String>,
    },
    #[command(
        name = "function-summary",
        about = "Print dynamic function summary with total and window call counts"
    )]
    FunctionSummary {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "find-buffer",
        about = "Find byte or string buffers in reconstructed memory snapshots"
    )]
    FindBuffer {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        hex: Option<String>,
        #[arg(long)]
        string: Option<String>,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "track-buffer",
        about = "Track the first matching buffer and print write-after snapshots"
    )]
    TrackBuffer {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(
            long,
            conflicts_with_all = ["string", "addr"],
            help = "Auto mode: hex byte pattern to locate and track"
        )]
        hex: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["hex", "addr"],
            help = "Auto mode: UTF-8 string pattern to locate and track"
        )]
        string: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["hex", "string"],
            help = "Address mode: buffer start address, optionally with :size"
        )]
        addr: Option<String>,
        #[arg(
            long,
            help = "Address mode: buffer size when --addr has no :size suffix"
        )]
        size: Option<usize>,
        #[arg(
            long,
            help = "Time selector. In address mode, the range start is the initial snapshot time"
        )]
        t: Option<String>,
        #[arg(
            long,
            default_value_t = 50,
            help = "Maximum number of timeline rows to print, including the initial row"
        )]
        limit: usize,
        #[arg(
            long,
            default_value_t = 0,
            help = "Auto mode: allow this many unknown bytes when matching the initial buffer"
        )]
        max_gaps: usize,
        #[arg(
            long,
            default_value_t = 1000,
            help = "For --group-by gap, split stages when write events are more than this many logical ticks apart"
        )]
        gap_threshold: u64,
        #[arg(
            long,
            default_value = "none",
            value_name = "MODE",
            help = "Group timeline rows: none, gap, call, or writer-pc"
        )]
        group_by: String,
        #[arg(long, help = "Emit JSON rows for grouped track-buffer output")]
        json: bool,
        #[arg(long, value_name = "PATH", help = "JSON analysis filter")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH", help = "Write output to a file")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "call-tree",
        about = "Print an architecture-aware dynamic call tree"
    )]
    CallTree {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        fold: bool,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "find-reg-value",
        about = "Find register changes equal to a value"
    )]
    FindRegValue {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        value: String,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "read-memory",
        about = "Read reconstructed memory snapshot at logical time t"
    )]
    ReadMemory {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        size: Option<usize>,
        #[arg(
            long,
            help = "Print per-byte addr/value/kind/t/pc rows after the compact row"
        )]
        explain: bool,
        #[arg(long, help = "Include event id in explain output")]
        debug_provenance: bool,
        #[arg(
            long,
            value_name = "MODE",
            help = "Fallback mode for unresolved bytes: none or last-read"
        )]
        fallback: Option<String>,
        #[arg(long, help = "Emit compact JSON with per-byte addr/value/kind/t/pc")]
        json: bool,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "slice-memory",
        about = "Trace recent memory accesses and byte write sources for an address range"
    )]
    SliceMemory {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        size: Option<usize>,
        #[arg(long, default_value_t = 32)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        depth: usize,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(name = "slice-value", about = "Trace recent register value sources")]
    SliceValue {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: u64,
        #[arg(long)]
        reg: String,
        #[arg(long, default_value_t = 2)]
        depth: usize,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "window",
        about = "Print instruction context around logical time t"
    )]
    Window {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, default_value_t = 20)]
        before: u64,
        #[arg(long, default_value_t = 20)]
        after: u64,
        #[arg(long)]
        module: Option<String>,
        #[arg(long)]
        skip_imports: bool,
        #[arg(long)]
        func_current: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "list-memory",
        about = "List all memory accesses covering an address"
    )]
    ListMemory {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, default_value_t = 0)]
        before: u64,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long)]
        around_write: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(name = "list-code", about = "List all executions of a code address")]
    ListCode {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, default_value_t = 0)]
        before: u64,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long)]
        json: bool,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(name = "list-calls", about = "List dynamic call instances")]
    ListCalls {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        t: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        json: bool,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "diff",
        about = "Compare two traces and print first behavioral difference"
    )]
    Diff {
        #[arg(value_name = "LEFT")]
        left: PathBuf,
        #[arg(value_name = "RIGHT")]
        right: PathBuf,
        #[arg(long)]
        func: Option<String>,
        #[arg(long, default_value = "regs,mem,branches")]
        compare: String,
        #[arg(long, default_value = "sequence")]
        strategy: String,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "table-access",
        about = "Summarize indexed memory reads that look like table access"
    )]
    TableAccess {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "list-register",
        about = "List register change events in a logical time range"
    )]
    ListRegister {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        reg: String,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, value_name = "PATH")]
        filter: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    #[command(
        name = "read-register",
        about = "Read reconstructed register context at logical time t"
    )]
    ReadRegister {
        #[arg(value_name = "INPUT")]
        input: PathBuf,
        #[arg(long)]
        reg: Option<String>,
        #[arg(long)]
        t: Option<String>,
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
}
