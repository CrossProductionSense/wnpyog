// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

#[derive(Debug)]
pub enum AnalysisError {
    Io(io::Error),
    Tracebin(TracebinError),
    Json(serde_json::Error),
    InvalidArgument(String),
}

#[derive(Debug, Clone, Copy)]
pub enum TimeSpec {
    All,
    Point(u64),
    Range(u64, u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMemoryFallback {
    None,
    LastRead,
}

#[derive(Debug, Clone, Copy)]
pub struct ReadMemoryOptions {
    pub explain: bool,
    pub debug_provenance: bool,
    pub fallback: ReadMemoryFallback,
    pub mode: OutputMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffStrategy {
    Sequence,
    Pc,
}

#[derive(Debug, Clone, Copy)]
pub struct AddressSpec {
    pub addr: u64,
    pub size: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ListOptions {
    pub limit: Option<usize>,
    pub before: u64,
    pub after: u64,
    pub around_write: bool,
    pub mode: OutputMode,
}

#[derive(Debug, Clone)]
pub struct DiffOptions {
    pub func: Option<u64>,
    pub strategy: DiffStrategy,
    pub compare_regs: bool,
    pub compare_mem: bool,
    pub compare_branches: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SliceOptions {
    pub access_limit: usize,
    pub depth: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct TrackBufferOptions {
    pub limit: usize,
    pub max_gaps: usize,
    pub gap_threshold: u64,
    pub group_by: TrackBufferGroupBy,
    pub mode: OutputMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackBufferGroupBy {
    None,
    Gap,
    Call,
    WriterPc,
}

impl Default for OutputMode {
    fn default() -> Self {
        Self::Text
    }
}

impl Default for ReadMemoryOptions {
    fn default() -> Self {
        Self {
            explain: false,
            debug_provenance: false,
            fallback: ReadMemoryFallback::None,
            mode: OutputMode::Text,
        }
    }
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Tracebin(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
            Self::InvalidArgument(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AnalysisError {}

impl From<io::Error> for AnalysisError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TracebinError> for AnalysisError {
    fn from(error: TracebinError) -> Self {
        Self::Tracebin(error)
    }
}

impl From<serde_json::Error> for AnalysisError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AnalysisFilter {
    #[serde(skip)]
    pub(super) cli_time_range: Option<[u64; 2]>,
    pub(super) addr_range: Option<[String; 2]>,
    pub(super) module: Option<String>,
    pub(super) thread_id: Option<u32>,
    pub(super) funcs: Option<Vec<String>>,
    pub(super) instr_filter: Option<InstructionFilter>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct InstructionFilter {
    include_mnemonic: Option<Vec<String>>,
    exclude_mnemonic: Option<Vec<String>>,
    include_memory_access: Option<bool>,
    include_branch: Option<bool>,
}

impl AnalysisFilter {
    pub fn load(path: Option<&Path>) -> Result<Self, AnalysisError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn with_time_spec(mut self, spec: Option<&str>) -> Result<Self, AnalysisError> {
        match parse_time_spec(spec)? {
            TimeSpec::All => {}
            TimeSpec::Point(t) => self.cli_time_range = Some([t, t]),
            TimeSpec::Range(start, end) => self.cli_time_range = Some([start, end]),
        }
        Ok(self)
    }

    pub fn with_module(mut self, module: Option<String>) -> Self {
        if module.is_some() {
            self.module = module;
        }
        self
    }

    pub fn with_func(mut self, func: Option<u64>) -> Self {
        if let Some(func) = func {
            self.funcs = Some(vec![format!("0x{func:x}")]);
        }
        self
    }

    pub(super) fn matches_instruction(&self, insn: &TraceInstruction) -> bool {
        if let Some([start, end]) = self.cli_time_range {
            if insn.t < start || insn.t > end {
                return false;
            }
        }
        if let Some([ref start, ref end]) = self.addr_range {
            let Ok(start) = parse_u64(start) else {
                return false;
            };
            let Ok(end) = parse_u64(end) else {
                return false;
            };
            if insn.pc < start || insn.pc >= end {
                return false;
            }
        }
        if self.thread_id.is_some() {
            // Current instruction model is single-thread logical time. Memory records keep tid,
            // but instruction records currently do not need it for this analysis pass.
        }
        if let Some(instr) = &self.instr_filter {
            if let Some(include) = &instr.include_mnemonic {
                if !include.iter().any(|mnemonic| mnemonic == &insn.mnemonic) {
                    return false;
                }
            }
            if let Some(exclude) = &instr.exclude_mnemonic {
                if exclude.iter().any(|mnemonic| mnemonic == &insn.mnemonic) {
                    return false;
                }
            }
            if instr.include_memory_access == Some(true) && insn.memory.is_empty() {
                return false;
            }
            if instr.include_branch == Some(false) && is_branch_instruction(insn) {
                return false;
            }
        }
        true
    }
}

pub(super) struct OutputFilter<'a> {
    pub(super) filter: &'a AnalysisFilter,
    funcs: Option<HashSet<u64>>,
    functions: FunctionAnalysis,
    modules: &'a [ModuleRecord],
}

impl<'a> OutputFilter<'a> {
    pub(super) fn new(trace: &'a Trace, filter: &'a AnalysisFilter) -> Result<Self, AnalysisError> {
        let funcs = filter
            .funcs
            .as_ref()
            .map(|funcs| {
                funcs
                    .iter()
                    .map(|func| parse_u64(func))
                    .collect::<Result<HashSet<_>, _>>()
            })
            .transpose()?;
        let functions = if funcs.is_some() {
            FunctionAnalysis::build(trace)
        } else {
            FunctionAnalysis::default()
        };
        Ok(Self {
            filter,
            funcs,
            functions,
            modules: &trace.modules,
        })
    }

    pub(super) fn matches_instruction(&self, insn: &TraceInstruction) -> bool {
        self.filter.matches_instruction(insn)
            && self.matches_function(insn.t)
            && self.matches_module(insn.pc)
    }

    pub(super) fn matches_function(&self, t: u64) -> bool {
        let Some(funcs) = &self.funcs else {
            return true;
        };
        self.functions
            .function_at(t)
            .is_some_and(|func| funcs.contains(&func))
    }

    pub(super) fn matches_module(&self, pc: u64) -> bool {
        let Some(query) = &self.filter.module else {
            return true;
        };
        module_for_pc(self.modules, pc).is_some_and(|module| module_matches(module, query))
    }
}

#[derive(Default)]
pub(super) struct FunctionAnalysis {
    function_by_time: HashMap<u64, u64>,
    calls_by_function: HashMap<u64, u64>,
}

pub(super) struct FunctionFrame {
    pub(super) entry: u64,
    pub(super) return_pc: Option<u64>,
}

#[derive(Clone)]
pub(super) struct CallFrame {
    pub(super) entry: u64,
    pub(super) caller: u64,
    pub(super) callsite: u64,
    pub(super) return_pc: Option<u64>,
    pub(super) t_enter: u64,
    pub(super) args: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub(super) struct CallInstance {
    pub(super) entry: u64,
    pub(super) caller: u64,
    pub(super) callsite: u64,
    pub(super) t_enter: u64,
    pub(super) t_exit: Option<u64>,
    pub(super) args: BTreeMap<String, u64>,
    pub(super) ret: Option<u64>,
    pub(super) changed_mem: u64,
}

pub(super) struct FunctionSummary {
    pub(super) entry: u64,
    pub(super) insns: u64,
    pub(super) calls_in_window: u64,
    pub(super) mem_reads: u64,
    pub(super) mem_writes: u64,
    pub(super) mnemonics: HashMap<String, u64>,
    pub(super) registers: HashMap<String, u64>,
}

impl FunctionSummary {
    pub(super) fn new(entry: u64) -> Self {
        Self {
            entry,
            insns: 0,
            calls_in_window: 0,
            mem_reads: 0,
            mem_writes: 0,
            mnemonics: HashMap::new(),
            registers: HashMap::new(),
        }
    }
}

pub(super) enum BufferQuery {
    Exact {
        kind: &'static str,
        pattern: Vec<u8>,
        text: Option<String>,
    },
    Strings {
        min_len: usize,
    },
}

pub(super) struct BufferMatch {
    pub(super) kind: &'static str,
    pub(super) start: u64,
    pub(super) bytes: Vec<u8>,
    pub(super) text: Option<String>,
}

pub(super) struct TrackBufferTarget {
    pub(super) description: String,
    pub(super) kind: &'static str,
    pub(super) start_t: u64,
    pub(super) addr: u64,
    pub(super) size: usize,
    pub(super) initial: Vec<Option<u8>>,
}

pub(super) struct TrackBufferStage {
    pub(super) start_t: u64,
    pub(super) end_t: u64,
    pub(super) writer_pc: Option<u64>,
    pub(super) state: Vec<Option<u8>>,
}

impl BufferQuery {
    pub(super) fn new(
        hex: Option<&str>,
        string: Option<&str>,
        min_len: usize,
    ) -> Result<Self, AnalysisError> {
        match (hex, string) {
            (Some(_), Some(_)) => Err(AnalysisError::InvalidArgument(
                "use only one of --hex or --string".to_string(),
            )),
            (Some(hex), None) => {
                let pattern = parse_hex_bytes(hex)?;
                if pattern.is_empty() {
                    return Err(AnalysisError::InvalidArgument(
                        "hex pattern must not be empty".to_string(),
                    ));
                }
                Ok(Self::Exact {
                    kind: "hex",
                    pattern,
                    text: None,
                })
            }
            (None, Some(string)) => {
                let pattern = string.as_bytes().to_vec();
                if pattern.is_empty() {
                    return Err(AnalysisError::InvalidArgument(
                        "string pattern must not be empty".to_string(),
                    ));
                }
                Ok(Self::Exact {
                    kind: "string",
                    pattern,
                    text: Some(string.to_string()),
                })
            }
            (None, None) => {
                if min_len == 0 {
                    return Err(AnalysisError::InvalidArgument(
                        "min-len must be greater than 0".to_string(),
                    ));
                }
                Ok(Self::Strings { min_len })
            }
        }
    }

    pub(super) fn describe(&self) -> String {
        match self {
            Self::Exact {
                kind: "hex",
                pattern,
                ..
            } => format!("mode=hex\thex={}", format_hex_bytes(pattern)),
            Self::Exact {
                kind: "string",
                text,
                ..
            } => format!(
                "mode=string\tstring={}",
                text.as_deref().unwrap_or_default().escape_debug()
            ),
            Self::Exact { kind, pattern, .. } => {
                format!("mode={kind}\thex={}", format_hex_bytes(pattern))
            }
            Self::Strings { min_len } => format!("mode=strings\tmin_len={min_len}"),
        }
    }

    pub(super) fn find_in_memory(&self, memory: &BTreeMap<u64, u8>) -> Vec<BufferMatch> {
        match self {
            Self::Exact {
                kind,
                pattern,
                text,
            } => find_bytes_in_memory(memory, pattern)
                .into_iter()
                .map(|start| BufferMatch {
                    kind,
                    start,
                    bytes: pattern.clone(),
                    text: text.clone(),
                })
                .collect(),
            Self::Strings { min_len } => find_string_buffers_in_memory(memory, *min_len)
                .into_iter()
                .map(|(start, bytes)| BufferMatch {
                    kind: "string",
                    start,
                    text: Some(String::from_utf8_lossy(&bytes).into_owned()),
                    bytes,
                })
                .collect(),
        }
    }
}

impl FunctionAnalysis {
    pub(super) fn build(trace: &Trace) -> Self {
        let mut function_by_time = HashMap::new();
        let mut calls_by_function = HashMap::new();
        let mut stack = Vec::<FunctionFrame>::new();
        if let Some(first) = trace.instructions.first() {
            stack.push(FunctionFrame {
                entry: first.pc,
                return_pc: None,
            });
            calls_by_function.insert(first.pc, 1);
        }

        for insn in &trace.instructions {
            while stack.len() > 1
                && stack
                    .last()
                    .and_then(|frame| frame.return_pc)
                    .is_some_and(|return_pc| return_pc == insn.pc)
            {
                stack.pop();
            }

            let current_func = stack.last().map_or(insn.pc, |frame| frame.entry);
            function_by_time.insert(insn.t, current_func);

            if is_direct_call_instruction(insn) {
                if let Some(target) = direct_branch_target(&insn.operands) {
                    *calls_by_function.entry(target).or_default() += 1;
                    stack.push(FunctionFrame {
                        entry: target,
                        return_pc: Some(instruction_fallthrough(insn)),
                    });
                }
            } else if is_return_instruction(insn) && stack.len() > 1 {
                stack.pop();
            }
        }

        Self {
            function_by_time,
            calls_by_function,
        }
    }

    pub(super) fn function_at(&self, t: u64) -> Option<u64> {
        self.function_by_time.get(&t).copied()
    }

    pub(super) fn calls(&self, func: u64) -> u64 {
        self.calls_by_function.get(&func).copied().unwrap_or(0)
    }
}
