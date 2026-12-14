// free signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

#[derive(Debug)]
pub struct TraceIndex<'a> {
    memories: &'a [MemoryEvent],
    by_addr_page: HashMap<u64, Vec<usize>>,
    memory_page_queries: Cell<usize>,
    memory_event_hits: Cell<usize>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraceIndexStats {
    pub memory_page_queries: usize,
    pub memory_event_hits: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteStateKind {
    WriteObserved,
    ReadObserved,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ByteState {
    pub addr: u64,
    pub value: Option<u8>,
    pub kind: ByteStateKind,
    pub event_t: Option<u64>,
    pub event_pc: Option<u64>,
    pub event_id: Option<u32>,
}

pub struct ByteStateResolver<'a> {
    index: &'a TraceIndex<'a>,
}

impl<'a> TraceIndex<'a> {
    pub fn build(trace: &'a Trace) -> Self {
        let mut by_addr_page = HashMap::<u64, Vec<usize>>::new();
        for (idx, event) in trace.memories.iter().enumerate() {
            let start_page = event.addr >> 12;
            let end = event
                .addr
                .saturating_add(u64::from(event.size.saturating_sub(1)));
            let end_page = end >> 12;
            for page in start_page..=end_page {
                by_addr_page.entry(page).or_default().push(idx);
            }
        }
        Self {
            memories: &trace.memories,
            by_addr_page,
            memory_page_queries: Cell::new(0),
            memory_event_hits: Cell::new(0),
        }
    }

    pub fn memory_events_covering(&self, addr: u64, t: u64) -> Vec<(usize, &'a MemoryEvent)> {
        self.memory_page_queries
            .set(self.memory_page_queries.get() + 1);
        let mut events = self
            .by_addr_page
            .get(&(addr >> 12))
            .into_iter()
            .flatten()
            .filter_map(|&idx| {
                let event = &self.memories[idx];
                (event.t <= t && memory_covers(event.addr, event.size, addr))
                    .then_some((idx, event))
            })
            .collect::<Vec<_>>();
        self.memory_event_hits
            .set(self.memory_event_hits.get() + events.len());
        events.sort_by_key(|(_, event)| event.t);
        events
    }

    pub fn stats(&self) -> TraceIndexStats {
        TraceIndexStats {
            memory_page_queries: self.memory_page_queries.get(),
            memory_event_hits: self.memory_event_hits.get(),
        }
    }
}

impl<'a> ByteStateResolver<'a> {
    pub fn new(index: &'a TraceIndex<'a>) -> Self {
        Self { index }
    }

    pub fn resolve_range(
        &self,
        t: u64,
        addr: u64,
        size: usize,
        fallback: ReadMemoryFallback,
    ) -> Vec<ByteState> {
        (0..size)
            .map(|offset| self.resolve_byte(t, addr + offset as u64, fallback))
            .collect()
    }

    fn resolve_byte(&self, t: u64, addr: u64, fallback: ReadMemoryFallback) -> ByteState {
        let events = self.index.memory_events_covering(addr, t);
        let latest_write = events
            .iter()
            .rev()
            .find(|(_, event)| event.kind == MemoryKind::Write)
            .copied();
        if let Some((event_idx, event)) = latest_write {
            return byte_state_from_event(addr, event_idx, event, ByteStateKind::WriteObserved);
        }

        if fallback == ReadMemoryFallback::LastRead {
            if let Some((event_idx, event)) = events
                .iter()
                .rev()
                .find(|(_, event)| event.kind == MemoryKind::Read)
                .copied()
            {
                return byte_state_from_event(addr, event_idx, event, ByteStateKind::ReadObserved);
            }
        }

        ByteState {
            addr,
            value: None,
            kind: ByteStateKind::Unknown,
            event_t: None,
            event_pc: None,
            event_id: None,
        }
    }
}
