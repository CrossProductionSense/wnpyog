use std::ffi::{c_char, c_void};

pub type RWord = usize;
pub type Options = u32;
pub type VMInstanceRef = *mut c_void;

pub const DEFAULT_OPTIONS: Options = 0;

#[link(name = "QBDI")]
unsafe extern "C" {
    pub fn qbdi_initVM(
        instance: *mut VMInstanceRef,
        cpu: *const c_char,
        mattrs: *const *const c_char,
        opts: Options,
    );
    pub fn qbdi_terminateVM(instance: VMInstanceRef);
    pub fn qbdi_addInstrumentedRange(instance: VMInstanceRef, start: RWord, end: RWord);
    pub fn qbdi_addInstrumentedModuleFromAddr(instance: VMInstanceRef, addr: RWord) -> bool;
    pub fn qbdi_instrumentAllExecutableMaps(instance: VMInstanceRef) -> bool;
    pub fn qbdi_removeAllInstrumentedRanges(instance: VMInstanceRef);
    pub fn qbdi_run(instance: VMInstanceRef, start: RWord, stop: RWord) -> bool;
}
