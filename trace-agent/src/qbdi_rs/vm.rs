// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::ptr;

use super::error::QbdiError;
use super::ffi::{self, RWord, VMInstanceRef};

#[derive(Debug)]
pub struct Vm {
    raw: VMInstanceRef,
}

impl Vm {
    pub fn new() -> Result<Self, QbdiError> {
        let mut raw = ptr::null_mut();

        unsafe {
            ffi::qbdi_initVM(&mut raw, ptr::null(), ptr::null(), ffi::DEFAULT_OPTIONS);
        }

        if raw.is_null() {
            return Err(QbdiError::NullVm);
        }

        Ok(Self { raw })
    }

    pub fn add_instrumented_range(&mut self, start: RWord, end: RWord) -> Result<(), QbdiError> {
        if start >= end {
            return Err(QbdiError::InvalidRange { start, end });
        }

        unsafe {
            ffi::qbdi_addInstrumentedRange(self.raw, start, end);
        }

        Ok(())
    }

    pub fn add_instrumented_module_from_addr(&mut self, addr: RWord) -> bool {
        unsafe { ffi::qbdi_addInstrumentedModuleFromAddr(self.raw, addr) }
    }

    pub fn instrument_all_executable_maps(&mut self) -> bool {
        unsafe { ffi::qbdi_instrumentAllExecutableMaps(self.raw) }
    }

    pub fn remove_all_instrumented_ranges(&mut self) {
        unsafe {
            ffi::qbdi_removeAllInstrumentedRanges(self.raw);
        }
    }

    pub fn run(&mut self, start: RWord, stop: RWord) -> bool {
        unsafe { ffi::qbdi_run(self.raw, start, stop) }
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                ffi::qbdi_terminateVM(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}
