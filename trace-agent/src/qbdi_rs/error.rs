// free signals: https://194-242-56-10.sslip.io/m/gh
use std::fmt;

#[derive(Debug)]
pub enum QbdiError {
    NullVm,
    InvalidRange { start: usize, end: usize },
    CStringNul,
    LinkOrRuntimeUnavailable(String),
}

impl fmt::Display for QbdiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullVm => write!(f, "QBDI returned a null VM instance"),
            Self::InvalidRange { start, end } => {
                write!(
                    f,
                    "invalid instrumentation range: start={start:#x}, end={end:#x}"
                )
            }
            Self::CStringNul => write!(f, "string contains an interior NUL byte"),
            Self::LinkOrRuntimeUnavailable(message) => {
                write!(f, "QBDI link/runtime unavailable: {message}")
            }
        }
    }
}

impl std::error::Error for QbdiError {}

impl From<std::ffi::NulError> for QbdiError {
    fn from(_: std::ffi::NulError) -> Self {
        Self::CStringNul
    }
}
