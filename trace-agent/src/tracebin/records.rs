// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use super::*;

#[derive(Debug)]
pub(super) struct FileHeader {
    pub(super) major: u16,
    pub(super) minor: u16,
    pub(super) arch: u16,
    pub(super) abi: u16,
    pub(super) pointer_width: u16,
    pub(super) endian: u32,
    pub(super) max_instruction_size: u8,
    pub(super) _reserved: u8,
    pub(super) header_size: u32,
    pub(super) record_header_size: u32,
    pub(super) register_schema: u32,
    pub(super) flags: u64,
    pub(super) snapshot_interval: u64,
}

#[derive(Debug)]
pub(super) struct Record {
    pub(super) header: RecordHeader,
    pub(super) payload: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct RecordHeader {
    pub(super) record_type: u16,
    pub(super) _flags: u16,
    pub(super) header_size: u32,
    pub(super) payload_size: u32,
    pub(super) tid_low32: u32,
    pub(super) seq: u64,
}

#[derive(Debug)]
pub(super) struct InstructionBlock {
    pub(super) insn_seq: u64,
    pub(super) pc: u64,
    pub(super) disasm: String,
    pub(super) regs: Vec<RegDeltaDisplay>,
    pub(super) memory: Vec<MemoryDisplay>,
}

#[derive(Debug)]
pub(super) struct RegDeltaDisplay {
    pub(super) name: String,
    pub(super) value: String,
}

pub(super) struct RawRegValue {
    pub(super) name: String,
    pub(super) value: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct MemoryDisplay {
    pub(super) kind: &'static str,
    pub(super) insn_seq: u64,
    pub(super) inst_pc: u64,
    pub(super) access_addr: u64,
    pub(super) bytes: Vec<u8>,
    pub(super) size: u16,
    pub(super) value_len: u16,
    pub(super) flags: u32,
    pub(super) access_index: u32,
}

pub(super) struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    pub(super) fn read_file_header(&mut self) -> Result<FileHeader, TracebinError> {
        self.require(FILE_HEADER_SIZE)?;
        if &self.data[0..8] != MAGIC {
            return Err(TracebinError::InvalidFormat("bad magic".to_string()));
        }

        self.offset = 8;
        let header = FileHeader {
            major: self.read_u16()?,
            minor: self.read_u16()?,
            arch: self.read_u16()?,
            abi: self.read_u16()?,
            pointer_width: self.read_u8()? as u16,
            endian: self.read_u8()? as u32,
            max_instruction_size: self.read_u8()?,
            _reserved: self.read_u8()?,
            header_size: self.read_u32()?,
            record_header_size: self.read_u32()?,
            register_schema: self.read_u32()?,
            flags: self.read_u64()?,
            snapshot_interval: self.read_u64()?,
        };
        let _reserved0 = self.read_u64()?;
        let _reserved1 = self.read_u64()?;

        if header.major != 2 {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported format version {}.{} (expected 2.x)",
                header.major, header.minor
            )));
        }
        if header.header_size as usize != FILE_HEADER_SIZE {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported file header size {}",
                header.header_size
            )));
        }
        if header.record_header_size as usize != RECORD_HEADER_SIZE {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported record header size {}",
                header.record_header_size
            )));
        }
        if !matches!(header.arch, ARCH_AARCH64 | ARCH_X86_64) {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported arch {}",
                header.arch
            )));
        }
        if header.register_schema != 1 {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported register schema {}",
                header.register_schema
            )));
        }
        if header.pointer_width != 8 || header.endian != 1 {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported address size/endian: {}/{}",
                header.pointer_width, header.endian
            )));
        }
        let expected_abi = match header.arch {
            ARCH_AARCH64 => ABI_AAPCS64,
            ARCH_X86_64 => ABI_SYSV_AMD64,
            _ => unreachable!(),
        };
        if header.abi != expected_abi {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported ABI {} for arch {}",
                header.abi, header.arch
            )));
        }
        let expected_max_instruction_size = match header.arch {
            ARCH_AARCH64 => 4,
            ARCH_X86_64 => 15,
            _ => unreachable!(),
        };
        if header.max_instruction_size != expected_max_instruction_size {
            return Err(TracebinError::InvalidFormat(format!(
                "bad max instruction size {} for arch {}",
                header.max_instruction_size, header.arch
            )));
        }

        Ok(header)
    }

    pub(super) fn read_record(&mut self) -> Result<Record, TracebinError> {
        self.require(RECORD_HEADER_SIZE)?;
        let header = RecordHeader {
            record_type: self.read_u16()?,
            _flags: self.read_u16()?,
            header_size: self.read_u32()?,
            payload_size: self.read_u32()?,
            tid_low32: self.read_u32()?,
            seq: self.read_u64()?,
        };

        if header.header_size as usize != RECORD_HEADER_SIZE {
            return Err(TracebinError::InvalidFormat(format!(
                "unsupported record header size {} at seq {}",
                header.header_size, header.seq
            )));
        }

        let payload_size = header.payload_size as usize;
        self.require(payload_size)?;
        let payload = self.data[self.offset..self.offset + payload_size].to_vec();
        self.offset += payload_size;
        Ok(Record { header, payload })
    }

    pub(super) fn require(&self, size: usize) -> Result<(), TracebinError> {
        if self.offset + size > self.data.len() {
            return Err(TracebinError::InvalidFormat(format!(
                "unexpected EOF at offset {}, need {} bytes",
                self.offset, size
            )));
        }
        Ok(())
    }

    pub(super) fn read_u16(&mut self) -> Result<u16, TracebinError> {
        self.require(2)?;
        let value = u16::from_le_bytes([self.data[self.offset], self.data[self.offset + 1]]);
        self.offset += 2;
        Ok(value)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, TracebinError> {
        self.require(1)?;
        let value = self.data[self.offset];
        self.offset += 1;
        Ok(value)
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, TracebinError> {
        self.require(4)?;
        let value = u32::from_le_bytes(self.data[self.offset..self.offset + 4].try_into().unwrap());
        self.offset += 4;
        Ok(value)
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, TracebinError> {
        self.require(8)?;
        let value = u64::from_le_bytes(self.data[self.offset..self.offset + 8].try_into().unwrap());
        self.offset += 8;
        Ok(value)
    }
}
