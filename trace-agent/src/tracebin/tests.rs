// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use super::*;

fn record(record_type: u16, payload: Vec<u8>) -> Record {
    Record {
        header: RecordHeader {
            record_type,
            _flags: 0,
            header_size: RECORD_HEADER_SIZE as u32,
            payload_size: payload.len() as u32,
            tid_low32: 7,
            seq: 1,
        },
        payload,
    }
}

fn x86_instruction(bytes: &[u8], flags: u32) -> TraceInstruction {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u64.to_le_bytes());
    payload.extend_from_slice(&0x401000u64.to_le_bytes());
    payload.push(bytes.len() as u8);
    payload.push(bytes.len() as u8);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(bytes);
    payload.resize(48, 0);
    parse_trace_instruction(
        &Disassembler::new(ARCH_X86_64).unwrap(),
        &record(RECORD_INSN_EXEC, payload),
    )
    .unwrap()
}

fn push_reg_entry(payload: &mut Vec<u8>, id: u16, class: u8, value: &[u8]) {
    payload.extend_from_slice(&id.to_le_bytes());
    payload.push(class);
    payload.push(value.len() as u8);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(value);
    payload.resize(payload.len() + (align8(value.len()) - value.len()), 0);
}

fn v2_header(major: u16) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&major.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&ARCH_X86_64.to_le_bytes());
    data.extend_from_slice(&ABI_SYSV_AMD64.to_le_bytes());
    data.extend_from_slice(&[8, 1, 15, 0]);
    data.extend_from_slice(&(FILE_HEADER_SIZE as u32).to_le_bytes());
    data.extend_from_slice(&(RECORD_HEADER_SIZE as u32).to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&64u64.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(data.len(), FILE_HEADER_SIZE);
    data
}

#[test]
fn decodes_x86_instruction_lengths_through_architectural_maximum() {
    let cases: &[(&[u8], &str)] = &[
        (&[0x90], "nop"),
        (&[0x31, 0xc0], "xor"),
        (&[0xe8, 0, 0, 0, 0], "call"),
        (&[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8], "movabs"),
        (
            &[
                0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                0x90,
            ],
            "nop",
        ),
    ];
    for (bytes, mnemonic) in cases {
        let instruction = x86_instruction(bytes, INSN_FLAG_ENCODING_COMPLETE);
        assert_eq!(instruction.size as usize, bytes.len());
        assert_eq!(&instruction.mnemonic, mnemonic);
    }
}

#[test]
fn rejects_x86_instruction_larger_than_fifteen_bytes() {
    let disassembler = Disassembler::new(ARCH_X86_64).unwrap();
    assert!(disassembler.validate_instruction_size(16, 16, 9).is_err());
}

#[test]
fn parses_snapshot_with_scalar_and_ymm_registers() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&11u64.to_le_bytes());
    payload.extend_from_slice(&3u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&3u32.to_le_bytes());
    push_reg_entry(&mut payload, 0, 1, &0x1234u64.to_le_bytes());
    push_reg_entry(&mut payload, 16, 1, &0x401000u64.to_le_bytes());
    push_reg_entry(&mut payload, 140, 2, &[0x5a; 32]);

    let snapshot =
        parse_register_snapshot(&record(RECORD_FULL_REG_SNAPSHOT, payload), ARCH_X86_64).unwrap();
    assert_eq!(snapshot.t, 11);
    assert_eq!(snapshot.pc, 0x401000);
    assert_eq!(snapshot.regs.len(), 2);
    assert_eq!(snapshot.regs[0].name, "rax");
}

#[test]
fn parses_full_width_memory_value() {
    let bytes: Vec<u8> = (0..16).collect();
    let mut payload = Vec::new();
    payload.extend_from_slice(&3u64.to_le_bytes());
    payload.extend_from_slice(&0x401020u64.to_le_bytes());
    payload.extend_from_slice(&0x500000u64.to_le_bytes());
    payload.extend_from_slice(&16u16.to_le_bytes());
    payload.extend_from_slice(&16u16.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&2u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&bytes);

    let event = parse_memory_event(&record(RECORD_MEM_WRITE, payload), MemoryKind::Write).unwrap();
    assert_eq!(event.value_len, 16);
    assert_eq!(event.bytes, bytes);
    assert_eq!(event.value, 0x0706050403020100);
}

#[test]
fn rejects_v1_file_header() {
    let data = v2_header(1);
    let error = Reader::new(&data).read_file_header().unwrap_err();
    assert!(error.to_string().contains("unsupported format version 1.0"));
}
