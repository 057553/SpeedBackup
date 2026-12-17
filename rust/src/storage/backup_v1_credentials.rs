//! Detect credential transitions for the archive's UID without counting
//! unrelated ABI aliases or suppressing any other kernel trace consumer.
use super::*;

const SYS_BPF: i64 = 280;
const MAP_CREATE: i32 = 0;
const MAP_LOOKUP: i32 = 1;
const PROG_LOAD: i32 = 5;
const PERF_SET_BPF: c_ulong = 0x4004_2408;
const LDDW: u8 = 0x18;
const LOAD_WORD: u8 = 0x61;
const EXIT: u8 = 0x95;
const MAP_FD: u8 = 1;
const MOV_IMM: u8 = 0xb7;
const MOV_REG: u8 = 0xbf;
const ST_WORD: u8 = 0x62;
const ADD_IMM: u8 = 0x07;
const EQ_IMM: u8 = 0x15;
const CALL: u8 = 0x85;
const XADD_U64: u8 = 0xdb;
const LSHIFT: u8 = 0x67;
const RSHIFT: u8 = 0x77;

#[repr(C)]
struct Insn {
    op: u8,
    regs: u8,
    off: i16,
    val: i32,
}

fn insn(op: u8, dst: u8, src: u8, off: i16, val: i32) -> Insn {
    Insn {
        op,
        regs: dst | (src << 4),
        off,
        val,
    }
}

#[repr(C)]
struct MapCreate {
    kind: u32,
    key_size: u32,
    value_size: u32,
    entries: u32,
    flags: u32,
}

#[repr(C)]
struct MapLookup {
    fd: u32,
    pad: u32,
    key: u64,
    value: u64,
}

#[repr(C)]
struct ProgramLoad {
    kind: u32,
    count: u32,
    code: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log: u64,
    version: u32,
    flags: u32,
}

fn bpf<T>(op: i32, attr: &T) -> io::Result<i32> {
    let r = unsafe { syscall(SYS_BPF, op, attr, std::mem::size_of::<T>()) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

pub(super) struct CredentialEvents(File);

impl CredentialEvents {
    pub(super) fn new() -> io::Result<Self> {
        let attr = MapCreate {
            kind: 2,
            key_size: 4,
            value_size: 8,
            entries: 1,
            flags: 0,
        };
        let fd = bpf(MAP_CREATE, &attr)?;
        Ok(Self(unsafe { File::from_raw_fd(fd) }))
    }

    pub(super) fn count(&self) -> io::Result<u64> {
        let key = 0u32;
        let mut value = 0u64;
        let attr = MapLookup {
            fd: self.0.as_raw_fd() as u32,
            pad: 0,
            key: std::ptr::addr_of!(key) as u64,
            value: std::ptr::addr_of_mut!(value) as u64,
        };
        bpf(MAP_LOOKUP, &attr)?;
        Ok(value)
    }

    pub(super) fn attach(&self, perf: &File, uid: i32, exit: bool) -> io::Result<()> {
        // Filter ABI aliases in the program too. The ordinary perf filter runs
        // after the shared tracepoint program on this generation of kernels.
        let mut code = vec![insn(LOAD_WORD, 0, 1, 8, 0)];
        for (index, &nr) in super::CREDENTIAL_SYSCALLS.iter().enumerate() {
            let next = super::CREDENTIAL_SYSCALLS.len() - index;
            code.push(insn(EQ_IMM, 0, 0, next as i16 + 1, nr));
        }
        code.extend([insn(MOV_IMM, 0, 0, 0, 1), insn(EXIT, 0, 0, 0, 0)]);
        if exit {
            // At exit, the real UID has taken effect even if the syscall
            // entered before registration. The task cannot run userspace first.
            code.extend([
                insn(CALL, 0, 0, 0, 15), // bpf_get_current_uid_gid()
                insn(LSHIFT, 0, 0, 0, 32),
                insn(RSHIFT, 0, 0, 0, 32),
                insn(EQ_IMM, 0, 0, 2, uid),
            ]);
        } else {
            // Inspect only the UID slots. Extra slots in shorter syscalls
            // can cause a conservative invalidation but never hide a change.
            for (index, offset) in [16, 24, 32].into_iter().enumerate() {
                code.push(insn(LOAD_WORD, 0, 1, offset, 0));
                code.push(insn(EQ_IMM, 0, 0, (6 - index * 2) as i16, uid));
            }
        }
        code.extend([
            insn(MOV_IMM, 0, 0, 0, 1),
            insn(EXIT, 0, 0, 0, 0),
            insn(ST_WORD, 10, 0, -4, 0),
            insn(LDDW, 1, MAP_FD, 0, self.0.as_raw_fd()),
            insn(0, 0, 0, 0, 0),
            insn(MOV_REG, 2, 10, 0, 0),
            insn(ADD_IMM, 2, 0, 0, -4),
            insn(CALL, 0, 0, 0, 1), // bpf_map_lookup_elem()
            insn(EQ_IMM, 0, 0, 2, 0),
            insn(MOV_IMM, 1, 0, 0, 1),
            insn(XADD_U64, 0, 1, 0, 0),
            insn(MOV_IMM, 0, 0, 0, 1),
            insn(EXIT, 0, 0, 0, 0),
        ]);
        let attr = ProgramLoad {
            kind: 5, // BPF_PROG_TYPE_TRACEPOINT
            count: code.len() as u32,
            code: code.as_ptr() as u64,
            license: c"GPL".as_ptr() as u64,
            log_level: 0,
            log_size: 0,
            log: 0,
            version: 0,
            flags: 0,
        };
        let fd = unsafe { File::from_raw_fd(bpf(PROG_LOAD, &attr)?) };
        if unsafe {
            ioctl(
                perf.as_raw_fd(),
                PERF_SET_BPF,
                fd.as_raw_fd() as usize as *mut c_void,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
