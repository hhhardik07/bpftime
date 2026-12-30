// SPDX-License-Identifier: MIT
use super::{abi::*, task::PROCESS, EFAULT};
use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
#[cfg(target_os = "linux")]
use {super::linux, core::ptr::from_mut, core::sync::atomic::AtomicUsize};

type AtFork = extern "C" fn();
unsafe extern "C" {
    pub safe fn sysconf(name: i32) -> isize;
    pub safe fn getpid() -> i32;
    pub safe fn getpagesize() -> i32;
    pub safe fn atexit(func: AtFork) -> i32;
    pub(crate) safe fn pthread_atfork(prepare: AtFork, parent: AtFork, child: AtFork) -> i32;
    pub fn getenv(name: crate::Str) -> crate::Str;
    pub fn setenv(name: crate::Str, value: crate::Str, overwrite: i32) -> i32;
    pub fn unsetenv(name: crate::Str) -> i32;
    pub(crate) safe fn getuid() -> u32;
    pub(crate) safe fn getgid() -> u32;
    #[cfg(target_os = "linux")]
    pub(crate) safe fn getauxval(key: usize) -> usize;
}
#[cfg(target_os = "macos")]
unsafe extern "C" {
    pub safe fn kill(pid: i32, sig: i32) -> i32;
    pub safe fn getprogname() -> crate::Str;
    pub(super) safe fn pthread_cpu_number_np(cpu: &mut usize) -> i32;
    safe fn pthread_threadid_np(thread: usize, id: &mut u64) -> i32;
    safe fn clock_gettime(id: i32, ts: &mut [u64; 2]) -> i32;
    #[cfg_attr(target_arch = "x86_64", link_name = "stat$INODE64")]
    #[cfg_attr(not(target_arch = "x86_64"), link_name = "stat")]
    fn stat_path(path: crate::Str, st: &mut StatBuf) -> i32;
    #[cfg_attr(target_arch = "x86_64", link_name = "fstat$INODE64")]
    safe fn fstat(fd: i32, st: &mut StatBuf) -> i32;
    #[cfg_attr(target_arch = "x86_64", link_name = "lstat$INODE64")]
    fn lstat(path: crate::Str, st: &mut StatBuf) -> i32;
    static mach_task_self_: u32;
    fn mach_vm_read_overwrite(vm: u32, src: usize, len: usize, dst: usize, out: &mut usize) -> i32;
}
#[cfg(target_os = "linux")]
pub fn kill(pid: i32, sig: i32) -> i32 {
    linux::kill(pid, sig) as i32
}
// Consume each value before the next getenv. As in C, callers must keep
// the environment stable during startup/reload.
pub fn env<T>(key: &CStr, read: impl FnOnce(Option<&[u8]>) -> T) -> T {
    let ptr = unsafe { getenv(key.as_ptr()) };
    read((!ptr.is_null()).then(|| unsafe { CStr::from_ptr(ptr).to_bytes() }))
}

// Only cache identities when the child handler can invalidate them.
pub(crate) fn cached_id(slot: &AtomicU32, read: impl FnOnce() -> u32) -> u32 {
    return_if!(!PROCESS.fork_ready.load(Relaxed), read());
    let id = slot.load(Relaxed);
    return_if!(id != 0, id);
    let id = read();
    slot.store(id, Relaxed);
    id
}
pub fn local_pid() -> i32 {
    cached_id(&PROCESS.pid, || getpid() as u32) as i32
}
pub fn decode_stat(st: &StatBuf) -> [u64; 6] {
    STAT_FIELDS.map(|(o, n)| (st[o / 8] >> ((o % 8) * 8)) & (u64::MAX >> (64 - n * 8)))
}
#[cfg(target_os = "linux")]
pub use linux::stat_at as stat;
#[cfg(target_os = "macos")]
pub fn stat(fd: i32, path: &CStr, flags: i32) -> Result<[u64; 6], i32> {
    let mut raw = [0; STAT_WORDS];
    let rc = match (fd >= 0, flags & AT_SYMLINK_NOFOLLOW != 0) {
        (true, _) => fstat(fd, &mut raw),
        (false, false) => unsafe { stat_path(path.as_ptr(), &mut raw) },
        (false, true) => unsafe { lstat(path.as_ptr(), &mut raw) },
    };
    return_if!(rc != 0, Err(-super::host_errno()));
    Ok(decode_stat(&raw))
}

#[cfg(target_os = "linux")]
pub(super) fn thread_dead(tid: u32) -> bool {
    unsafe { crate::sys!(SYS_TGKILL, local_pid(), tid) == -(ESRCH as isize) }
}
#[cfg(target_os = "linux")]
pub fn single_threaded() -> bool {
    // procfs counts "." and ".." plus one directory per live thread.
    linux::stat(AT_FDCWD as i32, c"/proc/self/task").is_some_and(|st| st[2] == 3)
}
#[cfg(target_os = "linux")]
pub fn tid() -> u32 {
    linux::tid() as u32
}
#[cfg(target_os = "macos")]
pub fn tid() -> u32 {
    let mut id = 0;
    pthread_threadid_np(0, &mut id);
    id as u32
}

#[cfg(target_os = "linux")]
pub(crate) use linux::vm_io as transfer;
#[inline(always)]
pub(crate) unsafe fn probe_copy(pid: i32, dst: usize, src: usize, size: usize, write: bool) -> i64 {
    return_if!(dst == 0 || src == 0 || (write && pid != 0), -EFAULT);
    #[cfg(target_os = "macos")]
    let ok = {
        let mut out = 0;
        let rc = unsafe { mach_vm_read_overwrite(mach_task_self_, src, size, dst, &mut out) };
        rc == 0 && out == size
    };
    #[cfg(target_os = "linux")]
    let ok = {
        let (loc, rem) = if write { (src, dst) } else { (dst, src) };
        let target = if pid == 0 { local_pid() } else { pid };
        unsafe { transfer(target, &[[loc, size]], [rem, size], write) == size }
    };
    return_if!(ok, 0);
    -EFAULT
}

/// Fault-safe copy from `src` in the current process into an exclusively owned byte slice.
pub fn probe_read_into(dst: &mut [u8], src: usize) -> i64 {
    return_if!(dst.is_empty(), 0);
    // SAFETY: `dst` is exclusively borrowed and writable; kernel validates `src`.
    unsafe { probe_copy(0, dst.as_mut_ptr() as usize, src, dst.len(), false) }
}

/// Fault-safe, page-clamped C-string read from `src` into `buf`:
/// `Ok(Some(cstr))` on NUL, `Ok(None)` if `buf` filled without NUL, `Err(-EFAULT)` on fault.
pub fn probe_read_cstr_into(src: usize, buf: &mut [u8]) -> Result<Option<&CStr>, i32> {
    let (err, mut copied) = (-EFAULT as i32, 0);
    return_if!(src == 0 || buf.is_empty(), Err(err));
    while copied < buf.len() {
        let cur = src.checked_add(copied).ok_or(err)?;
        let end = copied + (buf.len() - copied).min(4096 - (cur & 4095));
        let chunk = &mut buf[copied..end];
        return_if!(probe_read_into(chunk, cur) != 0, Err(err));
        if let Some(nul) = chunk.iter().position(|&byte| byte == 0) {
            return Ok(CStr::from_bytes_with_nul(&buf[..copied + nul + 1]).ok());
        }
        copied = end;
    }
    Ok(None)
}

// Linux vDSO functions [clock_gettime, getcpu] return negative errors directly.
#[cfg(target_os = "linux")]
pub(crate) static VDSO: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
#[cfg(target_os = "linux")]
pub fn cpu() -> (i32, u32) {
    let (mut cpu_id, mut node) = (0u32, 0u32);
    type GetCpu = unsafe extern "C" fn(&mut u32, &mut u32, usize) -> i32;
    // SAFETY: `VDSO[1]` was populated at startup from the kernel vDSO `__vdso_getcpu`.
    let rc = match VDSO[1].load(Relaxed) {
        0 => unsafe { crate::sys!(SYS_GETCPU, from_mut(&mut cpu_id), from_mut(&mut node)) as i32 },
        entry => unsafe { core::mem::transmute::<usize, GetCpu>(entry)(&mut cpu_id, &mut node, 0) },
    };
    return_if!(rc != 0, (-1, 0));
    (cpu_id as i32, node)
}
pub fn clock(id: i32) -> Option<u64> {
    let mut ts = [0; 2];
    #[cfg(target_os = "linux")]
    type GetTime = unsafe extern "C" fn(i32, &mut [u64; 2]) -> i32;
    #[cfg(target_os = "linux")]
    // SAFETY: `VDSO[0]` was populated at startup from `__vdso_clock_gettime`.
    let rc = match VDSO[0].load(Relaxed) {
        0 => unsafe { crate::sys!(SYS_CLOCK_GETTIME, id, ts.as_mut_ptr()) as i32 },
        entry => unsafe { core::mem::transmute::<usize, GetTime>(entry)(id, &mut ts) },
    };
    #[cfg(target_os = "macos")]
    let rc = clock_gettime(id, &mut ts);
    (rc == 0).then(|| ts[0].wrapping_mul(1_000_000_000).wrapping_add(ts[1]))
}

pub use super::abi::CLOCK_MONOTONIC as MONOTONIC;
pub(crate) fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}
pub fn seed(extra: u64) -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    const STEP: u64 = 0x9E3779B97F4A7C15;
    #[cfg(target_arch = "x86_64")]
    let counter = unsafe { core::arch::x86_64::_rdtsc() };
    #[cfg(target_arch = "aarch64")]
    let counter = {
        let value: u64;
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) value) };
        value
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let counter = 0u64;
    let stack = core::ptr::from_ref(&counter) as u64;
    let ns = clock(MONOTONIC).unwrap_or(0);
    let out = mix(ns ^ mix(counter ^ extra) ^ mix(stack ^ SEQ.fetch_add(STEP, Relaxed)));
    return_if!(out == 0, STEP);
    out
}

/// Resolve the process executable basename without heap allocation.
#[cfg(target_os = "macos")]
pub(crate) fn process_comm(buf: &mut [u8; 256]) -> Option<usize> {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let mut ptr = PROCESS.comm.load(Acquire);
    if ptr.is_null() {
        ptr = getprogname().cast_mut();
        PROCESS.comm.store(ptr, Release);
    }
    let bytes = (!ptr.is_null()).then(|| unsafe { CStr::from_ptr(ptr) }.to_bytes())?;
    let take = bytes.len().min(buf.len());
    buf[..take].copy_from_slice(&bytes[..take]);
    Some(take)
}
#[cfg(target_os = "linux")]
static PATH: super::lock::Bss<[u8; 4097]> = super::lock::Bss::new([0; 4097]);
#[cfg(target_os = "linux")]
pub(crate) fn process_comm(buf: &mut [u8; 256]) -> Option<usize> {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let mut state = PROCESS.comm_len.load(Acquire);
    if state == 0
        && PROCESS
            .comm_len
            .compare_exchange(0, 1, Acquire, Acquire)
            .is_ok()
    {
        // Only the CAS winner writes PATH before publishing comm_len. Keep the
        // path off the stack: callbacks may run on a small guarded stack.
        let tmp = unsafe { &mut *PATH.0.get() };
        let len = linux::readlink_exe(tmp);
        state = if (1..4096).contains(&len) {
            let name = tmp[..len].rsplit(|&ch| ch == b'/').next().unwrap_or(&[]);
            let take = name.len().min(256);
            super::store_bytes(&PROCESS.comm[..take], Some(&name[..take]));
            take + 2
        } else {
            0
        };
        PROCESS.comm_len.store(state, Release);
    } else if state == 0 {
        state = PROCESS.comm_len.load(Acquire);
    }
    if state == 1 {
        let got = procfs::proc_reader(c"/proc/self/comm").map_or(0, |mut rd| rd(&mut buf[..31]));
        return (got != 0).then_some(buf[..got].strip_suffix(b"\n").unwrap_or(&buf[..got]).len());
    }
    let take = state.checked_sub(2)?.min(buf.len());
    super::Input::Shared(&PROCESS.comm[..take]).read(0, &mut buf[..take]);
    Some(take)
}

#[cfg(target_os = "linux")]
pub(crate) mod procfs {
    use super::*;
    use core::sync::atomic::Ordering::{Acquire, Release};

    pub(crate) fn proc_reader(path: &CStr) -> Option<impl FnMut(&mut [u8]) -> usize> {
        // Avoid libc cancellation points while holding an async slot.
        let file = linux::OwnedFd::open(path, O_NONBLOCK)?;
        Some(move |buf: &mut [u8]| file.read(buf))
    }
    pub(crate) fn proc_bytes<const N: usize>(path: &CStr) -> Option<impl Iterator<Item = u8>> {
        let (mut read, mut buf, mut pending) = (proc_reader(path)?, [0; N], 0..0);
        Some(core::iter::from_fn(move || {
            if pending.is_empty() {
                pending = 0..read(&mut buf);
            }
            buf.get(pending.next()?).copied()
        }))
    }
    // Zero means uninitialized and MAX caches a failed lookup, including under seccomp.
    pub fn cached(slot: &AtomicU64, read: impl FnOnce() -> Option<u64>) -> u64 {
        let old = slot.load(Acquire);
        return_if!(old != 0, old);
        let value = read().unwrap_or(u64::MAX);
        slot.store(value, Release);
        value
    }
    pub fn pid_namespace() -> u64 {
        cached(&PROCESS.ino, || {
            // Publish dev before ino so a failed lookup never overwrites a live device.
            let [dev, ino, ..] = linux::stat(AT_FDCWD as i32, c"/proc/self/ns/pid")?;
            return_if!(ino == 0 || ino == u64::MAX, None);
            PROCESS.dev.store(dev, Relaxed);
            Some(ino)
        })
    }

    #[test]
    fn failed_proc_open_preserves_errno() {
        let before = crate::sys::host_errno();
        assert!(proc_bytes::<16>(c"/proc/self/status/missing").is_none());
        assert_eq!(before, crate::sys::host_errno());
    }
}
