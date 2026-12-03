use std::ffi::CStr;

use tunneldeck_core::system::Process;

use crate::{Error, Result};

/// `PROC_PIDT_SHORTBSDINFO`, the variant readable for other users' processes.
const SHORT_BSD_INFO: libc::c_int = 13;

/// `struct proc_bsdshortinfo`
#[repr(C)]
#[derive(Default)]
struct ShortInfo {
    pid: u32,
    ppid: u32,
    pgid: u32,
    status: u32,
    comm: [u8; 16],
    flags: u32,
    uid: u32,
    gid: u32,
    ruid: u32,
    rgid: u32,
    svuid: u32,
    svgid: u32,
    rfu: u32,
}

/// Every process, by its short name (up to 15 characters).
pub fn processes() -> Result<Vec<Process>> {
    // SAFETY: a null buffer asks for the number of processes.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Err(Error::last_os("process list"));
    }
    let mut pids: Vec<libc::pid_t> = vec![0; count as usize + 64];
    let bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: `bytes` is the size of the buffer.
    let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    if count <= 0 {
        return Err(Error::last_os("process list"));
    }
    pids.truncate(count as usize);
    // a process may be gone by the time it is looked up
    Ok(pids.into_iter().filter_map(info).collect())
}

fn info(pid: libc::pid_t) -> Option<Process> {
    let mut info = ShortInfo::default();
    let size = size_of::<ShortInfo>() as libc::c_int;
    // SAFETY: `info` is a plain C struct of exactly `size` bytes.
    let written = unsafe { libc::proc_pidinfo(pid, SHORT_BSD_INFO, 0, (&raw mut info).cast(), size) };
    if written != size {
        return None;
    }
    let name = CStr::from_bytes_until_nul(&info.comm)
        .map_or_else(|_| String::from_utf8_lossy(&info.comm), CStr::to_string_lossy)
        .into_owned();
    Some(Process { pid: info.pid, ppid: info.ppid, name })
}

/// When a process started, in microseconds since the epoch: with the pid,
/// it tells a process from a later one that reused its number.
pub fn process_started(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a plain C struct of exactly `size` bytes.
    let written =
        unsafe { libc::proc_pidinfo(pid as libc::pid_t, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (written == size).then(|| info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

#[cfg(test)]
mod tests {
    #[test]
    fn knows_when_a_process_started() {
        let me = std::process::id();
        let started = super::process_started(me).unwrap();
        assert_eq!(super::process_started(me), Some(started));
        assert!(super::process_started(u32::MAX).is_none());
    }

    #[test]
    fn sees_itself_and_root_processes() {
        let all = super::processes().unwrap();
        let me = all.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert_eq!(me.ppid, std::os::unix::process::parent_id());
        assert!(all.iter().any(|p| p.pid == 1 && p.name == "launchd"));
    }
}
