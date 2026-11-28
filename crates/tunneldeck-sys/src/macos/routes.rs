use std::ffi::CStr;

use tunneldeck_core::routes::RouteSnapshot;

use super::rtmsg;
use crate::{Error, Result};

/// The whole IPv4 routing table.
pub fn route_table() -> Result<RouteSnapshot> {
    let dump = dump()?;
    let routes = rtmsg::parse(&dump, iface_name)
        .map_err(|e| Error::Other { what: "routing table", reason: e.0.into() })?;
    Ok(RouteSnapshot::new(routes))
}

fn dump() -> Result<Vec<u8>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_DUMP, 0];
    // the table can grow between asking for its size and reading it
    for _ in 0..5 {
        let mut len = 0;
        // SAFETY: a null buffer asks for the size only.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0)
        };
        if rc != 0 {
            return Err(Error::last_os("routing table size"));
        }
        let mut buf = vec![0u8; len + len / 4 + 1024];
        len = buf.len();
        // SAFETY: `len` is the size of `buf`; the kernel updates it to what
        // it wrote.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0)
        };
        if rc == 0 {
            buf.truncate(len);
            return Ok(buf);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            break;
        }
    }
    Err(Error::last_os("routing table"))
}

fn iface_name(index: u16) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size if_indextoname requires, and is
    // NUL-terminated when the result is not null.
    unsafe {
        let name = libc::if_indextoname(index.into(), buf.as_mut_ptr());
        (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_live_table() {
        let table = route_table().unwrap();
        let loopback = table.lookup(std::net::Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(loopback.iface, "lo0");
    }
}
