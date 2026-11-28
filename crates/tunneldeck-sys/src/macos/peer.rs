//! Who is on the other end of a Unix socket.

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsFd, AsRawFd};

use core_foundation::base::{CFRelease, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::string::{CFString, CFStringRef};

use crate::{Error, Result};

type OSStatus = i32;
type SecCodeRef = *const c_void;
type SecRequirementRef = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFStringRef;
    fn SecCodeCopyGuestWithAttributes(
        host: SecCodeRef,
        attributes: CFDictionaryRef,
        flags: u32,
        guest: *mut SecCodeRef,
    ) -> OSStatus;
    fn SecRequirementCreateWithString(text: CFStringRef, flags: u32, out: *mut SecRequirementRef) -> OSStatus;
    fn SecCodeCheckValidity(code: SecCodeRef, flags: u32, requirement: SecRequirementRef) -> OSStatus;
}

/// A Security object owned by us.
struct Owned(*const c_void);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: returned by a Create/Copy function and released once.
            unsafe { CFRelease(self.0) };
        }
    }
}

pub struct Peer {
    pub uid: u32,
    /// Identifies the process itself, unlike a pid, which can be reused
    /// between asking for it and looking it up.
    token: [u32; 8],
}

impl Peer {
    pub fn of(socket: impl AsFd) -> Result<Self> {
        let fd = socket.as_fd().as_raw_fd();
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: plain out parameters.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(Error::last_os("peer credentials"));
        }
        let mut token = [0u32; 8];
        let mut len = size_of_val(&token) as libc::socklen_t;
        // SAFETY: `len` is the size of `token`, the layout of audit_token_t.
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut len)
        };
        if rc != 0 {
            return Err(Error::last_os("peer token"));
        }
        if len as usize != size_of_val(&token) {
            let source = io::Error::from(io::ErrorKind::InvalidData);
            return Err(Error::Io { what: "peer token", source });
        }
        Ok(Self { uid, token })
    }

    /// Whether the process runs, with a still valid signature, one of the
    /// binaries with these code directory hashes.
    pub fn is_one_of(&self, cdhashes: &[String]) -> Result<bool> {
        let Some(requirement) = requirement(cdhashes) else { return Ok(false) };
        let failed = |what, status| Error::Other { what, reason: format!("OSStatus {status}") };

        let text = CFString::new(&requirement);
        let mut req = Owned(std::ptr::null());
        // SAFETY: valid string, and an out parameter we then own.
        let status = unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req.0) };
        if status != 0 {
            return Err(failed("code requirement", status));
        }

        let bytes: Vec<u8> = self.token.iter().flat_map(|w| w.to_ne_bytes()).collect();
        // SAFETY: a constant string exported by Security.framework.
        let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
        let attributes = CFDictionary::from_CFType_pairs(&[(key, CFData::from_buffer(&bytes))]);
        let mut code = Owned(std::ptr::null());
        // SAFETY: as above; a null host means the system's root of trust.
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(std::ptr::null(), attributes.as_concrete_TypeRef(), 0, &mut code.0)
        };
        if status != 0 {
            return Err(failed("peer code", status));
        }
        // SAFETY: both objects are alive.
        Ok(unsafe { SecCodeCheckValidity(code.0, 0, req.0) } == 0)
    }
}

/// `None` when there is nothing to match, or when any hash is malformed:
/// the text is compiled as a requirement, so it must hold hashes only.
fn requirement(cdhashes: &[String]) -> Option<String> {
    let valid = |h: &String| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit());
    if cdhashes.is_empty() || !cdhashes.iter().all(valid) {
        return None;
    }
    Some(cdhashes.iter().map(|h| format!("cdhash H\"{h}\"")).collect::<Vec<_>>().join(" or "))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    use super::*;

    fn own_cdhash() -> String {
        let exe = std::env::current_exe().unwrap();
        let out = Command::new("/usr/bin/codesign").arg("-dvvv").arg(exe).output().unwrap();
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        text.lines().find_map(|l| l.strip_prefix("CDHash=")).expect(&text).to_owned()
    }

    #[test]
    fn identifies_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = Peer::of(&a).unwrap();
        // SAFETY: no preconditions.
        assert_eq!(peer.uid, unsafe { libc::getuid() });
        let own = own_cdhash();
        let other = "0".repeat(40);
        assert!(peer.is_one_of(&[other.clone(), own.clone()]).unwrap());
        assert!(!peer.is_one_of(&[other]).unwrap());
        assert!(!peer.is_one_of(&[]).unwrap());
    }

    #[test]
    fn only_hashes_reach_the_requirement() {
        let good = "ab".repeat(20);
        assert_eq!(requirement(std::slice::from_ref(&good)), Some(format!("cdhash H\"{good}\"")));
        for bad in ["", "abc", "\" or anchor apple or cdhash H\"", &"g".repeat(40)] {
            assert_eq!(requirement(&[good.clone(), bad.to_owned()]), None, "{bad:?}");
        }
    }
}
