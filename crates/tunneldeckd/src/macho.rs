//! The libraries a Mach-O program or library loads, read from its load
//! commands (what `otool -L` shows, without needing the developer tools).

const FAT: u32 = 0xcafe_babe;
const FAT_64: u32 = 0xcafe_babf;
const MH_64: u32 = 0xfeed_facf;
const MH_32: u32 = 0xfeed_face;

const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_RPATH: u32 = 0x8000_001c;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Image {
    /// As written: absolute, or relative to `@rpath`, `@loader_path` or
    /// `@executable_path`.
    pub dylibs: Vec<String>,
    pub rpaths: Vec<String>,
}

fn u32_at(b: &[u8], at: usize, big: bool) -> Option<u32> {
    let bytes: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let bytes: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

pub fn parse(bytes: &[u8]) -> Result<Image, &'static str> {
    let mut image = Image::default();
    match u32_at(bytes, 0, true).ok_or("too short")? {
        magic @ (FAT | FAT_64) => {
            let count = u32_at(bytes, 4, true).ok_or("truncated")? as usize;
            if count == 0 || count > 16 {
                return Err("odd number of architectures");
            }
            let entry = if magic == FAT { 20 } else { 32 };
            for i in 0..count {
                let at = 8 + i * entry;
                let (offset, size) = if magic == FAT {
                    (u32_at(bytes, at + 8, true).map(u64::from), u32_at(bytes, at + 12, true).map(u64::from))
                } else {
                    (u64_at(bytes, at + 8), u64_at(bytes, at + 16))
                };
                let (offset, size) = (offset.ok_or("truncated")? as usize, size.ok_or("truncated")? as usize);
                let slice = bytes.get(offset..offset.checked_add(size).ok_or("bad size")?).ok_or("truncated")?;
                thin(slice, &mut image)?;
            }
        }
        _ => thin(bytes, &mut image)?,
    }
    Ok(image)
}

fn thin(b: &[u8], image: &mut Image) -> Result<(), &'static str> {
    let header = match u32_at(b, 0, false).ok_or("too short")? {
        MH_64 => 32,
        MH_32 => 28,
        _ => return Err("not a Mach-O file"),
    };
    let ncmds = u32_at(b, 16, false).ok_or("truncated")?;
    if ncmds > 4096 {
        return Err("too many load commands");
    }
    let mut at = header;
    for _ in 0..ncmds {
        let cmd = u32_at(b, at, false).ok_or("truncated")?;
        let size = u32_at(b, at + 4, false).ok_or("truncated")? as usize;
        if size < 8 {
            return Err("bad load command");
        }
        let command = b.get(at..at.checked_add(size).ok_or("bad size")?).ok_or("truncated")?;
        let name = || -> Result<String, &'static str> {
            let offset = u32_at(command, 8, false).ok_or("truncated")? as usize;
            let raw = command.get(offset..).ok_or("bad name")?;
            let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            String::from_utf8(raw[..end].to_vec()).map_err(|_| "a name is not UTF-8")
        };
        match cmd {
            LC_LOAD_DYLIB | LC_LAZY_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB => {
                let n = name()?;
                if !image.dylibs.contains(&n) {
                    image.dylibs.push(n);
                }
            }
            LC_RPATH => {
                let n = name()?;
                if !image.rpaths.contains(&n) {
                    image.rpaths.push(n);
                }
            }
            _ => {}
        }
        at += size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn reads_a_system_program() {
        let image = parse(&std::fs::read("/bin/ls").unwrap()).unwrap();
        assert!(image.dylibs.iter().any(|d| d == "/usr/lib/libSystem.B.dylib"), "{image:?}");
    }

    #[test]
    fn survives_garbage() {
        assert!(parse(b"").is_err());
        assert!(parse(b"\xca\xfe\xba\xbe\0\0\0\x01").is_err());
        assert!(parse(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).is_err());
        // a load command claiming to run past the end
        let mut b = vec![0xcf, 0xfa, 0xed, 0xfe];
        b.extend([0; 12]);
        b.extend(1u32.to_le_bytes());
        b.extend([0; 12]);
        b.extend(LC_LOAD_DYLIB.to_le_bytes());
        b.extend(400u32.to_le_bytes());
        assert!(parse(&b).is_err());
        for len in 0..b.len() {
            let _ = parse(&b[..len]);
        }
    }

    #[test]
    fn reads_dylib_and_rpath_commands() {
        let mut cmds = Vec::new();
        for (cmd, name) in [(LC_LOAD_DYLIB, "/opt/x/libx.dylib"), (LC_RPATH, "@loader_path/../lib")] {
            let mut c = cmd.to_le_bytes().to_vec();
            let size = (12 + name.len() + 1).next_multiple_of(8);
            c.extend((size as u32).to_le_bytes());
            c.extend(12u32.to_le_bytes());
            c.extend(name.as_bytes());
            c.resize(size, 0);
            cmds.push(c);
        }
        let mut b = MH_64.to_le_bytes().to_vec();
        b.extend([0; 12]);
        b.extend(2u32.to_le_bytes());
        b.extend([0; 12]);
        for c in cmds {
            b.extend(c);
        }
        let image = parse(&b).unwrap();
        assert_eq!(image.dylibs, ["/opt/x/libx.dylib"]);
        assert_eq!(image.rpaths, ["@loader_path/../lib"]);
    }
}
