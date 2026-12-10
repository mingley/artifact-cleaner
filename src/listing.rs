//! Directory listing backends for the usage scan.
//!
//! macOS uses `getattrlistbulk`, which returns names and attributes for many
//! directory entries per syscall instead of one `lstat` per entry. Every other
//! platform, and filesystems that reject the bulk call, use `read_dir` plus
//! `metadata`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Directory,
    Symlink,
}

pub struct RawEntry<'a> {
    pub name: &'a OsStr,
    pub kind: Kind,
    pub device: u64,
    pub inode: u64,
    pub links: u64,
    /// Allocated (or apparent) bytes; zero for directories.
    pub bytes: u64,
    pub modified: u64,
}

/// Lightweight entry for discovery and apparent-size measurement.
pub struct LightEntry<'a> {
    pub name: &'a OsStr,
    pub kind: Kind,
    /// Apparent file length (0 for directories and symlinks).
    pub apparent_bytes: u64,
}

pub struct Lister {
    apparent: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    portable_only: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    buffer: Vec<u8>,
}

impl Lister {
    pub fn new(apparent: bool, portable_only: bool) -> Self {
        Self {
            apparent,
            portable_only,
            buffer: Vec::new(),
        }
    }

    /// Calls `visit` for every entry of `path` and returns how many entries
    /// had to be skipped because their attributes could not be read.
    pub fn list(
        &mut self,
        path: &Path,
        visit: &mut dyn FnMut(RawEntry<'_>),
    ) -> io::Result<u64> {
        #[cfg(target_os = "macos")]
        if !self.portable_only {
            match bulk::list(path, self.apparent, &mut self.buffer, visit) {
                Ok(skipped) => return Ok(skipped),
                Err(bulk::Failure::Io(error)) => return Err(error),
                Err(bulk::Failure::Unsupported) => {}
            }
        }
        portable(path, self.apparent, visit)
    }

    /// Faster listing for discovery and size sums: requests only name, object
    /// type, and apparent file length (avoiding extra metadata fields).
    pub fn list_light(
        &mut self,
        path: &Path,
        visit: &mut dyn FnMut(LightEntry<'_>),
    ) -> io::Result<u64> {
        #[cfg(target_os = "macos")]
        if !self.portable_only {
            match bulk::list_light(path, &mut self.buffer, visit) {
                Ok(skipped) => return Ok(skipped),
                Err(bulk::Failure::Io(error)) => return Err(error),
                Err(bulk::Failure::Unsupported) => {}
            }
        }
        portable_light(path, visit)
    }
}

fn portable_light(path: &Path, visit: &mut dyn FnMut(LightEntry<'_>)) -> io::Result<u64> {
    let mut skipped = 0;
    for entry in fs::read_dir(path)? {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            skipped += 1;
            continue;
        };
        let kind = if file_type.is_symlink() {
            Kind::Symlink
        } else if file_type.is_dir() {
            Kind::Directory
        } else {
            Kind::File
        };
        let apparent_bytes = if kind == Kind::File {
            match entry.metadata() {
                Ok(metadata) => metadata.len(),
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            }
        } else {
            0
        };
        let name: OsString = entry.file_name();
        visit(LightEntry {
            name: &name,
            kind,
            apparent_bytes,
        });
    }
    Ok(skipped)
}

fn portable(path: &Path, apparent: bool, visit: &mut dyn FnMut(RawEntry<'_>)) -> io::Result<u64> {
    let mut skipped = 0;
    for entry in fs::read_dir(path)? {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            skipped += 1;
            continue;
        };
        let file_type = metadata.file_type();
        let kind = if file_type.is_symlink() {
            Kind::Symlink
        } else if file_type.is_dir() {
            Kind::Directory
        } else {
            Kind::File
        };
        let name: OsString = entry.file_name();
        visit(RawEntry {
            name: &name,
            kind,
            device: device_of(&metadata),
            inode: inode_of(&metadata),
            links: links_of(&metadata),
            bytes: match kind {
                Kind::Directory => directory_bytes(&metadata, apparent),
                _ => disk_bytes(&metadata, apparent),
            },
            modified: mtime_secs(&metadata),
        });
    }
    Ok(skipped)
}

#[cfg(unix)]
fn disk_bytes(metadata: &Metadata, apparent: bool) -> u64 {
    use std::os::unix::fs::MetadataExt;
    if apparent {
        metadata.len()
    } else {
        metadata.blocks().saturating_mul(512)
    }
}

#[cfg(not(unix))]
fn disk_bytes(metadata: &Metadata, _apparent: bool) -> u64 {
    metadata.len()
}

/// Directory entries have no meaningful apparent length, so only allocated
/// blocks are counted for them.
pub fn directory_bytes(metadata: &Metadata, apparent: bool) -> u64 {
    if apparent {
        0
    } else {
        disk_bytes(metadata, false)
    }
}

// Device numbers are 32-bit on macOS; masking keeps stat and getattrlist values comparable.
#[cfg(unix)]
pub fn device_of(metadata: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.dev() & 0xFFFF_FFFF
}

#[cfg(not(unix))]
pub fn device_of(_metadata: &Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn inode_of(metadata: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.ino()
}

#[cfg(not(unix))]
fn inode_of(_metadata: &Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn links_of(metadata: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink()
}

#[cfg(not(unix))]
fn links_of(_metadata: &Metadata) -> u64 {
    1
}

#[cfg(unix)]
fn mtime_secs(metadata: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.mtime().max(0) as u64
}

#[cfg(not(unix))]
fn mtime_secs(metadata: &Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(target_os = "macos")]
mod bulk {
    use super::{Kind, LightEntry, RawEntry};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const BUFFER_BYTES: usize = 256 * 1024;
    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const MAX_EINTR_RETRIES: u8 = 2;

    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_ERROR: u32 = 0x2000_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const VDIR: u32 = 2;
    const VLNK: u32 = 5;
    const EINTR: i32 = 4;
    const EINVAL: i32 = 22;
    const ENOTSUP: i32 = 45;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    extern "C" {
        fn getattrlistbulk(
            dirfd: i32,
            alist: *mut AttrList,
            buffer: *mut core::ffi::c_void,
            size: usize,
            options: u64,
        ) -> i32;
    }

    pub enum Failure {
        /// The filesystem does not implement the bulk call; use the portable path.
        Unsupported,
        Io(io::Error),
    }

    fn call_bulk(fd: i32, request: &mut AttrList, buffer: &mut [u8], started: bool) -> Result<i32, Failure> {
        let mut retries = 0u8;
        loop {
            // SAFETY: the descriptor is open for the call, `request` is a valid
            // attrlist, and the kernel writes at most `buffer.len()` bytes.
            let count = unsafe {
                getattrlistbulk(fd, request, buffer.as_mut_ptr().cast(), buffer.len(), 0)
            };
            if count >= 0 {
                return Ok(count);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(EINTR) if retries < MAX_EINTR_RETRIES => {
                    retries += 1;
                    continue;
                }
                Some(EINVAL | ENOTSUP) if !started => return Err(Failure::Unsupported),
                _ => return Err(Failure::Io(error)),
            }
        }
    }

    pub fn list(
        path: &Path,
        apparent: bool,
        buffer: &mut Vec<u8>,
        visit: &mut dyn FnMut(RawEntry<'_>),
    ) -> Result<u64, Failure> {
        let directory = File::open(path).map_err(Failure::Io)?;
        if buffer.len() < BUFFER_BYTES {
            buffer.resize(BUFFER_BYTES, 0);
        }
        let mut request = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_ERROR
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: 0,
            fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: 0,
        };
        let mut skipped = 0;
        let mut started = false;
        loop {
            let count = call_bulk(directory.as_raw_fd(), &mut request, buffer, started)?;
            if count == 0 {
                return Ok(skipped);
            }
            started = true;

            let mut offset = 0usize;
            for _ in 0..count {
                let Some(length) = read_u32(buffer, offset).map(|length| length as usize) else {
                    skipped += 1;
                    break;
                };
                let Some(record) = buffer.get(offset..offset + length) else {
                    skipped += 1;
                    break;
                };
                offset += length.max(4);
                match parse(record, apparent) {
                    Some(entry) => visit(entry),
                    None => skipped += 1,
                }
            }
        }
    }

    pub fn list_light(
        path: &Path,
        buffer: &mut Vec<u8>,
        visit: &mut dyn FnMut(LightEntry<'_>),
    ) -> Result<u64, Failure> {
        let directory = File::open(path).map_err(Failure::Io)?;
        if buffer.len() < BUFFER_BYTES {
            buffer.resize(BUFFER_BYTES, 0);
        }
        let mut request = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_ERROR
                | ATTR_CMN_NAME
                | ATTR_CMN_OBJTYPE,
            volattr: 0,
            dirattr: 0,
            fileattr: ATTR_FILE_DATALENGTH,
            forkattr: 0,
        };
        let mut skipped = 0;
        let mut started = false;
        loop {
            let count = call_bulk(directory.as_raw_fd(), &mut request, buffer, started)?;
            if count == 0 {
                return Ok(skipped);
            }
            started = true;

            let mut offset = 0usize;
            for _ in 0..count {
                let Some(length) = read_u32(buffer, offset).map(|length| length as usize) else {
                    skipped += 1;
                    break;
                };
                let Some(record) = buffer.get(offset..offset + length) else {
                    skipped += 1;
                    break;
                };
                offset += length.max(4);
                match parse_light(record) {
                    Some(entry) => visit(entry),
                    None => skipped += 1,
                }
            }
        }
    }

    fn parse_light(record: &[u8]) -> Option<LightEntry<'_>> {
        let mut reader = Reader {
            data: record,
            position: 4,
        };
        let common = reader.u32()?;
        let _volume = reader.u32()?;
        let _directory = reader.u32()?;
        let file = reader.u32()?;
        let _fork = reader.u32()?;
        if common & ATTR_CMN_ERROR != 0 && reader.u32()? != 0 {
            return None;
        }
        if common & ATTR_CMN_NAME == 0 || common & ATTR_CMN_OBJTYPE == 0 {
            return None;
        }

        let reference = reader.position;
        let name_offset = reader.i32()?;
        let name_length = reader.u32()? as usize;
        let name_start = usize::try_from(reference as i64 + i64::from(name_offset)).ok()?;
        let name = record.get(name_start..name_start.checked_add(name_length)?)?;
        let name = name.strip_suffix(&[0]).unwrap_or(name);

        let object_type = reader.u32()?;
        let length = if file & ATTR_FILE_DATALENGTH != 0 {
            reader.u64()?
        } else {
            0
        };
        let kind = match object_type {
            VDIR => Kind::Directory,
            VLNK => Kind::Symlink,
            _ => Kind::File,
        };
        Some(LightEntry {
            name: OsStr::from_bytes(name),
            kind,
            apparent_bytes: if kind == Kind::File { length } else { 0 },
        })
    }

    fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(offset..offset + 4)?.try_into().ok()?))
    }

    struct Reader<'a> {
        data: &'a [u8],
        position: usize,
    }

    impl Reader<'_> {
        fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
            let bytes = self.data.get(self.position..self.position + N)?;
            self.position += N;
            bytes.try_into().ok()
        }

        fn u32(&mut self) -> Option<u32> {
            self.take().map(u32::from_ne_bytes)
        }

        fn i32(&mut self) -> Option<i32> {
            self.take().map(i32::from_ne_bytes)
        }

        fn u64(&mut self) -> Option<u64> {
            self.take().map(u64::from_ne_bytes)
        }

        fn i64(&mut self) -> Option<i64> {
            self.take().map(i64::from_ne_bytes)
        }
    }

    /// Fields are packed in attribute-bit order after the length and the
    /// returned-attribute set; the layout is documented in getattrlistbulk(2).
    fn parse(record: &[u8], apparent: bool) -> Option<RawEntry<'_>> {
        let mut reader = Reader {
            data: record,
            position: 4,
        };
        let common = reader.u32()?;
        let _volume = reader.u32()?;
        let _directory = reader.u32()?;
        let file = reader.u32()?;
        let _fork = reader.u32()?;
        if common & ATTR_CMN_ERROR != 0 && reader.u32()? != 0 {
            return None;
        }
        if common & ATTR_CMN_NAME == 0 || common & ATTR_CMN_OBJTYPE == 0 {
            return None;
        }

        let reference = reader.position;
        let name_offset = reader.i32()?;
        let name_length = reader.u32()? as usize;
        let name_start = usize::try_from(reference as i64 + i64::from(name_offset)).ok()?;
        let name = record.get(name_start..name_start.checked_add(name_length)?)?;
        let name = name.strip_suffix(&[0]).unwrap_or(name);

        let device = if common & ATTR_CMN_DEVID != 0 {
            u64::from(reader.u32()?)
        } else {
            0
        };
        let object_type = reader.u32()?;
        let modified = if common & ATTR_CMN_MODTIME != 0 {
            let seconds = reader.i64()?;
            let _nanoseconds = reader.i64()?;
            seconds.max(0) as u64
        } else {
            0
        };
        let inode = if common & ATTR_CMN_FILEID != 0 {
            reader.u64()?
        } else {
            0
        };
        let links = if file & ATTR_FILE_LINKCOUNT != 0 {
            u64::from(reader.u32()?)
        } else {
            1
        };
        let allocated = if file & ATTR_FILE_ALLOCSIZE != 0 {
            reader.u64()?
        } else {
            0
        };
        let length = if file & ATTR_FILE_DATALENGTH != 0 {
            reader.u64()?
        } else {
            0
        };

        let kind = match object_type {
            VDIR => Kind::Directory,
            VLNK => Kind::Symlink,
            _ => Kind::File,
        };
        Some(RawEntry {
            name: OsStr::from_bytes(name),
            kind,
            device,
            inode,
            links,
            bytes: match kind {
                Kind::Directory => 0,
                _ if apparent => length,
                _ => allocated,
            },
            modified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn snapshot(lister: &mut Lister, path: &Path) -> BTreeMap<OsString, (Kind, u64, u64, u64, u64)> {
        let mut entries = BTreeMap::new();
        lister
            .list(path, &mut |entry| {
                // Directory link counts are not requested from the bulk call and are unused.
                let links = if entry.kind == Kind::Directory { 0 } else { entry.links };
                entries.insert(
                    entry.name.to_os_string(),
                    (entry.kind, entry.bytes, links, entry.inode, entry.modified),
                );
            })
            .expect("list directory");
        entries
    }

    #[test]
    fn bulk_and_portable_listings_agree() {
        let root: PathBuf = std::env::temp_dir().join(format!("rac-listing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("small.txt"), b"hello").unwrap();
        fs::write(root.join("big.bin"), vec![7u8; 200_000]).unwrap();
        fs::write(root.join("名前 with space.dat"), vec![1u8; 4097]).unwrap();
        fs::hard_link(root.join("small.txt"), root.join("linked.txt")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();

        for apparent in [false, true] {
            let bulk = snapshot(&mut Lister::new(apparent, false), &root);
            let portable = snapshot(&mut Lister::new(apparent, true), &root);
            assert_eq!(bulk, portable, "apparent={apparent}");
            assert_eq!(bulk.len(), 6);
        }

        let snapshot_light = |portable_only: bool| {
            let mut entries = BTreeMap::new();
            Lister::new(true, portable_only)
                .list_light(&root, &mut |entry| {
                    entries.insert(
                        entry.name.to_os_string(),
                        (entry.kind, entry.apparent_bytes),
                    );
                })
                .expect("list_light");
            entries
        };
        let bulk_light = snapshot_light(false);
        let portable_light = snapshot_light(true);
        assert_eq!(bulk_light, portable_light);
        assert_eq!(bulk_light.len(), 6);
        assert_eq!(bulk_light.get(OsStr::new("big.bin")), Some(&(Kind::File, 200_000)));
        assert_eq!(bulk_light.get(OsStr::new("sub")), Some(&(Kind::Directory, 0)));
        #[cfg(unix)]
        assert_eq!(bulk_light.get(OsStr::new("loop")), Some(&(Kind::Symlink, 0)));

        let _ = fs::remove_dir_all(&root);
    }
}
