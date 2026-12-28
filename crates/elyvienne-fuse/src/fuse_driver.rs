use crate::authorizer::DekAuthorizer;
use crate::inode::{InodeAttr, InodeKind, ROOT_INO};
use crate::vfs::VirtualFs;
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry,
    Request,
};
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(1);

pub struct ElyvienneFuseFs<A: DekAuthorizer> {
    vfs: VirtualFs<A>,
}

impl<A: DekAuthorizer> ElyvienneFuseFs<A> {
    pub fn new(vfs: VirtualFs<A>) -> Self {
        Self { vfs }
    }
}

fn to_file_attr(attr: &InodeAttr) -> FileAttr {
    let kind = match attr.kind {
        InodeKind::Directory => FileType::Directory,
        InodeKind::File => FileType::RegularFile,
    };
    FileAttr {
        ino: attr.ino,
        size: attr.size,
        blocks: attr.size.div_ceil(512),
        atime: attr.mtime,
        mtime: attr.mtime,
        ctime: attr.mtime,
        crtime: UNIX_EPOCH,
        kind,
        perm: attr.perm,
        nlink: if attr.kind == InodeKind::Directory {
            2
        } else {
            1
        },
        uid: 0,
        gid: 0,
        rdev: 0,
        flags: 0,
        blksize: 4096,
    }
}

impl<A: DekAuthorizer> Filesystem for ElyvienneFuseFs<A> {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(name_str) = name.to_str() else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.vfs.lookup(parent, name_str) {
            Ok(attr) => reply.entry(&TTL, &to_file_attr(&attr), 0),
            Err(e) => reply.error(e.to_errno()),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.vfs.getattr(ino) {
            Ok(attr) => reply.attr(&TTL, &to_file_attr(&attr)),
            Err(e) => reply.error(e.to_errno()),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let entries = match self.vfs.readdir(ino) {
            Ok(e) => e,
            Err(e) => {
                reply.error(e.to_errno());
                return;
            }
        };

        let mut all = vec![
            (ino, FileType::Directory, ".".to_string()),
            (ROOT_INO, FileType::Directory, "..".to_string()),
        ];
        for item in entries {
            let kind = match item.kind {
                InodeKind::Directory => FileType::Directory,
                InodeKind::File => FileType::RegularFile,
            };
            all.push((item.ino, kind, item.name));
        }

        for (idx, (entry_ino, kind, name)) in all.into_iter().enumerate().skip(offset as usize) {
            if reply.add(entry_ino, (idx + 1) as i64, kind, &name) {
                break;
            }
        }
        reply.ok();
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        match self.vfs.read(ino, offset as u64, size) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(e.to_errno()),
        }
    }
}

pub fn mount<A: DekAuthorizer + 'static>(
    vfs: VirtualFs<A>,
    mountpoint: &Path,
    allow_other: bool,
) -> anyhow::Result<()> {
    let mut options = vec![
        MountOption::RO,
        MountOption::FSName("elyvienne".to_string()),
        MountOption::NoDev,
        MountOption::NoSuid,
    ];
    if allow_other {
        options.push(MountOption::AllowOther);
    }
    let fs = ElyvienneFuseFs::new(vfs);
    fuser::mount2(fs, mountpoint, &options)?;
    Ok(())
}
