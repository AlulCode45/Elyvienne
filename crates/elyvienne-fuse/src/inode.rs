use crate::error::VfsError;
use elyvienne_crypto::EncHeader;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::warn;

pub const ROOT_INO: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InodeKind {
    Directory,
    File,
}

#[derive(Debug, Clone)]
pub struct InodeAttr {
    pub ino: u64,
    pub size: u64,
    pub kind: InodeKind,
    pub perm: u16,
    pub mtime: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub ino: u64,
    pub name: String,
    pub kind: InodeKind,
}

#[derive(Debug, Clone)]
pub struct FileNode {
    pub enc_path: PathBuf,
    pub resource_id: String,
    pub header: EncHeader,
    pub raw_header: Vec<u8>,
    pub header_len: usize,
}

#[derive(Debug)]
struct DirNode {
    children: HashMap<String, u64>,
    ordered: Vec<DirEntry>,
}

#[derive(Debug)]
enum InodeNode {
    Directory(DirNode),
    File(Box<FileNode>),
}

struct InodeEntry {
    attr: InodeAttr,
    node: InodeNode,
}

/// In-memory virtual inode tree built by scanning `.enc` headers only (zero body decryption).
pub struct InodeTree {
    inodes: HashMap<u64, InodeEntry>,
    next_ino: u64,
    file_count: usize,
}

impl InodeTree {
    pub fn scan(storage_root: &Path, expected_client_id: &str) -> Result<Self, VfsError> {
        let root_meta = fs::metadata(storage_root)?;
        if !root_meta.is_dir() {
            return Err(VfsError::NotADirectory);
        }

        let mut tree = Self {
            inodes: HashMap::new(),
            next_ino: ROOT_INO + 1,
            file_count: 0,
        };

        let root_mtime = root_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        tree.inodes.insert(
            ROOT_INO,
            InodeEntry {
                attr: InodeAttr {
                    ino: ROOT_INO,
                    size: 0,
                    kind: InodeKind::Directory,
                    perm: 0o555,
                    mtime: root_mtime,
                },
                node: InodeNode::Directory(DirNode {
                    children: HashMap::new(),
                    ordered: Vec::new(),
                }),
            },
        );

        tree.scan_dir(storage_root, ROOT_INO, "", expected_client_id)?;
        Ok(tree)
    }

    fn scan_dir(
        &mut self,
        dir_path: &Path,
        parent_ino: u64,
        rel_prefix: &str,
        expected_client_id: &str,
    ) -> Result<(), VfsError> {
        let mut entries: Vec<fs::DirEntry> =
            fs::read_dir(dir_path)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if name == ".DS_Store" || name.starts_with('.') {
                continue;
            }

            let meta = entry.metadata()?;
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);

            if meta.is_dir() {
                let child_ino = self.alloc_ino();
                self.inodes.insert(
                    child_ino,
                    InodeEntry {
                        attr: InodeAttr {
                            ino: child_ino,
                            size: 0,
                            kind: InodeKind::Directory,
                            perm: 0o555,
                            mtime,
                        },
                        node: InodeNode::Directory(DirNode {
                            children: HashMap::new(),
                            ordered: Vec::new(),
                        }),
                    },
                );
                self.insert_child(
                    parent_ino,
                    name.to_string(),
                    child_ino,
                    InodeKind::Directory,
                );
                let next_prefix = if rel_prefix.is_empty() {
                    format!("/{name}")
                } else {
                    format!("{rel_prefix}/{name}")
                };
                self.scan_dir(&path, child_ino, &next_prefix, expected_client_id)?;
            } else if meta.is_file()
                && let Some(virtual_name) = name.strip_suffix(".enc")
            {
                if virtual_name.is_empty() {
                    continue;
                }
                let expected_res_id = if rel_prefix.is_empty() {
                    format!("/{virtual_name}")
                } else {
                    format!("{rel_prefix}/{virtual_name}")
                };

                let Ok(file) = File::open(&path) else {
                    continue;
                };
                let mut reader = BufReader::new(file);
                let (header, raw_header) = match EncHeader::decode(&mut reader) {
                    Ok(decoded) => decoded,
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "skipping invalid .enc header during VFS scan");
                        continue;
                    }
                };

                if header.client_id != expected_client_id {
                    warn!(
                        path = %path.display(),
                        header_client = %header.client_id,
                        expected_client = %expected_client_id,
                        "skipping .enc file with mismatched client_id"
                    );
                    continue;
                }
                if header.resource_id != expected_res_id {
                    warn!(
                        path = %path.display(),
                        header_resource = %header.resource_id,
                        expected_resource = %expected_res_id,
                        "skipping swapped .enc file with mismatched resource_id"
                    );
                    continue;
                }

                let header_len = raw_header.len();
                let size = header.plaintext_size;
                let child_ino = self.alloc_ino();
                self.inodes.insert(
                    child_ino,
                    InodeEntry {
                        attr: InodeAttr {
                            ino: child_ino,
                            size,
                            kind: InodeKind::File,
                            perm: 0o444,
                            mtime,
                        },
                        node: InodeNode::File(Box::new(FileNode {
                            enc_path: path,
                            resource_id: expected_res_id,
                            header,
                            raw_header,
                            header_len,
                        })),
                    },
                );
                self.insert_child(
                    parent_ino,
                    virtual_name.to_string(),
                    child_ino,
                    InodeKind::File,
                );
                self.file_count += 1;
            }
        }
        Ok(())
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn insert_child(&mut self, parent_ino: u64, name: String, child_ino: u64, kind: InodeKind) {
        if let Some(parent) = self.inodes.get_mut(&parent_ino)
            && let InodeNode::Directory(dir) = &mut parent.node
        {
            dir.children.insert(name.clone(), child_ino);
            dir.ordered.push(DirEntry {
                ino: child_ino,
                name,
                kind,
            });
        }
    }

    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<InodeAttr, VfsError> {
        let parent = self.inodes.get(&parent_ino).ok_or(VfsError::NotFound)?;
        let InodeNode::Directory(dir) = &parent.node else {
            return Err(VfsError::NotADirectory);
        };
        let child_ino = dir.children.get(name).copied().ok_or(VfsError::NotFound)?;
        self.getattr(child_ino)
    }

    pub fn getattr(&self, ino: u64) -> Result<InodeAttr, VfsError> {
        self.inodes
            .get(&ino)
            .map(|e| e.attr.clone())
            .ok_or(VfsError::NotFound)
    }

    pub fn readdir(&self, ino: u64) -> Result<Vec<DirEntry>, VfsError> {
        let entry = self.inodes.get(&ino).ok_or(VfsError::NotFound)?;
        let InodeNode::Directory(dir) = &entry.node else {
            return Err(VfsError::NotADirectory);
        };
        Ok(dir.ordered.clone())
    }

    pub fn get_file(&self, ino: u64) -> Result<&FileNode, VfsError> {
        let entry = self.inodes.get(&ino).ok_or(VfsError::NotFound)?;
        match &entry.node {
            InodeNode::File(file) => Ok(file),
            InodeNode::Directory(_) => Err(VfsError::IsADirectory),
        }
    }

    pub fn file_count(&self) -> usize {
        self.file_count
    }
}
