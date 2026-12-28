use crate::authorizer::DekAuthorizer;
use crate::error::VfsError;
use crate::inode::{DirEntry, InodeAttr, InodeTree};
use elyvienne_crypto::InMemoryDecryptor;
use std::fs::File;
use std::io::BufReader;

/// Read-only in-memory virtual filesystem delegating authorization to `DekAuthorizer`
/// and performing exact byte-range AEAD decryption via `InMemoryDecryptor`.
pub struct VirtualFs<A: DekAuthorizer> {
    tree: InodeTree,
    authorizer: A,
}

impl<A: DekAuthorizer> VirtualFs<A> {
    pub fn new(tree: InodeTree, authorizer: A) -> Self {
        Self { tree, authorizer }
    }

    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<InodeAttr, VfsError> {
        self.tree.lookup(parent_ino, name)
    }

    pub fn getattr(&self, ino: u64) -> Result<InodeAttr, VfsError> {
        self.tree.getattr(ino)
    }

    pub fn readdir(&self, ino: u64) -> Result<Vec<DirEntry>, VfsError> {
        self.tree.readdir(ino)
    }

    pub fn file_count(&self) -> usize {
        self.tree.file_count()
    }

    pub fn clear_cache(&self) {
        self.authorizer.clear_cache();
    }

    pub fn read(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, VfsError> {
        let node = self.tree.get_file(ino)?;
        if size == 0 || offset >= node.header.plaintext_size {
            return Ok(Vec::new());
        }

        let dek = self.authorizer.authorize_dek(&node.header)?;
        let file = File::open(&node.enc_path)?;
        let mut reader = BufReader::new(file);

        let end_inclusive = (offset.saturating_add(u64::from(size)).saturating_sub(1))
            .min(node.header.plaintext_size - 1);

        let decryptor = InMemoryDecryptor::new(node.header.clone(), &node.raw_header, dek);
        let mut pt = decryptor
            .decrypt_range(&mut reader, node.header_len, offset, end_inclusive)
            .map_err(|e| VfsError::InvalidHeader(e.to_string()))?;

        Ok(std::mem::take(&mut *pt))
    }

    pub fn write_denied(&self) -> VfsError {
        VfsError::ReadOnly
    }
}
