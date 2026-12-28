use thiserror::Error;

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("entry not found")]
    NotFound,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("not a directory")]
    NotADirectory,
    #[error("is a directory")]
    IsADirectory,
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("invalid encrypted file header: {0}")]
    InvalidHeader(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl VfsError {
    /// Maps VFS errors to standard POSIX errno values for FUSE replies.
    pub fn to_errno(&self) -> i32 {
        match self {
            Self::NotFound => 2,             // ENOENT
            Self::Io(_) => 5,                // EIO
            Self::PermissionDenied(_) => 13, // EACCES
            Self::NotADirectory => 20,       // ENOTDIR
            Self::IsADirectory => 21,        // EISDIR
            Self::ReadOnly => 30,            // EROFS
            Self::InvalidHeader(_) => 5,     // EIO
        }
    }
}
