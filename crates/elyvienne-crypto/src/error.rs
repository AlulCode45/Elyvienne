use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid magic bytes in encrypted header")]
    InvalidMagic,

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported algorithm id: {0}")]
    UnsupportedAlgorithm(u8),

    #[error("invalid chunk size: {0} (must be between 4096 and 4194304)")]
    InvalidChunkSize(u32),

    #[error("invalid key version: {0} (must be >= 1)")]
    InvalidKeyVersion(u32),

    #[error("header field '{field}' length {len} is invalid (allowed {min}..={max})")]
    FieldLengthOutOfBounds {
        field: &'static str,
        len: usize,
        min: usize,
        max: usize,
    },

    #[error("invalid UTF-8 in header field '{0}'")]
    InvalidUtf8(&'static str),

    #[error("invalid wrapped DEK length: expected 40, got {0}")]
    InvalidWrappedDekLength(usize),

    #[error("unexpected end of encrypted stream")]
    UnexpectedEof,

    #[error("key wrap operation failed")]
    KeyWrapFailed,

    #[error("key unwrap operation failed")]
    KeyUnwrapFailed,

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD authentication failed (tampered or corrupted data)")]
    AuthenticationFailed,

    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,

    #[error("invalid key length or hex encoding")]
    InvalidKeyLength,

    #[error("chunk index {0} out of bounds")]
    ChunkIndexOutOfBounds(u64),

    #[error("invalid byte range requested")]
    InvalidRange,

    #[error("unexpected trailing data after final encrypted chunk")]
    TrailingData,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
