pub mod engine;
pub mod error;
pub mod format;
pub mod keys;
pub mod signing;

pub use engine::{
    EncryptParams, InMemoryDecryptor, build_chunk_aad, derive_chunk_nonce, encrypt_bytes,
    encrypt_reader,
};
pub use error::CryptoError;
pub use format::{
    DEFAULT_CHUNK_SIZE, EncHeader, FORMAT_VERSION_V1, MAGIC, MAX_CHUNK_SIZE, MAX_CLIENT_ID_LEN,
    MAX_CONTENT_TYPE_LEN, MAX_RESOURCE_ID_LEN, MIN_CHUNK_SIZE, TAG_LEN, WRAPPED_DEK_LEN,
};
pub use keys::{
    ClientKek, DataEncryptionKey, MasterKey, SecretKey32, SigningKeyPair,
    TransportEphemeralKeyPair, VersionedKek, verify_signature, wrap_dek_for_transport,
};
pub use signing::{
    canonical_authenticate_payload, canonical_authorize_request_payload,
    canonical_authorize_response_payload, canonical_events_payload,
};
