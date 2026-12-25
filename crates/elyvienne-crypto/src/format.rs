use crate::error::CryptoError;
use elyvienne_common::domain::{Algorithm, KeyVersion};
use std::io::Read;

pub const MAGIC: [u8; 4] = *b"ELVN";
pub const FORMAT_VERSION_V1: u8 = 0x01;
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;
pub const MIN_CHUNK_SIZE: u32 = 4_096;
pub const MAX_CHUNK_SIZE: u32 = 4_194_304;
pub const TAG_LEN: usize = 16;
pub const WRAPPED_DEK_LEN: usize = 40;

pub const MAX_CLIENT_ID_LEN: usize = 128;
pub const MAX_RESOURCE_ID_LEN: usize = 256;
pub const MAX_CONTENT_TYPE_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncHeader {
    pub format_version: u8,
    pub algorithm: Algorithm,
    pub flags: u16,
    pub key_version: KeyVersion,
    pub chunk_size: u32,
    pub plaintext_size: u64,
    pub base_nonce: [u8; 12],
    pub client_id: String,
    pub resource_id: String,
    pub content_type: String,
    pub wrapped_dek: [u8; WRAPPED_DEK_LEN],
}

impl EncHeader {
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.format_version != FORMAT_VERSION_V1 {
            return Err(CryptoError::UnsupportedVersion(self.format_version));
        }
        if self.key_version == 0 {
            return Err(CryptoError::InvalidKeyVersion(self.key_version));
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(CryptoError::InvalidChunkSize(self.chunk_size));
        }
        validate_len("client_id", self.client_id.len(), 1, MAX_CLIENT_ID_LEN)?;
        validate_len(
            "resource_id",
            self.resource_id.len(),
            1,
            MAX_RESOURCE_ID_LEN,
        )?;
        validate_len(
            "content_type",
            self.content_type.len(),
            1,
            MAX_CONTENT_TYPE_LEN,
        )?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        self.validate()?;

        let mut buf = Vec::with_capacity(
            36 + 2
                + self.client_id.len()
                + 2
                + self.resource_id.len()
                + 2
                + self.content_type.len()
                + 2
                + WRAPPED_DEK_LEN,
        );

        buf.extend_from_slice(&MAGIC);
        buf.push(self.format_version);
        buf.push(self.algorithm.to_u8());
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&self.key_version.to_be_bytes());
        buf.extend_from_slice(&self.chunk_size.to_be_bytes());
        buf.extend_from_slice(&self.plaintext_size.to_be_bytes());
        buf.extend_from_slice(&self.base_nonce);

        write_len_prefixed(&mut buf, self.client_id.as_bytes());
        write_len_prefixed(&mut buf, self.resource_id.as_bytes());
        write_len_prefixed(&mut buf, self.content_type.as_bytes());
        write_len_prefixed(&mut buf, &self.wrapped_dek);

        Ok(buf)
    }

    /// Decodes the `ELVN` v1 header from `reader` and returns `(header, raw_header_bytes)`.
    pub fn decode<R: Read>(reader: &mut R) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut raw = Vec::with_capacity(256);

        let mut fixed = [0u8; 36];
        read_exact_or_eof(reader, &mut fixed)?;
        raw.extend_from_slice(&fixed);

        if fixed[0..4] != MAGIC {
            return Err(CryptoError::InvalidMagic);
        }

        let format_version = fixed[4];
        if format_version != FORMAT_VERSION_V1 {
            return Err(CryptoError::UnsupportedVersion(format_version));
        }

        let algorithm =
            Algorithm::from_u8(fixed[5]).ok_or(CryptoError::UnsupportedAlgorithm(fixed[5]))?;
        let flags = u16::from_be_bytes([fixed[6], fixed[7]]);
        let key_version = u32::from_be_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]);
        if key_version == 0 {
            return Err(CryptoError::InvalidKeyVersion(key_version));
        }

        let chunk_size = u32::from_be_bytes([fixed[12], fixed[13], fixed[14], fixed[15]]);
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(CryptoError::InvalidChunkSize(chunk_size));
        }

        let plaintext_size = u64::from_be_bytes([
            fixed[16], fixed[17], fixed[18], fixed[19], fixed[20], fixed[21], fixed[22], fixed[23],
        ]);
        let mut base_nonce = [0u8; 12];
        base_nonce.copy_from_slice(&fixed[24..36]);

        let client_id = read_utf8_field(reader, &mut raw, "client_id", 1, MAX_CLIENT_ID_LEN)?;
        let resource_id = read_utf8_field(reader, &mut raw, "resource_id", 1, MAX_RESOURCE_ID_LEN)?;
        let content_type =
            read_utf8_field(reader, &mut raw, "content_type", 1, MAX_CONTENT_TYPE_LEN)?;

        let wrapped_dek_vec = read_len_prefixed(reader, &mut raw)?;
        let wrapped_dek: [u8; WRAPPED_DEK_LEN] = wrapped_dek_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidWrappedDekLength(v.len()))?;

        let header = Self {
            format_version,
            algorithm,
            flags,
            key_version,
            chunk_size,
            plaintext_size,
            base_nonce,
            client_id,
            resource_id,
            content_type,
            wrapped_dek,
        };
        header.validate()?;

        Ok((header, raw))
    }

    pub fn chunk_count(&self) -> u64 {
        if self.plaintext_size == 0 {
            1
        } else {
            self.plaintext_size.div_ceil(u64::from(self.chunk_size))
        }
    }

    pub fn chunk_plaintext_len(&self, chunk_index: u64) -> Result<usize, CryptoError> {
        let total_chunks = self.chunk_count();
        if chunk_index >= total_chunks {
            return Err(CryptoError::ChunkIndexOutOfBounds(chunk_index));
        }
        if self.plaintext_size == 0 {
            return Ok(0);
        }
        let chunk_sz = u64::from(self.chunk_size);
        let offset = chunk_index * chunk_sz;
        let remaining = self.plaintext_size - offset;
        Ok(remaining.min(chunk_sz) as usize)
    }

    pub fn chunk_file_offset(
        &self,
        header_len: usize,
        chunk_index: u64,
    ) -> Result<u64, CryptoError> {
        let total_chunks = self.chunk_count();
        if chunk_index >= total_chunks {
            return Err(CryptoError::ChunkIndexOutOfBounds(chunk_index));
        }
        let stride = u64::from(self.chunk_size) + TAG_LEN as u64;
        Ok(header_len as u64 + chunk_index * stride)
    }

    pub fn expected_total_size(&self, header_len: usize) -> u64 {
        let total_chunks = self.chunk_count();
        header_len as u64 + self.plaintext_size + total_chunks * TAG_LEN as u64
    }
}

fn validate_len(
    field: &'static str,
    len: usize,
    min: usize,
    max: usize,
) -> Result<(), CryptoError> {
    if len < min || len > max {
        return Err(CryptoError::FieldLengthOutOfBounds {
            field,
            len,
            min,
            max,
        });
    }
    Ok(())
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(CryptoError::UnexpectedEof),
        Err(e) => Err(CryptoError::Io(e)),
    }
}

fn read_len_prefixed<R: Read>(reader: &mut R, raw: &mut Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let mut len_bytes = [0u8; 2];
    read_exact_or_eof(reader, &mut len_bytes)?;
    raw.extend_from_slice(&len_bytes);
    let len = u16::from_be_bytes(len_bytes) as usize;
    let mut data = vec![0u8; len];
    read_exact_or_eof(reader, &mut data)?;
    raw.extend_from_slice(&data);
    Ok(data)
}

fn read_utf8_field<R: Read>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    field: &'static str,
    min: usize,
    max: usize,
) -> Result<String, CryptoError> {
    let mut len_bytes = [0u8; 2];
    read_exact_or_eof(reader, &mut len_bytes)?;
    raw.extend_from_slice(&len_bytes);
    let len = u16::from_be_bytes(len_bytes) as usize;
    validate_len(field, len, min, max)?;

    let mut data = vec![0u8; len];
    read_exact_or_eof(reader, &mut data)?;
    raw.extend_from_slice(&data);

    String::from_utf8(data).map_err(|_| CryptoError::InvalidUtf8(field))
}
