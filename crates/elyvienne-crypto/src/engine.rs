use crate::error::CryptoError;
use crate::format::{EncHeader, FORMAT_VERSION_V1, TAG_LEN};
use crate::keys::{ClientKek, DataEncryptionKey};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct EncryptParams {
    pub client_id: String,
    pub resource_id: String,
    pub content_type: String,
    pub key_version: KeyVersion,
    pub algorithm: Algorithm,
    pub chunk_size: u32,
}

pub fn derive_chunk_nonce(base_nonce: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_index.to_be_bytes();
    for (n, i) in nonce[4..12].iter_mut().zip(idx_bytes.iter()) {
        *n ^= *i;
    }
    nonce
}

pub fn build_chunk_aad(header_hash: &[u8; 32], chunk_index: u64, is_final: bool) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&chunk_index.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn aead_encrypt(
    algorithm: Algorithm,
    dek: &DataEncryptionKey,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match algorithm {
        Algorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(dek.as_bytes())
                .map_err(|_| CryptoError::EncryptionFailed)?;
            cipher
                .encrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| CryptoError::EncryptionFailed)
        }
        Algorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(dek.as_bytes())
                .map_err(|_| CryptoError::EncryptionFailed)?;
            cipher
                .encrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| CryptoError::EncryptionFailed)
        }
    }
}

fn aead_decrypt(
    algorithm: Algorithm,
    dek: &DataEncryptionKey,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let payload = Payload {
        msg: ciphertext_with_tag,
        aad,
    };
    let pt = match algorithm {
        Algorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(dek.as_bytes())
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .decrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| CryptoError::AuthenticationFailed)?
        }
        Algorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(dek.as_bytes())
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .decrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| CryptoError::AuthenticationFailed)?
        }
    };
    Ok(Zeroizing::new(pt))
}

/// Encrypts a byte slice into an `ELVN` v1 encrypted payload (`header || chunks`).
pub fn encrypt_bytes(
    plaintext: &[u8],
    kek: &ClientKek,
    params: &EncryptParams,
) -> Result<(EncHeader, Vec<u8>), CryptoError> {
    let mut out = Vec::new();
    let header = encrypt_reader(
        &mut std::io::Cursor::new(plaintext),
        plaintext.len() as u64,
        &mut out,
        kek,
        params,
    )?;
    Ok((header, out))
}

/// Encrypts `plaintext_size` bytes from `reader` into `writer` in `ELVN` v1 format.
pub fn encrypt_reader<R: Read, W: Write>(
    reader: &mut R,
    plaintext_size: u64,
    writer: &mut W,
    kek: &ClientKek,
    params: &EncryptParams,
) -> Result<EncHeader, CryptoError> {
    let dek = DataEncryptionKey::generate();
    let wrapped_dek = kek.wrap_dek(&dek)?;
    let mut base_nonce = [0u8; 12];
    OsRng.fill_bytes(&mut base_nonce);

    let header = EncHeader {
        format_version: FORMAT_VERSION_V1,
        algorithm: params.algorithm,
        flags: 0,
        key_version: params.key_version,
        chunk_size: params.chunk_size,
        plaintext_size,
        base_nonce,
        client_id: params.client_id.clone(),
        resource_id: params.resource_id.clone(),
        content_type: params.content_type.clone(),
        wrapped_dek,
    };

    let raw_header = header.encode()?;
    let header_hash = sha256_bytes(&raw_header);
    writer.write_all(&raw_header)?;

    let total_chunks = header.chunk_count();
    let mut buf = Zeroizing::new(vec![0u8; header.chunk_size as usize]);

    for chunk_index in 0..total_chunks {
        let expected_len = header.chunk_plaintext_len(chunk_index)?;
        let slice = &mut buf[..expected_len];
        if expected_len > 0 {
            reader.read_exact(slice).map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    CryptoError::UnexpectedEof
                } else {
                    CryptoError::Io(e)
                }
            })?;
        }

        let is_final = chunk_index == total_chunks - 1;
        let nonce = derive_chunk_nonce(&header.base_nonce, chunk_index);
        let aad = build_chunk_aad(&header_hash, chunk_index, is_final);
        let ct = aead_encrypt(header.algorithm, &dek, &nonce, &aad, slice)?;
        writer.write_all(&ct)?;
    }

    Ok(header)
}

/// In-memory authenticated decryptor for `ELVN` v1 payloads.
/// Plaintext of any chunk is never returned or written until its AEAD tag verifies.
pub struct InMemoryDecryptor {
    header: EncHeader,
    header_hash: [u8; 32],
    dek: DataEncryptionKey,
}

impl InMemoryDecryptor {
    pub fn new(header: EncHeader, raw_header_bytes: &[u8], dek: DataEncryptionKey) -> Self {
        Self {
            header,
            header_hash: sha256_bytes(raw_header_bytes),
            dek,
        }
    }

    pub fn header(&self) -> &EncHeader {
        &self.header
    }

    pub fn decrypt_chunk(
        &self,
        chunk_index: u64,
        ciphertext_with_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let total_chunks = self.header.chunk_count();
        if chunk_index >= total_chunks {
            return Err(CryptoError::ChunkIndexOutOfBounds(chunk_index));
        }
        let expected_pt_len = self.header.chunk_plaintext_len(chunk_index)?;
        if ciphertext_with_tag.len() != expected_pt_len + TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }

        let is_final = chunk_index == total_chunks - 1;
        let nonce = derive_chunk_nonce(&self.header.base_nonce, chunk_index);
        let aad = build_chunk_aad(&self.header_hash, chunk_index, is_final);
        aead_decrypt(
            self.header.algorithm,
            &self.dek,
            &nonce,
            &aad,
            ciphertext_with_tag,
        )
    }

    /// Decrypts all chunks from `reader` (positioned immediately after the header) into memory.
    pub fn decrypt_all_from_reader<R: Read>(
        &self,
        reader: &mut R,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.header.plaintext_size as usize));
        let total_chunks = self.header.chunk_count();

        for chunk_index in 0..total_chunks {
            let ct_len = self.header.chunk_plaintext_len(chunk_index)? + TAG_LEN;
            let mut ct_buf = vec![0u8; ct_len];
            read_exact_or_eof(reader, &mut ct_buf)?;
            let pt = self.decrypt_chunk(chunk_index, &ct_buf)?;
            out.extend_from_slice(&pt);
        }

        let mut trailing = [0u8; 1];
        if reader.read(&mut trailing)? > 0 {
            return Err(CryptoError::TrailingData);
        }

        Ok(out)
    }

    /// Streams verified plaintext chunks from `reader` (after header) to `writer` without buffering
    /// the whole file. Each chunk's AEAD tag is verified before writing its plaintext.
    pub fn decrypt_stream<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, CryptoError> {
        let total_chunks = self.header.chunk_count();
        let mut written: u64 = 0;

        for chunk_index in 0..total_chunks {
            let ct_len = self.header.chunk_plaintext_len(chunk_index)? + TAG_LEN;
            let mut ct_buf = vec![0u8; ct_len];
            read_exact_or_eof(reader, &mut ct_buf)?;
            let pt = self.decrypt_chunk(chunk_index, &ct_buf)?;
            writer.write_all(&pt)?;
            written += pt.len() as u64;
        }

        let mut trailing = [0u8; 1];
        if reader.read(&mut trailing)? > 0 {
            return Err(CryptoError::TrailingData);
        }

        Ok(written)
    }

    /// Decrypts an inclusive byte range `[start, end_inclusive]` of the original plaintext
    /// using O(1) chunk-offset seeking.
    pub fn decrypt_range<R: Read + Seek>(
        &self,
        reader: &mut R,
        header_len: usize,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if self.header.plaintext_size == 0
            || start > end_inclusive
            || end_inclusive >= self.header.plaintext_size
        {
            return Err(CryptoError::InvalidRange);
        }

        let chunk_sz = u64::from(self.header.chunk_size);
        let first_chunk = start / chunk_sz;
        let last_chunk = end_inclusive / chunk_sz;
        let expected_len = (end_inclusive - start + 1) as usize;
        let mut out = Zeroizing::new(Vec::with_capacity(expected_len));

        for chunk_index in first_chunk..=last_chunk {
            let file_offset = self.header.chunk_file_offset(header_len, chunk_index)?;
            reader.seek(SeekFrom::Start(file_offset))?;

            let ct_len = self.header.chunk_plaintext_len(chunk_index)? + TAG_LEN;
            let mut ct_buf = vec![0u8; ct_len];
            read_exact_or_eof(reader, &mut ct_buf)?;
            let pt = self.decrypt_chunk(chunk_index, &ct_buf)?;

            let chunk_start_pt = chunk_index * chunk_sz;
            let slice_start = if chunk_index == first_chunk {
                (start - chunk_start_pt) as usize
            } else {
                0
            };
            let slice_end = if chunk_index == last_chunk {
                (end_inclusive - chunk_start_pt + 1) as usize
            } else {
                pt.len()
            };
            out.extend_from_slice(&pt[slice_start..slice_end]);
        }

        Ok(out)
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(CryptoError::UnexpectedEof),
        Err(e) => Err(CryptoError::Io(e)),
    }
}
