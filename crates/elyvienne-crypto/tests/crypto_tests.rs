use elyvienne_common::domain::Algorithm;
use elyvienne_crypto::{
    ClientKek, DEFAULT_CHUNK_SIZE, EncHeader, EncryptParams, InMemoryDecryptor, MIN_CHUNK_SIZE,
    MasterKey, SigningKeyPair, TAG_LEN, TransportEphemeralKeyPair, derive_chunk_nonce,
    encrypt_bytes, verify_signature, wrap_dek_for_transport,
};
use std::collections::HashSet;
use std::io::Cursor;

fn sample_params(algorithm: Algorithm, chunk_size: u32) -> EncryptParams {
    EncryptParams {
        client_id: "client_123".to_string(),
        resource_id: "/index.html".to_string(),
        content_type: "text/html; charset=utf-8".to_string(),
        key_version: 1,
        algorithm,
        chunk_size,
    }
}

fn decrypt_full(
    kek: &ClientKek,
    encrypted: &[u8],
) -> Result<Vec<u8>, elyvienne_crypto::CryptoError> {
    let mut cursor = Cursor::new(encrypted);
    let (header, raw_header) = EncHeader::decode(&mut cursor)?;
    let dek = kek.unwrap_dek(&header.wrapped_dek)?;
    let decryptor = InMemoryDecryptor::new(header, &raw_header, dek);
    let pt = decryptor.decrypt_all_from_reader(&mut cursor)?;
    Ok(pt.to_vec())
}

#[test]
fn roundtrip_various_sizes_and_algorithms() {
    let kek = ClientKek::generate();
    let sizes = [
        0usize,
        1,
        127,
        MIN_CHUNK_SIZE as usize,
        DEFAULT_CHUNK_SIZE as usize,
        DEFAULT_CHUNK_SIZE as usize + 1,
        DEFAULT_CHUNK_SIZE as usize * 3 + 517,
    ];

    for algo in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        for &size in &sizes {
            let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
            let params = sample_params(algo, DEFAULT_CHUNK_SIZE);
            let (header, encrypted) = encrypt_bytes(&plaintext, &kek, &params).unwrap();

            assert_eq!(header.plaintext_size, size as u64);
            let raw_header = header.encode().unwrap();
            assert_eq!(
                encrypted.len() as u64,
                header.expected_total_size(raw_header.len())
            );

            let decrypted = decrypt_full(&kek, &encrypted).unwrap();
            assert_eq!(
                decrypted, plaintext,
                "mismatch for algo={algo}, size={size}"
            );

            // Also test streaming decryptor
            let mut cursor = Cursor::new(&encrypted);
            let (hdr2, raw2) = EncHeader::decode(&mut cursor).unwrap();
            let dek2 = kek.unwrap_dek(&hdr2.wrapped_dek).unwrap();
            let dec2 = InMemoryDecryptor::new(hdr2, &raw2, dek2);
            let mut streamed = Vec::new();
            let written = dec2.decrypt_stream(&mut cursor, &mut streamed).unwrap();
            assert_eq!(written, size as u64);
            assert_eq!(streamed, plaintext);
        }
    }
}

#[test]
fn tamper_header_fields_fails() {
    let kek = ClientKek::generate();
    let plaintext = b"<html><body>Secret Elyvienne Content</body></html>";
    let params = sample_params(Algorithm::Aes256Gcm, MIN_CHUNK_SIZE);
    let (header, mut encrypted) = encrypt_bytes(plaintext, &kek, &params).unwrap();

    // Flip bit in key_version (bytes 8..12)
    encrypted[11] ^= 0x01;
    // Key version changed to 2 -> unwrap succeeds or fails, or AAD fails
    assert!(decrypt_full(&kek, &encrypted).is_err());
    encrypted[11] ^= 0x01;

    // Flip bit in plaintext_size (bytes 16..24)
    encrypted[23] ^= 0x01;
    assert!(decrypt_full(&kek, &encrypted).is_err());
    encrypted[23] ^= 0x01;

    // Flip bit in client_id (after byte 38)
    let client_id_offset = 38;
    assert!(client_id_offset < header.encode().unwrap().len());
    encrypted[client_id_offset] ^= 0x01;
    assert!(decrypt_full(&kek, &encrypted).is_err());
}

#[test]
fn tamper_ciphertext_tag_truncation_and_trailing_fails() {
    let kek = ClientKek::generate();
    let plaintext = vec![0x42u8; (MIN_CHUNK_SIZE as usize) * 2 + 100];
    let params = sample_params(Algorithm::Aes256Gcm, MIN_CHUNK_SIZE);
    let (header, encrypted) = encrypt_bytes(&plaintext, &kek, &params).unwrap();
    let header_len = header.encode().unwrap().len();

    // 1. Ciphertext bit flip
    let mut ct_flip = encrypted.clone();
    ct_flip[header_len + 10] ^= 0x80;
    assert!(decrypt_full(&kek, &ct_flip).is_err());

    // 2. Auth tag bit flip (last byte)
    let mut tag_flip = encrypted.clone();
    let last = tag_flip.len() - 1;
    tag_flip[last] ^= 0x01;
    assert!(decrypt_full(&kek, &tag_flip).is_err());

    // 3. Truncation
    let truncated = &encrypted[..encrypted.len() - 5];
    assert!(decrypt_full(&kek, truncated).is_err());

    // 4. Trailing data
    let mut trailing = encrypted.clone();
    trailing.push(0x00);
    assert!(decrypt_full(&kek, &trailing).is_err());
}

#[test]
fn tamper_chunk_swap_and_deletion_fails() {
    let kek = ClientKek::generate();
    let chunk_sz = MIN_CHUNK_SIZE as usize;
    let mut plaintext = Vec::with_capacity(chunk_sz * 3);
    plaintext.extend(vec![0xAAu8; chunk_sz]);
    plaintext.extend(vec![0xBBu8; chunk_sz]);
    plaintext.extend(vec![0xCCu8; chunk_sz]);

    let params = sample_params(Algorithm::ChaCha20Poly1305, MIN_CHUNK_SIZE);
    let (header, encrypted) = encrypt_bytes(&plaintext, &kek, &params).unwrap();
    let header_len = header.encode().unwrap().len();
    let stride = chunk_sz + TAG_LEN;

    // Swap chunk 0 and chunk 1
    let mut swapped = encrypted.clone();
    let (left, right) = swapped[header_len..].split_at_mut(stride);
    left.swap_with_slice(&mut right[..stride]);
    assert!(decrypt_full(&kek, &swapped).is_err());

    // Delete middle chunk (chunk 1)
    let mut deleted = Vec::new();
    deleted.extend_from_slice(&encrypted[..header_len + stride]);
    deleted.extend_from_slice(&encrypted[header_len + stride * 2..]);
    assert!(decrypt_full(&kek, &deleted).is_err());
}

#[test]
fn range_decryption_works_and_rejects_invalid_ranges() {
    let kek = ClientKek::generate();
    let chunk_sz = MIN_CHUNK_SIZE as usize;
    let plaintext: Vec<u8> = (0..(chunk_sz * 2 + 500)).map(|i| (i % 256) as u8).collect();
    let params = sample_params(Algorithm::Aes256Gcm, MIN_CHUNK_SIZE);
    let (header, encrypted) = encrypt_bytes(&plaintext, &kek, &params).unwrap();
    let raw_header = header.encode().unwrap();
    let header_len = raw_header.len();
    let dek = kek.unwrap_dek(&header.wrapped_dek).unwrap();
    let decryptor = InMemoryDecryptor::new(header, &raw_header, dek);

    let mut cursor = Cursor::new(&encrypted);

    // Within single chunk
    let r1 = decryptor
        .decrypt_range(&mut cursor, header_len, 100, 500)
        .unwrap();
    assert_eq!(r1.as_slice(), &plaintext[100..=500]);

    // Across chunk boundary
    let start = (chunk_sz - 128) as u64;
    let end = (chunk_sz + 256) as u64;
    let r2 = decryptor
        .decrypt_range(&mut cursor, header_len, start, end)
        .unwrap();
    assert_eq!(r2.as_slice(), &plaintext[start as usize..=end as usize]);

    // Last byte
    let last_idx = (plaintext.len() - 1) as u64;
    let r3 = decryptor
        .decrypt_range(&mut cursor, header_len, last_idx, last_idx)
        .unwrap();
    assert_eq!(
        r3.as_slice(),
        &plaintext[last_idx as usize..=last_idx as usize]
    );

    // Out of bounds / inverted ranges
    assert!(
        decryptor
            .decrypt_range(&mut cursor, header_len, 10, 5)
            .is_err()
    );
    assert!(
        decryptor
            .decrypt_range(&mut cursor, header_len, 0, plaintext.len() as u64)
            .is_err()
    );
}

#[test]
fn key_hierarchy_transport_wrap_and_ed25519_signing() {
    let master = MasterKey::generate();
    let kek = ClientKek::generate();
    let wrapped_kek = master.wrap_kek(&kek).unwrap();
    let unwrapped_kek = master.unwrap_kek(&wrapped_kek).unwrap();
    assert_eq!(kek.as_bytes(), unwrapped_kek.as_bytes());

    let dek = elyvienne_crypto::DataEncryptionKey::generate();
    let wrapped_dek = unwrapped_kek.wrap_dek(&dek).unwrap();
    let unwrapped_dek = unwrapped_kek.unwrap_dek(&wrapped_dek).unwrap();
    assert_eq!(dek.as_bytes(), unwrapped_dek.as_bytes());

    // Ephemeral X25519 transport wrap/unwrap
    let agent_eph = TransportEphemeralKeyPair::generate();
    let agent_pub = agent_eph.public_key_bytes();
    let (core_pub, transport_wrapped) =
        wrap_dek_for_transport(&dek, &agent_pub, "client_123", "/index.html", "req_001").unwrap();

    let recovered = agent_eph
        .unwrap_dek(
            &core_pub,
            &transport_wrapped,
            "client_123",
            "/index.html",
            "req_001",
        )
        .unwrap();
    assert_eq!(recovered.as_bytes(), dek.as_bytes());

    // Wrong request_id or resource_id must fail unwrap
    let agent_eph2 = TransportEphemeralKeyPair::generate();
    let (core_pub2, transport_wrapped2) = wrap_dek_for_transport(
        &dek,
        &agent_eph2.public_key_bytes(),
        "client_123",
        "/index.html",
        "req_002",
    )
    .unwrap();
    assert!(
        agent_eph2
            .unwrap_dek(
                &core_pub2,
                &transport_wrapped2,
                "client_123",
                "/index.html",
                "req_WRONG",
            )
            .is_err()
    );

    // Ed25519 sign & verify
    let signer = SigningKeyPair::generate();
    let msg = b"POST|/api/v1/decrypt/authorize|client_123|/index.html";
    let sig = signer.sign(msg);
    assert!(verify_signature(&signer.public_key_bytes(), msg, &sig).is_ok());
    assert!(verify_signature(&signer.public_key_bytes(), b"tampered", &sig).is_err());
}

#[test]
fn nonce_uniqueness_across_chunks_and_encryptions() {
    let kek = ClientKek::generate();
    let params = sample_params(Algorithm::Aes256Gcm, MIN_CHUNK_SIZE);
    let data = vec![1u8; MIN_CHUNK_SIZE as usize * 5];

    let (hdr1, _) = encrypt_bytes(&data, &kek, &params).unwrap();
    let (hdr2, _) = encrypt_bytes(&data, &kek, &params).unwrap();
    assert_ne!(hdr1.base_nonce, hdr2.base_nonce);

    let mut seen = HashSet::new();
    for idx in 0..hdr1.chunk_count() {
        assert!(seen.insert(derive_chunk_nonce(&hdr1.base_nonce, idx)));
        assert!(seen.insert(derive_chunk_nonce(&hdr2.base_nonce, idx)));
    }
}
