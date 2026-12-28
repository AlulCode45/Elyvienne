use anyhow::{Context, Result, bail};
use elyvienne_crypto::{ClientKek, EncHeader, InMemoryDecryptor};
use serde_json::json;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;

pub fn run_inspect(input: PathBuf) -> Result<()> {
    let file = File::open(&input).with_context(|| format!("failed to open {}", input.display()))?;
    let mut reader = BufReader::new(file);
    let (header, raw) = EncHeader::decode(&mut reader)?;
    let out = json!({
        "format_version": header.format_version,
        "algorithm": header.algorithm.to_string(),
        "flags": header.flags,
        "key_version": header.key_version,
        "chunk_size": header.chunk_size,
        "chunk_count": header.chunk_count(),
        "plaintext_size": header.plaintext_size,
        "header_bytes": raw.len(),
        "expected_enc_size": header.expected_total_size(raw.len()),
        "base_nonce_hex": hex::encode(header.base_nonce),
        "client_id": header.client_id,
        "resource_id": header.resource_id,
        "content_type": header.content_type,
        "wrapped_dek_hex": hex::encode(header.wrapped_dek),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn run_verify(input: PathBuf, kek_hex: String) -> Result<()> {
    let kek = ClientKek::from_hex(&kek_hex).context("invalid --kek-hex")?;
    let file = File::open(&input).with_context(|| format!("failed to open {}", input.display()))?;
    let mut reader = BufReader::new(file);
    let (header, raw) = EncHeader::decode(&mut reader)?;
    let dek = kek.unwrap_dek(&header.wrapped_dek)?;
    let plaintext_size = header.plaintext_size;
    let resource_id = header.resource_id.clone();
    let decryptor = InMemoryDecryptor::new(header, &raw, dek);
    let verified_bytes = decryptor.decrypt_stream(&mut reader, &mut std::io::sink())?;
    if verified_bytes != plaintext_size {
        bail!("verified byte count mismatch: expected {plaintext_size}, got {verified_bytes}");
    }
    println!("OK: {resource_id} ({verified_bytes} bytes verified in memory)");
    Ok(())
}
