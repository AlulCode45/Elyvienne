use crate::archive::{create_zip_writer, reencrypt_directory_to_zip};
use crate::cli::CliAlgorithm;
use anyhow::{Context, Result, bail};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::{ClientKek, EncHeader, EncryptParams, InMemoryDecryptor, encrypt_bytes};
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

#[allow(clippy::too_many_arguments)]
pub fn run(
    input: PathBuf,
    output: PathBuf,
    old_kek_hex: String,
    new_kek_hex: String,
    new_key_version: KeyVersion,
    algorithm: Option<CliAlgorithm>,
    chunk_size: Option<u32>,
    zip: bool,
) -> Result<()> {
    let old_kek = ClientKek::from_hex(&old_kek_hex).context("invalid --old-kek-hex")?;
    let new_kek = ClientKek::from_hex(&new_kek_hex).context("invalid --new-kek-hex")?;
    let algo_override: Option<Algorithm> = algorithm.map(Into::into);

    if zip {
        let mut zip_writer = create_zip_writer(&output)?;
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let count = if input.is_file() {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .context("missing filename")?;
            let enc_bytes = reencrypt_file_to_bytes(
                &input,
                &old_kek,
                &new_kek,
                new_key_version,
                algo_override,
                chunk_size,
            )?;
            zip_writer.start_file(name, options)?;
            zip_writer.write_all(&enc_bytes)?;
            1
        } else if input.is_dir() {
            reencrypt_directory_to_zip(
                &input,
                &input,
                &mut zip_writer,
                options,
                &old_kek,
                &new_kek,
                new_key_version,
                algo_override,
                chunk_size,
            )?
        } else {
            bail!("input path does not exist: {}", input.display());
        };
        zip_writer.finish()?;
        println!(
            "Re-encrypted {count} file(s) into ZIP archive {} (key_version={new_key_version})",
            output.display()
        );
    } else if input.is_file() {
        reencrypt_single_file(
            &input,
            &output,
            &old_kek,
            &new_kek,
            new_key_version,
            algo_override,
            chunk_size,
        )?;
        println!(
            "Re-encrypted {} -> {} (key_version={new_key_version})",
            input.display(),
            output.display()
        );
    } else if input.is_dir() {
        let count = reencrypt_directory(
            &input,
            &input,
            &output,
            &old_kek,
            &new_kek,
            new_key_version,
            algo_override,
            chunk_size,
        )?;
        println!(
            "Re-encrypted {count} file(s) from {} -> {} (key_version={new_key_version})",
            input.display(),
            output.display()
        );
    } else {
        bail!("input path does not exist: {}", input.display());
    }

    Ok(())
}

pub fn reencrypt_file_to_bytes(
    src: &Path,
    old_kek: &ClientKek,
    new_kek: &ClientKek,
    new_key_version: KeyVersion,
    algo_override: Option<Algorithm>,
    chunk_size_override: Option<u32>,
) -> Result<Vec<u8>> {
    let mut reader = BufReader::new(File::open(src)?);
    let (header, raw) = EncHeader::decode(&mut reader)?;
    let dek = old_kek.unwrap_dek(&header.wrapped_dek)?;
    let params = EncryptParams {
        client_id: header.client_id.clone(),
        resource_id: header.resource_id.clone(),
        content_type: header.content_type.clone(),
        key_version: new_key_version,
        algorithm: algo_override.unwrap_or(header.algorithm),
        chunk_size: chunk_size_override.unwrap_or(header.chunk_size),
    };
    let decryptor = InMemoryDecryptor::new(header, &raw, dek);
    let plaintext = decryptor.decrypt_all_from_reader(&mut reader)?;
    let (_new_hdr, enc_bytes) = encrypt_bytes(&plaintext, new_kek, &params)?;
    Ok(enc_bytes)
}

pub fn reencrypt_single_file(
    src: &Path,
    dst: &Path,
    old_kek: &ClientKek,
    new_kek: &ClientKek,
    new_key_version: KeyVersion,
    algo_override: Option<Algorithm>,
    chunk_size_override: Option<u32>,
) -> Result<()> {
    let enc_bytes = reencrypt_file_to_bytes(
        src,
        old_kek,
        new_kek,
        new_key_version,
        algo_override,
        chunk_size_override,
    )?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst, enc_bytes)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn reencrypt_directory(
    root: &Path,
    current: &Path,
    out_root: &Path,
    old_kek: &ClientKek,
    new_kek: &ClientKek,
    new_key_version: KeyVersion,
    algo_override: Option<Algorithm>,
    chunk_size_override: Option<u32>,
) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            count += reencrypt_directory(
                root,
                &path,
                out_root,
                old_kek,
                new_kek,
                new_key_version,
                algo_override,
                chunk_size_override,
            )?;
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("enc") {
            let rel = path.strip_prefix(root)?;
            let dst_path = out_root.join(rel);
            reencrypt_single_file(
                &path,
                &dst_path,
                old_kek,
                new_kek,
                new_key_version,
                algo_override,
                chunk_size_override,
            )?;
            count += 1;
        }
    }
    Ok(count)
}
