use crate::commands::encrypt::detect_mime;
use crate::commands::reencrypt::reencrypt_file_to_bytes;
use anyhow::Result;
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::{ClientKek, EncryptParams, encrypt_reader};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

pub fn create_zip_writer(dst: &Path) -> Result<ZipWriter<BufWriter<File>>> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(ZipWriter::new(BufWriter::new(File::create(dst)?)))
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_directory_to_zip(
    root: &Path,
    current: &Path,
    zip_writer: &mut ZipWriter<BufWriter<File>>,
    options: SimpleFileOptions,
    kek: &ClientKek,
    client_id: &str,
    key_version: KeyVersion,
    algorithm: Algorithm,
    chunk_size: u32,
) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            count += encrypt_directory_to_zip(
                root,
                &path,
                zip_writer,
                options,
                kek,
                client_id,
                key_version,
                algorithm,
                chunk_size,
            )?;
        } else if path.is_file() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == ".DS_Store")
            {
                continue;
            }
            let rel = path.strip_prefix(root)?;
            let rel_unix = rel
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let resource_id = format!("/{rel_unix}");
            let entry_name = format!("{rel_unix}.enc");

            zip_writer.start_file(&entry_name, options)?;
            let meta = fs::metadata(&path)?;
            let mut reader = BufReader::new(File::open(&path)?);
            encrypt_reader(
                &mut reader,
                meta.len(),
                zip_writer,
                kek,
                &EncryptParams {
                    client_id: client_id.to_string(),
                    resource_id,
                    content_type: detect_mime(&path),
                    key_version,
                    algorithm,
                    chunk_size,
                },
            )?;
            count += 1;
        }
    }
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
pub fn reencrypt_directory_to_zip(
    root: &Path,
    current: &Path,
    zip_writer: &mut ZipWriter<BufWriter<File>>,
    options: SimpleFileOptions,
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
            count += reencrypt_directory_to_zip(
                root,
                &path,
                zip_writer,
                options,
                old_kek,
                new_kek,
                new_key_version,
                algo_override,
                chunk_size_override,
            )?;
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("enc") {
            let rel = path.strip_prefix(root)?;
            let rel_unix = rel
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let enc_bytes = reencrypt_file_to_bytes(
                &path,
                old_kek,
                new_kek,
                new_key_version,
                algo_override,
                chunk_size_override,
            )?;
            zip_writer.start_file(&rel_unix, options)?;
            zip_writer.write_all(&enc_bytes)?;
            count += 1;
        }
    }
    Ok(count)
}
