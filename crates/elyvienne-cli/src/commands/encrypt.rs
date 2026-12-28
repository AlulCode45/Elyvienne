use crate::archive::{create_zip_writer, encrypt_directory_to_zip};
use crate::cli::CliAlgorithm;
use crate::core_api::fetch_kek_from_core;
use anyhow::{Context, Result, bail};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::{ClientKek, EncryptParams, encrypt_reader};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

#[allow(clippy::too_many_arguments)]
pub fn run(
    input: PathBuf,
    output: PathBuf,
    client_id: String,
    kek_hex: Option<String>,
    core_url: Option<String>,
    admin_token: Option<String>,
    key_version: Option<KeyVersion>,
    resource_id: Option<String>,
    content_type: Option<String>,
    algorithm: CliAlgorithm,
    chunk_size: u32,
    zip: bool,
) -> Result<()> {
    let (resolved_kek_hex, resolved_version) = match kek_hex {
        Some(h) => (h, key_version.unwrap_or(1)),
        None => {
            let url = core_url.context(
                "either --kek-hex or both --core-url and --admin-token must be provided",
            )?;
            let tok = admin_token.context(
                "either --kek-hex or both --core-url and --admin-token must be provided",
            )?;
            let exported = fetch_kek_from_core(&url, &tok, &client_id, key_version)?;
            (exported.kek_hex, exported.key_version)
        }
    };

    let kek = ClientKek::from_hex(&resolved_kek_hex).context("invalid KEK hex")?;
    let algo: Algorithm = algorithm.into();

    if zip {
        let mut zip_writer = create_zip_writer(&output)?;
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let count = if input.is_file() {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("resource");
            let res_id = resource_id.unwrap_or_else(|| format!("/{name}"));
            let ct = content_type.unwrap_or_else(|| detect_mime(&input));
            let entry_name = format!("{name}.enc");
            zip_writer.start_file(&entry_name, options)?;
            let meta = fs::metadata(&input)?;
            let mut reader = BufReader::new(File::open(&input)?);
            encrypt_reader(
                &mut reader,
                meta.len(),
                &mut zip_writer,
                &kek,
                &EncryptParams {
                    client_id,
                    resource_id: res_id,
                    content_type: ct,
                    key_version: resolved_version,
                    algorithm: algo,
                    chunk_size,
                },
            )?;
            1
        } else if input.is_dir() {
            if resource_id.is_some() || content_type.is_some() {
                bail!("--resource-id and --content-type cannot be set when --input is a directory");
            }
            encrypt_directory_to_zip(
                &input,
                &input,
                &mut zip_writer,
                options,
                &kek,
                &client_id,
                resolved_version,
                algo,
                chunk_size,
            )?
        } else {
            bail!("input path does not exist: {}", input.display());
        };
        zip_writer.finish()?;
        println!(
            "Encrypted {count} file(s) into ZIP archive {}",
            output.display()
        );
    } else if input.is_file() {
        let res_id = resource_id.unwrap_or_else(|| {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("resource");
            format!("/{name}")
        });
        let ct = content_type.unwrap_or_else(|| detect_mime(&input));
        encrypt_single_file(
            &input,
            &output,
            &kek,
            EncryptParams {
                client_id,
                resource_id: res_id,
                content_type: ct,
                key_version: resolved_version,
                algorithm: algo,
                chunk_size,
            },
        )?;
        println!("Encrypted {} -> {}", input.display(), output.display());
    } else if input.is_dir() {
        if resource_id.is_some() || content_type.is_some() {
            bail!("--resource-id and --content-type cannot be set when --input is a directory");
        }
        let count = encrypt_directory(
            &input,
            &input,
            &output,
            &kek,
            &client_id,
            resolved_version,
            algo,
            chunk_size,
        )?;
        println!(
            "Encrypted {count} file(s) from {} -> {}",
            input.display(),
            output.display()
        );
    } else {
        bail!("input path does not exist: {}", input.display());
    }

    Ok(())
}

pub fn detect_mime(path: &Path) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

pub fn encrypt_single_file(
    src: &Path,
    dst: &Path,
    kek: &ClientKek,
    params: EncryptParams,
) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::metadata(src)?;
    let mut reader = BufReader::new(File::open(src)?);
    let mut writer = BufWriter::new(File::create(dst)?);
    encrypt_reader(&mut reader, meta.len(), &mut writer, kek, &params)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_directory(
    root: &Path,
    current: &Path,
    out_root: &Path,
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
            count += encrypt_directory(
                root,
                &path,
                out_root,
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

            let mut dst_name = rel.file_name().context("missing filename")?.to_os_string();
            dst_name.push(".enc");
            let dst_path = match rel.parent() {
                Some(p) if !p.as_os_str().is_empty() => out_root.join(p).join(dst_name),
                _ => out_root.join(dst_name),
            };

            let params = EncryptParams {
                client_id: client_id.to_string(),
                resource_id,
                content_type: detect_mime(&path),
                key_version,
                algorithm,
                chunk_size,
            };
            encrypt_single_file(&path, &dst_path, kek, params)?;
            count += 1;
        }
    }
    Ok(count)
}
