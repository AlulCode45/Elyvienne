use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use elyvienne_common::api::{KeyExportRequest, KeyExportResponse};
use elyvienne_common::domain::{Algorithm, KeyVersion};
use elyvienne_crypto::{
    ClientKek, DEFAULT_CHUNK_SIZE, EncHeader, EncryptParams, InMemoryDecryptor, MasterKey,
    SigningKeyPair, encrypt_bytes, encrypt_reader,
};
use serde_json::json;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Parser)]
#[command(
    name = "elyvienne",
    version,
    about = "Elyvienne cryptographic CLI for .enc resource encryption and inspection"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyKind {
    Master,
    Kek,
    Ed25519,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAlgorithm {
    Aes256gcm,
    Chacha20,
}

impl From<CliAlgorithm> for Algorithm {
    fn from(val: CliAlgorithm) -> Self {
        match val {
            CliAlgorithm::Aes256gcm => Algorithm::Aes256Gcm,
            CliAlgorithm::Chacha20 => Algorithm::ChaCha20Poly1305,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a cryptographic key (master, kek, or ed25519)
    Keygen {
        #[arg(long, value_enum)]
        kind: KeyKind,
    },
    /// Encrypt a file or directory of website resources into .enc format
    Encrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        kek_hex: Option<String>,
        #[arg(long)]
        core_url: Option<String>,
        #[arg(long)]
        admin_token: Option<String>,
        #[arg(long)]
        key_version: Option<KeyVersion>,
        #[arg(long)]
        resource_id: Option<String>,
        #[arg(long)]
        content_type: Option<String>,
        #[arg(long, value_enum, default_value_t = CliAlgorithm::Aes256gcm)]
        algorithm: CliAlgorithm,
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
        /// Bundle encrypted .enc files directly into a .zip archive at --output
        #[arg(long, default_value_t = false)]
        zip: bool,
    },
    /// Re-encrypt .enc file(s) in memory from an old KEK to a new KEK/key_version
    Reencrypt {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        old_kek_hex: String,
        #[arg(long)]
        new_kek_hex: String,
        #[arg(long)]
        new_key_version: KeyVersion,
        #[arg(long, value_enum)]
        algorithm: Option<CliAlgorithm>,
        #[arg(long)]
        chunk_size: Option<u32>,
        /// Bundle re-encrypted .enc files directly into a .zip archive at --output
        #[arg(long, default_value_t = false)]
        zip: bool,
    },
    /// Inspect an .enc file header without decrypting
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
    /// Verify an .enc file in memory using the client KEK (writes no plaintext to disk)
    Verify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        kek_hex: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { kind } => match kind {
            KeyKind::Master => {
                let key = MasterKey::generate();
                println!("{}", hex::encode(key.as_bytes()));
            }
            KeyKind::Kek => {
                let key = ClientKek::generate();
                println!("{}", hex::encode(key.as_bytes()));
            }
            KeyKind::Ed25519 => {
                let kp = SigningKeyPair::generate();
                let out = json!({
                    "secret_hex": hex::encode(*kp.secret_bytes()),
                    "public_hex": hex::encode(kp.public_key_bytes()),
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
        },
        Commands::Encrypt {
            input,
            output,
            client_id,
            kek_hex,
            core_url,
            admin_token,
            key_version,
            resource_id,
            content_type,
            algorithm,
            chunk_size,
            zip,
        } => {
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
                let options =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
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
                        bail!(
                            "--resource-id and --content-type cannot be set when --input is a directory"
                        );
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
                    bail!(
                        "--resource-id and --content-type cannot be set when --input is a directory"
                    );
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
        }
        Commands::Reencrypt {
            input,
            output,
            old_kek_hex,
            new_kek_hex,
            new_key_version,
            algorithm,
            chunk_size,
            zip,
        } => {
            let old_kek = ClientKek::from_hex(&old_kek_hex).context("invalid --old-kek-hex")?;
            let new_kek = ClientKek::from_hex(&new_kek_hex).context("invalid --new-kek-hex")?;
            let algo_override: Option<Algorithm> = algorithm.map(Into::into);

            if zip {
                let mut zip_writer = create_zip_writer(&output)?;
                let options =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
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
        }
        Commands::Inspect { input } => {
            let file = File::open(&input)
                .with_context(|| format!("failed to open {}", input.display()))?;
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
        }
        Commands::Verify { input, kek_hex } => {
            let kek = ClientKek::from_hex(&kek_hex).context("invalid --kek-hex")?;
            let file = File::open(&input)
                .with_context(|| format!("failed to open {}", input.display()))?;
            let mut reader = BufReader::new(file);
            let (header, raw) = EncHeader::decode(&mut reader)?;
            let dek = kek.unwrap_dek(&header.wrapped_dek)?;
            let plaintext_size = header.plaintext_size;
            let resource_id = header.resource_id.clone();
            let decryptor = InMemoryDecryptor::new(header, &raw, dek);
            let verified_bytes = decryptor.decrypt_stream(&mut reader, &mut std::io::sink())?;
            if verified_bytes != plaintext_size {
                bail!(
                    "verified byte count mismatch: expected {plaintext_size}, got {verified_bytes}"
                );
            }
            println!("OK: {resource_id} ({verified_bytes} bytes verified in memory)");
        }
    }

    Ok(())
}

fn fetch_kek_from_core(
    core_url: &str,
    admin_token: &str,
    client_id: &str,
    key_version: Option<KeyVersion>,
) -> Result<KeyExportResponse> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let endpoint = format!(
            "{}/api/v1/clients/{client_id}/keys/export",
            core_url.trim_end_matches('/')
        );
        let resp = reqwest::Client::new()
            .post(&endpoint)
            .bearer_auth(admin_token)
            .json(&KeyExportRequest { key_version })
            .send()
            .await
            .context("failed to contact Elyvienne Core for KEK export")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Core returned HTTP {status} during KEK export: {body}");
        }

        resp.json::<KeyExportResponse>()
            .await
            .context("invalid KEK export JSON from Core")
    })
}

fn detect_mime(path: &Path) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

fn encrypt_single_file(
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
fn encrypt_directory(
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

fn create_zip_writer(dst: &Path) -> Result<ZipWriter<BufWriter<File>>> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(ZipWriter::new(BufWriter::new(File::create(dst)?)))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_directory_to_zip(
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

fn reencrypt_file_to_bytes(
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

#[allow(clippy::too_many_arguments)]
fn reencrypt_directory_to_zip(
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

fn reencrypt_single_file(
    src: &Path,
    dst: &Path,
    old_kek: &ClientKek,
    new_kek: &ClientKek,
    new_key_version: KeyVersion,
    algo_override: Option<Algorithm>,
    chunk_size_override: Option<u32>,
) -> Result<()> {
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
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst, enc_bytes)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reencrypt_directory(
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
