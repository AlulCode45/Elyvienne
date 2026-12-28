use anyhow::Result;
use clap::Parser;
use elyvienne_fuse::authorizer::{CoreAuthorizerConfig, CoreDekAuthorizer};
use elyvienne_fuse::config::FuseCliArgs;
use elyvienne_fuse::inode::{InodeTree, ROOT_INO};
use elyvienne_fuse::vfs::VirtualFs;
use tracing::info;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "elyvienne_fuse=info".into()),
        )
        .init();

    let args = FuseCliArgs::parse();
    let tree = InodeTree::scan(&args.storage_root, &args.client_id)?;
    let count = tree.file_count();

    let authorizer = CoreDekAuthorizer::new(CoreAuthorizerConfig {
        core_url: args.core_url,
        client_id: args.client_id,
        agent_signing_key_hex: args.agent_signing_key_hex,
        core_public_key_hex: args.core_public_key_hex,
        storage_root: args.storage_root.clone(),
        timeout_ms: args.timeout_ms,
        cache_capacity: args.cache_capacity,
        cache_ttl_secs: args.cache_ttl_secs,
        ca_cert_path: args.ca_cert,
        client_identity_pem_path: args.client_identity_pem,
        enable_sse_revocation: !args.disable_sse,
    })?;

    let vfs = VirtualFs::new(tree, authorizer);
    info!(
        files = count,
        mountpoint = %args.mountpoint.display(),
        "Elyvienne virtual filesystem tree initialized"
    );

    if args.dry_run {
        let entries = vfs.readdir(ROOT_INO)?;
        for entry in entries {
            println!("{} ({:?}, ino={})", entry.name, entry.kind, entry.ino);
        }
        return Ok(());
    }

    #[cfg(feature = "linux-fuse")]
    {
        elyvienne_fuse::fuse_driver::mount(vfs, &args.mountpoint, args.allow_other)?;
        Ok(())
    }

    #[cfg(not(feature = "linux-fuse"))]
    {
        let _ = vfs;
        anyhow::bail!(
            "Kernel FUSE mounting requires building with `--features linux-fuse` on Linux (use --dry-run to inspect the virtual inode tree)."
        );
    }
}
