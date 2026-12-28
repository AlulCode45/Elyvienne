use crate::cli::KeyKind;
use anyhow::Result;
use elyvienne_crypto::{ClientKek, MasterKey, SigningKeyPair};
use serde_json::json;

pub fn run(kind: KeyKind) -> Result<()> {
    match kind {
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
    }
    Ok(())
}
