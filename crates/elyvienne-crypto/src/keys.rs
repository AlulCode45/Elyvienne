use crate::error::CryptoError;
use aes_kw::KekAes256;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use elyvienne_common::domain::{KeyStatus, KeyVersion};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const TRANSPORT_HKDF_INFO: &[u8] = b"elyvienne-v1-dek-transport";

/// A 256-bit secret key wrapped in `Zeroizing` with redacted `Debug` output.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretKey32(Zeroizing<[u8; 32]>);

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

impl SecretKey32 {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
        let decoded = hex::decode(hex_str.trim()).map_err(|_| CryptoError::InvalidKeyLength)?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self::from_bytes(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

macro_rules! define_key_type {
    ($name:ident) => {
        #[derive(Clone, Zeroize)]
        #[zeroize(drop)]
        pub struct $name(SecretKey32);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED])", stringify!($name))
            }
        }

        impl $name {
            pub fn generate() -> Self {
                Self(SecretKey32::generate())
            }

            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(SecretKey32::from_bytes(bytes))
            }

            pub fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
                Ok(Self(SecretKey32::from_hex(hex_str)?))
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }
        }
    };
}

define_key_type!(MasterKey);
define_key_type!(ClientKek);
define_key_type!(DataEncryptionKey);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedKek {
    pub client_id: String,
    pub key_version: KeyVersion,
    pub wrapped_kek: [u8; 40],
    pub status: KeyStatus,
}

impl MasterKey {
    /// Wraps a Client KEK using AES-256-KW (RFC 3394).
    pub fn wrap_kek(&self, kek: &ClientKek) -> Result<[u8; 40], CryptoError> {
        let wrapper = KekAes256::from(*self.as_bytes());
        let mut out = [0u8; 40];
        wrapper
            .wrap(kek.as_bytes(), &mut out)
            .map_err(|_| CryptoError::KeyWrapFailed)?;
        Ok(out)
    }

    /// Unwraps a Client KEK using AES-256-KW (RFC 3394).
    pub fn unwrap_kek(&self, wrapped_kek: &[u8; 40]) -> Result<ClientKek, CryptoError> {
        let wrapper = KekAes256::from(*self.as_bytes());
        let mut out = Zeroizing::new([0u8; 32]);
        wrapper
            .unwrap(wrapped_kek, out.as_mut())
            .map_err(|_| CryptoError::KeyUnwrapFailed)?;
        Ok(ClientKek::from_bytes(*out))
    }
}

impl ClientKek {
    /// Wraps a Resource DEK using AES-256-KW (RFC 3394).
    pub fn wrap_dek(&self, dek: &DataEncryptionKey) -> Result<[u8; 40], CryptoError> {
        let wrapper = KekAes256::from(*self.as_bytes());
        let mut out = [0u8; 40];
        wrapper
            .wrap(dek.as_bytes(), &mut out)
            .map_err(|_| CryptoError::KeyWrapFailed)?;
        Ok(out)
    }

    /// Unwraps a Resource DEK using AES-256-KW (RFC 3394).
    pub fn unwrap_dek(&self, wrapped_dek: &[u8; 40]) -> Result<DataEncryptionKey, CryptoError> {
        let wrapper = KekAes256::from(*self.as_bytes());
        let mut out = Zeroizing::new([0u8; 32]);
        wrapper
            .unwrap(wrapped_dek, out.as_mut())
            .map_err(|_| CryptoError::KeyUnwrapFailed)?;
        Ok(DataEncryptionKey::from_bytes(*out))
    }
}

fn derive_transport_kek(
    shared_secret: &[u8; 32],
    client_id: &str,
    resource_id: &str,
    request_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(client_id.as_bytes());
    salt_hasher.update(b"|");
    salt_hasher.update(resource_id.as_bytes());
    salt_hasher.update(b"|");
    salt_hasher.update(request_id.as_bytes());
    let salt = salt_hasher.finalize();

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut transport_kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(TRANSPORT_HKDF_INFO, transport_kek.as_mut())
        .map_err(|_| CryptoError::KeyWrapFailed)?;
    Ok(transport_kek)
}

/// Agent-side ephemeral X25519 keypair for receiving a transport-wrapped DEK from Core.
pub struct TransportEphemeralKeyPair {
    secret: X25519StaticSecret,
    public: X25519PublicKey,
}

impl fmt::Debug for TransportEphemeralKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportEphemeralKeyPair")
            .field("public", &hex::encode(self.public.as_bytes()))
            .finish_non_exhaustive()
    }
}

impl TransportEphemeralKeyPair {
    pub fn generate() -> Self {
        let secret = X25519StaticSecret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    pub fn unwrap_dek(
        self,
        core_ephemeral_pubkey: &[u8; 32],
        transport_wrapped_dek: &[u8; 40],
        client_id: &str,
        resource_id: &str,
        request_id: &str,
    ) -> Result<DataEncryptionKey, CryptoError> {
        let peer_pub = X25519PublicKey::from(*core_ephemeral_pubkey);
        let shared = self.secret.diffie_hellman(&peer_pub);
        let transport_kek =
            derive_transport_kek(shared.as_bytes(), client_id, resource_id, request_id)?;

        let wrapper = KekAes256::from(*transport_kek);
        let mut dek_bytes = Zeroizing::new([0u8; 32]);
        wrapper
            .unwrap(transport_wrapped_dek, dek_bytes.as_mut())
            .map_err(|_| CryptoError::KeyUnwrapFailed)?;
        Ok(DataEncryptionKey::from_bytes(*dek_bytes))
    }
}

/// Core-side ephemeral X25519 + HKDF-SHA-256 + AES-256-KW transport wrapper for DEK delivery.
pub fn wrap_dek_for_transport(
    dek: &DataEncryptionKey,
    agent_ephemeral_pubkey: &[u8; 32],
    client_id: &str,
    resource_id: &str,
    request_id: &str,
) -> Result<([u8; 32], [u8; 40]), CryptoError> {
    let core_secret = X25519StaticSecret::random_from_rng(OsRng);
    let core_public = X25519PublicKey::from(&core_secret);
    let agent_pub = X25519PublicKey::from(*agent_ephemeral_pubkey);

    let shared = core_secret.diffie_hellman(&agent_pub);
    let transport_kek =
        derive_transport_kek(shared.as_bytes(), client_id, resource_id, request_id)?;

    let wrapper = KekAes256::from(*transport_kek);
    let mut wrapped = [0u8; 40];
    wrapper
        .wrap(dek.as_bytes(), &mut wrapped)
        .map_err(|_| CryptoError::KeyWrapFailed)?;

    Ok((*core_public.as_bytes(), wrapped))
}

/// Ed25519 signing keypair for Agent requests and Core authorization responses.
pub struct SigningKeyPair {
    signing_key: SigningKey,
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("public_key", &hex::encode(self.public_key_bytes()))
            .finish_non_exhaustive()
    }
}

impl SigningKeyPair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    pub fn from_bytes(secret_bytes: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        Self { signing_key }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
        let decoded = hex::decode(hex_str.trim()).map_err(|_| CryptoError::InvalidKeyLength)?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self::from_bytes(arr))
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

pub fn verify_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|_| CryptoError::SignatureVerificationFailed)?;
    let signature = Signature::from_bytes(signature_bytes);
    verifying_key
        .verify(message, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}
