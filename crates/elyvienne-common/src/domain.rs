use serde::{Deserialize, Serialize};
use std::fmt;

pub type KeyVersion = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientStatus {
    Active,
    Suspended,
    Revoked,
    Expired,
}

impl fmt::Display for ClientStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "ACTIVE"),
            Self::Suspended => write!(f, "SUSPENDED"),
            Self::Revoked => write!(f, "REVOKED"),
            Self::Expired => write!(f, "EXPIRED"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyStatus {
    Active,
    DecryptOnly,
    Revoked,
}

impl fmt::Display for KeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "ACTIVE"),
            Self::DecryptOnly => write!(f, "DECRYPT_ONLY"),
            Self::Revoked => write!(f, "REVOKED"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "AES-256-GCM")]
    Aes256Gcm,
    #[serde(rename = "ChaCha20-Poly1305")]
    ChaCha20Poly1305,
}

impl Algorithm {
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Aes256Gcm => 0x01,
            Self::ChaCha20Poly1305 => 0x02,
        }
    }

    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x01 => Some(Self::Aes256Gcm),
            0x02 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aes256Gcm => write!(f, "AES-256-GCM"),
            Self::ChaCha20Poly1305 => write!(f, "ChaCha20-Poly1305"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdminRole {
    Viewer,
    Operator,
    SecurityAdmin,
}

impl AdminRole {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Operator => 2,
            Self::SecurityAdmin => 3,
        }
    }

    pub const fn permits(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }
}

impl fmt::Display for AdminRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Viewer => write!(f, "VIEWER"),
            Self::Operator => write!(f, "OPERATOR"),
            Self::SecurityAdmin => write!(f, "SECURITY_ADMIN"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_byte_roundtrip() {
        for algo in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
            let b = algo.to_u8();
            assert_eq!(Algorithm::from_u8(b), Some(algo));
        }
        assert_eq!(Algorithm::from_u8(0x00), None);
        assert_eq!(Algorithm::from_u8(0xFF), None);
    }

    #[test]
    fn domain_serde_roundtrip() {
        let status = ClientStatus::Suspended;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"SUSPENDED\"");
        assert_eq!(serde_json::from_str::<ClientStatus>(&json).unwrap(), status);

        let key_status = KeyStatus::DecryptOnly;
        let json = serde_json::to_string(&key_status).unwrap();
        assert_eq!(json, "\"DECRYPT_ONLY\"");
        assert_eq!(
            serde_json::from_str::<KeyStatus>(&json).unwrap(),
            key_status
        );

        let algo = Algorithm::Aes256Gcm;
        let json = serde_json::to_string(&algo).unwrap();
        assert_eq!(json, "\"AES-256-GCM\"");
        assert_eq!(serde_json::from_str::<Algorithm>(&json).unwrap(), algo);

        let algo2 = Algorithm::ChaCha20Poly1305;
        let json2 = serde_json::to_string(&algo2).unwrap();
        assert_eq!(json2, "\"ChaCha20-Poly1305\"");
        assert_eq!(serde_json::from_str::<Algorithm>(&json2).unwrap(), algo2);
    }
}
