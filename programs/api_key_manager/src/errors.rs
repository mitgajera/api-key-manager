use anchor_lang::prelude::*;

#[error_code]
pub enum ApiKeyError {
    #[msg("API key has been revoked")]
    KeyRevoked,

    #[msg("API key has expired")]
    KeyExpired,

    #[msg("API key does not have the required scope")]
    InsufficientScope,

    #[msg("Usage quota exceeded for this epoch")]
    QuotaExceeded,

    #[msg("Invalid scope bitmask: contains undefined bits")]
    InvalidScopes,

    #[msg("Key name is too long (max 32 bytes)")]
    NameTooLong,

    #[msg("Key name cannot be empty")]
    NameEmpty,

    #[msg("API key is already revoked")]
    AlreadyRevoked,

    #[msg("Expiry timestamp must be in the future")]
    ExpiryInPast,

    #[msg("Key hash mismatch")]
    KeyHashMismatch,

    #[msg("Provided epoch does not match current epoch")]
    InvalidEpoch,
}
