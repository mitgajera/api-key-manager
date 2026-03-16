use anchor_lang::prelude::*;

#[account]
pub struct ApiKeyAccount {
    /// The authority who owns this API key
    pub authority: Pubkey,
    /// SHA-256 hash of the raw API key secret (32 bytes)
    pub key_hash: [u8; 32],
    /// Human-readable name for this key (max 32 bytes)
    pub name: [u8; 32],
    /// Length of the name (actual bytes used in name field)
    pub name_len: u8,
    /// Bitmask of granted scopes (read=0x01, write=0x02, delete=0x04, admin=0x08, webhook=0x10)
    pub scopes: u16,
    /// Unix timestamp when this key was created
    pub created_at: i64,
    /// Unix timestamp when this key expires (0 = never)
    pub expires_at: i64,
    /// Whether this key has been revoked
    pub is_revoked: bool,
    /// Total number of times this key has been used (all-time)
    pub total_uses: u64,
    /// Maximum uses per epoch (0 = unlimited)
    pub max_uses_per_epoch: u64,
    /// Bump seed for PDA derivation
    pub bump: u8,
}

impl ApiKeyAccount {
    /// 8 + 32 + 32 + 32 + 1 + 2 + 8 + 8 + 1 + 8 + 8 + 1 = 141
    pub const LEN: usize = 8 + 32 + 32 + 32 + 1 + 2 + 8 + 8 + 1 + 8 + 8 + 1;
}
