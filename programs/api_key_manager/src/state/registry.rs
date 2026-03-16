use anchor_lang::prelude::*;

#[account]
#[derive(Default)]
pub struct Registry {
    /// The authority who owns this registry
    pub authority: Pubkey,
    /// Total number of API keys created (including revoked/closed)
    pub total_keys_created: u64,
    /// Number of currently active (non-revoked, non-closed) keys
    pub active_key_count: u32,
    /// Bump seed for PDA derivation
    pub bump: u8,
}

impl Registry {
    /// 8 (discriminator) + 32 + 8 + 4 + 1 = 53
    pub const LEN: usize = 8 + 32 + 8 + 4 + 1;
}
