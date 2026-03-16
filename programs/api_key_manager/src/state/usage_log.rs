use anchor_lang::prelude::*;

#[account]
#[derive(Default)]
pub struct UsageLog {
    /// The API key account this log belongs to
    pub api_key: Pubkey,
    /// The epoch number this log tracks
    pub epoch: u64,
    /// Number of uses in this epoch
    pub uses: u64,
    /// Bump seed for PDA derivation
    pub bump: u8,
}

impl UsageLog {
    /// 8 + 32 + 8 + 8 + 1 = 57
    pub const LEN: usize = 8 + 32 + 8 + 8 + 1;
}
