use anchor_lang::prelude::*;

#[event]
pub struct ApiKeyCreated {
    pub authority: Pubkey,
    pub api_key_account: Pubkey,
    pub name: String,
    pub scopes: u16,
    pub expires_at: i64,
    pub max_uses_per_epoch: u64,
}

#[event]
pub struct ApiKeyVerified {
    pub api_key_account: Pubkey,
    pub required_scope: u16,
    pub epoch: u64,
    pub uses_in_epoch: u64,
}

#[event]
pub struct ApiKeyRevoked {
    pub authority: Pubkey,
    pub api_key_account: Pubkey,
    pub revoked_at: i64,
}

#[event]
pub struct ApiKeyRotated {
    pub authority: Pubkey,
    pub api_key_account: Pubkey,
    pub rotated_at: i64,
}

#[event]
pub struct ApiKeyClosed {
    pub authority: Pubkey,
    pub api_key_account: Pubkey,
}
