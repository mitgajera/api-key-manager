use anchor_lang::prelude::*;

pub mod constants;
pub mod errors;
pub mod events;
pub mod instructions;
pub mod state;

use instructions::*;

declare_id!("9SauS1kZkhCpsPSaw2quUuyrRxAjAudXcBHgetHpAy3f");

#[program]
pub mod api_key_manager {
    use super::*;

    /// Initialize a registry for the signing authority.
    /// Each authority gets one registry that tracks all their API keys.
    pub fn initialize_registry(ctx: Context<InitializeRegistry>) -> Result<()> {
        instructions::initialize_registry::handler(ctx)
    }

    /// Create a new API key with the given hash, name, scopes, expiry, and quota.
    /// The raw key secret never touches the chain — only its SHA-256 hash is stored.
    pub fn create_api_key(
        ctx: Context<CreateApiKey>,
        key_hash: [u8; 32],
        name: String,
        scopes: u16,
        expires_at: i64,
        max_uses_per_epoch: u64,
    ) -> Result<()> {
        instructions::create_api_key::handler(ctx, key_hash, name, scopes, expires_at, max_uses_per_epoch)
    }

    /// Verify an API key: checks revocation, expiry, scope, and quota.
    /// Increments usage counters on success. This is what services call via CPI.
    pub fn verify_api_key(
        ctx: Context<VerifyApiKey>,
        key_hash: [u8; 32],
        required_scope: u16,
        epoch: u64,
    ) -> Result<()> {
        instructions::verify_api_key::handler(ctx, key_hash, required_scope, epoch)
    }

    /// Revoke an API key. Immediately prevents all future verifications.
    /// Only the key's authority can revoke.
    pub fn revoke_api_key(ctx: Context<RevokeApiKey>, key_hash: [u8; 32]) -> Result<()> {
        instructions::revoke_api_key::handler(ctx, key_hash)
    }

    /// Rotate an API key: closes the old key account and creates a new one
    /// with the same settings but a new hash. Resets usage counters.
    pub fn rotate_api_key(
        ctx: Context<RotateApiKey>,
        old_key_hash: [u8; 32],
        new_key_hash: [u8; 32],
    ) -> Result<()> {
        instructions::rotate_api_key::handler(ctx, old_key_hash, new_key_hash)
    }

    /// Close an API key account and reclaim rent.
    /// Only the key's authority can close.
    pub fn close_api_key(ctx: Context<CloseApiKey>, key_hash: [u8; 32]) -> Result<()> {
        instructions::close_api_key::handler(ctx, key_hash)
    }
}
