use anchor_lang::prelude::*;
use crate::constants::*;
use crate::errors::ApiKeyError;
use crate::events::ApiKeyRevoked;
use crate::state::{ApiKeyAccount, Registry};

#[derive(Accounts)]
#[instruction(key_hash: [u8; 32])]
pub struct RevokeApiKey<'info> {
    #[account(
        mut,
        seeds = [REGISTRY_SEED, authority.key().as_ref()],
        bump = registry.bump,
        has_one = authority,
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        mut,
        seeds = [API_KEY_SEED, authority.key().as_ref(), key_hash.as_ref()],
        bump = api_key_account.bump,
        has_one = authority,
    )]
    pub api_key_account: Account<'info, ApiKeyAccount>,

    pub authority: Signer<'info>,
}

pub fn handler(ctx: Context<RevokeApiKey>, _key_hash: [u8; 32]) -> Result<()> {
    let api_key = &mut ctx.accounts.api_key_account;

    require!(!api_key.is_revoked, ApiKeyError::AlreadyRevoked);

    api_key.is_revoked = true;

    let registry = &mut ctx.accounts.registry;
    registry.active_key_count = registry.active_key_count.saturating_sub(1);

    let clock = Clock::get()?;
    emit!(ApiKeyRevoked {
        authority: ctx.accounts.authority.key(),
        api_key_account: ctx.accounts.api_key_account.key(),
        revoked_at: clock.unix_timestamp,
    });

    Ok(())
}
