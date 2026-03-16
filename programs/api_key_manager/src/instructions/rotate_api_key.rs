use anchor_lang::prelude::*;
use crate::constants::*;
use crate::events::ApiKeyRotated;
use crate::state::{ApiKeyAccount, Registry};

#[derive(Accounts)]
#[instruction(old_key_hash: [u8; 32], new_key_hash: [u8; 32])]
pub struct RotateApiKey<'info> {
    #[account(
        seeds = [REGISTRY_SEED, authority.key().as_ref()],
        bump = registry.bump,
        has_one = authority,
    )]
    pub registry: Account<'info, Registry>,

    /// The old API key account — will be closed, rent returned to authority
    #[account(
        mut,
        seeds = [API_KEY_SEED, authority.key().as_ref(), old_key_hash.as_ref()],
        bump = old_api_key.bump,
        has_one = authority,
        close = authority,
    )]
    pub old_api_key: Account<'info, ApiKeyAccount>,

    /// The new API key account — initialized with same settings but new hash
    #[account(
        init,
        payer = authority,
        space = ApiKeyAccount::LEN,
        seeds = [API_KEY_SEED, authority.key().as_ref(), new_key_hash.as_ref()],
        bump
    )]
    pub new_api_key: Account<'info, ApiKeyAccount>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<RotateApiKey>,
    _old_key_hash: [u8; 32],
    new_key_hash: [u8; 32],
) -> Result<()> {
    let old = &ctx.accounts.old_api_key;
    let new_key = &mut ctx.accounts.new_api_key;
    let clock = Clock::get()?;

    // Copy all fields from old key, update hash and timestamps
    new_key.authority = old.authority;
    new_key.key_hash = new_key_hash;
    new_key.name = old.name;
    new_key.name_len = old.name_len;
    new_key.scopes = old.scopes;
    new_key.created_at = clock.unix_timestamp;
    new_key.expires_at = old.expires_at;
    new_key.is_revoked = false;
    new_key.total_uses = 0; // Reset usage on rotation
    new_key.max_uses_per_epoch = old.max_uses_per_epoch;
    new_key.bump = ctx.bumps.new_api_key;

    // Note: registry counts stay the same (one closed, one created = net zero)

    emit!(ApiKeyRotated {
        authority: ctx.accounts.authority.key(),
        api_key_account: ctx.accounts.new_api_key.key(),
        rotated_at: clock.unix_timestamp,
    });

    Ok(())
}
