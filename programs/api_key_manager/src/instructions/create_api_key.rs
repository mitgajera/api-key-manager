use anchor_lang::prelude::*;
use crate::constants::*;
use crate::errors::ApiKeyError;
use crate::events::ApiKeyCreated;
use crate::state::{ApiKeyAccount, Registry};

#[derive(Accounts)]
#[instruction(key_hash: [u8; 32], name: String)]
pub struct CreateApiKey<'info> {
    #[account(
        mut,
        seeds = [REGISTRY_SEED, authority.key().as_ref()],
        bump = registry.bump,
        has_one = authority,
    )]
    pub registry: Account<'info, Registry>,

    #[account(
        init,
        payer = authority,
        space = ApiKeyAccount::LEN,
        seeds = [API_KEY_SEED, authority.key().as_ref(), key_hash.as_ref()],
        bump
    )]
    pub api_key_account: Account<'info, ApiKeyAccount>,

    #[account(mut)]
    pub authority: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<CreateApiKey>,
    key_hash: [u8; 32],
    name: String,
    scopes: u16,
    expires_at: i64,
    max_uses_per_epoch: u64,
) -> Result<()> {
    // Validate inputs
    require!(name.len() > 0, ApiKeyError::NameEmpty);
    require!(name.len() <= MAX_NAME_LEN, ApiKeyError::NameTooLong);
    require!(scopes > 0 && scopes <= SCOPE_ALL, ApiKeyError::InvalidScopes);

    let clock = Clock::get()?;
    if expires_at != 0 {
        require!(expires_at > clock.unix_timestamp, ApiKeyError::ExpiryInPast);
    }

    // Populate the API key account
    let api_key = &mut ctx.accounts.api_key_account;
    api_key.authority = ctx.accounts.authority.key();
    api_key.key_hash = key_hash;

    // Copy name bytes into fixed-size array
    let mut name_bytes = [0u8; 32];
    let name_slice = name.as_bytes();
    name_bytes[..name_slice.len()].copy_from_slice(name_slice);
    api_key.name = name_bytes;
    api_key.name_len = name_slice.len() as u8;

    api_key.scopes = scopes;
    api_key.created_at = clock.unix_timestamp;
    api_key.expires_at = expires_at;
    api_key.is_revoked = false;
    api_key.total_uses = 0;
    api_key.max_uses_per_epoch = max_uses_per_epoch;
    api_key.bump = ctx.bumps.api_key_account;

    // Update registry counters
    let registry = &mut ctx.accounts.registry;
    registry.total_keys_created = registry.total_keys_created.checked_add(1).unwrap();
    registry.active_key_count = registry.active_key_count.checked_add(1).unwrap();

    emit!(ApiKeyCreated {
        authority: ctx.accounts.authority.key(),
        api_key_account: ctx.accounts.api_key_account.key(),
        name,
        scopes,
        expires_at,
        max_uses_per_epoch,
    });

    Ok(())
}
