use anchor_lang::prelude::*;
use crate::constants::*;
use crate::events::ApiKeyClosed;
use crate::state::{ApiKeyAccount, Registry};

#[derive(Accounts)]
#[instruction(key_hash: [u8; 32])]
pub struct CloseApiKey<'info> {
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
        close = authority,
    )]
    pub api_key_account: Account<'info, ApiKeyAccount>,

    #[account(mut)]
    pub authority: Signer<'info>,
}

pub fn handler(ctx: Context<CloseApiKey>, _key_hash: [u8; 32]) -> Result<()> {
    let api_key = &ctx.accounts.api_key_account;

    // Only decrement active count if the key wasn't already revoked
    if !api_key.is_revoked {
        let registry = &mut ctx.accounts.registry;
        registry.active_key_count = registry.active_key_count.saturating_sub(1);
    }

    emit!(ApiKeyClosed {
        authority: ctx.accounts.authority.key(),
        api_key_account: ctx.accounts.api_key_account.key(),
    });

    Ok(())
}
