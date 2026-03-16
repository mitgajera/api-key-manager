use anchor_lang::prelude::*;
use crate::constants::*;
use crate::errors::ApiKeyError;
use crate::events::ApiKeyVerified;
use crate::state::{ApiKeyAccount, UsageLog};

#[derive(Accounts)]
#[instruction(key_hash: [u8; 32], required_scope: u16, epoch: u64)]
pub struct VerifyApiKey<'info> {
    #[account(
        mut,
        seeds = [API_KEY_SEED, api_key_account.authority.as_ref(), key_hash.as_ref()],
        bump = api_key_account.bump,
    )]
    pub api_key_account: Account<'info, ApiKeyAccount>,

    #[account(
        init_if_needed,
        payer = payer,
        space = UsageLog::LEN,
        seeds = [
            USAGE_SEED,
            api_key_account.key().as_ref(),
            &epoch.to_le_bytes(),
        ],
        bump
    )]
    pub usage_log: Account<'info, UsageLog>,

    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<VerifyApiKey>,
    _key_hash: [u8; 32],
    required_scope: u16,
    epoch: u64,
) -> Result<()> {
    let api_key = &ctx.accounts.api_key_account;
    let clock = Clock::get()?;

    // Validate that the passed epoch matches the current epoch
    require!(epoch == clock.epoch, ApiKeyError::InvalidEpoch);

    // 1. Check revocation first (fail fast)
    require!(!api_key.is_revoked, ApiKeyError::KeyRevoked);

    // 2. Check expiry
    if api_key.expires_at != 0 {
        require!(clock.unix_timestamp < api_key.expires_at, ApiKeyError::KeyExpired);
    }

    // 3. Check scope
    require!(
        api_key.scopes & required_scope == required_scope,
        ApiKeyError::InsufficientScope
    );

    // 4. Check and update quota
    let usage_log = &mut ctx.accounts.usage_log;

    // Initialize if this is a new epoch log
    if usage_log.api_key == Pubkey::default() {
        usage_log.api_key = ctx.accounts.api_key_account.key();
        usage_log.epoch = clock.epoch;
        usage_log.uses = 0;
        usage_log.bump = ctx.bumps.usage_log;
    }

    // Enforce quota if set
    if api_key.max_uses_per_epoch > 0 {
        require!(
            usage_log.uses < api_key.max_uses_per_epoch,
            ApiKeyError::QuotaExceeded
        );
    }

    // 5. Increment usage counters
    usage_log.uses = usage_log.uses.checked_add(1).unwrap();

    let api_key_mut = &mut ctx.accounts.api_key_account;
    api_key_mut.total_uses = api_key_mut.total_uses.checked_add(1).unwrap();

    emit!(ApiKeyVerified {
        api_key_account: ctx.accounts.api_key_account.key(),
        required_scope,
        epoch: clock.epoch,
        uses_in_epoch: usage_log.uses,
    });

    Ok(())
}
