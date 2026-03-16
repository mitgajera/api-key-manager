# On-Chain API Key Management System

A production backend pattern — **API key management** — rebuilt as a Solana on-chain program using Anchor (Rust). This project demonstrates how Solana can serve as a trustless, auditable distributed state machine for traditional Web2 backend logic.

**Program ID**: [`9SauS1kZkhCpsPSaw2quUuyrRxAjAudXcBHgetHpAy3f`](https://explorer.solana.com/address/9SauS1kZkhCpsPSaw2quUuyrRxAjAudXcBHgetHpAy3f?cluster=devnet)

---

## Table of Contents

- [How This Works in Web2](#how-this-works-in-web2)
- [How This Works on Solana](#how-this-works-on-solana)
- [Tradeoffs & Constraints](#tradeoffs--constraints)
- [Account Model & PDA Design](#account-model--pda-design)
- [Instructions](#instructions)
- [Security Analysis](#security-analysis)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [CLI Usage](#cli-usage)
- [Testing](#testing)
- [Devnet Deployment](#devnet-deployment)

---

## How This Works in Web2

In a traditional backend, API key management involves:

```
┌─────────────┐        ┌────────────────────┐       ┌──────────────┐
│  Client App │────▶  |   API Gateway      | ─────▶│   Backend    │
│  (sends key)│        │  • lookup hash     │       │   Service    │
└─────────────┘        │  • check scopes    │       └──────────────┘
                       │  • enforce quota   │
                       │  • log request     │
                       └────────┬───────────┘
                                │
                       ┌────────▼───────────┐
                       │  PostgreSQL/Redis  │
                       │  • key hashes      │
                       │  • scopes (RBAC)   │
                       │  • rate counters   │
                       └────────────────────┘
```

1. **Key Storage**: Hashed keys stored in PostgreSQL/Redis with metadata (name, scopes, expiry)
2. **Validation**: API gateway middleware intercepts requests, looks up the key hash, checks permissions
3. **Rate Limiting**: Redis counters with TTL-based expiry (sliding window or token bucket)
4. **Revocation**: Database flag flip + cache invalidation across all gateway nodes
5. **Audit Trail**: Application logs shipped to ELK/Datadog — can be tampered with by operators

The trust model: **you trust the server operator**. Key validation, quota enforcement, and audit logs all depend on the backend being honest.

---

## How This Works on Solana

This program reimagines the same system using Solana's account model:

```
┌──────────────┐       ┌─────────────────────────────────────────┐
│  Client App  │──────▶│        Solana Program (on-chain)       │
│  (sends hash)│       │                                         │
└──────────────┘       │  verify_api_key(hash, scope, epoch)     │
                       │    ├─ is_revoked?  → KeyRevoked         │
                       │    ├─ expired?     → KeyExpired         │
                       │    ├─ has scope?   → InsufficientScope  │
                       │    ├─ quota left?  → QuotaExceeded      │
                       │    └─ OK: increment counters, emit event│
                       └──────────────┬──────────────────────────┘
                                      │
                       ┌──────────────▼──────────────────────────┐
                       │         PDA Accounts (on-chain state)   │
                       │  • Registry    → tracks all keys        │
                       │  • ApiKey      → hash, scopes, expiry   │
                       │  • UsageLog    → per-epoch rate counter │
                       └─────────────────────────────────────────┘
```

1. **Key Storage**: SHA-256 hash stored in a PDA (Program Derived Address) — the raw secret never touches the chain
2. **Validation**: Any service can call `verify_api_key` via CPI — the program enforces all rules on-chain
3. **Rate Limiting**: `UsageLog` PDA per key per epoch — automatically resets each Solana epoch (~2-3 days)
4. **Revocation**: `is_revoked = true` on the PDA — instantly globally visible, no cache invalidation needed
5. **Audit Trail**: On-chain events + full transaction history — immutable, publicly verifiable

The trust model: **math enforces the rules**. No trusted intermediary. Any party can independently verify key validity.

---

## Tradeoffs & Constraints

| Dimension | Web2 | Solana | Winner |
|---|---|---|---|
| Latency | Sub-millisecond (Redis) | ~400ms (block confirmation) | Web2 |
| Cost per verification | Free (your infra) | ~5,000 lamports (~$0.001) | Web2 |
| Throughput | 100K+ req/s | Limited by TPS (~4K/s shared) | Web2 |
| Confidentiality | Key hash private in DB | Key hash public on-chain (but secret is not) | Web2 |
| Auditability | Operator-dependent logs | Immutable on-chain history | Solana |
| Revocation propagation | Cache TTL delay | Instant (next slot) | Solana |
| Trust model | Trust the operator | Trustless — code is law | Solana |
| Availability | Your SLA | Solana network uptime (~99.9%) | Tie |
| Multi-party trust | Requires shared DB or federation | Native — anyone can verify | Solana |

**When to use on-chain**: When auditability, trustlessness, and global instant revocation matter more than raw throughput. Examples: multi-party API access control, cross-organization service auth, compliance-heavy environments.

---

## Account Model & PDA Design

### PDA Seed Layout

| Account | Seeds | Purpose |
|---|---|---|
| `Registry` | `["registry", authority.key()]` | One per authority, tracks all their keys |
| `ApiKey` | `["api_key", authority.key(), sha256(secret)]` | One per key, keyed by hash of the raw secret |
| `UsageLog` | `["usage", api_key_pda.key(), epoch.to_le_bytes()]` | One per key per epoch, auto-resets |

The raw API key secret **never** touches the chain. Only its SHA-256 hash is stored. The client hashes locally before sending to the program.

### Account Structures

**Registry** (49 bytes) — One per authority
| Field | Type | Size | Description |
|---|---|---|---|
| authority | Pubkey | 32 | Owner of this registry |
| total_keys_created | u64 | 8 | Lifetime counter |
| active_key_count | u32 | 4 | Currently active keys |
| bump | u8 | 1 | PDA bump seed |

**ApiKeyAccount** (123 bytes) — One per API key
| Field | Type | Size | Description |
|---|---|---|---|
| authority | Pubkey | 32 | Key owner |
| key_hash | [u8; 32] | 32 | SHA-256 of the raw secret |
| name | [u8; 32] | 32 | Human-readable label (UTF-8, padded) |
| name_len | u8 | 1 | Actual name length |
| scopes | u16 | 2 | Permission bitmask |
| created_at | i64 | 8 | Creation timestamp |
| expires_at | i64 | 8 | Expiry (0 = never expires) |
| is_revoked | bool | 1 | Revocation flag |
| total_uses | u64 | 8 | Lifetime usage counter |
| max_uses_per_epoch | u64 | 8 | Quota limit (0 = unlimited) |
| bump | u8 | 1 | PDA bump seed |

**UsageLog** (49 bytes) — One per key per epoch
| Field | Type | Size | Description |
|---|---|---|---|
| api_key | Pubkey | 32 | Parent API key PDA |
| epoch | u64 | 8 | Solana epoch number |
| uses | u64 | 8 | Uses in this epoch |
| bump | u8 | 1 | PDA bump seed |

### Scope Bitmask

```
READ    = 0x0001  (bit 0)
WRITE   = 0x0002  (bit 1)
DELETE  = 0x0004  (bit 2)
ADMIN   = 0x0008  (bit 3)
WEBHOOK = 0x0010  (bit 4)
ALL     = 0x001F  (bits 0-4)
```

Example: A key with `READ | WRITE` has scopes = `0x0003`. Verification checks `key.scopes & required_scope == required_scope`.

---

## Instructions

| Instruction | Description | Signer | Mutates |
|---|---|---|---|
| `initialize_registry` | Create a registry for the authority | authority | Registry (init) |
| `create_api_key` | Create a new API key with hash, scopes, expiry, quota | authority | Registry, ApiKey (init) |
| `verify_api_key` | Validate key: revocation → expiry → scope → quota | payer | ApiKey, UsageLog (init_if_needed) |
| `revoke_api_key` | Permanently disable a key | authority | Registry, ApiKey |
| `rotate_api_key` | Close old key, create new one with same settings | authority | Registry, OldApiKey (close), NewApiKey (init) |
| `close_api_key` | Close key account, reclaim rent | authority | Registry, ApiKey (close) |

### Verify API Key Flow

This is the core instruction — what services call to validate an API key:

```
verify_api_key(key_hash, required_scope, epoch)
  │
  ├── epoch == current? ──→ NO ──→ Error: InvalidEpoch
  │
  ├── is_revoked? ──→ YES ──→ Error: KeyRevoked       (fail fast)
  │
  ├── expired? ──→ YES ──→ Error: KeyExpired
  │
  ├── has scope? ──→ NO ──→ Error: InsufficientScope
  │
  ├── quota exceeded? ──→ YES ──→ Error: QuotaExceeded
  │
  └── OK: increment counters, emit ApiKeyVerified event
```

The `epoch` parameter is passed by the client and validated against `Clock::get()?.epoch` on-chain. This allows the `UsageLog` PDA to be derived deterministically (since `Clock` can't be used in seed derivation macros).

---

## Security Analysis

| Property | Implementation | Why It Matters |
|---|---|---|
| **Signer-authority binding** | `has_one = authority` + `Signer` constraint on every mutable instruction | Prevents unauthorized key management |
| **Revocation-before-use guard** | `is_revoked` checked first in `verify_api_key` | Fail fast — don't waste CUs on expired/scope checks for revoked keys |
| **No raw key on-chain** | Only `SHA-256(secret)` stored; secret never serialized | On-chain data is public; storing the raw key would be catastrophic |
| **Scope overflow guard** | `create_api_key` rejects `scopes > SCOPE_ALL` | Prevents undefined permission bits from being set |
| **Epoch validation** | `epoch` arg validated against `Clock::get()?.epoch` | Prevents clients from targeting arbitrary epoch UsageLogs |
| **Quota epoch isolation** | `UsageLog` is per-epoch PDA; new epoch = new account | No manual reset needed; old epoch logs are naturally abandoned |
| **PDA ownership check** | Anchor validates `owner == program_id` on all accounts | Prevents spoofed accounts from other programs |
| **No sysvar spoofing** | `Clock::get()?` instead of passing clock as account | Anchor 0.29+ best practice — eliminates sysvar account injection |
| **Checked arithmetic** | All counter increments use `.checked_add()` | Prevents u64 overflow on usage counters |
| **Init-if-needed safety** | `UsageLog` reinit guarded by checking `api_key == Pubkey::default()` | Prevents overwriting existing epoch data |

---

## Project Structure

```
api-key-manager/
├── programs/api_key_manager/src/
│   ├── lib.rs                        # Program entrypoint, declare_id!
│   ├── constants.rs                  # Scope bits, PDA seeds
│   ├── errors.rs                     # Custom error codes (10 variants)
│   ├── events.rs                     # On-chain event definitions
│   ├── instructions/
│   │   ├── mod.rs                    # Module re-exports
│   │   ├── initialize_registry.rs    # Registry creation
│   │   ├── create_api_key.rs         # Key creation with validation
│   │   ├── verify_api_key.rs         # Key verification (core logic)
│   │   ├── revoke_api_key.rs         # Key revocation
│   │   ├── rotate_api_key.rs         # Key rotation (atomic swap)
│   │   └── close_api_key.rs          # Account closure + rent reclaim
│   └── state/
│       ├── mod.rs                    # State re-exports
│       ├── registry.rs               # Registry account struct
│       ├── api_key.rs                # API key account struct
│       └── usage_log.rs              # Per-epoch usage tracker
├── tests/
│   └── api_key_manager.ts            # 12-case test suite (Anchor/Mocha)
├── client/
│   └── cli.ts                        # TypeScript CLI client
├── Anchor.toml                       # Anchor config (devnet)
├── Cargo.toml                        # Workspace config
└── package.json                      # Node dependencies
```

---

## Getting Started

### Prerequisites

- Rust 1.70+
- Solana CLI 1.17+
- Anchor 0.29+ (0.32 recommended)
- Node.js 18+
- Yarn

### Build & Deploy

```bash
# Install JS dependencies
yarn install

# Build the program
anchor build

# Get your program keypair address
solana address -k target/deploy/api_key_manager-keypair.json

# Update the program ID in lib.rs and Anchor.toml if needed

# Deploy to devnet
anchor deploy --provider.cluster devnet

# Run tests (starts local validator automatically)
anchor test
```

---

## CLI Usage

The CLI provides a complete interface for managing API keys from the command line.

```bash
# Initialize your registry (one-time setup)
npx ts-node client/cli.ts init

# Create a new API key (returns the raw secret — save it!)
npx ts-node client/cli.ts create --name "prod-key" --scopes read,write --expiry 30 --quota 1000

# Verify a key against a required scope
npx ts-node client/cli.ts verify --key <secret> --scope read

# Revoke a key (immediate, permanent)
npx ts-node client/cli.ts revoke --key <secret>

# Rotate a key (new secret, same settings, counters reset)
npx ts-node client/cli.ts rotate --key <secret>

# List all keys for your wallet
npx ts-node client/cli.ts list
```

### Example Session

```bash
$ npx ts-node client/cli.ts create --name "my-service" --scopes read,write --expiry 30 --quota 500
API Key Created!
  Name:    my-service
  Secret:  7Kf9x...mP2qR  (save this — it cannot be recovered)
  Scopes:  read, write
  Expires: 2026-04-15T12:00:00Z
  Quota:   500/epoch
  TX:      https://explorer.solana.com/tx/...?cluster=devnet

$ npx ts-node client/cli.ts verify --key "7Kf9x...mP2qR" --scope read
Verification Passed!
  Scope:     read ✓
  Uses:      1/500 this epoch
  TX:        https://explorer.solana.com/tx/...?cluster=devnet
```

---

## Testing

The test suite covers 12 scenarios across all 6 instructions:

| # | Test | Validates |
|---|---|---|
| 1 | Initialize registry | PDA creation, authority binding |
| 2 | Create key with read+write scopes | Key data stored correctly, registry counters updated |
| 3 | Reject invalid scopes | `InvalidScopes` error on `scopes > SCOPE_ALL` |
| 4 | Reject past expiry | `ExpiryInPast` error on `expires_at < now` |
| 5 | Verify key with correct scope | Usage counters increment, event emitted |
| 6 | Reject insufficient scope | `InsufficientScope` error on missing scope bit |
| 7 | Rotate key | Old account closed, new account created with same settings |
| 8 | Revoke key | `is_revoked = true`, active count decremented |
| 9 | Reject verification of revoked key | `KeyRevoked` error (fail fast) |
| 10 | Reject double revocation | `AlreadyRevoked` error |
| 11 | Close key account | Account nullified, rent reclaimed |
| 12 | Enforce per-epoch quota | 2/2 pass, 3rd returns `QuotaExceeded` |

```bash
# Run all tests
anchor test

# Run tests against existing validator (faster re-runs)
anchor test --skip-local-validator
```

---

## Devnet Deployment

| Item | Value |
|---|---|
| **Program ID** | [`9SauS1kZkhCpsPSaw2quUuyrRxAjAudXcBHgetHpAy3f`](https://explorer.solana.com/address/9SauS1kZkhCpsPSaw2quUuyrRxAjAudXcBHgetHpAy3f?cluster=devnet) |
| **Network** | Solana Devnet |
| **Anchor Version** | 0.32.1 |

### Transaction Links

<!-- Update these after running the CLI on devnet -->
| Operation | Transaction |
|---|---|
| Initialize Registry | [Explorer Link] |
| Create API Key | [Explorer Link] |
| Verify API Key | [Explorer Link] |
| Revoke API Key | [Explorer Link] |

---

Build with ❤️ for Solana
