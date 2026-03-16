# On-Chain API Key Management System

A production backend pattern — API key management — rebuilt as a Solana on-chain program using Anchor (Rust). This demonstrates how Solana can serve as a trustless, auditable distributed state machine for traditional Web2 backend logic.

## Architecture Overview

### How This Works in Web2

In a traditional backend, API key management involves:

1. **Key Storage**: Hashed keys stored in PostgreSQL/Redis with metadata (name, scopes, expiry)
2. **Validation**: API gateway middleware intercepts requests, looks up the key hash, checks permissions
3. **Rate Limiting**: Redis counters with TTL-based expiry (sliding window or token bucket)
4. **Revocation**: Database flag flip + cache invalidation across all gateway nodes
5. **Audit Trail**: Application logs shipped to ELK/Datadog, can be tampered with by operators

The trust model: **you trust the server operator**. Key validation, quota enforcement, and audit logs all depend on the backend being honest.

### How This Works on Solana

This program reimagines the same system using Solana's account model:

1. **Key Storage**: SHA-256 hash stored in a PDA (Program Derived Address) — the raw secret never touches the chain
2. **Validation**: Any service can call `verify_api_key` via CPI — the program enforces all rules on-chain
3. **Rate Limiting**: `UsageLog` PDA per key per epoch — automatically resets each Solana epoch (~2-3 days)
4. **Revocation**: `is_revoked = true` on the PDA — instantly globally visible, no cache invalidation needed
5. **Audit Trail**: On-chain events + full transaction history — immutable, publicly verifiable

The trust model: **math enforces the rules**. No trusted intermediary. Any party can independently verify key validity.

### Tradeoffs & Constraints

| Dimension | Web2 | Solana |
|---|---|---|
| Latency | Sub-millisecond (Redis) | ~400ms (block confirmation) |
| Cost per verification | Free (your infra) | ~5,000 lamports (~$0.001) |
| Throughput | 100K+ req/s | Limited by TPS (~4K/s shared) |
| Confidentiality | Key hash private in DB | Key hash public on-chain (but secret is not) |
| Auditability | Operator-dependent logs | Immutable on-chain history |
| Revocation propagation | Cache TTL delay | Instant (next slot) |
| Trust model | Trust the operator | Trustless — code is law |
| Availability | Your SLA | Solana network uptime |

**When to use on-chain**: When auditability, trustlessness, and global instant revocation matter more than raw throughput. Examples: multi-party API access control, cross-organization service auth, compliance-heavy environments.

## Account Model

### PDA Seed Design

```
Registry:  [b"registry", authority.key()]
ApiKey:    [b"api_key", authority.key(), sha256(secret)]
UsageLog:  [b"usage", api_key_pda.key(), epoch.to_le_bytes()]
```

### Account Structures

**Registry** — One per authority, tracks all their API keys
| Field | Type | Description |
|---|---|---|
| authority | Pubkey | Owner of this registry |
| total_keys_created | u64 | Lifetime counter |
| active_key_count | u32 | Currently active keys |
| bump | u8 | PDA bump seed |

**ApiKeyAccount** — One per API key
| Field | Type | Description |
|---|---|---|
| authority | Pubkey | Key owner |
| key_hash | [u8; 32] | SHA-256 of the raw secret |
| name | [u8; 32] | Human-readable label |
| name_len | u8 | Actual name length |
| scopes | u16 | Permission bitmask |
| created_at | i64 | Creation timestamp |
| expires_at | i64 | Expiry timestamp (0 = never) |
| is_revoked | bool | Revocation flag |
| total_uses | u64 | Lifetime usage counter |
| max_uses_per_epoch | u64 | Quota limit (0 = unlimited) |
| bump | u8 | PDA bump seed |

**UsageLog** — One per key per epoch, auto-resets
| Field | Type | Description |
|---|---|---|
| api_key | Pubkey | Parent API key PDA |
| epoch | u64 | Solana epoch number |
| uses | u64 | Uses in this epoch |
| bump | u8 | PDA bump seed |

### Scope Bitmask

```
READ    = 0x0001
WRITE   = 0x0002
DELETE  = 0x0004
ADMIN   = 0x0008
WEBHOOK = 0x0010
ALL     = 0x001F
```

Example: A key with `read + write` has scopes = `0x0003`. Verification checks `key.scopes & required_scope == required_scope`.

## Instructions

| Instruction | Description | Signer |
|---|---|---|
| `initialize_registry` | Create a registry for the authority | authority |
| `create_api_key` | Create a new API key with hash, scopes, expiry, quota | authority |
| `verify_api_key` | Validate key: revocation → expiry → scope → quota | payer |
| `revoke_api_key` | Permanently disable a key | authority |
| `rotate_api_key` | Close old key, create new one with same settings | authority |
| `close_api_key` | Close key account, reclaim rent | authority |

### Verify API Key Flow

```
verify_api_key(key_hash, required_scope)
  │
  ├─ is_revoked? ──→ YES ──→ Error: KeyRevoked
  │
  ├─ expired? ──→ YES ──→ Error: KeyExpired
  │
  ├─ has scope? ──→ NO ──→ Error: InsufficientScope
  │
  ├─ quota exceeded? ──→ YES ──→ Error: QuotaExceeded
  │
  └─ OK: increment counters, emit event
```

## Security Analysis

- **Signer-authority binding**: Every mutable instruction requires the authority to sign, enforced by Anchor's `#[account(signer)]` and `has_one = authority`
- **Revocation-before-use guard**: `is_revoked` is checked first in `verify_api_key`, before expiry or quota, to fail fast on revoked keys
- **No raw key on-chain**: Only `SHA-256(secret)` is stored; the raw secret is never serialized into any account
- **Scope overflow guard**: `create_api_key` rejects `scopes > SCOPE_ALL` to prevent undefined permission bits
- **Quota epoch isolation**: `UsageLog` is a per-epoch PDA; epoch rollover automatically creates a fresh account
- **PDA ownership check**: Anchor validates `owner == program_id` on all passed accounts automatically
- **No sysvar spoofing**: Uses `Clock::get()?` instead of passing clock as an account (Anchor 0.29+ pattern)
- **Checked arithmetic**: All counter increments use `.checked_add()` to prevent overflow

## Project Structure

```
api-key-manager/
├── programs/api_key_manager/src/
│   ├── lib.rs                        # Program entrypoint
│   ├── constants.rs                  # Scope bits, PDA seeds
│   ├── errors.rs                     # Custom error codes
│   ├── events.rs                     # On-chain event definitions
│   ├── instructions/
│   │   ├── initialize_registry.rs    # Registry creation
│   │   ├── create_api_key.rs         # Key creation with validation
│   │   ├── verify_api_key.rs         # Key verification (the core logic)
│   │   ├── revoke_api_key.rs         # Key revocation
│   │   ├── rotate_api_key.rs         # Key rotation (atomic swap)
│   │   └── close_api_key.rs          # Account closure + rent reclaim
│   └── state/
│       ├── registry.rs               # Registry account struct
│       ├── api_key.rs                # API key account struct
│       └── usage_log.rs              # Per-epoch usage tracker
├── tests/api_key_manager.ts          # Comprehensive test suite
├── client/cli.ts                     # TypeScript CLI client
├── Anchor.toml
└── Cargo.toml
```

## Getting Started

### Prerequisites

- Rust 1.70+
- Solana CLI 1.17+
- Anchor 0.29+
- Node.js 18+
- Yarn or npm

### Build & Deploy

```bash
# Install dependencies
yarn install

# Build the program
anchor build

# Get your program ID
solana address -k target/deploy/api_key_manager-keypair.json

# Update the program ID in:
#   - programs/api_key_manager/src/lib.rs (declare_id!)
#   - Anchor.toml ([programs.devnet])

# Deploy to devnet
anchor deploy --provider.cluster devnet

# Run tests
anchor test
```

### CLI Usage

```bash
# Initialize your registry
npx ts-node client/cli.ts init

# Create a new API key
npx ts-node client/cli.ts create --name "prod-key" --scopes read,write --expiry 30 --quota 1000

# Verify a key
npx ts-node client/cli.ts verify --key <secret> --scope read

# Revoke a key
npx ts-node client/cli.ts revoke --key <secret>

# Rotate a key (get new secret, keep settings)
npx ts-node client/cli.ts rotate --key <secret>

# List all keys
npx ts-node client/cli.ts list
```

## Devnet Deployment

- **Program ID**: `[UPDATE AFTER DEPLOY]`
- **Transaction Links**:
  - Initialize Registry: `[UPDATE AFTER DEPLOY]`
  - Create API Key: `[UPDATE AFTER DEPLOY]`
  - Verify API Key: `[UPDATE AFTER DEPLOY]`
  - Revoke API Key: `[UPDATE AFTER DEPLOY]`

## Testing

The test suite covers:

1. Registry initialization
2. API key creation with valid scopes
3. Rejection of invalid scopes
4. Rejection of past expiry timestamps
5. Key verification with correct scope
6. Rejection of insufficient scope
7. Key rotation (atomic old→new swap)
8. Key revocation
9. Rejection of verification on revoked key
10. Rejection of double revocation
11. Account closure and rent reclaim
12. Per-epoch quota enforcement (2/2 pass, 3rd rejected)

```bash
anchor test
```

## License

MIT
