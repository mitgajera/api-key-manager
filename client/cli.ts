import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Connection, Keypair, PublicKey, clusterApiUrl } from "@solana/web3.js";
import { Command } from "commander";
import { createHash, randomBytes } from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

// Load IDL — adjust path after anchor build
let IDL: any;
try {
  IDL = require("../target/idl/api_key_manager.json");
} catch {
  console.error("IDL not found. Run 'anchor build' first.");
  process.exit(1);
}

// Scope constants
const SCOPES: Record<string, number> = {
  read: 0x0001,
  write: 0x0002,
  delete: 0x0004,
  admin: 0x0008,
  webhook: 0x0010,
};

function parseScopeString(scopeStr: string): number {
  return scopeStr
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .reduce((mask, name) => {
      if (!SCOPES[name]) {
        console.error(`Unknown scope: ${name}. Valid: ${Object.keys(SCOPES).join(", ")}`);
        process.exit(1);
      }
      return mask | SCOPES[name];
    }, 0);
}

function scopeToString(bitmask: number): string {
  return Object.entries(SCOPES)
    .filter(([_, bit]) => bitmask & bit)
    .map(([name]) => name)
    .join(", ");
}

function hashKey(secret: string): Buffer {
  return createHash("sha256").update(secret).digest();
}

function loadWallet(): Keypair {
  const walletPath = process.env.ANCHOR_WALLET ||
    path.join(os.homedir(), ".config", "solana", "id.json");
  const raw = JSON.parse(fs.readFileSync(walletPath, "utf-8"));
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

function getProvider(): { provider: anchor.AnchorProvider; program: Program } {
  const wallet = loadWallet();
  const connection = new Connection(
    process.env.ANCHOR_PROVIDER_URL || clusterApiUrl("devnet"),
    "confirmed"
  );
  const anchorWallet = new anchor.Wallet(wallet);
  const provider = new anchor.AnchorProvider(connection, anchorWallet, {
    commitment: "confirmed",
  });
  anchor.setProvider(provider);

  const programId = new PublicKey(IDL.metadata.address);
  const program = new Program(IDL, programId, provider);
  return { provider, program };
}

function findRegistryPDA(programId: PublicKey, authority: PublicKey): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("registry"), authority.toBuffer()],
    programId
  );
}

function findApiKeyPDA(programId: PublicKey, authority: PublicKey, keyHash: Buffer): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("api_key"), authority.toBuffer(), keyHash],
    programId
  );
}

async function findUsageLogPDA(
  programId: PublicKey,
  apiKeyPDA: PublicKey,
  connection: Connection
): Promise<[PublicKey, number]> {
  const epochInfo = await connection.getEpochInfo();
  const epochBytes = Buffer.alloc(8);
  epochBytes.writeBigUInt64LE(BigInt(epochInfo.epoch));
  return PublicKey.findProgramAddressSync(
    [Buffer.from("usage"), apiKeyPDA.toBuffer(), epochBytes],
    programId
  );
}

// ==================== CLI COMMANDS ====================

const cli = new Command();
cli.name("api-key-manager").description("On-chain API Key Manager CLI").version("0.1.0");

// --- init ---
cli
  .command("init")
  .description("Initialize your API key registry")
  .action(async () => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;
    const [registryPDA] = findRegistryPDA(program.programId, authority);

    try {
      const tx = await program.methods
        .initializeRegistry()
        .accounts({
          registry: registryPDA,
          authority,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();

      console.log("Registry initialized!");
      console.log("  Registry PDA:", registryPDA.toBase58());
      console.log("  Transaction:", tx);
    } catch (err: any) {
      if (err.message?.includes("already in use")) {
        console.log("Registry already exists at:", registryPDA.toBase58());
      } else {
        console.error("Error:", err.message);
      }
    }
  });

// --- create ---
cli
  .command("create")
  .description("Create a new API key")
  .requiredOption("--name <name>", "Human-readable key name")
  .requiredOption("--scopes <scopes>", "Comma-separated scopes: read,write,delete,admin,webhook")
  .option("--expiry <days>", "Expiry in days from now (0 = never)", "0")
  .option("--quota <number>", "Max uses per epoch (0 = unlimited)", "0")
  .action(async (opts) => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;
    const [registryPDA] = findRegistryPDA(program.programId, authority);

    // Generate a new random API key secret
    const secret = randomBytes(32).toString("hex");
    const keyHash = hashKey(secret);
    const [apiKeyPDA] = findApiKeyPDA(program.programId, authority, keyHash);

    const scopes = parseScopeString(opts.scopes);
    const expiryDays = parseInt(opts.expiry);
    const expiresAt = expiryDays > 0
      ? new anchor.BN(Math.floor(Date.now() / 1000) + expiryDays * 86400)
      : new anchor.BN(0);
    const maxUsesPerEpoch = new anchor.BN(parseInt(opts.quota));

    const tx = await program.methods
      .createApiKey(
        Array.from(keyHash),
        opts.name,
        scopes,
        expiresAt,
        maxUsesPerEpoch
      )
      .accounts({
        registry: registryPDA,
        apiKeyAccount: apiKeyPDA,
        authority,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("\nAPI Key Created!");
    console.log("  ============================================");
    console.log(`  Secret: ${secret}`);
    console.log("  ============================================");
    console.log("  SAVE THIS SECRET — it cannot be recovered!\n");
    console.log("  Name:", opts.name);
    console.log("  Scopes:", scopeToString(scopes));
    console.log("  Expires:", expiryDays > 0 ? `in ${expiryDays} days` : "never");
    console.log("  Quota:", parseInt(opts.quota) > 0 ? `${opts.quota}/epoch` : "unlimited");
    console.log("  PDA:", apiKeyPDA.toBase58());
    console.log("  Transaction:", tx);
  });

// --- verify ---
cli
  .command("verify")
  .description("Verify an API key")
  .requiredOption("--key <secret>", "The API key secret")
  .requiredOption("--scope <scope>", "Required scope to verify (e.g., read)")
  .action(async (opts) => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;

    const keyHash = hashKey(opts.key);
    const [apiKeyPDA] = findApiKeyPDA(program.programId, authority, keyHash);
    const [usageLogPDA] = await findUsageLogPDA(
      program.programId,
      apiKeyPDA,
      provider.connection
    );

    const requiredScope = parseScopeString(opts.scope);

    try {
      const tx = await program.methods
        .verifyApiKey(Array.from(keyHash), requiredScope)
        .accounts({
          apiKeyAccount: apiKeyPDA,
          usageLog: usageLogPDA,
          payer: authority,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();

      console.log("Key VALID");
      console.log("  Scope verified:", scopeToString(requiredScope));
      console.log("  Transaction:", tx);

      const apiKey = await program.account.apiKeyAccount.fetch(apiKeyPDA);
      console.log("  Total uses:", apiKey.totalUses.toNumber());
    } catch (err: any) {
      if (err.error?.errorCode) {
        console.error("Key INVALID:", err.error.errorMessage);
        console.error("  Error code:", err.error.errorCode.code);
      } else {
        console.error("Error:", err.message);
      }
    }
  });

// --- revoke ---
cli
  .command("revoke")
  .description("Revoke an API key")
  .requiredOption("--key <secret>", "The API key secret to revoke")
  .action(async (opts) => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;
    const [registryPDA] = findRegistryPDA(program.programId, authority);

    const keyHash = hashKey(opts.key);
    const [apiKeyPDA] = findApiKeyPDA(program.programId, authority, keyHash);

    const tx = await program.methods
      .revokeApiKey(Array.from(keyHash))
      .accounts({
        registry: registryPDA,
        apiKeyAccount: apiKeyPDA,
        authority,
      })
      .rpc();

    console.log("Key revoked!");
    console.log("  Transaction:", tx);
  });

// --- list ---
cli
  .command("list")
  .description("List all API keys for your wallet")
  .action(async () => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;
    const [registryPDA] = findRegistryPDA(program.programId, authority);

    try {
      const registry = await program.account.registry.fetch(registryPDA);
      console.log(`Registry: ${registryPDA.toBase58()}`);
      console.log(`Total keys created: ${registry.totalKeysCreated.toNumber()}`);
      console.log(`Active keys: ${registry.activeKeyCount}\n`);
    } catch {
      console.log("No registry found. Run 'init' first.");
      return;
    }

    // Fetch all ApiKeyAccount owned by this program
    const accounts = await program.account.apiKeyAccount.all([
      {
        memcmp: {
          offset: 8, // after discriminator
          bytes: authority.toBase58(),
        },
      },
    ]);

    if (accounts.length === 0) {
      console.log("No API keys found.");
      return;
    }

    console.log("Keys:");
    console.log("─".repeat(70));
    for (const { account, publicKey } of accounts) {
      const nameBytes = account.name as number[];
      const nameLen = account.nameLen as number;
      const name = Buffer.from(nameBytes.slice(0, nameLen)).toString("utf-8");

      const status = account.isRevoked ? "REVOKED" : "ACTIVE";
      const expiry = account.expiresAt.toNumber() === 0
        ? "never"
        : new Date(account.expiresAt.toNumber() * 1000).toISOString();

      console.log(`  Name: ${name}`);
      console.log(`  PDA: ${publicKey.toBase58()}`);
      console.log(`  Status: ${status}`);
      console.log(`  Scopes: ${scopeToString(account.scopes)}`);
      console.log(`  Total uses: ${account.totalUses.toNumber()}`);
      console.log(`  Expires: ${expiry}`);
      console.log(`  Quota: ${account.maxUsesPerEpoch.toNumber() || "unlimited"}/epoch`);
      console.log("─".repeat(70));
    }
  });

// --- rotate ---
cli
  .command("rotate")
  .description("Rotate an API key (replace with new secret, keep settings)")
  .requiredOption("--key <secret>", "The current API key secret")
  .action(async (opts) => {
    const { provider, program } = getProvider();
    const authority = provider.wallet.publicKey;
    const [registryPDA] = findRegistryPDA(program.programId, authority);

    const oldKeyHash = hashKey(opts.key);
    const [oldKeyPDA] = findApiKeyPDA(program.programId, authority, oldKeyHash);

    // Generate new secret
    const newSecret = randomBytes(32).toString("hex");
    const newKeyHash = hashKey(newSecret);
    const [newKeyPDA] = findApiKeyPDA(program.programId, authority, newKeyHash);

    const tx = await program.methods
      .rotateApiKey(Array.from(oldKeyHash), Array.from(newKeyHash))
      .accounts({
        registry: registryPDA,
        oldApiKey: oldKeyPDA,
        newApiKey: newKeyPDA,
        authority,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("\nAPI Key Rotated!");
    console.log("  ============================================");
    console.log(`  New Secret: ${newSecret}`);
    console.log("  ============================================");
    console.log("  SAVE THIS SECRET — it cannot be recovered!\n");
    console.log("  Old key account closed, rent reclaimed.");
    console.log("  New PDA:", newKeyPDA.toBase58());
    console.log("  Transaction:", tx);
  });

cli.parse(process.argv);
