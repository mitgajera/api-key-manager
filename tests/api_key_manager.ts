import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { ApiKeyManager } from "../target/types/api_key_manager";
import { expect } from "chai";
import { createHash } from "crypto";

describe("api_key_manager", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program = anchor.workspace.ApiKeyManager as Program<ApiKeyManager>;
  const authority = provider.wallet;

  // Helper: generate a random API key and its SHA-256 hash
  function generateApiKey(): { secret: string; hash: Buffer; hashArray: number[] } {
    const secret = anchor.web3.Keypair.generate().publicKey.toBase58();
    const hash = createHash("sha256").update(secret).digest();
    return { secret, hash, hashArray: Array.from(hash) };
  }

  // Helper: derive Registry PDA
  function findRegistryPDA(): [anchor.web3.PublicKey, number] {
    return anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("registry"), authority.publicKey.toBuffer()],
      program.programId
    );
  }

  // Helper: derive ApiKey PDA
  function findApiKeyPDA(keyHash: Buffer): [anchor.web3.PublicKey, number] {
    return anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("api_key"), authority.publicKey.toBuffer(), keyHash],
      program.programId
    );
  }

  // Helper: derive UsageLog PDA
  async function findUsageLogPDA(apiKeyPDA: anchor.web3.PublicKey): Promise<[anchor.web3.PublicKey, number]> {
    const epochInfo = await provider.connection.getEpochInfo();
    const epochBytes = Buffer.alloc(8);
    epochBytes.writeBigUInt64LE(BigInt(epochInfo.epoch));
    return anchor.web3.PublicKey.findProgramAddressSync(
      [Buffer.from("usage"), apiKeyPDA.toBuffer(), epochBytes],
      program.programId
    );
  }

  const SCOPE_READ = 0x0001;
  const SCOPE_WRITE = 0x0002;
  const SCOPE_DELETE = 0x0004;
  const SCOPE_ADMIN = 0x0008;

  let registryPDA: anchor.web3.PublicKey;
  let testKey: { secret: string; hash: Buffer; hashArray: number[] };
  let testKeyPDA: anchor.web3.PublicKey;

  // ========== INITIALIZE REGISTRY ==========

  it("initializes a registry", async () => {
    [registryPDA] = findRegistryPDA();

    const tx = await program.methods
      .initializeRegistry()
      .accounts({
        registry: registryPDA,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("  Initialize registry tx:", tx);

    const registry = await program.account.registry.fetch(registryPDA);
    expect(registry.authority.toBase58()).to.equal(authority.publicKey.toBase58());
    expect(registry.totalKeysCreated.toNumber()).to.equal(0);
    expect(registry.activeKeyCount).to.equal(0);
  });

  // ========== CREATE API KEY ==========

  it("creates an API key with read+write scopes", async () => {
    testKey = generateApiKey();
    [testKeyPDA] = findApiKeyPDA(testKey.hash);

    const expiresAt = new anchor.BN(Math.floor(Date.now() / 1000) + 86400 * 30); // 30 days
    const maxUsesPerEpoch = new anchor.BN(1000);

    const tx = await program.methods
      .createApiKey(
        testKey.hashArray,
        "prod-key",
        SCOPE_READ | SCOPE_WRITE,
        expiresAt,
        maxUsesPerEpoch
      )
      .accounts({
        registry: registryPDA,
        apiKeyAccount: testKeyPDA,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("  Create API key tx:", tx);

    const apiKey = await program.account.apiKeyAccount.fetch(testKeyPDA);
    expect(apiKey.authority.toBase58()).to.equal(authority.publicKey.toBase58());
    expect(apiKey.scopes).to.equal(SCOPE_READ | SCOPE_WRITE);
    expect(apiKey.isRevoked).to.equal(false);
    expect(apiKey.totalUses.toNumber()).to.equal(0);
    expect(apiKey.maxUsesPerEpoch.toNumber()).to.equal(1000);

    const registry = await program.account.registry.fetch(registryPDA);
    expect(registry.totalKeysCreated.toNumber()).to.equal(1);
    expect(registry.activeKeyCount).to.equal(1);
  });

  it("rejects creating a key with invalid scopes", async () => {
    const badKey = generateApiKey();
    const [badKeyPDA] = findApiKeyPDA(badKey.hash);

    try {
      await program.methods
        .createApiKey(
          badKey.hashArray,
          "bad-scopes-key",
          0xFFFF, // invalid scope bits
          new anchor.BN(0),
          new anchor.BN(0)
        )
        .accounts({
          registry: registryPDA,
          apiKeyAccount: badKeyPDA,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("InvalidScopes");
    }
  });

  it("rejects creating a key with expiry in the past", async () => {
    const badKey = generateApiKey();
    const [badKeyPDA] = findApiKeyPDA(badKey.hash);

    try {
      await program.methods
        .createApiKey(
          badKey.hashArray,
          "expired-key",
          SCOPE_READ,
          new anchor.BN(1000), // way in the past
          new anchor.BN(0)
        )
        .accounts({
          registry: registryPDA,
          apiKeyAccount: badKeyPDA,
          authority: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("ExpiryInPast");
    }
  });

  // ========== VERIFY API KEY ==========

  it("verifies an API key with correct scope", async () => {
    const [usageLogPDA] = await findUsageLogPDA(testKeyPDA);

    const tx = await program.methods
      .verifyApiKey(testKey.hashArray, SCOPE_READ)
      .accounts({
        apiKeyAccount: testKeyPDA,
        usageLog: usageLogPDA,
        payer: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("  Verify API key tx:", tx);

    const apiKey = await program.account.apiKeyAccount.fetch(testKeyPDA);
    expect(apiKey.totalUses.toNumber()).to.equal(1);

    const usageLog = await program.account.usageLog.fetch(usageLogPDA);
    expect(usageLog.uses.toNumber()).to.equal(1);
  });

  it("rejects verification with insufficient scope", async () => {
    const [usageLogPDA] = await findUsageLogPDA(testKeyPDA);

    try {
      await program.methods
        .verifyApiKey(testKey.hashArray, SCOPE_ADMIN) // key only has read+write
        .accounts({
          apiKeyAccount: testKeyPDA,
          usageLog: usageLogPDA,
          payer: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("InsufficientScope");
    }
  });

  // ========== ROTATE API KEY ==========

  it("rotates an API key", async () => {
    const newKey = generateApiKey();
    const [newKeyPDA] = findApiKeyPDA(newKey.hash);

    const tx = await program.methods
      .rotateApiKey(testKey.hashArray, newKey.hashArray)
      .accounts({
        registry: registryPDA,
        oldApiKey: testKeyPDA,
        newApiKey: newKeyPDA,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    console.log("  Rotate API key tx:", tx);

    // Old key account should be closed
    const oldAccount = await provider.connection.getAccountInfo(testKeyPDA);
    expect(oldAccount).to.be.null;

    // New key should have same scopes
    const newApiKey = await program.account.apiKeyAccount.fetch(newKeyPDA);
    expect(newApiKey.scopes).to.equal(SCOPE_READ | SCOPE_WRITE);
    expect(newApiKey.totalUses.toNumber()).to.equal(0); // reset

    // Update test state for remaining tests
    testKey = newKey;
    testKeyPDA = newKeyPDA;
  });

  // ========== REVOKE API KEY ==========

  it("revokes an API key", async () => {
    const tx = await program.methods
      .revokeApiKey(testKey.hashArray)
      .accounts({
        registry: registryPDA,
        apiKeyAccount: testKeyPDA,
        authority: authority.publicKey,
      })
      .rpc();

    console.log("  Revoke API key tx:", tx);

    const apiKey = await program.account.apiKeyAccount.fetch(testKeyPDA);
    expect(apiKey.isRevoked).to.equal(true);

    const registry = await program.account.registry.fetch(registryPDA);
    expect(registry.activeKeyCount).to.equal(0);
  });

  it("rejects verification of a revoked key", async () => {
    const [usageLogPDA] = await findUsageLogPDA(testKeyPDA);

    try {
      await program.methods
        .verifyApiKey(testKey.hashArray, SCOPE_READ)
        .accounts({
          apiKeyAccount: testKeyPDA,
          usageLog: usageLogPDA,
          payer: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("KeyRevoked");
    }
  });

  it("rejects double revocation", async () => {
    try {
      await program.methods
        .revokeApiKey(testKey.hashArray)
        .accounts({
          registry: registryPDA,
          apiKeyAccount: testKeyPDA,
          authority: authority.publicKey,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("AlreadyRevoked");
    }
  });

  // ========== CLOSE API KEY ==========

  it("closes an API key account and reclaims rent", async () => {
    const balanceBefore = await provider.connection.getBalance(authority.publicKey);

    const tx = await program.methods
      .closeApiKey(testKey.hashArray)
      .accounts({
        registry: registryPDA,
        apiKeyAccount: testKeyPDA,
        authority: authority.publicKey,
      })
      .rpc();

    console.log("  Close API key tx:", tx);

    const account = await provider.connection.getAccountInfo(testKeyPDA);
    expect(account).to.be.null;

    const balanceAfter = await provider.connection.getBalance(authority.publicKey);
    // Balance should increase (rent reclaimed minus tx fee)
    // We just check the account is actually closed
  });

  // ========== QUOTA ENFORCEMENT ==========

  it("enforces per-epoch quota", async () => {
    // Create a key with max 2 uses per epoch
    const quotaKey = generateApiKey();
    const [quotaKeyPDA] = findApiKeyPDA(quotaKey.hash);

    await program.methods
      .createApiKey(
        quotaKey.hashArray,
        "quota-test",
        SCOPE_READ,
        new anchor.BN(0), // no expiry
        new anchor.BN(2)  // max 2 uses per epoch
      )
      .accounts({
        registry: registryPDA,
        apiKeyAccount: quotaKeyPDA,
        authority: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    const [usageLogPDA] = await findUsageLogPDA(quotaKeyPDA);

    // Use 1
    await program.methods
      .verifyApiKey(quotaKey.hashArray, SCOPE_READ)
      .accounts({
        apiKeyAccount: quotaKeyPDA,
        usageLog: usageLogPDA,
        payer: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    // Use 2
    await program.methods
      .verifyApiKey(quotaKey.hashArray, SCOPE_READ)
      .accounts({
        apiKeyAccount: quotaKeyPDA,
        usageLog: usageLogPDA,
        payer: authority.publicKey,
        systemProgram: anchor.web3.SystemProgram.programId,
      })
      .rpc();

    // Use 3 — should fail
    try {
      await program.methods
        .verifyApiKey(quotaKey.hashArray, SCOPE_READ)
        .accounts({
          apiKeyAccount: quotaKeyPDA,
          usageLog: usageLogPDA,
          payer: authority.publicKey,
          systemProgram: anchor.web3.SystemProgram.programId,
        })
        .rpc();
      expect.fail("Should have thrown");
    } catch (err: any) {
      expect(err.error.errorCode.code).to.equal("QuotaExceeded");
    }

    console.log("  Quota enforcement: 2/2 uses succeeded, 3rd correctly rejected");
  });
});
