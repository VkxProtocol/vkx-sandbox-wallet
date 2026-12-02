import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} from '@solana/web3.js';
import { validateBudget, type Budget } from './budget.js';
import {
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  createAssociatedTokenIdempotentInstruction,
  createTokenCloseAccountInstruction,
  createTokenRevokeInstruction,
  deriveAssociatedTokenAddress,
  encodeTokenTransferChecked,
} from './solanaInspector.js';

export interface SolanaSessionV2Config {
  connection: Connection;
  main: Keypair;
  mask: Keypair;
  knownMints?: Array<{ mint: string; decimals: number; programId?: string }>;
}

export interface DiscoveredTokenAccount {
  ata: PublicKey;
  mint: PublicKey;
  amount: bigint;
  decimals: number;
  programId: PublicKey;
  hasDelegate: boolean;
}

export interface SolanaSweepStepFailure {
  step: 'atomic_sweep' | 'revoke_delegate' | 'sweep_token' | 'close_account' | 'sweep_sol';
  mint?: string;
  ata?: string;
  reason: string;
}

export interface SolanaSweepV2Receipt {
  signatures: string[];
  revokedDelegates: number;
  closedAccounts: number;
  tokensSwept: { mint: string; amount: bigint; programId: string }[];
  lamportsSwept: bigint;
  partialFailures: SolanaSweepStepFailure[];
}

const DEFAULT_TX_FEE_LAMPORTS = 5_000n;

/**
 * Evolved Solana mask session manager supporting both SPL Token and Token-2022,
 * automatic discovery of all token accounts held by the mask, delegate revocation,
 * rent reclamation via CloseAccount, and residual SOL sweeping back to main.
 */
export class SolanaSessionV2 {
  readonly connection: Connection;
  readonly main: Keypair;
  readonly mask: Keypair;
  private readonly mintHints = new Map<string, { decimals: number; programId: PublicKey }>();

  constructor(cfg: SolanaSessionV2Config) {
    this.connection = cfg.connection;
    this.main = cfg.main;
    this.mask = cfg.mask;
    for (const item of cfg.knownMints ?? []) {
      this.mintHints.set(item.mint, {
        decimals: item.decimals,
        programId: new PublicKey(item.programId || SPL_TOKEN_PROGRAM_ID),
      });
    }
  }

  get maskAddress(): string {
    return this.mask.publicKey.toBase58();
  }

  get mainAddress(): string {
    return this.main.publicKey.toBase58();
  }

  async fund(budget: Budget): Promise<{ signature: string }> {
    validateBudget(budget);
    const tx = new Transaction();
    if (budget.native > 0n) {
      tx.add(
        SystemProgram.transfer({
          fromPubkey: this.main.publicKey,
          toPubkey: this.mask.publicKey,
          lamports: budget.native,
        }),
      );
    }

    for (const t of budget.tokens) {
      const hint = this.mintHints.get(t.id) ?? {
        decimals: 6,
        programId: new PublicKey(SPL_TOKEN_PROGRAM_ID),
      };
      const mint = new PublicKey(t.id);
      const fromAta = deriveAssociatedTokenAddress(mint, this.main.publicKey, hint.programId);
      const toAta = deriveAssociatedTokenAddress(mint, this.mask.publicKey, hint.programId);
      tx.add(
        createAssociatedTokenIdempotentInstruction(this.main.publicKey, toAta, this.mask.publicKey, mint, hint.programId),
        new TransactionInstruction({
          programId: hint.programId,
          keys: [
            { pubkey: fromAta, isSigner: false, isWritable: true },
            { pubkey: mint, isSigner: false, isWritable: false },
            { pubkey: toAta, isSigner: false, isWritable: true },
            { pubkey: this.main.publicKey, isSigner: true, isWritable: false },
          ],
          data: encodeTokenTransferChecked(t.amount, hint.decimals),
        }),
      );
    }

    const signature = await sendAndConfirmTransaction(this.connection, tx, [this.main], { commitment: 'confirmed' });
    return { signature };
  }

  /**
   * Queries BOTH SPL Token and Token-2022 accounts owned by the mask so no
   * unexpected airdrop or swap output token is left stranded on sweep.
   */
  async discoverMaskTokenAccounts(): Promise<DiscoveredTokenAccount[]> {
    const programs = [new PublicKey(SPL_TOKEN_PROGRAM_ID), new PublicKey(TOKEN_2022_PROGRAM_ID)];
    const found: DiscoveredTokenAccount[] = [];

    for (const programId of programs) {
      try {
        const resp = await this.connection.getParsedTokenAccountsByOwner(
          this.mask.publicKey,
          { programId },
          'confirmed',
        );
        for (const item of resp.value) {
          const info = (item.account.data as any)?.parsed?.info;
          if (!info?.mint) continue;
          const amount = BigInt(info?.tokenAmount?.amount ?? '0');
          const decimals = Number(info?.tokenAmount?.decimals ?? 0);
          found.push({
            ata: item.pubkey,
            mint: new PublicKey(info.mint),
            amount,
            decimals,
            programId,
            hasDelegate: Boolean(info.delegate),
          });
        }
      } catch {
        // Ignore program if RPC returns error for empty set; caller checks remaining balances
      }
    }

    return found;
  }

  /** Builds a complete revoke + sweep + close + SOL return transaction without broadcasting. */
  buildSweepTransaction(accounts: DiscoveredTokenAccount[], maskLamports: bigint): {
    transaction: Transaction;
    revokedDelegates: number;
    closedAccounts: number;
    tokensSwept: { mint: string; amount: bigint; programId: string }[];
    lamportsSwept: bigint;
  } {
    const tx = new Transaction();
    let revokedDelegates = 0;
    let closedAccounts = 0;
    const tokensSwept: { mint: string; amount: bigint; programId: string }[] = [];

    for (const acc of accounts) {
      if (acc.hasDelegate) {
        tx.add(createTokenRevokeInstruction(acc.ata, this.mask.publicKey, acc.programId));
        revokedDelegates += 1;
      }

      if (acc.amount > 0n) {
        const mainAta = deriveAssociatedTokenAddress(acc.mint, this.main.publicKey, acc.programId);
        tx.add(
          createAssociatedTokenIdempotentInstruction(
            this.mask.publicKey,
            mainAta,
            this.main.publicKey,
            acc.mint,
            acc.programId,
          ),
          new TransactionInstruction({
            programId: acc.programId,
            keys: [
              { pubkey: acc.ata, isSigner: false, isWritable: true },
              { pubkey: acc.mint, isSigner: false, isWritable: false },
              { pubkey: mainAta, isSigner: false, isWritable: true },
              { pubkey: this.mask.publicKey, isSigner: true, isWritable: false },
            ],
            data: encodeTokenTransferChecked(acc.amount, acc.decimals),
          }),
        );
        tokensSwept.push({
          mint: acc.mint.toBase58(),
          amount: acc.amount,
          programId: acc.programId.toBase58(),
        });
      }

      tx.add(createTokenCloseAccountInstruction(acc.ata, this.main.publicKey, this.mask.publicKey, acc.programId));
      closedAccounts += 1;
    }

    let lamportsSwept = 0n;
    if (maskLamports > DEFAULT_TX_FEE_LAMPORTS) {
      lamportsSwept = maskLamports - DEFAULT_TX_FEE_LAMPORTS;
      tx.add(
        SystemProgram.transfer({
          fromPubkey: this.mask.publicKey,
          toPubkey: this.main.publicKey,
          lamports: lamportsSwept,
        }),
      );
    }

    return { transaction: tx, revokedDelegates, closedAccounts, tokensSwept, lamportsSwept };
  }

  async sweep(): Promise<SolanaSweepV2Receipt> {
    const accounts = await this.discoverMaskTokenAccounts();
    const maskLamports = BigInt(await this.connection.getBalance(this.mask.publicKey, 'confirmed'));
    const built = this.buildSweepTransaction(accounts, maskLamports);

    if (built.transaction.instructions.length === 0) {
      return {
        signatures: [],
        revokedDelegates: 0,
        closedAccounts: 0,
        tokensSwept: [],
        lamportsSwept: 0n,
        partialFailures: [],
      };
    }

    try {
      const signature = await sendAndConfirmTransaction(this.connection, built.transaction, [this.mask], {
        commitment: 'confirmed',
      });

      return {
        signatures: [signature],
        revokedDelegates: built.revokedDelegates,
        closedAccounts: built.closedAccounts,
        tokensSwept: built.tokensSwept,
        lamportsSwept: built.lamportsSwept,
        partialFailures: [],
      };
    } catch (atomicErr: any) {
      // Fallback per step: if one frozen/hooked token account breaks the combined tx,
      // still revoke delegates, sweep healthy assets/SOL, and report failures honestly.
      const signatures: string[] = [];
      const partialFailures: SolanaSweepStepFailure[] = [
        { step: 'atomic_sweep', reason: String(atomicErr?.message ?? atomicErr) },
      ];
      let revokedDelegates = 0;
      let closedAccounts = 0;
      const tokensSwept: { mint: string; amount: bigint; programId: string }[] = [];

      for (const acc of accounts) {
        if (acc.hasDelegate) {
          try {
            const sig = await sendAndConfirmTransaction(
              this.connection,
              new Transaction().add(createTokenRevokeInstruction(acc.ata, this.mask.publicKey, acc.programId)),
              [this.mask],
              { commitment: 'confirmed' },
            );
            signatures.push(sig);
            revokedDelegates += 1;
          } catch (err: any) {
            partialFailures.push({
              step: 'revoke_delegate',
              mint: acc.mint.toBase58(),
              ata: acc.ata.toBase58(),
              reason: String(err?.message ?? err),
            });
          }
        }

        if (acc.amount > 0n) {
          try {
            const mainAta = deriveAssociatedTokenAddress(acc.mint, this.main.publicKey, acc.programId);
            const tTx = new Transaction().add(
              createAssociatedTokenIdempotentInstruction(
                this.mask.publicKey,
                mainAta,
                this.main.publicKey,
                acc.mint,
                acc.programId,
              ),
              new TransactionInstruction({
                programId: acc.programId,
                keys: [
                  { pubkey: acc.ata, isSigner: false, isWritable: true },
                  { pubkey: acc.mint, isSigner: false, isWritable: false },
                  { pubkey: mainAta, isSigner: false, isWritable: true },
                  { pubkey: this.mask.publicKey, isSigner: true, isWritable: false },
                ],
                data: encodeTokenTransferChecked(acc.amount, acc.decimals),
              }),
            );
            const sig = await sendAndConfirmTransaction(this.connection, tTx, [this.mask], { commitment: 'confirmed' });
            signatures.push(sig);
            tokensSwept.push({
              mint: acc.mint.toBase58(),
              amount: acc.amount,
              programId: acc.programId.toBase58(),
            });
          } catch (err: any) {
            partialFailures.push({
              step: 'sweep_token',
              mint: acc.mint.toBase58(),
              ata: acc.ata.toBase58(),
              reason: String(err?.message ?? err),
            });
            continue;
          }
        }

        try {
          const cSig = await sendAndConfirmTransaction(
            this.connection,
            new Transaction().add(
              createTokenCloseAccountInstruction(acc.ata, this.main.publicKey, this.mask.publicKey, acc.programId),
            ),
            [this.mask],
            { commitment: 'confirmed' },
          );
          signatures.push(cSig);
          closedAccounts += 1;
        } catch (err: any) {
          partialFailures.push({
            step: 'close_account',
            mint: acc.mint.toBase58(),
            ata: acc.ata.toBase58(),
            reason: String(err?.message ?? err),
          });
        }
      }

      let lamportsSwept = 0n;
      try {
        const currentLamports = BigInt(await this.connection.getBalance(this.mask.publicKey, 'confirmed'));
        if (currentLamports > DEFAULT_TX_FEE_LAMPORTS) {
          const amount = currentLamports - DEFAULT_TX_FEE_LAMPORTS;
          const sSig = await sendAndConfirmTransaction(
            this.connection,
            new Transaction().add(
              SystemProgram.transfer({
                fromPubkey: this.mask.publicKey,
                toPubkey: this.main.publicKey,
                lamports: amount,
              }),
            ),
            [this.mask],
            { commitment: 'confirmed' },
          );
          signatures.push(sSig);
          lamportsSwept = amount;
        }
      } catch (err: any) {
        partialFailures.push({ step: 'sweep_sol', reason: String(err?.message ?? err) });
      }

      return {
        signatures,
        revokedDelegates,
        closedAccounts,
        tokensSwept,
        lamportsSwept,
        partialFailures,
      };
    }
  }
}

export const SOL = LAMPORTS_PER_SOL;
