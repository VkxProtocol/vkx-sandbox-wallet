import { Connection, Keypair, Transaction, VersionedTransaction } from '@solana/web3.js';
import {
  SessionPolicyManager,
  type PolicyEvaluationResult,
} from './sessionPolicy.js';
import { inspectSolanaTransaction, type SolanaTxInspection } from './solanaInspector.js';
import { simulateSolanaTransaction, type SolanaSimulationReport } from './solanaSimulator.js';

export class AuthorizationBlockedError extends Error {
  readonly decision: 'BLOCK' | 'WARN' | 'SIMULATION_FAILED';
  readonly reasons: string[];
  readonly replayDigest?: string;

  constructor(
    message: string,
    details: { decision: 'BLOCK' | 'WARN' | 'SIMULATION_FAILED'; reasons: string[]; replayDigest?: string },
  ) {
    super(message);
    this.name = 'AuthorizationBlockedError';
    this.decision = details.decision;
    this.reasons = details.reasons;
    this.replayDigest = details.replayDigest;
  }
}

export interface AuthorizedMaskSignerConfig {
  sessionId: string;
  maskKeypair: Keypair;
  mainAddress: string;
  policyManager: SessionPolicyManager;
  connection?: Connection;
  requireSimulation?: boolean;
  allowWarnings?: boolean;
}

export interface SignedMaskTransactionResult<T extends Transaction | VersionedTransaction> {
  signedTransaction: T;
  inspection: SolanaTxInspection;
  policy: PolicyEvaluationResult;
  simulation?: SolanaSimulationReport;
}

/**
 * Enforces VKX Sandbox policy, inspection, replay protection, and optional
 * simulation directly inside the signing boundary.
 *
 * Notice the cryptographic boundary: this signer NEVER receives the main wallet
 * Keypair, only the isolated mask Keypair derived for the session origin.
 */
export class AuthorizedMaskSigner {
  private readonly cfg: AuthorizedMaskSignerConfig;

  constructor(cfg: AuthorizedMaskSignerConfig) {
    if (cfg.maskKeypair.publicKey.toBase58() === cfg.mainAddress) {
      throw new Error('Fatal isolation error: maskKeypair cannot match mainAddress');
    }
    const session = cfg.policyManager.getSession(cfg.sessionId);
    if (!session) {
      throw new Error(`Session ${cfg.sessionId} does not exist`);
    }
    if (session.maskAddress !== cfg.maskKeypair.publicKey.toBase58()) {
      throw new Error('Signer keypair does not match session maskAddress');
    }
    if (session.mainAddress !== cfg.mainAddress) {
      throw new Error('Main address mismatch on AuthorizedMaskSigner');
    }
    this.cfg = cfg;
  }

  get maskPublicKey(): string {
    return this.cfg.maskKeypair.publicKey.toBase58();
  }

  async signTransaction<T extends Transaction | VersionedTransaction>(
    txInput: T,
    opts: { requestNonce?: string; requestOrigin?: string; nowMs?: number } = {},
  ): Promise<SignedMaskTransactionResult<T>> {
    const inspection = inspectSolanaTransaction(txInput);

    // Reserve policy budget and replay digest synchronously BEFORE any async RPC simulation.
    const reservation = this.cfg.policyManager.reserveTransaction(this.cfg.sessionId, inspection, opts);
    if (reservation.result.decision === 'BLOCK') {
      throw new AuthorizationBlockedError(
        `Transaction blocked by VKX Sandbox policy: ${reservation.result.blockedReasons.join('; ')}`,
        {
          decision: 'BLOCK',
          reasons: reservation.result.blockedReasons,
          replayDigest: reservation.replayDigest,
        },
      );
    }

    if (reservation.result.decision === 'WARN' && this.cfg.allowWarnings === false) {
      this.cfg.policyManager.rollbackReservation(reservation);
      throw new AuthorizationBlockedError(
        `Transaction requires explicit warning confirmation: ${reservation.result.warnings.join('; ')}`,
        {
          decision: 'WARN',
          reasons: reservation.result.warnings,
          replayDigest: reservation.replayDigest,
        },
      );
    }

    let simulation: SolanaSimulationReport | undefined;
    if (this.cfg.connection && (this.cfg.requireSimulation || inspection.usesToken2022 || inspection.hasAccountClosure)) {
      simulation = await simulateSolanaTransaction(this.cfg.connection, txInput);
      const simulationInvalid =
        simulation.status === 'will_revert' ||
        (this.cfg.requireSimulation === true && simulation.status !== 'ok');

      if (simulationInvalid) {
        this.cfg.policyManager.rollbackReservation(reservation);
        throw new AuthorizationBlockedError(
          `Pre-sign simulation rejected transaction (${simulation.status}): ${simulation.errorReason ?? 'unknown'}`,
          {
            decision: 'SIMULATION_FAILED',
            reasons: [simulation.errorReason ?? `simulation_${simulation.status}`],
            replayDigest: reservation.replayDigest,
          },
        );
      }
    }

    // Final invariant verification right before calling Keypair sign
    if (inspection.requiredSigners.includes(this.cfg.mainAddress)) {
      this.cfg.policyManager.rollbackReservation(reservation);
      throw new AuthorizationBlockedError('Refusing signature: mainAddress in requiredSigners', {
        decision: 'BLOCK',
        reasons: ['Main wallet appears in requiredSigners'],
        replayDigest: reservation.replayDigest,
      });
    }

    if (txInput instanceof Transaction) {
      txInput.sign(this.cfg.maskKeypair);
    } else {
      txInput.sign([this.cfg.maskKeypair]);
    }

    await this.cfg.policyManager.saveToStorage();

    return {
      signedTransaction: txInput,
      inspection,
      policy: reservation.result,
      simulation,
    };
  }
}
