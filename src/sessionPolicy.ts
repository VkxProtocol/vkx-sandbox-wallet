import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { normalizeOrigin } from './derive.js';
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  type SolanaTxInspection,
} from './solanaInspector.js';

export type AuthorizationDecision = 'ALLOW' | 'WARN' | 'BLOCK';

export interface SessionStorageAdapter {
  load(): Promise<string | null> | string | null;
  save(serialized: string): Promise<void> | void;
}

export class InMemorySessionStorage implements SessionStorageAdapter {
  private snapshot: string | null = null;
  load(): string | null {
    return this.snapshot;
  }
  save(serialized: string): void {
    this.snapshot = serialized;
  }
}

export class FileSessionStorage implements SessionStorageAdapter {
  constructor(private readonly filePath: string) {}
  async load(): Promise<string | null> {
    try {
      return await fs.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') return null;
      throw err;
    }
  }
  async save(serialized: string): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    const tmp = `${this.filePath}.tmp`;
    await fs.writeFile(tmp, serialized, 'utf8');
    await fs.rename(tmp, this.filePath);
  }
}

export interface SessionPolicyConfig {
  sessionId?: string;
  origin: string;
  mainAddress: string;
  maskAddress: string;
  ttlMs: number;
  maxLamportsPerSession: bigint;
  maxLamportsPerTx: bigint;
  maxTokenAmountsByMint?: Record<string, bigint>;
  allowDelegateApproval?: boolean;
  allowAuthorityMutation?: boolean;
  allowExternalPrograms?: boolean;
  blockUnresolvedAddressLookupTables?: boolean;
  blockToken2022PermanentDelegate?: boolean;
  allowedProgramIds?: string[];
  nowMs?: number;
}

export interface SessionRecord {
  sessionId: string;
  origin: string;
  normalizedOrigin: string;
  mainAddress: string;
  maskAddress: string;
  createdAtMs: number;
  expiresAtMs: number;
  revokedAtMs: number | null;
  maxLamportsPerSession: bigint;
  maxLamportsPerTx: bigint;
  spentLamports: bigint;
  maxTokenAmountsByMint: Record<string, bigint>;
  spentTokenAmountsByMint: Record<string, bigint>;
  allowDelegateApproval: boolean;
  allowAuthorityMutation: boolean;
  allowExternalPrograms: boolean;
  blockUnresolvedAddressLookupTables: boolean;
  blockToken2022PermanentDelegate: boolean;
  allowedProgramIds: Set<string>;
  usedReplayKeys: Set<string>;
}

export interface PolicyEvaluationResult {
  decision: AuthorizationDecision;
  blockedReasons: string[];
  warnings: string[];
  replayDigest: string;
}

export interface SessionReservation {
  sessionId: string;
  replayDigest: string;
  reservedLamports: bigint;
  reservedTokensByMint: Record<string, bigint>;
  result: PolicyEvaluationResult;
}

const DEFAULT_SAFE_PROGRAMS = [
  SYSTEM_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
];

interface SerializedSessionRecord {
  sessionId: string;
  origin: string;
  normalizedOrigin: string;
  mainAddress: string;
  maskAddress: string;
  createdAtMs: number;
  expiresAtMs: number;
  revokedAtMs: number | null;
  maxLamportsPerSession: string;
  maxLamportsPerTx: string;
  spentLamports: string;
  maxTokenAmountsByMint: Record<string, string>;
  spentTokenAmountsByMint: Record<string, string>;
  allowDelegateApproval: boolean;
  allowAuthorityMutation: boolean;
  allowExternalPrograms: boolean;
  blockUnresolvedAddressLookupTables: boolean;
  blockToken2022PermanentDelegate: boolean;
  allowedProgramIds: string[];
  usedReplayKeys: string[];
}

/**
 * Enforces purpose-scoped, time-bounded, non-replayable session policies
 * over Solana mask transactions, with per-mint caps, fail-closed checks,
 * atomic reservations, and durable persistence across restarts.
 */
export class SessionPolicyManager {
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly storage?: SessionStorageAdapter;

  constructor(storage?: SessionStorageAdapter) {
    this.storage = storage;
  }

  createSession(cfg: SessionPolicyConfig): SessionRecord {
    const now = cfg.nowMs ?? Date.now();
    if (cfg.ttlMs <= 0) throw new Error('session ttlMs must be positive');
    if (cfg.maxLamportsPerTx < 0n || cfg.maxLamportsPerSession < 0n) {
      throw new Error('session budget limits cannot be negative');
    }
    const maxTokenAmountsByMint: Record<string, bigint> = {};
    for (const [mint, cap] of Object.entries(cfg.maxTokenAmountsByMint ?? {})) {
      if (cap < 0n) throw new Error(`negative token budget limit for mint ${mint}`);
      maxTokenAmountsByMint[mint] = cap;
    }

    const normalizedOrigin = normalizeOrigin(cfg.origin);
    if (cfg.mainAddress === cfg.maskAddress) {
      throw new Error('session isolation violation: mainAddress and maskAddress must differ');
    }

    const sessionId = cfg.sessionId ?? crypto.randomUUID();
    const allowedProgramIds = new Set([...DEFAULT_SAFE_PROGRAMS, ...(cfg.allowedProgramIds ?? [])]);
    const rec: SessionRecord = {
      sessionId,
      origin: cfg.origin,
      normalizedOrigin,
      mainAddress: cfg.mainAddress,
      maskAddress: cfg.maskAddress,
      createdAtMs: now,
      expiresAtMs: now + cfg.ttlMs,
      revokedAtMs: null,
      maxLamportsPerSession: cfg.maxLamportsPerSession,
      maxLamportsPerTx: cfg.maxLamportsPerTx,
      spentLamports: 0n,
      maxTokenAmountsByMint,
      spentTokenAmountsByMint: {},
      allowDelegateApproval: cfg.allowDelegateApproval === true,
      allowAuthorityMutation: cfg.allowAuthorityMutation === true,
      allowExternalPrograms: cfg.allowExternalPrograms === true,
      blockUnresolvedAddressLookupTables: cfg.blockUnresolvedAddressLookupTables !== false,
      blockToken2022PermanentDelegate: cfg.blockToken2022PermanentDelegate !== false,
      allowedProgramIds,
      usedReplayKeys: new Set(),
    };
    this.sessions.set(sessionId, rec);
    return rec;
  }

  revokeSession(sessionId: string, nowMs = Date.now()): boolean {
    const rec = this.sessions.get(sessionId);
    if (!rec) return false;
    rec.revokedAtMs = nowMs;
    return true;
  }

  getSession(sessionId: string): SessionRecord | undefined {
    return this.sessions.get(sessionId);
  }

  exportState(): string {
    const items: SerializedSessionRecord[] = [];
    for (const s of this.sessions.values()) {
      items.push({
        sessionId: s.sessionId,
        origin: s.origin,
        normalizedOrigin: s.normalizedOrigin,
        mainAddress: s.mainAddress,
        maskAddress: s.maskAddress,
        createdAtMs: s.createdAtMs,
        expiresAtMs: s.expiresAtMs,
        revokedAtMs: s.revokedAtMs,
        maxLamportsPerSession: s.maxLamportsPerSession.toString(),
        maxLamportsPerTx: s.maxLamportsPerTx.toString(),
        spentLamports: s.spentLamports.toString(),
        maxTokenAmountsByMint: Object.fromEntries(
          Object.entries(s.maxTokenAmountsByMint).map(([k, v]) => [k, v.toString()]),
        ),
        spentTokenAmountsByMint: Object.fromEntries(
          Object.entries(s.spentTokenAmountsByMint).map(([k, v]) => [k, v.toString()]),
        ),
        allowDelegateApproval: s.allowDelegateApproval,
        allowAuthorityMutation: s.allowAuthorityMutation,
        allowExternalPrograms: s.allowExternalPrograms,
        blockUnresolvedAddressLookupTables: s.blockUnresolvedAddressLookupTables,
        blockToken2022PermanentDelegate: s.blockToken2022PermanentDelegate,
        allowedProgramIds: Array.from(s.allowedProgramIds),
        usedReplayKeys: Array.from(s.usedReplayKeys),
      });
    }
    return JSON.stringify({ version: 2, sessions: items }, null, 2);
  }

  importState(raw: string): void {
    const parsed = JSON.parse(raw) as { version: number; sessions: SerializedSessionRecord[] };
    if (!parsed || !Array.isArray(parsed.sessions)) {
      throw new Error('corrupt persisted session state');
    }
    this.sessions.clear();
    for (const item of parsed.sessions) {
      const rec: SessionRecord = {
        sessionId: item.sessionId,
        origin: item.origin,
        normalizedOrigin: item.normalizedOrigin,
        mainAddress: item.mainAddress,
        maskAddress: item.maskAddress,
        createdAtMs: item.createdAtMs,
        expiresAtMs: item.expiresAtMs,
        revokedAtMs: item.revokedAtMs,
        maxLamportsPerSession: BigInt(item.maxLamportsPerSession),
        maxLamportsPerTx: BigInt(item.maxLamportsPerTx),
        spentLamports: BigInt(item.spentLamports),
        maxTokenAmountsByMint: Object.fromEntries(
          Object.entries(item.maxTokenAmountsByMint ?? {}).map(([k, v]) => [k, BigInt(v)]),
        ),
        spentTokenAmountsByMint: Object.fromEntries(
          Object.entries(item.spentTokenAmountsByMint ?? {}).map(([k, v]) => [k, BigInt(v)]),
        ),
        allowDelegateApproval: item.allowDelegateApproval,
        allowAuthorityMutation: item.allowAuthorityMutation,
        allowExternalPrograms: item.allowExternalPrograms,
        blockUnresolvedAddressLookupTables: item.blockUnresolvedAddressLookupTables,
        blockToken2022PermanentDelegate: item.blockToken2022PermanentDelegate,
        allowedProgramIds: new Set(item.allowedProgramIds ?? DEFAULT_SAFE_PROGRAMS),
        usedReplayKeys: new Set(item.usedReplayKeys ?? []),
      };
      this.sessions.set(rec.sessionId, rec);
    }
  }

  async saveToStorage(): Promise<void> {
    if (!this.storage) return;
    await this.storage.save(this.exportState());
  }

  async loadFromStorage(): Promise<boolean> {
    if (!this.storage) return false;
    const raw = await this.storage.load();
    if (!raw) return false;
    this.importState(raw);
    return true;
  }

  /**
   * Synchronously evaluates policy and reserves budget + replay nonce in one step,
   * closing TOCTOU gaps between validation and async signing/simulation.
   */
  reserveTransaction(
    sessionId: string,
    inspection: SolanaTxInspection,
    opts: { requestNonce?: string; requestOrigin?: string; nowMs?: number } = {},
  ): SessionReservation {
    const { result, txTokensByMint } = this.evaluateInternal(sessionId, inspection, opts);
    if (result.decision === 'BLOCK') {
      return {
        sessionId,
        replayDigest: result.replayDigest,
        reservedLamports: 0n,
        reservedTokensByMint: {},
        result,
      };
    }

    const session = this.sessions.get(sessionId)!;
    session.usedReplayKeys.add(result.replayDigest);
    session.spentLamports += inspection.totalLamportsOutByFeePayer;
    for (const [mint, delta] of Object.entries(txTokensByMint)) {
      session.spentTokenAmountsByMint[mint] = (session.spentTokenAmountsByMint[mint] ?? 0n) + delta;
    }

    return {
      sessionId,
      replayDigest: result.replayDigest,
      reservedLamports: inspection.totalLamportsOutByFeePayer,
      reservedTokensByMint: txTokensByMint,
      result,
    };
  }

  rollbackReservation(reservation: SessionReservation): void {
    const session = this.sessions.get(reservation.sessionId);
    if (!session || reservation.result.decision === 'BLOCK') return;
    session.usedReplayKeys.delete(reservation.replayDigest);
    session.spentLamports =
      session.spentLamports >= reservation.reservedLamports
        ? session.spentLamports - reservation.reservedLamports
        : 0n;
    for (const [mint, delta] of Object.entries(reservation.reservedTokensByMint)) {
      const current = session.spentTokenAmountsByMint[mint] ?? 0n;
      session.spentTokenAmountsByMint[mint] = current >= delta ? current - delta : 0n;
    }
  }

  evaluateTransaction(
    sessionId: string,
    inspection: SolanaTxInspection,
    opts: { requestNonce?: string; requestOrigin?: string; nowMs?: number; recordOnAllow?: boolean } = {},
  ): PolicyEvaluationResult {
    if (opts.recordOnAllow === false) {
      return this.evaluateInternal(sessionId, inspection, opts).result;
    }
    return this.reserveTransaction(sessionId, inspection, opts).result;
  }

  private evaluateInternal(
    sessionId: string,
    inspection: SolanaTxInspection,
    opts: { requestNonce?: string; requestOrigin?: string; nowMs?: number },
  ): { result: PolicyEvaluationResult; txTokensByMint: Record<string, bigint> } {
    const now = opts.nowMs ?? Date.now();
    const session = this.sessions.get(sessionId);
    const blockedReasons: string[] = [];
    const warnings: string[] = [...inspection.warnings];
    const txTokensByMint: Record<string, bigint> = {};

    const replayDigest = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          sessionId,
          blockhash: inspection.recentBlockhash,
          nonce: opts.requestNonce ?? '',
          feePayer: inspection.feePayer,
          programs: inspection.programIds,
          lamports: inspection.totalLamportsOutByFeePayer.toString(),
          tokenOutflows: inspection.tokenOutflows.map((o) => ({
            mint: o.mint ?? 'unknown',
            amount: o.amountRaw.toString(),
            kind: o.kind,
          })),
        }),
      )
      .digest('hex');

    if (!session) {
      return {
        result: {
          decision: 'BLOCK',
          blockedReasons: ['Unknown or uninitialized authorization session'],
          warnings,
          replayDigest,
        },
        txTokensByMint,
      };
    }

    if (opts.requestOrigin) {
      try {
        const normalizedReq = normalizeOrigin(opts.requestOrigin);
        if (normalizedReq !== session.normalizedOrigin) {
          blockedReasons.push(
            `Origin mismatch (${normalizedReq}); session is isolated to ${session.normalizedOrigin}`,
          );
        }
      } catch {
        blockedReasons.push(`Malformed request origin (${opts.requestOrigin})`);
      }
    }

    if (session.revokedAtMs !== null) {
      blockedReasons.push('Session was explicitly revoked by the user');
    }
    if (now > session.expiresAtMs) {
      blockedReasons.push('Session has expired (TTL exceeded)');
    }
    if (session.usedReplayKeys.has(replayDigest)) {
      blockedReasons.push('Replay detected: transaction digest/nonce was already authorized in this session');
    }

    // Main wallet isolation invariants
    if (inspection.feePayer === session.mainAddress) {
      blockedReasons.push('Main wallet cannot act as transaction feePayer for a dApp session');
    }
    if (inspection.feePayer !== session.maskAddress) {
      blockedReasons.push(`Unexpected feePayer (${inspection.feePayer}); expected mask ${session.maskAddress}`);
    }
    if (inspection.requiredSigners.includes(session.mainAddress)) {
      blockedReasons.push('Main wallet appears in requiredSigners — isolation violated');
    }

    // Fail-closed v0 Address Lookup Table check
    if (inspection.hasUnresolvedAddressLookupTable && session.blockUnresolvedAddressLookupTables) {
      blockedReasons.push(
        `Unresolved v0 Address Lookup Tables blocked fail-closed (${inspection.unresolvedLookupTableAddresses.join(', ')})`,
      );
    }

    // Token-2022 dangerous extension fail-closed checks
    if (inspection.hasToken2022PermanentDelegateRisk && session.blockToken2022PermanentDelegate) {
      blockedReasons.push('Token-2022 PermanentDelegate extension blocked by default policy');
    }

    // Authority & delegate checks
    if (inspection.hasAuthorityChange && !session.allowAuthorityMutation) {
      blockedReasons.push('Authority change blocked (SetAuthority / SystemAssign requires explicit escalation)');
    }
    if (inspection.hasDelegateApproval && !session.allowDelegateApproval) {
      blockedReasons.push('Token delegate approval blocked by default session policy');
    }

    // Program allowlist check (fail-closed if any instruction is unclassified or unallowlisted)
    if (!session.allowExternalPrograms) {
      const disallowed = inspection.programIds.filter((pid) => !session.allowedProgramIds.has(pid));
      if (disallowed.length > 0) {
        blockedReasons.push(`Disallowed program invocation: ${disallowed.join(', ')}`);
      }
      if (inspection.hasUnknownProgram && disallowed.length === 0) {
        blockedReasons.push('Unclassified instruction or unresolved program blocked fail-closed');
      }
    }

    // Value cap checks (native SOL)
    if (inspection.totalLamportsOutByFeePayer > session.maxLamportsPerTx) {
      blockedReasons.push(
        `SOL outflow (${inspection.totalLamportsOutByFeePayer}) exceeds per-tx cap (${session.maxLamportsPerTx})`,
      );
    }
    if (session.spentLamports + inspection.totalLamportsOutByFeePayer > session.maxLamportsPerSession) {
      blockedReasons.push('SOL outflow would exceed remaining session budget');
    }

    // Per-mint token cap checks (enforce fail-closed when maxTokenAmountsByMint is configured)
    const hasMintCaps = Object.keys(session.maxTokenAmountsByMint).length > 0;
    for (const outflow of inspection.tokenOutflows) {
      if (!outflow.mint) {
        if (hasMintCaps) {
          blockedReasons.push(
            'Unchecked SPL Transfer lacks mint identity while per-mint token caps are enforced (use TransferChecked)',
          );
        }
        continue;
      }
      txTokensByMint[outflow.mint] = (txTokensByMint[outflow.mint] ?? 0n) + outflow.amountRaw;
    }

    if (hasMintCaps) {
      for (const [mint, delta] of Object.entries(txTokensByMint)) {
        const cap = session.maxTokenAmountsByMint[mint] ?? session.maxTokenAmountsByMint['*'];
        if (cap === undefined) {
          blockedReasons.push(`Token mint ${mint} is not allowlisted in session token caps`);
          continue;
        }
        const alreadySpent = session.spentTokenAmountsByMint[mint] ?? 0n;
        if (alreadySpent + delta > cap) {
          blockedReasons.push(
            `Token outflow for mint ${mint} (${alreadySpent + delta}) exceeds session cap (${cap})`,
          );
        }
      }
    }

    if (inspection.hasAccountClosure) {
      warnings.push('Account closure detected: verify rent destination matches expected address.');
    }

    if (blockedReasons.length > 0) {
      return {
        result: { decision: 'BLOCK', blockedReasons, warnings, replayDigest },
        txTokensByMint,
      };
    }

    return {
      result: {
        decision: warnings.length > 0 ? 'WARN' : 'ALLOW',
        blockedReasons: [],
        warnings,
        replayDigest,
      },
      txTokensByMint,
    };
  }
}
