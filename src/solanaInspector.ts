import { PublicKey, SystemProgram, Transaction, TransactionInstruction, VersionedTransaction } from '@solana/web3.js';
import bs58 from 'bs58';

export const SYSTEM_PROGRAM_ID = SystemProgram.programId.toBase58();
export const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
export const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export const COMPUTE_BUDGET_PROGRAM_ID = 'ComputeBudget111111111111111111111111111111';

export type SolanaTokenStandard = 'spl-token' | 'token-2022';

export type DecodedInstructionKind =
  | 'system_transfer'
  | 'system_assign'
  | 'system_create_account'
  | 'token_transfer'
  | 'token_approve_delegate'
  | 'token_revoke_delegate'
  | 'token_set_authority'
  | 'token_close_account'
  | 'token_burn'
  | 'token_2022_extension'
  | 'associated_token_create'
  | 'compute_budget'
  | 'unknown_program';

export type AuthorityChangeType = 'MintTokens' | 'FreezeAccount' | 'AccountOwner' | 'CloseAccount' | 'Unknown';

export interface DecodedSolanaInstruction {
  index: number;
  programId: string;
  programLabel: string;
  tokenStandard?: SolanaTokenStandard;
  kind: DecodedInstructionKind;
  summary: string;
  from?: string;
  to?: string;
  mint?: string;
  authority?: string;
  delegate?: string;
  newAuthority?: string | null;
  authorityType?: AuthorityChangeType;
  amountRaw?: bigint;
  decimals?: number;
  riskFlags: string[];
}

export interface SolanaTokenOutflow {
  programId: string;
  tokenStandard: SolanaTokenStandard;
  source: string;
  mint?: string;
  amountRaw: bigint;
  kind: 'transfer' | 'approve_delegate';
}

export interface SolanaTxInspection {
  txVersion: 'legacy' | 'v0';
  feePayer: string;
  requiredSigners: string[];
  recentBlockhash: string;
  programIds: string[];
  usesToken2022: boolean;
  usesClassicSplToken: boolean;
  hasAuthorityChange: boolean;
  hasDelegateApproval: boolean;
  hasAccountClosure: boolean;
  hasUnknownProgram: boolean;
  hasUnresolvedAddressLookupTable: boolean;
  unresolvedLookupTableAddresses: string[];
  hasToken2022PermanentDelegateRisk: boolean;
  hasToken2022ExtensionRisk: boolean;
  totalLamportsOutByFeePayer: bigint;
  tokenOutflows: SolanaTokenOutflow[];
  instructions: DecodedSolanaInstruction[];
  warnings: string[];
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return dv.getBigUint64(offset, true);
}

function readU32LE(buf: Uint8Array, offset: number): number {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return dv.getUint32(offset, true);
}

const AUTHORITY_TYPES: Record<number, AuthorityChangeType> = {
  0: 'MintTokens',
  1: 'FreezeAccount',
  2: 'AccountOwner',
  3: 'CloseAccount',
};

function decodeSingleInstruction(
  index: number,
  programId: string,
  accountAddresses: string[],
  data: Uint8Array,
): DecodedSolanaInstruction {
  if (programId === SYSTEM_PROGRAM_ID) {
    if (data.length >= 4) {
      const ixType = readU32LE(data, 0);
      if (ixType === 2 && data.length >= 12) {
        const lamports = readU64LE(data, 4);
        const from = accountAddresses[0] || '';
        const to = accountAddresses[1] || '';
        return {
          index,
          programId,
          programLabel: 'System Program',
          kind: 'system_transfer',
          summary: `Transfer ${lamports.toString()} lamports from ${from.slice(0, 6)}... to ${to.slice(0, 6)}...`,
          from,
          to,
          amountRaw: lamports,
          riskFlags: ['SOL_OUTFLOW'],
        };
      }
      if (ixType === 1 || ixType === 10) {
        const target = accountAddresses[0] || '';
        return {
          index,
          programId,
          programLabel: 'System Program',
          kind: 'system_assign',
          summary: `SystemProgram.Assign changes account owner program for ${target.slice(0, 6)}...`,
          authority: target,
          riskFlags: ['ACCOUNT_PROGRAM_REASSIGN'],
        };
      }
      if (ixType === 0) {
        return {
          index,
          programId,
          programLabel: 'System Program',
          kind: 'system_create_account',
          summary: 'Create new Solana account',
          from: accountAddresses[0],
          to: accountAddresses[1],
          riskFlags: [],
        };
      }
    }
    return {
      index,
      programId,
      programLabel: 'System Program',
      kind: 'unknown_program',
      summary: 'Unclassified System Program instruction',
      riskFlags: ['UNCLASSIFIED_SYSTEM_IX'],
    };
  }

  if (programId === SPL_TOKEN_PROGRAM_ID || programId === TOKEN_2022_PROGRAM_ID) {
    const standard: SolanaTokenStandard =
      programId === TOKEN_2022_PROGRAM_ID ? 'token-2022' : 'spl-token';
    const label = standard === 'token-2022' ? 'SPL Token-2022' : 'SPL Token';
    const op = data[0];

    // 3 = Transfer(amount u64) [source, dest, owner]
    if (op === 3 && data.length >= 9) {
      const amount = readU64LE(data, 1);
      const from = accountAddresses[0] || '';
      const to = accountAddresses[1] || '';
      const authority = accountAddresses[2] || '';
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_transfer',
        summary: `${label} Transfer (${amount.toString()} raw units) -> ${to.slice(0, 6)}...`,
        from,
        to,
        authority,
        amountRaw: amount,
        riskFlags: ['TOKEN_OUTFLOW'],
      };
    }

    // 12 = TransferChecked(amount u64, decimals u8) [source, mint, dest, owner]
    if (op === 12 && data.length >= 10) {
      const amount = readU64LE(data, 1);
      const decimals = data[9];
      const from = accountAddresses[0] || '';
      const mint = accountAddresses[1] || '';
      const to = accountAddresses[2] || '';
      const authority = accountAddresses[3] || '';
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_transfer',
        summary: `${label} TransferChecked (${amount.toString()} raw, dec ${decimals}) -> ${to.slice(0, 6)}...`,
        from,
        to,
        mint: mint || undefined,
        authority,
        amountRaw: amount,
        decimals,
        riskFlags: ['TOKEN_OUTFLOW'],
      };
    }

    // 4 = Approve(amount u64) [source, delegate, owner]
    // 13 = ApproveChecked(amount u64, decimals u8) [source, mint, delegate, owner]
    if ((op === 4 && data.length >= 9) || (op === 13 && data.length >= 10)) {
      const amount = readU64LE(data, 1);
      const isChecked = op === 13;
      const from = accountAddresses[0] || '';
      const mint = isChecked ? accountAddresses[1] || undefined : undefined;
      const delegate = isChecked ? accountAddresses[2] || '' : accountAddresses[1] || '';
      const authority = isChecked ? accountAddresses[3] || '' : accountAddresses[2] || '';
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_approve_delegate',
        summary: `${label} Delegate Approval: grants ${delegate.slice(0, 6)}... spending authority for ${amount.toString()} raw units`,
        from,
        mint,
        delegate,
        authority,
        amountRaw: amount,
        decimals: isChecked ? data[9] : undefined,
        riskFlags: ['DELEGATE_AUTHORITY_GRANTED'],
      };
    }

    // 5 = Revoke [source, owner]
    if (op === 5) {
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_revoke_delegate',
        summary: `${label} Revoke Delegate`,
        from: accountAddresses[0],
        authority: accountAddresses[1],
        riskFlags: [],
      };
    }

    // 6 = SetAuthority(authorityType u8, newAuthority Option<Pubkey>)
    if (op === 6 && data.length >= 3) {
      const authType = AUTHORITY_TYPES[data[1]] ?? 'Unknown';
      const hasNew = data[2] === 1 && data.length >= 35;
      const newAuthority = hasNew ? new PublicKey(data.slice(3, 35)).toBase58() : null;
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_set_authority',
        summary: `${label} SetAuthority(${authType}) -> ${newAuthority ? newAuthority.slice(0, 8) + '...' : 'NONE (Revoked)'}`,
        from: accountAddresses[0],
        authority: accountAddresses[1],
        authorityType: authType,
        newAuthority,
        riskFlags: ['AUTHORITY_MUTATION'],
      };
    }

    // 9 = CloseAccount [account, destination, owner]
    if (op === 9) {
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_close_account',
        summary: `${label} CloseAccount -> rent destination ${accountAddresses[1]?.slice(0, 6)}...`,
        from: accountAddresses[0],
        to: accountAddresses[1],
        authority: accountAddresses[2],
        riskFlags: ['ACCOUNT_CLOSURE'],
      };
    }

    // 8 = Burn / 15 = BurnChecked
    if ((op === 8 && data.length >= 9) || (op === 15 && data.length >= 10)) {
      const amount = readU64LE(data, 1);
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_burn',
        summary: `${label} Burn (${amount.toString()} raw units)`,
        from: accountAddresses[0],
        amountRaw: amount,
        riskFlags: ['TOKEN_BURN'],
      };
    }

    // Token-2022 extension instructions (TransferFee=26, ConfidentialTransfer=27, PermanentDelegate=35, TransferHook=36, MetadataPointer=39, Group=38/40)
    if (standard === 'token-2022' && [26, 27, 35, 36, 38, 39, 40].includes(op)) {
      const extNames: Record<number, { name: string; flag: string }> = {
        26: { name: 'TransferFeeExtension', flag: 'TOKEN_2022_TRANSFER_FEE' },
        27: { name: 'ConfidentialTransferExtension', flag: 'TOKEN_2022_CONFIDENTIAL_TRANSFER' },
        35: { name: 'PermanentDelegateExtension', flag: 'TOKEN_2022_PERMANENT_DELEGATE' },
        36: { name: 'TransferHookExtension', flag: 'TOKEN_2022_TRANSFER_HOOK' },
        38: { name: 'GroupPointerExtension', flag: 'TOKEN_2022_GROUP_EXTENSION' },
        39: { name: 'MetadataPointerExtension', flag: 'TOKEN_2022_METADATA_POINTER' },
        40: { name: 'GroupMemberPointerExtension', flag: 'TOKEN_2022_GROUP_EXTENSION' },
      };
      const meta = extNames[op];
      // 26 sub-opcode 1 = TransferCheckedWithFee(amount u64, decimals u8, fee u64) [source, mint, dest, owner]
      if (op === 26 && data.length >= 19 && data[1] === 1) {
        const amount = readU64LE(data, 2);
        const decimals = data[10];
        return {
          index,
          programId,
          programLabel: label,
          tokenStandard: standard,
          kind: 'token_transfer',
          summary: `${label} TransferCheckedWithFee (${amount.toString()} raw, dec ${decimals}) -> ${(accountAddresses[2] || '').slice(0, 6)}...`,
          from: accountAddresses[0] || '',
          mint: accountAddresses[1] || undefined,
          to: accountAddresses[2] || '',
          authority: accountAddresses[3] || '',
          amountRaw: amount,
          decimals,
          riskFlags: ['TOKEN_OUTFLOW', meta.flag],
        };
      }
      return {
        index,
        programId,
        programLabel: label,
        tokenStandard: standard,
        kind: 'token_2022_extension',
        summary: `${label} ${meta.name} (opcode ${op})`,
        from: accountAddresses[0],
        mint: accountAddresses[0],
        authority: accountAddresses[1],
        riskFlags: [meta.flag, 'TOKEN_2022_EXTENSION'],
      };
    }

    return {
      index,
      programId,
      programLabel: label,
      tokenStandard: standard,
      kind: 'unknown_program',
      summary: `${label} instruction opcode ${op}`,
      riskFlags: ['UNCLASSIFIED_TOKEN_IX'],
    };
  }

  if (programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
    return {
      index,
      programId,
      programLabel: 'Associated Token Program',
      kind: 'associated_token_create',
      summary: 'Create Associated Token Account',
      from: accountAddresses[0],
      to: accountAddresses[1],
      riskFlags: [],
    };
  }

  if (programId === COMPUTE_BUDGET_PROGRAM_ID) {
    return {
      index,
      programId,
      programLabel: 'Compute Budget Program',
      kind: 'compute_budget',
      summary: 'Set Compute Unit Limit / Priority Fee',
      riskFlags: [],
    };
  }

  return {
    index,
    programId,
    programLabel: `Program ${programId.slice(0, 8)}...`,
    kind: 'unknown_program',
    summary: `External program invocation (${programId})`,
    riskFlags: ['EXTERNAL_PROGRAM_CALL'],
  };
}

/**
 * Inspects serialized or in-memory Solana transactions (Legacy or Versioned v0)
 * before signing. Distinguishes SPL Token vs Token-2022, delegate approvals,
 * authority changes, fee payer, and required signers.
 */
export function inspectSolanaTransaction(txInput: Transaction | VersionedTransaction | Uint8Array): SolanaTxInspection {
  let txVersion: 'legacy' | 'v0' = 'legacy';
  let feePayer = '';
  let requiredSigners: string[] = [];
  let recentBlockhash = '';
  let hasUnresolvedAddressLookupTable = false;
  let unresolvedLookupTableAddresses: string[] = [];
  const decodedInstructions: DecodedSolanaInstruction[] = [];

  if (txInput instanceof Transaction) {
    txVersion = 'legacy';
    recentBlockhash = txInput.recentBlockhash || '';
    const msg = txInput.compileMessage();
    const keys = msg.accountKeys.map((k) => k.toBase58());
    feePayer = keys[0] || '';
    requiredSigners = keys.slice(0, msg.header.numRequiredSignatures);
    msg.instructions.forEach((ix, i) => {
      const programId = keys[ix.programIdIndex] || '';
      const addrs = ix.accounts.map((idx) => keys[idx] || '');
      const data = typeof ix.data === 'string' ? bs58.decode(ix.data) : Uint8Array.from(ix.data);
      decodedInstructions.push(decodeSingleInstruction(i, programId, addrs, data));
    });
  } else {
    const vtx =
      txInput instanceof VersionedTransaction
        ? txInput
        : VersionedTransaction.deserialize(txInput);
    txVersion = vtx.version === 0 ? 'v0' : 'legacy';
    recentBlockhash = vtx.message.recentBlockhash;
    const keys = vtx.message.staticAccountKeys.map((k) => k.toBase58());
    feePayer = keys[0] || '';
    requiredSigners = keys.slice(0, vtx.message.header.numRequiredSignatures);
    if ('addressTableLookups' in vtx.message && Array.isArray(vtx.message.addressTableLookups)) {
      unresolvedLookupTableAddresses = vtx.message.addressTableLookups.map((l) => l.accountKey.toBase58());
      hasUnresolvedAddressLookupTable = unresolvedLookupTableAddresses.length > 0;
    }
    vtx.message.compiledInstructions.forEach((ix, i) => {
      const programId = keys[ix.programIdIndex] || '';
      const addrs = ix.accountKeyIndexes.map((idx) => keys[idx] || '');
      const decoded = decodeSingleInstruction(i, programId, addrs, ix.data);
      if (!programId || addrs.some((a) => !a)) {
        decoded.riskFlags = Array.from(new Set([...decoded.riskFlags, 'UNRESOLVED_ALT_ACCOUNT_INDEX']));
        if (!programId) {
          decoded.programLabel = 'Unresolved ALT Program';
          decoded.kind = 'unknown_program';
          decoded.summary = `Program resolved via Address Lookup Table index #${ix.programIdIndex} (unverified)`;
        }
      }
      decodedInstructions.push(decoded);
    });
  }

  const programIds = Array.from(new Set(decodedInstructions.map((i) => i.programId).filter(Boolean)));
  const usesToken2022 = decodedInstructions.some((i) => i.tokenStandard === 'token-2022');
  const usesClassicSplToken = decodedInstructions.some((i) => i.tokenStandard === 'spl-token');
  const hasAuthorityChange = decodedInstructions.some(
    (i) => i.kind === 'token_set_authority' || i.kind === 'system_assign',
  );
  const hasDelegateApproval = decodedInstructions.some((i) => i.kind === 'token_approve_delegate');
  const hasAccountClosure = decodedInstructions.some((i) => i.kind === 'token_close_account');
  const hasUnknownProgram = decodedInstructions.some((i) => i.kind === 'unknown_program');
  const hasToken2022PermanentDelegateRisk = decodedInstructions.some((i) =>
    i.riskFlags.includes('TOKEN_2022_PERMANENT_DELEGATE'),
  );
  const hasToken2022ExtensionRisk = decodedInstructions.some(
    (i) =>
      i.kind === 'token_2022_extension' ||
      i.riskFlags.some((f) => f.startsWith('TOKEN_2022_')),
  );

  let totalLamportsOutByFeePayer = 0n;
  const tokenOutflows: SolanaTokenOutflow[] = [];
  for (const ix of decodedInstructions) {
    if (ix.kind === 'system_transfer' && ix.from === feePayer && ix.amountRaw) {
      totalLamportsOutByFeePayer += ix.amountRaw;
    }
    if (
      (ix.kind === 'token_transfer' || ix.kind === 'token_approve_delegate') &&
      ix.tokenStandard &&
      ix.amountRaw !== undefined
    ) {
      tokenOutflows.push({
        programId: ix.programId,
        tokenStandard: ix.tokenStandard,
        source: ix.from || '',
        mint: ix.mint,
        amountRaw: ix.amountRaw,
        kind: ix.kind === 'token_approve_delegate' ? 'approve_delegate' : 'transfer',
      });
    }
  }

  const warnings: string[] = [];
  if (hasUnresolvedAddressLookupTable) {
    warnings.push('Versioned v0 transaction references unresolved Address Lookup Tables (fail-closed recommended).');
  }
  if (hasAuthorityChange) warnings.push('Transaction alters account or mint authority (SetAuthority / Assign).');
  if (hasDelegateApproval) warnings.push('Transaction grants SPL/Token-2022 delegate spending authority.');
  if (hasToken2022PermanentDelegateRisk) {
    warnings.push('Token-2022 PermanentDelegate extension detected (external reclaim risk).');
  }
  if (usesToken2022) warnings.push('Transaction invokes Token-2022 program (verify transfer fees or permanent delegate extensions).');
  if (hasUnknownProgram) warnings.push('Transaction calls an unverified external program.');

  return {
    txVersion,
    feePayer,
    requiredSigners,
    recentBlockhash,
    programIds,
    usesToken2022,
    usesClassicSplToken,
    hasAuthorityChange,
    hasDelegateApproval,
    hasAccountClosure,
    hasUnknownProgram,
    hasUnresolvedAddressLookupTable,
    unresolvedLookupTableAddresses,
    hasToken2022PermanentDelegateRisk,
    hasToken2022ExtensionRisk,
    totalLamportsOutByFeePayer,
    tokenOutflows,
    instructions: decodedInstructions,
    warnings,
  };
}

/** Helper to construct SPL/Token-2022 instructions without external spl-token runtime dependency. */
export function encodeTokenTransferChecked(amount: bigint, decimals: number): Buffer {
  const buf = Buffer.alloc(10);
  buf.writeUInt8(12, 0);
  buf.writeBigUInt64LE(amount, 1);
  buf.writeUInt8(decimals, 9);
  return buf;
}

export function encodeTokenApproveChecked(amount: bigint, decimals: number): Buffer {
  const buf = Buffer.alloc(10);
  buf.writeUInt8(13, 0);
  buf.writeBigUInt64LE(amount, 1);
  buf.writeUInt8(decimals, 9);
  return buf;
}

export function encodeTokenSetAuthority(authorityType: number, newAuthority: PublicKey | null): Buffer {
  if (!newAuthority) {
    const buf = Buffer.alloc(3);
    buf.writeUInt8(6, 0);
    buf.writeUInt8(authorityType, 1);
    buf.writeUInt8(0, 2);
    return buf;
  }
  const buf = Buffer.alloc(35);
  buf.writeUInt8(6, 0);
  buf.writeUInt8(authorityType, 1);
  buf.writeUInt8(1, 2);
  newAuthority.toBuffer().copy(buf, 3);
  return buf;
}

export function deriveAssociatedTokenAddress(
  mint: PublicKey,
  owner: PublicKey,
  tokenProgramId: PublicKey = new PublicKey(SPL_TOKEN_PROGRAM_ID),
): PublicKey {
  const [ata] = PublicKey.findProgramAddressSync(
    [owner.toBuffer(), tokenProgramId.toBuffer(), mint.toBuffer()],
    new PublicKey(ASSOCIATED_TOKEN_PROGRAM_ID),
  );
  return ata;
}

export function createAssociatedTokenIdempotentInstruction(
  payer: PublicKey,
  ata: PublicKey,
  owner: PublicKey,
  mint: PublicKey,
  tokenProgramId: PublicKey = new PublicKey(SPL_TOKEN_PROGRAM_ID),
): TransactionInstruction {
  return new TransactionInstruction({
    programId: new PublicKey(ASSOCIATED_TOKEN_PROGRAM_ID),
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: ata, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: tokenProgramId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([1]), // CreateIdempotent
  });
}

export function createTokenCloseAccountInstruction(
  account: PublicKey,
  destination: PublicKey,
  owner: PublicKey,
  tokenProgramId: PublicKey = new PublicKey(SPL_TOKEN_PROGRAM_ID),
): TransactionInstruction {
  return new TransactionInstruction({
    programId: tokenProgramId,
    keys: [
      { pubkey: account, isSigner: false, isWritable: true },
      { pubkey: destination, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data: Buffer.from([9]), // CloseAccount
  });
}

export function createTokenRevokeInstruction(
  source: PublicKey,
  owner: PublicKey,
  tokenProgramId: PublicKey = new PublicKey(SPL_TOKEN_PROGRAM_ID),
): TransactionInstruction {
  return new TransactionInstruction({
    programId: tokenProgramId,
    keys: [
      { pubkey: source, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data: Buffer.from([5]), // Revoke
  });
}
