export interface TokenBudget {
  id: string; // EVM address or Solana mint
  amount: bigint;
}

export interface Budget {
  native: bigint;
  tokens: TokenBudget[];
}

export function emptyBudget(): Budget {
  return { native: 0n, tokens: [] };
}

export function validateBudget(b: Budget): void {
  if (b.native < 0n) throw new Error('negative native budget');
  const seen = new Set<string>();
  for (const t of b.tokens) {
    if (t.amount <= 0n) throw new Error(`invalid token budget for ${t.id}`);
    const key = t.id.toLowerCase();
    if (seen.has(key)) throw new Error(`duplicate token in budget: ${t.id}`);
    seen.add(key);
  }
}

export function parseUnits(value: string, decimals: number): bigint {
  const s = value.trim();
  if (!/^\d*(\.\d*)?$/.test(s) || s === '' || s === '.') throw new Error(`invalid numeric amount: ${value}`);
  const [intPart, fracRaw = ''] = s.split('.');
  if (fracRaw.length > decimals) throw new Error(`too many decimals (max ${decimals})`);
  return BigInt((intPart || '0') + fracRaw.padEnd(decimals, '0'));
}

export function formatUnits(value: bigint, decimals: number, maxFrac = 6): string {
  const neg = value < 0n;
  const v = neg ? -value : value;
  const s = v.toString().padStart(decimals + 1, '0');
  const int = s.slice(0, s.length - decimals);
  const frac = s.slice(s.length - decimals).slice(0, maxFrac).replace(/0+$/, '');
  return `${neg ? '-' : ''}${int}${frac ? '.' + frac : ''}`;
}
