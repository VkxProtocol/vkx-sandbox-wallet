import { Connection, Transaction, VersionedTransaction } from '@solana/web3.js';

export type SimulationStatus = 'ok' | 'will_revert' | 'unavailable';

export interface SolanaSimulationReport {
  status: SimulationStatus;
  unitsConsumed?: number;
  logs?: string[];
  errorReason?: string;
}

/**
 * Pre-sign Solana transaction simulator.
 * Mirrors VKX's honest 3-state reporting (`ok` | `will_revert` | `unavailable`):
 * RPC outages never fabricate `ok` and never pretend the transaction reverted.
 */
export async function simulateSolanaTransaction(
  connection: Connection,
  tx: Transaction | VersionedTransaction,
  timeoutMs = 6_000,
): Promise<SolanaSimulationReport> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('simulation_timeout')), timeoutMs);
    });

    const run =
      tx instanceof VersionedTransaction
        ? connection.simulateTransaction(tx, { sigVerify: false })
        : connection.simulateTransaction(tx);

    const result = await Promise.race([run, timeout]);
    const val = result?.value;
    if (!val) return { status: 'unavailable', errorReason: 'Empty simulation response' };

    if (val.err) {
      return {
        status: 'will_revert',
        unitsConsumed: val.unitsConsumed ?? undefined,
        logs: val.logs ?? undefined,
        errorReason: typeof val.err === 'string' ? val.err : JSON.stringify(val.err),
      };
    }

    return {
      status: 'ok',
      unitsConsumed: val.unitsConsumed ?? undefined,
      logs: val.logs ?? undefined,
    };
  } catch (err: any) {
    return {
      status: 'unavailable',
      errorReason: String(err?.message ?? err),
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
