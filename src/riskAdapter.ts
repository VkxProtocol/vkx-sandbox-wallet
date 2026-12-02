export interface RiskAssessment {
  address: string;
  source: 'vkx-cryptoshield' | 'webacy-dd';
  riskLevel: 'low' | 'moderate' | 'high' | 'critical' | 'unverified';
  score: number; // 0..100
  flags: string[];
}

export interface RiskIntelligenceProvider {
  readonly name: string;
  assessAddress(address: string, chain?: 'solana' | 'evm'): Promise<RiskAssessment>;
}

/**
 * Local deterministic CryptoShield baseline provider.
 */
export class CryptoShieldLocalProvider implements RiskIntelligenceProvider {
  readonly name = 'vkx-cryptoshield';
  private readonly blockedAddresses: Set<string>;

  constructor(blockedAddresses: string[] = []) {
    this.blockedAddresses = new Set(blockedAddresses.map((a) => a.trim()));
  }

  async assessAddress(address: string): Promise<RiskAssessment> {
    if (this.blockedAddresses.has(address.trim())) {
      return {
        address,
        source: 'vkx-cryptoshield',
        riskLevel: 'critical',
        score: 100,
        flags: ['KNOWN_DRAINER_OR_MALICIOUS_TARGET'],
      };
    }
    return {
      address,
      source: 'vkx-cryptoshield',
      riskLevel: 'unverified',
      score: 40,
      flags: ['NO_LOCAL_BLACKLIST_HIT_UNVERIFIED_EXTERNAL'],
    };
  }
}

/**
 * Optional DD.xyz by Webacy Risk Intelligence adapter.
 * Uses WEBACY_API_KEY strictly via server/env; falls back cleanly to unverified
 * when no API key is configured.
 */
export class WebacyRiskAdapter implements RiskIntelligenceProvider {
  readonly name = 'webacy-dd';

  constructor(
    private readonly opts: {
      apiKey?: string;
      baseUrl?: string;
      fetchImpl?: typeof fetch;
      timeoutMs?: number;
    } = {},
  ) {}

  async assessAddress(address: string, chain: 'solana' | 'evm' = 'solana'): Promise<RiskAssessment> {
    const apiKey = (this.opts.apiKey ?? '').trim();
    if (!apiKey) {
      return {
        address,
        source: 'webacy-dd',
        riskLevel: 'unverified',
        score: 50,
        flags: ['WEBACY_API_KEY_NOT_CONFIGURED'],
      };
    }

    const base = (this.opts.baseUrl ?? 'https://api.webacy.com').replace(/\/+$/, '');
    const fetchFn = this.opts.fetchImpl ?? fetch;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.opts.timeoutMs ?? 5_000);

    try {
      const res = await fetchFn(`${base}/addresses/${encodeURIComponent(address)}?chain=${chain}`, {
        signal: ctrl.signal,
        headers: { Accept: 'application/json', 'x-api-key': apiKey },
      });
      if (!res.ok) {
        return {
          address,
          source: 'webacy-dd',
          riskLevel: 'unverified',
          score: 50,
          flags: [`WEBACY_HTTP_${res.status}`],
        };
      }
      const data: any = await res.json();
      const score = Math.max(0, Math.min(100, Math.round(Number(data?.overallRisk ?? data?.riskScore ?? 50))));
      const issues: string[] = Array.isArray(data?.issues)
        ? data.issues.map((i: any) => String(i?.tag || i?.name || i))
        : [];
      const riskLevel =
        score >= 80 ? 'critical' : score >= 55 ? 'high' : score >= 25 ? 'moderate' : 'low';
      return {
        address,
        source: 'webacy-dd',
        riskLevel,
        score,
        flags: issues,
      };
    } catch {
      return {
        address,
        source: 'webacy-dd',
        riskLevel: 'unverified',
        score: 50,
        flags: ['WEBACY_UNAVAILABLE'],
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
