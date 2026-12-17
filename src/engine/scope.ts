import { ScopeConfig } from '../types/scanner';

export interface ScopeValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  hostname?: string;
  error?: string;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

export function isPrivateOrReservedIp(ipOrHost: string): boolean {
  const host = ipOrHost.trim().toLowerCase().replace(/^\[|\]$/g, '');

  if (BLOCKED_HOSTNAMES.has(host)) {
    return true;
  }
  if (host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    return true;
  }

  // IPv4 literal check
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = octets;
    // 0.0.0.0/8 (this network)
    if (a === 0) return true;
    // 10.0.0.0/8 (RFC1918)
    if (a === 10) return true;
    // 100.64.0.0/10 (CGNAT)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 (loopback)
    if (a === 127) return true;
    // 169.254.0.0/16 (link-local & cloud metadata)
    if (a === 169 && b === 254) return true;
    // 172.16.0.0/12 (RFC1918)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.0.0.0/24 or 192.168.0.0/16
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && octets[2] === 0) return true;
    // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
    if (a >= 224) return true;
    return false;
  }

  // IPv6 literal check
  if (host.includes(':')) {
    const normalized = host.toLowerCase();
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true; // link-local fe80::/10
    }
    if (normalized.startsWith('::ffff:')) {
      const mappedV4 = normalized.slice('::ffff:'.length);
      return isPrivateOrReservedIp(mappedV4);
    }
  }

  return false;
}

export function normalizeTargetUrl(rawUrl: string): { ok: true; url: URL; normalized: string } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: 'Target URL cannot be empty.' };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: 'Target URL must not contain whitespace.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: `Malformed URL: "${trimmed}". Include an explicit http:// or https:// scheme.` };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: `Unsupported URL scheme "${parsed.protocol}". Only http: and https: are permitted.` };
  }

  if (!parsed.hostname) {
    return { ok: false, error: 'Target URL is missing a valid hostname.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials in target URLs are rejected for safety.' };
  }

  parsed.hash = '';
  parsed.hostname = parsed.hostname.toLowerCase();
  if ((parsed.protocol === 'http:' && parsed.port === '80') || (parsed.protocol === 'https:' && parsed.port === '443')) {
    parsed.port = '';
  }

  const normalized = parsed.toString();
  return { ok: true, url: parsed, normalized };
}

export function isHostAllowlisted(hostname: string, scope: ScopeConfig): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  const cleanAllowlist = scope.allowlistedHosts
    .map((h) => h.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, ''))
    .filter(Boolean);

  if (cleanAllowlist.length === 0) {
    return false;
  }

  return cleanAllowlist.some((allowed) => {
    if (host === allowed) return true;
    if (scope.allowSubdomains && host.endsWith(`.${allowed}`)) return true;
    return false;
  });
}

export function validateTargetAgainstScope(
  rawUrl: string,
  scope: ScopeConfig,
  options: { allowLabDomains?: boolean } = {}
): ScopeValidationResult {
  const parsed = normalizeTargetUrl(rawUrl);
  if (!parsed.ok) {
    return { valid: false, error: parsed.error };
  }

  const hostname = parsed.url.hostname;

  if (!options.allowLabDomains && isPrivateOrReservedIp(hostname)) {
    return {
      valid: false,
      normalizedUrl: parsed.normalized,
      hostname,
      error: `Host "${hostname}" is a private, loopback, or reserved address and is blocked by safety controls.`,
    };
  }

  if (!isHostAllowlisted(hostname, scope)) {
    return {
      valid: false,
      normalizedUrl: parsed.normalized,
      hostname,
      error: `Host "${hostname}" is outside the configured scope allowlist.`,
    };
  }

  return {
    valid: true,
    normalizedUrl: parsed.normalized,
    hostname,
  };
}

export function parseTargetListInput(rawInput: string): string[] {
  return rawInput
    .split(/[\n,]+/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}
