/**
 * Normalizes a hostname for case-insensitive exact/suffix comparison.
 * Strips surrounding brackets (for IPv6 literals) and any single trailing dot.
 */
export function normalizeHostname(raw: string): string {
  let host = raw.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

/**
 * Extracts the normalized hostname from a URL string, returning `null` if the URL
 * cannot be parsed or has no hostname.
 */
export function extractHostname(rawUrl: string): string | null {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (!parsed.hostname) {
      return null;
    }
    return normalizeHostname(parsed.hostname);
  } catch {
    return null;
  }
}

/**
 * Extracts the lowercase URL scheme (without trailing colon) or `null` if unparseable.
 */
export function extractScheme(rawUrl: string): string | null {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol.endsWith(':')
      ? parsed.protocol.slice(0, -1).toLowerCase()
      : parsed.protocol.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Matches a hostname against an exact domain rule (`example.com`) or a leading-dot
 * suffix rule (`.example.com`).
 *
 * - Exact (`example.com`): matches ONLY `example.com` (never `sub.example.com` or `notexample.com`).
 * - Suffix (`.example.com`): matches `example.com` AND `sub.example.com` / `a.b.example.com`
 *   (never `notexample.com`).
 */
export function matchesDomainRule(hostname: string, rule: string): boolean {
  const normalizedHost = normalizeHostname(hostname);
  if (!normalizedHost) {
    return false;
  }

  const trimmedRule = rule.trim().toLowerCase();
  if (!trimmedRule) {
    return false;
  }

  if (trimmedRule.startsWith('.')) {
    const suffix = trimmedRule.slice(1);
    if (!suffix || suffix.startsWith('.') || suffix.endsWith('.')) {
      return false;
    }
    return normalizedHost === suffix || normalizedHost.endsWith(`.${suffix}`);
  }

  const exactRule = trimmedRule.endsWith('.') ? trimmedRule.slice(0, -1) : trimmedRule;
  if (!exactRule) {
    return false;
  }
  return normalizedHost === exactRule;
}

/**
 * Returns `true` if `hostname` matches any rule in `rules`.
 */
export function matchesAnyDomainRule(
  hostname: string | null | undefined,
  rules: readonly string[],
): boolean {
  if (!hostname || rules.length === 0) {
    return false;
  }
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (rule !== undefined && matchesDomainRule(hostname, rule)) {
      return true;
    }
  }
  return false;
}
