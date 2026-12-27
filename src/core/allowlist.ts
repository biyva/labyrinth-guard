export const DEFAULT_SAFE_PATHS: readonly string[] = [
  "/api/health",
  "/api/auth/*",
  "/api/webhooks/*",
  "/robots.txt",
  "/sitemap.xml",
  "/favicon.ico",
  "/_next/*",
  "/assets/*",
  "/static/*",
];

export const DEFAULT_STATIC_EXTENSIONS: readonly string[] = [
  ".css",
  ".js",
  ".mjs",
  ".map",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".svg",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".avif",
  ".webmanifest",
];

export const DEFAULT_COMPLIANT_CRAWLERS: readonly string[] = [
  "Googlebot",
  "Bingbot",
  "DuckDuckBot",
  "Applebot",
  "Slurp",
  "OAI-SearchBot",
  "ChatGPT-User",
  "PerplexityBot",
];

export const DEFAULT_EXPLOIT_PATHS: readonly string[] = [
  "/.env",
  "/.git",
  "/.git/config",
  "/.htaccess",
  "/wp-login.php",
  "/wp-admin",
  "/wp-includes",
  "/xmlrpc.php",
  "/phpmyadmin",
  "/pma",
  "/admin.php",
  "/config.php",
  "/cgi-bin/",
  "/actuator/env",
  "/server-status",
  "/vendor/phpunit",
  "/shell.php",
];

export function matchesPathPattern(pathname: string, pattern: string): boolean {
  const cleanPath = pathname.toLowerCase();
  const cleanPattern = pattern.toLowerCase();
  if (cleanPattern.endsWith("/*")) {
    const base = cleanPattern.slice(0, -1); // keeps trailing slash
    const exactBase = cleanPattern.slice(0, -2);
    return cleanPath === exactBase || cleanPath.startsWith(base);
  }
  return cleanPath === cleanPattern;
}

export function isStaticAssetPath(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  for (const ext of DEFAULT_STATIC_EXTENSIONS) {
    if (lower.endsWith(ext)) return true;
  }
  return false;
}

export function isSafePath(pathname: string, safePaths: readonly string[]): boolean {
  if (isStaticAssetPath(pathname)) return true;
  for (const pattern of safePaths) {
    if (matchesPathPattern(pathname, pattern)) return true;
  }
  return false;
}

export function isCompliantCrawler(userAgent: string, crawlers: readonly string[]): boolean {
  if (!userAgent) return false;
  const lower = userAgent.toLowerCase();
  for (const token of crawlers) {
    if (lower.includes(token.toLowerCase())) return true;
  }
  return false;
}

export function isExploitProbe(pathname: string, exploitPaths: readonly string[]): boolean {
  const lower = pathname.toLowerCase();
  for (const probe of exploitPaths) {
    const p = probe.toLowerCase();
    if (lower === p || lower.startsWith(p + "/") || (p.endsWith("/") && lower.startsWith(p))) {
      return true;
    }
  }
  return false;
}
