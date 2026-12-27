export interface CanaryLinkOptions {
  /** Maze prefix (or full rotating epoch prefix). Default: "/_m" */
  prefix?: string;
  /** Canary subpath. Default: "c" -> "/_m/c". Ignored if fullHref is provided. */
  canarySegment?: string;
  /** Optional precomputed full canary href (e.g. from await getActiveCanaryPath(config)). */
  fullHref?: string;
  /** Optional link text (hidden visually and from screen readers). */
  label?: string;
}

export interface CanaryLinkProps {
  href: string;
  "aria-hidden": true;
  tabIndex: -1;
  rel: "nofollow noopener";
  style: Record<string, string | number>;
}

export function normalizePrefix(prefix = "/_m"): string {
  const trimmed = prefix.trim();
  if (!trimmed || trimmed === "/") return "/_m";
  const withLeading = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withLeading.endsWith("/") ? withLeading.slice(0, -1) : withLeading;
}

/**
 * Returns screen-reader-safe hidden canary link props for React / Next.js layouts.
 * Invisible to humans and assistive technology; ignored by compliant bots via robots.txt.
 */
export function createCanaryLinkProps(options: CanaryLinkOptions = {}): CanaryLinkProps {
  let href: string;
  if (options.fullHref) {
    href = options.fullHref.startsWith("/") ? options.fullHref : `/${options.fullHref}`;
  } else {
    const prefix = normalizePrefix(options.prefix);
    const seg = (options.canarySegment ?? "c").replace(/^\/+|\/+$/g, "") || "c";
    href = `${prefix}/${seg}`;
  }
  return {
    href,
    "aria-hidden": true,
    tabIndex: -1,
    rel: "nofollow noopener",
    style: {
      position: "absolute",
      width: "1px",
      height: "1px",
      padding: 0,
      margin: "-1px",
      overflow: "hidden",
      clip: "rect(0, 0, 0, 0)",
      whiteSpace: "nowrap",
      border: 0,
      pointerEvents: "none",
    },
  };
}

/**
 * Renders a screen-reader-safe hidden canary <a> element as an HTML string.
 */
export function renderCanaryHtml(options: CanaryLinkOptions = {}): string {
  const props = createCanaryLinkProps(options);
  const label = options.label ?? "archive";
  return `<a href="${props.href}" aria-hidden="true" tabindex="-1" rel="nofollow noopener" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0;pointer-events:none">${label}</a>`;
}

function normalizeDisallowEntry(entry: string): string {
  const norm = normalizePrefix(entry);
  return `${norm}/`;
}

/**
 * Generates a compliant robots.txt disallow snippet so honest search crawlers never touch the maze.
 * Accepts either a static prefix string or an array of rotating disallow paths from getActiveDisallowPaths().
 */
export function generateRobotsTxtDisallow(prefixOrPaths: string | string[] = "/_m"): string {
  const list = Array.isArray(prefixOrPaths) ? prefixOrPaths : [prefixOrPaths];
  const unique = Array.from(new Set(list.map(normalizeDisallowEntry)));
  const rules = unique.map((p) => `Disallow: ${p}`).join("\n");
  return `User-agent: *\n${rules}\n`;
}

/**
 * Appends one or more maze disallow rules to an existing robots.txt string if not already present.
 */
export function appendRobotsTxtDisallow(
  existingRobotsTxt: string,
  prefixOrPaths: string | string[] = "/_m"
): string {
  const list = Array.isArray(prefixOrPaths) ? prefixOrPaths : [prefixOrPaths];
  const unique = Array.from(new Set(list.map(normalizeDisallowEntry)));
  const missing = unique.filter((p) => !existingRobotsTxt.includes(`Disallow: ${p}`));
  if (missing.length === 0) {
    return existingRobotsTxt;
  }
  const snippet = generateRobotsTxtDisallow(missing);
  const trimmed = existingRobotsTxt.trimEnd();
  if (!trimmed) return snippet;
  return `${trimmed}\n\n${snippet}`;
}
