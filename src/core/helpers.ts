export interface CanaryLinkOptions {
  /** Maze prefix. Default: "/_m" */
  prefix?: string;
  /** Canary subpath. Default: "c" -> "/_m/c" */
  canarySegment?: string;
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
  const prefix = normalizePrefix(options.prefix);
  const seg = (options.canarySegment ?? "c").replace(/^\/+|\/+$/g, "") || "c";
  return {
    href: `${prefix}/${seg}`,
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

/**
 * Generates a compliant robots.txt disallow snippet so honest search crawlers never touch the maze.
 */
export function generateRobotsTxtDisallow(prefix = "/_m"): string {
  const norm = normalizePrefix(prefix);
  return `User-agent: *\nDisallow: ${norm}/\n`;
}

/**
 * Appends the maze disallow rule to an existing robots.txt string if not already present.
 */
export function appendRobotsTxtDisallow(existingRobotsTxt: string, prefix = "/_m"): string {
  const norm = normalizePrefix(prefix);
  const rule = `Disallow: ${norm}/`;
  if (existingRobotsTxt.includes(rule)) {
    return existingRobotsTxt;
  }
  const trimmed = existingRobotsTxt.trimEnd();
  if (!trimmed) return generateRobotsTxtDisallow(norm);
  return `${trimmed}\n\n${generateRobotsTxtDisallow(norm)}`;
}
