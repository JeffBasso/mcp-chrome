// JeffBasso fork: shared secret between the local HTTP server (started by Chrome's native host) and the
// stdio proxy (started by Claude Desktop). Both run as the same user and read the same file; the
// MCP_CHROME_TOKEN environment variable overrides it. Not a defence against code already running as the
// user (it can read the file), but it stops other extensions, web pages and stray local programs.
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';

export function tokenPath(): string {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), '.config');
  return path.join(base, 'mcp-chrome-bridge', 'token');
}

export function getToken(create = false): string | null {
  if (process.env.MCP_CHROME_TOKEN) return process.env.MCP_CHROME_TOKEN.trim();
  const p = tokenPath();
  try {
    const t = fs.readFileSync(p, 'utf8').trim();
    if (t) return t;
  } catch {
    /* no token yet */
  }
  if (!create) return null;
  const t = crypto.randomBytes(32).toString('hex');
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, t, { encoding: 'utf8', mode: 0o600 });
  return t;
}

export function tokenMatches(header: string | string[] | undefined, token: string | null): boolean {
  if (!header || !token || Array.isArray(header)) return false;
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!m) return false;
  const a = Buffer.from(m[1].trim());
  const b = Buffer.from(token);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
