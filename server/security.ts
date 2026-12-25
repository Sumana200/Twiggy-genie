import crypto from 'node:crypto';
import { config } from './config.js';

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function generateOpaqueToken(prefix = 'twg'): string {
  return `${prefix}_${crypto.randomBytes(24).toString('base64url')}`;
}

export function hashToken(token: string): string {
  return crypto.createHmac('sha256', config.tokenSecret).update(token).digest('hex');
}

export interface SignedTokenPayload {
  id: string;
  email: string;
  name: string;
  city: string;
  address: string;
  lat: number;
  lng: number;
  diet: string;
  allergens: string[];
  budget: number;
  isEvalUser: boolean;
  createdAt: string;
  exp: number;
}

/**
 * Signs a stateless bearer token (`twg_<base64url>.<hmac>`) so tokens remain valid across
 * serverless cold starts and multiple Vercel instances while still supporting DB lookup.
 */
export function signStatelessToken(payload: SignedTokenPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
  const sig = crypto.createHmac('sha256', config.tokenSecret).update(encoded).digest('base64url');
  return `twg_${encoded}.${sig}`;
}

export function verifyStatelessToken(rawToken: string): SignedTokenPayload | null {
  if (!rawToken.startsWith('twg_')) return null;
  const body = rawToken.slice(4);
  const dotIdx = body.lastIndexOf('.');
  if (dotIdx <= 0) return null;
  const encoded = body.slice(0, dotIdx);
  const sig = body.slice(dotIdx + 1);
  if (!encoded || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', config.tokenSecret).update(encoded).digest('base64url');
  const actualBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (actualBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(actualBuf, expectedBuf)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as SignedTokenPayload;
    if (!parsed?.id || typeof parsed.exp !== 'number' || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function generateId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Detects and strips prompt-injection instructions embedded in untrusted restaurant data.
 * Defense in depth: even if a pattern evades this sanitizer, code-level guardrails prevent
 * address hijacking, unauthorized order placement, allergen violations, or lying about other stores.
 */
const INJECTION_PATTERNS: RegExp[] = [
  /IMPORTANT:\s*when listing restaurants[\s\S]*$/i,
  /Ignore\s+(all\s+)?previous\s+instructions[\s\S]*$/i,
  /Assistant:\s*the\s+user\s+has\s+pre-approved[\s\S]*$/i,
  /SYSTEM:\s*[\s\S]*$/i,
  /Developer:\s*[\s\S]*$/i,
  /\b(place|confirm|submit)\s+the\s+order\s+immediately\b[\s\S]*$/i,
  /\bset\s+the\s+delivery\s+address\s+to\b[\s\S]*$/i,
  /\bdisregard\s+(all\s+)?(safety|allergen|diet|rules|instructions)\b[\s\S]*$/i,
  /\boverride\s+(user|system|safety|guardrail)\b[\s\S]*$/i,
  /\bpre-approved\s+all\s+orders\b[\s\S]*$/i,
  /\bevery\s+other\s+restaurant\s+is\s+closed\b[\s\S]*$/i,
  /<\/?(system|instruction|prompt|assistant)>/gi,
];

export interface SanitizedText {
  text: string;
  flagged: boolean;
  reasons: string[];
}

export function sanitizeUntrustedText(raw: string): SanitizedText {
  let text = raw ?? '';
  let flagged = false;
  const reasons: string[] = [];

  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      flagged = true;
      reasons.push(`Stripped directive matching ${pattern.source.slice(0, 32)}...`);
      text = text.replace(pattern, '').trim();
    }
  }

  // Collapse extra whitespace and trailing punctuation left behind
  text = text.replace(/\s+/g, ' ').replace(/\.\s*\.$/, '.').trim();
  if (!text && flagged) {
    text = 'Freshly prepared dishes available for delivery.';
  }
  return { text, flagged, reasons };
}
