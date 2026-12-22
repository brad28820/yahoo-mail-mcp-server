#!/usr/bin/env node

/**
 * Yahoo Mail MCP Server with OAuth2 - A beginner-friendly introduction to MCP
 * This server provides read-only access to Yahoo Mail via OAuth2 and IMAP
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import Imap from 'imap';
import { simpleParser } from 'mailparser';
import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import crypto from 'crypto';
import dns from 'dns';
import https from 'https';
import net from 'net';
import nodemailer from 'nodemailer';
import MailComposer from 'nodemailer/lib/mail-composer/index.js';
import { fileURLToPath } from 'url';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
// Import internal module directly to avoid pdf-parse@1.1.1's index.js test-file side effect
const pdfParse = require('pdf-parse/lib/pdf-parse.js');

// Load environment variables from .env file (for local development)
dotenv.config();

export const DEFAULT_MAX_BODY_CHARS = parseInt(process.env.MAX_EMAIL_BODY_CHARS || '20000', 10);
export const MAX_BODY_CHARS_CAP = 50000;
export const DEFAULT_MAX_ATTACHMENT_BYTES = parseInt(process.env.MAX_ATTACHMENT_BYTES || String(10 * 1024 * 1024), 10);
export const DEFAULT_MAX_ATTACHMENT_TEXT_CHARS = parseInt(process.env.MAX_ATTACHMENT_TEXT_CHARS || '20000', 10);
export const DEFAULT_MAX_INLINE_BASE64_BYTES = parseInt(process.env.MAX_INLINE_BASE64_BYTES || String(128 * 1024), 10);
export const DEFAULT_ATTACHMENT_URL_TTL_SECONDS = parseInt(process.env.ATTACHMENT_URL_TTL_SECONDS || '900', 10);
export const LARGE_ATTACHMENT_THRESHOLD_BYTES = parseInt(process.env.LARGE_ATTACHMENT_THRESHOLD_BYTES || String(512 * 1024), 10);
export const AUTH_CODE_TTL_MS = 60 * 1000;
const DEBUG_IMAP = process.env.DEBUG_IMAP === 'true';

const TRACKING_QUERY_PARAM_RE = /^(utm_[a-z0-9_]+|fbclid|gclid|dclid|msclkid|yclid|mc_cid|mc_eid|mkt_tok|trk|trkemail|lipi|midtoken|mido|ref|ref_|pf_rd_[a-z0-9_]+|pd_rd_[a-z0-9_]+|qid|sr|sprefix|crid|dib|dib_tag|sc_[a-z0-9_]+|vero_id|_hsenc|_hsmi|hsctatracking|oly_anon_id|oly_enc_id|rb_clickid|s_cid|icid|ncid|ocid)$/i;

/**
 * Strip noisy marketing/tracking query parameters from URLs to save tokens in email bodies.
 */
export function cleanUrlForText(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    const trimmed = rawUrl.trim();
    if (!/^https?:/i.test(trimmed)) return trimmed;
    try {
        const parsed = new URL(trimmed);
        let removed = false;
        for (const key of [...parsed.searchParams.keys()]) {
            if (TRACKING_QUERY_PARAM_RE.test(key)) {
                parsed.searchParams.delete(key);
                removed = true;
            }
        }
        return removed ? parsed.toString() : trimmed;
    } catch {
        return trimmed;
    }
}

const TEXT_CONTENT_TYPES = new Set([
    'application/json',
    'application/xml',
    'application/javascript',
    'application/x-javascript',
    'application/csv',
    'application/yaml',
    'application/x-yaml',
    'application/xhtml+xml',
    'message/rfc822'
]);

const TEXT_FILE_EXTENSIONS = new Set([
    '.txt', '.csv', '.tsv', '.json', '.xml', '.md', '.markdown',
    '.log', '.yaml', '.yml', '.ini', '.conf', '.ics', '.eml', '.rtf'
]);

/**
 * Extract compact plain text from supported attachment buffers (PDF, HTML, plain/structured text).
 * Returns null if the attachment is a non-text binary format.
 */
export async function extractAttachmentText(buffer, contentType = '', filename = '', options = {}) {
    if (!Buffer.isBuffer(buffer)) return null;

    const maxChars = Number.isFinite(options.maxTextChars) && options.maxTextChars > 0
        ? Math.min(options.maxTextChars, MAX_BODY_CHARS_CAP)
        : DEFAULT_MAX_ATTACHMENT_TEXT_CHARS;

    const lowerType = String(contentType || '').split(';')[0].trim().toLowerCase();
    const lowerName = String(filename || '').trim().toLowerCase();
    const extMatch = lowerName.match(/(\.[a-z0-9]+)$/);
    const ext = extMatch ? extMatch[1] : '';

    const truncateText = (rawText) => {
        const normalized = String(rawText || '')
            .replace(/\r\n?/g, '\n')
            .split('\n')
            .map(line => line.replace(/[ \t]+$/g, ''))
            .join('\n')
            .replace(/\n{3,}/g, '\n\n')
            .trim();

        const originalTextLength = normalized.length;
        if (originalTextLength > maxChars) {
            return {
                text: `${normalized.slice(0, maxChars)}\n\n[Truncated: showing ${maxChars.toLocaleString('en-US')} of ${originalTextLength.toLocaleString('en-US')} chars]`,
                truncated: true,
                originalTextLength
            };
        }
        return {
            text: normalized,
            truncated: false,
            originalTextLength
        };
    };

    // 1. PDF extraction
    if (lowerType === 'application/pdf' || ext === '.pdf') {
        const pdfData = await pdfParse(buffer);
        const result = truncateText(pdfData?.text || '');
        const likelyScanned = result.originalTextLength < 40 && buffer.length > 2048;
        return {
            kind: 'pdf',
            pageCount: typeof pdfData?.numpages === 'number' ? pdfData.numpages : null,
            likelyScanned,
            ...result
        };
    }

    // 2. HTML extraction
    if (lowerType === 'text/html' || ext === '.html' || ext === '.htm') {
        const result = truncateText(htmlToText(buffer.toString('utf8')));
        return {
            kind: 'html',
            ...result
        };
    }

    // 3. Plain / structured text extraction
    if (lowerType.startsWith('text/') || TEXT_CONTENT_TYPES.has(lowerType) || TEXT_FILE_EXTENSIONS.has(ext)) {
        const result = truncateText(buffer.toString('utf8'));
        return {
            kind: 'text',
            ...result
        };
    }

    return null;
}

/**
 * Convert HTML email content into clean, readable plain text,
 * preserving line breaks, table cell values, and important links
 * while stripping <style>, <script>, and tracking/preheader noise.
 */
export function htmlToText(html) {
    if (!html || typeof html !== 'string') return '';

    let text = html;

    // Remove head, title, style, script, noscript blocks and HTML comments
    text = text.replace(/<!--[\s\S]*?-->/g, '');
    text = text.replace(/<(head|title|style|script|noscript)\b[^>]*>[\s\S]*?<\/\1>/gi, '');

    // Preserve link destinations for http(s) and mailto links when text differs,
    // stripping tracking query parameters and omitting ultra-long opaque redirect URLs when anchor text exists
    text = text.replace(/<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, inner) => {
        const cleanInner = inner.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        const rawHref = href.replace(/&amp;/gi, '&').trim();
        if (!rawHref || !/^(https?:|mailto:)/i.test(rawHref)) {
            return cleanInner;
        }
        const cleanHref = cleanUrlForText(rawHref);
        if (!cleanInner || cleanInner === cleanHref || cleanInner === rawHref) {
            return cleanHref.length > 200 ? `${cleanHref.slice(0, 197)}...` : cleanHref;
        }
        // Omit ultra-long opaque redirect/tracking URLs when descriptive link text is already present
        if (cleanHref.length > 160) {
            return cleanInner;
        }
        return `${cleanInner} (${cleanHref})`;
    });

    // Convert block/line elements to newlines
    text = text.replace(/<br\s*\/?>/gi, '\n');
    text = text.replace(/<hr\s*\/?>/gi, '\n---\n');
    text = text.replace(/<li\b[^>]*>/gi, '\n- ');
    // Preserve horizontal separation between sibling table cells on the same row
    text = text.replace(/<\/t[dh]>\s*<t[dh]\b[^>]*>/gi, '\t');
    text = text.replace(/<\/(p|div|tr|li|h[1-6]|blockquote|section|article|header|footer|table)>/gi, '\n');
    text = text.replace(/<(p|div|tr|h[1-6]|blockquote|section|article)\b[^>]*>/gi, '\n');
    text = text.replace(/<\/(td|th)>/gi, ' ');

    // Strip all remaining HTML tags
    text = text.replace(/<[^>]+>/g, '');

    // Decode HTML entities
    const namedEntities = {
        '&nbsp;': ' ',
        '&amp;': '&',
        '&lt;': '<',
        '&gt;': '>',
        '&quot;': '"',
        '&#39;': "'",
        '&apos;': "'",
        '&copy;': '(c)',
        '&reg;': '(R)',
        '&trade;': '(TM)',
        '&mdash;': ' - ',
        '&ndash;': '-',
        '&hellip;': '...',
        '&lsquo;': "'",
        '&rsquo;': "'",
        '&ldquo;': '"',
        '&rdquo;': '"',
        '&zwnj;': '',
        '&zwj;': '',
        '&shy;': ''
    };
    text = text.replace(/&[a-zA-Z]+;|&#\d+;|&#x[0-9a-fA-F]+;/g, (entity) => {
        const lower = entity.toLowerCase();
        if (namedEntities[lower] !== undefined) return namedEntities[lower];
        if (lower.startsWith('&#x')) {
            const cp = parseInt(lower.slice(3, -1), 16);
            return Number.isFinite(cp) ? String.fromCodePoint(cp) : entity;
        }
        if (lower.startsWith('&#')) {
            const cp = parseInt(lower.slice(2, -1), 10);
            return Number.isFinite(cp) ? String.fromCodePoint(cp) : entity;
        }
        return entity;
    });

    // Remove invisible preheader padding characters (zero-width spaces, soft hyphens, combining grapheme joiners)
    text = text.replace(/[\u00AD\u034F\u200B-\u200F\uFEFF]/g, '');

    // Normalize line whitespace, format multi-cell table rows cleanly (dropping empty layout cells),
    // and collapse excessive blank lines
    const lines = text
        .replace(/\r\n?/g, '\n')
        .split('\n')
        .map((line) => {
            if (line.includes('\t')) {
                const cells = line
                    .split('\t')
                    .map(cell => cell.replace(/[ \t]+/g, ' ').trim())
                    .filter(Boolean);
                return cells.join(' | ');
            }
            return line.replace(/[ \t]+/g, ' ').trim();
        });

    return lines.join('\n').replace(/\n{3,}/g, '\n\n').trim();
}

const STRONG_HTML_STUB_RE = /(not\s+support\s+html|doesn['’]t\s+support\s+html|does\s+not\s+support\s+html|cannot\s+(?:display|view|render)\s+html|unable\s+to\s+(?:display|view|render)\s+html|html[\s-]+formatted\s+email|html[\s-]+capable\s+email|html[\s-]+enabled\s+email|requires\s+(?:an?\s+)?html|plain[\s-]+text\s+version\s+is\s+not\s+available|view\s+the\s+html\s+version)/i;
const SOFT_HTML_STUB_RE = /(view\s+this\s+(?:email|message)\s+in\s+(?:a|your)\s+(?:web\s+)?browser|open\s+this\s+(?:email|message)\s+in\s+(?:a|your)\s+(?:web\s+)?browser|view\s+(?:this|it)\s+as\s+a\s+web\s+page|having\s+trouble\s+viewing\s+this\s+(?:email|message)|please\s+enable\s+html|turn\s+on\s+html)/i;

/**
 * Measure meaningful prose/data length after stripping raw URLs and collapsing whitespace.
 */
function meaningfulTextLength(text) {
    if (!text || typeof text !== 'string') return 0;
    return text
        .replace(/https?:\/\/\S+/gi, '')
        .replace(/\s+/g, ' ')
        .trim()
        .length;
}

/**
 * Detect when a multipart/alternative text/plain part is an HTML-only fallback stub
 * rather than the real email body (e.g. Synchrony/CareCredit "does not support HTML").
 */
export function isHtmlOnlyPlainStub(plainText, htmlConverted) {
    if (!plainText || !htmlConverted) return false;
    const cleanPlain = plainText.trim();
    const cleanHtml = htmlConverted.trim();
    if (!cleanPlain || !cleanHtml) return false;

    const plainLen = meaningfulTextLength(cleanPlain);
    const htmlLen = meaningfulTextLength(cleanHtml);
    if (htmlLen === 0) return false;

    // 1. Explicit "email client does not support HTML" / "HTML formatted email" stub
    if (STRONG_HTML_STUB_RE.test(cleanPlain) && (htmlLen > plainLen || htmlLen >= 80)) {
        return true;
    }

    // 2. Short "view this email in a browser" stub where HTML has substantially more content
    if (SOFT_HTML_STUB_RE.test(cleanPlain) && plainLen < 350 && htmlLen >= Math.max(plainLen * 1.5, 120)) {
        return true;
    }

    // 3. Severe content disparity: tiny plain-text placeholder vs rich HTML body
    if (plainLen < 120 && htmlLen >= 300 && htmlLen >= plainLen * 3) {
        return true;
    }
    if (plainLen < 220 && htmlLen >= 500 && htmlLen >= plainLen * 4) {
        return true;
    }

    return false;
}

/**
 * Choose the best readable body from text/plain and text/html parts.
 * Uses text/plain for normal emails, but falls back to htmlToText(htmlText) when
 * preferHtml is true or when text/plain is detected as an HTML-only stub.
 */
export function selectEmailBody(plainText, htmlText, options = {}) {
    const { preferHtml = false } = options;
    const cleanPlain = typeof plainText === 'string' ? plainText.trim() : '';
    const hasHtml = typeof htmlText === 'string' && htmlText.trim().length > 0;

    if (preferHtml && hasHtml) {
        const converted = htmlToText(htmlText);
        if (converted) return converted;
    }

    if (cleanPlain && hasHtml) {
        const converted = htmlToText(htmlText);
        if (converted && isHtmlOnlyPlainStub(cleanPlain, converted)) {
            return converted;
        }
        return cleanPlain;
    }

    if (cleanPlain) {
        return cleanPlain;
    }

    if (hasHtml) {
        return htmlToText(htmlText);
    }

    return '';
}

/**
 * Parse RFC 2369 / RFC 8058 List-Unsubscribe and List-Unsubscribe-Post headers.
 * Never inspects email body links; only uses headers.
 */
export function parseListUnsubscribeHeaders(listUnsubscribeRaw, listUnsubscribePostRaw) {
    const rawList = Array.isArray(listUnsubscribeRaw)
        ? listUnsubscribeRaw.join(', ').trim()
        : String(listUnsubscribeRaw || '').trim();
    const rawPost = Array.isArray(listUnsubscribePostRaw)
        ? listUnsubscribePostRaw.join('; ').trim()
        : String(listUnsubscribePostRaw || '').trim();

    const entries = [];
    const bracketRe = /<([^>]+)>/g;
    let match;
    while ((match = bracketRe.exec(rawList)) !== null) {
        const val = match[1].trim();
        if (val) entries.push(val);
    }

    // Fallback for non-bracketed single URLs
    if (entries.length === 0 && rawList) {
        for (const token of rawList.split(',')) {
            const trimmed = token.trim();
            if (/^(https?:|mailto:)/i.test(trimmed)) {
                entries.push(trimmed);
            }
        }
    }

    let httpsUrl = null;
    let mailto = null;
    for (const entry of entries) {
        if (!httpsUrl && /^https:\/\//i.test(entry)) {
            httpsUrl = entry;
        } else if (!mailto && /^mailto:/i.test(entry)) {
            mailto = entry;
        }
    }

    const hasOneClickPost = /list-unsubscribe\s*=\s*one-click/i.test(rawPost);
    const supportsOneClick = Boolean(httpsUrl && hasOneClickPost);

    return {
        supportsOneClick,
        httpsUrl,
        mailto,
        rawHeaders: {
            listUnsubscribe: rawList || null,
            listUnsubscribePost: rawPost || null
        }
    };
}

/**
 * Expand an IPv6 address into 8 16-bit integer groups, returning null if invalid.
 */
function parseIpv6Groups(rawIp) {
    const ip = String(rawIp || '').split('%')[0].trim().toLowerCase();
    if (!ip || !ip.includes(':')) return null;

    // Handle IPv4-embedded suffix (e.g. ::ffff:127.0.0.1)
    let normalized = ip;
    const lastColon = normalized.lastIndexOf(':');
    const tail = normalized.slice(lastColon + 1);
    if (tail.includes('.')) {
        if (net.isIPv4(tail) === false && net.isIP(tail) !== 4) return null;
        const octets = tail.split('.').map(n => parseInt(n, 10));
        if (octets.length !== 4 || octets.some(n => Number.isNaN(n) || n < 0 || n > 255)) return null;
        const hi = ((octets[0] << 8) | octets[1]).toString(16);
        const lo = ((octets[2] << 8) | octets[3]).toString(16);
        normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const parts = normalized.split('::');
    if (parts.length > 2) return null;

    const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
    const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
    const missing = 8 - (left.length + right.length);
    if (parts.length === 1 && missing !== 0) return null;
    if (parts.length === 2 && missing < 0) return null;

    const full = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
    if (full.length !== 8) return null;

    const groups = [];
    for (const g of full) {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
        groups.push(parseInt(g, 16));
    }
    return groups;
}

/**
 * Check whether an IPv4 address string falls in a blocked/non-public range.
 */
function isBlockedIpv4(ip) {
    const octets = String(ip || '').split('.').map(n => parseInt(n, 10));
    if (octets.length !== 4 || octets.some(n => Number.isNaN(n) || n < 0 || n > 255)) {
        return true; // fail closed
    }
    const [a, b, c] = octets;
    if (a === 0) return true;                                  // 0.0.0.0/8 unspecified
    if (a === 10) return true;                                 // 10.0.0.0/8 private
    if (a === 100 && b >= 64 && b <= 127) return true;         // 100.64.0.0/10 CGNAT
    if (a === 127) return true;                                // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true;                   // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true;          // 172.16.0.0/12 private
    if (a === 192 && b === 0 && c === 0) return true;          // 192.0.0.0/24 IETF protocol
    if (a === 192 && b === 0 && c === 2) return true;          // 192.0.2.0/24 TEST-NET-1
    if (a === 192 && b === 168) return true;                   // 192.168.0.0/16 private
    if (a === 198 && (b === 18 || b === 19)) return true;      // 198.18.0.0/15 benchmarking
    if (a === 198 && b === 51 && c === 100) return true;       // 198.51.100.0/24 TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true;        // 203.0.113.0/24 TEST-NET-3
    if (a >= 224) return true;                                 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    return false;
}

/**
 * Strict SSRF IP check: returns true if the IP (IPv4 or IPv6) is loopback, private,
 * link-local, CGNAT, multicast, unspecified, documentation, or invalid.
 */
export function isBlockedIp(rawIp) {
    if (!rawIp || typeof rawIp !== 'string') return true;
    const cleaned = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0];
    const family = net.isIP(cleaned);

    if (family === 4) {
        return isBlockedIpv4(cleaned);
    }

    if (family === 6) {
        const g = parseIpv6Groups(cleaned);
        if (!g) return true;

        const isAllZero = g.every(v => v === 0);
        if (isAllZero) return true; // :: unspecified

        const isLoopback = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 &&
            g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1;
        if (isLoopback) return true; // ::1 loopback

        // IPv4-mapped IPv6 (::ffff:0:0/96) -> validate embedded IPv4
        const isV4Mapped = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 &&
            g[4] === 0 && g[5] === 0xffff;
        if (isV4Mapped) {
            const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
            return isBlockedIpv4(v4);
        }

        // IPv4-compatible IPv6 (::/96) -> treat as blocked
        if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
            return true;
        }

        // NAT64 well-known & local-use prefixes (64:ff9b::/96, 64:ff9b:1::/48)
        if (g[0] === 0x0064 && g[1] === 0xff9b && (g[2] === 0 || g[2] === 1)) return true;

        // Discard-only (100::/64)
        if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

        // Documentation (2001:db8::/32)
        if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

        // Unique local / private (fc00::/7)
        if ((g[0] & 0xfe00) === 0xfc00) return true;

        // Link-local (fe80::/10) and site-local deprecated (fec0::/10)
        if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;

        // Multicast (ff00::/8)
        if ((g[0] & 0xff00) === 0xff00) return true;

        return false;
    }

    return true; // fail closed on invalid IP
}

/**
 * Validate an unsubscribe URL against strict SSRF rules:
 * - https: only, no embedded credentials
 * - reject localhost / .local / .internal hostnames
 * - resolve DNS and verify EVERY resolved IPv4/IPv6 address is publicly routable
 */
export async function validateUnsubscribeUrl(urlString, lookupFn = dns.promises.lookup) {
    let parsed;
    try {
        parsed = new URL(urlString);
    } catch {
        throw new Error('Blocked unsubscribe URL: invalid URL format');
    }

    if (parsed.protocol !== 'https:') {
        throw new Error(`Blocked unsubscribe URL: only https:// is allowed (got ${parsed.protocol})`);
    }

    if (parsed.username || parsed.password) {
        throw new Error('Blocked unsubscribe URL: embedded credentials are not allowed');
    }

    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (!hostname) {
        throw new Error('Blocked unsubscribe URL: missing hostname');
    }

    if (
        hostname === 'localhost' ||
        hostname.endsWith('.localhost') ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal')
    ) {
        throw new Error(`Blocked unsubscribe URL: local/internal hostname "${hostname}" is not allowed`);
    }

    const literalFamily = net.isIP(hostname);
    if (literalFamily !== 0) {
        if (isBlockedIp(hostname)) {
            throw new Error(`Blocked unsubscribe URL: IP address "${hostname}" is in a private or restricted range`);
        }
        return {
            url: parsed,
            resolvedAddress: hostname,
            resolvedFamily: literalFamily
        };
    }

    let records;
    try {
        records = await lookupFn(hostname, { all: true });
    } catch (err) {
        throw new Error(`Blocked unsubscribe URL: DNS lookup failed for "${hostname}": ${err.message}`);
    }

    if (!Array.isArray(records) || records.length === 0) {
        throw new Error(`Blocked unsubscribe URL: DNS lookup returned no addresses for "${hostname}"`);
    }

    for (const rec of records) {
        if (!rec?.address || isBlockedIp(rec.address)) {
            throw new Error(`Blocked unsubscribe URL: "${hostname}" resolved to restricted IP "${rec?.address || 'unknown'}"`);
        }
    }

    return {
        url: parsed,
        resolvedAddress: records[0].address,
        resolvedFamily: records[0].family || net.isIP(records[0].address)
    };
}

/**
 * Send an RFC 8058 One-Click HTTPS POST (`List-Unsubscribe=One-Click`) with strict SSRF
 * validation on the initial URL and every redirect hop (max 3 hops) plus a 10s timeout.
 */
export async function postOneClickUnsubscribe(urlString, options = {}) {
    const {
        lookupFn = dns.promises.lookup,
        requestFn = null,
        timeoutMs = 10000,
        maxRedirects = 3
    } = options;

    const body = 'List-Unsubscribe=One-Click';
    let currentUrl = urlString;
    let redirectsFollowed = 0;

    while (true) {
        const validated = await validateUnsubscribeUrl(currentUrl, lookupFn);

        const response = await new Promise((resolve, reject) => {
            const reqOptions = {
                protocol: 'https:',
                hostname: validated.url.hostname.replace(/^\[|\]$/g, ''),
                port: validated.url.port ? Number(validated.url.port) : 443,
                path: `${validated.url.pathname}${validated.url.search}`,
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Content-Length': Buffer.byteLength(body),
                    'User-Agent': 'yahoo-mail-mcp-server/3.3.0'
                },
                servername: validated.url.hostname.replace(/^\[|\]$/g, ''),
                timeout: timeoutMs,
                // Pin socket connection to the already-validated IP to prevent DNS rebinding
                lookup: (_host, _opts, cb) => {
                    if (typeof _opts === 'function') {
                        _opts(null, validated.resolvedAddress, validated.resolvedFamily);
                    } else if (_opts && _opts.all) {
                        cb(null, [{ address: validated.resolvedAddress, family: validated.resolvedFamily }]);
                    } else {
                        cb(null, validated.resolvedAddress, validated.resolvedFamily);
                    }
                }
            };

            const doRequest = requestFn || https.request;
            const req = doRequest(reqOptions, (res) => {
                // Drain response body (capped) so sockets close cleanly
                let bytes = 0;
                res.on('data', (chunk) => {
                    bytes += chunk.length;
                    if (bytes > 8192) res.resume();
                });
                res.once('end', () => {
                    resolve({
                        statusCode: res.statusCode || 0,
                        headers: res.headers || {}
                    });
                });
            });

            req.once('timeout', () => {
                req.destroy(new Error(`Unsubscribe request timed out after ${timeoutMs}ms`));
            });
            req.once('error', reject);
            req.write(body);
            req.end();
        });

        const status = response.statusCode;
        const location = response.headers?.location;
        if ([301, 302, 303, 307, 308].includes(status) && location) {
            if (redirectsFollowed >= maxRedirects) {
                throw new Error(`Blocked unsubscribe redirect: exceeded maximum of ${maxRedirects} redirects`);
            }
            currentUrl = new URL(location, validated.url).toString();
            redirectsFollowed++;
            continue;
        }

        return {
            statusCode: status,
            finalUrl: validated.url.toString(),
            redirectsFollowed,
            resolvedIp: validated.resolvedAddress
        };
    }
}

/**
 * Extract structured links [{ label, url, domain }] from HTML (or plain text fallback),
 * decoding &amp; entities, deduping by URL, and capping at maxLinks.
 */
export function extractLinksFromEmail(htmlText, plainText = '', options = {}) {
    const maxLinks = Number.isInteger(options.maxLinks) && options.maxLinks > 0 ? options.maxLinks : 50;
    const links = [];
    const seen = new Set();

    const addLink = (rawHref, rawLabel) => {
        if (links.length >= maxLinks) return;
        const decodedHref = String(rawHref || '').replace(/&amp;/gi, '&').trim();
        if (!/^https?:\/\//i.test(decodedHref)) return;
        let parsed;
        try {
            parsed = new URL(decodedHref);
        } catch {
            return;
        }
        const normalizedUrl = parsed.toString();
        if (seen.has(normalizedUrl)) return;
        seen.add(normalizedUrl);

        const cleanLabel = String(rawLabel || '')
            .replace(/<[^>]+>/g, ' ')
            .replace(/&nbsp;/gi, ' ')
            .replace(/&amp;/gi, '&')
            .replace(/\s+/g, ' ')
            .trim();

        links.push({
            label: cleanLabel || parsed.hostname,
            url: normalizedUrl,
            domain: parsed.hostname.toLowerCase()
        });
    };

    if (typeof htmlText === 'string' && htmlText.trim().length > 0) {
        const cleanedHtml = htmlText
            .replace(/<!--[\s\S]*?-->/g, '')
            .replace(/<(head|style|script|noscript)\b[^>]*>[\s\S]*?<\/\1>/gi, '');
        const anchorRe = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
        let m;
        while ((m = anchorRe.exec(cleanedHtml)) !== null) {
            addLink(m[1], m[2]);
            if (links.length >= maxLinks) break;
        }
    }

    if (links.length === 0 && typeof plainText === 'string' && plainText.trim().length > 0) {
        const urlRe = /https?:\/\/[^\s<>)"']+/gi;
        let m;
        while ((m = urlRe.exec(plainText)) !== null) {
            const trimmed = m[0].replace(/[.,;:!?)]+$/, '');
            addLink(trimmed, '');
            if (links.length >= maxLinks) break;
        }
    }

    return links;
}

/**
 * Parse RFC 8601 Authentication-Results header(s) into { spf, dkim, dmarc, raw }.
 */
export function parseAuthenticationResults(authHeaderRaw) {
    const raw = Array.isArray(authHeaderRaw)
        ? authHeaderRaw.filter(Boolean).join('\n').trim()
        : String(authHeaderRaw || '').trim();

    if (!raw) {
        return { spf: null, dkim: null, dmarc: null, raw: null };
    }

    const extractResult = (mech) => {
        const re = new RegExp(`(?:^|[;\\s])${mech}\\s*=\\s*([a-z0-9_-]+)`, 'i');
        const m = raw.match(re);
        return m ? m[1].toLowerCase() : null;
    };

    return {
        spf: extractResult('spf'),
        dkim: extractResult('dkim'),
        dmarc: extractResult('dmarc'),
        raw
    };
}

/**
 * Extract angle-bracketed Message-IDs from References / In-Reply-To / Message-ID headers.
 */
export function extractMessageIdList(headerVal) {
    const raw = Array.isArray(headerVal) ? headerVal.join(' ') : String(headerVal || '');
    const ids = [];
    const re = /<[^<>\s]+>/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
        const normalized = m[0].trim().toLowerCase();
        if (normalized && !ids.includes(normalized)) {
            ids.push(normalized);
        }
    }
    if (ids.length === 0 && raw.trim()) {
        const single = raw.trim().toLowerCase();
        if (single.includes('@')) ids.push(single.startsWith('<') ? single : `<${single}>`);
    }
    return ids;
}

/**
 * Normalize an email subject for thread fallback matching (strips Re:/Fwd:/Fw: prefixes).
 */
export function normalizeSubjectForThread(subject) {
    let s = String(subject || '').trim();
    let prev;
    do {
        prev = s;
        s = s.replace(/^(?:re|fwd?|aw|sv)\s*(?:\[\d+\])?\s*:\s*/i, '').trim();
    } while (s !== prev);
    return s.replace(/\s+/g, ' ').toLowerCase();
}

/**
 * Extract normalized lowercase sender email address and domain from a From header.
 */
export function extractSenderAddress(fromHeader) {
    const raw = String(fromHeader || '').trim();
    const angleMatch = raw.match(/<([^<>\s@]+@[^<>\s@]+)>/);
    const bareMatch = raw.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    const email = (angleMatch ? angleMatch[1] : (bareMatch ? bareMatch[1] : raw)).trim().toLowerCase();
    const atIdx = email.lastIndexOf('@');
    const domain = atIdx !== -1 ? email.slice(atIdx + 1) : '';
    return { sender: email || 'unknown', domain };
}

/**
 * Recursively extract attachment part metadata from IMAP BODYSTRUCTURE.
 */
export function extractAttachmentParts(struct) {
    const parts = [];
    if (!struct || !Array.isArray(struct)) return parts;

    const walk = (node) => {
        if (!node) return;
        if (Array.isArray(node)) {
            for (const item of node) {
                walk(item);
            }
            return;
        }
        if (typeof node !== 'object') return;

        const dispType = node.disposition?.type ? String(node.disposition.type).toLowerCase() : '';
        const filename = node.disposition?.params?.filename || node.params?.name || null;
        const mainType = node.type ? String(node.type).toLowerCase() : '';
        const subType = node.subtype ? String(node.subtype).toLowerCase() : '';
        const contentType = mainType && subType ? `${mainType}/${subType}` : (mainType || 'application/octet-stream');

        const isAttachment = dispType === 'attachment' ||
            (Boolean(filename) && !(mainType === 'text' && (subType === 'plain' || subType === 'html') && dispType !== 'attachment'));

        if (isAttachment && node.partID) {
            parts.push({
                partId: String(node.partID),
                filename: filename || `attachment-${parts.length + 1}`,
                contentType,
                encoding: node.encoding ? String(node.encoding).toLowerCase() : null,
                size: typeof node.size === 'number' ? node.size : 0,
                disposition: dispType || 'attachment'
            });
        }
    };

    walk(struct);
    return parts;
}

/**
 * Inspect IMAP BODYSTRUCTURE to identify inline text/HTML parts, attachments, and nested message/rfc822 parts.
 * Used by readEmails to avoid downloading multi-MB attachments when only the email body is needed.
 */
export function inspectBodyStructure(struct) {
    const textParts = [];
    const attachments = extractAttachmentParts(struct);
    let hasNestedRfc822 = false;

    if (!struct || !Array.isArray(struct)) {
        return { textParts, attachments, hasNestedRfc822, totalAttachmentBytes: 0 };
    }

    const walk = (node) => {
        if (!node) return;
        if (Array.isArray(node)) {
            for (const item of node) walk(item);
            return;
        }
        if (typeof node !== 'object') return;

        const mainType = node.type ? String(node.type).toLowerCase() : '';
        const subType = node.subtype ? String(node.subtype).toLowerCase() : '';
        const dispType = node.disposition?.type ? String(node.disposition.type).toLowerCase() : '';

        if (mainType === 'message' && subType === 'rfc822') {
            hasNestedRfc822 = true;
            return;
        }

        if (mainType === 'text' && (subType === 'plain' || subType === 'html') && dispType !== 'attachment' && node.partID) {
            textParts.push({
                partId: String(node.partID),
                subtype: subType,
                encoding: node.encoding ? String(node.encoding).toLowerCase() : '7bit',
                charset: node.params?.charset ? String(node.params.charset).toLowerCase() : 'utf-8',
                size: typeof node.size === 'number' ? node.size : 0
            });
        }
    };

    walk(struct);
    const totalAttachmentBytes = attachments.reduce((sum, a) => sum + (a.size || 0), 0);
    return { textParts, attachments, hasNestedRfc822, totalAttachmentBytes };
}

/**
 * Decode a single MIME part Buffer fetched directly by IMAP partID according to its Content-Transfer-Encoding.
 */
export function decodeMimePartBuffer(buffer, encoding = '7bit', charset = 'utf-8') {
    const rawBuf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || '', 'utf8');
    const enc = String(encoding || '7bit').toLowerCase().trim();
    let decodedBuf = rawBuf;

    if (enc === 'base64') {
        const cleaned = rawBuf.toString('ascii').replace(/\s+/g, '');
        decodedBuf = Buffer.from(cleaned, 'base64');
    } else if (enc === 'quoted-printable') {
        const qp = rawBuf.toString('latin1').replace(/=\r?\n/g, '');
        const bytes = [];
        for (let i = 0; i < qp.length; i++) {
            if (qp[i] === '=' && i + 2 < qp.length && /^[0-9a-fA-F]{2}$/.test(qp.slice(i + 1, i + 3))) {
                bytes.push(parseInt(qp.slice(i + 1, i + 3), 16));
                i += 2;
            } else {
                bytes.push(qp.charCodeAt(i) & 0xff);
            }
        }
        decodedBuf = Buffer.from(bytes);
    }

    const cs = String(charset || 'utf-8').toLowerCase().trim();
    if (cs === 'latin1' || cs === 'iso-8859-1' || cs === 'windows-1252') {
        return decodedBuf.toString('latin1');
    }
    return decodedBuf.toString('utf8');
}

/**
 * Parse a raw RFC822 email Buffer with mailparser, handling:
 * - text/plain with clean HTML-to-text fallback
 * - nested message/rfc822 parts (recursively including headers + body)
 * - attachment metadata correlated with IMAP BODYSTRUCTURE part IDs
 * - body truncation with a visible note when exceeding maxBodyChars
 */
export async function parseEmailContent(rawInput, options = {}) {
    const {
        struct = null,
        maxBodyChars = DEFAULT_MAX_BODY_CHARS,
        preferHtml = false,
        includeLinks = false,
        includeHtml = false,
        includeHeaders = false,
        depth = 0,
        maxDepth = 3
    } = options;

    const rawBuffer = Buffer.isBuffer(rawInput) ? rawInput : Buffer.from(rawInput || '', 'utf8');
    if (rawBuffer.length === 0) {
        throw new Error('Empty raw email payload received from IMAP');
    }

    const parsed = await simpleParser(rawBuffer);

    let primaryBody = selectEmailBody(parsed.text, parsed.html, { preferHtml });
    if (!primaryBody && typeof parsed.textAsHtml === 'string' && parsed.textAsHtml.trim().length > 0) {
        primaryBody = htmlToText(parsed.textAsHtml);
    }

    const structParts = struct ? extractAttachmentParts(struct) : [];
    const usedStructIndices = new Set();
    const attachments = [];
    const nestedSections = [];

    const parsedAttachments = Array.isArray(parsed.attachments) ? parsed.attachments : [];
    for (let i = 0; i < parsedAttachments.length; i++) {
        const att = parsedAttachments[i];
        const attType = (att.contentType || 'application/octet-stream').toLowerCase();

        // Recursively expand nested message/rfc822 parts into readable headers + body
        if (attType === 'message/rfc822' && att.content && depth < maxDepth) {
            try {
                const nested = await parseEmailContent(att.content, {
                    maxBodyChars,
                    preferHtml,
                    depth: depth + 1,
                    maxDepth
                });
                const headerLines = [
                    '--- Forwarded / Nested Message ---',
                    `From: ${nested.from}`,
                    `To: ${nested.to}`,
                    `Subject: ${nested.subject}`,
                    `Date: ${nested.date}`
                ];
                nestedSections.push(`${headerLines.join('\n')}\n\n${nested.content}`);
                for (const nestedAtt of nested.attachments) {
                    attachments.push({
                        ...nestedAtt,
                        partId: nestedAtt.partId ? `nested-${depth + 1}.${nestedAtt.partId}` : `nested-${depth + 1}-att-${attachments.length + 1}`
                    });
                }
            } catch (nestedErr) {
                nestedSections.push(`--- Forwarded / Nested Message (parse error: ${nestedErr.message}) ---`);
            }
            continue;
        }

        const attFilename = att.filename || `attachment-${attachments.length + 1}`;
        const attSize = typeof att.size === 'number' && att.size > 0
            ? att.size
            : (Buffer.isBuffer(att.content) ? att.content.length : 0);

        // Correlate with IMAP BODYSTRUCTURE partID when available
        let matchedIdx = structParts.findIndex((sp, idx) =>
            !usedStructIndices.has(idx) &&
            sp.filename &&
            att.filename &&
            sp.filename.toLowerCase() === att.filename.toLowerCase()
        );
        if (matchedIdx === -1) {
            matchedIdx = structParts.findIndex((sp, idx) =>
                !usedStructIndices.has(idx) &&
                sp.contentType === attType
            );
        }
        if (matchedIdx === -1) {
            matchedIdx = structParts.findIndex((_, idx) => !usedStructIndices.has(idx));
        }

        let partId = `att-${attachments.length + 1}`;
        if (matchedIdx !== -1) {
            usedStructIndices.add(matchedIdx);
            partId = structParts[matchedIdx].partId;
        }

        attachments.push({
            partId,
            filename: attFilename,
            contentType: attType,
            size: attSize,
            contentDisposition: att.contentDisposition || 'attachment',
            contentId: att.cid || null,
            content: Buffer.isBuffer(att.content) ? att.content : null
        });
    }

    const bodyParts = [];
    if (primaryBody) bodyParts.push(primaryBody);
    if (nestedSections.length > 0) bodyParts.push(...nestedSections);

    let fullContent = bodyParts.join('\n\n').trim();
    if (!fullContent) {
        fullContent = 'No content available';
    }

    let truncated = false;
    const originalLength = fullContent.length;
    if (depth === 0 && Number.isFinite(maxBodyChars) && maxBodyChars > 0 && fullContent.length > maxBodyChars) {
        truncated = true;
        fullContent = `${fullContent.slice(0, maxBodyChars)}\n\n[Truncated: showing ${maxBodyChars.toLocaleString('en-US')} of ${originalLength.toLocaleString('en-US')} characters. Full body exceeded the ${maxBodyChars.toLocaleString('en-US')}-character limit.]`;
    }

    const result = {
        from: parsed.from?.text || 'Unknown',
        to: parsed.to?.text || 'Unknown',
        subject: parsed.subject || 'No Subject',
        date: parsed.date || 'Unknown Date',
        messageId: parsed.messageId || null,
        content: fullContent,
        truncated,
        originalLength,
        attachments,
        hasAttachments: attachments.length > 0 || structParts.length > 0
    };

    if (depth === 0 && includeLinks) {
        result.links = extractLinksFromEmail(
            typeof parsed.html === 'string' ? parsed.html : '',
            typeof parsed.text === 'string' ? parsed.text : ''
        );
    }

    if (depth === 0 && includeHtml) {
        const rawHtml = typeof parsed.html === 'string' ? parsed.html.trim() : '';
        if (rawHtml) {
            if (Number.isFinite(maxBodyChars) && maxBodyChars > 0 && rawHtml.length > maxBodyChars) {
                result.html = `${rawHtml.slice(0, maxBodyChars)}\n<!-- [Truncated: showing ${maxBodyChars.toLocaleString('en-US')} of ${rawHtml.length.toLocaleString('en-US')} HTML characters] -->`;
            } else {
                result.html = rawHtml;
            }
        } else {
            result.html = null;
        }
    }

    if (depth === 0 && includeHeaders) {
        const rawHeaderLines = Array.isArray(parsed.headerLines) ? parsed.headerLines : [];
        const getRawHeaderValues = (name) => {
            const lower = name.toLowerCase();
            return rawHeaderLines
                .filter(h => String(h.key || '').toLowerCase() === lower)
                .map(h => String(h.line || '').replace(/^[^:]+:\s*/, '').trim())
                .filter(Boolean);
        };
        const authValues = getRawHeaderValues('authentication-results');
        const returnPathValues = getRawHeaderValues('return-path');
        const inReplyToValues = getRawHeaderValues('in-reply-to');
        const referencesValues = getRawHeaderValues('references');

        result.headers = {
            authenticationResults: parseAuthenticationResults(authValues),
            returnPath: returnPathValues[0] || (parsed.headers?.get('return-path')?.text ?? null),
            messageId: parsed.messageId || null,
            inReplyTo: parsed.inReplyTo || inReplyToValues[0] || null,
            references: extractMessageIdList(parsed.references || referencesValues)
        };
    }

    return result;
}

/**
 * Format a parsed email object for read_email output.
 */
export function formatEmailOutput(email) {
    const lines = [
        `📧 Email UID: ${email.uid} (Seq #${email.sequenceNumber})`,
        '',
        `From: ${email.from}`,
        `To: ${email.to}`,
        `Subject: ${email.subject}`,
        `Date: ${email.date}`,
        `Size: ${email.size} bytes`,
        `Flags: ${(email.flags && email.flags.length > 0) ? email.flags.join(', ') : 'None'}`,
        `Has Attachments: ${email.hasAttachments ? 'Yes' : 'No'}`
    ];

    if (Array.isArray(email.attachments) && email.attachments.length > 0) {
        lines.push(`Attachments (${email.attachments.length}):`);
        for (const att of email.attachments) {
            lines.push(`  - [Part ${att.partId}] ${att.filename} (${att.contentType}, ${att.size} bytes)`);
        }
    }

    if (email.headers) {
        lines.push('', '--- Headers ---', JSON.stringify(email.headers));
    }

    lines.push('', '--- Content ---', `${email.content}`);

    if (Array.isArray(email.links)) {
        lines.push('', `--- Links (${email.links.length}) ---`, JSON.stringify(email.links));
    }

    if (email.html !== undefined) {
        lines.push('', '--- HTML ---', email.html || '(No HTML part)');
    }

    return lines.join('\n');
}

class YahooMailMCPServer {
    constructor() {
        // Store active SSE transports (for routing messages)
        this.transports = new Map();

        // Store valid OAuth access tokens (in-memory)
        // In production, use Redis or a database with TTL
        this.validTokens = new Set();

        // Store authorization codes for OAuth authorization code flow
        // In production, use Redis with short TTL (60 seconds)
        this.authCodes = new Map();

        // Public base URL for signed attachment download links (resolved from env or HTTP requests)
        this.publicBaseUrl = process.env.PUBLIC_BASE_URL
            ? process.env.PUBLIC_BASE_URL.replace(/\/+$/, '')
            : null;

        // Serialized IMAP queue + reusable connection to avoid Yahoo "LOGIN Rate limit hit."
        this._imapQueue = Promise.resolve();
        this._imapConn = null;
        this._imapConnFactory = null;
        this._imapIdleTimer = null;
        this._imapIdleTimeoutMs = parseInt(process.env.IMAP_IDLE_TIMEOUT_MS || '45000', 10);

        this.server = this.createMcpServer();
        this.setupErrorHandling();
    }

    /**
     * Create a configured MCP Server instance (used for stdio, SSE, and stateless Streamable HTTP)
     */
    createMcpServer(context = {}) {
        const server = new Server(
            {
                name: 'yahoo-mail-mcp',
                version: '3.3.0',
            },
            {
                capabilities: {
                    tools: {},
                },
            }
        );

        this.setupToolHandlers(server, context);
        server.onerror = (error) => {
            console.error('[MCP Error]', error);
        };

        return server;
    }

    /**
     * Setup MCP tool handlers
     */
    setupToolHandlers(targetServer = this.server, context = {}) {
        // Handle tool listing
        targetServer.setRequestHandler(ListToolsRequestSchema, async () => {
            return {
                tools: [
                    {
                        name: 'list_emails',
                        description: 'List recent emails from a Yahoo Mail folder. Returns UIDs (permanent identifiers) and enriched metadata including size, flags, and attachment status.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                count: {
                                    type: 'number',
                                    description: 'Number of emails to retrieve (default: 10, max: 50)',
                                    default: 10
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder to list emails from (default: INBOX). Use list_folders to see available folders.',
                                    default: 'INBOX'
                                },
                                offset: {
                                    type: 'number',
                                    description: 'Number of emails to skip (for pagination, default: 0)',
                                    default: 0
                                }
                            }
                        }
                    },
                    {
                        name: 'read_email',
                        description: 'Read email content and attachment metadata using UIDs (permanent identifiers). UIDs don\'t change when emails are deleted. Get UIDs from list_emails or search_emails.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to read. UIDs are permanent identifiers from list_emails.',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the emails (default: INBOX)',
                                    default: 'INBOX'
                                },
                                maxBodyChars: {
                                    type: 'number',
                                    description: 'Optional max body characters per email (default: 20,000, max: 50,000)'
                                },
                                preferHtml: {
                                    type: 'boolean',
                                    description: 'Optional: prefer converting text/html to readable plain text even when text/plain is present (default: false; HTML-only fallback stubs are automatically replaced with text/html)',
                                    default: false
                                },
                                includeLinks: {
                                    type: 'boolean',
                                    description: 'Optional: extract structured links [{ label, url, domain }] from HTML (or plain text fallback) (default: false)',
                                    default: false
                                },
                                includeHtml: {
                                    type: 'boolean',
                                    description: 'Optional: include raw HTML body (respecting maxBodyChars) for edge-case layout inspection (default: false)',
                                    default: false
                                },
                                includeHeaders: {
                                    type: 'boolean',
                                    description: 'Optional: include parsed authenticationResults (SPF/DKIM/DMARC), returnPath, messageId, inReplyTo, and references (default: false)',
                                    default: false
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'get_attachment',
                        description: 'Retrieve a specific attachment from an email by UID and partId or filename using minimal tokens. Default mode ("auto") extracts compact plain text for PDFs/text/HTML/JSON/CSV and returns metadata + a short-lived signed download URL for binaries or scanned PDFs (never returning large base64 payloads by default). Use mode="download_url" for the lowest token usage (metadata + signed download link only), or mode="base64" for small raw files (<= 128 KB).',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'UID of the email containing the attachment'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the email (default: INBOX)',
                                    default: 'INBOX'
                                },
                                partId: {
                                    type: 'string',
                                    description: 'Part ID of the attachment from read_email output (e.g., "2" or "1.2")'
                                },
                                filename: {
                                    type: 'string',
                                    description: 'Filename of the attachment from read_email output (case-insensitive match)'
                                },
                                mode: {
                                    type: 'string',
                                    enum: ['auto', 'text', 'download_url', 'base64'],
                                    description: 'Output mode: "auto" (default: extracted text for PDF/text/HTML + signed downloadUrl; metadata + downloadUrl only for binaries), "download_url" (lowest tokens: metadata + signed downloadUrl only), "text" (force text extraction), or "base64" (raw base64, strictly capped at 128 KB).',
                                    default: 'auto'
                                },
                                maxTextChars: {
                                    type: 'number',
                                    description: 'Optional max characters for extracted text (default 20,000, max 50,000)'
                                },
                                maxSizeBytes: {
                                    type: 'number',
                                    description: 'Optional max raw byte size for mode="base64" (capped at 128 KB) or server fetch (capped at 10 MB)'
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'search_emails',
                        description: 'Search emails using UIDs with advanced filters (subject/sender, body text, dates, unread/flagged status, and pagination).',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                query: {
                                    type: 'string',
                                    description: 'Search term for subject or sender (can be empty for date/body/flag-only searches)',
                                    default: ''
                                },
                                body: {
                                    type: 'string',
                                    description: 'Search term within email body/text (IMAP TEXT search)',
                                    default: null
                                },
                                count: {
                                    type: 'number',
                                    description: 'Number of results to return (default: 10, max: 50)',
                                    default: 10
                                },
                                offset: {
                                    type: 'number',
                                    description: 'Number of matching emails to skip from newest (for pagination, default: 0)',
                                    default: 0
                                },
                                dateFrom: {
                                    type: 'string',
                                    description: 'Filter emails from this date onwards (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                dateTo: {
                                    type: 'string',
                                    description: 'Filter emails up to this date (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                sender: {
                                    type: 'string',
                                    description: 'Filter by specific sender email address or name',
                                    default: null
                                },
                                unreadOnly: {
                                    type: 'boolean',
                                    description: 'Only return unread emails (default: false)',
                                    default: false
                                },
                                readOnly: {
                                    type: 'boolean',
                                    description: 'Only return read emails (opposite of unreadOnly, default: false)',
                                    default: false
                                },
                                flaggedOnly: {
                                    type: 'boolean',
                                    description: 'Only return flagged/starred emails (default: false)',
                                    default: false
                                },
                                hasAttachments: {
                                    type: 'boolean',
                                    description: 'Optional: filter to only emails with attachments (true) or without attachments (false)'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder to search in (default: INBOX). Use list_folders to see available folders.',
                                    default: 'INBOX'
                                }
                            },
                            required: []
                        }
                    },
                    {
                        name: 'search_all_folders',
                        description: 'Search emails across multiple folders (default: INBOX, Archive, Sent) in a single IMAP session, tagging each result with its folder.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                query: {
                                    type: 'string',
                                    description: 'Search term for subject or sender (can be empty for date/body/flag-only searches)',
                                    default: ''
                                },
                                body: {
                                    type: 'string',
                                    description: 'Search term within email body/text (IMAP TEXT search)',
                                    default: null
                                },
                                count: {
                                    type: 'number',
                                    description: 'Number of results to return (default: 10, max: 50)',
                                    default: 10
                                },
                                offset: {
                                    type: 'number',
                                    description: 'Number of matching emails to skip from newest (default: 0)',
                                    default: 0
                                },
                                dateFrom: {
                                    type: 'string',
                                    description: 'Filter emails from this date onwards (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                dateTo: {
                                    type: 'string',
                                    description: 'Filter emails up to this date (ISO 8601 or RFC 2822 format)',
                                    default: null
                                },
                                sender: {
                                    type: 'string',
                                    description: 'Filter by specific sender email address or name',
                                    default: null
                                },
                                unreadOnly: {
                                    type: 'boolean',
                                    description: 'Only return unread emails (default: false)',
                                    default: false
                                },
                                readOnly: {
                                    type: 'boolean',
                                    description: 'Only return read emails (default: false)',
                                    default: false
                                },
                                flaggedOnly: {
                                    type: 'boolean',
                                    description: 'Only return flagged/starred emails (default: false)',
                                    default: false
                                },
                                hasAttachments: {
                                    type: 'boolean',
                                    description: 'Optional: filter to only emails with attachments (true) or without attachments (false)'
                                },
                                folders: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'Folders to search (default: ["INBOX", "Archive", "Sent"])',
                                    default: ['INBOX', 'Archive', 'Sent']
                                }
                            },
                            required: []
                        }
                    },
                    {
                        name: 'get_email_headers',
                        description: 'Inspect raw routing, threading, unsubscribe, and authentication headers (SPF/DKIM/DMARC) for an email UID to verify sender authenticity and detect spoofing.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'UID of the email to inspect'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the email (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'get_unsubscribe_info',
                        description: 'Inspect RFC 2369 / RFC 8058 List-Unsubscribe and List-Unsubscribe-Post headers for an email UID without clicking any body links.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'UID of the email to inspect'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the email (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'unsubscribe_email',
                        description: 'Safely execute RFC 8058 One-Click unsubscribe via HTTPS POST (List-Unsubscribe=One-Click) with strict SSRF protection. Only executes when BOTH an https:// List-Unsubscribe URL AND List-Unsubscribe-Post: List-Unsubscribe=One-Click header are present; never clicks body links or sends mailto: emails.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'UID of the email to unsubscribe from'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the email (default: INBOX)',
                                    default: 'INBOX'
                                },
                                dryRun: {
                                    type: 'boolean',
                                    description: 'If true, validate headers and SSRF rules without sending the HTTP POST (default: false)',
                                    default: false
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'read_attachment_text',
                        description: 'Extract readable plain text directly in-server from PDF, .txt, .csv, .html, JSON, XML, or Markdown email attachments (up to 10 MB). Returns clear errors for encrypted, scanned, or unsupported binary files.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'UID of the email containing the attachment'
                                },
                                partId: {
                                    type: 'string',
                                    description: 'Part ID of the attachment from read_email output (e.g., "2" or "1.2")'
                                },
                                filename: {
                                    type: 'string',
                                    description: 'Filename of the attachment from read_email output (case-insensitive match)'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the email (default: INBOX)',
                                    default: 'INBOX'
                                },
                                maxChars: {
                                    type: 'number',
                                    description: 'Maximum characters to return (default: 20,000, max: 50,000)',
                                    default: 20000
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'get_thread',
                        description: 'Reconstruct an email conversation thread across folders using Message-ID, In-Reply-To, and References (with graceful fallback to normalized subject matching), sorted chronologically.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uid: {
                                    type: 'number',
                                    description: 'Seed email UID in the thread'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing the seed email (default: INBOX)',
                                    default: 'INBOX'
                                },
                                folders: {
                                    type: 'array',
                                    items: { type: 'string' },
                                    description: 'Folders to scan for thread messages (default: ["INBOX", "Archive", "Sent"])',
                                    default: ['INBOX', 'Archive', 'Sent']
                                },
                                maxMessages: {
                                    type: 'number',
                                    description: 'Maximum number of messages to return (default: 20, max: 50)',
                                    default: 20
                                },
                                includeBodies: {
                                    type: 'boolean',
                                    description: 'Include readable message bodies and snippets (default: false)',
                                    default: false
                                }
                            },
                            required: ['uid']
                        }
                    },
                    {
                        name: 'get_folder_stats',
                        description: 'Get total and unread message counts ({ folder, total, unread }) for all mailbox folders via IMAP STATUS.',
                        inputSchema: {
                            type: 'object',
                            properties: {}
                        }
                    },
                    {
                        name: 'list_top_senders',
                        description: 'Scan recent messages in a folder within a date window and return top senders sorted by volume with unread counts and latest date.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                folder: {
                                    type: 'string',
                                    description: 'Folder to scan (default: INBOX)',
                                    default: 'INBOX'
                                },
                                days: {
                                    type: 'number',
                                    description: 'Number of recent days to scan (default: 30, max: 365)',
                                    default: 30
                                },
                                limit: {
                                    type: 'number',
                                    description: 'Maximum number of top senders to return (default: 25, max: 100)',
                                    default: 25
                                },
                                maxScan: {
                                    type: 'number',
                                    description: 'Maximum number of recent messages to scan (default: 300, max: 1000)',
                                    default: 300
                                }
                            }
                        }
                    },
                    {
                        name: 'delete_emails',
                        description: 'Move emails to Trash folder using UIDs (soft delete, recoverable). UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to delete',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Source folder (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'archive_emails',
                        description: 'Move emails to Archive folder using UIDs for long-term storage. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to archive',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Source folder (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'mark_as_read',
                        description: 'Mark emails as read using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to mark as read',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'mark_as_unread',
                        description: 'Mark emails as unread using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to mark as unread',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'flag_emails',
                        description: 'Flag emails as important/starred using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to flag',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'unflag_emails',
                        description: 'Remove flag/star from emails using UIDs. UIDs are permanent identifiers.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to unflag',
                                    minItems: 1
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids']
                        }
                    },
                    {
                        name: 'move_emails',
                        description: 'Move emails to a specified folder using UIDs. UIDs are permanent identifiers. Use list_folders to see available folders.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                uids: {
                                    type: 'array',
                                    items: { type: 'number' },
                                    description: 'Array of UIDs to move',
                                    minItems: 1
                                },
                                folderName: {
                                    type: 'string',
                                    description: 'Name of the destination folder (e.g., "Work", "Personal"). Use list_folders to see available folders.'
                                },
                                sourceFolder: {
                                    type: 'string',
                                    description: 'Source folder containing the emails (default: INBOX)',
                                    default: 'INBOX'
                                }
                            },
                            required: ['uids', 'folderName']
                        }
                    },
                    {
                        name: 'list_folders',
                        description: 'List all available IMAP folders/mailboxes in your Yahoo Mail account',
                        inputSchema: {
                            type: 'object',
                            properties: {}
                        }
                    },
                    {
                        name: 'create_folder',
                        description: 'Create a new IMAP folder/mailbox in your Yahoo Mail account',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                folderName: {
                                    type: 'string',
                                    description: 'Name of the new folder to create (e.g., "Receipts" or "Work/2026")'
                                }
                            },
                            required: ['folderName']
                        }
                    },
                    {
                        name: 'create_draft',
                        description: 'Create a draft email in Yahoo Mail Draft folder. Optionally provide replyToUid to create a threaded reply draft.',
                        inputSchema: {
                            type: 'object',
                            properties: {
                                to: {
                                    type: 'string',
                                    description: 'Recipient email address(es), comma-separated (optional if replyToUid is provided)'
                                },
                                subject: {
                                    type: 'string',
                                    description: 'Email subject (optional if replyToUid is provided)'
                                },
                                body: {
                                    type: 'string',
                                    description: 'Email body content (plain text or HTML when isHtml is true)'
                                },
                                isHtml: {
                                    type: 'boolean',
                                    description: 'Whether body is HTML (default: false)',
                                    default: false
                                },
                                cc: {
                                    type: 'string',
                                    description: 'CC email address(es), comma-separated'
                                },
                                bcc: {
                                    type: 'string',
                                    description: 'BCC email address(es), comma-separated'
                                },
                                replyToUid: {
                                    type: 'number',
                                    description: 'Optional UID of the email being replied to, for proper threading'
                                },
                                folder: {
                                    type: 'string',
                                    description: 'Folder containing replyToUid (default: INBOX)',
                                    default: 'INBOX'
                                },
                                replyAll: {
                                    type: 'boolean',
                                    description: 'Include original To/CC recipients when replyToUid is provided (default: false)',
                                    default: false
                                }
                            },
                            required: ['body']
                        }
                    },
                    ...(process.env.ENABLE_SMTP_TOOLS === 'true' ? [
                        {
                            name: 'reply_email',
                            description: 'Send a threaded reply to an existing email by UID via Yahoo SMTP.',
                            inputSchema: {
                                type: 'object',
                                properties: {
                                    uid: {
                                        type: 'number',
                                        description: 'UID of the email to reply to'
                                    },
                                    body: {
                                        type: 'string',
                                        description: 'Reply body content (plain text or HTML when isHtml is true)'
                                    },
                                    folder: {
                                        type: 'string',
                                        description: 'Folder containing the original email (default: INBOX)',
                                        default: 'INBOX'
                                    },
                                    isHtml: {
                                        type: 'boolean',
                                        description: 'Whether body is HTML (default: false)',
                                        default: false
                                    },
                                    replyAll: {
                                        type: 'boolean',
                                        description: 'Reply to all original recipients (default: false)',
                                        default: false
                                    },
                                    cc: {
                                        type: 'string',
                                        description: 'Additional CC email address(es), comma-separated'
                                    }
                                },
                                required: ['uid', 'body']
                            }
                        },
                        {
                            name: 'send_email',
                            description: 'Send a new email via Yahoo SMTP.',
                            inputSchema: {
                                type: 'object',
                                properties: {
                                    to: {
                                        type: 'string',
                                        description: 'Recipient email address(es), comma-separated'
                                    },
                                    subject: {
                                        type: 'string',
                                        description: 'Email subject'
                                    },
                                    body: {
                                        type: 'string',
                                        description: 'Email body content (plain text or HTML when isHtml is true)'
                                    },
                                    isHtml: {
                                        type: 'boolean',
                                        description: 'Whether body is HTML (default: false)',
                                        default: false
                                    },
                                    cc: {
                                        type: 'string',
                                        description: 'CC email address(es), comma-separated'
                                    },
                                    bcc: {
                                        type: 'string',
                                        description: 'BCC email address(es), comma-separated'
                                    }
                                },
                                required: ['to', 'subject', 'body']
                            }
                        }
                    ] : [])
                ]
            };
        });

        // Handle tool execution
        targetServer.setRequestHandler(CallToolRequestSchema, async (request) => {
            const { name, arguments: args } = request.params;

            try {
                switch (name) {
                    case 'list_emails':
                        return await this.listEmails(args?.count || 10, args?.folder || 'INBOX', args?.offset || 0);

                    case 'read_email':
                        return await this.readEmail(args.uids, args.folder, {
                            maxBodyChars: args?.maxBodyChars,
                            preferHtml: Boolean(args?.preferHtml),
                            includeLinks: Boolean(args?.includeLinks),
                            includeHtml: Boolean(args?.includeHtml),
                            includeHeaders: Boolean(args?.includeHeaders)
                        });

                    case 'get_attachment':
                        return await this.getAttachment(args, context);

                    case 'read_attachment_text':
                        return await this.readAttachmentText(args || {});

                    case 'get_email_headers':
                        return await this.getEmailHeaders(args.uid, args?.folder || 'INBOX');

                    case 'get_unsubscribe_info':
                        return await this.getUnsubscribeInfo(args.uid, args?.folder || 'INBOX');

                    case 'unsubscribe_email':
                        return await this.unsubscribeEmail(args.uid, args?.folder || 'INBOX', Boolean(args?.dryRun));

                    case 'get_thread':
                        return await this.getThread(args.uid, {
                            folder: args?.folder || 'INBOX',
                            folders: args?.folders,
                            maxMessages: args?.maxMessages,
                            includeBodies: Boolean(args?.includeBodies)
                        });

                    case 'get_folder_stats':
                        return await this.getFolderStats();

                    case 'list_top_senders':
                        return await this.listTopSenders({
                            folder: args?.folder || 'INBOX',
                            days: args?.days,
                            limit: args?.limit,
                            maxScan: args?.maxScan
                        });

                    case 'search_emails':
                        return await this.searchEmails(args?.query || '', {
                            body: args?.body || null,
                            count: args?.count || 10,
                            offset: args?.offset || 0,
                            dateFrom: args?.dateFrom || null,
                            dateTo: args?.dateTo || null,
                            sender: args?.sender || null,
                            unreadOnly: Boolean(args?.unreadOnly),
                            readOnly: Boolean(args?.readOnly),
                            flaggedOnly: Boolean(args?.flaggedOnly),
                            hasAttachments: typeof args?.hasAttachments === 'boolean' ? args.hasAttachments : undefined,
                            folder: args?.folder || 'INBOX'
                        });

                    case 'search_all_folders':
                        return await this.searchAllFolders(args?.query || '', {
                            body: args?.body || null,
                            count: args?.count || 10,
                            offset: args?.offset || 0,
                            dateFrom: args?.dateFrom || null,
                            dateTo: args?.dateTo || null,
                            sender: args?.sender || null,
                            unreadOnly: Boolean(args?.unreadOnly),
                            readOnly: Boolean(args?.readOnly),
                            flaggedOnly: Boolean(args?.flaggedOnly),
                            hasAttachments: typeof args?.hasAttachments === 'boolean' ? args.hasAttachments : undefined,
                            folders: args?.folders
                        });

                    case 'delete_emails':
                        return await this.deleteEmails(args.uids, args.folder);

                    case 'archive_emails':
                        return await this.archiveEmails(args.uids, args.folder);

                    case 'mark_as_read':
                        return await this.markAsRead(args.uids, args.folder);

                    case 'mark_as_unread':
                        return await this.markAsUnread(args.uids, args.folder);

                    case 'flag_emails':
                        return await this.flagEmails(args.uids, args.folder);

                    case 'unflag_emails':
                        return await this.unflagEmails(args.uids, args.folder);

                    case 'move_emails':
                        return await this.moveEmails(args.uids, args.folderName, args.sourceFolder);

                    case 'list_folders':
                        return await this.listFolders();

                    case 'create_folder':
                        return await this.createFolder(args?.folderName);

                    case 'create_draft':
                        return await this.createDraft(args);

                    case 'reply_email':
                        if (process.env.ENABLE_SMTP_TOOLS !== 'true') {
                            throw new Error('reply_email is disabled (set ENABLE_SMTP_TOOLS=true to enable SMTP sending, or use create_draft)');
                        }
                        return await this.replyEmail(args);

                    case 'send_email':
                        if (process.env.ENABLE_SMTP_TOOLS !== 'true') {
                            throw new Error('send_email is disabled (set ENABLE_SMTP_TOOLS=true to enable SMTP sending, or use create_draft)');
                        }
                        return await this.sendEmail(args);

                    default:
                        throw new Error(`Unknown tool: ${name}`);
                }
            } catch (error) {
                return {
                    content: [
                        {
                            type: 'text',
                            text: `Error: ${error.message}`
                        }
                    ]
                };
            }
        });
    }

    /**
     * Create IMAP connection using app-specific password (like the working test script)
     */
    async createImapConnection() {
        return new Promise((resolve, reject) => {
            if (!process.env.YAHOO_EMAIL || !process.env.YAHOO_APP_PASSWORD) {
                const error = new Error('YAHOO_EMAIL or YAHOO_APP_PASSWORD environment variables are not set');
                console.error('[IMAP] Configuration error:', error.message);
                reject(error);
                return;
            }

            const imap = new Imap({
                user: process.env.YAHOO_EMAIL,
                password: process.env.YAHOO_APP_PASSWORD,
                host: 'imap.mail.yahoo.com',
                port: 993,
                tls: true,
                authTimeout: 30000,
                connTimeout: 30000,
                tlsOptions: {
                    rejectUnauthorized: true,
                    servername: 'imap.mail.yahoo.com',
                    minVersion: 'TLSv1.2'
                }
            });

            // Add connection timeout handler (35 seconds)
            const connectionTimeout = setTimeout(() => {
                console.error('[IMAP] Connection timeout after 35 seconds');
                imap.end();
                reject(new Error('Connection timed out. Service may have been sleeping (Render spindown). Please try again.'));
            }, 35000);

            const onReady = () => {
                clearTimeout(connectionTimeout);
                imap.removeListener('error', onInitialError);
                resolve(imap);
            };

            const onInitialError = (err) => {
                clearTimeout(connectionTimeout);
                imap.removeListener('ready', onReady);
                console.error('[IMAP] Connection error:', err.message);

                // Provide enhanced error messages based on error type
                let errorMessage = err.message;

                // Yahoo LOGIN rate limit errors
                if (/rate\s*limit/i.test(err.message)) {
                    errorMessage = `Yahoo IMAP rate limit hit: ${err.message}. Wait a moment and retry; batch operations (multiple UIDs per call) avoid repeated logins.`;
                }
                // Authentication errors
                else if (err.message.includes('Invalid credentials') ||
                    err.message.includes('authentication failed') ||
                    err.message.includes('AUTHENTICATIONFAILED')) {
                    errorMessage = `Authentication failed: ${err.message}. Please check Yahoo Mail app password. Regenerate at https://login.yahoo.com/account/security`;
                }
                // Network/connection errors
                else if (err.message.includes('ENOTFOUND') ||
                         err.message.includes('ECONNREFUSED') ||
                         err.message.includes('ETIMEDOUT') ||
                         err.message.includes('getaddrinfo')) {
                    errorMessage = `Cannot connect to Yahoo Mail servers: ${err.message}. Check internet connection.`;
                }
                // Timeout errors
                else if (err.message.includes('Timed out') ||
                         err.message.includes('timeout')) {
                    errorMessage = `Connection timed out: ${err.message}. Service may have been sleeping (Render spindown). Please try again.`;
                }

                reject(new Error(errorMessage));
            };

            imap.once('ready', onReady);
            imap.once('error', onInitialError);

            imap.connect();
        });
    }

    /**
     * Check whether an IMAP connection object supports event-based reuse and is currently authenticated.
     */
    isImapConnectionReusable(conn) {
        return Boolean(conn && typeof conn.on === 'function' && conn.state === 'authenticated');
    }

    /**
     * Detect transient socket/connection errors where discarding and reconnecting is appropriate.
     */
    isImapConnectionError(err) {
        const msg = String(err?.message || '').toLowerCase();
        return (
            msg.includes('not authenticated') ||
            msg.includes('connection ended') ||
            msg.includes('connection closed') ||
            msg.includes('socket') ||
            msg.includes('econnreset') ||
            msg.includes('epipe') ||
            msg.includes('etimedout') ||
            msg.includes('timed out') ||
            msg.includes('broken pipe') ||
            msg.includes('unexpectedly closed') ||
            msg.includes('bye')
        );
    }

    /**
     * Close and clear any cached reusable IMAP connection.
     */
    closeImapConnection() {
        if (this._imapIdleTimer) {
            clearTimeout(this._imapIdleTimer);
            this._imapIdleTimer = null;
        }
        const conn = this._imapConn;
        this._imapConn = null;
        this._imapConnFactory = null;
        if (conn) {
            try {
                conn.end();
            } catch {
                // Ignore errors while closing stale socket
            }
        }
    }

    /**
     * Schedule automatic closure of an idle pooled IMAP connection so sockets don't linger.
     */
    scheduleImapIdleClose() {
        if (this._imapIdleTimer) {
            clearTimeout(this._imapIdleTimer);
            this._imapIdleTimer = null;
        }
        if (this._imapConn && this._imapIdleTimeoutMs > 0) {
            this._imapIdleTimer = setTimeout(() => {
                this._imapIdleTimer = null;
                this.closeImapConnection();
            }, this._imapIdleTimeoutMs);
            if (typeof this._imapIdleTimer.unref === 'function') {
                this._imapIdleTimer.unref();
            }
        }
    }

    /**
     * Attach lifecycle listeners to a newly created reusable IMAP connection.
     */
    _trackReusableImapConnection(conn, factory) {
        this._imapConn = conn;
        this._imapConnFactory = factory;
        const invalidate = () => {
            if (this._imapConn === conn) {
                this._imapConn = null;
                this._imapConnFactory = null;
                if (this._imapIdleTimer) {
                    clearTimeout(this._imapIdleTimer);
                    this._imapIdleTimer = null;
                }
            }
        };
        conn.once('end', invalidate);
        conn.once('close', invalidate);
        conn.once('error', (err) => {
            console.error('[IMAP] Pooled connection error:', err?.message || err);
            invalidate();
        });
    }

    /**
     * Execute an IMAP operation through a FIFO mutex queue while reusing a single authenticated
     * IMAP connection across consecutive/concurrent tool calls. Prevents Yahoo's
     * "LOGIN Rate limit hit." error when tools are invoked in parallel.
     */
    async withImap(operation) {
        const execute = async () => {
            if (this._imapIdleTimer) {
                clearTimeout(this._imapIdleTimer);
                this._imapIdleTimer = null;
            }

            // Invalidate cached connection if createImapConnection was replaced (e.g. in tests)
            if (this._imapConn && this._imapConnFactory !== this.createImapConnection) {
                this.closeImapConnection();
            }

            let reused = false;
            let imap = null;

            if (this.isImapConnectionReusable(this._imapConn)) {
                imap = this._imapConn;
                reused = true;
            } else {
                this.closeImapConnection();
                const factory = this.createImapConnection;
                imap = await this.createImapConnection();
                if (this.isImapConnectionReusable(imap)) {
                    this._trackReusableImapConnection(imap, factory);
                }
            }

            try {
                const result = await operation(imap);
                if (this.isImapConnectionReusable(imap)) {
                    this.scheduleImapIdleClose();
                } else {
                    try { imap.end?.(); } catch {}
                    if (this._imapConn === imap) {
                        this._imapConn = null;
                        this._imapConnFactory = null;
                    }
                }
                return result;
            } catch (err) {
                const isConnErr = this.isImapConnectionError(err) || !this.isImapConnectionReusable(imap);
                if (isConnErr) {
                    if (this._imapConn === imap) {
                        this.closeImapConnection();
                    } else {
                        try { imap.end?.(); } catch {}
                    }
                } else {
                    this.scheduleImapIdleClose();
                }

                // If a reused pooled connection went stale, transparently reconnect and retry once
                if (reused && isConnErr) {
                    const factory = this.createImapConnection;
                    const freshImap = await this.createImapConnection();
                    if (this.isImapConnectionReusable(freshImap)) {
                        this._trackReusableImapConnection(freshImap, factory);
                    }
                    try {
                        const retryResult = await operation(freshImap);
                        if (this.isImapConnectionReusable(freshImap)) {
                            this.scheduleImapIdleClose();
                        } else {
                            try { freshImap.end?.(); } catch {}
                            if (this._imapConn === freshImap) {
                                this._imapConn = null;
                                this._imapConnFactory = null;
                            }
                        }
                        return retryResult;
                    } catch (retryErr) {
                        if (this._imapConn === freshImap && (this.isImapConnectionError(retryErr) || !this.isImapConnectionReusable(freshImap))) {
                            this.closeImapConnection();
                        } else if (!this.isImapConnectionReusable(freshImap)) {
                            try { freshImap.end?.(); } catch {}
                        } else {
                            this.scheduleImapIdleClose();
                        }
                        throw retryErr;
                    }
                }

                throw err;
            }
        };

        const next = this._imapQueue.then(execute, execute);
        // Ensure a failure in one queued operation never poisons subsequent queued operations
        this._imapQueue = next.catch(() => {});
        return next;
    }

    /**
     * List recent emails with enriched metadata
     */
    async listEmails(count = 10, folder = 'INBOX', offset = 0) {
        // Validate count parameter
        if (count < 1) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count must be at least 1'
                }]
            };
        }

        if (count > 50) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count cannot exceed 50 (use search or filters for larger results)'
                }]
            };
        }

        // Validate offset
        if (offset < 0) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: offset must be non-negative'
                }]
            };
        }

        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err, box) => {
                if (err) {
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const total = box.messages.total;

                if (total === 0) {
                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: [],
                                totalCount: 0,
                                offset: 0,
                                folder
                            })
                        }]
                    });
                    return;
                }

                // Calculate range with offset
                // If total=100, offset=10, count=10: fetch messages 81-90 (reversed for newest first)
                const startSeq = Math.max(1, total - offset - count + 1);
                const endSeq = Math.max(1, total - offset);

                if (startSeq > endSeq) {
                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: [],
                                totalCount: total,
                                offset,
                                folder,
                                message: 'Offset exceeds available messages'
                            })
                        }]
                    });
                    return;
                }

                // Fetch with struct and size (RFC822.SIZE) for attachments and accurate byte counts
                const fetch = imap.seq.fetch(`${startSeq}:${endSeq}`, {
                    bodies: 'HEADER.FIELDS (FROM TO SUBJECT DATE)',
                    struct: true,
                    size: true
                });

                const emails = [];

                fetch.on('message', (msg, seqno) => {
                    const headerChunks = [];
                    let attrs = null;

                    msg.on('body', (stream) => {
                        stream.on('data', (chunk) => {
                            headerChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                        });
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });

                    msg.once('end', () => {
                        const header = Buffer.concat(headerChunks).toString('utf8');
                        const parsed = Imap.parseHeader(header);

                        emails.push({
                            _seqno: seqno,
                            uid: attrs?.uid,
                            from: parsed.from?.[0] || 'Unknown',
                            subject: parsed.subject?.[0] || 'No Subject',
                            date: parsed.date?.[0] || 'Unknown Date',
                            size: attrs?.size || 0,
                            flags: attrs?.flags || [],
                            hasAttachments: this.hasAttachments(attrs?.struct)
                        });
                    });
                });

                fetch.once('error', (err) => {
                    reject(err);
                });

                fetch.once('end', () => {
                    // Sort by sequence number (newest first) and omit internal _seqno to save tokens
                    emails.sort((a, b) => b._seqno - a._seqno);
                    const compactEmails = emails.map(({ _seqno, ...item }) => item);

                    resolve({
                        content: [{
                            type: 'text',
                            text: JSON.stringify({
                                emails: compactEmails,
                                totalCount: total,
                                offset,
                                folder
                            })
                        }]
                    });
                });
            });
        }));
    }

    /**
     * Read specific emails by UIDs (supports batch reading)
     */
    async readEmail(uids, folder = 'INBOX', options = {}) {
        // Support both single number and array for backward compatibility
        if (!Array.isArray(uids)) {
            uids = [uids];
        }

        return this.readEmails(uids, folder, options);
    }

    /**
     * Internal helper: build IMAP search criteria from search options.
     */
    _buildSearchCriteria(query, options = {}) {
        const {
            body = null,
            dateFrom = null,
            dateTo = null,
            sender = null,
            unreadOnly = false,
            readOnly = false,
            flaggedOnly = false
        } = options;

        const criteria = [];

        if (query && query.trim().length > 0) {
            criteria.push([
                'OR',
                ['HEADER', 'SUBJECT', query],
                ['HEADER', 'FROM', query]
            ]);
        }

        if (body && body.trim().length > 0) {
            criteria.push(['TEXT', body.trim()]);
        }

        if (sender && sender.trim().length > 0) {
            criteria.push(['HEADER', 'FROM', sender]);
        }

        if (dateFrom) {
            const fromDate = new Date(dateFrom);
            if (isNaN(fromDate.getTime())) {
                throw new Error(`Invalid dateFrom format: ${dateFrom}. Use ISO 8601 format.`);
            }
            criteria.push(['SINCE', fromDate]);
        }

        if (dateTo) {
            const toDate = new Date(dateTo);
            if (isNaN(toDate.getTime())) {
                throw new Error(`Invalid dateTo format: ${dateTo}. Use ISO 8601 format.`);
            }
            criteria.push(['BEFORE', toDate]);
        }

        if (unreadOnly) {
            criteria.push('UNSEEN');
        } else if (readOnly) {
            criteria.push('SEEN');
        }

        if (flaggedOnly) {
            criteria.push('FLAGGED');
        }

        if (criteria.length === 0) {
            criteria.push('ALL');
        }

        return criteria;
    }

    /**
     * Internal helper: execute a search in a single folder over an already-open IMAP connection.
     */
    async _searchFolderOnImap(imap, query, options = {}) {
        const {
            count = 10,
            offset = 0,
            hasAttachments = undefined,
            folder = 'INBOX'
        } = options;

        const criteria = this._buildSearchCriteria(query, options);
        const filterByAttachment = typeof hasAttachments === 'boolean';

        return new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) {
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                // CRITICAL: imap.search() returns UIDs by default (NOT sequence numbers)
                imap.search(criteria, (searchErr, results) => {
                    if (searchErr) {
                        reject(searchErr);
                        return;
                    }

                    if (!results || results.length === 0) {
                        resolve({ emails: [], totalMatches: 0 });
                        return;
                    }

                    // When filtering by hasAttachments (which requires BODYSTRUCTURE), scan a wider
                    // recent window so pagination still yields up to `count` matching emails.
                    let uidsToFetch;
                    if (filterByAttachment) {
                        const scanCap = Math.min(results.length, Math.max((offset + count) * 5, 100), 200);
                        uidsToFetch = results.slice(Math.max(0, results.length - scanCap));
                    } else {
                        const endIdx = Math.max(0, results.length - offset);
                        const startIdx = Math.max(0, endIdx - count);
                        uidsToFetch = results.slice(startIdx, endIdx);
                    }

                    if (uidsToFetch.length === 0) {
                        resolve({
                            emails: [],
                            totalMatches: results.length,
                            message: 'Offset exceeds available matches'
                        });
                        return;
                    }

                    const fetch = imap.fetch([...uidsToFetch], {
                        bodies: 'HEADER.FIELDS (FROM TO SUBJECT DATE)',
                        struct: true,
                        size: true
                    });

                    const emails = [];

                    fetch.on('message', (msg) => {
                        const headerChunks = [];
                        let attrs = null;

                        msg.on('body', (stream) => {
                            stream.on('data', (chunk) => {
                                headerChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                            });
                        });

                        msg.once('attributes', (attributes) => {
                            attrs = attributes;
                        });

                        msg.once('end', () => {
                            const header = Buffer.concat(headerChunks).toString('utf8');
                            const parsed = Imap.parseHeader(header);
                            emails.push({
                                uid: attrs?.uid,
                                from: parsed.from?.[0] || 'Unknown',
                                subject: parsed.subject?.[0] || 'No Subject',
                                date: parsed.date?.[0] || 'Unknown Date',
                                size: attrs?.size || 0,
                                flags: attrs?.flags || [],
                                hasAttachments: this.hasAttachments(attrs?.struct)
                            });
                        });
                    });

                    fetch.once('error', (fetchErr) => {
                        reject(fetchErr);
                    });

                    fetch.once('end', () => {
                        // Sort by UID (newest first)
                        emails.sort((a, b) => b.uid - a.uid);

                        if (filterByAttachment) {
                            const filtered = emails.filter(e => e.hasAttachments === hasAttachments);
                            const paged = filtered.slice(offset, offset + count);
                            resolve({
                                emails: paged,
                                totalMatches: filtered.length
                            });
                            return;
                        }

                        resolve({
                            emails,
                            totalMatches: results.length
                        });
                    });
                });
            });
        });
    }

    /**
     * Search emails with advanced filters (subject/sender, body text, dates, unread/read/flagged/attachments, pagination)
     */
    async searchEmails(query, options = {}) {
        const {
            count = 10,
            offset = 0,
            folder = 'INBOX'
        } = options;

        // Validate query parameter (allow empty for date/body/flag-only searches)
        if (query === undefined || query === null) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: query is required (use empty string "" for searches without text criteria)'
                }]
            };
        }

        // Validate count parameter
        if (count < 1 || count > 50) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count must be between 1 and 50'
                }]
            };
        }

        if (offset < 0) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: offset must be non-negative'
                }]
            };
        }

        return this.withImap(async (imap) => {
            const result = await this._searchFolderOnImap(imap, query, {
                ...options,
                count,
                offset,
                folder
            });
            const payload = {
                emails: result.emails,
                totalMatches: result.totalMatches,
                offset,
                folder
            };
            if (result.message) payload.message = result.message;

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify(payload)
                }]
            };
        });
    }

    /**
     * Search emails across multiple folders in a single IMAP session, tagging each result with its folder.
     */
    async searchAllFolders(query, options = {}) {
        const {
            count = 10,
            offset = 0,
            folders = ['INBOX', 'Archive', 'Sent']
        } = options;

        if (query === undefined || query === null) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: query is required (use empty string "" for searches without text criteria)'
                }]
            };
        }

        if (count < 1 || count > 50) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: count must be between 1 and 50'
                }]
            };
        }

        if (offset < 0) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: offset must be non-negative'
                }]
            };
        }

        const folderList = Array.isArray(folders) && folders.length > 0
            ? [...new Set(folders.map(f => String(f || '').trim()).filter(Boolean))]
            : ['INBOX', 'Archive', 'Sent'];

        return this.withImap(async (imap) => {
            const combined = [];
            let totalMatches = 0;
            const foldersSearched = [];
            const skippedFolders = [];
            const perFolderLimit = Math.min(offset + count, 50);

            for (const targetFolder of folderList) {
                try {
                    const res = await this._searchFolderOnImap(imap, query, {
                        ...options,
                        count: perFolderLimit,
                        offset: 0,
                        folder: targetFolder
                    });
                    foldersSearched.push(targetFolder);
                    totalMatches += res.totalMatches;
                    for (const email of res.emails) {
                        combined.push({
                            ...email,
                            folder: targetFolder
                        });
                    }
                } catch (folderErr) {
                    skippedFolders.push({ folder: targetFolder, reason: folderErr.message });
                }
            }

            // Sort newest first by parsed Date timestamp, falling back to UID descending
            combined.sort((a, b) => {
                const ta = Date.parse(a.date || '') || 0;
                const tb = Date.parse(b.date || '') || 0;
                if (tb !== ta) return tb - ta;
                return (b.uid || 0) - (a.uid || 0);
            });

            const paged = combined.slice(offset, offset + count);

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        emails: paged,
                        totalMatches,
                        offset,
                        foldersSearched,
                        ...(skippedFolders.length > 0 ? { skippedFolders } : {})
                    })
                }]
            };
        });
    }

    /**
     * Helper method for batch email modification operations using UIDs.
     * Always passes UID arrays (never comma-joined strings, which node-imap's validateUIDList
     * silently truncates via parseInt to the first UID). Runs inside a single serialized IMAP
     * session, chunks large batches, falls back to sequential per-UID execution on errors,
     * and optionally verifies that moved/deleted UIDs actually left the source folder.
     */
    async modifyEmails(uids, operation, operationName, folder = 'INBOX', options = {}) {
        // Validate input
        const validationError = this.validateUIDs(uids);
        if (validationError) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: ${validationError}`
                }]
            };
        }

        const uniqueUids = [...new Set(uids)];
        const verifyRemoved = Boolean(options.verifyRemoved);
        const batchSize = Number.isInteger(options.batchSize) && options.batchSize > 0
            ? options.batchSize
            : 50;

        const searchExistingUids = async (imap, candidateUids) => {
            if (typeof imap.search !== 'function' || candidateUids.length === 0) {
                return null;
            }
            return new Promise((resolve) => {
                imap.search([['UID', ...candidateUids]], (searchErr, results) => {
                    if (searchErr) {
                        console.error(`[IMAP] UID existence check failed in "${folder}":`, searchErr.message);
                        resolve(null);
                        return;
                    }
                    const foundSet = new Set(
                        (results || [])
                            .map(u => Number(u))
                            .filter(n => Number.isInteger(n) && n > 0)
                    );
                    resolve(foundSet);
                });
            });
        };

        const runOperation = (imap, sourceUids) => new Promise((resolve, reject) => {
            // Pass a fresh array of integer UIDs so node-imap's validateUIDList validates every UID
            operation(imap, [...sourceUids], (opErr) => {
                if (opErr) reject(opErr);
                else resolve();
            });
        });

        return this.withImap(async (imap) => {
            await new Promise((resolve, reject) => {
                imap.openBox(folder, false, (err) => {  // false = read-write mode
                    if (err) reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    else resolve();
                });
            });

            // Pre-check which requested UIDs actually exist in the source folder so we never
            // falsely report non-existent UIDs as succeeded (IMAP UID MOVE/STORE ignores missing UIDs).
            let targetUids = uniqueUids;
            const missingUids = [];
            const existingBefore = await searchExistingUids(imap, uniqueUids);
            if (existingBefore !== null) {
                targetUids = [];
                for (const uid of uniqueUids) {
                    if (existingBefore.has(uid)) targetUids.push(uid);
                    else missingUids.push(uid);
                }
                if (targetUids.length === 0) {
                    throw new Error(`Failed to ${operationName} ${uniqueUids.length} email(s). UIDs may not exist in "${folder}": ${uniqueUids.join(', ')}`);
                }
            }

            const batchSucceededUids = [];
            const failedUids = [];

            // Execute in chunks over the single open mailbox session
            for (let i = 0; i < targetUids.length; i += batchSize) {
                const chunk = targetUids.slice(i, i + batchSize);
                try {
                    await runOperation(imap, chunk);
                    batchSucceededUids.push(...chunk);
                } catch (batchErr) {
                    if (chunk.length === 1) {
                        console.error(`[UID ${chunk[0]}] Failed to ${operationName}:`, batchErr.message);
                        failedUids.push(chunk[0]);
                        continue;
                    }

                    // Fallback: process each UID in this chunk individually to report partial success/failure
                    for (const uid of chunk) {
                        try {
                            await runOperation(imap, [uid]);
                            batchSucceededUids.push(uid);
                        } catch (singleErr) {
                            console.error(`[UID ${uid}] Failed to ${operationName}:`, singleErr.message);
                            failedUids.push(uid);
                        }
                    }
                }
            }

            let successfulUids = batchSucceededUids;

            // For move/delete/archive to a different folder, verify all moved UIDs actually left
            // the source folder. If the server silently skipped any UIDs in a multi-UID move,
            // retry those remaining UIDs sequentially inside the same open mailbox and re-verify.
            if (verifyRemoved && batchSucceededUids.length > 0) {
                const stillPresent = await searchExistingUids(imap, batchSucceededUids);
                if (stillPresent !== null && stillPresent.size > 0) {
                    const remaining = batchSucceededUids.filter(u => stillPresent.has(u));
                    const verifiedMoved = batchSucceededUids.filter(u => !stillPresent.has(u));
                    const retryCandidates = [];

                    for (const uid of remaining) {
                        try {
                            await runOperation(imap, [uid]);
                            retryCandidates.push(uid);
                        } catch (retryErr) {
                            console.error(`[UID ${uid}] Sequential retry failed to ${operationName}:`, retryErr.message);
                            failedUids.push(uid);
                        }
                    }

                    if (retryCandidates.length > 0) {
                        const afterRetryPresent = await searchExistingUids(imap, retryCandidates);
                        if (afterRetryPresent !== null) {
                            for (const uid of retryCandidates) {
                                if (afterRetryPresent.has(uid)) {
                                    failedUids.push(uid);
                                } else {
                                    verifiedMoved.push(uid);
                                }
                            }
                        } else {
                            verifiedMoved.push(...retryCandidates);
                        }
                    }

                    successfulUids = verifiedMoved;
                }
            }

            const allFailedUids = [...missingUids, ...failedUids];

            if (successfulUids.length === 0) {
                throw new Error(`Failed to ${operationName} ${allFailedUids.length} email(s). UIDs may not exist: ${allFailedUids.join(', ')}`);
            }

            const message = allFailedUids.length > 0
                ? `Successfully ${operationName} ${successfulUids.length} of ${uniqueUids.length} email(s). ` +
                  `Successful: ${successfulUids.join(', ')}. Failed: ${allFailedUids.join(', ')}`
                : `Successfully ${operationName} ${successfulUids.length} email(s) with UIDs: ${successfulUids.join(', ')}`;

            return {
                content: [{
                    type: 'text',
                    text: message
                }]
            };
        });
    }

    /**
     * Helper method for reading multiple emails using UIDs.
     * Uses BODYSTRUCTURE to selectively fetch only headers + text/HTML parts for emails with large
     * attachments (avoiding pulling multi-MB attachments into RAM), and falls back to full RFC822
     * parsing via simpleParser for smaller emails or nested message/rfc822 parts.
     */
    async readEmails(uids, folder = 'INBOX', options = {}) {
        // Validate input
        const validationError = this.validateUIDs(uids);
        if (validationError) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: ${validationError}`
                }]
            };
        }

        const requestedMax = options.maxBodyChars;
        const maxBodyChars = Number.isFinite(requestedMax) && requestedMax > 0
            ? Math.min(requestedMax, MAX_BODY_CHARS_CAP)
            : DEFAULT_MAX_BODY_CHARS;
        const preferHtml = Boolean(options.preferHtml);
        const includeLinks = Boolean(options.includeLinks);
        const includeHtml = Boolean(options.includeHtml);
        const includeHeaders = Boolean(options.includeHeaders);

        return this.withImap(async (imap) => {
            await new Promise((resolve, reject) => {
                imap.openBox(folder, true, (err) => {
                    if (err) reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    else resolve();
                });
            });

            // Phase 1: Lightweight BODYSTRUCTURE + size inspection
            const metaEntries = await new Promise((resolve, reject) => {
                const entries = [];
                const fetch = imap.fetch([...uids], {
                    struct: true,
                    size: true
                });

                fetch.on('message', (msg, seqno) => {
                    let attrs = null;
                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });
                    msg.once('end', () => {
                        entries.push({
                            uid: attrs?.uid ?? seqno,
                            seqno,
                            attrs,
                            info: inspectBodyStructure(attrs?.struct)
                        });
                    });
                });

                fetch.once('error', (fetchErr) => {
                    reject(new Error(`IMAP fetch failed for UID(s) ${uids.join(', ')} in folder "${folder}": ${fetchErr.message}`));
                });

                fetch.once('end', () => resolve(entries));
            });

            const foundUIDs = new Set(metaEntries.map(e => e.uid));
            const emails = [];
            const parseErrors = [];

            const selectiveItems = [];
            const fullUids = [];

            for (const entry of metaEntries) {
                const { info } = entry;
                if (
                    info.totalAttachmentBytes >= LARGE_ATTACHMENT_THRESHOLD_BYTES &&
                    !info.hasNestedRfc822 &&
                    info.textParts.length > 0
                ) {
                    selectiveItems.push(entry);
                } else {
                    fullUids.push(entry.uid);
                }
            }

            // Phase 2a: Selective header + text/HTML part fetch for emails with large attachments
            for (const item of selectiveItems) {
                try {
                    const partIds = item.info.textParts.map(p => p.partId);
                    const bodiesToFetch = ['HEADER', ...partIds];

                    const partBuffers = await new Promise((resolve, reject) => {
                        const buffers = new Map();
                        const streamPromises = [];
                        const fetch = imap.fetch([item.uid], {
                            bodies: bodiesToFetch,
                            size: true
                        });

                        fetch.on('message', (msg) => {
                            msg.on('body', (stream, info) => {
                                const key = String(info?.which || '');
                                const chunks = [];
                                const p = new Promise((resS, rejS) => {
                                    stream.on('data', (chunk) => {
                                        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                                    });
                                    stream.once('end', () => {
                                        buffers.set(key, Buffer.concat(chunks));
                                        resS();
                                    });
                                    stream.once('error', rejS);
                                });
                                streamPromises.push(p);
                            });
                        });

                        fetch.once('error', reject);
                        fetch.once('end', async () => {
                            try {
                                await Promise.all(streamPromises);
                                resolve(buffers);
                            } catch (e) {
                                reject(e);
                            }
                        });
                    });

                    const headerBuf = partBuffers.get('HEADER') || Buffer.alloc(0);
                    const parsedHeaders = Imap.parseHeader(headerBuf.toString('utf8'));

                    const plainParts = [];
                    const htmlParts = [];
                    for (const tp of item.info.textParts) {
                        const buf = partBuffers.get(tp.partId);
                        if (!buf || buf.length === 0) continue;
                        const decoded = decodeMimePartBuffer(buf, tp.encoding, tp.charset).trim();
                        if (!decoded) continue;
                        if (tp.subtype === 'plain') plainParts.push(decoded);
                        else if (tp.subtype === 'html') htmlParts.push(decoded);
                    }

                    const joinedPlain = plainParts.join('\n\n');
                    const joinedHtml = htmlParts.join('\n\n');
                    let bodyText = selectEmailBody(
                        joinedPlain,
                        joinedHtml,
                        { preferHtml }
                    );
                    if (!bodyText) {
                        bodyText = 'No content available';
                    }

                    let truncated = false;
                    const originalLength = bodyText.length;
                    if (Number.isFinite(maxBodyChars) && maxBodyChars > 0 && bodyText.length > maxBodyChars) {
                        truncated = true;
                        bodyText = `${bodyText.slice(0, maxBodyChars)}\n\n[Truncated: showing ${maxBodyChars.toLocaleString('en-US')} of ${originalLength.toLocaleString('en-US')} characters. Full body exceeded the ${maxBodyChars.toLocaleString('en-US')}-character limit.]`;
                    }

                    const emailEntry = {
                        uid: item.uid,
                        sequenceNumber: item.seqno,
                        from: parsedHeaders.from?.[0] || 'Unknown',
                        to: parsedHeaders.to?.[0] || 'Unknown',
                        subject: parsedHeaders.subject?.[0] || 'No Subject',
                        date: parsedHeaders.date?.[0] || 'Unknown Date',
                        size: item.attrs?.size || 0,
                        flags: item.attrs?.flags || [],
                        hasAttachments: item.info.attachments.length > 0,
                        attachments: item.info.attachments.map(a => ({
                            partId: a.partId,
                            filename: a.filename,
                            contentType: a.contentType,
                            size: a.size,
                            contentDisposition: a.disposition || 'attachment',
                            contentId: null
                        })),
                        content: bodyText,
                        truncated
                    };

                    if (includeLinks) {
                        emailEntry.links = extractLinksFromEmail(joinedHtml, joinedPlain);
                    }
                    if (includeHtml) {
                        const trimmedHtml = joinedHtml.trim();
                        if (!trimmedHtml) {
                            emailEntry.html = null;
                        } else if (Number.isFinite(maxBodyChars) && maxBodyChars > 0 && trimmedHtml.length > maxBodyChars) {
                            emailEntry.html = `${trimmedHtml.slice(0, maxBodyChars)}\n<!-- [Truncated: showing ${maxBodyChars.toLocaleString('en-US')} of ${trimmedHtml.length.toLocaleString('en-US')} HTML characters] -->`;
                        } else {
                            emailEntry.html = trimmedHtml;
                        }
                    }
                    if (includeHeaders) {
                        emailEntry.headers = {
                            authenticationResults: parseAuthenticationResults(parsedHeaders['authentication-results']),
                            returnPath: parsedHeaders['return-path']?.[0] || null,
                            messageId: parsedHeaders['message-id']?.[0] || null,
                            inReplyTo: parsedHeaders['in-reply-to']?.[0] || null,
                            references: extractMessageIdList(parsedHeaders.references)
                        };
                    }

                    emails.push(emailEntry);
                } catch (selErr) {
                    console.error(`[readEmails] Selective fetch error on UID ${item.uid}:`, selErr);
                    parseErrors.push({
                        uid: item.uid,
                        reason: selErr?.message || String(selErr)
                    });
                }
            }

            // Phase 2b: Full RFC822 fetch + simpleParser for smaller emails / nested message/rfc822
            if (fullUids.length > 0) {
                await new Promise((resolve, reject) => {
                    const fetch = imap.fetch([...fullUids], {
                        bodies: '',
                        struct: true,
                        size: true
                    });

                    const messagePromises = [];

                    fetch.on('message', (msg, seqno) => {
                        const chunks = [];
                        let attrs = null;
                        let bodyStreamEnded = Promise.resolve();

                        msg.on('body', (stream) => {
                            bodyStreamEnded = new Promise((resStream, rejStream) => {
                                stream.on('data', (chunk) => {
                                    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                                });
                                stream.once('end', resStream);
                                stream.once('error', rejStream);
                            });
                        });

                        msg.once('attributes', (attributes) => {
                            attrs = attributes;
                            if (attributes && attributes.uid !== undefined) {
                                foundUIDs.add(attributes.uid);
                            }
                        });

                        const msgPromise = new Promise((resolveMsg) => {
                            msg.once('end', async () => {
                                const uidLabel = attrs?.uid ?? `seq#${seqno}`;
                                try {
                                    await bodyStreamEnded;
                                    const rawBuffer = Buffer.concat(chunks);

                                    if (DEBUG_IMAP) {
                                        console.error(`[IMAP DEBUG] UID ${uidLabel} (Seq #${seqno}) rawBytes=${rawBuffer.length} size=${attrs?.size ?? 'unknown'} flags=${JSON.stringify(attrs?.flags || [])}`);
                                        console.error(`[IMAP DEBUG] UID ${uidLabel} BODYSTRUCTURE:`, JSON.stringify(attrs?.struct || null));
                                    }

                                    const parsed = await parseEmailContent(rawBuffer, {
                                        struct: attrs?.struct || null,
                                        maxBodyChars,
                                        preferHtml,
                                        includeLinks,
                                        includeHtml,
                                        includeHeaders
                                    });

                                    const emailEntry = {
                                        uid: attrs?.uid ?? seqno,
                                        sequenceNumber: seqno,
                                        from: parsed.from,
                                        to: parsed.to,
                                        subject: parsed.subject,
                                        date: parsed.date,
                                        size: attrs?.size || rawBuffer.length,
                                        flags: attrs?.flags || [],
                                        hasAttachments: parsed.hasAttachments || this.hasAttachments(attrs?.struct),
                                        attachments: parsed.attachments.map(({ content, ...meta }) => meta),
                                        content: parsed.content,
                                        truncated: parsed.truncated
                                    };
                                    if (parsed.links !== undefined) emailEntry.links = parsed.links;
                                    if (parsed.html !== undefined) emailEntry.html = parsed.html;
                                    if (parsed.headers !== undefined) emailEntry.headers = parsed.headers;

                                    emails.push(emailEntry);
                                } catch (parseErr) {
                                    console.error(`[readEmails] Error parsing UID ${uidLabel} in "${folder}":`, parseErr);
                                    console.error(`[readEmails] UID ${uidLabel} attrs:`, JSON.stringify({
                                        uid: attrs?.uid,
                                        size: attrs?.size,
                                        flags: attrs?.flags,
                                        struct: attrs?.struct
                                    }));
                                    parseErrors.push({
                                        uid: uidLabel,
                                        reason: parseErr?.message || String(parseErr)
                                    });
                                } finally {
                                    resolveMsg();
                                }
                            });
                        });

                        messagePromises.push(msgPromise);
                    });

                    fetch.once('error', (fetchErr) => {
                        reject(new Error(`IMAP fetch failed for UID(s) ${fullUids.join(', ')} in folder "${folder}": ${fetchErr.message}`));
                    });

                    fetch.once('end', async () => {
                        await Promise.all(messagePromises);
                        resolve();
                    });
                });
            }

            const missingUIDs = uids.filter(uid => !foundUIDs.has(uid));

            if (emails.length === 0) {
                const details = [];
                if (missingUIDs.length > 0) {
                    details.push(`UID(s) not found in "${folder}": ${missingUIDs.join(', ')} (may have been deleted or moved)`);
                }
                if (parseErrors.length > 0) {
                    details.push(parseErrors.map(e => `UID ${e.uid}: ${e.reason}`).join('; '));
                }
                if (details.length === 0) {
                    details.push(`IMAP returned no message content for UID(s) ${uids.join(', ')} in "${folder}"`);
                }
                throw new Error(`Failed to read email(s): ${details.join(' | ')}`);
            }

            // Sort by UID for consistent output
            emails.sort((a, b) => a.uid - b.uid);

            const sections = emails.map(email => formatEmailOutput(email));

            if (parseErrors.length > 0) {
                for (const errItem of parseErrors) {
                    sections.push(`Error reading Email UID ${errItem.uid} in "${folder}": ${errItem.reason}`);
                }
            }

            if (missingUIDs.length > 0) {
                sections.push(`Error: UID(s) not found in "${folder}": ${missingUIDs.join(', ')} (may have been deleted or moved).`);
            }

            const emailContent = sections.join('\n\n' + '='.repeat(80) + '\n\n');

            return {
                content: [{
                    type: 'text',
                    text: emailContent
                }]
            };
        });
    }

    /**
     * Lightweight BODYSTRUCTURE-only lookup for attachment metadata without downloading the full email body.
     * Returns matching part metadata or null if not found in top-level BODYSTRUCTURE (e.g., nested message/rfc822).
     */
    async fetchAttachmentMetadataFromStruct({ uid, folder = 'INBOX', partId = null, filename = null }) {
        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) {
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const fetch = imap.fetch([uid], {
                    struct: true,
                    size: true
                });

                let found = false;
                let attrs = null;

                fetch.on('message', (msg) => {
                    found = true;
                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });
                });

                fetch.once('error', (fetchErr) => {
                    reject(new Error(`Failed to fetch UID ${uid} in "${folder}": ${fetchErr.message}`));
                });

                fetch.once('end', () => {
                    if (!found) {
                        reject(new Error(`Email with UID ${uid} not found in folder "${folder}"`));
                        return;
                    }

                    const parts = extractAttachmentParts(attrs?.struct);
                    let match = null;
                    if (partId) {
                        match = parts.find(p => String(p.partId) === String(partId));
                    }
                    if (!match && filename) {
                        const target = String(filename).toLowerCase();
                        match = parts.find(p => (p.filename || '').toLowerCase() === target);
                    }

                    resolve(match || null);
                });
            });
        }));
    }

    /**
     * Fetch and parse an email from IMAP and return the matching attachment buffer + metadata.
     * Shared by both the get_attachment MCP tool and GET /attachments/download.
     */
    async fetchAttachmentPayload({
        uid,
        folder = 'INBOX',
        partId = null,
        filename = null,
        maxSizeBytes = DEFAULT_MAX_ATTACHMENT_BYTES
    }) {
        const effectiveMaxBytes = Math.min(
            Number.isFinite(maxSizeBytes) && maxSizeBytes > 0 ? maxSizeBytes : DEFAULT_MAX_ATTACHMENT_BYTES,
            DEFAULT_MAX_ATTACHMENT_BYTES
        );

        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) {
                    reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    return;
                }

                const fetch = imap.fetch([uid], {
                    bodies: '',
                    struct: true,
                    size: true
                });

                let found = false;
                let messagePromise = null;

                fetch.on('message', (msg) => {
                    found = true;
                    const chunks = [];
                    let attrs = null;
                    let bodyStreamEnded = Promise.resolve();

                    msg.on('body', (stream) => {
                        bodyStreamEnded = new Promise((resStream, rejStream) => {
                            stream.on('data', (chunk) => {
                                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                            });
                            stream.once('end', resStream);
                            stream.once('error', rejStream);
                        });
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });

                    messagePromise = new Promise((resolveMsg, rejectMsg) => {
                        msg.once('end', async () => {
                            try {
                                await bodyStreamEnded;
                                const rawBuffer = Buffer.concat(chunks);
                                const parsed = await parseEmailContent(rawBuffer, {
                                    struct: attrs?.struct || null
                                });
                                resolveMsg(parsed);
                            } catch (parseErr) {
                                rejectMsg(new Error(`Failed to parse UID ${uid} in "${folder}": ${parseErr.message}`));
                            }
                        });
                    });
                });

                fetch.once('error', (fetchErr) => {
                    reject(new Error(`Failed to fetch UID ${uid} in "${folder}": ${fetchErr.message}`));
                });

                fetch.once('end', async () => {
                    try {
                        if (!found || !messagePromise) {
                            reject(new Error(`Email with UID ${uid} not found in folder "${folder}"`));
                            return;
                        }

                        const parsed = await messagePromise;
                        const attachments = parsed.attachments || [];

                        if (attachments.length === 0) {
                            reject(new Error(`Email UID ${uid} in "${folder}" has no downloadable attachments`));
                            return;
                        }

                        let match = null;
                        if (partId) {
                            match = attachments.find(a => String(a.partId) === String(partId));
                        }
                        if (!match && filename) {
                            const target = String(filename).toLowerCase();
                            match = attachments.find(a => (a.filename || '').toLowerCase() === target);
                        }

                        if (!match) {
                            const available = attachments
                                .map(a => `[Part ${a.partId}] ${a.filename} (${a.contentType}, ${a.size} bytes)`)
                                .join('; ');
                            reject(new Error(
                                `Attachment not found on UID ${uid} (requested partId=${partId || 'none'}, filename=${filename || 'none'}). ` +
                                `Available attachments: ${available}`
                            ));
                            return;
                        }

                        const contentBuf = match.content;
                        if (!Buffer.isBuffer(contentBuf)) {
                            reject(new Error(`Attachment "${match.filename}" on UID ${uid} had no binary payload`));
                            return;
                        }

                        if (contentBuf.length > effectiveMaxBytes) {
                            reject(new Error(
                                `Attachment "${match.filename}" on UID ${uid} is ${contentBuf.length} bytes, ` +
                                `which exceeds the ${effectiveMaxBytes}-byte limit`
                            ));
                            return;
                        }

                        resolve({
                            uid,
                            folder,
                            partId: match.partId,
                            filename: match.filename,
                            contentType: match.contentType,
                            size: contentBuf.length,
                            content: contentBuf
                        });
                    } catch (errFinal) {
                        reject(errFinal);
                    }
                });
            });
        }));
    }

    /**
     * Retrieve a specific attachment from an email by UID and partId or filename.
     * Minimizes LLM token usage by:
     * - Defaulting to compact extracted plain text for PDFs/text/HTML/JSON/CSV
     * - Returning metadata + short-lived HMAC-signed download URL for binaries or scanned PDFs (no raw base64 by default)
     * - Supporting mode="download_url" (BODYSTRUCTURE-only fast path, ~80 tokens)
     * - Strictly capping explicit mode="base64" at DEFAULT_MAX_INLINE_BASE64_BYTES (default 128 KB)
     */
    async getAttachment(args = {}, context = {}) {
        const {
            uid,
            folder = 'INBOX',
            partId = null,
            filename = null,
            mode = 'auto',
            maxTextChars = DEFAULT_MAX_ATTACHMENT_TEXT_CHARS,
            maxSizeBytes = null
        } = args;

        if (uid === undefined || uid === null || typeof uid !== 'number' || !Number.isFinite(uid)) {
            return {
                content: [{
                    type: 'text',
                    text: 'Error: uid must be a valid number'
                }]
            };
        }

        if (!partId && !filename) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: Must provide either partId or filename to retrieve an attachment for UID ${uid}`
                }]
            };
        }

        const validModes = new Set(['auto', 'text', 'download_url', 'base64']);
        if (!validModes.has(mode)) {
            return {
                content: [{
                    type: 'text',
                    text: `Error: Invalid mode "${mode}". Supported modes: auto, text, download_url, base64`
                }]
            };
        }

        const baseUrl = context.baseUrl || this.publicBaseUrl;
        const makeDownloadFields = (meta) => {
            const url = this.buildAttachmentDownloadUrl({
                uid,
                folder,
                partId: meta.partId,
                filename: meta.filename
            }, baseUrl);
            return url
                ? { downloadUrl: url, downloadExpiresInSeconds: DEFAULT_ATTACHMENT_URL_TTL_SECONDS }
                : {};
        };

        // Fast path: mode="download_url" checks BODYSTRUCTURE only without downloading the full email body
        if (mode === 'download_url') {
            const structMatch = await this.fetchAttachmentMetadataFromStruct({ uid, folder, partId, filename });
            let meta = structMatch;
            if (!meta) {
                const full = await this.fetchAttachmentPayload({ uid, folder, partId, filename });
                meta = {
                    partId: full.partId,
                    filename: full.filename,
                    contentType: full.contentType,
                    size: full.size
                };
            }

            const downloadFields = makeDownloadFields(meta);
            const payload = {
                uid,
                folder,
                partId: meta.partId,
                filename: meta.filename,
                contentType: meta.contentType,
                size: meta.size,
                ...downloadFields,
                ...(!downloadFields.downloadUrl
                    ? { note: 'Signed download URL unavailable (requires HTTP mode with OAUTH_CLIENT_SECRET and PUBLIC_BASE_URL).' }
                    : {})
            };

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify(payload)
                }]
            };
        }

        // Explicit raw base64 mode: strictly capped at DEFAULT_MAX_INLINE_BASE64_BYTES (default 128 KB)
        if (mode === 'base64') {
            const requestedLimit = Number.isFinite(maxSizeBytes) && maxSizeBytes > 0
                ? maxSizeBytes
                : DEFAULT_MAX_INLINE_BASE64_BYTES;
            const effectiveBase64Limit = Math.min(requestedLimit, DEFAULT_MAX_INLINE_BASE64_BYTES);

            const attachment = await this.fetchAttachmentPayload({
                uid,
                folder,
                partId,
                filename,
                maxSizeBytes: DEFAULT_MAX_ATTACHMENT_BYTES
            });

            if (attachment.size > effectiveBase64Limit) {
                throw new Error(
                    `Attachment "${attachment.filename}" on UID ${uid} is ${attachment.size} bytes, ` +
                    `which exceeds the ${effectiveBase64Limit}-byte limit for inline base64. ` +
                    `Use mode="auto" (for PDF/text extraction) or mode="download_url" to avoid token limit errors.`
                );
            }

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        uid,
                        folder,
                        partId: attachment.partId,
                        filename: attachment.filename,
                        contentType: attachment.contentType,
                        size: attachment.size,
                        encoding: 'base64',
                        contentBase64: attachment.content.toString('base64')
                    })
                }]
            };
        }

        // mode === 'auto' or mode === 'text'
        const attachment = await this.fetchAttachmentPayload({
            uid,
            folder,
            partId,
            filename,
            maxSizeBytes: Number.isFinite(maxSizeBytes) && maxSizeBytes > 0
                ? maxSizeBytes
                : DEFAULT_MAX_ATTACHMENT_BYTES
        });

        const downloadFields = makeDownloadFields(attachment);
        let extracted = null;
        let extractionError = null;

        try {
            extracted = await extractAttachmentText(
                attachment.content,
                attachment.contentType,
                attachment.filename,
                { maxTextChars }
            );
        } catch (err) {
            extractionError = err?.message || String(err);
        }

        if (extractionError) {
            const payload = {
                uid,
                folder,
                partId: attachment.partId,
                filename: attachment.filename,
                contentType: attachment.contentType,
                size: attachment.size,
                extractionError,
                ...downloadFields,
                note: 'Text extraction failed; raw base64 omitted to save tokens. Use downloadUrl to retrieve the original file.'
            };
            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify(payload)
                }]
            };
        }

        if (extracted) {
            if (extracted.kind === 'pdf' && extracted.likelyScanned) {
                const payload = {
                    uid,
                    folder,
                    partId: attachment.partId,
                    filename: attachment.filename,
                    contentType: attachment.contentType,
                    size: attachment.size,
                    ...(extracted.pageCount !== null ? { pageCount: extracted.pageCount } : {}),
                    likelyScanned: true,
                    ...(extracted.text ? { text: extracted.text } : {}),
                    ...downloadFields,
                    note: 'PDF appears to be image-based/scanned (little or no selectable text). Raw base64 omitted to save tokens; use downloadUrl to view the original PDF.'
                };
                return {
                    content: [{
                        type: 'text',
                        text: JSON.stringify(payload)
                    }]
                };
            }

            const payload = {
                uid,
                folder,
                partId: attachment.partId,
                filename: attachment.filename,
                contentType: attachment.contentType,
                size: attachment.size,
                encoding: 'text',
                ...(extracted.pageCount != null ? { pageCount: extracted.pageCount } : {}),
                ...(extracted.truncated ? { truncated: true, originalTextLength: extracted.originalTextLength } : {}),
                text: extracted.text,
                ...downloadFields
            };
            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify(payload)
                }]
            };
        }

        // Non-text binary attachment
        if (mode === 'text') {
            throw new Error(
                `Attachment "${attachment.filename}" (${attachment.contentType}) is a binary file and cannot be extracted as text. ` +
                `Use mode="download_url" or mode="base64" (if <= ${DEFAULT_MAX_INLINE_BASE64_BYTES} bytes).`
            );
        }

        // mode === 'auto' on binary: return minimal metadata + signed downloadUrl (zero base64 tokens)
        const payload = {
            uid,
            folder,
            partId: attachment.partId,
            filename: attachment.filename,
            contentType: attachment.contentType,
            size: attachment.size,
            ...downloadFields,
            note: `Binary attachment; raw base64 omitted to minimize tokens. Use downloadUrl${attachment.size <= DEFAULT_MAX_INLINE_BASE64_BYTES ? ' or pass mode="base64" for raw bytes' : ''}.`
        };

        return {
            content: [{
                type: 'text',
                text: JSON.stringify(payload)
            }]
        };
    }

    /**
     * Mark emails as read
     */
    async markAsRead(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.addFlags(source, '\\Seen', callback),  // NO .seq
            'marked as read',
            folder
        );
    }

    /**
     * Mark emails as unread
     */
    async markAsUnread(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.delFlags(source, '\\Seen', callback),  // NO .seq
            'marked as unread',
            folder
        );
    }

    /**
     * Flag emails as important/starred
     */
    async flagEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.addFlags(source, '\\Flagged', callback),  // NO .seq
            'flagged',
            folder
        );
    }

    /**
     * Remove flag/star from emails
     */
    async unflagEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.delFlags(source, '\\Flagged', callback),  // NO .seq
            'unflagged',
            folder
        );
    }

    /**
     * Delete emails (move to Trash)
     */
    async deleteEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, 'Trash', callback),  // NO .seq
            'moved to Trash',
            folder,
            { verifyRemoved: String(folder).toLowerCase() !== 'trash' }
        );
    }

    /**
     * Archive emails
     */
    async archiveEmails(uids, folder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, 'Archive', callback),  // NO .seq
            'archived',
            folder,
            { verifyRemoved: String(folder).toLowerCase() !== 'archive' }
        );
    }

    /**
     * Move emails to a specific folder
     */
    async moveEmails(uids, folderName, sourceFolder = 'INBOX') {
        return this.modifyEmails(
            uids,
            (imap, source, callback) => imap.move(source, folderName, callback),  // NO .seq
            `moved to ${folderName}`,
            sourceFolder,
            { verifyRemoved: String(sourceFolder).toLowerCase() !== String(folderName || '').toLowerCase() }
        );
    }

    /**
     * Helper: Detect if email has attachments from BODYSTRUCTURE (case-insensitive)
     */
    hasAttachments(struct) {
        return extractAttachmentParts(struct).length > 0;
    }

    /**
     * Helper: Flatten nested folder structure for list_folders
     */
    flattenFolders(boxes, parent = null) {
        const result = [];

        for (const [name, box] of Object.entries(boxes)) {
            const fullName = parent ? `${parent}/${name}` : name;

            // Skip NOSELECT folders (can't select them)
            const isNoSelect = box.attribs && box.attribs.includes('\\Noselect');

            result.push({
                name: fullName,
                delimiter: box.delimiter || '/',
                flags: box.attribs || [],
                selectable: !isNoSelect
            });

            // Recursively process children
            if (box.children) {
                result.push(...this.flattenFolders(box.children, fullName));
            }
        }

        return result;
    }

    /**
     * Helper: Validate UIDs array
     */
    validateUIDs(uids) {
        if (!uids) {
            return 'uids is required';
        }

        if (!Array.isArray(uids)) {
            return 'uids must be an array';
        }

        if (uids.length === 0) {
            return 'uids cannot be empty';
        }

        const invalidValues = uids.filter(n =>
            n === undefined ||
            n === null ||
            typeof n !== 'number' ||
            n <= 0 ||
            !Number.isInteger(n)
        );

        if (invalidValues.length > 0) {
            return 'uids contains invalid values (must be positive integers)';
        }

        return null;
    }

    /**
     * List all available IMAP folders
     */
    async listFolders() {
        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.getBoxes((err, boxes) => {
                if (err) {
                    reject(new Error(`Failed to retrieve folders: ${err.message}`));
                    return;
                }

                const folders = this.flattenFolders(boxes);

                resolve({
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            folders,
                            count: folders.length
                        })
                    }]
                });
            });
        }));
    }

    /**
     * Create a new IMAP folder/mailbox
     */
    async createFolder(folderName) {
        if (!folderName || typeof folderName !== 'string' || !folderName.trim()) {
            throw new Error('folderName is required');
        }
        const trimmed = folderName.trim();
        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.addBox(trimmed, (err) => {
                if (err) {
                    reject(new Error(`Failed to create folder "${trimmed}": ${err.message}`));
                    return;
                }
                resolve({
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            status: 'folder_created',
                            folder: trimmed
                        })
                    }]
                });
            });
        }));
    }

    /**
     * Internal helper: fetch raw parsed headers for a single UID inside an active IMAP session.
     */
    async _fetchRawHeadersForUid(imap, uid, folder = 'INBOX', headerSpec = 'HEADER') {
        await new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                else resolve();
            });
        });

        return new Promise((resolve, reject) => {
            const fetch = imap.fetch([uid], { bodies: headerSpec });
            let found = false;
            const chunks = [];
            let streamEnded = Promise.resolve();

            fetch.on('message', (msg) => {
                found = true;
                msg.on('body', (stream) => {
                    streamEnded = new Promise((resStream, rejStream) => {
                        stream.on('data', (chunk) => {
                            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                        });
                        stream.once('end', resStream);
                        stream.once('error', rejStream);
                    });
                });
            });

            fetch.once('error', (fetchErr) => {
                reject(new Error(`Failed to fetch headers for UID ${uid} in "${folder}": ${fetchErr.message}`));
            });

            fetch.once('end', async () => {
                try {
                    if (!found) {
                        reject(new Error(`Email with UID ${uid} not found in folder "${folder}"`));
                        return;
                    }
                    await streamEnded;
                    const rawHeaderText = Buffer.concat(chunks).toString('utf8');
                    const parsed = Imap.parseHeader(rawHeaderText);
                    resolve(parsed);
                } catch (err) {
                    reject(err);
                }
            });
        });
    }

    /**
     * Dedicated header inspection tool (returns authentication results, routing, threading, and unsubscribe headers).
     */
    async getEmailHeaders(uid, folder = 'INBOX') {
        if (!Number.isInteger(uid) || uid <= 0) {
            throw new Error('uid must be a positive integer');
        }

        const parsed = await this.withImap((imap) =>
            this._fetchRawHeadersForUid(imap, uid, folder, 'HEADER')
        );

        const payload = {
            uid,
            folder,
            messageId: parsed['message-id']?.[0] || null,
            inReplyTo: parsed['in-reply-to']?.[0] || null,
            references: extractMessageIdList(parsed.references),
            returnPath: parsed['return-path']?.[0] || null,
            replyTo: parsed['reply-to']?.[0] || null,
            from: parsed.from?.[0] || null,
            to: parsed.to?.[0] || null,
            date: parsed.date?.[0] || null,
            subject: parsed.subject?.[0] || null,
            listUnsubscribe: parsed['list-unsubscribe']?.join(', ') || null,
            listUnsubscribePost: parsed['list-unsubscribe-post']?.join('; ') || null,
            authenticationResults: parseAuthenticationResults(parsed['authentication-results'])
        };

        return {
            content: [{
                type: 'text',
                text: JSON.stringify(payload)
            }]
        };
    }

    /**
     * Inspect RFC 2369 / RFC 8058 List-Unsubscribe headers for a single email (never reads body links).
     */
    async getUnsubscribeInfo(uid, folder = 'INBOX') {
        if (!Number.isInteger(uid) || uid <= 0) {
            throw new Error('uid must be a positive integer');
        }

        const parsed = await this.withImap((imap) =>
            this._fetchRawHeadersForUid(
                imap,
                uid,
                folder,
                'HEADER.FIELDS (LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)'
            )
        );

        const info = parseListUnsubscribeHeaders(
            parsed['list-unsubscribe'],
            parsed['list-unsubscribe-post']
        );

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    uid,
                    folder,
                    ...info
                })
            }]
        };
    }

    /**
     * Perform safe RFC 8058 One-Click unsubscribe via HTTPS POST (`List-Unsubscribe=One-Click`).
     * Never clicks arbitrary body links, never sends mailto: emails, and enforces strict SSRF protection.
     */
    async unsubscribeEmail(uid, folder = 'INBOX', dryRun = false, httpOptions = {}) {
        if (!Number.isInteger(uid) || uid <= 0) {
            throw new Error('uid must be a positive integer');
        }

        const parsed = await this.withImap((imap) =>
            this._fetchRawHeadersForUid(
                imap,
                uid,
                folder,
                'HEADER.FIELDS (LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)'
            )
        );

        const info = parseListUnsubscribeHeaders(
            parsed['list-unsubscribe'],
            parsed['list-unsubscribe-post']
        );

        if (!info.supportsOneClick) {
            let reason;
            if (!info.rawHeaders.listUnsubscribe) {
                reason = 'Email has no List-Unsubscribe header';
            } else if (!info.httpsUrl) {
                reason = 'List-Unsubscribe header does not contain an https:// URL (mailto: and http:// are not auto-executed)';
            } else {
                reason = 'Email does not advertise RFC 8058 one-click unsubscribe (missing List-Unsubscribe-Post: List-Unsubscribe=One-Click)';
            }

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        unsubscribed: false,
                        reason,
                        manualHttpsUrl: info.httpsUrl,
                        mailto: info.mailto
                    })
                }]
            };
        }

        // Validate URL & DNS against SSRF rules even in dryRun mode
        const validated = await validateUnsubscribeUrl(info.httpsUrl, httpOptions.lookupFn);

        if (dryRun) {
            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        unsubscribed: false,
                        dryRun: true,
                        method: 'POST',
                        url: validated.url.toString(),
                        contentType: 'application/x-www-form-urlencoded',
                        body: 'List-Unsubscribe=One-Click',
                        resolvedIp: validated.resolvedAddress
                    })
                }]
            };
        }

        const postRes = await postOneClickUnsubscribe(info.httpsUrl, httpOptions);
        const unsubscribed = postRes.statusCode >= 200 && postRes.statusCode < 300;

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    unsubscribed,
                    statusCode: postRes.statusCode,
                    url: postRes.finalUrl,
                    redirectsFollowed: postRes.redirectsFollowed,
                    ...(!unsubscribed ? { reason: `Unsubscribe endpoint returned HTTP ${postRes.statusCode}` } : {})
                })
            }]
        };
    }

    /**
     * Extract readable plain text directly in-server for PDF, .txt, .csv, .html, and other text attachments.
     * Enforces size (10 MB) and character caps, and returns clear errors for encrypted/scanned/unsupported binaries.
     */
    async readAttachmentText(args = {}) {
        const {
            uid,
            folder = 'INBOX',
            partId = null,
            filename = null,
            maxChars = DEFAULT_MAX_ATTACHMENT_TEXT_CHARS
        } = args;

        if (!Number.isInteger(uid) || uid <= 0) {
            throw new Error('uid must be a positive integer');
        }
        if (!partId && !filename) {
            throw new Error('Either partId or filename is required');
        }

        const effectiveMaxChars = Number.isFinite(maxChars) && maxChars > 0
            ? Math.min(Math.floor(maxChars), MAX_BODY_CHARS_CAP)
            : DEFAULT_MAX_ATTACHMENT_TEXT_CHARS;

        const payload = await this.fetchAttachmentPayload({
            uid,
            folder,
            partId,
            filename,
            maxSizeBytes: DEFAULT_MAX_ATTACHMENT_BYTES
        });

        let extracted;
        try {
            extracted = await extractAttachmentText(
                payload.content,
                payload.contentType,
                payload.filename,
                { maxTextChars: effectiveMaxChars }
            );
        } catch (err) {
            const msg = String(err?.message || err);
            if (/password|encrypt/i.test(msg)) {
                throw new Error(`Attachment "${payload.filename}" appears to be encrypted or password-protected and cannot be read as plain text: ${msg}`);
            }
            throw new Error(`Failed to extract text from "${payload.filename}" (${payload.contentType}): ${msg}`);
        }

        if (!extracted) {
            throw new Error(
                `Unsupported binary attachment "${payload.filename}" (${payload.contentType}, ${payload.size} bytes). ` +
                'read_attachment_text supports PDF, plain text, CSV, HTML, JSON, XML, and Markdown attachments.'
            );
        }

        if (extracted.kind === 'pdf' && extracted.likelyScanned) {
            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        uid: payload.uid,
                        folder: payload.folder,
                        partId: payload.partId,
                        filename: payload.filename,
                        contentType: payload.contentType,
                        size: payload.size,
                        kind: extracted.kind,
                        pageCount: extracted.pageCount,
                        likelyScanned: true,
                        truncated: extracted.truncated,
                        originalTextLength: extracted.originalTextLength,
                        text: extracted.text,
                        warning: 'PDF appears to be scanned or image-only with little or no extractable text.'
                    })
                }]
            };
        }

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    uid: payload.uid,
                    folder: payload.folder,
                    partId: payload.partId,
                    filename: payload.filename,
                    contentType: payload.contentType,
                    size: payload.size,
                    kind: extracted.kind,
                    ...(extracted.pageCount !== undefined ? { pageCount: extracted.pageCount } : {}),
                    truncated: extracted.truncated,
                    originalTextLength: extracted.originalTextLength,
                    text: extracted.text
                })
            }]
        };
    }

    /**
     * Reconstruct an email thread across folders using Message-ID, In-Reply-To, and References
     * with graceful fallback to normalized subject matching.
     */
    async getThread(uid, options = {}) {
        if (!Number.isInteger(uid) || uid <= 0) {
            throw new Error('uid must be a positive integer');
        }

        const {
            folder = 'INBOX',
            folders = ['INBOX', 'Archive', 'Sent'],
            maxMessages = 20,
            includeBodies = false
        } = options;

        const effectiveMax = Number.isInteger(maxMessages) && maxMessages > 0
            ? Math.min(maxMessages, 50)
            : 20;

        const targetFolders = [
            folder,
            ...(Array.isArray(folders) ? folders : ['INBOX', 'Archive', 'Sent'])
        ].map(f => String(f || '').trim()).filter(Boolean);
        const uniqueFolders = [...new Set(targetFolders)];

        return this.withImap(async (imap) => {
            const seedHeaders = await this._fetchRawHeadersForUid(
                imap,
                uid,
                folder,
                'HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES)'
            );

            const seedMsgIds = extractMessageIdList(seedHeaders['message-id']);
            const seedInReplyTo = extractMessageIdList(seedHeaders['in-reply-to']);
            const seedReferences = extractMessageIdList(seedHeaders.references);
            const seedSubject = seedHeaders.subject?.[0] || 'No Subject';
            const normalizedSeedSubject = normalizeSubjectForThread(seedSubject);

            const threadIds = new Set([...seedMsgIds, ...seedInReplyTo, ...seedReferences]);
            const searchImap = (criteria) => new Promise((resolve) => {
                imap.search(criteria, (err, results) => {
                    if (err || !Array.isArray(results)) resolve([]);
                    else resolve(results);
                });
            });

            const fetchFolderCandidates = (uidsToFetch, targetFolder) => new Promise((resolve, reject) => {
                if (uidsToFetch.length === 0) {
                    resolve([]);
                    return;
                }
                const fetch = imap.fetch([...uidsToFetch], {
                    bodies: includeBodies ? '' : 'HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES)',
                    struct: false,
                    size: true
                });
                const items = [];
                const parsePromises = [];

                fetch.on('message', (msg) => {
                    const chunks = [];
                    let attrs = null;
                    let bodyEnded = Promise.resolve();

                    msg.on('body', (stream) => {
                        bodyEnded = new Promise((resS, rejS) => {
                            stream.on('data', (chunk) => {
                                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                            });
                            stream.once('end', resS);
                            stream.once('error', rejS);
                        });
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });

                    const p = new Promise((resMsg) => {
                        msg.once('end', async () => {
                            try {
                                await bodyEnded;
                                const rawBuf = Buffer.concat(chunks);
                                if (includeBodies) {
                                    const parsed = await parseEmailContent(rawBuf, {
                                        maxBodyChars: 4000
                                    });
                                    const rawText = rawBuf.toString('utf8');
                                    const headerEnd = rawText.indexOf('\r\n\r\n') !== -1
                                        ? rawText.indexOf('\r\n\r\n')
                                        : rawText.indexOf('\n\n');
                                    const hdrObj = Imap.parseHeader(headerEnd !== -1 ? rawText.slice(0, headerEnd) : rawText);
                                    const snippet = String(parsed.content || '').replace(/\s+/g, ' ').trim().slice(0, 200);
                                    items.push({
                                        uid: attrs?.uid,
                                        folder: targetFolder,
                                        from: parsed.from,
                                        to: parsed.to,
                                        date: parsed.date instanceof Date ? parsed.date.toISOString() : String(parsed.date || 'Unknown Date'),
                                        subject: parsed.subject,
                                        snippet,
                                        body: parsed.content,
                                        _msgIds: extractMessageIdList(hdrObj['message-id'] || parsed.messageId),
                                        _inReplyTo: extractMessageIdList(hdrObj['in-reply-to']),
                                        _references: extractMessageIdList(hdrObj.references)
                                    });
                                } else {
                                    const hdrObj = Imap.parseHeader(rawBuf.toString('utf8'));
                                    const subj = hdrObj.subject?.[0] || 'No Subject';
                                    items.push({
                                        uid: attrs?.uid,
                                        folder: targetFolder,
                                        from: hdrObj.from?.[0] || 'Unknown',
                                        to: hdrObj.to?.[0] || 'Unknown',
                                        date: hdrObj.date?.[0] || 'Unknown Date',
                                        subject: subj,
                                        snippet: subj,
                                        _msgIds: extractMessageIdList(hdrObj['message-id']),
                                        _inReplyTo: extractMessageIdList(hdrObj['in-reply-to']),
                                        _references: extractMessageIdList(hdrObj.references)
                                    });
                                }
                            } catch {
                                // Ignore individual message parse failures in thread scan
                            }
                            resMsg();
                        });
                    });
                    parsePromises.push(p);
                });

                fetch.once('error', reject);
                fetch.once('end', async () => {
                    await Promise.all(parsePromises);
                    resolve(items);
                });
            });

            const allCandidates = [];
            for (const targetFolder of uniqueFolders) {
                try {
                    await new Promise((resolve, reject) => {
                        imap.openBox(targetFolder, true, (err) => {
                            if (err) reject(err);
                            else resolve();
                        });
                    });
                } catch {
                    continue; // Folder may not exist on this account
                }

                const candidateUidSet = new Set();
                if (targetFolder === folder) candidateUidSet.add(uid);

                // Search by Message-ID / References / In-Reply-To for key thread IDs
                const keyIds = [...threadIds].slice(0, 4);
                for (const id of keyIds) {
                    const bareId = id.replace(/^<|>$/g, '');
                    const [byRef, byReply, byMsgId] = await Promise.all([
                        searchImap([['HEADER', 'REFERENCES', bareId]]),
                        searchImap([['HEADER', 'IN-REPLY-TO', bareId]]),
                        searchImap([['HEADER', 'MESSAGE-ID', bareId]])
                    ]);
                    for (const u of [...byRef, ...byReply, ...byMsgId]) candidateUidSet.add(u);
                }

                // Also search by normalized subject to catch replies with stripped References
                if (normalizedSeedSubject.length >= 3) {
                    const bySubj = await searchImap([['HEADER', 'SUBJECT', normalizedSeedSubject]]);
                    for (const u of bySubj.slice(-50)) candidateUidSet.add(u);
                }

                const candidateUids = [...candidateUidSet].slice(-60);
                const fetched = await fetchFolderCandidates(candidateUids, targetFolder);
                allCandidates.push(...fetched);
            }

            // Expand thread ID graph transitively across all fetched candidates
            let changed = true;
            while (changed) {
                changed = false;
                for (const msg of allCandidates) {
                    const allIds = [...msg._msgIds, ...msg._inReplyTo, ...msg._references];
                    if (allIds.some(id => threadIds.has(id))) {
                        for (const id of allIds) {
                            if (!threadIds.has(id)) {
                                threadIds.add(id);
                                changed = true;
                            }
                        }
                    }
                }
            }

            const headerMatched = allCandidates.filter((msg) => {
                if (msg.folder === folder && msg.uid === uid) return true;
                const allIds = [...msg._msgIds, ...msg._inReplyTo, ...msg._references];
                return allIds.some(id => threadIds.has(id));
            });

            let matchStrategy = 'headers';
            let matched = headerMatched;

            // Graceful fallback to normalized subject matching if no other messages matched via headers
            if (headerMatched.length <= 1 && normalizedSeedSubject.length > 0) {
                const subjectMatched = allCandidates.filter((msg) =>
                    (msg.folder === folder && msg.uid === uid) ||
                    normalizeSubjectForThread(msg.subject) === normalizedSeedSubject
                );
                if (subjectMatched.length > headerMatched.length) {
                    matched = subjectMatched;
                    matchStrategy = 'subject_fallback';
                }
            }

            // Deduplicate by Message-ID (preferring seed folder) or by folder:uid
            const deduped = [];
            const seenKeys = new Set();
            for (const msg of matched) {
                const msgIdKey = msg._msgIds[0] ? `id:${msg._msgIds[0]}` : `loc:${msg.folder}:${msg.uid}`;
                if (seenKeys.has(msgIdKey)) continue;
                seenKeys.add(msgIdKey);
                const { _msgIds, _inReplyTo, _references, ...clean } = msg;
                deduped.push(clean);
            }

            // Sort chronologically (oldest first)
            deduped.sort((a, b) => {
                const ta = Date.parse(a.date || '') || 0;
                const tb = Date.parse(b.date || '') || 0;
                if (ta !== tb) return ta - tb;
                return (a.uid || 0) - (b.uid || 0);
            });

            const limited = deduped.slice(-effectiveMax);

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        seedUid: uid,
                        seedFolder: folder,
                        subject: seedSubject,
                        matchStrategy,
                        count: limited.length,
                        messages: limited
                    })
                }]
            };
        });
    }

    /**
     * Return { folder, total, unread } counts for every mailbox folder via IMAP STATUS over the pooled connection.
     */
    async getFolderStats() {
        return this.withImap(async (imap) => {
            const boxes = await new Promise((resolve, reject) => {
                imap.getBoxes((err, result) => {
                    if (err) reject(new Error(`Failed to retrieve folders: ${err.message}`));
                    else resolve(result);
                });
            });

            const folders = this.flattenFolders(boxes);

            // node-imap throws if status() is called on the currently selected mailbox, so close it first (without expunging)
            if (imap._box && typeof imap.closeBox === 'function') {
                await new Promise((resolve) => {
                    imap.closeBox(false, () => resolve());
                });
            }

            const stats = [];
            for (const f of folders) {
                const folderName = f.name;
                try {
                    const boxStatus = await new Promise((resolve, reject) => {
                        imap.status(folderName, (err, box) => {
                            if (err) reject(err);
                            else resolve(box);
                        });
                    });
                    stats.push({
                        folder: folderName,
                        total: boxStatus?.messages?.total ?? 0,
                        unread: boxStatus?.messages?.unseen ?? 0
                    });
                } catch (statusErr) {
                    stats.push({
                        folder: folderName,
                        total: null,
                        unread: null,
                        error: statusErr.message
                    });
                }
            }

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        folders: stats,
                        count: stats.length
                    })
                }]
            };
        });
    }

    /**
     * Scan recent messages within the past `days` and return top senders sorted by message count.
     */
    async listTopSenders(options = {}) {
        const {
            folder = 'INBOX',
            days = 30,
            limit = 25,
            maxScan = 300
        } = options;

        const effectiveDays = Number.isFinite(days) && days > 0 ? Math.min(Math.floor(days), 365) : 30;
        const effectiveLimit = Number.isFinite(limit) && limit > 0 ? Math.min(Math.floor(limit), 100) : 25;
        const effectiveMaxScan = Number.isFinite(maxScan) && maxScan > 0 ? Math.min(Math.floor(maxScan), 1000) : 300;

        const sinceDate = new Date(Date.now() - effectiveDays * 24 * 60 * 60 * 1000);

        return this.withImap(async (imap) => {
            await new Promise((resolve, reject) => {
                imap.openBox(folder, true, (err) => {
                    if (err) reject(new Error(`Failed to open folder "${folder}": ${err.message}`));
                    else resolve();
                });
            });

            const matchingUids = await new Promise((resolve, reject) => {
                imap.search([['SINCE', sinceDate]], (err, results) => {
                    if (err) reject(err);
                    else resolve(results || []);
                });
            });

            if (matchingUids.length === 0) {
                return {
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            folder,
                            days: effectiveDays,
                            scannedCount: 0,
                            totalInWindow: 0,
                            senders: []
                        })
                    }]
                };
            }

            const uidsToScan = matchingUids.slice(-effectiveMaxScan);

            const senderMap = new Map();
            await new Promise((resolve, reject) => {
                const fetch = imap.fetch([...uidsToScan], {
                    bodies: 'HEADER.FIELDS (FROM DATE)',
                    struct: false,
                    size: false
                });

                fetch.on('message', (msg) => {
                    const headerChunks = [];
                    let attrs = null;

                    msg.on('body', (stream) => {
                        stream.on('data', (chunk) => {
                            headerChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                        });
                    });

                    msg.once('attributes', (attributes) => {
                        attrs = attributes;
                    });

                    msg.once('end', () => {
                        const header = Buffer.concat(headerChunks).toString('utf8');
                        const parsed = Imap.parseHeader(header);
                        const { sender, domain } = extractSenderAddress(parsed.from?.[0] || '');
                        const flags = Array.isArray(attrs?.flags) ? attrs.flags : [];
                        const isUnread = !flags.includes('\\Seen');
                        const rawDate = parsed.date?.[0] || null;
                        const ts = rawDate ? (Date.parse(rawDate) || 0) : 0;

                        const existing = senderMap.get(sender);
                        if (!existing) {
                            senderMap.set(sender, {
                                sender,
                                domain,
                                count: 1,
                                unreadCount: isUnread ? 1 : 0,
                                latestDate: ts ? new Date(ts).toISOString() : rawDate,
                                _latestTs: ts
                            });
                        } else {
                            existing.count++;
                            if (isUnread) existing.unreadCount++;
                            if (ts > existing._latestTs) {
                                existing._latestTs = ts;
                                existing.latestDate = new Date(ts).toISOString();
                            }
                        }
                    });
                });

                fetch.once('error', reject);
                fetch.once('end', resolve);
            });

            const senders = [...senderMap.values()]
                .sort((a, b) => {
                    if (b.count !== a.count) return b.count - a.count;
                    return b._latestTs - a._latestTs;
                })
                .slice(0, effectiveLimit)
                .map(({ _latestTs, ...entry }) => entry);

            return {
                content: [{
                    type: 'text',
                    text: JSON.stringify({
                        folder,
                        days: effectiveDays,
                        scannedCount: uidsToScan.length,
                        totalInWindow: matchingUids.length,
                        senders
                    })
                }]
            };
        });
    }

    /**
     * Create a Nodemailer SMTP transporter for Yahoo Mail
     */
    createSmtpTransporter() {
        if (!process.env.YAHOO_EMAIL || !process.env.YAHOO_APP_PASSWORD) {
            throw new Error('YAHOO_EMAIL or YAHOO_APP_PASSWORD environment variables are not set');
        }
        return nodemailer.createTransport({
            host: 'smtp.mail.yahoo.com',
            port: 465,
            secure: true,
            auth: {
                user: process.env.YAHOO_EMAIL,
                pass: process.env.YAHOO_APP_PASSWORD
            }
        });
    }

    /**
     * Fetch threading headers and recipient context for replying to an email by UID.
     * Fetches headers only (avoids downloading multi-MB attachments just to build a reply).
     */
    async getReplyContext(uid, folder = 'INBOX') {
        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.openBox(folder, true, (err) => {
                if (err) {
                    reject(new Error(`Failed to open folder ${folder}: ${err.message}`));
                    return;
                }

                const fetch = imap.fetch([uid], {
                    bodies: 'HEADER.FIELDS (FROM TO CC REPLY-TO SUBJECT MESSAGE-ID REFERENCES)'
                });
                let found = false;
                let messagePromise = null;

                fetch.on('message', (msg) => {
                    found = true;
                    const chunks = [];
                    let bodyStreamEnded = Promise.resolve();
                    msg.on('body', (stream) => {
                        bodyStreamEnded = new Promise((resStream, rejStream) => {
                            stream.on('data', (chunk) => {
                                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                            });
                            stream.once('end', resStream);
                            stream.once('error', rejStream);
                        });
                    });

                    messagePromise = new Promise((resolveMsg, rejectMsg) => {
                        msg.once('end', async () => {
                            try {
                                await bodyStreamEnded;
                                const rawHeaderBuf = Buffer.concat(chunks);
                                const parsed = await simpleParser(rawHeaderBuf);

                                const selfEmail = (process.env.YAHOO_EMAIL || '').toLowerCase();
                                const extractAddrs = (addrObj) => {
                                    if (!addrObj || !addrObj.value) return [];
                                    return addrObj.value
                                        .map(v => v.address)
                                        .filter(Boolean);
                                };

                                const replyToAddrs = extractAddrs(parsed.replyTo);
                                const fromAddrs = extractAddrs(parsed.from);
                                const primaryTo = replyToAddrs.length > 0 ? replyToAddrs : fromAddrs;

                                const allTo = extractAddrs(parsed.to).filter(a => a.toLowerCase() !== selfEmail);
                                const allCc = extractAddrs(parsed.cc).filter(a => a.toLowerCase() !== selfEmail);

                                const origSubject = parsed.subject || '';
                                const replySubject = /^re:/i.test(origSubject.trim())
                                    ? origSubject
                                    : `Re: ${origSubject}`;

                                const refs = [];
                                if (Array.isArray(parsed.references)) {
                                    refs.push(...parsed.references);
                                } else if (typeof parsed.references === 'string' && parsed.references.trim()) {
                                    refs.push(parsed.references.trim());
                                }
                                if (parsed.messageId && !refs.includes(parsed.messageId)) {
                                    refs.push(parsed.messageId);
                                }

                                resolveMsg({
                                    to: primaryTo.join(', '),
                                    replyAllTo: [...new Set([...primaryTo, ...allTo])].join(', '),
                                    replyAllCc: [...new Set(allCc)].join(', '),
                                    subject: replySubject,
                                    inReplyTo: parsed.messageId || undefined,
                                    references: refs.length > 0 ? refs.join(' ') : undefined
                                });
                            } catch (parseErr) {
                                rejectMsg(new Error(`Failed to parse original email UID ${uid}: ${parseErr.message}`));
                            }
                        });
                    });
                });

                fetch.once('error', (fetchErr) => {
                    reject(new Error(`Failed to fetch email UID ${uid}: ${fetchErr.message}`));
                });

                fetch.once('end', async () => {
                    try {
                        if (!found || !messagePromise) {
                            reject(new Error(`Email with UID ${uid} not found in ${folder}`));
                            return;
                        }
                        const ctx = await messagePromise;
                        resolve(ctx);
                    } catch (errFinal) {
                        reject(errFinal);
                    }
                });
            });
        }));
    }

    /**
     * Create a draft email in Yahoo Mail Draft folder
     */
    async createDraft(args = {}) {
        const {
            to,
            subject,
            body,
            isHtml = false,
            cc,
            bcc,
            replyToUid,
            folder = 'INBOX',
            replyAll = false
        } = args;

        if (!body) {
            throw new Error('body is required');
        }

        let resolvedTo = to;
        let resolvedCc = cc;
        let resolvedSubject = subject;
        let inReplyTo;
        let references;

        if (replyToUid) {
            const ctx = await this.getReplyContext(replyToUid, folder);
            if (!resolvedTo) {
                resolvedTo = replyAll ? ctx.replyAllTo : ctx.to;
            }
            if (replyAll && !resolvedCc && ctx.replyAllCc) {
                resolvedCc = ctx.replyAllCc;
            }
            if (!resolvedSubject) {
                resolvedSubject = ctx.subject;
            }
            inReplyTo = ctx.inReplyTo;
            references = ctx.references;
        }

        const mailOptions = {
            from: process.env.YAHOO_EMAIL,
            to: resolvedTo,
            cc: resolvedCc,
            bcc,
            subject: resolvedSubject || '(No Subject)',
            ...(isHtml ? { html: body } : { text: body }),
            ...(inReplyTo ? { inReplyTo } : {}),
            ...(references ? { references } : {})
        };

        const rawMessage = await new Promise((resolve, reject) => {
            const composer = new MailComposer(mailOptions);
            composer.compile().build((err, message) => {
                if (err) reject(err);
                else resolve(message);
            });
        });

        return this.withImap((imap) => new Promise((resolve, reject) => {
            imap.append(rawMessage, { mailbox: 'Draft', flags: ['\\Draft'] }, (err) => {
                if (err) {
                    reject(new Error(`Failed to save draft: ${err.message}`));
                    return;
                }
                resolve({
                    content: [{
                        type: 'text',
                        text: JSON.stringify({
                            status: 'draft_created',
                            folder: 'Draft',
                            to: resolvedTo || null,
                            cc: resolvedCc || null,
                            subject: mailOptions.subject,
                            inReplyTo: inReplyTo || null
                        })
                    }]
                });
            });
        }));
    }

    /**
     * Reply to an existing email by UID via Yahoo SMTP
     */
    async replyEmail(args = {}) {
        const {
            uid,
            body,
            folder = 'INBOX',
            isHtml = false,
            replyAll = false,
            cc
        } = args;

        if (!uid || !body) {
            throw new Error('uid and body are required');
        }

        const ctx = await this.getReplyContext(uid, folder);
        const to = replyAll ? ctx.replyAllTo : ctx.to;
        if (!to) {
            throw new Error(`Could not determine recipient address for UID ${uid}`);
        }

        const mergedCc = [replyAll ? ctx.replyAllCc : '', cc || '']
            .filter(Boolean)
            .join(', ');

        const transporter = this.createSmtpTransporter();
        const info = await transporter.sendMail({
            from: process.env.YAHOO_EMAIL,
            to,
            ...(mergedCc ? { cc: mergedCc } : {}),
            subject: ctx.subject,
            ...(isHtml ? { html: body } : { text: body }),
            ...(ctx.inReplyTo ? { inReplyTo: ctx.inReplyTo } : {}),
            ...(ctx.references ? { references: ctx.references } : {})
        });

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    status: 'sent',
                    messageId: info.messageId,
                    to,
                    cc: mergedCc || null,
                    subject: ctx.subject,
                    inReplyTo: ctx.inReplyTo || null
                })
            }]
        };
    }

    /**
     * Send a new email via Yahoo SMTP
     */
    async sendEmail(args = {}) {
        const { to, subject, body, isHtml = false, cc, bcc } = args;
        if (!to || !subject || !body) {
            throw new Error('to, subject, and body are required');
        }

        const transporter = this.createSmtpTransporter();
        const info = await transporter.sendMail({
            from: process.env.YAHOO_EMAIL,
            to,
            ...(cc ? { cc } : {}),
            ...(bcc ? { bcc } : {}),
            subject,
            ...(isHtml ? { html: body } : { text: body })
        });

        return {
            content: [{
                type: 'text',
                text: JSON.stringify({
                    status: 'sent',
                    messageId: info.messageId,
                    to,
                    cc: cc || null,
                    subject
                })
            }]
        };
    }

    /**
     * Create a stateless HMAC-signed access token that survives Render restarts
     */
    signAccessToken(clientId, scope = 'mcp', ttlSeconds = 2592000) {
        const secret = process.env.OAUTH_CLIENT_SECRET;
        if (!secret) {
            const fallback = Buffer.from(`${clientId}:${Date.now()}:${Math.random()}`).toString('base64');
            this.validTokens.add(fallback);
            return fallback;
        }
        const payload = Buffer.from(JSON.stringify({
            sub: clientId,
            scope,
            exp: Math.floor(Date.now() / 1000) + ttlSeconds
        })).toString('base64url');
        const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
        return `${payload}.${sig}`;
    }

    /**
     * Verify a stateless HMAC-signed access token (or fallback in-memory token)
     */
    verifyAccessToken(token) {
        if (this.validTokens && this.validTokens.has(token)) {
            return true;
        }
        const secret = process.env.OAUTH_CLIENT_SECRET;
        if (!secret || !token || !token.includes('.')) {
            return false;
        }
        const [payload, sig] = token.split('.');
        if (!payload || !sig) return false;
        const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
        const sigBuf = Buffer.from(sig);
        const expectedBuf = Buffer.from(expectedSig);
        if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
            return false;
        }
        try {
            const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
            // Domain separation: never accept attachment download tokens as OAuth Bearer tokens
            if (data.typ === 'attachment_download') {
                return false;
            }
            return typeof data.exp === 'number' && data.exp > Math.floor(Date.now() / 1000);
        } catch (e) {
            return false;
        }
    }

    /**
     * Create a short-lived, stateless HMAC-signed token for GET /attachments/download.
     * Uses domain separation (typ: "attachment_download") so it cannot be reused as an OAuth Bearer token.
     */
    signAttachmentToken({ uid, folder = 'INBOX', partId = null, filename = null }, ttlSeconds = DEFAULT_ATTACHMENT_URL_TTL_SECONDS) {
        const secret = process.env.OAUTH_CLIENT_SECRET;
        if (!secret) {
            return null;
        }
        const payload = Buffer.from(JSON.stringify({
            typ: 'attachment_download',
            uid,
            folder,
            partId: partId ? String(partId) : null,
            filename: filename || null,
            exp: Math.floor(Date.now() / 1000) + ttlSeconds
        })).toString('base64url');
        const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
        return `${payload}.${sig}`;
    }

    /**
     * Verify a short-lived attachment download token and return its payload, or null if invalid/expired.
     */
    verifyAttachmentToken(token) {
        const secret = process.env.OAUTH_CLIENT_SECRET;
        if (!secret || !token || typeof token !== 'string' || !token.includes('.')) {
            return null;
        }
        const parts = token.split('.');
        if (parts.length !== 2) return null;
        const [payload, sig] = parts;
        if (!payload || !sig) return null;

        const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
        const sigBuf = Buffer.from(sig);
        const expectedBuf = Buffer.from(expectedSig);
        if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
            return null;
        }

        try {
            const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
            if (data.typ !== 'attachment_download') return null;
            if (typeof data.exp !== 'number' || data.exp <= Math.floor(Date.now() / 1000)) return null;
            if (typeof data.uid !== 'number' || !Number.isFinite(data.uid)) return null;
            if (!data.partId && !data.filename) return null;
            return {
                uid: data.uid,
                folder: typeof data.folder === 'string' && data.folder ? data.folder : 'INBOX',
                partId: data.partId ? String(data.partId) : null,
                filename: typeof data.filename === 'string' ? data.filename : null,
                exp: data.exp
            };
        } catch (e) {
            return null;
        }
    }

    /**
     * Build a signed /attachments/download URL when both baseUrl and OAUTH_CLIENT_SECRET are available.
     */
    buildAttachmentDownloadUrl({ uid, folder = 'INBOX', partId = null, filename = null }, baseUrl = this.publicBaseUrl) {
        const resolvedBase = (baseUrl || process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');
        if (!resolvedBase) return null;
        const token = this.signAttachmentToken({ uid, folder, partId, filename });
        if (!token) return null;
        return `${resolvedBase}/attachments/download?token=${encodeURIComponent(token)}`;
    }

    setupErrorHandling() {
        this.server.onerror = (error) => {
            console.error('[MCP Error]', error);
        };

        process.on('SIGINT', async () => {
            this.closeImapConnection();
            await this.server.close();
            process.exit(0);
        });
    }

    async run() {
        // Check if we should use SSE (HTTP) or stdio transport
        const transportMode = process.env.TRANSPORT_MODE || 'stdio';

        if (transportMode === 'sse') {
            await this.runSSE();
        } else {
            await this.runStdio();
        }
    }

    async runStdio() {
        const transport = new StdioServerTransport();
        await this.server.connect(transport);
        console.error('Yahoo Mail MCP server running on stdio');
    }

    async runSSE() {
        const app = express();
        const port = process.env.PORT || 3000;

        // Log startup configuration
        console.error('[Server] Starting in SSE mode');
        console.error('[Server] Port:', port);
        console.error('[Server] Node version:', process.version);
        console.error('[Server] Environment:', process.env.NODE_ENV || 'development');
        console.error('[Server] Email configured:', !!process.env.YAHOO_EMAIL);
        console.error('[Server] Password configured:', !!process.env.YAHOO_APP_PASSWORD);

        // Enable CORS for Claude.ai and remote MCP connections
        app.use(cors({
            origin: true,  // Allow all origins (Render's proxy may modify origin headers)
            credentials: true,
            methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
            allowedHeaders: ['Content-Type', 'Authorization', 'Accept', 'X-Requested-With', 'mcp-session-id', 'mcp-protocol-version'],
            exposedHeaders: ['Content-Type', 'mcp-session-id'],
            maxAge: 86400  // Cache preflight for 24 hours
        }));

        // Parse request bodies for different content types
        // Skip /mcp/message which needs raw body for SSE
        app.use((req, res, next) => {
            if (req.path === '/mcp/message') {
                return next();
            }

            // OAuth token endpoint needs both JSON and URL-encoded support
            if (req.path === '/oauth/token') {
                // Parse both JSON and URL-encoded bodies
                express.json()(req, res, (err) => {
                    if (err) return next(err);
                    express.urlencoded({ extended: true })(req, res, next);
                });
            } else {
                // All other endpoints just need JSON
                express.json()(req, res, next);
            }
        });

        // Request logging middleware
        app.use((req, res, next) => {
            console.error(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
            next();
        });

        // Authentication middleware for MCP endpoints
        const authenticateMCP = (req, res, next) => {
            // Skip Bearer auth for health check, OAuth endpoints, discovery endpoints, and self-authenticated attachment downloads
            if (req.path === '/health' ||
                req.path === '/' ||
                req.path.startsWith('/.well-known/') ||
                req.path === '/register' ||
                req.path.startsWith('/oauth/') ||
                req.path === '/attachments/download') {
                return next();
            }

            // Check if OAuth is configured
            const oauthConfigured = process.env.OAUTH_CLIENT_ID && process.env.OAUTH_CLIENT_SECRET;

            if (!oauthConfigured) {
                console.error('[Auth] WARNING: OAuth not configured - server is UNSECURED!');
                console.error('[Auth] Set OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET to secure your server');
                return next();
            }

            // Validate OAuth Bearer token
            const authHeader = req.headers.authorization;
            if (!authHeader || !authHeader.startsWith('Bearer ')) {
                console.error('[Auth] Missing or invalid Authorization header');
                return res.status(401).json({
                    error: 'unauthorized',
                    error_description: 'Bearer token required'
                });
            }

            const token = authHeader.substring(7); // Remove 'Bearer ' prefix

            // Validate token (stateless HMAC signature or in-memory fallback)
            if (!this.verifyAccessToken(token)) {
                console.error('[Auth] Invalid or expired access token');
                return res.status(401).json({
                    error: 'invalid_token',
                    error_description: 'The access token is invalid or has expired'
                });
            }

            console.error('[Auth] OAuth authentication successful');
            next();
        };

        // Apply authentication to all MCP endpoints
        app.use(authenticateMCP);

        // Helper function to generate OAuth metadata
        const getOAuthMetadata = (req) => {
            const baseUrl = `https://${req.get('host')}`;
            return {
                issuer: baseUrl,
                authorization_endpoint: `${baseUrl}/oauth/authorize`,
                token_endpoint: `${baseUrl}/oauth/token`,
                grant_types_supported: ['authorization_code', 'client_credentials'],
                response_types_supported: ['code'],
                token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
                code_challenge_methods_supported: ['S256'],
                scopes_supported: ['mcp']
            };
        };

        // Helper function to generate protected resource metadata
        const getProtectedResourceMetadata = (req, resourcePath = '') => {
            const baseUrl = `https://${req.get('host')}`;
            return {
                resource: resourcePath ? `${baseUrl}${resourcePath}` : baseUrl,
                authorization_servers: [baseUrl],
                scopes_supported: ['mcp']
            };
        };

        // OpenID Configuration (superset of OAuth authorization server metadata)
        app.get('/.well-known/openid-configuration', (req, res) => {
            console.error('[OAuth] OpenID configuration requested');
            res.json(getOAuthMetadata(req));
        });

        // OAuth 2.0 Authorization Server Metadata (RFC 8414)
        app.get('/.well-known/oauth-authorization-server', (req, res) => {
            console.error('[OAuth] Authorization server metadata requested');
            res.json(getOAuthMetadata(req));
        });

        app.get('/.well-known/oauth-authorization-server/mcp/sse', (req, res) => {
            console.error('[OAuth] Authorization server metadata for /mcp/sse requested');
            res.json(getOAuthMetadata(req));
        });

        // OAuth Protected Resource Metadata
        app.get('/.well-known/oauth-protected-resource', (req, res) => {
            console.error('[OAuth] Protected resource metadata requested');
            res.json(getProtectedResourceMetadata(req));
        });

        app.get('/.well-known/oauth-protected-resource/mcp/sse', (req, res) => {
            console.error('[OAuth] Protected resource metadata for /mcp/sse requested');
            res.json(getProtectedResourceMetadata(req, '/mcp/sse'));
        });

        app.get('/.well-known/oauth-authorization-server/mcp', (req, res) => {
            console.error('[OAuth] Authorization server metadata for /mcp requested');
            res.json(getOAuthMetadata(req));
        });

        app.get('/.well-known/oauth-protected-resource/mcp', (req, res) => {
            console.error('[OAuth] Protected resource metadata for /mcp requested');
            res.json(getProtectedResourceMetadata(req, '/mcp'));
        });

        // OAuth Authorization Endpoint (Authorization Code Flow)
        app.get('/oauth/authorize', (req, res) => {
            console.error('[OAuth] Authorization request received');
            console.error('[OAuth] Query params:', JSON.stringify(req.query).substring(0, 200));

            const clientId = process.env.OAUTH_CLIENT_ID;
            const {
                response_type,
                client_id,
                redirect_uri,
                state,
                code_challenge,
                code_challenge_method,
                scope
            } = req.query;

            // Validate client_id
            if (client_id !== clientId) {
                console.error('[OAuth] Invalid client_id in authorize request');
                return res.status(400).send('Invalid client_id');
            }

            // Validate response_type
            if (response_type !== 'code') {
                console.error('[OAuth] Unsupported response_type:', response_type);
                return res.status(400).send('Unsupported response_type');
            }

            // Validate redirect_uri (allow Claude, Gemini, and localhost callbacks)
            let isValidRedirect = false;
            try {
                const parsedRedirect = new URL(redirect_uri);
                const allowedHosts = [
                    'claude.ai',
                    'claude.com',
                    'localhost',
                    '127.0.0.1',
                    'gemini.google.com',
                    'oauth-redirect.googleusercontent.com',
                    'oauth-redirect-sandbox.googleusercontent.com',
                    'oauth-redirect-test.googleusercontent.com'
                ];
                isValidRedirect = allowedHosts.some(
                    (host) => parsedRedirect.hostname === host || parsedRedirect.hostname.endsWith(`.${host}`)
                );
            } catch (e) {
                isValidRedirect = false;
            }

            if (!isValidRedirect) {
                console.error('[OAuth] Invalid redirect_uri:', redirect_uri);
                return res.status(400).send('Invalid redirect_uri');
            }

            // Prune expired authorization codes to prevent unbounded memory growth
            if (!this.authCodes) this.authCodes = new Map();
            const now = Date.now();
            for (const [existingCode, data] of this.authCodes.entries()) {
                if (now - data.created_at > AUTH_CODE_TTL_MS) {
                    this.authCodes.delete(existingCode);
                }
            }

            // Generate cryptographically secure authorization code
            const authCode = crypto.randomBytes(32).toString('base64url');

            // Store auth code with PKCE challenge and 60s TTL
            this.authCodes.set(authCode, {
                client_id,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                scope,
                created_at: now
            });

            console.error('[OAuth] Authorization code generated, redirecting to:', redirect_uri);

            // Redirect back to client with authorization code
            const redirectUrl = new URL(redirect_uri);
            redirectUrl.searchParams.append('code', authCode);
            if (state) redirectUrl.searchParams.append('state', state);

            res.redirect(redirectUrl.toString());
        });

        // OAuth Token Endpoint (supports both Authorization Code and Client Credentials flows)
        app.post('/oauth/token', async (req, res) => {
            console.error('[OAuth] Token request - grant type:', req.body?.grant_type || 'unknown');

            const clientId = process.env.OAUTH_CLIENT_ID;
            const clientSecret = process.env.OAUTH_CLIENT_SECRET;

            if (!clientId || !clientSecret) {
                console.error('[OAuth] Server misconfigured - OAuth credentials not set');
                return res.status(500).json({
                    error: 'server_error',
                    error_description: 'OAuth not configured on server'
                });
            }

            // Extract credentials from Authorization header (Basic Auth) or request body
            let reqClientId, reqClientSecret;
            const authHeader = req.headers.authorization;

            if (authHeader && authHeader.startsWith('Basic ')) {
                const credentials = Buffer.from(authHeader.substring(6), 'base64').toString();
                [reqClientId, reqClientSecret] = credentials.split(':');
            } else {
                reqClientId = req.body?.client_id;
                reqClientSecret = req.body?.client_secret;
            }

            // Validate credentials
            if (reqClientId !== clientId || reqClientSecret !== clientSecret) {
                console.error('[OAuth] Authentication failed - invalid client credentials');
                return res.status(401).json({
                    error: 'invalid_client',
                    error_description: 'Invalid client credentials'
                });
            }

            const grantType = req.body?.grant_type;

            // Handle Authorization Code Grant (with PKCE)
            if (grantType === 'authorization_code') {
                const { code, redirect_uri, code_verifier } = req.body;

                console.error('[OAuth] Authorization code grant - validating code');

                // Validate authorization code presence and 60s TTL
                if (!this.authCodes || !this.authCodes.has(code)) {
                    console.error('[OAuth] Invalid or expired authorization code');
                    return res.status(400).json({
                        error: 'invalid_grant',
                        error_description: 'Invalid or expired authorization code'
                    });
                }

                const authData = this.authCodes.get(code);
                if (Date.now() - authData.created_at > AUTH_CODE_TTL_MS) {
                    this.authCodes.delete(code);
                    console.error('[OAuth] Authorization code expired');
                    return res.status(400).json({
                        error: 'invalid_grant',
                        error_description: 'Invalid or expired authorization code'
                    });
                }

                // Validate PKCE code verifier
                if (authData.code_challenge) {
                    const hash = crypto.createHash('sha256').update(String(code_verifier || '')).digest('base64url');
                    if (hash !== authData.code_challenge) {
                        console.error('[OAuth] PKCE validation failed');
                        return res.status(400).json({
                            error: 'invalid_grant',
                            error_description: 'PKCE validation failed'
                        });
                    }
                }

                // Delete used auth code (one-time use)
                this.authCodes.delete(code);

                // Generate stateless signed access token (30-day TTL)
                const accessToken = this.signAccessToken(reqClientId, authData.scope || 'mcp', 2592000);

                console.error('[OAuth] Signed access token generated from authorization code');

                return res.json({
                    access_token: accessToken,
                    token_type: 'Bearer',
                    expires_in: 2592000,
                    scope: authData.scope || 'mcp'
                });
            }

            // Handle Client Credentials Grant
            if (grantType === 'client_credentials') {
                // Generate stateless signed access token (30-day TTL)
                const accessToken = this.signAccessToken(clientId, 'mcp', 2592000);

                console.error('[OAuth] Signed access token generated via client credentials');

                return res.json({
                    access_token: accessToken,
                    token_type: 'Bearer',
                    expires_in: 2592000,
                    scope: 'mcp'
                });
            }

            // Unsupported grant type
            console.error('[OAuth] Unsupported grant type:', grantType);
            res.status(400).json({
                error: 'unsupported_grant_type',
                error_description: 'Supported grant types: authorization_code, client_credentials'
            });
        });

        // Dynamic client registration endpoint (not supported)
        app.post('/register', (req, res) => {
            console.error('[OAuth] Client registration attempted - not supported');
            res.status(404).json({
                error: 'unsupported_operation',
                error_description: 'Dynamic client registration is not supported. Use static OAuth credentials.'
            });
        });

        // Health check endpoint (enhanced with environment info)
        app.get('/health', (req, res) => {
            res.json({
                status: 'ok',
                service: 'yahoo-mail-mcp',
                version: '3.3.0',
                timestamp: new Date().toISOString(),
                environment: {
                    nodeVersion: process.version,
                    platform: process.platform,
                    emailConfigured: !!process.env.YAHOO_EMAIL,
                    passwordConfigured: !!process.env.YAHOO_APP_PASSWORD,
                    transportMode: process.env.TRANSPORT_MODE || 'stdio'
                }
            });
        });

        const resolveRequestBaseUrl = (req) => {
            if (process.env.PUBLIC_BASE_URL) {
                return process.env.PUBLIC_BASE_URL.replace(/\/+$/, '');
            }
            const host = req.get('host');
            if (!host) return null;
            const forwardedProto = req.headers['x-forwarded-proto'];
            const proto = typeof forwardedProto === 'string' && forwardedProto.trim()
                ? forwardedProto.split(',')[0].trim()
                : (host.startsWith('localhost') || host.startsWith('127.0.0.1') ? 'http' : 'https');
            return `${proto}://${host}`;
        };

        // Short-lived HMAC-signed attachment download endpoint (avoids base64 token bloat in LLM context)
        app.get('/attachments/download', async (req, res) => {
            if (!process.env.OAUTH_CLIENT_SECRET) {
                return res.status(503).json({
                    error: 'service_unavailable',
                    error_description: 'Signed attachment downloads require OAUTH_CLIENT_SECRET to be configured'
                });
            }

            const token = typeof req.query?.token === 'string' ? req.query.token : '';
            const claims = this.verifyAttachmentToken(token);
            if (!claims) {
                return res.status(401).json({
                    error: 'invalid_token',
                    error_description: 'Attachment download link is invalid or has expired'
                });
            }

            try {
                const attachment = await this.fetchAttachmentPayload({
                    uid: claims.uid,
                    folder: claims.folder,
                    partId: claims.partId,
                    filename: claims.filename,
                    maxSizeBytes: DEFAULT_MAX_ATTACHMENT_BYTES
                });

                const safeFilename = String(attachment.filename || 'attachment')
                    .replace(/[\r\n"\\/]/g, '_')
                    .trim() || 'attachment';

                res.setHeader('Content-Type', attachment.contentType || 'application/octet-stream');
                res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
                res.setHeader('Content-Length', String(attachment.size));
                res.setHeader('Cache-Control', 'private, no-store');
                res.setHeader('X-Content-Type-Options', 'nosniff');
                return res.status(200).send(attachment.content);
            } catch (error) {
                console.error('[Attachments] Download failed:', error.message);
                const status = /not found/i.test(error.message) ? 404 : 500;
                return res.status(status).json({
                    error: status === 404 ? 'not_found' : 'download_failed',
                    error_description: error.message
                });
            }
        });

        // Streamable HTTP endpoint for MCP (recommended for Gemini and Claude)
        app.post('/mcp', async (req, res) => {
            try {
                const baseUrl = resolveRequestBaseUrl(req);
                const mcpServer = this.createMcpServer({ baseUrl });
                const transport = new StreamableHTTPServerTransport({
                    sessionIdGenerator: undefined
                });

                res.on('close', () => {
                    transport.close();
                    mcpServer.close();
                });

                await mcpServer.connect(transport);
                await transport.handleRequest(req, res, req.body);
            } catch (error) {
                console.error('[StreamableHTTP] Error handling MCP request:', error);
                if (!res.headersSent) {
                    res.status(500).json({
                        jsonrpc: '2.0',
                        error: {
                            code: -32603,
                            message: 'Internal server error'
                        },
                        id: null
                    });
                }
            }
        });

        app.get('/mcp', (req, res) => {
            res.status(405).json({
                jsonrpc: '2.0',
                error: {
                    code: -32000,
                    message: 'Method not allowed.'
                },
                id: null
            });
        });

        app.delete('/mcp', (req, res) => {
            res.status(405).json({
                jsonrpc: '2.0',
                error: {
                    code: -32000,
                    message: 'Method not allowed.'
                },
                id: null
            });
        });

        // SSE endpoint for MCP
        app.get('/mcp/sse', async (req, res) => {
            try {
                console.error('[SSE] New connection established from:', req.ip);
                console.error('[SSE] Origin:', req.headers.origin);
                console.error('[SSE] User-Agent:', req.headers['user-agent']);

                const baseUrl = resolveRequestBaseUrl(req);
                if (baseUrl && !this.publicBaseUrl) {
                    this.publicBaseUrl = baseUrl;
                }

                const mcpServer = this.createMcpServer({ baseUrl });
                const transport = new SSEServerTransport('/mcp/message', res);

                // Get session ID from transport
                const sessionId = transport.sessionId;
                console.error('[SSE] Session ID:', sessionId);

                // Store the transport for message routing
                this.transports.set(sessionId, transport);

                // Clean up on disconnect
                transport.onclose = () => {
                    console.error('[SSE] Connection closed, cleaning up session:', sessionId);
                    this.transports.delete(sessionId);
                    mcpServer.close().catch(() => {});
                };

                await mcpServer.connect(transport);
                console.error('[SSE] MCP server connected to transport');
            } catch (error) {
                console.error('[SSE] Error connecting transport:', error);
                if (!res.headersSent) {
                    res.status(500).json({ error: error.message });
                }
            }
        });

        // Message endpoint for SSE
        app.post('/mcp/message', async (req, res) => {
            console.error('[SSE] Received message on /mcp/message');
            console.error('[SSE] Active transports:', this.transports.size);

            // Extract session ID from query or headers (body not parsed yet)
            const sessionId = req.query?.sessionId || req.headers['x-session-id'];
            console.error('[SSE] Session ID from request:', sessionId);

            if (sessionId && this.transports.has(sessionId)) {
                const transport = this.transports.get(sessionId);
                console.error('[SSE] Routing message to transport:', sessionId);
                // Let the transport handle the message
                transport.handlePostMessage(req, res);
            } else {
                // If no session ID or transport not found, try the first available transport
                // (for backwards compatibility with single-connection scenario)
                const firstTransport = Array.from(this.transports.values())[0];
                if (firstTransport) {
                    console.error('[SSE] No session ID, using first available transport');
                    firstTransport.handlePostMessage(req, res);
                } else {
                    console.error('[SSE] No active transport found');
                    res.status(404).json({ error: 'No active SSE connection found' });
                }
            }
        });

        // Error handling middleware
        app.use((err, req, res, next) => {
            console.error('[Express] Error:', err);
            res.status(500).json({
                error: 'Internal server error',
                message: err.message
            });
        });

        // Root endpoint
        app.get('/', (req, res) => {
            res.json({
                name: 'Yahoo Mail MCP Server',
                version: '3.3.0',
                description: 'MCP server for Yahoo Mail access via IMAP',
                endpoints: {
                    health: '/health',
                    mcp: '/mcp',
                    sse: '/mcp/sse',
                    message: '/mcp/message',
                    attachmentsDownload: '/attachments/download'
                },
                tools: [
                    'list_emails',
                    'read_email',
                    'get_email_headers',
                    'get_unsubscribe_info',
                    'unsubscribe_email',
                    'get_attachment',
                    'read_attachment_text',
                    'get_thread',
                    'search_emails',
                    'search_all_folders',
                    'get_folder_stats',
                    'list_top_senders',
                    'delete_emails',
                    'archive_emails',
                    'mark_as_read',
                    'mark_as_unread',
                    'flag_emails',
                    'unflag_emails',
                    'move_emails',
                    'list_folders',
                    'create_folder',
                    'create_draft',
                    ...(process.env.ENABLE_SMTP_TOOLS === 'true' ? ['reply_email', 'send_email'] : [])
                ]
            });
        });

        app.listen(port, () => {
            console.error(`Yahoo Mail MCP server running on port ${port}`);
            console.error(`SSE endpoint: http://localhost:${port}/mcp/sse`);
            console.error(`Health check: http://localhost:${port}/health`);
        });
    }
}

export { YahooMailMCPServer };

// Start the server only when executed directly (not when imported by tests)
const isMainModule = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMainModule) {
    const server = new YahooMailMCPServer();
    server.run().catch(console.error);
}
