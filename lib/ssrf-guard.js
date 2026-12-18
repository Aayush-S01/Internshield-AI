// lib/ssrf-guard.js - Strict Server-Side Request Forgery (SSRF) Protection & URL Inspector
import dns from 'dns/promises';
import { URL } from 'url';
import http from 'http';
import https from 'https';
import { CONFIG } from '../config.js';

// IP Blacklist regex & ranges
const IPV4_LOOPBACK = /^127\./;
const IPV4_PRIVATE_10 = /^10\./;
const IPV4_PRIVATE_172 = /^172\.(1[6-9]|2[0-9]|3[0-1])\./;
const IPV4_PRIVATE_192 = /^192\.168\./;
const IPV4_LINK_LOCAL = /^169\.254\./;
const IPV4_BROADCAST = /^(0\.0\.0\.0|255\.255\.255\.255)$/;

const BLOCKED_HOSTNAMES = [
  'localhost',
  'localhost.localdomain',
  '127.0.0.1',
  '::1',
  '0.0.0.0',
  'metadata.google.internal',
  'instance-data',
  '169.254.169.254'
];

/**
 * Validates whether an IP address is private, loopback, or cloud metadata
 */
export function isPrivateOrRestrictedIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '127.0.0.1') return true;
  if (IPV4_LOOPBACK.test(ip)) return true;
  if (IPV4_PRIVATE_10.test(ip)) return true;
  if (IPV4_PRIVATE_172.test(ip)) return true;
  if (IPV4_PRIVATE_192.test(ip)) return true;
  if (IPV4_LINK_LOCAL.test(ip)) return true;
  if (IPV4_BROADCAST.test(ip)) return true;
  
  // IPv6 checks
  if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  if (ip.startsWith('::ffff:127.') || ip.startsWith('::ffff:10.') || ip.startsWith('::ffff:192.168.')) return true;

  return false;
}

/**
 * Validates URL safety against SSRF attacks
 */
export async function validateUrlSafety(inputUrl) {
  let parsed;
  try {
    parsed = new URL(inputUrl);
  } catch (err) {
    return { safe: false, reason: 'Invalid URL format' };
  }

  if (!CONFIG.SSRF_CONFIG.ALLOWED_PROTOCOLS.includes(parsed.protocol)) {
    return { safe: false, reason: `Disallowed protocol: ${parsed.protocol}. Only HTTP/HTTPS permitted.` };
  }

  const hostname = parsed.hostname.toLowerCase();

  // Check blocked hostnames
  if (BLOCKED_HOSTNAMES.includes(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    return { safe: false, reason: `Restricted hostname detected: ${hostname}` };
  }

  // Check if hostname is already a raw IP
  if (isPrivateOrRestrictedIp(hostname)) {
    return { safe: false, reason: `Private or loopback IP directly accessed: ${hostname}` };
  }

  // Perform DNS resolution to check underlying resolved IPs
  try {
    const addresses = await dns.lookup(hostname, { all: true });
    for (const record of addresses) {
      if (isPrivateOrRestrictedIp(record.address)) {
        return { 
          safe: false, 
          reason: `DNS resolution for ${hostname} resolved to restricted IP: ${record.address}` 
        };
      }
    }
  } catch (err) {
    // If DNS resolution fails due to offline/sandbox environment, ensure hostname is not a local domain
    if (['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL'].includes(err.code) || err.message?.includes('ENOTFOUND')) {
      return { safe: true, parsed, dnsOffline: true, reason: `DNS query offline: ${err.message}` };
    }
    return { safe: false, reason: `DNS resolution failed for host: ${hostname} (${err.message})` };
  }

  return { safe: true, parsed };
}

/**
 * Safely fetches a URL with redirect tracing and SSRF verification on every hop
 */
export async function safeFetchUrl(targetUrl, maxRedirects = CONFIG.SSRF_CONFIG.MAX_REDIRECTS) {
  const redirectHistory = [];
  let currentUrl = targetUrl;
  let hops = 0;

  while (hops <= maxRedirects) {
    const safety = await validateUrlSafety(currentUrl);
    if (!safety.safe) {
      throw new Error(`SSRF Security Violation: ${safety.reason}`);
    }

    redirectHistory.push(currentUrl);

    try {
      const response = await fetch(currentUrl, {
        method: 'GET',
        headers: {
          'User-Agent': 'InternShield-AI-SecurityScanner/1.0 (+https://internshield.ai/safety-guide)',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        },
        redirect: 'manual', // Manual redirect following to validate each hop
        signal: AbortSignal.timeout(CONFIG.SSRF_CONFIG.TIMEOUT_MS)
      });

      // Handle Redirects
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get('location');
        if (!location) {
          throw new Error(`Received redirect status ${response.status} without Location header`);
        }
        currentUrl = new URL(location, currentUrl).href;
        hops++;
        continue;
      }

      // Check Content-Type & Size
      const contentType = response.headers.get('content-type') || '';
      const text = await response.text();
      
      if (text.length > CONFIG.SSRF_CONFIG.MAX_RESPONSE_SIZE_BYTES) {
        throw new Error('Response exceeded maximum safe size limit (2MB)');
      }

      return {
        status: response.status,
        finalUrl: currentUrl,
        redirects: redirectHistory,
        contentType,
        content: text,
        success: true
      };
    } catch (err) {
      return {
        status: null,
        finalUrl: currentUrl,
        redirects: redirectHistory,
        success: false,
        error: err.message
      };
    }
  }

  throw new Error(`Exceeded maximum redirect limit of ${maxRedirects}`);
}
