// lib/security.js - Enterprise Security Middleware, Rate Limiting, Input Sanitization & Headers
import path from 'path';
import { CONFIG } from '../config.js';

// In-Memory Sliding Window Rate Limiter
class RateLimiter {
  constructor() {
    this.hits = new Map(); // key -> [timestamps]
    // Clean up expired keys every 60 seconds
    setInterval(() => this.cleanup(), 60000).unref();
  }

  isRateLimited(ip, endpointType = 'GENERAL_API') {
    const rule = CONFIG.RATE_LIMITS[endpointType] || CONFIG.RATE_LIMITS.GENERAL_API;
    const now = Date.now();
    const windowStart = now - rule.windowMs;
    const key = `${endpointType}:${ip}`;

    let timestamps = this.hits.get(key) || [];
    // Keep only timestamps within current window
    timestamps = timestamps.filter(ts => ts > windowStart);

    if (timestamps.length >= rule.maxRequests) {
      const oldestHit = timestamps[0];
      const retryAfterSec = Math.ceil((oldestHit + rule.windowMs - now) / 1000);
      return { limited: true, retryAfter: Math.max(1, retryAfterSec) };
    }

    timestamps.push(now);
    this.hits.set(key, timestamps);
    return { limited: false };
  }

  cleanup() {
    const now = Date.now();
    for (const [key, timestamps] of this.hits.entries()) {
      const type = key.split(':')[0];
      const rule = CONFIG.RATE_LIMITS[type] || CONFIG.RATE_LIMITS.GENERAL_API;
      const valid = timestamps.filter(ts => ts > now - rule.windowMs);
      if (valid.length === 0) {
        this.hits.delete(key);
      } else {
        this.hits.set(key, valid);
      }
    }
  }
}

export const rateLimiter = new RateLimiter();

/**
 * Extracts client IP address safely considering reverse proxies
 */
export function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

/**
 * Injects Strict HTTP Security Headers into outgoing response
 */
export function applySecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob: https:",
    "connect-src 'self' https:",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join('; '));

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  
  // Explicitly remove fingerprinting headers
  res.removeHeader('X-Powered-By');
  res.removeHeader('Server');
}

/**
 * Sanitizes user input string against XSS and script injection attacks
 */
export function sanitizeInput(input, maxLength = 5000) {
  if (input === null || input === undefined) return '';
  if (typeof input !== 'string') {
    return String(input).slice(0, maxLength);
  }

  let sanitized = input.trim();

  // Remove null bytes
  sanitized = sanitized.replace(/\0/g, '');

  // Strip script tags and event handlers
  sanitized = sanitized.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '');
  sanitized = sanitized.replace(/<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi, '');
  sanitized = sanitized.replace(/<object\b[^<]*(?:(?!<\/object>)<[^<]*)*<\/object>/gi, '');
  sanitized = sanitized.replace(/<embed\b[^<]*(?:(?!<\/embed>)<[^<]*)*<\/embed>/gi, '');
  sanitized = sanitized.replace(/javascript\s*:/gi, '');
  sanitized = sanitized.replace(/vbscript\s*:/gi, '');
  sanitized = sanitized.replace(/on\w+\s*=/gi, '');

  // Enforce maximum length
  return sanitized.slice(0, maxLength);
}

/**
 * Strict path traversal check for static file serving
 */
export function isSafeStaticPath(baseDir, requestedPath) {
  // Reject encoded dot-dot or null-byte attacks
  if (requestedPath.includes('\0') || requestedPath.includes('%00') || requestedPath.includes('..')) {
    return false;
  }

  // Prevent accessing dotfiles (.env, .git)
  const segments = requestedPath.split(/[\/\\]/);
  if (segments.some(s => s.startsWith('.') && s !== '.' && s !== '..')) {
    return false;
  }

  const normalized = path.normalize(path.join(baseDir, requestedPath));
  return normalized.startsWith(baseDir);
}

/**
 * Production-Safe Error Sanitizer (Hides stack traces and sensitive paths)
 */
export function formatSafeError(err) {
  if (CONFIG.DEBUG) {
    return {
      error: err.message || 'Internal Error',
      stack: err.stack
    };
  }
  
  // Production safe message
  return {
    error: err.userFriendlyMessage || err.message || 'An unexpected error occurred. Please try again.',
    code: err.code || 'INTERNAL_ERROR'
  };
}
