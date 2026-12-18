// config.js - Configuration, Scoring Weights, Security Flags & Environment Loader
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Zero-dependency native .env loader
function loadEnv() {
  const envPath = path.join(__dirname, '.env');
  if (fs.existsSync(envPath)) {
    try {
      const content = fs.readFileSync(envPath, 'utf-8');
      const lines = content.split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eqIdx = trimmed.indexOf('=');
        if (eqIdx !== -1) {
          const key = trimmed.slice(0, eqIdx).trim();
          let val = trimmed.slice(eqIdx + 1).trim();
          // Remove wrapping quotes if present
          if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
          }
          if (process.env[key] === undefined) {
            process.env[key] = val;
          }
        }
      }
    } catch (e) {
      console.warn('Notice: Unable to parse .env file:', e.message);
    }
  }
}

// Load environment variables
loadEnv();

// Generate fallback ephemeral session secret if not specified
const fallbackSecret = crypto.randomBytes(32).toString('hex');
const rawSessionSecret = process.env.SESSION_SECRET || fallbackSecret;

export const CONFIG = {
  PORT: parseInt(process.env.PORT, 10) || 3000,
  NODE_ENV: process.env.NODE_ENV || 'production',
  DEBUG: process.env.DEBUG === 'true', // Production debug mode is OFF by default
  DATA_DIR: path.join(__dirname, 'data'),
  
  // Security & Authentication Configuration
  AUTH: {
    SESSION_SECRET: rawSessionSecret,
    TOKEN_EXPIRY_HOURS: 24,
    ADMIN_USERNAME: process.env.ADMIN_USERNAME || 'admin',
    ADMIN_DEFAULT_PASSWORD: process.env.ADMIN_PASSWORD || 'InternShieldSecure2026!'
  },

  // Rate Limiting (Sliding Window / Token Bucket)
  RATE_LIMITS: {
    AUTH_ENDPOINTS: { windowMs: 5 * 60 * 1000, maxRequests: 10 },    // 10 attempts per 5 mins
    ANALYZE_ENDPOINT: { windowMs: 60 * 1000, maxRequests: 25 },       // 25 scans per min
    GENERAL_API: { windowMs: 60 * 1000, maxRequests: 120 }            // 120 calls per min
  },

  // Scoring thresholds
  RISK_THRESHOLDS: {
    LOWER_RISK: { min: 0, max: 24, label: 'Lower Observed Risk', color: '#10b981', badge: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40' },
    CAUTION: { min: 25, max: 49, label: 'Caution Recommended', color: '#f59e0b', badge: 'bg-amber-500/20 text-amber-400 border-amber-500/40' },
    HIGH_CONCERN: { min: 50, max: 74, label: 'High Concern', color: '#f97316', badge: 'bg-orange-500/20 text-orange-400 border-orange-500/40' },
    VERY_HIGH_CONCERN: { min: 75, max: 100, label: 'Very High Concern', color: '#ef4444', badge: 'bg-rose-500/20 text-rose-400 border-rose-500/40' },
    INSUFFICIENT_EVIDENCE: { min: 0, max: 0, label: 'Insufficient Evidence', color: '#94a3b8', badge: 'bg-slate-500/20 text-slate-300 border-slate-500/40' }
  },

  // Configurable indicator weights (0-100 base scale points)
  INDICATOR_WEIGHTS: {
    UPFRONT_PAYMENT_DEMANDED: 45,        // Strongest fraud indicator
    COMPANY_IMPERSONATION: 40,           // Severe fraud indicator
    MATERIAL_CONTRADICTION: 28,          // Advertisement vs URL conflict
    SUSPICIOUS_LOOKALIKE_DOMAIN: 25,     // Typo-squatting or brand spoofing
    FREE_FORM_FOR_CORPORATE: 22,         // Google Forms / Typeform used by claimed Fortune 500
    REDDIT_SCAM_CORROBORATION: 25,       // Recent scam complaints on Reddit
    GOV_REGISTRY_CONTRADICTION: 25,      // Company registration dissolved / claimed active
    UNREALISTIC_EARNINGS_PROMISE: 18,    // eg. "$5000/week no experience needed"
    GUARANTEED_JOB_PLACEMENT: 15,        // Unrealistic guaranteed employment guarantee
    URGENCY_FOMO_PRESSURE: 12,           // "Apply within 1 hour", "Only 2 seats left"
    UNVERIFIED_RECRUITER_CONTACT: 10,    // Personal WhatsApp/Gmail instead of corporate email
    SUSPICIOUS_PAYMENT_KEYWORDS: 20,     // Security deposit, training fee, laptop insurance
    POOR_SPELLING_FORMATTING: 5,         // Weak indicator, low weight
    NEW_DOMAIN_UNFAMILIAR: 8             // Mild indicator, not definitive
  },

  // Mitigation / Positive weights (reduces uncertainty, but cannot cancel hard fraud)
  POSITIVE_WEIGHTS: {
    OFFICIAL_CAREER_PORTAL_MATCH: 25,
    VERIFIED_GOV_REGISTRY_ACTIVE: 15,
    MATCHING_CORPORATE_EMAIL_DOMAIN: 15,
    OFFICIAL_LINKEDIN_ESTABLISHED: 10
  },

  // SSRF Protection settings
  SSRF_CONFIG: {
    MAX_REDIRECTS: 5,
    TIMEOUT_MS: 8000,
    MAX_RESPONSE_SIZE_BYTES: 2 * 1024 * 1024, // 2MB
    ALLOWED_PROTOCOLS: ['http:', 'https:']
  },

  // API Credentials (strictly kept on backend, never leaked to client)
  API_KEYS: {
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY || '',
    SUPABASE_URL: process.env.SUPABASE_URL || '',
    SUPABASE_KEY: process.env.SUPABASE_KEY || ''
  }
};
