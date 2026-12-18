// server.js - Hardened Full-Stack REST API & Web Server for InternShield AI
import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

import { CONFIG } from './config.js';
import { analyzeAdvertisementText } from './lib/ad-intelligence.js';
import { analyzeWebsiteUrl } from './lib/website-intelligence.js';
import { verifyCompanyRegistry } from './lib/company-verification.js';
import { searchRedditScamReports } from './lib/reddit-scam-research.js';
import { compareSources } from './lib/cross-source-matcher.js';
import { EvidenceLedger } from './lib/evidence-ledger.js';
import { calculateRiskAssessment } from './lib/scoring-engine.js';
import { aiAdjudicator } from './lib/ai-adjudication.js';
import { storage } from './lib/storage.js';
import {
  authenticateUser,
  registerUser,
  getUserFromRequest,
  checkAccess,
  generateToken
} from './lib/auth.js';
import {
  rateLimiter,
  getClientIp,
  applySecurityHeaders,
  sanitizeInput,
  isSafeStaticPath,
  formatSafeError
} from './lib/security.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=UTF-8',
  '.css': 'text/css; charset=UTF-8',
  '.js': 'application/javascript; charset=UTF-8',
  '.json': 'application/json; charset=UTF-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

// Helper to safely parse incoming JSON body with strict size limit
function parseJsonBody(req, maxSize = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString();
      if (body.length > maxSize) {
        reject(new Error('Payload Too Large: Maximum allowed request size is 2MB'));
      }
    });
    req.on('end', () => {
      if (!body.trim()) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Malformed JSON payload'));
      }
    });
    req.on('error', reject);
  });
}

// Send JSON Response with security headers
function sendJson(res, statusCode, data, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=UTF-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

// Main HTTP Server
const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;
  const method = req.method;
  const clientIp = getClientIp(req);

  // Apply security headers to every response
  applySecurityHeaders(res);

  // Handle CORS preflight
  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400'
    });
    return res.end();
  }

  // API Routes
  if (pathname.startsWith('/api/')) {
    try {
      // Rate Limiting Enforcement
      let limitType = 'GENERAL_API';
      if (pathname.startsWith('/api/auth/')) {
        limitType = 'AUTH_ENDPOINTS';
      } else if (pathname === '/api/analyze') {
        limitType = 'ANALYZE_ENDPOINT';
      }

      const rateCheck = rateLimiter.isRateLimited(clientIp, limitType);
      if (rateCheck.limited) {
        return sendJson(res, 429, {
          error: 'Rate limit exceeded. Too many requests, please slow down.',
          retryAfter: rateCheck.retryAfter
        }, { 'Retry-After': String(rateCheck.retryAfter) });
      }

      // ==========================================
      // AUTHENTICATION & ACCESS CONTROL ROUTES
      // ==========================================

      // POST /api/auth/login
      if (pathname === '/api/auth/login' && method === 'POST') {
        const body = await parseJsonBody(req, 64 * 1024);
        const username = sanitizeInput(body.username, 50);
        const password = String(body.password || '');

        const user = await authenticateUser(username, password);
        if (!user) {
          return sendJson(res, 401, { error: 'Invalid username or password' });
        }

        const token = generateToken(user);
        const cookieHeader = `internshield_token=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${CONFIG.AUTH.TOKEN_EXPIRY_HOURS * 3600}`;

        return sendJson(res, 200, {
          success: true,
          token,
          user: { id: user.id, username: user.username, role: user.role }
        }, { 'Set-Cookie': cookieHeader });
      }

      // POST /api/auth/register
      if (pathname === '/api/auth/register' && method === 'POST') {
        const body = await parseJsonBody(req, 64 * 1024);
        const username = sanitizeInput(body.username, 30);
        const password = String(body.password || '');

        try {
          const newUser = await registerUser(username, password, 'user');
          const token = generateToken(newUser);
          const cookieHeader = `internshield_token=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${CONFIG.AUTH.TOKEN_EXPIRY_HOURS * 3600}`;

          return sendJson(res, 201, {
            success: true,
            token,
            user: { id: newUser.id, username: newUser.username, role: newUser.role }
          }, { 'Set-Cookie': cookieHeader });
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }

      // GET /api/auth/me - Current User Session
      if (pathname === '/api/auth/me' && method === 'GET') {
        const user = getUserFromRequest(req);
        if (!user) {
          return sendJson(res, 200, { authenticated: false, user: null });
        }
        return sendJson(res, 200, {
          authenticated: true,
          user: { id: user.id, username: user.username, role: user.role }
        });
      }

      // POST /api/auth/logout
      if (pathname === '/api/auth/logout' && method === 'POST') {
        const clearCookie = `internshield_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;
        return sendJson(res, 200, { success: true, message: 'Logged out successfully' }, { 'Set-Cookie': clearCookie });
      }

      // ==========================================
      // CORE INVESTIGATION ENGINE
      // ==========================================

      // 1. POST /api/analyze - Multi-Source Investigation Engine
      if (pathname === '/api/analyze' && method === 'POST') {
        const body = await parseJsonBody(req, CONFIG.SSRF_CONFIG.MAX_RESPONSE_SIZE_BYTES);
        
        // Strict Input Sanitization
        const rawAdText = sanitizeInput(body.adText || '', 20000);
        const rawUrl = sanitizeInput(body.url || '', 2048);
        const customCompanyName = sanitizeInput(body.customCompanyName || '', 100);

        const hasAd = Boolean(rawAdText && rawAdText.trim().length > 0);
        const hasUrl = Boolean(rawUrl && rawUrl.trim().length > 0);

        if (!hasAd && !hasUrl) {
          return sendJson(res, 400, {
            error: 'At least one input (advertisement text or internship URL) must be provided.'
          });
        }

        // Initialize Evidence Ledger
        const evidenceLedger = new EvidenceLedger();

        // Step A: Advertisement Intelligence
        const adResult = analyzeAdvertisementText(rawAdText);
        if (adResult.hasAd) {
          for (const f of adResult.findings) {
            evidenceLedger.addEntry({
              id: f.id,
              category: 'ADVERTISEMENT',
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
              sourceName: f.source,
              sourceTier: f.sourceTier,
              whyItMatters: f.whyItMatters,
              recommendation: f.recommendation
            });
          }
        }

        // Resolve Company Name candidate safely
        let detectedCompany = customCompanyName || adResult?.extractedData?.companyName || null;

        // Step B: Website Intelligence (SSRF Protected)
        const webResult = await analyzeWebsiteUrl(rawUrl, detectedCompany);
        if (webResult.hasUrl) {
          for (const f of webResult.findings) {
            evidenceLedger.addEntry({
              id: f.id,
              category: 'URL_DOMAIN',
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
              sourceName: f.source,
              sourceTier: f.sourceTier,
              whyItMatters: f.whyItMatters,
              recommendation: f.recommendation
            });
          }
          if (webResult.positiveIndicators) {
            for (const p of webResult.positiveIndicators) {
              evidenceLedger.addEntry({
                id: p.id,
                category: 'URL_DOMAIN',
                title: p.title,
                severity: 'POSITIVE',
                evidence: p.description,
                sourceName: p.source,
                sourceTier: p.sourceTier,
                status: 'CONFIRMED'
              });
            }
          }
        }

        // Infer company name from domain if not provided
        if (!detectedCompany && webResult.hasUrl && webResult.data?.finalDomain) {
          const domainParts = webResult.data.finalDomain.split('.');
          if (domainParts.length >= 2) {
            detectedCompany = domainParts[domainParts.length - 2];
            detectedCompany = detectedCompany.charAt(0).toUpperCase() + detectedCompany.slice(1);
          }
        }

        // Step C: Government Registry Lookups
        const govResult = await verifyCompanyRegistry(detectedCompany);
        if (govResult.findings) {
          for (const f of govResult.findings) {
            evidenceLedger.addEntry({
              id: f.id,
              category: 'OFFICIAL_REGISTRY',
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
              sourceName: f.source,
              sourceTier: f.sourceTier,
              whyItMatters: f.whyItMatters,
              recommendation: f.recommendation
            });
          }
        }
        if (govResult.positiveIndicators) {
          for (const p of govResult.positiveIndicators) {
            evidenceLedger.addEntry({
              id: 'GOV_REGISTRY_VERIFIED',
              category: 'OFFICIAL_REGISTRY',
              title: p.title,
              severity: 'POSITIVE',
              evidence: p.description,
              sourceName: p.source,
              sourceTier: p.sourceTier,
              status: 'CONFIRMED'
            });
          }
        }

        // Step D: Reddit Community Scam Intelligence
        const redditResult = await searchRedditScamReports(detectedCompany, adResult?.extractedData?.recruiter);
        if (redditResult.findings) {
          for (const f of redditResult.findings) {
            evidenceLedger.addEntry({
              id: f.id,
              category: 'REDDIT_COMMUNITY',
              title: f.title,
              severity: f.severity,
              evidence: f.evidence,
              sourceName: f.source,
              sourceTier: f.sourceTier,
              whyItMatters: f.whyItMatters,
              recommendation: f.recommendation
            });
          }
        }

        // Step E: Cross-Source Comparison
        const crossComparison = compareSources(adResult, webResult);
        if (crossComparison.contradictions) {
          for (const c of crossComparison.contradictions) {
            evidenceLedger.addEntry({
              id: 'CROSS_SOURCE_CONTRADICTION',
              category: 'IMPERSONATION',
              title: c.field,
              severity: c.severity,
              evidence: c.description,
              sourceName: 'Cross-Source Comparison Engine',
              sourceTier: 'Tier 1',
              whyItMatters: c.whyItMatters,
              recommendation: c.recommendation
            });
          }
        }

        // Step F: Base Risk Score Calculation
        const baseScoreData = calculateRiskAssessment(evidenceLedger, hasAd || hasUrl);

        // Step G: AI Evidence Adjudication Layer
        const adjudicatedResult = await aiAdjudicator.adjudicate({
          adAnalysis: adResult,
          websiteAnalysis: webResult,
          companyVerification: govResult,
          redditResearch: redditResult,
          crossSourceComparison: crossComparison,
          evidenceLedger,
          baseScoreData
        });

        // Step H: Save Scan Record to Persistent Storage
        const currentUser = getUserFromRequest(req);
        await storage.saveScan({
          companyName: detectedCompany || 'Unspecified Entity',
          internshipTitle: adjudicatedResult.opportunity?.internship_title || 'Internship Opportunity',
          riskCategory: adjudicatedResult.assessment.risk_category,
          riskScore: adjudicatedResult.assessment.risk_score,
          confidenceLevel: adjudicatedResult.assessment.confidence_level,
          userId: currentUser?.id || 'anonymous',
          inputSummary: { hasAd, hasUrl, url: rawUrl || null },
          fullReport: adjudicatedResult
        });

        return sendJson(res, 200, adjudicatedResult);
      }

      // 1b. POST /api/inspect-url - Instant Safe URL Pre-Inspection
      if (pathname === '/api/inspect-url' && method === 'POST') {
        const body = await parseJsonBody(req, 64 * 1024);
        const rawUrl = sanitizeInput(body.url || '', 2048);
        const claimedCompany = sanitizeInput(body.companyName || '', 100);

        if (!rawUrl) {
          return sendJson(res, 400, { error: 'Please paste a valid HTTP or HTTPS URL to inspect.' });
        }

        const webResult = await analyzeWebsiteUrl(rawUrl, claimedCompany || null);
        return sendJson(res, 200, webResult);
      }

      // ==========================================
      // HISTORY ROUTES
      // ==========================================

      // 2. GET /api/history
      if (pathname === '/api/history' && method === 'GET') {
        const history = await storage.getHistory();
        return sendJson(res, 200, { history });
      }

      // 3. DELETE /api/history/:id (Protected: Requires Authenticated User or Admin)
      if (pathname.startsWith('/api/history/') && method === 'DELETE') {
        const access = checkAccess(req);
        if (!access.authorized) {
          return sendJson(res, access.status, { error: access.error });
        }

        const id = sanitizeInput(pathname.replace('/api/history/', ''), 100);
        const result = await storage.deleteHistoryItem(id);
        return sendJson(res, 200, result);
      }

      // ==========================================
      // COMMUNITY SCAM REPORTS
      // ==========================================

      // 4. GET & POST /api/community-reports
      if (pathname === '/api/community-reports') {
        if (method === 'GET') {
          const reports = await storage.getCommunityReports();
          return sendJson(res, 200, { reports });
        }
        if (method === 'POST') {
          const body = await parseJsonBody(req, 128 * 1024);
          
          // Sanitize form inputs
          const cleanReport = {
            companyName: sanitizeInput(body.companyName, 100),
            internshipTitle: sanitizeInput(body.internshipTitle, 100),
            scamType: sanitizeInput(body.scamType, 50),
            feeDemanded: sanitizeInput(body.feeDemanded, 50),
            description: sanitizeInput(body.description, 2000)
          };

          if (!cleanReport.companyName || !cleanReport.description) {
            return sendJson(res, 400, { error: 'Company name and description are required.' });
          }

          const newReport = await storage.submitCommunityReport(cleanReport);
          return sendJson(res, 201, { success: true, report: newReport });
        }
      }

      // 5. POST /api/community-reports/:id/upvote
      if (pathname.startsWith('/api/community-reports/') && pathname.endsWith('/upvote') && method === 'POST') {
        const id = sanitizeInput(pathname.split('/')[3], 50);
        const updated = await storage.upvoteCommunityReport(id);
        return sendJson(res, 200, { success: true, report: updated });
      }

      // ==========================================
      // PROTECTED ADMIN CONFIGURATION ROUTES
      // ==========================================

      // 6. GET & POST /api/config (STRICTLY ADMIN ONLY)
      if (pathname === '/api/config') {
        // Enforce Admin RBAC Check
        const access = checkAccess(req, 'admin');
        if (!access.authorized) {
          return sendJson(res, access.status, { error: access.error });
        }

        if (method === 'GET') {
          // Never expose plaintext API keys - only return masked metadata
          return sendJson(res, 200, {
            anthropicConfigured: aiAdjudicator.isConfigured(),
            anthropicKeyMasked: CONFIG.API_KEYS.ANTHROPIC_API_KEY ? `${CONFIG.API_KEYS.ANTHROPIC_API_KEY.slice(0, 7)}...${CONFIG.API_KEYS.ANTHROPIC_API_KEY.slice(-4)}` : '',
            supabaseConfigured: storage.isSupabaseConfigured(),
            supabaseUrlMasked: CONFIG.API_KEYS.SUPABASE_URL ? `${CONFIG.API_KEYS.SUPABASE_URL.slice(0, 16)}...` : '',
            scoringWeights: CONFIG.INDICATOR_WEIGHTS,
            nodeEnv: CONFIG.NODE_ENV,
            debugMode: CONFIG.DEBUG
          });
        }

        if (method === 'POST') {
          const body = await parseJsonBody(req, 64 * 1024);
          
          if (body.anthropicApiKey !== undefined) {
            const cleanKey = sanitizeInput(body.anthropicApiKey, 200);
            aiAdjudicator.updateApiKey(cleanKey);
          }
          if (body.supabaseUrl !== undefined || body.supabaseKey !== undefined) {
            const cleanUrl = sanitizeInput(body.supabaseUrl || '', 300);
            const cleanKey = sanitizeInput(body.supabaseKey || '', 500);
            storage.updateCredentials(cleanUrl, cleanKey);
          }

          const supabaseTest = await storage.testSupabaseConnection();

          return sendJson(res, 200, {
            success: true,
            anthropicConfigured: aiAdjudicator.isConfigured(),
            supabaseConfigured: storage.isSupabaseConfigured(),
            supabaseTest
          });
        }
      }

      // 7. GET /api/health
      if (pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'UP',
          uptime: process.uptime(),
          nodeVersion: process.version,
          environment: CONFIG.NODE_ENV,
          debugMode: CONFIG.DEBUG,
          timestamp: new Date().toISOString()
        });
      }

      return sendJson(res, 404, { error: 'API route not found' });
    } catch (err) {
      console.error('[API Server Error]:', err.message);
      // Turn off debug: never leak stack traces to client
      const safeErr = formatSafeError(err);
      return sendJson(res, 500, safeErr);
    }
  }

  // ==========================================
  // HARDENED STATIC FILE SERVING
  // ==========================================

  let reqPath = pathname === '/' ? '/index.html' : pathname;

  // Path Traversal & Dotfile Protection Guard
  if (!isSafeStaticPath(PUBLIC_DIR, reqPath)) {
    applySecurityHeaders(res);
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=UTF-8' });
    return res.end('403 Forbidden: Invalid file path');
  }

  const filePath = path.join(PUBLIC_DIR, path.normalize(reqPath));

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      applySecurityHeaders(res);
      res.writeHead(404, { 'Content-Type': 'text/html; charset=UTF-8' });
      return res.end('<h1>404 Not Found</h1><p>The requested resource does not exist.</p>');
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext];

    // Only serve strictly whitelisted MIME types
    if (!contentType) {
      applySecurityHeaders(res);
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=UTF-8' });
      return res.end('403 Forbidden: File type not permitted');
    }

    applySecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400'
    });

    const stream = fs.createReadStream(filePath);
    stream.pipe(res);
  });
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`[SERVER ERROR] Port ${CONFIG.PORT} is already in use. Stop the existing process or change PORT in .env.`);
    process.exit(1);
  }
  console.error('[SERVER ERROR]', err.message);
  process.exit(1);
});

server.listen(CONFIG.PORT, () => {
  console.log(`=======================================================`);
  console.log(`  InternShield AI — Detection Platform Server (SECURED)`);
  console.log(`  Access URL: http://localhost:${CONFIG.PORT}`);
  console.log(`  Environment: ${CONFIG.NODE_ENV} (Debug Mode: ${CONFIG.DEBUG ? 'ON' : 'OFF'})`);
  console.log(`  Security Headers & Rate Limiting: ACTIVE`);
  console.log(`=======================================================`);
});
