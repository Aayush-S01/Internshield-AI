// test/security-audit.js - Comprehensive Security & Vulnerability Audit Suite
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';

import { CONFIG } from '../config.js';
import { hashPassword, verifyPassword, generateToken, verifyToken, registerUser, authenticateUser } from '../lib/auth.js';
import { sanitizeInput, isSafeStaticPath, rateLimiter, applySecurityHeaders } from '../lib/security.js';
import { validateUrlSafety } from '../lib/ssrf-guard.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

let passedTests = 0;
let totalTests = 0;

function assertTest(title, condition, details = '') {
  totalTests++;
  if (condition) {
    passedTests++;
    console.log(`  [PASS] ${title}`);
  } else {
    console.error(`  [FAIL] ${title} - Details: ${details}`);
  }
}

async function runSecurityAudit() {
  console.log(`\n=============================================================`);
  console.log(`  InternShield AI — Comprehensive Security Audit Suite       `);
  console.log(`=============================================================\n`);

  // 1. Environment & Secrets Leak Check
  console.log('--- 1. Environment & Leaked Secrets Check ---');
  const gitignoreContent = await fs.readFile(path.join(ROOT_DIR, '.gitignore'), 'utf-8');
  assertTest('.gitignore excludes .env', gitignoreContent.includes('.env'));
  assertTest('.gitignore excludes database JSON data', gitignoreContent.includes('data/*.json'));
  assertTest('Debug Mode is Disabled (Off)', CONFIG.DEBUG === false);
  assertTest('Node Environment is Production', CONFIG.NODE_ENV === 'production');

  // 2. Cryptographic Password Hashing & Timing-Attack Defense
  console.log('\n--- 2. Cryptographic Password & Session Verification ---');
  const testPassword = 'StudentSecurePassword2026!';
  const hashedPassword = hashPassword(testPassword);
  
  assertTest('Password is not stored in plaintext', hashedPassword !== testPassword);
  assertTest('Hash includes cryptographic salt (salt:hash format)', hashedPassword.includes(':') && hashedPassword.split(':')[0].length === 32);
  assertTest('Hash verifies matching password successfully', verifyPassword(testPassword, hashedPassword) === true);
  assertTest('Hash rejects incorrect password', verifyPassword('WrongPassword', hashedPassword) === false);

  // Token testing
  const dummyUser = { id: 'usr-test', username: 'teststudent', role: 'user' };
  const token = generateToken(dummyUser);
  const verified = verifyToken(token);
  assertTest('HMAC-SHA256 Token verifies successfully', verified && verified.username === dummyUser.username);
  
  const tamperedToken = token.slice(0, -4) + 'abcd';
  assertTest('Tampered Token is rejected (Invalid Signature)', verifyToken(tamperedToken) === null);

  // 3. SSRF Guard & Cloud Metadata Protection
  console.log('\n--- 3. SSRF & Internal Network Boundaries ---');
  const loopbackCheck = await validateUrlSafety('http://127.0.0.1:8080/internal');
  assertTest('Blocks localhost / 127.0.0.1 access', loopbackCheck.safe === false);

  const metadataCheck = await validateUrlSafety('http://169.254.169.254/latest/meta-data/');
  assertTest('Blocks AWS/Cloud metadata access (169.254.169.254)', metadataCheck.safe === false);

  const privateSubnetCheck = await validateUrlSafety('http://192.168.1.1/router');
  assertTest('Blocks private LAN subnets (192.168.x.x)', privateSubnetCheck.safe === false);

  const publicUrlCheck = await validateUrlSafety('https://careers.microsoft.com');
  assertTest('Permits safe public HTTPS domain', publicUrlCheck.safe === true);

  // 4. Path Traversal & Dotfile Exposure Guard
  console.log('\n--- 4. Path Traversal & Static Asset Security ---');
  const publicDir = path.join(ROOT_DIR, 'public');
  assertTest('Blocks dot-dot path traversal (../../.env)', isSafeStaticPath(publicDir, '../../.env') === false);
  assertTest('Blocks dotfile access (.git/config)', isSafeStaticPath(publicDir, '.git/config') === false);
  assertTest('Blocks null-byte injection (%00)', isSafeStaticPath(publicDir, 'index.html\0.env') === false);
  assertTest('Permits legitimate static asset (index.html)', isSafeStaticPath(publicDir, 'index.html') === true);
  assertTest('Permits legitimate CSS asset (css/style.css)', isSafeStaticPath(publicDir, 'css/style.css') === true);

  // 5. Input Sanitization & Anti-XSS Protection
  console.log('\n--- 5. Form Sanitization & Anti-XSS Defense ---');
  const dirtyInput = "<script>alert('xss')</script>Google Software Intern<iframe src='phish.html'></iframe>";
  const cleanInput = sanitizeInput(dirtyInput);
  assertTest('Neutralizes <script> tags', !cleanInput.includes('<script>') && !cleanInput.includes('</script>'));
  assertTest('Neutralizes <iframe> tags', !cleanInput.includes('<iframe'));
  
  const eventHandlerInput = "<img src='x' onerror='alert(1)'>";
  const cleanEvent = sanitizeInput(eventHandlerInput);
  assertTest('Strips inline javascript event handlers (onerror=)', !cleanEvent.toLowerCase().includes('onerror='));

  // 6. Rate Limiting Defense
  console.log('\n--- 6. Rate Limiting & DoS Protection ---');
  const testIp = '198.51.100.42';
  // Send 10 requests (limit for AUTH_ENDPOINTS is 10)
  for (let i = 0; i < 10; i++) {
    rateLimiter.isRateLimited(testIp, 'AUTH_ENDPOINTS');
  }
  // 11th request must be blocked
  const rateLimitExceeded = rateLimiter.isRateLimited(testIp, 'AUTH_ENDPOINTS');
  assertTest('Rate limiter blocks 11th auth request within window', rateLimitExceeded.limited === true);
  assertTest('Rate limiter supplies retry-after seconds', rateLimitExceeded.retryAfter > 0);

  // 7. Security Headers Verification
  console.log('\n--- 7. HTTP Security Headers Check ---');
  const mockHeaders = {};
  const mockRes = {
    setHeader: (k, v) => { mockHeaders[k.toLowerCase()] = v; },
    removeHeader: (k) => { delete mockHeaders[k.toLowerCase()]; }
  };
  applySecurityHeaders(mockRes);

  assertTest('Sets Content-Security-Policy (CSP)', Boolean(mockHeaders['content-security-policy']));
  assertTest('Sets X-Content-Type-Options: nosniff', mockHeaders['x-content-type-options'] === 'nosniff');
  assertTest('Sets X-Frame-Options: DENY (Anti-Clickjacking)', mockHeaders['x-frame-options'] === 'DENY');
  assertTest('Sets Strict-Transport-Security (HSTS)', Boolean(mockHeaders['strict-transport-security']));
  assertTest('Suppresses X-Powered-By header', mockHeaders['x-powered-by'] === undefined);

  // Summary
  console.log(`\n=============================================================`);
  console.log(`  AUDIT RESULTS: ${passedTests} / ${totalTests} CHECKS PASSED (${((passedTests / totalTests) * 100).toFixed(1)}%)`);
  if (passedTests === totalTests) {
    console.log(`  STATUS: ALL SECURITY CONTROLS VERIFIED & ACTIVE!`);
  } else {
    console.error(`  STATUS: SOME CHECKS FAILED - REVIEW LOGS ABOVE.`);
  }
  console.log(`=============================================================\n`);
}

runSecurityAudit().catch(console.error);
