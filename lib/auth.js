// lib/auth.js - Cryptographic Authentication, Password Hashing & RBAC Module
import crypto from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import { CONFIG } from '../config.js';

const USERS_FILE = path.join(CONFIG.DATA_DIR, 'users.json');

/**
 * Securely hashes a password using PBKDF2 with a 16-byte random salt and SHA-512
 */
export function hashPassword(password) {
  if (!password || typeof password !== 'string') {
    throw new Error('Password must be a non-empty string');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

/**
 * Verifies a password against a stored salt:hash using constant-time comparison
 */
export function verifyPassword(password, storedHash) {
  if (!password || !storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  
  const [salt, originalHash] = parts;
  const computedHash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  
  // Constant-time comparison to prevent timing attacks
  const bufA = Buffer.from(computedHash, 'utf-8');
  const bufB = Buffer.from(originalHash, 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates an HMAC-SHA256 signed session token
 */
export function generateToken(user) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + (CONFIG.AUTH.TOKEN_EXPIRY_HOURS * 3600);
  
  const payload = Buffer.from(JSON.stringify({
    id: user.id,
    username: user.username,
    role: user.role || 'user',
    exp
  })).toString('base64url');

  const signature = crypto
    .createHmac('sha256', CONFIG.AUTH.SESSION_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');

  return `${header}.${payload}.${signature}`;
}

/**
 * Verifies and decodes an HMAC-SHA256 signed token
 */
export function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [header, payload, signature] = parts;

  // Verify HMAC signature using constant-time check
  const expectedSignature = crypto
    .createHmac('sha256', CONFIG.AUTH.SESSION_SECRET)
    .update(`${header}.${payload}`)
    .digest('base64url');

  const bufExpected = Buffer.from(expectedSignature, 'utf-8');
  const bufActual = Buffer.from(signature, 'utf-8');

  if (bufExpected.length !== bufActual.length || !crypto.timingSafeEqual(bufExpected, bufActual)) {
    return null; // Invalid signature
  }

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'));
    // Check expiry
    const now = Math.floor(Date.now() / 1000);
    if (decoded.exp && decoded.exp < now) {
      return null; // Expired
    }
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Loads all users from secure storage
 */
async function loadUsers() {
  try {
    const raw = await fs.readFile(USERS_FILE, 'utf-8');
    return JSON.parse(raw);
  } catch {
    return [];
  }
}

/**
 * Saves users list securely
 */
async function saveUsers(users) {
  await fs.writeFile(USERS_FILE, JSON.stringify(users, null, 2), 'utf-8');
}

/**
 * Bootstraps the default Administrator account if no admin exists
 */
export async function initAdminAccount() {
  await fs.mkdir(CONFIG.DATA_DIR, { recursive: true });
  const users = await loadUsers();
  
  const adminExists = users.some(u => u.role === 'admin');
  if (!adminExists) {
    const defaultAdmin = {
      id: 'usr-admin-' + crypto.randomUUID().slice(0, 8),
      username: CONFIG.AUTH.ADMIN_USERNAME,
      passwordHash: hashPassword(CONFIG.AUTH.ADMIN_DEFAULT_PASSWORD),
      role: 'admin',
      createdAt: new Date().toISOString()
    };
    users.push(defaultAdmin);
    await saveUsers(users);
    console.log(`[AUTH] Initialized default admin account: "${defaultAdmin.username}"`);
  }
}

// Initialize on module load
initAdminAccount().catch(err => console.error('[AUTH INIT ERROR]:', err));

/**
 * Authenticates user credentials
 */
export async function authenticateUser(username, password) {
  if (!username || !password) return null;
  const users = await loadUsers();
  const user = users.find(u => u.username.toLowerCase() === username.toLowerCase().trim());
  if (!user) return null;

  const valid = verifyPassword(password, user.passwordHash);
  if (!valid) return null;

  return {
    id: user.id,
    username: user.username,
    role: user.role
  };
}

/**
 * Registers a new user account (defaults to 'user' role)
 */
export async function registerUser(username, password, role = 'user') {
  const cleanUsername = username.trim().toLowerCase();
  if (cleanUsername.length < 3 || cleanUsername.length > 30) {
    throw new Error('Username must be between 3 and 30 characters');
  }
  if (!/^[a-z0-9_.-]+$/.test(cleanUsername)) {
    throw new Error('Username may only contain alphanumeric characters, underscores, and hyphens');
  }
  if (password.length < 8) {
    throw new Error('Password must be at least 8 characters long');
  }

  const users = await loadUsers();
  if (users.some(u => u.username.toLowerCase() === cleanUsername)) {
    throw new Error('Username already exists');
  }

  const newUser = {
    id: 'usr-' + crypto.randomUUID().slice(0, 8),
    username: cleanUsername,
    passwordHash: hashPassword(password),
    role: role === 'admin' ? 'admin' : 'user', // Cannot arbitrarily register as admin unless explicitly set
    createdAt: new Date().toISOString()
  };

  users.push(newUser);
  await saveUsers(users);

  return {
    id: newUser.id,
    username: newUser.username,
    role: newUser.role
  };
}

/**
 * Extracts and verifies user from HTTP Request (Authorization header or Cookie)
 */
export function getUserFromRequest(req) {
  // Check Authorization: Bearer <token>
  const authHeader = req.headers['authorization'];
  let token = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (req.headers['cookie']) {
    // Check session cookie
    const cookies = req.headers['cookie'].split(';');
    for (const c of cookies) {
      const [key, val] = c.trim().split('=');
      if (key === 'internshield_token') {
        token = val;
        break;
      }
    }
  }

  if (!token) return null;
  return verifyToken(token);
}

/**
 * RBAC Middleware helper
 */
export function checkAccess(req, requiredRole = null) {
  const user = getUserFromRequest(req);
  if (!user) {
    return { authorized: false, status: 401, error: 'Authentication required. Please sign in.' };
  }

  if (requiredRole && requiredRole === 'admin' && user.role !== 'admin') {
    return { authorized: false, status: 403, error: 'Forbidden: Admin privilege required.' };
  }

  return { authorized: true, user };
}
