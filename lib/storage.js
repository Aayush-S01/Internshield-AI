// lib/storage.js - Storage Layer with Supabase REST & Persistent Local Fallback
import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import { CONFIG } from '../config.js';

const HISTORY_FILE = path.join(CONFIG.DATA_DIR, 'history.json');
const REPORTS_FILE = path.join(CONFIG.DATA_DIR, 'community_reports.json');

// Ensure local storage directory and files exist
async function ensureLocalFiles() {
  try {
    await fs.mkdir(CONFIG.DATA_DIR, { recursive: true });
    
    try {
      await fs.access(HISTORY_FILE);
    } catch {
      await fs.writeFile(HISTORY_FILE, JSON.stringify([], null, 2), 'utf-8');
    }

    try {
      await fs.access(REPORTS_FILE);
    } catch {
      // Seed default community reports for education & initial awareness
      const initialSeedReports = [
        {
          id: 'rep-001',
          companyName: 'Apex Cloud Systems (Impersonated)',
          internshipTitle: 'Remote Web Development Intern',
          scamType: 'Registration Fee & WhatsApp Phishing',
          feeDemanded: 'Rs 1,500 ($18)',
          description: 'Recruiter contacted on WhatsApp offering Rs 40,000/month stipend, but asked for Rs 1,500 security deposit for verification certificate.',
          reportedAt: '2026-11-10',
          upvotes: 42,
          status: 'COMMUNITY_VERIFIED'
        },
        {
          id: 'rep-002',
          companyName: 'GlobalTech Solutions',
          internshipTitle: 'Data Entry / Virtual Assistant',
          scamType: 'Task / Check Fraud',
          feeDemanded: '$150 software license',
          description: 'Conducted fake 5-minute interview on Telegram and sent a bogus PDF contract demanding $150 software license payment.',
          reportedAt: '2026-11-14',
          upvotes: 29,
          status: 'COMMUNITY_VERIFIED'
        },
        {
          id: 'rep-003',
          companyName: 'FastTrack Career Hub',
          internshipTitle: 'Machine Learning Trainee',
          scamType: 'Pay-for-Placement / Certificate Mill',
          feeDemanded: 'Rs 3,000',
          description: 'Promised guaranteed placement at MNCs after buying their "mandatory training module". No real projects provided.',
          reportedAt: '2026-11-16',
          upvotes: 35,
          status: 'COMMUNITY_VERIFIED'
        }
      ];
      await fs.writeFile(REPORTS_FILE, JSON.stringify(initialSeedReports, null, 2), 'utf-8');
    }
  } catch (err) {
    console.error('Failed to initialize local data files:', err);
  }
}

// Initialize on module load
ensureLocalFiles();

export class StorageService {
  constructor() {
    this.supabaseUrl = CONFIG.API_KEYS.SUPABASE_URL;
    this.supabaseKey = CONFIG.API_KEYS.SUPABASE_KEY;
  }

  updateCredentials(url, key) {
    this.supabaseUrl = url || '';
    this.supabaseKey = key || '';
    CONFIG.API_KEYS.SUPABASE_URL = this.supabaseUrl;
    CONFIG.API_KEYS.SUPABASE_KEY = this.supabaseKey;
  }

  isSupabaseConfigured() {
    return Boolean(this.supabaseUrl && this.supabaseKey && this.supabaseUrl.startsWith('http'));
  }

  async testSupabaseConnection() {
    if (!this.isSupabaseConfigured()) {
      return { connected: false, message: 'Supabase URL or Key not set. Running on local persistent storage.' };
    }

    try {
      const res = await fetch(`${this.supabaseUrl}/rest/v1/`, {
        headers: {
          'apikey': this.supabaseKey,
          'Authorization': `Bearer ${this.supabaseKey}`
        },
        signal: AbortSignal.timeout(4000)
      });

      if (res.ok || res.status === 404) {
        return { connected: true, message: 'Supabase connection verified successfully.' };
      } else {
        return { connected: false, message: `Supabase returned HTTP ${res.status}` };
      }
    } catch (err) {
      return { connected: false, message: `Connection failed: ${err.message}` };
    }
  }

  // Save Scan to History
  async saveScan(scanRecord) {
    const id = scanRecord.id || crypto.randomUUID();
    const record = {
      id,
      timestamp: new Date().toISOString(),
      ...scanRecord
    };

    // Try Supabase if configured
    if (this.isSupabaseConfigured()) {
      try {
        const resp = await fetch(`${this.supabaseUrl}/rest/v1/internshield_scans`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'apikey': this.supabaseKey,
            'Authorization': `Bearer ${this.supabaseKey}`,
            'Prefer': 'return=minimal'
          },
          body: JSON.stringify(record),
          signal: AbortSignal.timeout(4000)
        });
        if (resp.ok) return record;
      } catch (e) {
        // Fall back to local
      }
    }

    // Local file persistence
    try {
      const raw = await fs.readFile(HISTORY_FILE, 'utf-8');
      const list = JSON.parse(raw);
      list.unshift(record);
      // Keep up to 100 recent scans
      await fs.writeFile(HISTORY_FILE, JSON.stringify(list.slice(0, 100), null, 2), 'utf-8');
      return record;
    } catch (err) {
      console.error('Error saving scan to local storage:', err);
      return record;
    }
  }

  // Get Scan History
  async getHistory() {
    if (this.isSupabaseConfigured()) {
      try {
        const resp = await fetch(`${this.supabaseUrl}/rest/v1/internshield_scans?select=*&order=timestamp.desc&limit=50`, {
          headers: {
            'apikey': this.supabaseKey,
            'Authorization': `Bearer ${this.supabaseKey}`
          },
          signal: AbortSignal.timeout(4000)
        });
        if (resp.ok) {
          return await resp.json();
        }
      } catch (e) {
        // Fall back to local
      }
    }

    try {
      const raw = await fs.readFile(HISTORY_FILE, 'utf-8');
      return JSON.parse(raw);
    } catch {
      return [];
    }
  }

  // Delete Scan from History
  async deleteHistoryItem(id) {
    try {
      const raw = await fs.readFile(HISTORY_FILE, 'utf-8');
      let list = JSON.parse(raw);
      list = list.filter(item => item.id !== id);
      await fs.writeFile(HISTORY_FILE, JSON.stringify(list, null, 2), 'utf-8');
      return { success: true };
    } catch (err) {
      return { success: false, error: err.message };
    }
  }

  // Community Reports
  async getCommunityReports() {
    try {
      const raw = await fs.readFile(REPORTS_FILE, 'utf-8');
      return JSON.parse(raw);
    } catch {
      return [];
    }
  }

  async submitCommunityReport(report) {
    const newReport = {
      id: `rep-${crypto.randomUUID().slice(0, 8)}`,
      companyName: report.companyName || 'Unknown Entity',
      internshipTitle: report.internshipTitle || 'Internship',
      scamType: report.scamType || 'Fraudulent Offer',
      feeDemanded: report.feeDemanded || 'None mentioned',
      description: report.description || '',
      reportedAt: new Date().toISOString().split('T')[0],
      upvotes: 1,
      status: 'USER_SUBMITTED'
    };

    try {
      const raw = await fs.readFile(REPORTS_FILE, 'utf-8');
      const list = JSON.parse(raw);
      list.unshift(newReport);
      await fs.writeFile(REPORTS_FILE, JSON.stringify(list, null, 2), 'utf-8');
      return newReport;
    } catch (err) {
      throw new Error(`Failed to save report: ${err.message}`);
    }
  }

  async upvoteCommunityReport(id) {
    try {
      const raw = await fs.readFile(REPORTS_FILE, 'utf-8');
      const list = JSON.parse(raw);
      const target = list.find(r => r.id === id);
      if (target) {
        target.upvotes = (target.upvotes || 0) + 1;
        await fs.writeFile(REPORTS_FILE, JSON.stringify(list, null, 2), 'utf-8');
        return target;
      }
      return null;
    } catch (err) {
      throw new Error(`Upvote failed: ${err.message}`);
    }
  }
}

export const storage = new StorageService();
