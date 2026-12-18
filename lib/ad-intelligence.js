// lib/ad-intelligence.js - Advertisement Intelligence & Text Parsing Module

export function analyzeAdvertisementText(rawText) {
  if (!rawText || typeof rawText !== 'string' || rawText.trim().length === 0) {
    return {
      hasAd: false,
      extractedData: null,
      findings: [],
      rawText: ''
    };
  }

  const text = rawText.trim();
  const lower = text.toLowerCase();

  const extracted = {
    companyName: extractCompanyName(text),
    internshipTitle: extractInternshipTitle(text),
    stipend: extractStipend(text),
    duration: extractDuration(text),
    recruiter: extractRecruiter(text),
    contactEmails: extractEmails(text),
    contactPhones: extractPhones(text),
    links: extractLinks(text)
  };

  const findings = [];

  // 1. Payment demands & fee traps
  const paymentKeywords = [
    { pattern: /(?:registration|application|entry)\s+fee/i, label: 'Registration Fee Demanded', severity: 'HIGH' },
    { pattern: /(?:training|course|learning)\s+fee/i, label: 'Mandatory Training Fee Required', severity: 'HIGH' },
    { pattern: /(?:security|caution)\s+deposit/i, label: 'Security Deposit Requested', severity: 'CRITICAL' },
    { pattern: /(?:certificate|certification)\s+charge/i, label: 'Certificate Purchase Demanded', severity: 'HIGH' },
    { pattern: /(?:refundable|non-refundable)\s+(?:fee|amount|payment|deposit)/i, label: 'Upfront Deposit Required', severity: 'CRITICAL' },
    { pattern: /pay\s+(?:inr|rs\.?|\$|usd|fees?)\s*\d+/i, label: 'Direct Upfront Monetary Payment Mentioned', severity: 'CRITICAL' },
    { pattern: /(?:laptop|kit|equipment)\s+(?:security|charge|fee)/i, label: 'Equipment Deposit Demanded', severity: 'HIGH' }
  ];

  for (const { pattern, label, severity } of paymentKeywords) {
    const match = text.match(pattern);
    if (match) {
      findings.push({
        id: 'AD_PAYMENT_DEMAND',
        title: label,
        severity: severity,
        evidence: `Explicit text detected: "${match[0]}"`,
        source: 'Uploaded Advertisement Text',
        sourceTier: 'Tier 1',
        whyItMatters: 'Legitimate employers never require candidates to pay registration fees, security deposits, or training charges to secure an internship.',
        recommendation: 'Do NOT pay any amount. Legitimate internships pay students, not the other way around.'
      });
      break; // Deduplicate payment findings
    }
  }

  // 2. Unrealistic promises & guaranteed placement
  const guaranteePatterns = [
    /(?:100%|guaranteed)\s+(?:placement|job|hire|selection)/i,
    /direct\s+job\s+offer\s+without\s+interview/i,
    /no\s+interview\s+required/i
  ];
  for (const pattern of guaranteePatterns) {
    const match = text.match(pattern);
    if (match) {
      findings.push({
        id: 'AD_UNREALISTIC_GUARANTEE',
        title: 'Guaranteed Placement or No-Interview Offer Claimed',
        severity: 'MEDIUM',
        evidence: `Text states: "${match[0]}"`,
        source: 'Uploaded Advertisement Text',
        sourceTier: 'Tier 1',
        whyItMatters: 'Authentic hiring processes require assessments, interviews, or portfolio evaluations. Blanket guarantees are typical markers of training-institute fee schemes or predatory lead-generation.',
        recommendation: 'Check whether an interview is scheduled through official company email, not casual chat apps.'
      });
      break;
    }
  }

  // 3. Unrealistic compensation / high earnings with no criteria
  const highEarningsPattern = /(?:earn|salary|stipend)\s*(?:up\s*to)?\s*(?:\$|usd|rs\.?|inr)?\s*(?:[5-9]\d{4}|[1-9]\d{5,})/i;
  if (highEarningsPattern.test(text) && /(?:no\s+experience|any\s+degree|work\s+from\s+home\s+1\s+hour)/i.test(text)) {
    findings.push({
      id: 'AD_UNREALISTIC_EARNINGS',
      title: 'Disproportionate Earnings for Zero Experience Advertised',
      severity: 'MEDIUM',
      evidence: 'High stipend/earning promises combined with zero prerequisites or casual hour claims.',
      source: 'Uploaded Advertisement Text',
      sourceTier: 'Tier 1',
      whyItMatters: 'Scammers use exaggerated compensation figures to lure students into task fraud or advance-fee scams.',
      recommendation: 'Benchmark standard industry stipends for this role on Glassdoor or Levels.fyi.'
    });
  }

  // 4. Urgency and FOMO tactics
  const urgencyPattern = /(?:hurry|only\s+\d+\s+seats?\s+left|apply\s+immediately|offer\s+expires\s+in\s+\d+\s+hours?|urgent\s+hiring)/i;
  const urgencyMatch = text.match(urgencyPattern);
  if (urgencyMatch) {
    findings.push({
      id: 'AD_URGENCY_PRESSURE',
      title: 'High-Pressure Urgency Tactics',
      severity: 'LOW',
      evidence: `Contains artificial urgency phrasing: "${urgencyMatch[0]}"`,
      source: 'Uploaded Advertisement Text',
      sourceTier: 'Tier 1',
      whyItMatters: 'High-pressure deadlines are engineered to panic students into applying or paying before conducting basic due diligence.',
      recommendation: 'Take time to verify the recruiter through verified company channels regardless of stated deadlines.'
    });
  }

  // 5. Sensitive Personal / Financial Information Demands
  const sensitivePattern = /(?:bank\s+details|bank\s+account|routing\s+number|ssn|social\s+security|aadhaar|pan\s+card|otp|credit\s+card|debit\s+card)/i;
  const sensitiveMatch = text.match(sensitivePattern);
  if (sensitiveMatch) {
    findings.push({
      id: 'AD_SENSITIVE_INFO_REQUEST',
      title: 'Premature Request for Sensitive Banking or Identity Data',
      severity: 'CRITICAL',
      evidence: `Advertisement requests sensitive details: "${sensitiveMatch[0]}" before official hiring`,
      source: 'Uploaded Advertisement Text',
      sourceTier: 'Tier 1',
      whyItMatters: 'Requesting banking credentials, SSN/Aadhaar, or OTPs before an official written offer letter and formal onboarding is a definitive indicator of identity theft and financial fraud.',
      recommendation: 'NEVER share bank credentials, SSN, Aadhaar, or verification codes on recruitment forms.'
    });
  }

  // 6. Unprofessional recruiter contact channels
  const whatsappPattern = /(?:whatsapp|telegram)\s*(?:only|me|at|contact|dm)?\s*[:\s]*[\d+\-()\s]{8,}/i;
  if (whatsappPattern.test(text) || (extracted.contactEmails.some(e => /@(gmail|yahoo|hotmail|outlook|proton)\.com$/i.test(e)) && extracted.companyName && extracted.companyName.length > 3)) {
    findings.push({
      id: 'AD_UNVERIFIED_COMMUNICATION',
      title: 'Recruitment Conducted via Personal / Free Channels',
      severity: 'MEDIUM',
      evidence: 'Contact channels rely on personal WhatsApp numbers or generic webmail (Gmail/Yahoo/Outlook) rather than an official corporate domain.',
      source: 'Uploaded Advertisement Text',
      sourceTier: 'Tier 1',
      whyItMatters: 'Established companies recruit through verified corporate email domains (e.g., name@company.com), not personal WhatsApp or free Gmail accounts.',
      recommendation: 'Ask the recruiter to email you from their official corporate email address before sharing credentials or resumes.'
    });
  }

  return {
    hasAd: true,
    extractedData: extracted,
    findings,
    rawText: text
  };
}

// Entity extraction heuristics
function extractCompanyName(text) {
  // Common patterns: "Company: XYZ", "At Google", "Join Microsoft", "Hiring at XYZ Corp"
  const patterns = [
    /(?:company|organization|at|join)\s*[:\-]?\s*([A-Z][A-Za-z0-9&.\s]{2,30}?)(?=\s+(?:is|hiring|internship|technologies|private|ltd|inc|corp|\n|,|\.))/i,
    /(?:welcome to|careers at)\s+([A-Z][A-Za-z0-9&.\s]{2,30})/i,
    /^([A-Z][A-Za-z0-9&.\s]{2,25})\s+(?:is hiring|internship program|presents)/im
  ];

  for (const p of patterns) {
    const m = text.match(p);
    if (m && m[1]) {
      const clean = m[1].trim().replace(/[:,\-]$/, '');
      if (clean.length > 2 && !/^(the|an|our|apply|we|this)$/i.test(clean)) {
        return clean;
      }
    }
  }

  // Fallback: check first capitalized line
  const lines = text.split('\n').map(l => l.trim()).filter(Boolean);
  if (lines.length > 0 && lines[0].length < 35 && /^[A-Z]/.test(lines[0])) {
    return lines[0];
  }
  return null;
}

function extractInternshipTitle(text) {
  const patterns = [
    /(?:role|position|profile|title)\s*[:\-]?\s*([A-Za-z\s/]{3,40}?)(?=\s*(?:\n|,|\.|$|duration|stipend))/i,
    /([A-Za-z\s/]{3,35})\s+intern(?:ship)?/i,
    /intern(?:ship)?\s+(?:in|for)?\s+([A-Za-z\s/]{3,35})/i
  ];
  for (const p of patterns) {
    const m = text.match(p);
    if (m) {
      const title = (m[1] || m[0]).trim();
      if (title.length > 2 && title.length < 50) return title;
    }
  }
  return null;
}

function extractStipend(text) {
  const m = text.match(/(?:stipend|salary|pay|compensation)\s*[:\-]?\s*([A-Za-z0-9\s.,$/₹€£\-\/]+?)(?=\s*(?:\n|,|duration|location|per month|p\.m\.|p\/m|$))/i);
  return m ? m[1].trim() : null;
}

function extractDuration(text) {
  const m = text.match(/(?:duration|period|tenure)\s*[:\-]?\s*(\d+\s*(?:months?|weeks?|days?))/i);
  return m ? m[1].trim() : null;
}

function extractRecruiter(text) {
  const m = text.match(/(?:recruiter|hr|contact person|mentor)\s*[:\-]?\s*([A-Z][A-Za-z\s.]{2,30})/i);
  return m ? m[1].trim() : null;
}

function extractEmails(text) {
  const matches = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g);
  return matches ? [...new Set(matches)] : [];
}

function extractPhones(text) {
  const matches = text.match(/(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4,6}/g);
  return matches ? [...new Set(matches.map(p => p.trim()))] : [];
}

function extractLinks(text) {
  const matches = text.match(/https?:\/\/[^\s"'<>]+/gi);
  return matches ? [...new Set(matches)] : [];
}
