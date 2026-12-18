// lib/website-intelligence.js - Safe URL & Website Intelligence Analysis
import { safeFetchUrl } from './ssrf-guard.js';
import { URL } from 'url';

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'ow.ly', 'buff.ly', 'tiny.cc'
];

const FREE_FORM_PLATFORMS = [
  'forms.gle', 'docs.google.com', 'typeform.com', 'tally.so', 'surveymonkey.com', 'jotform.com', 'formsite.com'
];

const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.buzz', '.icu', '.monster', '.rest', '.cfd', '.sbs', '.cam', '.fit', '.tk', '.ml', '.ga', '.cf'
];

const RECOGNIZED_ATS_DOMAINS = [
  'boards.greenhouse.io', 'job-boards.greenhouse.io', 'jobs.lever.co', 'myworkdayjobs.com',
  'icims.com', 'smartrecruiters.com', 'ashbyhq.com', 'careers.microsoft.com',
  'careers.google.com', 'amazon.jobs', 'jobs.apple.com'
];

export async function analyzeWebsiteUrl(rawUrl, claimedCompany = null) {
  if (!rawUrl || typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return {
      hasUrl: false,
      data: null,
      findings: [],
      positiveIndicators: [],
      error: null
    };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (err) {
    return {
      hasUrl: true,
      data: { originalUrl: rawUrl, domain: 'Invalid URL' },
      findings: [{
        id: 'URL_SYNTAX_INVALID',
        title: 'Malformed or Invalid URL',
        severity: 'MEDIUM',
        evidence: `Provided URL "${rawUrl}" could not be parsed.`,
        source: 'URL Parser',
        sourceTier: 'Tier 1',
        whyItMatters: 'Legitimate opportunities link to valid, resolvable web addresses.',
        recommendation: 'Double check the link syntax and ensure it starts with https://.'
      }],
      positiveIndicators: [],
      error: 'Invalid URL format'
    };
  }

  const originalDomain = parsed.hostname.toLowerCase();
  const isHttps = parsed.protocol === 'https:';
  const isShortener = URL_SHORTENERS.includes(originalDomain);
  const isFreeForm = FREE_FORM_PLATFORMS.some(f => originalDomain === f || originalDomain.endsWith('.' + f));
  const hasSuspiciousTld = SUSPICIOUS_TLDS.some(tld => originalDomain.endsWith(tld));
  const isRecognizedAts = RECOGNIZED_ATS_DOMAINS.some(d => originalDomain === d || originalDomain.endsWith('.' + d));

  const findings = [];
  const positiveIndicators = [];

  // Check 1: HTTPS status
  if (!isHttps) {
    findings.push({
      id: 'URL_NO_HTTPS',
      title: 'Insecure Protocol (HTTP without TLS/SSL)',
      severity: 'MEDIUM',
      evidence: `URL protocol is ${parsed.protocol} instead of secure https://`,
      source: 'URL Security Inspection',
      sourceTier: 'Tier 1',
      whyItMatters: 'Unencrypted websites expose student data, passwords, and resumes to interception.',
      recommendation: 'Do not input personal details on unencrypted HTTP pages.'
    });
  }

  // Check 2: Shortened URL
  if (isShortener) {
    findings.push({
      id: 'URL_SHORTENER_DETECTED',
      title: 'URL Shortener Masks Destination',
      severity: 'LOW',
      evidence: `Domain "${originalDomain}" is a public URL shortening service.`,
      source: 'URL Structure Analysis',
      sourceTier: 'Tier 1',
      whyItMatters: 'Shortened links are frequently used in SMS/WhatsApp spam to hide phishing or scam landing pages.',
      recommendation: 'Inspect the resolved destination before entering any credentials or submitting personal information.'
    });
  }

  // Check 3: Free Form Platform used by claiming corporate entity
  if (isFreeForm) {
    findings.push({
      id: 'URL_FREE_FORM_PLATFORM',
      title: 'Unbranded Free Form Service Used for Applications',
      severity: claimedCompany ? 'HIGH' : 'MEDIUM',
      evidence: `Application hosted on third-party free form provider: ${originalDomain}`,
      source: 'Website Intelligence',
      sourceTier: 'Tier 1',
      whyItMatters: 'Major corporate employers use dedicated Applicant Tracking Systems (Workday, Greenhouse, Lever, Taleo) or proprietary portals, never free unverified Google/Typeform forms.',
      recommendation: 'Check if the opportunity is listed on the company\'s official website career section.'
    });
  }

  // Check 4: Suspicious Cheap TLD
  if (hasSuspiciousTld) {
    findings.push({
      id: 'URL_SUSPICIOUS_TLD',
      title: 'High-Risk Cheap / Disposable Domain Extension',
      severity: 'MEDIUM',
      evidence: `Domain ends with high-abuse extension: ${originalDomain.slice(originalDomain.lastIndexOf('.'))}`,
      source: 'Domain Infrastructure Check',
      sourceTier: 'Tier 1',
      whyItMatters: 'Disposable domain extensions are statistically disproportionately associated with phishing and transient fraud campaigns.',
      recommendation: 'Confirm company identity on standard commercial (.com, .org, country code) official domains.'
    });
  }

  // Check 5: Lookalike / Typosquatting heuristics
  if (claimedCompany) {
    const cleanCompany = claimedCompany.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (cleanCompany.length >= 4) {
      if (originalDomain.includes(cleanCompany) && !originalDomain.endsWith(`${cleanCompany}.com`)) {
        // e.g. google-careers-india.xyz or amazon-internships.com
        const isLegitPortal = ['linkedin.com', 'indeed.com', 'internshala.com', 'glassdoor.com', 'greenhouse.io', 'lever.co', 'workday.com'].some(d => originalDomain.endsWith(d));
        if (!isLegitPortal && !originalDomain.endsWith(`.${cleanCompany}.com`)) {
          findings.push({
            id: 'URL_POSSIBLE_TYPOSQUAT',
            title: 'Possible Brand Impersonation / Lookalike Domain',
            severity: 'HIGH',
            evidence: `Domain "${originalDomain}" contains brand name "${claimedCompany}" but is not the company's verified primary domain.`,
            source: 'Brand-Domain Consistency Matcher',
            sourceTier: 'Tier 1',
            whyItMatters: 'Fraudsters create spoofed domains resembling famous brands to deceive job applicants.',
            recommendation: 'Navigate directly to the official homepage by searching for the company in a separate browser tab.'
          });
        }
      }
    }
  }

  // Execute Safe SSRF Fetch
  let fetchResult = null;
  try {
    fetchResult = await safeFetchUrl(rawUrl.trim());
  } catch (err) {
    findings.push({
      id: 'URL_INSPECTION_BLOCKED',
      title: 'Automated Inspection Restricted or Blocked',
      severity: 'LOW',
      evidence: `Inspection note: ${err.message}`,
      source: 'SSRF Safe Fetcher',
      sourceTier: 'Tier 1',
      whyItMatters: 'The system enforces strict SSRF protections and blocks private networks or unresponsive hosts.',
      recommendation: 'Verify the link manually in an isolated browser sandbox.'
    });
  }

  let finalDomain = originalDomain;
  let pageContentSnippet = '';
  let inspectionStatus = 'FAILED';

  if (fetchResult && fetchResult.success) {
    inspectionStatus = 'ACCESSED_SUCCESSFULLY';
    try {
      const finalParsed = new URL(fetchResult.finalUrl);
      finalDomain = finalParsed.hostname.toLowerCase();
      
      // Check if redirect changed domain significantly
      if (finalDomain !== originalDomain && !isShortener) {
        findings.push({
          id: 'URL_UNEXPECTED_REDIRECT',
          title: 'Unexpected Cross-Domain Redirection',
          severity: 'MEDIUM',
          evidence: `Initial domain "${originalDomain}" redirected to different destination: "${finalDomain}"`,
          source: 'Redirect Audit',
          sourceTier: 'Tier 1',
          whyItMatters: 'Redirections to unexpected third-party domains can be a deceptive traffic routing tactic.',
          recommendation: 'Ensure the landing destination matches the hiring entity.'
        });
      }

      // Check extracted content for payment triggers
      const content = fetchResult.content || '';
      pageContentSnippet = content.replace(/<[^>]*>?/gm, ' ').replace(/\s+/g, ' ').slice(0, 500);

      const pagePaymentMatch = content.match(/(?:registration\s+fee|processing\s+charge|pay\s+now|security\s+deposit|refundable\s+amount)/i);
      if (pagePaymentMatch) {
        findings.push({
          id: 'URL_PAGE_PAYMENT_REQUEST',
          title: 'Payment Request Discovered on Application Webpage',
          severity: 'CRITICAL',
          evidence: `Webpage text requests: "${pagePaymentMatch[0]}"`,
          source: 'Safe Webpage Content Scanner',
          sourceTier: 'Tier 1',
          whyItMatters: 'Finding payment demands directly on the job application or form confirms predatory commercial or fraudulent recruitment.',
          recommendation: 'Do NOT proceed with payment.'
        });
      }
    } catch (e) {
      // Ignore URL parse error on final URL
    }
  } else if (fetchResult) {
    inspectionStatus = `UNREACHABLE (${fetchResult.error || 'Connection timed out'})`;
  }

  if (isRecognizedAts && isHttps && !isShortener && !isFreeForm) {
    positiveIndicators.push({
      id: 'URL_RECOGNIZED_ATS_PORTAL',
      title: 'Established Corporate Career Portal or Verified ATS',
      description: `Application URL uses recognized enterprise recruiting infrastructure (${originalDomain}) over HTTPS.`,
      source: 'Domain Infrastructure Audit',
      sourceTier: 'Tier 1'
    });
  }

  return {
    hasUrl: true,
    data: {
      originalUrl: rawUrl,
      originalDomain,
      finalUrl: fetchResult ? fetchResult.finalUrl : rawUrl,
      finalDomain,
      redirects: fetchResult ? fetchResult.redirects : [rawUrl],
      httpsEnabled: isHttps,
      inspectionStatus,
      isShortener,
      isFreeForm,
      isRecognizedAts,
      hasSuspiciousTld,
      contentSnippet: pageContentSnippet
    },
    findings,
    positiveIndicators,
    error: fetchResult && !fetchResult.success ? fetchResult.error : null
  };
}
