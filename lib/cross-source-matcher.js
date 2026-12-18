// lib/cross-source-matcher.js - Cross-Source Identity & Contradiction Verification

export function compareSources(adData, websiteData) {
  if (!adData || !adData.hasAd || !websiteData || !websiteData.hasUrl) {
    return {
      performed: false,
      reason: 'Both an advertisement and a URL are required for cross-source comparison',
      matches: [],
      contradictions: []
    };
  }

  const matches = [];
  const contradictions = [];
  const ad = adData.extractedData || {};
  const web = websiteData.data || {};

  const claimedCompany = (ad.companyName || '').trim();
  const webDomain = (web.finalDomain || web.originalDomain || '').toLowerCase();

  // 1. Company Name vs Domain Verification
  if (claimedCompany && webDomain) {
    const cleanCompany = claimedCompany.toLowerCase().replace(/[^a-z0-9]/g, '');
    const isFreeForm = web.isFreeForm;
    const isJobBoard = ['linkedin.com', 'internshala.com', 'indeed.com', 'glassdoor.com', 'greenhouse.io', 'lever.co', 'workday.com'].some(jb => webDomain.endsWith(jb));

    if (webDomain.includes(cleanCompany) || isJobBoard) {
      matches.push({
        field: 'Company / Destination Alignment',
        description: `Application destination "${webDomain}" aligns with claimed company "${claimedCompany}".`
      });
    } else if (isFreeForm) {
      contradictions.push({
        field: 'Official Platform vs Free Form Contradiction',
        severity: 'HIGH',
        description: `Advertisement claims opportunity with established company "${claimedCompany}", but the application URL points to an unverified third-party form (${webDomain}).`,
        whyItMatters: 'Major employers route job applicants through verified corporate applicant portals, not unbranded free forms.',
        recommendation: 'Check whether this role is published directly on the company\'s official career page.'
      });
    } else {
      contradictions.push({
        field: 'Company Domain Mismatch',
        severity: 'MEDIUM',
        description: `Advertisement claims organization "${claimedCompany}", but destination domain is "${webDomain}". This cross-source discrepancy requires verification.`,
        whyItMatters: 'Redirecting candidates to unrelated third-party websites is a common phishing and lead-generation tactic.',
        recommendation: 'Verify if the destination domain is an officially contracted recruitment partner of the claimed organization.'
      });
    }
  }

  // 2. Contact Email Domain vs Application Domain
  if (ad.contactEmails && ad.contactEmails.length > 0 && webDomain) {
    const corporateEmail = ad.contactEmails.find(e => {
      const emailDomain = e.split('@')[1]?.toLowerCase();
      return emailDomain && !['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'].includes(emailDomain);
    });

    if (corporateEmail) {
      const emailDomain = corporateEmail.split('@')[1]?.toLowerCase();
      if (webDomain.endsWith(emailDomain) || emailDomain.endsWith(webDomain)) {
        matches.push({
          field: 'Email & Website Domain Alignment',
          description: `Recruiter email domain (@${emailDomain}) matches the website domain (${webDomain}).`
        });
      } else {
        contradictions.push({
          field: 'Email Domain & Website Mismatch',
          severity: 'MEDIUM',
          description: `Recruiter email uses domain "@${emailDomain}", but website destination is "${webDomain}".`,
          whyItMatters: 'Discrepancies between email origins and web hosting indicate fragmented or spoofed infrastructure.',
          recommendation: 'Request official confirmation directly from the verified corporate headquarters.'
        });
      }
    }
  }

  return {
    performed: true,
    matches,
    contradictions
  };
}
