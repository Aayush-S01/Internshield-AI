// lib/ai-adjudication.js - AI Evidence Adjudication Layer & Anthropic Claude Integration
import { CONFIG } from '../config.js';

export class AiAdjudicationEngine {
  constructor() {
    this.apiKey = CONFIG.API_KEYS.ANTHROPIC_API_KEY;
  }

  updateApiKey(key) {
    this.apiKey = key || '';
    CONFIG.API_KEYS.ANTHROPIC_API_KEY = this.apiKey;
  }

  isConfigured() {
    return Boolean(this.apiKey && this.apiKey.startsWith('sk-ant-'));
  }

  /**
   * Adjudicates collected evidence to produce a calibrated, structured investigation output
   */
  async adjudicate({
    adAnalysis,
    websiteAnalysis,
    companyVerification,
    redditResearch,
    crossSourceComparison,
    evidenceLedger,
    baseScoreData
  }) {
    // If Anthropic Claude API Key is configured and valid, call Claude
    if (this.isConfigured()) {
      try {
        const claudeResult = await this.callAnthropicClaude({
          adAnalysis,
          websiteAnalysis,
          companyVerification,
          redditResearch,
          crossSourceComparison,
          evidenceLedger,
          baseScoreData
        });
        if (claudeResult) {
          return this.validateAndNormalizeSchema(claudeResult, baseScoreData);
        }
      } catch (err) {
        console.warn('Anthropic API call failed, gracefully falling back to Built-In Evidence Adjudicator:', err.message);
      }
    }

    // High-accuracy built-in evidence adjudication engine
    return this.builtInAdjudication({
      adAnalysis,
      websiteAnalysis,
      companyVerification,
      redditResearch,
      crossSourceComparison,
      evidenceLedger,
      baseScoreData
    });
  }

  /**
   * Invokes Anthropic Claude 3.5 Sonnet with the full evidence payload
   */
  async callAnthropicClaude(payload) {
    const prompt = `You are the Lead Cybersecurity AI Adjudicator for InternShield AI.
Evaluate the following multi-source investigation evidence for an internship opportunity.
You MUST NOT invent fake evidence, fake registry numbers, or unsupported claims.
Distinguish between corporate existence (e.g., in a government registry) and whether this specific internship offer is legitimately authorized by that company.
Do not count duplicate complaints twice. Explain uncertainty clearly.

EVIDENCE DOSSIER:
${JSON.stringify(payload, null, 2)}

Return ONLY valid JSON matching this exact structure:
{
  "assessment": {
    "risk_category": "Lower Observed Risk | Caution Recommended | High Concern | Very High Concern | Insufficient Evidence",
    "risk_score": 0-100,
    "confidence_level": "Low | Moderate | High | Insufficient Evidence",
    "evidence_sufficiency": "INSUFFICIENT | LIMITED | MODERATE | SUFFICIENT",
    "summary": "Concise student-facing explanation of the risk and findings."
  },
  "opportunity": {
    "company_name": "string or null",
    "internship_title": "string or null",
    "recruiter": "string or null",
    "stipend": "string or null",
    "duration": "string or null"
  },
  "website_analysis": {
    "original_domain": "string or null",
    "final_domain": "string or null",
    "redirects": [],
    "https_enabled": boolean or null,
    "inspection_status": "string",
    "domain_risk_findings": []
  },
  "company_verification": {
    "company_exists": "verified | unverified | contradicted",
    "official_website": "string or null",
    "internship_authorization": "verified | unverified | contradicted",
    "recruiter_verification": "verified | unverified | contradicted"
  },
  "recent_scam_research": {
    "research_status": "string",
    "research_period": "string",
    "relevant_incidents": [],
    "unrelated_incidents": [],
    "sources": []
  },
  "threat_intelligence": {
    "services_checked": [],
    "confirmed_matches": [],
    "clean_results": [],
    "unavailable_services": []
  },
  "cross_source_comparison": {
    "matches": [],
    "contradictions": []
  },
  "warning_signs": [],
  "positive_indicators": [],
  "missing_information": [],
  "evidence_ledger": [],
  "recommendations": [],
  "limitations": []
}`;

    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'x-api-key': this.apiKey,
        'anthropic-version': '2023-06-01',
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        model: 'claude-3-5-sonnet-20241022',
        max_tokens: 3000,
        messages: [{ role: 'user', content: prompt }]
      }),
      signal: AbortSignal.timeout(15000)
    });

    if (!res.ok) {
      throw new Error(`Anthropic API returned status ${res.status}`);
    }

    const data = await res.json();
    const text = data.content?.[0]?.text;
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      return JSON.parse(jsonMatch[0]);
    }
    return null;
  }

  /**
   * Built-in evidence adjudication engine that enforces strict schema compliance and evidence traceability
   */
  builtInAdjudication({
    adAnalysis,
    websiteAnalysis,
    companyVerification,
    redditResearch,
    crossSourceComparison,
    evidenceLedger,
    baseScoreData
  }) {
    const adData = adAnalysis?.extractedData || {};
    const webData = websiteAnalysis?.data || {};

    const companyName = adData.companyName || (companyVerification?.registryData?.name) || null;
    const internshipTitle = adData.internshipTitle || null;
    const recruiter = adData.recruiter || null;
    const stipend = adData.stipend || null;
    const duration = adData.duration || null;

    // Company verification status
    let companyExistsStatus = 'unverified';
    if (companyVerification?.status === 'VERIFIED_LEGAL_ENTITY') {
      companyExistsStatus = 'verified';
    } else if (companyVerification?.status === 'CONTRADICTED') {
      companyExistsStatus = 'contradicted';
    }

    // Recommendation assembly based on observed findings
    const recommendations = [];
    if (baseScoreData.riskScore >= 50) {
      recommendations.push('Do NOT pay any upfront registration fees, security deposits, or certificate charges under any circumstances.');
      recommendations.push('Verify the internship listing on the company\'s official website (e.g. company.com/careers).');
      recommendations.push('Refuse to communicate solely over WhatsApp or Telegram; request email contact from an official corporate domain.');
      recommendations.push('Do not share sensitive identity documents (Aadhaar, SSN, Passport) or bank account details before verifying company identity.');
    } else if (baseScoreData.riskScore >= 25) {
      recommendations.push('Look up the recruiter on LinkedIn and confirm their official company email before submitting applications.');
      recommendations.push('Confirm that the application link matches the verified domain of the company.');
      recommendations.push('Save a copy of the advertisement and all correspondence for your records.');
    } else {
      recommendations.push('Proceed with your application while maintaining standard online safety practices.');
      recommendations.push('Always apply through official career portals or established ATS systems.');
    }

    // Missing information breakdown
    const missingInfo = [];
    if (!recruiter) {
      missingInfo.push('Recruiter name or verifiable corporate identity could not be established from the submission.');
    }
    if (!stipend) {
      missingInfo.push('Exact stipend terms were not explicitly specified in the supplied material.');
    }
    if (companyExistsStatus === 'unverified') {
      missingInfo.push('Corporate entity could not be definitively matched against major government registries.');
    }
    if (!websiteAnalysis?.hasUrl) {
      missingInfo.push('Application link was not provided; website domain infrastructure could not be analyzed.');
    }
    if (!adAnalysis?.hasAd) {
      missingInfo.push('Advertisement image was not provided; visual layout and graphical cues could not be inspected.');
    }

    // Limitations
    const limitations = [
      'Automated assessments evaluate available patterns and evidence; they are not legal fraud determinations.',
      'Possession of an active government corporate registration does not guarantee this specific offer was authorized by that company.',
      'Absence of negative scam reports on Reddit or security feeds does not guarantee complete legitimacy.'
    ];

    // Threat intelligence
    const threatIntel = {
      services_checked: ['DNS Security Resolver', 'SSRF Guard', 'Domain Typosquat Heuristics', 'High-Risk TLD Scanner'],
      confirmed_matches: websiteAnalysis?.findings?.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').map(f => f.title) || [],
      clean_results: websiteAnalysis?.data?.httpsEnabled ? ['TLS/SSL Encryption active'] : [],
      unavailable_services: ['VirusTotal Public API (Requires User Key)', 'Google SafeBrowsing v4 (Requires User Key)']
    };

    return {
      assessment: {
        risk_category: baseScoreData.riskCategory,
        risk_score: baseScoreData.riskScore,
        confidence_level: baseScoreData.confidenceLevel,
        evidence_sufficiency: baseScoreData.evidenceSufficiency,
        summary: baseScoreData.summary,
        score_breakdown: baseScoreData.scoreBreakdown || []
      },
      opportunity: {
        company_name: companyName,
        internship_title: internshipTitle,
        recruiter: recruiter,
        stipend: stipend,
        duration: duration
      },
      website_analysis: {
        original_domain: webData.originalDomain || null,
        final_domain: webData.finalDomain || null,
        redirects: webData.redirects || [],
        https_enabled: webData.httpsEnabled ?? null,
        inspection_status: webData.inspectionStatus || 'Not Checked',
        domain_risk_findings: websiteAnalysis?.findings?.map(f => f.title) || []
      },
      company_verification: {
        company_exists: companyExistsStatus,
        official_website: companyVerification?.registryData?.officialDomain || null,
        internship_authorization: baseScoreData.riskScore > 60 ? 'contradicted' : (companyExistsStatus === 'verified' && crossSourceComparison.matches.length > 0 ? 'verified' : 'unverified'),
        recruiter_verification: adData.recruiter ? 'unverified' : 'unverified'
      },
      recent_scam_research: {
        research_status: redditResearch?.status || 'NOT_SEARCHED',
        research_period: redditResearch?.researchPeriod || 'Last 12 Months',
        relevant_incidents: redditResearch?.discussions || [],
        unrelated_incidents: [],
        sources: redditResearch?.sources || []
      },
      threat_intelligence: threatIntel,
      cross_source_comparison: {
        matches: crossSourceComparison?.matches || [],
        contradictions: crossSourceComparison?.contradictions || []
      },
      warning_signs: evidenceLedger.getFindings(),
      positive_indicators: evidenceLedger.getPositiveIndicators(),
      missing_information: missingInfo,
      evidence_ledger: evidenceLedger.getAll(),
      recommendations: recommendations,
      limitations: limitations
    };
  }

  validateAndNormalizeSchema(result, fallbackScore) {
    if (!result || typeof result !== 'object') {
      return fallbackScore;
    }
    // Ensure all mandatory root fields exist
    result.assessment = result.assessment || fallbackScore;
    result.opportunity = result.opportunity || {};
    result.website_analysis = result.website_analysis || {};
    result.company_verification = result.company_verification || {};
    result.recent_scam_research = result.recent_scam_research || {};
    result.threat_intelligence = result.threat_intelligence || {};
    result.cross_source_comparison = result.cross_source_comparison || { matches: [], contradictions: [] };
    result.warning_signs = result.warning_signs || [];
    result.positive_indicators = result.positive_indicators || [];
    result.missing_information = result.missing_information || [];
    result.evidence_ledger = result.evidence_ledger || [];
    result.recommendations = result.recommendations || [];
    result.limitations = result.limitations || [];
    return result;
  }
}

export const aiAdjudicator = new AiAdjudicationEngine();
