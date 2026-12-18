// lib/scoring-engine.js - Transparent Evidence-Based Risk Scoring Engine
import { CONFIG } from '../config.js';

export function calculateRiskAssessment(evidenceLedger, hasInputData = true) {
  if (!hasInputData || evidenceLedger.getAll().length === 0) {
    return {
      riskScore: 0,
      riskCategory: 'Insufficient Evidence',
      categoryData: CONFIG.RISK_THRESHOLDS.INSUFFICIENT_EVIDENCE,
      confidenceLevel: 'Insufficient Evidence',
      evidenceSufficiency: 'INSUFFICIENT',
      summary: 'Insufficient evidence was provided for a reliable assessment. Please upload an internship advertisement or provide a valid link.',
      scoreBreakdown: []
    };
  }

  let totalScore = 0;
  const scoreBreakdown = [];
  const entries = evidenceLedger.getAll();

  // Track applied categories for strict deduplication
  const appliedCategories = new Set();
  let hasCriticalFraud = false;

  for (const entry of entries) {
    if (entry.severity === 'POSITIVE') continue;

    let points = 0;
    const cat = entry.category;

    // Weight allocation based on evidence type
    switch (entry.id) {
      case 'AD_PAYMENT_DEMAND':
      case 'URL_PAGE_PAYMENT_REQUEST':
        if (!appliedCategories.has('PAYMENT_DEMAND')) {
          points = CONFIG.INDICATOR_WEIGHTS.UPFRONT_PAYMENT_DEMANDED;
          appliedCategories.add('PAYMENT_DEMAND');
          hasCriticalFraud = true;
        }
        break;

      case 'AD_SENSITIVE_INFO_REQUEST':
        if (!appliedCategories.has('SENSITIVE_INFO')) {
          points = 35;
          appliedCategories.add('SENSITIVE_INFO');
          hasCriticalFraud = true;
        }
        break;

      case 'CROSS_SOURCE_CONTRADICTION':
        if (!appliedCategories.has('CROSS_CONTRADICTION')) {
          points = CONFIG.INDICATOR_WEIGHTS.MATERIAL_CONTRADICTION;
          appliedCategories.add('CROSS_CONTRADICTION');
        }
        break;

      case 'URL_POSSIBLE_TYPOSQUAT':
        if (!appliedCategories.has('LOOKALIKE_DOMAIN')) {
          points = CONFIG.INDICATOR_WEIGHTS.SUSPICIOUS_LOOKALIKE_DOMAIN;
          appliedCategories.add('LOOKALIKE_DOMAIN');
        }
        break;

      case 'URL_FREE_FORM_PLATFORM':
        if (!appliedCategories.has('FREE_FORM')) {
          points = CONFIG.INDICATOR_WEIGHTS.FREE_FORM_FOR_CORPORATE;
          appliedCategories.add('FREE_FORM');
        }
        break;

      case 'REDDIT_SCAM_CORROBORATION':
        if (!appliedCategories.has('REDDIT_COMPLAINTS')) {
          points = CONFIG.INDICATOR_WEIGHTS.REDDIT_SCAM_CORROBORATION;
          appliedCategories.add('REDDIT_COMPLAINTS');
        }
        break;

      case 'GOV_REGISTRY_DISSOLVED':
        if (!appliedCategories.has('GOV_REGISTRY')) {
          points = CONFIG.INDICATOR_WEIGHTS.GOV_REGISTRY_CONTRADICTION;
          appliedCategories.add('GOV_REGISTRY');
        }
        break;

      case 'AD_UNREALISTIC_GUARANTEE':
        if (!appliedCategories.has('UNREALISTIC_GUARANTEE')) {
          points = CONFIG.INDICATOR_WEIGHTS.GUARANTEED_JOB_PLACEMENT;
          appliedCategories.add('UNREALISTIC_GUARANTEE');
        }
        break;

      case 'AD_UNREALISTIC_EARNINGS':
        if (!appliedCategories.has('UNREALISTIC_EARNINGS')) {
          points = CONFIG.INDICATOR_WEIGHTS.UNREALISTIC_EARNINGS_PROMISE;
          appliedCategories.add('UNREALISTIC_EARNINGS');
        }
        break;

      case 'AD_UNVERIFIED_COMMUNICATION':
        if (!appliedCategories.has('COMM_CHANNELS')) {
          points = CONFIG.INDICATOR_WEIGHTS.UNVERIFIED_RECRUITER_CONTACT;
          appliedCategories.add('COMM_CHANNELS');
        }
        break;

      case 'AD_URGENCY_PRESSURE':
        if (!appliedCategories.has('URGENCY')) {
          points = CONFIG.INDICATOR_WEIGHTS.URGENCY_FOMO_PRESSURE;
          appliedCategories.add('URGENCY');
        }
        break;

      case 'URL_NO_HTTPS':
        if (!appliedCategories.has('NO_HTTPS')) {
          points = 10;
          appliedCategories.add('NO_HTTPS');
        }
        break;

      case 'URL_UNEXPECTED_REDIRECT':
        if (!appliedCategories.has('REDIRECT_ANOMALY')) {
          points = 15;
          appliedCategories.add('REDIRECT_ANOMALY');
        }
        break;

      default:
        // Generic moderate/low fallback
        if (entry.severity === 'HIGH' || entry.severity === 'CRITICAL') {
          points = 20;
        } else if (entry.severity === 'MEDIUM') {
          points = 10;
        } else {
          points = 5;
        }
        break;
    }

    // Boost if corroborated by multiple independent tiers
    if (entry.corroborated) {
      points = Math.round(points * 1.15);
    }

    if (points > 0) {
      totalScore += points;
      scoreBreakdown.push({
        indicator: entry.title,
        severity: entry.severity,
        sourceTier: entry.sourceTier,
        pointsAwarded: points,
        corroborated: entry.corroborated
      });
    }
  }

  // Evaluate Mitigating / Positive indicators
  const positiveEntries = evidenceLedger.getPositiveIndicators();
  let positiveDeduction = 0;

  for (const pos of positiveEntries) {
    if (pos.title.includes('Government Corporate Registration Found')) {
      positiveDeduction += CONFIG.POSITIVE_WEIGHTS.VERIFIED_GOV_REGISTRY_ACTIVE;
    }
  }

  // Critical rule: Positive indicators CANNOT wipe out hard payment fraud, sensitive theft, or impersonation
  const isImpersonating = appliedCategories.has('FREE_FORM') || appliedCategories.has('LOOKALIKE_DOMAIN') || appliedCategories.has('CROSS_CONTRADICTION');
  if (hasCriticalFraud || isImpersonating) {
    // When impersonation or critical fraud is observed, do NOT grant corporate registry credit to the attacker
    positiveDeduction = 0;
  }

  totalScore = Math.max(0, Math.min(100, totalScore - positiveDeduction));

  // Determine Category based on calibrated thresholds
  let riskCategory = 'Lower Observed Risk';
  let categoryData = CONFIG.RISK_THRESHOLDS.LOWER_RISK;

  if (totalScore >= 75) {
    riskCategory = 'Very High Concern';
    categoryData = CONFIG.RISK_THRESHOLDS.VERY_HIGH_CONCERN;
  } else if (totalScore >= 50) {
    riskCategory = 'High Concern';
    categoryData = CONFIG.RISK_THRESHOLDS.HIGH_CONCERN;
  } else if (totalScore >= 25) {
    riskCategory = 'Caution Recommended';
    categoryData = CONFIG.RISK_THRESHOLDS.CAUTION;
  } else {
    riskCategory = 'Lower Observed Risk';
    categoryData = CONFIG.RISK_THRESHOLDS.LOWER_RISK;
  }

  // Determine Confidence & Evidence Sufficiency
  const totalFindings = entries.length;
  let confidenceLevel = 'Moderate';
  let evidenceSufficiency = 'MODERATE';

  if (totalFindings >= 4) {
    confidenceLevel = 'High';
    evidenceSufficiency = 'SUFFICIENT';
  } else if (totalFindings <= 1) {
    confidenceLevel = 'Low';
    evidenceSufficiency = 'LIMITED';
  }

  // Generate concise student-friendly explanation
  let summary = '';
  if (riskCategory === 'Very High Concern') {
    summary = 'Critical fraud indicators detected. Significant warning signs such as upfront fees, lookalike domains, or severe scam complaints make this opportunity extremely risky.';
  } else if (riskCategory === 'High Concern') {
    summary = 'Multiple significant warning signs were detected across the analyzed materials. Independent verification is strongly urged before sharing data.';
  } else if (riskCategory === 'Caution Recommended') {
    summary = 'A few ambiguous or non-standard practices were detected. Proceed with measured caution and verify recruiter credentials.';
  } else {
    summary = 'No prominent fraudulent patterns were identified during automated inspection. Standard safe application practices still apply.';
  }

  return {
    riskScore: totalScore,
    riskCategory,
    categoryData,
    confidenceLevel,
    evidenceSufficiency,
    summary,
    scoreBreakdown
  };
}
