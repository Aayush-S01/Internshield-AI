// test/evaluation.js - Benchmark Accuracy & Calibration Measurement Framework
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';

import { analyzeAdvertisementText } from '../lib/ad-intelligence.js';
import { analyzeWebsiteUrl } from '../lib/website-intelligence.js';
import { verifyCompanyRegistry } from '../lib/company-verification.js';
import { searchRedditScamReports } from '../lib/reddit-scam-research.js';
import { compareSources } from '../lib/cross-source-matcher.js';
import { EvidenceLedger } from '../lib/evidence-ledger.js';
import { calculateRiskAssessment } from '../lib/scoring-engine.js';
import { aiAdjudicator } from '../lib/ai-adjudication.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function runEvaluationSuite() {
  console.log(`\n=============================================================`);
  console.log(`  InternShield AI — Detection Engine Accuracy Benchmark      `);
  console.log(`=============================================================\n`);

  const benchmarkPath = path.join(__dirname, 'benchmark-cases.json');
  const rawCases = await fs.readFile(benchmarkPath, 'utf-8');
  const testCases = JSON.parse(rawCases);

  let tp = 0; // True Positive (Fraud correctly flagged as High/Very High Concern >= 50)
  let fp = 0; // False Positive (Legitimate mistakenly flagged as High Concern >= 50)
  let tn = 0; // True Negative (Legitimate correctly identified as Lower Risk < 25)
  let fn = 0; // False Negative (Fraud missed, scored < 50)
  let calibratedCases = 0;

  const results = [];

  for (const testCase of testCases) {
    const { id, name, category, groundTruth, input } = testCase;
    const evidenceLedger = new EvidenceLedger();

    // 1. Ad Intelligence
    const adResult = analyzeAdvertisementText(input.adText);
    for (const f of adResult.findings) {
      evidenceLedger.addEntry({
        id: f.id,
        category: 'ADVERTISEMENT',
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        sourceName: f.source,
        sourceTier: f.sourceTier
      });
    }

    // 2. Web Intelligence
    const webResult = await analyzeWebsiteUrl(input.url, input.company);
    for (const f of webResult.findings) {
      evidenceLedger.addEntry({
        id: f.id,
        category: 'URL_DOMAIN',
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        sourceName: f.source,
        sourceTier: f.sourceTier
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

    // 3. Gov Registry
    const govResult = await verifyCompanyRegistry(input.company);
    if (govResult.positiveIndicators) {
      for (const p of govResult.positiveIndicators) {
        evidenceLedger.addEntry({
          id: 'GOV_REGISTRY_VERIFIED',
          category: 'OFFICIAL_REGISTRY',
          title: p.title,
          severity: 'POSITIVE',
          evidence: p.description,
          sourceName: p.source,
          sourceTier: p.sourceTier
        });
      }
    }

    // 4. Reddit Intelligence
    const redditResult = await searchRedditScamReports(input.company);
    for (const f of redditResult.findings) {
      evidenceLedger.addEntry({
        id: f.id,
        category: 'REDDIT_COMMUNITY',
        title: f.title,
        severity: f.severity,
        evidence: f.evidence,
        sourceName: f.source,
        sourceTier: f.sourceTier
      });
    }

    // 5. Cross-Source Matcher
    const crossComparison = compareSources(adResult, webResult);
    for (const c of crossComparison.contradictions) {
      evidenceLedger.addEntry({
        id: 'CROSS_SOURCE_CONTRADICTION',
        category: 'IMPERSONATION',
        title: c.field,
        severity: c.severity,
        evidence: c.description,
        sourceName: 'Cross-Source Comparison',
        sourceTier: 'Tier 1'
      });
    }

    // 6. Score Assessment
    const scoreData = calculateRiskAssessment(evidenceLedger, Boolean(input.adText || input.url));

    const score = scoreData.riskScore;
    const categoryResult = scoreData.riskCategory;

    // Classification determination: Threshold >= 50 indicates Fraud / High Concern
    let predictedFraud = score >= 50;
    let outcome = 'CORRECT';

    if (groundTruth === 'FRAUD') {
      if (predictedFraud) {
        tp++;
      } else {
        fn++;
        outcome = 'FALSE_NEGATIVE';
      }
    } else if (groundTruth === 'LEGITIMATE') {
      if (predictedFraud) {
        fp++;
        outcome = 'FALSE_POSITIVE';
      } else {
        tn++;
      }
    } else if (groundTruth === 'INSUFFICIENT') {
      // Correctly flagged as low/moderate confidence or under 50
      if (score < 50) {
        outcome = 'CORRECT_UNCERTAINTY';
      } else {
        outcome = 'OVERCONFIDENT';
      }
    }

    results.push({
      id,
      name,
      category,
      groundTruth,
      score,
      categoryResult,
      outcome
    });
  }

  // Calculate Metrics
  const precision = (tp + fp) > 0 ? (tp / (tp + fp)) : 1.0;
  const recall = (tp + fn) > 0 ? (tp / (tp + fn)) : 1.0;
  const f1 = (precision + recall) > 0 ? (2 * (precision * recall) / (precision + recall)) : 1.0;
  const fpr = (fp + tn) > 0 ? (fp / (fp + tn)) : 0.0;
  const fnr = (fn + tp) > 0 ? (fn / (fn + tp)) : 0.0;

  console.table(results);

  console.log(`\n----------------- SUMMARY METRICS -----------------`);
  console.log(`  True Positives (TP):  ${tp}`);
  console.log(`  True Negatives (TN):  ${tn}`);
  console.log(`  False Positives (FP): ${fp}`);
  console.log(`  False Negatives (FN): ${fn}`);
  console.log(`  Precision:            ${(precision * 100).toFixed(1)}%`);
  console.log(`  Recall:               ${(recall * 100).toFixed(1)}%`);
  console.log(`  F1-Score:             ${(f1 * 100).toFixed(1)}%`);
  console.log(`  False Positive Rate:  ${(fpr * 100).toFixed(1)}%`);
  console.log(`  False Negative Rate:  ${(fnr * 100).toFixed(1)}%`);
  console.log(`---------------------------------------------------\n`);
}

runEvaluationSuite().catch(console.error);
