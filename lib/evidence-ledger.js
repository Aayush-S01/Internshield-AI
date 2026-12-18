// lib/evidence-ledger.js - Evidence Ledger & Source Hierarchy System

export class EvidenceLedger {
  constructor() {
    this.entries = [];
    this.deduplicatedMap = new Map();
  }

  /**
   * Adds an evidence entry into the ledger with strict source tiering
   */
  addEntry({
    id,
    category, // 'PAYMENT', 'IMPERSONATION', 'URL_DOMAIN', 'RECRUITER', 'OFFICIAL_REGISTRY', 'REDDIT_COMMUNITY'
    title,
    severity, // 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'POSITIVE'
    evidence,
    sourceName,
    sourceUrl = 'Internal Inspection',
    sourceTier = 'Tier 1', // Tier 1 (Gov/Official), Tier 2 (Cyber Threat), Tier 3 (Reddit/Forums), Tier 4 (Unverified)
    observationDate = new Date().toISOString().split('T')[0],
    reliability = 'HIGH',
    status = 'CONFIRMED' // CONFIRMED, REPORTED, SUSPECTED, UNVERIFIED
  }) {
    // Generate a deduplication key
    const dedupKey = `${category}_${id}`;

    if (this.deduplicatedMap.has(dedupKey)) {
      // Append source and citation rather than double-counting
      const existing = this.deduplicatedMap.get(dedupKey);
      existing.corroborated = true;
      existing.citations.push({
        sourceName,
        sourceUrl,
        sourceTier,
        observationDate,
        evidence
      });
      return existing;
    }

    const entry = {
      id,
      category,
      title,
      severity,
      primaryEvidence: evidence,
      sourceName,
      sourceUrl,
      sourceTier,
      observationDate,
      reliability,
      status,
      corroborated: false,
      citations: [{
        sourceName,
        sourceUrl,
        sourceTier,
        observationDate,
        evidence
      }]
    };

    this.deduplicatedMap.set(dedupKey, entry);
    this.entries.push(entry);
    return entry;
  }

  getAll() {
    return this.entries;
  }

  getByCategory(category) {
    return this.entries.filter(e => e.category === category);
  }

  getFindings() {
    return this.entries.filter(e => e.severity !== 'POSITIVE');
  }

  getPositiveIndicators() {
    return this.entries.filter(e => e.severity === 'POSITIVE');
  }
}
