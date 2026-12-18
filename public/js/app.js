// public/js/app.js - InternShield AI Hardened Frontend Controller v2
import { ClientOcrProcessor } from './ocr-client.js';

// Application State
const STATE = {
  currentFile: null,
  currentReport: null,
  activeTab: 'summary',
  isAnalyzing: false,
  currentUser: null, // { id, username, role }
  historyCache: []
};

// Preset Scenarios for 1-Click Verification & Demonstrations
const PRESETS = {
  whatsapp_scam: {
    title: 'WhatsApp Fee Scam (TechCorp)',
    company: 'TechCorp Innovations',
    url: 'https://tinyurl.com/techcorp-offer-apply',
    adText: `TECHCORP INNOVATIONS PRIVATE LIMITED
Urgently Hiring: Remote Web Development Intern
Stipend: $1,200 / month (Guaranteed Placement)
Eligibility: No prior experience required, college students welcome!
Contact HR: Priya Sharma via WhatsApp (+1-555-019-2834) or techcorp.careers@gmail.com
Note: Mandatory refundable registration & verification fee of $49 (Rs. 1,500) required to process candidate offer letter within 24 hours.`
  },
  phishing_form: {
    title: 'Phishing Google Form (Amazon Impersonation)',
    company: 'Amazon',
    url: 'https://forms.gle/xK9B84kLmqZ8w2AmazonJobs',
    adText: `AMAZON STUDENT CAREERS 2026
Software Development Engineer Intern
Stipend: $6,000 / month
Location: Remote / Seattle
Direct selection without technical interview! Only 5 slots remaining.
Apply now by submitting your resume and bank verification details via our express Google Form.`
  },
  legit_microsoft: {
    title: 'Legitimate Microsoft Explore Internship',
    company: 'Microsoft',
    url: 'https://careers.microsoft.com/us/en/job/1648293/Explore-Intern-Program',
    adText: `Microsoft Corporation
Role: Explore Intern Program (Summer 2026)
Location: Redmond, WA (Hybrid)
Description: 12-week summer internship for first and second-year college students exploring software development and program management.
Requirements: Currently enrolled in bachelor's degree program in Computer Science or related STEM field.
Microsoft will never request payment or bank deposits during the hiring process.
Apply exclusively at careers.microsoft.com.`
  },
  unregistered_startup: {
    title: 'Startup with Limited Online Presence',
    company: 'NexusFlow Labs',
    url: 'https://nexusflow-labs.vercel.app/careers',
    adText: `NexusFlow Labs
Role: Frontend Engineering Intern (React/TypeScript)
Stipend: $800 / month
Duration: 3 months
Requirements: Good knowledge of JavaScript and GitHub. Submit your portfolio link to founders@nexusflow.dev.`
  }
};

// DOM Elements
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const previewContainer = document.getElementById('previewContainer');
const previewImg = document.getElementById('previewImg');
const removeImgBtn = document.getElementById('removeImgBtn');
const replaceImgBtn = document.getElementById('replaceImgBtn');
const fileMetaText = document.getElementById('fileMetaText');
const dropIcon = document.getElementById('dropIcon');
const dropHint = document.getElementById('dropHint');
const ocrEditor = document.getElementById('ocrEditor');
const urlInput = document.getElementById('urlInput');
const companyInput = document.getElementById('companyInput');
const inspectLinkBtn = document.getElementById('inspectLinkBtn');
const urlPreviewCard = document.getElementById('urlPreviewCard');
const urlPreviewDetails = document.getElementById('urlPreviewDetails');
const urlPreviewStatusBadge = document.getElementById('urlPreviewStatusBadge');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearInputsBtn = document.getElementById('clearInputsBtn');
const resultsDashboard = document.getElementById('resultsDashboard');
const investigationStepper = document.getElementById('investigationStepper');

// Initialize on DOM Ready
document.addEventListener('DOMContentLoaded', () => {
  setupEventListeners();
  setupNavigation();
  setupMobileDrawer();
  checkAuthSession();
  loadConfigStatus();
});

function setupEventListeners() {
  // Preset buttons
  document.querySelectorAll('.preset-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.preset-chip').forEach(c => c.classList.remove('active'));
      chip.classList.add('active');
      const key = chip.dataset.preset;
      const preset = PRESETS[key];
      if (preset) {
        ocrEditor.value = preset.adText;
        urlInput.value = preset.url;
        companyInput.value = preset.company;
        urlPreviewCard.classList.remove('visible');
        showToast(`Loaded sample case: ${preset.title}`, 'info');
      }
    });
  });

  // Clear all inputs
  clearInputsBtn?.addEventListener('click', () => {
    ocrEditor.value = '';
    urlInput.value = '';
    companyInput.value = '';
    urlPreviewCard.classList.remove('visible');
    document.querySelectorAll('.preset-chip').forEach(c => c.classList.remove('active'));
    clearUploadedImage(true);
    showToast('Inputs cleared.', 'info');
  });

  // Drag and Drop Handling
  ['dragenter', 'dragover'].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.classList.add('dragover');
    }, false);
  });

  ['dragleave', 'drop'].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.classList.remove('dragover');
    }, false);
  });

  dropZone.addEventListener('drop', (e) => {
    const files = e.dataTransfer.files;
    if (files.length > 0) handleFile(files[0]);
  });

  dropZone.addEventListener('click', (e) => {
    if (e.target !== removeImgBtn && e.target !== replaceImgBtn) {
      fileInput.click();
    }
  });

  replaceImgBtn?.addEventListener('click', (e) => {
    e.stopPropagation();
    fileInput.click();
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files.length > 0) {
      handleFile(fileInput.files[0]);
    }
  });

  removeImgBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    clearUploadedImage(false);
  });

  // Inspect Link Quick Audit Button
  inspectLinkBtn?.addEventListener('click', runQuickUrlInspection);

  // Analyze Button
  analyzeBtn.addEventListener('click', runFullInvestigation);

  // Results Dashboard Tabs
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetTab = btn.dataset.tab;
      switchTab(targetTab);
    });
  });

  // Action Buttons
  document.getElementById('downloadReportBtn')?.addEventListener('click', () => {
    window.print();
  });

  document.getElementById('copySummaryBtn')?.addEventListener('click', copySummaryToClipboard);

  // Modals & Auth
  setupModals();
  setupAuthHandlers();
}

// File handling & OCR
async function handleFile(file) {
  const allowedTypes = ['image/png', 'image/jpeg', 'image/jpg'];
  if (!allowedTypes.includes(file.type)) {
    showToast('Unsupported file type. Please upload a PNG, JPG, or JPEG image.', 'error');
    return;
  }

  if (file.size > 10 * 1024 * 1024) {
    showToast('File size exceeds 10MB limit.', 'error');
    return;
  }

  STATE.currentFile = file;

  const reader = new FileReader();
  reader.onload = async (e) => {
    previewImg.src = e.target.result;
    previewContainer.style.display = 'block';
    if (dropIcon) dropIcon.style.display = 'none';
    if (dropHint) dropHint.style.display = 'none';

    const sizeKb = (file.size / 1024).toFixed(1);
    if (fileMetaText) {
      fileMetaText.textContent = `${file.name} (${sizeKb} KB)`;
    }

    showToast('Image uploaded. Processing optical layout...', 'info');

    try {
      const ocrResult = await ClientOcrProcessor.extractTextFromImage(file);
      if (!ocrEditor.value.trim()) {
        ocrEditor.value = `[Image Uploaded: ${file.name} (${ocrResult.width}x${ocrResult.height})]\nTip: Paste or transcribe key text from the screenshot (Company name, Role, Stipend, Contact email/WhatsApp, and any fee mentioned) so the detection engine can verify every detail.`;
      }
    } catch (err) {
      console.warn('Client OCR parsing warning:', err);
    }
  };
  reader.readAsDataURL(file);
}

function clearUploadedImage(silent = false) {
  STATE.currentFile = null;
  fileInput.value = '';
  previewImg.src = '';
  previewContainer.style.display = 'none';
  if (dropIcon) dropIcon.style.display = 'flex';
  if (dropHint) dropHint.style.display = 'block';
  if (!silent) showToast('Image cleared.', 'info');
}

// Instant URL Pre-Inspection
async function runQuickUrlInspection() {
  const url = urlInput.value.trim();
  const companyName = companyInput.value.trim();

  if (!url) {
    showToast('Paste an internship URL first before inspecting.', 'error');
    urlInput.focus();
    return;
  }

  const originalText = inspectLinkBtn.textContent;
  inspectLinkBtn.textContent = 'Inspecting...';
  inspectLinkBtn.disabled = true;

  try {
    const res = await fetch('/api/inspect-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, companyName: companyName || null })
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    const web = data.data || {};
    const findings = data.findings || [];
    urlPreviewCard.classList.add('visible');

    if (findings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH')) {
      urlPreviewStatusBadge.textContent = `${findings.length} Risk Flag(s)`;
      urlPreviewStatusBadge.className = 'badge badge-rose';
    } else if (findings.length > 0) {
      urlPreviewStatusBadge.textContent = `${findings.length} Notice(s)`;
      urlPreviewStatusBadge.className = 'badge badge-amber';
    } else {
      urlPreviewStatusBadge.textContent = 'Clean Pre-Check';
      urlPreviewStatusBadge.className = 'badge badge-emerald';
    }

    urlPreviewDetails.innerHTML = `
      <div><strong>Domain:</strong> ${escapeHtml(web.originalDomain || 'Invalid')} ${web.finalDomain && web.finalDomain !== web.originalDomain ? `→ <strong>${escapeHtml(web.finalDomain)}</strong>` : ''}</div>
      <div><strong>HTTPS:</strong> ${web.httpsEnabled ? '✓ Enabled (Note: HTTPS alone does not guarantee legitimacy)' : '✗ Not Encrypted (HTTP)'}</div>
      <div><strong>Platform Type:</strong> ${web.isFreeForm ? '⚠ Unbranded Free Form Provider' : web.isShortener ? '⚠ URL Shortener' : web.isRecognizedAts ? '✓ Recognized Enterprise Career/ATS Portal' : 'Standard Web Domain'}</div>
      <div><strong>Inspection:</strong> ${escapeHtml(web.inspectionStatus || 'Completed')}</div>
    `;
    showToast('Link pre-inspection finished.', 'success');
  } catch (err) {
    showToast(`Link inspection failed: ${err.message}`, 'error');
  } finally {
    inspectLinkBtn.textContent = originalText;
    inspectLinkBtn.disabled = false;
  }
}

// Investigation Stepper Helpers
function setStepperStage(activeIdx) {
  const ids = ['step-ad', 'step-url', 'step-gov', 'step-reddit', 'step-score'];
  ids.forEach((id, idx) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.remove('running', 'done');
    if (idx < activeIdx) el.classList.add('done');
    else if (idx === activeIdx) el.classList.add('running');
  });
}

// Full Investigation Execution
async function runFullInvestigation() {
  const adText = ocrEditor.value.trim();
  const url = urlInput.value.trim();
  const customCompanyName = companyInput.value.trim();

  if (!adText && !url) {
    showToast('Please provide an advertisement image/text or an internship link to analyze.', 'error');
    return;
  }

  if (STATE.isAnalyzing) return;
  STATE.isAnalyzing = true;

  const originalBtnHtml = analyzeBtn.innerHTML;
  analyzeBtn.innerHTML = `<div class="spinner"></div> Investigating Multi-Source Intelligence...`;
  analyzeBtn.disabled = true;

  investigationStepper.classList.add('active');
  let stage = 0;
  setStepperStage(0);
  const stageTimer = setInterval(() => {
    if (stage < 4) {
      stage++;
      setStepperStage(stage);
    }
  }, 450);

  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        adText,
        url,
        customCompanyName: customCompanyName || null
      })
    });

    if (!response.ok) {
      const errJson = await response.json().catch(() => ({}));
      throw new Error(errJson.error || `Server returned HTTP ${response.status}`);
    }

    const report = await response.json();
    clearInterval(stageTimer);
    setStepperStage(5); // Mark all done

    STATE.currentReport = report;
    renderResults(report);
    setTimeout(() => {
      investigationStepper.classList.remove('active');
      resultsDashboard.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 350);
    showToast('Multi-source investigation complete!', 'success');
  } catch (err) {
    clearInterval(stageTimer);
    investigationStepper.classList.remove('active');
    console.error('Analysis error:', err);
    showToast(`Analysis failed: ${err.message}`, 'error');
  } finally {
    STATE.isAnalyzing = false;
    analyzeBtn.innerHTML = originalBtnHtml;
    analyzeBtn.disabled = false;
  }
}

// Render Results Dashboard
function renderResults(report) {
  resultsDashboard.style.display = 'block';

  const assessment = report.assessment || {};
  const opportunity = report.opportunity || {};
  const score = assessment.risk_score || 0;
  const category = assessment.risk_category || 'Insufficient Evidence';

  // Snapshot Strip
  document.getElementById('snapCompany').textContent = opportunity.company_name || 'Not specified';
  document.getElementById('snapRole').textContent = opportunity.internship_title || 'Not specified';
  document.getElementById('snapStipend').textContent = opportunity.stipend || 'Not specified';
  document.getElementById('snapDuration').textContent = opportunity.duration || 'Not specified';
  document.getElementById('snapRecruiter').textContent = opportunity.recruiter || 'Not specified';

  // Company and Title
  document.getElementById('resCompany').textContent = opportunity.company_name || 'Unspecified Organization';
  document.getElementById('resTitle').textContent = opportunity.internship_title || 'Internship Opportunity';
  document.getElementById('resSummary').textContent = assessment.summary || '';
  document.getElementById('resDate').textContent = `Analyzed: ${new Date().toLocaleString()}`;
  document.getElementById('resConfidence').textContent = `Confidence: ${assessment.confidence_level || 'Moderate'} (${assessment.evidence_sufficiency || 'SUFFICIENT'})`;

  // Badge Category Styling
  const badgeEl = document.getElementById('resCategoryBadge');
  badgeEl.textContent = category;
  badgeEl.className = 'badge ' + getBadgeClass(score, category);

  // Render Score Breakdown Bars
  renderScoreBreakdown(assessment.score_breakdown || []);

  // Animate Gauge
  animateGauge(score);

  // Tab Counts
  const warnings = report.warning_signs || [];
  const cross = report.cross_source_comparison || {};
  const crossCount = (cross.matches?.length || 0) + (cross.contradictions?.length || 0);
  const ledger = report.evidence_ledger || [];

  document.getElementById('countWarnings').textContent = warnings.length;
  document.getElementById('countCross').textContent = crossCount;
  document.getElementById('countLedger').textContent = ledger.length;

  // Render Tabs
  renderWarningSigns(warnings);
  renderCrossSource(cross);
  renderDeepIntel(report);
  renderEvidenceLedger(ledger);
  renderPositiveAndMissing(report.positive_indicators || [], report.missing_information || []);
  renderRecommendations(report.recommendations || []);
}

function renderScoreBreakdown(breakdown) {
  const container = document.getElementById('scoreBreakdownRows');
  if (!container) return;

  if (!breakdown || breakdown.length === 0) {
    container.innerHTML = `<div style="font-size: 0.8rem; color: var(--text-dim);">No risk-increasing indicators scored. Base score remains 0.</div>`;
    return;
  }

  container.innerHTML = breakdown.map(item => {
    const pct = Math.min(100, Math.round((item.pointsAwarded / 50) * 100));
    const color = item.severity === 'CRITICAL' ? '#ef4444' : item.severity === 'HIGH' ? '#f97316' : item.severity === 'MEDIUM' ? '#f59e0b' : '#06b6d4';
    return `
      <div class="breakdown-row">
        <div class="breakdown-meta">
          <span style="color: #e2e8f0;">${escapeHtml(item.indicator)} ${item.corroborated ? '• Corroborated' : ''}</span>
          <span style="color: ${color}; font-weight: 700;">+${item.pointsAwarded} pts</span>
        </div>
        <div class="breakdown-track">
          <div class="breakdown-bar" style="width: ${pct}%; background: ${color};"></div>
        </div>
      </div>
    `;
  }).join('');
}

function getBadgeClass(score, category) {
  if (category === 'Insufficient Evidence') return 'badge-slate';
  if (score >= 75) return 'badge-rose';
  if (score >= 50) return 'badge-orange';
  if (score >= 25) return 'badge-amber';
  return 'badge-emerald';
}

function animateGauge(score) {
  const circle = document.getElementById('gaugeCircle');
  const text = document.getElementById('gaugeScore');
  const radius = 60;
  const circumference = 2 * Math.PI * radius;

  circle.style.strokeDasharray = `${circumference} ${circumference}`;
  const offset = circumference - (score / 100) * circumference;
  circle.style.strokeDashoffset = offset;

  let color = '#10b981';
  if (score >= 75) color = '#ef4444';
  else if (score >= 50) color = '#f97316';
  else if (score >= 25) color = '#f59e0b';

  circle.style.stroke = color;
  text.textContent = score;
}

// Tab Content Renderers
function renderWarningSigns(findings) {
  const container = document.getElementById('warningSignsList');
  container.innerHTML = '';

  if (findings.length === 0) {
    container.innerHTML = `
      <div style="text-align: center; padding: 2rem; color: var(--text-muted);">
        <p>✓ No high-severity warning signs detected in the provided materials.</p>
      </div>`;
    return;
  }

  findings.forEach(f => {
    const card = document.createElement('div');
    card.className = `finding-card severity-${escapeHtml(f.severity)}`;
    card.innerHTML = `
      <div class="finding-header">
        <h4 class="finding-title">${escapeHtml(f.title)}</h4>
        <div style="display: flex; gap: 0.4rem; align-items: center;">
          <span class="source-tier-tag">${escapeHtml(f.severity || 'INFO')}</span>
          <span class="source-tier-tag">${escapeHtml(f.sourceTier || 'Tier 1')}</span>
        </div>
      </div>
      <div class="finding-evidence">${escapeHtml(f.primaryEvidence || f.evidence || '')}</div>
      <p style="font-size: 0.85rem; color: var(--text-muted); margin-bottom: 0.4rem;">
        <strong style="color: #93c5fd;">Why it matters:</strong> ${escapeHtml(f.whyItMatters || '')}
      </p>
      <p style="font-size: 0.85rem; color: var(--text-muted);">
        <strong style="color: #34d399;">Recommended Step:</strong> ${escapeHtml(f.recommendation || '')}
      </p>
      <div class="finding-meta">
        <span>Source: ${escapeHtml(f.sourceName || f.source || 'Automated Analysis')}</span>
        <span>Status: ${escapeHtml(f.status || 'DETECTED')}</span>
      </div>
    `;
    container.appendChild(card);
  });
}

function renderCrossSource(cross) {
  const container = document.getElementById('crossSourceContent');
  const matches = cross.matches || [];
  const contradictions = cross.contradictions || [];

  if (matches.length === 0 && contradictions.length === 0) {
    container.innerHTML = `
      <div style="text-align: center; padding: 2rem; color: var(--text-muted);">
        <p>Provide both an advertisement (text/image) and an application URL to compare claimed company identity against the link destination.</p>
      </div>`;
    return;
  }

  let html = '<div style="display: grid; gap: 1rem;">';

  if (contradictions.length > 0) {
    html += '<h4 style="color: #f87171; font-size: 0.95rem;">⚠ Discrepancies &amp; Contradictions:</h4>';
    contradictions.forEach(c => {
      html += `
        <div class="finding-card severity-HIGH">
          <h5 style="color: #fca5a5; font-size: 0.95rem; margin-bottom: 0.35rem;">${escapeHtml(c.field || 'Inconsistency')}</h5>
          <p style="font-size: 0.85rem; margin-bottom: 0.4rem;">${escapeHtml(c.description)}</p>
          <p style="font-size: 0.825rem; color: var(--text-muted);"><strong>Why it matters:</strong> ${escapeHtml(c.whyItMatters || '')}</p>
        </div>`;
    });
  }

  if (matches.length > 0) {
    html += '<h4 style="color: #34d399; font-size: 0.95rem; margin-top: 0.5rem;">✓ Cross-Source Alignments:</h4>';
    matches.forEach(m => {
      html += `
        <div class="finding-card" style="border-left-color: #10b981;">
          <h5 style="color: #6ee7b7; font-size: 0.95rem; margin-bottom: 0.35rem;">${escapeHtml(m.field || 'Match')}</h5>
          <p style="font-size: 0.85rem;">${escapeHtml(m.description)}</p>
        </div>`;
    });
  }

  html += '</div>';
  container.innerHTML = html;
}

function renderDeepIntel(report) {
  const container = document.getElementById('deepIntelContent');
  const gov = report.company_verification || {};
  const reddit = report.recent_scam_research || {};
  const web = report.website_analysis || {};

  let html = `
    <div style="display: grid; gap: 1.25rem;">
      <div class="trust-card" style="display: block;">
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.5rem;">
          <h4 style="color: #93c5fd; font-size: 1rem;">🏛️ Government Corporate Registry Verification</h4>
          <span class="source-tier-tag">Tier 1 Source</span>
        </div>
        <p style="font-size: 0.85rem; margin-bottom: 0.5rem;">
          <strong>Corporate Entity Status:</strong> 
          <span style="color: ${gov.company_exists === 'verified' ? '#34d399' : (gov.company_exists === 'contradicted' ? '#f87171' : '#fbbf24')}; text-transform: uppercase; font-weight: 700;">
            ${escapeHtml(gov.company_exists || 'Unverified')}
          </span>
          ${gov.official_website ? ` • Official Domain: <strong>${escapeHtml(gov.official_website)}</strong>` : ''}
        </p>
        <p style="font-size: 0.825rem; color: var(--text-muted); line-height: 1.5;">
          Checked against official registry feeds (OpenCorporates, US SEC EDGAR, UK Companies House, MCA India). Note: Legal corporate existence does not guarantee a specific outreach or third-party form was authorized by that company.
        </p>
      </div>

      <div class="trust-card" style="display: block;">
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.5rem;">
          <h4 style="color: #fb923c; font-size: 1rem;">💬 Reddit Community Scam Intelligence</h4>
          <span class="source-tier-tag">Tier 3 Source</span>
        </div>
        <p style="font-size: 0.85rem; margin-bottom: 0.75rem;">
          <strong>Status:</strong> ${escapeHtml(reddit.research_status || 'Research Completed')} (${reddit.relevant_incidents?.length || 0} discussion threads matched)
        </p>
  `;

  if (reddit.relevant_incidents && reddit.relevant_incidents.length > 0) {
    html += '<div style="display: grid; gap: 0.75rem;">';
    reddit.relevant_incidents.forEach(post => {
      html += `
        <div style="background: rgba(0,0,0,0.3); padding: 0.8rem; border-radius: 8px; border: 1px solid rgba(255,255,255,0.06);">
          <div style="display: flex; justify-content: space-between; font-size: 0.75rem; color: #94a3b8; margin-bottom: 0.25rem;">
            <span>${escapeHtml(post.subreddit || 'r/internships')} • Upvotes: ${post.upvotes || 0}</span>
            <span>${escapeHtml(post.createdUtc || '')}</span>
          </div>
          <a href="${escapeHtml(post.url || '#')}" target="_blank" rel="noopener noreferrer" style="color: #60a5fa; text-decoration: none; font-size: 0.88rem; font-weight: 600; display: block; margin-bottom: 0.25rem;">
            ${escapeHtml(post.title)} ↗
          </a>
          <p style="font-size: 0.8rem; color: var(--text-muted);">${escapeHtml(post.snippet || '')}</p>
        </div>`;
    });
    html += '</div>';
  } else {
    html += '<p style="font-size: 0.825rem; color: var(--text-muted);">No scam complaints found on Reddit for this organization. Note: Absence of reports does not prove legitimacy.</p>';
  }

  html += `
      </div>

      <div class="trust-card" style="display: block;">
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.5rem;">
          <h4 style="color: #38bdf8; font-size: 1rem;">🌐 Domain Infrastructure &amp; SSRF Inspection</h4>
          <span class="source-tier-tag">Tier 1 Source</span>
        </div>
        <div style="display: grid; gap: 0.3rem; font-size: 0.85rem;">
          <div><strong>Original Domain:</strong> ${escapeHtml(web.original_domain || 'N/A')}</div>
          <div><strong>Final Destination:</strong> ${escapeHtml(web.final_domain || 'N/A')}</div>
          <div><strong>HTTPS Encrypted:</strong> ${web.https_enabled === true ? '✓ Yes (TLS Active — not proof of legitimacy)' : web.https_enabled === false ? '✗ No (Unencrypted HTTP)' : 'N/A'}</div>
          <div><strong>Inspection Status:</strong> ${escapeHtml(web.inspection_status || 'Not Checked')}</div>
        </div>
      </div>
    </div>
  `;

  container.innerHTML = html;
}

function renderEvidenceLedger(ledger) {
  const container = document.getElementById('evidenceLedgerContent');

  if (ledger.length === 0) {
    container.innerHTML = '<p style="color: var(--text-muted); text-align: center; padding: 1.5rem;">No entries recorded in the evidence ledger.</p>';
    return;
  }

  let html = `
    <div class="table-scroll">
      <table class="ledger-table">
        <thead>
          <tr>
            <th>Tier</th>
            <th>Finding / Evidence</th>
            <th>Source</th>
            <th>Severity</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
  `;

  ledger.forEach(entry => {
    html += `
      <tr>
        <td><span class="source-tier-tag">${escapeHtml(entry.sourceTier || 'Tier 1')}</span></td>
        <td>
          <div style="font-weight: 600; color: #fff;">${escapeHtml(entry.title)}</div>
          <div style="font-size: 0.785rem; color: var(--text-muted); margin-top: 0.2rem;">${escapeHtml(entry.primaryEvidence || '')}</div>
        </td>
        <td>${escapeHtml(entry.sourceName || 'Inspection Engine')}</td>
        <td><span style="font-size: 0.75rem; font-weight: 700; color: ${getSeverityColor(entry.severity)}">${escapeHtml(entry.severity)}</span></td>
        <td><span style="font-size: 0.75rem; color: var(--text-muted);">${escapeHtml(entry.status || 'CONFIRMED')}</span></td>
      </tr>
    `;
  });

  html += '</tbody></table></div>';
  container.innerHTML = html;
}

function getSeverityColor(sev) {
  if (sev === 'CRITICAL') return '#ef4444';
  if (sev === 'HIGH') return '#f97316';
  if (sev === 'MEDIUM') return '#f59e0b';
  if (sev === 'POSITIVE') return '#10b981';
  return '#06b6d4';
}

function renderPositiveAndMissing(positives, missing) {
  const container = document.getElementById('positiveMissingContent');

  let html = '<div style="display: grid; gap: 1.5rem;">';

  html += '<div><h4 style="color: #34d399; font-size: 0.95rem; margin-bottom: 0.75rem;">✓ Verified Positive Indicators:</h4>';
  if (positives.length === 0) {
    html += '<p style="font-size: 0.85rem; color: var(--text-muted);">No independent positive corroborating indicators were verified.</p>';
  } else {
    positives.forEach(p => {
      html += `
        <div class="finding-card" style="border-left-color: #10b981;">
          <h5 style="color: #6ee7b7; font-size: 0.92rem; margin-bottom: 0.25rem;">${escapeHtml(p.title || '')}</h5>
          <p style="font-size: 0.83rem; color: var(--text-muted);">${escapeHtml(p.primaryEvidence || p.description || '')}</p>
        </div>`;
    });
  }
  html += '</div>';

  html += '<div><h4 style="color: #94a3b8; font-size: 0.95rem; margin-bottom: 0.75rem;">ℹ Missing or Unverifiable Information (Does not imply fraud):</h4>';
  if (missing.length === 0) {
    html += '<p style="font-size: 0.85rem; color: var(--text-muted);">All core attributes were supplied and checked.</p>';
  } else {
    html += '<ul style="padding-left: 1.25rem; font-size: 0.85rem; color: var(--text-muted); display: grid; gap: 0.4rem;">';
    missing.forEach(m => {
      html += `<li>${escapeHtml(m)}</li>`;
    });
    html += '</ul>';
  }
  html += '</div></div>';

  container.innerHTML = html;
}

function renderRecommendations(recommendations) {
  const container = document.getElementById('recommendationsContent');
  if (recommendations.length === 0) {
    container.innerHTML = '<p style="color: var(--text-muted);">No specific actions required.</p>';
    return;
  }

  let html = '<div style="display: grid; gap: 0.75rem;">';
  recommendations.forEach((rec, idx) => {
    html += `
      <div style="background: rgba(6, 11, 22, 0.65); border: 1px solid var(--border-color); border-radius: 8px; padding: 0.85rem 1rem; display: flex; align-items: flex-start; gap: 0.75rem;">
        <span style="background: rgba(59, 130, 246, 0.2); color: #60a5fa; width: 24px; height: 24px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 0.8rem; font-weight: 700; flex-shrink: 0;">${idx + 1}</span>
        <p style="font-size: 0.88rem; color: var(--text-main);">${escapeHtml(rec)}</p>
      </div>`;
  });
  html += '</div>';
  container.innerHTML = html;
}

function switchTab(targetTab) {
  STATE.activeTab = targetTab;
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === targetTab);
  });
  document.querySelectorAll('.tab-content').forEach(c => {
    c.classList.toggle('active', c.id === `tab-${targetTab}`);
  });
}

// Mobile Navigation Drawer
function setupMobileDrawer() {
  const mobileBtn = document.getElementById('mobileMenuBtn');
  const drawer = document.getElementById('mobileDrawer');

  mobileBtn?.addEventListener('click', () => {
    const isOpen = drawer.classList.toggle('open');
    mobileBtn.setAttribute('aria-expanded', String(isOpen));
  });

  drawer?.querySelectorAll('.mobile-nav-item').forEach(item => {
    item.addEventListener('click', () => {
      drawer.classList.remove('open');
      mobileBtn?.setAttribute('aria-expanded', 'false');
    });
  });

  document.getElementById('mobileReportsBtn')?.addEventListener('click', () => {
    loadCommunityReportsData();
    document.getElementById('reportsModal').classList.add('open');
  });

  document.getElementById('mobileHistoryBtn')?.addEventListener('click', () => {
    loadHistoryData();
    document.getElementById('historyModal').classList.add('open');
  });

  document.getElementById('mobileSettingsBtn')?.addEventListener('click', () => {
    document.getElementById('openSettingsBtn')?.click();
  });

  document.getElementById('mobileAuthBtn')?.addEventListener('click', () => {
    document.getElementById('authModal').classList.add('open');
  });
}

// Navigation & Smooth Scrolling
function setupNavigation() {
  document.querySelectorAll('.nav-link[data-section]').forEach(link => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
      link.classList.add('active');
      const secId = link.dataset.section;
      const el = document.getElementById(secId);
      if (el) el.scrollIntoView({ behavior: 'smooth' });
    });
  });

  // Footer modal triggers
  document.querySelectorAll('[data-modal]').forEach(el => {
    el.addEventListener('click', (e) => {
      e.preventDefault();
      const modalId = el.dataset.modal;
      const modal = document.getElementById(modalId);
      if (modal) {
        if (modalId === 'historyModal') loadHistoryData();
        if (modalId === 'reportsModal') loadCommunityReportsData();
        if (modalId === 'settingsModal') {
          if (STATE.currentUser?.role !== 'admin') {
            showToast('Admin privilege required. Please sign in as an Administrator.', 'error');
            document.getElementById('authModal').classList.add('open');
            return;
          }
          loadAdminConfigData();
        }
        modal.classList.add('open');
      }
    });
  });
}

// Authentication & Access Control Handlers
function setupAuthHandlers() {
  const authModal = document.getElementById('authModal');
  const openAuthBtn = document.getElementById('openAuthBtn');
  const authForm = document.getElementById('authForm');
  const tabSignIn = document.getElementById('authTabSignIn');
  const tabRegister = document.getElementById('authTabRegister');
  const title = document.getElementById('authModalTitle');
  const submitBtn = document.getElementById('authSubmitBtn');
  const errorMsg = document.getElementById('authErrorMsg');

  let mode = 'login';

  openAuthBtn?.addEventListener('click', () => {
    authModal.classList.add('open');
  });

  tabSignIn?.addEventListener('click', () => {
    mode = 'login';
    tabSignIn.className = 'btn btn-secondary btn-sm';
    tabSignIn.style.background = 'rgba(59, 130, 246, 0.2)';
    tabRegister.className = 'btn btn-outline btn-sm';
    tabRegister.style.background = 'transparent';
    title.textContent = 'Account Sign In';
    submitBtn.textContent = 'Sign In';
    errorMsg.style.display = 'none';
  });

  tabRegister?.addEventListener('click', () => {
    mode = 'register';
    tabRegister.className = 'btn btn-secondary btn-sm';
    tabRegister.style.background = 'rgba(59, 130, 246, 0.2)';
    tabSignIn.className = 'btn btn-outline btn-sm';
    tabSignIn.style.background = 'transparent';
    title.textContent = 'Create New Account';
    submitBtn.textContent = 'Register Account';
    errorMsg.style.display = 'none';
  });

  authForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    errorMsg.style.display = 'none';

    const username = document.getElementById('authUsername').value.trim();
    const password = document.getElementById('authPassword').value;
    const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register';

    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Authentication failed');
      }

      STATE.currentUser = data.user;
      updateAuthNavUI();
      authModal.classList.remove('open');
      authForm.reset();
      showToast(`Welcome, ${data.user.username}! Signed in as ${data.user.role}.`, 'success');
      loadConfigStatus();
    } catch (err) {
      errorMsg.textContent = err.message;
      errorMsg.style.display = 'block';
    }
  });

  document.getElementById('openSettingsBtn')?.addEventListener('click', () => {
    if (!STATE.currentUser || STATE.currentUser.role !== 'admin') {
      showToast('Administrator privileges required. Sign in with your admin credentials.', 'error');
      authModal.classList.add('open');
      tabSignIn.click();
      return;
    }
    loadAdminConfigData();
    document.getElementById('settingsModal').classList.add('open');
  });
}

async function checkAuthSession() {
  try {
    const res = await fetch('/api/auth/me');
    if (res.ok) {
      const data = await res.json();
      STATE.currentUser = data.authenticated && data.user ? data.user : null;
      updateAuthNavUI();
    }
  } catch {
    STATE.currentUser = null;
    updateAuthNavUI();
  }
}

function updateAuthNavUI() {
  const authNavArea = document.getElementById('authNavArea');
  const mobileAuthBtn = document.getElementById('mobileAuthBtn');
  if (!authNavArea) return;

  if (STATE.currentUser) {
    const isAdmin = STATE.currentUser.role === 'admin';
    authNavArea.innerHTML = `
      <div style="display: flex; align-items: center; gap: 0.4rem; background: rgba(30, 41, 59, 0.7); padding: 0.28rem 0.6rem; border-radius: 6px; border: 1px solid var(--border-color);">
        <span style="font-size: 0.8rem; font-weight: 600; color: #fff;">👤 ${escapeHtml(STATE.currentUser.username)}</span>
        <span class="source-tier-tag" style="font-size: 0.65rem; padding: 0.1rem 0.35rem; background: ${isAdmin ? 'rgba(239, 68, 68, 0.2)' : 'rgba(59, 130, 246, 0.2)'}; color: ${isAdmin ? '#fca5a5' : '#93c5fd'};">${isAdmin ? 'ADMIN' : 'USER'}</span>
      </div>
      <button class="btn btn-outline btn-sm" id="logoutBtn" style="padding: 0.28rem 0.55rem; font-size: 0.76rem;">Log Out</button>
    `;

    if (mobileAuthBtn) mobileAuthBtn.textContent = `Signed in (${STATE.currentUser.username})`;

    document.getElementById('logoutBtn')?.addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST' });
      STATE.currentUser = null;
      updateAuthNavUI();
      showToast('Logged out successfully.', 'info');
      loadConfigStatus();
    });
  } else {
    authNavArea.innerHTML = `<button class="btn btn-outline btn-sm" id="openAuthBtn">Sign In</button>`;
    if (mobileAuthBtn) mobileAuthBtn.textContent = 'Sign In';
    document.getElementById('openAuthBtn')?.addEventListener('click', () => {
      document.getElementById('authModal').classList.add('open');
    });
  }
}

// Modals Management
function setupModals() {
  const historyModal = document.getElementById('historyModal');
  document.getElementById('openHistoryBtn')?.addEventListener('click', () => {
    loadHistoryData();
    historyModal.classList.add('open');
  });

  const reportsModal = document.getElementById('reportsModal');
  document.getElementById('openReportsBtn')?.addEventListener('click', () => {
    loadCommunityReportsData();
    reportsModal.classList.add('open');
  });

  // Close modals on backdrop click or close button
  document.querySelectorAll('.modal-close').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('open'));
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        backdrop.classList.remove('open');
      }
    });
  });

  // Escape key closes active modal
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-backdrop.open').forEach(m => m.classList.remove('open'));
    }
  });

  document.getElementById('saveSettingsBtn')?.addEventListener('click', saveConfigSettings);
  document.getElementById('submitReportForm')?.addEventListener('submit', submitCommunityReport);
}

// Settings & Connectivity
async function loadConfigStatus() {
  try {
    const res = await fetch('/api/health');
    if (res.ok) {
      const statusPill = document.getElementById('aiStatusPill');
      if (statusPill) {
        statusPill.textContent = 'Shield Core: Secured';
        statusPill.className = 'badge badge-emerald desktop-only';
      }
    }
  } catch (e) {}
}

async function loadAdminConfigData() {
  try {
    const res = await fetch('/api/config');
    if (res.ok) {
      const data = await res.json();
      if (data.anthropicKeyMasked) {
        document.getElementById('anthropicKeyInput').placeholder = `Active (${data.anthropicKeyMasked})`;
      }
      if (data.supabaseUrlMasked) {
        document.getElementById('supabaseUrlInput').placeholder = `Active (${data.supabaseUrlMasked})`;
      }
    } else if (res.status === 401 || res.status === 403) {
      showToast('Administrator authentication required to load config.', 'error');
    }
  } catch (e) {}
}

async function saveConfigSettings() {
  if (!STATE.currentUser || STATE.currentUser.role !== 'admin') {
    showToast('Admin privilege required.', 'error');
    return;
  }

  const anthropicApiKey = document.getElementById('anthropicKeyInput').value.trim();
  const supabaseUrl = document.getElementById('supabaseUrlInput').value.trim();
  const supabaseKey = document.getElementById('supabaseKeyInput').value.trim();

  try {
    const res = await fetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        anthropicApiKey: anthropicApiKey || undefined,
        supabaseUrl: supabaseUrl || undefined,
        supabaseKey: supabaseKey || undefined
      })
    });

    if (res.ok) {
      showToast('Admin settings updated successfully!', 'success');
      loadConfigStatus();
      document.getElementById('settingsModal').classList.remove('open');
    } else {
      const err = await res.json();
      showToast(`Save failed: ${err.error}`, 'error');
    }
  } catch (err) {
    showToast(`Failed to update settings: ${err.message}`, 'error');
  }
}

// History Handling (Includes View Report + Delete)
async function loadHistoryData() {
  const container = document.getElementById('historyListContainer');
  container.innerHTML = '<div style="text-align: center; padding: 1.5rem;"><div class="spinner" style="margin: 0 auto;"></div></div>';

  try {
    const res = await fetch('/api/history');
    const data = await res.json();
    const history = data.history || [];
    STATE.historyCache = history;

    if (history.length === 0) {
      container.innerHTML = '<p style="color: var(--text-muted); text-align: center; padding: 2rem;">No previous scans recorded yet. Run an analysis to save results here.</p>';
      return;
    }

    let html = '<div style="display: grid; gap: 0.75rem;">';
    history.forEach(item => {
      const badgeCls = getBadgeClass(item.riskScore || 0, item.riskCategory || '');
      html += `
        <div style="background: rgba(6, 11, 22, 0.7); border: 1px solid var(--border-color); border-radius: 10px; padding: 0.9rem 1rem; display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap;">
          <div>
            <div style="display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.25rem; flex-wrap: wrap;">
              <h5 style="color: #fff; font-size: 0.95rem;">${escapeHtml(item.companyName || 'Unknown')} — ${escapeHtml(item.internshipTitle || 'Internship')}</h5>
              <span class="badge ${badgeCls}" style="font-size: 0.65rem; padding: 0.15rem 0.5rem;">${escapeHtml(item.riskCategory || '')} (${item.riskScore || 0})</span>
            </div>
            <div style="font-size: 0.76rem; color: var(--text-muted);">${new Date(item.timestamp).toLocaleString()}</div>
          </div>
          <div style="display: flex; gap: 0.5rem;">
            ${item.fullReport ? `<button class="btn btn-secondary btn-sm view-scan-btn" data-id="${escapeHtml(item.id)}">View Report</button>` : ''}
            <button class="btn btn-outline btn-sm delete-scan-btn" data-id="${escapeHtml(item.id)}" style="color: #f87171;" title="Delete scan">✕</button>
          </div>
        </div>`;
    });
    html += '</div>';
    container.innerHTML = html;

    // View full report in dashboard
    container.querySelectorAll('.view-scan-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.id;
        const found = STATE.historyCache.find(h => h.id === id);
        if (found && found.fullReport) {
          STATE.currentReport = found.fullReport;
          renderResults(found.fullReport);
          document.getElementById('historyModal').classList.remove('open');
          resultsDashboard.scrollIntoView({ behavior: 'smooth' });
          showToast(`Loaded report for ${found.companyName || 'scan'}.`, 'info');
        }
      });
    });

    // Delete scan
    container.querySelectorAll('.delete-scan-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.id;
        try {
          const res = await fetch(`/api/history/${id}`, { method: 'DELETE' });
          if (res.ok) {
            showToast('Scan deleted.', 'info');
            loadHistoryData();
          } else {
            const err = await res.json();
            showToast(err.error || 'Sign in required to delete scan history', 'error');
          }
        } catch (e) {}
      });
    });
  } catch (err) {
    container.innerHTML = `<p style="color: #f87171;">Failed to load history: ${escapeHtml(err.message)}</p>`;
  }
}

// Community Reports Handling
async function loadCommunityReportsData() {
  const container = document.getElementById('communityReportsList');
  container.innerHTML = '<div style="text-align: center; padding: 1.5rem;"><div class="spinner" style="margin: 0 auto;"></div></div>';

  try {
    const res = await fetch('/api/community-reports');
    const data = await res.json();
    const reports = data.reports || [];

    if (reports.length === 0) {
      container.innerHTML = '<p style="color: var(--text-muted); text-align: center; padding: 2rem;">No reports recorded.</p>';
      return;
    }

    let html = '<div style="display: grid; gap: 1rem;">';
    reports.forEach(r => {
      html += `
        <div style="background: rgba(6, 11, 22, 0.7); border: 1px solid var(--border-color); border-radius: 10px; padding: 1rem;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 0.4rem; gap: 0.75rem;">
            <div>
              <h5 style="color: #fff; font-size: 0.95rem;">${escapeHtml(r.companyName)} — ${escapeHtml(r.internshipTitle)}</h5>
              <span class="source-tier-tag" style="margin-top: 0.25rem;">${escapeHtml(r.scamType)}</span>
            </div>
            <button class="btn btn-secondary btn-sm upvote-btn" data-id="${escapeHtml(r.id)}">▲ ${r.upvotes || 0}</button>
          </div>
          <p style="font-size: 0.85rem; color: var(--text-muted); margin: 0.5rem 0;">${escapeHtml(r.description)}</p>
          <div style="font-size: 0.75rem; color: var(--text-dim); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem;">
            <span>Fee Demanded: <strong style="color: #fca5a5;">${escapeHtml(r.feeDemanded || 'None')}</strong></span>
            <span>Reported on: ${escapeHtml(r.reportedAt || '')}</span>
          </div>
        </div>`;
    });
    html += '</div>';
    container.innerHTML = html;

    container.querySelectorAll('.upvote-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.id;
        try {
          const res = await fetch(`/api/community-reports/${id}/upvote`, { method: 'POST' });
          if (res.ok) {
            loadCommunityReportsData();
            showToast('Report upvoted!', 'success');
          }
        } catch (e) {}
      });
    });
  } catch (err) {
    container.innerHTML = `<p style="color: #f87171;">Failed to load reports: ${escapeHtml(err.message)}</p>`;
  }
}

async function submitCommunityReport(e) {
  e.preventDefault();
  const form = e.target;
  const companyName = form.reportCompany.value.trim();
  const internshipTitle = form.reportTitle.value.trim();
  const scamType = form.reportType.value;
  const feeDemanded = form.reportFee.value.trim();
  const description = form.reportDesc.value.trim();

  try {
    const res = await fetch('/api/community-reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        companyName,
        internshipTitle,
        scamType,
        feeDemanded,
        description
      })
    });

    if (res.ok) {
      showToast('Suspicious internship report submitted to community ledger.', 'success');
      form.reset();
      loadCommunityReportsData();
    } else {
      const err = await res.json();
      showToast(`Submission failed: ${err.error}`, 'error');
    }
  } catch (err) {
    showToast(`Submission failed: ${err.message}`, 'error');
  }
}

function copySummaryToClipboard() {
  if (!STATE.currentReport) return;
  const rep = STATE.currentReport;
  const text = `InternShield AI — Risk Assessment Report
Company: ${rep.opportunity?.company_name || 'N/A'}
Internship: ${rep.opportunity?.internship_title || 'N/A'}
Risk Score: ${rep.assessment?.risk_score || 0} / 100 (${rep.assessment?.risk_category || 'N/A'})
Confidence: ${rep.assessment?.confidence_level || 'N/A'}

Summary:
${rep.assessment?.summary || ''}

Key Warning Signs:
${(rep.warning_signs || []).map(w => `- ${w.title}: ${w.primaryEvidence || w.evidence || ''}`).join('\n') || 'None'}

Recommended Next Steps:
${(rep.recommendations || []).map((r, i) => `${i + 1}. ${r}`).join('\n')}

Note: Automated assessment only — not a definitive legal determination.
Generated at: ${new Date().toISOString()}`;

  navigator.clipboard.writeText(text).then(() => {
    showToast('Report summary copied to clipboard!', 'success');
  }).catch(() => {
    showToast('Failed to copy to clipboard', 'error');
  });
}

// Toast Notifications Helper
function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = 'toast';
  
  let icon = 'ℹ';
  if (type === 'success') icon = '✓';
  if (type === 'error') icon = '⚠';

  toast.innerHTML = `<span style="font-weight: 700;">${icon}</span> <span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
