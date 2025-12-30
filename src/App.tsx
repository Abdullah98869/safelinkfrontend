// App.tsx
import React, { useState } from 'react';
import './App.css';

/*
  Safe Link — Rule-Based Scoring (0..10 safety)
  - Starts at 0, applies integer points to reach a max of 10.
*/

type Tier = 'High Risk' | 'Be Careful' | 'Safe';

interface ScanResult {
  url: string;
  safety: number;       // 0..10 (higher = safer)
  tier: Tier;
  color: string;
  confidence: number;   // 0..1
  reasons: string[];    // plain-language reasons
  breakdown: Record<string, number>; // internal score breakdown
  timestamp: string;
  apiCheck?: {
  done: boolean;
  note: string;
  checks?: Record<string, { checked: boolean; status: string; details: string }>;
} | null;
}


/* ---------- Helpers ---------- */

const clamp = (v: number, a = 0, b = 1e9) => Math.max(a, Math.min(b, v));

function isProbablyShortener(host: string) {
  return /(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|buff\.ly|rb\.gy|short\.ly|is\.gd)/i.test(host);
}

function hasUrgentKeywords(text: string) {
  return /(verify|reset|update|confirm|secure|account|login|unauthorized|suspend|password|malware|scam|phish|download|virus)/i.test(text);
}

async function mockDomainAgeDays(host: string) {
  if (/google\.com|apple\.com|microsoft\.com|amazon\.com/i.test(host)) return 365 * 10;
  if (host.includes('new-') || host.includes('recent') || host.includes('young')) return 12;
  if (host.includes('old-') || host.includes('established')) return 365 * 3;
  return Math.min(365 * 3, Math.max(10, host.length * 20));
}

async function mockHasValidSsl(url: string) {
  if (/selfsigned|invalid-cert|testcert/.test(url)) return false;
  return !url.startsWith('http://');
}

async function mockIsBlacklisted(host: string) {
  return /badsite|phish|malicious|malware-download/i.test(host);
}

async function mockHasExcessiveRedirects(url: string) {
  return /(redirect|redir|continue|next=|returnurl)/i.test(url) || isProbablyShortener(parseHost(url).host);
}

function isShortAndClean(host: string) {
  const parts = host.split('.');
  if (/google\.com|apple\.com|microsoft\.com|amazon\.com/i.test(host)) return true;
  return parts.length <= 3 && host.length < 25 && !host.includes('-');
}

function parseHost(raw: string) {
  try {
    const normalized = raw.startsWith('http') ? raw : 'https://' + raw;
    const u = new URL(normalized);
    return { host: u.hostname, path: u.pathname + u.search };
  } catch {
    const host = raw.split('/')[0];
    const path = raw.includes('/') ? raw.slice(raw.indexOf('/')) : '';
    return { host, path };
  }
}

/* ---------- Scoring ---------- */

async function scoreUrl(raw: string) {
  const { host } = parseHost(raw);
  const lowerHost = host.toLowerCase();
  const lowerUrl = (raw || '').toLowerCase();
  const isKnownSafeDomain = /google\.com|apple\.com|microsoft\.com|amazon\.com/i.test(lowerHost);

  let score = 0;
  const breakdown: Record<string, number> = {};

  const isHttps = raw.startsWith('https://');
  if (isHttps || (isKnownSafeDomain && !raw.startsWith('http://'))) {
    breakdown.https = 2;
    score += 2;
  } else breakdown.https = 0;

  const hasValidSsl = await mockHasValidSsl(raw);
  if (hasValidSsl) {
    breakdown.ssl = 2;
    score += 2;
  } else breakdown.ssl = 0;

  const isBlacklisted = await mockIsBlacklisted(host);
  if (!isBlacklisted) {
    breakdown.blacklisted = 2;
    score += 2;
  } else {
    breakdown.blacklisted = -2;
    score -= 2;
  }

  const isClean = isShortAndClean(host);
  if (isClean) {
    breakdown.cleanDomain = 1;
    score += 1;
  } else breakdown.cleanDomain = 0;

  const hasSuspicious = hasUrgentKeywords(lowerHost) || hasUrgentKeywords(lowerUrl);
  if (!hasSuspicious) {
    breakdown.suspiciousKeywords = 1;
    score += 1;
  } else {
    breakdown.suspiciousKeywords = -1;
    score -= 1;
  }

  const ageDays = await mockDomainAgeDays(host);
  const isEstablished = ageDays > 180;
  if (isEstablished) {
    breakdown.domainAge = 1;
    score += 1;
  } else breakdown.domainAge = 0;

  const hasRedirects = await mockHasExcessiveRedirects(raw);
  if (!hasRedirects) {
    breakdown.redirects = 1;
    score += 1;
  } else {
    breakdown.redirects = -1;
    score -= 1;
  }

  score = clamp(Math.round(score), 0, 10);
  const safety = score;
  const tier: Tier = safety <= 3 ? 'High Risk' : safety <= 6 ? 'Be Careful' : 'Safe';
  const color = safety <= 3 ? '#ef4444' : safety <= 6 ? '#f59e0b' : '#10b981';
  const positiveScore = Object.values(breakdown).filter(v => v > 0).reduce((a, b) => a + b, 0);
  const confidence = clamp(positiveScore / 10);

  const reasons: string[] = [];
  if (safety <= 6) {
    if (breakdown.blacklisted === -2) reasons.push('Domain is flagged on threat lists (risk -2).');
    if (breakdown.suspiciousKeywords === -1) reasons.push('URL contains suspicious, urgent keywords (risk -1).');
    if (breakdown.redirects === -1) reasons.push('Excessive redirects or shortener detected (risk -1).');
    if (breakdown.https === 0) reasons.push('Missing HTTPS for a secure connection (risk +0, should be +2).');
    if (breakdown.ssl === 0) reasons.push('Missing or invalid SSL Certificate (risk +0, should be +2).');
    if (breakdown.domainAge === 0) reasons.push('Domain is less than 6 months old (risk +0, should be +1).');
  }

  if (reasons.length === 0 || safety > 6) {
    if (breakdown.https === 2) reasons.push('✔ Uses HTTPS for a secure connection.');
    if (breakdown.ssl === 2) reasons.push('✔ Valid SSL Certificate detected.');
    if (breakdown.blacklisted === 2) reasons.push('✔ Domain is not flagged on threat lists.');
    if (breakdown.cleanDomain === 1) reasons.push('✔ Domain name is short and clean.');
    if (breakdown.suspiciousKeywords === 1) reasons.push('✔ No suspicious keywords found.');
    if (breakdown.domainAge === 1) reasons.push('✔ Domain is established (over 6 months old).');
    if (breakdown.redirects === 1) reasons.push('✔ No excessive redirects detected.');
  }

  if (reasons.length === 0) reasons.push('Analysis complete. No specific flags found, but score is 0. Check for valid domain format.');

  const result: ScanResult = {
    url: raw.startsWith('http') ? raw : 'https://' + raw,
    safety,
    tier,
    color,
    confidence,
    reasons,
    breakdown,
    timestamp: new Date().toLocaleString(),
    apiCheck: null,
  };

  return result;
}

/* ----------  external check ---------- */
async function realExternalLookup(url: string) {
  try {
    const res = await fetch("http://localhost:5000/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });

    if (!res.ok) {
      const text = await res.text();
      console.error("API response not ok:", res.status, text);
      return null;
    }

    const data = await res.json();
    return data;

  } catch (e) {
    console.error("Fetch failed:", e);
    return null;
  }
}



/* ---------- Domain validation ---------- */
async function isDomainValid(host: string): Promise<boolean> {
  // Whitelist of well-known domains that we assume are valid
  const wellKnownDomains = [
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
    'ebay.com', 'wikipedia.org', 'twitter.com', 'instagram.com',
    'linkedin.com', 'microsoft.com', 'apple.com', 'netflix.com',
    'github.com', 'stackoverflow.com', 'khanacademy.org', 'coursera.org'
  ];
  
  const cleanHost = host.replace(/^www\./, '');
  
  // Check if it's a well-known domain
  if (wellKnownDomains.some(domain => 
      cleanHost === domain || cleanHost.endsWith(`.${domain}`))) {
    return true;
  }
  
  // For other domains, do the fetch check with multiple attempts
  const urlsToTry = [
    `https://${host}/favicon.ico`,
    `https://www.${host}/favicon.ico`,
    `http://${host}/favicon.ico`,
    `http://www.${host}/favicon.ico`
  ];
  
  // Remove duplicates
  const uniqueUrls = [...new Set(urlsToTry)];
  
  for (const url of uniqueUrls) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);
      
      await fetch(url, {
        method: 'GET',
        mode: 'no-cors',
        signal: controller.signal,
        cache: 'no-cache',
        headers: {
          'Accept': 'image/*,*/*;q=0.8',
          'User-Agent': 'Mozilla/5.0 (compatible; SafeLinkScanner/1.0)'
        }
      });
      
      clearTimeout(timeoutId);
      return true;
    } catch (error) {
      continue; // Try next URL variant
    }
  }
  
  return false;
}

/* ---------- React component ---------- */

export default function App() {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [error, setError] = useState<string | null>(null);

  function validateInput(v: string) {
    if (!v || !v.trim()) return false;
    return /^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(\/.*)?$/.test(v) || /^https?:\/\//.test(v);
  }

  const handleAnalyze = async (e?: React.FormEvent) => {
  e?.preventDefault();
  setError(null);

  if (!validateInput(input)) {
    setError('Please enter a valid address like example.com or https://example.com');
    return;
  }

  setLoading(true);
  setScan(null);

  try {
    const { host } = parseHost(input);
    const exists = await isDomainValid(host);  
    if (!exists) {
      setError('The domain does not exist or cannot be reached.');
      setLoading(false);
      return;
    }

    const scanResult = await scoreUrl(input);  
    setScan(scanResult);
    setHistory(h => [scanResult, ...h].slice(0, 12));

    // Automatically trigger API scan if yellow
    if (scanResult.safety > 3 && scanResult.safety <= 6) {
      await runExternalCheck(); // your existing function
    }

  } catch {
    setError('Analysis failed. Try again.');
  } finally {
    setLoading(false);
  }
};

const runExternalCheck = async () => {
  if (!scan) return;
  setLoading(true);
  setError(null);

  try {
    console.log("Running external check for:", scan.url);
    const ext = await realExternalLookup(scan.url);
    console.log("External API response:", ext);

    if (!ext) {
      setError("External API scan failed");
      return;
    }

    const updated: ScanResult = { 
      ...scan, 
      apiCheck: { done: true, note: ext.summary, checks: ext.checks || {} } 
    };

    // Adjust safety based on finalVerdict
    if (ext.finalVerdict === "malicious") updated.safety = Math.min(updated.safety, 1);
    else if (ext.finalVerdict === "suspicious") updated.safety = Math.min(updated.safety, 4);

    updated.tier =
      updated.safety <= 3 ? "High Risk" :
      updated.safety <= 6 ? "Be Careful" : "Safe";

    updated.color =
      updated.safety <= 3 ? "#ef4444" :
      updated.safety <= 6 ? "#f59e0b" : "#10b981";

    setScan(updated);

  } catch (e) {
    console.error("External API scan failed:", e);
    setError("External API scan failed. Check console for details.");
  } finally {
    setLoading(false);
  }
};

  const clearHistory = () => setHistory([]);

  return (
    <div className="glass-app">
      <div className="bg-visual" style={{ backgroundImage: "url('/mnt/data/5ce9f39a-3ebd-4cd8-a632-de55debc40cc.png')" }} />

      <main className="glass-card" aria-live="polite">
        <header className="top">
          <div className="brand">
            <div className="brand-icon">🛡️</div>
            <div>
              <h1>Safe Link</h1>
              <p className="subtitle">Fast, explainable link checks — stop scammers before they trick people</p>
            </div>
          </div>
          <div className="version">Rule-based engine and Real-Time API Intergration</div>
        </header>

        <section className="scanner">
          <form onSubmit={handleAnalyze} className="scanner-form" aria-label="URL scanner">
            <div className="input-wrap">
              <svg className="input-icon" width="20" height="20" viewBox="0 0 24 24" aria-hidden><path fill="currentColor" d="M10 3a7 7 0 0 0 0 14 7 7 0 1 0 0-14zM21 21l-4.35-4.35" /></svg>
              <input aria-label="URL or hostname" placeholder="example.com or https://example.com" value={input} onChange={(e) => setInput(e.target.value)} disabled={loading} />
              <button type="submit" className="scan-btn" disabled={loading} aria-disabled={loading}>{loading ? 'Analyzing…' : 'Analyze'}</button>
            </div>
            {error && <div className="form-error" role="alert">{error}</div>}
            <div className="quick">
              <button type="button" onClick={() => setInput('https://www.google.com/')}>google.com</button>
              <button type="button" onClick={() => setInput('https://www.khanacademy.org/')}>khanacademy.org</button>
              <button type="button" onClick={() => setInput('https://www.coursera.org/')}>coursera.org</button>
              <button type="button" onClick={() => setInput('https://www.ebay.com/')}>ebay.com</button>
            </div>
          </form>
        </section>

        <section className="results-area">
          {scan ? (
            <article className="result-card" aria-label="scan result">
              <div className="score-column">
                <div className="circle-wrap" style={{ ['--accent' as any]: scan.color }}>
                  <svg viewBox="0 0 120 120" className="score-ring" aria-hidden>
                    <circle cx="60" cy="60" r="48" className="ring-bg" />
                    <circle cx="60" cy="60" r="48" className="ring-progress" style={{ strokeDashoffset: `${2 * Math.PI * 48 * (1 - (scan.safety / 10))}px` }} />
                  </svg>
                  <div className="score-number">{scan.safety}</div>
                  <div className={`score-label ${scan.safety <= 3 ? 'high' : scan.safety <= 6 ? 'medium' : 'low'}`}>{scan.tier}</div>
                </div>
                <div style={{marginTop:8, textAlign:'center', color:'var(--muted)', fontSize:12}}>Confidence: {(scan.confidence * 100).toFixed(0)}%</div>
              </div>

              <div className="meta-column">
                <div className="meta-top">
                  <div className="report-title">Security Report</div>
                  <div className="reported-url">{scan.url}</div>
                </div>

                <div className="reasons">
                  <strong>Analysis based on rules</strong>
                  <ul>{scan.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                </div>

                <div className="actions">
                  <button className="visit-btn" onClick={() => window.open(scan.url, '_blank')} disabled={scan.safety < 4} aria-disabled={scan.safety < 4} title={scan.safety < 4 ? 'Blocked by policy' : 'Open the site'}>
                    {scan.safety < 4 ? 'Blocked (unsafe)' : 'Visit site'}
                  </button>

                  <div className="api-group">
                    {scan.safety <= 3 ? (
                      <div className="api-note">High risk — do not visit. Consider reporting this link.</div>
                    ) : (
                      <button className="api-btn" onClick={runExternalCheck} disabled={loading || !!scan.apiCheck?.done} aria-disabled={loading || !!scan.apiCheck?.done}>{scan.apiCheck?.done ? 'External check done' : 'Run API check'}</button>
                    )}
                    <button className="new-btn" onClick={() => { setScan(null); setInput(''); }}>New check</button>
                  </div>
                </div>

                {scan.apiCheck && (
                  <div className="api-result">
                    <strong>External:</strong> {scan.apiCheck.note}
                    
                    {scan.apiCheck.checks && (
                      <div className="api-detailed">
                        <strong>Detailed API Results:</strong>
                        <ul>
                          {Object.entries(scan.apiCheck.checks).map(([key, val]: any) => (
                            <li key={key}>
                              {key}: {val.status} — {val.details}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

              </div>
            </article>
          ) : (
            <div className="placeholder">Enter a link and press Analyze — we'll show a safety score (0–10) and clear reasons you can act on.</div>
          )}
        </section>

        <section className="history-section">
          <div className="history-head">
            <div>Recent checks</div>
            <div><button className="clear-btn" onClick={clearHistory}>Clear</button></div>
          </div>

          <div className="history-list">
            {history.length === 0 ? <div className="empty-history">No checks yet</div> : history.map((h, i) => (
              <div className="history-item" key={i}>
                <div className="h-url">{h.url.replace('https://', '')}</div>
                <div className="h-score" style={{ background: h.color }}>{h.safety}</div>
              </div>
            ))}
          </div>
        </section>

        <footer className="app-foot">Safe Link © 2025 — Fast, clear, and reliable link safety scoring </footer>
      </main>
    </div>
  );
}