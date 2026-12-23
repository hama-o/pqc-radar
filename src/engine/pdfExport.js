'use strict';

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function formatNowDMY() {
  const d = new Date();
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  return `${dd}-${mm}-${yyyy} ${hh}:${min}`;
}

function buildReportHtml({ tlsResults = [], processResult = null, systemAudit = null, codeScanResult = null }) {
  const pqcReadyTls = tlsResults.filter((r) => r.tls && r.tls.ok && r.risk.quantumReadyKeyExchange).length;
  const procMods = processResult && processResult.found ? (processResult.cryptoModules || []) : [];
  const procNets = processResult && processResult.found ? (processResult.endpointProbes || []) : [];
  const certs = systemAudit ? (systemAudit.certificates || []) : [];
  const sshKeys = systemAudit ? (systemAudit.sshKeys || []) : [];
  const codeFindings = codeScanResult && codeScanResult.ok ? (codeScanResult.findings || []) : [];

  const tlsSection = tlsResults.length ? `
    <h2>1. TLS &amp; Post-Quantum Endpoint Readiness (${tlsResults.length})</h2>
    <table>
      <thead><tr><th>Target</th><th>Protocol</th><th>Cipher</th><th>Certificate</th><th>Key Exchange</th><th>HNDL Risk</th></tr></thead>
      <tbody>
        ${tlsResults.map((r) => !r.tls.ok
          ? `<tr><td>${esc(r.target)}</td><td colspan="5">${esc(r.tls.error)}</td></tr>`
          : `<tr>
              <td><strong>${esc(r.target)}</strong></td>
              <td>${esc(r.tls.protocol)}</td>
              <td>${esc(r.tls.cipher)}</td>
              <td>${esc(r.tls.cert.keyType)}</td>
              <td>${r.risk.quantumReadyKeyExchange ? 'PQC: ' : 'Classical: '}${esc(r.pqcKeyExchange.negotiatedGroup ? r.pqcKeyExchange.negotiatedGroup.name : 'Classical')}</td>
              <td><span class="tag ${r.risk.hndlRisk}">${esc(r.risk.hndlRisk)}</span></td>
            </tr>`).join('')}
      </tbody>
    </table>` : '';

  const procSection = (processResult && processResult.found) ? `
    <h2>2. Running Application Audit: ${esc(processResult.name)}</h2>
    <p class="meta">Executable: ${esc(processResult.path || 'N/A')} | Loaded Crypto Libraries: ${procMods.length} | Captured Connections: ${procNets.length}</p>
    ${procMods.length ? `
      <table>
        <thead><tr><th>Module</th><th>Crypto Library</th><th>Scope</th><th>Version</th><th>Assessment</th></tr></thead>
        <tbody>
          ${procMods.map((m) => `<tr><td>${esc(m.module)}</td><td>${esc(m.library)}</td><td>${esc(m.scope)}</td><td>${esc(m.version)}</td><td>${esc(m.note)}</td></tr>`).join('')}
        </tbody>
      </table>` : ''}
    ${procNets.length ? `
      <h3>Captured Outbound / Async TLS Connections</h3>
      <table>
        <thead><tr><th>Host</th><th>IP:Port</th><th>Protocol</th><th>Key Exchange</th><th>HNDL Risk</th></tr></thead>
        <tbody>
          ${procNets.map((ep) => `<tr><td>${esc(ep.host)}</td><td>${esc(ep.ip)}:${esc(ep.port)}</td><td>${esc(ep.protocol)}</td><td>${esc(ep.pqcGroup)}</td><td><span class="tag ${ep.hndlRisk}">${esc(ep.hndlRisk)}</span></td></tr>`).join('')}
        </tbody>
      </table>` : ''}` : '';

  const auditSection = systemAudit ? `
    <h2>3. Local OS Certificate Store &amp; SSH Audit (${esc(systemAudit.hostname)})</h2>
    <p class="meta">Certificates: ${certs.length} | Critical: ${systemAudit.summary.criticalCertificates} | Expired: ${systemAudit.summary.expiredCertificates} | SSH Keys: ${sshKeys.length}</p>
    ${certs.length ? `
      <table>
        <thead><tr><th>Risk</th><th>Store</th><th>Algorithm</th><th>Expires</th><th>Subject</th></tr></thead>
        <tbody>
          ${certs.map((c) => `<tr>
            <td><span class="tag ${c.risk}">${esc(c.risk)}</span></td>
            <td>${esc(c.store)}</td>
            <td>${esc(c.bits ? `${c.algorithm}-${c.bits}` : c.algorithm)}</td>
            <td>${esc(c.expires)}${c.expired ? ' (EXP)' : ''}</td>
            <td>${esc(c.subject)}</td>
          </tr>`).join('')}
        </tbody>
      </table>` : ''}
    ${sshKeys.length ? `
      <h3>Local SSH Keys</h3>
      <table>
        <thead><tr><th>Risk</th><th>File</th><th>Algorithm</th><th>Assessment</th></tr></thead>
        <tbody>
          ${sshKeys.map((k) => `<tr><td><span class="tag ${k.risk}">${esc(k.risk)}</span></td><td>${esc(k.file)}</td><td>${esc(k.algorithm)}</td><td>${esc(k.note)}</td></tr>`).join('')}
        </tbody>
      </table>` : ''}` : '';

  const codeSection = (codeScanResult && codeScanResult.ok) ? `
    <h2>4. Source Code, Config &amp; PEM File Audit</h2>
    <p class="meta">Directory: ${esc(codeScanResult.targetDir)} | Files Scanned: ${codeScanResult.summary.filesScanned} | Findings: ${codeFindings.length} (Critical: ${codeScanResult.summary.critical}, High: ${codeScanResult.summary.high})</p>
    ${codeFindings.length ? `
      <table>
        <thead><tr><th style="width:10%">Risk</th><th style="width:16%">Algorithm</th><th style="width:28%">File : Line</th><th style="width:46%">Evidence</th></tr></thead>
        <tbody>
          ${codeFindings.slice(0, 150).map((f) => `<tr>
            <td><span class="tag ${f.risk}">${esc(f.risk)}</span></td>
            <td>${esc(f.algorithm)}</td>
            <td>${esc(f.file)}:${f.line}</td>
            <td><code>${esc(f.evidence)}</code></td>
          </tr>`).join('')}
        </tbody>
      </table>` : '<p class="meta">No vulnerable cryptographic patterns detected.</p>'}` : '';

  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8" />
<style>
  body { font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; font-size: 11px; margin: 22px; }
  .header { display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 2px solid #0284c7; padding-bottom: 10px; margin-bottom: 14px; }
  .title { font-size: 20px; font-weight: 800; color: #0f172a; }
  .sub { font-size: 11px; color: #475569; margin-top: 2px; }
  .summary { display: flex; gap: 10px; margin-bottom: 14px; }
  .box { flex: 1; border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 10px; background: #f8fafc; }
  .box .lbl { font-size: 9.5px; color: #64748b; text-transform: uppercase; }
  .box .num { font-size: 15px; font-weight: 700; margin-top: 2px; }
  h2 { font-size: 13.5px; color: #0369a1; margin: 16px 0 6px; border-bottom: 1px solid #e2e8f0; padding-bottom: 3px; }
  h3 { font-size: 11.5px; color: #334155; margin: 10px 0 5px; }
  .meta { color: #475569; margin: 0 0 8px; font-size: 10.5px; }
  table { width: 100%; border-collapse: collapse; table-layout: fixed; margin-bottom: 10px; font-size: 9.5px; }
  th, td { border: 1px solid #cbd5e1; padding: 4px 6px; text-align: left; word-wrap: break-word; overflow-wrap: anywhere; }
  th { background: #f1f5f9; font-weight: 700; }
  code { font-family: Consolas, monospace; font-size: 8.5px; color: #1e293b; }
  .tag { display: inline-block; padding: 1px 5px; border-radius: 3px; font-weight: 700; font-size: 8.5px; }
  .LOW, .NONE { background: #dcfce7; color: #166534; }
  .MEDIUM { background: #fef3c7; color: #92400e; }
  .HIGH, .CRITICAL { background: #fee2e2; color: #991b1b; }
  .INFO, .UNVERIFIED { background: #e2e8f0; color: #334155; }
  .footer { margin-top: 18px; border-top: 1px solid #cbd5e1; padding-top: 6px; font-size: 9.5px; color: #64748b; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="title">PQC-Radar Cryptographic Inventory Report</div>
      <div class="sub">Post-Quantum Readiness &amp; NIST IR 8547 / FIPS 203 Assessment</div>
    </div>
    <div class="sub" style="text-align:right">
      Generated: ${formatNowDMY()}<br/>
      By: HAMA-O (github.com/hama-o)
    </div>
  </div>

  <div class="summary">
    <div class="box"><div class="lbl">TLS Endpoints</div><div class="num">${tlsResults.length} (${pqcReadyTls} PQC)</div></div>
    <div class="box"><div class="lbl">App Libs / Net</div><div class="num">${procMods.length} / ${procNets.length}</div></div>
    <div class="box"><div class="lbl">OS Certs / SSH</div><div class="num">${certs.length} / ${sshKeys.length}</div></div>
    <div class="box"><div class="lbl">Code Findings</div><div class="num">${codeFindings.length}</div></div>
  </div>

  ${tlsSection}
  ${procSection}
  ${auditSection}
  ${codeSection}

  <div class="footer">
    <span>PQC-Radar v0.3.0 — Developed by HAMA-O</span>
    <span>https://github.com/hama-o</span>
  </div>
</body>
</html>`;
}

module.exports = { buildReportHtml };