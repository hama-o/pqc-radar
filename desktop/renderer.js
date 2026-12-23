'use strict';

const state = { tlsResults: [], procResult: null, auditResult: null, codeScanResult: null, isWatching: false };
const statusEl = document.getElementById('status-text');
const setStatus = (msg) => { statusEl.textContent = msg; };

function esc(str) {
  return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function riskBadge(level) {
  const l = String(level || '').toUpperCase();
  if (l === 'LOW' || l === 'NONE') return `<span class="badge b-ok">${esc(l)}</span>`;
  if (l === 'MEDIUM') return `<span class="badge b-warn">${esc(l)}</span>`;
  if (l === 'HIGH' || l === 'CRITICAL') return `<span class="badge b-danger">${esc(l)}</span>`;
  return `<span class="badge b-muted">${esc(l || 'INFO')}</span>`;
}

// Tabs
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`view-${btn.dataset.tab}`).classList.add('active');
  });
});

document.getElementById('btn-open-github').addEventListener('click', () => {
  window.pqcRadar.openExternal('https://github.com/hama-o');
});

function hasAnyData() {
  return state.tlsResults.length || state.procResult || state.auditResult || state.codeScanResult;
}

// Unified Header Exports
document.getElementById('btn-export-all-cbom').addEventListener('click', async () => {
  if (!hasAnyData()) { setStatus('Run at least one scan before exporting CBOM.'); return; }
  const res = await window.pqcRadar.exportCbom({
    sourceType: 'full-inventory',
    target: 'all-scans',
    tlsResults: state.tlsResults,
    processResult: state.procResult,
    systemAudit: state.auditResult,
    codeScanResult: state.codeScanResult
  });
  if (res.saved) setStatus(`Exported Unified CBOM (${res.count} assets) to ${res.filePath}`);
});

document.getElementById('btn-export-all-pdf').addEventListener('click', async () => {
  if (!hasAnyData()) { setStatus('Run at least one scan before exporting PDF.'); return; }
  setStatus('Generating Executive PDF Report...');
  const res = await window.pqcRadar.exportPdf({
    tlsResults: state.tlsResults,
    processResult: state.procResult,
    systemAudit: state.auditResult,
    codeScanResult: state.codeScanResult
  });
  if (res.saved) setStatus(`Exported Executive PDF Report to ${res.filePath}`);
  else setStatus('PDF export cancelled.');
});

// 1) TLS Scanner
document.getElementById('btn-tls-scan').addEventListener('click', async () => {
  const input = document.getElementById('tls-input').value.trim();
  if (!input) return;
  const btn = document.getElementById('btn-tls-scan');
  btn.disabled = true;
  setStatus('Probing endpoints for TLS & Hybrid PQC (X25519MLKEM768)...');
  try {
    const results = await window.pqcRadar.scanTls(input);
    state.tlsResults = results;
    document.getElementById('btn-tls-cbom').disabled = results.length === 0;
    const pqcCount = results.filter((r) => r.tls.ok && r.risk.quantumReadyKeyExchange).length;
    document.getElementById('tls-c-total').textContent = results.length;
    document.getElementById('tls-c-pqc').textContent = pqcCount;
    document.getElementById('tls-c-vuln').textContent = results.length - pqcCount;

    document.getElementById('tls-tbody').innerHTML = results.map((r) => {
      if (!r.tls.ok) return `<tr><td>${esc(r.target)}</td><td colspan="5" style="color:#f87171">${esc(r.tls.error)}</td></tr>`;
      const g = r.pqcKeyExchange.negotiatedGroup;
      const kex = r.risk.quantumReadyKeyExchange
        ? `<span class="badge b-ok">PQC</span> ${esc(g.name)}`
        : `<span class="badge b-warn">CLASSICAL</span> ${esc(g ? g.name : 'Classical')}`;
      return `<tr>
        <td><strong>${esc(r.target)}</strong></td>
        <td>${esc(r.tls.protocol)}</td>
        <td>${esc(r.tls.cipher)}</td>
        <td>${esc(r.tls.cert.keyType)}</td>
        <td>${kex}</td>
        <td>${riskBadge(r.risk.hndlRisk)}</td>
      </tr>`;
    }).join('');
    setStatus(`Scanned ${results.length} endpoint(s).`);
  } finally { btn.disabled = false; }
});

document.getElementById('btn-tls-cbom').addEventListener('click', async () => {
  const res = await window.pqcRadar.exportCbom({
    sourceType: 'tls',
    target: document.getElementById('tls-input').value.trim(),
    tlsResults: state.tlsResults
  });
  if (res.saved) setStatus(`Exported TLS CBOM (${res.count} assets) to ${res.filePath}`);
});

// 2) Process Inspector & Async Live Watch
function renderProcessDetails(res, isLive = false) {
  document.getElementById('btn-proc-cbom').disabled = false;
  document.getElementById('proc-detail').style.display = 'block';
  const liveTag = isLive ? '<span class="pulse-dot"></span>LIVE WATCHING: ' : '';
  document.getElementById('proc-detail-header').innerHTML =
    `${liveTag}${esc(res.name)} (PIDs: ${esc((res.pids || []).slice(0, 6).join(', '))}) — ${res.cryptoModules.length} crypto libs / ${res.totalModulesScanned} modules`;

  document.getElementById('proc-mods-tbody').innerHTML = res.cryptoModules.length
    ? res.cryptoModules.map((m) => `<tr>
        <td><strong>${esc(m.module)}</strong></td>
        <td>${esc(m.library)}</td>
        <td>${riskBadge(m.risk === 'INFO' ? m.scope : m.risk)}</td>
        <td>${esc(m.version)}</td>
        <td>${esc(m.note)}</td>
      </tr>`).join('')
    : '<tr><td colspan="5" style="color:#94a3b8;text-align:center;padding:12px">No standard crypto libraries visible.</td></tr>';

  const eps = res.endpointProbes || res.endpoints || [];
  document.getElementById('proc-net-header').textContent = `Captured Outbound / Async TLS Connections (${eps.length})`;
  document.getElementById('proc-net-tbody').innerHTML = eps.length
    ? eps.map((ep) => {
        const kex = ep.pqcSupported === true
          ? `<span class="badge b-ok">PQC</span> ${esc(ep.pqcGroup)}`
          : ep.pqcSupported === null
            ? `<span class="badge b-muted">${esc(ep.pqcGroup || 'UNVERIFIED')}</span>`
            : `<span class="badge b-warn">CLASSICAL</span> ${esc(ep.pqcGroup)}`;
        return `<tr>
          <td>${esc(ep.host)}</td>
          <td>${esc(ep.ip)}:${esc(ep.port)}</td>
          <td>${esc(ep.firstSeen || 'Snapshot')}</td>
          <td>${esc(ep.protocol)}</td>
          <td>${kex}</td>
          <td>${riskBadge(ep.hndlRisk)}</td>
        </tr>`;
      }).join('')
    : '<tr><td colspan="6" style="color:#94a3b8;text-align:center;padding:12px">No outbound connections captured yet.</td></tr>';
}

document.getElementById('btn-proc-refresh').addEventListener('click', async () => {
  setStatus('Discovering active networked processes...');
  const list = await window.pqcRadar.listProcesses();
  const tbody = document.getElementById('proc-list-tbody');
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="4" style="color:#94a3b8;text-align:center;padding:12px">No active external TCP connections found.</td></tr>';
    setStatus('No active networked processes found.');
    return;
  }
  tbody.innerHTML = list.map((p) => `
    <tr class="clickable" data-proc="${esc(p.name)}">
      <td>${esc(p.pid)}</td><td><strong>${esc(p.name)}</strong></td><td>${esc(p.connections)}</td><td>${esc(p.ports)}</td>
    </tr>`).join('');
  tbody.querySelectorAll('tr.clickable').forEach((row) => {
    row.addEventListener('click', () => { document.getElementById('proc-input').value = row.dataset.proc; });
  });
  setStatus(`Found ${list.length} active networked process(es).`);
});

document.getElementById('btn-proc-inspect').addEventListener('click', async () => {
  const query = document.getElementById('proc-input').value.trim();
  if (!query) return;
  const probeNet = document.getElementById('proc-probe-net').checked;
  const btn = document.getElementById('btn-proc-inspect');
  btn.disabled = true;
  setStatus(`Taking snapshot of "${query}"...`);
  try {
    const res = await window.pqcRadar.inspectProcess(query, probeNet);
    if (!res.found) { setStatus(`Process "${query}" not found.`); return; }
    state.procResult = res;
    renderProcessDetails(res, false);
    setStatus(`Snapshot complete for "${res.name}".`);
  } finally { btn.disabled = false; }
});

const watchBtn = document.getElementById('btn-proc-watch');
watchBtn.addEventListener('click', async () => {
  if (state.isWatching) {
    await window.pqcRadar.stopProcessWatch();
    state.isWatching = false;
    watchBtn.textContent = 'Start Async Watch';
    watchBtn.classList.remove('btn-watch-active');
    if (state.procResult) renderProcessDetails(state.procResult, false);
    setStatus('Stopped Async Watch.');
    return;
  }
  const query = document.getElementById('proc-input').value.trim();
  if (!query) { setStatus('Enter a process name or PID first.'); return; }
  state.isWatching = true;
  watchBtn.textContent = 'Stop Async Watch';
  watchBtn.classList.add('btn-watch-active');
  setStatus(`Live Async Watch active on "${query}"...`);
  window.pqcRadar.onProcessWatchUpdate((upd) => {
    if (!upd.found) { setStatus(`Waiting for process "${query}"...`); return; }
    state.procResult = { ...upd, endpointProbes: upd.endpoints };
    renderProcessDetails(state.procResult, state.isWatching);
    setStatus(`Async Watch ["${upd.name}"]: ${upd.cryptoModules.length} libs | ${upd.endpoints.length} connections.`);
  });
  await window.pqcRadar.startProcessWatch(query);
});

document.getElementById('btn-proc-cbom').addEventListener('click', async () => {
  const res = await window.pqcRadar.exportCbom({
    sourceType: 'process',
    target: state.procResult.name,
    processResult: state.procResult
  });
  if (res.saved) setStatus(`Exported App CBOM (${res.count} assets) to ${res.filePath}`);
});

// 3) System & Cert Audit
document.getElementById('btn-audit-run').addEventListener('click', async () => {
  const btn = document.getElementById('btn-audit-run');
  btn.disabled = true;
  setStatus('Auditing OS certificate stores and ~/.ssh keys...');
  try {
    const res = await window.pqcRadar.runSystemAudit();
    state.auditResult = res;
    document.getElementById('btn-audit-cbom').disabled = false;
    document.getElementById('aud-c-certs').textContent = res.summary.totalCertificates;
    document.getElementById('aud-c-crit').textContent = res.summary.criticalCertificates;
    document.getElementById('aud-c-exp').textContent = res.summary.expiredCertificates;
    document.getElementById('aud-c-ssh').textContent = res.summary.totalSshKeys;

    document.getElementById('audit-certs-tbody').innerHTML = res.certificates.length
      ? res.certificates.map((c) => `<tr>
          <td>${riskBadge(c.risk)}</td>
          <td>${esc(c.store)}</td>
          <td>${esc(c.bits ? `${c.algorithm}-${c.bits}` : c.algorithm)}</td>
          <td>${esc(c.expires)}${c.expired ? ' <span class="badge b-warn">EXP</span>' : ''}</td>
          <td>${esc(c.subject)}</td>
        </tr>`).join('')
      : '<tr><td colspan="5" style="color:#94a3b8;text-align:center;padding:12px">No certificates found.</td></tr>';

    document.getElementById('audit-ssh-tbody').innerHTML = res.sshKeys.length
      ? res.sshKeys.map((k) => `<tr>
          <td>${riskBadge(k.risk)}</td><td><strong>${esc(k.file)}</strong></td><td>${esc(k.algorithm)}</td><td>${esc(k.note)}</td>
        </tr>`).join('')
      : '<tr><td colspan="4" style="color:#94a3b8;text-align:center;padding:12px">No .pub SSH keys found in ~/.ssh.</td></tr>';

    setStatus(`System audit complete on ${res.hostname}.`);
  } finally { btn.disabled = false; }
});

document.getElementById('btn-audit-cbom').addEventListener('click', async () => {
  const res = await window.pqcRadar.exportCbom({
    sourceType: 'system-audit',
    target: state.auditResult.hostname,
    systemAudit: state.auditResult
  });
  if (res.saved) setStatus(`Exported System Audit CBOM (${res.count} assets) to ${res.filePath}`);
});

// 4) Code, Config & PEM Scanner
document.getElementById('btn-code-pick').addEventListener('click', async () => {
  const folder = await window.pqcRadar.pickFolder();
  if (folder) document.getElementById('code-dir-input').value = folder;
});

document.getElementById('btn-code-scan').addEventListener('click', async () => {
  const dir = document.getElementById('code-dir-input').value.trim();
  if (!dir) { setStatus('Select or paste a folder path first.'); return; }
  const btn = document.getElementById('btn-code-scan');
  btn.disabled = true;
  setStatus(`Scanning folder "${dir}"...`);
  try {
    const res = await window.pqcRadar.scanCodeDir(dir);
    if (!res.ok) { setStatus(`Scan error: ${res.error}`); return; }
    state.codeScanResult = res;
    document.getElementById('btn-code-cbom').disabled = false;

    document.getElementById('code-c-files').textContent = res.summary.filesScanned;
    document.getElementById('code-c-total').textContent = res.summary.totalFindings;
    document.getElementById('code-c-vuln').textContent = res.summary.critical + res.summary.high;
    document.getElementById('code-c-pqc').textContent = res.summary.pqcReady;

    document.getElementById('code-tbody').innerHTML = res.findings.length
      ? res.findings.map((f) => `<tr>
          <td>${riskBadge(f.risk)}</td>
          <td><strong>${esc(f.algorithm)}</strong></td>
          <td>${esc(f.category)}</td>
          <td>${esc(f.file)}:${f.line}</td>
          <td><code class="ev">${esc(f.evidence)}</code></td>
        </tr>`).join('')
      : '<tr><td colspan="5" style="color:#4ade80;text-align:center;padding:18px">No vulnerable cryptographic patterns detected in this folder.</td></tr>';

    setStatus(`Scanned ${res.summary.filesScanned} file(s) — ${res.summary.totalFindings} finding(s)${res.summary.truncated ? ' (capped at 500)' : ''}.`);
  } finally { btn.disabled = false; }
});

document.getElementById('btn-code-cbom').addEventListener('click', async () => {
  const res = await window.pqcRadar.exportCbom({
    sourceType: 'code-scan',
    target: state.codeScanResult.targetDir,
    codeScanResult: state.codeScanResult
  });
  if (res.saved) setStatus(`Exported Code Scan CBOM (${res.count} assets) to ${res.filePath}`);
});