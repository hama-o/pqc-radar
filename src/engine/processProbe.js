'use strict';

const { execFile } = require('child_process');
const dns = require('dns').promises;
const { scanEndpoint } = require('./tlsProbe');

const CRYPTO_LIB_PATTERNS = [
  { regex: /^bcrypt(primitives)?\.dll$/i, name: 'Windows CNG (BCrypt)', scope: 'OS-Native', note: 'Inherits OS PQC updates (Windows 11 24H2+ / SymCrypt ML-KEM)' },
  { regex: /^ncrypt\.dll$/i, name: 'Windows CNG Key Storage (NCrypt)', scope: 'OS-Native', note: 'OS key storage provider (RSA/ECDSA/ML-DSA roadmap)' },
  { regex: /^crypt32\.dll$/i, name: 'Windows CryptoAPI (Crypt32)', scope: 'OS-Native', note: 'X.509 certificates & PKCS handling' },
  { regex: /^schannel\.dll$/i, name: 'Windows Schannel TLS', scope: 'OS-Native', note: 'OS TLS stack' },
  { regex: /^rsaenh\.dll$|^dssenh\.dll$/i, name: 'Legacy Windows CryptoAPI (CAPI)', scope: 'Legacy-OS', risk: 'HIGH', note: 'Legacy CAPI provider — no PQC support, migrate to CNG' },
  { regex: /^libeay32\.dll$|^ssleay32\.dll$/i, name: 'OpenSSL 1.0.x (EOL)', scope: 'Bundled', risk: 'CRITICAL', note: 'End-of-life OpenSSL — zero PQC support, urgent upgrade needed' },
  { regex: /^libcrypto-1_1.*\.dll$|^libssl-1_1.*\.dll$/i, name: 'OpenSSL 1.1.x (EOL)', scope: 'Bundled', risk: 'HIGH', note: 'End-of-life OpenSSL 1.1 — no native ML-KEM/ML-DSA' },
  { regex: /^libcrypto-3.*\.dll$|^libssl-3.*\.dll$/i, name: 'OpenSSL 3.x', scope: 'Bundled', note: 'Check exact version (3.5+ adds native FIPS 203/204)' },
  { regex: /^libcrypto.*\.dylib$|^libssl.*\.dylib$/i, name: 'OpenSSL (macOS)', scope: 'Bundled', note: 'Check version for OpenSSL 3.5+ PQC support' },
  { regex: /^nss3\.dll$|^softokn3\.dll$|libnss3\.dylib/i, name: 'Mozilla NSS', scope: 'Bundled', note: 'Supports X25519MLKEM768 in recent builds' },
  { regex: /boringssl/i, name: 'BoringSSL', scope: 'Bundled', note: 'Supports Hybrid PQC (X25519MLKEM768)' },
  { regex: /libsodium/i, name: 'Libsodium', scope: 'Bundled', note: 'Classical symmetric/Curve25519 (no NIST PQC KEM yet)' },
  { regex: /Security\.framework|libcorecrypto/i, name: 'Apple Security / CoreCrypto', scope: 'OS-Native', note: 'Inherits macOS PQC updates' }
];

function runCmd(cmd, args, timeout = 10000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, maxBuffer: 10 * 1024 * 1024 }, (err, stdout) => {
      if (err) return resolve({ ok: false, stdout: '', error: err.message });
      resolve({ ok: true, stdout: stdout.trim() });
    });
  });
}

function classifyLibrary(fileName, filePath, version) {
  const target = `${fileName} ${filePath || ''}`;
  for (const rule of CRYPTO_LIB_PATTERNS) {
    if (rule.regex.test(fileName) || rule.regex.test(target)) {
      return {
        module: fileName,
        library: rule.name,
        scope: rule.scope,
        version: version || 'Unknown',
        risk: rule.risk || 'INFO',
        note: rule.note,
        path: filePath || ''
      };
    }
  }
  return null;
}

async function listActiveNetworkProcessesWindows() {
  const psScript = `
    $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
      Where-Object { $_.RemoteAddress -notmatch '^(127\\.|::1|0\\.0\\.0\\.0|::)$' }
    $grouped = $conns | Group-Object OwningProcess | ForEach-Object {
      $p = Get-Process -Id $_.Name -ErrorAction SilentlyContinue
      if ($p) {
        [PSCustomObject]@{
          pid = [int]$_.Name
          name = $p.ProcessName
          connections = $_.Count
          ports = ($_.Group | Select-Object -ExpandProperty RemotePort -Unique) -join ','
        }
      }
    }
    $grouped | Sort-Object connections -Descending | Select-Object -First 20 | ConvertTo-Json -Compress
  `;
  const res = await runCmd('powershell.exe', ['-NoProfile', '-Command', psScript]);
  if (!res.ok || !res.stdout) return [];
  try {
    const parsed = JSON.parse(res.stdout);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

async function listActiveNetworkProcessesMac() {
  const res = await runCmd('lsof', ['-iTCP', '-sTCP:ESTABLISHED', '-n', '-P']);
  if (!res.ok || !res.stdout) return [];
  const map = new Map();
  for (const line of res.stdout.split('\n').slice(1)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 9) continue;
    const [name, pidStr] = parts;
    const pid = parseInt(pidStr, 10);
    if (!pid) continue;
    if (!map.has(pid)) map.set(pid, { pid, name, connections: 0, ports: new Set() });
    const entry = map.get(pid);
    entry.connections++;
    const match = parts[8].match(/->[^:]+:(\d+)$/);
    if (match) entry.ports.add(match[1]);
  }
  return [...map.values()]
    .map((e) => ({ ...e, ports: [...e.ports].join(',') }))
    .sort((a, b) => b.connections - a.connections)
    .slice(0, 20);
}

async function listActiveProcesses() {
  if (process.platform === 'win32') return listActiveNetworkProcessesWindows();
  if (process.platform === 'darwin') return listActiveNetworkProcessesMac();
  return [];
}

async function inspectProcessWindows(query) {
  const isPid = /^\d+$/.test(String(query));
  const safeQuery = String(query).replace(/[^a-zA-Z0-9._-]/g, '');
  const psScript = `
    $procs = ${isPid ? `Get-Process -Id ${safeQuery} -ErrorAction SilentlyContinue` : `Get-Process -Name "${safeQuery}" -ErrorAction SilentlyContinue`}
    if (-not $procs) { Write-Output "{}"; exit }
    $proc = $procs | Select-Object -First 1
    $pids = $procs | Select-Object -ExpandProperty Id

    $mods = @()
    foreach ($p in $procs) {
      try {
        foreach ($m in $p.Modules) {
          $mods += [PSCustomObject]@{
            name = $m.ModuleName
            path = $m.FileName
            version = $m.FileVersionInfo.FileVersion
          }
        }
      } catch {}
    }
    $mods = $mods | Sort-Object name -Unique

    $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
      Where-Object { $pids -contains $_.OwningProcess -and $_.RemoteAddress -notmatch '^(127\\.|::1|0\\.0\\.0\\.0|::)$' } |
      Select-Object RemoteAddress, RemotePort -Unique

    [PSCustomObject]@{
      found = $true
      name = $proc.ProcessName
      pids = @($pids)
      path = $proc.Path
      modules = @($mods)
      connections = @($conns | ForEach-Object { [PSCustomObject]@{ ip = $_.RemoteAddress; port = $_.RemotePort } })
    } | ConvertTo-Json -Depth 4 -Compress
  `;

  const res = await runCmd('powershell.exe', ['-NoProfile', '-Command', psScript], 15000);
  if (!res.ok || !res.stdout || res.stdout === '{}') return { found: false };
  try {
    const data = JSON.parse(res.stdout);
    if (!data.found) return { found: false };
    data.modules = Array.isArray(data.modules) ? data.modules : data.modules ? [data.modules] : [];
    data.connections = Array.isArray(data.connections) ? data.connections : data.connections ? [data.connections] : [];
    return data;
  } catch {
    return { found: false };
  }
}

async function inspectProcessMac(query) {
  const isPid = /^\d+$/.test(String(query));
  let pid = isPid ? query : null;
  if (!pid) {
    const pg = await runCmd('pgrep', ['-i', String(query)]);
    if (!pg.ok || !pg.stdout) return { found: false };
    pid = pg.stdout.split('\n')[0].trim();
  }

  const lsofMods = await runCmd('lsof', ['-p', String(pid)]);
  const modules = [];
  const seen = new Set();
  if (lsofMods.ok) {
    for (const line of lsofMods.stdout.split('\n')) {
      const match = line.match(/(\/[^\s]+(?:\.dylib|\.framework\/[^\s]+))/);
      if (match && !seen.has(match[1])) {
        seen.add(match[1]);
        const filePath = match[1];
        const name = filePath.split('/').pop();
        modules.push({ name, path: filePath, version: 'macOS' });
      }
    }
  }

  const lsofNet = await runCmd('lsof', ['-iTCP', '-sTCP:ESTABLISHED', '-n', '-P', '-p', String(pid)]);
  const connections = [];
  const seenNet = new Set();
  if (lsofNet.ok) {
    for (const line of lsofNet.stdout.split('\n').slice(1)) {
      const m = line.match(/->\[?([^\]]+)\]?:(\d+)/);
      if (m) {
        const key = `${m[1]}:${m[2]}`;
        if (!seenNet.has(key)) {
          seenNet.add(key);
          connections.push({ ip: m[1], port: parseInt(m[2], 10) });
        }
      }
    }
  }

  return { found: true, name: String(query), pids: [parseInt(pid, 10)], path: '', modules, connections };
}

async function inspectProcess(query, options = {}) {
  const { probeNet = false, maxEndpoints = 5 } = options;
  const raw = process.platform === 'win32'
    ? await inspectProcessWindows(query)
    : process.platform === 'darwin'
      ? await inspectProcessMac(query)
      : { found: false };

  if (!raw.found) return { found: false, query };

  const cryptoModules = [];
  for (const mod of raw.modules) {
    const match = classifyLibrary(mod.name, mod.path, mod.version);
    if (match) cryptoModules.push(match);
  }

  const tlsTargets = raw.connections
    .filter((c) => [443, 8443, 993, 995, 465].includes(Number(c.port)))
    .slice(0, maxEndpoints);

  const endpointProbes = [];
  if (probeNet && tlsTargets.length > 0) {
    for (const conn of tlsTargets) {
      let host = conn.ip;
      try {
        const hosts = await dns.reverse(conn.ip);
        if (hosts && hosts.length > 0) host = hosts[0];
      } catch {
        // Keep IP if reverse DNS is unavailable
      }
      const targetStr = host.includes(":") ? `[${host}]:${conn.port}` : `${host}:${conn.port}`; const probe = await scanEndpoint(targetStr);
      endpointProbes.push({
        ip: conn.ip,
        host,
        port: conn.port,
        protocol: probe.tls.ok ? probe.tls.protocol : 'SNI Required / Unreachable',
        pqcSupported: probe.tls.ok ? probe.risk.quantumReadyKeyExchange : null,
        pqcGroup: !probe.tls.ok ? 'Unverified' : (probe.pqcKeyExchange.negotiatedGroup ? probe.pqcKeyExchange.negotiatedGroup.name : 'Classical'),
        hndlRisk: probe.tls.ok ? probe.risk.hndlRisk : 'UNVERIFIED'
      });
    }
  }

  return {
    found: true,
    platform: process.platform,
    name: raw.name,
    pids: raw.pids,
    path: raw.path || 'N/A (Run as Administrator for protected system processes)',
    totalModulesScanned: raw.modules.length,
    cryptoModules,
    activeConnections: raw.connections.length,
    tlsConnectionsSampled: tlsTargets.length,
    endpointProbes
  };
}


function watchProcess(query, onUpdate, intervalMs = 600) {
  let stopped = false;
  const seenEndpoints = new Map();
  const probing = new Set();
  let lastMeta = null;

  async function tick() {
    if (stopped) return;
    const raw = process.platform === 'win32'
      ? await inspectProcessWindows(query)
      : process.platform === 'darwin'
        ? await inspectProcessMac(query)
        : { found: false };

    if (stopped) return;

    if (!raw.found) {
      onUpdate({ active: true, found: false, query, cryptoModules: [], endpoints: [...seenEndpoints.values()] });
      return;
    }

    const cryptoModules = [];
    for (const mod of raw.modules) {
      const match = classifyLibrary(mod.name, mod.path, mod.version);
      if (match) cryptoModules.push(match);
    }

    lastMeta = {
      name: raw.name,
      pids: raw.pids,
      path: raw.path,
      totalModulesScanned: raw.modules.length,
      cryptoModules
    };

    const nowTime = new Date().toLocaleTimeString('en-GB', { hour12: false });

    for (const conn of raw.connections) {
      const key = `${conn.ip}:${conn.port}`;
      if (!seenEndpoints.has(key)) {
        seenEndpoints.set(key, {
          ip: conn.ip,
          host: conn.ip,
          port: conn.port,
          firstSeen: nowTime,
          protocol: 'Probing...',
          pqcSupported: null,
          pqcGroup: 'Probing...',
          hndlRisk: 'PROBING'
        });

        if (!probing.has(key)) {
          probing.add(key);
          (async () => {
            let host = conn.ip;
            try {
              const hosts = await dns.reverse(conn.ip);
              if (hosts && hosts.length > 0) host = hosts[0];
            } catch {}

            const isTlsPort = [443, 8443, 993, 995, 465, 636, 989, 990].includes(Number(conn.port));
            if (!isTlsPort) {
              seenEndpoints.set(key, {
                ip: conn.ip,
                host,
                port: conn.port,
                firstSeen: nowTime,
                protocol: 'Non-TLS / Custom TCP',
                pqcSupported: null,
                pqcGroup: 'N/A',
                hndlRisk: 'INFO'
              });
            } else {
              const targetStr = host.includes(':') ? `[${host}]:${conn.port}` : `${host}:${conn.port}`;
              const probe = await scanEndpoint(targetStr);
              seenEndpoints.set(key, {
                ip: conn.ip,
                host,
                port: conn.port,
                firstSeen: nowTime,
                protocol: probe.tls.ok ? probe.tls.protocol : 'SNI Required / Unreachable',
                pqcSupported: probe.tls.ok ? probe.risk.quantumReadyKeyExchange : null,
                pqcGroup: !probe.tls.ok ? 'Unverified' : (probe.pqcKeyExchange.negotiatedGroup ? probe.pqcKeyExchange.negotiatedGroup.name : 'Classical'),
                hndlRisk: probe.tls.ok ? probe.risk.hndlRisk : 'UNVERIFIED'
              });
            }
            if (!stopped && lastMeta) {
              onUpdate({ active: true, found: true, ...lastMeta, endpoints: [...seenEndpoints.values()] });
            }
          })();
        }
      }
    }

    onUpdate({ active: true, found: true, ...lastMeta, endpoints: [...seenEndpoints.values()] });
  }

  tick();
  const timer = setInterval(tick, intervalMs);
  return () => {
    stopped = true;
    clearInterval(timer);
  };
}

module.exports = { listActiveProcesses, inspectProcess, watchProcess };
