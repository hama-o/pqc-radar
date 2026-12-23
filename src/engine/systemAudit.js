'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

function runCmd(cmd, args, timeout = 15000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, maxBuffer: 15 * 1024 * 1024 }, (err, stdout) => {
      if (err) return resolve({ ok: false, stdout: '', error: err.message });
      resolve({ ok: true, stdout: stdout.trim() });
    });
  });
}

function formatDateDMY(dateInput) {
  const d = new Date(dateInput);
  if (Number.isNaN(d.getTime())) return String(dateInput || 'Unknown');
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  return `${dd}-${mm}-${yyyy}`;
}

function classifyCertRisk(alg, bits, sigAlg) {
  const sig = String(sigAlg || '').toLowerCase();
  const a = String(alg || '').toUpperCase();
  if (sig.includes('sha1') || sig.includes('md5')) {
    return { quantumSafe: false, risk: 'CRITICAL', note: `Weak signature hash (${sigAlg})` };
  }
  if (a.includes('RSA') && bits && bits < 2048) {
    return { quantumSafe: false, risk: 'CRITICAL', note: `Weak key size RSA-${bits}` };
  }
  if (a.includes('RSA') || a.includes('ECC') || a.includes('ECDSA') || a.includes('DSA')) {
    return { quantumSafe: false, risk: 'HIGH', note: 'Quantum-vulnerable asymmetric key (NIST IR 8547)' };
  }
  if (a.includes('ML-DSA') || a.includes('SLH-DSA') || a.includes('ML-KEM')) {
    return { quantumSafe: true, risk: 'NONE', note: 'Post-Quantum safe algorithm' };
  }
  return { quantumSafe: false, risk: 'MEDIUM', note: 'Review algorithm quantum readiness' };
}

async function auditWindowsCertStore() {
  const psScript = `
    $stores = @('Cert:\\CurrentUser\\My', 'Cert:\\LocalMachine\\My', 'Cert:\\CurrentUser\\CA')
    $out = @()
    foreach ($s in $stores) {
      Get-ChildItem -Path $s -ErrorAction SilentlyContinue | ForEach-Object {
        $alg = $_.PublicKey.Oid.FriendlyName
        $bits = $null
        try { $bits = $_.PublicKey.Key.KeySize } catch {}
        if (-not $bits) {
          try {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($_)
            if ($rsa) { $bits = $rsa.KeySize }
          } catch {}
        }
        if (-not $bits) {
          try {
            $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($_)
            if ($ec) { $bits = $ec.KeySize }
          } catch {}
        }
        $out += [PSCustomObject]@{
          store = $s.Replace('Cert:\\', '')
          subject = $_.Subject
          issuer = $_.Issuer
          algorithm = $alg
          bits = $bits
          sigAlg = $_.SignatureAlgorithm.FriendlyName
          expires = $_.NotAfter.ToString('dd-MM-yyyy')
          expired = ($_.NotAfter -lt (Get-Date))
          thumbprint = $_.Thumbprint
        }
      }
    }
    $out | ConvertTo-Json -Compress
  `;
  const res = await runCmd('powershell.exe', ['-NoProfile', '-Command', psScript]);
  if (!res.ok || !res.stdout) return [];
  try {
    const parsed = JSON.parse(res.stdout);
    const list = Array.isArray(parsed) ? parsed : [parsed];
    const seen = new Set();
    const unique = [];
    for (const c of list) {
      const key = `${c.store}|${c.thumbprint}`;
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push({ ...c, ...classifyCertRisk(c.algorithm, c.bits, c.sigAlg) });
    }
    return unique;
  } catch {
    return [];
  }
}

async function auditMacKeychain() {
  const res = await runCmd('security', ['find-certificate', '-a', '-p']);
  if (!res.ok || !res.stdout) return [];
  const pems = res.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  const certs = [];
  for (const pem of pems.slice(0, 100)) {
    try {
      const x509 = new crypto.X509Certificate(pem);
      const pub = x509.publicKey;
      const details = pub.asymmetricKeyDetails || {};
      const alg = (pub.asymmetricKeyType || 'unknown').toUpperCase();
      const bits = details.modulusLength || (details.namedCurve ? parseInt(details.namedCurve.replace(/\D/g, ''), 10) : null);
      certs.push({
        store: 'macOS Keychain',
        subject: x509.subject.replace(/\n/g, ', '),
        issuer: x509.issuer.replace(/\n/g, ', '),
        algorithm: alg,
        bits,
        sigAlg: 'X.509',
        expires: formatDateDMY(x509.validTo),
        expired: new Date(x509.validTo) < new Date(),
        thumbprint: x509.fingerprint256.replace(/:/g, '').slice(0, 20),
        ...classifyCertRisk(alg, bits, '')
      });
    } catch {}
  }
  return certs;
}

function getRsaPublicKeyBits(b64) {
  try {
    const buf = Buffer.from(b64, 'base64');
    let offset = 0;
    const typeLen = buf.readUInt32BE(offset); offset += 4 + typeLen;
    const eLen = buf.readUInt32BE(offset); offset += 4 + eLen;
    const nLen = buf.readUInt32BE(offset); offset += 4;
    let n = buf.subarray(offset, offset + nLen);
    if (n[0] === 0x00) n = n.subarray(1);
    return n.length * 8;
  } catch {
    return null;
  }
}

function auditSshKeys() {
  const sshDir = path.join(os.homedir(), '.ssh');
  if (!fs.existsSync(sshDir)) return [];
  const findings = [];
  for (const file of fs.readdirSync(sshDir)) {
    if (!file.endsWith('.pub')) continue;
    const fullPath = path.join(sshDir, file);
    try {
      const line = fs.readFileSync(fullPath, 'utf8').trim().split(/\r?\n/)[0];
      const [keyType, keyData, comment] = line.split(/\s+/);
      let alg = keyType;
      let bits = null;
      let risk = 'HIGH';
      let note = 'Quantum-vulnerable SSH key (Shor algorithm)';

      if (keyType === 'ssh-rsa') {
        bits = getRsaPublicKeyBits(keyData);
        alg = bits ? `RSA-${bits}` : 'RSA';
        if (bits && bits < 2048) {
          risk = 'CRITICAL';
          note = 'Weak RSA key (<2048 bits) — replace immediately';
        }
      } else if (keyType === 'ssh-dss') {
        alg = 'DSA';
        risk = 'CRITICAL';
        note = 'Deprecated DSA key — remove immediately';
      } else if (keyType === 'ssh-ed25519' || keyType === 'sk-ssh-ed25519@openssh.com') {
        alg = keyType.startsWith('sk-') ? 'FIDO2-Ed25519' : 'Ed25519';
        bits = 256;
        risk = 'MEDIUM';
        note = 'Strong classical key; plan PQC upgrade when OpenSSH ML-DSA lands';
      } else if (keyType && keyType.includes('ecdsa')) {
        alg = keyType.toUpperCase();
        risk = 'HIGH';
      }

      findings.push({
        file,
        path: fullPath,
        algorithm: alg,
        bits,
        comment: comment || '',
        quantumSafe: false,
        risk,
        note
      });
    } catch {}
  }
  return findings;
}

async function runSystemAudit() {
  const certificates = process.platform === 'win32'
    ? await auditWindowsCertStore()
    : process.platform === 'darwin'
      ? await auditMacKeychain()
      : [];

  const sshKeys = auditSshKeys();

  return {
    platform: process.platform,
    hostname: os.hostname(),
    scannedAt: new Date().toISOString(),
    summary: {
      totalCertificates: certificates.length,
      expiredCertificates: certificates.filter((c) => c.expired).length,
      criticalCertificates: certificates.filter((c) => c.risk === 'CRITICAL').length,
      totalSshKeys: sshKeys.length,
      quantumVulnerableAssets: certificates.filter((c) => !c.quantumSafe).length + sshKeys.filter((k) => !k.quantumSafe).length
    },
    certificates,
    sshKeys
  };
}

module.exports = { runSystemAudit };