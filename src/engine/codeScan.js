'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const IGNORED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'target',
  'vendor', '.venv', 'venv', '__pycache__', '.next', '.nuxt',
  '.idea', '.vscode', 'coverage'
]);

const CODE_EXTS = new Set([
  '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
  '.php', '.py', '.go', '.java', '.kt', '.cs',
  '.c', '.h', '.cpp', '.hpp', '.rs', '.rb', '.swift',
  '.yaml', '.yml', '.json', '.toml', '.ini', '.conf',
  '.env', '.tf', '.hcl', '.properties', '.xml'
]);

const CERT_EXTS = new Set(['.pem', '.crt', '.cer', '.key', '.pub']);

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_FINDINGS = 500;

const RULES = [
  {
    id: 'MD5',
    algorithm: 'MD5',
    category: 'Hash',
    quantumSafe: false,
    risk: 'CRITICAL',
    note: 'Cryptographically broken hash — replace with SHA-256 or SHA-3',
    regex: /\b(createHash\s*\(\s*['"]md5['"]|hashlib\.md5|MessageDigest\.getInstance\s*\(\s*['"]MD5['"]|MD5\.Create\s*\(|md5\s*\(|crypto\/md5)\b/i
  },
  {
    id: 'SHA1',
    algorithm: 'SHA-1',
    category: 'Hash',
    quantumSafe: false,
    risk: 'HIGH',
    note: 'Deprecated collision-prone hash — migrate to SHA-256 / SHA-384',
    regex: /\b(createHash\s*\(\s*['"]sha-?1['"]|hashlib\.sha1|MessageDigest\.getInstance\s*\(\s*['"]SHA-?1['"]|SHA1\.Create\s*\(|sha1\s*\(|crypto\/sha1)\b/i
  },
  {
    id: 'WEAK-CIPHER',
    algorithm: 'DES / 3DES / RC4',
    category: 'Symmetric',
    quantumSafe: false,
    risk: 'CRITICAL',
    note: 'Deprecated weak symmetric cipher — migrate to AES-256-GCM or ChaCha20-Poly1305',
    regex: /\b(des-ede3|3des|tripledes|des-cbc|rc4-hmac|createCipheriv\s*\(\s*['"](?:des|rc4))/i
  },
  {
    id: 'RSA',
    algorithm: 'RSA',
    category: 'Asymmetric',
    quantumSafe: false,
    risk: 'HIGH',
    note: 'Quantum-vulnerable (Shor algorithm) — NIST IR 8547 deprecation target 2030',
    regex: /\b(generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]|RSA\.generate|rsa\.GenerateKey|KeyPairGenerator\.getInstance\s*\(\s*['"]RSA['"]|RSACryptoServiceProvider|RSA_PKCS1|rsa_bits|openssl_pkey_new|['"]RS(?:256|384|512)['"]|RSA_2048|RSA_4096)\b/i
  },
  {
    id: 'ECDSA-ECDH',
    algorithm: 'ECDSA / ECDH',
    category: 'Asymmetric',
    quantumSafe: false,
    risk: 'HIGH',
    note: 'Quantum-vulnerable elliptic curve — plan migration to ML-KEM / ML-DSA',
    regex: /\b(createECDH|ecdsa\.GenerateKey|elliptic\.P(?:256|384|521)|ecdsa_curve|prime256v1|secp(?:256|384|521)r1|['"]ES(?:256|384|512)['"]|ECDsa\.Create|ECDiffieHellman)\b/i
  },
  {
    id: 'DSA-DH',
    algorithm: 'DSA / Classic DH',
    category: 'Asymmetric',
    quantumSafe: false,
    risk: 'CRITICAL',
    note: 'Legacy quantum-vulnerable key exchange/signature — replace urgently',
    regex: /\b(createDiffieHellman|ssh-dss|DSACryptoServiceProvider|KeyPairGenerator\.getInstance\s*\(\s*['"]DSA['"])\b/i
  },
  {
    id: 'PQC-SAFE',
    algorithm: 'ML-KEM / ML-DSA (PQC)',
    category: 'Post-Quantum',
    quantumSafe: true,
    risk: 'NONE',
    note: 'Post-Quantum cryptography detected (NIST FIPS 203/204/205)',
    regex: /\b(ML-KEM-?(?:512|768|1024)|ML-DSA-?(?:44|65|87)|SLH-DSA|X25519MLKEM768|ml_kem|ml_dsa)\b/i
  }
];

function formatDateDMY(dateInput) {
  const d = new Date(dateInput);
  if (Number.isNaN(d.getTime())) return 'Unknown';
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  return `${dd}-${mm}-${yyyy}`;
}

function scanCertOrKeyFile(fullPath, relPath, content, findings) {
  const certMatches = content.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (certMatches) {
    for (const pem of certMatches) {
      try {
        const x509 = new crypto.X509Certificate(pem);
        const pub = x509.publicKey;
        const details = pub.asymmetricKeyDetails || {};
        const type = (pub.asymmetricKeyType || 'Unknown').toUpperCase();
        const bits = details.modulusLength || (details.namedCurve ? details.namedCurve : '');
        const alg = bits ? `${type}-${bits}` : type;
        const isWeak = type === 'RSA' && details.modulusLength && details.modulusLength < 2048;
        findings.push({
          file: relPath,
          line: 1,
          algorithm: alg,
          category: 'Certificate',
          quantumSafe: false,
          risk: isWeak ? 'CRITICAL' : 'HIGH',
          evidence: `X.509 Cert (${x509.subject.split('\n')[0]} | Exp: ${formatDateDMY(x509.validTo)})`,
          note: isWeak ? 'Weak RSA key (<2048 bits)' : 'Quantum-vulnerable X.509 certificate'
        });
      } catch {
        findings.push({
          file: relPath,
          line: 1,
          algorithm: 'X.509 PEM',
          category: 'Certificate',
          quantumSafe: false,
          risk: 'MEDIUM',
          evidence: 'Unparsed PEM Certificate',
          note: 'Verify certificate algorithm manually'
        });
      }
    }
  }

  if (/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/.test(content)) {
    const isRsa = /RSA PRIVATE KEY/.test(content);
    const isEc = /EC PRIVATE KEY/.test(content);
    const isDsa = /DSA PRIVATE KEY/.test(content);
    const alg = isDsa ? 'DSA Private Key' : isRsa ? 'RSA Private Key' : isEc ? 'EC Private Key' : 'Private Key (PEM)';
    findings.push({
      file: relPath,
      line: 1,
      algorithm: alg,
      category: 'Private Key',
      quantumSafe: false,
      risk: isDsa ? 'CRITICAL' : 'HIGH',
      evidence: 'Private key file stored on disk',
      note: 'Sensitive private key material — verify storage security and PQC migration plan'
    });
  }
}

function scanDirectory(rootDir) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    return { ok: false, error: `Path does not exist: ${absRoot}` };
  }

  const findings = [];
  let filesScanned = 0;
  let dirsScanned = 0;

  function walk(current) {
    if (findings.length >= MAX_FINDINGS) return;
    let stat;
    try { stat = fs.statSync(current); } catch { return; }

    if (stat.isDirectory()) {
      const base = path.basename(current);
      if (current !== absRoot && IGNORED_DIRS.has(base)) return;
      dirsScanned++;
      let entries;
      try { entries = fs.readdirSync(current); } catch { return; }
      for (const entry of entries) {
        if (findings.length >= MAX_FINDINGS) break;
        walk(path.join(current, entry));
      }
      return;
    }

    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return;
    const ext = path.extname(current).toLowerCase();
    const baseName = path.basename(current).toLowerCase();
    const isCode = CODE_EXTS.has(ext) || baseName === '.env' || baseName.startsWith('.env.');
    const isCert = CERT_EXTS.has(ext);
    if (!isCode && !isCert) return;

    let content;
    try { content = fs.readFileSync(current, 'utf8'); } catch { return; }
    filesScanned++;
    const relPath = path.relative(absRoot, current) || path.basename(current);

    if (isCert) {
      scanCertOrKeyFile(current, relPath, content, findings);
      return;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (findings.length >= MAX_FINDINGS) break;
      const line = lines[i];
      if (!line || line.length > 1000) continue;
      for (const rule of RULES) {
        if (rule.regex.test(line)) {
          findings.push({
            file: relPath,
            line: i + 1,
            algorithm: rule.algorithm,
            category: rule.category,
            quantumSafe: rule.quantumSafe,
            risk: rule.risk,
            evidence: line.trim().slice(0, 120),
            note: rule.note
          });
        }
      }
    }
  }

  walk(absRoot);

  const summary = {
    filesScanned,
    dirsScanned,
    totalFindings: findings.length,
    critical: findings.filter((f) => f.risk === 'CRITICAL').length,
    high: findings.filter((f) => f.risk === 'HIGH').length,
    pqcReady: findings.filter((f) => f.quantumSafe).length,
    truncated: findings.length >= MAX_FINDINGS
  };

  return {
    ok: true,
    targetDir: absRoot,
    scannedAt: new Date().toISOString(),
    summary,
    findings
  };
}

module.exports = { scanDirectory };