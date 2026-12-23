'use strict';

const net = require('net');
const tls = require('tls');
const crypto = require('crypto');

const NAMED_GROUPS = {
  0x11ec: { name: 'X25519MLKEM768', pqc: true, standard: 'NIST FIPS 203 (Hybrid)' },
  0x11eb: { name: 'SecP256r1MLKEM768', pqc: true, standard: 'NIST FIPS 203 (Hybrid)' },
  0x11ed: { name: 'SecP384r1MLKEM1024', pqc: true, standard: 'NIST FIPS 203 (Hybrid)' },
  0x6399: { name: 'X25519Kyber768Draft00', pqc: true, standard: 'Legacy Draft (Upgrade to 0x11EC)' },
  0x001d: { name: 'X25519', pqc: false, standard: 'Classical ECDH' },
  0x0017: { name: 'secp256r1 (P-256)', pqc: false, standard: 'Classical ECDH' },
  0x0018: { name: 'secp384r1 (P-384)', pqc: false, standard: 'Classical ECDH' },
  0x001e: { name: 'X448', pqc: false, standard: 'Classical ECDH' }
};

function buildTls13PqcClientHello(host) {
  const random = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);

  // TLS 1.3 cipher suites
  const cipherSuites = Buffer.from([
    0x00, 0x06,
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x13, 0x03  // TLS_CHACHA20_POLY1305_SHA256
  ]);

  const extensions = [];

  // 1. SNI extension (0x0000)
  const hostBuf = Buffer.from(host, 'ascii');
  const sniEntry = Buffer.concat([
    Buffer.from([0x00]), // host_name
    u16(hostBuf.length),
    hostBuf
  ]);
  const sniData = Buffer.concat([u16(sniEntry.length), sniEntry]);
  extensions.push(makeExt(0x0000, sniData));

  // 2. supported_versions (0x002b) -> TLS 1.3 (0x0304)
  extensions.push(makeExt(0x002b, Buffer.from([0x02, 0x03, 0x04])));

  // 3. signature_algorithms (0x000d)
  const sigAlgs = Buffer.from([
    0x00, 0x0c,
    0x04, 0x03, // ecdsa_secp256r1_sha256
    0x08, 0x04, // rsa_pss_rsae_sha256
    0x04, 0x01, // rsa_pkcs1_sha256
    0x05, 0x03, // ecdsa_secp384r1_sha384
    0x08, 0x05, // rsa_pss_rsae_sha384
    0x08, 0x06  // rsa_pss_rsae_sha512
  ]);
  extensions.push(makeExt(0x000d, sigAlgs));

  // 4. supported_groups (0x000a) -> Prefer Hybrid PQC first
  const groups = Buffer.from([
    0x00, 0x0a,
    0x11, 0xec, // X25519MLKEM768 (IANA Standard)
    0x63, 0x99, // X25519Kyber768Draft00
    0x11, 0xeb, // SecP256r1MLKEM768
    0x00, 0x1d, // X25519 (fallback)
    0x00, 0x17  // secp256r1 (fallback)
  ]);
  extensions.push(makeExt(0x000a, groups));

  // 5. key_share (0x0033) -> Empty list triggers HelloRetryRequest with server's preferred group
  extensions.push(makeExt(0x0033, Buffer.from([0x00, 0x00])));

  const extBuf = Buffer.concat(extensions);

  const clientHelloBody = Buffer.concat([
    Buffer.from([0x03, 0x03]), // Legacy TLS 1.2
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    cipherSuites,
    Buffer.from([0x01, 0x00]), // Compression: null
    u16(extBuf.length),
    extBuf
  ]);

  const handshake = Buffer.concat([
    Buffer.from([0x01]), // ClientHello
    u24(clientHelloBody.length),
    clientHelloBody
  ]);

  return Buffer.concat([
    Buffer.from([0x16, 0x03, 0x01]), // TLS Record: Handshake
    u16(handshake.length),
    handshake
  ]);
}

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
}

function u24(n) {
  return Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

function makeExt(type, data) {
  return Buffer.concat([u16(type), u16(data.length), data]);
}

function parseServerHelloGroup(buf) {
  if (buf.length < 44) return null;
  // Record header: 5 bytes -> type 0x16 (Handshake)
  if (buf[0] !== 0x16) return null;
  let offset = 5;
  if (buf[offset] !== 0x02) return null; // ServerHello
  offset += 4; // type (1) + len (3)
  offset += 2; // version
  offset += 32; // random
  const sessionIdLen = buf[offset];
  offset += 1 + sessionIdLen;
  offset += 2; // cipher suite
  offset += 1; // compression method
  if (offset + 2 > buf.length) return null;

  const extTotalLen = buf.readUInt16BE(offset);
  offset += 2;
  const end = Math.min(offset + extTotalLen, buf.length);

  while (offset + 4 <= end) {
    const extType = buf.readUInt16BE(offset);
    const extLen = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (extType === 0x0033 && offset + 2 <= end) {
      const groupId = buf.readUInt16BE(offset);
      const info = NAMED_GROUPS[groupId] || {
        name: `Unknown (0x${groupId.toString(16)})`,
        pqc: false,
        standard: 'Unknown'
      };
      return { groupId: `0x${groupId.toString(16).padStart(4, '0')}`, ...info };
    }
    offset += extLen;
  }
  return null;
}

function probePqcKeyExchange(host, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let chunks = [];
    let done = false;

    const finish = (result) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs, () => finish({ supported: false, error: 'Timeout' }));
    socket.on('error', (err) => finish({ supported: false, error: err.message }));

    socket.on('connect', () => {
      socket.write(buildTls13PqcClientHello(host));
    });

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const full = Buffer.concat(chunks);
      if (full.length >= 5) {
        const recordLen = full.readUInt16BE(3);
        if (full.length >= 5 + recordLen) {
          const parsed = parseServerHelloGroup(full);
          if (parsed) {
            finish({ supported: parsed.pqc, negotiatedGroup: parsed });
          } else {
            finish({ supported: false, negotiatedGroup: null });
          }
        }
      }
    });
  });
}

function probeTlsCertificate(host, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      Object.assign({ host, port, rejectUnauthorized: false }, !net.isIP(host) ? { servername: host } : {}),
      () => {
        const cert = socket.getPeerCertificate(true);
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();
        socket.end();

        const keyType = cert.asn1Curve
          ? `ECDSA (${cert.asn1Curve})`
          : cert.bits
            ? `RSA-${cert.bits}`
            : 'Unknown';

        resolve({
          ok: true,
          protocol,
          cipher: cipher ? cipher.name : 'Unknown',
          cert: {
            subject: cert.subject ? cert.subject.CN : 'Unknown',
            issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN : 'Unknown',
            keyType,
            bits: cert.bits || null,
            validTo: cert.valid_to || null
          }
        });
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ ok: false, error: 'TLS handshake timeout' });
    });
    socket.on('error', (err) => {
      socket.destroy();
      resolve({ ok: false, error: err.message });
    });
  });
}

function evaluateRisk(tlsInfo, pqcInfo) {
  const issues = [];
  let hndlRisk = 'LOW';

  if (!pqcInfo.supported) {
    hndlRisk = 'HIGH';
    issues.push('No Hybrid Post-Quantum Key Exchange (X25519MLKEM768) detected — vulnerable to Harvest Now, Decrypt Later (HNDL).');
  }

  if (tlsInfo.ok && tlsInfo.protocol && tlsInfo.protocol !== 'TLSv1.3') {
    hndlRisk = 'CRITICAL';
    issues.push(`Legacy protocol ${tlsInfo.protocol} negotiated; upgrade to TLS 1.3.`);
  }

  if (tlsInfo.ok && tlsInfo.cert.keyType.startsWith('RSA') && tlsInfo.cert.bits <= 2048) {
    issues.push('Certificate uses quantum-vulnerable RSA-2048 (NIST IR 8547 deprecation target: 2030).');
  } else if (tlsInfo.ok && tlsInfo.cert.keyType.startsWith('ECDSA')) {
    issues.push('Certificate uses quantum-vulnerable ECDSA (plan migration to ML-DSA when CA support arrives).');
  }

  return {
    quantumReadyKeyExchange: Boolean(pqcInfo.supported),
    hndlRisk,
    issues
  };
}

async function scanEndpoint(target) {
  const [host, portStr] = target.replace(/^https?:\/\//i, '').split('/')[0].split(':');
  const port = portStr ? parseInt(portStr, 10) : 443;

  const [tlsInfo, pqcInfo] = await Promise.all([
    probeTlsCertificate(host, port),
    probePqcKeyExchange(host, port)
  ]);

  const risk = evaluateRisk(tlsInfo, pqcInfo);

  return {
    target: `${host}:${port}`,
    scannedAt: new Date().toISOString(),
    tls: tlsInfo,
    pqcKeyExchange: pqcInfo,
    risk
  };
}

module.exports = { scanEndpoint };