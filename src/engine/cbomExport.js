'use strict';

const crypto = require('crypto');

function makeUuid() {
  return `urn:uuid:${crypto.randomUUID()}`;
}

function buildCbom({ sourceType, target, tlsResults = [], processResult = null, systemAudit = null, codeScanResult = null }) {
  const components = [];

  for (const t of tlsResults) {
    if (!t.tls || !t.tls.ok) continue;
    const grp = t.pqcKeyExchange && t.pqcKeyExchange.negotiatedGroup;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `tls-${t.target}`,
      name: `${t.target} (${t.tls.protocol})`,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          version: t.tls.protocol,
          cipherSuites: [{ name: t.tls.cipher }]
        }
      },
      properties: [
        { name: 'pqc-radar:key-exchange', value: grp ? grp.name : 'Classical' },
        { name: 'pqc-radar:quantum-safe-kex', value: String(Boolean(t.risk.quantumReadyKeyExchange)) },
        { name: 'pqc-radar:cert-key', value: t.tls.cert.keyType },
        { name: 'pqc-radar:hndl-risk', value: t.risk.hndlRisk }
      ]
    });
  }

  if (processResult && processResult.found) {
    for (const m of (processResult.cryptoModules || [])) {
      components.push({
        type: 'library',
        'bom-ref': `proc-${processResult.name}-${m.module}`,
        name: m.library,
        version: m.version,
        properties: [
          { name: 'pqc-radar:process', value: processResult.name },
          { name: 'pqc-radar:module', value: m.module },
          { name: 'pqc-radar:scope', value: m.scope },
          { name: 'pqc-radar:risk', value: m.risk }
        ]
      });
    }
    for (const ep of (processResult.endpointProbes || [])) {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `proc-net-${processResult.name}-${ep.ip}-${ep.port}`,
        name: `${ep.host}:${ep.port} (via ${processResult.name})`,
        cryptoProperties: {
          assetType: 'protocol',
          protocolProperties: { type: 'tls', version: ep.protocol }
        },
        properties: [
          { name: 'pqc-radar:key-exchange', value: ep.pqcGroup || 'Unknown' },
          { name: 'pqc-radar:quantum-safe-kex', value: String(Boolean(ep.pqcSupported)) },
          { name: 'pqc-radar:hndl-risk', value: ep.hndlRisk || 'INFO' }
        ]
      });
    }
  }

  if (systemAudit) {
    for (const c of systemAudit.certificates) {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `cert-${c.thumbprint || crypto.randomBytes(6).toString('hex')}`,
        name: c.subject,
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: c.subject,
            issuerName: c.issuer,
            signatureAlgorithmRef: c.sigAlg
          }
        },
        properties: [
          { name: 'pqc-radar:store', value: c.store },
          { name: 'pqc-radar:algorithm', value: c.bits ? `${c.algorithm}-${c.bits}` : String(c.algorithm) },
          { name: 'pqc-radar:expires', value: c.expires },
          { name: 'pqc-radar:risk', value: c.risk }
        ]
      });
    }

    for (const k of systemAudit.sshKeys) {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `ssh-${k.file}`,
        name: `SSH Key: ${k.file}`,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: 'public-key',
            size: k.bits || undefined
          }
        },
        properties: [
          { name: 'pqc-radar:algorithm', value: k.algorithm },
          { name: 'pqc-radar:quantum-safe', value: String(k.quantumSafe) },
          { name: 'pqc-radar:risk', value: k.risk }
        ]
      });
    }
  }

  if (codeScanResult && codeScanResult.ok) {
    codeScanResult.findings.forEach((f, idx) => {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `code-${idx + 1}-${f.algorithm.replace(/[^a-zA-Z0-9]/g, '')}`,
        name: `${f.algorithm} in ${f.file}:${f.line}`,
        cryptoProperties: {
          assetType: f.category === 'Certificate' ? 'certificate' : 'algorithm'
        },
        properties: [
          { name: 'pqc-radar:file', value: f.file },
          { name: 'pqc-radar:line', value: String(f.line) },
          { name: 'pqc-radar:category', value: f.category },
          { name: 'pqc-radar:quantum-safe', value: String(Boolean(f.quantumSafe)) },
          { name: 'pqc-radar:risk', value: f.risk }
        ]
      });
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: makeUuid(),
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          { type: 'application', name: 'pqc-radar', version: '0.3.0', author: 'HAMA-O' }
        ]
      },
      properties: [
        { name: 'pqc-radar:scan-type', value: sourceType },
        { name: 'pqc-radar:target', value: target || 'local-system' }
      ]
    },
    components
  };
}

module.exports = { buildCbom };