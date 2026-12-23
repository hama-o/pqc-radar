#!/usr/bin/env node
'use strict';

const fs = require('fs');
const { scanEndpoint } = require('../src/engine/tlsProbe');
const { listActiveProcesses, inspectProcess } = require('../src/engine/processProbe');
const { runSystemAudit } = require('../src/engine/systemAudit');
const { scanDirectory } = require('../src/engine/codeScan');
const { buildCbom } = require('../src/engine/cbomExport');

function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
}

function maybeWriteCbom(cbomPath, payload) {
  if (!cbomPath) return;
  const cbom = buildCbom(payload);
  fs.writeFileSync(cbomPath, JSON.stringify(cbom, null, 2), 'utf8');
  console.log(`[+] CycloneDX 1.6 CBOM exported to: ${cbomPath} (${cbom.components.length} assets)\n`);
}

async function handleTls(target, flags) {
  console.log(`\n[*] Scanning ${target} for TLS & Post-Quantum readiness...\n`);
  const result = await scanEndpoint(target);
  if (!result.tls.ok) { console.error(`[!] TLS Error: ${result.tls.error}`); process.exit(1); }

  const group = result.pqcKeyExchange.negotiatedGroup;
  const pqcStatus = result.risk.quantumReadyKeyExchange
    ? `YES (${group.name} [${group.groupId}] - ${group.standard})`
    : `NO (${group ? group.name : 'Classical / TLS 1.2'})`;

  console.log(`Target:          ${result.target}`);
  console.log(`Protocol:        ${result.tls.protocol}`);
  console.log(`Cipher Suite:    ${result.tls.cipher}`);
  console.log(`Certificate:     ${result.tls.cert.keyType} (Issuer: ${result.tls.cert.issuer})`);
  console.log(`PQC Key Share:   ${pqcStatus}`);
  console.log(`HNDL Risk:       ${result.risk.hndlRisk}\n`);
  maybeWriteCbom(getFlagValue(flags, '--cbom'), { sourceType: 'tls', target, tlsResults: [result] });
}

async function handleProcList() {
  console.log('\n[*] Discovering running processes with active network connections...\n');
  const list = await listActiveProcesses();
  if (!list.length) { console.log('No active external TCP connections found.'); return; }
  console.log('PID'.padEnd(10) + 'PROCESS'.padEnd(28) + 'CONNS'.padEnd(8) + 'REMOTE PORTS');
  console.log('-'.repeat(65));
  for (const p of list) {
    console.log(String(p.pid).padEnd(10) + String(p.name).slice(0, 26).padEnd(28) + String(p.connections).padEnd(8) + String(p.ports));
  }
  console.log('');
}

async function handleProc(target, flags) {
  const probeNet = flags.includes('--probe-net');
  console.log(`\n[*] Inspecting running process "${target}"...\n`);
  const res = await inspectProcess(target, { probeNet });
  if (!res.found) { console.error(`[!] Process "${target}" not found.`); process.exit(1); }

  console.log(`Process:         ${res.name} (PIDs: ${res.pids.join(', ')})`);
  console.log(`Loaded Modules:  ${res.totalModulesScanned} scanned | ${res.cryptoModules.length} crypto libraries`);
  for (const m of res.cryptoModules) console.log(`  [${m.scope}] ${m.module} -> ${m.library} (v${m.version})`);
  if (probeNet && res.endpointProbes.length) {
    console.log('\nLive Outbound TLS/PQC Audit:');
    for (const ep of res.endpointProbes) {
      console.log(`  -> ${ep.host}:${ep.port} | ${ep.protocol} | ${ep.pqcGroup} [${ep.hndlRisk}]`);
    }
  }
  console.log('');
  maybeWriteCbom(getFlagValue(flags, '--cbom'), { sourceType: 'process', target: res.name, processResult: res });
}

async function handleAudit(flags) {
  console.log('\n[*] Auditing local OS certificate stores and SSH keys...\n');
  const res = await runSystemAudit();
  console.log(`Host: ${res.hostname} | Certs: ${res.summary.totalCertificates} (Crit: ${res.summary.criticalCertificates}, Exp: ${res.summary.expiredCertificates}) | SSH: ${res.summary.totalSshKeys}\n`);
  maybeWriteCbom(getFlagValue(flags, '--cbom'), { sourceType: 'system-audit', target: res.hostname, systemAudit: res });
}

async function handleCodeScan(targetDir, flags) {
  console.log(`\n[*] Scanning directory "${targetDir}" for crypto algorithms, configs & PEMs...\n`);
  const res = scanDirectory(targetDir);
  if (!res.ok) { console.error(`[!] ${res.error}`); process.exit(1); }

  console.log(`Directory:       ${res.targetDir}`);
  console.log(`Files Scanned:   ${res.summary.filesScanned} (${res.summary.dirsScanned} folders)`);
  console.log(`Findings:        ${res.summary.totalFindings} (CRITICAL: ${res.summary.critical}, HIGH: ${res.summary.high}, PQC-Safe: ${res.summary.pqcReady})\n`);

  for (const f of res.findings.slice(0, 25)) {
    console.log(`  [${f.risk}] ${f.algorithm.padEnd(18)} ${f.file}:${f.line}`);
    console.log(`         ${f.evidence}`);
  }
  if (res.findings.length > 25) console.log(`  ... and ${res.findings.length - 25} more.`);
  console.log('');
  maybeWriteCbom(getFlagValue(flags, '--cbom'), { sourceType: 'code-scan', target: res.targetDir, codeScanResult: res });
}

async function main() {
  const args = process.argv.slice(2);
  const [command, target, ...rest] = args;

  if (command === 'tls' && target) await handleTls(target, rest);
  else if (command === 'proc-list') await handleProcList();
  else if (command === 'proc' && target) await handleProc(target, rest);
  else if (command === 'audit') await handleAudit(args.slice(1));
  else if (command === 'scan' && target) await handleCodeScan(target, rest);
  else {
    console.log('\nPQC-Radar CLI v0.3.0 (by HAMA-O)');
    console.log('Usage:');
    console.log('  node bin/pqc-radar.js tls <host[:port]> [--cbom out.json]');
    console.log('  node bin/pqc-radar.js proc-list');
    console.log('  node bin/pqc-radar.js proc <name|pid> [--probe-net] [--cbom out.json]');
    console.log('  node bin/pqc-radar.js audit [--cbom out.json]');
    console.log('  node bin/pqc-radar.js scan <folder_path> [--cbom out.json]\n');
    process.exit(1);
  }
}

main();