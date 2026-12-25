# PQC-Radar

[![Latest Release](https://img.shields.io/github/v/release/hama-o/pqc-radar?style=flat-square&color=0ea5e9)](https://github.com/hama-o/pqc-radar/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg?style=flat-square)](LICENSE)
[![Platform: Windows & macOS](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20(Source)-slate?style=flat-square)](#download)

**Post-Quantum Cryptography Discovery, Live Process & Async Connection Inspector, OS Certificate Auditor, Code/PEM Scanner, and CycloneDX 1.6 CBOM / Executive PDF Reporter.**

> Built for security engineers, IT teams, and developers preparing for **NIST IR 8547** and **NIST FIPS 203 (ML-KEM)** migration — without relying on heavyweight external binaries or cloud telemetry.

---

## Download

| Platform | Package | Link |
| :--- | :--- | :--- |
| **Windows (x64)** | Installer (`.exe`) & Portable | [**Download Latest Release**](https://github.com/hama-o/pqc-radar/releases/latest) |
| **macOS** | Run from Source / Local Build | See [Quick Start](#quick-start) *(pre-built `.dmg` coming soon)* |

---

## Screenshots

| TLS & Hybrid PQC Scanner | Live Process & Async Watch |
| :---: | :---: |
| ![TLS & PQC Scanner](assets/screenshots/tls-scanner.png) | ![Process & Async Watch](assets/screenshots/process-watch.png) |

| OS Certificate & SSH Audit | Source Code, Config & PEM Scanner |
| :---: | :---: |
| ![System Audit](assets/screenshots/system-audit.png) | ![Code & Files Scanner](assets/screenshots/code-scan.png) |

---

## Why PQC-Radar?

Most PQC scanners only check source code or run basic TLS probes from the command line. Real-world enterprise environments run **closed-source desktop apps**, **ephemeral async network connections**, and **OS-level certificate stores** that static scanners completely miss.

| Capability | Static CLI Scanners | PQC-Radar (Desktop + CLI) |
| :--- | :---: | :---: |
| **Desktop App (Windows & macOS)** | ❌ | ✅ Electron UI + CLI |
| **Wire-Level Hybrid PQC Probe (`X25519MLKEM768` / `0x11EC`)** | Partial | ✅ Raw TLS 1.3 ClientHello (OS OpenSSL-independent) |
| **Running App Crypto Library Inspection** | ❌ | ✅ CNG/CAPI/OpenSSL/NSS/CoreCrypto |
| **Live Async Connection Watch (Ephemeral/On-Click)** | ❌ | ✅ Continuous 500ms capture + live TLS/PQC probing |
| **Local OS Cert Store & `~/.ssh` Auditor** | ❌ | ✅ Windows Cert Store + macOS Keychain + SSH keys |
| **Source Code, Config & PEM/Key Scanner** | ✅ | ✅ Multi-language + X.509/Private Key detection |
| **Unified Export (CycloneDX 1.6 CBOM + Executive PDF)** | CBOM only | ✅ All-in-One CBOM JSON + A4 Executive PDF |

---

## Core Modules

1. **TLS & Hybrid PQC Scanner (`tlsProbe`)**
   - Crafts a raw TLS 1.3 `ClientHello` advertising `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), and `X25519Kyber768Draft00` (`0x6399`).
   - Works regardless of the local OS OpenSSL version.
   - Evaluates **Harvest Now, Decrypt Later (HNDL)** risk and certificate key strength.

2. **Live Process & Async Watch Inspector (`processProbe`)**
   - Inspects loaded cryptographic modules of any running app (`bcrypt.dll`, `ncrypt.dll`, `schannel.dll`, legacy `rsaenh.dll`, bundled `OpenSSL`, `Security.framework`).
   - **Async Watch Mode:** Continuously monitors a target application to catch short-lived connections triggered only on button clicks or page loads, probing each remote endpoint for PQC readiness.

3. **OS Certificate Store & SSH Auditor (`systemAudit`)**
   - Scans `Windows Certificate Store` (`CurrentUser\My`, `LocalMachine\My`, `CurrentUser\CA`) or `macOS Keychain`, plus `~/.ssh/*.pub`.
   - Flags expired certificates, weak RSA (<2048-bit) / DSA / MD5 / SHA-1 signatures, and quantum-vulnerable keys.

4. **Source Code, Config & PEM Scanner (`codeScan`)**
   - Scans JS/TS, PHP, Python, Go, Java, Kotlin, C/C++, C#, Rust, Ruby, Swift, YAML/JSON/Terraform/ENV, and `.pem/.crt/.key` files for MD5, SHA-1, DES/3DES/RC4, RSA, ECDSA/ECDH, DSA, and PQC references.

5. **Standardized Reporting (`cbomExport` & `pdfExport`)**
   - **CycloneDX 1.6 CBOM (JSON):** Per-module or unified full-inventory export.
   - **Executive PDF Report:** Clean A4 summary combining all active scan results.

---

## Quick Start

### Prerequisites
- **Node.js** 18+ (Windows or macOS)

### Installation
```bash
git clone https://github.com/hama-o/pqc-radar.git
cd pqc-radar
npm install
```

### Launch Desktop App
```bash
npm start
```

### CLI Usage
```bash
# 1. Probe a domain for TLS & Hybrid PQC (X25519MLKEM768)
node bin/pqc-radar.js tls cloudflare.com --cbom tls.cbom.json

# 2. List active networked processes
node bin/pqc-radar.js proc-list

# 3. Inspect a running application's crypto libraries & live TLS connections
node bin/pqc-radar.js proc msedge --probe-net --cbom app.cbom.json

# 4. Audit local OS certificate stores and ~/.ssh keys
node bin/pqc-radar.js audit --cbom system.cbom.json

# 5. Scan a project directory for vulnerable algorithms & PEM certs/keys
node bin/pqc-radar.js scan ./my-project --cbom code.cbom.json
```

---

## Building Standalone Installers

```bash
# Windows (.exe NSIS installer + portable)
npm run dist:win

# macOS (.dmg + .zip — run on a Mac)
npm run dist:mac
```

---

## Privacy & Security

- **100% Local Execution:** All process inspection, certificate auditing, and code scanning run locally on your machine.
- **Zero Telemetry:** No scan results, hostnames, or system data are ever sent to any external server.

---

## Author & License

- **Author:** **HAMA-O** — [https://github.com/hama-o](https://github.com/hama-o)
- **License:** [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) — Any modified version or networked service incorporating PQC-Radar must disclose its source code under AGPL-3.0 with attribution.