# Enterprise Security Audit & Penetration Testing Application

## Architecture Documentation

**Version:** 1.0.0  
**Last Updated:** 2025-01-09  
**Classification:** Internal Technical Documentation  
**Audience:** Senior Development Team, Security Engineers, System Architects

---

## Table of Contents

1. [System Architecture Overview](#1-system-architecture-overview)
2. [Core Modules Architecture](#2-core-modules-architecture)
3. [Data Flow Diagrams](#3-data-flow-diagrams)
4. [Technology Decisions](#4-technology-decisions)
5. [Security Considerations](#5-security-considerations)
6. [Database Schema Design](#6-database-schema-design)
7. [API Reference](#7-api-reference)
8. [Deployment Architecture](#8-deployment-architecture)

---

## 1. System Architecture Overview

### 1.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              CLIENT LAYER                                    │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    Next.js Frontend Dashboard                        │   │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐  │   │
│  │  │ Scan     │ │Real-time │ │Vuln      │ │Attack    │ │Report    │  │   │
│  │  │Management│ │Monitor   │ │Analysis  │ │Path Map  │ │Generator │  │   │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────┘  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
                                      │
                    ┌─────────────────┼─────────────────┐
                    │                 │                 │
                    ▼                 ▼                 ▼
┌───────────────────────────┐ ┌──────────────┐ ┌───────────────────────────┐
│       API GATEWAY         │ │   WEBSOCKET  │ │    STATIC ASSETS          │
│   (Next.js API Routes)    │ │   (Socket.io) │ │    (CDN/Next.js)          │
│   - /api/scans/*          │ │              │ │                           │
│   - /api/vulnerabilities/*│ │  Port: 3003  │ │                           │
│   - /api/reports/*        │ │              │ │                           │
│   - /api/targets/*        │ └──────────────┘ └───────────────────────────┘
└───────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            SERVICE LAYER                                     │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      Task Queue Manager                              │   │
│  │  - Priority-based task scheduling                                   │   │
│  │  - Rate limiting & resource management                               │   │
│  │  - Scan lifecycle management                                         │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌───────────┐ ┌────────┐ │
│  │   Port       │ │   Service   │ │    Web      │ │ Exploit   │ │ Attack │ │
│  │   Scanner    │ │Fingerprinter│ │ Vuln Scanner│ │ Verifier  │ │ Path   │ │
│  │   :3004      │ │   :3005     │ │   :3006     │ │   :3007   │ │ Mapper │ │
│  └─────────────┘ └─────────────┘ └─────────────┘ └───────────┘ └────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                             DATA LAYER                                       │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                     SQLite (via Prisma ORM)                          │   │
│  │  - Targets, Scans, Vulnerabilities, Findings                         │   │
│  │  - Attack Graph (Nodes + Edges)                                      │   │
│  │  - Signatures Database                                               │   │
│  │  - Audit Logs                                                        │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Component Interaction Patterns

#### 1.2.1 Request Flow Pattern

```
User Action → React Component → API Client → Next.js API Route → Service Dispatcher → Mini-Service → Database
                                                                                    ↓
                                                                              WebSocket Emitter
                                                                                    ↓
                                                                              Client Update
```

#### 1.2.2 Real-time Communication Pattern

```
Mini-Service → WebSocket Server (Socket.io) → Gateway Proxy → Client Socket Listener → UI State Update
```

### 1.3 Architectural Principles

| Principle | Implementation |
|-----------|----------------|
| **Separation of Concerns** | Each scanning engine is an independent mini-service with clear boundaries |
| **Event-Driven Architecture** | WebSocket events drive real-time UI updates; pub/sub pattern for inter-service communication |
| **Task Queue Pattern** | Long-running scans are managed through a priority queue with status tracking |
| **Fail-Safe Design** | All operations are idempotent; scans can be paused/resumed/cancelled |
| **Defense in Depth** | Multiple validation layers; sandboxed execution environments |

### 1.4 Service Ports Allocation

| Service | Port | Protocol | Description |
|---------|------|----------|-------------|
| Main Application | 3000 | HTTP/WS | Next.js frontend + API routes |
| WebSocket Service | 3003 | WebSocket | Real-time scan progress updates |
| Port Scanner Engine | 3004 | HTTP/TCP | Network discovery & port scanning |
| Service Fingerprinter | 3005 | HTTP/TCP | Service identification & banner grabbing |
| Web Vuln Scanner | 3006 | HTTP/TCP | Web vulnerability detection |
| Exploit Verifier | 3007 | HTTP/TCP | Safe PoC execution for verification |
| Attack Path Mapper | 3008 | HTTP/TCP | Graph-based attack chain analysis |

---

## 2. Core Modules Architecture

### 2.1 Native Network Discovery & Port Scanner

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       PORT SCANNER ENGINE (:3004)                           │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                        SCAN COORDINATOR                              │   │
│  │  - Target parsing & validation                                       │   │
│  │  - Scan profile selection (quick/full/comprehensive)                  │   │
│  │  - Concurrency control (configurable thread pool)                     │   │
│  │  - Timeout management                                                │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│            ┌───────────────────────┼───────────────────────┐                │
│            ▼                       ▼                       ▼                │
│  ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐           │
│  │  TCP CONNECT    │   │   UDP PROBE     │   │   ICMP ECHO     │           │
│  │  SCANNER        │   │   SCANNER       │   │   DISCOVERY     │           │
│  │                 │   │                 │   │                 │           │
│  │ - SYN scan      │   │ - DNS probing   │   │ - Host alive    │           │
│  │ - Full connect  │   │ - SNMP check    │   │ - RTT measure   │           │
│  │ - FIN/Xmas/Null │   │ - Custom payload│   │ - TTL analysis  │           │
│  │ - Banner grab   │   │ - Response parse│   │ - OS fingerprint│           │
│  └─────────────────┘   └─────────────────┘   └─────────────────┘           │
│            │                       │                       │                │
│            └───────────────────────┼───────────────────────┘                │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                        RESULT AGGREGATOR                             │   │
│  │  - Port state classification (open/filtered/closed)                   │   │
│  │  - Service inference from port numbers                                │   │
│  │  - Output formatting (JSON/Nmap-compatible)                           │   │
│  │  - Progress reporting via WebSocket                                   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Key Implementation Details

```typescript
// Native TCP Socket Implementation using Bun APIs
interface PortScanConfig {
  target: string;
  portRange: { start: number; end: number };
  concurrency: number;        // Max simultaneous connections
  timeout: number;            // Connection timeout in ms
  scanType: 'connect' | 'syn' | 'fin' | 'xmas' | 'null';
  probePayloads?: Buffer[];   // For service detection during scan
}

interface PortScanResult {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'closed' | 'filtered' | 'open|filtered';
  service?: string;
  banner?: string;
  rtt?: number;               // Round-trip time
  timestamp: Date;
}
```

**Performance Optimizations:**
- Event-driven I/O using Bun's native async socket support
- Adaptive concurrency based on target responsiveness
- Connection pooling for repeated scans
- Incremental result streaming via WebSocket

---

### 2.2 Native Service Fingerprinter

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    SERVICE FINGERPRINTER ENGINE (:3005)                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Input: Open ports from Port Scanner                                        │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      BANNER GRABBER                                  │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                  │   │
│  │  │ TCP Banner  │  │ SSL/TLS     │  │ Protocol    │                  │   │
│  │  │ Collection  │  │ Certificate │  │ Specific    │                  │   │
│  │  │             │  │ Analysis    │  │ Probes      │                  │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    SIGNATURE MATCHING ENGINE                         │   │
│  │                                                                     │   │
│  │  ┌─────────────────────────────────────────────────────────────┐   │   │
│  │  │              Internal Signature Database                     │   │   │
│  │  │  - Service regex patterns (10,000+ signatures)               │   │   │
│  │  │  - Version extraction rules                                 │   │   │
│  │  │  - CPE (Common Platform Enumeration) mappings               │   │   │
│  │  │  - Confidence scoring algorithm                             │   │   │
│  │  └─────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      OUTPUT FORMATTER                                │   │
│  │  - Service name + version with confidence score                      │   │
│  │  - CPE identifier for CVE correlation                                │   │
│  │  - OS type inference                                                 │   │
│  │  - Supported authentication methods                                  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Signature Matching Algorithm

```typescript
interface ServiceSignature {
  id: string;
  service: string;              // e.g., "Apache httpd"
  cpe: string;                  // e.g., "cpe:/a:apache:http_server"
  patterns: SignaturePattern[];
  versionExtract?: RegExp;      // Version extraction regex
  confidenceWeight: number;     // Base confidence score
}

interface SignaturePattern {
  field: 'banner' | 'response' | 'ssl' | 'probe';
  pattern: RegExp;
  required?: boolean;           // Must match for positive ID
  weight: number;               // Contribution to confidence
}

interface FingerprintResult {
  port: number;
  service: string;
  version?: string;
  cpe?: string;
  confidence: number;           // 0-100
  rawBanner: string;
  sslInfo?: SSLCertificateInfo;
  matchedSignatures: string[];
}
```

---

### 2.3 Native Web Vulnerability Engine

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     WEB VULNERABILITY SCANNER (:3006)                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    CUSTOM HTTP CLIENT                                │   │
│  │  - Cookie/session management                                         │   │
│  │  - Redirect following (configurable depth)                           │   │
│  │  - Custom header injection                                           │   │
│  │  - TLS configuration options                                         │   │
│  │  - Response caching control                                          │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    CRAWLER & PARSER                                  │   │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐               │   │
│  │  │ HTML Parser  │  │ JS Analyzer  │  │ Form Finder  │               │   │
│  │  │ - DOM tree   │  │ - AJAX endpoints│  │ - Action URLs│               │   │
│  │  │ - Links      │  │ - API discovery│  │ - Params    │               │   │
│  │  │ - Assets     │  │ - Event handlers│  │ - Methods   │               │   │
│  │  └──────────────┘  └──────────────┘  └──────────────┘               │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│            ┌───────────────────────┼───────────────────────┐                │
│            ▼                       ▼                       ▼                │
│  ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐           │
│  │   INJECTION     │   │   MISCONFIG     │   │   INFO DISCLOSURE│           │
│  │   DETECTORS     │   │   DETECTORS     │   │   DETECTORS     │           │
│  │                 │   │                 │   │                 │           │
│  │ • SQL Injection │   │ • Missing headers│  │ • Sensitive files│           │
│  │ • XSS (Reflected│   │ • CORS errors   │  │ • Debug info     │           │
│  │   & Stored)     │   │ • CSRF tokens   │  │ • Stack traces   │           │
│  │ • SSRF          │   │ • TLS issues    │  │ • Git/SVN files  │           │
│  │ • Path Traversal│   │ • Directory list│  │ • Backup files   │           │
│  │ • Command Inject│   │ • Security.txt  │  │ • Env variables  │           │
│  │ • XXE           │   │ • Robots.txt    │  │ • Comments       │           │
│  └─────────────────┘   └─────────────────┘   └─────────────────┘           │
│            │                       │                       │                │
│            └───────────────────────┼───────────────────────┘                │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    VULN CORRELATOR                                   │   │
│  │  - Deduplication of findings                                        │   │
│  │  - Severity classification (CVSS calculation)                        │   │
│  │  - False positive pre-filtering                                     │   │
│  │  - CWE/CVE mapping                                                  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Payload Injection Framework

```typescript
interface PayloadTemplate {
  id: string;
  category: VulnerabilityCategory;
  payloads: string[];
  encodings: EncodingType[];
  positions: ('query' | 'path' | 'header' | 'body' | 'cookie')[];
  detection: DetectionMethod;
}

type VulnerabilityCategory = 
  | 'sqli' 
  | 'xss' 
  | 'ssrf' 
  | 'path_traversal' 
  | 'command_injection'
  | 'xxe';

type DetectionMethod = 
  | 'error_based'      // Look for error messages
  | 'time_based'       // Measure response time
  | 'boolean_based'    // Compare true/false responses
  | 'content_based'    // Look for specific content changes
  | 'blind';           // Out-of-band detection

interface VulnDetectionResult {
  vulnerability: string;
  cwe: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore: number;
  url: string;
  parameter: string;
  payload: string;
  evidence: string;           // Proof of vulnerability
  remediation: string;
  request?: HttpRequestLog;
  response?: HttpResponseLog;
}
```

---

### 2.4 Native Exploitation Verifier

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      EXPLOIT VERIFIER ENGINE (:3007)                        │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Purpose: Eliminate false positives through safe Proof-of-Concept execution │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      SANDBOX EXECUTOR                                │   │
│  │  ┌─────────────────────────────────────────────────────────────┐   │   │
│  │  │                  Isolated Execution Environment              │   │   │
│  │  │  - Network namespace isolation                              │   │   │
│  │  │  - Resource limits (CPU/memory/time)                        │   │   │
│  │  │  - Filesystem restrictions                                  │   │   │
│  │  │  - No persistent side effects                               │   │   │
│  │  └─────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│            ┌───────────────────────┼───────────────────────┐                │
│            ▼                       ▼                       ▼                │
│  ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐           │
│  │   SQLi Verifier │   │   XSS Verifier  │   │   SSRF Verifier │           │
│  │                 │   │                 │   │                 │           │
│  │ - Boolean tests │   │ - DOM capture   │   │ - DNS callback  │           │
│  │ - UNION tests   │   │ - JS context    │   │ - HTTP callback │           │
│  │ - Time tests    │   │ - Filter bypass │   │ - Cloud meta    │           │
│  │ - Error confirm │   │ - CSP bypass    │   │ - Internal IP   │           │
│  └─────────────────┘   └─────────────────┘   └─────────────────┘           │
│            │                       │                       │                │
│            └───────────────────────┼───────────────────────┘                │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    CONFIDENCE SCORER                                │   │
│  │  - Verified: PoC executed successfully (confidence: 95-100%)         │   │
│  │  - High Confidence: Multiple indicators match (80-94%)              │   │
│  │  - Medium Confidence: Single strong indicator (60-79%)              │   │
│  │  - Low Confidence: Weak indicator only (40-59%)                     │   │
│  │  - Unconfirmed: No verification possible (<40%)                     │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Safe Execution Guidelines

```typescript
interface VerificationConfig {
  maxExecutionTime: number;     // ms (default: 5000)
  maxMemoryUsage: number;       // bytes (default: 50MB)
  allowNetworkAccess: boolean;  // Only to target
  allowFileAccess: boolean;     // Disabled by default
  dnsCallbackDomain: string;    // OOB detection domain
  httpCallbackUrl: string;      // OOB HTTP listener
}

interface VerificationResult {
  findingId: string;
  verified: boolean;
  confidence: number;
  method: 'boolean' | 'time' | 'error' | 'oob';
  evidence: EvidenceRecord;
  timestamp: Date;
}
```

---

### 2.5 Attack Path Mapper

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       ATTACK PATH MAPPER (:3008)                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    GRAPH CONSTRUCTION ENGINE                         │   │
│  │                                                                     │   │
│  │         ┌─────────────┐         ┌─────────────┐                     │   │
│  │         │   NODES     │         │    EDGES    │                     │   │
│  │         ├─────────────┤         ├─────────────┤                     │   │
│  │         │ • Hosts     │         │ • Network   │                     │   │
│  │         │ • Services  │◄────────│   paths     │                     │   │
│  │         │ • Accounts  │         │ • Trust     │                     │   │
│  │         │ • Data      │         │   relations│                     │   │
│  │         │ • Credentials│        │ • Exploit   │                     │   │
│  │         └─────────────┘         │   chains    │                     │   │
│  │                                └─────────────┘                     │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    PATH ANALYSIS ALGORITHMS                          │   │
│  │  ┌─────────────────────────────────────────────────────────────┐   │   │
│  │  │                                                             │   │   │
│  │  │   BFS/DFS Path Discovery    Shortest Path (Dijkstra)        │   │   │
│  │  │   ─────────────────────     ─────────────────────           │   │   │
│  │  │   Find all attack chains    Identify minimum effort path    │   │   │
│  │  │   from entry points         to critical assets             │   │   │
│  │  │                                                             │   │   │
│  │  │   Critical Path Analysis     Risk Propagation Model         │   │   │
│  │  │   ─────────────────────     ─────────────────────           │   │   │
│  │  │   Identify single points    Calculate cumulative risk      │   │   │
│  │  │   of failure                across attack surface          │   │   │
│  │  │                                                             │   │   │
│  │  └─────────────────────────────────────────────────────────────┘   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    OUTPUT & VISUALIZATION                            │   │
│  │  - Interactive graph data (D3.js/vis.js compatible format)           │   │
│  │  - Critical path highlighting                                       │   │
│  │  - Kill chain mapping (MITRE ATT&CK framework)                      │   │
│  │  - Remediation priority recommendations                              │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Graph Data Model

```typescript
interface AttackGraphNode {
  id: string;
  type: 'host' | 'service' | 'vulnerability' | 'credential' | 'data';
  properties: NodeProperties;
  riskScore: number;
  metadata: Record<string, unknown>;
}

interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
  type: 'network' | 'trust' | 'exploit' | 'access' | 'data_flow';
  weight: number;              // Ease of traversal (lower = easier)
  exploitDifficulty: 'trivial' | 'easy' | 'moderate' | 'hard' | 'expert';
  properties: EdgeProperties;
}

interface AttackPath {
  id: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  totalRisk: number;
  estimatedEffort: number;     // Hours/days
  prerequisites: string[];
  mitreTactics: string[];
}
```

---

## 3. Data Flow Diagrams

### 3.1 Scan Initiation Flow

```
┌─────────┐    ┌─────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  User   │    │  React  │    │   API    │    │   Task   │    │  Scan   │
│  Client │    │Frontend │    │  Route   │    │  Queue   │    │ Engine  │
└────┬────┘    └────┬────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
     │              │              │               │               │
     │  1. Initiate │              │               │               │
     │  Scan Request│              │               │               │
     │─────────────>│              │               │               │
     │              │              │               │               │
     │              │  2. POST     │               │               │
     │              │  /api/scans  │               │               │
     │              │─────────────>│               │               │
     │              │              │               │               │
     │              │              │  3. Validate  │               │
     │              │              │  & Create     │               │
     │              │              │  Task Record  │               │
     │              │              │──────────────>│               │
     │              │              │               │               │
     │              │              │  4. Task ID   │               │
     │              │              │  + Queue Pos  │               │
     │              │              │<──────────────│               │
     │              │              │               │               │
     │              │  5. Scan ID  │               │               │
     │              │  + Status    │               │               │
     │              │<─────────────│               │               │
     │              │              │               │               │
     │  6. Scan     │              │               │               │
     │  Created     │              │               │               │
     │<─────────────│              │               │               │
     │              │              │               │               │
     │              │              │  7. Dispatch  │               │
     │              │              │  to Engine    │               │
     │              │              │──────────────────────────────>│
     │              │              │               │               │
     │              │              │               │  8. Start     │
     │              │              │               │  Scanning     │
     │              │              │               │               │
```

### 3.2 Real-time Progress Updates Flow

```
┌──────────┐         ┌──────────┐         ┌──────────┐         ┌─────────┐
│  Scan    │         │WebSocket │         │Gateway  │         │  React  │
│  Engine  │         │  Server  │         │  Proxy   │         │Frontend │
└────┬─────┘         └────┬─────┘         └────┬─────┘         └────┬────┘
     │                   │                   │                   │
     │  1. Progress      │                   │                   │
     │  Event            │                   │                   │
     │  (port %, finding)│                   │                   │
     │──────────────────>│                   │                   │
     │                   │                   │                   │
     │                   │  2. Broadcast      │                   │
     │                   │  to Room           │                   │
     │                   │  scan:{id}         │                   │
     │                   │──────────────────>│                   │
     │                   │                   │                   │
     │                   │                   │  3. Forward       │
     │                   │                   │  via XTransformPort│
     │                   │                   │──────────────────>│
     │                   │                   │                   │
     │                   │                   │                   │  4. Update
     │                   │                   │                   │  State/UI
     │                   │                   │                   │<────────
     │                   │                   │                   │
     │  ┌─────────────────────────────────────────────────────────┐│
     │  │ EVENT TYPES:                                            ││
     │  │ • scan:started  - Scan initialization complete           ││
     │  │ • scan:progress - Percentage + current target           ││
     │  │ • scan:finding  - New vulnerability discovered           ││
     │  │ • scan:complete - All tasks finished                    ││
     │  │ • scan:error    - Fatal error occurred                  ││
     │  └─────────────────────────────────────────────────────────┘│
```

### 3.3 Vulnerability Detection Flow

```
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  Target  │    │  HTTP    │    │  Parser  │    │ Payload  │    │ Detector │
│   URL    │    │ Client   │    │          │    │ Injector │    │ Engine   │
└────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
     │               │               │               │               │
     │  1. GET/POST  │               │               │               │
     │──────────────>│               │               │               │
     │               │               │               │               │
     │               │  2. Raw HTML  │               │               │
     │               │  + Headers    │               │               │
     │               │──────────────>│               │               │
     │               │               │               │               │
     │               │               │  3. Extract   │               │
     │               │               │  Forms,       │               │
     │               │               │  Params,      │               │
     │               │               │  Endpoints    │               │
     │               │               │──────────────>│               │
     │               │               │               │               │
     │               │               │               │  4. Generate  │
     │               │               │               │  Test Cases   │
     │               │               │               │<──────────────│
     │               │               │               │               │
     │               │               │  5. Payload    │               │
     │               │               │  Templates     │               │
     │               │               │<──────────────│               │
     │               │               │               │               │
     │  6. Malformed  │               │               │               │
     │  Requests     │               │               │               │
     │<──────────────────────────────────────────────│               │
     │               │               │               │               │
     │  7. Responses  │               │               │               │
     │──────────────────────────────────────────────>│               │
     │               │               │               │               │
     │               │               │               │  8. Analyze   │
     │               │               │               │  Responses    │
     │               │               │               │  for vuln     │
     │               │               │               │  indicators   │
     │               │               │               │               │
     │               │               │               │  9. Finding   │
     │               │               │               │  or Clean     │
     │               │               │               │<──────────────│
```

### 3.4 Report Generation Flow

```
┌─────────┐    ┌─────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  User   │    │  React  │    │   API    │    │ Report   │    │ Template │
│  Client │    │Frontend │    │  Route   │    │ Generator│    │  Engine  │
└────┬────┘    └────┬────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
     │              │              │               │               │
     │  1. Generate │              │               │               │
     │  Report      │              │               │               │
     │─────────────>│              │               │               │
     │              │              │               │               │
     │              │  2. POST     │               │               │
     │              │  /api/reports│               │               │
     │              │─────────────>│               │               │
     │              │              │               │               │
     │              │              │  3. Query DB  │               │
     │              │              │  for all      │               │
     │              │              │  findings     │               │
     │              │              │──────────────────────────────>│
     │              │              │               │               │
     │              │              │  4. Return    │               │
     │              │              │  aggregated   │               │
     │              │              │  data         │               │
     │              │              │<──────────────────────────────│
     │              │              │               │               │
     │              │              │  5. Process   │               │
     │              │              │  & Render    │               │
     │              │              │──────────────>│               │
     │              │              │               │               │
     │              │              │  6. PDF/HTML  │               │
     │              │              │  Report       │               │
     │              │              │<──────────────│               │
     │              │              │               │               │
     │  7. Download  │              │               │               │
     │  URL/Stream   │              │               │               │
     │<─────────────│              │               │               │
     │              │              │               │               │
     └──────────────┴──────────────┴───────────────┴───────────────┘

     REPORT SECTIONS:
     ┌─────────────────────────────────────────────────────────────┐
     │  Executive Summary                                          │
     │  • Risk score overview                                      │
     │  • Critical findings count                                  │
     │  • Remediation priorities                                  │
     ├─────────────────────────────────────────────────────────────┤
     │  Technical Findings                                         │
     │  • Vulnerability details (CVSS, CWE, evidence)              │
     │  • Affected assets & scope                                 │
     │  • Step-by-step reproduction steps                         │
     ├─────────────────────────────────────────────────────────────┤
     │  Attack Surface Analysis                                    │
     │  • Network topology visualization                           │
     │  • Attack path maps                                        │
     │  • Chain exploitation scenarios                            │
     ├─────────────────────────────────────────────────────────────┤
     │  Recommendations                                            │
     │  • Prioritized remediation roadmap                          │
     │  • Code/configuration fixes                                │
     │  • Compensating controls                                   │
     └─────────────────────────────────────────────────────────────┘
```

---

## 4. Technology Decisions

### 4.1 Why Bun for Scanning Engines?

| Feature | Benefit for Security Scanning |
|---------|------------------------------|
| **Native Async/Await** | Non-blocking I/O essential for concurrent port scanning across thousands of targets |
| **Bun.sockets API** | Direct TCP/UDP socket access without native addons; cross-platform consistency |
| **Unified TypeScript Runtime** | Share types/interfaces between frontend and backend services |
| **Fast Startup Time** | Quick spin-up of scanner microservices on-demand |
| **Built-in WebSocket** | Native support for real-time progress streaming |
| **SQLite Support** | Built-in better-sqlite3 driver for signature databases |

### 4.2 Why TypeScript Throughout?

```typescript
// Type-safe vulnerability definitions prevent misclassification
type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface VulnerabilityFinding {
  readonly id: string;
  readonly type: VulnerabilityType;
  readonly severity: SeverityLevel;
  readonly cvss: CVSSScore;        // Structured CVSS v3.1 vector
  readonly evidence: EvidenceChain; // Immutable proof trail
  readonly timestamp: Date;
}

// Compile-time enforcement of security constraints
function executeSafely<T extends PayloadExecution>(
  config: SecureExecutionConfig<T>
): Promise<VerifiedResult<T>> {
  // Type system ensures safe configurations only
}
```

**Benefits:**
- **Compile-time safety**: Catch payload injection bugs before runtime
- **Self-documenting code**: Types serve as living documentation
- **Refactor confidence**: Large-scale changes without breaking behavior
- **IDE support**: Autocomplete for complex vulnerability taxonomies

### 4.3 Why Custom HTTP Client over fetch()?

| Requirement | Native fetch() | Custom Client |
|-------------|----------------|---------------|
| Raw socket control | ❌ Limited | ✅ Full control |
| TLS fingerprinting | ❌ Browser-dependent | ✅ Configurable |
| Request timing precision | ~100ms | ~1ms |
| Chunked encoding handling | Automatic | Manual control |
| Protocol-level debugging | Difficult | Full visibility |

### 4.4 Why SQLite + Prisma for Data Layer?

```
Advantages for Security Auditing:

1. Single-file database - Easy backup/transport of audit data
2. Zero configuration - Works in air-gapped environments  
3. ACID compliance - Guaranteed integrity of findings
4. Full-text search - Fast log/evidence searching
5. JSON columns - Flexible storage for varied vulnerability data
6. Prisma type generation - Type-safe database access
7. Migration system - Version-controlled schema evolution
```

### 4.5 Technology Stack Summary

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Frontend | Next.js 16 + React | SSR, API routes, file-based routing |
| Styling | Tailwind CSS 4 + shadcn/ui | Rapid UI development, accessible components |
| State | Zustand + TanStack Query | Lightweight global state, server cache |
| API | Next.js Routes | Colocation with frontend, edge-ready |
| Real-time | Socket.io + Mini-service | Decoupled WebSocket scaling |
| Engines | Bun + TypeScript | Performance, type safety, native sockets |
| Database | SQLite + Prisma | Reliability, portability, type safety |
| Validation | Zod | Schema-first input validation |

---

## 5. Security Considerations

### 5.1 Input Validation Pipeline

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      INPUT VALIDATION LAYERS                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Layer 1: CLIENT-SIDE VALIDATION                                           │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  • UI constraints (min/max values, allowed characters)               │   │
│  │  • Immediate feedback to user                                       │   │
│  │  • Never trust alone - always verify server-side                     │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  Layer 2: API ROUTE VALIDATION (Zod Schemas)                              │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  import { scanTargetSchema } from '@/lib/schemas';                  │   │
│  │                                                                     │   │
│  │  const validated = scanTargetSchema.parse(req.body);                │   │
│  │  // Throws on invalid - never reaches business logic                 │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  Layer 3: BUSINESS LOGIC VALIDATION                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  • Target authorization checks                                      │   │
│  │  • Scope validation (is target in approved range?)                   │   │
│  │  • Rate limit checks per user/org                                   │   │
│  │  • Resource availability validation                                 │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  Layer 4: ENGINE-LEVEL SANITIZATION                                       │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  • Hostname/IP normalization                                        │   │
│  │  • Private/reserved IP blocking (if configured)                      │   │
│  │  • Port range clamping                                              │   │
│  │  • Payload encoding safety checks                                   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Rate Limiting Strategy

```typescript
interface RateLimitConfig {
  // Per-user limits
  scansPerHour: 20;
  targetsPerScan: 1000;
  concurrentScans: 3;
  
  // Global limits
  globalRequestsPerSecond: 1000;
  globalConnectionsPerSecond: 500;
  
  // Engine-specific limits
  portScanRate: { requestsPerSecond: number };  // Adaptive based on target
  webScanRate: { requestsPerSecond: number };   // Respect robots.txt
  
  // Exponential backoff on 429/503
  backoffMultiplier: 2;
  maxRetries: 3;
}
```

### 5.3 Safe Payload Execution

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    PAYLOAD EXECUTION SAFETY CONTROLS                        │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  1. PAYLOAD CLASSIFICATION                                          │   │
│  │     ┌────────────────┬────────────────┬────────────────┐           │   │
│  │     │   SAFE        │   CONDITIONAL  │   DANGEROUS     │           │   │
│  │     ├────────────────┼────────────────┼────────────────┤           │   │
│  │     │ • SQLi (SELECT)│ • SQLi (DROP)  │ • rm -rf /     │           │   │
│  │     │ • XSS (alert)  │ • SSRF (internal)│ • Format string│           │   │
│  │     │ • Path traversal│ • Command inj  │ • Deserialization│          │   │
│  │     │   (/etc/passwd)│               │               │           │   │
│  │     └────────────────┴────────────────┴────────────────┘           │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  2. EXECUTION CONTAINMENT                                          │   │
│  │  • Network namespace isolation (separate network stack)             │   │
│  │  • Process resource limits (cgroups/Docker limits)                  │   │
│  │  • Filesystem read-only mount                                      │   │
│  │  • No privilege escalation capabilities                            │   │
│  │  • Seccomp-BPF syscall filtering                                  │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  3. OUT-OF-BAND DETECTION                                           │   │
│  │  • Dedicated callback domain (oob.example.com)                      │   │
│  │  • Unique token per test case                                       │   │
│  │  • DNS/HTTP interaction logging                                     │   │
│  │  • Automatic correlation with test execution                        │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 5.4 Audit Logging

```typescript
interface AuditLogEntry {
  id: string;
  timestamp: Date;
  actor: {
    userId: string;
    sessionId: string;
    ipAddress: string;
    userAgent: string;
  };
  action: AuditAction;
  resource: {
    type: 'scan' | 'target' | 'report' | 'setting' | 'credential';
    id: string;
  };
  details: Record<string, unknown>;
  outcome: 'success' | 'failure' | 'denied';
  riskScore: number;  // ML-classified anomaly risk
}

type AuditAction =
  | 'scan:create' | 'scan:start' | 'scan:pause' | 'scan:cancel'
  | 'target:add' | 'target:remove' | 'target:modify'
  | 'report:generate' | 'report:export' | 'report:share'
  | 'auth:login' | 'auth:logout' | 'auth:failed'
  | 'setting:change' | 'permission:grant' | 'permission:revoke';
```

**Retention & Protection:**
- Immutable write-once logs (append-only)
- Tamper-evident hashing (SHA-256 chain)
- Encrypted at rest (AES-256)
- Retention policy: 7 years (compliance adjustable)
- Regular backup to cold storage

### 5.5 Authentication & Authorization

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    AUTHENTICATION ARCHITECTURE                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Method: NextAuth.js v4 with custom providers                              │
│                                                                             │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐                │
│  │   Local Auth   │  │   SAML/OIDC    │  │   API Keys     │                │
│  │   (credentials)│  │   (Enterprise) │  │   (Automation) │                │
│  └───────┬────────┘  └───────┬────────┘  └───────┬────────┘                │
│          │                    │                    │                        │
│          └────────────────────┼────────────────────┘                        │
│                               ▼                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    SESSION MANAGEMENT                               │   │
│  │  • JWT tokens (stateless API auth)                                  │   │
│  │  • Database sessions (web UI with revocation)                        │   │
│  │  • Refresh token rotation                                          │   │
│  │  • Absolute expiry (8h) + sliding window (30m idle)                 │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                               │                                             │
│                               ▼                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    ROLE-BASED ACCESS CONTROL                        │   │
│  │                                                                     │   │
│  │  Role          │ Permissions                                       │   │
│  │  ──────────────┼────────────────────────────────────────────────── │   │
│  │  viewer        │ View reports, read-only dashboard                 │   │
│  │  analyst       │ Create scans, manage targets, export reports       │   │
│  │  admin         │ User management, settings, all analyst perms      │   │
│  │  superadmin    │ System config, audit logs, full access            │   │
│  │  service       │ API key auth, scoped to specific operations       │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Database Schema Design

### 6.1 Entity Relationship Overview

```
┌─────────────┐       ┌─────────────┐       ┌─────────────────┐
│    Org      │──────<│    User     │──────<│    Session      │
└─────────────┘       └──────┬──────┘       └─────────────────┘
                             │
                             │ creates
                             ▼
┌─────────────┐       ┌─────────────┐       ┌─────────────────┐
│   Target    │──────<│    Scan     │──────<│  ScanProgress   │
└──────┬──────┘       └──────┬──────┘       └─────────────────┘
       │                     │
       │ has                 │ discovers
       ▼                     ▼
┌─────────────┐       ┌─────────────────────┐
│   Service   │       │    Finding          │
└──────┬──────┘       └──────────┬──────────┘
       │                        │
       │ mapped via             │ verified by
       ▼                        ▼
┌─────────────────────────────────────────────┐
│            AttackGraph                       │
│  ┌─────────────────┐    ┌─────────────────┐ │
│  │   GraphNode     │───>│   GraphEdge     │ │
│  └─────────────────┘    └─────────────────┘ │
└─────────────────────────────────────────────┘
```

### 6.2 Key Schema Definitions

```prisma
// prisma/schema.prisma (excerpt)

model Scan {
  id            String       @id @default(cuid())
  name          String
  status        ScanStatus   @default(pending)
  type          ScanType
  config        Json         // Scan configuration blob
  startedAt     DateTime?
  completedAt   DateTime?
  
  // Relations
  orgId         String
  org           Organization @relation(fields: [orgId], references: [id])
  creatorId     String
  creator       User         @relation(fields: [creatorId], references: [id])
  targets       ScanTarget[]
  findings      Finding[]
  progress      ScanProgress[]
  
  createdAt     DateTime     @default(now())
  updatedAt     DateTime     @updatedAt
}

model Finding {
  id            String       @id @default(cuid())
  
  // Vulnerability Classification
  title         String
  description   String?
  severity      Severity
  cvssScore     Float?
  cwe           String?
  cve           String?[]
  
  // Evidence
  evidence      Json         // Screenshots, responses, proofs
  url           String?
  parameter     String?
  payload       String?
  
  // Status
  status        FindingStatus @default(identified)
  confidence    Int          @default(50)  // 0-100
  falsePositive Boolean      @default(false)
  verifiedAt    DateTime?
  
  // Relations
  scanId        String
  scan          Scan         @relation(fields: [scanId], references: [id])
  
  // Attack Graph Integration
  nodeId        String?       // References AttackGraphNode
  
  createdAt     DateTime     @default(now())
  updatedAt     DateTime     @updatedAt
  
  @@index([scanId, severity])
  @@index([status, confidence])
}

model AttackGraphNode {
  id            String       @id @default(cuid())
  graphId       String
  graph         AttackGraph  @relation(fields: [graphId], references: [id])
  
  nodeType      NodeType
  label         String
  properties    Json
  riskScore     Float        @default(0)
  
  // Edges from this node
  sourceEdges   AttackGraphEdge[] @relation("SourceEdges")
  targetEdges   AttackGraphEdge[] @relation("TargetEdges")
  
  @@index([graphId, nodeType])
}

model AttackGraphEdge {
  id            String       @id @default(cuid())
  graphId       String
  graph         AttackGraph  @relation(fields: [graphId], references: [id])
  
  sourceId      String
  source        AttackGraphNode @relation("SourceEdges", fields: [sourceId], references: [id])
  
  targetId      String
  target        AttackGraphNode @relation("TargetEdges", fields: [targetId], references: [id])
  
  edgeType      EdgeType
  weight        Float        @default(1)
  properties    Json
  
  @@index([graphId])
  @@index([sourceId, targetId])
}
```

### 6.3 Enum Definitions

```typescript
enum ScanStatus {
  pending       // Queued, waiting to start
  running       // Currently executing
  paused        // Temporarily halted
  completed     // Finished successfully
  failed        // Error during execution
  cancelled     // User-initiated stop
}

enum ScanType {
  portDiscovery       // Network port scanning
  serviceFinger       // Service identification
  webVulnerability    // Web app security testing
  fullAudit           // Comprehensive assessment
  compliance          // Regulatory-focused scan
  custom              // User-defined module combination
}

enum Severity {
  critical    // CVSS 9.0-10.0 - Immediate action required
  high        // CVSS 7.0-8.9 - Urgent remediation
  medium      // CVSS 4.0-6.9 - Schedule fix
  low         // CVSS 0.1-3.9 - Best effort
  info        // Informational - No direct risk
}

enum NodeType {
  host            // Physical/virtual machine
  service         // Running service (HTTP, SSH, etc.)
  vulnerability   // Security weakness
  credential      // Auth material
  dataAsset       // Sensitive data store
  userAccount     // User identity
}

enum EdgeType {
  network         // Network connectivity
  trust           // Trust relationship
  exploit         // Known exploitable path
  access          // Permission/access
  dataFlow        // Data transmission
}
```

---

## 7. API Reference

### 7.1 RESTful Endpoints

#### Scan Management

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/scans` | Create new scan |
| `GET` | `/api/scans` | List all scans (paginated) |
| `GET` | `/api/scans/:id` | Get scan details |
| `PATCH` | `/api/scans/:id` | Update scan config |
| `POST` | `/api/scans/:id/start` | Start queued scan |
| `POST` | `/api/scans/:id/pause` | Pause running scan |
| `POST` | `/api/scans/:id/resume` | Resume paused scan |
| `POST` | `/api/scans/:id/cancel` | Cancel scan |
| `DELETE` | `/api/scans/:id` | Delete scan record |

#### Targets

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/targets` | Add target (host/range/domain) |
| `GET` | `/api/targets` | List targets |
| `GET` | `/api/targets/:id` | Get target details |
| `PATCH` | `/api/targets/:id` | Update target |
| `DELETE` | `/api/targets/:id` | Remove target |

#### Vulnerabilities

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/vulnerabilities` | List findings (filterable) |
| `GET` | `/api/vulnerabilities/:id` | Get finding detail |
| `PATCH` | `/api/vulnerabilities/:id` | Update status/severity |
| `POST` | `/api/vulnerabilities/:id/verify` | Trigger re-verification |
| `POST` | `/api/vulnerabilities/:id/false-positive` | Mark as false positive |

#### Reports

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/reports` | Generate report |
| `GET` | `/api/reports` | List generated reports |
| `GET` | `/api/reports/:id` | Get report metadata |
| `GET` | `/api/reports/:id/download` | Download report (PDF/HTML) |
| `DELETE` | `/api/reports/:id` | Delete report |

#### Attack Paths

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/attack-paths` | List attack graphs |
| `POST` | `/api/attack-paths/generate` | Generate new attack map |
| `GET` | `/api/attack-paths/:id` | Get graph data |
| `GET` | `/api/attack-paths/:id/paths` | List all attack chains |

### 7.2 WebSocket Events

#### Client → Server

```typescript
// Join scan room for updates
emit('scan:join', { scanId: string })

// Leave scan room
emit('scan:leave', { scanId: string })

// Pause scan (alternative to REST)
emit('scan:pause', { scanId: string })
```

#### Server → Client

```typescript
// Scan lifecycle events
on('scan:created', { scanId: string, estimatedDuration: number })
on('scan:started', { scanId: string, startTime: Date })
on('scan:progress', { 
  scanId: string, 
  percentage: number, 
  phase: string,
  currentTarget: string,
  findingsCount: number 
})
on('scan:finding', { scanId: string, finding: FindingSummary })
on('scan:completed', { scanId: string, duration: number, summary: ScanSummary })
on('scan:error', { scanId: string, error: ErrorCode, message: string })
on('scan:cancelled', { scanId: string })
```

### 7.3 Response Formats

#### Success Response

```json
{
  "success": true,
  "data": {},
  "meta": {
    "requestId": "req_abc123",
    "timestamp": "2025-01-09T12:00:00Z"
  }
}
```

#### Paginated Response

```json
{
  "success": true,
  "data": [],
  "pagination": {
    "page": 1,
    "perPage": 25,
    "totalItems": 150,
    "totalPages": 6,
    "hasNext": true,
    "hasPrev": false
  }
}
```

#### Error Response

```json
{
  "success": false,
  "error": {
    "code": "SCAN_NOT_FOUND",
    "message": "The requested scan does not exist",
    "details": {},
    "statusCode": 404
  },
  "meta": {
    "requestId": "req_abc123",
    "timestamp": "2025-01-09T12:00:00Z"
  }
}
```

---

## 8. Deployment Architecture

### 8.1 Development Environment

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        DEVELOPMENT SETUP                                    │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Single machine, multiple processes:                                        │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  Terminal 1: Main Application                                       │   │
│  │  $ bun run dev                                                      │   │
│  │  → Next.js on :3000 (includes API routes)                           │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  Terminal 2: WebSocket Service                                       │   │
│  │  $ cd mini-services/ws-service && bun run dev                       │   │
│  │  → Socket.io on :3003                                               │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  Terminal 3-N: Scanner Engines (as needed)                          │   │
│  │  $ cd mini-services/port-scanner && bun run dev                     │   │
│  │  $ cd mini-services/web-scanner && bun run dev                      │   │
│  │  → Each engine on its own port                                      │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
│  Caddy Reverse Proxy handles routing via XTransformPort query param        │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 8.2 Production Architecture (Future State)

```
                                    ┌─────────────┐
                                    │   CDN /     │
                                    │   WAF       │
                                    └──────┬──────┘
                                           │
                    ┌──────────────────────┼──────────────────────┐
                    ▼                      ▼                      ▼
           ┌──────────────┐       ┌──────────────┐       ┌──────────────┐
           │  App Cluster  │       │  WS Cluster  │       │ Worker Pool  │
           │  (Next.js)    │       │  (Socket.io) │       │  (Engines)   │
           │  - Pod 1:N    │       │  - Pod 1:N   │       │  - Scanner   │
           │  - Auto scale │       │  - Sticky    │       │  - Fingerprint│
               │           │       │    session   │       │  - Web Vuln  │
               │           │       └──────┬──────┘       │  - Verify    │
               │           │              │               │  - Path Map  │
               │           │              │               └──────┬───────┘
               │           │              │                      │
               └───────────┼──────────────┼──────────────────────┘
                          │              │
                          ▼              ▼
               ┌─────────────────────────────────────┐
               │          DATA LAYER                  │
               │  ┌─────────┐  ┌─────────┐           │
               │  │ SQLite  │  │ Redis   │           │
               │  │ Primary │  │ Cache   │           │
               │  │ (Replica│  │ Queue   │           │
               │  │  set)   │  │ Session │           │
               │  └─────────┘  └─────────┘           │
               └─────────────────────────────────────┘
```

### 8.3 Environment Configuration

```bash
# .env.example

# Application
NEXT_PUBLIC_APP_URL=http://localhost:3000
NEXT_PUBLIC_WS_URL=ws://localhost:3003

# Database
DATABASE_URL="file:./dev.db"

# Authentication
NEXTAUTH_SECRET=your-secret-here
NEXTAUTH_URL=http://localhost:3000

# Optional: OIDC/SAML Provider
OIDC_CLIENT_ID=
OIDC_CLIENT_SECRET=
OIDC_ISSUER=

# Scanner Configuration
SCANNER_MAX_CONCURRENT=10
SCANNER_DEFAULT_TIMEOUT=5000
SCANNER_RATE_LIMIT_REQUESTS_PER_SECOND=100

# Out-of-Band Detection
OOB_CALLBACK_DOMAIN=oob.yourdomain.com
OOB_CALLBACK_URL=https://oob.yourdomain.com/callback

# Logging
LOG_LEVEL=info
AUDIT_LOG_RETENTION_DAYS=2555  # 7 years
```

---

## Appendix A: Glossary

| Term | Definition |
|------|------------|
| **Attack Path** | Sequence of exploits leading from entry point to objective |
| **Banner Grabbing** | Collecting service identification text from open ports |
| **CPE** | Common Platform Enumeration - standardized software naming |
| **CVE** | Common Vulnerabilities and Exposures - public vulnerability database |
| **CVSS** | Common Vulnerability Scoring System - severity metric |
| **CWE** | Common Weakness Enumeration - vulnerability category taxonomy |
| **False Positive** | Incorrectly identified vulnerability |
| **OOB** | Out-of-Band - detection technique using external callbacks |
| **PoC** | Proof of Concept - demonstration of exploit viability |
| **SSRF** | Server-Side Request Forgery |
| **XSS** | Cross-Site Scripting |

## Appendix B: MITRE ATT&CK Mapping

This application maps findings to the MITRE ATT&CK framework for enterprise threat modeling:

| Tactic | Technique ID | Detection Method |
|---------|--------------|------------------|
| Initial Access | T1190 | Exploit public-facing application |
| Execution | T1059 | Command execution verification |
| Persistence | T1098 | Account manipulation detection |
| Privilege Escalation | T1068 | Exploitation for privilege escalation |
| Defense Evasion | T1562 | Security tool disabling detection |
| Credential Access | T1110 | Brute force / password spraying |
| Discovery | T1046 | Network service scanning |
| Lateral Movement | T1021 | Remote service exploitation |
| Collection | T1005 | Sensitive data location |
| Exfiltration | T1048 | Data transfer detection |

## Appendix C: Compliance Considerations

| Standard | Relevant Controls | Implementation |
|----------|-------------------|----------------|
| **SOC 2** | CC6.1-CC6.8 | Audit logging, access controls, encryption |
| **ISO 27001** | A.12.6, A.14.1 | Vulnerability management, change control |
| **PCI DSS** | 6.5, 11.3 | Web vuln scanning, penetration testing |
| **HIPAA** | §164.308(a) | Security management processes |
| **GDPR** | Art. 32 | Security of processing |

---

*Document maintained by the Engineering Team. For questions or contributions, contact the architecture review board.*
