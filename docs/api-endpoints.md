# SECURITI Platform API Documentation

> **Version:** 1.0.0  
> **Base URL:** `https://api.securiti.platform` (Production) / `http://localhost:3000` (Development)  
> **Last Updated:** January 2025

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Authentication](#authentication)
3. [Rate Limiting](#rate-limiting)
4. [Error Responses](#error-responses)
5. [Core APIs](#core-apis)
   - [Health Check](#health-check)
   - [Dashboard](#dashboard)
   - [Tools](#tools)
   - [Scans](#scans)
6. [Vulnerability Management](#vulnerability-management)
7. [Asset Management](#asset-management)
8. [Threat Intelligence](#threat-intelligence)
9. [Compliance](#compliance)
10. [Cloud Security](#cloud-security)
11. [Reports](#reports)
12. [Integrations](#integrations)
13. [Penetration Testing](#penetration-testing)
14. [Kubernetes Security](#kubernetes-security)
15. [CI/CD Integration](#cicd-integration)
16. [MITRE ATT&CK](#mitre-attack)
17. [Attack Path Analysis](#attack-path-analysis)
18. [Data Export](#data-export)
19. [Schedules & Templates](#schedules--templates)
20. [AI Analysis](#ai-analysis)
21. [SDK Examples](#sdk-examples)
22. [Changelog](#changelog)

---

## Quick Start

### Prerequisites

- API access credentials (contact your administrator)
- JWT token from authentication endpoint
- HTTP client (cURL, Postman, or SDK)

### Making Your First Request

```bash
# 1. Authenticate and get a token
curl -X POST https://api.securiti.platform/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "your@email.com", "password": "your-password"}'

# 2. Use the token to check platform health
curl -X GET https://api.securiti.platform/api/health \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"

# 3. List available tools
curl -X GET https://api.securiti.platform/api/tools \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

### OpenAPI Specification

The complete OpenAPI 3.0 specification is available at:
- **JSON:** `/api/docs?format=json`
- **YAML:** `/api/docs?format=yaml`
- **File:** `/docs/openapi-spec.yaml`

---

## Authentication

All API requests (except health check and public endpoints) require authentication via JWT Bearer tokens.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/login` | Authenticate and receive JWT |
| POST | `/api/auth/verify` | Verify token validity |
| GET | `/api/auth/health` | Auth service health |

### Authentication Flow

```
┌─────────┐     POST /login      ┌──────────────┐
│  Client │ ──────────────────▶  │   Auth       │
│         │ ◀──────────────────  │   Service    │
│         │   {token, user}      │              │
└────┬────┘                      └──────────────┘
     │
     │ Authorization: Bearer <token>
     ▼
┌─────────────────────────────────┐
│           API Gateway            │
│  Validates token on each request │
└─────────────────────────────────┘
```

### Request: Login

```http
POST /api/auth/login
Content-Type: application/json

{
  "username": "admin@securiti.platform",
  "password": "securePassword123!"
}
```

### Response: Success (200)

```json
{
  "success": true,
  "data": {
    "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "expiresIn": 3600,
    "refreshToken": "eyJhbGciOiJIUzI1NiIs...",
    "user": {
      "id": "usr_abc123",
      "username": "admin@securiti.platform",
      "role": "ADMIN",
      "mfaEnabled": true
    }
  },
  "timestamp": "2025-01-15T10:30:00Z",
  "requestId": "req_xyz789"
}
```

### Response: Error (401)

```json
{
  "success": false,
  "error": {
    "code": "UNAUTHORIZED",
    "message": "Invalid username or password"
  },
  "timestamp": "2025-01-15T10:30:00Z"
}
```

---

## Rate Limiting

The API implements rate limiting to ensure fair usage and system stability.

### Rate Limits by Endpoint Category

| Category | Limit | Window |
|----------|-------|--------|
| Standard APIs | 100 req/min | Rolling minute |
| Search/Export | 30 req/min | Rolling minute |
| Admin APIs | 20 req/min | Rolling minute |
| Auth/Login | 10 req/min | Rolling minute |
| PDF Generation | 10 req/hour | Hourly |
| AI Analysis | 20 req/hour | Hourly |

### Rate Limit Headers

Every response includes rate limit information:

```http
HTTP/2 200 OK
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1705312345
```

| Header | Description |
|--------|-------------|
| `X-RateLimit-Limit` | Maximum requests per window |
| `X-RateLimit-Remaining` | Remaining requests in current window |
| `X-RateLimit-Reset` | Unix timestamp when window resets |

### Handling Rate Limits

When you exceed the limit, you'll receive a `429 Too Many Requests` response:

```json
{
  "success": false,
  "error": {
    "code": "RATE_LIMITED",
    "message": "Rate limit exceeded. Please try again later."
  }
}
```

**Best Practice:** Implement exponential backoff when receiving 429 responses:

```javascript
async function apiCallWithRetry(url, options, maxRetries = 3) {
  for (let i = 0; i < maxRetries; i++) {
    const response = await fetch(url, options);
    
    if (response.status === 429) {
      const resetTime = response.headers.get('X-RateLimit-Reset');
      const waitTime = resetTime 
        ? (parseInt(resetTime) * 1000) - Date.now()
        : Math.pow(2, i) * 1000;
      
      await new Promise(resolve => setTimeout(resolve, waitTime));
      continue;
    }
    
    return response;
  }
  throw new Error('Max retries exceeded');
}
```

---

## Error Responses

All errors follow a consistent structure:

```json
{
  "success": false,
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable error message",
    "details": [
      {
        "field": "fieldName",
        "message": "Specific field error"
      }
    ],
    "documentation_url": "https://docs.securiti.platform/errors/ERROR_CODE"
  },
  "timestamp": "2025-01-15T10:30:00Z"
}
```

### Error Codes Reference

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `UNAUTHORIZED` | 401 | Invalid or missing authentication |
| `FORBIDDEN` | 403 | Insufficient permissions |
| `NOT_FOUND` | 404 | Resource does not exist |
| `VALIDATION_ERROR` | 400 | Invalid request parameters |
| `RATE_LIMITED` | 429 | Too many requests |
| `INTERNAL_ERROR` | 500 | Server-side error |
| `SERVICE_UNAVAILABLE` | 503 | Service temporarily down |
| `CONFLICT` | 409 | Resource conflict |

### HTTP Status Codes Summary

| Code | Meaning | Action |
|------|---------|--------|
| 200 | Success | Process response normally |
| 201 | Created | Resource created successfully |
| 202 | Accepted | Async operation started |
| 204 | No Content | Success with no body |
| 400 | Bad Request | Fix request parameters |
| 401 | Unauthorized | Re-authenticate |
| 403 | Forbidden | Check permissions |
| 404 | Not Found | Verify resource ID |
| 409 | Conflict | Resolve conflict |
| 429 | Too Many Requests | Back off and retry |
| 500 | Internal Error | Retry or contact support |
| 503 | Unavailable | Retry later |

---

## Core APIs

### Health Check

Monitor platform status and component health.

#### GET `/api/health`

Returns comprehensive health status including database connectivity, service availability, and system metrics.

**Authentication:** Not required

**Response Example:**

```json
{
  "status": "healthy",
  "timestamp": "2025-01-15T10:30:00Z",
  "version": "1.0.0",
  "platform": "SECURITI Enterprise Security Audit Platform",
  "responseTime": "45ms",
  "database": {
    "status": "connected",
    "recordCount": 15420
  },
  "services": {
    "checked": 10,
    "online": 9,
    "total": 112,
    "details": [
      {"name": "port-scanner", "status": "online"},
      {"name": "sqli-scanner", "status": "online"},
      {"name": "xss-scanner", "status": "offline"}
    ]
  },
  "system": {
    "uptime": "2h 35m",
    "memory": {
      "rss": "145MB",
      "heapUsed": "89MB",
      "heapTotal": "128MB"
    },
    "nodeVersion": "v20.10.0",
    "platform": "linux"
  }
}
```

**cURL:**

```bash
curl -X GET http://localhost:3000/api/health
```

---

### Dashboard

Aggregate data for main dashboard display.

#### GET `/api/dashboard`

Query Parameters:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `period` | string | `7d` | Time period: `24h`, `7d`, `30d`, `90d` |
| `refresh` | boolean | `false` | Force cache refresh |

**Response Includes:**
- Asset/vulnerability counts
- Recent activity feed
- Trend data for charts
- Top vulnerable assets

**cURL:**

```bash
curl -X GET "https://api.securiti.platform/api/dashboard?period=7d" \
  -H "Authorization: Bearer $TOKEN"
```

---

### Tools

Access the security tool registry.

#### GET `/api/tools`

List all available security tools with filtering options.

Query Parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `category` | string | Filter by category |
| `status` | string | Filter by status: `online`, `offline`, `error` |
| `search` | string | Search by name/description |

**Categories:**
- `reconnaissance` - Information gathering
- `scanning` - Vulnerability scanning
- `exploitation` - Exploit tools
- `post-exploitation` - Post-exploit actions
- `forensics` - Digital forensics
- `wireless` - WiFi/Bluetooth tools
- `web` - Web application testing
- `network` - Network tools
- `cloud` - Cloud security
- `mobile` - Mobile security
- `hardware` - Hardware hacking
- `social-engineering` - Social engineering

**Response Example:**

```json
{
  "success": true,
  "data": {
    "tools": [
      {
        "id": "port-scanner",
        "name": "port-scanner",
        "displayName": "Port Scanner",
        "description": "TCP/UDP port scanning with service detection",
        "category": "scanning",
        "port": 3101,
        "status": "online",
        "version": "2.1.0",
        "tags": ["reconnaissance", "network", "ports"],
        "capabilities": ["tcp-scan", "udp-scan", "service-detection", "os-detection"]
      }
    ],
    "total": 112,
    "categories": {
      "scanning": 25,
      "exploitation": 18,
      "reconnaissance": 15
    }
  }
}
```

#### POST `/api/tools/{toolName}/execute`

Execute a specific security tool.

Path Parameters:

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `toolName` | string | Yes | Tool identifier (e.g., `port-scanner`) |

Request Body:

```json
{
  "target": "192.168.1.1",
  "config": {
    "ports": "1-1000",
    "timeout": 5,
    "scanType": "connect"
  },
  "async": false,
  "callbackUrl": "https://your-app.com/webhook"
}
```

**Example: Port Scan**

```bash
curl -X POST "https://api.securiti.platform/api/tools/port-scanner/execute" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "target": "192.168.1.0/24",
    "config": {
      "ports": "1-1000",
      "timeout": 5,
      "scanType": "syn"
    }
  }'
```

**Async Response (202):**

```json
{
  "success": true,
  "executionId": "exec_abc123",
  "status": "QUEUED",
  "estimatedDuration": 120
}
```

---

### Scans

Manage scan jobs and retrieve results.

#### POST `/api/scans`

Create a new scan job.

Request Body:

```json
{
  "name": "Weekly Infrastructure Assessment",
  "scanType": "COMPREHENSIVE",
  "targets": ["192.168.1.0/24", "10.0.0.1"],
  "config": {
    "portRange": "1-65535",
    "enableServiceDetection": true,
    "enableOSDetection": true
  },
  "schedule": {
    "enabled": true,
    "cronExpression": "0 2 * * 1"
  }
}
```

**Scan Types:**
| Type | Description |
|------|-------------|
| `COMPREHENSIVE` | Full assessment with all checks |
| `PORT_SCAN` | TCP/UDP port enumeration |
| `VULNERABILITY` | Known vulnerability detection |
| `WEB_APPLICATION` | Web app security testing |
| `API_SECURITY` | API endpoint security |
| `COMPLIANCE` | Compliance framework checking |
| `CONFIGURATION` | Security configuration audit |

**Target Format Auto-Detection:**
- IP Address: `192.168.1.1`
- CIDR Range: `192.168.1.0/24`
- URL: `https://example.com`
- Hostname: `server.example.com`

#### GET `/api/scans`

List scans with pagination and filtering.

Query Parameters:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `status` | string | - | Filter: `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED` |
| `limit` | integer | `20` | Results per page (max 100) |
| `offset` | integer | `0` | Results to skip |

#### GET `/api/scans/{id}`

Get detailed scan results including findings and report.

**cURL:**

```bash
# Create scan
curl -X POST "https://api.securiti.platform/api/scans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Production Scan",
    "scanType": "COMPREHENSIVE",
    "targets": ["192.168.1.0/24"]
  }'

# List scans
curl -X GET "https://api.securiti.platform/api/scans?status=COMPLETED&limit=50" \
  -H "Authorization: Bearer $TOKEN"

# Get scan details
curl -X GET "https://api.securiti.platform/api/scans/scan-uuid-here" \
  -H "Authorization: Bearer $TOKEN"
```

---

## Vulnerability Management

Track and manage security findings throughout their lifecycle.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/vulnerabilities` | List vulnerabilities |
| POST | `/api/vulnerabilities` | Create vulnerability record |
| GET | `/api/vulnerabilities/{id}` | Get vulnerability details |
| PATCH | `/api/vulnerabilities/{id}` | Update vulnerability |

### GET `/api/vulnerabilities`

Query Parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `severity` | string | Filter: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `category` | string | Filter by category |
| `verified` | boolean | Only verified findings |
| `assetId` | string | Filter by asset UUID |
| `limit` | integer | Page size (default: 20) |
| `offset` | integer | Offset for pagination |

**Categories:**
- `INJECTION` - SQLi, NoSQL, Command injection
- `XSS` - Cross-site scripting
- `XXE` - XML external entity
- `SSRF` - Server-side request forgery
- `CSRF` - Cross-site request forgery
- `AUTHENTICATION` - Auth bypass, weak auth
- `AUTHORIZATION` - IDOR, privilege escalation
- `CRYPTOGRAPHY` - Weak crypto, certificate issues
- `CONFIGURATION` - Misconfigurations
- `INFORMATION_DISCLOSURE` - Data leaks

**Response Structure:**

```json
{
  "success": true,
  "data": [...],
  "summary": {
    "total": 1523,
    "bySeverity": {
      "critical": 12,
      "high": 89,
      "medium": 423,
      "low": 999
    },
    "byCategory": {
      "INJECTION": 156,
      "XSS": 234,
      "CONFIGURATION": 445
    },
    "byVerification": {
      "VERIFIED_TRUE_POSITIVE": 892,
      "UNVERIFIED": 534,
      "VERIFIED_FALSE_POSITIVE": 97
    }
  }
}
```

### POST `/api/vulnerabilities`

Create a manual vulnerability finding.

**Required Fields:** `title`, `category`, `assetId`

```json
{
  "title": "SQL Injection in User Search",
  "description": "The search parameter is vulnerable to time-based blind SQL injection",
  "category": "INJECTION",
  "severity": "CRITICAL",
  "cvssScore": 9.8,
  "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cveId": "CVE-2024-12345",
  "location": "/api/users/search?q=",
  "payloadUsed": "' OR SLEEP(5)--",
  "remediation": "Use parameterized queries for all database operations",
  "assetId": "asset-uuid-here",
  "references": [
    "https://owasp.org/www-community/attacks/SQL_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
  ]
}
```

### Vulnerability Lifecycle

```
┌─────────┐    Verify    ┌─────────────────┐    Fix    ┌──────────┐
│ DISCOVER │ ──────────▶ │ VERIFIED_TRUE_  │ ───────▶ │  FIXED   │
│  (OPEN)  │             │    POSITIVE     │          │          │
└─────────┘             └─────────────────┘          └──────────┘
                            │                           │
                            ▼                           ▼
                     ┌──────────┐               ┌──────────────┐
                     │ FALSE_   │               │ RISK_        │
                     │ POSITIVE │               │ ACCEPTED     │
                     └──────────┘               └──────────────┘
```

**Status Values:**
| Status | Description |
|--------|-------------|
| `OPEN` | Newly discovered, unverified |
| `IN_PROGRESS` | Remediation in progress |
| `FIXED` | Confirmed resolved |
| `RISK_ACCEPTED` | Business accepted risk |
| `FALSE_POSITIVE` | Verified not a real issue |

---

## Asset Management

Maintain an inventory of discovered and managed assets.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/assets` | List assets |
| POST | `/api/assets` | Create asset |
| GET | `/api/assets/{id}` | Get asset details |

### Asset Types

| Type | Description | Example |
|------|-------------|---------|
| `HOST` | Physical/Virtual host | Server, workstation |
| `NETWORK` | Network segment | Subnet, VLAN |
| `WEB_APP` | Web application | example.com |
| `API` | API endpoint | REST, GraphQL |
| `DATABASE` | Database server | PostgreSQL, MongoDB |
| `CLOUD` | Cloud resource | AWS EC2, Azure VM |
| `CONTAINER` | Container | Docker, Kubernetes pod |
| `DOMAIN` | Domain name | example.com |

### Criticality Levels

| Level | When to Use |
|-------|-------------|
| `CRITICAL` | Production systems with sensitive data |
| `HIGH` | Important business systems |
| `MEDIUM` | Internal tools, dev environments |
| `LOW` | Test systems, low-value assets |

**cURL Examples:**

```bash
# List assets
curl -X GET "https://api.securiti.platform/api/assets?type=HOST&criticality=CRITICAL" \
  -H "Authorization: Bearer $TOKEN"

# Create asset
curl -X POST "https://api.securiti.platform/api/assets" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Production Web Server",
    "ipAddress": "10.0.1.50",
    "hostname": "web-prod-01.example.com",
    "type": "HOST",
    "criticality": "CRITICAL",
    "os": "Ubuntu 22.04 LTS",
    "tags": ["production", "web", "dmz"]
  }'
```

---

## Threat Intelligence

Access threat feeds, CVE database, and IOC management.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/threat-intel/feeds` | Get threat feeds |
| POST | `/api/threat-intel/feeds` | Manage subscriptions |
| GET | `/api/threat-intel/cve/{cveId}` | Get CVE details |
| GET | `/api/threat-intel/iocs` | List IOCs |
| POST | `/api/threat-intel/iocs/search` | Search IOCs |

### Threat Feed Sources

| Source | Description | Update Frequency |
|--------|-------------|------------------|
| CISA KEV | Known exploited vulnerabilities | Weekly |
| EPSS | Exploit prediction scores | Daily |
| NIST NVD | National vulnerability database | Daily |
| Vendor | Microsoft, Cisco, etc. | Monthly/Patch Tuesday |
| Industry | Healthcare ISAC, FS-ISAC | Real-time |

### GET `/api/threat-intel/feeds`

Query Parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `source` | string | `CISA_KEV`, `EPSS`, `NIST_NVD`, `VENDOR`, `INDUSTRY` |
| `severity` | string | `critical`, `high`, `medium`, `low` |
| `kevOnly` | boolean | Only known exploited vulns |
| `cveId` | string | CVE ID search (partial match) |
| `search` | string | Full-text search |
| `sortBy` | string | Sort field |
| `sortOrder` | string | `asc` or `desc` |
| `page` | integer | Page number |
| `limit` | integer | Items per page |
| `sources` | boolean | Return source metadata |

**Response Example:**

```json
{
  "success": true,
  "data": [
    {
      "id": "feed-001",
      "source": "CISA_KEV",
      "title": "XZ Utils Backdoor via liblzma (CVE-2024-3094)",
      "severity": "critical",
      "cvssScore": 10.0,
      "epssScore": 0.98765,
      "isKEV": true,
      "kevDueDate": "2024-04-15",
      "publishedAt": "2024-03-29T14:00:00Z",
      "tags": ["supply-chain", "backdoor", "linux"],
      "iocCount": 89
    }
  ],
  "stats": {
    "totalFeeds": 500,
    "criticalCount": 45,
    "kevCount": 120,
    "avgEPSS": 0.65
  }
}
```

### GET `/api/threat-intel/cve/{cveId}`

Get comprehensive CVE information including:
- CVSS v3.1 score and vector
- EPSS exploitation probability
- Affected products and versions
- Related IOCs
- Mitigation guidance

**cURL:**

```bash
# Get CVE details
curl -X GET "https://api.securiti.platform/api/threat-intel/cve/CVE-2024-3094" \
  -H "Authorization: Bearer $TOKEN"

# Search IOCs
curl -X POST "https://api.securiti.platform/api/threat-intel/iocs/search" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "192.168.1.100",
    "types": ["ip"],
    "confidence": 0.7
  }'
```

---

## Compliance

Manage compliance frameworks and assessments.

### Supported Frameworks

| Framework | Version | Authority |
|-----------|---------|-----------|
| PCI DSS | 4.0 | PCI SSC |
| SOC 2 | Type II | AICPA |
| HIPAA | Security Rule | HHS |
| ISO 27001 | 2022 | ISO |
| GDPR | - | EU |
| NIST CSF | 2.0 | NIST |
| CIS Controls | v8 | CIS |
| COBIT | 2019 | ISACA |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/compliance/frameworks` | List frameworks |
| POST | `/api/compliance/scan` | Start compliance scan |
| GET | `/api/compliance/score/{framework}` | Get compliance score |
| POST | `/api/compliance/evidence` | Submit evidence |

### GET `/api/compliance/score/{framework}`

Returns detailed compliance breakdown:

```json
{
  "success": true,
  "data": {
    "framework": "pci-dss",
    "overallScore": 87.5,
    "lastAssessed": "2025-01-14T00:00:00Z",
    "breakdown": {
      "byCategory": {
        "Access Control": {
          "score": 92,
          "total": 12,
          "passed": 11,
          "failed": 1
        },
        "Network Security": {
          "score": 85,
          "total": 8,
          "passed": 7,
          "failed": 1
        }
      }
    },
    "trend": [
      {"date": "2025-01-01", "score": 82},
      {"date": "2025-01-08", "score": 85},
      {"date": "2025-01-15", "score": 87.5}
    ]
  }
}
```

### POST `/api/compliance/evidence`

Upload compliance evidence documents:

```bash
curl -X POST "https://api.securiti.platform/api/compliance/evidence" \
  -H "Authorization: Bearer $TOKEN" \
  -F "controlId=PCI-DSS-1.1" \
  -F "framework=pci-dss" \
  -F "evidenceFile=@firewall-rules.pdf" \
  -F "description=Current firewall configuration rules" \
  -F "collectedAt=2025-01-15T10:00:00Z"
```

---

## Cloud Security

Discover and assess cloud infrastructure security.

### Supported Providers

| Provider | Services |
|----------|----------|
| AWS | EC2, S3, Lambda, IAM, VPC, RDS |
| Azure | VMs, Storage, Functions, AD, SQL |
| GCP | Compute, Cloud Functions, IAM, Cloud SQL |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/cloud/assets` | List cloud assets |
| GET | `/api/cloud/findings` | List cloud findings |
| POST | `/api/cloud/connectors` | Add cloud connector |

### Finding Categories

| Category | Checks |
|----------|--------|
| IAM | Overly permissive roles, unused keys, MFA gaps |
| Networking | Open security groups, public exposure |
| Encryption | Unencrypted storage, missing KMS |
| Logging | Disabled CloudTrail, insufficient retention |
| Monitoring | Missing alarms, no alerting |
| Configuration | Public buckets, default credentials |

**Add AWS Connector:**

```bash
curl -X POST "https://api.securiti.platform/api/cloud/connectors" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "aws",
    "credentials": {
      "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
      "secretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      "region": "us-east-1"
    },
    "name": "Production AWS Account",
    "options": {
      "regions": ["us-east-1", "us-west-2"],
      "scanInterval": 24
    }
  }'
```

---

## Reports

Generate and export security reports.

### Report Types

| Type | Description | Formats |
|------|-------------|---------|
| Executive | High-level summary for leadership | PDF, HTML |
| Technical | Detailed findings for engineers | PDF, JSON, HTML |
| Compliance | Framework-specific reports | PDF, Excel |
| Vulnerability | Vuln-focused reports | CSV, JSON, Nessus, OpenVAS |
| Pentest | Full pentest documentation | PDF, DOCX |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/reports` | List reports |
| GET | `/api/reports/{id}` | Get report details |
| GET | `/api/reports/export` | Export reports |
| POST | `/api/reports/generate-pdf` | Generate PDF |
| GET | `/api/reports/scan/{scanId}` | Get scan report |
| GET | `/api/reports/scan/{scanId}/technical` | Get technical report |
| GET | `/api/reports/comparison` | Compare scans |

### Generate PDF Report

```bash
curl -X POST "https://api.securiti.platform/api/reports/generate-pdf" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Q1 2025 Security Assessment",
    "type": "executive",
    "data": {
      "scanId": "scan-uuid-here"
    },
    "options": {
      "includeExecutiveSummary": true,
      "includeTechnicalDetails": true,
      "branding": {
        "companyName": "Acme Corp",
        "logoUrl": "https://acme.com/logo.png",
        "primaryColor": "#1a365d"
      },
      "language": "en"
    }
  }'
```

### Export Reports

```bash
# Export as CSV
curl -X GET "https://api.securiti.platform/api/reports/export?format=csv&dateFrom=2025-01-01&dateTo=2025-01-31" \
  -H "Authorization: Bearer $TOKEN" \
  -o reports.csv

# Export specific reports
curl -X GET "https://api.securiti.platform/api/reports/export?format=json&reportIds=uuid1,uuid2,uuid3" \
  -H "Authorization: Bearer $TOKEN" \
  -o reports.json
```

---

## Integrations

Connect with third-party security and IT tools.

### Supported Integrations

| Integration | Type | Features |
|-------------|------|----------|
| Jira | Ticketing | Issue creation, sync, status updates |
| ServiceNow | Ticketing | Incident creation, CMDB sync |
| Slack | Communication | Alerts, notifications, commands |
| PagerDuty | Alerting | On-call escalation, incident tracking |
| Splunk | SIEM | Log forwarding, correlation searches |
| SentinelOne | EDR | Threat sync, automated response |
| CrowdStrike | EDR | Detection sync, remediation |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/integrations` | List integrations |
| GET | `/api/integrations/{provider}` | Get integration config |
| POST | `/api/integrations/{provider}/sync` | Trigger sync |
| GET | `/api/integrations/{provider}/tickets` | Get tickets |

**Sync Jira Integration:**

```bash
curl -X POST "https://api.securiti.platform/api/integrations/jira/sync" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "syncType": "incremental",
    "options": {
      "createTicketsForNewFindings": true,
      "updateExisting": true,
      "syncComments": true
    }
  }'
```

---

## Penetration Testing

Manage professional penetration testing workflows.

### Supported Methodologies

| Methodology | Description |
|-------------|-------------|
| PTES | Penetration Testing Execution Standard |
| OSSTMM | Open Source Security Testing Methodology |
| NIST | National Institute of Standards guidelines |
| OWASP | Web Application Testing Guide |
| CUSTOM | Custom methodology |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/pentest/workflows` | List workflows |
| GET | `/api/pentest/executions` | List executions |
| GET | `/api/pentest/findings` | List findings |

**Pentest Workflow Phases:**

```
1. Reconnaissance
   ├── OSINT Gathering
   ├── DNS Enumeration
   └── Network Mapping
   
2. Scanning
   ├── Port Scanning
   ├── Service Enumeration
   └── Vulnerability Scanning
   
3. Exploitation
   ├── Initial Access
   ├── Privilege Escalation
   └── Lateral Movement
   
4. Post-Exploitation
   ├── Persistence
   ├── Data Collection
   └── Pivoting
   
5. Reporting
   ├── Findings Documentation
   ├── Evidence Collection
   └── Recommendations
```

---

## Kubernetes Security

Assess container and cluster security posture.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/kubernetes/clusters` | List clusters |
| GET | `/api/kubernetes/images` | List container images |
| POST | `/api/kubernetes/scan` | Start cluster scan |

### Scan Types

| Type | Description |
|------|-------------|
| RBAC | Role-based access control issues |
| Network Policies | Network segmentation gaps |
| Pod Security | Security context misconfigurations |
| Secrets | Exposed secrets, weak encryption |
| Image Vulns | Known vulnerabilities in images |
| Config Maps | Sensitive data in configs |

**Start K8s Scan:**

```bash
curl -X POST "https://api.securiti.platform/api/kubernetes/scan" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "clusterId": "cluster-uuid",
    "scanTypes": ["rbac", "network-policies", "image-vulns", "secrets"],
    "namespace": "production"
  }'
```

---

## CI/CD Integration

Integrate security into DevOps pipelines.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/cicd` | List pipelines |
| POST | `/api/cicd/webhook` | Receive webhook |
| GET | `/api/cicd/runs` | List runs |
| GET | `/api/cicd/badge/{id}` | Get status badge |

### Supported CI/CD Providers

| Provider | Trigger Method |
|----------|---------------|
| GitHub Actions | Repository dispatch webhook |
| GitLab CI | Pipeline webhook |
| Jenkins | Generic webhook trigger |
| CircleCI | Project webhook |
| Bitbucket | Repo push webhook |

### Status Badge Usage

Embed badges in README files:

```markdown
![SECURITI Status](https://api.securiti.platform/api/cicd/badge/pipeline-id?style=flat-square)

![SECURITI Status](https://api.securiti.platform/api/cicd/badge/pipeline-id?style=for-the-badge)
```

Badge styles: `flat`, `flat-square`, `plastic`, `for-the-badge`, `social`, `classic`

---

## MITRE ATT&CK

Map findings to the MITRE ATT&CK framework.

### Tactics Coverage

| Tactic | ID | Description |
|--------|-----|-------------|
| Initial Access | TA0001 | Initial entry into network |
| Execution | TA0002 | Running malicious code |
| Persistence | TA0003 | Maintaining presence |
| Privilege Escalation | TA0004 | Gaining higher permissions |
| Defense Evasion | TA0005 | Avoiding detection |
| Credential Access | TA0006 | Stealing credentials |
| Discovery | TA0007 | System reconnaissance |
| Lateral Movement | TA0008 | Moving through network |
| Collection | TA0009 | Gathering data |
| Command & Control | TA0011 | Remote communication |
| Exfiltration | TA0010 | Data theft |
| Impact | TA0013 | System manipulation |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/mitre/matrix` | Get full matrix |
| GET | `/api/mitre/map` | Map findings |

**Map Findings to MITRE:**

```bash
curl -X GET "https://api.securiti.platform/api/mitre/map?scanId=scan-uuid" \
  -H "Authorization: Bearer $TOKEN"
```

**Response:**

```json
{
  "success": true,
  "data": {
    "mappings": [
      {
        "findingId": "vuln-uuid",
        "technique": {
          "id": "T1190",
          "name": "Exploit Public-Facing Application",
          "tactic": ["Initial Access"]
        },
        "confidence": 0.95
      }
    ],
    "coverage": {
      "tacticsCovered": 8,
      "totalTactics": 14,
      "techniquesMapped": 23,
      "totalTechniques": 198
    }
  }
}
```

---

## Attack Path Analysis

Identify and simulate attack paths through infrastructure.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/attack-paths` | List attack paths |
| POST | `/api/attack-paths/simulate` | Run simulation |

### Attack Path Components

```
Entry Point ──▶ Step 1 ──▶ Step 2 ──▶ ... ──▶ Target Asset
                    │           │
                    ▼           ▼
              Vulnerability  Vulnerability
                   #1           #2
```

**Run Simulation:**

```bash
curl -X POST "https://api.securiti.platform/api/attack-paths/simulate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "entryPoints": ["web-server-01", "vpn-gateway"],
    "targetAssets": ["database-cluster"],
    "maxDepth": 10,
    "options": {
      "considerExploitability": true,
      "privilegeEscalation": true,
      "lateralMovement": true
    }
  }'
```

---

## Data Export

Export platform data in various formats.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/export/full` | Full export |
| GET | `/api/export/assets` | Export assets |
| GET | `/api/export/vulnerabilities` | Export vulns |
| GET | `/api/export/scans` | Export scans |

### Export Formats

| Format | Assets | Vulnerabilities | Scans |
|--------|-------|-----------------|-------|
| JSON | ✅ | ✅ | ✅ |
| CSV | ✅ | ✅ | ✅ |
| XML | ✅ | ✅ | ✅ |
| Nessus | - | ✅ | - |
| OpenVAS | - | ✅ | - |

**Export Vulnerabilities:**

```bash
# As CSV
curl -X GET "https://api.securiti.platform/api/export/vulnerabilities?format=csv&severity=CRITICAL,HIGH" \
  -H "Authorization: Bearer $TOKEN" \
  -o critical_vulns.csv

# In Nessus format
curl -X GET "https://api.securiti.platform/api/export/vulnerabilities?format=nessus" \
  -H "Authorization: Bearer $TOKEN" \
  -o import.nessus
```

---

## Schedules & Templates

Automate recurring scans with templates.

### Schedule Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/schedules` | List schedules |
| POST | `/api/schedules` | Create schedule |
| GET | `/api/schedules/{id}` | Get schedule |
| PATCH | `/api/schedules/{id}` | Update schedule |
| DELETE | `/api/schedules/{id}` | Delete schedule |

### Template Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/scan-templates` | List templates |
| POST | `/api/scan-templates` | Create template |
| GET | `/api/scan-templates/{id}` | Get template |
| POST | `/api/scan-templates/{id}/duplicate` | Duplicate template |
| POST | `/api/scan-templates/{id}/execute` | Execute template |

**Create Schedule:**

```bash
curl -X POST "https://api.securiti.platform/api/schedules" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Weekly Production Scan",
    "frequency": "weekly",
    "cronExpression": "0 2 * * 1",
    "config": {
      "name": "Auto: Weekly Prod Scan",
      "scanType": "COMPREHENSIVE",
      "targets": ["10.0.0.0/16"]
    },
    "notifyOnComplete": true,
    "notificationChannels": ["email", "slack"]
  }'
```

---

## Tags

Organize resources with custom tags.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/tags` | List tags |
| GET | `/api/tags/{id}` | Get tag details |

---

## AI Analysis

Leverage AI for intelligent analysis and triage.

### Capabilities

| Type | Description |
|------|-------------|
| vulnerability_assessment | Deep analysis of individual vulns |
| risk_analysis | Contextual risk scoring |
| remediation_recommendation | Prioritized fix suggestions |
| pattern_detection | Identify attack patterns |
| summary | Generate executive summaries |

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/ai/analysis` | Analyze with AI |
| POST | `/api/ai/triage` | AI-powered triage |

**AI Analysis Request:**

```bash
curl -X POST "https://api.securiti.platform/api/ai/analysis" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "type": "remediation_recommendation",
    "data": {
      "vulnerabilityId": "vuln-uuid-here"
    },
    "context": {
      "industry": "financial_services",
      "assetCriticality": "critical"
    },
    "options": {
      "detailLevel": "detailed",
      "includeReferences": true
    }
  }'
```

**AI Triage Batch:**

```bash
curl -X POST "https://api.securiti.platform/api/ai/triage" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "vulnerabilityIds": ["uuid1", "uuid2", "uuid3", "uuid4", "uuid5"],
    "context": {
      "teamCapacity": "small",
      "upcomingAudit": true
    }
  }'
```

---

## SDK Examples

### JavaScript/TypeScript

```typescript
// npm install @securiti/platform-sdk
import { SecuritiClient } from '@securiti/platform-sdk';

const client = new SecuritiClient({
  baseUrl: 'https://api.securiti.platform',
  apiKey: process.env.SECURITI_TOKEN
});

// Health check
const health = await client.health.check();
console.log(health.status); // "healthy"

// List tools
const tools = await client.tools.list({ category: 'scanning' });
console.log(tools.data.length); // 25

// Execute scan
const scan = await client.scans.create({
  name: 'Production Assessment',
  scanType: 'COMPREHENSIVE',
  targets: ['192.168.1.0/24']
});

// Wait for completion
const result = await client.scans.waitFor(scan.id);
console.log(result.data.findings.length); // 42
```

### Python

```python
# pip install securiti-platform
from securiti import SecuritiClient

client = SecuritiClient(
    base_url='https://api.securiti.platform',
    token=os.environ['SECURITI_TOKEN']
)

# Health check
health = client.health.get()
print(health['status'])  # "healthy"

# List vulnerabilities
vulns = client.vulnerabilities.list(severity='CRITICAL')
for vuln in vulns['data']:
    print(f"{vuln['title']} - CVSS: {vuln['cvssScore']}")

# Generate report
report = await client.reports.generate_pdf(
    title='Monthly Security Report',
    type='executive',
    data={'scanId': scan_id}
)
print(f"Report: {report['downloadUrl']}")
```

### cURL Scripts

```bash
#!/bin/bash
# securiti-api.sh - Common SECURITI API operations

BASE_URL="https://api.securiti.platform"
TOKEN=$(cat ~/.securiti_token 2>/dev/null || echo "")

# Login and save token
login() {
  response=$(curl -s -X POST "$BASE_URL/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\": \"$1\", \"password\": \"$2\"}")
  
  TOKEN=$(echo $response | jq -r '.data.token')
  echo $TOKEN > ~/.securiti_token
  echo "Logged in successfully"
}

# Run quick scan
quick_scan() {
  curl -s -X POST "$BASE_URL/api/tools/$1/execute" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"target\": \"$2\"}" | jq .
}

# Get critical vulns
critical_vulns() {
  curl -s "$BASE_URL/api/vulnerabilities?severity=CRITICAL" \
    -H "Authorization: Bearer $TOKEN" | jq '.data[] | {title, cvssScore}'
}

# Export everything
export_all() {
  curl -s "$BASE_URL/api/export/full?format=json" \
    -H "Authorization: Bearer $TOKEN" \
    -o "securiti-export-$(date +%Y%m%d).zip"
}

# Usage
case "$1" in
  login) login $2 $3 ;;
  scan) quick_scan $2 $3 ;;
  vulns) critical_vulns ;;
  export) export_all ;;
  *) echo "Usage: $0 {login|scan|vulns|export} [args...]" ;;
esac
```

### Webhooks

Configure webhooks for async notifications:

```javascript
// Express.js webhook handler
app.post('/webhook/securiti', (req, res) => {
  const signature = req.headers['x-securiti-signature'];
  const payload = JSON.stringify(req.body);
  
  // Verify signature
  if (!verifySignature(payload, signature)) {
    return res.status(401).send('Invalid signature');
  }
  
  switch (req.body.event) {
    case 'scan.completed':
      handleScanCompleted(req.body.data);
      break;
    case 'vulnerability.discovered':
      alertTeam(req.body.data);
      break;
    case 'compliance.score_changed':
      updateDashboard(req.body.data);
      break;
  }
  
  res.status(200).send('OK');
});
```

---

## Changelog

### v1.0.0 (January 2025)
- Initial release of SECURITI Platform API
- 72 documented endpoints across 20 categories
- Full OpenAPI 3.0 specification
- JWT authentication support
- Rate limiting implementation
- Comprehensive error handling
- SDK support for JavaScript and Python

### Upcoming Features
- WebSocket real-time events
- GraphQL API
- Multi-region support
- Advanced analytics API
- Custom integration webhooks

---

## Support

- **Documentation:** https://docs.securiti.platform
- **API Status:** https://status.securiti.platform
- **Support Email:** api-support@securiti.platform
- **Security Issues:** security@securiti.platform

---

*Generated from OpenAPI specification. Last updated: January 2025*
