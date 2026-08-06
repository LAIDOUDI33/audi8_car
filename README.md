# 🔒 SECURITI Enterprise Security Audit Platform

## Production-Ready Enterprise Security Auditing Solution

**Version:** 1.0.0  
**Status:** ✅ PRODUCTION READY  
**Platform:** Next.js 16 + Bun Runtime + Prisma ORM + SQLite

---

## 🚀 Quick Start

### Prerequisites
- Node.js 18+ / Bun 1.x
- 2GB+ RAM recommended
- Ports 3000-3062 available

### Installation & Startup

```bash
# Clone or navigate to project
cd /home/z/my-project

# Install dependencies (first time only)
bun install

# Push database schema
bun run db:push

# Seed production test data
bun run prisma/seed.ts

# Start ALL services (30 microservices + frontend)
./start-services.sh start

# Or start individually
./start-services.sh status   # Check status
./start-services.sh stop     # Stop all
./start-services.sh restart  # Restart all
```

### Access the Platform
**Dashboard:** http://localhost:3000  
**Health API:** http://localhost:3000/api/health

---

## 📊 Platform Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    SECURITI PLATFORM                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐    ┌──────────────────────────────────────┐  │
│  │   NEXT.JS    │    │        MICROSERVICES LAYER           │  │
│  │  FRONTEND    │◄──►┤   (30 Independent Services)          │  │
│  │  :3000       │    │                                      │  │
│  └──────────────┘    │  ┌─────────────────────────────┐     │  │
│                      │  │ CORE SERVICES (6)         │     │  │
│                      │  │ Port: 3008-3013            │     │  │
│                      │  └─────────────────────────────┘     │  │
│                      │  ┌─────────────────────────────┐     │  │
│                      │  │ RECONNAISSANCE (5)         │     │  │
│                      │  │ Port: 3020-3023, 3062      │     │  │
│                      │  └─────────────────────────────┘     │  │
│                      │  ┌─────────────────────────────┐     │  │
│                      │  │ VULNERABILITY SCANNERS (10) │     │  │
│                      │  │ Port: 3040-3049            │     │  │
│                      │  └─────────────────────────────┘     │  │
│                      │  ┌─────────────────────────────┐     │  │
│                      │  │ ATTACK TOOLS (5)           │     │  │
│                      │  │ Port: 3050-3054            │     │  │
│                      │  └─────────────────────────────┘     │  │
│                      │  ┌─────────────────────────────┐     │  │
│                      │  │ ADVANCED MODULES (2)       │     │  │
│                      │  │ Port: 3060-3061            │     │  │
│                      │  └─────────────────────────────┘     │  │
│                      └──────────────────────────────────────┘  │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │                    DATABASE LAYER                        │  │
│  │              SQLite + Prisma ORM                       │  │
│  │         20+ Models | 150+ Test Records                 │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🛠️ Security Tools (30 Total)

### Core Services (6)
| Tool | Port | Description |
|------|------|-------------|
| Port Scanner | 3008 | TCP/UDP port scanning with banner grabbing |
| Service Fingerprinter | 3009 | Service detection and OS fingerprinting |
| Web Scanner | 3010 | Web vulnerability scanning (OWASP Top 10) |
| Exploit Verifier | 3011 | False positive elimination & verification |
| Attack Mapper | 3012 | Attack path mapping & MITRE ATT&CK |
| TLS Analyzer | 3013 | SSL/TLS certificate & cipher analysis |

### Reconnaissance Suite (5)
| Tool | Port | Description |
|------|------|-------------|
| DNS Enumerator | 3020 | DNS enumeration & zone transfer |
| Subdomain Scanner | 3021 | Subdomain discovery & enumeration |
| Tech Detector | 3022 | Technology stack fingerprinting |
| WAF Detector | 3023 | WAF/IDS/IPS detection (50+ signatures) |
| Host Discovery | 3062 | Network host discovery & ping sweep |

### Discovery Tools (2)
| Tool | Port | Description |
|------|------|-------------|
| Directory Buster | 3030 | Directory/file brute forcing |
| Fuzzer | 3031 | Intelligent fuzzing engine |

### Vulnerability Scanners (10)
| Tool | Port | Description |
|------|------|-------------|
| SQL Injection Scanner | 3040 | SQLi detection (500+ payloads) |
| XSS Scanner | 3041 | Cross-Site Scripting (1000+ payloads) |
| SSRF Scanner | 3042 | Server-Side Request Forgery |
| Command Injection Scanner | 3043 | OS command injection detection |
| XXE Scanner | 3044 | XML External Entity injection |
| Path Traversal Scanner | 3045 | LFI/RFI detection |
| CSRF Scanner | 3046 | CSRF token analysis |
| Headers Scanner | 3047 | Security headers auditor |
| Auth Scanner | 3048 | Authentication security tester |
| Info Disclosure Scanner | 3049 | Information disclosure scanner |

### Attack Tools (5)
| Tool | Port | Description |
|------|------|-------------|
| Brute Forcer | 3050 | Credential brute force attacks |
| Hash Cracker | 3051 | MD5/SHA/BCrypt cracking |
| Post Exploitation | 3052 | Post-exploit & privilege escalation |
| API Scanner | 3053 | REST/GraphQL API security |
| Container Scanner | 3054 | Docker container security |

### Advanced Modules (2)
| Tool | Port | Description |
|------|------|-------------|
| Cloud Scanner | 3060 | AWS/Azure/GCP security assessment |
| Compliance Checker | 3061 | OWASP/PCI-DSS/NIST/CIS compliance |

---

## 📁 Project Structure

```
/home/z/my-project/
├── src/
│   ├── app/
│   │   ├── page.tsx              # Main dashboard
│   │   ├── layout.tsx            # Root layout
│   │   └── api/
│   │       ├── health/route.ts   # Health check endpoint
│   │       ├── dashboard/route.ts # Dashboard data API
│   │       ├── tools/route.ts    # Tools listing
│   │       ├── scans/route.ts    # Scan CRUD
│   │       ├── assets/route.ts   # Asset management
│   │       ├── vulnerabilities/route.ts
│   │       └── reports/route.ts
│   ├── components/ui/            # shadcn/ui components
│   └── lib/
│       └── db.ts                 # Prisma client
├── prisma/
│   ├── schema.prisma             # Database schema (20+ models)
│   └── seed.ts                   # Production test data seeder
├── mini-services/                # 30 microservices
│   ├── port-scanner/
│   ├── sqli-scanner/
│   └── ... (28 more)
├── logs/                         # Runtime logs
├── pids/                         # Process IDs
├── Dockerfile                    # Frontend container
├── Dockerfile.service            # Microservice template
├── docker-compose.yml           # Full stack deployment
├── start-services.sh            # Production startup script
├── stop-services.sh             # Stop script
├── .env.production              # Production environment config
└── package.json
```

---

## 🐳 Docker Deployment

```bash
# Build and deploy everything
docker-compose up -d --build

# Scale specific services
docker-compose up -d --scale sqli-scanner=3

# View logs
docker-compose logs -f frontend

# Stop everything
docker-compose down
```

---

## 📡 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | System health check |
| `/api/dashboard` | GET | Dashboard statistics |
| `/api/tools` | GET | List all security tools |
| `/api/tools/[name]/execute` | POST | Execute a tool |
| `/api/scans` | GET/POST | Scan management |
| `/api/assets` | GET/POST | Asset management |
| `/api/vulnerabilities` | GET/POST | Vulnerability data |
| `/api/reports` | GET/POST | Report generation |

---

## 🔧 Configuration

### Environment Variables
See `.env.production` for full configuration options.

Key variables:
- `DATABASE_URL` - SQLite database path
- `NEXTAUTH_SECRET` - Authentication secret
- `PORT_*_PORT` - Individual service ports

### Database Schema (20+ Models)
- **Asset**, **Service**, **Vulnerability**, **Scan**
- **DnsRecord**, **Subdomain**, **TechStack**, **WafDetection**
- **BruteForceSession**, **FuzzResult**, **ApiEndpoint**
- **ContainerScan**, **ComplianceResult**
- **AttackPathNode**, **AttackPathEdge**
- **Payload**, **AuditLog**, **Report**

---

## 📈 Seeded Test Data

The platform comes pre-loaded with realistic enterprise security data:

| Data Type | Count | Details |
|-----------|-------|---------|
| Assets | 16 | Servers, web apps, cloud resources |
| Services | 21 | Open ports, protocols, banners |
| Vulnerabilities | 18 | 3 Critical, 5 High, 6 Medium, 4 Low |
| Scans | 8 | Various states (completed, running, failed) |
| DNS Records | 8 | A, AAAA, CNAME, MX records |
| Subdomains | 10 | Discovered subdomains |
| Tech Stacks | 12 | Detected technologies |
| Discovered Paths | 15 | Directories, files, APIs |
| Brute Force Sessions | 5 | RDP, SSH, IMAP, HTTP attacks |
| Fuzz Results | 6 | SQLi, XSS, SSTI findings |
| Container Scans | 3 | Docker image vulnerabilities |
| Compliance Results | 10 | OWASP, PCI-DSS, NIST, CIS checks |
| Attack Paths | 6 nodes + 5 edges | Attack graph visualization |
| Payloads | 9 | Verified exploit payloads |
| Audit Logs | 8 | Activity tracking entries |

---

## 🔒 Security Features

- ✅ OWASP Top 10 Detection
- ✅ CVSS v3.1 Scoring
- ✅ CWE Mapping
- ✅ MITRE ATT&CK Integration
- ✅ Real-time Risk Assessment
- ✅ Compliance Reporting (PCI-DSS, NIST, CIS, HIPAA, GDPR)
- ✅ Attack Path Visualization
- ✅ WAF/IDS Evasion Detection
- ✅ TLS/SSL Analysis
- ✅ Container Security Scanning

---

## 📞 Support

For issues or feature requests, please refer to:
- Documentation: `/docs/ARCHITECTURE.md`
- Logs: `/logs/`
- Health Check: `/api/health`

---

**© 2024 SECURITI Enterprise Security Solutions**
*Professional Grade Security Audit Platform*
