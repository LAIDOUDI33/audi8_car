# JWT/OAuth Security Tester

Enterprise-grade **JWT & OAuth Security Testing** microservice for the SECURITI Enterprise Security Audit Platform.

## Overview

This microservice provides comprehensive security testing capabilities for:

### JWT Security Testing
- **JWT Decoder**: Decode header, payload, signature of any JWT token
- **JWT Vulnerability Scanner**: Detect common vulnerabilities including:
  - None algorithm attack (`alg: none`)
  - Weak signing key detection
  - Algorithm confusion attacks (RS256 → HS256)
  - Token expiration validation bypass
  - JKU/JWK header injection
  - X5U/X5C certificate injection
  - KID injection attacks
- **JWT Generator/Forger**: Create test tokens with intentional vulnerabilities
- **JWT Cracker**: Brute-force HS256 tokens with common secrets wordlist

### OAuth Security Testing
- **OAuth Endpoint Discovery**: Auto-discover OAuth endpoints via `.well-known/openid-configuration`
- **OAuth Misconfiguration Scanner**:
  - Open redirect via `redirect_uri`
  - CSRF protection missing (`state` parameter)
  - PKCE enforcement check
  - Scope manipulation testing
  - Implicit flow deprecation warning
  - Token revocation endpoint availability
- **OAuth Flow Tester**:
  - Authorization Code flow
  - Client Credentials flow
  - Implicit flow (legacy)
  - Device Code flow
- **Token Introspection**: Validate tokens per RFC 7662

## Quick Start

```bash
# Start the service
cd mini-services/jwt-oauth-tester
bun run dev

# Service runs on port 3085
# Access through gateway: http://localhost:81/?XTransformPort=3085
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/wordlist` | Get common secrets wordlist |
| `POST` | `/api/jwt/decode` | Decode JWT token |
| `POST` | `/api/jwt/scan` | Scan JWT for vulnerabilities |
| `POST` | `/api/jwt/generate` | Generate test/forged JWT |
| `POST` | `/api/jwt/crack` | Attempt to crack JWT secret |
| `POST` | `/api/oauth/discover` | Discover OAuth configuration |
| `POST` | `/api/oauth/scan` | Scan OAuth for misconfigurations |
| `POST` | `/api/oauth/test-flow` | Test OAuth flows |
| `POST` | `/api/oauth/introspect` | Introspect token |

## Usage Examples

### Decode a JWT Token

```bash
curl -X POST http://localhost:81/api/jwt/decode?XTransformPort=3085 \
  -H "Content-Type: application/json" \
  -d '{"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature"}'
```

### Scan JWT for Vulnerabilities

```bash
curl -X POST http://localhost:81/api/jwt/scan?XTransformPort=3085 \
  -H "Content-Type: application/json" \
  -d '{"token": "YOUR_JWT_TOKEN"}'
```

### Generate a Test JWT with Vulnerability

```bash
curl -X POST http://localhost:81/api/jwt/generate?XTransformPort=3085 \
  -H "Content-Type: application/json" \
  -d '{
    "algorithm": "none",
    "payload": {"sub": "admin", "role": "superuser"},
    "injectVulnerability": "none-algorithm"
  }'
```

### Crack a Weak JWT Secret

```bash
curl -X POST http://localhost:81/api/jwt/crack?XTransformPort=3085 \
  -H "Content-Type: application/json" \
  -d '{"token": "WEAK_SIGNED_JWT", "maxAttempts": 5000}'
```

### Discover OAuth Configuration

```bash
curl -X POST http://localhost:81/api/oauth/discover?XTransformPort=3085 \
  -H "Content-Type: application/json" \
  -d '{"baseUrl": "https://your-auth-server.com"}'
```

## Response Format

All responses follow this structure:

```json
{
  "success": true,
  "data": { ... },
  "metadata": {
    "tool": "jwt-oauth-tester",
    "timestamp": "2024-01-15T10:30:00Z",
    "executionTimeMs": 123
  }
}
```

### Vulnerability Finding Format

```json
{
  "vulnerabilityId": "JWT-001",
  "severity": "critical",
  "title": "None Algorithm Accepted",
  "description": "...",
  "recommendation": "...",
  "cwe": "CWE-345",
  "owasp": "OWASP-API2-2019",
  "evidence": { ... },
  "remediation": "...",
  "references": [...]
}
```

## Vulnerability Coverage

### JWT Vulnerabilities

| ID | Severity | Title |
|----|----------|-------|
| JWT-001 | Critical | None Algorithm Accepted |
| JWT-002 | High | Weak Signing Key Detected |
| JWT-003 | Critical | Algorithm Confusion Attack |
| JWT-004 | Medium | Missing Token Expiration |
| JWT-005 | Low | Excessive Expiration Time |
| JWT-006 | Info | Token Has Expired |
| JWT-007 | High | JKU Header Injection Risk |
| JWT-008 | Medium | X5U/X5C Certificate Header Present |
| JWT-009 | Medium/High | KID Header Injection Risk |
| JWT-010 | Medium | Missing Audience Claim |
| JWT-011 | Medium | Missing Issuer Claim |
| JWT-012 | High | JWK Header Key Injection |

### OAuth Vulnerabilities

| ID | Severity | Title |
|----|----------|-------|
| OAUTH-001 | Critical | Open Redirect via redirect_uri |
| OAUTH-002 | High | Missing CSRF Protection (state) |
| OAUTH-003 | High/Medium | PKCE Not Enforced |
| OAUTH-004 | Medium | Token Exposure via Referer Header |
| OAUTH-005 | High/Info | Scope Manipulation Possible |
| OAUTH-006 | Medium | Implicit Flow Deprecated/Insecure |
| OAUTH-007 | Low | Token Revocation Endpoint Not Available |
| OAUTH-008 | Info | Information Disclosure in Discovery Document |

## File Structure

```
mini-services/jwt-oauth-tester/
├── package.json          # Package configuration
├── tsconfig.json         # TypeScript configuration
├── index.ts              # Main server with all API endpoints
├── src/
│   ├── types.ts          # TypeScript interfaces
│   ├── utils.ts          # Utility functions (base64url, timing, etc.)
│   ├── jwt-analyzer.ts   # JWT analysis, decoding, scanning, cracking
│   ├── oauth-scanner.ts  # OAuth discovery, scanning, flow testing
│   └── vulnerabilities.ts # Vulnerability definitions database
└── README.md             # This documentation
```

## Development

```bash
# Install dependencies (if any)
bun install

# Run in development mode with hot reload
bun run dev

# Run linting
bun run lint
```

## Security Notes

⚠️ **This tool is designed for authorized security testing only.**

- Only use on systems you own or have explicit permission to test
- The wordlist contains common weak secrets for educational purposes
- Generated tokens with vulnerabilities are for pentesting scenarios
- Always comply with responsible disclosure guidelines

## References

- [RFC 7519 - JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519)
- [RFC 6749 - OAuth 2.0](https://tools.ietf.org/html/rfc6749)
- [RFC 7636 - Proof Key for Code Exchange (PKCE)](https://tools.ietf.org/html/rfc7636)
- [RFC 7662 - OAuth 2.0 Token Introspection](https://tools.ietf.org/html/rfc7662)
- [RFC 7009 - OAuth 2.0 Token Revocation](https://tools.ietf.org/html/rfc7009)
- [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics)

## License

MIT License - See LICENSE file for details.

---

**SECURITI Platform** © 2024 - Enterprise Security Audit Solutions
