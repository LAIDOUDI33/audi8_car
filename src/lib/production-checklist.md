# Production Deployment Checklist

**Task ID: P4-2 - Production Hardening Integration**
**Version: 1.0.0**
**Last Updated: January 2025**

---

## Pre-Deployment Requirements

### Environment Variables
- [ ] `NODE_ENV` set to `production`
- [ ] `JWT_SECRET` generated (minimum 32 characters, use: `openssl rand -base64 32`)
- [ ] `ADMIN_PASSWORD` set (strong password with 12+ characters)
- [ ] `ALLOWED_ORIGINS` configured (comma-separated list of allowed origins)
- [ ] `LOG_LEVEL` set (`info` for production, `debug` for troubleshooting)
- [ ] `DATABASE_URL` pointing to production database
- [ ] `ENCRYPTION_KEY` for sensitive data encryption (if applicable)

### Database
- [ ] Database migrated (`prisma migrate deploy`)
- [ ] Connection pooling configured
- [ ] Backup strategy in place
- [ ] Indexes verified for performance
- [ ] Test data removed from production

### Infrastructure
- [ ] HTTPS/TLS certificates installed
- [ ] Load balancer configured
- [ ] CDN configured for static assets
- [ ] DNS records updated
- [ ] Firewall rules configured (only required ports open)

---

## Security Verification

### Authentication & Authorization
- [ ] JWT authentication working (test `/api/auth/login`)
- [ ] Token refresh mechanism functional
- [ ] Session timeout configured appropriately
- [ ] Password complexity enforced
- [ ] MFA enabled for admin accounts (if available)

### Rate Limiting
- [ ] Rate limiting active on all endpoints (test rapid requests)
- [ ] 429 responses include `Retry-After` header
- [ ] Rate limit headers present (`X-RateLimit-*`)
- [ ] Different limits for read vs write operations
- [ ] IP-based tracking working correctly

### CORS Configuration
- [ ] CORS configured properly (test from different origin)
- [ ] Preflight (OPTIONS) requests handled correctly
- [ ] Wildcard origins NOT used in production
- [ ] Allowed methods restricted to necessary ones
- [ ] Credentials handling correct

### Security Headers
- [ ] All security headers present (check browser dev tools):
  - [ ] `X-Content-Type-Options: nosniff`
  - [ ] `X-Frame-Options: DENY`
  - [ ] `X-XSS-Protection: 1; mode=block`
  - [ ] `Strict-Transport-Security` (HTTPS only)
  - [ ] `Content-Security-Policy` configured
  - [ ] `Referrer-Policy` set
- [ ] No sensitive headers leaked (`X-Powered-By`, etc.)

### Input Validation
- [ ] Zod validation schemas active on all endpoints
- [ ] SQL injection protection tested
- [ ] XSS prevention verified
- [ ] File upload validation (size, type)
- [ ] Path traversal prevention

---

## Monitoring Setup

### Logging
- [ ] Structured JSON logs flowing to output/file
- [ ] Log level appropriate (not DEBUG in production)
- [ ] Sensitive data filtered from logs (passwords, tokens)
- [ ] Log rotation configured
- [ ] Centralized log aggregation (ELK/Splunk/CloudWatch)

### Metrics
- [ ] Metrics endpoint accessible (`/metrics`)
- [ ] Request counting operational
- [ ] Response time tracking working
- [ ] Error rate monitoring active
- [ ] Custom metrics registered

### Health Checks
- [ ] `/api/health` endpoint returning healthy status
- [ ] Database connectivity check passing
- [ ] Service dependency checks passing
- [ ] Liveness probe configured (for Kubernetes)
- [ ] Readiness probe configured (for Kubernetes)

### Audit Logging
- [ ] Audit events being recorded
- [ ] Login/logout events captured
- [ ] Tool execution events logged
- [ ] Scan operations audited
- [ ] Security incidents tracked

---

## Performance Verification

### Response Times
- [ ] API responses under 200ms (p95)
- [ ] Database queries optimized
- [ ] Pagination working and enforced
- [ ] Caching strategy implemented where appropriate

### Resource Usage
- [ ] Memory usage within limits
- [ ] CPU utilization acceptable under load
- [ ] Connection pool sizing correct
- [ ] No memory leaks detected

---

## Post-Deployment Checklist

### Smoke Tests
- [ ] All services responding to health checks
- [ ] Homepage loading correctly
- [ ] User login functional
- [ ] Dashboard rendering with data
- [ ] Tool execution working

### Critical User Flows
- [ ] Create and run a scan
- [ ] View vulnerability list
- [ ] Generate a report
- [ ] Export data functionality
- [ ] Asset management operations

### Monitoring Validation
- [ ] Error rates below threshold (< 1%)
- [ ] Response times within SLA
- [ ] Audit logs populating
- [ ] Metrics dashboard updating
- [ ] Alerting configured and tested

### Rollback Plan
- [ ] Previous version backup available
- [ ] Database rollback script ready
- [ ] DNS rollback procedure documented
- [ ] Team notified of deployment window

---

## Production Hardening Libraries Integrated

| Library | File | Status | Purpose |
|---------|------|--------|---------|
| JWT Auth | `/src/lib/auth.ts` | ✅ | Token-based authentication |
| API Gateway | `/src/lib/api-gateway.ts` | ✅ | Shared auth middleware |
| Rate Limiter | `/src/lib/rate-limiter.ts` | ✅ | Request throttling |
| Security Headers | `/src/lib/security-headers.ts` | ✅ | OWASP headers |
| CORS Config | `/src/lib/cors-config.ts` | ✅ | Cross-origin policy |
| Unified Middleware | `/src/lib/middleware.ts` | ✅ | Combined middleware factory |
| Structured Logger | `/src/lib/logger.ts` | ✅ | JSON logging |
| Request Context | `/src/lib/request-context.ts` | ✅ | Per-request tracing |
| Audit Logger | `/src/lib/audit-log.ts` | ✅ | Security event log |
| Sensitive Filter | `/src/lib/sensitive-filter.ts` | ✅ | PII redaction |
| Metrics Collector | `/src/lib/metrics.ts` | ✅ | Performance metrics |
| Validation Schemas | `/src/lib/validators/` | ✅ | Zod input validation |
| Service Template | `/src/lib/service-template.ts` | ✅ | New service template |

## Routes Updated with Hardening

| Route | Features Added |
|-------|----------------|
| `/api/health` | Logging, metrics, rate limiting, security headers, request context |
| `/api/tools` | Auth, validation, audit logging, metrics, security headers |
| `/api/scans` | Audit logging, request context, input validation, auth for writes |
| `/api/vulnerabilities` | Strict rate limiting, metrics, input validation, audit logging |

---

## Contact & Escalation

- **On-call Engineer**: [TBD]
- **Security Team**: [TBD]
- **Incident Channel**: [#incidents-production]
- **Runbook Location**: [/docs/runbooks/production]

---

*This checklist should be reviewed and completed before every production deployment.*
