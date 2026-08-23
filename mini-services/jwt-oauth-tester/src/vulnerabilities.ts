/**
 * Vulnerability Definitions Database
 * 
 * This module contains comprehensive vulnerability definitions for:
 * - JWT security vulnerabilities (algorithm attacks, signing issues, etc.)
 * - OAuth/OIDC misconfigurations (redirect, CSRF, PKCE issues, etc.)
 * 
 * Each vulnerability includes CWE mapping, OWASP references, and remediation guidance.
 */

import type { VulnerabilityFinding, SeverityLevel } from './types';

// ============================================================================
// VULNERABILITY TEMPLATES
// ============================================================================

/**
 * Create a standardized vulnerability finding
 */
export function createVulnerability(
  id: string,
  severity: SeverityLevel,
  title: string,
  description: string,
  recommendation: string,
  cwe: string,
  owasp: string,
  evidence: Record<string, unknown>,
  remediation: string,
  references: string[] = []
): VulnerabilityFinding {
  return {
    vulnerabilityId: id,
    severity,
    title,
    description,
    recommendation,
    cwe,
    owasp,
    evidence,
    remediation,
    references,
  };
}

// ============================================================================
// JWT VULNERABILITY DEFINITIONS
// ============================================================================

/**
 * JWT None Algorithm Attack (CWE-345)
 * 
 * The 'none' algorithm allows tokens without signature verification.
 * If a server accepts this algorithm, attackers can forge arbitrary tokens.
 * 
 * @see https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/
 */
export function jwtNoneAlgorithmVuln(algValue: string): VulnerabilityFinding {
  return createVulnerability(
    'JWT-001',
    'critical',
    'None Algorithm Accepted',
    `The JWT token uses or accepts the 'none' algorithm (${algValue}), which indicates no digital signature or MAC is attached to the token. This allows attackers to forge arbitrary tokens by simply removing the signature and setting alg to 'none'.`,
    'Never accept the "none" algorithm for tokens that require authentication or authorization. Validate the algorithm on the server side and maintain an explicit allowlist of accepted algorithms.',
    'CWE-345',
    'OWASP-API2-2019',
    {
      algorithmDetected: algValue,
      attackVector: 'Algorithm substitution to "none" bypasses signature verification',
      impact: 'Complete authentication bypass - attacker can forge any token claims',
      examplePayload: '{"alg":"none","typ":"JWT"}',
    },
    `**Immediate Fix:**
1. Implement strict algorithm validation - reject any token using "none", "None", "NONE", or variations
2. Use an explicit allowlist: const ALLOWED_ALGS = ['HS256', 'RS256', 'ES256']
3. Validate algorithm BEFORE verifying signature

\`\`\`javascript
// Example secure implementation
function verifyJwt(token) {
  const header = JSON.parse(base64urlDecode(token.split('.')[0]));
  if (!['HS256', 'RS256'].includes(header.alg)) {
    throw new Error('Invalid algorithm');
  }
  return jwt.verify(token, secret, { algorithms: ['HS256', 'RS256'] });
}
\`\`\``,
    [
      'https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/',
      'https://cwe.mitre.org/data/definitions/345.html',
    ]
  );
}

/**
 * Weak Signing Key Detection (CWE-326)
 * 
 * HMAC keys shorter than 256 bits (32 bytes) are considered weak.
 * Common/default secrets can be easily brute-forced.
 */
export function jwtWeakKeyVuln(keyLength?: number, keyType?: string): VulnerabilityFinding {
  return createVulnerability(
    'JWT-002',
    'high',
    'Weak Signing Key Detected',
    `The JWT appears to be signed with a weak key${keyLength ? ` (detected length: ${keyLength} bits)` : ''}${keyType ? ` of type ${keyType}` : ''}. Keys shorter than 256 bits (32 bytes) for HS256 are vulnerable to brute-force attacks. Common default secrets from frameworks/tutorials can be cracked in seconds.`,
    'Use cryptographically strong random secrets of at least 256 bits (32 bytes) for HS256, 2048 bits for RS256. Rotate keys regularly and never use default/example secrets in production.',
    'CWE-326',
    'OWASP-API2-2019',
    {
      detectedKeyLength: keyLength || 'unknown',
      keyType: keyType || 'unknown',
      minimumRecommendedLength: { HS256: '256 bits (32 bytes)', RS256: '2048 bits' },
      bruteForceDifficulty: keyLength && keyLength < 128 ? 'Trivial' : keyLength && keyLength < 256 ? 'Easy' : 'Moderate',
    },
    `**Key Generation Best Practices:**
1. Generate keys using CSPRNG (Cryptographically Secure Pseudo-Random Number Generator)
2. Minimum lengths: HS256=256bits, HS384=384bits, HS512=512bits, RS2048+=2048bits
3. Store keys in secure vaults (HashiCorp Vault, AWS KMS, Azure Key Vault)

\`\`\`bash
# Generate strong secret (Linux/macOS)
openssl rand -base64 32

# Node.js example
const crypto = require('crypto');
const secret = crypto.randomBytes(32).toString('base64');
\`\`\`

**Key Rotation:**
- Implement automatic key rotation (e.g., every 90 days)
- Support multiple active keys during transition period
- Maintain audit log of key changes`,
    [
      'https://cwe.mitre.org/data/definitions/326.html',
      'https://tools.ietf.org/html/rfc7518#section-3.2',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/',
    ]
  );
}

/**
 * Algorithm Confusion Attack (CWE-327)
 * 
 * Occurs when server uses same key for both HMAC and RSA verification.
 * Attacker changes alg from RS256 to HS256 and signs with public key.
 */
export function jwtAlgorithmConfusionVuln(originalAlg: string): VulnerabilityFinding {
  return createVulnerability(
    'JWT-003',
    'critical',
    'Algorithm Confusion Attack Vulnerable',
    `The token uses ${originalAlg} (asymmetric), but the server may be vulnerable to algorithm confusion attacks. This occurs when the server uses the same key material for both HMAC and RSA/ECDSA verification. An attacker can change the algorithm from ${originalAlg} to HS256 and sign the token with the public key (which is often publicly available).`,
    'Never use the same key for different algorithm families. Explicitly validate the algorithm type matches expectations. For asymmetric algorithms, only verify with the corresponding public key, never the private key or shared secret.',
    'CWE-327',
    'OWASP-API5-2019',
    {
      originalAlgorithm: originalAlg,
      attackAlgorithm: 'HS256',
      attackDescription: 'Change alg header to HS256, sign with public key',
      prerequisite: 'Server must use same key for both HMAC and RSA verification',
      impact: 'Token forgery - attacker can create valid tokens for any user',
    },
    `**Prevention Measures:**
1. **Explicit Algorithm Validation:** Always specify expected algorithm
   \`\`\`javascript
   // VULNERABLE
   jwt.verify(token, publicKey); // Accepts any alg
   
   // SECURE  
   jwt.verify(token, publicKey, { algorithms: ['RS256'] });
   \`\`\`

2. **Separate Key Storage:** Never store public/private/shared keys in same location

3. **Algorithm-to-Key Mapping:** Use different keys based on algorithm family
   \`\`\`javascript
   const KEY_MAP = {
     HS256: hmacSecret,
     RS256: rsaPublicKey,
     ES256: ecPublicKey
   };
   \`\`\``,
    [
      'https://tools.ietf.org/html/rfc8725#section-2.1',
      'https://auth0.com/blog/a-look-at-the-latest-jwt-vulnerabilities/',
      'https://cwe.mitre.org/data/definitions/327.html',
    ]
  );
}

/**
 * Missing Expiration Claim (CWE-798)
 * 
 * Tokens without exp claim remain valid indefinitely.
 */
export function jwtNoExpirationVuln(): VulnerabilityFinding {
  return createVulnerability(
    'JWT-004',
    'medium',
    'Missing Token Expiration',
    'The JWT token does not contain an expiration claim (exp). Without expiration, tokens remain valid indefinitely, increasing the window of opportunity for token theft and reuse.',
    'Always include the exp claim in JWT tokens. Set reasonable expiration times (e.g., 15 minutes for access tokens, 24 hours for refresh tokens). Implement token refresh mechanisms for long-lived sessions.',
    'CWE-798',
    'OWASP-API3-2019',
    {
      missingClaim: 'exp',
      recommendedExpiry: { accessToken: '15 minutes', refreshToken: '24 hours', idToken: '1 hour' },
      risk: 'Indefinite validity enables long-term abuse if token is compromised',
    },
    `**Implementation Guidelines:**

\`\`\`javascript
// Issue token with expiration
const token = jwt.sign({
  sub: user.id,
  exp: Math.floor(Date.now() / 1000) + (15 * 60), // 15 minutes
  iat: Math.floor(Date.now() / 1000)
}, secret);

// Verify expiration
jwt.verify(token, secret, { maxAge: '15m' });
\`\`\`

**Recommended Expiration Times:**
| Token Type | Expiration | Refresh? |
|------------|-------------|----------|
| Access Token | 5-15 min | Yes |
| ID Token | 1 hour | No |
| Refresh Token | 7-30 days | Yes |
| API Key | N/A (manual revocation) | No |`,
    [
      'https://tools.ietf.org/html/rfc7519#section-4.1.4',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Testing_for_Logic_Flaws/',
    ]
  );
}

/**
 * Excessive Expiration Time (CWE-798)
 * 
 * Tokens with very long expiration increase risk window.
 */
export function jwtExcessiveExpirationVuln(expValue: number, currentTimestamp: number): VulnerabilityFinding {
  const daysUntilExpiry = ((expValue - currentTimestamp) / 86400).toFixed(1);
  
  return createVulnerability(
    'JWT-005',
    'low',
    'Excessive Token Expiration Time',
    `The JWT token has an excessive expiration time: ${daysUntilExpiry} days from now. Long-lived tokens increase the risk window where a compromised token can be abused.`,
    'Use short-lived access tokens (5-15 minutes) combined with refresh tokens. For longer sessions, implement sliding expiration or require re-authentication for sensitive operations.',
    'CWE-798',
    'OWASP-API3-2019',
    {
      expValue: expValue,
      expiryDate: new Date(expValue * 1000).toISOString(),
      daysUntilExpiry: parseFloat(daysUntilExpiry),
      recommendedMaxDays: { accessToken: 0.01, refreshToken: 30 },
    },
    `**Best Practices for Token Lifetime:**

1. **Access Tokens:** 5-15 minutes maximum
2. **Refresh Tokens:** 7-30 days with rotation
3. **Sliding Sessions:** Extend session on activity
4. **Sensitive Operations:** Require re-authentication regardless of token age

\`\`\`javascript
// Sliding session example
function extendSessionIfActive(req, res, next) {
  const tokenAge = Date.now() - req.token.iat * 1000;
  const maxAge = 14 * 24 * 60 * 60 * 1000; // 14 days
  
  if (tokenAge < maxAge) {
    // Issue new token with extended expiration
    res.setHeader('X-New-Token', generateToken(req.user));
  }
  next();
}
\`\`\``,
    []
  );
}

/**
 * Expired Token Detected (Info level)
 */
export function jwtExpiredTokenVuln(expValue: number, currentTimestamp: number): VulnerabilityFinding {
  const expiredSecondsAgo = currentTimestamp - expValue;
  
  return createVulnerability(
    'JWT-006',
    'info',
    'Token Has Expired',
    `The JWT token expired ${Math.round(expiredSecondsAgo / 3600)} hour(s) ago. Expired tokens should be rejected by servers, but some implementations may still accept them due to clock skew tolerance or improper validation.`,
    'Ensure proper expiration validation with minimal clock skew tolerance (typically 30-60 seconds maximum). Reject expired tokens and require re-authentication.',
    'CWE-613',
    'OWASP-API7-2019',
    {
      expValue: expValue,
      expiredAt: new Date(expValue * 1000).toISOString(),
      secondsSinceExpiry: expiredSecondsAgo,
      clockSkewRecommendation: '30-60 seconds maximum',
    },
    `**Proper Expiration Validation:**

\`\`\`javascript
const CLOCK_SKEW_SECONDS = 60;

function validateExpiration(payload) {
  const now = Math.floor(Date.now() / 1000);
  
  if (!payload.exp) {
    throw new Error('Missing exp claim');
  }
  
  if (payload.exp < now - CLOCK_SKEW_SECONDS) {
    throw new Error('Token expired');
  }
  
  if (payload.exp > now + CLOCK_SKEW_SECONDS) {
    throw new Error('Token expires too far in future');
  }
}
\`\`\``,
    [
      'https://tools.ietf.org/html/rfc7519#section-4.1.4',
    ]
  );
}

/**
 * JKU Header Injection (CWE-441)
 * 
 * JKU header points to external JWK set URL.
 * If server fetches JKU without validation, DNS spoofing can inject keys.
 */
export function jkuInjectionVuln(jkuUrl: string): VulnerabilityFinding {
  return createVulnerability(
    'JWT-007',
    'high',
    'JKU Header Injection Risk',
    `The JWT contains a jku (JSON Web Key URL) header pointing to: ${jkuUrl}. This header instructs verifiers to fetch public keys from this URL. If the server follows this header without proper validation, attackers can redirect to malicious JWK sets via DNS spoofing or SSRF attacks.`,
    'Do not trust the jku header from tokens. Use pre-configured, trusted JWKS endpoints. If jku must be supported, validate against an allowlist of trusted domains and use certificate pinning.',
    'CWE-441',
    'OWASP-API8-2019',
    {
      jkuUrl: jkuUrl,
      protocol: new URL(jkuUrl).protocol,
      hostname: new URL(jkuUrl).hostname,
      attackScenario: 'Attacker controls DNS or hosts malicious JWKS endpoint',
      impact: 'Arbitrary key injection leading to token forgery',
    },
    `**Secure JKU Handling:**

\`\`\`javascript
const TRUSTED_JWK_DOMAINS = ['idp.example.com', 'keys.example.com'];

async function getKeyFromJku(jkuUrl, kid) {
  const url = new URL(jkuUrl);
  
  // Validate domain
  if (!TRUSTED_JWK_DOMAINS.includes(url.hostname)) {
    throw new Error('Untrusted JKU domain');
  }
  
  // Validate protocol
  if (url.protocol !== 'https:') {
    throw new Error('JKU must use HTTPS');
  }
  
  // Fetch and validate
  const response = await fetch(jkuUrl);
  const jwks = await response.json();
  
  return jwks.keys.find(k => k.kid === kid);
}
\`\`\`

**Better Alternative:** Ignore jku entirely; use static JWKS URI from discovery document.`,
    [
      'https://tools.ietf.org/html/rfc7515#section-4.1.2',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Testing_for_Software_Distribution_Protection_Mechanisms/',
    ]
  );
}

/**
 * X5U/X5C Certificate Injection (CWE-295)
 * 
 * X5U/X5C headers embed or reference certificates.
 * Self-signed certs can be used to forge tokens if not properly validated.
 */
export function x5uInjectionVuln(x5uUrl?: string, x5cPresent?: boolean): VulnerabilityFinding {
  return createVulnerability(
    'JWT-008',
    'medium',
    'X5U/X5C Certificate Header Present',
    `The JWT contains X.509 certificate information${x5uUrl ? ` (x5u: ${x5uUrl})` : ''}${x5cPresent ? ' (x5c: certificate chain present)' : ''}. These headers reference or embed certificates used for signature verification. If the server trusts these without proper certificate chain validation, self-signed or forged certificates could be used.`,
    'Do not trust embedded/referenced certificates from token headers. Use a pre-configured trust anchor. Validate full certificate chain against known CAs or pinned certificates.',
    'CWE-295',
    'OWASP-API8-2019',
    {
      x5uUrl: x5uUrl || null,
      x5cPresent: x5cPresent || false,
      risk: 'Self-signed certificate acceptance leads to forgery',
    },
    `**Certificate Validation Requirements:**

1. **Chain Validation:** Verify complete CA chain to trusted root
2. **Certificate Pinning:** Pin to specific certificates or public keys
3. **Ignore Headers:** Do not use x5u/x5c from token; use configured values

\`\`\`javascript
// Pinning approach
const PINNED_CERT_FP = 'AA:BB:CC:...'; // Trusted cert fingerprint

function validateCertificate(cert) {
  const fp = calculateCertificateFingerprint(cert);
  if (fp !== PINNED_CERT_FP) {
    throw new Error('Untrusted certificate');
  }
  
  // Also check expiry, revocation, etc.
  checkCertificateRevocation(cert);
  checkCertificateExpiry(cert);
}
\`\`\``,
    [
      'https://tools.ietf.org/html/rfc7515#section-4.1.5',
      'https://cwe.mitre.org/data/definitions/295.html',
    ]
  );
}

/**
 * KID Injection (CWE-74)
 * 
 * Kid parameter can be used for SQL injection or path traversal
 * if used unsafely in database queries or file lookups.
 */
export function kidInjectionVuln(kidValue: string): VulnerabilityFinding {
  const dangerousPatterns = [
    { pattern: "'", technique: 'SQL Injection' },
    { pattern: '"', technique: 'JSON Injection' },
    { pattern: '..', technique: 'Path Traversal' },
    { pattern: '/', technique: 'Path Traversal' },
    { pattern: '\\', technique: 'Path Traversal' },
    { pattern: '\0', technique: 'Null Byte Injection' },
    { pattern: ';', technique: 'Command Injection' },
  ];
  
  const detectedTechniques = dangerousPatterns
    .filter(p => kidValue.includes(p.pattern))
    .map(p => p.technique);
  
  return createVulnerability(
    'JWT-009',
    detectedTechniques.length > 0 ? 'high' : 'low',
    'KID Header Injection Risk',
    `The JWT contains a kid (Key ID) value: "${kidValue}". The kid parameter is often used in database queries or file system lookups to retrieve verification keys. ${detectedTechniques.length > 0 ? `Potential injection techniques detected: ${detectedTechniques.join(', ')}` : 'While no obvious injection patterns were found, always validate kid values.'}`,
    'Treat kid as untrusted input. Use parameterized queries for database lookups. Validate kid against allowlist of expected values. Sanitize to prevent path traversal.',
    'CWE-74',
    'OWASP-API3-2019',
    {
      kidValue: kidValue,
      detectedTechniques: detectedTechniques.length > 0 ? detectedTechniques : ['none - but validate anyway'],
      commonAttackVectors: ['SQL injection via kid', 'Path traversal via kid', 'Command injection via kid'],
    },
    `**Secure KID Handling:**

\`\`\`javascript
// VULNERABLE - SQL Injection
const key = db.query(\`SELECT * FROM keys WHERE kid = '\${header.kid}'\`);

// SECURE - Parameterized Query
const key = db.query('SELECT * FROM keys WHERE kid = ?', [header.kid]);

// SECURE - Allowlist Validation
const VALID_KIDS = ['key-1', 'key-2', 'key-3'];
if (!VALID_KIDS.includes(header.kid)) {
  throw new Error('Invalid kid');
}

// SECURE - Input Sanitization
function sanitizeKid(kid) {
  if (!/^[a-zA-Z0-9_-]+$/.test(kid)) {
    throw new Error('Invalid kid format');
  }
  return kid;
}
\`\`\``,
    [
      'https://tools.ietf.org/html/rfc7515#section-4.1.4',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/',
    ]
  );
}

/**
 * Missing Audience Validation (CWE-287)
 * 
 * Tokens without aud claim can be replayed across services.
 */
export function jwtMissingAudienceVuln(): VulnerabilityFinding {
  return createVulnerability(
    'JWT-010',
    'medium',
    'Missing Audience Claim',
    'The JWT token does not contain an audience (aud) claim. Without audience restriction, tokens intended for one service can potentially be accepted by another, enabling token replay across services.',
    'Always include and validate the aud claim. Each service should verify that its own identifier is listed in the aud claim before accepting a token.',
    'CWE-287',
    'OWASP-API1-2019',
    {
      missingClaim: 'aud',
      risk: 'Cross-service token replay',
      recommendation: 'Add aud claim with service identifier',
    },
    `**Audience Implementation:**

\`\`\`javascript
// Issuer includes audience
const token = jwt.sign({
  sub: user.id,
  aud: 'my-api-service', // Intended audience
}, secret);

// Verifier validates audience
function verifyToken(token) {
  const payload = jwt.verify(token, secret, {
    audience: 'my-api-service' // Must match
  });
  return payload;
}
\`\`\`

**Multiple Audiences:**
\`\`\`javascript
// Token for multiple services
{ aud: ['api-service', 'user-service', 'admin-service'] }

// Verification accepts any from list
jwt.verify(token, secret, { audience: ['api-service', 'user-service'] });
\`\`\``,
    [
      'https://tools.ietf.org/html/rfc7519#section-4.1.3',
      'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/01_Testing_for_Authentication/',
    ]
  );
}

/**
 * Missing Issuer Validation (CWE-287)
 */
export function jwtMissingIssuerVuln(): VulnerabilityFinding {
  return createVulnerability(
    'JWT-011',
    'medium',
    'Missing Issuer Claim',
    'The JWT token does not contain an issuer (iss) claim. Without issuer validation, tokens from untrusted sources might be accepted.',
    'Always include and validate the iss claim. Maintain an allowlist of trusted issuers and reject tokens from unknown sources.',
    'CWE-287',
    'OWASP-API1-2019',
    {
      missingClaim: 'iss',
      risk: 'Acceptance of tokens from untrusted issuers',
    },
    `**Issuer Validation Example:**

\`\`\`javascript
const TRUSTED_ISSUERS = [
  'https://auth.example.com',
  'https://idp.company.com'
];

jwt.verify(token, secret, {
  issuer: TRUSTED_ISSUERS,
  algorithms: ['RS256']
});
\`\`\``,
    []
  );
}

// ============================================================================
// OAUTH VULNERABILITY DEFINITIONS
// ============================================================================

/**
 * Open Redirect via redirect_uri (CWE-601)
 * 
 * OAuth allows specifying redirect_uri parameter.
 * If not validated against registered URIs, open redirects are possible.
 */
export function oauthOpenRedirectVuln(redirectUri: string, testResult: string): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-001',
    'critical',
    'Open Redirect via redirect_uri',
    `The OAuth endpoint appears vulnerable to open redirect attacks. Testing with redirect_uri="${redirectUri}" resulted in: ${testResult}. Open redirects can be used for phishing campaigns, stealing authorization codes, and bypassing referrer-based protections.`,
    'Validate redirect_uri strictly against pre-registered client URIs. Use exact matching or configurable path prefix matching. Never allow arbitrary domains in redirect_uri.',
    'CWE-601',
    'OWASP-AZ-2019',
    {
      testedRedirectUri: redirectUri,
      testResult: testResult,
      attackScenario: 'Attacker crafts authorization URL with malicious redirect_uri',
      impact: 'Authorization code theft, phishing, token interception',
    },
    `**Redirect URI Validation:**

\`\`\`javascript
// Pre-registered URIs (from client registration)
const REGISTERED_URIS = [
  'https://app.example.com/callback',
  'https://app.example.com/auth/callback'
];

function validateRedirectUri(clientId, redirectUri) {
  const client = getClient(clientId);
  
  // Option 1: Exact match (most secure)
  if (!client.redirectUris.includes(redirectUri)) {
    throw new Error('Invalid redirect_uri');
  }
  
  // Option 2: Prefix match (if needed)
  const isValidPrefix = client.redirectUris.some(registered => 
    redirectUri.startsWith(registered)
  );
  
  if (!isValidPrefix) {
    throw new Error('Invalid redirect_uri');
  }
}
\`\`\`

**Additional Protections:**
- Only allow HTTPS redirect URIs
- Reject URIs containing query parameters not present at registration
- Consider using "nonce" parameter for additional binding`,
    [
      'https://datatracker.ietf.org/doc/html/rfc6749#section-10.15',
      'https://cwe.mitre.org/data/definitions/601.html',
      'https://github.com/oauth-wg/oauth-security-topic#redirect-uri-manipulation',
    ]
  );
}

/**
 * Missing CSRF Protection (state parameter) (CWE-352)
 * 
 * OAuth requires state parameter for CSRF protection.
 * Missing state makes flows vulnerable to CSRF attacks.
 */
export function oauthMissingStateVuln(flowType: string): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-002',
    'high',
    'Missing CSRF Protection (state Parameter)',
    `The OAuth ${flowType} flow does not appear to enforce the state parameter. The state parameter provides CSRF protection by binding the authorization request to the user's session. Without it, attackers can trick authenticated users into completing OAuth flows on their behalf.`,
    'Always generate a random, unguessable state parameter for each authorization request. Validate it matches when processing the callback. Use cryptographic randomness (minimum 128 bits / 22+ characters base64url).',
    'CWE-352',
    'OWASP-AZ-2019',
    {
      flowType: flowType,
      missingParameter: 'state',
      recommendedStateLength: '22+ characters (128+ bits)',
      attackVector: 'CSRF during authorization code exchange',
    },
    `**State Parameter Implementation:**

\`\`\`javascript
// Step 1: Generate state and store in session/user context
app.get('/login', (req, res) => {
  const state = crypto.randomBytes(16).toString('base64url');
  req.session.oauthState = state;
  
  const authUrl = buildAuthUrl({
    ...params,
    state: state // Critical for CSRF protection
  });
  
  res.redirect(authUrl);
});

// Step 2: Validate state on callback
app.get('/callback', (req, res) => {
  const { state, code } = req.query;
  
  if (state !== req.session.oauthState) {
    // State mismatch - possible CSRF attack!
    res.status(400).send('Invalid state parameter');
    return;
  }
  
  // Clear state to prevent replay
  delete req.session.oauthState;
  
  // Proceed with token exchange
  exchangeCodeForToken(code);
});
\`\`\`

**Additional Recommendations:**
- Bind state to user session
- Use short-lived state values (expire after 10-30 minutes)
- Log state mismatches for security monitoring`,
    [
      'https://datatracker.ietf.org/doc/html/rfc6749#section-10.12',
      'https://github.com/oauth-wg/oauth-security-topic#cross-site-request-forgering',
      'https://cwe.mitre.org/data/definitions/352.html',
    ]
  );
}

/**
 * Missing PKCE Enforcement (CWE-347)
 * 
 * PKCE (Proof Key for Code Exchange) prevents auth code interception.
 * Required for native/public clients per RFC 7636.
 */
export function oauthMissingPkceVuln(clientType: string): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-003',
    clientType === 'public' ? 'high' : 'medium',
    'PKCE Not Enforced',
    `The OAuth server does not appear to enforce PKCE (Proof Key for Code Exchange) for ${clientType} clients. PKCE prevents authorization code interception attacks, which are especially relevant for native apps and single-page applications that cannot keep a client secret.`,
    'Enforce PKCE for all public clients (native apps, SPAs). For confidential clients, strongly recommend PKCE as defense-in-depth. Support both S256 (recommended) and plain methods.',
    'CWE-347',
    'OWASP-AZ-2019',
    {
      clientType: clientType,
      requiredPer: 'RFC 7636 for public/native clients',
      supportedMethods: ['S256 (recommended)', 'plain (legacy)'],
      attackScenario: 'Malicious app intercepts authorization code',
    },
    `**PKCE Implementation:**

\`\`\`javascript
// Client-side: Authorization Request
app.get('/login', async (req, res) => {
  // Generate code_verifier (cryptographic random)
  const verifier = crypto.randomBytes(32).toString('base64url');
  
  // Store verifier securely (session/localStorage)
  req.session.pkceVerifier = verifier;
  
  // Generate challenge
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const hash = await crypto.subtle.digest('SHA-256', data);
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  
  // Include in auth request
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: generateState()
  });
  
  res.redirect(\`${AUTH_URL}?\${params}\`);
});

// Token Exchange with code_verifier
app.post('/token', async (req, res) => {
  const response = await fetch(TOKEN_URL, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: req.body.code,
      redirect_uri: REDIRECT_URI,
      code_verifier: req.session.pkceVerifier, // Required!
      client_id: CLIENT_ID
    })
  });
});
\`\`\``,
    [
      'https://datatracker.ietf.org/doc/html/rfc7636',
      'https://github.com/oauth-wg/oauth-security-topic#authorization-code-interception',
      'https://cwe.mitre.org/data/definitions/347.html',
    ]
  );
}

/**
 * Token Leakage via Referer Header (CWE-200)
 * 
 * Access tokens in URL fragments can leak via Referer header.
 */
export function oauthRefererLeakageVuln(tokenLocation: string): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-004',
    'medium',
    'Token Exposure via Referer Header',
    `Tokens delivered via ${tokenLocation} are susceptible to leakage through the HTTP Referer header. When the user navigates to external links, the browser includes the full URL (including tokens) in the Referer header, potentially exposing credentials to third parties.`,
    'Deliver access tokens via POST bodies (response_type=token in implicit flow is deprecated). Use Authorization Code flow with PKCE instead. If implicit flow must be used, ensure tokens are in URL fragment (#) not query string (?), though fragment also has risks.',
    'CWE-200',
    'OWASP-API3-2019',
    {
      tokenLocation: tokenLocation,
      leakVector: 'HTTP Referer header on navigation',
      affectedFlows: ['Implicit Flow (response_type=token)', 'Implicit Flow (response_type=id_token)'],
    },
    `**Migration from Implicit Flow:**

The Implicit Flow is now **DEPRECATED** by OAuth 2.0 Security BCP and OAuth 2.1.

\`\`\`
BEFORE (Deprecated):
┌────────┐                    ┌──────────┐
│ Client │ ──authorize─────▶ │  Auth    │
│        │ ◀──access_token── │  Server  │
│        │  (URL fragment)   │          │
└────────┘                    └──────────┘

AFTER (Recommended - Auth Code + PKCE):
┌────────┐                    ┌──────────┐
│ Client │ ──authorize─────▶ │  Auth    │
│        │ ◀────code──────── │  Server  │
│        │ ──code+verifier──▶ │          │
│        │ ◀──access_token── │          │
└────────┘                    └──────────┘
\`\`\`

**If You Must Use Implicit:**
- Use Referrer-Policy: no-referrer header
- Keep tokens in URL fragment (not query string)
- Short token lifetime
- Monitor for unusual patterns`,
    [
      'https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-13#section-2.1.2',
      'https://oauth.net/2/grant-types/implicit/',
      'https://cwe.mitre.org/data/definitions/200.html',
    ]
  );
}

/**
 * Scope Manipulation (CWE-862)
 * 
 * Privilege escalation by requesting additional scopes.
 */
export function oauthScopeManipulationVuln(requestedScopes: string[], grantedScopes: string[]): VulnerabilityFinding {
  const escalatedScopes = requestedScopes.filter(s => !grantedScopes.includes(s));
  
  return createVulnerability(
    'OAUTH-005',
    escalatedScopes.length > 0 ? 'high' : 'info',
    'Scope Manipulation Possible',
    `OAuth scope manipulation testing revealed potential privilege escalation. Requested scopes: [${requestedScopes.join(', ')}]. Granted scopes: [${grantedScopes.join(', ')}]${escalatedScopes.length > 0 ? `. Potentially escalated scopes: [${escalatedScopes.join(', ')}]` : ' (no escalation detected, but verify scope enforcement at resource server).'}`,
    'Implement proper scope validation. Only grant scopes that the client is authorized to receive. Enforce scope restrictions at both authorization server and resource server (defense in depth).',
    'CWE-862',
    'OWASP-API2-2019',
    {
      requestedScopes: requestedScopes,
      grantedScopes: grantedScopes,
      escalatedScopes: escalatedScopes,
      recommendation: 'Validate scopes against client registration',
    },
    `**Scope Enforcement Strategy:**

\`\`\`javascript
// 1. Client Registration defines allowed scopes
const CLIENT_SCOPES = {
  'client-app': ['read', 'profile'],
  'admin-app': ['read', 'write', 'admin', 'profile']
};

// 2. Authorization Request validates requested scopes
function authorize(params) {
  const allowed = CLIENT_SCOPES[params.client_id];
  const requested = params.scope?.split(' ') || [];
  
  // Only grant intersection of requested and allowed
  const granted = requested.filter(s => allowed.includes(s));
  
  if (granted.length === 0) {
    // Grant default scopes
    return getDefaultScopes(params.client_id);
  }
  
  return granted.join(' ');
}

// 3. Resource Server enforces scopes
function checkScope(requiredScopes, tokenScopes) {
  return requiredScopes.every(s => tokenScopes.includes(s));
}
\`\`\``,
    [
      'https://datatracker.ietf.org/doc/html/rfc6749#section-3.3',
      'https://cwe.mitre.org/data/definitions/862.html',
    ]
  );
}

/**
 * Implicit Flow Deprecation Warning
 */
export function oauthImplicitFlowDeprecationVuln(): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-006',
    'medium',
    'Implicit Flow Deprecated/Insecure',
    'The OAuth 2.0 Implicit Grant (response_type=token) is deprecated per OAuth 2.0 Security Best Current Practice and removed from OAuth 2.1. It exposes tokens in browser history, logs, and Referer headers. Modern browsers (ITP, ETP) also break Implicit Flow functionality.',
    'Migrate to Authorization Code flow with PKCE (RFC 7636). This provides equivalent security for public clients while eliminating token exposure risks.',
    'N/A',
    'OWASP-AZ-2019',
    {
      deprecatedFlow: 'implicit (response_type=token)',
      replacementFlow: 'authorization_code + PKCE',
      deprecationReferences: [
        'OAuth 2.0 Security BCP (RFC draft)',
        'OAuth 2.1 removes implicit grant'
      ],
    },
    `**Migration Guide: Implicit → Auth Code + PKCE**

\`\`\`javascript
// DEPRECATED - Implicit Flow
// GET /authorize?response_type=token&client_id=...&redirect_uri=...

// RECOMMENDED - Authorization Code + PKCE
// Step 1: Generate PKCE pair
const verifier = crypto.randomBytes(32).toString('base64url');
const challenge = await sha256(verifier);

// Step 2: Authorization request
GET /authorize?
  response_type=code&
  client_id=CLIENT_ID&
  redirect_uri=REDIRECT_URI&
  code_challenge=${challenge}&
  code_challenge_method=S256&
  state=${state}

// Step 3: Token exchange
POST /token
  grant_type=authorization_code&
  code=${code}&
  redirect_uri=REDIRECT_URI&
  code_verifier=${verifier}&
  client_id=CLIENT_ID
\`\`\`

**Benefits of Migration:**
- Tokens don't appear in URLs/browser history
- PKCE prevents code interception
- Works with SameSite cookie restrictions
- Compatible with modern privacy features`,
    [
      'https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-13#section-2.1.2',
      'https://oauth.net/2.1/',
      'https://developer.okta.com/blog/2019/04/17/whats-the-difference-between-oidc-and-oauth2',
    ]
  );
}

/**
 * Missing Token Revocation Endpoint (CWE-799)
 */
export function oauthMissingRevocationVuln(): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-007',
    'low',
    'Token Revocation Endpoint Not Available',
    'The OAuth server does not expose a token revocation endpoint (RFC 7009). Without revocation capability, tokens cannot be invalidated before their natural expiration, forcing users to wait or change passwords to terminate sessions.',
    'Implement RFC 7009 Token Revocation endpoint. Allow clients to revoke both access and refresh tokens. Provide UI for users to view and revoke active sessions.',
    'CWE-799',
    'OWASP-API7-2019',
    {
      missingEndpoint: '/oauth/revoke or /oauth/revoke_token',
      rfcReference: 'RFC 7009 - OAuth 2.0 Token Revocation',
      impact: 'Cannot proactively invalidate compromised tokens',
    },
    `**Token Revocation Implementation:**

\`\`\`javascript
// RFC 7009 Compliant Revocation Endpoint
app.post('/oauth/revoke', (req, res) => {
  const { token, token_type_hint } = req.body;
  
  // Authenticate the client
  const client = authenticateClient(req);
  
  // Revoke the token
  revokeToken(token, client.id);
  
  // Always return 200 per spec (even if token was invalid)
  res.status(200).json({});
});

// Client usage
async function logout(accessToken, refreshToken) {
  await fetch(REVOKE_URL, {
    method: 'POST',
    body: new URLSearchParams({ token: accessToken })
  });
  
  if (refreshToken) {
    await fetch(REVOKE_URL, {
      method: 'POST',
      body: new URLSearchParams({ token: refreshToken })
    });
  }
}
\`\`\``,
    [
      'https://datatracker.ietf.org/doc/html/rfc7009',
      'https://cwe.mitre.org/data/definitions/799.html',
    ]
  );
}

/**
 * Information Disclosure in Discovery Document (CWE-200)
 */
export function oauthDiscoveryInfoDisclosureVuln(disclosedItems: string[]): VulnerabilityFinding {
  return createVulnerability(
    'OAUTH-008',
    'info',
    'Information Disclosure in Discovery Document',
    `The OpenID Connect discovery document (.well-known/openid-configuration) exposes potentially sensitive configuration details: [${disclosedItems.join(', ')}]. While discovery documents are designed to be public, excessive detail can aid reconnaissance.`,
    'Review discovery document contents. Ensure no internal URLs, debug endpoints, or unnecessary metadata are exposed. Consider rate limiting discovery requests.',
    'CWE-200',
    'OWASP-API4-2019',
    {
      disclosedItems: disclosedItems,
      severity: 'informational - discovery docs are meant to be public',
      recommendation: 'Minimize exposed information',
    },
    `**Discovery Document Hardening:**

\`\`\`json
{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/auth",
  "token_endpoint": "https://auth.example.com/token",
  "jwks_uri": "https://auth.example.com/jwks",
  "userinfo_endpoint": "https://auth.example.com/userinfo",
  "supported_scopes": ["openid", "profile", "email"]
}
\`\`\`

**Remove/Protect:**
- Internal service URLs
- Debug/test endpoints
- Version information
- Detailed error messages
- Unsupported/legacy endpoints`,
    []
  );
}

// ============================================================================
// EXPORT ALL VULNERABILITY FACTORIES
// ============================================================================

export const JwtVulnerabilityFactories = {
  noneAlgorithm: jwtNoneAlgorithmVuln,
  weakKey: jwtWeakKeyVuln,
  algorithmConfusion: jwtAlgorithmConfusionVuln,
  noExpiration: jwtNoExpirationVuln,
  excessiveExpiration: jwtExcessiveExpirationVuln,
  expiredToken: jwtExpiredTokenVuln,
  jkuInjection: jkuInjectionVuln,
  x5uInjection: x5uInjectionVuln,
  kidInjection: kidInjectionVuln,
  missingAudience: jwtMissingAudienceVuln,
  missingIssuer: jwtMissingIssuerVuln,
};

export const OAuthVulnerabilityFactories = {
  openRedirect: oauthOpenRedirectVuln,
  missingState: oauthMissingStateVuln,
  missingPkce: oauthMissingPkceVuln,
  refererLeakage: oauthRefererLeakageVuln,
  scopeManipulation: oauthScopeManipulationVuln,
  implicitFlowDeprecation: oauthImplicitFlowDeprecationVuln,
  missingRevocation: oauthMissingRevocationVuln,
  discoveryInfoDisclosure: oauthDiscoveryInfoDisclosureVuln,
};
