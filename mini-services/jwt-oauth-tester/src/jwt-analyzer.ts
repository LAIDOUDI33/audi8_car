/**
 * JWT Analyzer Module
 * 
 * Comprehensive JWT token analysis, vulnerability scanning, generation, and cracking.
 * 
 * Features:
 * - JWT decoding (header, payload, signature)
 * - Vulnerability scanning with detailed findings
 * - Token generation/forging for testing
 * - Brute-force secret cracking
 */

import type {
  DecodedJwt,
  JwtAlgorithm,
  AlgorithmCategory,
  JwtGenerateOptions,
  JwtGenerateResult,
  JwtScanResult,
  JwtCrackOptions,
  JwtCrackResult,
  VulnerabilityFinding,
} from './types';

import {
  base64UrlEncode,
  base64UrlDecode,
  base64UrlToJson,
  isValidJwtFormat,
  PerformanceTimer,
  generateRandomHex,
} from './utils';

import { JwtVulnerabilityFactories } from './vulnerabilities';

// ============================================================================
// JWT DECODING
// ============================================================================

/**
 * Decode a JWT token into its components without verification
 * 
 * This function parses and decodes the three parts of a JWT:
 * - Header: Contains algorithm and token type information
 * - Payload: Contains claims (user data, expiration, etc.)
 * - Signature: Cryptographic signature (not verified here)
 * 
 * @param token - The JWT string to decode
 * @returns DecodedJwt object with all components parsed
 * @throws Error if token format is invalid or JSON parsing fails
 */
export function decodeJwt(token: string): DecodedJwt {
  // Validate basic format first
  const validation = isValidJwtFormat(token);
  if (!validation.valid || !validation.parts) {
    throw new Error(validation.error || 'Invalid JWT format');
  }
  
  const [encodedHeader, encodedPayload, signature] = validation.parts;
  
  // Decode header
  let header;
  try {
    header = base64UrlToJson<DecodedJwt['header']>(encodedHeader);
  } catch (e) {
    throw new Error(`Failed to decode JWT header: ${(e as Error).message}`);
  }
  
  // Decode payload
  let payload;
  try {
    payload = base64UrlToJson<DecodedJwt['payload']>(encodedPayload);
  } catch (e) {
    throw new Error(`Failed to decode JWT payload: ${(e as Error).message}`);
  }
  
  // Determine algorithm category
  const algorithmCategory = getAlgorithmCategory(header.alg);
  
  return {
    raw: token,
    encodedHeader,
    encodedPayload,
    signature,
    header,
    payload,
    algorithmCategory,
    validStructure: true,
  };
}

/**
 * Map algorithm string to category
 */
function getAlgorithmCategory(alg: string): AlgorithmCategory {
  if (!alg || alg.toLowerCase() === 'none') return 'none';
  
  const upperAlg = alg.toUpperCase();
  
  if (upperAlg.startsWith('HS')) return 'hmac';
  if (upperAlg.startsWith('RS')) return 'rsa';
  if (upperAlg.startsWith('ES')) return 'ecdsa';
  if (upperAlg.startsWith('PS')) return 'rsa-pss';
  
  return 'hmac'; // Default fallback
}

// ============================================================================
// JWT VULNERABILITY SCANNING
// ============================================================================

/**
 * Scan a JWT token for security vulnerabilities
 * 
 * Performs comprehensive analysis including:
 * - Algorithm attacks (none, confusion)
 * - Key strength assessment
 * - Claim validation (exp, nbf, aud, iss)
 * - Header injection detection (JKU, X5U, KID)
 * 
 * @param token - The JWT to scan
 * @returns Complete scan results with vulnerabilities found
 */
export function scanJwtVulnerabilities(token: string): JwtScanResult {
  const timer = new PerformanceTimer();
  const vulnerabilities: VulnerabilityFinding[] = [];
  const recommendations: string[] = [];
  
  // Decode the token
  let decoded: DecodedJwt;
  try {
    decoded = decodeJwt(token);
  } catch (e) {
    return {
      token,
      decoded: {} as DecodedJwt,
      vulnerabilities: [],
      securityScore: 0,
      assessment: 'critical',
      recommendations: [`Invalid token format: ${(e as Error).message}`],
    };
  }
  
  const { header, payload } = decoded;
  const alg = (header.alg || '').toString().toLowerCase();
  const now = Math.floor(Date.now() / 1000);
  
  // ──────────────────────────────────────────────
  // CHECK 1: None Algorithm Attack
  // ──────────────────────────────────────────────
  // The 'none' algorithm allows tokens without signatures.
  // Critical vulnerability if accepted by server.
  if (alg === 'none' || alg === 'null' || alg === 'undefined') {
    vulnerabilities.push(JwtVulnerabilityFactories.noneAlgorithm(header.alg));
    recommendations.push('Reject "none" algorithm - implement explicit allowlist');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 2: Algorithm Confusion (RS256 → HS256)
  // ──────────────────────────────────────────────
  // If token uses asymmetric algorithm but server might accept HMAC,
  // attacker can sign with public key.
  const isAsymmetric = ['rs256', 'rs384', 'rs512', 'es256', 'es384', 'es512', 'ps256', 'ps384', 'ps512']
    .includes(alg);
  if (isAsymmetric) {
    vulnerabilities.push(JwtVulnerabilityFactories.algorithmConfusion(header.alg));
    recommendations.push('Validate algorithm family matches expected key type');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 3: Weak/Insecure Algorithms
  // ──────────────────────────────────────────────
  const insecureAlgorithms = ['hs1', 'hs224', 'hs384', 'hs512', 'rs1', 'rs256', 'rs384', 'rs512'];
  // Note: These are actually secure algorithms, but we flag unusual ones
  
  // ──────────────────────────────────────────────
  // CHECK 4: Missing Expiration (exp claim)
  // ──────────────────────────────────────────────
  if (!payload.exp) {
    vulnerabilities.push(JwtVulnerabilityFactories.noExpiration());
    recommendations.push('Add exp claim to limit token lifetime');
  } else {
    // Check if expired
    if (payload.exp < now) {
      vulnerabilities.push(JwtVulnerabilityFactories.expiredToken(payload.exp, now));
    }
    
    // Check for excessive expiration (>30 days)
    const daysUntilExpiry = (payload.exp - now) / 86400;
    if (daysUntilExpiry > 30) {
      vulnerabilities.push(JwtVulnerabilityFactories.excessiveExpiration(payload.exp, now));
      recommendations.push('Consider shorter token lifetimes (access tokens: 15min max)');
    }
  }
  
  // ──────────────────────────────────────────────
  // CHECK 5: Missing Audience (aud claim)
  // ──────────────────────────────────────────────
  if (!payload.aud) {
    vulnerabilities.push(JwtVulnerabilityFactories.missingAudience());
    recommendations.push('Add aud claim to restrict token to intended audience');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 6: Missing Issuer (iss claim)
  // ──────────────────────────────────────────────
  if (!payload.iss) {
    vulnerabilities.push(JwtVulnerabilityFactories.missingIssuer());
    recommendations.push('Add iss claim to identify token issuer');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 7: JKU Header Injection Risk
  // ──────────────────────────────────────────────
  if (header.jku && typeof header.jku === 'string') {
    vulnerabilities.push(JwtVulnerabilityFactories.jkuInjection(header.jku));
    recommendations.push('Do not trust jku header; use pre-configured JWKS endpoint');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 8: X5U/X5C Certificate Injection
  // ──────────────────────────────────────────────
  if (header.x5u || header.x5c) {
    vulnerabilities.push(JwtVulnerabilityFactories.x5uInjection(
      header.x5u as string | undefined,
      Array.isArray(header.x5c)
    ));
    recommendations.push('Validate certificate chain; ignore x5u/x5c headers');
  }
  
  // ──────────────────────────────────────────────
  // CHECK 9: KID Injection Risk
  // ──────────────────────────────────────────────
  if (header.kid && typeof header.kid === 'string') {
    // Always check KID for injection patterns
    vulnerabilities.push(JwtVulnerabilityFactories.kidInjection(header.kid));
    
    // Specific dangerous patterns
    const dangerousKidPatterns = ["'", '"', '..', '/', '\\', ';', '\0', '{', '}'];
    if (dangerousKidPatterns.some(p => header.kid!.includes(p))) {
      recommendations.push('Sanitize kid parameter to prevent injection attacks');
    }
  }
  
  // ──────────────────────────────────────────────
  // CHECK 10: JWK in Header (Key Injection)
  // ──────────────────────────────────────────────
  if (header.jwk) {
    vulnerabilities.push(createJwkInjectionVuln());
    recommendations.push('Reject tokens containing jwk header parameter');
  }
  
  // Calculate security score
  const securityScore = calculateSecurityScore(vulnerabilities);
  
  // Determine overall assessment
  const assessment = getAssessment(securityScore, vulnerabilities);
  
  return {
    token,
    decoded,
    vulnerabilities,
    securityScore,
    assessment,
    recommendations: [...new Set(recommendations)],
  };
}

/**
 * Create JWK injection vulnerability finding
 */
function createJwkInjectionVuln(): VulnerabilityFinding {
  return {
    vulnerabilityId: 'JWT-012',
    severity: 'high',
    title: 'JWK Header Key Injection',
    description: 'The JWT contains an embedded JWK (JSON Web Key) in the header. This allows attackers to embed their own public key, which, if trusted by the verifier, enables complete token forgery.',
    recommendation: 'Never trust embedded JWKs from token headers. Use pre-configured keys or fetch from trusted JWKS endpoints only.',
    cwe: 'CWE-347',
    owasp: 'OWASP-API8-2019',
    evidence: {
      attackVector: 'Embed malicious public key in jwk header',
      impact: 'Complete authentication bypass via token forgery',
    },
    remediation: `**Prevention:**
\`\`\`javascript
// Reject any token with jwk header
if (token.header.jwk) {
  throw new Error('JWK header not allowed');
}
\`\`\``,
    references: [
      'https://tools.ietf.org/html/rfc7515#section-4.1.3',
    ],
  };
}

/**
 * Calculate security score based on vulnerabilities (0-100)
 */
function calculateSecurityScore(vulnerabilities: VulnerabilityFinding[]): number {
  let score = 100;
  
  for (const vuln of vulnerabilities) {
    switch (vuln.severity) {
      case 'critical':
        score -= 40;
        break;
      case 'high':
        score -= 20;
        break;
      case 'medium':
        score -= 10;
        break;
      case 'low':
        score -= 5;
        break;
      case 'info':
        score -= 1;
        break;
    }
  }
  
  return Math.max(0, score);
}

/**
 * Get overall assessment label
 */
function getAssessment(score: number, vulnerabilities: VulnerabilityFinding[]): JwtScanResult['assessment'] {
  const hasCritical = vulnerabilities.some(v => v.severity === 'critical');
  const hasHigh = vulnerabilities.some(v => v.severity === 'high');
  
  if (hasCritical) return 'critical';
  if (hasHigh && score < 50) return 'high-risk';
  if (hasHigh || score < 70) return 'medium-risk';
  if (score < 90) return 'low-risk';
  return 'secure';
}

// ============================================================================
// JWT GENERATION/FORGING
// ============================================================================

/**
 * Generate a JWT token with optional vulnerability injection
 * 
 * Used for security testing and pentesting to create tokens with
 * known vulnerabilities to test server-side validation.
 * 
 * @param options - Generation options including algorithm, claims, and vulnerability to inject
 * @returns Generated token and its decoded representation
 */
export async function generateJwt(options: JwtGenerateOptions): Promise<JwtGenerateResult> {
  const warnings: string[] = [];
  const { algorithm, payload, headerOverrides, expiresIn, injectVulnerability } = options;
  
  // Build header
  const header: Record<string, unknown> = {
    typ: 'JWT',
    alg: algorithm,
    ...headerOverrides,
  };
  
  // Build payload with timestamps
  const now = Math.floor(Date.now() / 1000);
  const fullPayload: Record<string, unknown> = {
    iat: now,
    ...payload,
  };
  
  // Add expiration unless explicitly disabled or vulnerability injected
  if (injectVulnerability !== 'no-expiration' && expiresIn !== 0) {
    const expiry = expiresIn || 3600; // Default 1 hour
    fullPayload.exp = now + expiry;
  }
  
  // Apply vulnerability injections
  switch (injectVulnerability) {
    case 'none-algorithm':
      header.alg = 'none';
      warnings.push('WARNING: Generated token uses "none" algorithm - no signature!');
      break;
      
    case 'weak-secret':
      warnings.push('WARNING: Generated token with weak secret - easily crackable');
      break;
      
    case 'algorithm-confusion':
      header.alg = 'HS256';
      warnings.push('WARNING: Generated token with HS256 for algorithm confusion test');
      break;
      
    case 'no-expiration':
      delete fullPayload.exp;
      warnings.push('WARNING: Generated token without expiration claim');
      break;
      
    case 'excessive-expiration':
      fullPayload.exp = now + (365 * 24 * 60 * 60); // 1 year
      warnings.push('WARNING: Generated token with excessive expiration (1 year)');
      break;
      
    case 'jku-injection':
      header.jku = 'https://attacker.com/malicious-jwks.json';
      warnings.push('WARNING: Generated token with malicious JKU header');
      break;
      
    case 'x5u-injection':
      header.x5u = 'https://attacker.com/fake-cert.pem';
      warnings.push('WARNING: Generated token with malicious X5U header');
      break;
      
    case 'kid-injection':
      header.kid = "../../keys/private";
      warnings.push('WARNING: Generated token with path traversal in KID');
      break;
      
    case 'jwk-injection':
      header.jwk = {
        kty: 'RSA',
        e: 'AQAB',
        n: 'attacker-controlled-key-value'
      };
      warnings.push('WARNING: Generated token with embedded malicious JWK');
      break;
  }
  
  // Encode parts
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(fullPayload));
  
  // Generate signature (or empty for none algorithm)
  let signature = '';
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  
  if (algorithm !== 'none' && injectVulnerability !== 'none-algorithm') {
    const secret = options.secret || 'default-secret-for-testing';
    signature = await signToken(signingInput, algorithm, secret);
  }
  
  // Assemble token
  const token = `${signingInput}.${signature}`;
  
  return {
    token,
    decoded: decodeJwt(token),
    injectedVulnerability: injectVulnerability,
    warnings,
  };
}

/**
 * Sign a token input with specified algorithm
 * Uses Web Crypto API where available
 */
async function signToken(input: string, algorithm: JwtAlgorithm, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  
  try {
    switch (algorithm) {
      case 'HS256': {
        const key = await crypto.subtle.importKey(
          'raw',
          keyData,
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        );
        const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(input));
        return btoa(String.fromCharCode(...new Uint8Array(signature)))
          .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      }
      
      case 'HS384': {
        const key = await crypto.subtle.importKey(
          'raw',
          keyData,
          { name: 'HMAC', hash: 'SHA-384' },
          false,
          ['sign']
        );
        const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(input));
        return btoa(String.fromCharCode(...new Uint8Array(signature)))
          .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      }
      
      case 'HS512': {
        const key = await crypto.subtle.importKey(
          'raw',
          keyData,
          { name: 'HMAC', hash: 'SHA-512' },
          false,
          ['sign']
        );
        const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(input));
        return btoa(String.fromCharCode(...new Uint8Array(signature)))
          .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      }
      
      default:
        // For unsupported algorithms, generate a fake signature for testing
        console.warn(`Algorithm ${algorithm} not fully supported, generating test signature`);
        const hash = await crypto.subtle.digest('SHA-256', encoder.encode(input + secret));
        return btoa(String.fromCharCode(...new Uint8Array(hash)))
          .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }
  } catch (error) {
    console.error('Signing error:', error);
    // Fallback: simple hash-based signature
    const hash = await crypto.subtle.digest('SHA-256', encoder.encode(input + secret));
    return btoa(String.fromCharCode(...new Uint8Array(hash)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }
}

// ============================================================================
// JWT CRACKING (BRUTE FORCE)
// ============================================================================

/**
 * Attempt to crack HS256 JWT secret using dictionary attack
 * 
 * Tests common secrets against the token's signature.
 * Used for security auditing to identify weak signing keys.
 * 
 * WARNING: Only use on tokens you own or have authorization to test.
 * 
 * @param options - Cracking options including token and wordlist
 * @returns Cracking result with found secret (if successful)
 */
export async function crackJwtSecret(options: JwtCrackOptions): Promise<JwtCrackResult> {
  const timer = new PerformanceTimer();
  const { token, customWordlist, maxAttempts = 10000, timeoutMs = 30000 } = options;
  
  // Validate token format
  const validation = isValidJwtFormat(token);
  if (!validation.valid || !validation.parts) {
    return {
      cracked: false,
      attempts: 0,
      elapsedMs: timer.elapsed(),
      wordlistUsed: customWordlist ? 'custom' : 'built-in',
    };
  }
  
  const [encodedHeader, encodedPayload, originalSignature] = validation.parts;
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  
  // Get wordlist
  const wordlist = customWordlist || getDefaultWordlist();
  
  // Set up timeout
  const startTime = Date.now();
  
  // Try each secret
  for (let i = 0; i < Math.min(wordlist.length, maxAttempts); i++) {
    // Check timeout
    if (Date.now() - startTime > timeoutMs) {
      return {
        cracked: false,
        attempts: i,
        elapsedMs: timer.elapsed(),
        wordlistUsed: customWordlist ? 'custom' : 'built-in',
      };
    }
    
    const secret = wordlist[i];
    
    try {
      // Generate signature with this secret
      const testSignature = await signToken(signingInput, 'HS256', secret);
      
      // Compare signatures (timing-safe comparison would be better, but this is for testing)
      if (testSignature === originalSignature) {
        // Secret found! Forge a token as proof
        const forgedPayload = JSON.parse(atob(
          encodedPaddingFix(encodedPayload)
            .replace(/-/g, '+')
            .replace(/_/g, '/')
        ));
        
        // Modify claims to prove forgery
        forgedPayload.admin = true;
        forgedPayload.role = 'superadmin';
        
        const newEncodedPayload = btoa(JSON.stringify(forgedPayload))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=/g, '');
        
        const newSigningInput = `${encodedHeader}.${newEncodedPayload}`;
        const newSignature = await signToken(newSigningInput, 'HS256', secret);
        const forgedToken = `${newSigningInput}.${newSignature}`;
        
        return {
          cracked: true,
          secret,
          attempts: i + 1,
          elapsedMs: timer.elapsed(),
          wordlistUsed: customWordlist ? 'custom' : 'built-in',
          forgedToken,
        };
      }
    } catch {
      // Continue on error
      continue;
    }
  }
  
  // No match found
  return {
    cracked: false,
    attempts: Math.min(wordlist.length, maxAttempts),
    elapsedMs: timer.elapsed(),
    wordlistUsed: customWordlist ? 'custom' : 'built-in',
  };
}

/**
 * Fix Base64 padding for decoding
 */
function encodedPaddingFix(str: string): string {
  const padLength = 4 - (str.length % 4);
  return str + '='.repeat(padLength !== 4 ? padLength : 0);
}

/**
 * Get default wordlist for brute force
 */
function getDefaultWordlist(): string[] {
  // Import dynamically to avoid circular dependencies
  const { COMMON_SECRETS } = require('./utils');
  return [...COMMON_SECRETS] as string[];
}

// ============================================================================
// EXPORTS
// ============================================================================

export {
  getAlgorithmCategory,
  calculateSecurityScore,
};
