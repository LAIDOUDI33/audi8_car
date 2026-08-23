/**
 * TypeScript Type Definitions for JWT/OAuth Security Tester
 * 
 * This module defines all interfaces and types used throughout the service:
 * - JWT token structures (header, payload, decoded)
 * - OAuth configuration and flow types
 * - Vulnerability finding structures
 * - API request/response types
 */

// ============================================================================
// JWT TYPES
// ============================================================================

/**
 * Supported JWT algorithms for signing and verification
 */
export type JwtAlgorithm = 
  | 'none' 
  | 'HS256' | 'HS384' | 'HS512'  // HMAC
  | 'RS256' | 'RS384' | 'RS512'  // RSA
  | 'ES256' | 'ES384' | 'ES512'  // ECDSA
  | 'PS256' | 'PS384' | 'PS512'; // RSA-PSS

/**
 * Algorithm categories for vulnerability detection
 */
export type AlgorithmCategory = 'none' | 'hmac' | 'rsa' | 'ecdsa' | 'rsa-pss';

/**
 * Decoded JWT Header (JOSE Header)
 * @see https://tools.ietf.org/html/rfc7515#section-4.1
 */
export interface JwtHeader {
  /** Token type - should be "JWT" */
  typ?: string;
  /** Content type for nested tokens */
  cty?: string;
  /** Message authentication algorithm */
  alg: string;
  /** JSON Web Key URL for key lookup */
  jku?: string;
  /** JSON Web Key embedded in header */
  jwk?: Record<string, unknown>;
  /** X.509 certificate URL */
  x5u?: string;
  /** X.509 certificate chain */
  x5c?: string[];
  /** X.509 certificate SHA-1 thumbprint */
  x5t?: string;
  /** X.509 certificate SHA-256 thumbprint (x5t#S256 in JWT spec) */
  x5tS256?: string;
  /** Key ID for key selection */
  kid?: string;
  /** Custom header parameters */
  [key: string]: unknown;
}

/**
 * Registered JWT Payload Claims
 * @see https://tools.ietf.org/html/rfc7519#section-4.1
 */
export interface JwtPayload {
  /** Issuer - identifies who issued the token */
  iss?: string;
  /** Subject - identifies the user/entity */
  sub?: string;
  /** Audience - who the token is intended for */
  aud?: string | string[];
  /** Expiration time (Unix timestamp) */
  exp?: number;
  /** Not before time (Unix timestamp) */
  nbf?: number;
  /** Issued at time (Unix timestamp) */
  iat?: number;
  /** Unique token identifier for replay protection */
  jti?: string;
  /** Custom claims */
  [key: string]: unknown;
}

/**
 * Fully decoded JWT token with all components
 */
export interface DecodedJwt {
  /** Raw token string */
  raw: string;
  /** Encoded header part */
  encodedHeader: string;
  /** Encoded payload part */
  encodedPayload: string;
  /** Signature part (Base64URL) */
  signature: string;
  /** Decoded header object */
  header: JwtHeader;
  /** Decoded payload object */
  payload: JwtPayload;
  /** Detected algorithm category */
  algorithmCategory: AlgorithmCategory;
  /** Whether the token structure is valid */
  validStructure: boolean;
}

/**
 * JWT vulnerability scan result
 */
export interface JwtScanResult {
  /** The original token that was scanned */
  token: string;
  /** Decoded token information */
  decoded: DecodedJwt;
  /** List of vulnerabilities found */
  vulnerabilities: VulnerabilityFinding[];
  /** Overall security score (0-100, higher is better) */
  securityScore: number;
  /** Security assessment summary */
  assessment: 'secure' | 'low-risk' | 'medium-risk' | 'high-risk' | 'critical';
  /** Recommendations for improvement */
  recommendations: string[];
}

/**
 * Options for generating/forging JWT tokens
 */
export interface JwtGenerateOptions {
  /** Algorithm to use for signing */
  algorithm: JwtAlgorithm;
  /** Secret key (for HMAC) or PEM-formatted private key (for RSA/ECDSA) */
  secret?: string;
  /** Claims to include in payload */
  payload: Partial<JwtPayload> & Record<string, unknown>;
  /** Additional header parameters */
  headerOverrides?: Partial<JwtHeader>;
  /** Expiration time in seconds from now (0 = no expiration) */
  expiresIn?: number;
  /** Vulnerability to intentionally inject */
  injectVulnerability?: VulnerabilityType;
}

/**
 * Types of vulnerabilities that can be injected into generated tokens
 */
export type VulnerabilityType =
  | 'none-algorithm'
  | 'weak-secret'
  | 'algorithm-confusion'
  | 'no-expiration'
  | 'excessive-expiration'
  | 'jku-injection'
  | 'x5u-injection'
  | 'kid-injection'
  | 'jwk-injection';

/**
 * Result of JWT generation
 */
export interface JwtGenerateResult {
  /** Generated token */
  token: string;
  /** Decoded representation of generated token */
  decoded: DecodedJwt;
  /** Vulnerability that was injected (if any) */
  injectedVulnerability?: VulnerabilityType;
  /** Warning about the generated token */
  warnings: string[];
}

/**
 * Options for cracking JWT tokens
 */
export interface JwtCrackOptions {
  /** Token to crack */
  token: string;
  /** Custom wordlist to use (optional, uses built-in if not provided) */
  customWordlist?: string[];
  /** Maximum attempts before giving up */
  maxAttempts?: number;
  /** Timeout in milliseconds */
  timeoutMs?: number;
}

/**
 * Result of JWT cracking attempt
 */
export interface JwtCrackResult {
  /** Whether the secret was found */
  cracked: boolean;
  /** Found secret (if successful) */
  secret?: string;
  /** Number of attempts made */
  attempts: number;
  /** Time spent cracking */
  elapsedMs: number;
  /** Wordlist used */
  wordlistUsed: string;
  /** Forged token with found secret (if cracked) */
  forgedToken?: string;
}

// ============================================================================
// OAUTH TYPES
// ============================================================================

/**
 * OAuth/OpenID Connect discovery document
 * @see https://openid.net/specs/openid-connect-discovery-1_0.html
 */
export interface OAuthDiscoveryDocument {
  /** Issuer identifier */
  issuer: string;
  /** Authorization endpoint */
  authorization_endpoint?: string;
  /** Token endpoint */
  token_endpoint?: string;
  /** UserInfo endpoint */
  userinfo_endpoint?: string;
  /** JWKS URI for public keys */
  jwks_uri?: string;
  /** Registration endpoint */
  registration_endpoint?: string;
  /** Supported scopes */
  scopes_supported?: string[];
  /* Response types supported */
  response_types_supported?: string[];
  /** Response modes supported */
  response_modes_supported?: string[];
  /** Grant types supported */
  grant_types_supported?: string[];
  /** Token endpoint auth methods */
  token_endpoint_auth_methods_supported?: string[];
  /** PKCE code challenge methods supported */
  code_challenge_methods_supported?: string[];
  /** Introspection endpoint */
  introspection_endpoint?: string;
  /** Revocation endpoint */
  revocation_endpoint?: string;
  /** End session endpoint */
  end_session_endpoint?: string;
  /** Check session iframe */
  check_session_iframe?: string;
  /** Front-channel logout URI */
  frontchannel_logout_uri?: string;
  /** Back-channel logout URI */
  backchannel_logout_uri?: string;
  /** Supported claims */
  claims_supported?: string[];
  /** Custom properties */
  [key: string]: unknown;
}

/**
 * OAuth misconfiguration scan options
 */
export interface OAuthScanOptions {
  /** Base URL of the OAuth server */
  baseUrl: string;
  /** Client ID to use for testing */
  clientId?: string;
  /** Redirect URI to test against */
  redirectUri?: string;
  /** Custom scopes to test */
  scopes?: string[];
  /** Whether to perform active testing (make actual requests) */
  activeTesting?: boolean;
  /** Timeout for HTTP requests (ms) */
  requestTimeoutMs?: number;
}

/**
 * OAuth flow test options
 */
export interface OAuthFlowTestOptions {
  /** Authorization server base URL */
  authorizationServer: string;
  /** Client identifier */
  clientId: string;
  /** Client secret (for confidential clients) */
  clientSecret?: string;
  /** Redirect URI registered for this client */
  redirectUri: string;
  /** Scope(s) requested */
  scope?: string;
  /** Flow type to test */
  flowType: 'authorization-code' | 'client-credentials' | 'implicit' | 'device-code';
  /** PKCE settings */
  pkce?: {
    enabled: boolean;
    method: 'S256' | 'plain';
    codeVerifier?: string;
    codeChallenge?: string;
  };
  /** State parameter value */
  state?: string;
  /** Additional parameters */
  extraParams?: Record<string, string>;
}

/**
 * OAuth flow test result
 */
export interface OAuthFlowTestResult {
  /** Flow type tested */
  flowType: string;
  /** Test status */
  status: 'success' | 'failed' | 'error' | 'skipped';
  /** Authorization URL constructed (for user-facing flows) */
  authorizationUrl?: string;
  /** Token response received */
  tokenResponse?: {
    access_token?: string;
    token_type?: string;
    expires_in?: number;
    refresh_token?: string;
    id_token?: string;
    scope?: string;
  };
  /** Issues discovered during flow execution */
  issues: VulnerabilityFinding[];
  /** Step-by-step execution log */
  steps: FlowExecutionStep[];
  /** Timing information */
  timing: {
    totalMs: number;
    steps: { name: string; durationMs: number }[];
  };
}

/**
 * Single step in OAuth flow execution
 */
export interface FlowExecutionStep {
  /** Step name/description */
  name: string;
  /** Step status */
  status: 'pending' | 'running' | 'success' | 'failed' | 'skipped';
  /** Request made (if applicable) */
  request?: {
    url: string;
    method: string;
    headers?: Record<string, string>;
    body?: string;
  };
  /** Response received (if applicable) */
  response?: {
    status: number;
    headers?: Record<string, string>;
    body?: string;
  };
  /** Error message if failed */
  error?: string;
  /** Timestamp */
  timestamp: string;
}

/**
 * Token introspection options
 */
export interface IntrospectOptions {
  /** Token to introspect */
  token: string;
  /** Introspection endpoint URL */
  introspectionEndpoint: string;
  /** Client ID for authentication */
  clientId: string;
  /** Client secret for authentication */
  clientSecret?: string;
  /** Token type hint */
  tokenTypeHint?: 'access_token' | 'refresh_token' | 'id_token';
}

/**
 * Token introspection result per RFC 7662
 */
export interface IntrospectResult {
  /** Whether the token is active */
  active: boolean;
  /** Scope(s) granted */
  scope?: string;
  /** Client ID token was issued to */
  client_id?: string;
  /** User/subject ID */
  sub?: string;
  /** User's username */
  username?: string;
  /** Token issuer */
  iss?: string;
  /** Token audience */
  aud?: string | string[];
  /** Expiration time */
  exp?: number;
  /** Issue time */
  iat?: number;
  /** Not valid before */
  nbf?: number;
  /** Issue time as string */
  iat_string?: string;
  /** Expiration time as string */
  exp_string?: string;
  /** Token type */
  token_type?: string;
  /** Additional claims */
  [key: string]: unknown;
}

/**
 * OAuth security scan result
 */
export interface OAuthScanResult {
  /** Server URL that was scanned */
  serverUrl: string;
  /** Discovery document (if found) */
  discoveryDocument?: OAuthDiscoveryDocument;
  /** List of vulnerabilities/misconfigurations found */
  findings: VulnerabilityFinding[];
  /** Overall security score (0-100) */
  securityScore: number;
  /** Tested endpoints and their status */
  endpointsTested: EndpointTestResult[];
  /** Recommendations */
  recommendations: string[];
}

/**
 * Single endpoint test result
 */
export interface EndpointTestResult {
  /** Endpoint URL */
  url: string;
  /** Endpoint purpose */
  purpose: string;
  /** HTTP status code received */
  statusCode?: number;
  /** Whether the endpoint exists/is accessible */
  exists: boolean;
  /** Security issues found */
  issues: string[];
  /** Response time in ms */
  responseTimeMs?: number;
}

// ============================================================================
// VULNERABILITY TYPES
// ============================================================================

/**
 * Severity levels for vulnerability classification
 */
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * Standardized vulnerability finding format
 */
export interface VulnerabilityFinding {
  /** Unique vulnerability identifier */
  vulnerabilityId: string;
  /** Severity level */
  severity: SeverityLevel;
  /** Short title */
  title: string;
  /** Detailed description */
  description: string;
  /** Recommendation for remediation */
  recommendation: string;
  /** CWE identifier */
  cwe: string;
  /** OWASP category reference */
  owasp: string;
  /** Evidence collected during testing */
  evidence: Record<string, unknown>;
  /** Detailed remediation steps */
  remediation: string;
  /** References for more information */
  references: string[];
}

// ============================================================================
// WORDLIST TYPES
// ============================================================================

/**
 * Wordlist response
 */
export interface WordlistResponse {
  /** Number of words in wordlist */
  count: number;
  /** Wordlist source description */
  source: string;
  /** Preview of first N words (full list not returned for security) */
  preview: string[];
  /** Categories covered by wordlist */
  categories: string[];
}

// ============================================================================
// HEALTH CHECK TYPES
// ============================================================================

/**
 * Health check response
 */
export interface HealthCheckResponse {
  /** Service status */
  status: 'healthy' | 'degraded' | 'unhealthy';
  /** Service version */
  version: string;
  /** Service uptime in seconds */
  uptimeSeconds: number;
  /** Current timestamp */
  timestamp: string;
  /** Available endpoints */
  endpoints: string[];
  /** Features status */
  features: {
    jwtDecoder: boolean;
    jwtScanner: boolean;
    jwtGenerator: boolean;
    jwtCracker: boolean;
    oauthDiscovery: boolean;
    oauthScanner: boolean;
    oauthFlowTester: boolean;
    tokenIntrospection: boolean;
  };
}
