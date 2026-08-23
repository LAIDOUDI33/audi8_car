/**
 * OAuth Security Scanner Module
 * 
 * Comprehensive OAuth 2.0 / OpenID Connect security testing including:
 * - Endpoint discovery (OpenID Connect Discovery)
 * - Misconfiguration scanning
 * - Flow testing (Authorization Code, Client Credentials, Implicit, Device Code)
 * - Token introspection (RFC 7662)
 */

import type {
  OAuthDiscoveryDocument,
  OAuthScanOptions,
  OAuthScanResult,
  OAuthFlowTestOptions,
  OAuthFlowTestResult,
  FlowExecutionStep,
  IntrospectOptions,
  IntrospectResult,
  EndpointTestResult,
  VulnerabilityFinding,
} from './types';

import {
  PerformanceTimer,
  isValidUrl,
  detectOpenRedirect,
  generateRandomHex,
} from './utils';

import { OAuthVulnerabilityFactories } from './vulnerabilities';

// ============================================================================
// OAUTH DISCOVERY
// ============================================================================

/**
 * Discover OAuth/OpenID Connect configuration from well-known endpoint
 * 
 * Implements OpenID Connect Discovery 1.0:
 * https://openid.net/specs/openid-connect-discovery-1_0.html
 * 
 * @param baseUrl - Base URL of the authorization server
 * @returns Discovery document with all endpoints and configuration
 */
export async function discoverOAuthConfig(baseUrl: string): Promise<{
  success: boolean;
  document?: OAuthDiscoveryDocument;
  error?: string;
  testedEndpoints: EndpointTestResult[];
}> {
  const timer = new PerformanceTimer();
  const testedEndpoints: EndpointTestResult[] = [];
  
  // Normalize base URL
  let normalizedUrl = baseUrl.trim();
  if (!normalizedUrl.endsWith('/')) {
    normalizedUrl += '/';
  }
  
  // Try multiple discovery paths in order of preference
  const discoveryPaths = [
    '.well-known/openid-configuration',
    '.well-known/oauth-authorization-server',
    '.well-known/webfinger',
  ];
  
  for (const path of discoveryPaths) {
    const discoveryUrl = `${normalizedUrl}${path}`;
    
    try {
      const result = await testEndpoint(discoveryUrl, 'OAuth Discovery');
      testedEndpoints.push(result);
      
      if (result.exists && result.statusCode === 200) {
        // Parse discovery document
        const response = await fetchWithTimeout(discoveryUrl, 10000);
        const document = await response.json() as OAuthDiscoveryDocument;
        
        return {
          success: true,
          document,
          testedEndpoints,
        };
      }
    } catch (error) {
      // Continue to next path
      console.log(`Discovery at ${path} failed: ${(error as Error).message}`);
    }
  }
  
  // If no discovery document found, try common endpoint patterns
  await testCommonEndpoints(normalizedUrl, testedEndpoints);
  
  return {
    success: false,
    error: 'No discovery document found',
    testedEndpoints,
  };
}

/**
 * Test common OAuth endpoints when discovery fails
 */
async function testCommonEndpoints(baseUrl: string, results: EndpointTestResult[]): Promise<void> {
  const commonEndpoints = [
    { path: 'authorize', purpose: 'Authorization Endpoint' },
    { path: 'auth', purpose: 'Authorization Endpoint' },
    { path: 'oauth/authorize', purpose: 'Authorization Endpoint' },
    { path: 'oauth2/authorize', purpose: 'Authorization Endpoint' },
    { path: 'token', purpose: 'Token Endpoint' },
    { path: 'oauth/token', purpose: 'Token Endpoint' },
    { path: 'oauth2/token', purpose: 'Token Endpoint' },
    { path: 'userinfo', purpose: 'UserInfo Endpoint' },
    { path: 'oauth/userinfo', purpose: 'UserInfo Endpoint' },
    { path: '.well-known/jwks.json', purpose: 'JWKS Endpoint' },
    { path: 'jwks', purpose: 'JWKS Endpoint' },
    { path: 'introspect', purpose: 'Introspection Endpoint' },
    { path: 'oauth/introspect', purpose: 'Introspection Endpoint' },
    { path: 'revoke', purpose: 'Revocation Endpoint' },
    { path: 'oauth/revoke', purpose: 'Revocation Endpoint' },
    { path: 'register', purpose: 'Dynamic Registration' },
    { path: 'oauth/register', purpose: 'Dynamic Registration' },
  ];
  
  for (const endpoint of commonEndpoints) {
    const url = `${baseUrl}${endpoint.path}`;
    try {
      const result = await testEndpoint(url, endpoint.purpose);
      results.push(result);
    } catch {
      // Skip failed endpoints
    }
  }
}

/**
 * Test if an endpoint exists and is accessible
 */
async function testEndpoint(
  url: string,
  purpose: string
): Promise<EndpointTestResult> {
  const startTime = Date.now();
  
  try {
    const response = await fetchWithTimeout(url, 5000, { method: 'GET' });
    
    return {
      url,
      purpose,
      statusCode: response.status,
      exists: response.status !== 404 && response.status < 500,
      issues: [],
      responseTimeMs: Date.now() - startTime,
    };
  } catch (error) {
    return {
      url,
      purpose,
      statusCode: undefined,
      exists: false,
      issues: [(error as Error).message],
      responseTimeMs: Date.now() - startTime,
    };
  }
}

// ============================================================================
// OAUTH SECURITY SCANNING
// ============================================================================

/**
 * Perform comprehensive OAuth security scan
 * 
 * Tests for common misconfigurations including:
 * - Open redirect vulnerabilities
 * - Missing CSRF protection (state parameter)
 * - PKCE enforcement
 * - Scope manipulation
 * - Implicit flow deprecation
 * 
 * @param options - Scan options including server URL and client info
 * @returns Complete scan results with findings
 */
export async function scanOAuthSecurity(options: OAuthScanOptions): Promise<OAuthScanResult> {
  const timer = new PerformanceTimer();
  const findings: VulnerabilityFinding[] = [];
  const recommendations: string[] = [];
  const endpointsTested: EndpointTestResult[] = [];
  
  const { baseUrl, clientId, redirectUri, activeTesting = false, requestTimeoutMs = 10000 } = options;
  
  // Step 1: Discovery
  let discoveryDocument;
  try {
    const discovery = await discoverOAuthConfig(baseUrl);
    discoveryDocument = discovery.document;
    endpointsTested.push(...discovery.testedEndpoints);
    
    if (discovery.success && discoveryDocument) {
      // Analyze discovery document for information disclosure
      analyzeDiscoveryDocument(discoveryDocument, findings);
    }
  } catch (e) {
    console.error('Discovery failed:', e);
  }
  
  // Step 2: Test Authorization Endpoint (if discovered or guessed)
  const authEndpoint = discoveryDocument?.authorization_endpoint || 
                       `${baseUrl.replace(/\/$/, '')}/authorize`;
  
  if (activeTesting && clientId) {
    // ──────────────────────────────────────────
    // TEST 1: Open Redirect via redirect_uri
    // ──────────────────────────────────────────
    await testOpenRedirect(authEndpoint, clientId, redirectUri || '', findings);
    
    // ──────────────────────────────────────────
    // TEST 2: State Parameter Enforcement
    // ──────────────────────────────────────────
    await testStateParameterEnforcement(authEndpoint, clientId, findings);
    
    // ──────────────────────────────────────────
    // TEST 3: PKCE Enforcement
    // ──────────────────────────────────────────
    await testPkceEnforcement(authEndpoint, clientId, findings);
    
    // ──────────────────────────────────────────
    // TEST 4: Scope Manipulation
    // ──────────────────────────────────────────
    await testScopeManipulation(authEndpoint, clientId, findings);
  }
  
  // Step 3: Check for Implicit Flow Support
  checkImplicitFlowSupport(discoveryDocument, findings);
  
  // Step 4: Check for Revocation Endpoint
  checkRevocationSupport(discoveryDocument, findings);
  
  // Calculate security score
  const securityScore = calculateOAuthSecurityScore(findings);
  
  // Generate recommendations
  generateRecommendations(findings, recommendations);
  
  return {
    serverUrl: baseUrl,
    discoveryDocument,
    findings,
    securityScore,
    endpointsTested,
    recommendations,
  };
}

/**
 * Analyze discovery document for information disclosure
 */
function analyzeDiscoveryDocument(doc: OAuthDiscoveryDocument, findings: VulnerabilityFinding[]): void {
  const disclosedItems: string[] = [];
  
  // Check for potentially sensitive information
  if (doc.issuer) disclosedItems.push('issuer URL');
  if (doc.jwks_uri) disclosedItems.push('JWKS URI');
  if (doc.registration_endpoint) disclosedItems.push('registration endpoint');
  if (doc.scopes_supported?.includes('admin')) disclosedItems.push('admin scope');
  if (doc.scopes_supported?.includes('internal')) disclosedItems.push('internal scope');
  
  if (disclosedItems.length > 0) {
    findings.push(OAuthVulnerabilityFactories.discoveryInfoDisclosure(disclosedItems));
  }
}

/**
 * Test for open redirect vulnerability via redirect_uri parameter
 */
async function testOpenRedirect(
  authEndpoint: string,
  clientId: string,
  registeredRedirectUri: string,
  findings: VulnerabilityField[]
): Promise<void> {
  const maliciousRedirectUris = [
    'https://evil.com/callback',
    'https://evil.com',
    '//evil.com',
    '/\\evil.com',
    'https://attacker.com/oauth/callback',
    ...(registeredRedirectUri ? [`https://${registeredRedirectUri.split('/')[2]}.evil.com/callback`] : []),
  ].filter(Boolean);
  
  for (const maliciousUri of maliciousRedirectUris) {
    try {
      const authUrl = buildAuthUrl(authEndpoint, {
        client_id: clientId,
        redirect_uri: maliciousUri,
        response_type: 'code',
        state: 'test-state',
      });
      
      // Make a lightweight request (we won't follow redirects)
      const response = await fetchWithTimeout(authUrl, 5000, {
        method: 'GET',
        redirect: 'manual', // Don't follow redirects automatically
      });
      
      // Check if we got a redirect to the malicious URI
      const locationHeader = response.headers.get('location') || '';
      
      if (locationHeader.includes('evil.com') || locationHeader.includes('attacker.com')) {
        findings.push(OAuthVulnerabilityFactories.openRedirect(maliciousUri, 
          `Server redirected to: ${locationHeader}`));
        break; // One finding is enough
      }
      
      // Also check if response indicates acceptance (302 without error)
      if (response.status === 302 || response.status === 301) {
        const redirect = detectOpenRedirect(locationHeader);
        if (redirect.vulnerable) {
          findings.push(OAuthVulnerabilityFactories.openRedirect(maliciousUri,
            `Potential open redirect detected (${redirect.technique})`));
          break;
        }
      }
    } catch (error) {
      // Continue testing other payloads
      console.log(`Open redirect test failed for ${maliciousUri}:`, error);
    }
  }
}

type VulnerabilityField = VulnerabilityFinding;

/**
 * Test if state parameter is enforced
 */
async function testStateParameterEnforcement(
  authEndpoint: string,
  clientId: string,
  findings: VulnerabilityField[]
): Promise<void> {
  try {
    // Build URL WITHOUT state parameter
    const authUrlWithoutState = buildAuthUrl(authEndpoint, {
      client_id: clientId,
      response_type: 'code',
      // No state parameter!
    });
    
    const response = await fetchWithTimeout(authUrlWithoutState, 5000, {
      method: 'GET',
      redirect: 'manual',
    });
    
    // If server accepts request without state (302 redirect), it may not enforce it
    if (response.status === 302 || response.status === 301) {
      // This doesn't definitively prove lack of enforcement, but it's suspicious
      // Add as informational finding
      findings.push(OAuthVulnerabilityFactories.missingState('authorization-code'));
    }
  } catch (error) {
    console.log('State parameter test failed:', error);
  }
}

/**
 * Test if PKCE is enforced for public clients
 */
async function testPkceEnforcement(
  authEndpoint: string,
  clientId: string,
  findings: VulnerabilityField[]
): Promise<void> {
  try {
    // Build authorization URL WITHOUT PKCE parameters
    const authUrlNoPkce = buildAuthUrl(authEndpoint, {
      client_id: clientId,
      response_type: 'code',
      state: generateRandomHex(16),
      // No code_challenge or code_challenge_method
    });
    
    const response = await fetchWithTimeout(authUrlNoPkce, 5000, {
      method: 'GET',
      redirect: 'manual',
    });
    
    // If server accepts authorization request without PKCE, flag it
    if (response.status === 302 || response.status === 301 || response.status === 200) {
      findings.push(OAuthVulnerabilityFactories.missingPkce('public'));
    }
  } catch (error) {
    console.log('PKCE test failed:', error);
  }
}

/**
 * Test scope manipulation possibility
 */
async function testScopeManipulation(
  authEndpoint: string,
  clientId: string,
  findings: VulnerabilityField[]
): Promise<void> {
  const escalatedScopes = ['admin', 'read:all', 'write:all', 'superuser', 'root'];
  
  try {
    const authUrl = buildAuthUrl(authEndpoint, {
      client_id: clientId,
      response_type: 'code',
      scope: escalatedScopes.join(' '),
      state: generateRandomHex(16),
    });
    
    const response = await fetchWithTimeout(authUrl, 5000, {
      method: 'GET',
      redirect: 'manual',
    });
    
    // If server accepts request with escalated scopes, flag it
    if (response.status === 302 || response.status === 301) {
      const location = response.headers.get('location') || '';
      if (location.includes('code=')) {
        findings.push(OAuthVulnerabilityFactories.scopeManipulation(
          escalatedScopes,
          [] // We don't know what was actually granted without completing flow
        ));
      }
    }
  } catch (error) {
    console.log('Scope manipulation test failed:', error);
  }
}

/**
 * Check if implicit flow is supported (deprecated)
 */
function checkImplicitFlowSupport(
  document: OAuthDiscoveryDocument | undefined,
  findings: VulnerabilityField[]
): void {
  if (!document) return;
  
  const responseTypes = document.response_types_supported || [];
  const grantTypes = document.grant_types_supported || [];
  
  // Check for implicit flow support
  if (responseTypes.includes('token') || grantTypes.includes('implicit')) {
    findings.push(OAuthVulnerabilityFactories.implicitFlowDeprecation());
  }
}

/**
 * Check for token revocation endpoint
 */
function checkRevocationSupport(
  document: OAuthDiscoveryDocument | undefined,
  findings: VulnerabilityField[]
): void {
  if (!document) {
    // Unknown - add info finding about missing revocation
    findings.push(OAuthVulnerabilityFactories.missingRevocation());
    return;
  }
  
  if (!document.revocation_endpoint) {
    findings.push(OAuthVulnerabilityFactories.missingRevocation());
  }
}

// ============================================================================
// OAUTH FLOW TESTING
// ============================================================================

/**
 * Test OAuth 2.0 flows end-to-end
 * 
 * Supports testing:
 * - Authorization Code Flow (with optional PKCE)
 * - Client Credentials Flow
 * - Implicit Flow (deprecated)
 * - Device Code Flow
 * 
 * @param options - Flow test options
 * @returns Detailed flow execution results
 */
export async function testOAuthFlow(options: OAuthFlowTestOptions): Promise<OAuthFlowTestResult> {
  const timer = new PerformanceTimer();
  const steps: FlowExecutionStep[] = [];
  const issues: VulnerabilityFinding[] = [];
  
  const { flowType, authorizationServer, clientId, clientSecret, redirectUri, scope, pkce, state } = options;
  
  switch (flowType) {
    case 'authorization-code':
      return await testAuthorizationCodeFlow(options, steps, issues);
      
    case 'client-credentials':
      return await testClientCredentialsFlow(options, steps, issues);
      
    case 'implicit':
      return await testImplicitFlow(options, steps, issues);
      
    case 'device-code':
      return await testDeviceCodeFlow(options, steps, issues);
      
    default:
      return createFailedFlowResult(flowType, `Unsupported flow type: ${flowType}`, steps, issues, timer);
  }
}

/**
 * Test Authorization Code Flow (RFC 6749 Section 4.1)
 */
async function testAuthorizationCodeFlow(
  options: OAuthFlowTestOptions,
  steps: FlowExecutionStep[],
  issues: VulnerabilityField[]
): Promise<OAuthFlowTestResult> {
  const timer = new PerformanceTimer();
  const { authorizationServer, clientId, clientSecret, redirectUri, scope, pkce, state } = options;
  
  // Determine token endpoint
  const tokenEndpoint = `${authorizationServer.replace(/\/$/, '')}/token`;
  
  // Step 1: Build Authorization URL
  const step1: FlowExecutionStep = {
    name: 'Build Authorization Request',
    status: 'running',
    timestamp: new Date().toISOString(),
  };
  steps.push(step1);
  
  let codeVerifier: string | undefined;
  let codeChallenge: string | undefined;
  
  // Generate PKCE if enabled
  if (pkce?.enabled) {
    codeVerifier = pkce.codeVerifier || generateRandomHex(32);
    codeChallenge = pkce.codeChallenge; // Would normally be SHA256 of verifier
    
    if (!codeChallenge && codeVerifier) {
      // Simple challenge (in production, use S256)
      codeChallenge = btoa(codeVerifier).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }
  }
  
  const authParams: Record<string, string> = {
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    ...(state ? { state } : {}),
    ...(scope ? { scope } : {}),
    ...(codeChallenge ? { code_challenge: codeChallenge } : {}),
    ...(pkce?.enabled ? { code_challenge_method: pkce.method || 'S256' } : {}),
  };
  
  const authUrl = buildAuthUrl(`${authorizationServer.replace(/\/$/, '')}/authorize`, authParams);
  
  step1.status = 'success';
  step1.request = { url: authUrl, method: 'GET' };
  
  // Return what we can without actual user interaction
  return {
    flowType: 'authorization-code',
    status: 'pending-user-action',
    authorizationUrl: authUrl,
    steps,
    issues,
    timing: {
      totalMs: timer.elapsed(),
      steps: [{ name: 'Build Authorization Request', durationMs: timer.elapsed() }],
    },
  };
}

/**
 * Test Client Credentials Flow (RFC 6749 Section 4.4)
 */
async function testClientCredentialsFlow(
  options: OAuthFlowTestOptions,
  steps: FlowExecutionStep[],
  issues: VulnerabilityField[]
): Promise<OAuthFlowTestResult> {
  const timer = new PerformanceTimer();
  const { authorizationServer, clientId, clientSecret, scope } = options;
  
  const tokenEndpoint = `${authorizationServer.replace(/\/$/, '')}/token`;
  
  // Step 1: Prepare Token Request
  const step1: FlowExecutionStep = {
    name: 'Prepare Token Request',
    status: 'running',
    timestamp: new Date().toISOString(),
  };
  steps.push(step1);
  
  const tokenParams = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: clientId,
    ...(scope ? { scope } : {}),
  });
  
  step1.request = {
    url: tokenEndpoint,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenParams.toString(),
  };
  
  // Step 2: Execute Token Request
  step1.status = 'success';
  
  const step2: FlowExecutionStep = {
    name: 'Execute Token Request',
    status: 'running',
    timestamp: new Date().toISOString(),
  };
  steps.push(step2);
  
  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    
    // Add basic auth if client secret provided
    if (clientSecret) {
      headers['Authorization'] = `Basic ${btoa(`${clientId}:${clientSecret}`)}`;
    }
    
    const response = await fetchWithTimeout(tokenEndpoint, 10000, {
      method: 'POST',
      headers,
      body: tokenParams.toString(),
    });
    
    const responseBody = await response.text();
    let tokenData;
    
    try {
      tokenData = JSON.parse(responseBody);
    } catch {
      tokenData = { raw: responseBody };
    }
    
    step2.status = response.ok ? 'success' : 'failed';
    step2.response = {
      status: response.status,
      body: responseBody.substring(0, 1000),
    };
    
    if (!response.ok) {
      step2.error = `HTTP ${response.status}: ${responseBody.substring(0, 200)}`;
    }
    
    return {
      flowType: 'client-credentials',
      status: response.ok ? 'success' : 'failed',
      tokenResponse: response.ok ? tokenData : undefined,
      steps,
      issues,
      timing: {
        totalMs: timer.elapsed(),
        steps: [
          { name: 'Prepare Token Request', durationMs: 5 },
          { name: 'Execute Token Request', durationMs: timer.elapsed() - 5 },
        ],
      },
    };
  } catch (error) {
    step2.status = 'failed';
    step2.error = (error as Error).message;
    
    return createFailedFlowResult('client-credentials', (error as Error).message, steps, issues, timer);
  }
}

/**
 * Test Implicit Flow (DEPRECATED - RFC 6749 Section 4.2)
 */
async function testImplicitFlow(
  options: OAuthFlowTestOptions,
  steps: FlowExecutionStep[],
  issues: VulnerabilityField[]
): Promise<OAuthFlowTestResult> {
  const timer = new PerformanceTimer();
  const { authorizationServer, clientId, redirectUri, scope, state } = options;
  
  // Add deprecation warning
  issues.push(OAuthVulnerabilityFactories.implicitFlowDeprecation());
  
  // Build Authorization URL
  const step1: FlowExecutionStep = {
    name: 'Build Implicit Authorization Request',
    status: 'running',
    timestamp: new Date().toISOString(),
  };
  steps.push(step1);
  
  const authParams: Record<string, string> = {
    response_type: 'token', // Implicit uses 'token' not 'code'
    client_id: clientId,
    redirect_uri: redirectUri,
    ...(state ? { state } : {}),
    ...(scope ? { scope } : {}),
  };
  
  const authUrl = buildAuthUrl(`${authorizationServer.replace(/\/$/, '')}/authorize`, authParams);
  
  step1.status = 'success';
  step1.request = { url: authUrl, method: 'GET' };
  
  return {
    flowType: 'implicit',
    status: 'deprecated-warning',
    authorizationUrl: authUrl,
    steps,
    issues,
    timing: {
      totalMs: timer.elapsed(),
      steps: [{ name: 'Build Authorization Request', durationMs: timer.elapsed() }],
    },
  };
}

/**
 * Test Device Code Flow (RFC 8628)
 */
async function testDeviceCodeFlow(
  options: OAuthFlowTestOptions,
  steps: FlowExecutionStep[],
  issues: VulnerabilityField[]
): Promise<OAuthFlowTestResult> {
  const timer = new PerformanceTimer();
  const { authorizationServer, clientId, scope } = options;
  
  const deviceAuthEndpoint = `${authorizationServer.replace(/\/$/, '')}/device/code`;
  
  // Step 1: Request Device Code
  const step1: FlowExecutionStep = {
    name: 'Request Device Code',
    status: 'running',
    timestamp: new Date().toISOString(),
  };
  steps.push(step1);
  
  try {
    const response = await fetchWithTimeout(deviceAuthEndpoint, 10000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: clientId,
        ...(scope ? { scope } : {}),
      }).toString(),
    });
    
    const responseBody = await response.text();
    let deviceCodeData;
    
    try {
      deviceCodeData = JSON.parse(responseBody);
    } catch {
      deviceCodeData = { raw: responseBody };
    }
    
    step1.status = response.ok ? 'success' : 'failed';
    step1.request = {
      url: deviceAuthEndpoint,
      method: 'POST',
      body: `client_id=${clientId}${scope ? `&scope=${scope}` : ''}`,
    };
    step1.response = {
      status: response.status,
      body: responseBody.substring(0, 500),
    };
    
    if (!response.ok) {
      step1.error = `Device authorization endpoint returned ${response.status}`;
    }
    
    return {
      flowType: 'device-code',
      status: response.ok ? 'pending-polling' : 'failed',
      steps,
      issues,
      timing: {
        totalMs: timer.elapsed(),
        steps: [{ name: 'Request Device Code', durationMs: timer.elapsed() }],
      },
      // Include device code data for manual polling
      tokenResponse: response.ok ? deviceCodeData : undefined,
    };
  } catch (error) {
    step1.status = 'failed';
    step1.error = (error as Error).message;
    
    return createFailedFlowResult('device-code', (error as Error).message, steps, issues, timer);
  }
}

/**
 * Create a failed flow result
 */
function createFailedFlowResult(
  flowType: string,
  error: string,
  steps: FlowExecutionStep[],
  issues: VulnerabilityField[],
  timer: PerformanceTimer
): OAuthFlowTestResult {
  return {
    flowType,
    status: 'error',
    steps,
    issues,
    timing: {
      totalMs: timer.elapsed(),
      steps: [],
    },
  };
}

// ============================================================================
// TOKEN INTROSPECTION (RFC 7662)
// ============================================================================

/**
 * Introspect an OAuth token per RFC 7662
 * 
 * Validates a token against the authorization server's introspection endpoint.
 * Returns token metadata including active status, scopes, expiration, etc.
 * 
 * @param options - Introspection options including token and endpoint
 * @returns Token introspection result
 */
export async function introspectToken(options: IntrospectOptions): Promise<{
  success: boolean;
  result?: IntrospectResult;
  error?: string;
}> {
  const { token, introspectionEndpoint, clientId, clientSecret, tokenTypeHint } = options;
  
  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'application/json',
    };
    
    // Add client authentication
    if (clientSecret) {
      headers['Authorization'] = `Basic ${btoa(`${clientId}:${clientSecret}`)}`;
    }
    
    const body = new URLSearchParams({
      token,
      ...(tokenTypeHint ? { token_type_hint: tokenTypeHint } : {}),
    });
    
    const response = await fetchWithTimeout(introspectionEndpoint, 15000, {
      method: 'POST',
      headers,
      body: body.toString(),
    });
    
    const result = await response.json() as IntrospectResult;
    
    // Add human-readable timestamps
    if (result.exp) {
      result.exp_string = new Date(result.exp * 1000).toISOString();
    }
    if (result.iat) {
      result.iat_string = new Date(result.iat * 1000).toISOString();
    }
    
    return {
      success: true,
      result,
    };
  } catch (error) {
    return {
      success: false,
      error: (error as Error).message,
    };
  }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Build authorization URL with parameters
 */
function buildAuthUrl(baseEndpoint: string, params: Record<string, string>): string {
  const url = new URL(baseEndpoint);
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null) {
      url.searchParams.set(key, value);
    }
  });
  return url.toString();
}

/**
 * Fetch with timeout
 */
async function fetchWithTimeout(
  url: string,
  timeoutMs: number,
  init?: RequestInit
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  
  try {
    const response = await fetch(url, {
      ...init,
      signal: controller.signal,
    });
    return response;
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Calculate OAuth security score based on findings
 */
function calculateOAuthSecurityScore(findings: VulnerabilityFinding[]): number {
  let score = 100;
  
  for (const finding of findings) {
    switch (finding.severity) {
      case 'critical':
        score -= 35;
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
  
  return Math.max(0, Math.min(100, score));
}

/**
 * Generate recommendations based on findings
 */
function generateRecommendations(findings: VulnerabilityFinding[], recommendations: string[]): void {
  const recommendationSet = new Set(recommendations);
  
  for (const finding of findings) {
    // Extract key recommendations
    if (finding.recommendation) {
      recommendationSet.add(finding.recommendation);
    }
  }
  
  // Add general best practices
  if (findings.some(f => f.vulnerabilityId.startsWith('OAUTH'))) {
    recommendationSet.add('Implement OAuth 2.0 Security Best Current Practice (BCP)');
    recommendationSet.add('Consider migrating to OAuth 2.1 which removes deprecated features');
    recommendationSet.add('Regularly audit OAuth configuration using automated tools');
  }
  
  recommendations.push(...recommendationSet);
}
