/**
 * JWT Authentication Library for SECURITI Platform
 * 
 * Provides token-based authentication using HS256 algorithm.
 * Simple auth only - NO roles/permissions (as per requirements).
 * 
 * @module auth
 * @version 1.0.0
 */

import crypto from 'crypto';

// ============================================================================
// Types
// ============================================================================

/**
 * JWT Payload structure
 */
export interface JwtPayload {
  /** Unique token identifier for revocation tracking */
  jti: string;
  /** Subject - user identifier (typically userId) */
  sub: string;
  /** Issued at timestamp (seconds since epoch) */
  iat: number;
  /** Expiration timestamp (seconds since epoch) */
  exp: number;
  /** Issuer identifier */
  iss?: string;
}

/**
 * User information extracted from verified token
 */
export interface AuthUser {
  /** User ID */
  userId: string;
  /** Token ID for tracking */
  tokenId: string;
  /** Token expiration timestamp */
  expiresAt: Date;
}

/**
 * Login credentials
 */
export interface LoginCredentials {
  username: string;
  password: string;
}

/**
 * Authentication result containing token and user info
 */
export interface AuthResult {
  /** JWT access token */
  token: string;
  /** Token type (always 'Bearer') */
  tokenType: string;
  /** Expiration in seconds */
  expiresIn: number;
  /** User information */
  user: AuthUser;
}

/**
 * Token verification result
 */
export interface VerifyResult {
  /** Whether the token is valid */
  valid: boolean;
  /** User information (if valid) */
  user?: AuthUser;
  /** Error message (if invalid) */
  error?: string;
  /** Error code for programmatic handling */
  errorCode?: 'TOKEN_EXPIRED' | 'TOKEN_INVALID' | 'TOKEN_MISSING' | 'MALFORMED_TOKEN';
}

// ============================================================================
// Configuration
// ============================================================================

/** Default token expiry time in seconds (24 hours) */
const DEFAULT_TOKEN_EXPIRY = 24 * 60 * 60;

/** JWT issuer identifier */
const TOKEN_ISSUER = 'securiti-auth-service';

/**
 * Get JWT secret from environment variable
 * @throws Error if JWT_SECRET is not set
 */
function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error('JWT_SECRET environment variable is not set');
  }
  // Ensure minimum secret length for security
  if (secret.length < 32) {
    console.warn('WARNING: JWT_SECRET should be at least 32 characters for adequate security');
  }
  return secret;
}

/**
 * Get admin credentials from environment variables
 */
function getAdminCredentials(): { username: string; password: string } | null {
  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;
  
  if (!username || !password) {
    return null;
  }
  
  return { username, password };
}

// ============================================================================
// Base64URL Encoding/Decoding (for JWT compatibility)
// ============================================================================

/**
 * Convert string to base64url encoding (JWT-compatible)
 */
function base64UrlEncode(input: string): string {
  const buffer = Buffer.from(input, 'utf-8');
  return buffer.toString('base64url');
}

/**
 * Convert buffer to base64url encoding
 */
function base64UrlEncodeBuffer(buffer: Buffer): string {
  return buffer.toString('base64url');
}

/**
 * Decode base64url encoded string
 */
function base64UrlDecode(input: string): string {
  // Handle both standard and URL-safe base64
  let padded = input.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) {
    padded += '=';
  }
  return Buffer.from(padded, 'base64').toString('utf-8');
}

// ============================================================================
// HMAC-SHA256 Signing
// ============================================================================

/**
 * Create HMAC-SHA256 signature for JWT
 */
function signHmacSha256(data: string, secret: string): string {
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(data);
  return hmac.digest('base64url');
}

/**
 * Verify HMAC-SHA256 signature
 */
function verifyHmacSha256(data: string, signature: string, secret: string): boolean {
  const expectedSignature = signHmacSha256(data, secret);
  // Use timing-safe comparison to prevent timing attacks
  return crypto.timingSafeEqual(
    Buffer.from(signature),
    Buffer.from(expectedSignature)
  );
}

// ============================================================================
// JWT Creation & Verification
// ============================================================================

/**
 * Create a new JWT token for the given user
 * 
 * @param userId - The user identifier to embed in the token
 * @param expirySeconds - Token lifetime in seconds (default: 24 hours)
 * @returns Signed JWT token string
 * 
 * @example
 * ```typescript
 * const token = createToken('user-123');
 * // eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
 * ```
 */
export function createToken(userId: string, expirySeconds: number = DEFAULT_TOKEN_EXPIRY): string {
  const secret = getJwtSecret();
  const now = Math.floor(Date.now() / 1000);
  
  // Generate unique token ID using crypto.randomUUID()
  const tokenId = crypto.randomUUID();
  
  // Build payload
  const payload: JwtPayload = {
    jti: tokenId,
    sub: userId,
    iat: now,
    exp: now + expirySeconds,
    iss: TOKEN_ISSUER
  };
  
  // Build JWT parts
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  
  // Create signature
  const signingInput = `${header}.${encodedPayload}`;
  const signature = signHmacSha256(signingInput, secret);
  
  return `${signingInput}.${signature}`;
}

/**
 * Verify and decode a JWT token
 * 
 * @param token - The JWT token to verify
 * @returns Verification result with user info or error details
 * 
 * @example
 * ```typescript
 * const result = verifyToken(token);
 * if (result.valid && result.user) {
 *   console.log(`Authenticated user: ${result.user.userId}`);
 * }
 * ```
 */
export function verifyToken(token: string): VerifyResult {
  // Check for empty/missing token
  if (!token || typeof token !== 'string') {
    return {
      valid: false,
      error: 'Token is required',
      errorCode: 'TOKEN_MISSING'
    };
  }
  
  try {
    // Extract parts
    const parts = token.split('.');
    if (parts.length !== 3) {
      return {
        valid: false,
        error: 'Invalid token format',
        errorCode: 'MALFORMED_TOKEN'
      };
    }
    
    const [encodedHeader, encodedPayload, signature] = parts;
    const secret = getJwtSecret();
    
    // Verify signature
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    if (!verifyHmacSha256(signingInput, signature, secret)) {
      return {
        valid: false,
        error: 'Invalid token signature',
        errorCode: 'TOKEN_INVALID'
      };
    }
    
    // Decode payload
    let payload: JwtPayload;
    try {
      payload = JSON.parse(base64UrlDecode(encodedPayload)) as JwtPayload;
    } catch {
      return {
        valid: false,
        error: 'Invalid token payload',
        errorCode: 'MALFORMED_TOKEN'
      };
    }
    
    // Check expiration
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && payload.exp < now) {
      return {
        valid: false,
        error: 'Token has expired',
        errorCode: 'TOKEN_EXPIRED'
      };
    }
    
    // Validate required fields
    if (!payload.sub) {
      return {
        valid: false,
        error: 'Missing subject in token',
        errorCode: 'TOKEN_INVALID'
      };
    }
    
    // Return successful verification
    return {
      valid: true,
      user: {
        userId: payload.sub,
        tokenId: payload.jti,
        expiresAt: new Date((payload.exp || 0) * 1000)
      }
    };
    
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return {
      valid: false,
      error: `Token verification failed: ${message}`,
      errorCode: 'TOKEN_INVALID'
    };
  }
}

// ============================================================================
// Authentication Functions
// ============================================================================

/**
 * Authenticate a user with credentials and return a JWT token
 * 
 * Validates credentials against environment variables (ADMIN_USERNAME, ADMIN_PASSWORD).
 * In production, this should be replaced with database lookup.
 * 
 * @param credentials - Username and password
 * @returns Authentication result with token or error
 * 
 * @example
 * ```typescript
 * const result = authenticateUser({ username: 'admin', password: 'secret' });
 * if (result.token) {
 *   console.log(`Token: ${result.token}`);
 * }
 * ```
 */
export function authenticateUser(credentials: LoginCredentials): AuthResult | { error: string } {
  const adminCreds = getAdminCredentials();
  
  if (!adminCreds) {
    console.error('ADMIN_USERNAME and ADMIN_PASSWORD environment variables are not configured');
    return { error: 'Authentication system not properly configured' };
  }
  
  // Validate credentials (timing-safe comparison for password)
  if (credentials.username !== adminCreds.username) {
    return { error: 'Invalid credentials' };
  }
  
  // Use timing-safe comparison to prevent timing attacks on password length
  try {
    const passwordMatch = crypto.timingSafeEqual(
      Buffer.from(credentials.password),
      Buffer.from(adminCreds.password)
    );
    
    if (!passwordMatch) {
      return { error: 'Invalid credentials' };
    }
  } catch {
    // Buffers must be same length for timingSafeEqual
    return { error: 'Invalid credentials' };
  }
  
  // Generate token
  const token = createToken(adminCreds.username);
  const verification = verifyToken(token);
  
  if (!verification.valid || !verification.user) {
    return { error: 'Failed to generate authentication token' };
  }
  
  return {
    token,
    tokenType: 'Bearer',
    expiresIn: DEFAULT_TOKEN_EXPIRY,
    user: verification.user
  };
}

/**
 * Extract Bearer token from Authorization header value
 * 
 * @param authHeader - Full Authorization header value (e.g., "Bearer <token>")
 * @returns Extracted token or null if not found/invalid format
 * 
 * @example
 * ```typescript
 * const token = extractBearerToken(req.headers.authorization);
 * ```
 */
export function extractBearerToken(authHeader: string | undefined | null): string | null {
  if (!authHeader || typeof authHeader !== 'string') {
    return null;
  }
  
  const parts = authHeader.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return null;
  }
  
  return parts[1] || null;
}

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Decode JWT token without verification (for debugging/logging only)
 * 
 * WARNING: This does NOT verify the signature. Never use decoded data
 * for authorization decisions.
 * 
 * @param token - JWT token to decode
 * @returns Decoded payload or null if malformed
 */
export function decodeTokenUnsafe(token: string): JwtPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    return JSON.parse(base64UrlDecode(parts[1])) as JwtPayload;
  } catch {
    return null;
  }
}

/**
 * Get time until token expires in seconds
 * 
 * @param token - JWT token to check
 * @returns Seconds until expiry, or negative if expired/invalid
 */
export function getTokenTimeToExpiry(token: string): number {
  const payload = decodeTokenUnsafe(token);
  if (!payload?.exp) return -1;
  
  const now = Math.floor(Date.now() / 1000);
  return payload.exp - now;
}

/**
 * Check if token is expired or will expire within given seconds
 * 
 * @param token - JWT token to check
 * @param bufferSeconds - Consider as expiring within this many seconds (default: 60)
 * @returns True if token is expired or about to expire
 */
export function isTokenExpiringSoon(token: string, bufferSeconds: number = 60): boolean {
  return getTokenTimeToExpiry(token) < bufferSeconds;
}

// ============================================================================
// Export constants
// ============================================================================

export const AUTH_CONSTANTS = {
  TOKEN_EXPIRY_SECONDS: DEFAULT_TOKEN_EXPIRY,
  TOKEN_ISSUER: TOKEN_ISSUER,
  ALGORITHM: 'HS256' as const
};

// Default export with all functions
export default {
  createToken,
  verifyToken,
  authenticateUser,
  extractBearerToken,
  decodeTokenUnsafe,
  getTokenTimeToExpiry,
  isTokenExpiringSoon,
  CONSTANTS: AUTH_CONSTANTS
};
