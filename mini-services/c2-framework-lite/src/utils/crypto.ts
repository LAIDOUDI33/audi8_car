// ============================================================================
// C2 Framework Lite - Cryptographic Utilities
// For Authorized Security Testing Only
// ============================================================================

import { randomHex, generateUuid } from './encoding.js';

/**
 * Simple XOR encryption for payload encryption simulation
 */
export async function xorEncrypt(data: string, key: string): Promise<string> {
  const keyBytes = new TextEncoder().encode(key);
  const dataBytes = new TextEncoder().encode(data);
  const encrypted = new Uint8Array(dataBytes.length);
  
  for (let i = 0; i < dataBytes.length; i++) {
    encrypted[i] = dataBytes[i] ^ keyBytes[i % keyBytes.length];
  }
  
  return btoa(String.fromCharCode(...encrypted));
}

/**
 * Simple XOR decryption
 */
export async function xorDecrypt(encryptedData: string, key: string): Promise<string> {
  const keyBytes = new TextEncoder().encode(key);
  const encryptedBytes = new Uint8Array(atob(encryptedData).split('').map(c => c.charCodeAt(0)));
  const decrypted = new Uint8Array(encryptedBytes.length);
  
  for (let i = 0; i < encryptedBytes.length; i++) {
    decrypted[i] = encryptedBytes[i] ^ keyBytes[i % keyBytes.length];
  }
  
  return new TextDecoder().decode(decrypted);
}

/**
 * Generate AES-GCM key
 */
export async function generateAesKey(): Promise<CryptoKey> {
  return await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt data using AES-GCM
 */
export async function aesGcmEncrypt(data: string, key: CryptoKey): Promise<{ ciphertext: string; iv: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoder = new TextEncoder();
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(data)
  );
  
  return {
    ciphertext: btoa(String.fromCharCode(...new Uint8Array(encrypted))),
    iv: btoa(String.fromCharCode(...iv))
  };
}

/**
 * Decrypt data using AES-GCM
 */
export async function aesGcmDecrypt(ciphertext: string, iv: string, key: CryptoKey): Promise<string> {
  const encryptedData = new Uint8Array(atob(ciphertext).split('').map(c => c.charCodeAt(0)));
  const ivData = new Uint8Array(atob(iv).split('').map(c => c.charCodeAt(0)));
  
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivData },
    key,
    encryptedData
  );
  
  return new TextDecoder().decode(decrypted);
}

/**
 * Export key to raw format
 */
export async function exportKey(key: CryptoKey): Promise<string> {
  const exported = await crypto.subtle.exportKey('raw', key);
  return btoa(String.fromCharCode(...new Uint8Array(exported)));
}

/**
 * Import key from raw format
 */
export async function importKey(keyData: string): Promise<CryptoKey> {
  const keyBytes = new Uint8Array(atob(keyData).split('').map(c => c.charCodeAt(0)));
  return await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    true,
    ['encrypt', 'decrypt']
  );
}

/**
 * Generate SHA-256 hash
 */
export async function sha256Hash(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Generate MD5-like hash (using SHA-1 for compatibility)
 */
export async function md5Hash(data: string): Promise<string> {
  // Note: Web Crypto API doesn't support MD5, using SHA-1 as fallback for demo
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest('SHA-1', encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Generate HMAC-SHA256 signature
 */
export async function hmacSign(data: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  
  const key = await crypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  const sigArray = Array.from(new Uint8Array(signature));
  return sigArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Verify HMAC-SHA256 signature
 */
export async function hmacVerify(data: string, signature: string, secret: string): Promise<boolean> {
  const expectedSignature = await hmacSign(data, secret);
  return expectedSignature === signature;
}

/**
 * Generate random encryption key
 */
export function generateEncryptionKey(length: number = 32): string {
  return randomHex(length);
}

/**
 * Derive key from passphrase using simple PBKDF2-like derivation
 */
export async function deriveKey(passphrase: string, salt?: string): Promise<{ key: string; salt: string }> {
  const actualSalt = salt || randomHex(16);
  
  // Simple key derivation (for demonstration - use proper PBKDF2 in production)
  let hash = passphrase + actualSalt;
  for (let i = 0; i < 10000; i++) {
    hash = await sha256Hash(hash);
  }
  
  return {
    key: hash.substring(0, 64), // 256 bits
    salt: actualSalt
  };
}

/**
 * Self-signed certificate info (simulated)
 */
export interface CertificateInfo {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  fingerprint: string;
  pem: string;
}

/**
 * Generate self-signed certificate information (simulated)
 */
export function generateSelfSignedCertInfo(commonName: string): CertificateInfo {
  const now = new Date();
  const expiry = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000); // 1 year
  
  return {
    subject: `CN=${commonName}, O=SECURITI Testing, L=Security Lab`,
    issuer: `CN=${commonName}, O=SECURITI Testing, L=Security Lab`,
    serialNumber: generateUuid().replace(/-/g, '').substring(0, 32),
    validFrom: now.toISOString(),
    validTo: expiry.toISOString(),
    fingerprint: randomHex(40),
    pem: generateSimulatedPem(commonName)
  };
}

function generateSimulatedPem(cn: string): string {
  const header = '-----BEGIN CERTIFICATE-----';
  const footer = '-----END CERTIFICATE-----';
  const body = randomHex(1024); // Simulated cert body
  return `${header}\n${body.match(/.{1,64}/g)?.join('\n')}\n${footer}`;
}
