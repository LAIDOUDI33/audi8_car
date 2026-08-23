// ============================================================================
// C2 Framework Lite - Encoding Utilities
// For Authorized Security Testing Only
// ============================================================================

import { Buffer } from 'node:buffer';

/**
 * Base64 encode a string
 */
export function base64Encode(input: string): string {
  return Buffer.from(input).toString('base64');
}

/**
 * Base64 decode a string
 */
export function base64Decode(input: string): string {
  try {
    return Buffer.from(input, 'base64').toString('utf-8');
  } catch {
    throw new Error('Invalid Base64 input');
  }
}

/**
 * Hex encode a string
 */
export function hexEncode(input: string): string {
  return Buffer.from(input).toString('hex');
}

/**
 * Hex decode a string
 */
export function hexDecode(input: string): string {
  try {
    return Buffer.from(input, 'hex').toString('utf-8');
  } catch {
    throw new Error('Invalid Hex input');
  }
}

/**
 * URL-safe Base64 encoding (replaces + and / with - and _)
 */
export function base64UrlEncode(input: string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/**
 * XOR encode with a key
 */
export function xorEncode(input: string, key: string): string {
  const keyBytes = Buffer.from(key);
  const inputBytes = Buffer.from(input);
  const result = Buffer.alloc(inputBytes.length);
  
  for (let i = 0; i < inputBytes.length; i++) {
    result[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
  }
  
  return result.toString('base64');
}

/**
 * Reverse a string (simple obfuscation)
 */
export function reverseString(input: string): string {
  return input.split('').reverse().join('');
}

/**
 * ROT13 encoding
 */
export function rot13(input: string): string {
  return input.replace(/[a-zA-Z]/g, (char) => {
    const start = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - start + 13) % 26) + start);
  });
}

/**
 * Generate random bytes as hex string
 */
export function randomHex(length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generate UUID v4
 */
export function generateUuid(): string {
  return crypto.randomUUID();
}

/**
 * Chunk a string into parts of specified size
 */
export function chunkString(str: string, size: number): string[] {
  const chunks: string[] = [];
  for (let i = 0; i < str.length; i += size) {
    chunks.push(str.slice(i, i + size));
  }
  return chunks;
}

/**
 * Split and join string with delimiter (for obfuscation)
 */
export function splitJoin(input: string, delimiter: string = '-'): string {
  return input.split('').join(delimiter);
}

/**
 * Unicode escape encoding
 */
export function unicodeEscape(input: string): string {
  return Array.from(input)
    .map(char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)
    .join('');
}

/**
 * PowerShell variable-style encoding
 */
export function powershellVariableEncode(input: string): string {
  // Convert to array of character codes in PowerShell format
  const chars = Array.from(input)
    .map(c => c.charCodeAt(0))
    .join(',');
  return `[byte[]](${chars})`;
}

/**
 * NetBIOS encoding (for C2 traffic simulation)
 */
export function netbiosEncode(input: string): string {
  const padded = input.padEnd(Math.ceil(input.length / 2) * 2, '\x00');
  let result = '';
  for (let i = 0; i < padded.length; i += 2) {
    const charCode1 = padded.charCodeAt(i) || 0;
    const charCode2 = padded.charCodeAt(i + 1) || 0;
    const byte1High = ((charCode1 >> 4) & 0x0F) + 0x41;
    const byte1Low = (charCode1 & 0x0F) + 0x41;
    const byte2High = ((charCode2 >> 4) & 0x0F) + 0x41;
    const byte2Low = (charCode2 & 0x0F) + 0x41;
    result += String.fromCharCode(byte1High, byte1Low, byte2High, byte2Low);
  }
  return result;
}

/**
 * Mask encoding with XOR key byte rotation
 */
export function maskEncode(input: string, seed: number = 0): { data: string; maskKey: number[] } {
  const maskKey: number[] = [];
  let currentSeed = seed;
  const inputBytes = Buffer.from(input);
  const result = Buffer.alloc(inputBytes.length);
  
  for (let i = 0; i < inputBytes.length; i++) {
    currentSeed = (currentSeed * 1103515245 + 12345) & 0x7fffffff;
    const keyByte = (currentSeed >> 16) & 0xff;
    maskKey.push(keyByte);
    result[i] = inputBytes[i] ^ keyByte;
  }
  
  return {
    data: result.toString('base64'),
    maskKey
  };
}
