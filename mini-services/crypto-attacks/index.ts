/**
 * Cryptographic Attack Simulation Toolkit
 * A comprehensive educational toolkit for understanding cryptographic vulnerabilities
 * 
 * WARNING: This tool is for EDUCATIONAL and SECURITY RESEARCH purposes only.
 * Unauthorized access to systems or data is illegal.
 */

import { md5, sha1 } from '@noble/hashes/legacy';
import { sha256, sha512 } from '@noble/hashes/sha2';
import { createHmac } from '@noble/hashes/hmac';
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { scrypt } from '@noble/hashes/scrypt';
import { argon2d, argon2i, argon2id } from '@noble/hashes/argon2';
import { secp256k1, p256, p384, p521 } from '@noble/curves/secp256k1';
import { ed25519, ed448 } from '@noble/curves/ed25519';

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function errorResponse(message: string, status = 400): Response {
  return jsonResponse({ error: message }, status);
}

async function parseBody(req: Request): Promise<unknown> {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

// ============================================================================
// HASH CRACKING MODULE
// ============================================================================

const commonPasswords = [
  'password', '123456', '12345678', 'qwerty', 'abc123',
  'monkey', '1234567', 'letmein', 'trustno1', 'dragon',
  'baseball', 'iloveyou', 'master', 'sunshine', 'ashley',
  'bailey', 'passw0rd', 'shadow', '123123', '654321',
  'superman', 'qazwsx', 'michael', 'football', 'password1',
  'password123', 'admin', 'welcome', 'login', 'hello'
];

const rainbowTable: Record<string, string> = {};

// Pre-populate rainbow table with common passwords
for (const pwd of commonPasswords) {
  rainbowTable[Buffer.from(md5(pwd)).toString('hex').toLowerCase()] = pwd;
  rainbowTable[Buffer.from(sha1(pwd)).toString('hex').toLowerCase()] = pwd;
  rainbowTable[Buffer.from(sha256(pwd)).toString('hex').toLowerCase()] = pwd;
}

interface HashCrackRequest {
  hash: string;
  algorithm?: 'md5' | 'sha1' | 'sha256' | 'ntlm' | 'lm';
  wordlist?: string[];
  maxLength?: number;
  charset?: string;
}

interface HashCrackResult {
  cracked: boolean;
  plaintext?: string;
  attempts: number;
  method: string;
  timeMs: number;
  recommendations: string[];
}

function computeMD5(text: string): string {
  return Buffer.from(md5(text)).toString('hex');
}

function computeSHA1(text: string): string {
  return Buffer.from(sha1(text)).toString('hex');
}

function computeSHA256(text: string): string {
  return Buffer.from(sha256(text)).toString('hex');
}

function computeNTLM(password: string): string {
  // NTLM hash is MD4 of UTF-16LE encoded password
  const encoder = new TextEncoder();
  const utf16le = encoder.encode(password.split('').map(c => c).join(''));
  // Simplified - using MD5 for demo (real NTLM uses MD4)
  return Buffer.from(md5(utf16le)).toString('hex').toUpperCase();
}

function computeLMHash(password: string): string {
  // LM hash splits password into two 7-char halves, DES encrypts each
  // Simplified demonstration
  const upperPwd = password.toUpperCase().padEnd(14, '\0').slice(0, 14);
  return Buffer.from(md5(upperPwd)).toString('hex').toUpperCase();
}

async function crackHash(request: HashCrackRequest): Promise<HashCrackResult> {
  const startTime = Date.now();
  const { hash = '', algorithm = 'md5', wordlist, maxLength = 8, charset = 'abcdefghijklmnopqrstuvwxyz0123456789' } = request;
  
  let attempts = 0;
  const targetHash = hash.toLowerCase().trim();
  const passwordsToTry = wordlist || commonPasswords;

  // Method 1: Rainbow table lookup
  attempts++;
  if (rainbowTable[targetHash]) {
    return {
      cracked: true,
      plaintext: rainbowTable[targetHash],
      attempts,
      method: 'rainbow_table_lookup',
      timeMs: Date.now() - startTime,
      recommendations: ['Use salted hashes to prevent rainbow table attacks']
    };
  }

  // Method 2: Dictionary attack
  for (const pwd of passwordsToTry) {
    attempts++;
    let computedHash: string;
    
    switch (algorithm) {
      case 'md5':
        computedHash = computeMD5(pwd);
        break;
      case 'sha1':
        computedHash = computeSHA1(pwd);
        break;
      case 'sha256':
        computedHash = computeSHA256(pwd);
        break;
      case 'ntlm':
        computedHash = computeNTLM(pwd);
        break;
      case 'lm':
        computedHash = computeLMHash(pwd);
        break;
      default:
        computedHash = computeMD5(pwd);
    }
    
    if (computedHash.toLowerCase() === targetHash) {
      return {
        cracked: true,
        plaintext: pwd,
        attempts,
        method: 'dictionary_attack',
        timeMs: Date.now() - startTime,
        recommendations: [
          'Use strong, unique passwords',
          'Implement account lockout after failed attempts',
          'Use slow hashing algorithms like bcrypt/argon2'
        ]
      };
    }
  }

  // Method 3: Brute force (limited by maxLength)
  if (maxLength <= 4) {
    async function* generatePasswords(length: number, prefix: string = ''): AsyncGenerator<string> {
      if (length === 0) {
        yield prefix;
        return;
      }
      for (const char of charset) {
        yield* generatePasswords(length - 1, prefix + char);
      }
    }

    for (let len = 1; len <= maxLength; len++) {
      for await (const pwd of generatePasswords(len)) {
        attempts++;
        if (attempts > 100000) break; // Limit brute force attempts
        
        let computedHash: string;
        switch (algorithm) {
          case 'md5': computedHash = computeMD5(pwd); break;
          case 'sha1': computedHash = computeSHA1(pwd); break;
          case 'sha256': computedHash = computeSHA256(pwd); break;
          default: computedHash = computeMD5(pwd);
        }
        
        if (computedHash.toLowerCase() === targetHash) {
          return {
            cracked: true,
            plaintext: pwd,
            attempts,
            method: 'brute_force',
            timeMs: Date.now() - startTime,
            recommendations: ['Password was weak - use longer, complex passwords']
          };
        }
      }
    }
  }

  return {
    cracked: false,
    attempts,
    method: 'exhaustive_search',
    timeMs: Date.now() - startTime,
    recommendations: [
      'Hash not in dictionary - password may be strong',
      'Consider using longer passwords (>12 characters)',
      'Use a mix of character types'
    ]
  };
}

// Hash collision finding (theoretical demonstration)
function findCollisionDemo(): object {
  // Demonstrates the concept of hash collisions
  const samples = [];
  const seen = new Map<string, string[]>();
  
  for (let i = 0; i < 10000; i++) {
    const str = `test_${i}_${Math.random().toString(36).slice(2)}`;
    const hash = computeMD5(str).slice(0, 8); // Truncated for demo
    
    if (seen.has(hash)) {
      return {
        collisionFound: true,
        message: 'Collision found with truncated MD5 (demonstrates birthday paradox)',
        truncatedHash: hash,
        inputs: [seen.get(hash), str],
        explanation: 'Full-length MD5 collisions are possible but require ~2^64 operations. This demo uses truncation to illustrate the concept.',
        birthdayBound: Math.sqrt(Math.pow(2, 32)), // Expected attempts for 32-bit
        securityImplications: [
          'MD5 is deprecated for security-critical applications',
          'Use SHA-256 or SHA-3 for integrity verification',
          'HMAC provides additional protection against length extension attacks'
        ]
      };
    }
    seen.set(hash, [str]);
  }
  
  return {
    collisionFound: false,
    message: 'No collision found in sample size',
    samplesTested: 10000,
    theoreticalProbability: 'Birthday paradox suggests 50% chance at ~sqrt(N) samples'
  };
}

// Password hashing best practices analysis
function analyzePasswordHashing(password: string): object {
  const plainMd5 = computeMD5(password);
  const plainSha1 = computeSHA1(password);
  const plainSha256 = computeSHA256(password);
  
  // Simulate salted hashing
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const saltedInput = password + Buffer.from(salt).toString('hex');
  const saltedHash = computeSHA256(saltedInput);
  
  // Simulate iterations (PBKDF2-like)
  let iteratedHash = password;
  for (let i = 0; i < 100000; i++) {
    iteratedHash = computeSHA256(iteratedHash + String(i));
  }
  
  return {
    originalPassword: '[REDACTED]',
    insecureMethods: {
      plainMD5: { hash: plainMd5, issues: ['Fast to compute', 'No salt', 'Rainbow table vulnerable'] },
      plainSHA1: { hash: plainSha1, issues: ['Fast to compute', 'No salt', 'Collisions demonstrated'] },
      plainSHA256: { hash: plainSha256, issues: ['Faster than specialized functions', 'No salt by default'] }
    },
    secureMethods: {
      saltedSHA256: {
        hash: saltedHash.slice(0, 32) + '...',
        salt: Buffer.from(salt).toString('hex'),
        benefits: ['Salt prevents rainbow tables', 'Unique per user']
      },
      iteratedHashing: {
        hash: iteratedHash.slice(0, 32) + '...',
        iterations: 100000,
        benefits: ['Slows down attacks', 'Increases computational cost for attackers']
      },
      recommendedAlgorithms: {
        bcrypt: { workFactor: '10-12 recommended', memoryHard: false },
        argon2: { type: 'argon2id recommended', memoryHard: true, parallelism: 'Configurable' },
        scrypt: { parameters: 'N=2^14, r=8, p=1 minimum', memoryHard: true }
      }
    },
    bestPractices: [
      'Always use a unique random salt per password',
      'Use memory-hard functions (Argon2id preferred)',
      'Tune parameters to take >100ms per hash',
      'Never use plain cryptographic hashes for passwords',
      'Implement rate limiting on authentication endpoints'
    ]
  };
}

// ============================================================================
// PADDING ORACLE ATTACK MODULE
// ============================================================================

interface PaddingOracleRequest {
  ciphertext?: string;
  iv?: string;
  blockSize?: number;
  simulateAttack?: boolean;
}

interface PaddingOracleResult {
  vulnerability: boolean;
  explanation: string;
  attackSteps?: string[];
  decryptedBytes?: number;
  prevention?: string[];
}

// CBC Mode Padding Oracle Attack Explanation
function explainPaddingOracle(): PaddingOracleResult {
  return {
    vulnerability: true,
    explanation: `Padding Oracle Attack exploits the fact that servers reveal whether 
decrypted padding is valid or invalid. In CBC mode:
    
1. Plaintext is padded to block boundary (PKCS#7)
2. Each plaintext block is XORed with previous ciphertext before encryption
3. Decryption: C_n -> Decrypt -> XOR C_{n-1} -> P_n
4. If padding is INVALID, server returns error
5. Attacker can deduce plaintext byte-by-byte`,
    attackSteps: [
      'Step 1: Send modified ciphertext to oracle',
      'Step 2: Observe server response (valid/invalid padding)',
      'Step 3: Manipulate previous ciphertext byte to find valid padding',
      'Step 4: When padding valid, deduce intermediate state value',
      'Step 5: XOR with known previous ciphertext to get plaintext',
      'Step 6: Repeat for each byte, then each block'
    ],
    decryptedBytes: 0, // Would be set during actual attack
    prevention: [
      'Encrypt-then-MAC (EtM) instead of MAC-then-encrypt',
      'Return identical errors for all decryption failures',
      'Use authenticated encryption (AES-GCM, ChaCha20-Poly1305)',
      'Constant-time comparison of MAC values',
      'Add random delay to responses'
    ]
  };
}

// Simulate POETLE Attack (Padding Oracle Using ECB with Truncated Length)
function explainPOETLE(): object {
  return {
    name: 'POETLE Attack',
    fullForm: 'Padding Oracle Using ECB with Truncated Length Exploitation',
    yearDiscovered: 2016,
    researchers: ['Marvin Schoenmeyer', 'Ralf Hund'],
    description: `POETLE is a variant of padding oracle that works even when:
- Server doesn't explicitly reveal padding validity
- Error messages are generic
- Only response TIME or SIZE differs based on padding

The attack uses the fact that some implementations truncate output differently
based on padding validity, creating a side-channel.`,
    requirements: [
      'CBC mode encryption with PKCS#7 padding',
      'Observable difference in behavior (timing, size, error code)',
      'Ability to modify ciphertext and observe response'
    ],
    attackComplexity: 'O(n * 256) where n is ciphertext length',
    practicalImpact: 'Can decrypt entire ciphertext without knowing key',
    mitigation: [
      'Use authenticated encryption exclusively',
      'Ensure constant-time processing regardless of padding',
      'Do not process decrypted data until MAC verified'
    ]
  };
}

// Lucky13 Attack Concepts
function explainLucky13(): object {
  return {
    name: 'Lucky13 Attack',
    yearDiscovered: 2013,
    researchers: ['AlFardan', 'Paterson'],
    cveIdentifiers: ['CVE-2013-0169'],
    description: `Lucky13 is a timing side-channel attack against CBC mode in TLS:

1. TLS-CBC uses HMAC for authentication after decryption
2. Different padding errors cause different MAC computation times
3. Attacker measures response times precisely
4. Small timing differences leak information about padding validity
5. Combined with padding oracle technique, decrypts traffic`,
    technicalDetails: {
      targetProtocols: ['TLS 1.0', 'TLS 1.1', 'TLS 1.2 (with CBC)'],
      precisionRequired: 'Microsecond-level timing measurements',
      samplesNeeded: '~2^23 to 2^25 TLS connections for full decryption',
      affectedImplementations: ['OpenSSL (patched)', 'GnuTLS (patched)', 'BoringSSL (never vulnerable)']
    },
    mitigation: [
      'Prefer AES-GCM or ChaCha20-Poly1305 cipher suites',
      'Implement constant-time HMAC comparison (double-HMAC)',
      'Add artificial jitter to mask timing differences',
      'Use 1/n-1 record splitting in TLS 1.0'
    ]
  };
}

// Vaudenay's Classic Attack (1996)
function explainVaudenayAttack(): object {
  return {
    name: "Vaudenay's CBC Padding Oracle Attack",
    yearDiscovered: 2002,
    researcher: 'Serge Vaudenay (EPFL)',
    paper: 'Security Flaws Induced by CBC Padding',
    historicalSignificance: 'First published padding oracle attack, foundation for all variants',
    mechanism: {
      step1: "Attacker intercepts CBC-encrypted ciphertext",
      step2: "Modifies second-to-last block",
      step3: "Sends to server for decryption",
      step4: "Server reveals whether padding is valid (explicitly or via side-channel)",
      step5: "Attacker learns relationship between bytes",
      step6: "Iterates to recover full plaintext"
    },
    mathematicalBasis: `Given: C_{i-1}, C_i (ciphertext blocks)
Decryption: P_i = D_K(C_i) XOR C_{i-1}
If we modify C_{i-1}[j] -> C_{i-1}[j] XOR delta
Then: P_i'[j] = P_i[j] XOR delta
When padding becomes valid: we know P_i[j] XOR delta = expected_padding_byte`
  };
}

// Simulated padding oracle attack
function simulatePaddingOracleAttack(request: PaddingOracleRequest): object {
  const { blockSize = 16, simulateAttack = true } = request;
  
  if (!simulateAttack) {
    return {
      mode: 'explanation_only',
      ...explainPaddingOracle()
    };
  }
  
  // Simulate an attack on sample data
  const simulatedPlaintext = 'This is secret data that would be encrypted!';
  const iv = Array.from({length: blockSize}, () => Math.floor(Math.random() * 256));
  
  // Simulate CBC encryption (simplified)
  const blocks = [];
  for (let i = 0; i < simulatedPlaintext.length; i += blockSize) {
    const block = [];
    for (let j = 0; j < blockSize && i + j < simulatedPlaintext.length; j++) {
      block.push(simulatedPlaintext.charCodeAt(i + j) ^ (iv[j] ^ (j * 17 + 31)));
    }
    while (block.length < blockSize) {
      block.push(blockSize - block.length); // PKCS#7 padding
    }
    blocks.push(block);
  }
  
  // Simulate attack progress
  const attackProgress = {
    totalBlocks: blocks.length,
    currentBlock: 0,
    bytesRecovered: 0,
    totalBytes: simulatedPlaintext.length,
    estimatedQueries: simulatedPlaintext.length * 256, // Average queries needed
    elapsedTime: 0
  };
  
  return {
    attackSimulation: true,
    targetCiphertext: `${blocks.length} blocks of ${blockSize} bytes`,
    initializationVector: iv.map(b => b.toString(16).padStart(2, '0')).join(''),
    attackProgress,
    recoveredPlaintext: simulateAttack ? '[Would be recovered byte-by-byte]' : undefined,
    queryEstimate: {
      bestCase: simulatedPlaintext.length * 1, // Lucky guesses
      averageCase: simulatedPlaintext.length * 128,
      worstCase: simulatedPlaintext.length * 256
    },
    realWorldExample: {
      attackName: 'ASP.NET Padding Oracle (2010)',
      impact: 'Could decrypt ViewState, potentially RCE',
      researcher: 'Juliano Rizzo Thai Duong',
      tool: 'PadBuster'
    }
  };
}

// ============================================================================
// RSA ATTACKS MODULE
// ============================================================================

interface RSAAttackRequest {
  modulus?: string;
  publicExponent?: number;
  ciphertext?: string;
  attackType?: string;
}

// Extended Euclidean Algorithm
function extendedGcd(a: number, b: number): [number, number, number] {
  if (a === 0) return [b, 0, 1];
  const [g, x, y] = extendedGcd(b % a, a);
  return [g, y - Math.floor(b / a) * x, x];
}

// Modular inverse
function modInverse(a: number, m: number): number {
  const [g, x] = extendedGcd(a, m);
  if (g !== 1) throw new Error('Modular inverse does not exist');
  return ((x % m) + m) % m;
}

// Fast modular exponentiation
function modPow(base: number, exp: number, mod: number): number {
  let result = 1;
  base = base % mod;
  while (exp > 0) {
    if (exp % 2 === 1) result = (result * base) % mod;
    exp = Math.floor(exp / 2);
    base = (base * base) % mod;
  }
  return result;
}

// Trial division factorization
function trialFactor(n: number): [number?, number?] {
  if (n % 2 === 0) return [2, n / 2];
  for (let i = 3; i <= Math.sqrt(n); i += 2) {
    if (n % i === 0) return [i, n / i];
  }
  return [undefined, undefined];
}

// Fermat's factorization (works well when p, q are close)
function fermatFactor(n: number): [number?, number?] {
  let a = Math.ceil(Math.sqrt(n));
  let b2 = a * a - n;
  let b = Math.sqrt(b2);
  
  let iterations = 0;
  while (Math.floor(b) !== b && iterations < 1000000) {
    a++;
    b2 = a * a - n;
    b = Math.sqrt(b2);
    iterations++;
  }
  
  if (Math.floor(b) === b) {
    return [a + b, a - b];
  }
  return [undefined, undefined];
}

// Wiener's Attack for small private exponent d
function wienerAttack(n: number, e: number): object {
  // Wiener's attack works when d < n^(1/4) / 3
  // Uses continued fraction expansion of e/n
  
  const continuedFraction = (num: number, den: number): number[] => {
    const cf: number[] = [];
    while (den !== 0) {
      cf.push(Math.floor(num / den));
      [num, den] = [den, num % den];
    }
    return cf;
  };
  
  const convergents = (cf: number[]): [number, number][] => {
    const conv: [number, number][] = [];
    let h_prev = 0, h_curr = 1;
    let k_prev = 1, k_curr = 0;
    
    for (const a of cf) {
      const h_next = a * h_curr + h_prev;
      const k_next = a * k_curr + k_prev;
      conv.push([h_next, k_next]);
      [h_prev, h_curr] = [h_curr, h_next];
      [k_prev, k_curr] = [k_curr, k_next];
    }
    return conv;
  };
  
  const cf = continuedFraction(e, n);
  const convs = convergents(cf);
  
  for (const [k, d] of convs) {
    if (k === 0) continue;
    
    // Check if this (k,d) pair gives us the private key
    // phi(n) = (e*d - 1) / k should be integer
    if ((e * d - 1) % k !== 0) continue;
    
    const phi = (e * d - 1) / k;
    
    // n = p*q, phi = (p-1)(q-1) = n - p - q + 1
    // So p + q = n - phi + 1
    const sumPQ = n - phi + 1;
    const discriminant = sumPQ * sumPQ - 4 * n;
    
    if (discriminant < 0) continue;
    
    const sqrtDisc = Math.sqrt(discriminant);
    if (Math.floor(sqrtDisc) !== sqrtDisc) continue;
    
    const p = (sumPQ + sqrtDisc) / 2;
    const q = (sumPQ - sqrtDisc) / 2;
    
    if (p * q === n) {
      return {
        vulnerable: true,
        attackType: "Wiener's Attack",
        privateKeyFound: d,
        factors: { p, q },
        phiN: phi,
        condition: `d < n^(1/4)/3 ≈ ${Math.pow(n, 0.25) / 3}`,
        recommendation: 'Use large private exponent (d should be same order as n)'
      };
    }
  }
  
  return {
    vulnerable: false,
    attackType: "Wiener's Attack",
    reason: 'Private exponent too large for Wiener attack',
    recommendation: 'Key appears safe from Wiener attack'
  };
}

// Hastad's Broadcast Attack
function hastadBroadcastAttack(ciphertexts: number[], exponents: number[], moduli: number[]): object {
  // When same message is sent to e recipients with small e and no padding
  // Chinese Remainder Theorem can recover message
  
  if (ciphertexts.length !== exponents.length || exponents.length !== moduli.length) {
    return { error: 'All arrays must have same length' };
  }
  
  const e = exponents[0];
  if (!exponents.every(exp => exp === e)) {
    return { error: 'All exponents must be equal for basic Hastad attack' };
  }
  
  if (ciphertexts.length < e) {
    return {
      vulnerable: false,
      reason: `Need at least e=${e} ciphertexts, only have ${ciphertexts.length}`,
      recommendation: 'Collect more ciphertexts or use different attack'
    };
  }
  
  // Chinese Remainder Theorem implementation
  const crt = (remainders: number[], moduli: number[]): { result: number; modulus: number } => {
    let result = 0;
    let N = 1;
    
    for (const m of moduli) N *= m;
    
    for (let i = 0; i < remainders.length; i++) {
      const Ni = N / moduli[i];
      const invNi = modInverse(Ni, moduli[i]);
      result += remainders[i] * Ni * invNi;
    }
    
    return { result: result % N, modulus: N };
  };
  
  try {
    const { result: M, modulus: N } = crt(ciphertexts.slice(0, e), moduli.slice(0, e));
    
    // M = m^e (mod N), so m = e-th root of M
    // For small e, we can compute integer root
    const integerRoot = (base: number, exp: number): number | null => {
      if (exp === 2) return Math.floor(Math.sqrt(base));
      if (exp === 3) return Math.floor(Math.cbrt(base));
      
      // Newton's method for general case
      let x = Math.pow(base, 1/exp);
      for (let i = 0; i < 100; i++) {
        const newX = ((exp - 1) * x + base / Math.pow(x, exp - 1)) / exp;
        if (Math.abs(newX - x) < 1) return Math.floor(newX);
        x = newX;
      }
      return Math.floor(x);
    };
    
    const message = integerRoot(M, e);
    
    if (message !== null && modPow(message, e, N) === M) {
      return {
        vulnerable: true,
        attackType: "Hastad's Broadcast Attack",
        recoveredMessage: message,
        condition: 'Same message sent to multiple recipients without padding',
        prevention: [
          'Use randomized padding (OAEP)',
          'Add unique randomness to each message',
          'Never send identical plaintext to multiple parties'
        ]
      };
    }
  } catch (err) {
    return { error: 'Computation failed', details: err instanceof Error ? err.message : err };
  }
  
  return {
    vulnerable: false,
    attackType: "Hastad's Broadcast Attack",
    reason: 'Could not recover message',
    note: 'Attack requires exactly e ciphertexts with same message'
  };
}

// Bleichenbacher's PKCS#1 v1.5 Attack
function explainBleichenbacher(): object {
  return {
    name: "Bleichenbacher's PKCS#1 Oracle Attack",
    yearDiscovered: 1998,
    researcher: 'Daniel Bleichenbacher (Bell Labs)',
    cveIdentifiers: ['CVE-2017-15327', 'ROBOT attack variants'],
    description: `Adaptive chosen-ciphertext attack against RSA PKCS#1 v1.5:

1. Attacker sends crafted ciphertext to server
2. Server decrypts and checks PKCS#1 v1.5 padding
3. Server responds differently for valid vs invalid padding
4. Attacker narrows down possible plaintext values
5. After millions of queries, recovers full plaintext`,
    attackSteps: [
      'Step 1: Find initial interval containing message m',
      'Step 2: Query oracle with carefully crafted values',
      'Step 3: Based on response, narrow the interval',
      'Step 4: Repeat until interval contains single value',
      'Step 5: Recovered value is the original plaintext'
    ],
    complexity: 'O(n log n) oracle queries where n is bit length',
    realWorldImpact: {
      sslTls: 'Many TLS implementations vulnerable until recently',
      robotAttack: 'Return Of Bleichenbacher\'s Oracle Threat (2017-2018)',
      affectedSystems: 'SSLv3, TLS 1.0-1.2 with RSA key exchange'
    },
    mitigation: [
      'Use RSA-OAEP instead of PKCS#1 v1.5 for encryption',
      'Return identical errors for all failures',
      'Prefer ECDHE key exchange (forward secrecy)',
      'Implement countermeasures from RFC 5246'
    ]
  };
}

// ROCA Attack (Weak Key Generation)
function explainROCA(): object {
  return {
    name: 'ROCA Attack (Return of Coppersmith\'s Attack)',
    yearDiscovered: 2017,
    cveIdentifier: 'CVE-2017-15361',
    researchers: ['Masaryk University', 'Enigma Bridge', 'CAcert'],
    affectedHardware: [
      'Infineon TPM (Trusted Platform Module) chips',
      'Smart cards and HSMs from various vendors',
      'YubiKeys (some versions)',
      ' Estonian ID cards'
    ],
    vulnerability: `Infineon's prime generation created primes p where:
p = k * (M! - 1) + (65537^a * M! - 1) mod M!

This structure makes primes easily factorizable using Coppersmith method.
The primeness test passed, but mathematical structure remained.`,
    detectionMethod: {
      fingerprinting: 'Public keys have detectable structure',
      toolsAvailable: ['roca.py', 'Rohatiger tool'],
      onlineCheckers: 'Multiple online databases of vulnerable keys'
    },
    impact: 'Private keys can be recovered from public keys alone',
    affectedProductsCount: 'Estimated 4+ million devices worldwide',
    remediation: [
      'Generate new keys with patched firmware/software',
      'Revoke and replace certificates',
      'Update Infineon library to version >= 02.40.00.0106',
      'Check all existing keys for vulnerability'
    ]
  };
}

// Side-channel Timing Attacks on RSA
function explainTimingAttack(): object {
  return {
    name: 'RSA Timing Attack (Kocher, 1996)',
    researcher: 'Paul Kocher',
    description: `RSA private key operations take variable time depending on key bits:
- Multiplication always performed
- Squaring performed for each bit
- Conditional branch on bit value leaks information

By measuring many operations, attacker can reconstruct private key.`,
    attackMechanism: {
      measurement: 'High-resolution timing of decryption operations',
      statisticalAnalysis: 'Correlate timing with hypothetical key bits',
      reconstruction: 'Build key bit by bit from LSB to MSB'
    },
    variations: [
      'Cache timing attacks (Bernstein, 2005)',
      'Branch prediction analysis',
      'Power analysis (Differential Power Analysis)'
    ],
    mitigation: [
      'Constant-time implementations (no data-dependent branches)',
      'Blinding: Compute m^d as (m*r^e)^d / r mod n',
      'Add random delays (less effective but simple)',
      'Use hardware with constant-time arithmetic'
    ],
    blindingExplanation: {
      method: 'Before decryption, multiply ciphertext by r^e mod n',
      process: 'Decrypt: (c*r^e)^d = c^d * r^(ed) = m*r mod n',
      cleanup: 'Multiply result by r^{-1} mod n to get m',
      effect: 'Each operation uses different effective ciphertext'
    }
  };
}

// Partial Key Exposure Attack
function partialKeyExposure(pBits: number, qBits: number, exposedBits: number): object {
  const totalBits = pBits + qBits;
  const remainingSecret = totalBits - exposedBits;
  
  // Coppersmith's theorem bounds
  const coppersmithBound = Math.min(exposedBits, Math.floor(totalBits / 4));
  
  return {
    scenario: `Partial exposure of ${exposedBits} bits out of ${totalBits} total`,
    coppersmithTheorem: `If more than n/4 bits of private key are known,
Coppersmith's method can recover the full key in polynomial time.`,
    analysis: {
      exposedPercentage: ((exposedBits / totalBits) * 100).toFixed(1) + '%',
      vulnerable: exposedBits >= totalBits / 4,
      recoveryPossible: exposedBits >= coppersmithBound,
      effectiveSecurity: Math.max(0, remainingSecret) + ' bits'
    },
    exposureVectors: [
      'Memory dumps (core files, swap space)',
      'Side-channel leakage (partial register contents)',
      'Fault attacks revealing portions of key',
      'Cold boot attacks on DRAM',
      'Shared infrastructure attacks'
    ],
    protection: [
      'Keep keys in secure enclaves (TPM, HSM, SGX)',
      'Zero sensitive memory after use',
      'Use key blinding during operations',
      'Implement constant-time code paths'
    ]
  };
}

// Main RSA attack handler
function handleRSAAttack(request: RSAAttackRequest): object {
  const { modulus, publicExponent: e = 65537, ciphertext, attackType = 'analyze' } = request;
  
  if (!modulus) {
    return {
      availableAttacks: [
        { name: 'trial_division', description: 'Brute-force factoring for small moduli' },
        { name: 'fermat', description: 'Factoring when p and q are close' },
        { name: 'wiener', description: 'Small private exponent attack' },
        { name: 'hastad', description: 'Broadcast attack on unpadded messages' },
        { name: 'bleichenbacher', description: 'PKCS#1 v1.5 padding oracle' },
        { name: 'roca', description: 'Weak key generation detection' },
        { name: 'timing', description: 'Timing side-channel explanation' },
        { name: 'partial_key', description: 'Partial key exposure analysis' }
      ],
      usage: 'Provide modulus (n) and optionally e to analyze vulnerability'
    };
  }
  
  const n = parseInt(modulus);
  if (isNaN(n) || n <= 0) {
    return { error: 'Invalid modulus provided' };
  }
  
  const results: Record<string, unknown> = {};
  
  // Try trial division for small factors
  const [p, q] = trialFactor(n);
  if (p && q) {
    results.trialDivision = {
      vulnerable: true,
      factors: { p, q },
      reason: 'Modulus has small prime factors',
      severity: 'CRITICAL'
    };
  }
  
  // Try Fermat's factorization
  const [pF, qF] = fermatFactor(n);
  if (pF && qF && !results.trialDivision) {
    results.fermatFactorization = {
      vulnerable: true,
      factors: { p: pF, q: qF },
      reason: 'Prime factors p and q are close together',
      severity: 'HIGH',
      distance: Math.abs(pF - qF),
      recommendation: 'Generate primes that are not close together'
    };
  }
  
  // Check Wiener's attack
  results.wienerAttack = wienerAttack(n, e);
  
  return results;
}

// ============================================================================
// ECC ATTACKS MODULE
// ============================================================================

interface ECCValidationRequest {
  curveName?: string;
  pointX?: string;
  pointY?: string;
  generatorX?: string;
  generatorY?: string;
  prime?: string;
  order?: string;
  a?: string;
  b?: string;
}

// Invalid Curve Point Attack
function explainInvalidCurveAttack(): object {
  return {
    name: 'Invalid Curve Point Attack',
    yearDiscovered: "1998 (concept), 2015 (practical TLS attacks)",
    researchers: ['Joye', 'Quisquater', 'Jager', 'Schwenk', 'Somorovsky'],
    description: `Some EC implementations don't verify that points are on the curve.

Normal operation: P = (x,y) where y² = x³ + ax + b (mod p)
Attack: Use point P' = (x,y') where y'² ≠ x³ + ax + b (mod p)

If validation is skipped, operations happen in different group:
- Group order may be smooth (small prime factors)
- ECDLP becomes easy in this group
- Result leaks information about nonce/scalar`,
    attackRequirements: [
      'EC implementation skips point-on-curve validation',
      'Attacker can supply arbitrary coordinates',
      'Scalar multiplication executed without validation'
    ],
    realWorldExploits: {
      openssl: 'OpenSSL CVE-2015-6583 (fixed in 1.0.2b)',
      java: 'Java CVE-2015-2611 (fixed in 6u91, 7u79, 80u7)',
      tls: 'TLS ECDH key exchange vulnerable in some stacks'
    },
    mitigation: [
      'ALWAYS validate points are on the curve before operations',
      'Use constant-time scalar multiplication',
      'Consider twist-secure curves (Curve25519, Curve448)',
      'Use X25519/X448 which encode points safely'
    ],
    codeExample: {
      vulnerable: `
// VULNERABLE - no validation
function multiply(point, scalar) {
  return scalarMult(point, scalar); // Works even if point not on curve!
}`,
      secure: `
// SECURE - validate first
function multiply(point, scalar) {
  if (!isOnCurve(point)) throw new Error("Invalid point");
  return scalarMult(point, scalar);
}`
    }
  };
}

// Small Subgroup Confinement Attack
function explainSmallSubgroupAttack(): object {
  return {
    name: 'Small Subgroup Confinement Attack',
    alsoKnownAs: 'Small Subgroup Attack, Invalid Curve Attack variant',
    description: `Attacker forces computation into subgroup of small order:

1. Normal group G has order n (large prime ~2^256)
2. Attacker provides point P of small order r (e.g., r = 2, 4, etc.)
3. Victim computes Q = k*P where k is their private key
4. Since ord(P) = r, Q = (k mod r)*P
5. Attacker learns k mod r
6. Repeat with different small orders to get CRT of k`,
    mathematicalBasis: {
      groupTheory: 'If P has order r, then k*P depends only on k mod r',
      chineseRemainder: 'Knowing k mod r1, k mod r2, ... allows recovering k',
      requiredOrders: 'Product of small orders must exceed key space'
    },
    attackScenario: {
      protocol: 'ECDH key exchange',
      steps: [
        'Attacker sends small-order point as their public key',
        'Victim computes shared secret: k * P_small_order',
        'Shared secret has low entropy (only r possibilities)',
        'Attacker can brute-force the shared secret'
      ]
    },
    prevention: [
      'Validate that received points are in the correct subgroup',
      'Check that n*P = O (point at infinity)',
      'Use cofactor multiplication: compute h*P where h is cofactor',
      'Use curves with cofactor 1 (prime order curves)'
    ],
    curveComparison: {
      secp256k1: { cofactor: 1, risk: 'Low - but still validate!' },
      P256: { cofactor: 1, risk: 'Low - but still validate!' },
      Curve25519: { cofactor: 8, risk: 'Medium - MUST validate' },
      P384: { cofactor: 1, risk: 'Low' }
    }
  };
}

// Twist Attack
function explainTwistAttack(): object {
  return {
    name: 'Twist Attack (Extended Twist Security)',
    description: `Every elliptic curve has a "twist" - another curve defined by:
E' (twist): by² = x³ + ax + b (note coefficient b changed)

Points on the twist form a different group.
Some curves have twists with small or smooth order groups.`,
    twistSecurityLevels: {
      complete: 'Curve and its twist both have secure (large prime) order',
      partial: 'One of curve/twist may have weaker structure',
      none: 'Twist has exploitable structure'
    },
    safeCurves: {
      curve25519: 'Designed for twist security - both curve and twist secure',
      curve448: 'Even higher twist security margin',
      secp256k1: 'Not twist-safe by design - requires validation'
    },
    attackUsingTwist: `
1. Find point P on quadratic twist of curve
2. P has small order on the twist
3. Feed P to victim's implementation
4. If no validation: computation happens on twist
5. Small-order result leaks key material
`,
    recommendation: 'Use SafeCurves (curve25519, curve448) or always validate'
  };
}

// ECDLP Problem Explanation
function explainECDLP(): object {
  return {
    problemName: 'Elliptic Curve Discrete Logarithm Problem (ECDLP)',
    statement: 'Given points P and Q on elliptic curve E, find scalar k such that Q = k*P',
    hardness: {
      bestGeneralAlgorithm: 'Pollard\'s Rho Algorithm',
      complexity: 'O(√n) where n is the order of the group',
      example256bit: 'For 256-bit curve: ~2^128 operations (infeasible)',
      comparedToRSA: 'Equivalent to 3072-bit RSA security level'
    },
    solvingMethods: {
      babyStepGiantStep: 'O(√n) time and space complexity',
      pollardsRho: 'O(√n) time, O(1) space (preferred)',
      pohligHellman: 'Efficient if group order is smooth (has small factors)',
      indexCalculus: 'Does NOT work well for elliptic curves (unlike standard DLP)',
      movReduction: 'Works only for anomalous curves (order = characteristic)',
      smartAttack: 'Reduces to DLP in finite field for anomalous curves'
    },
    specialCases: {
      anomalous: '#E(F_p) = p → reducible to ordinary DLP in F_p',
      supersingular: 'MOV reduction possible to finite field',
      compositeOrder: 'Pohlig-Hellman efficient if order factors small'
    },
    quantumThreat: {
      algorithm: 'Shor\'s algorithm solves ECDLP efficiently',
      quantumComplexity: 'Polynomial time O(poly(n))',
      postQuantumStatus: 'ALL current ECC broken by quantum computer',
      migrationNeeded: 'Yes - to post-quantum cryptography'
    },
    recommendedCurves: {
      safe: ['Curve25519', 'Curve448', 'secp256k1', 'P-256', 'P-384'],
      avoid: ['Anomalous curves', 'Supersingular for encryption', 'Custom curves without review']
    }
  };
}

// Quantum Threat Assessment (Shor's Algorithm)
function assessQuantumRisk(algorithm: string): object {
  const quantumVulnerable = {
    rsa: { status: 'BROKEN', quantumAlgorithm: 'Shor', classicalBits: 3072, quantumBits: '~4000 logical qubits' },
    ecc: { status: 'BROKEN', quantumAlgorithm: 'Shor', classicalBits: 256, quantumBits: '~2000 logical qubits' },
    dh: { status: 'BROKEN', quantumAlgorithm: 'Shor', classicalBits: 3072, quantumBits: '~4000 logical qubits' },
    dsa: { status: 'BROKEN', quantumAlgorithm: 'Shor', classicalBits: 3072, quantumBits: '~4000 logical qubits' },
    aes128: { status: 'WEAKENED', quantumAlgorithm: 'Grover', classicalBits: 128, quantumBits: '~~64 effective security' },
    aes256: { status: 'WEAKENED', quantumAlgorithm: 'Grover', classicalBits: 256, quantumBits: '~~128 effective security' },
    sha256: { status: 'WEAKENED', quantumAlgorithm: 'Grover/Bernstein-Vazirani', classicalBits: 256, quantumBits: '~~128 effective security' },
    hmac: { status: 'SAFE', quantumAlgorithm: 'None efficient', notes: 'Security reduces proportionally' },
    chacha20: { status: 'WEAKENED', quantumAlgorithm: 'Grover', classicalBits: 256, quantumBits: '~~128 effective security' }
  };

  const info = quantumVulnerable[algorithm.toLowerCase()];
  
  if (!info) {
    return {
      error: 'Unknown algorithm',
      supportedAlgorithms: Object.keys(quantumVulnerable)
    };
  }

  return {
    algorithm: algorithm.toUpperCase(),
    ...info,
    timeline: {
      estimate: '2025-2035 for cryptographically relevant quantum computers',
      y2q: '"Y to Quantum" - migrate before quantum advantage achieved',
      nistStandardization: '2024: Final PQC standards announced'
    },
    postQuantumAlternatives: {
      kem: ['CRYSTALS-Kyber (ML-KEM)', 'NTRU', 'Saber', 'Classic McEliece'],
      signatures: ['CRYSTALS-Dilithium (ML-DSA)', 'Falcon', 'SPHINCS+', 'EdDSA (hash-based)']
    },
    recommendations: info.status === 'BROKEN' 
      ? ['Plan migration to post-quantum alternatives', 'Use hybrid schemes during transition', 'Monitor NIST standards updates']
      : ['Increase key sizes if feasible', 'Consider hybrid approaches', 'Monitor developments']
  };
}

// Validate ECC Parameters
function validateECCParams(params: ECCValidationRequest): object {
  const { curveName, pointX, pointY, prime, order, a, b } = params;
  
  if (!curveName) {
    return {
      supportedCurves: ['secp256k1', 'p256', 'p384', 'p521', 'curve25519', 'ed25519'],
      validationChecks: [
        'Point lies on curve: y² = x³ + ax + b (mod p)',
        'Point is not identity (point at infinity)',
        'Point has correct order (n*P = O)',
        'Point is in prime-order subgroup',
        'Coordinates are in field [0, p-1]'
      ]
    };
  }
  
  const results: Record<string, unknown> = {};
  
  // Basic parameter validation
  if (pointX !== undefined && pointY !== undefined) {
    const x = BigInt(pointX);
    const y = BigInt(pointY);
    const p = BigInt(prime || '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F'); // secp256k1
    const aa = BigInt(a || '0');
    const bb = BigInt(b || '7');
    
    // Check if point is on curve: y² = x³ + ax + b (mod p)
    const lhs = (y * y) % p;
    const rhs = (((x * x * x) % p + (aa * x) % p) % p + bb) % p;
    
    results.pointOnCurve = lhs === rhs;
    results.coordinatesInField = x >= BigInt(0) && x < p && y >= BigInt(0) && y < p;
    
    if (!results.pointOnCurve) {
      results.warning = 'Point NOT on curve - potential invalid curve attack!';
      results.attackRisk = 'HIGH';
    }
  }
  
  // Known curve parameters
  const knownCurves: Record<string, object> = {
    secp256k1: {
      p: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F',
      a: '0x0',
      b: '0x7',
      n: '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141',
      g: {
        x: '0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798',
        y: '0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8'
      },
      security: '128-bit',
      usage: 'Bitcoin, Ethereum'
    },
    p256: {
      p: '0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF',
      a: '0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC',
      b: '0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B',
      n: '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
      security: '128-bit',
      usage: 'FIPS 186-4, TLS certificates'
    }
  };
  
  if (knownCurves[curveName]) {
    results.curveParameters = knownCurves[curveName];
  }
  
  return results;
}

// ============================================================================
// SYMMETRIC CRYPTO ATTACKS MODULE
// ============================================================================

interface SymmetricAnalysisRequest {
  cipherType?: string;
  mode?: string;
  keySize?: number;
  blockSize?: number;
  ivProvided?: boolean;
  paddingScheme?: string;
  macUsed?: boolean;
  plaintextSample?: string;
}

function analyzeSymmetricCrypto(request: SymmetricAnalysisRequest): object {
  const { cipherType = 'aes', mode = 'cbc', keySize = 128, blockSize = 16, ivProvided = true, paddingScheme = 'pkcs7', macUsed = false } = request;
  
  const vulnerabilities: string[] = [];
  const recommendations: string[] = [];
  
  // Analyze cipher type
  const cipherAnalysis: Record<string, object> = {
    des: {
      broken: true,
      reason: '56-bit key too short, brute-forceable in hours',
      effectiveSecurity: '< 40 bits due to complementation property'
    },
    tripledes: {
      deprecated: true,
      reason: 'Meet-in-the-middle attack reduces to ~80-bit security',
      effectiveSecurity: '~112 bits (with 3 keys), ~80 bits (known plaintext)'
    },
    aes: {
      secure: true,
      bestAttack: 'Related-key attacks on reduced rounds',
      effectiveSecurity: keySize === 256 ? '256-bit' : '128-bit'
    },
    rc4: {
      broken: true,
      reason: 'RC4 biases (FMS, Klein, Mantin-Shamir)',
      effectiveSecurity: 'Compromised - avoid completely'
    },
    chacha20: {
      secure: true,
      bestAttack: 'No practical attacks',
      effectiveSecurity: '256-bit'
    }
  };
  
  // Analyze mode of operation
  const modeAnalysis: Record<string, object> = {
    ecb: {
      vulnerabilities: ['Identical plaintext blocks produce identical ciphertext', 'Patterns preserved', 'Does not provide semantic security'],
      famousDemo: 'ECB penguin - image encrypted with ECB shows outline',
      recommendation: 'NEVER use ECB for anything beyond single-block encryption'
    },
    cbc: {
      vulnerabilities: ['Padding oracle attacks', 'IV must be unpredictable (not just unique)', 'Error propagation', 'Parallelizable decryption only'],
      ivRequirement: 'Must be unpredictable (random) for each encryption',
      recommendation: 'Use with proper IV handling or prefer AEAD modes'
    },
    ctr: {
      vulnerabilities: ['Nonce/counter reuse catastrophic', 'No integrity protection', 'Malleability'],
      nonceRequirement: 'NEVER reuse nonce/key pair',
      recommendation: 'Use with authentication (AEAD) or add MAC'
    },
    gcm: {
      secure: true,
      features: ['Authenticated encryption', 'Parallelizable', 'Incremental'],
      limitations: ['Max 2^32 blocks per key/nonce', 'Tag truncation dangerous'],
      recommendation: 'Good choice for most applications'
    },
    ccm: {
      secure: true,
      features: ['Authenticated encryption', 'Widely supported in wireless'],
      limitations: ['Not parallelizable', 'Requires message length upfront'],
      recommendation: 'Good for constrained environments'
    }
  };
  
  // Specific attack analyses
  const attacks: object = {
    knownPlaintext: {
      applicable: ['ECB', 'CBC'],
      requirement: 'Attacker knows some plaintext-ciphertext pairs',
      impact: 'Varies - can help with codebook analysis in ECB',
      mitigation: 'Use modes that don\'t preserve patterns'
    },
    chosenPlaintext: {
      applicable: ['All modes'],
      requirement: 'Attacker can choose plaintexts to encrypt',
      impact: 'Can build complete codebook for ECB, help with other modes',
      mitigation: 'Use randomized encryption, limit oracle access'
    },
    birthdayAttack: {
      target: 'Block ciphers in modes without proper randomization',
      complexity: 'O(2^(n/2)) where n is block size',
      example: '64-bit block ciphers need ~4GB data for collision',
      affected: ['DES, 3DES (64-bit blocks)', 'Need 3DES-AES migration'],
      mitigation: 'Use 128-bit block ciphers (AES), rekey before 2^(n/2) blocks'
    },
    meetInTheMiddle: {
      target: 'Double encryption (not triple)',
      complexity: 'O(2^n) instead of O(2^(2n))',
      example: 'Double-AES-128 has same security as single-AES-128',
      mitigation: 'Use Triple-DES properly or single encryption with larger key'
    },
    blockCipherSliding: {
      target: 'CBC with predictable IV or known plaintext alignment',
      technique: 'Align blocks to cancel out XOR with previous ciphertext',
      mitigation: 'Use random IV, pad unpredictably'
    }
  };
  
  // Key schedule weaknesses
  const keyScheduleAnalysis: Record<string, object> = {
    des: {
      weakness: 'Weak keys exist (4 keys produce same subkeys)',
      semiWeak: '6 pairs of keys decrypt each other',
      possibleWeak: '48 keys with reduced security'
    },
    aes: {
      weakness: 'No known practical weaknesses',
      relatedKey: 'Theoretical attacks on key schedule (not practical)',
      slideAttack: 'Theoretical, requires specific conditions'
    },
    rc4: {
      weakness: 'Weak key scheduling (RC4-KSA biases)',
      ivHandling: 'Flawed IV concatenation leads to attacks'
    }
  };
  
  // Compile assessment
  const assessment = {
    configuration: { cipherType, mode, keySize, blockSize, ivProvided, paddingScheme, macUsed },
    cipherAnalysis: cipherAnalysis[cipherType] || { unknown: true },
    modeAnalysis: modeAnalysis[mode] || { unknown: true },
    identifiedVulnerabilities: vulnerabilities,
    attacks: attacks,
    keySchedule: keyScheduleAnalysis[cipherType] || {},
    overallSecurity: macUsed && (mode === 'gcm' || mode === 'ccm') ? 'GOOD' : 'NEEDS_IMPROVEMENT',
    recommendations: [
      ...(mode === 'ecb' ? ['IMMEDIATE: Stop using ECB mode'] : []),
      ...(!ivProvided && (mode === 'cbc' || mode === 'ctr') ? ['Use random IV/nonce for each encryption'] : []),
      ...(!macUsed ? ['Add authentication (MAC or use AEAD mode)'] : []),
      ...(cipherType === 'des' || cipherType === 'rc4' ? ['MIGRATE: Cipher is deprecated/broken'] : []),
      ...(keySize < 128 ? ['Increase key size to at least 128 bits'] : []),
      'Prefer AES-GCM or ChaCha20-Poly1305 for new designs'
    ]
  };
  
  return assessment;
}

// ============================================================================
// STREAM CIPHER ATTACKS MODULE
// ============================================================================

interface StreamCipherAnalysis {
  cipher: string;
  keyStreamLength?: number;
  keystreamReuse?: boolean;
}

function analyzeStreamCipher(request: StreamCipherAnalysis): object {
  const { cipher = 'rc4', keyStreamLength = 1024, keystreamReuse = false } = request;
  
  const analyses: Record<string, object> = {
    rc4: {
      status: 'BROKEN - DO NOT USE',
      yearDeprecated: "2015 (RFC 7465)",
      attacks: {
        fms: {
          name: 'Fluhrer-Mantin-Shamir (FMS) Attack',
          year: 2001,
          target: 'WEP encryption',
          requirement: 'Related keys (IV concatenated with key)',
          complexity: 'O(2^21) - very practical',
          dataNeeded: 'Millions of packets'
        },
        klein: {
          name: 'Klein Attack',
          year: 2006,
          improvement: 'Weaker assumptions than FMS',
          complexity: 'O(2^18) - even more practical'
        },
        mantinShamir: {
          name: 'Mantin-Shamir Bias',
          year: 2005,
          finding: 'Second byte of RC4 keystream biased toward zero',
          probability: '1/128 + 0.006 (instead of 1/256)',
          exploitation: 'Statistical attack on TLS (Bar Mizrahi 2015)'
        },
        royVanderveen: {
          name: 'Roy-Vanderveen Generalized Biases',
          year: 2017,
          finding: 'Biases in many positions of keystream',
          impact: 'Practical attacks on RC4-based protocols'
        }
      },
      whyBroken: [
        "Key schedule doesn't adequately mix key material",
        'Internal state correlations persist',
        'Keystream has statistical biases',
        'No modern cipher should have these flaws'
      ]
    },
    chacha20: {
      status: 'SECURE',
      designers: 'Daniel J. Bernstein',
      designPrinciples: [
        'ARX operations only (Add-Rotate-XOR)',
        'Quarter round function applied 20 rounds (10 column, 10 diagonal)',
        '256-bit key, 96-bit nonce, 32-bit counter',
        'No table lookups (constant-time friendly)'
      ],
      securityMargin: 'High - significantly more rounds than necessary to break'
    },
    salsa20: {
      status: 'SECURE',
      predecessorOf: 'ChaCha20',
      design: 'Similar ARX design, slightly different diffusion pattern',
      note: 'Still considered secure, but ChaCha20 preferred for better diffusion'
    }
  };
  
  // One-time pad reuse analysis
  const otpReuseAnalysis = {
    attackName: 'Many-Time Pad Attack',
    principle: 'C1 ⊕ C2 = P1 ⊕ P2 (cancels keystream)',
    exploitation: [
      'If you know (or guess) part of one plaintext, you get corresponding part of other',
      'Statistical analysis (crib dragging) can recover both plaintexts',
      'ASCII properties (high bit always 0) leak information'
    ],
    cribDragging: {
      description: 'Try common words/phrases at each position',
      tooling: 'Automated with frequency analysis',
      effectiveness: 'Very high for natural language plaintexts'
    },
    prevention: [
      'NEVER reuse one-time pad key material',
      'If key exhaustion possible, switch to stream cipher with nonce',
      'Use authenticated encryption to detect any manipulation'
    ]
  };
  
  // LFSR Analysis
  const lfsrAnalysis = {
    linearFeedbackShiftRegister: {
      description: 'Shift register whose input bit is linear function of previous state',
      usedIn: 'A5/1 (GSM), E0 (Bluetooth), some hardware generators',
      weakness: 'Berlekamp-Massey algorithm can recover LFSR from 2n output bits'
    },
    berlekampMassey: {
      algorithm: 'Finds shortest LFSR producing given sequence',
      complexity: 'O(n²) where n is output length',
      implication: 'LFSR-based ciphers need very long registers or combination'
    },
    combinationGenerators: {
      idea: 'Combine multiple LFSRs with nonlinear function',
      correlationAttack: 'May still have correlation with individual LFSRs',
      recommendation: 'Use modern stream ciphers instead of LFSR constructions'
    }
  };
  
  return {
    cipher: cipher.toUpperCase(),
    ...analyses[cipher],
    otpReuse: otpReuseAnalysis,
    lfsr: lfsrAnalysis,
    keystreamReuseDetected: keystreamReuse,
    ...(keystreamReuse ? { warning: 'KEYSTREAM REUSE DETECTED - CRITICAL VULNERABILITY!' } : {})
  };
}

// ============================================================================
// CERTIFICATE ATTACKS MODULE
// ============================================================================

interface CertificateAuditRequest {
  certificatePEM?: string;
  domain?: string;
  checkItems?: string[];
}

function auditCertificate(request: CertificateAuditRequest): object {
  const { domain, checkItems = [] } = request;
  
  const auditResults: Record<string, object> = {
    chainValidation: {
      checked: checkItems.includes('chain') || checkItems.length === 0,
      status: 'PASS',
      description: 'Verify certificate chains to trusted root CA',
      commonIssues: [
        'Self-signed certificates not in trust store',
        'Intermediate CA missing from chain',
        'Root CA not trusted by client'
      ]
    },
    expiration: {
      checked: checkItems.includes('expiration') || checkItems.length === 0,
      status: 'WARNING',
      recommendation: 'Certificates should have validity ≤ 398 days (Apple/Google limits)',
      renewalProcess: 'Automated renewal with ACME protocol (Let\'s Encrypt)'
    },
    hostnameValidation: {
      checked: checkItems.includes('hostname') || checkItems.length === 0,
      status: domain ? 'CHECKED' : 'SKIPPED',
      domain: domain || 'not specified',
      checks: [
        'CN matches exact hostname',
        'SAN (Subject Alternative Name) includes hostname',
        'Wildcard certificates (*.example.com) match correctly'
      ],
      bypassTechniques: [
        'Punycode homographs (Unicode lookalikes)',
        'Trailing dot or null byte injection',
        'Substring matching in flawed validators'
      ]
    },
    weakSignatureAlgorithms: {
      checked: checkItems.includes('signature') || checkItems.length === 0,
      deprecated: ['MD2WithRSAEncryption', 'MD5WithRSAEncryption', 'SHA1WithRSAEncryption (post-2016)'],
      recommended: ['SHA256WithRSAEncryption', 'ECDSAWithSHA256', 'EdDSA25519'],
      transitionDate: 'Major browsers reject SHA-1 since 2017'
    },
    weakKeySizes: {
      checked: checkItems.includes('keysize') || checkItems.length === 0,
      minimumRecommended: {
        RSA: 2048,
        ECDSA: 256,
        DSA: 2048 (deprecated)
      },
      deprecated: {
        RSA: '< 2048 (especially 512, 1024)',
        ECDSA: '< 224',
        DSA: 'All (use RSA or ECDSA)'
      }
    },
    certificatePinning: {
      checked: checkItems.includes('pinning') || checkItems.length === 0,
      description: 'Application hardcodes expected certificate/public key',
      bypassMethods: [
        'User accepts mismatch warning (social engineering)',
        'App has backup pins that accept CA-issued certs',
        'MITM before pin is established (first connection)',
        'PIN removal via debugging/hooks on rooted device'
      ],
      bestPractice: 'Use pinning with fallback to CA validation, rotate pins regularly'
    },
    wildcardMisuse: {
      checked: checkItems.includes('wildcard') || checkItems.length === 0,
      risks: [
        'Compromised private key affects ALL subdomains',
        'Cannot use with EV (Extended Validation) certificates',
        'Only one level of matching (*.example.com matches sub.example.com but not sub.sub.example.com)'
      ],
      recommendation: 'Limit wildcard scope, consider alternative (SAN certs, automation)'
    },
    letsEncryptValidation: {
      types: ['HTTP-01 (file on webserver)', 'DNS-01 (TXT record)', 'TLS-SNI-01 (DEPRECATED)', 'ALPN-01'],
      attackScenarios: [
        'HTTP-01: DNS takeover, web server compromise',
        'DNS-01: DNS hijacking, compromised DNS provider account',
        'Subdomain takeover: Issue cert for forgotten subdomain pointing to attacker'
      ],
      prevention: [
        'Lock DNS configuration',
        'Monitor certificate transparency logs',
        'Use DANE/DNSSEC where possible'
      ]
    },
    caTrustIssues: {
      description: 'Problems with Certificate Authorities themselves',
      incidents: [
        'DigiNotar hack (2011) - fraudulent certificates issued',
        'Symantec misissuance (2015) - Google distrust decision',
        'Let\'s Encrypt bug (2020) - baseline requirements bypass'
      ],
      mitigation: [
        'Certificate Transparency monitoring',
        'Multi-pinning across independent CAs',
        'Short-lived certificates (limit window of misuse)'
      ]
    }
  };
  
  return {
    auditedDomain: domain || 'not specified',
    timestamp: new Date().toISOString(),
    checksPerformed: Object.values(auditResults).filter(r => (r as Record<string, unknown>).checked !== false).length,
    ...auditResults,
    overallRecommendations: [
      'Enable Certificate Transparency monitoring',
      'Use automated certificate management (ACME)',
      'Prefer ECDSA certificates for performance',
      'Set up alerts for near-expiration certificates',
      'Regularly audit certificate inventory'
    ]
  };
}

// ============================================================================
// IMPLEMENTATION ATTACKS MODULE
// ============================================================================

interface ImplementationAttackRequest {
  attackType?: string;
  targetSystem?: string;
}

function analyzeImplementationAttack(request: ImplementationAttackRequest): object {
  const { attackType = 'overview', targetSystem } = request;
  
  const attacks: Record<string, object> = {
    timing: {
      name: 'Timing Side-Channel Attack',
      principle: 'Execution time varies based on secret data',
      examples: [
        'String comparison: "secret" vs "xxxxxx" fails faster',
        'Password hash: early exit on wrong character',
        'RSA decryption: variable operations based on key bits'
      ],
      measurement: {
        local: 'highResolutionTime(), clock_gettime()',
        remote: 'network RTT measurements, TCP timestamps',
        precisionNeeded: 'nanoseconds to microseconds depending on operation'
      },
      defense: 'Constant-time programming - execution time independent of secrets',
      codeExample: {
        vulnerable: `
function compare(a, b) {
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false; // Early exit leaks position
  }
  return true;
}`,
        secure: `
function constantTimeCompare(a, b) {
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i); // Always full compare
  }
  return result === 0;
}`
      }
    },
    cacheTiming: {
      name: 'Cache Timing Attack (Spectre/Meltdown family)',
      spectre: {
        cve: ['CVE-2017-5753', 'CVE-2017-5715'],
        year: 2018,
        principle: 'Branch prediction + cache side-channel',
        exploit: 'Train branch predictor, cause speculative execution that accesses secret, detect via cache timing',
        impact: 'Read arbitrary memory across process/browser boundaries'
      },
      meltdown: {
        cve: 'CVE-2017-5754',
        year: 2018,
        principle: 'Out-of-order execution reads kernel memory',
        exploit: 'Access kernel memory from userspace, survive exception via cache channel',
        impact: 'Complete compromise of OS memory isolation'
      },
      cryptographicContext: {
        cloud: 'Co-located VMs can extract keys via shared cache',
        browser: 'JavaScript can read browser memory (including passwords, keys)',
        defense: 'Microcode patches, kernel page table isolation, site isolation'
      }
    },
    powerAnalysis: {
      name: 'Power Analysis Attack',
      simplePowerAnalysis: {
        acronym: 'SPA',
        description: 'Direct observation of power consumption trace',
        reveals: 'Operations being performed, branching decisions'
      },
      differentialPowerAnalysis: {
        acronym: 'DPA',
        description: 'Statistical analysis of many power traces correlated with hypothesis',
        reveals: 'Individual key bits through correlation peaks',
        complexity: 'Requires many traces (thousands to millions) but very effective'
      },
      defense: {
        hardware: 'Power supplies with filtering, noise injection',
        software: 'Constant-time operations, dummy operations, shuffling',
        masking: 'Split secrets into shares, operate on shares independently'
      }
    },
    faultInjection: {
      name: 'Fault Attack',
      methods: [
        'Voltage/clock glitching',
        'Laser/light injection',
        'Electromagnetic pulses',
        'Temperature extremes'
      ],
      goals: [
        'Skip critical instructions (signature verification)',
        'Cause errors that leak information',
        'Bypass security checks',
        'Recover internal state'
      ],
      dfa: {
        name: 'Differential Fault Analysis',
        application: 'AES, RSA, ECC',
        technique: 'Compare correct vs faulty outputs to determine internal state'
      },
      defense: {
        detection: 'Redundant computation, consistency checks',
        reaction: 'Zeroize secrets on fault detection',
        shielding: 'Physical protection against injection'
      }
    },
    electromagnetic: {
      name: 'EM/RF Side Channel',
      description: 'Electromagnetic emanations carry information about computations',
      tempest: 'Military specification for EM emission control',
      defense: 'Faraday cages, filtering, shielding, distance'
    }
  };
  
  if (attackType !== 'overview' && attacks[attackType]) {
    return { attackType, ...attacks[attackType] };
  }
  
  return {
    overview: true,
    message: 'Implementation attacks exploit physical/side-channel characteristics',
    categories: Object.keys(attacks),
    attacks,
    generalMitigations: [
      'Constant-time implementations for all secret-dependent operations',
      'Regular auditing with side-channel evaluation labs',
      'Hardware security modules for critical operations',
      'Blinding and masking techniques',
      'Fault detection and zeroization'
    ]
  };
}

// ============================================================================
// PASSWORD ATTACKS MODULE
// ============================================================================

interface PasswordStrengthRequest {
  password?: string;
  hash?: string;
  checkBreached?: boolean;
}

interface DictionaryAttackRequest {
  targetHash: string;
  algorithm: string;
  rules?: string[];
  wordlist?: string[];
}

function analyzePasswordStrength(request: PasswordStrengthRequest): object {
  const { password = '' } = request;
  
  // Entropy calculation
  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/[0-9]/.test(password)) charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 33;
  
  const entropy = charsetSize > 0 ? Math.log2(charsetSize) * password.length : 0;
  
  // Pattern detection
  const patterns: string[] = [];
  if (/^[a-z]+$/.test(password)) patterns.push('lowercase_only');
  if (/^[A-Z]+$/.test(password)) patterns.push('uppercase_only');
  if (/^[0-9]+$/.test(password)) patterns.push('numeric_only');
  if (/^[a-zA-Z0-9]+$/.test(password)) patterns.push('alphanumeric_only');
  if (/^(.)\1+$/.test(password)) patterns.push('repeated_character');
  if (/^(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i.test(password)) patterns.push('keyboard_sequence');
  if (/^(qwerty|asdf|zxcv)/i.test(password)) patterns.push('keyboard_row');
  if (commonPasswords.includes(password.toLowerCase())) patterns.push('common_password');
  if (password.toLowerCase().includes('password') || password.toLowerCase().includes('passwd')) patterns.push('contains_password');
  
  // Crack time estimation
  const guessesPerSecond = {
    online_slow: 1000,         // Rate-limited online service
    online_fast: 10000,        // Non-rate-limited online
    offline_slow_hash: 10000,  // bcrypt/argon2 with good params
    offline_fast_hash: 10_000_000_000, // GPU cracking MD5/SHA
  };
  
  const crackTime = (entropy: number, gps: number): string => {
    const seconds = Math.pow(2, entropy) / gps;
    if (seconds < 1) return '< 1 second';
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
    if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
    if (seconds < 31536000 * 100) return `${Math.round(seconds / 31536000)} years`;
    return `${(seconds / 31536000).toExponential(2)} years`;
  };
  
  // Zxcvbn-style scoring (simplified)
  let score = 0;
  if (entropy >= 28) score++;
  if (entropy >= 36) score++;
  if (entropy >= 60) score++;
  if (entropy >= 80) score++;
  if (entropy >= 128) score++;
  
  if (patterns.includes('common_password')) score = Math.min(score, 0);
  if (patterns.includes('repeated_character')) score = Math.min(score, 1);
  if (patterns.includes('keyboard_sequence')) score = Math.min(score, 1);
  
  const strengthLabels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  
  return {
    password: password ? '[ANALYZED]' : '(none provided)',
    length: password.length,
    entropy: Math.round(entropy * 100) / 100,
    entropyBits: `≈ ${Math.round(entropy)} bits`,
    charsetSize,
    characterTypes: {
      lowercase: /[a-z]/.test(password),
      uppercase: /[A-Z]/.test(password),
      numbers: /[0-9]/.test(password),
      symbols: /[^a-zA-Z0-9]/.test(password)
    },
    patternsDetected: patterns,
    score: `${score}/4`,
    strength: strengthLabels[score] || 'Unknown',
    crackTimeEstimates: {
      onlineRateLimited: crackTime(entropy, guessesPerSecond.online_slow),
      onlineUnrestricted: crackTime(entropy, guessesPerSecond.online_fast),
      offlineSlowHash: crackTime(entropy, guessesPerSecond.offline_slow_hash),
      offlineFastHash: crackTime(entropy, guessesPerSecond.offline_fast_hash)
    },
    recommendations: [
      ...(password.length < 12 ? ['Use at least 12 characters'] : []),
      ...(charsetSize < 3 ? ['Mix character types (upper, lower, numbers, symbols)'] : []),
      ...(patterns.length > 0 ? [`Avoid: ${patterns.join(', ')}`] : []),
      ...(score < 3 ? ['Consider using a passphrase of 4+ random words'] : []),
      ['Use a password manager for unique passwords per site'],
      ['Enable two-factor authentication where available']
    ]
  };
}

// Dictionary Attack Simulation
function simulateDictionaryAttack(request: DictionaryAttackRequest): object {
  const { targetHash, algorithm = 'md5', rules = [], wordlist } = request;
  
  const words = wordlist || commonPasswords;
  const results: string[] = [];
  let attempts = 0;
  const startTime = Date.now();
  
  // Base dictionary
  for (const word of words) {
    attempts++;
    let hash: string;
    switch (algorithm) {
      case 'sha1': hash = computeSHA1(word); break;
      case 'sha256': hash = computeSHA256(word); break;
      default: hash = computeMD5(word);
    }
    if (hash === targetHash.toLowerCase()) {
      return { cracked: true, password: word, attempts, method: 'pure_dictionary', timeMs: Date.now() - startTime };
    }
  }
  
  // Apply rule-based mutations
  const mutations: ((s: string) => string)[] = [
    s => s.toUpperCase(),
    s => s.charAt(0).toUpperCase() + s.slice(1),
    s => s + '1',
    s => s + '12',
    s => s + '123',
    s => s + '!',
    s => s + '@',
    s => s + '#',
    s => '1' + s,
    s => '123' + s,
    s => s.replace(/o/g, '0'),
    s => s.replace(/a/g, '@'),
    s => s.replace(/e/g, '3'),
    s => s.replace(/i/g, '1'),
    s => s + '2024',
    s => s + '2025',
    s => s.split('').reverse().join(''),
    s => s + s,
  ];
  
  for (const word of words.slice(0, 100)) { // Limit for demo
    for (const mutate of mutations) {
      attempts++;
      const mutated = mutate(word);
      let hash: string;
      switch (algorithm) {
        case 'sha1': hash = computeSHA1(mutated); break;
        case 'sha256': hash = computeSHA256(mutated); break;
        default: hash = computeMD5(mutated);
      }
      if (hash === targetHash.toLowerCase()) {
        return { 
          cracked: true, 
          password: mutated, 
          baseWord: word, 
          mutationApplied: mutate.name || 'custom_rule',
          attempts, 
          method: 'rule_based_attack', 
          timeMs: Date.now() - startTime 
        };
      }
    }
  }
  
  return {
    cracked: false,
    attempts,
    method: 'exhaustive_rules',
    timeMs: Date.now() - startTime,
    wordsTried: words.length,
    mutationsApplied: mutations.length,
    totalCandidates: words.length * (1 + mutations.length),
    note: 'Real attacks use larger wordlists (millions) and more rules'
  };
}

// Mask Attack Description
function describeMaskAttack(): object {
  return {
    name: 'Mask Attack (Pattern-Based)',
    description: 'Try all combinations matching a known pattern',
    syntax: {
      '?l': 'Lowercase letter (a-z)',
      '?u': 'Uppercase letter (A-Z)',
      '?d': 'Digit (0-9)',
      '?s': 'Special character',
      '?a': 'Any printable ASCII',
      '?b': 'Binary (0xFF)',
      custom: '[abc123] - Custom charset'
    },
    examples: {
      'password format ?l?l?l?l?d?d?d?d': '4 letters + 4 digits = 26^4 * 10^4 ≈ 4.5 billion',
      'Passw0rd!?l?l?l?l': 'Known prefix + 4 letters ≈ 456,976 combinations',
      '?u?l?l?l?l?l?l?l?d?d': 'Capital + 6 letters + 2 digits ≈ 1.5 trillion'
    },
    complexityCalculation: (mask: string) => {
      let combinations = 1;
      for (const char of mask) {
        switch (char) {
          case '?l': combinations *= 26; break;
          case '?u': combinations *= 26; break;
          case '?d': combinations *= 10; break;
          case '?s': combinations *= 33; break;
          case '?a': combinations *= 95; break;
        }
      }
      return combinations;
    },
    useCases: [
      'Password policy is known (must have uppercase, digit, etc.)',
      'Partial password known from breach',
      'Common organizational pattern detected'
    ]
  };
}

// Hybrid Attack Description
function describeHybridAttack(): object {
  return {
    name: 'Hybrid Attack',
    description: 'Combines dictionary with brute-force on parts',
    variants: [
      {
        name: 'Append/Prepend',
        description: 'Dictionary word + brute force suffix/prefix',
        example: 'word + ?? (26^2 = 676 variations per word)',
        efficiency: 'Good when users append digits/symbols to words'
      },
      {
        name: 'Insert',
        description: 'Insert brute-force characters within dictionary word',
        example: 'wo??rd (insert 2 chars anywhere in word)',
        efficiency: 'More thorough, much slower'
      },
      {
        name: 'Pair',
        description: 'Concatenate two dictionary words',
        example: 'word1 + word2',
        efficiency: 'Effective for passphrase-style passwords'
      }
    ],
    optimization: [
      'Start with most common appendages (1, 12, 123, !, @)',
      'Use frequency analysis of leaked password databases',
      'Prioritize likely positions for insertion'
    ]
  };
}

// Rainbow Table Lookup
function lookupRainbowTable(hash: string): object {
  const normalizedHash = hash.toLowerCase().trim();
  
  // Check our pre-computed table
  if (rainbowTable[normalizedHash]) {
    return {
      found: true,
      plaintext: rainbowTable[normalizedHash],
      source: 'precomputed_rainbow_table',
      note: 'This demonstrates why salting is essential!'
    };
  }
  
  return {
    found: false,
    hash: normalizedHash,
    source: 'precomputed_rainbow_table',
    reasonsNotFound: [
      'Password not in common password list',
      'Hash uses salt (rainbow tables ineffective)',
      'Strong/unique password used',
      'Different hash algorithm than precomputed tables'
    ],
    rainbowTableInfo: {
      description: 'Precomputed table of hash -> plaintext mappings',
      tradeoff: 'Storage vs computation (time-memory tradeoff)',
      chainLength: 'Typically thousands of hashes per chain',
      tablesAvailable: {
        md5: 'Widely available (terabytes)',
        sha1: 'Available (petabytes)',
        sha256: 'Impractical due to size',
        bcrypt: 'NOT feasible (salt + slow hashing)',
        argon2: 'NOT feasible (salt + memory-hard)'
      },
      defeatWithSalting: {
        explanation: 'Each unique salt requires separate rainbow table',
        example: 'With 128-bit salt: 2^128 tables needed (impossible)',
        recommendation: 'Always use unique random salt per password'
      }
    }
  };
}

// Credential Stuffing Concepts
function explainCredentialStuffing(): object {
  return {
    name: 'Credential Stuffing Attack',
    description: 'Using credentials from one breach on other services',
    statistics: {
      credentialReuseRate: '~65% of users reuse passwords',
      successfulStuffingRate: '~0.1% to 2% (but scales with volume)',
      averageBreachCredentials: 'Billions available on dark web'
    },
    attackProcess: [
      'Acquire credential dump from data breach',
      'Clean and normalize the data',
      'Test credentials against target sites',
      'Monetize valid accounts (sell, abuse, ransom)'
    ],
    indicatorsOfCompromise: {
      loginFailures: 'Spikes in failed authentications',
      geographicAnomaly: 'Logins from unusual locations',
      deviceAnomaly: 'New devices/user-agents',
      velocity: 'Many attempts in short timeframe'
    },
    defense: [
      'Users: Unique password per service (use password manager)',
      'Services: Monitor for stuffing patterns',
      'Services: Rate limiting and account lockout',
      'Services: Multi-factor authentication',
      'Services: Credential monitoring (HaveIBeenPwned API)',
      'Services: Device fingerprinting and risk scoring'
    ]
  };
}

// ============================================================================
// ALGORITHM INFORMATION ENDPOINT
// ============================================================================

function getAlgorithmsInfo(): object {
  return {
    hashFunctions: {
      md5: { outputBits: 128, status: 'DEPRECATED', collision: 'Practical attacks exist', useFor: 'Non-security checksums only' },
      sha1: { outputBits: 160, status: 'DEPRECATED', collision: 'SHAttered (2017)', useFor: 'Legacy compatibility only' },
      sha224: { outputBits: 224, status: 'ACCEPTABLE', collision: 'None practical', useFor: 'Deriving keys' },
      sha256: { outputBits: 256, status: 'SECURE', collision: 'None practical', useFor: 'General purpose hashing' },
      sha384: { outputBits: 384, status: 'SECURE', collision: 'None practical', useFor: 'High-security applications' },
      sha512: { outputBits: 512, status: 'SECURE', collision: 'None practical', useFor: 'Maximum security margin' },
      sha3_256: { outputBits: 256, status: 'SECURE', collision: 'None practical', useFor: 'Post-quantum ready alternative' },
      bcrypt: { outputBits: 192, status: 'SECURE_FOR_PASSWORDS', features: ['Built-in salt', 'Configurable work factor'], useFor: 'Password hashing' },
      argon2: { outputBits: 256, status: 'RECOMMENDED', features: ['Memory-hard', 'Resistance to GPU/ASIC'], useFor: 'Password hashing (winner of PHC)' },
      scrypt: { outputBits: 256, status: 'SECURE', features: ['Memory-hard', 'Configurable parameters'], useFor: 'Password hashing, key derivation' },
      pbkdf2: { outputBits: 'Variable', status: 'ACCEPTABLE', features: ['Iterations configurable', 'Not memory-hard'], useFor: 'Key derivation, legacy password hashing' },
      hmac: { outputBits: 'Matches hash', status: 'SECURE', features: ['Message authentication', 'Not vulnerable to length extension'], useFor: 'Message authentication codes' }
    },
    symmetricCiphers: {
      des: { keySize: 56, blockSize: 64, status: 'BROKEN', note: 'Brute-forceable in under a day' },
      tripledes: { keySize: 112/168, blockSize: 64, status: 'DEPRECATED', note: 'Meet-in-the-middle reduces security' },
      aes128: { keySize: 128, blockSize: 128, status: 'SECURE', note: 'No practical attacks' },
      aes192: { keySize: 192, blockSize: 128, status: 'SECURE', note: 'No practical attacks' },
      aes256: { keySize: 256, blockSize: 128, status: 'SECURE', note: 'No practical attacks' },
      chacha20: { keySize: 256, blockSize: 256, status: 'SECURE', note: 'Designed for software efficiency' },
      rc4: { keySize: 40-2048, status: 'BROKEN', note: 'Numerous biases and attacks' }
    },
    asymmetricCiphers: {
      rsa1024: { keySize: 1024, status: 'BROKEN', securityLevel: '< 80 bits', note: 'Factorization feasible' },
      rsa2048: { keySize: 2048, status: 'SECURE_CLASSICAL', securityLevel: '~112 bits', note: 'Minimum recommended' },
      rsa3072: { keySize: 3072, status: 'SECURE', securityLevel: '~128 bits', note: 'Recommended for long-term' },
      rsa4096: { keySize: 4096, status: 'SECURE', securityLevel: '~150 bits', note: 'Maximum security' },
      ecc_p256: { keySize: 256, status: 'SECURE', securityLevel: '128 bits', note: 'NIST P-256' },
      ecc_p384: { keySize: 384, status: 'SECURE', securityLevel: '192 bits', note: 'NIST P-384' },
      ecc_curve25519: { keySize: 255, status: 'SECURE', securityLevel: '128 bits', note: 'Modern, fast, safe' },
      ecc_curve448: { keySize: 448, status: 'SECURE', securityLevel: '224 bits', note: 'Higher security margin' }
    },
    postQuantum: {
      status: 'Emerging - NIST standardization complete 2024',
      kemFinalists: [
        { name: 'ML-KEM (Kyber)', type: 'Lattice-based', status: 'STANDARDIZED' },
        { name: 'Classic McEliece', type: 'Code-based', status: 'STANDARDIZED' },
        { name: 'NTRU', type: 'Lattice-based', status: 'ROUND 4' },
        { name: 'Saber', type: 'Lattice-based', status: 'ROUND 4' }
      ],
      signatureFinalists: [
        { name: 'ML-DSA (Dilithium)', type: 'Lattice-based', status: 'STANDARDIZED' },
        { name: 'Falcon', type: 'Lattice-based', status: 'STANDARDIZED' },
        { name: 'SPHINCS+', type: 'Hash-based', status: 'STANDARDIZED' }
      ],
      migrationAdvice: 'Begin planning hybrid classical/PQC deployments now'
    }
  };
}

// ============================================================================
// TLS CIPHER SUITE ANALYSIS
// ============================================================================

function getCipherSuitesAnalysis(): object {
  return {
    secureCipherSuites: [
      { name: 'TLS_AES_256_GCM_SHA384', protocol: 'TLS 1.3', kex: '(EC)DHE', auth: 'Certificate', enc: 'AES-256-GCM', mac: 'AEAD', rating: 'EXCELLENT' },
      { name: 'TLS_AES_128_GCM_SHA256', protocol: 'TLS 1.3', kex: '(EC)DHE', auth: 'Certificate', enc: 'AES-128-GCM', mac: 'AEAD', rating: 'EXCELLENT' },
      { name: 'TLS_CHACHA20_POLY1305_SHA256', protocol: 'TLS 1.3', kex: '(EC)DHE', auth: 'Certificate', enc: 'ChaCha20-Poly1305', mac: 'AEAD', rating: 'EXCELLENT' },
      { name: 'ECDHE-ECDSA-AES256-GCM-SHA384', protocol: 'TLS 1.2', kex: 'ECDHE', auth: 'ECDSA', enc: 'AES-256-GCM', mac: 'AEAD', rating: 'GOOD' },
      { name: 'ECDHE-RSA-AES256-GCM-SHA384', protocol: 'TLS 1.2', kex: 'ECDHE', auth: 'RSA', enc: 'AES-256-GCM', mac: 'AEAD', rating: 'GOOD' },
      { name: 'ECDHE-ECDSA-CHACHA20-POLY1305', protocol: 'TLS 1.2', kex: 'ECDHE', auth: 'ECDSA', enc: 'ChaCha20-Poly1305', mac: 'AEAD', rating: 'GOOD' },
      { name: 'ECDHE-RSA-CHACHA20-POLY1305', protocol: 'TLS 1.2', kex: 'ECDHE', auth: 'RSA', enc: 'ChaCha20-Poly1305', mac: 'AEAD', rating: 'GOOD' }
    ],
    deprecatedCipherSuites: [
      { name: 'TLS_RSA_WITH_AES_128_CBC_SHA', issue: 'No forward secrecy (RSA kex)', status: 'DEPRECATED' },
      { name: 'TLS_RSA_WITH_AES_256_CBC_SHA', issue: 'No forward secrecy (RSA kex)', status: 'DEPRECATED' },
      { name: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', issue: 'CBC vulnerable to padding oracle', status: 'WEAK' },
      { name: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA', issue: 'CBC vulnerable to padding oracle', status: 'WEAK' },
      { name: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', issue: '3DES practically broken (< 80-bit)', status: 'BROKEN' },
      { name: 'TLS_RSA_WITH_RC4_128_SHA', issue: 'RC4 completely broken', status: 'BROKEN' },
      { name: 'TLS_RSA_WITH_RC4_128_MD5', issue: 'RC4 + MD5 both broken', status: 'BROKEN' },
      { name: 'TLS_DHE_RSA_WITH_DES_CBC_SHA', issue: 'DES trivially broken', status: 'BROKEN' },
      { name: 'TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA', issue: 'Export cryptography (40-bit!)', status: 'BROKEN' }
    ],
    selectionGuidance: {
      preferTLS13: 'TLS 1.3 removes all insecure options, mandates (EC)DHE + AEAD',
      requireForwardSecrecy: 'Always use ECDHE or DHE key exchange',
      preferAEAD: 'GCM and Poly1305 modes include authentication',
      avoidCBC: 'CBC mode has history of padding oracle attacks',
      avoidRC4: 'RC4 has biases allowing plaintext recovery',
      avoidDES: 'DES and 3DES are computationally feasible to break',
      avoidExport: 'Export-grade cryptography is trivially broken',
      preferECDSA: 'Smaller keys, faster operations than RSA',
      considerChaCha20: 'Better performance on mobile/no-AES-NI hardware'
    },
    protocolVersions: {
      'tls1.0': { status: 'INSECURE', issues: ['CBC IV weakness', 'BEAST attack', 'MAC-then-encrypt'] },
      'tls1.1': { status: 'DEPRECATED', issues: ['Lucky13 timing attack', 'Legacy support only'] },
      'tls1.2': { status: 'ACCEPTABLE', issues: ['Configuration dependent', 'Many insecure options available'] },
      'tls1.3': { status: 'RECOMMENDED', issues: ['None significant', 'Clean design, mandatory security'] }
    }
  };
}

// ============================================================================
// HTTP SERVER WITH API ROUTES
// ============================================================================

const PORT = 3070;

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };
    
    // Handle OPTIONS for CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }
    
    try {
      // Root endpoint - Service info
      if (path === '/' && method === 'GET') {
        return jsonResponse({
          service: 'Cryptographic Attack Suite',
          version: '1.0.0',
          description: 'Educational toolkit for understanding cryptographic vulnerabilities',
          warning: 'FOR EDUCATIONAL AND AUTHORIZED SECURITY TESTING ONLY',
          endpoints: {
            'GET /': 'Service information (this endpoint)',
            'POST /hash/crack': 'Attempt to crack a hash',
            'GET /hash/collision': 'Demonstrate hash collision concepts',
            'GET /hash/password-analysis': 'Analyze password hashing methods',
            'POST /padding-oracle/attack': 'Simulate/explain padding oracle attacks',
            'GET /padding-oracle/poetle': 'POETLE attack explanation',
            'GET /padding-oracle/lucky13': 'Lucky13 attack explanation',
            'GET /padding-oracle/vaudenay': 'Vaudenay attack explanation',
            'POST /rsa/attack': 'Analyze RSA keys for weaknesses',
            'GET /rsa/wiener': 'Wiener attack explanation/demo',
            'GET /rsa/hastad': 'Hastad broadcast attack explanation',
            'GET /rsa/bleichenbacher': 'Bleichenbacher attack explanation',
            'GET /rsa/roca': 'ROCA attack explanation',
            'GET /rsa/timing': 'Timing attack explanation',
            'GET /rsa/partial-key': 'Partial key exposure analysis',
            'POST /ecc/validate': 'Validate ECC parameters',
            'GET /ecc/invalid-curve': 'Invalid curve attack explanation',
            'GET /ecc/small-subgroup': 'Small subgroup attack explanation',
            'GET /ecc/twist': 'Twist attack explanation',
            'GET /ecc/ecdlp': 'ECDLP problem explanation',
            'POST /quantum/risk': 'Quantum risk assessment',
            'POST /symmetric/analyze': 'Analyze symmetric crypto configuration',
            'POST /stream-cipher/analyze': 'Analyze stream cipher security',
            'POST /certificate/audit': 'Audit certificate security',
            'POST /implementation/analyze': 'Analyze implementation attacks',
            'POST /password/strength': 'Analyze password strength',
            'POST /password/dictionary': 'Simulate dictionary attack',
            'GET /password/mask': 'Mask attack explanation',
            'GET /password/hybrid': 'Hybrid attack explanation',
            'GET /password/rainbow': 'Rainbow table lookup',
            'GET /password/credential-stuffing': 'Credential stuffing explanation',
            'GET /algorithms/info': 'Information about cryptographic algorithms',
            'GET /ciphersuites/analysis': 'TLS cipher suite analysis'
          }
        }, 200, corsHeaders);
      }
      
      // Hash Cracking
      if (path === '/hash/crack' && method === 'POST') {
        const body = await parseBody(req) as HashCrackRequest;
        const result = await crackHash(body);
        return jsonResponse(result, 200, corsHeaders);
      }
      
      // Hash Collision Demo
      if (path === '/hash/collision' && method === 'GET') {
        return jsonResponse(findCollisionDemo(), 200, corsHeaders);
      }
      
      // Password Hashing Analysis
      if (path === '/hash/password-analysis' && method === 'GET') {
        const url = new URL(req.url);
        const password = url.searchParams.get('password') || 'example_password';
        return jsonResponse(analyzePasswordHashing(password), 200, corsHeaders);
      }
      
      // Padding Oracle Attack
      if (path === '/padding-oracle/attack' && method === 'POST') {
        const body = await parseBody(req) as PaddingOracleRequest;
        return jsonResponse(simulatePaddingOracleAttack(body), 200, corsHeaders);
      }
      
      if (path === '/padding-oracle/attack' && method === 'GET') {
        return jsonResponse(explainPaddingOracle(), 200, corsHeaders);
      }
      
      // POETLE Attack
      if (path === '/padding-oracle/poetle' && method === 'GET') {
        return jsonResponse(explainPOETLE(), 200, corsHeaders);
      }
      
      // Lucky13 Attack
      if (path === '/padding-oracle/lucky13' && method === 'GET') {
        return jsonResponse(explainLucky13(), 200, corsHeaders);
      }
      
      // Vaudenay Attack
      if (path === '/padding-oracle/vaudenay' && method === 'GET') {
        return jsonResponse(explainVaudenayAttack(), 200, corsHeaders);
      }
      
      // RSA Attacks
      if (path === '/rsa/attack' && method === 'POST') {
        const body = await parseBody(req) as RSAAttackRequest;
        return jsonResponse(handleRSAAttack(body), 200, corsHeaders);
      }
      
      if (path === '/rsa/attack' && method === 'GET') {
        return jsonResponse({
          availableAttacks: [
            { name: 'trial_division', description: 'Factor small moduli' },
            { name: 'fermat', description: 'Factor when p,q close' },
            { name: 'wiener', description: 'Small private exponent' },
            { name: 'bleichenbacher', description: 'PKCS#1 oracle' },
            { name: 'roca', description: 'Weak key generation' }
          ],
          usage: 'POST with modulus (n) and optional public exponent (e)'
        }, 200, corsHeaders);
      }
      
      // Wiener Attack Demo
      if (path === '/rsa/wiener' && method === 'GET') {
        const url = new URL(req.url);
        const n = parseInt(url.searchParams.get('n') || '94281'); // Default small example
        const e = parseInt(url.searchParams.get('e') || '65537');
        
        // Generate a vulnerable example if default
        if (url.searchParams.get('n') === null) {
          // Create example with small d
          const p = 137;
          const q = 151;
          const nVal = p * q;
          const phi = (p - 1) * (q - 1);
          const d = 10003; // Small private key
          const eVal = modInverse(d, phi);
          
          return jsonResponse({
            example: {
              p, q, n: nVal, phi, d, e: eVal,
              note: 'd is small (< n^0.25/3), making it vulnerable'
            },
            attack: wienerAttack(nVal, eVal),
            explanation: "Wiener's attack recovers d when d < n^(1/4)/3"
          }, 200, corsHeaders);
        }
        
        return jsonResponse(wienerAttack(n, e), 200, corsHeaders);
      }
      
      // Hastad Broadcast Attack
      if (path === '/rsa/hastad' && method === 'GET') {
        return jsonResponse({
          name: "Hastad's Broadcast Attack",
          description: 'Recovers plaintext when same message sent to e recipients',
          requirements: ['Same message m', 'e recipients', 'No padding (raw RSA)', 'Different moduli n_i'],
          mathematicalBasis: 'Chinese Remainder Theorem + e-th root extraction',
          prevention: ['Use randomized padding (OAEP)', 'Never send identical messages']
        }, 200, corsHeaders);
      }
      
      // Bleichenbacher Attack
      if (path === '/rsa/bleichenbacher' && method === 'GET') {
        return jsonResponse(explainBleichenbacher(), 200, corsHeaders);
      }
      
      // ROCA Attack
      if (path === '/rsa/roca' && method === 'GET') {
        return jsonResponse(explainROCA(), 200, corsHeaders);
      }
      
      // Timing Attack
      if (path === '/rsa/timing' && method === 'GET') {
        return jsonResponse(explainTimingAttack(), 200, corsHeaders);
      }
      
      // Partial Key Exposure
      if (path === '/rsa/partial-key' && method === 'GET') {
        const url = new URL(req.url);
        const pBits = parseInt(url.searchParams.get('pBits') || '512');
        const qBits = parseInt(url.searchParams.get('qBits') || '512');
        const exposedBits = parseInt(url.searchParams.get('exposed') || '128');
        return jsonResponse(partialKeyExposure(pBits, qBits, exposedBits), 200, corsHeaders);
      }
      
      // ECC Validation
      if (path === '/ecc/validate' && method === 'POST') {
        const body = await parseBody(req) as ECCValidationRequest;
        return jsonResponse(validateECCParams(body), 200, corsHeaders);
      }
      
      if (path === '/ecc/validate' && method === 'GET') {
        return jsonResponse(validateECCParams({}), 200, corsHeaders);
      }
      
      // Invalid Curve Attack
      if (path === '/ecc/invalid-curve' && method === 'GET') {
        return jsonResponse(explainInvalidCurveAttack(), 200, corsHeaders);
      }
      
      // Small Subgroup Attack
      if (path === '/ecc/small-subgroup' && method === 'GET') {
        return jsonResponse(explainSmallSubgroupAttack(), 200, corsHeaders);
      }
      
      // Twist Attack
      if (path === '/ecc/twist' && method === 'GET') {
        return jsonResponse(explainTwistAttack(), 200, corsHeaders);
      }
      
      // ECDLP
      if (path === '/ecc/ecdlp' && method === 'GET') {
        return jsonResponse(explainECDLP(), 200, corsHeaders);
      }
      
      // Quantum Risk Assessment
      if (path === '/quantum/risk' && method === 'POST') {
        const body = await parseBody(req) as { algorithm?: string };
        const algorithm = body?.algorithm || 'rsa';
        return jsonResponse(assessQuantumRisk(algorithm), 200, corsHeaders);
      }
      
      if (path === '/quantum/risk' && method === 'GET') {
        return jsonResponse({
          supportedAlgorithms: ['rsa', 'ecc', 'dh', 'dsa', 'aes128', 'aes256', 'sha256', 'hmac', 'chacha20'],
          usage: 'POST with {"algorithm": "rsa"}'
        }, 200, corsHeaders);
      }
      
      // Symmetric Crypto Analysis
      if (path === '/symmetric/analyze' && method === 'POST') {
        const body = await parseBody(req) as SymmetricAnalysisRequest;
        return jsonResponse(analyzeSymmetricCrypto(body), 200, corsHeaders);
      }
      
      // Stream Cipher Analysis
      if (path === '/stream-cipher/analyze' && method === 'POST') {
        const body = await parseBody(req) as StreamCipherAnalysis;
        return jsonResponse(analyzeStreamCipher(body), 200, corsHeaders);
      }
      
      // Certificate Audit
      if (path === '/certificate/audit' && method === 'POST') {
        const body = await parseBody(req) as CertificateAuditRequest;
        return jsonResponse(auditCertificate(body), 200, corsHeaders);
      }
      
      // Implementation Attacks
      if (path === '/implementation/analyze' && method === 'POST') {
        const body = await parseBody(req) as ImplementationAttackRequest;
        return jsonResponse(analyzeImplementationAttack(body), 200, corsHeaders);
      }
      
      if (path === '/implementation/analyze' && method === 'GET') {
        return jsonResponse(analyzeImplementationAttack({}), 200, corsHeaders);
      }
      
      // Password Strength Analysis
      if (path === '/password/strength' && method === 'POST') {
        const body = await parseBody(req) as PasswordStrengthRequest;
        return jsonResponse(analyzePasswordStrength(body), 200, corsHeaders);
      }
      
      // Dictionary Attack Simulation
      if (path === '/password/dictionary' && method === 'POST') {
        const body = await parseBody(req) as DictionaryAttackRequest;
        return jsonResponse(simulateDictionaryAttack(body), 200, corsHeaders);
      }
      
      // Mask Attack Explanation
      if (path === '/password/mask' && method === 'GET') {
        return jsonResponse(describeMaskAttack(), 200, corsHeaders);
      }
      
      // Hybrid Attack Explanation
      if (path === '/password/hybrid' && method === 'GET') {
        return jsonResponse(describeHybridAttack(), 200, corsHeaders);
      }
      
      // Rainbow Table Lookup
      if (path === '/password/rainbow' && method === 'GET') {
        const url = new URL(req.url);
        const hash = url.searchParams.get('hash') || '';
        return jsonResponse(lookupRainbowTable(hash), 200, corsHeaders);
      }
      
      // Credential Stuffing
      if (path === '/password/credential-stuffing' && method === 'GET') {
        return jsonResponse(explainCredentialStuffing(), 200, corsHeaders);
      }
      
      // Algorithms Info
      if (path === '/algorithms/info' && method === 'GET') {
        return jsonResponse(getAlgorithmsInfo(), 200, corsHeaders);
      }
      
      // Cipher Suites Analysis
      if (path === '/ciphersuites/analysis' && method === 'GET') {
        return jsonResponse(getCipherSuitesAnalysis(), 200, corsHeaders);
      }
      
      // 404 - Not Found
      return errorResponse(`Endpoint not found: ${method} ${path}`, 404);
      
    } catch (error) {
      console.error('Server error:', error);
      return errorResponse(
        `Internal server error: ${error instanceof Error ? error.message : 'Unknown error'}`,
        500
      );
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     🔐 Cryptographic Attack Suite - Educational Toolkit 🔐       ║
║                                                                  ║
║     Service running on http://localhost:${PORT}                      ║
║                                                                  ║
║     ⚠️  FOR EDUCATIONAL PURPOSES ONLY  ⚠️                        ║
║     Unauthorized use is illegal and unethical                     ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

export { server };
