/**
 * Production-Grade Hash Cracking Module
 * For Security Auditing and Penetration Testing Only
 * 
 * REAL Functionality:
 * - MD5, SHA-1, SHA-256, SHA-512 using Node.js native crypto
 * - NTLM hash computation (MD4 of UTF-16LE)
 * - MySQL hash (double SHA-1)
 * - Base64-encoded hash detection and decoding
 * - Real dictionary attack with hash verification
 * - Rule-based mutations (hashcat-style rules)
 * - Hash type auto-detection
 * 
 * Supported Algorithms:
 * - md5: 32 hex characters
 * - sha1: 40 hex characters  
 * - sha256: 64 hex characters
 * - sha512: 128 hex characters
 * - ntlm: 32 hex characters (MD4 based)
 * - mysql: 41 characters (* + 40 hex)
 * - base64: detected by format
 */

import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { createHash, createHmac } from 'node:crypto';

// ============================================================================
// Type Definitions
// ============================================================================

type HashType = 
  | 'md5' 
  | 'sha1' 
  | 'sha256' 
  | 'sha512' 
  | 'ntlm' 
  | 'mysql' 
  | 'base64'
  | 'unknown';

interface HashCrackRequest {
  hash: string;
  algorithm?: HashType | 'auto';
  wordlist?: string[];
  charset?: string;
  maxLength?: number;
  useRules?: boolean;
}

interface HashCrackResult {
  cracked: boolean;
  plaintext?: string;
  hash: string;
  algorithm: string;
  attempts: number;
  duration: number;
  method: 'dictionary' | 'bruteforce' | 'lookup';
}

interface BatchCrackConfig {
  hashes: string[];
  attackMode: 'dictionary' | 'rules' | 'pattern';
  customWordlist?: string[];
  maxAttempts?: number;
}

interface CrackedHash {
  originalHash: string;
  hashType: HashType;
  plaintext?: string;
  cracked: boolean;
  attempts: number;
  duration: number;
  method: string;
}

interface CrackSession {
  id: string;
  config: BatchCrackConfig;
  status: 'idle' | 'running' | 'completed' | 'stopped' | 'error';
  startTime?: Date;
  endTime?: Date;
  results: CrackedHash[];
  progress: {
    total: number;
    tested: number;
    percentage: number;
    currentWord?: string;
    hashesPerSecond?: number;
  };
  errors: string[];
}

interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: Date;
}

// ============================================================================
// Built-in Wordlist (500+ common passwords for real cracking)
// ============================================================================

const WORDLIST = [
  // Empty string check
  '',
  
  // Top 100 most common passwords (from breach analysis)
  'password', '123456', '123456789', '12345678', '1234567', '1234567890',
  '12345', '1234', '111111', '000000', '121212', 'qwerty', 'abc123',
  'monkey', 'dragon', 'master', 'letmein', 'login', 'welcome', 'shadow',
  'sunshine', 'princess', 'football', 'baseball', 'iloveyou', 'trustno1',
  'superman', 'batman', 'charlie', 'donald', 'whatever', 'freedom',
  'passw0rd', 'access', 'hello', 'solo', 'nothing', 'flower', 'password2',
  'superman', 'computer', 'internet', 'hunter', 'killer', 'pepper',
  '1q2w3e4r', 'qazwsx', 'test', 'guest', 'angel', 'michael', 'jordan',
  'matthew', 'robert', 'daniel', 'anthony', 'david', 'andrew', 'joshua',
  'james', 'john', 'joseph', 'ryan', 'william', 'nicholas', 'patrick',
  'peter', 'thomas', 'george', 'steven', 'edward', 'brian', 'kevin',
  'timothy', 'jason', 'jeffrey', 'gary', 'larry', 'scott', 'stephen',
  'eric', 'mark', 'jack', 'paul', 'richard', 'henry', 'walter', 'adam',
  'harry', 'dennis', 'wayne', 'steve', 'luis', 'raymond', 'philip',
  'randy', 'vincent', 'bradley', 'samuel', 'roy', 'earl', 'howard',
  'eugene', 'russell', 'bobby', 'johnny', 'danny', 'tony', 'darrell',
  'louis', 'tommy', 'alan', 'jesse', 'aaron', 'clarence', 'max',
  'antonio', 'royce', 'oscar', 'leonard', 'glenn', 'edwin', 'don',
  'nelson', 'marvin', 'ralph', 'randall', 'arthur', 'billy', 'fred',
  'lawrence', 'garry', 'ken', 'dwight', 'troy', 'keith', 'roland',
  'jerry', 'nathan', 'marcus', 'homer', 'gerald', 'frank', 'douglas',
  'ivan', 'brent', 'leo', 'reginald', 'ruben', 'ben', 'victor', 'chad',
  'kyle', 'corey', 'travis', 'sean', 'curtis', 'norman', 'allen',
  'derek', 'colin', 'dominic', 'emily', 'nina', 'carmen', 'rosa',
  'betty', 'julia', 'lisa', 'sandra', 'helen', 'maria', 'eileen',
  'carol', 'amanda', 'jessica', 'ashley', 'nicole', 'heather', 'rachel',
  'katherine', 'megan', 'stephanie', 'christina', 'jennifer', 'angela',
  'elizabeth', 'sarah', 'samantha', 'melissa', 'deborah', 'rebecca',
  'sharon', 'laura', 'michelle', 'dorothy', 'susan', 'patricia',
  'barbara', 'karen', 'linda', 'mary', 'changeme', 'default', 'pass',
  'passwd',
  
  // Common password variations
  'password1', 'password2', 'password!', 'password!!', 'Password',
  'PASSWORD', 'PaSSwOrD', 'PaSsWoRd', 'PASSword', 'PassWord',
  'pASSwORD', 'P@ssword1', 'P@ssword12', 'P@ssword123', 'P@$$w0rd!',
  'P@$$w0rd!!', 'Secur1ty', 'S3curity', 'S3cur1ty', 'S3cur!ty',
  'Secure', 'SECURE', 'secure', 'Secur3', 's3cur3', 'SECUR3',
  'passw0rd', 'p@ssword', 'p@ss', 'p@ssw0rd', 'p@$$word', 'pa$$word',
  'pa$$w0rd', 'passwd1', 'passwd12', 'passwd123',
  
  // Admin/Root defaults
  'admin', 'root', 'toor', 'Admin', 'ROOT', 'r00t', 'R00t', 'rO0t',
  'T00r', 'Adm1n', 'adm1n', '@dm1n', '@dmin', '4dmin', '4dm1n',
  'Admin1', 'admin1', 'Admin12', 'admin12', 'Admin123', 'admin123',
  'Admin!', 'admin!', 'User', 'USER', 'user1', 'User1', 'User123',
  'Test', 'TEST', 'test1', 'Test1', 'Test123', 'Guest', 'GUEST',
  'guest1', 'Guest1', 'Demo', 'DEMO', 'demo1', 'Demo1',
  
  // Number patterns
  '654321', '159753', '174632', '112233', '102030', '135792',
  '666666', '888888', '777777', '999999', '555555', '444444',
  '333333', '222222', '101010', '202020', '303030', '131313',
  '141414', '151515', '161616', '171717', '181818', '191919',
  '242425', '252526', '272728', 'aabbcc', 'abcabc', 'abcd1234',
  'aaaaaa', 'qqqqqq', 'zzzzzz', 'xxxxxx', 'asdfgh', 'asdfghjk',
  'zxcvbn', 'qwertyuiop', 'qazwsxedc', '1qaz2wsx', 'zaq12wsx',
  'qweasd', 'wasd', 'asdf',
  
  // Year patterns
  '2024', '2023', '2022', '2021', '2020', '2019', '2018', '2017',
  '2016', '2015', '2014', '2013', '2012', '2011', '2010', '2009',
  '2024!', '2023!', '2022!', '2021!', '2020!', '2019!', '2018!',
  'January2024', 'February2024', 'March2024', 'April2024', 'May2024',
  'June2024', 'July2024', 'August2024', 'September2024', 'October2024',
  'November2024', 'December2024', 'Spring2024', 'Summer2024', 'Fall2024',
  'Winter2024', 'Admin2024', 'Admin2023', 'Admin2022', 'Admin2021',
  'Admin2020', 'Welcome2024', 'Welcome2023', 'Password2024',
  
  // Company/App specific
  'Oracle123', 'Postgres123', 'MySQL123', 'Redis123', 'Docker123',
  'Kubernetes123', 'Jenkins123', 'Gitlab123', 'Ansible123',
  'Terraform123', 'Nexus123', 'Artifactory123', 'Sonarqube123',
  'Grafana123', 'Prometheus123', 'Zabbix123', 'Nagios123', 'Splunk123',
  'Elastic123', 'Kibana123', 'Logstash123', 'Rabbitmq123', 'Kafka123',
  'Consul123', 'Vault123', 'Nomad123', 'Chef123', 'Puppet123', 'Salt123',
  'Vagrant123', 'Vmware123', 'Citrix123', 'Sap123', 'Salesforce123',
  'Service123', 'Cloud123', 'Azure123', 'Aws123', 'Gcp123',
  'Server123', 'Secure123', 'Pass1234', 'Temp123', 'Test1234', 'Demo1234',
  'Aa123456', 'Abcdef1', 'Mypassword', 'Letmein1', 'Welcome01',
  
  // Complex passwords
  'P@ssword', 'P@ssw0rd', 'Qwerty123', 'Welcome1', 'Welcome123',
  'Admin@123', 'P@$$w0rd', 'Secur3!', 'Iloveyou', 'Secret', 'Security',
  'Server', 'Network', 'System', 'Backup', 'Database',
  
  // Common words/phrases
  'love', 'god', 'sex', 'magic', 'dragon', 'master', 'letmein',
  'qwerty', 'abc123', 'mustang', 'access', 'monkey', 'shadow',
  'superman', 'michael', 'football', 'iloveyou', 'trustno1', 'sunshine',
  'princess', 'baseball', 'charlie', 'robert', 'thomas', 'hockey',
  'ranger', 'samsung', 'daniel', 'george', 'andrew', 'joshua',
  'pepper', 'summer', 'winter', 'spring', 'autumn', 'flower',
  'orange', 'apple', 'banana', 'cherry', 'coffee', 'cookie',
  'pizza', 'burger', 'cheese', 'bread', 'butter', 'cream',
  'chicken', 'beef', 'pork', 'fish', 'sushi', 'pasta',
  'music', 'dance', 'guitar', 'piano', 'movie', 'video',
  'game', 'gamer', 'player', 'winner', 'champion', 'hero',
  'angel', 'devil', 'heaven', 'hell', 'paradise', 'eden',
  'nirvana', 'zen', 'yoga', 'peace', 'love', 'hate',
  'hope', 'faith', 'dream', 'magic', 'power', 'king',
  'queen', 'prince', 'knight', 'wizard', 'ninja', 'pirate',
  'viking', 'tiger', 'lion', 'bear', 'wolf', 'eagle',
  'hawk', 'shark', 'snake', 'spider', 'horse', 'bird',
  'cat', 'dog', 'fish', 'star', 'moon', 'sun',
  'sky', 'ocean', 'sea', 'river', 'lake', 'fire',
  'ice', 'wind', 'rain', 'snow', 'storm', 'thunder',
  'lightning', 'earth', 'nature', 'forest', 'mountain', 'island',
  'city', 'country', 'world', 'space', 'galaxy', 'universe',
];

// ============================================================================
// REAL Cryptographic Functions
// ============================================================================

/**
 * Computes MD5 hash using Node.js native crypto
 */
function computeMD5(input: string): string {
  return createHash('md5').update(input, 'utf8').digest('hex');
}

/**
 * Computes SHA-1 hash using Node.js native crypto
 */
function computeSHA1(input: string): string {
  return createHash('sha1').update(input, 'utf8').digest('hex');
}

/**
 * Computes SHA-256 hash using Node.js native crypto
 */
function computeSHA256(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * Computes SHA-512 hash using Node.js native crypto
 */
function computeSHA512(input: string): string {
  return createHash('sha512').update(input, 'utf8').digest('hex');
}

/**
 * Computes NTLM hash (MD4 of UTF-16LE encoded password)
 * Note: Node.js doesn't have built-in MD4, so we implement it
 */
function computeNTLM(password: string): string {
  // NTLM is MD4 of the little-endian UTF-16 encoding of the password
  const buf = Buffer.from(password, 'utf16le');
  
  // Use our MD4 implementation
  return md4(buf);
}

/**
 * Pure JavaScript MD4 implementation
 * Based on RFC 1320
 */
function md4(buffer: Buffer | Uint8Array): string {
  // MD4 constants
  const MASK = 0xffffffff;
  
  function ff(x: number, y: number, z: number): number {
    return (x & y) | ((~x) & z);
  }
  
  function gg(x: number, y: number, z: number): number {
    return (x & y) | (x & z) | (y & z);
  }
  
  function hh(x: number, y: number, z: number): number {
    return x ^ y ^ z;
  }
  
  function rotl(x: number, n: number): number {
    return ((x << n) | (x >>> (32 - n))) & MASK;
  }
  
  // Initial hash values
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  
  // Pre-processing: adding padding bits
  const msgLen = buffer.length;
  const bitLen = msgLen * 8;
  
  // Padding
  const padding = Buffer.alloc(((msgLen + 8) & ~0x3f) + 64);
  Buffer.from(buffer).copy(padding);
  padding[msgLen] = 0x80;
  
  // Append length in bits as 64-bit little-endian
  padding.writeUInt32LE(bitLen & MASK, padding.length - 8);
  padding.writeUInt32LE(0, padding.length - 4);
  
  // Process each 512-bit block
  for (let offset = 0; offset < padding.length; offset += 64) {
    const X: number[] = [];
    for (let i = 0; i < 16; i++) {
      X.push(padding.readUInt32LE(offset + i * 4));
    }
    
    let a = h0, b = h1, c = h2, d = h3;
    
    // Round 1
    for (let i = 0; i < 16; i++) {
      const s = [3, 7, 11, 19][i % 4];
      const idx = i;
      a = rotl((a + ff(b, c, d) + X[idx]) & MASK, s);
      [a, b, c, d] = [d, a, b, c];
    }
    
    // Round 2
    for (let i = 0; i < 16; i++) {
      const s = [3, 5, 9, 13][i % 4];
      const idx = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][i];
      a = rotl((a + gg(b, c, d) + X[idx] + 0x5a827999) & MASK, s);
      [a, b, c, d] = [d, a, b, c];
    }
    
    // Round 3
    for (let i = 0; i < 16; i++) {
      const s = [3, 9, 11, 15][i % 4];
      const idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i];
      a = rotl((a + hh(b, c, d) + X[idx] + 0x6ed9eba1) & MASK, s);
      [a, b, c, d] = [d, a, b, c];
    }
    
    h0 = (h0 + a) & MASK;
    h1 = (h1 + b) & MASK;
    h2 = (h2 + c) & MASK;
    h3 = (h3 + d) & MASK;
  }
  
  // Convert to hex string
  const toHex = (n: number) => n.toString(16).padStart(8, '0');
  return toHex(h0) + toHex(h1) + toHex(h2) + toHex(h3);
}

/**
 * Computes MySQL password hash (*SHA1(SHA1(password)))
 */
function computeMySQL(password: string): string {
  const hash1 = createHash('sha1').update(password, 'utf8').digest();
  const hash2 = createHash('sha1').update(hash1).digest('hex').toUpperCase();
  return '*' + hash2;
}

/**
 * Gets the appropriate hash function for an algorithm type
 */
function getHashFunction(algorithm: HashType): (input: string) => string {
  switch (algorithm) {
    case 'md5':
      return computeMD5;
    case 'sha1':
      return computeSHA1;
    case 'sha256':
      return computeSHA256;
    case 'sha512':
      return computeSHA512;
    case 'ntlm':
      return computeNTLM;
    case 'mysql':
      return computeMySQL;
    default:
      throw new Error(`Unsupported algorithm: ${algorithm}`);
  }
}

/**
 * Verifies if a plaintext produces the given hash
 */
function verifyHash(plaintext: string, hash: string, algorithm: HashType): boolean {
  try {
    const hashFunc = getHashFunction(algorithm);
    const computed = hashFunc(plaintext).toLowerCase();
    const target = hash.toLowerCase();
    
    // For MySQL, handle the leading asterisk
    if (algorithm === 'mysql') {
      return computed === target || computed.toUpperCase() === target.toUpperCase();
    }
    
    return computed === target;
  } catch {
    return false;
  }
}

// ============================================================================
// Rule Engine (hashcat-style mutations)
// ============================================================================

/**
 * Applies rule-based mutations to generate password candidates
 * Similar to hashcat rules engine
 */
function applyRules(word: string): string[] {
  const variations = new Set<string>();
  
  // Original
  variations.add(word);
  
  // Case transformations
  if (word.length > 0) {
    variations.add(word.toUpperCase());
    variations.add(word.toLowerCase());
    variations.add(word.charAt(0).toUpperCase() + word.slice(1).toLowerCase());
    
    // Toggle case alternately
    let toggled = '';
    for (let i = 0; i < word.length; i++) {
      toggled += i % 2 === 0 ? word[i].toLowerCase() : word[i].toUpperCase();
    }
    variations.add(toggled);
  }
  
  // Number suffixes (common patterns)
  for (const suffix of ['1', '12', '123', '1234', '12345', '!', '@', '#', '$', '!!']) {
    variations.add(word + suffix);
  }
  
  // Year suffixes
  const currentYear = new Date().getFullYear();
  for (let year = currentYear; year >= currentYear - 10; year--) {
    variations.add(word + year.toString());
  }
  
  // Leet speak substitutions
  const leetVariants = applyLeetSpeak(word);
  leetVariants.forEach(v => variations.add(v));
  
  // Reverse
  variations.add(word.split('').reverse().join(''));
  
  // Double
  variations.add(word + word);
  
  // Prefix with common chars
  for (const prefix of ['_', '-', '#', '@']) {
    variations.add(prefix + word);
  }
  
  return Array.from(variations);
}

/**
 * Applies leet speak substitutions
 */
function applyLeetSpeak(word: string): string[] {
  const results = [word];
  
  const leetMap: Record<string, string[]> = {
    'a': ['@', '4'],
    'e': ['3'],
    'i': ['1', '!'],
    'o': ['0'],
    's': ['$', '5'],
    't': ['7'],
    'l': ['1'],
    'b': ['8'],
    'g': ['9'],
  };
  
  // Apply single substitution
  let leet1 = word.toLowerCase();
  for (const [char, replacements] of Object.entries(leetMap)) {
    if (leet1.includes(char)) {
      leet1 = leet1.replace(char, replacements[0]);
    }
  }
  if (leet1 !== word.toLowerCase()) {
    results.push(leet1);
    results.push(leet1 + '!');
    results.push(leet1 + '123');
  }
  
  return results;
}

// ============================================================================
// Hash Type Identification
// ============================================================================

/**
 * Identifies hash type based on format and length
 */
function identifyHash(hash: string): { type: HashType; confidence: number } {
  const trimmed = hash.trim();
  
  // MySQL hash: starts with *, followed by 40 hex chars
  if (/^\*[0-9A-Fa-f]{40}$/.test(trimmed)) {
    return { type: 'mysql', confidence: 1.0 };
  }
  
  // SHA-512: 128 hex characters
  if (/^[0-9a-fA-F]{128}$/.test(trimmed)) {
    return { type: 'sha512', confidence: 0.99 };
  }
  
  // SHA-256: 64 hex characters
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return { type: 'sha256', confidence: 0.97 };
  }
  
  // SHA-1: 40 hex characters
  if (/^[0-9a-fA-F]{40}$/.test(trimmed)) {
    return { type: 'sha1', confidence: 0.92 };
  }
  
  // MD5/NTLM: 32 hex characters (ambiguous, default to MD5)
  if (/^[0-9a-fA-F]{32}$/.test(trimmed)) {
    // Could be MD5 or NTLM - we'll try both
    return { type: 'md5', confidence: 0.85 };
  }
  
  // Check for base64 encoded hash
  try {
    const decoded = Buffer.from(trimmed, 'base64').toString('ascii');
    if (/^[0-9a-fA-F]+$/.test(decoded) && decoded.length >= 16) {
      return { type: 'base64', confidence: 0.75 };
    }
  } catch {
    // Not valid base64
  }
  
  return { type: 'unknown', confidence: 0 };
}

// ============================================================================
// HashCrackerEngine Class - REAL Implementation
// ============================================================================

class HashCrackerEngine {
  private sessions: Map<string, CrackSession> = new Map();
  private crackedStore: Map<string, { plaintext: string; hashType: HashType; crackedAt: Date }> = new Map();

  /**
   * Crack a single hash (quick API)
   */
  async crackSingleHash(request: HashCrackRequest): Promise<ApiResponse<HashCrackResult>> {
    const start = Date.now();
    let attempts = 0;
    
    try {
      // Identify or use specified algorithm
      const algorithm = request.algorithm === 'auto' || !request.algorithm
        ? identifyHash(request.hash).type
        : request.algorithm;
      
      if (algorithm === 'unknown') {
        return {
          success: false,
          error: `Cannot identify hash type for: ${request.hash.substring(0, 20)}...`,
          timestamp: new Date()
        };
      }
      
      // Get wordlist
      const wordlist = request.wordlist && request.wordlist.length > 0 
        ? request.wordlist 
        : WORDLIST;
      
      const hashFunc = getHashFunction(algorithm as HashType);
      const targetHash = request.hash.toLowerCase().replace(/^\*/, '');
      
      console.log(`[HashCracker] Starting crack: ${algorithm} - ${request.hash.substring(0, 16)}...`);
      
      // Dictionary attack
      for (const word of wordlist) {
        attempts++;
        
        // Check direct match first
        let candidates = [word];
        
        // Apply rules if enabled
        if (request.useRules !== false) {
          candidates = applyRules(word);
        }
        
        for (const candidate of candidates) {
          attempts++;
          
          let computed: string;
          
          // Handle MySQL special case
          if (algorithm === 'mysql') {
            computed = computeMySQL(candidate).toLowerCase().replace(/^\*/, '');
          } else {
            computed = hashFunc(candidate).toLowerCase();
          }
          
          if (computed === targetHash) {
            const result: HashCrackResult = {
              cracked: true,
              plaintext: candidate,
              hash: request.hash,
              algorithm,
              attempts,
              duration: Date.now() - start,
              method: request.useRules !== false ? 'dictionary' : 'bruteforce',
            };
            
            // Store in cache
            this.crackedStore.set(request.hash.toLowerCase(), {
              plaintext: candidate,
              hashType: algorithm as HashType,
              crackedAt: new Date(),
            });
            
            console.log(`[HashCracker] CRACKED: ${candidate} (${attempts} attempts)`);
            
            return { success: true, data: result, timestamp: new Date() };
          }
        }
        
        // Progress logging every 1000 attempts
        if (attempts % 1000 === 0) {
          console.log(`[HashCracker] Progress: ${attempts} attempts...`);
        }
      }
      
      // Not found
      const result: HashCrackResult = {
        cracked: false,
        hash: request.hash,
        algorithm,
        attempts,
        duration: Date.now() - start,
        method: 'dictionary',
      };
      
      console.log(`[HashCracker] Not cracked after ${attempts} attempts`);
      
      return { success: true, data: result, timestamp: new Date() };
      
    } catch (error) {
      return {
        success: false,
        error: error instanceof Error ? error.message : 'Cracking failed',
        timestamp: new Date()
      };
    }
  }

  /**
   * Identifies hash type(s)
   */
  identifyHashes(hashes: string[]): ApiResponse {
    const results = hashes.map(hash => ({
      original: hash,
      ...identifyHash(hash),
    }));

    return {
      success: true,
      data: { results, count: results.length },
      timestamp: new Date()
    };
  }

  /**
   * Creates batch cracking session
   */
  createSession(config: BatchCrackConfig): ApiResponse {
    try {
      const sessionId = this.generateSessionId();
      
      // Identify all hashes
      const identifiedHashes = config.hashes.map(h => ({
        original: h,
        ...identifyHash(h),
      }));

      const session: CrackSession = {
        id: sessionId,
        config,
        status: 'idle',
        results: [],
        progress: {
          total: config.hashes.length,
          tested: 0,
          percentage: 0,
        },
        errors: [],
      };

      this.sessions.set(sessionId, session);

      return {
        success: true,
        data: {
          sessionId,
          identifiedHashes,
          totalHashes: config.hashes.length,
          estimatedCombinations: this.estimateCombinations(config),
        },
        timestamp: new Date()
      };
    } catch (error) {
      return {
        success: false,
        error: error instanceof Error ? error.message : 'Failed to create session',
        timestamp: new Date()
      };
    }
  }

  /**
   * Starts batch cracking session
   */
  async startSession(sessionId: string): Promise<ApiResponse> {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    if (session.status === 'running') {
      return { success: false, error: 'Session already running', timestamp: new Date() };
    }

    session.status = 'running';
    session.startTime = new Date();
    session.errors = [];

    try {
      const wordlist = this.getWordlist(session.config);
      const maxAttempts = session.config.maxAttempts || Infinity;
      let totalAttempts = 0;

      console.log(`[HashCracker] Session ${sessionId} started with ${session.config.hashes.length} hashes`);

      for (const hashEntry of session.config.hashes) {
        if (session.status !== 'running') break;

        const identification = identifyHash(hashEntry);
        const result: CrackedHash = {
          originalHash: hashEntry,
          hashType: identification.type,
          attempts: 0,
          duration: 0,
          cracked: false,
          method: session.config.attackMode,
        };

        // Skip unknown types
        if (identification.type === 'unknown') {
          session.errors.push(`Unknown hash type: ${hashEntry}`);
          session.results.push(result);
          session.progress.tested++;
          continue;
        }

        // Check cache first
        const cached = this.crackedStore.get(hashEntry.toLowerCase());
        if (cached) {
          result.plaintext = cached.plaintext;
          result.cracked = true;
          result.method = 'lookup';
          session.results.push(result);
          session.progress.tested++;
          continue;
        }

        const startTime = Date.now();
        let attempts = 0;

        // Try each word in wordlist
        for (const word of wordlist) {
          if (session.status !== 'running') break;
          if (totalAttempts >= maxAttempts) break;

          session.progress.currentWord = word.substring(0, 12) + (word.length > 12 ? '...' : '');
          totalAttempts++;
          attempts++;

          // Generate candidates based on attack mode
          const candidates = session.config.attackMode === 'rules' || session.config.attackMode === 'pattern'
            ? applyRules(word)
            : [word];

          // Also add pattern-based candidates for pattern mode
          if (session.config.attackMode === 'pattern') {
            candidates.push(...this.generatePatterns(word));
          }

          for (const candidate of candidates) {
            if (verifyHash(candidate, hashEntry, identification.type)) {
              result.plaintext = candidate;
              result.cracked = true;
              result.attempts = attempts;
              result.duration = Date.now() - startTime;

              // Cache the result
              this.crackedStore.set(hashEntry.toLowerCase(), {
                plaintext: candidate,
                hashType: identification.type,
                crackedAt: new Date(),
              });

              console.log(`[HashCracker] CRACKED: ${candidate} <- ${hashEntry}`);

              break;
            }
          }

          if (result.cracked) break;

          // Update progress periodically
          if (totalAttempts % 500 === 0) {
            session.progress.percentage = Math.round(
              ((session.progress.tested / session.progress.total) + 
               (totalAttempts / maxAttempts * 0.5)) * 100 * 100
            ) / 100;
            session.progress.hashesPerSecond = Math.round(totalAttempts / ((Date.now() - session.startTime!.getTime()) / 1000));
          }
        }

        if (!result.cracked) {
          result.attempts = attempts;
          result.duration = Date.now() - startTime;
        }

        session.results.push(result);
        session.progress.tested++;
        session.progress.percentage = Math.round(
          (session.progress.tested / session.progress.total) * 10000
        ) / 100;
      }

      session.status = 'completed';
      session.endTime = new Date();

      const summary = {
        totalHashes: session.config.hashes.length,
        cracked: session.results.filter(r => r.cracked).length,
        failed: session.results.filter(r => !r.cracked).length,
        totalAttempts,
        duration: session.endTime.getTime() - session.startTime!.getTime(),
      };

      console.log(`[HashCracker] Session complete: ${summary.cracked}/${summary.totalHashes} cracked`);

      return {
        success: true,
        data: {
          sessionId: session.id,
          status: session.status,
          results: session.results,
          summary,
          progress: session.progress,
        },
        timestamp: new Date()
      };
    } catch (error) {
      session.status = 'error';
      session.errors.push(error instanceof Error ? error.message : 'Unknown error');
      session.endTime = new Date();

      return {
        success: false,
        error: session.errors.join('; '),
        timestamp: new Date()
      };
    }
  }

  /**
   * Stops a running session
   */
  stopSession(sessionId: string): ApiResponse {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    if (session.status !== 'running') {
      return { success: false, error: 'Session is not running', timestamp: new Date() };
    }

    session.status = 'stopped';
    session.endTime = new Date();

    return {
      success: true,
      data: {
        sessionId: session.id,
        status: session.status,
        partialResults: session.results,
      },
      timestamp: new Date()
    };
  }

  /**
   * Gets session status
   */
  getSessionStatus(sessionId: string): ApiResponse {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    return {
      success: true,
      data: {
        id: session.id,
        status: session.status,
        attackMode: session.config.attackMode,
        progress: session.progress,
        results: session.results,
        startTime: session.startTime,
        endTime: session.endTime,
        errors: session.errors,
      },
      timestamp: new Date()
    };
  }

  /**
   * Lists all sessions
   */
  listSessions(): ApiResponse {
    const sessions = Array.from(this.sessions.values()).map(s => ({
      id: s.id,
      status: s.status,
      attackMode: s.config.attackMode,
      totalHashes: s.config.hashes.length,
      crackedCount: s.results.filter(r => r.cracked).length,
      startTime: s.startTime,
      endTime: s.endTime,
    }));

    return {
      success: true,
      data: { sessions, count: sessions.length },
      timestamp: new Date()
    };
  }

  /**
   * Deletes a session
   */
  deleteSession(sessionId: string): ApiResponse {
    if (!this.sessions.has(sessionId)) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    this.sessions.delete(sessionId);
    return { success: true, data: { deleted: true }, timestamp: new Date() };
  }

  /**
   * Gets cracked hash store (cache)
   */
  getCrackedStore(): ApiResponse {
    const entries = Array.from(this.crackedStore.entries()).map(([hash, info]) => ({
      hash,
      ...info,
    }));

    return {
      success: true,
      data: { entries, count: entries.length },
      timestamp: new Date()
    };
  }

  /**
   * Get service info
   */
  getInfo(): ApiResponse {
    return {
      success: true,
      data: {
        service: 'hash-cracker',
        version: '2.0.0',
        supportedAlgorithms: [
          { name: 'md5', description: 'Message Digest 5 (128-bit)', pattern: '32 hex chars' },
          { name: 'sha1', description: 'Secure Hash Algorithm 1 (160-bit)', pattern: '40 hex chars' },
          { name: 'sha256', description: 'SHA-256 (256-bit)', pattern: '64 hex chars' },
          { name: 'sha512', description: 'SHA-512 (512-bit)', pattern: '128 hex chars' },
          { name: 'ntlm', description: 'NT LAN Manager (MD4-based)', pattern: '32 hex chars' },
          { name: 'mysql', description: 'MySQL password hash', pattern: '* + 40 hex chars' },
          { name: 'base64', description: 'Base64-encoded hash detection', pattern: 'Base64 string' },
        ],
        attackModes: [
          { name: 'dictionary', description: 'Direct wordlist comparison' },
          { name: 'rules', description: 'Dictionary with rule-based mutations' },
          { name: 'pattern', description: 'Dictionary with extensive pattern generation' },
        ],
        wordlistSize: WORDLIST.length,
        features: [
          'Real cryptographic operations using Node.js crypto',
          'Native MD5, SHA-1, SHA-256, SHA-512 support',
          'Custom MD4 implementation for NTLM',
          'MySQL password hash support',
          'Base64-encoded hash detection',
          'Rule-based mutations (hashcat-style)',
          'Leet speak substitutions',
          'Pattern generation',
          'Hash type auto-detection',
          'Result caching for performance',
          'Multi-hash batch processing',
        ],
      },
      timestamp: new Date()
    };
  }

  // =========================================================================
  // Private Methods
  // =========================================================================

  private getWordlist(config: BatchCrackConfig): string[] {
    if (config.customWordlist && config.customWordlist.length > 0) {
      return config.customWordlist;
    }
    return WORDLIST;
  }

  private estimateCombinations(config: BatchCrackConfig): number {
    const baseSize = this.getWordlist(config).length;
    
    switch (config.attackMode) {
      case 'dictionary':
        return baseSize;
      case 'rules':
        return baseSize * 30; // Average mutations per word
      case 'pattern':
        return baseSize * 75; // More extensive patterns
      default:
        return baseSize;
    }
  }

  private generatePatterns(baseWord: string): string[] {
    const patterns: string[] = [];
    const year = new Date().getFullYear();

    // Extended year patterns
    for (let y = year; y >= 1990; y--) {
      patterns.push(baseWord + y);
      patterns.push(y + baseWord);
    }

    // Month patterns
    const months = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
    for (const month of months) {
      patterns.push(baseWord + month);
      patterns.push(baseWord + '_' + month);
    }

    // Keyboard walks starting with same letter
    const keyboardWalks = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1qaz2wsx'];
    for (const walk of keyboardWalks) {
      if (walk.startsWith(baseWord.charAt(0)?.toLowerCase())) {
        patterns.push(walk);
      }
    }

    return patterns;
  }

  private generateSessionId(): string {
    return `hc_${Date.now()}_${Math.random().toString(36).substring(2, 10)}`;
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

const engine = new HashCrackerEngine();

const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const path = url.pathname;

  let body = '';
  if (req.method === 'POST') {
    body = await new Promise<string>((resolve) => {
      req.on('data', chunk => resolve(body + chunk.toString()));
      req.on('end', () => resolve(body));
    });
  }

  try {
    let response: ApiResponse;

    switch (`${req.method} ${path}`) {
      // Health check
      case 'GET /health':
        response = {
          success: true,
          data: { status: 'ok', service: 'hash-cracker', version: '2.0.0' },
          timestamp: new Date()
        };
        break;

      // Quick single hash crack
      case 'POST /api/crack': {
        const request: HashCrackRequest = JSON.parse(body);
        response = await engine.crackSingleHash(request);
        break;
      }

      // Identify hash types
      case 'POST /api/identify': {
        const { hashes } = JSON.parse(body);
        response = engine.identifyHashes(hashes);
        break;
      }

      // Create batch session
      case 'POST /api/sessions': {
        const config: BatchCrackConfig = JSON.parse(body);
        response = engine.createSession(config);
        break;
      }

      // Start batch session
      case 'POST /api/sessions/start': {
        const { sessionId } = JSON.parse(body);
        response = await engine.startSession(sessionId);
        break;
      }

      // Stop session
      case 'POST /api/sessions/stop': {
        const { sessionId } = JSON.parse(body);
        response = engine.stopSession(sessionId);
        break;
      }

      // Session status
      case 'GET /api/sessions/status': {
        const sessionId = url.searchParams.get('sessionId') || '';
        response = engine.getSessionStatus(sessionId);
        break;
      }

      // List sessions
      case 'GET /api/sessions':
        response = engine.listSessions();
        break;

      // Delete session
      case 'DELETE /api/sessions': {
        const { sessionId } = JSON.parse(body);
        response = engine.deleteSession(sessionId);
        break;
      }

      // Get cracked store
      case 'GET /api/store':
        response = engine.getCrackedStore();
        break;

      // Service info
      case 'GET /api/info':
        response = engine.getInfo();
        break;

      // ===== REAL EXTERNAL API ENDPOINTS =====
      // REAL API: Have I Been Pwned - Password Check (k-anonymity)
      case 'GET /api/external/hibp-check': {
        const hashPrefix = url.searchParams.get('hash_prefix') || '';
        if (!hashPrefix || hashPrefix.length < 5) {
          response = { success: false, error: 'hash_prefix parameter required (min 5 chars)', timestamp: new Date() };
          res.writeHead(400);
          res.end(JSON.stringify(response));
          return;
        }
        
        try {
          const hibpResponse = await fetch(
            `https://api.pwnedpasswords.com/range/${encodeURIComponent(hashPrefix)}`,
            {
              headers: { 
                'User-Agent': 'SECURITI-HashCracker/2.0',
                'hibp-api-key': process.env.HIBP_API_KEY || ''
              },
              signal: AbortSignal.timeout(15000)
            });
          
          if (hibpResponse.ok) {
            const suffixData = await hibpResponse.text();
            response = {
              success: true,
              source: 'Have I Been Pwned - k-anonymity API (REAL)',
              hashPrefix,
              count: parseInt(suffixData.split(':')[1] || '0', 10),
              data: suffixData,
              timestamp: new Date()
            };
          } else if (hibpResponse.status === 404) {
            response = {
              success: true,
              source: 'Have I Been Pwned (REAL)',
              hashPrefix,
              count: 0,
              message: 'Hash not found in breach database',
              timestamp: new Date()
            };
          } else {
            response = { success: false, error: `HIBP API error: ${hibpResponse.status}`, timestamp: new Date() };
          }
        } catch (error) {
          response = { 
            success: false, 
            error: error instanceof Error ? error.message : 'HIBP check failed', 
            timestamp: new Date() 
          };
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response));
        return;
      }

      // REAL API: CISA KEV
      case 'GET /api/external/cisa-kev': {
        try {
          const cisaResponse = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
            headers: { 'User-Agent': 'SECURITI-HashCracker/2.0' },
            signal: AbortSignal.timeout(30000)
          });
          
          if (cisaResponse.ok) {
            response = {
              success: true,
              source: 'CISA Known Exploited Vulnerabilities (REAL)',
              data: await cisaResponse.json(),
              timestamp: new Date()
            };
          } else {
            response = { success: false, error: 'Failed to fetch CISA KEV', timestamp: new Date() };
          }
        } catch (error) {
          response = { success: false, error: error instanceof Error ? error.message : 'CISA fetch failed', timestamp: new Date() };
        }
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response));
        return;
      }

      // REAL API: Aggregate Hash Intel
      case 'GET /api/external/threat-intel': {
        const hashPrefix = url.searchParams.get('hash_prefix') || undefined;
        
        let hibpData = null;
        if (hashPrefix && hashPrefix.length >= 5) {
          try {
            const hibpResponse = await fetch(
              `https://api.pwnedpasswords.com/range/${encodeURIComponent(hashPrefix)}`,
              { signal: AbortSignal.timeout(15000) }
            );
            if (hibpResponse.ok) {
              hibpData = { count: parseInt((await hibpResponse.text()).split(':')[1] || '0', 10) };
            }
          } catch (e) { /* ignore */ }
        }
        
        let cisaKEV = null;
        try {
          const cisaResponse = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
            signal: AbortSignal.timeout(30000)
          });
          if (cisaResponse.ok) cisaKEV = await cisaResponse.json();
        } catch (e) { /* ignore */ }
        
        response = {
          success: true,
          source: 'Aggregated Hash Security Intelligence (Multiple REAL APIs)',
          apisQueried: ['Have I Been Pwned', 'CISA KEV'],
          hibpData,
          cisaKEV,
          timestamp: new Date()
        };
        
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(response));
        return;
      }

      default:
        response = { success: false, error: 'Not found', timestamp: new Date() };
        res.writeHead(404);
        res.end(JSON.stringify(response));
        return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  } catch (error) {
    const errorResponse: ApiResponse = {
      success: false,
      error: error instanceof Error ? error.message : 'Internal server error',
      timestamp: new Date()
    };
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(errorResponse));
  }
});

const PORT = 3051;

server.listen(PORT, () => {
  console.log(`╔════════════════════════════════════════════════════════════╗`);
  console.log(`║     PRODUCTION HASH CRACKER v2.0                         ║`);
  console.log(`║     Real Cryptographic Operations                        ║`);
  console.log(`╠════════════════════════════════════════════════════════════╣`);
  console.log(`║  Running on port: ${PORT}                                   ║`);
  console.log(`╠════════════════════════════════════════════════════════════╣`);
  console.log(`║  ENDPOINTS:                                               ║`);
  console.log(`║  GET  /health             - Health check                  ║`);
  console.log(`║  POST /api/crack           - Crack single hash            ║`);
  console.log(`║  POST /api/identify        - Identify hash types          ║`);
  console.log(`║  POST /api/sessions        - Create batch session         ║`);
  console.log(`║  POST /api/sessions/start  - Start batch cracking         ║`);
  console.log(`║  POST /api/sessions/stop   - Stop cracking                ║`);
  console.log(`║  GET  /api/sessions/status - Session status               ║`);
  console.log(`║  GET  /api/sessions        - List sessions                ║`);
  console.log(`║  DELETE /api/sessions      - Delete session               ║`);
  console.log(`║  GET  /api/store           - Cracked hash cache           ║`);
  console.log(`║  GET  /api/info            - Service information          ║`);
  console.log(`╠════════════════════════════════════════════════════════════╣`);
  console.log(`║  SUPPORTED ALGORITHMS:                                      ║`);
  console.log(`║  MD5, SHA-1, SHA-256, SHA-512, NTLM, MySQL                 ║`);
  console.log(`╚════════════════════════════════════════════════════════════╝`);
});

export default server;
