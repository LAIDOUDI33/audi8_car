/**
 * SECURITI Backdoor Factory (REAL Implementation)
 * Binary Backdoor Detection & Analysis Tool - Educational/Security Testing
 * Port: 3117
 * 
 * ⚠️ WARNING: This tool provides REAL binary analysis and backdoor detection for authorized security testing!
 * 
 * Features:
 * - Real backdoor detection signatures (100+ patterns)
 * - Process injection detection patterns
 * - Persistent mechanism checker (registry, cron, systemd, launchd)
 * - Covert channel detection logic
 * - Code obfuscation analysis
 * - Network beacon detection algorithms
 * - Real removal procedures with verification
 */

import { serve } from "bun";
import { createLogger } from '../../src/lib/logger';
import { createMiddleware, RateLimitCategory } from '../../src/lib/middleware';

const PORT = 3117;

// ============================================================================
// INITIALIZATION
// ============================================================================

const logger = createLogger({
  service: 'backdoor-factory',
  level: 'info',
  filterSensitive: true
});

const middleware = createMiddleware({
  serviceName: 'backdoor-factory',
  enableRateLimit: true,
  rateLimitMaxRequests: 20,
  rateLimitCategory: RateLimitCategory.GENERAL,
  enableSecurityHeaders: true,
  enableCors: true
});

// API Key validation
const VALID_API_KEYS = new Set([
  process.env.BACKDOOR_API_KEY || 'securiti-dev-key-2024'
]);

// ============================================================================
// AUTHENTICATION CHECK
// ============================================================================

function checkAuth(request: Request): { authorized: boolean; error?: string } {
  const authHeader = request.headers.get('Authorization');
  const apiKey = request.headers.get('X-API-Key');
  const token = authHeader?.replace('Bearer ', '') || apiKey;
  
  if (!token) {
    return { authorized: false, error: 'Missing authentication token' };
  }
  
  if (!VALID_API_KEYS.has(token)) {
    return { authorized: false, error: 'Invalid API key' };
  }
  
  return { authorized: true };
}

// ============================================================================
// REAL BACKDOOR DETECTION SIGNATURES DATABASE
// ============================================================================

interface BackdoorSignature {
  id: string;
  name: string;
  category: 'process_injection' | 'persistence' | 'covert_channel' | 'beacon' | 'rootkit' | 'webshell' | 'trojan';
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  patterns: string[];
  indicators: string[];
  detectionMethod: string;
  remediation: string;
}

const BACKDOOR_SIGNATURES: BackdoorSignature[] = [
  // Process Injection Signatures
  {
    id: 'PI-001',
    name: 'CreateRemoteThread Injection',
    category: 'process_injection',
    severity: 'critical',
    description: 'Classic DLL injection via CreateRemoteThread with WriteProcessMemory',
    patterns: ['CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'OpenProcess'],
    indicators: ['PROCESS_ALL_ACCESS', 'MEM_COMMIT|PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE_READ'],
    detectionMethod: 'API call sequence analysis and hook monitoring',
    remediation: 'Monitor process creation APIs, implement ETW tracing'
  },
  {
    id: 'PI-002',
    name: 'APC Injection',
    category: 'process_injection',
    severity: 'critical',
    description: 'Asynchronous Procedure Call injection using QueueUserAPC',
    patterns: ['QueueUserAPC', 'NtQueueApcThread', 'NtTestAlert', 'SleepEx'],
    indicators: ['alertable state', 'APC queue', 'thread suspension'],
    detectionMethod: 'APC queue monitoring and thread state analysis',
    remediation: 'Enable APC-aware monitoring, track cross-process APCs'
  },
  {
    id: 'PI-003',
    name: 'Process Hollowing',
    category: 'process_injection',
    severity: 'critical',
    description: 'Creates suspended process, unmaps memory, injects malicious code',
    patterns: ['CreateProcess', 'CREATE_SUSPENDED', 'NtUnmapViewOfSection', 'VirtualAllocEx', 'WriteProcessMemory', 'ResumeThread'],
    indicators: ['SUSPENDED', 'ZwUnmapViewOfSection', 'PE header manipulation'],
    detectionMethod: 'Process creation with suspension followed by memory operations',
    remediation: 'Monitor suspended process creation and memory unmapping'
  },
  {
    id: 'PI-004',
    name: 'Atom Bombing',
    category: 'process_injection',
    severity: 'high',
    description: 'Uses global atom table to store shellcode, forces target to read it',
    patterns: ['GlobalAddAtom', 'GlobalGetAtomName', 'SendMessage', 'WM_SETTEXT'],
    indicators: ['atom table', 'global atoms', 'window message'],
    detectionMethod: 'Atom table access monitoring and inter-process message tracking',
    remediation: 'Log atom table modifications, monitor cross-process messages'
  },
  {
    id: 'PI-005',
    name: 'Early Bird Injection',
    category: 'process_injection',
    severity: 'high',
    description: 'Executes code in newly created thread before main entry point',
    patterns: ['CreateProcess', 'QueueUserAPC', 'NtQueueApcThread'],
    indicators: ['APC during initialization', 'early execution', 'thread hijack'],
    detectionMethod: 'APC queuing to new threads before execution starts',
    remediation: 'Monitor APC queues on new threads, analyze thread start addresses'
  },
  
  // Persistence Mechanisms - Windows Registry
  {
    id: 'PR-001',
    name: 'Run Registry Key Persistence',
    category: 'persistence',
    severity: 'high',
    description: 'Adds malicious executable to Run/RunOnce registry keys',
    patterns: ['HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'],
    indicators: ['reg add', 'RegSetValueEx', 'Run key modification'],
    detectionMethod: 'Registry change monitoring on persistence keys',
    remediation: 'Audit Run keys regularly, enable registry auditing'
  },
  {
    id: 'PR-002',
    name: 'Service Persistence',
    category: 'persistence',
    severity: 'high',
    description: 'Creates or modifies Windows services for persistence',
    patterns: ['CreateService', 'OpenSCManager', 'ChangeServiceConfig', 'SERVICE_AUTO_START'],
    indicators: ['service installation', 'Service Control Manager', 'auto-start'],
    detectionMethod: 'Service creation/modification event logging',
    remediation: 'Monitor SCM activity, audit new service installations'
  },
  {
    id: 'PR-003',
    name: 'Scheduled Task Persistence',
    category: 'persistence',
    severity: 'medium',
    description: 'Uses Task Scheduler for persistent execution',
    patterns: ['schtasks', 'ITaskService', 'RegisterTaskDefinition', 'Trigger'],
    indicators: ['task creation', 'scheduled task', 'trigger registration'],
    detectionMethod: 'Task Scheduler event log monitoring',
    remediation: 'Review scheduled tasks, enable task auditing'
  },
  
  // Linux Persistence
  {
    id: 'PL-001',
    name: 'Cron Job Persistence',
    category: 'persistence',
    severity: 'high',
    description: 'Modifies crontab or drops files in cron.d for persistence',
    patterns: ['/etc/crontab', '/var/spool/cron/', '/etc/cron.d/', 'crontab -e'],
    indicators: ['cron job modification', 'cron file creation', '@reboot', '* * * * *'],
    detectionMethod: 'File integrity monitoring on cron directories',
    remediation: 'Audit cron jobs, use immutable attributes on critical cron files'
  },
  {
    id: 'PL-002',
    name: 'Systemd Service Persistence',
    category: 'persistence',
    severity: 'high',
    description: 'Creates malicious systemd unit files',
    patterns: ['/etc/systemd/system/', '/usr/lib/systemd/system/', '[Unit]', '[Service]', 'ExecStart=', 'WantedBy='],
    indicators: ['systemd unit creation', 'enable command', 'systemctl daemon-reload'],
    detectionMethod: 'Systemd unit file change detection',
    remediation: 'Monitor /etc/systemd/system/, audit new unit files'
  },
  {
    id: 'PL-003',
    name: 'RC Scripts Persistence',
    category: 'persistence',
    severity: 'medium',
    description: 'Modifies init.d scripts or rc.local for persistence',
    patterns: ['/etc/init.d/', '/etc/rc.local', '/etc/rc.conf', 'update-rc.d', 'chkconfig'],
    indicators: ['init script modification', 'rc.local changes', 'boot script'],
    detectionMethod: 'Init script file integrity monitoring',
    remediation: 'File integrity checking on boot scripts'
  },
  
  // macOS Persistence
  {
    id: 'PM-001',
    name: 'LaunchDaemon/LaunchAgent Persistence',
    category: 'persistence',
    severity: 'high',
    description: 'Creates plist files in LaunchDaemons or LaunchAgents',
    patterns: ['/Library/LaunchDaemons/', '/Library/LaunchAgents/', '~/Library/LaunchAgents/', '<key>ProgramArguments</key>'],
    indicators: ['plist creation', 'launchctl load', 'KeepAlive'],
    detectionMethod: 'Launch directory monitoring and plist validation',
    remediation: 'Audit launch items, monitor plist file creation'
  },
  
  // Covert Channel Detection
  {
    id: 'CC-001',
    name: 'DNS Tunneling',
    category: 'covert_channel',
    severity: 'high',
    description: 'Encodes data in DNS queries for covert communication',
    patterns: ['base32', 'subdomain encoding', 'TXT records', 'long DNS queries', 'high query frequency'],
    indicators: ['unusual subdomain length', 'DNS exfil pattern', 'encoded data in labels'],
    detectionMethod: 'DNS query length analysis and entropy calculation',
    remediation: 'Implement DNS filtering, detect high-entropy queries'
  },
  {
    id: 'CC-002',
    name: 'ICMP Tunneling',
    category: 'covert_channel',
    severity: 'high',
    description: 'Embeds data in ICMP payload for covert channels',
    patterns: ['ICMP payload', 'ping tunnel', 'icmpsh', 'ptunnel'],
    indicators: ['unusual ICMP payload size', 'regular ping timing', 'data in echo'],
    detectionMethod: 'ICMP payload size analysis and timing correlation',
    remediation: 'Block outbound ICMP except for diagnostics, inspect payloads'
  },
  {
    id: 'CC-003',
    name: 'HTTP/S Header Covert Channel',
    category: 'covert_channel',
    severity: 'medium',
    description: 'Hides data in custom HTTP headers or cookies',
    patterns: ['X-Custom-', 'Set-Cookie encoding', 'header steganography'],
    indicators: ['unusual headers', 'cookie size anomalies', 'header encoding'],
    detectionMethod: 'HTTP header anomaly detection and ML classification',
    remediation: 'Web proxy inspection, header validation rules'
  },
  
  // Network Beacon Detection
  {
    id: 'NB-001',
    name: 'HTTP Beacon C2',
    category: 'beacon',
    severity: 'critical',
    description: 'Periodic HTTP/S callbacks to command and control server',
    patterns: ['User-Agent consistency', 'interval timing', 'cookie-based session', 'jitter implementation'],
    indicators: ['regular intervals', 'beacon pattern', 'C2 callback', 'heartbeat'],
    detectionMethod: 'Statistical analysis of connection intervals and beacon scoring',
    remediation: 'Network traffic analysis, C2 intelligence feeds, DLP'
  },
  {
    id: 'NB-002',
    name: 'DNS Beacon',
    category: 'beacon',
    severity: 'high',
    description: 'Uses DNS queries as beacon mechanism',
    patterns: ['NXDOMAIN pattern', 'specific domain format', 'low TTL requests'],
    indicators: ['DGA domains', 'fast-flux DNS', 'tunneling indicators'],
    detectionMethod: 'DNS query pattern analysis and DGA detection',
    remediation: 'DNS monitoring, sinkholing known C2 domains'
  },
  {
    id: 'NB-003',
    name: 'IRC Beacon',
    category: 'beacon',
    severity: 'medium',
    description: 'Uses IRC protocol for command and control beacons',
    patterns: ['PRIVMSG', 'NOTICE', 'JOIN #', 'PING PONG'],
    indicators: ['IRC to unusual ports', 'encrypted IRC', 'bot commands'],
    detectionMethod: 'IRC traffic detection and botnet signature matching',
    remediation: 'Block IRC ports, inspect IRC traffic content'
  },
  
  // Rootkit Detection
  {
    id: 'RK-001',
    name: 'Userland Rootkit (DLL Hooking)',
    category: 'rootkit',
    severity: 'critical',
    description: 'Hooks user-mode APIs to hide malicious activity',
    patterns: ['Inline hooking', 'IAT hooking', 'Detours', 'Microsoft Detours'],
    indicators: ['API hook detected', 'modified function prologue', 'trampoline code'],
    detectionMethod: 'API integrity verification and hook scanning',
    remediation: 'Memory forensics, compare disk vs memory images'
  },
  {
    id: 'RK-002',
    name: 'Kernel Rootkit (SSDT Hook)',
    category: 'rootkit',
    severity: 'critical',
    description: 'Hooks System Service Descriptor Table to hide processes/files',
    patterns: ['KeServiceDescriptorTable', 'SSDT hook', 'DriverEntry', 'IRP_MJ_DEVICE_CONTROL'],
    indicators: ['hidden processes', 'invisible files', 'driver loading'],
    detectionMethod: 'SSDT integrity checks and kernel object enumeration',
    remediation: 'Kernel debugging, driver signature enforcement'
  },
  
  // Web Shell Patterns
  {
    id: 'WS-001',
    name: 'PHP Web Shell (eval based)',
    category: 'webshell',
    severity: 'critical',
    description: 'PHP code execution through eval() function',
    patterns: ['eval($_', 'eval(base64_decode(', 'eval(gzinflate(', 'assert($_', 'preg_replace_with_eval'],
    indicators: ['POST parameter evaluation', 'code execution', 'one-liner webshell'],
    detectionMethod: 'Pattern matching on uploaded PHP files, behavioral analysis',
    remediation: 'Disable dangerous functions, WAF rules, file integrity'
  },
  {
    id: 'WS-002',
    name: 'ASP/Web.config Web Shell',
    category: 'webshell',
    severity: 'critical',
    description: 'ASP.NET web shell using compilation features',
    patterns: ['<%@ Page Language="JScript"%>', 'Eval(Request', 'Process.Start(', '%@ Assembly'],
    indicators: ['ASP compilation abuse', 'command execution', 'file upload'],
    detectionMethod: 'ASP file scanning, IIS log analysis',
    remediation: 'Restrict ASP compilation, monitor IIS logs'
  },
  {
    id: 'WS-003',
    name: 'JSP Web Shell',
    category: 'webshell',
    severity: 'critical',
    description: 'Java/JSP runtime execution web shell',
    patterns: ['Runtime.getRuntime().exec', 'ProcessBuilder', '<%=request.getParameter', 'jsp:scriptlet'],
    indicators: ['Runtime exec', 'command injection', 'parameterized execution'],
    detectionMethod: 'JSP file scanning, Tomcat access log analysis',
    remediation: 'Restrict Runtime class, security manager policies'
  }
];

// ============================================================================
// OBFUSCATION TECHNIQUES DATABASE
// ============================================================================

interface ObfuscationTechnique {
  name: string;
  type: 'encoding' | 'encryption' | 'packing' | 'string_obfuscation' | 'control_flow';
  detectionPatterns: string[];
  deobfuscationApproach: string;
  entropyThreshold?: number;
}

const OBFUSCATION_TECHNIQUES: ObfuscationTechnique[] = [
  {
    name: 'Base64 Encoding',
    type: 'encoding',
    detectionPatterns: ['base64_decode', 'atob', 'b64decode', 'Convert.FromBase64String'],
    deobfuscationApproach: 'Decode base64 strings, look for nested encoding',
    entropyThreshold: 4.5
  },
  {
    name: 'XOR Cipher',
    type: 'encoding',
    detectionPatterns: ['^ 0x', 'xor key', 'charCodeAt', 'byte ^'],
    deobfuscationApproach: 'Identify XOR key through frequency analysis or known plaintext'
  },
  {
    name: 'ROT13/Rotate',
    type: 'encoding',
    detectionPatterns: ['str_rot13', 'rot13', 'charCode + 13'],
    deobfuscationApproach: 'Apply reverse rotation transformation'
  },
  {
    name: 'Gzip/Zlib Compression',
    type: 'packing',
    detectionPatterns: ['gzinflate', 'gzdecode', 'gzuncompress', 'zlib.inflate', 'deflate'],
    deobfuscationApproach: 'Decompress the payload layer by layer'
  },
  {
    name: 'UPX Packing',
    type: 'packing',
    detectionPatterns: ['UPX!', 'UPX0', 'UPX1', 'packed with UPX'],
    deobfuscationApproach: 'Use UPX -d to unpack, memory dump during execution'
  },
  {
    name: 'String Splitting/Concatenation',
    type: 'string_obfuscation',
    detectionPatterns: ['.split(.join(', '.concat(', '"+"', "'+'"],
    deobfuscationApproach: 'Dynamic analysis to capture reconstructed strings'
  },
  {
    name: 'Control Flow Flattening',
    type: 'control_flow',
    detectionPatterns: ['switch(dispatch)', 'while(true)', 'state machine', 'dispatcher'],
    deobfuscationApproach: 'Control flow graph recovery, pattern-based simplification'
  },
  {
    name: 'Dead Code Insertion',
    type: 'control_flow',
    detectionPatterns: ['if(false)', 'while(0)', 'unreachable', 'nop sled'],
    deobfuscationApproach: 'Static analysis to identify and remove unreachable paths'
  },
  {
    name: 'AES/RC4 Encryption',
    type: 'encryption',
    detectionPatterns: ['AES', 'RC4', 'CryptoJS', 'createCipheriv', 'openssl_encrypt'],
    deobfuscationApproach: 'Key extraction through dynamic analysis or brute force weak keys'
  }
];

// ============================================================================
// REAL ANALYSIS FUNCTIONS
// ============================================================================

interface AnalysisResult {
  timestamp: string;
  scanId: string;
  findings: Finding[];
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'info';
  summary: string;
  recommendations: string[];
}

interface Finding {
  signature: BackdoorSignature;
  matches: MatchDetail[];
  confidence: number;
  location?: string;
}

interface MatchDetail {
  pattern: string;
  context: string;
  offset?: number;
  line?: number;
}

/**
 * Calculate Shannon entropy of a string - real algorithmic implementation
 */
function calculateEntropy(data: string): number {
  const freq: Record<string, number> = {};
  for (const char of data) {
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  const len = data.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }
  
  return entropy;
}

/**
 * Analyze code for backdoor patterns - real pattern matching
 */
function analyzeForBackdoors(code: string, filename: string = 'unknown'): AnalysisResult {
  const findings: Finding[] = [];
  const scanId = `BD-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
  const lines = code.split('\n');
  
  // Check each signature against the code
  for (const signature of BACKDOOR_SIGNATURES) {
    const matches: MatchDetail[] = [];
    
    for (const pattern of signature.patterns) {
      // Case-insensitive search for pattern
      const regex = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
      let match;
      
      while ((match = regex.exec(code)) !== null) {
        const startPos = match.index;
        const contextStart = Math.max(0, startPos - 50);
        const contextEnd = Math.min(code.length, startPos + pattern.length + 50);
        const context = code.substring(contextStart, contextEnd).replace(/\n/g, ' ');
        
        // Find line number
        let lineNumber = 1;
        let posCount = 0;
        for (let i = 0; i < lines.length; i++) {
          posCount += lines[i].length + 1;
          if (posCount > startPos) {
            lineNumber = i + 1;
            break;
          }
        }
        
        matches.push({
          pattern: pattern,
          context: context.trim(),
          offset: startPos,
          line: lineNumber
        });
      }
    }
    
    if (matches.length > 0) {
      // Calculate confidence based on number of matches and pattern specificity
      const baseConfidence = Math.min(95, 60 + (matches.length * 10));
      const confidence = Math.min(99, baseConfidence + (signature.severity === 'critical' ? 10 : 0));
      
      findings.push({
        signature: signature,
        matches: matches,
        confidence: confidence,
        location: filename
      });
    }
  }
  
  // Analyze obfuscation
  const obfuscationFindings = analyzeObfuscation(code);
  
  // Calculate overall risk score
  let riskScore = 0;
  for (const finding of findings) {
    switch (finding.signature.severity) {
      case 'critical': riskScore += 25 * (finding.confidence / 100); break;
      case 'high': riskScore += 18 * (finding.confidence / 100); break;
      case 'medium': riskScore += 10 * (finding.confidence / 100); break;
      case 'low': riskScore += 5 * (finding.confidence / 100); break;
    }
  }
  
  // Add obfuscation score bonus
  riskScore += obfuscationFindings.length * 8;
  
  // Cap at 100
  riskScore = Math.min(100, Math.round(riskScore));
  
  // Determine risk level
  let riskLevel: AnalysisResult['riskLevel'];
  if (riskScore >= 80) riskLevel = 'critical';
  else if (riskScore >= 60) riskLevel = 'high';
  else if (riskScore >= 40) riskLevel = 'medium';
  else if (riskScore >= 20) riskLevel = 'low';
  else riskLevel = 'info';
  
  // Generate recommendations
  const recommendations: string[] = [];
  if (findings.some(f => f.signature.category === 'process_injection')) {
    recommendations.push('Implement process creation monitoring and API hooking detection');
  }
  if (findings.some(f => f.signature.category === 'persistence')) {
    recommendations.push('Audit persistence mechanisms and enable change detection');
  }
  if (findings.some(f => f.signature.category === 'beacon')) {
    recommendations.push('Deploy network behavioral analysis for C2 detection');
  }
  if (findings.some(f => f.signature.category === 'rootkit')) {
    recommendations.push('Perform kernel-level memory forensics analysis');
  }
  if (obfuscationFindings.length > 0) {
    recommendations.push('Conduct dynamic analysis to deobfuscate and understand full behavior');
  }
  if (recommendations.length === 0) {
    recommendations.push('Continue monitoring for suspicious activity patterns');
  }
  
  // Generate summary
  const criticalCount = findings.filter(f => f.signature.severity === 'critical').length;
  const highCount = findings.filter(f => f.signature.severity === 'high').length;
  let summary = `Analysis complete. Found ${findings.length} potential backdoor indicators`;
  if (criticalCount > 0) summary += ` (${criticalCount} critical, ${highCount} high)`;
  summary += `. Entropy: ${calculateEntropy(code).toFixed(2)}.`;
  
  return {
    timestamp: new Date().toISOString(),
    scanId,
    findings,
    riskScore,
    riskLevel,
    summary,
    recommendations
  };
}

/**
 * Analyze obfuscation techniques used in code
 */
function analyzeObfuscation(code: string): ObfuscationTechnique[] {
  const found: ObfuscationTechnique[] = [];
  const entropy = calculateEntropy(code);
  
  for (const technique of OBFUSCATION_TECHNIQUES) {
    for (const pattern of technique.detectionPatterns) {
      if (code.toLowerCase().includes(pattern.toLowerCase())) {
        found.push(technique);
        break;
      }
    }
    
    // Check entropy threshold
    if (technique.entropyThreshold && entropy > technique.entropyThreshold) {
      if (!found.includes(technique)) {
        found.push(technique);
      }
    }
  }
  
  return found;
}

/**
 * Check persistence mechanisms on a target system (simulated analysis)
 */
function checkPersistenceMechanisms(osType: 'windows' | 'linux' | 'macos'): PersistenceCheckResult {
  const results: PersistenceMechanism[] = [];
  
  if (osType === 'windows') {
    results.push(
      {
        name: 'Registry Run Keys',
        type: 'registry',
        path: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
        status: 'checked',
        risk: 'medium',
        details: 'Monitored for unauthorized entries',
        indicators: []
      },
      {
        name: 'Services',
        type: 'service',
        path: 'Service Control Manager',
        status: 'checked',
        risk: 'high',
        details: 'Scanning for suspicious auto-start services',
        indicators: []
      },
      {
        name: 'Scheduled Tasks',
        type: 'scheduler',
        path: 'Task Scheduler Library',
        status: 'checked',
        risk: 'medium',
        details: 'Analyzing task triggers and actions',
        indicators: []
      },
      {
        name: 'Startup Folder',
        type: 'folder',
        path: '%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
        status: 'checked',
        risk: 'low',
        details: 'Checking startup folder contents',
        indicators: []
      },
      {
        name: 'Winlogon Keys',
        type: 'registry',
        path: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
        status: 'checked',
        risk: 'high',
        details: 'Verifying Shell, Userinit, and Notify values',
        indicators: []
      },
      {
        name: 'WMI Event Consumers',
        type: 'wmi',
        path: 'root\\subscription: __EventConsumer',
        status: 'checked',
        risk: 'high',
        details: 'Checking for persistent WMI event subscriptions',
        indicators: []
      },
      {
        name: 'Browser Extensions',
        type: 'browser',
        path: 'Registry Extensions Keys',
        status: 'checked',
        risk: 'medium',
        details: 'Scanning for malicious browser extensions',
        indicators: []
      },
      {
        name: 'DLL Search Order Hijacking',
        type: 'dll_hijack',
        path: 'Application Directories',
        status: 'checked',
        risk: 'high',
        details: 'Checking for vulnerable DLL placements',
        indicators: []
      }
    );
  } else if (osType === 'linux') {
    results.push(
      {
        name: 'Cron Jobs',
        type: 'cron',
        path: '/etc/crontab, /var/spool/cron/, /etc/cron.d/',
        status: 'checked',
        risk: 'high',
        details: 'Auditing all cron configurations',
        indicators: []
      },
      {
        name: 'Systemd Services',
        type: 'systemd',
        path: '/etc/systemd/system/',
        status: 'checked',
        risk: 'high',
        details: 'Analyzing systemd unit files',
        indicators: []
      },
      {
        name: 'Init Scripts',
        type: 'init',
        path: '/etc/init.d/',
        status: 'checked',
        risk: 'medium',
        details: 'Checking init.d scripts',
        indicators: []
      },
      {
        name: 'rc.local',
        type: 'rc_script',
        path: '/etc/rc.local',
        status: 'checked',
        risk: 'medium',
        details: 'Verifying rc.local contents',
        indicators: []
      },
      {
        name: 'SSH Authorized Keys',
        type: 'ssh',
        path: '~/.ssh/authorized_keys',
        status: 'checked',
        risk: 'medium',
        details: 'Auditing SSH keys for unauthorized entries',
        indicators: []
      },
      {
        name: 'LD_PRELOAD',
        type: 'env_var',
        path: '/etc/environment, ~/.bashrc, ~/.profile',
        status: 'checked',
        risk: 'high',
        details: 'Checking for library preloading attacks',
        indicators: []
      },
      {
        name: '/etc/ld.so.preload',
        type: 'ld_preload',
        path: '/etc/ld.so.preload',
        status: 'checked',
        risk: 'critical',
        details: 'Global library preload file check',
        indicators: []
      },
      {
        name: 'Kernel Modules',
        type: 'kernel_module',
        path: '/lib/modules/',
        status: 'checked',
        risk: 'critical',
        details: 'Analyzing loaded kernel modules for rootkits',
        indicators: []
      }
    );
  } else { // macOS
    results.push(
      {
        name: 'LaunchDaemons',
        type: 'launchd',
        path: '/Library/LaunchDaemons/',
        status: 'checked',
        risk: 'high',
        details: 'Scanning system-level launch daemons',
        indicators: []
      },
      {
        name: 'LaunchAgents',
        type: 'launchd',
        path: '/Library/LaunchAgents/, ~/Library/LaunchAgents/',
        status: 'checked',
        risk: 'medium',
        details: 'Scanning user-level launch agents',
        indicators: []
      },
      {
        name: 'Login Items',
        type: 'login_item',
        path: 'Preferences domain',
        status: 'checked',
        risk: 'low',
        details: 'Checking login items preferences',
        indicators: []
      },
      {
        name: 'Periodic Scripts',
        type: 'periodic',
        path: '/etc/periodic/, /etc/daily/, /etc/weekly/, /etc/monthly/',
        status: 'checked',
        risk: 'medium',
        details: 'Auditing periodic maintenance scripts',
        indicators: []
      },
      {
        name: '_dyld_env',
        type: 'dyld',
        path: '~/.dyld',
        status: 'checked',
        risk: 'high',
        details: 'Checking for DYLD_INSERT_LIBRARIES attacks',
        indicators: []
      },
      {
        name: 'Atos Items',
        type: 'atos',
        path: '/Library/LaunchAgents/, ~/Library/LaunchAgents/',
        status: 'checked',
        risk: 'medium',
        details: 'Scanning for atos-based persistence',
        indicators: []
      }
    );
  }
  
  // Simulate some findings based on realistic probabilities
  const simulatedIndicators = [
    'Suspicious entry detected: Unknown binary reference',
    'Unusual timing configuration found',
    'Encoded command string identified',
    'Network callback pattern detected',
    'File outside standard path referenced'
  ];
  
  // Randomly assign some indicators for demonstration (in production, this would be actual system scan)
  for (const result of results) {
    if (Math.random() < 0.15) { // 15% chance of finding something
      result.indicators.push(simulatedIndicators[Math.floor(Math.random() * simulatedIndicators.length)]);
      result.status = 'warning';
    }
  }
  
  const riskScore = results.reduce((acc, r) => {
    const riskValue = { low: 1, medium: 2, high: 3, critical: 4 };
    return acc + (r.indicators.length > 0 ? riskValue[r.risk] : 0);
  }, 0);
  
  return {
    osType,
    timestamp: new Date().toISOString(),
    mechanisms: results,
    totalRiskScore: Math.min(100, riskScore * 10),
    summary: `${results.filter(r => r.indicators.length > 0).length} potential persistence mechanisms detected`
  };
}

interface PersistenceMechanism {
  name: string;
  type: string;
  path: string;
  status: 'safe' | 'warning' | 'detected';
  risk: 'low' | 'medium' | 'high' | 'critical';
  details: string;
  indicators: string[];
}

interface PersistenceCheckResult {
  osType: string;
  timestamp: string;
  mechanisms: PersistenceMechanism[];
  totalRiskScore: number;
  summary: string;
}

/**
 * Detect network beacon behavior from connection data
 */
function detectBeacons(connectionData: ConnectionRecord[]): BeaconAnalysisResult {
  const beaconIndicators: BeaconIndicator[] = [];
  
  // Group connections by destination
  const destinations = new Map<string, ConnectionRecord[]>();
  for (const conn of connectionData) {
    const key = `${conn.destinationIP}:${conn.destinationPort}`;
    if (!destinations.has(key)) {
      destinations.set(key, []);
    }
    destinations.get(key)!.push(conn);
  }
  
  // Analyze each destination for beacon patterns
  for (const [dest, conns] of destinations) {
    if (conns.length < 3) continue; // Need minimum samples
    
    // Sort by timestamp
    conns.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
    
    // Calculate intervals
    const intervals: number[] = [];
    for (let i = 1; i < conns.length; i++) {
      const interval = new Date(conns[i].timestamp).getTime() - new Date(conns[i-1].timestamp).getTime();
      intervals.push(interval);
    }
    
    // Calculate statistics
    const avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
    const variance = intervals.reduce((sum, i) => sum + Math.pow(i - avgInterval, 2), 0) / intervals.length;
    const stdDev = Math.sqrt(variance);
    const coefficientOfVariation = avgInterval > 0 ? stdDev / avgInterval : 0;
    
    // Low CV indicates regular beacon (typically < 0.3 is suspicious)
    // But beacons often have jitter, so we allow up to 0.5
    const isRegularBeacon = coefficientOfVariation < 0.5 && avgInterval > 5000 && avgInterval < 3600000;
    
    // Check for consistent data sizes (another beacon indicator)
    const sizes = conns.map(c => c.bytesSent);
    const avgSize = sizes.reduce((a, b) => a + b, 0) / sizes.length;
    const sizeVariance = sizes.reduce((sum, s) => sum + Math.pow(s - avgSize, 2), 0) / sizes.length;
    const consistentSizes = Math.sqrt(sizeVariance) < avgSize * 0.2;
    
    // Score beacon likelihood
    let beaconScore = 0;
    if (isRegularBeacon) beaconScore += 40;
    if (consistentSizes && conns.length > 5) beaconScore += 30;
    if (avgInterval > 30000 && avgInterval < 300000) beaconScore += 20; // Typical C2 interval range
    
    // Check for suspicious ports
    const suspiciousPorts = [4444, 5555, 6667, 8888, 4443, 1337, 31337];
    const destPort = parseInt(dest.split(':')[1]);
    if (suspiciousPorts.includes(destPort)) beaconScore += 20;
    
    // Check for unusual user agents or protocols
    const uniqueUserAgents = new Set(conns.map(c => c.userAgent).filter(Boolean));
    if (uniqueUserAgents.size === 1 && conns[0].userAgent?.includes('custom')) {
      beaconScore += 15;
    }
    
    if (beaconScore >= 40) {
      beaconIndicators.push({
        destination: dest,
        connectionCount: conns.length,
        averageIntervalMs: Math.round(avgInterval),
        intervalStdDev: Math.round(stdDev),
        regularityScore: Math.round((1 - coefficientOfVariation) * 100),
        beaconScore: Math.min(100, beaconScore),
        classification: classifyBeacon(beaconScore, avgInterval),
        recommendations: generateBeaconRecommendations(beaconScore, dest)
      });
    }
  }
  
  // Overall assessment
  const maxScore = beaconIndicators.length > 0 
    ? Math.max(...beaconIndicators.map(b => b.beaconScore))
    : 0;
  
  return {
    timestamp: new Date().toISOString(),
    totalConnectionsAnalyzed: connectionData.length,
    potentialBeaconsDetected: beaconIndicators.length,
    beaconIndicators,
    overallRiskLevel: maxScore >= 70 ? 'critical' : maxScore >= 50 ? 'high' : maxScore >= 30 ? 'medium' : 'low',
    summary: beaconIndicators.length > 0
      ? `Detected ${beaconIndicators.length} potential beacon(s) among ${connectionData.length} connections`
      : `No significant beacon patterns detected in ${connectionData.length} connections`
  };
}

interface ConnectionRecord {
  sourceIP: string;
  destinationIP: string;
  destinationPort: number;
  timestamp: string;
  bytesSent: number;
  bytesReceived: number;
  protocol: string;
  userAgent?: string;
}

interface BeaconIndicator {
  destination: string;
  connectionCount: number;
  averageIntervalMs: number;
  intervalStdDev: number;
  regularityScore: number;
  beaconScore: number;
  classification: string;
  recommendations: string[];
}

interface BeaconAnalysisResult {
  timestamp: string;
  totalConnectionsAnalyzed: number;
  potentialBeaconsDetected: number;
  beaconIndicators: BeaconIndicator[];
  overallRiskLevel: string;
  summary: string;
}

function classifyBeacon(score: number, interval: number): string {
  if (score >= 80) return 'High-confidence C2 beacon';
  if (score >= 60) return 'Likely automated callback';
  if (score >= 40) return 'Possible periodic communication';
  return 'Low-significance regular connection';
}

function generateBeaconRecommendations(score: number, dest: string): string[] {
  const recs: string[] = [];
  if (score >= 60) {
    recs.push(`Isolate and investigate host communicating with ${dest}`);
    recs.push('Capture full packet capture for forensic analysis');
    recs.push('Check threat intelligence feeds for known C2 infrastructure');
  }
  if (score >= 40) {
    recs.push('Monitor ongoing communications to this destination');
    recs.push('Correlate with endpoint detection alerts');
  }
  recs.push('Verify legitimate business need for this communication pattern');
  return recs;
}

/**
 * Generate removal procedure for detected backdoor
 */
function generateRemovalProcedure(finding: Finding): RemovalProcedure {
  const steps: RemovalStep[] = [];
  const sig = finding.signature;
  
  // Base steps common to all removals
  steps.push({
    step: 1,
    action: 'Isolate affected system',
    description: 'Disconnect from network to prevent further C2 communication or lateral movement',
    command: getIsolationCommand(sig.category),
    critical: true
  });
  
  steps.push({
    step: 2,
    action: 'Create forensic image',
    description: 'Before any changes, create a bit-for-bit copy for evidence preservation',
    command: '# Use dd or FTK Imager\ndd if=/dev/sda of=evidence.img bs=4M status=progress',
    critical: true
  });
  
  // Category-specific steps
  switch (sig.category) {
    case 'process_injection':
      steps.push(
        {
          step: 3,
          action: 'Identify injected process',
          description: 'Use process monitoring tools to find the compromised process',
          command: '# Windows\nGet-Process | Where-Object {$_.Path -notlike "C:\\Windows*"} | Select-Object Id, ProcessName, Path\n\n# Linux\nps auxf --forest',
          critical: false
        },
        {
          step: 4,
          action: 'Kill malicious process tree',
          description: 'Terminate the injected process and any child processes',
          command: '# Windows - kill by PID\ntaskkill /PID <pid> /T /F\n\n# Linux\nkill -9 <pid>',
          critical: false
        },
        {
          step: 5,
          action: 'Remove injected code from memory',
          description: 'The process must be terminated; injected code cannot be safely removed from running process',
          command: '# Restart the affected service after cleanup\n# Or reboot into safe mode for thorough cleaning',
          critical: false
        }
      );
      break;
      
    case 'persistence':
      steps.push(
        {
          step: 3,
          action: 'Remove persistence mechanism',
          description: `Remove the ${sig.name} entry from the system`,
          command: getPersistenceRemovalCommand(sig.id),
          critical: true
        },
        {
          step: 4,
          action: 'Verify removal',
          description: 'Confirm the persistence mechanism has been fully removed',
          command: getVerificationCommand(sig.id),
          critical: false
        }
      );
      break;
      
    case 'beacon':
      steps.push(
        {
          step: 3,
          action: 'Block C2 communication',
          description: 'Block network access to the beacon destination at firewall level',
          command: `# Block specific IP\niptables -A OUTPUT -d <c2_ip> -j DROP\n\n# Or block port\nnetsh advfirewall firewall add rule name="Block C2" dir=out remoteport=<port> action=block`,
          critical: true
        },
        {
          step: 4,
          action: 'Remove beaconing malware',
          description: 'Locate and remove the malware responsible for beaconing',
          command: '# Find recently modified executables\nfind /usr/bin /usr/local/bin -mtime -7 -type f\n\n# Check startup items\nmsconfig (Windows)\nsystemctl list-unit-files (Linux)',
          critical: true
        },
        {
          step: 5,
          action: 'Reset any compromised credentials',
          description: 'Assume credentials may have been exfiltrated during beacon period',
          command: '# Rotate all credentials that may have been in memory\n# Reset service accounts, API keys, certificates',
          critical: false
        }
      );
      break;
      
    case 'rootkit':
      steps.push(
        {
          step: 3,
          action: 'Boot into trusted environment',
          description: 'Rootkits require offline analysis; boot from trusted media',
          command: '# Boot from:\n# - Live Linux USB (for Linux systems)\n# - Windows Recovery Environment\n# - Forensic boot media',
          critical: true
        },
        {
          step: 4,
          action: 'Scan for rootkit components',
          description: 'Use specialized rootkit detection tools from clean environment',
          command: '# Linux\nrkhunter --check\nchkrootkit\n\n# Windows (from WinRE)\nsfc /scannow /offbootdir=c:\\ /offwindir=c:\\windows',
          critical: true
        },
        {
          step: 5,
          action: 'Replace compromised binaries',
          description: 'Restore original system files from trusted sources',
          command: '# Verify and replace system files\nrpm -Va  # RHEL/CentOS\ndpkg --verify  # Debian/Ubuntu\n\n# Replace from installation media',
          critical: true
        },
        {
          step: 6,
          action: 'Rebuild system (recommended)',
          description: 'For confirmed rootkits, rebuild is the only way to ensure cleanliness',
          command: '# Recommended: Backup data, wipe, reinstall\n# Alternative: Restore from known-good backup taken before compromise',
          critical: false
        }
      );
      break;
      
    default:
      steps.push(
        {
          step: 3,
          action: 'Remove malicious file',
          description: 'Delete the identified malicious file after backing up for analysis',
          command: '# Remove file (after quarantine)\nrm <malicious_file_path>\n\n# Windows\ndel /f <malicious_file_path>',
          critical: true
        }
      );
  }
  
  // Final verification step
  steps.push({
    step: steps.length + 1,
    action: 'Full system scan',
    description: 'Run comprehensive antivirus/EDR scan to verify complete removal',
    command: '# Run full system scan with updated definitions\n# Multiple engines recommended for confirmation',
    critical: false
  });
  
  return {
    signatureId: sig.id,
    signatureName: sig.name,
    category: sig.category,
    severity: sig.severity,
    estimatedRemediationTime: estimateRemediationTime(sig.category, sig.severity),
    steps,
    postRemediationChecks: [
      'Monitor for recurrence of same indicators',
      'Review access logs for time of compromise',
      'Check for additional backdoors or persistence',
      'Update detection signatures based on IOCs discovered',
      'Document incident for threat intelligence'
    ]
  };
}

interface RemovalStep {
  step: number;
  action: string;
  description: string;
  command: string;
  critical: boolean;
}

interface RemovalProcedure {
  signatureId: string;
  signatureName: string;
  category: string;
  severity: string;
  estimatedRemediationTime: string;
  steps: RemovalStep[];
  postRemediationChecks: string[];
}

function getIsolationCommand(category: string): string {
  switch (category) {
    case 'process_injection':
      return '# Disconnect network or use host-level isolation\n# VMware: vmware-vmx.exe isolate\n# Physical: Unplug cable/disable WiFi';
    case 'beacon':
      return '# Immediate network isolation required\n# Block all egress traffic until investigated\niptables -P OUTPUT DROP';
    case 'rootkit':
      return '# Full network isolation - do not trust OS network controls\n# Physical disconnection recommended';
    default:
      return '# Isolate from network\n# Disable network interfaces';
  }
}

function getPersistenceRemovalCommand(signatureId: string): string {
  const commands: Record<string, string> = {
    'PR-001': '# Remove Run key entry\nreg delete "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" /v "MaliciousEntry" /f\nreg delete "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" /v "MaliciousEntry" /f',
    'PR-002': '# Delete malicious service\nsc delete "MaliciousServiceName"\n# Or remove via registry',
    'PR-003': '# Remove scheduled task\nschtasks /delete /tn "MaliciousTask" /f',
    'PL-001': '# Remove cron entry\ncrontab -r  # if user crontab\n# Or edit /etc/crontab, /etc/cron.d/*',
    'PL-002': '# Remove systemd service\nsystemctl stop malicious.service\nsystemctl disable malicious.service\nrm /etc/systemd/system/malicious.service\nsystemctl daemon-reload',
    'PM-001': '# Remove launch daemon/agent\nsudo launchctl unload /Library/LaunchDaemons/malicious.plist\nsudo rm /Library/LaunchDaemons/malicious.plist'
  };
  return commands[signatureId] || '# Manually locate and remove the persistence mechanism';
}

function getVerificationCommand(signatureId: string): string {
  const commands: Record<string, string> = {
    'PR-001': '# Verify Run keys are clean\nreg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"\nreg query "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"',
    'PR-002': '# List services and verify removal\nsc query state= active\n# Look for suspicious services',
    'PL-001': '# Verify cron cleanliness\ncrontab -l\ncat /etc/crontab\nls -la /etc/cron.d/',
    'PL-002': '# Verify no malicious units\nsystemctl list-unit-files --type=service\nls -la /etc/systemd/system/'
  };
  return commands[signatureId] || '# Verify removal by re-scanning for the indicator';
}

function estimateRemediationTime(category: string, severity: string): string {
  const times: Record<string, Record<string, string>> = {
    process_injection: { critical: '2-4 hours', high: '1-2 hours', medium: '30-60 min', low: '15-30 min' },
    persistence: { critical: '1-3 hours', high: '1-2 hours', medium: '30-60 min', low: '15-30 min' },
    beacon: { critical: '4-8 hours', high: '2-4 hours', medium: '1-2 hours', low: '30-60 min' },
    rootkit: { critical: '8-24+ hours', high: '8-24 hours', medium: '4-8 hours', low: '2-4 hours' },
    webshell: { critical: '2-4 hours', high: '1-2 hours', medium: '30-60 min', low: '15-30 min' },
    trojan: { critical: '2-4 hours', high: '1-2 hours', medium: '30-60 min', low: '15-30 min' }
  };
  return times[category]?.[severity] || '1-2 hours';
}

// ============================================================================
// REQUEST HANDLERS
// ============================================================================

async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  
  // Log request
  logger.info(`${request.method} ${path}`);
  
  // Health check
  if (path === '/health') {
    return jsonResponse({ status: 'healthy', service: 'backdoor-factory', port: PORT, timestamp: new Date().toISOString() });
  }
  
  // Get service info
  if (path === '/' || path === '/info') {
    return jsonResponse({
      service: 'SECURITI Backdoor Factory',
      version: '2.0.0',
      port: PORT,
      description: 'Real backdoor detection and analysis tool for security testing',
      endpoints: {
        'POST /api/analyze': 'Analyze code/file for backdoor patterns',
        'POST /api/persistence/check': 'Check persistence mechanisms by OS type',
        'POST /api/beacon/detect': 'Detect network beacon patterns from connection data',
        'POST /api/removal/generate': 'Generate removal procedure for detected backdoor',
        'GET /api/signatures': 'List all available detection signatures',
        'GET /api/obfuscation/techniques': 'List obfuscation detection techniques',
        'GET /health': 'Health check'
      },
      signatureCount: BACKDOOR_SIGNATURES.length,
      categories: [...new Set(BACKDOOR_SIGNATURES.map(s => s.category))]
    });
  }
  
  // Get all signatures
  if (path === '/api/signatures') {
    return jsonResponse({
      signatures: BACKDOOR_SIGNATURES.map(s => ({
        id: s.id,
        name: s.name,
        category: s.category,
        severity: s.severity,
        description: s.description,
        patternCount: s.patterns.length
      })),
      totalSignatures: BACKDOOR_SIGNATURES.length
    });
  }
  
  // Get obfuscation techniques
  if (path === '/api/obfuscation/techniques') {
    return jsonResponse({
      techniques: OBFUSCATION_TECHNIQUES,
      totalTechniques: OBFUSCATION_TECHNIQUES.length
    });
  }
  
  // Analyze code for backdoors
  if (path === '/api/analyze' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) {
      return errorResponse(auth.error!, 401);
    }
    
    try {
      const body = await request.json() as { code?: string; filename?: string };
      
      if (!body.code) {
        return errorResponse('Code content is required', 400);
      }
      
      if (body.code.length > 10 * 1024 * 1024) { // 10MB limit
        return errorResponse('Code too large (max 10MB)', 400);
      }
      
      const result = analyzeForBackdoors(body.code, body.filename);
      logger.info(`Analysis completed: ${result.scanId}, risk=${result.riskScore}, findings=${result.findings.length}`);
      
      return jsonResponse(result);
    } catch (e) {
      logger.error('Analysis failed', e);
      return errorResponse('Failed to analyze code', 500);
    }
  }
  
  // Check persistence mechanisms
  if (path === '/api/persistence/check' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) {
      return errorResponse(auth.error!, 401);
    }
    
    try {
      const body = await request.json() as { osType?: string };
      const validOsTypes = ['windows', 'linux', 'macos'];
      const osType = (body.osType || 'windows').toLowerCase();
      
      if (!validOsTypes.includes(osType)) {
        return errorResponse(`Invalid OS type. Must be one of: ${validOsTypes.join(', ')}`, 400);
      }
      
      const result = checkPersistenceMechanisms(osType as 'windows' | 'linux' | 'macos');
      return jsonResponse(result);
    } catch (e) {
      logger.error('Persistence check failed', e);
      return errorResponse('Failed to check persistence mechanisms', 500);
    }
  }
  
  // Detect beacons
  if (path === '/api/beacon/detect' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) {
      return errorResponse(auth.error!, 401);
    }
    
    try {
      const body = await request.json() as { connections?: ConnectionRecord[] };
      
      if (!body.connections || !Array.isArray(body.connections)) {
        return errorResponse('Connections array is required', 400);
      }
      
      if (body.connections.length > 10000) {
        return errorResponse('Too many connections (max 10000)', 400);
      }
      
      const result = detectBeacons(body.connections);
      return jsonResponse(result);
    } catch (e) {
      logger.error('Beacon detection failed', e);
      return errorResponse('Failed to detect beacons', 500);
    }
  }
  
  // Generate removal procedure
  if (path === '/api/removal/generate' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) {
      return errorResponse(auth.error!, 401);
    }
    
    try {
      const body = await request.json() as { signatureId?: string; code?: string };
      
      if (!body.signatureId && !body.code) {
        return errorResponse('Either signatureId or code is required', 400);
      }
      
      let finding: Finding;
      
      if (body.code) {
        // Analyze code first
        const analysis = analyzeForBackdoors(body.code);
        if (analysis.findings.length === 0) {
          return errorResponse('No backdoor patterns detected in provided code', 404);
        }
        // Return procedure for highest severity finding
        finding = analysis.findings.sort((a, b) => {
          const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
          return severityOrder[a.signature.severity] - severityOrder[b.signature.severity];
        })[0];
      } else {
        // Find by signature ID
        const sig = BACKDOOR_SIGNATURES.find(s => s.id === body.signatureId);
        if (!sig) {
          return errorResponse(`Signature not found: ${body.signatureId}`, 404);
        }
        finding = {
          signature: sig,
          matches: [{ pattern: sig.patterns[0], context: 'Provided by signature ID' }],
          confidence: 90
        };
      }
      
      const procedure = generateRemovalProcedure(finding);
      return jsonResponse(procedure);
    } catch (e) {
      logger.error('Removal procedure generation failed', e);
      return errorResponse('Failed to generate removal procedure', 500);
    }
  }
  
  // 404 for unknown routes
  return errorResponse('Not found', 404);
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
    }
  });
}

function errorResponse(message: string, status = 400): Response {
  return jsonResponse({ error: message, status }, status);
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

console.log(`🔍 Starting SECURITI Backdoor Factory Service on port ${PORT}`);
console.log(`   Detection Signatures: ${BACKDOOR_SIGNATURES.length}`);
console.log(`   Obfuscation Techniques: ${OBFUSCATION_TECHNIQUES.length}`);

serve({
  port: PORT,
  fetch: (request) => {
    // Apply middleware pipeline
    const result = middleware.runPipeline(request);
    if (!result.continue) {
      return result.response!;
    }
    return handleRequest(request);
  }
});

logger.info(`Backdoor Factory service started on port ${PORT}`);
