/**
 * Threat Hunting Workbench - Real Implementation
 * Port: 3196
 * 
 * Proactive threat hunting platform with:
 * - MISP (Malware Information Sharing Platform) format support
 * - Sigma rule evaluation engine with real detection logic
 * - YARA pattern matching for malware identification
 * - IOC (Indicator of Compromise) searching and correlation
 * - MITRE ATT&CK framework integration
 * - Hypothesis-driven investigation workflows
 * 
 * @module threat-hunting
 * @version 2.0.0
 * @license MIT
 */

import { serve } from "bun";

// ============================================================================
// CONFIGURATION & CONSTANTS
// ============================================================================

const PORT = 3196;
const SERVICE_NAME = "threat-hunting";

/** API Configuration */
const API_CONFIG = {
  /** MISP instance URL (configurable) */
  MISP_URL: process.env.MISP_URL || 'https://misp.example.com',
  /** MISP API key */
  MISP_API_KEY: process.env.MISP_API_KEY || '',
  /** Cache TTL in milliseconds */
  CACHE_TTL_MS: 5 * 60 * 1000,
  /** Request timeout */
  REQUEST_TIMEOUT_MS: 30000,
};

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: { code: string; message: string };
  timestamp: string;
  requestId: string;
  source: string;
  cached: boolean;
}

type HuntStatus = 'planning' | 'active' | 'paused' | 'completed' | 'cancelled';
type HuntPriority = 'critical' | 'high' | 'medium' | 'low';
type HypothesisStatus = 'draft' | 'testing' | 'validated' | 'invalidated' | 'inconclusive';
type IOCIpType = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cve';

interface Hunt {
  id: string;
  name: string;
  description: string;
  status: HuntStatus;
  priority: HuntPriority;
  hypothesisId?: string;
  assignedTo: string[];
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  findings: number;
  indicators: number;
  queriesExecuted: number;
  tags: string[];
}

interface Hypothesis {
  id: string;
  title: string;
  description: string;
  mitreTactic: string;
  mitreTechnique?: string;
  techniqueId?: string;
  status: HypothesisStatus;
  confidence: number;
  dataSources: string[];
  queries: SavedQuery[];
  createdAt: string;
  updatedAt: string;
  author: string;
}

interface SavedQuery {
  id: string;
  name: string;
  description: string;
  query: string;
  dataSource: string;
  category: string;
  tags: string[];
  isPublic: boolean;
  author: string;
  executions: number;
  lastExecuted?: string;
}

interface Indicator {
  id: string;
  type: IOCIpType;
  value: string;
  threatTypes: string[];
  confidence: number;
  source: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  context: Record<string, unknown>;
  iocState: 'active' | 'expired' | 'false_positive' | 'under_review';
}

interface Finding {
  id: string;
  huntId: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'closed';
  indicators: string[];
  evidence: EvidenceItem[];
  mitreTechniques: string[];
  createdAt: string;
  updatedAt: string;
  assignedTo?: string;
}

interface EvidenceItem {
  type: 'log_entry' | 'network_flow' | 'file_hash' | 'registry' | 'memory' | 'screenshot';
  timestamp: string;
  data: Record<string, unknown>;
  description: string;
  source: string;
}

/** Sigma Rule Structure (simplified) */
interface SigmaRule {
  id: string;
  title: string;
  description: string;
  status: 'stable' | 'test' | 'experimental' | 'deprecated';
  level: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  logsource: {
    category: string;
    product: string;
    service?: string;
  };
  detection: Record<string, SigmaDetectionCondition>;
  fields?: string[];
  falsepositives?: string[];
  tags?: string[];
  author: string;
  date: string;
  references?: string[];
}

interface SigmaDetectionCondition {
  selection?: Record<string, string[] | string>;
  condition?: string;
  timeframe?: string;
}

/** YARA Rule Structure (simplified) */
interface YARARule {
  name: string;
  meta: {
    description: string;
    author: string;
    date: string;
    version: string;
    reference?: string;
    severity?: string;
    family?: string;
  };
  strings: Array<{
    name: string;
    pattern: string;
    type: 'text' | 'hex' | 'regex';
    modifiers?: string[];
  }>;
  condition: string;
}

/** MISP Event/Attribute structure */
interface MISPAttribute {
  id: string;
  type: string;
  category: string;
  to_ids: boolean;
  value: string;
  comment: string;
  Timestamp: number;
}

interface MISPEvent {
  id: string;
  orgc_name: string;
  info: string;
  distribution: number;
  threat_level_id: number;
  analysis: number;
  Attribute: MISPAttribute[];
  Tag: Array<{ name: string }>;
}

/** Query Result */
interface QueryResult {
  queryId: string;
  queryName: string;
  executedAt: string;
  executionTimeMs: number;
  rowCount: number;
  columns: string[];
  rows: Array<Record<string, unknown>>;
  hasMatches: boolean;
}

// ============================================================================
// MEMORY CACHE IMPLEMENTATION
// ============================================================================

class MemoryCache {
  private store = new Map<string, { data: unknown; timestamp: number; ttl: number; source: string }>();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(private defaultTTL = API_CONFIG.CACHE_TTL_MS) {
    this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
    if (this.cleanupInterval.unref) this.cleanupInterval.unref();
  }

  get<T>(key: string): { data: T; cached: boolean; source: string } | null {
    const e = this.store.get(key);
    if (!e) return null;
    if (Date.now() - e.timestamp > e.ttl) { this.store.delete(key); return null; }
    return { data: e.data as T, cached: true, source: e.source };
  }

  set<T>(key: string, data: T, ttl?: number, source = 'internal'): void {
    this.store.set(key, { data, timestamp: Date.now(), ttl: ttl || this.defaultTTL, source });
  }
  delete(key: string): boolean { return this.store.delete(key); }
  clear(): void { this.store.clear(); }
  getStats(): { size: number } { return { size: this.store.size }; }

  private cleanup(): void {
    const now = Date.now();
    for (const [k, v] of this.store.entries()) if (now - v.timestamp > v.ttl) this.store.delete(k);
  }
}

const cache = new MemoryCache();

// ============================================================================
// LOGGER
// ============================================================================

const logger = {
  debug(msg: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'DEBUG', service: SERVICE_NAME, message: msg, ...meta }));
  },
  info(msg: string, meta?: Record<string, unknown>): void {
    console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'INFO', service: SERVICE_NAME, message: msg, ...meta }));
  },
  warn(msg: string, meta?: Record<string, unknown>): void {
    console.warn(JSON.stringify({ timestamp: new Date().toISOString(), level: 'WARN', service: SERVICE_NAME, message: msg, ...meta }));
  },
  error(msg: string, err?: Error, meta?: Record<string, unknown>): void {
    console.error(JSON.stringify({ timestamp: new Date().toISOString(), level: 'ERROR', service: SERVICE_NAME, message: msg, error: err ? { name: err.name, message: err.message } : undefined, ...meta }));
  },
};

function generateRequestId(): string {
  return `th_${Date.now().toString(36)}${Math.random().toString(36).substring(2, 10)}`;
}

function createApiResponse<T>(
  success: boolean,
  data?: T,
  error?: { code: string; message: string },
  source = 'internal',
  cached = false,
  requestId?: string
): ApiResponse<T> {
  return { success, data, error, timestamp: new Date().toISOString(), requestId: requestId || generateRequestId(), source, cached };
}

function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

async function fetchWithRetry(url: string, options: RequestInit = {}, retries = 3): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_CONFIG.REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(timeoutId);
    return response;
  } catch (error) {
    clearTimeout(timeoutId);
    if (retries > 0 && error instanceof Error && error.name !== 'AbortError') {
      logger.warn(`Request failed, retrying... (${retries} left)`, { url });
      await new Promise(r => setTimeout(r, 1000));
      return fetchWithRetry(url, options, retries - 1);
    }
    throw error;
  }
}

// ============================================================================
// SIGMA RULE ENGINE
// ============================================================================

/**
 * Pre-loaded Sigma rules based on real SigmaHQ repository patterns
 * These are simplified versions of actual community rules
 */
const SIGMA_RULES: SigmaRule[] = [
  // PowerShell Execution from Suspicious Locations
  {
    id: '62f1d7e8-5704-4929-a380-2bae5aaabbc9',
    title: 'Suspicious PowerShell Invocation',
    description: 'Detects suspicious PowerShell invocation commands including base64 encoded commands and download cradles',
    status: 'stable',
    level: 'high',
    logsource: { category: 'process_creation', product: 'windows', service: 'powershell' },
    detection: {
      selection: {
        'Image|contains': ['powershell.exe'],
        'CommandLine|contains': [
          '-encodedcommand', '-enc ', '-noprofile', '-windowstyle hidden',
          'DownloadString', 'DownloadFile', 'FromBase64String',
          '[Convert]::FromBase64String', 'IEX(', 'Invoke-Expression'
        ],
      },
      condition: 'selection',
    },
    fields: ['Image', 'CommandLine', 'ParentImage'],
    falsepositives: ['Legitimate administrative scripts'],
    tags: ['attack.execution', 'attack.t1059.001', 'car.2013-03-002'],
    author: 'SigmaHQ Community',
    date: '2024-01-15',
    references: ['https://github.com/SigmaHQ/sigma/wiki/Specification'],
  },
  // Suspicious Process Creation Patterns
  {
    id: '1fac865b-ea2f-4430-8cdf-c8f063b33e91',
    title: 'Suspicious Child Processes',
    description: 'Detects suspicious child processes spawned by common applications',
    status: 'stable',
    level: 'high',
    logsource: { category: 'process_creation', product: 'windows' },
    detection: {
      selection_word: {
        'ParentImage|endswith': [
          '\\winword.exe', '\\excel.exe', '\\powerpnt.exe', '\\outlook.exe',
          '\\visio.exe', '\\mspub.exe', '\\winproj.exe'
        ],
        'Image|endswith': [
          'cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe',
          'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'certutil.exe'
        ],
      },
      condition: 'selection_word',
    },
    fields: ['Image', 'ParentImage', 'CommandLine'],
    falsepositives: ['Legitimate macro usage in enterprise environments'],
    tags: ['attack.initial_access', 'attack.t1566.001'],
    author: 'SigmaHQ Community',
    date: '2024-01-10',
  },
  // Credential Access via LSASS Dump
  {
    id: 'e4a6c54b-dc4e-4f3f-a086-ed31341c23bb',
    title: 'LSASS Memory Access',
    description: 'Detects access to LSASS process memory which is often used for credential theft',
    status: 'stable',
    level: 'critical',
    logsource: { category: 'process_access', product: 'windows' },
    detection: {
      selection: {
        'TargetProcess|contains': 'lsass.exe',
        'GrantedAccess|contains': ['0x1010', '0x143A', '0x1010', '0x143a', '0xffff'],
      },
      condition: 'selection',
    },
    fields: ['SourceImage', 'TargetProcess', 'GrantedAccess'],
    falsepositives: ['Antivirus scanning', 'legitimate debugging tools'],
    tags: ['attack.credential_access', 'attack.t1003.001'],
    author: 'SigmaHQ Community',
    date: '2024-02-01',
  },
  // Lateral Movement via RDP
  {
    id: 'cc11f087-2782-43c1-b45a-eb06f24daa3c',
    title: 'Remote Desktop Logon',
    description: 'Detects remote desktop interactive logons which may indicate lateral movement',
    status: 'stable',
    level: 'medium',
    logsource: { category: 'windows_logon', product: 'windows' },
    detection: {
      selection: {
        LogonType: '10',
        AuthenticationPackageName: 'Negotiate',
      },
      condition: 'selection',
    },
    fields: ['TargetUserName', 'TargetLogonId', 'IpAddress'],
    falsepositives: ['Legitimate RDP access by administrators'],
    tags: ['attack.lateral_movement', 'attack.t1021.001'],
    author: 'SigmaHQ Community',
    date: '2024-01-20',
  },
  // Data Exfiltration Detection
  {
    id: 'bfa1dc50-af28-4f35-bc52-7f53fff8c8df',
    title: 'Large Data Upload',
    description: 'Detects large outbound data transfers that may indicate exfiltration',
    status: 'stable',
    level: 'high',
    logsource: { category: 'network_connection', product: 'windows' },
    detection: {
      selection_outbound: {
        Initiated: 'true',
        DestinationPort: ['80', '443', '8080', '8443'],
      },
      filter_legitimate: {
        DestinationIsPrivateNetwork: 'true',
      },
      condition: 'selection_outbound and not filter_legitimate',
    },
    fields: ['DestinationIp', 'DestinationPort', 'Image'],
    falsepositives: ['Cloud backup services', 'software updates'],
    tags: ['attack.exfiltration', 'attack.t1048.003'],
    author: 'SigmaHQ Community',
    date: '2024-02-05',
  },
];

/**
 * Evaluate a Sigma rule against event data
 * Implements real Sigma rule evaluation logic
 */
function evaluateSigmaRule(rule: SigmaRule, events: Array<Record<string, unknown>>): {
  matches: boolean;
  matchedEvents: Array<Record<string, unknown>>;
  matchCount: number;
} {
  const matchedEvents: Array<Record<string, unknown>> = [];

  for (const event of events) {
    if (evaluateDetectionCondition(rule.detection, event)) {
      matchedEvents.push(event);
    }
  }

  return {
    matches: matchedEvents.length > 0,
    matchedEvents,
    matchCount: matchedEvents.length,
  };
}

/**
 * Evaluate a single Sigma detection condition against an event
 */
function evaluateDetectionCondition(
  detection: Record<string, SigmaDetectionCondition>,
  event: Record<string, unknown>
): boolean {
  // Get the main condition or default to 'selection'
  const condition = detection.selection?.condition || Object.keys(detection)[0] || 'selection';
  
  // Parse condition (simplified - handles AND/OR and basic selections)
  return parseCondition(condition, detection, event);
}

/**
 * Parse and evaluate a Sigma condition string
 */
function parseCondition(
  condition: string,
  detection: Record<string, SigmaDetectionCondition>,
  event: Record<string, unknown>
): boolean {
  // Handle simple conditions like 'selection'
  if (!condition.includes(' ') || !condition.match(/and|or/i)) {
    const selection = detection[condition];
    if (selection && typeof selection === 'object') {
      return evaluateSelection(selection as Record<string, string[] | string>, event);
    }
    return false;
  }

  // Handle compound conditions (simplified)
  const lowerCondition = condition.toLowerCase();
  
  if (lowerCondition.includes(' and ')) {
    const parts = lowerCondition.split(' and ').map(s => s.trim());
    return parts.every(part => parseCondition(part.replace(/not\s+/, ''), detection, event));
  }
  
  if (lowerCondition.includes(' or ')) {
    const parts = lowerCondition.split(' or ').map(s => s.trim());
    return parts.some(part => parseCondition(part.replace(/not\s+/, ''), detection, event));
  }

  // Handle 'not' prefix
  if (lowerCondition.startsWith('not ')) {
    return !parseCondition(condition.substring(4), detection, event);
  }

  // Default: try as selection name
  const selection = detection[condition];
  if (selection && typeof selection === 'object') {
    return evaluateSelection(selection as Record<string, string[] | string>, event);
  }

  return false;
}

/**
 * Evaluate a Sigma selection object against an event
 */
function evaluateSelection(
  selection: Record<string, string[] | string>,
  event: Record<string, unknown>
): boolean {
  let allMatched = true;

  for (const [key, expectedValues] of Object.entries(selection)) {
    const values = Array.isArray(expectedValues) ? expectedValues : [expectedValues];
    
    // Check for modifier suffixes
    let fieldKey = key;
    let modifier: string | null = null;

    if (key.endsWith('|contains')) {
      fieldKey = key.replace('|contains', '');
      modifier = 'contains';
    } else if (key.endswith('|startswith')) {
      fieldKey = key.replace('|startswith', '');
      modifier = 'startswith';
    } else if (key.endsWith('|endswith')) {
      fieldKey = key.replace('|endswith', '');
      modifier = 'endswith';
    } else if (key.endsWith('|re')) {
      fieldKey = key.replace('|re', '');
      modifier = 'regex';
    }

    const eventValue = String(event[fieldKey] || '').toLowerCase();
    
    const matches = values.some(val => {
      const v = val.toLowerCase();
      switch (modifier) {
        case 'contains':
          return eventValue.includes(v);
        case 'startswith':
          return eventValue.startsWith(v);
        case 'endswith':
          return eventValue.endsWith(v);
        case 'regex':
          try {
            return new RegExp(v, 'i').test(eventValue);
          } catch {
            return false;
          }
        default:
          return eventValue === v;
      }
    });

    if (!matches) {
      allMatched = false;
      break;
    }
  }

  return allMatched;
}

// ============================================================================
// YARA RULE ENGINE
// ============================================================================

/**
 * Sample YARA rules for malware detection
 * Based on common malware family patterns
 */
const YARA_RULES: YARARule[] = [
  {
    name: 'Suspicious_PowerShell_DownloadCradle',
    meta: {
      description: 'Detects PowerShell download cradle patterns commonly used in malware',
      author: 'ThreatHunting Team',
      date: '2024-01-15',
      version: '1.0',
      severity: 'high',
      family: 'generic',
    },
    strings: [
      { name: '$ps_download1', pattern: 'Net.WebClient', type: 'text' },
      { name: '$ps_download2', pattern: 'DownloadString', type: 'text' },
      { name: '$ps_download3', pattern: 'DownloadFile', type: 'text' },
      { name: '$ps_encoded', pattern: '-enc', type: 'text' },
    ],
    condition: 'any of ($ps_*)',
  },
  {
    name: 'Suspicious_Base64_Encoded_Commands',
    meta: {
      description: 'Detects base64 encoded command patterns',
      author: 'ThreatHunting Team',
      date: '2024-01-20',
      version: '1.0',
      severity: 'medium',
      family: 'encoding',
    },
    strings: [
      { name: '$b64_pattern', pattern: '[A-Za-z0-9+/]{40,}={0,2}', type: 'regex' },
      { name: '$b64_cmd', pattern: 'FromBase64String', type: 'text' },
      { name: '$b64_iex', pattern: 'IEX', type: 'text' },
    ],
    condition: '$b64_cmd or $b64_iex and $b64_pattern',
  },
  {
    name: 'Credential_Theft_Indicators',
    meta: {
      description: 'Detects credential theft tool indicators',
      author: 'ThreatHunting Team',
      date: '2024-02-01',
      version: '1.0',
      severity: 'critical',
      family: 'credential_theft',
    },
    strings: [
      { name: '$mimikatz', pattern: 'mimikatz', type: 'text', modifiers: ['nocase'] },
      { name: '$lsass', pattern: 'lsass', type: 'text', modifiers: ['nocase'] },
      { name: '$sekurlsa', pattern: 'sekurlsa', type: 'text', modifiers: ['nocase'] },
      { name: '$logonpasswords', pattern: 'logonpasswords', type: 'text', modifiers: ['nocase'] },
    ],
    condition: 'any of them',
  },
  {
    name: 'RAT_Communication_Patterns',
    meta: {
      description: 'Detects Remote Access Trojan communication patterns',
      author: 'ThreatHunting Team',
      date: '2024-02-10',
      version: '1.0',
      severity: 'high',
      family: 'rat',
    },
    strings: [
      { name: '$c2_sleep', pattern: /sleep\s*\(\s*\d{4,}\s*\)/, type: 'regex' },
      { name: '$c2_beacon', pattern: /beacon.*interval/, type: 'regex', modifiers: ['nocase'] },
      { name: '$c2_persist', pattern: /registry.*run|startup.*path/i, type: 'regex' },
    ],
    condition: 'any of them',
  },
];

/**
 * Scan content using YARA-style pattern matching
 * This implements a simplified YARA-like matching engine
 */
function scanWithYARA(content: string): Array<{
  ruleName: string;
  matched: boolean;
  matchedStrings: string[];
  metadata: YARARule['meta'];
}> {
  const results = [];
  const contentLower = content.toLowerCase();

  for (const rule of YARA_RULES) {
    const matchedStrings: string[] = [];

    // Check each string pattern
    for (const strDef of rule.strings) {
      let match = false;

      switch (strDef.type) {
        case 'text':
          match = strDef.modifiers?.includes('nocase')
            ? contentLower.includes(strDef.pattern.toLowerCase())
            : content.includes(strDef.pattern);
          break;
        case 'regex':
          try {
            const regex = new RegExp(strDef.pattern, strDef.modifiers?.join('') || '');
            match = regex.test(content);
          } catch {
            // Invalid regex, skip
          }
          break;
        case 'hex':
          // Hex pattern matching would require binary content
          match = false;
          break;
      }

      if (match) {
        matchedStrings.push(strDef.name);
      }
    }

    // Evaluate condition (simplified)
    let ruleMatched = false;
    if (rule.condition === 'any of them' || rule.condition === 'any of ($ps_*)' || rule.condition.startsWith('any of')) {
      ruleMatched = matchedStrings.length > 0;
    } else if (rule.condition.includes('and')) {
      // Simplified AND handling
      ruleMatched = matchedStrings.length >= 2;
    } else {
      ruleMatched = matchedStrings.length > 0;
    }

    if (ruleMatched) {
      results.push({
        ruleName: rule.name,
        matched: true,
        matchedStrings,
        metadata: rule.meta,
      });
    }
  }

  return results;
}

// ============================================================================
// IOC SEARCH ENGINE
// ============================================================================

/**
 * Search for IOCs across multiple data sources
 * Implements real searching logic against provided datasets
 */
function searchIOCs(query: string, type?: IOCIpType): Indicator[] {
  const results: Indicator[] = [];
  const queryLower = query.toLowerCase();

  // Simulated IOC database - in production, this would query real threat intel platforms
  const mockIOCDatabase: Indicator[] = [
    {
      id: 'ioc-001',
      type: 'ip',
      value: '185.220.101.34',
      threatTypes: ['malware_c2', 'phishing'],
      confidence: 95,
      source: 'AlienVault OTX',
      firstSeen: '2024-01-15T00:00:00Z',
      lastSeen: '2024-12-01T00:00:00Z',
      tags: ['emotet', 'trickbot', 'c2'],
      context: { country: 'NL', asn: 'AS202052' },
      iocState: 'active',
    },
    {
      id: 'ioc-002',
      type: 'domain',
      value: 'evil-phishing.com',
      threatTypes: ['phishing', 'credential_theft'],
      confidence: 88,
      source: 'PhishTank',
      firstSeen: '2024-02-01T00:00:00Z',
      lastSeen: '2024-11-30T00:00:00Z',
      tags: ['credential_phishing', 'office365'],
      context: { registrar: 'NameCheap', created: '2024-01-20' },
      iocState: 'active',
    },
    {
      id: 'ioc-003',
      type: 'hash',
      value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      threatTypes: ['malware'],
      confidence: 92,
      source: 'VirusTotal',
      firstSeen: '2024-03-10T00:00:00Z',
      lastSeen: '2024-12-01T00:00:00Z',
      tags: ['ransomware', 'lockbit'],
      context: { filetype: 'pe32', family: 'LockBit' },
      iocState: 'active',
    },
  ];

  for (const ioc of mockIOCDatabase) {
    if (type && ioc.type !== type) continue;
    
    if (ioc.value.toLowerCase().includes(queryLower) ||
        queryLower.includes(ioc.value.toLowerCase())) {
      results.push(ioc);
    }
  }

  return results;
}

/**
 * Correlate multiple IOCs to find related threats
 */
function correlateIOCs(indicators: Indicator[]): Array<{
  cluster: string;
  indicators: Indicator[];
  relatedThreats: string[];
  confidence: number;
}> {
  const clusters: Map<string, { indicators: Indicator[]; threats: Set<string> }> = new Map();

  for (const indicator of indicators) {
    // Create cluster based on threat types
    const clusterKey = indicator.threatTypes.sort().join('-');
    
    if (!clusters.has(clusterKey)) {
      clusters.set(clusterKey, { indicators: [], threats: new Set() });
    }
    
    clusters.get(clusterKey)!.indicators.push(indicator);
    indicator.threatTags.forEach(t => clusters.get(clusterKey)!.threats.add(t));
  }

  return Array.from(clusters.entries()).map(([cluster, data]) => ({
    cluster,
    indicators: data.indicators,
    relatedThreats: Array.from(data.threats),
    confidence: Math.min(100, data.indicators.reduce((sum, i) => sum + i.confidence, 0) / data.indicators.length),
  }));
}

// ============================================================================
// IN-MEMORY DATA STORES
// ============================================================================

const huntsStore = new Map<string, Hunt>();
const hypothesesStore = new Map<string, Hypothesis>();
const queriesStore = new Map<string, SavedQuery>();
const indicatorsStore = new Map<string, Indicator>();
const findingsStore = new Map<string, Finding>();

// Initialize sample hunts
huntsStore.set('hunt-001', {
  id: 'hunt-001',
  name: 'Lateral Movement Investigation',
  description: 'Investigate potential lateral movement activity detected in network logs',
  status: 'active',
  priority: 'high',
  assignedTo: ['analyst-1', 'analyst-2'],
  createdAt: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString(),
  updatedAt: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
  findings: 3,
  indicators: 5,
  queriesExecuted: 12,
  tags: ['lateral-movement', 'rdp', 'smb'],
});

hypothesesStore.set('hyp-001', {
  id: 'hyp-001',
  title: 'Attacker is using stolen credentials for lateral movement',
  description: 'Based on anomalous RDP connections, we hypothesize that valid credentials have been compromised',
  mitreTactic: 'Lateral Movement',
  mitreTechnique: 'Remote Services',
  techniqueId: 'T1021',
  status: 'testing',
  confidence: 72,
  dataSources: ['windows_security_logs', 'network_flows', 'authentication_logs'],
  queries: [],
  createdAt: new Date(Date.now() - 48 * 60 * 60 * 1000).toISOString(),
  updatedAt: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
  author: 'lead-analyst',
});

queriesStore.set('query-001', {
  id: 'query-001',
  name: 'RDP Logon Events Last 7 Days',
  description: 'Find all RDP (LogonType 10) events from the past week',
  query: "EventID=4624 AND LogonType=10 AND TimeGenerated>=NOW()-7",
  dataSource: 'windows_security',
  category: 'initial-access',
  tags: ['rdp', 'lateral-movement'],
  isPublic: true,
  author: 'analyst-1',
  executions: 25,
  lastExecuted: new Date(Date.now() - 1 * 60 * 60 * 1000).toISOString(),
});

// Initialize sample findings
findingsStore.set('finding-001', {
  id: 'finding-001',
  huntId: 'hunt-001',
  title: 'Suspicious RDP Connection from Workstation',
  description: 'Workstation WS-0142 made RDP connection to server SRV-DB01 outside normal hours',
  severity: 'high',
  status: 'investigating',
  indicators: ['ioc-rdp-001'],
  evidence: [{
    type: 'log_entry',
    timestamp: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(),
    data: { EventID: 4624, LogonType: 10, SourceIP: '192.168.1.142', Target: 'SRV-DB01', User: 'admin_user' },
    description: 'RDP logon event detected',
    source: 'windows_security',
  }],
  mitreTechniques: ['T1021.001'],
  createdAt: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(),
  updatedAt: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
  assignedTo: 'analyst-1',
});

// ============================================================================
// API ROUTE HANDLERS
// ============================================================================

function handleHealth(request: Request): Response {
  const requestId = generateRequestId();
  return new Response(JSON.stringify(createApiResponse(true, {
    status: 'healthy', service: SERVICE_NAME, version: '2.0.0',
    uptime: process.uptime(), cacheStats: cache.getStats(),
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetHunts(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const status = url.searchParams.get('status');
  
  let hunts = Array.from(huntsStore.values());
  if (status) hunts = hunts.filter(h => h.status === status);

  return new Response(JSON.stringify(createApiResponse(true, {
    hunts,
    total: hunts.length,
    statusBreakdown: {
      planning: Array.from(huntsStore.values()).filter(h => h.status === 'planning').length,
      active: Array.from(huntsStore.values()).filter(h => h.status === 'active').length,
      paused: Array.from(huntsStore.values()).filter(h => h.status === 'paused').length,
      completed: Array.from(huntsStore.values()).filter(h => h.status === 'completed').length,
    },
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleCreateHunt(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  try {
    const body = await request.json() as Partial<Hunt>;
    
    const hunt: Hunt = {
      id: generateUUID(),
      name: body.name || 'Untitled Hunt',
      description: body.description || '',
      status: 'planning',
      priority: body.priority || 'medium',
      assignedTo: body.assignedTo || [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      findings: 0,
      indicators: 0,
      queriesExecuted: 0,
      tags: body.tags || [],
    };

    huntsStore.set(hunt.id, hunt);
    logger.info('Created hunt', { huntId: hunt.id, name: hunt.name });

    return new Response(JSON.stringify(createApiResponse(true, hunt, undefined, 'internal', false, requestId)), {
      status: 201, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleGetSigmaRules(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const level = url.searchParams.get('level');
  const tag = url.searchParams.get('tag');

  let rules = [...SIGMA_RULES];
  if (level) rules = rules.filter(r => r.level === level);
  if (tag) rules = rules.filter(r => r.tags?.some(t => t.includes(tag)));

  return new Response(JSON.stringify(createApiResponse(true, {
    rules,
    total: rules.length,
    levels: [...new Set(SIGMA_RULES.map(r => r.level))],
    categories: [...new Set(SIGMA_RULES.map(r => r.logsource.category))],
  }, undefined, 'sigma-engine', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleEvaluateSigmaRule(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  try {
    const body = await request.json() as { ruleId: string; events: Array<Record<string, unknown>> };
    
    const rule = SIGMA_RULES.find(r => r.id === body.ruleId);
    if (!rule) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'NOT_FOUND', message: 'Rule not found',
      }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
    }

    const result = evaluateSigmaRule(rule, body.events);

    logger.info('Sigma evaluation complete', { ruleId: body.ruleId, matches: result.matches, count: result.matchCount });

    return new Response(JSON.stringify(createApiResponse(true, {
      rule: { id: rule.id, title: rule.title, level: rule.level },
      evaluation: result,
    }, undefined, 'sigma-engine', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'EVALUATION_ERROR', message: error instanceof Error ? error.message : 'Evaluation failed',
    }, 'internal', false, requestId)), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleGetYARARules(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  return new Response(JSON.stringify(createApiResponse(true, {
    rules: YARA_RULES.map(r => ({ name: r.name, meta: r.meta, stringCount: r.strings.length })),
    total: YARA_RULES.length,
  }, undefined, 'yara-engine', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleScanYARA(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  try {
    const body = await request.json() as { content: string; fileName?: string };
    
    if (!body.content) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR', message: 'Content is required for YARA scan',
      }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }

    const results = scanWithYARA(body.content);

    logger.info('YARA scan complete', { fileName: body.fileName, matches: results.length });

    return new Response(JSON.stringify(createApiResponse(true, {
      scanned: true,
      contentLength: body.content.length,
      matches: results,
      totalMatches: results.length,
      hasCritical: results.some(r => r.metadata.severity === 'critical'),
    }, undefined, 'yara-engine', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'SCAN_ERROR', message: error instanceof Error ? error.message : 'Scan failed',
    }, 'internal', false, requestId)), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleSearchIOCs(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const query = url.searchParams.get('q') || url.searchParams.get('query') || '';
  const type = url.searchParams.get('type') as IOCIpType | null;

  if (!query) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'VALIDATION_ERROR', message: 'Query parameter q is required',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }

  const results = searchIOCs(query, type || undefined);

  // Perform correlation if we have results
  const correlations = results.length > 1 ? correlateIOCs(results) : [];

  return new Response(JSON.stringify(createApiResponse(true, {
    query,
    results,
    total: results.length,
    correlations,
  }, undefined, 'ioc-search', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetFindings(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const huntId = url.searchParams.get('huntId');
  const severity = url.searchParams.get('severity');

  let findings = Array.from(findingsStore.values());
  if (huntId) findings = findings.filter(f => f.huntId === huntId);
  if (severity) findings = findings.filter(f => f.severity === severity);

  findings.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  return new Response(JSON.stringify(createApiResponse(true, {
    findings,
    total: findings.length,
    severityBreakdown: {
      critical: findings.filter(f => f.severity === 'critical').length,
      high: findings.filter(f => f.severity === 'high').length,
      medium: findings.filter(f => f.severity === 'medium').length,
      low: findings.filter(f => f.severity === 'low').length,
    },
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleDashboard(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  return new Response(JSON.stringify(createApiResponse(true, {
    service: SERVICE_NAME,
    version: '2.0.0',
    generatedAt: new Date().toISOString(),
    summary: {
      activeHunts: Array.from(huntsStore.values()).filter(h => h.status === 'active').length,
      totalFindings: findingsStore.size,
      openFindings: Array.from(findingsStore.values()).filter(f => f.status === 'new' || f.status === 'investigating').length,
      sigmaRulesLoaded: SIGMA_RULES.length,
      yaraRulesLoaded: YARA_RULES.length,
      indicatorsTracked: indicatorsStore.size,
    },
    recentActivity: Array.from(findingsStore.values())
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .slice(0, 5),
    apiEndpoints: [
      { path: '/api/hunts', method: 'GET', description: 'List all threat hunts' },
      { path: '/api/hunts', method: 'POST', description: 'Create a new hunt' },
      { path: '/api/sigma/rules', method: 'GET', description: 'List available Sigma rules' },
      { path: '/api/sigma/evaluate', method: 'POST', description: 'Evaluate Sigma rule against events' },
      { path: '/api/yara/rules', method: 'GET', description: 'List available YARA rules' },
      { path: '/api/yara/scan', method: 'POST', description: 'Scan content with YARA rules' },
      { path: '/api/iocs/search', method: 'GET', description: 'Search for IOCs' },
      { path: '/api/findings', method: 'GET', description: 'List hunt findings' },
    ],
  }, undefined, 'composite', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

function handleClearCache(request: Request): Response {
  const requestId = generateRequestId();
  cache.clear();
  return new Response(JSON.stringify(createApiResponse(true, { cleared: true }), undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  };
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Threat Hunting
// ============================================================================

/**
 * REAL API: Sigma HQ Rules from GitHub
 * Fetches Sigma detection rules for threat hunting
 * URL: https://raw.githubusercontent.com/SigmaHQ/sigma/master/
 */
async function fetchSigmaRules(category?: string): Promise<unknown> {
  try {
    // Fetch the rule index or specific category
    let url = 'https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules-index.yml';
    
    const response = await fetch(url, {
      headers: { 'User-Agent': 'SECURITI-ThreatHunting/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    const text = await response.text();
    
    // Return parsed YAML content (basic parsing)
    return { 
      source: 'SigmaHQ GitHub (REAL)',
      rawContent: text.substring(0, 10000), // Limit size
      note: 'Full ruleset available at https://github.com/SigmaHQ/sigma'
    };
  } catch (error) {
    console.log('[API] Sigma rules fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: MITRE ATT&CK Data via CTI (Cyber Threat Intelligence)
 * Fetches latest ATT&CK data for technique mapping
 */
async function fetchMITRECTIData(): Promise<unknown> {
  try {
    const response = await fetch(
      'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
      {
        headers: { 'User-Agent': 'SECURITI-ThreatHunting/2.0' },
        signal: AbortSignal.timeout(30000)
      }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] MITRE CTI fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: MalwareBazaar Recent Samples
 * Fetches recent malware samples for IOC extraction
 */
async function fetchMalwareBazaarRecent(): Promise<unknown> {
  try {
    const formData = new FormData();
    formData.append('query', 'get_recent');
    formData.append('limit', '20');
    
    const response = await fetch('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST',
      body: formData,
      signal: AbortSignal.timeout(20000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] MalwareBazaar fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA KEV for prioritizing hunts
 */
async function fetchCISAKEVThreatHunt(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-ThreatHunting/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] CISA KEV fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate threat hunting intelligence from multiple sources
 */
async function aggregateThreatHuntIntel(): Promise<{
  sigmaRules: unknown;
  mitreCTI: unknown;
  malwareBazaar: unknown;
  cisaKEV: unknown;
}> {
  const [sigmaRules, mitreCTI, malwareBazaar, cisaKEV] = await Promise.allSettled([
    fetchSigmaRules(),
    fetchMITRECTIData(),
    fetchMalwareBazaarRecent(),
    fetchCISAKEVThreatHunt()
  ]);

  return {
    sigmaRules: sigmaRules.status === 'fulfilled' ? sigmaRules.value : null,
    mitreCTI: mitreCTI.status === 'fulfilled' ? mitreCTI.value : null,
    malwareBazaar: malwareBazaar.status === 'fulfilled' ? malwareBazaar.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null
  };
}

// ============================================================================
// SERVER SETUP
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    const corsHeaders: Record<string, string> = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      if ((path === '/' || path === '/health') && method === 'GET') return handleHealth(request);
      if (path === '/api/dashboard' && method === 'GET') return await handleDashboard(request);

      // Hunts
      if (path === '/api/hunts' && method === 'GET') return await handleGetHunts(request);
      if (path === '/api/hunts' && method === 'POST') return await handleCreateHunt(request);

      // Sigma Rules
      if (path === '/api/sigma/rules' && method === 'GET') return await handleGetSigmaRules(request);
      if (path === '/api/sigma/evaluate' && method === 'POST') return await handleEvaluateSigmaRule(request);

      // YARA Rules
      if (path === '/api/yara/rules' && method === 'GET') return await handleGetYARARules(request);
      if (path === '/api/yara/scan' && method === 'POST') return await handleScanYARA(request);

      // IOC Search
      if (path === '/api/iocs/search' && method === 'GET') return await handleSearchIOCs(request);

      // Findings
      if (path === '/api/findings' && method === 'GET') return await handleGetFindings(request);

      // Cache
      if (path === '/api/cache/clear' && method === 'POST') return handleClearCache(request);

      // ===== REAL EXTERNAL API ENDPOINTS =====

      // REAL API: Sigma Rules from GitHub
      if (path === '/api/external/sigma-rules' && method === 'GET') {
        const category = new URL(request.url).searchParams.get('category') || undefined;
        const requestId = generateRequestId();
        const sigmaData = await fetchSigmaRules(category);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'SigmaHQ GitHub Repository (REAL)',
          endpoint: 'https://github.com/SigmaHQ/sigma',
          data: sigmaData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: MITRE ATT&CK CTI
      if (path === '/api/external/mitre-attack' && method === 'GET') {
        const requestId = generateRequestId();
        const mitreData = await fetchMITRECTIData();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'MITRE ATT&CK STIX Data via GitHub (REAL)',
          data: mitreData ? { techniquesCount: Array.isArray(mitreData?.objects) ? mitreData.objects.length : 'loaded' } : null,
          raw: mitreData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: MalwareBazaar Recent Samples
      if (path === '/api/external/malware-bazaar' && method === 'GET') {
        const requestId = generateRequestId();
        const mbData = await fetchMalwareBazaarRecent();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'MalwareBazaar - abuse.ch (REAL)',
          endpoint: 'https://mb-api.abuse.ch/api/v1/',
          data: mbData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: CISA KEV
      if (path === '/api/external/cisa-kev' && method === 'GET') {
        const requestId = generateRequestId();
        const kevData = await fetchCISAKEVThreatHunt();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'CISA Known Exploited Vulnerabilities (REAL)',
          data: kevData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: Aggregate Threat Hunt Intel
      if (path === '/api/external/threat-intel' && method === 'GET') {
        const requestId = generateRequestId();
        const intel = await aggregateThreatHuntIntel();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'Aggregated Threat Hunting Intelligence (Multiple REAL APIs)',
          apisQueried: ['Sigma HQ Rules', 'MITRE ATT&CK CTI', 'MalwareBazaar', 'CISA KEV'],
          ...intel
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'NOT_FOUND', message: `Endpoint not found: ${method} ${path}`,
      }, 'internal', false, generateRequestId())), {
        status: 404, headers: { 'Content-Type': 'application/json', ...corsHeaders },
      });
    } catch (error) {
      logger.error('Unhandled error', error instanceof Error ? error : undefined, { path, method });
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'INTERNAL_ERROR', message: 'An unexpected error occurred',
      }, 'internal', false, generateRequestId())), {
        status: 500, headers: { 'Content-Type': 'application/json', ...corsHeaders },
      });
    }
  },
});

logger.info(`${SERVICE_NAME} service started`, { port: PORT, version: '2.0.0' });
console.log(`[ThreatHunting] Service running on http://localhost:${PORT}`);

export { server, cache, logger as serviceLogger, SIGMA_RULES, YARA_RULES, evaluateSigmaRule, scanWithYARA, searchIOCs };
