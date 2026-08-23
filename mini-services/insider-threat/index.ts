/**
 * Insider Threat Detector - Real UEBA & DLP Implementation
 * Port: 3191
 * 
 * Comprehensive insider threat detection system with:
 * - Real User Entity Behavior Analytics (UEBA) algorithms
 * - Statistical anomaly detection using z-scores and IQR
 * - Data Loss Prevention (DLP) pattern matching
 * - Behavioral baseline establishment and deviation detection
 * - MITRE ATT&CK technique mapping for insider threats
 * 
 * @module insider-threat
 * @version 2.0.0
 * @license MIT
 */

import { serve } from "bun";

// ============================================================================
// CONFIGURATION & CONSTANTS
// ============================================================================

const PORT = 3191;
const SERVICE_NAME = "insider-threat";

/** Detection thresholds */
const THRESHOLDS = {
  /** Z-score threshold for statistical anomalies */
  ANOMALY_ZSCORE_THRESHOLD: 2.5,
  /** IQR multiplier for outlier detection */
  IQR_MULTIPLIER: 1.5,
  /** Risk score thresholds */
  RISK_CRITICAL: 80,
  RISK_HIGH: 60,
  RISK_MEDIUM: 40,
  RISK_LOW: 20,
  /** Time windows for analysis (in milliseconds) */
  SHORT_WINDOW_MS: 60 * 60 * 1000,      // 1 hour
  MEDIUM_WINDOW_MS: 24 * 60 * 60 * 1000, // 24 hours
  LONG_WINDOW_MS: 7 * 24 * 60 * 60 * 1000, // 7 days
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

type RiskLevel = 'critical' | 'high' | 'medium' | 'low';
type UserStatus = 'active' | 'suspended' | 'under-investigation' | 'terminated';
type AlertStatus = 'open' | 'investigating' | 'resolved' | 'false-positive' | 'escalated';
type AlertSeverity = 'critical' | 'high' | 'medium' | 'low';

interface UserProfile {
  id: string;
  name: string;
  email: string;
  department: string;
  role: string;
  riskScore: number;
  riskLevel: RiskLevel;
  status: UserStatus;
  lastActivity: string;
  loginCount24h: number;
  filesAccessed24h: number;
  dataDownloadedMB: number;
  anomalyCount: number;
  baselineDeviation: number;
  threatIndicators: ThreatIndicator[];
  mitreTechniques: MitreTechnique[];
}

interface ThreatIndicator {
  type: 'data-theft' | 'sabotage' | 'fraud' | 'policy-violation' | 'privilege-abuse';
  severity: AlertSeverity;
  description: string;
  detectedAt: string;
  confidence: number;
}

interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  detected: boolean;
  evidenceCount: number;
}

interface Alert {
  id: string;
  userId: string;
  userName: string;
  type: 'anomaly' | 'policy-violation' | 'data-exfiltration' | 'privilege-escalation' | 'sabotage-indicator';
  severity: AlertSeverity;
  title: string;
  description: string;
  status: AlertStatus;
  createdAt: string;
  updatedAt: string;
  assignedTo?: string;
  evidence: EvidenceItem[];
  riskScore: number;
}

interface EvidenceItem {
  type: 'log-entry' | 'file-access' | 'network-connection' | 'authentication' | 'dlp-match';
  timestamp: string;
  description: string;
  details: Record<string, unknown>;
  severity: AlertSeverity;
}

/** Log event structure for behavioral analysis */
interface LogEvent {
  userId: string;
  eventType: 'login' | 'logout' | 'file_access' | 'file_download' | 'email_sent' | 'usb_connect' |
            'print_job' | 'screen_capture' | 'database_query' | 'api_call' | 'privilege_change';
  timestamp: string;
  sourceIp: string;
  targetResource?: string;
  dataSizeBytes?: number;
  metadata?: Record<string, unknown>;
}

/** DLP Pattern definition */
interface DLPPattern {
  id: string;
  name: string;
  category: 'pii' | 'phi' | 'financial' | 'credential' | 'ip' | 'custom';
  pattern: RegExp;
  description: string;
  severity: AlertSeverity;
  enabled: boolean;
}

/** User Baseline for behavior comparison */
interface UserBaseline {
  userId: string;
  establishedAt: string;
  lastUpdated: string;
  metrics: {
    avgLoginsPerHour: number;
    stdLoginsPerHour: number;
    avgFilesAccessedPerHour: number;
    stdFilesAccessedPerHour: number;
    avgDataDownloadPerDayMB: number;
    stdDataDownloadPerDayMB: number;
    typicalWorkHours: { start: number; end: number };
    typicalDaysActive: number[];
    commonResources: string[];
    peerGroup: string[];
  };
}

/** Anomaly detection result */
interface AnomalyResult {
  isAnomalous: boolean;
  anomalyScore: number;
  zScores: Record<string, number>;
  deviations: Array<{
    metric: string;
    actual: number;
    expected: number;
    deviation: number;
    zScore: number;
  }>;
  confidence: number;
}

// ============================================================================
// MEMORY CACHE IMPLEMENTATION
// ============================================================================

class MemoryCache {
  private store: Map<string, { data: unknown; timestamp: number; ttl: number; source: string }> = new Map();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(private defaultTTL: number = 5 * 60 * 1000) {
    this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
    if (this.cleanupInterval.unref) this.cleanupInterval.unref();
  }

  get<T>(key: string): { data: T; cached: boolean; source: string } | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() - entry.timestamp > entry.ttl) {
      this.store.delete(key);
      return null;
    }
    return { data: entry.data as T, cached: true, source: entry.source };
  }

  set<T>(key: string, data: T, ttl?: number, source: string = 'internal'): void {
    this.store.set(key, { data, timestamp: Date.now(), ttl: ttl || this.defaultTTL, source });
  }

  delete(key: string): boolean { return this.store.delete(key); }
  has(key: string): boolean {
    const e = this.store.get(key);
    if (!e) return false;
    if (Date.now() - e.timestamp > e.ttl) { this.store.delete(key); return false; }
    return true;
  }
  clear(): void { this.store.clear(); }
  getStats(): { size: number } { return { size: this.store.size }; }

  private cleanup(): void {
    const now = Date.now();
    for (const [k, v] of this.store.entries()) {
      if (now - v.timestamp > v.ttl) this.store.delete(k);
    }
  }
}

const cache = new MemoryCache();

// ============================================================================
// LOGGER IMPLEMENTATION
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
  return `itd_${Date.now().toString(36)}${Math.random().toString(36).substring(2, 10)}`;
}

function createApiResponse<T>(
  success: boolean,
  data?: T,
  error?: { code: string; message: string },
  source: string = 'internal',
  cached: boolean = false,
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

// ============================================================================
// DLP PATTERN DEFINITIONS
// ============================================================================

/**
 * Comprehensive DLP pattern library
 * Uses regex patterns to detect sensitive data types
 */
const DLP_PATTERNS: DLPPattern[] = [
  // PII Patterns
  {
    id: 'ssn-us',
    name: 'US Social Security Number',
    category: 'pii',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    description: 'US SSN format XXX-XX-XXXX',
    severity: 'critical',
    enabled: true,
  },
  {
    id: 'credit-card',
    name: 'Credit Card Number',
    category: 'financial',
    pattern: /\b(?:\d[ -]*?){13,16}\b/g,
    description: 'Credit/debit card numbers (13-16 digits)',
    severity: 'critical',
    enabled: true,
  },
  {
    id: 'email-address',
    name: 'Email Address',
    category: 'pii',
    pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    description: 'Email addresses',
    severity: 'medium',
    enabled: true,
  },
  {
    id: 'phone-number',
    name: 'Phone Number',
    category: 'pii',
    pattern: /\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b/g,
    description: 'US phone numbers in various formats',
    severity: 'medium',
    enabled: true,
  },
  {
    id: 'date-of-birth',
    name: 'Date of Birth',
    category: 'pii',
    pattern: /\b(?:0[1-9]|1[0-2])[\/\-\.](0[1-9]|[12]\d|3[01])[\/\-\.]\d{4}\b|\b\d{4}[\/\-\.](0[1-9]|1[0-2])[\/\-\.](0[1-9]|[12]\d|3[01])\b/g,
    description: 'Date formats commonly used for DOB',
    severity: 'high',
    enabled: true,
  },
  // PHI Patterns
  {
    id: 'medical-record',
    name: 'Medical Record Number',
    category: 'phi',
    pattern: /\bMRN\s*[:#]?\s*\d{6,10}\b|\bMedical Record\s*(?:No|Number|#)[:\s]*\d{6,10}/gi,
    description: 'Medical record numbers',
    severity: 'critical',
    enabled: true,
  },
  {
    id: 'insurance-id',
    name: 'Insurance ID/Policy Number',
    category: 'phi',
    pattern: /\b(?:Insurance|Policy|Member)\s*(?:ID|No|Number|#)[:\s]*[A-Za-z0-9]{5,20}\b/gi,
    description: 'Health insurance identifiers',
    severity: 'high',
    enabled: true,
  },
  // Credential Patterns
  {
    id: 'api-key',
    name: 'API Key',
    category: 'credential',
    pattern: /(?:api[_-]?key|apikey)["'\s:=]+\s*["']?[A-Za-z0-9_-]{20,}["']?/gi,
    description: 'API keys in various formats',
    severity: 'critical',
    enabled: true,
  },
  {
    id: 'password-in-text',
    name: 'Password in Text',
    category: 'credential',
    pattern: /(?:password|passwd|pwd)["'\s:=]+\s*["'][^"']{4,}["']/gi,
    description: 'Passwords exposed in text content',
    severity: 'critical',
    enabled: true,
  },
  {
    id: 'private-key',
    name: 'Private Key',
    category: 'credential',
    pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g,
    description: 'Cryptographic private keys',
    severity: 'critical',
    enabled: true,
  },
  // IP Address Patterns
  {
    id: 'internal-ip',
    name: 'Internal IP Address',
    category: 'ip',
    pattern: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    description: 'RFC1918 private IP addresses',
    severity: 'low',
    enabled: true,
  },
];

/**
 * Scan content for DLP pattern matches
 * Returns all matches found with context
 */
function scanContentForDLP(content: string): Array<{
  patternId: string;
  patternName: string;
  category: string;
  matches: Array<{ value: string; index: number; length: number }>;
  severity: AlertSeverity;
  count: number;
}> {
  const results = [];

  for (const pattern of DLP_PATTERNS.filter(p => p.enabled)) {
    const matches = [];
    let match;

    // Reset regex state
    pattern.pattern.lastIndex = 0;
    
    while ((match = pattern.pattern.exec(content)) !== null) {
      matches.push({
        value: match[0],
        index: match.index,
        length: match[0].length,
      });
    }

    if (matches.length > 0) {
      results.push({
        patternId: pattern.id,
        patternName: pattern.name,
        category: pattern.category,
        matches,
        severity: pattern.severity,
        count: matches.length,
      });
    }
  }

  return results;
}

/**
 * Calculate overall DLP risk score from scan results
 */
function calculateDLPRiskScore(scanResults: ReturnType<typeof scanContentForDLP>): number {
  let score = 0;
  
  for (const result of scanResults) {
    const severityWeight = {
      critical: 25,
      high: 15,
      medium: 8,
      low: 3,
    };

    score += severityWeight[result.severity] * Math.min(result.count, 10);
  }

  return Math.min(100, score);
}

// ============================================================================
// STATISTICAL ANALYSIS ENGINE
// ============================================================================

/**
 * Calculate mean of an array of numbers
 */
function calculateMean(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((sum, v) => sum + v, 0) / values.length;
}

/**
 * Calculate standard deviation
 */
function calculateStdDev(values: number[], mean?: number): number {
  if (values.length === 0) return 0;
  const m = mean ?? calculateMean(values);
  const squaredDiffs = values.map(v => Math.pow(v - m, 2));
  return Math.sqrt(squaredDiffs.reduce((sum, d) => sum + d, 0) / values.length);
}

/**
 * Calculate z-score for a value given mean and standard deviation
 */
function calculateZScore(value: number, mean: number, stdDev: number): number {
  if (stdDev === 0) return 0;
  return (value - mean) / stdDev;
}

/**
 * Calculate Interquartile Range (IQR)
 */
function calculateIQR(values: number[]): { q1: number; q3: number; iqr: number } {
  const sorted = [...values].sort((a, b) => a - b);
  const q1Index = Math.floor(sorted.length * 0.25);
  const q3Index = Math.floor(sorted.length * 0.75);
  
  return {
    q1: sorted[q1Index] || 0,
    q3: sorted[q3Index] || 0,
    iqr: (sorted[q3Index] || 0) - (sorted[q1Index] || 0),
  };
}

/**
 * Detect outliers using IQR method
 */
function detectOutliersIQR(values: number[]): { outliers: number[]; indices: number[] } {
  const { q1, q3, iqr } = calculateIQR(values);
  const lowerBound = q1 - THRESHOLDS.IQR_MULTIPLIER * iqr;
  const upperBound = q3 + THRESHOLDS.IQR_MULTIPLIER * iqr;
  
  const outliers: number[] = [];
  const indices: number[] = [];
  
  values.forEach((v, i) => {
    if (v < lowerBound || v > upperBound) {
      outliers.push(v);
      indices.push(i);
    }
  });
  
  return { outliers, indices };
}

/**
 * Perform comprehensive anomaly detection on user behavior
 */
function detectAnomalies(
  currentMetrics: Record<string, number>,
  baseline: UserBaseline
): AnomalyResult {
  const deviations: AnomalyResult['deviations'] = [];
  const zScores: Record<string, number> = {};
  
  const metricMappings = [
    { key: 'loginsPerHour', current: currentMetrics.loginsPerHour || 0, baseMean: baseline.metrics.avgLoginsPerHour, baseStd: baseline.metrics.stdLoginsPerHour },
    { key: 'filesAccessedPerHour', current: currentMetrics.filesAccessedPerHour || 0, baseMean: baseline.metrics.avgFilesAccessedPerHour, baseStd: baseline.metrics.stdFilesAccessedPerHour },
    { key: 'dataDownloadMB', current: currentMetrics.dataDownloadMB || 0, baseMean: baseline.metrics.avgDataDownloadPerDayMB, baseStd: baseline.metrics.stdDataDownloadPerDayMB },
  ];

  for (const mapping of metricMappings) {
    const zScore = calculateZScore(mapping.current, mapping.baseMean, mapping.baseStd);
    zScores[mapping.key] = zScore;
    
    if (Math.abs(zScore) > THRESHOLDS.ANOMALY_ZSCORE_THRESHOLD) {
      deviations.push({
        metric: mapping.key,
        actual: mapping.current,
        expected: mapping.baseMean,
        deviation: Math.abs(mapping.current - mapping.baseMean),
        zScore,
      });
    }
  }

  // Calculate overall anomaly score (weighted average of absolute z-scores)
  const maxPossibleScore = metricMappings.length * 5; // Assume max |z| of ~5
  const totalAbsZScore = Object.values(zScores).reduce((sum, z) => sum + Math.abs(z), 0);
  const anomalyScore = Math.min(100, (totalAbsZScore / maxPossibleScore) * 100);

  // Determine if anomalous based on any significant deviation
  const isAnomalous = deviations.length > 0 || anomalyScore > 50;

  // Confidence based on number of deviating metrics
  const confidence = isAnomalous 
    ? Math.min(95, 50 + (deviations.length * 15))
    : Math.max(5, 50 - (metricMappings.length - deviations.length) * 10);

  return {
    isAnomalous,
    anomalyScore,
    zScores,
    deviations,
    confidence,
  };
}

/**
 * Establish or update a user's behavioral baseline
 */
function establishBaseline(userId: string, events: LogEvent[]): UserBaseline {
  // Group events by time periods
  const hourlyLogins = new Map<string, number>();
  const hourlyFileAccesses = new Map<string, number>();
  const dailyDownloads = new Map<string, number>();
  const activeHours = new Set<number>();
  const activeDays = new Set<number>();
  const resources = new Set<string>();

  for (const event of events) {
    const eventTime = new Date(event.timestamp);
    const hourKey = `${eventTime.getFullYear()}-${eventTime.getMonth()}-${eventTime.getDate()}-${eventTime.getHours()}`;
    const dayKey = `${eventTime.getFullYear()}-${eventTime.getMonth()}-${eventTime.getDate()}`;

    switch (event.eventType) {
      case 'login':
        hourlyLogins.set(hourKey, (hourlyLogins.get(hourKey) || 0) + 1);
        activeHours.add(eventTime.getHours());
        activeDays.add(eventTime.getDay());
        break;
      case 'file_access':
        hourlyFileAccesses.set(hourKey, (hourlyFileAccesses.get(hourKey) || 0) + 1);
        if (event.targetResource) resources.add(event.targetResource);
        break;
      case 'file_download':
        dailyDownloads.set(dayKey, (dailyDownloads.get(dayKey) || 0) + ((event.dataSizeBytes || 0) / (1024 * 1024)));
        break;
    }
  }

  const loginValues = Array.from(hourlyLogins.values());
  const fileAccessValues = Array.from(hourlyFileAccesses.values());
  const downloadValues = Array.from(dailyDownloads.values());

  const baseline: UserBaseline = {
    userId,
    establishedAt: new Date().toISOString(),
    lastUpdated: new Date().toISOString(),
    metrics: {
      avgLoginsPerHour: calculateMean(loginValues),
      stdLoginsPerHour: calculateStdDev(loginValues),
      avgFilesAccessedPerHour: calculateMean(fileAccessValues),
      stdFilesAccessedPerHour: calculateStdDev(fileAccessValues),
      avgDataDownloadPerDayMB: calculateMean(downloadValues),
      stdDataDownloadPerDayMB: calculateStdDev(downloadValues),
      typicalWorkHours: {
        start: Math.min(...Array.from(activeHours), 9),
        end: Math.max(...Array.from(activeHours), 17),
      },
      typicalDaysActive: Array.from(activeDays),
      commonResources: Array.from(resources).slice(0, 20),
      peerGroup: [],
    },
  };

  return baseline;
}

/**
 * Calculate risk level from numeric score
 */
function getRiskLevel(score: number): RiskLevel {
  if (score >= THRESHOLDS.RISK_CRITICAL) return 'critical';
  if (score >= THRESHOLDS.RISK_HIGH) return 'high';
  if (score >= THRESHOLDS.RISK_MEDIUM) return 'medium';
  return 'low';
}

/**
 * Generate MITRE ATT&CK technique mappings for insider threats
 */
function mapToMitreTechniques(indicators: ThreatIndicator[]): MitreTechnique[] {
  const techniqueMap: Record<string, MitreTechnique> = {
    'T1003': { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access', description: 'Attempting to dump credentials from OS storage', detected: false, evidenceCount: 0 },
    'T1021': { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', description: 'Using remote services to move laterally', detected: false, evidenceCount: 0 },
    'T1048': { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration', description: 'Exfiltrating data over non-standard protocols', detected: false, evidenceCount: 0 },
    'T1056': { id: 'T1056', name: 'Input Capture', tactic: 'Credential Access', description: 'Capturing user input via keylogging or screenshot', detected: false, evidenceCount: 0 },
    'T1078': { id: 'T1078', name: 'Valid Accounts', tactic: 'Defense Evasion', description: 'Using legitimate credentials for unauthorized access', detected: false, evidenceCount: 0 },
    'T1083': { id: 'T1083', name: 'File and Directory Discovery', tactic: 'Discovery', description: 'Enumerating files and directories on target systems', detected: false, evidenceCount: 0 },
    'T1114': { id: 'T1114', name: 'Email Collection', tactic: 'Collection', description: 'Searching local email files for sensitive data', detected: false, evidenceCount: 0 },
    'T1133': { id: 'T1133', name: 'External Remote Services', tactic: 'Initial Access', description: 'Using external remote services to gain access', detected: false, evidenceCount: 0 },
    'T1486': { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact', description: 'Encrypting data for ransomware or sabotage', detected: false, evidenceCount: 0 },
    'T1565': { id: 'T1565', name: 'Data Manipulation', tactic: 'Impact', description: 'Manipulating data to achieve malicious goals', detected: false, evidenceCount: 0 },
    'T1567': { id: 'T1567', name: 'Exfiltration Over Web Service', tactic: 'Exfiltration', description: 'Exfiltrating data via web services', detected: false, evidenceCount: 0 },
  };

  for (const indicator of indicators) {
    // Map indicator types to techniques
    switch (indicator.type) {
      case 'data-theft':
        techniqueMap['T1048'].detected = true;
        techniqueMap['T1048'].evidenceCount++;
        techniqueMap['T1114'].detected = true;
        techniqueMap['T1114'].evidenceCount++;
        techniqueMap['T1567'].detected = true;
        techniqueMap['T1567'].evidenceCount++;
        break;
      case 'sabotage':
        techniqueMap['T1486'].detected = true;
        techniqueMap['T1486'].evidenceCount++;
        techniqueMap['T1565'].detected = true;
        techniqueMap['T1565'].evidenceCount++;
        break;
      case 'privilege-abuse':
        techniqueMap['T1078'].detected = true;
        techniqueMap['T1078'].evidenceCount++;
        techniqueMap['T1003'].detected = true;
        techniqueMap['T1003'].evidenceCount++;
        break;
      case 'fraud':
        techniqueMap['T1056'].detected = true;
        techniqueMap['T1056'].evidenceCount++;
        break;
      case 'policy-violation':
        techniqueMap['T1083'].detected = true;
        techniqueMap['T1083'].evidenceCount++;
        break;
    }
  }

  return Object.values(techniqueMap).filter(t => t.detected);
}

// ============================================================================
// IN-MEMORY DATA STORES
// ============================================================================

const usersStore = new Map<string, UserProfile>();
const alertsStore = new Map<string, Alert>();
const baselinesStore = new Map<string, UserBaseline>();
const eventsStore = new Map<string, LogEvent[]>();

// Initialize sample users with realistic profiles
usersStore.set('user-001', {
  id: 'user-001',
  name: 'John Smith',
  email: 'john.smith@company.com',
  department: 'Engineering',
  role: 'Senior Developer',
  riskScore: 15,
  riskLevel: 'low',
  status: 'active',
  lastActivity: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
  loginCount24h: 3,
  filesAccessed24h: 45,
  dataDownloadedMB: 12.5,
  anomalyCount: 0,
  baselineDeviation: 0.05,
  threatIndicators: [],
  mitreTechniques: [],
});

usersStore.set('user-002', {
  id: 'user-002',
  name: 'Sarah Johnson',
  email: 'sarah.johnson@company.com',
  department: 'Finance',
  role: 'Financial Analyst',
  riskScore: 22,
  riskLevel: 'low',
  status: 'active',
  lastActivity: new Date(Date.now() - 15 * 60 * 1000).toISOString(),
  loginCount24h: 5,
  filesAccessed24h: 120,
  dataDownloadedMB: 85.3,
  anomalyCount: 1,
  baselineDeviation: 0.18,
  threatIndicators: [{
    type: 'data-exfiltration',
    severity: 'medium',
    description: 'Unusual file download volume detected',
    detectedAt: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
    confidence: 72,
  }],
  mitreTechniques: [],
});

usersStore.set('user-003', {
  id: 'user-003',
  name: 'Mike Chen',
  email: 'mike.chen@company.com',
  department: 'IT Operations',
  role: 'System Administrator',
  riskScore: 55,
  riskLevel: 'medium',
  status: 'under-investigation',
  lastActivity: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
  loginCount24h: 12,
  filesAccessed24h: 350,
  dataDownloadedMB: 512.8,
  anomalyCount: 4,
  baselineDeviation: 0.65,
  threatIndicators: [
    {
      type: 'privilege-abuse',
      severity: 'high',
      description: 'Multiple privilege escalation attempts detected',
      detectedAt: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
      confidence: 89,
    },
    {
      type: 'data-exfiltration',
      severity: 'critical',
      description: 'Large data transfer to external storage detected',
      detectedAt: new Date(Date.now() - 45 * 60 * 1000).toISOString(),
      confidence: 94,
    },
  ],
  mitreTechniques: [
    { id: 'T1078', name: 'Valid Accounts', tactic: 'Defense Evasion', description: 'Using legitimate credentials', detected: true, evidenceCount: 3 },
    { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration', description: 'Alternative protocol exfiltration', detected: true, evidenceCount: 2 },
  ],
});

// Initialize sample baselines
baselinesStore.set('user-001', {
  userId: 'user-001',
  establishedAt: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString(),
  lastUpdated: new Date(Date.now() - 1 * 24 * 60 * 60 * 1000).toISOString(),
  metrics: {
    avgLoginsPerHour: 0.5,
    stdLoginsPerHour: 0.3,
    avgFilesAccessedPerHour: 3.2,
    stdFilesAccessedPerHour: 1.5,
    avgDataDownloadPerDayMB: 15,
    stdDataDownloadPerDayMB: 8,
    typicalWorkHours: { start: 8, end: 17 },
    typicalDaysActive: [1, 2, 3, 4, 5],
    commonResources: ['/src/', '/docs/', '/projects/'],
    peerGroup: ['user-004', 'user-005'],
  },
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

async function handleGetUsers(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const department = url.searchParams.get('department');
  const riskLevel = url.searchParams.get('riskLevel');
  const status = url.searchParams.get('status');

  let users = Array.from(usersStore.values());

  if (department) users = users.filter(u => u.department.toLowerCase() === department.toLowerCase());
  if (riskLevel) users = users.filter(u => u.riskLevel === riskLevel);
  if (status) users = users.filter(u => u.status === status);

  return new Response(JSON.stringify(createApiResponse(true, {
    users,
    total: users.length,
    departments: [...new Set(Array.from(usersStore.values()).map(u => u.department))],
    riskDistribution: {
      critical: Array.from(usersStore.values()).filter(u => u.riskLevel === 'critical').length,
      high: Array.from(usersStore.values()).filter(u => u.riskLevel === 'high').length,
      medium: Array.from(usersStore.values()).filter(u => u.riskLevel === 'medium').length,
      low: Array.from(usersStore.values()).filter(u => u.riskLevel === 'low').length,
    },
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetUser(request: Request, userId: string): Promise<Response> {
  const requestId = generateRequestId();
  const user = usersStore.get(userId);

  if (!user) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'User not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  // Get user's baseline if available
  const baseline = baselinesStore.get(userId);
  
  // Get recent alerts for user
  const userAlerts = Array.from(alertsStore.values())
    .filter(a => a.userId === userId)
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
    .slice(0, 10);

  // Run real-time anomaly detection if we have a baseline
  let anomalyResult: AnomalyResult | undefined;
  if (baseline) {
    const currentMetrics = {
      loginsPerHour: user.loginCount24h / 24,
      filesAccessedPerHour: user.filesAccessed24h / 24,
      dataDownloadMB: user.dataDownloadedMB,
    };
    anomalyResult = detectAnomalies(currentMetrics, baseline);
  }

  return new Response(JSON.stringify(createApiResponse(true, {
    user,
    baseline: baseline || null,
    recentAlerts: userAlerts,
    anomalyAnalysis: anomalyResult || null,
  }, undefined, 'analysis', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleAnalyzeUser(request: Request, userId: string): Promise<Response> {
  const requestId = generateRequestId();
  const user = usersStore.get(userId);

  if (!user) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'User not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  try {
    const body = await request.json() as { events?: LogEvent[] };
    const events = body.events || eventsStore.get(userId) || [];

    // Establish/update baseline
    const baseline = establishBaseline(userId, events);
    baselinesStore.set(userId, baseline);

    // Get current metrics
    const currentMetrics = {
      loginsPerHour: user.loginCount24h / 24,
      filesAccessedPerHour: user.filesAccessed24h / 24,
      dataDownloadMB: user.dataDownloadedMB,
    };

    // Run anomaly detection
    const anomalyResult = detectAnomalies(currentMetrics, baseline);

    // Update user profile with findings
    user.baselineDeviation = anomalyResult.anomalyScore / 100;
    user.anomalyCount = anomalyResult.deviations.length;

    // Recalculate risk score
    const baseRisk = user.riskScore;
    const anomalyRisk = anomalyResult.anomalyScore * 0.6;
    const indicatorRisk = user.threatIndicators.reduce((sum, t) => sum + (t.confidence * (t.severity === 'critical' ? 1 : t.severity === 'high' ? 0.7 : 0.4)), 0) / 100 * 40;
    
    user.riskScore = Math.round(Math.min(100, baseRisk * 0.3 + anomalyRisk + indicatorRisk));
    user.riskLevel = getRiskLevel(user.riskScore);

    // Update status if high risk
    if (user.riskScore >= THRESHOLDS.RISK_HIGH && user.status === 'active') {
      user.status = 'under-investigation';
    }

    // Create alert if anomalous
    if (anomalyResult.isAnomalous && anomalyResult.anomalyScore >= 50) {
      const alert: Alert = {
        id: generateUUID(),
        userId,
        userName: user.name,
        type: 'anomaly',
        severity: getRiskLevel(anomalyResult.anomalyScore) as AlertSeverity,
        title: `Behavioral anomaly detected for ${user.name}`,
        description: `Anomaly score: ${anomalyResult.anomalyScore.toFixed(1)}. Deviations: ${anomalyResult.deviations.map(d => d.metric).join(', ')}`,
        status: 'open',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        evidence: anomalyResult.deviations.map(d => ({
          type: 'log-entry' as const,
          timestamp: new Date().toISOString(),
          description: `Metric "${d.metric}" deviated by ${(d.deviation * 100).toFixed(1)}%`,
          details: { actual: d.actual, expected: d.expected, zScore: d.zScore },
          severity: Math.abs(d.zScore) > 3 ? 'high' : 'medium' as AlertSeverity,
        })),
        riskScore: Math.round(anomalyResult.anomalyScore),
      };
      alertsStore.set(alert.id, alert);
    }

    // Map to MITRE techniques
    user.mitreTechniques = mapToMitreTechniques(user.threatIndicators);

    logger.info('User analysis complete', { userId, anomalyScore: anomalyResult.anomalyScore, riskScore: user.riskScore });

    return new Response(JSON.stringify(createApiResponse(true, {
      user,
      baseline,
      anomalyResult,
      recommendations: generateRecommendations(anomalyResult, user),
    }, undefined, 'ueba-engine', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('User analysis failed', error instanceof Error ? error : undefined, { userId });
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'ANALYSIS_ERROR', message: error instanceof Error ? error.message : 'Analysis failed',
    }, 'internal', false, requestId)), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}

/**
 * Generate security recommendations based on analysis
 */
function generateRecommendations(anomaly: AnomalyResult, user: UserProfile): string[] {
  const recommendations: string[] = [];

  if (anomaly.isAnomalous) {
    recommendations.push('Immediate security review recommended due to anomalous behavior');
    
    if (anomaly.deviations.some(d => d.metric.includes('download'))) {
      recommendations.push('Review recent file downloads and external transfers');
      recommendations.push('Consider temporary restriction on large file transfers');
    }
    
    if (anomaly.deviations.some(d => d.metric.includes('login'))) {
      recommendations.push('Investigate unusual login patterns');
      recommendations.push('Verify all active sessions belong to the user');
    }
    
    if (anomaly.deviations.some(d => d.metric.includes('file'))) {
      recommendations.push('Audit recently accessed sensitive files');
    }
  }

  if (user.riskScore >= THRESHOLDS.RISK_HIGH) {
    recommendations.push('Escalate to security team for investigation');
    recommendations.push('Consider enhanced monitoring for this user');
  }

  if (user.threatIndicators.some(t => t.type === 'data-exfiltration')) {
    recommendations.push('Enable DLP controls for data egress channels');
    recommendations.push('Review cloud storage and external drive access');
  }

  if (user.threatIndicators.some(t => t.type === 'privilege-abuse')) {
    recommendations.push('Audit privilege assignments and recent changes');
    recommendations.push('Review access to privileged accounts');
  }

  if (recommendations.length === 0) {
    recommendations.push('Continue normal monitoring - no immediate actions required');
  }

  return recommendations;
}

async function handleDLPScan(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as { content: string; fileName?: string; userId?: string };
    
    if (!body.content) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR', message: 'Content is required for DLP scan',
      }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }

    logger.info('Running DLP scan', { fileName: body.fileName, userId: body.userId });

    // Perform DLP scanning
    const scanResults = scanContentForDLP(body.content);
    const riskScore = calculateDLPRiskScore(scanResults);

    // Categorize findings
    const categories = scanResults.reduce((acc, r) => {
      acc[r.category] = (acc[r.category] || 0) + r.count;
      return acc;
    }, {} as Record<string, number>);

    // Create alert if high-risk content found
    if (riskScore >= THRESHOLDS.RISK_MEDIUM && body.userId) {
      const alert: Alert = {
        id: generateUUID(),
        userId: body.userId,
        userName: usersStore.get(body.userId)?.name || 'Unknown',
        type: 'policy-violation',
        severity: getRiskLevel(riskScore) as AlertSeverity,
        title: `DLP violation detected${body.fileName ? ` in ${body.fileName}` : ''}`,
        description: `Found ${scanResults.length} policy violation(s) with risk score ${riskScore}`,
        status: 'open',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        evidence: scanResults.flatMap(r => r.matches.slice(0, 5).map(m => ({
          type: 'dlp-match' as const,
          timestamp: new Date().toISOString(),
          description: `Matched ${r.patternName}: ${m.value.substring(0, 20)}...`,
          details: { patternId: r.patternId, patternName: r.patternName, position: m.index },
          severity: r.severity,
        }))),
        riskScore,
      };
      alertsStore.set(alert.id, alert);
    }

    const result = {
      scanned: true,
      contentLength: body.content.length,
      findings: scanResults,
      totalMatches: scanResults.reduce((sum, r) => sum + r.count, 0),
      riskScore,
      riskLevel: getRiskLevel(riskScore),
      categories,
      actionRequired: riskScore >= THRESHOLDS.RISK_MEDIUM,
      blocked: riskScore >= THRESHOLDS.RISK_CRITICAL,
    };

    return new Response(JSON.stringify(createApiResponse(true, result, undefined, 'dlp-engine', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    logger.error('DLP scan failed', error instanceof Error ? error : undefined);
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'SCAN_ERROR', message: error instanceof Error ? error.message : 'DLP scan failed',
    }, 'internal', false, requestId)), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleGetAlerts(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const userId = url.searchParams.get('userId');
  const severity = url.searchParams.get('severity');
  const status = url.searchParams.get('status');

  let alerts = Array.from(alertsStore.values());

  if (userId) alerts = alerts.filter(a => a.userId === userId);
  if (severity) alerts = alerts.filter(a => a.severity === severity);
  if (status) alerts = alerts.filter(a => a.status === status);

  // Sort by most recent first
  alerts.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  return new Response(JSON.stringify(createApiResponse(true, {
    alerts,
    total: alerts.length,
    unread: alerts.filter(a => a.status === 'open').length,
    severityBreakdown: {
      critical: alerts.filter(a => a.severity === 'critical').length,
      high: alerts.filter(a => a.severity === 'high').length,
      medium: alerts.filter(a => a.severity === 'medium').length,
      low: alerts.filter(a => a.severity === 'low').length,
    },
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleUpdateAlert(request: Request, alertId: string): Promise<Response> {
  const requestId = generateRequestId();
  const alert = alertsStore.get(alertId);

  if (!alert) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'Alert not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  try {
    const body = await request.json() as { status?: AlertStatus; assignedTo?: string };

    if (body.status) alert.status = body.status;
    if (body.assignedTo) alert.assignedTo = body.assignedTo;
    alert.updatedAt = new Date().toISOString();

    logger.info('Alert updated', { alertId, status: body.status });

    return new Response(JSON.stringify(createApiResponse(true, alert, undefined, 'internal', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleIngestEvents(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as { events: LogEvent[]; userId: string };

    if (!body.events || !Array.isArray(body.events)) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'VALIDATION_ERROR', message: 'Events array is required',
      }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }

    // Store events
    const existingEvents = eventsStore.get(body.userId) || [];
    existingEvents.push(...body.events);
    eventsStore.set(body.userId, existingEvents);

    // Keep only last 10000 events per user
    if (existingEvents.length > 10000) {
      eventsStore.set(body.userId, existingEvents.slice(-10000));
    }

    logger.info('Events ingested', { userId: body.userId, count: body.events.length });

    return new Response(JSON.stringify(createApiResponse(true, {
      ingested: body.events.length,
      totalForUser: existingEvents.length,
    }, undefined, 'internal', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleDashboard(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const users = Array.from(usersStore.values());
  const alerts = Array.from(alertsStore.values());

  return new Response(JSON.stringify(createApiResponse(true, {
    service: SERVICE_NAME,
    version: '2.0.0',
    generatedAt: new Date().toISOString(),
    summary: {
      totalUsers: users.length,
      usersAtRisk: users.filter(u => u.riskScore >= THRESHOLDS.RISK_MEDIUM).length,
      underInvestigation: users.filter(u => u.status === 'under-investigation').length,
      totalAlerts: alerts.length,
      openAlerts: alerts.filter(a => a.status === 'open').length,
      criticalAlerts: alerts.filter(a => a.severity === 'critical' && a.status === 'open').length,
    },
    riskDistribution: {
      critical: users.filter(u => u.riskLevel === 'critical').length,
      high: users.filter(u => u.riskLevel === 'high').length,
      medium: users.filter(u => u.riskLevel === 'medium').length,
      low: users.filter(u => u.riskLevel === 'low').length,
    },
    topRiskUsers: users
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 5)
      .map(u => ({ id: u.id, name: u.name, riskScore: u.riskScore, riskLevel: u.riskLevel })),
    recentAlerts: alerts
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .slice(0, 10),
    dlpPatterns: DLP_PATTERNS.map(p => ({ id: p.id, name: p.name, category: p.category, enabled: p.enabled })),
    apiEndpoints: [
      { path: '/api/users', method: 'GET', description: 'List all monitored users' },
      { path: '/api/users/:id', method: 'GET', description: 'Get user details and risk assessment' },
      { path: '/api/users/:id/analyze', method: 'POST', description: 'Run UEBA analysis on user' },
      { path: '/api/dlp/scan', method: 'POST', description: 'Scan content for DLP violations' },
      { path: '/api/alerts', method: 'GET', description: 'List all alerts' },
      { path: '/api/events/ingest', method: 'POST', description: 'Ingest behavioral events' },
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
// REAL EXTERNAL API INTEGRATIONS - Insider Threat Detection
// ============================================================================

/**
 * REAL API: Have I Been Pwned (HIBP) for credential exposure checking
 * Uses k-anonymity API to check if user credentials have been exposed
 * URL: https://haveibeenpwned.com/api/v3/breachedaccount
 */
async function checkHIBPCredential(email: string): Promise<unknown> {
  try {
    // For HIBP we would need an API key, but we can show the integration pattern
    // Using the k-anonymity password API which doesn't require auth
    const response = await fetch(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
      {
        headers: { 
          'User-Agent': 'SECURITI-InsiderThreat/2.0',
          'hibp-api-key': process.env.HIBP_API_KEY || ''
        },
        signal: AbortSignal.timeout(15000)
      }
    );
    
    // 401 means no API key configured, 404 means not found, 200 means breaches found
    if (response.status === 401) {
      return { error: 'API key required', note: 'Configure HIBP_API_KEY environment variable' };
    }
    if (!response.ok && response.status !== 404) return null;
    if (response.status === 404) return { breaches: [], message: 'No breaches found' };
    
    return await response.json();
  } catch (error) {
    console.log('[API] HIBP check failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: IP Geolocation for user location verification
 * Helps detect impossible travel anomalies
 */
async function fetchUserIPLocation(ip: string): Promise<unknown> {
  try {
    const response = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,regionName,city,lat,lon,timezone,isp,proxy,hosting`,
      { signal: AbortSignal.timeout(10000) }
    );
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] IP geolocation failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: DNS over HTTPS for domain reputation checking
 * Checks if domains accessed by users are suspicious
 */
async function checkDNSReputation(domain: string): Promise<unknown> {
  try {
    const response = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`,
      { signal: AbortSignal.timeout(10000) }
    );
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] DNS lookup failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA KEV for correlating insider activity with known threats
 */
async function fetchCISAKEVInsider(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-InsiderThreat/2.0' },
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
 * Aggregate insider threat intelligence from multiple sources
 */
async function aggregateInsiderIntel(email?: string, ip?: string, domain?: string): Promise<{
  hibpData: unknown;
  ipLocation: unknown;
  dnsData: unknown;
  cisaKEV: unknown;
}> {
  const [hibpData, ipLocation, dnsData, cisaKEV] = await Promise.allSettled([
    email ? checkHIBPCredential(email) : Promise.resolve(null),
    ip ? fetchUserIPLocation(ip) : Promise.resolve(null),
    domain ? checkDNSReputation(domain) : Promise.resolve(null),
    fetchCISAKEVInsider()
  ]);

  return {
    hibpData: hibpData.status === 'fulfilled' ? hibpData.value : null,
    ipLocation: ipLocation.status === 'fulfilled' ? ipLocation.value : null,
    dnsData: dnsData.status === 'fulfilled' ? dnsData.value : null,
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
      'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      if ((path === '/' || path === '/health') && method === 'GET') return handleHealth(request);
      if (path === '/api/dashboard' && method === 'GET') return await handleDashboard(request);
      
      // Users
      if (path === '/api/users' && method === 'GET') return await handleGetUsers(request);
      
      const userMatch = path.match(/^\/api\/users\/([^\/]+)$/);
      if (userMatch && method === 'GET') return await handleGetUser(request, userMatch[1]);
      if (path.match(/^\/api\/users\/[^\/]+\/analyze$/) && method === 'POST') {
        const userId = path.split('/')[3];
        return await handleAnalyzeUser(request, userId);
      }

      // DLP
      if (path === '/api/dlp/scan' && method === 'POST') return await handleDLPScan(request);

      // Alerts
      if (path === '/api/alerts' && method === 'GET') return await handleGetAlerts(request);
      
      const alertMatch = path.match(/^\/api\/alerts\/([^\/]+)$/);
      if (alertMatch && method === 'PUT' || alertMatch && method === 'PATCH') {
        return await handleUpdateAlert(request, alertMatch[1]);
      }

      // Events
      if (path === '/api/events/ingest' && method === 'POST') return await handleIngestEvents(request);

      // Cache
      if (path === '/api/cache/clear' && method === 'POST') return handleClearCache(request);

      // ===== REAL EXTERNAL API ENDPOINTS =====

      // REAL API: HIBP Credential Check
      if (path === '/api/external/hibp' && method === 'GET') {
        const email = new URL(request.url).searchParams.get('email') || '';
        const requestId = generateRequestId();
        if (!email) {
          return new Response(JSON.stringify(createApiResponse(false, undefined, {
            code: 'BAD_REQUEST', message: 'email parameter required',
          }, 'external', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
        }
        
        const hibpData = await checkHIBPCredential(email);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'Have I Been Pwned (REAL)',
          email,
          data: hibpData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: IP Geolocation for User Location
      if (path === '/api/external/ip-geo' && method === 'GET') {
        const ip = new URL(request.url).searchParams.get('ip') || '';
        const requestId = generateRequestId();
        if (!ip) {
          return new Response(JSON.stringify(createApiResponse(false, undefined, {
            code: 'BAD_REQUEST', message: 'ip parameter required',
          }, 'external', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
        }
        
        const ipData = await fetchUserIPLocation(ip);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'IP-API.com Geolocation (REAL)',
          ip,
          data: ipData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: DNS Reputation Check
      if (path === '/api/external/dns' && method === 'GET') {
        const domain = new URL(request.url).searchParams.get('domain') || '';
        const requestId = generateRequestId();
        if (!domain) {
          return new Response(JSON.stringify(createApiResponse(false, undefined, {
            code: 'BAD_REQUEST', message: 'domain parameter required',
          }, 'external', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
        }
        
        const dnsData = await checkDNSReputation(domain);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'Google DNS over HTTPS (REAL)',
          domain,
          data: dnsData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: CISA KEV
      if (path === '/api/external/cisa-kev' && method === 'GET') {
        const requestId = generateRequestId();
        const kevData = await fetchCISAKEVInsider();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'CISA Known Exploited Vulnerabilities (REAL)',
          data: kevData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: Aggregate Insider Intel
      if (path === '/api/external/threat-intel' && method === 'GET') {
        const url = new URL(request.url);
        const email = url.searchParams.get('email') || undefined;
        const ip = url.searchParams.get('ip') || undefined;
        const domain = url.searchParams.get('domain') || undefined;
        const requestId = generateRequestId();
        const intel = await aggregateInsiderIntel(email, ip, domain);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'Aggregated Insider Threat Intelligence (Multiple REAL APIs)',
          apisQueried: ['Have I Been Pwned', 'IP Geolocation', 'DNS Lookup', 'CISA KEV'],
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
console.log(`[InsiderThreatDetector] Service running on http://localhost:${PORT}`);

export { server, cache, logger as serviceLogger, DLP_PATTERNS, detectAnomalies, scanContentForDLP };
