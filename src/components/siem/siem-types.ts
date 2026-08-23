/**
 * SIEM Dashboard Type Definitions
 * Comprehensive type system for Security Information and Event Management
 */

// Severity levels for events and alerts
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

// Alert status states
export type AlertStatus = 'active' | 'acknowledged' | 'resolved' | 'suppressed';

// Event source types
export type EventSource = 'firewall' | 'ids' | 'endpoint' | 'ad' | 'dns' | 'proxy' | 'mail' | 'cloud' | 'other';

// Event classification types
export type EventType = 
  | 'authentication' 
  | 'network' 
  | 'file' 
  | 'process' 
  | 'dns' 
  | 'web' 
  | 'email' 
  | 'privilege'
  | 'policy'
  | 'malware'
  | 'other';

// IOC (Indicators of Compromise) types
export interface IOC {
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email';
  value: string;
}

// Main SIEM Event interface
export interface SIEMEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  destinationIp?: string;
  eventType: EventType;
  severity: Severity;
  title: string;
  description: string;
  source: EventSource;
  rawLog?: string;
  iocs?: IOC[];
  mitreTactic?: string;
  mitreTechnique?: string;
  mitreId?: string;
}

// SIEM Alert interface
export interface SIEMAlert {
  id: string;
  ruleName: string;
  severity: Severity;
  status: AlertStatus;
  triggeredAt: string;
  eventCount: number;
  description: string;
  assignedTo?: string;
  events: string[]; // event IDs
  actions: Array<{ type: string; value: string }>;
  acknowledgedAt?: string;
  resolvedAt?: string;
  resolvedBy?: string;
}

// Correlation Rule condition
export interface RuleCondition {
  field: string;
  operator: 'equals' | 'contains' | 'matches' | 'gt' | 'lt' | 'gte' | 'lte' | 'in' | 'not_in';
  value: string;
}

// Correlation Rule interface
export interface CorrelationRule {
  id: string;
  name: string;
  enabled: boolean;
  description: string;
  conditions: RuleCondition[];
  timeframe?: number; // seconds window
  threshold: number; // events needed to trigger
  severity: Severity;
  triggerCount: number;
  lastTriggered?: string;
  category?: string;
}

// Dashboard metrics
export interface SIEMMetrics {
  totalEvents: number;
  criticalAlerts: number;
  eps: number; // Events Per Second
  mttd: number; // Mean Time to Detect (minutes)
  activeAlerts: number;
  eventsToday: number;
  events24h: number;
}

// Timeline event for visualization
export interface TimelineEvent {
  id: string;
  timestamp: number;
  severity: Severity;
  title: string;
  count: number;
}

// Chart data structures
export interface SourceIPData {
  ip: string;
  eventCount: number;
  severity: Severity;
}

export interface EventTypeDistribution {
  type: EventType;
  count: number;
  percentage: number;
}

export interface SeverityTrend {
  timestamp: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface HourlyVolume {
  hour: number;
  volume: number;
}

// Filter state
export interface EventFilters {
  severity: Severity[];
  sources: EventSource[];
  eventTypes: EventType[];
  timeRange: '1h' | '6h' | '12h' | '24h' | '7d' | '30d';
  searchQuery: string;
}

// Saved search
export interface SavedSearch {
  id: string;
  name: string;
  filters: EventFilters;
  createdAt: string;
  lastUsed?: string;
}

// Severity color mapping
export const SEVERITY_COLORS: Record<Severity, { bg: string; text: string; border: string; dot: string }> = {
  critical: { bg: 'bg-red-500/15', text: 'text-red-400', border: 'border-red-500/30', dot: 'bg-red-500' },
  high: { bg: 'bg-orange-500/15', text: 'text-orange-400', border: 'border-orange-500/30', dot: 'bg-orange-500' },
  medium: { bg: 'bg-yellow-500/15', text: 'text-yellow-400', border: 'border-yellow-500/30', dot: 'bg-yellow-500' },
  low: { bg: 'bg-blue-500/15', text: 'text-blue-400', border: 'border-blue-500/30', dot: 'bg-blue-500' },
  info: { bg: 'bg-gray-500/15', text: 'text-gray-400', border: 'border-gray-500/30', dot: 'bg-gray-500' },
};

// Status color mapping
export const STATUS_COLORS: Record<AlertStatus, { bg: string; text: string }> = {
  active: { bg: 'bg-red-500/15', text: 'text-red-400' },
  acknowledged: { bg: 'bg-yellow-500/15', text: 'text-yellow-400' },
  resolved: { bg: 'bg-green-500/15', text: 'text-green-400' },
  suppressed: { bg: 'bg-gray-500/15', text: 'text-gray-400' },
};

// Generate mock data helpers
export function generateMockEvent(id: number): SIEMEvent {
  const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const sources: EventSource[] = ['firewall', 'ids', 'endpoint', 'ad', 'dns', 'proxy', 'mail', 'cloud'];
  const eventTypes: EventType[] = ['authentication', 'network', 'file', 'process', 'dns', 'web', 'email', 'privilege', 'policy', 'malware'];
  
  return {
    id: `evt-${Date.now()}-${id}`,
    timestamp: new Date().toISOString(),
    sourceIp: `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
    destinationIp: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
    eventType: eventTypes[Math.floor(Math.random() * eventTypes.length)],
    severity: severities[Math.floor(Math.random() * severities.length)],
    title: getRandomEventTitle(),
    description: 'Security event detected and processed by SIEM engine',
    source: sources[Math.floor(Math.random() * sources.length)],
    rawLog: `[${new Date().toISOString()}] EVENT: Security event logged from source`,
    iocs: Math.random() > 0.7 ? [{ type: 'ip', value: `45.33.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}` }] : undefined,
    mitreTactic: getRandomMitreTactic(),
    mitreTechnique: getRandomMitreTechnique(),
  };
}

function getRandomEventTitle(): string {
  const titles = [
    'Multiple failed login attempts detected',
    'Suspicious outbound connection to known C2',
    'File modification in sensitive directory',
    'Privilege escalation attempt detected',
    'Unusual DNS query pattern observed',
    'Potential data exfiltration activity',
    'Malware signature match on endpoint',
    'Account lockout policy triggered',
    'Firewall rule violation detected',
    'Anomalous user behavior flagged',
    'SSL certificate validation failure',
    'Brute force attack pattern identified',
    'Lateral movement detection',
    'Credential dumping attempt',
    'Persistence mechanism created',
  ];
  return titles[Math.floor(Math.random() * titles.length)];
}

function getRandomMitreTactic(): string {
  const tactics = ['Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Exfiltration', 'Impact'];
  return tactics[Math.floor(Math.random() * tactics.length)];
}

function getRandomMitreTechnique(): string {
  const techniques = ['T1566', 'T1059', 'T1547', 'T1078', 'T1562', 'T1003', 'T1087', 'T1021', 'T1005', 'T1048', 'T1486', 'T1110', 'T1021', 'T1003', 'T1547'];
  return techniques[Math.floor(Math.random() * techniques.length)];
}
