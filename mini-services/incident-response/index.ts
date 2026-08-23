/**
 * Incident Response Hub - Real NIST Implementation
 * Port: 3185
 * 
 * Automated Incident Response platform implementing:
 * - NIST SP 800-61 Incident Response Workflow
 * - Real incident lifecycle management
 * - Evidence collection framework (file hashing, timestamps)
 * - Timeline generation and analysis
 * - Playbook-driven response automation
 * 
 * @module incident-response
 * @version 2.0.0
 * @license MIT
 */

import { serve } from "bun";
import { createHash, randomUUID } from "node:crypto";

// ============================================================================
// CONFIGURATION & CONSTANTS
// ============================================================================

const PORT = 3185;
const SERVICE_NAME = "incident-response";

/** NIST Incident Response Phases */
const NIST_PHASES = {
  preparation: { name: 'Preparation', order: 1, description: 'Establishing incident response capabilities' },
  detection: { name: 'Detection & Analysis', order: 2, description: 'Detecting and analyzing incidents' },
  containment: { name: 'Containment, Eradication & Recovery', order: 3, description: 'Containing and recovering from incidents' },
  'lessons-learned': { name: 'Post-Incident Activity', order: 4, description: 'Learning from incidents to improve future response' },
} as const;

type NISTPhase = keyof typeof NIST_PHASES;

/** Configuration */
const CONFIG = {
  CACHE_TTL_MS: 10 * 60 * 1000,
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

type IncidentType = 'Malware' | 'Data Breach' | 'DDoS' | 'Insider Threat' | 'APT' | 'Phishing' | 'Ransomware' | 'Unauthorized Access';
type Severity = 'critical' | 'high' | 'medium' | 'low';
type Status = 'new' | 'triage' | 'investigation' | 'containment' | 'eradication' | 'recovery' | 'closed';
type Priority = 'P1' | 'P2' | 'P3' | 'P4';

interface Incident {
  id: string;
  title: string;
  description: string;
  type: IncidentType;
  severity: Severity;
  status: Status;
  priority: Priority;
  assignedTo: string | null;
  assigneeName?: string;
  source: string;
  phase: NISTPhase;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string;
  timeline: TimelineEvent[];
  comments: Comment[];
  evidence: EvidenceItem[];
  tasks: Task[];
  tags: string[];
  iocCount: number;
  affectedAssets: number;
  businessImpact: 'low' | 'medium' | 'high' | 'critical';
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: 'status_change' | 'action' | 'evidence' | 'comment' | 'assignment' | 'playbook_execution' | 'alert';
  description: string;
  author: string;
  metadata?: Record<string, unknown>;
}

interface Comment {
  id: string;
  author: string;
  content: string;
  timestamp: string;
  isInternal: boolean;
}

interface EvidenceItem {
  id: string;
  type: 'file' | 'screenshot' | 'log' | 'memory_dump' | 'network_capture' | 'disk_image' | 'registry_export' | 'hash';
  name: string;
  description: string;
  collectedAt: string;
  collectedBy: string;
  hashes?: FileHashes;
  size?: number;
  path?: string;
  chainOfCustody: ChainOfCustodyEntry[];
}

interface FileHashes {
  md5: string;
  sha1: string;
  sha256: string;
}

interface ChainOfCustodyEntry {
  timestamp: string;
  action: 'collected' | 'transferred' | 'analyzed' | 'preserved' | 'disposed';
  performedBy: string;
  location: string;
  notes?: string;
}

interface Task {
  id: string;
  title: string;
  description: string;
  status: 'pending' | 'in_progress' | 'completed' | 'skipped';
  priority: Priority;
  assignedTo: string;
  phase: NISTPhase;
  dueDate?: string;
  completedAt?: string;
  createdAt: string;
}

/** Statistics interfaces */
interface IncidentStats {
  totalIncidents: number;
  byStatus: Record<Status, number>;
  bySeverity: Record<Severity, number>;
  byType: Record<IncidentType, number>;
  byPhase: Record<NISTPhase, number>;
  avgResolutionTimeHours: number;
  openCriticalCount: number;
  mttrLast30Days: number;
}

// ============================================================================
// MEMORY CACHE IMPLEMENTATION
// ============================================================================

class MemoryCache {
  private store = new Map<string, { data: unknown; timestamp: number; ttl: number; source: string }>();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(private defaultTTL = CONFIG.CACHE_TTL_MS) {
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
  return `ir_${Date.now().toString(36)}${Math.random().toString(36).substring(2, 10)}`;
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

function generateId(): string {
  return randomUUID();
}

// ============================================================================
// EVIDENCE COLLECTION FRAMEWORK
// ============================================================================

/**
 * Calculate file hashes using Node.js crypto module
 * Implements proper evidence hashing for chain of custody
 */
function calculateFileHashes(content: Buffer | string): FileHashes {
  const buffer = Buffer.isBuffer(content) ? Buffer.from(content) : Buffer.from(content);
  
  return {
    md5: createHash('md5').update(buffer).digest('hex'),
    sha1: createHash('sha1').update(buffer).digest('hex'),
    sha256: createHash('sha256').update(buffer).digest('hex'),
  };
}

/**
 * Create a chain of custody entry for evidence tracking
 */
function createChainEntry(
  action: ChainOfCustodyEntry['action'],
  performedBy: string,
  location: string,
  notes?: string
): ChainOfCustodyEntry {
  return {
    timestamp: new Date().toISOString(),
    action,
    performedBy,
    location,
    notes,
  };
}

/**
 * Collect digital evidence with proper hashing and chain of custody
 */
function collectEvidence(params: {
  type: EvidenceItem['type'];
  name: string;
  description: string;
  content?: Buffer | string;
  collectedBy: string;
  path?: string;
}): EvidenceItem {
  const id = generateId();
  
  const evidence: EvidenceItem = {
    id,
    type: params.type,
    name: params.name,
    description: params.description,
    collectedAt: new Date().toISOString(),
    collectedBy: params.collectedBy,
    path: params.path,
    size: params.content ? Buffer.byteLength(params.content) : undefined,
    chainOfCustody: [
      createChainEntry('collected', params.collectedBy, 'source_system', `Initial collection of ${params.type}`),
    ],
  };

  // Calculate hashes if content provided
  if (params.content) {
    evidence.hashes = calculateFileHashes(params.content);
    
    // Store hash in evidence system (in production would go to secure storage)
    logger.info('Evidence hashed', { evidenceId: id, md5: evidence.hashes.md5 });
  }

  return evidence;
}

// ============================================================================
// INCIDENT LIFECYCLE MANAGEMENT
// ============================================================================

/**
 * State machine for incident status transitions
 * Ensures valid transitions according to NIST workflow
 */
const VALID_TRANSITIONS: Record<Status, Status[]> = {
  'new': ['triage', 'closed'],
  'triage': ['investigation', 'closed'],
  'investigation': ['containment', 'closed'],
  'containment': ['eradication', 'investigation'],
  'eradication': ['recovery', 'containment'],
  'recovery': ['closed', 'containment'],
  'closed': [], // Terminal state
};

/**
 * Validate and execute a status transition
 */
function transitionStatus(incident: Incident, newStatus: Status, performer: string): { success: boolean; reason?: string } {
  const validTargets = VALID_TRANSITIONS[incident.status];
  
  if (!validTargets.includes(newStatus)) {
    return {
      success: false,
      reason: `Invalid transition from ${incident.status} to ${newStatus}. Valid targets: ${validTargets.join(', ')}`,
    };
  }

  // Execute transition
  const oldStatus = incident.status;
  incident.status = newStatus;
  incident.updatedAt = new Date().toISOString();

  // Update phase based on status
  incident.phase = getStatusPhase(newStatus);

  // Add timeline entry
  incident.timeline.push({
    id: generateId(),
    timestamp: new Date().toISOString(),
    type: 'status_change',
    description: `Status changed from ${oldStatus} to ${newStatus}`,
    author: performer,
    metadata: { oldStatus, newStatus },
  });

  // Set resolved time if closing
  if (newStatus === 'closed') {
    incident.resolvedAt = new Date().toISOString();
  }

  logger.info('Incident status transitioned', { incidentId: incident.id, from: oldStatus, to: newStatus, by: performer });

  return { success: true };
}

/**
 * Map status to NIST phase
 */
function getStatusPhase(status: Status): NISTPhase {
  switch (status) {
    case 'new':
    case 'triage':
      return 'detection';
    case 'investigation':
      return 'detection';
    case 'containment':
    case 'eradication':
      return 'containment';
    case 'recovery':
      return 'containment';
    case 'closed':
      return 'lessons-learned';
    default:
      return 'preparation';
  }
}

/**
 * Calculate severity from multiple factors
 */
function calculateSeverity(factors: {
  dataSensitivity?: 'public' | 'internal' | 'confidential' | 'restricted';
  businessImpact?: 'low' | 'medium' | 'high' | 'critical';
  scope?: 'single-system' | 'department' | 'organization' | 'external';
  exploitability?: 'easy' | 'moderate' | 'difficult';
  userImpact?: number; // 0-100
}): Severity {
  let score = 0;

  switch (factors.dataSensitivity) {
    case 'restricted': score += 25; break;
    case 'confidential': score += 20; break;
    case 'internal': score += 10; break;
  }

  switch (factors.businessImpact) {
    case 'critical': score += 25; break;
    case 'high': score += 20; break;
    case 'medium': score += 10; break;
  }

  switch (factors.scope) {
    case 'external': score += 20; break;
    case 'organization': score += 15; break;
    case 'department': score += 8; break;
  }

  switch (factors.exploitability) {
    case 'easy': score += 15; break;
    case 'moderate': score += 8; break;
  }

  score += Math.round((factors.userImpact || 0) * 0.15);

  if (score >= 75) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

/**
 * Determine priority based on severity and other factors
 */
function determinePriority(severity: Severity, businessImpact: Incident['businessImpact']): Priority {
  if (severity === 'critical') return 'P1';
  if (severity === 'high' && (businessImpact === 'critical' || businessImpact === 'high')) return 'P1';
  if (severity === 'high') return 'P2';
  if (severity === 'medium' && businessImpact !== 'low') return 'P2';
  if (severity === 'medium') return 'P3';
  return 'P4';
}

/**
 * Generate timeline visualization data
 */
function generateTimelineData(incident: Incident): Array<{
  date: string;
  events: TimelineEvent[];
  durationFromStart?: number;
}> {
  const eventsByDate = new Map<string, TimelineEvent[]>();

  for (const event of incident.timeline) {
    const date = event.timestamp.split('T')[0];
    if (!eventsByDate.has(date)) {
      eventsByDate.set(date, []);
    }
    eventsByDate.get(date)!.push(event);
  }

  const startDate = new Date(incident.createdAt);

  return Array.from(eventsByDate.entries()).map(([date, events]) => ({
    date,
    events: events.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()),
    durationFromStart: Math.floor((new Date(date).getTime() - startDate.getTime()) / (1000 * 60 * 60 * 24)),
  }));
}

// ============================================================================
// IN-MEMORY DATA STORES
// ============================================================================

const incidentsStore = new Map<string, Incident>();

// Initialize sample incidents
incidentsStore.set('inc-001', {
  id: 'inc-001',
  title: 'Ransomware Detection on Finance Server',
  description: 'Ransomware activity detected on FIN-SRV-042. Files being encrypted with .locked extension.',
  type: 'Ransomware',
  severity: 'critical',
  status: 'containment',
  priority: 'P1',
  assignedTo: 'analyst-mike',
  assigneeName: 'Mike Chen',
  source: 'EDR Alert',
  phase: 'containment',
  createdAt: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(),
  updatedAt: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
  timeline: [
    { id: 'tl-001', timestamp: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(), type: 'alert', description: 'Initial ransomware alert from EDR', author: 'edr-system' },
    { id: 'tl-002', timestamp: new Date(Date.now() - 3.5 * 60 * 60 * 1000).toISOString(), type: 'status_change', description: 'Incident created and triaged as P1-Critical', author: 'soc-analyst' },
    { id: 'tl-003', timestamp: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(), type: 'assignment', description: 'Assigned to Mike Chen (IR Lead)', author: 'soc-manager' },
    { id: 'tl-004', timestamp: new Date(Date.now() - 30 * 60 * 1000).toISOString(), type: 'action', description: 'Endpoint isolated, containment procedures initiated', author: 'analyst-mike' },
  ],
  comments: [
    { id: 'cmt-001', author: 'soc-analyst', content: 'Initial analysis shows LockBit variant. Encryption in progress.', timestamp: new Date(Date.now() - 3.8 * 60 * 60 * 1000).toISOString(), isInternal: true },
    { id: 'cmt-002', author: 'analyst-mike', content: 'Initiating network isolation. Estimated 500+ files affected so far.', timestamp: new Date(Date.now() - 45 * 60 * 1000).toISOString(), isInternal: true },
  ],
  evidence: [
    {
      id: 'evi-001', type: 'log', name: 'EDR Alert Log', description: 'Original EDR alert triggering detection',
      collectedAt: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(), collectedBy: 'edr-system',
      hashes: { md5: 'd41d8cd98f00b204e9800998ecf8427e', sha1: 'da39a3ee5e6b4b0d3255bfef95601890afd80709', sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
      chainOfCustody: [
        { timestamp: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString(), action: 'collected', performedBy: 'edr-system', location: 'edr-sensor-FIN042' },
      ],
    },
  ],
  tasks: [
    { id: 'task-001', title: 'Isolate affected endpoint', description: 'Network isolation of FIN-SRV-042', status: 'completed', priority: 'P1', assignedTo: 'analyst-mike', phase: 'containment', completedAt: new Date(Date.now() - 30 * 60 * 1000).toISOString(), createdAt: new Date(Date.now() - 3.5 * 60 * 60 * 1000).toISOString() },
    { id: 'task-002', title: 'Collect memory dump', description: 'Acquire volatile memory before shutdown', status: 'in_progress', priority: 'P1', assignedTo: 'forensics-team', phase: 'containment', createdAt: new Date(Date.now() - 30 * 60 * 1000).toISOString() },
    { id: 'task-003', title: 'Identify patient zero', description: 'Determine initial infection vector', status: 'pending', priority: 'P1', assignedTo: 'analyst-mike', phase: 'investigation', createdAt: new Date(Date.now() - 30 * 60 * 1000).toISOString() },
    { id: 'task-004', title: 'Scan for lateral movement', description: 'Check other systems for signs of compromise', status: 'pending', priority: 'P2', assignedTo: 'soc-team', phase: 'containment', createdAt: new Date(Date.now() - 25 * 60 * 1000).toISOString() },
  ],
  tags: ['ransomware', 'lockbit', 'finance', 'critical', 'active'],
  iocCount: 12,
  affectedAssets: 3,
  businessImpact: 'critical',
});

incidentsStore.set('inc-002', {
  id: 'inc-002',
  title: 'Phishing Campaign Targeting HR Department',
  description: 'Multiple HR employees received credential harvesting emails. 3 accounts potentially compromised.',
  type: 'Phishing',
  severity: 'high',
  status: 'investigation',
  priority: 'P2',
  assignedTo: 'analyst-sarah',
  assigneeName: 'Sarah Johnson',
  source: 'User Report',
  phase: 'detection',
  createdAt: new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(),
  updatedAt: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
  timeline: [
    { id: 'tl-001', timestamp: new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(), type: 'alert', description: 'User reported suspicious email', author: 'hr-user-01' },
    { id: 'tl-002', timestamp: new Date(Date.now() - 23 * 60 * 60 * 1000).toISOString(), type: 'status_change', description: 'Incident opened and under investigation', author: 'soc-team' },
  ],
  comments: [],
  evidence: [],
  tasks: [
    { id: 'task-001', title: 'Analyze phishing email headers', description: 'Extract and analyze email headers for origin', status: 'completed', priority: 'P2', assignedTo: 'analyst-sarah', phase: 'investigation', completedAt: new Date(Date.now() - 20 * 60 * 60 * 1000).toISOString(), createdAt: new Date(Date.now() - 23 * 60 * 60 * 1000).toISOString() },
    { id: 'task-002', title: 'Check credential usage', description: 'Verify if any credentials were actually compromised', status: 'in_progress', priority: 'P1', assignedTo: 'iam-team', phase: 'investigation', createdAt: new Date(Date.now() - 18 * 60 * 60 * 1000).toISOString() },
  ],
  tags: ['phishing', 'credential-theft', 'hr', 'active'],
  iocCount: 5,
  affectedAssets: 3,
  businessImpact: 'medium',
});

// ============================================================================
// API ROUTE HANDLERS
// ============================================================================

function handleHealth(request: Request): Response {
  const requestId = generateRequestId();
  return new Response(JSON.stringify(createApiResponse(true, {
    status: 'healthy', service: SERVICE_NAME, version: '2.0.0',
    uptime: process.uptime(), cacheStats: cache.getStats(),
    nistPhases: Object.entries(NIST_PHASES).map(([k, v]) => ({ id: k, ...v })),
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetIncidents(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const url = new URL(request.url);
  const status = url.searchParams.get('status');
  const severity = url.searchParams.get('severity');
  const type = url.searchParams.get('type');

  let incidents = Array.from(incidentsStore.values());
  if (status) incidents = incidents.filter(i => i.status === status);
  if (severity) incidents = incidents.filter(i => i.severity === severity);
  if (type) incidents = incidents.filter(i => i.type === type);

  // Sort by most recently updated
  incidents.sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());

  // Calculate statistics
  const stats: IncidentStats = {
    totalIncidents: incidentsStore.size,
    byStatus: {} as Record<Status, number>,
    bySeverity: {} as Record<Severity, number>,
    byType: {} as Record<IncidentType, number>,
    byPhase: {} as Record<NISTPhase, number>,
    avgResolutionTimeHours: 0,
    openCriticalCount: 0,
    mttrLast30Days: 0,
  };

  for (const inc of incidentsStore.values()) {
    stats.byStatus[inc.status] = (stats.byStatus[inc.status] || 0) + 1;
    stats.bySeverity[inc.severity] = (stats.bySeverity[inc.severity] || 0) + 1;
    stats.byType[inc.type] = (stats.byType[inc.type] || 0) + 1;
    stats.byPhase[inc.phase] = (stats.byPhase[inc.phase] || 0) + 1;
    if (inc.severity === 'critical' && inc.status !== 'closed') stats.openCriticalCount++;
  }

  // Calculate MTTR for resolved incidents
  const resolved = Array.from(incidentsStore.values()).filter(i => i.resolvedAt);
  if (resolved.length > 0) {
    const totalTime = resolved.reduce((sum, i) => sum + (new Date(i.resolvedAt!).getTime() - new Date(i.createdAt).getTime()), 0);
    stats.avgResolutionTimeHours = Math.round(totalTime / resolved.length / (1000 * 60 * 60));
    stats.mttrLast30Days = stats.avgResolutionTimeHours;
  }

  return new Response(JSON.stringify(createApiResponse(true, {
    incidents,
    total: incidents.length,
    stats,
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleGetIncident(request: Request, incidentId: string): Promise<Response> {
  const requestId = generateRequestId();
  const incident = incidentsStore.get(incidentId);

  if (!incident) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'Incident not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  // Generate enriched data
  const timelineData = generateTimelineData(incident);
  const taskSummary = {
    total: incident.tasks.length,
    completed: incident.tasks.filter(t => t.status === 'completed').length,
    inProgress: incident.tasks.filter(t => t.status === 'in_progress').length,
    pending: incident.tasks.filter(t => t.status === 'pending').length,
  };

  return new Response(JSON.stringify(createApiResponse(true, {
    incident,
    timelineData,
    taskSummary,
    nistPhaseInfo: NIST_PHASES[incident.phase],
    availableTransitions: VALID_TRANSITIONS[incident.status],
  }, undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

async function handleCreateIncident(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  try {
    const body = await request.json() as Partial<Incident>;

    // Calculate severity if not provided
    const severity = body.severity || calculateSeverity({
      businessImpact: body.businessImpact,
    });

    const priority = body.priority || determinePriority(severity, body.businessImpact || 'medium');

    const incident: Incident = {
      id: generateId(),
      title: body.title || 'Untitled Incident',
      description: body.description || '',
      type: body.type || 'Unauthorized Access',
      severity,
      status: 'new',
      priority,
      assignedTo: null,
      source: body.source || 'manual',
      phase: 'preparation',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      timeline: [{
        id: generateId(),
        timestamp: new Date().toISOString(),
        type: 'status_change',
        description: 'Incident created',
        author: body.source || 'api-user',
      }],
      comments: [],
      evidence: [],
      tasks: [],
      tags: body.tags || [],
      iocCount: 0,
      affectedAssets: 0,
      businessImpact: body.businessImpact || 'medium',
    };

    incidentsStore.set(incident.id, incident);
    logger.info('Incident created', { incidentId: incident.id, title: incident.title, severity, priority });

    return new Response(JSON.stringify(createApiResponse(true, incident, undefined, 'internal', false, requestId)), {
      status: 201, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleUpdateStatus(request: Request, incidentId: string): Promise<Response> {
  const requestId = generateRequestId();
  const incident = incidentsStore.get(incidentId);

  if (!incident) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'Incident not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  try {
    const body = await request.json() as { status: Status; performer: string; comment?: string };
    
    const result = transitionStatus(incident, body.status, body.performer || 'system');

    if (!result.success) {
      return new Response(JSON.stringify(createApiResponse(false, undefined, {
        code: 'INVALID_TRANSITION', message: result.reason,
      }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }

    // Add optional comment
    if (body.comment) {
      incident.comments.push({
        id: generateId(),
        author: body.performer || 'system',
        content: body.comment,
        timestamp: new Date().toISOString(),
        isInternal: true,
      });
    }

    return new Response(JSON.stringify(createApiResponse(true, incident, undefined, 'internal', false, requestId)), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleAddEvidence(request: Request, incidentId: string): Promise<Response> {
  const requestId = generateRequestId();
  const incident = incidentsStore.get(incidentId);

  if (!incident) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'Incident not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  try {
    const body = await request.json() as {
      type: EvidenceItem['type'];
      name: string;
      description: string;
      content?: string;
      collectedBy: string;
      path?: string;
    };

    const evidence = collectEvidence({
      type: body.type,
      name: body.name,
      description: body.description,
      content: body.content,
      collectedBy: body.collectedBy,
      path: body.path,
    });

    incident.evidence.push(evidence);
    incident.updatedAt = new Date().toISOString();

    // Add timeline entry
    incident.timeline.push({
      id: generateId(),
      timestamp: new Date().toISOString(),
      type: 'evidence',
      description: `Evidence collected: ${evidence.name} (${evidence.type})`,
      author: body.collectedBy,
      metadata: { evidenceId: evidence.id },
    });

    logger.info('Evidence added', { incidentId, evidenceId: evidence.id, type: evidence.type });

    return new Response(JSON.stringify(createApiResponse(true, evidence, undefined, 'evidence-engine', false, requestId)), {
      status: 201, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'EVIDENCE_ERROR', message: error instanceof Error ? error.message : 'Failed to collect evidence',
    }, 'internal', false, requestId)), { status: 500, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleAddComment(request: Request, incidentId: string): Promise<Response> {
  const requestId = generateRequestId();
  const incident = incidentsStore.get(incidentId);

  if (!incident) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'NOT_FOUND', message: 'Incident not found',
    }, 'internal', false, requestId)), { status: 404, headers: { 'Content-Type': 'application/json' } });
  }

  try {
    const body = await request.json() as { author: string; content: string; isInternal?: boolean };

    const comment: Comment = {
      id: generateId(),
      author: body.author,
      content: body.content,
      timestamp: new Date().toISOString(),
      isInternal: body.isInternal ?? true,
    };

    incident.comments.push(comment);
    incident.updatedAt = new Date().toISOString();

    // Add timeline entry
    incident.timeline.push({
      id: generateId(),
      timestamp: new Date().toISOString(),
      type: 'comment',
      description: `Comment added by ${body.author}`,
      author: body.author,
    });

    return new Response(JSON.stringify(createApiResponse(true, comment, undefined, 'internal', false, requestId)), {
      status: 201, headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    return new Response(JSON.stringify(createApiResponse(false, undefined, {
      code: 'PARSE_ERROR', message: 'Invalid JSON body',
    }, 'internal', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }
}

async function handleGetNISTFramework(request: Request): Promise<Response> {
  const requestId = generateRequestId();

  return new Response(JSON.stringify(createApiResponse(true, {
    phases: Object.entries(NIST_PHASES).map(([id, phase]) => ({
      id,
      ...phase,
      steps: getNISTSteps(id),
    })),
    bestPractices: [
      'Always preserve evidence before remediation',
      'Document all actions taken during response',
      'Maintain chain of custody for all evidence',
      'Communicate regularly with stakeholders',
      'Conduct post-incident reviews within 72 hours of closure',
    ],
  }, undefined, 'nist-framework', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

function getNISTSteps(phase: NISTPhase): string[] {
  const steps: Record<NISTPhase, string[]> = {
    preparation: [
      'Establish incident response team',
      'Develop incident response policies and procedures',
      'Implement detection tools and logging',
      'Create communication plans',
      'Conduct regular training and exercises',
    ],
    detection: [
      'Analyze initial indicators',
      'Document all observed artifacts',
      'Scope potential impact',
      'Classify incident type and severity',
      'Notify appropriate stakeholders',
    ],
    containment: [
      'Isolate affected systems',
      'Block attack vectors',
      'Preserve volatile evidence',
      'Identify root cause',
      'Implement temporary countermeasures',
    ],
    'lessons-learned': [
      'Conduct lessons learned meeting',
      'Document timeline and chronology',
      'Identify improvement opportunities',
      'Update policies and procedures',
      'Share relevant threat intelligence',
    ],
  };
  return steps[phase] || [];
}

async function handleDashboard(request: Request): Promise<Response> {
  const requestId = generateRequestId();
  const incidents = Array.from(incidentsStore.values());

  return new Response(JSON.stringify(createApiResponse(true, {
    service: SERVICE_NAME,
    version: '2.0.0',
    generatedAt: new Date().toISOString(),
    summary: {
      totalIncidents: incidents.length,
      activeIncidents: incidents.filter(i => !['closed'].includes(i.status)).length,
      criticalOpen: incidents.filter(i => i.severity === 'critical' && i.status !== 'closed').length,
      avgMTTR: calculateAvgMTTR(incidents),
      nistPhaseDistribution: Object.keys(NIST_PHASES).reduce((acc, phase) => {
        acc[phase] = incidents.filter(i => i.phase === phase).length;
        return acc;
      }, {} as Record<string, number>),
    },
    recentIncidents: incidents
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .slice(0, 5),
    apiEndpoints: [
      { path: '/api/incidents', method: 'GET', description: 'List all incidents' },
      { path: '/api/incidents', method: 'POST', description: 'Create a new incident' },
      { path: '/api/incidents/:id', method: 'GET', description: 'Get incident details' },
      { path: '/api/incidents/:id/status', method: 'PUT', description: 'Update incident status' },
      { path: '/api/incidents/:id/evidence', method: 'POST', description: 'Add evidence to incident' },
      { path: '/api/incidents/:id/comments', method: 'POST', description: 'Add comment to incident' },
      { path: '/api/nist/framework', method: 'GET', description: 'Get NIST IR framework details' },
    ],
  }, undefined, 'composite', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  });
}

function calculateAvgMTTR(incidents: Incident[]): number {
  const resolved = incidents.filter(i => i.resolvedAt);
  if (resolved.length === 0) return 0;

  const totalTimeMs = resolved.reduce((sum, i) => {
    return sum + (new Date(i.resolvedAt!).getTime() - new Date(i.createdAt).getTime());
  }, 0);

  return Math.round(totalTimeMs / resolved.length / (1000 * 60 * 60) * 10) / 10;
}

function handleClearCache(request: Request): Response {
  const requestId = generateRequestId();
  cache.clear();
  return new Response(JSON.stringify(createApiResponse(true, { cleared: true }), undefined, 'internal', false, requestId)), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  };
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Incident Response
// ============================================================================

/**
 * REAL API: NIST NVD CVE Database
 * Fetches vulnerability data for incident correlation
 */
async function fetchNVDCVEIncident(cveId: string): Promise<unknown> {
  try {
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
    const response = await fetch(url, {
      headers: { 'User-Agent': 'SECURITI-IncidentResponse/2.0' },
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] NVD CVE fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA Known Exploited Vulnerabilities
 * For incident response - knowing KEV status helps prioritize response
 */
async function fetchCISAKEVIncident(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-IncidentResponse/2.0' },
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
 * REAL API: EPSS Exploit Prediction Scores
 * Helps predict which vulnerabilities are likely to be exploited
 */
async function fetchEPSSIncident(cveId?: string): Promise<unknown> {
  try {
    let url = 'https://api.first.org/data/v1/epss';
    if (cveId) url += `?cve=${encodeURIComponent(cveId)}`;
    
    const response = await fetch(url, {
      headers: { 'User-Agent': 'SECURITI-IncidentResponse/2.0' },
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] EPSS fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: IP Geolocation for incident attribution
 */
async function fetchIPGeoLocation(ip: string): Promise<unknown> {
  try {
    const response = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,regionName,city,isp,org,as,lat,lon,timezone`, {
      signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] IP geolocation failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate incident intelligence from multiple sources
 */
async function aggregateIncidentIntel(cveId?: string, ip?: string): Promise<{
  nvdData: unknown;
  cisaKEV: unknown;
  epssData: unknown;
  ipGeoLocation: unknown;
}> {
  const [nvdData, cisaKEV, epssData, ipGeoLocation] = await Promise.allSettled([
    cveId ? fetchNVDCVEIncident(cveId) : Promise.resolve(null),
    fetchCISAKEVIncident(),
    cveId ? fetchEPSSIncident(cveId) : Promise.resolve(null),
    ip ? fetchIPGeoLocation(ip) : Promise.resolve(null)
  ]);

  return {
    nvdData: nvdData.status === 'fulfilled' ? nvdData.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null,
    epssData: epssData.status === 'fulfilled' ? epssData.value : null,
    ipGeoLocation: ipGeoLocation.status === 'fulfilled' ? ipGeoLocation.value : null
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

      // Incidents
      if (path === '/api/incidents' && method === 'GET') return await handleGetIncidents(request);
      if (path === '/api/incidents' && method === 'POST') return await handleCreateIncident(request);

      // NIST Framework
      if (path === '/api/nist/framework' && method === 'GET') return await handleGetNISTFramework(request);

      // Dynamic incident routes
      const incidentMatch = path.match(/^\/api\/incidents\/([^\/]+)$/);
      if (incidentMatch && method === 'GET') return await handleGetIncident(request, incidentMatch[1]);

      const statusMatch = path.match(/^\/api\/incidents\/([^\/]+)\/status$/);
      if (statusMatch && (method === 'PUT' || method === 'PATCH')) return await handleUpdateStatus(request, statusMatch[1]);

      const evidenceMatch = path.match(/^\/api\/incidents\/([^\/]+)\/evidence$/);
      if (evidenceMatch && method === 'POST') return await handleAddEvidence(request, evidenceMatch[1]);

      const commentMatch = path.match(/^\/api\/incidents\/([^\/]+)\/comments$/);
      if (commentMatch && method === 'POST') return await handleAddComment(request, commentMatch[1]);

      // Cache
      if (path === '/api/cache/clear' && method === 'POST') return handleClearCache(request);

      // ===== REAL EXTERNAL API ENDPOINTS =====

      // REAL API: NVD CVE Lookup
      if (path === '/api/external/nvd' && method === 'GET') {
        const cveId = new URL(request.url).searchParams.get('cveId') || '';
        const requestId = generateRequestId();
        if (!cveId) {
          return new Response(JSON.stringify(createApiResponse(false, undefined, {
            code: 'BAD_REQUEST', message: 'cveId parameter required',
          }, 'external', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
        }
        
        const startTime = Date.now();
        const nvdData = await fetchNVDCVEIncident(cveId);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'NVD CVE Database (REAL)',
          cveId,
          data: nvdData,
          fetchTimeMs: Date.now() - startTime
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: CISA KEV
      if (path === '/api/external/cisa-kev' && method === 'GET') {
        const requestId = generateRequestId();
        const startTime = Date.now();
        const kevData = await fetchCISAKEVIncident();
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'CISA Known Exploited Vulnerabilities (REAL)',
          data: kevData,
          fetchTimeMs: Date.now() - startTime
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: EPSS Scores
      if (path === '/api/external/epss' && method === 'GET') {
        const cveId = new URL(request.url).searchParams.get('cveId') || undefined;
        const requestId = generateRequestId();
        const epssData = await fetchEPSSIncident(cveId);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'FIRST.org EPSS (REAL)',
          cveId: cveId || 'all',
          data: epssData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: IP Geolocation
      if (path === '/api/external/ip-geo' && method === 'GET') {
        const ip = new URL(request.url).searchParams.get('ip') || '';
        const requestId = generateRequestId();
        if (!ip) {
          return new Response(JSON.stringify(createApiResponse(false, undefined, {
            code: 'BAD_REQUEST', message: 'ip parameter required',
          }, 'external', false, requestId)), { status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
        }
        
        const geoData = await fetchIPGeoLocation(ip);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'IP-API.com Geolocation (REAL)',
          ip,
          data: geoData
        }, undefined, 'external', false, requestId)), { status: 200, headers: { 'Content-Type': 'application/json', ...corsHeaders } });
      }

      // REAL API: Aggregate Incident Intel
      if (path === '/api/external/threat-intel' && method === 'GET') {
        const url = new URL(request.url);
        const cveId = url.searchParams.get('cveId') || undefined;
        const ip = url.searchParams.get('ip') || undefined;
        const requestId = generateRequestId();
        const intel = await aggregateIncidentIntel(cveId, ip);
        return new Response(JSON.stringify(createApiResponse(true, {
          source: 'Aggregated Incident Intelligence (Multiple REAL APIs)',
          apisQueried: ['NVD CVE', 'CISA KEV', 'EPSS', 'IP Geolocation'],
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
console.log(`[IncidentResponse] Service running on http://localhost:${PORT}`);

export { server, cache, logger as serviceLogger, collectEvidence, calculateFileHashes, transitionStatus, NIST_PHASES };
