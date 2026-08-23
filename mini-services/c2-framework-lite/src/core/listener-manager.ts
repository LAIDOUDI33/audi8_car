// ============================================================================
// C2 Framework Lite - Listener Manager
// For Authorized Security Testing Only
// ============================================================================

import type { 
  Listener, 
  ListenerConfig, 
  ListenerStatus, 
  ListenerStats,
  ListenerType,
  MalleableProfile,
  JitterConfig
} from '../types.js';
import { generateUuid } from '../utils/encoding.js';

/**
 * In-memory listener storage
 */
const listeners: Map<string, Listener> = new Map();

/**
 * Default user agents for rotation
 */
const DEFAULT_USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0; rv:121.0) Gecko/20100101 Firefox/121.0',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0',
  'Mozilla/5.0 (compatible, MSIE 11, Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko'
];

/**
 * Default jitter configuration
 */
const DEFAULT_JITTER: JitterConfig = {
  min: 20,
  max: 35
};

/**
 * Create a new listener configuration with defaults applied
 */
export function createListenerConfig(overrides: Partial<ListenerConfig>): ListenerConfig {
  const type = overrides.type || 'http';
  
  return {
    name: overrides.name || `Listener-${Date.now()}`,
    type,
    host: overrides.host || '0.0.0.0',
    port: overrides.port || 8080,
    sslEnabled: overrides.sslEnabled || false,
    sslCert: overrides.sslCert,
    sslKey: overrides.sslKey,
    profile: overrides.profile || getDefaultProfile(type),
    killDate: overrides.killDate,
    workingHours: overrides.workingHours,
    jitter: overrides.jitter || { ...DEFAULT_JITTER },
    userAgentRotation: {
      enabled: overrides.userAgentRotation?.enabled ?? true,
      agents: overrides.userAgentRotation?.agents || [...DEFAULT_USER_AGENTS],
      rotationInterval: overrides.userAgentRotation?.rotationInterval || 5
    }
  };
}

/**
 * Get default malleable profile for listener type
 */
function getDefaultProfile(type: ListenerType): MalleableProfile | undefined {
  switch (type) {
    case 'http':
    case 'https':
      return {
        name: 'default-http',
        version: '1.0',
        httpGet: {
          uri: ['/index.html', '/news.php', '/about', '/login'],
          headers: {
            'Accept': '*/*',
            'Accept-Language': 'en-US,en;q=0.9'
          }
        },
        httpPost: {
          uri: ['/submit.php', '/message', '/api/data'],
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
          }
        },
        dataTransform: {
          type: 'base64'
        }
      };
    case 'dns-tunnel':
      return {
        name: 'default-dns',
        version: '1.0',
        dataTransform: {
          type: 'base64url'
        }
      };
    case 'smb-named-pipe':
      return {
        name: 'default-smb',
        version: '1.0'
      };
    case 'websocket':
      return {
        name: 'default-ws',
        version: '1.0'
      };
    default:
      return undefined;
  }
}

/**
 * Create and register a new listener
 */
export function createListener(config: ListenerConfig): Listener {
  const id = generateUuid();
  
  const listener: Listener = {
    id,
    config,
    status: 'created',
    createdAt: new Date().toISOString(),
    connectedBeacons: [],
    stats: {
      totalConnections: 0,
      activeConnections: 0,
      bytesReceived: 0,
      bytesSent: 0,
      commandsExecuted: 0,
      uptimeSeconds: 0
    }
  };
  
  listeners.set(id, listener);
  return listener;
}

/**
 * Get a listener by ID
 */
export function getListener(id: string): Listener | undefined {
  return listeners.get(id);
}

/**
 * Get all listeners
 */
export function getAllListeners(): Listener[] {
  return Array.from(listeners.values());
}

/**
 * Get listeners by status
 */
export function getListenersByStatus(status: ListenerStatus): Listener[] {
  return getAllListeners().filter(l => l.status === status);
}

/**
 * Get active listeners
 */
export function getActiveListeners(): Listener[] {
  return getListenersByStatus('running');
}

/**
 * Update listener status
 */
export function updateListenerStatus(id: string, status: ListenerStatus): boolean {
  const listener = listeners.get(id);
  if (!listener) return false;
  
  listener.status = status;
  listener.lastActivity = new Date().toISOString();
  
  if (status === 'running') {
    // Reset uptime when starting
    listener.stats.uptimeSeconds = 0;
  }
  
  return true;
}

/**
 * Start a listener (simulated)
 */
export function startListener(id: string): { success: boolean; message: string } {
  const listener = listeners.get(id);
  if (!listener) {
    return { success: false, message: 'Listener not found' };
  }
  
  if (listener.status === 'running') {
    return { success: false, message: 'Listener is already running' };
  }
  
  // Simulate starting
  listener.status = 'starting';
  
  setTimeout(() => {
    listener.status = 'running';
    listener.lastActivity = new Date().toISOString();
  }, 100);
  
  return { success: true, message: `Listener ${listener.config.name} starting on ${listener.config.host}:${listener.config.port}` };
}

/**
 * Stop a listener (simulated)
 */
export function stopListener(id: string): { success: boolean; message: string } {
  const listener = listeners.get(id);
  if (!listener) {
    return { success: false, message: 'Listener not found' };
  }
  
  if (listener.status !== 'running' && listener.status !== 'starting') {
    return { success: false, message: 'Listener is not running' };
  }
  
  listener.status = 'stopping';
  
  setTimeout(() => {
    listener.status = 'stopped';
    listener.connectedBeacons = [];
    listener.stats.activeConnections = 0;
  }, 100);
  
  return { success: true, message: `Listener ${listener.config.name} stopping` };
}

/**
 * Delete a listener
 */
export function deleteListener(id: string): boolean {
  const listener = listeners.get(id);
  if (!listener) return false;
  
  if (listener.status === 'running') {
    stopListener(id);
  }
  
  return listeners.delete(id);
}

/**
 * Register beacon connection to listener
 */
export function registerBeaconConnection(listenerId: string, beaconId: string): boolean {
  const listener = listeners.get(listenerId);
  if (!listener || listener.status !== 'running') return false;
  
  if (!listener.connectedBeacons.includes(beaconId)) {
    listener.connectedBeacons.push(beaconId);
    listener.stats.totalConnections++;
    listener.stats.activeConnections++;
  }
  
  listener.lastActivity = new Date().toISOString();
  return true;
}

/**
 * Unregister beacon from listener
 */
export function unregisterBeaconConnection(listenerId: string, beaconId: string): boolean {
  const listener = listeners.get(listenerId);
  if (!listener) return false;
  
  const index = listener.connectedBeacons.indexOf(beaconId);
  if (index > -1) {
    listener.connectedBeacons.splice(index, 1);
    listener.stats.activeConnections--;
  }
  
  return true;
}

/**
 * Update listener stats
 */
export function updateListenerStats(
  id: string, 
  updates: Partial<ListenerStats>
): boolean {
  const listener = listeners.get(id);
  if (!listener) return false;
  
  Object.assign(listener.stats, updates);
  listener.lastActivity = new Date().toISOString();
  return true;
}

/**
 * Check if listener is within working hours
 */
export function isWithinWorkingHours(listener: Listener): boolean {
  const hours = listener.config.workingHours;
  if (!hours) return true; // No restrictions
  
  const now = new Date();
  const currentHour = now.getUTCHours() + parseInt(hours.timezone.replace('UTC', '') || '0');
  const normalizedHour = ((currentHour % 24) + 24) % 24;
  const dayOfWeek = now.getUTCDay();
  
  // Check day of week
  if (!hours.daysOfWeek.includes(dayOfWeek)) {
    return false;
  }
  
  // Check hour range
  return normalizedHour >= hours.startHour && normalizedHour < hours.endHour;
}

/**
 * Check if listener has passed kill date
 */
export function isKillDatePassed(listener: Listener): boolean {
  const killDate = listener.config.killDate;
  if (!killDate) return false;
  
  return new Date(killDate) < new Date();
}

/**
 * Calculate jittered sleep time
 */
export function calculateJitteredSleep(baseMs: number, jitter: JitterConfig): number {
  const jitterPercent = jitter.min + Math.random() * (jitter.max - jitter.min);
  const jitterAmount = baseMs * (jitterPercent / 100);
  return Math.floor(baseMs + jitterAmount);
}

/**
 * Get random user agent from rotation list
 */
export function getRandomUserAgent(listener: Listener): string {
  const rotation = listener.config.userAgentRotation;
  if (!rotation?.enabled || !rotation.agents?.length) {
    return DEFAULT_USER_AGENTS[0];
  }
  
  const index = Math.floor(Math.random() * rotation.agents.length);
  return rotation.agents[index];
}

/**
 * Generate listener summary statistics
 */
export function getListenerSummary(): {
  total: number;
  byStatus: Record<ListenerStatus, number>;
  byType: Record<string, number>;
} {
  const all = getAllListeners();
  
  const byStatus: Record<string, number> = {
    created: 0,
    starting: 0,
    running: 0,
    stopping: 0,
    stopped: 0,
    error: 0
  };
  
  const byType: Record<string, number> = {};
  
  for (const listener of all) {
    byStatus[listener.status] = (byStatus[listener.status] || 0) + 1;
    byType[listener.config.type] = (byType[listener.config.type] || 0) + 1;
  }
  
  return {
    total: all.length,
    byStatus: byStatus as Record<ListenerStatus, number>,
    byType
  };
}
