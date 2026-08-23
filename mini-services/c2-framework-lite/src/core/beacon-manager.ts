// ============================================================================
// C2 Framework Lite - Beacon Manager
// For Authorized Security Testing Only
// ============================================================================

import type { 
  Beacon, 
  BeaconStatus, 
  SessionInfo, 
  SystemInfo, 
  ProcessInfo, 
  SleepInterval,
  Task,
  CommandType
} from '../types.js';
import { generateUuid } from '../utils/encoding.js';
import { registerBeaconConnection, unregisterBeaconConnection } from './listener-manager.js';

/**
 * In-memory beacon storage
 */
const beacons: Map<string, Beacon> = new Map();

/**
 * Create a new beacon registration
 */
export function createBeacon(
  listenerId: string,
  sessionInfo: SessionInfo,
  systemInfo: SystemInfo,
  processInfo: ProcessInfo,
  options?: { sleepInterval?: SleepInterval; tags?: string[] }
): Beacon {
  const now = new Date().toISOString();
  const id = generateUuid();
  
  const beacon: Beacon = {
    id,
    listenerId,
    sessionInfo,
    systemInfo,
    processInfo,
    status: 'active',
    sleepInterval: options?.sleepInterval || { base: 60, jitter: 23 },
    lastCallback: now,
    firstCallback: now,
    tasks: [],
    notes: '',
    tags: options?.tags || []
  };
  
  beacons.set(id, beacon);
  
  // Register with listener
  registerBeaconConnection(listenerId, id);
  
  return beacon;
}

/**
 * Get beacon by ID
 */
export function getBeacon(id: string): Beacon | undefined {
  return beacons.get(id);
}

/**
 * Get all beacons
 */
export function getAllBeacons(): Beacon[] {
  return Array.from(beacons.values());
}

/**
 * Get beacons by status
 */
export function getBeaconsByStatus(status: BeaconStatus): Beacon[] {
  return getAllBeacons().filter(b => b.status === status);
}

/**
 * Get beacons by listener ID
 */
export function getBeaconsByListener(listenerId: string): Beacon[] {
  return getAllBeacons().filter(b => b.listenerId === listenerId);
}

/**
 * Get active beacons
 */
export function getActiveBeacons(): Beacon[] {
  return getBeaconsByStatus('active');
}

/**
 * Update beacon callback time
 */
export function updateBeaconCallback(beaconId: string): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  beacon.lastCallback = new Date().toISOString();
  
  // Auto-reactivate dormant beacons that check in
  if (beacon.status === 'dormant') {
    beacon.status = 'active';
  }
  
  return true;
}

/**
 * Update beacon status
 */
export function updateBeaconStatus(beaconId: string, status: BeaconStatus): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  beacon.status = status;
  return true;
}

/**
 * Add task to beacon's queue
 */
export function addTaskToBeacon(
  beaconId: string,
  type: CommandType,
  command: string,
  parameters?: Record<string, unknown>,
  timeout?: number
): Task | null {
  const beacon = beacons.get(beaconId);
  if (!beacon || beacon.status === 'exited') return null;
  
  const task: Task = {
    id: generateUuid(),
    beaconId,
    type,
    command,
    parameters,
    status: 'queued',
    createdAt: new Date().toISOString(),
    timeout
  };
  
  beacon.tasks.push(task);
  return task;
}

/**
 * Get pending tasks for beacon
 */
export function getPendingTasks(beaconId: string): Task[] {
  const beacon = beacons.get(beaconId);
  if (!beacon) return [];
  
  return beacon.tasks.filter(t => t.status === 'queued' || t.status === 'sent');
}

/**
 * Complete a task
 */
export function completeTask(
  taskId: string,
  output: string,
  exitCode?: number
): boolean {
  for (const beacon of beacons.values()) {
    const task = beacon.tasks.find(t => t.id === taskId);
    if (task) {
      task.status = 'completed';
      task.completedAt = new Date().toISOString();
      task.result = {
        output,
        exitCode,
        duration: Date.now() - new Date(task.createdAt).getTime(),
        size: output.length
      };
      return true;
    }
  }
  return false;
}

/**
 * Mark task as sent
 */
export function markTaskSent(taskId: string): boolean {
  for (const beacon of beacons.values()) {
    const task = beacon.tasks.find(t => t.id === taskId);
    if (task) {
      task.status = 'sent';
      return true;
    }
  }
  return false;
}

/**
 * Remove beacon
 */
export function removeBeacon(beaconId: string): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  // Unregister from listener
  unregisterBeaconConnection(beacon.listenerId, beaconId);
  
  return beacons.delete(beaconId);
}

/**
 * Update beacon notes
 */
export function updateBeaconNotes(beaconId: string, notes: string): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  beacon.notes = notes;
  return true;
}

/**
 * Update beacon tags
 */
export function updateBeaconTags(beaconId: string, tags: string[]): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  beacon.tags = tags;
  return true;
}

/**
 * Update beacon sleep interval
 */
export function updateBeaconSleep(
  beaconId: string, 
  interval: SleepInterval
): boolean {
  const beacon = beacons.get(beaconId);
  if (!beacon) return false;
  
  beacon.sleepInterval = interval;
  return true;
}

/**
 * Check for dormant/inactive beacons based on sleep interval
 */
export function checkBeaconHealth(): void {
  const now = Date.now();
  
  for (const beacon of beacons.values()) {
    if (beacon.status === 'exited') continue;
    
    const lastCallback = new Date(beacon.lastCallback).getTime();
    const maxSleepTime = beacon.sleepInterval.base * (1 + beacon.sleepInterval.jitter / 100) * 3; // 3x max sleep
    
    if (now - lastCallback > maxSleepTime * 1000) {
      if (beacon.status === 'active') {
        beacon.status = 'dormant';
      } else if (beacon.status === 'dormant' && now - lastCallback > maxSleepTime * 1000 * 10) {
        beacon.status = 'lost';
      }
    }
  }
}

/**
 * Get beacon summary statistics
 */
export function getBeaconSummary(): {
  total: number;
  byStatus: Record<BeaconStatus, number>;
  byArchitecture: Record<string, number>;
  byOS: Record<string, number>;
  pendingTasks: number;
} {
  const all = getAllBeacons();
  
  const byStatus: Record<string, number> = {
    active: 0,
    inactive: 0,
    dormant: 0,
    lost: 0,
    exited: 0
  };
  
  const byArchitecture: Record<string, number> = {};
  const byOS: Record<string, number> = {};
  let pendingTasks = 0;
  
  for (const beacon of all) {
    byStatus[beacon.status] = (byStatus[beacon.status] || 0) + 1;
    
    const arch = beacon.systemInfo.architecture;
    byArchitecture[arch] = (byArchitecture[arch] || 0) + 1;
    
    const os = beacon.systemInfo.os.split(' ')[0]; // Take first word
    byOS[os] = (byOS[os] || 0) + 1;
    
    pendingTasks += beacon.tasks.filter(t => t.status === 'queued').length;
  }
  
  return {
    total: all.length,
    byStatus: byStatus as Record<BeaconStatus, number>,
    byArchitecture,
    byOS,
    pendingTasks
  };
}

/**
 * Search beacons by various criteria
 */
export function searchBeacons(criteria: {
  hostname?: string;
  username?: string;
  internalIp?: string;
  os?: string;
  architecture?: string;
  tag?: string;
}): Beacon[] {
  let results = getAllBeacons();
  
  if (criteria.hostname) {
    results = results.filter(b => 
      b.sessionInfo.hostname.toLowerCase().includes(criteria.hostname!.toLowerCase())
    );
  }
  
  if (criteria.username) {
    results = results.filter(b =>
      b.sessionInfo.username.toLowerCase().includes(criteria.username!.toLowerCase())
    );
  }
  
  if (criteria.internalIp) {
    results = results.filter(b =>
      b.sessionInfo.internalIp.includes(criteria.internalIp!)
    );
  }
  
  if (criteria.os) {
    results = results.filter(b =>
      b.systemInfo.os.toLowerCase().includes(criteria.os!.toLowerCase())
    );
  }
  
  if (criteria.architecture) {
    results = results.filter(b =>
      b.systemInfo.architecture === criteria.architecture
    );
  }
  
  if (criteria.tag) {
    results = results.filter(b =>
      b.tags.some(t => t.toLowerCase().includes(criteria.tag!.toLowerCase()))
    );
  }
  
  return results;
}
