/**
 * Network Discovery API Endpoint
 * 
 * One-click network discovery and infrastructure mapping
 * Features:
 * - Local network device discovery
 * - Port scanning
 * - Service detection
 * - OS fingerprinting hints
 * - Infrastructure visualization data
 */

import { NextRequest, NextResponse } from 'next/server';
import * as net from 'net';
import * as dns from 'dns';
import * as os from 'os';

// ============================================================================
// TYPES
// ============================================================================

interface DiscoveredDevice {
  ip: string;
  hostname?: string;
  macAddress?: string;
  status: 'online' | 'offline' | 'unknown';
  latency?: number;
  ports: PortInfo[];
  osGuess?: string;
  services: string[];
  firstSeen: Date;
  type: 'server' | 'workstation' | 'router' | 'mobile' | 'iot' | 'unknown';
}

interface PortInfo {
  port: number;
  status: 'open' | 'closed' | 'filtered';
  service?: string;
  banner?: string;
}

interface DiscoveryResult {
  scanId: string;
  startTime: Date;
  endTime?: Date;
  status: 'running' | 'completed' | 'error';
  targetNetwork: string;
  totalDevices: number;
  onlineDevices: number;
  devices: DiscoveredDevice[];
  summary: {
    servers: number;
    workstations: number;
    routers: number;
    mobileDevices: number;
    iotDevices: number;
    openPorts: number;
    services: Record<string, number>;
  };
}

interface NetworkInterface {
  name: string;
  address: string;
  netmask: string;
  family: string;
  mac: string;
  internal: boolean;
}

// ============================================================================
// COMMON PORTS TO SCAN
// ============================================================================

const COMMON_PORTS = [
  // Web Services
  { port: 80, service: 'HTTP', category: 'web' },
  { port: 443, service: 'HTTPS', category: 'web' },
  { port: 8080, service: 'HTTP-Alt', category: 'web' },
  { port: 8443, service: 'HTTPS-Alt', category: 'web' },
  { port: 3000, service: 'Dev-Server', category: 'dev' },
  { port: 3001, service: 'Dev-Server-2', category: 'dev' },
  
  // Remote Access
  { port: 22, service: 'SSH', category: 'remote' },
  { port: 23, service: 'Telnet', category: 'remote' },
  { port: 3389, service: 'RDP', category: 'remote' },
  { port: 5900, service: 'VNC', category: 'remote' },
  
  // Database
  { port: 3306, service: 'MySQL', category: 'database' },
  { port: 5432, service: 'PostgreSQL', category: 'database' },
  { port: 1433, service: 'MSSQL', category: 'database' },
  { port: 27017, service: 'MongoDB', category: 'database' },
  { port: 6379, service: 'Redis', category: 'database' },
  { port: 5672, service: 'RabbitMQ', category: 'message' },
  
  // File/Print
  { port: 21, service: 'FTP', category: 'file' },
  { port: 445, service: 'SMB', category: 'file' },
  { port: 139, service: 'NetBIOS', category: 'file' },
  
  // Mail
  { port: 25, service: 'SMTP', category: 'mail' },
  { port: 110, service: 'POP3', category: 'mail' },
  { port: 143, service: 'IMAP', category: 'mail' },
  { port: 993, service: 'IMAPS', category: 'mail' },
  
  // DNS/DHCP
  { port: 53, service: 'DNS', category: 'network' },
  { port: 67, service: 'DHCP', category: 'network' },
  
  // Directory Services
  { port: 389, service: 'LDAP', category: 'directory' },
  { port: 636, service: 'LDAPS', category: 'directory' },
  { port: 88, service: 'Kerberos', category: 'directory' },
  
  // Other Common
  { port: 135, service: 'RPC', category: 'windows' },
  { port: 161, service: 'SNMP', category: 'network' },
  { port: 9100, service: 'Printer', category: 'printer' },
  { port: 5000, service: 'UPnP', category: 'iot' },
  { port: 1883, service: 'MQTT', category: 'iot' },
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Get local network interfaces
 */
function getNetworkInterfaces(): NetworkInterface[] {
  const interfaces = os.networkInterfaces();
  const result: NetworkInterface[] = [];
  
  for (const [name, addrs] of Object.entries(interfaces)) {
    if (!addrs) continue;
    
    for (const addr of addrs) {
      if (addr.family === 'IPv4' && !addr.internal) {
        result.push({
          name,
          address: addr.address,
          netmask: addr.netmask,
          family: addr.family,
          mac: addr.mac || 'Unknown',
          internal: addr.internal,
        });
      }
    }
  }
  
  return result;
}

/**
 * Get local IP address (first non-internal IPv4)
 */
function getLocalIP(): string {
  const interfaces = getNetworkInterfaces();
  return interfaces.length > 0 ? interfaces[0].address : '127.0.0.1';
}

/**
 * Calculate network range from IP and subnet mask
 */
function getNetworkRange(ip: string, netmask: string): { network: string; broadcast: string; cidr: string } {
  const ipParts = ip.split('.').map(Number);
  const maskParts = netmask.split('.').map(Number);
  
  const network = ipParts.map((part, i) => part & maskParts[i]).join('.');
  const broadcast = ipParts.map((part, i) => part | (~maskParts[i] & 255)).join('.');
  
  // Calculate CIDR notation
  let cidr = 0;
  for (const part of maskParts) {
    let binary = part.toString(2);
    cidr += binary.split('1').length - 1;
  }
  
  return { network, broadcast, cidr: `${network}/${cidr}` };
}

/**
 * Generate list of IPs to scan (limited to /24 or smaller)
 */
function generateIPList(network: string, maxIPs: number = 256): string[] {
  const parts = network.split('.');
  const base = `${parts[0]}.${parts[1]}.${parts[2]}`;
  const ips: string[] = [];
  
  for (let i = 1; i < Math.min(maxIPs, 255); i++) {
    ips.push(`${base}.${i}`);
  }
  
  return ips;
}

/**
 * Check if host is reachable (ping-like check)
 */
async function isHostReachable(host: string, timeout: number = 2000): Promise<{ reachable: boolean; latency: number }> {
  return new Promise((resolve) => {
    const start = Date.now();
    
    // Try TCP connection to common port
    const socket = new net.Socket();
    socket.setTimeout(timeout);
    
    socket.on('connect', () => {
      const latency = Date.now() - start;
      socket.destroy();
      resolve({ reachable: true, latency });
    });
    
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ reachable: false, latency: -1 });
    });
    
    socket.on('error', () => {
      resolve({ reachable: false, latency: -1 });
    });
    
    socket.connect(80, host); // Try HTTP port as basic connectivity test
  });
}

/**
 * Scan specific ports on a host
 */
async function scanPorts(host: string, portsToScan: typeof COMMON_PORTS, timeout: number = 1000): Promise<PortInfo[]> {
  const results: PortInfo[] = [];
  
  const scanPromises = portsToScan.map(({ port, service }) => {
    return new Promise<PortInfo>((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(timeout);
      
      const startTime = Date.now();
      
      socket.on('connect', () => {
        const latency = Date.now() - startTime;
        socket.destroy();
        
        resolve({
          port,
          status: 'open',
          service,
          banner: `Responded in ${latency}ms`,
        });
      });
      
      socket.on('timeout', () => {
        socket.destroy();
        resolve({ port, status: 'filtered', service });
      });
      
      socket.on('error', () => {
        resolve({ port, status: 'closed', service });
      });
      
      socket.connect(port, host);
    });
  });
  
  const resultsArray = await Promise.allSettled(scanPromises);
  
  resultsArray.forEach(result => {
    if (result.status === 'fulfilled') {
      results.push(result.value);
    }
  });
  
  return results.filter(p => p.status === 'open');
}

/**
 * Try reverse DNS lookup
 */
async function lookupHostname(ip: string): Promise<string | undefined> {
  return new Promise((resolve) => {
    dns.reverse(ip, (err, hostnames) => {
      if (err || !hostnames || hostnames.length === 0) {
        resolve(undefined);
      } else {
        resolve(hostnames[0]);
      }
    });
  });
}

/**
 * Guess device type based on open ports
 */
function guessDeviceType(ports: PortInfo[], hostname?: string): DiscoveredDevice['type'] {
  const openPortNumbers = ports.map(p => p.port);
  
  // Router indicators
  if ([80, 443, 8080].some(p => openPortNumbers.includes(p)) && hostname?.toLowerCase().includes('router')) {
    return 'router';
  }
  
  // Server indicators
  if ([22, 80, 443, 3306, 5432].filter(p => openPortNumbers.includes(p)).length >= 2) {
    return 'server';
  }
  
  // Workstation indicators
  if ([3389, 445, 139, 135].some(p => openPortNumbers.includes(p))) {
    return 'workstation';
  }
  
  // IoT/Mobile indicators
  if ([5000, 1883, 5353].some(p => openPortNumbers.includes(p))) {
    return 'iot';
  }
  
  // Dev server
  if ([3000, 3001, 8000, 9000].some(p => openPortNumbers.includes(p))) {
    return 'server';
  }
  
  return 'unknown';
}

/**
 * Guess OS based on ports and behavior
 */
function guessOS(ports: PortInfo[]): string | undefined {
  const openPortNumbers = ports.map(p => p.port);
  
  if ([135, 139, 445, 3389].some(p => openPortNumbers.includes(p))) {
    return 'Windows';
  }
  
  if (openPortNumbers.includes(22) && !openPortNumbers.includes(135)) {
    return 'Linux/Unix';
  }
  
  return undefined;
}

// ============================================================================
// IN-MEMORY STORAGE FOR SCAN RESULTS
// ============================================================================

const activeScans = new Map<string, DiscoveryResult>();
const completedScans = new Map<string, DiscoveryResult>();

// ============================================================================
// API HANDLERS
// ============================================================================

/**
 * GET /api/discovery - Get discovery info or results
 */
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const action = searchParams.get('action');
    const scanId = searchParams.get('scanId');
    
    // Get network info
    if (action === 'network-info') {
      const interfaces = getNetworkInterfaces();
      const localIP = getLocalIP();
      
      const networks = interfaces.map(iface => ({
        ...iface,
        range: getNetworkRange(iface.address, iface.netmask),
      }));
      
      return NextResponse.json({
        localIP,
        interfaces: networks,
        timestamp: new Date().toISOString(),
      });
    }
    
    // Get specific scan result
    if (scanId && action === 'result') {
      const scan = activeScans.get(scanId) || completedScans.get(scanId);
      if (!scan) {
        return NextResponse.json({ error: 'Scan not found' }, { status: 404 });
      }
      return NextResponse.json(scan);
    }
    
    // Get all completed scans
    if (action === 'history') {
      return NextResponse.json({
        scans: Array.from(completedScans.values()).slice(-10).reverse(),
      });
    }
    
    // Default: return status
    return NextResponse.json({
      activeScans: activeScans.size,
      completedScans: completedScans.size,
      message: 'Use POST to start a new discovery scan',
    });
    
  } catch (error: any) {
    console.error('[DISCOVERY API] Error:', error);
    return NextResponse.json(
      { error: error.message || 'Discovery failed' },
      { status: 500 }
    );
  }
}

/**
 * POST /api/discovery - Start a new discovery scan
 * Body: { type: 'quick' | 'full', target?: string, ports?: string[] }
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { type = 'quick', target, ports } = body;
    
    const scanId = `scan-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    const localIP = getLocalIP();
    const interfaces = getNetworkInterfaces();
    
    // Determine target network
    let targetNetwork: string;
    let targetIPs: string[];
    
    if (target) {
      // Single target or custom network
      if (target.includes('/')) {
        // CIDR notation - extract network
        const [network] = target.split('/');
        targetNetwork = network;
        targetIPs = generateIPList(network, type === 'quick' ? 50 : 256);
      } else if (target.match(/^\d+\.\d+\.\d+\.\d+$/)) {
        // Single IP
        targetNetwork = target;
        targetIPs = [target];
      } else {
        // Hostname - resolve it
        targetNetwork = target;
        targetIPs = [target];
      }
    } else {
      // Auto-detect local network
      const primaryInterface = interfaces.find(i => !i.internal) || interfaces[0];
      if (primaryInterface) {
        const range = getNetworkRange(primaryInterface.address, primaryInterface.netmask);
        targetNetwork = range.cidr;
        targetIPs = generateIPList(range.network, type === 'quick' ? 50 : 256);
      } else {
        targetNetwork = '127.0.0.1';
        targetIPs = ['127.0.0.1'];
      }
    }
    
    // Determine ports to scan
    let portsToScan = COMMON_PORTS;
    if (ports && Array.isArray(ports)) {
      const portNums = ports.map(Number).filter(n => n > 0 && n <= 65535);
      portsToScan = COMMON_PORTS.filter(p => portNums.includes(p.port));
    }
    
    // Create scan record
    const scan: DiscoveryResult = {
      scanId,
      startTime: new Date(),
      status: 'running',
      targetNetwork,
      totalDevices: targetIPs.length,
      onlineDevices: 0,
      devices: [],
      summary: {
        servers: 0,
        workstations: 0,
        routers: 0,
        mobileDevices: 0,
        iotDevices: 0,
        openPorts: 0,
        services: {},
      },
    };
    
    activeScans.set(scanId, scan);
    
    // Run scan asynchronously
    runDiscoveryScan(scanId, targetIPs, portsToScan, type === 'full').catch(console.error);
    
    return NextResponse.json({
      scanId,
      message: `Discovery scan started`,
      targetNetwork,
      devicesToScan: targetIPs.length,
      portsToCheck: portsToScan.length,
      estimatedTime: type === 'quick' ? '30-60 seconds' : '2-5 minutes',
    }, { status: 202 });
    
  } catch (error: any) {
    console.error('[DISCOVERY API] Error:', error);
    return NextResponse.json(
      { error: error.message || 'Failed to start discovery' },
      { status: 500 }
    );
  }
}

/**
 * DELETE /api/discovery - Cancel a scan or clear history
 */
export async function DELETE(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const scanId = searchParams.get('scanId');
    
    if (scanId) {
      const deleted = activeScans.delete(scanId);
      completedScans.delete(scanId);
      return NextResponse.json({ 
        message: deleted ? 'Scan cancelled' : 'Scan not found',
        scanId 
      });
    }
    
    // Clear all
    activeScans.clear();
    completedScans.clear();
    
    return NextResponse.json({ message: 'All scans cleared' });
    
  } catch (error: any) {
    return NextResponse.json(
      { error: error.message },
      { status: 500 }
    );
  }
}

// ============================================================================
// ASYNC SCAN FUNCTION
// ============================================================================

async function runDiscoveryScan(
  scanId: string,
  targets: string[],
  portsToScan: typeof COMMON_PORTS,
  fullScan: boolean
): Promise<void> {
  const scan = activeScans.get(scanId);
  if (!scan) return;
  
  const concurrency = fullScan ? 20 : 10;
  const discoveredDevices: DiscoveredDevice[] = [];
  
  console.log(`[DISCOVERY] Starting scan ${scanId} for ${targets.length} targets`);
  
  // Process targets in batches
  for (let i = 0; i < targets.length; i += concurrency) {
    const batch = targets.slice(i, i + concurrency);
    
    const results = await Promise.allSettled(
      batch.map(async (target) => {
        // Skip our own IP for now (we know we're here)
        if (target === '127.0.0.1' || target === '::1') {
          return null;
        }
        
        // Check reachability
        const { reachable, latency } = await isHostReachable(target);
        
        if (!reachable) {
          return null;
        }
        
        // Get hostname
        const hostname = await lookupHostname(target).catch(() => undefined);
        
        // Scan ports
        const openPorts = await scanPorts(target, portsToScan);
        
        // Only include devices with at least one open port or known important hosts
        if (openPorts.length === 0 && fullScan === false) {
          return null;
        }
        
        const device: DiscoveredDevice = {
          ip: target,
          hostname,
          status: 'online',
          latency,
          ports: openPorts,
          services: openPorts.map(p => p.service || `port-${p.port}`),
          osGuess: guessOS(openPorts),
          type: guessDeviceType(openPorts, hostname),
          firstSeen: new Date(),
        };
        
        return device;
      })
    );
    
    // Process results
    for (const result of results) {
      if (result.status === 'fulfilled' && result.value) {
        discoveredDevices.push(result.value);
        
        // Update summary
        const device = result.value;
        switch (device.type) {
          case 'server': scan.summary.servers++; break;
          case 'workstation': scan.summary.workstations++; break;
          case 'router': scan.summary.routers++; break;
          case 'mobile': scan.summary.mobileDevices++; break;
          case 'iot': scan.summary.iotDevices++; break;
        }
        
        scan.summary.openPorts += device.ports.length;
        device.services.forEach(service => {
          scan.summary.services[service] = (scan.summary.services[service] || 0) + 1;
        });
      }
    }
    
    // Update progress
    scan.devices = [...discoveredDevices];
    scan.onlineDevices = discoveredDevices.length;
  }
  
  // Finalize scan
  scan.status = 'completed';
  scan.endTime = new Date();
  scan.totalDevices = targets.length;
  
  // Move to completed scans
  activeScans.delete(scanId);
  completedScans.set(scanId, scan);
  
  // Keep only last 20 completed scans
  if (completedScans.size > 20) {
    const oldestKey = completedScans.keys().next().value;
    if (oldestKey) completedScans.delete(oldestKey);
  }
  
  console.log(`[DISCOVERY] Scan ${scanId} complete: ${discoveredDevices.length} devices found`);
}
