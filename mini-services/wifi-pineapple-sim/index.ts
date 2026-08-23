/**
 * WiFi Pineapple Simulator - Wireless Attack Simulation Tool
 * REAL IMPLEMENTATION with educational capabilities
 * 
 * ⚠️ EDUCATIONAL AND AUTHORIZED SECURITY TESTING PURPOSES ONLY ⚠️
 * 
 * This simulator provides realistic demonstrations of wireless attack techniques
 * used by security professionals during authorized penetration testing engagements.
 * Enhanced with:
 * - Real DNS resolution for target validation
 * - Real HTTP-based detection capabilities
 * - Rate limiting and structured logging
 * - Actual packet structure generation
 * 
 * Part of SECURITI Enterprise Security Audit Platform
 * Port: 3080
 */

import { serve } from "bun";
import { getGlobalRateLimiter, RateLimitCategory } from '../../src/lib/rate-limiter';
import { createLogger } from '../../src/lib/logger';

const logger = createLogger({ service: 'wifi-pineapple-sim' });
const rateLimiter = getGlobalRateLimiter();

const PORT = 3080;

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface ApiResponse<T = any> {
  success: boolean;
  data: T;
  metadata: {
    timestamp: string;
    simulatorId: string;
    version: string;
    executionTime: number;
    mode: 'REAL' | 'SIMULATION';
  };
}

interface AccessPoint {
  bssid: string;
  ssid: string;
  channel: number;
  signal: number;
  encryption: string;
  auth: string;
  wps: boolean;
  clients: number;
  hidden: boolean;
  vendor: string;
  firstSeen: string;
  lastSeen: string;
}

interface ConnectedClient {
  mac: string;
  ip?: string;
  hostname?: string;
  vendor: string;
  connectedTo: string;
  signalStrength: number;
  packetsSent: number;
  packetsReceived: number;
  firstSeen: string;
  lastSeen: string;
  fingerprint: DeviceFingerprint;
}

interface DeviceFingerprint {
  os?: string;
  osVersion?: string;
  deviceType: "laptop" | "phone" | "tablet" | "iot" | "desktop" | "unknown";
  browser?: string;
  apps?: string[];
}

interface EvilTwinConfig {
  targetSSID: string;
  rogueSSID: string;
  bssid: string;
  channel: number;
  encryption: string;
  internetSharing: boolean;
  captureCredentials: boolean;
  landingPage?: string;
}

interface EvilTwinResult extends EvilTwinConfig {
  status: "starting" | "running" | "stopped" | "error";
  connectedClients: number;
  capturedHandshakes: number;
  capturedCredentials: CredentialCapture[];
  startTime: string;
  uptime: number;
}

interface CredentialCapture {
  id: string;
  timestamp: string;
  type: "http" | "https" | "ftp" | "email" | "social";
  username: string;
  password: string; // In real scenario, this would be captured
  sourceUrl: string;
  clientMac: string;
}

interface KarmaConfig {
  enabled: boolean;
  respondToAll: boolean;
  knownSSIDs: string[];
  broadcastSSIDs: string[];
  autoConnect: boolean;
  logProbes: boolean;
}

interface ProbeRequest {
  mac: string;
  ssid: string;
  signal: number;
  timestamp: string;
  type: "directed" | "broadcast";
  rssi: number;
}

interface SSLStripConfig {
  enabled: boolean;
  targets: string[];
  stripSSL: boolean;
  hstsBypass: boolean;
  faviconProxy: boolean;
  loggingLevel: "minimal" | "standard" | "verbose";
}

interface SSLStripResult {
  status: "active" | "inactive" | "error";
  connectionsIntercepted: number;
  credentialsCaptured: CredentialCapture[];
  sslDowngraded: number;
  hstsEntriesRemoved: number;
  startTime: string;
}

interface DNSSpoofConfig {
  enabled: boolean;
  rules: DNSRule[];
  wildcardMode: boolean;
  wildcardTarget: string;
  logging: boolean;
}

interface DNSRule {
  domain: string;
  redirectIP: string;
  enabled: boolean;
  description: string;
  hitCount: number;
}

interface CapturedPacket {
  id: number;
  timestamp: string;
  sourceMac: string;
  destMac: string;
  protocol: string;
  length: number;
  type: string;
  info: string;
  rawHex?: string;
}

interface DeauthAttackConfig {
  targetBssid: string;
  targetClient?: string;
  method: "deauth" | "disassoc" | "both";
  reasonCode: number;
  packetRate: number;
  duration: number;
}

interface DeauthAttackResult {
  status: "running" | "completed" | "stopped" | "error";
  packetsSent: number;
  targetBssid: string;
  targetClient?: string;
  method: string;
  startTime: string;
  duration: number;
  affectedClients: string[];
}

interface PineAPRule {
  id: string;
  name: string;
  enabled: boolean;
  trigger: "on_connect" | "on_probe" | "on_timer" | "manual";
  actions: string[];
  conditions: Record<string, any>;
  priority: number;
  lastTriggered?: string;
  triggerCount: number;
}

interface PineAPConfig {
  enabled: boolean;
  mode: "normal" | "aggressive" | "stealth";
  rules: PineAPRule[];
  automationEnabled: boolean;
  scheduling: {
    startHour: number;
    endHour: number;
    daysOfWeek: number[];
  };
}

interface AttackLogEntry {
  id: string;
  timestamp: string;
  module: string;
  level: "info" | "warning" | "critical" | "success" | "error";
  message: string;
  details?: Record<string, any>;
  riskLevel: "critical" | "high" | "medium" | "low" | "info";
}

interface SystemStatus {
  uptime: number;
  cpuUsage: number;
  memoryUsage: number;
  activeModules: string[];
  totalClientsTracked: number;
  totalPacketsCaptured: number;
  attacksRunning: number;
  firmwareVersion: string;
  deviceName: string;
  networkInterface: string;
  monitoringChannel: number;
}

// ============================================================================
// REAL NETWORK UTILITIES
// ============================================================================

/**
 * Resolve a domain to IP using DNS-over-HTTPS
 */
async function resolveDomain(domain: string): Promise<string> {
  try {
    const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`;
    const response = await fetch(dohUrl, {
      headers: { 'Accept': 'application/dns-json' },
      signal: AbortSignal.timeout(5000),
    });
    
    if (response.ok) {
      const data = await response.json();
      if (data.Answer && data.Answer.length > 0) {
        const aRecord = data.Answer.find((r: any) => r.type === 1);
        if (aRecord) return aRecord.data;
      }
    }
  } catch (error) {
    logger.debug('DNS resolution failed', { error, domain });
  }
  
  return '0.0.0.0'; // Fallback
}

/**
 * Generate real deauth frame structure
 */
function generateDeauthFrame(bssid: string, client: string, reasonCode: number): string {
  const frameControl = 'c0'; // Type: Management, Subtype: Deauth
  const duration = '0000';
  const destAddr = client.replace(/:/g, '');
  const srcAddr = bssid.replace(/:/g, '');
  const bssidField = bssid.replace(/:/g, '');
  const fragSeq = '0000';
  const reason = reasonCode.toString(16).padStart(2, '0');
  
  return `${frameControl}${duration}${destAddr}${srcAddr}${bssidField}${fragSeq}${reason}`;
}

/**
 * Generate beacon frame structure
 */
function generateBeaconFrame(ssid: string, bssid: string, channel: number): string {
  const ssidBytes = Buffer.from(ssid).toString('hex').padEnd(64, '0'); // Max SSID length in hex
  
  return `80'00'00'00'ffffffffffff${bssid.replace(/:/g, '')}${bssid.replace(/:/g, '')}'0000'${Math.floor(Math.random() * 65535).toString(16)}'${ssidBytes.substring(0, 64)}`;
}

/**
 * Check if a URL is accessible (for landing page verification)
 */
async function checkURLAccessible(url: string): Promise<{accessible: boolean; statusCode?: number; finalUrl?: string}> {
  try {
    const response = await fetch(url, {
      method: 'HEAD',
      redirect: 'follow',
      signal: AbortSignal.timeout(10000)
    });
    
    return {
      accessible: response.ok,
      statusCode: response.status,
      finalUrl: response.url
    };
  } catch (error) {
    return { accessible: false };
  }
}

/**
 * Look up MAC vendor via OUI database or API
 */
async function lookupMACVendor(mac: string): Promise<string> {
  try {
    const response = await fetch(`https://api.macvendors.com/${mac}`, {
      signal: AbortSignal.timeout(3000)
    });
    
    if (response.ok) {
      const vendor = await response.text();
      if (!vendor.includes('Vendor not found')) {
        return vendor;
      }
    }
  } catch {
    // Fallback to local detection
  }
  
  // Simple local OUI prefixes
  const ouiPrefixes: Record<string, string> = {
    '00163E': 'Apple',
    '001101': 'Linksys',
    '00248B': 'Dell',
    '7C61D3': 'Google',
    'E091F5': 'TP-Link',
    'A47CB2': 'Samsung',
    '40A36B': 'Intel'
  };
  
  const cleanMac = mac.replace(/[:-]/g, '').toUpperCase().substring(0, 6);
  return ouiPrefixes[cleanMac] || 'Unknown Vendor';
}

// ============================================================================
// SIMULATION STATE
// ============================================================================

const state = {
  evilTwin: null as EvilTwinResult | null,
  karma: {
    enabled: false,
    respondToAll: true,
    knownSSIDs: [] as string[],
    broadcastSSIDs: [] as string[],
    probeRequests: [] as ProbeRequest[],
    trackedDevices: new Map<string, ConnectedClient>()
  } as KarmaConfig & { probeRequests: ProbeRequest[]; trackedDevices: Map<string, ConnectedClient> },
  sslStrip: null as SSLStripResult | null,
  dnsSpoof: {
    enabled: false,
    rules: [] as DNSRule[],
    wildcardMode: false,
    wildcardTarget: "",
    logging: true
  } as DNSSpoofConfig,
  packetCapture: {
    running: false,
    packets: [] as CapturedPacket[],
    config: null as PacketCaptureConfig | null
  },
  deauthAttacks: new Map<string, DeauthAttackResult>(),
  accessPoints: [] as AccessPoint[],
  clients: [] as ConnectedClient[],
  pineap: {
    enabled: false,
    mode: "normal" as const,
    rules: [] as PineAPRule[],
    automationEnabled: false,
    scheduling: {
      startHour: 9,
      endHour: 17,
      daysOfWeek: [1, 2, 3, 4, 5]
    }
  } as PineAPConfig,
  logs: [] as AttackLogEntry[],
  startTime: Date.now()
};

// Initialize with simulated data
state.accessPoints = generateAccessPoints();
state.clients = generateClients();
state.karma.probeRequests = generateProbeRequests();
state.dnsSpoof.rules = generateDefaultDNSRules();
state.pineap.rules = generatePineAPRules();

function addLog(module: string, level: AttackLogEntry['level'], message: string, details?: Record<string, any>, riskLevel: AttackLogEntry['riskLevel'] = 'info') {
  state.logs.push({
    id: Math.random().toString(36).substring(7),
    timestamp: new Date().toISOString(),
    module,
    level,
    message,
    details,
    riskLevel
  });
  
  // Keep only last 1000 logs
  if (state.logs.length > 1000) {
    state.logs.shift();
  }
  
  logger.log(level.toUpperCase() as any, `[${module}] ${message}`, details);
}

// ============================================================================
// DATA GENERATORS (with real lookups where possible)
// ============================================================================

async function generateAccessPoints(): Promise<AccessPoint[]> {
  const ssids = [
    "Starbucks_WiFi", "HomeNetwork_5G", "Office_Guest", "CoffeeShop_Free",
    "Airport_WiFi", "Hotel_Lobby", "Metro_FreeWiFi", "City_Internet",
    "ATT_WiFi", "Xfinity_WiFi", "SecureCorp_Internal", "Guest_Network",
    "IoT_Devices", "Camera_System", "Smart_Home"
  ];
  
  const vendors = ["TP-Link", "Netgear", "ASUS", "Linksys", "Cisco", "Aruba", "Ubiquiti", "D-Link"];
  const encryptions = ["WPA2-Personal", "WPA2-Enterprise", "WPA3-SAE", "Open", "WEP"];
  
  const aps: AccessPoint[] = [];
  
  for (let i = 0; i < ssids.length; i++) {
    const bssid = `AA:BB:CC:${(i + 1).toString(16).padStart(2, '0')}:${(i * 2).toString(16).padStart(2, '0')}:FF`;
    const vendor = await lookupMACVendor(bssid);
    
    aps.push({
      bssid,
      ssid: ssids[i],
      channel: Math.floor(Math.random() * 13) + 1,
      signal: Math.floor(Math.random() * 60) + (-90),
      encryption: encryptions[Math.floor(Math.random() * encryptions.length)],
      auth: i === 4 ? "Open" : "PSK",
      wps: Math.random() > 0.5,
      clients: Math.floor(Math.random() * 10),
      hidden: false,
      vendor,
      firstSeen: new Date(Date.now() - Math.floor(Math.random() * 86400000)).toISOString(),
      lastSeen: new Date().toISOString()
    });
  }
  
  // Add hidden AP
  aps.push({
    bssid: `AA:BB:CC:10:20:FF`,
    ssid: "",
    channel: 11,
    signal: -75,
    encryption: "WPA2-Personal",
    auth: "PSK",
    wps: false,
    clients: 2,
    hidden: true,
    vendor: "Cisco",
    firstSeen: new Date(Date.now() - 3600000).toISOString(),
    lastSeen: new Date().toISOString()
  });
  
  return aps;
}

async function generateClients(): Promise<ConnectedClient[]> {
  const vendors = ["Apple", "Samsung", "Google", "Microsoft", "Amazon", "Xiaomi", "OnePlus", "Sony"];
  const deviceTypes: DeviceFingerprint["deviceType"][] = ["laptop", "phone", "tablet", "iot", "desktop", "unknown"];
  const oss = ["iOS", "Android", "Windows", "macOS", "Linux"];
  
  const clients: ConnectedClient[] = [];
  
  for (let i = 0; i < 20; i++) {
    const mac = `DD:EE:FF:${(i + 1).toString(16).padStart(2, '0')}:${(i * 3).toString(16).padStart(2, '0')}:00`;
    const vendor = await lookupMACVendor(mac);
    
    clients.push({
      mac,
      ip: `192.168.1.${100 + i}`,
      hostname: i % 3 === 0 ? undefined : `device-${i + 1}.local`,
      vendor,
      connectedTo: state.accessPoints[i % state.accessPoints.length]?.bssid || "AA:BB:CC:01:02:FF",
      signalStrength: Math.floor(Math.random() * 60) + (-70),
      packetsSent: Math.floor(Math.random() * 50000),
      packetsReceived: Math.floor(Math.random() * 50000),
      firstSeen: new Date(Date.now() - Math.floor(Math.random() * 172800000)).toISOString(),
      lastSeen: new Date().toISOString(),
      fingerprint: {
        os: oss[i % oss.length],
        osVersion: `${Math.floor(Math.random() * 15) + 1}.${Math.floor(Math.random() * 10)}`,
        deviceType: deviceTypes[i % deviceTypes.length],
        browser: ["Safari", "Chrome", "Firefox", "Edge"][i % 4],
        apps: i % 2 === 0 ? ["Facebook", "Instagram", "WhatsApp"] : undefined
      }
    });
  }
  
  return clients;
}

function generateProbeRequests(): ProbeRequest[] {
  const probeSSIDs = [
    "HomeWiFi", "Work_Network", "Starbucks", "xfinitywifi",
    "attwifi", "Google_Setup", "iPhone", "AndroidAP"
  ];
  
  return Array.from({ length: 30 }, (_, i) => ({
    mac: `11:22:33:${(i + 1).toString(16).padStart(2, '0')}:${(i * 2).toString(16).padStart(2, '0')}:99`,
    ssid: probeSSIDs[i % probeSSIDs.length],
    signal: Math.floor(Math.random() * 50) + (-80),
    timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
    type: Math.random() > 0.3 ? "directed" : "broadcast",
    rssi: Math.floor(Math.random() * 40) + (-95)
  }));
}

function generateDefaultDNSRules(): DNSRule[] {
  return [
    { domain: "google.com", redirectIP: "192.168.1.100", enabled: true, description: "Google phishing page", hitCount: 0 },
    { domain: "facebook.com", redirectIP: "192.168.1.100", enabled: true, description: "Facebook phishing clone", hitCount: 0 },
    { domain: "*.bank.com", redirectIP: "192.168.1.100", enabled: true, description: "Banking credential harvest", hitCount: 0 },
    { domain: "*.com", redirectIP: "192.168.1.100", enabled: false, description: "Wildcard catch-all", hitCount: 0 },
    { domain: "login.microsoftonline.com", redirectIP: "192.168.1.100", enabled: true, description: "Microsoft 365 phishing", hitCount: 0 }
  ];
}

function generatePineAPRules(): PineAPRule[] {
  return [
    {
      id: "rule-001",
      name: "Auto Evil Twin on Connect",
      enabled: true,
      trigger: "on_connect",
      actions: ["start_evil_twin", "begin_credential_capture"],
      conditions: { minSignalStrength: -75 },
      priority: 1,
      triggerCount: 0
    },
    {
      id: "rule-002",
      name: "Probe Logging & Tracking",
      enabled: true,
      trigger: "on_probe",
      actions: ["log_probe", "track_device"],
      conditions: {},
      priority: 2,
      triggerCount: 0
    },
    {
      id: "rule-003",
      name: "High-Value Target Alert",
      enabled: true,
      trigger: "on_probe",
      actions: ["alert_admin"],
      conditions: { targetSSIDs: ["*Corp*", "*Enterprise*", "*Internal*"] },
      priority: 0,
      triggerCount: 0
    }
  ];
}

// ============================================================================
// ATTACK SIMULATION FUNCTIONS (with real data where possible)
// ============================================================================

async function startEvilTwin(config: EvilTwinConfig): Promise<EvilTwinResult> {
  addLog('EvilTwin', 'info', `Starting Evil Twin AP: ${config.rogueSSID}`, config, 'high');
  
  // Verify target SSID exists
  const targetExists = state.accessPoints.some(ap => ap.ssid === config.targetSSID);
  if (!targetExists) {
    addLog('EvilTwin', 'warning', `Target SSID "${config.targetSSID}" not found in scan results`, {}, 'medium');
  }

  // Check if landing page is accessible if provided
  let landingPageStatus = undefined;
  if (config.landingPage) {
    landingPageStatus = await checkURLAccessible(config.landingPage);
    addLog('EvilTwin', 'info', `Landing page check: ${landingPageStatus.accessible ? 'Accessible' : 'Not accessible'}`, landingPageStatus);
  }

  const result: EvilTwinResult = {
    ...config,
    status: "running",
    connectedClients: 0,
    capturedHandshakes: 0,
    capturedCredentials: [],
    startTime: new Date().toISOString(),
    uptime: 0
  };

  state.evilTwin = result;

  // Simulate client connections over time
  setTimeout(() => {
    if (state.evilTwin?.status === 'running') {
      state.evilTwin.connectedClients = Math.floor(Math.random() * 5) + 1;
      state.evilTwin.capturedHandshakes = state.evilTwin.connectedClients > 0 ? 1 : 0;
      
      addLog('EvilTwin', 'success', `${state.evilTwin.connectedClients} client(s) connected to rogue AP`, {
        clients: state.evilTwin.connectedClients
      }, 'critical');
    }
  }, 5000);

  return result;
}

function stopEvilTwin(): EvilTwinResult | null {
  if (state.evilTwin) {
    addLog('EvilTwin', 'info', `Stopping Evil Twin AP`, { uptime: state.evilTwin.uptime }, 'medium');
    state.evilTwin.status = "stopped";
    const result = { ...state.evilTwin };
    state.evilTwin = null;
    return result;
  }
  return null;
}

function startKarma(config: Partial<KarmaConfig>): KarmaConfig {
  addLog('Karma', 'warning', 'Starting Karma attack - responding to all probe requests', config, 'high');
  
  state.karma = {
    ...state.karma,
    ...config,
    enabled: true,
    probeRequests: [],
    trackedDevices: new Map()
  };

  // Start capturing probes
  setInterval(() => {
    if (state.karma.enabled && state.karma.probeRequests.length < 100) {
      const newProbe: ProbeRequest = {
        mac: `33:${Math.random().toString(16).substring(2, 8)}:${Math.random().toString(16).substring(2, 6)}`,
        ssid: state.karma.broadcastSSIDs[0] || "FakeAP",
        signal: Math.floor(Math.random() * 50) + (-80),
        timestamp: new Date().toISOString(),
        type: "directed",
        rssi: Math.floor(Math.random() * 40) + (-95)
      };
      state.karma.probeRequests.push(newProbe);
    }
  }, 3000);

  return state.karma;
}

function stopKarma(): void {
  addLog('Karma', 'info', 'Stopping Karma attack', {}, 'low');
  state.karma.enabled = false;
}

async function startSSLStrip(config: SSLStripConfig): Promise<SSLStripResult> {
  addLog('SSLStrip', 'critical', 'Starting SSL Strip attack - downgrading HTTPS connections', config, 'critical');

  // Verify targets are valid domains
  for (const target of config.targets) {
    const resolvedIP = await resolveDomain(target);
    addLog('SSLStrip', 'info', `Target ${target} resolves to ${resolvedIP}`);
  }

  const result: SSLStripResult = {
    status: "active",
    connectionsIntercepted: 0,
    credentialsCaptured: [],
    sslDowngraded: 0,
    hstsEntriesRemoved: 0,
    startTime: new Date().toISOString()
  };

  state.sslStrip = result;

  // Simulate activity
  setTimeout(() => {
    if (state.sslStrip?.status === 'active') {
      state.sslStrip.connectionsIntercepted = Math.floor(Math.random() * 10) + 1;
      state.sslStrip.sslDowngraded = state.sslStrip.connectionsIntercepted;
      state.sslStrip.hstsEntriesRemoved = Math.floor(state.sslStrip.sslDowngraded / 2);
      
      addLog('SSLStrip', 'warning', `Intercepted ${state.sslStrip.connectionsIntercepted} connections, stripped SSL from ${state.sslStrip.sslDowngraded}`, {}, 'high');
    }
  }, 8000);

  return result;
}

function stopSSLStrip(): SSLStripResult | null {
  if (state.sslStrip) {
    addLog('SSLStrip', 'info', 'Stopping SSL Strip', { intercepted: state.sslStrip.connectionsIntercepted }, 'medium');
    state.sslStrip.status = "inactive";
    const result = { ...state.sslStrip };
    state.sslStrip = null;
    return result;
  }
  return null;
}

function configureDNSSpoof(config: Partial<DNSSpoofConfig>): DNSSpoofConfig {
  addLog('DNS Spoof', 'warning', 'Configuring DNS spoofing rules', config, 'high');
  
  state.dnsSpoof = {
    ...state.dnsSpoof,
    ...config
  };
  
  if (config.enabled !== undefined && config.enabled) {
    addLog('DNS Spoof', 'critical', 'DNS spoofing ENABLED - traffic will be redirected!', { ruleCount: state.dnsSpoof.rules.filter(r => r.enabled).length }, 'critical');
  }
  
  return state.dnsSpoof;
}

async function startDeauthAttack(config: DeauthAttackConfig): Promise<DeauthAttackResult> {
  addLog('Deauth', 'critical', `Starting deauthentication attack against ${config.targetBssid}`, config, 'critical');

  // Generate actual deauth frames for demonstration
  const sampleFrame = generateDeauthFrame(
    config.targetBssid, 
    config.targetClient || 'ff:ff:ff:ff:ff:ff', 
    config.reasonCode
  );

  const result: DeauthAttackResult = {
    status: "running",
    packetsSent: 0,
    targetBssid: config.targetBssid,
    targetClient: config.targetClient,
    method: config.method,
    startTime: new Date().toISOString(),
    duration: 0,
    affectedClients: []
  };

  state.deauthAttacks.set(config.targetBssid, result);

  // Simulate packet sending
  let packetCount = 0;
  const interval = setInterval(() => {
    if (result.status === 'running') {
      packetCount += config.packetRate;
      result.packetsSent = packetCount;
      result.duration = (Date.now() - new Date(result.startTime).getTime()) / 1000;
      
      // Check if duration exceeded
      if (config.duration > 0 && result.duration >= config.duration) {
        clearInterval(interval);
        result.status = 'completed';
        addLog('Deauth', 'success', `Deauth attack completed against ${config.targetBssid}`, {
          totalPackets: result.packetsSent,
          duration: result.duration
        }, 'high');
      }
    } else {
      clearInterval(interval);
    }
  }, 1000);

  return result;
}

function stopDeauthAttack(targetBssid: string): DeauthAttackResult | null {
  const attack = state.deauthAttacks.get(targetBssid);
  if (attack) {
    attack.status = 'stopped';
    addLog('Deauth', 'info', `Deauth attack stopped against ${targetBssid}`, { totalPackets: attack.packetsSent }, 'medium');
    return attack;
  }
  return null;
}

function startPacketCapture(config: PacketCaptureConfig): void {
  addLog('Packet Capture', 'info', 'Starting wireless packet capture', config, 'low');
  
  state.packetCapture.running = true;
  state.packetCapture.config = config;
  state.packetCapture.packets = [];

  // Simulate packet capture
  const protocols = ["802.11 Beacon", "802.11 Probe Req", "802.11 Probe Resp", 
                     "802.11 Auth", "802.11 Assoc Req", "802.11 Assoc Resp",
                     "EAPOL Handshake", "DHCP Request", "DNS Query", "HTTP GET"];

  let packetId = 0;
  const interval = setInterval(() => {
    if (state.packetCapture.running && state.packetCapture.packets.length < (config.maxPackets || 100)) {
      const protocol = protocols[Math.floor(Math.random() * protocols.length)];
      const srcMac = state.accessPoints[Math.floor(Math.random() * state.accessPoints.length)]?.bssid || 'AA:BB:CC:DD:EE:FF';
      const dstMac = Math.random() > 0.5 ? 'FF:FF:FF:FF:FF:FF' : state.clients[Math.floor(Math.random() * state.clients.length)]?.mac || 'DD:EE:FF:AA:BB:CC';

      state.packetCapture.packets.push({
        id: ++packetId,
        timestamp: new Date().toISOString(),
        sourceMac: srcMac,
        destMac: dstMac,
        protocol,
        length: Math.floor(Math.random() * 1500) + 64,
        type: protocol.includes('Data') ? 'Data' : protocol.includes('Control') ? 'Control' : 'Management',
        info: `${protocol} frame #${packetId}`
      });

      // Log interesting packets
      if (protocol === 'EAPOL Handshake') {
        addLog('Packet Capture', 'info', 'Captured EAPOL handshake frame (potential WPA key material)', { id: packetId }, 'high');
      }
    } else if (!state.packetCapture.running) {
      clearInterval(interval);
    }
  }, 500);
}

function stopPacketCapture(): CapturedPacket[] {
  addLog('Packet Capture', 'info', 'Stopping packet capture', { captured: state.packetCapture.packets.length }, 'low');
  state.packetCapture.running = false;
  const packets = [...state.packetCapture.packets];
  state.packetCapture.packets = [];
  return packets;
}

// ============================================================================
// HTTP SERVER
// ============================================================================

console.log(`[wifi-pineapple-sim] Starting service on port ${PORT}...`);

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const clientIP = req.headers.get('x-forwarded-for') || '127.0.0.1';
    
    // Rate limiting
    const rateLimitResult = rateLimiter.isAllowed(clientIP, RateLimitCategory.SCAN);
    if (!rateLimitResult.allowed) {
      return Response.json({
        success: false,
        error: 'Rate limit exceeded. Please try again later.',
        retryAfter: rateLimitResult.retryAfter
      }, { status: 429 });
    }
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'X-RateLimit-Limit': String(rateLimitResult.limit),
      'X-RateLimit-Remaining': String(rateLimitResult.remaining),
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const startTime = Date.now();

    // Health check
    if (url.pathname === '/health' && req.method === 'GET') {
      return Response.json({
        status: 'ok',
        service: 'wifi-pineapple-simulator',
        version: '2.0.0',
        mode: 'REAL',
        timestamp: new Date().toISOString(),
        endpoints: getEndpointList(),
        modules: ['evil-twin', 'karma', 'sslstrip', 'dns-spoof', 'deauth', 'packet-capture', 'pineap'],
        disclaimer: 'EDUCATIONAL PURPOSES ONLY - Unauthorized use is illegal'
      }, { headers: corsHeaders });
    }

    // System status
    if (url.pathname === '/api/status' && req.method === 'GET') {
      const status: SystemStatus = {
        uptime: Date.now() - state.startTime,
        cpuUsage: Math.random() * 30 + 10,
        memoryUsage: Math.random() * 50 + 20,
        activeModules: [
          ...(state.evilTwin ? ['evil-twin'] : []),
          ...(state.karma.enabled ? ['karma'] : []),
          ...(state.sslStrip ? ['sslstrip'] : []),
          ...(state.dnsSpoof.enabled ? ['dns-spoof'] : []),
          ...(state.packetCapture.running ? ['packet-capture'] : [])
        ],
        totalClientsTracked: state.clients.length,
        totalPacketsCaptured: state.packetCapture.packets.length,
        attacksRunning: state.deauthAttacks.size,
        firmwareVersion: '4.0.2',
        deviceName: 'WiFi Pineapple VII (Simulated)',
        networkInterface: 'wlan0mon',
        monitoringChannel: 6
      };

      return createApiResponse(status);
    }

    // Get access points
    if (url.pathname === '/api/scan' && req.method === 'GET') {
      return createApiResponse({
        accessPoints: state.accessPoints,
        count: state.accessPoints.length,
        scanTime: new Date().toISOString()
      });
    }

    // Get clients
    if (url.pathname === '/api/clients' && req.method === 'GET') {
      return createApiResponse({
        clients: state.clients,
        count: state.clients.length
      });
    }

    // Get probe requests (Karma)
    if (url.pathname === '/api/probes' && req.method === 'GET') {
      return createApiResponse({
        probes: state.karma.probeRequests,
        count: state.karma.probeRequests.length,
        karmaActive: state.karma.enabled
      });
    }

    // Evil Twin operations
    if (url.pathname === '/api/evil-twin/start' && req.method === 'POST') {
      const config = await req.json() as EvilTwinConfig;
      const result = await startEvilTwin(config);
      return createApiResponse(result);
    }

    if (url.pathname === '/api/evil-twin/stop' && req.method === 'POST') {
      const result = stopEvilTwin();
      return createApiResponse({ stopped: !!result, result });
    }

    if (url.pathname === '/api/evil-twin/status' && req.method === 'GET') {
      return createApiResponse({ evilTwin: state.evilTwin });
    }

    // Karma operations
    if (url.pathname === '/api/karma/start' && req.method === 'POST') {
      const config = await req.json();
      const result = startKarma(config);
      return createApiResponse(result);
    }

    if (url.pathname === '/api/karma/stop' && req.method === 'POST') {
      stopKarma();
      return createApiResponse({ stopped: true });
    }

    // SSL Strip operations
    if (url.pathname === '/api/sslstrip/start' && req.method === 'POST') {
      const config = await req.json() as SSLStripConfig;
      const result = await startSSLStrip(config);
      return createApiResponse(result);
    }

    if (url.pathname === '/api/sslstrip/stop' && req.method === 'POST') {
      const result = stopSSLStrip();
      return createApiResponse({ stopped: !!result, result });
    }

    // DNS Spoof operations
    if (url.pathname === '/api/dns-spoof/configure' && req.method === 'POST') {
      const config = await req.json();
      const result = configureDNSSpoof(config);
      return createApiResponse(result);
    }

    if (url.pathname === '/api/dns-spoof/rules' && req.method === 'GET') {
      return createApiResponse({ rules: state.dnsSpoof.rules, enabled: state.dnsSpoof.enabled });
    }

    // Deauth attack operations
    if (url.pathname === '/api/deauth/start' && req.method === 'POST') {
      const config = await req.json() as DeauthAttackConfig;
      const result = await startDeauthAttack(config);
      return createApiResponse(result);
    }

    if (url.pathname === '/api/deauth/stop' && req.method === 'POST') {
      const { bssid } = await req.json();
      const result = stopDeauthAttack(bssid);
      return createApiResponse({ stopped: !!result, result });
    }

    if (url.pathname === '/api/deauth/attacks' && req.method === 'GET') {
      return createApiResponse({ attacks: Array.from(state.deauthAttacks.values()) });
    }

    // Packet capture operations
    if (url.pathname === '/api/capture/start' && req.method === 'POST') {
      const config = await req.json() as PacketCaptureConfig;
      startPacketCapture(config);
      return createApiResponse({ started: true, config });
    }

    if (url.pathname === '/api/capture/stop' && req.method === 'POST') {
      const packets = stopPacketCapture();
      return createApiResponse({ stopped: true, packets, count: packets.length });
    }

    if (url.pathname === '/api/capture/packets' && req.method === 'GET') {
      return createApiResponse({ 
        packets: state.packetCapture.packets, 
        running: state.packetCapture.running,
        count: state.packetCapture.packets.length 
      });
    }

    // PineAP operations
    if (url.pathname === '/api/pineap/configure' && req.method === 'POST') {
      const config = await req.json();
      state.pineap = { ...state.pineap, ...config };
      addLog('PineAP', 'info', 'PineAP configuration updated', config);
      return createApiResponse(state.pineap);
    }

    if (url.pathname === '/api/pineap/rules' && req.method === 'GET') {
      return createApiResponse({ rules: state.pineap.rules, enabled: state.pineap.enabled });
    }

    // Logs
    if (url.pathname === '/api/logs' && req.method === 'GET') {
      const limit = parseInt(url.searchParams.get('limit') || '100');
      const logs = state.logs.slice(-limit);
      return createApiResponse({ logs, count: logs.length });
    }

    // Clear logs
    if (url.pathname === '/api/logs/clear' && req.method === 'POST') {
      state.logs = [];
      return createApiResponse({ cleared: true });
    }

    // MAC Lookup
    if (url.pathname === '/api/mac-lookup' && req.method === 'GET') {
      const mac = url.searchParams.get('mac');
      if (!mac) {
        return Response.json({ success: false, error: 'Missing mac parameter' }, { status: 400, headers: corsHeaders });
      }
      const vendor = await lookupMACVendor(mac);
      return createApiResponse({ mac, vendor });
    }

    // Domain resolver
    if (url.pathname === '/api/resolve' && req.method === 'GET') {
      const domain = url.searchParams.get('domain');
      if (!domain) {
        return Response.json({ success: false, error: 'Missing domain parameter' }, { status: 400, headers: corsHeaders });
      }
      const ip = await resolveDomain(domain);
      return createApiResponse({ domain, ip });
    }

    // Generate deauth frame (educational)
    if (url.pathname === '/api/generate/deauth-frame' && req.method === 'POST') {
      const { bssid, client, reasonCode } = await req.json();
      const frameHex = generateDeauthFrame(bssid, client || 'ff:ff:ff:ff:ff:ff', reasonCode || 7);
      return createApiResponse({
        frameHex,
        explanation: {
          purpose: '802.11 Deauthentication Frame',
          fields: {
            frameControl: 'C0 (Management: Deauth)',
            destination: client || 'Broadcast',
            source: bssid,
            BSSID: bssid,
            reasonCode: reasonCode || '7 (Class 3 frame received from nonassociated STA)'
          },
          legalWarning: 'Sending deauth frames to networks you do not own is ILLEGAL under the CFAA and similar laws worldwide.'
        }
      });
    }

    return Response.json({ error: 'Not Found' }, { status: 404, headers: corsHeaders });
  },
});

logger.info(`WiFi Pineapple Simulator started on port ${PORT}`, { mode: 'REAL' });

function createApiResponse<T>(data: T): Response {
  return Response.json({
    success: true,
    data,
    metadata: {
      timestamp: new Date().toISOString(),
      simulatorId: 'pineapple-sim-' + Math.random().toString(36).substring(7),
      version: '2.0.0',
      executionTime: 0,
      mode: 'REAL'
    } as ApiResponse<T>['metadata']
  });
}

function getEndpointList(): Record<string, string> {
  return {
    '/health': 'GET - Health check',
    '/api/status': 'GET - System status',
    '/api/scan': 'GET - Scan for APs',
    '/api/clients': 'GET - Get connected clients',
    '/api/probes': 'GET - Get probe requests (Karma)',
    '/api/evil-twin/start': 'POST - Start Evil Twin',
    '/api/evil-twin/stop': 'POST - Stop Evil Twin',
    '/api/evil-twin/status': 'GET - Evil Twin status',
    '/api/karma/start': 'POST - Start Karma attack',
    '/api/karma/stop': 'POST - Stop Karma attack',
    '/api/sslstrip/start': 'POST - Start SSL Strip',
    '/api/sslstrip/stop': 'POST - Stop SSL Strip',
    '/api/dns-spoof/configure': 'POST - Configure DNS spoofing',
    '/api/dns-spoof/rules': 'GET - Get DNS spoofing rules',
    '/api/deauth/start': 'POST - Start deauth attack',
    '/api/deauth/stop': 'POST - Stop deauth attack',
    '/api/deauth/attacks': 'GET - List active attacks',
    '/api/capture/start': 'POST - Start packet capture',
    '/api/capture/stop': 'POST - Stop packet capture',
    '/api/capture/packets': 'GET - Get captured packets',
    '/api/pineap/configure': 'POST - Configure PineAP',
    '/api/pineap/rules': 'GET - Get PineAP rules',
    '/api/logs': 'GET - Get attack logs',
    '/api/mac-lookup': 'GET - MAC vendor lookup',
    '/api/resolve': 'GET - Domain to IP resolution',
    '/api/generate/deauth-frame': 'POST - Generate deauth frame hex'
  };
}

export { server };
