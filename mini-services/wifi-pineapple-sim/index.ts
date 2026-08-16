/**
 * WiFi Pineapple Simulator - Wireless Attack Simulation Tool
 * 
 * ⚠️ EDUCATIONAL AND AUTHORIZED SECURITY TESTING PURPOSES ONLY ⚠️
 * 
 * This simulator provides realistic demonstrations of wireless attack techniques
 * used by security professionals during authorized penetration testing engagements.
 * All attacks are simulated - no actual wireless operations are performed.
 * 
 * Part of SECURITI Enterprise Security Audit Platform
 * Port: 3130
 */

import { serve } from "bun";

const PORT = 3130;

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
  password: string;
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

interface PacketCaptureConfig {
  interface: string;
  filter: string;
  maxPackets: number;
  promiscuous: boolean;
  captureTypes: ("management" | "control" | "data")[];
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
  duration: number; // seconds, 0 = continuous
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

// Generate simulated data
function generateAccessPoints(): AccessPoint[] {
  const ssids = [
    "Starbucks_WiFi", "HomeNetwork_5G", "Office_Guest", "CoffeeShop_Free",
    "Airport_WiFi", "Hotel_Lobby", "Metro_FreeWiFi", "City_Internet",
    "ATT_WiFi", "Xfinity_WiFi", "SecureCorp_Internal", "Guest_Network",
    "IoT_Devices", "Camera_System", "Smart_Home", "Hidden_AP"
  ];
  
  const vendors = ["TP-Link", "Netgear", "ASUS", "Linksys", "Cisco", "Aruba", "Ubiquiti", "D-Link"];
  const encryptions = ["WPA2-Personal", "WPA2-Enterprise", "WPA3", "Open", "WEP"];
  
  return ssids.map((ssid, i) => ({
    bssid: `AA:BB:CC:${(i + 1).toString(16).padStart(2, '0')}:${(i * 2).toString(16).padStart(2, '0')}:FF`,
    ssid: i === 15 ? "" : ssid, // Hidden AP
    channel: Math.floor(Math.random() * 13) + 1,
    signal: Math.floor(Math.random() * 60) + (-90),
    encryption: encryptions[Math.floor(Math.random() * encryptions.length)],
    auth: i === 4 ? "Open" : "PSK",
    wps: Math.random() > 0.5,
    clients: Math.floor(Math.random() * 10),
    hidden: i === 15,
    vendor: vendors[Math.floor(Math.random() * vendors.length)],
    firstSeen: new Date(Date.now() - Math.floor(Math.random() * 86400000)).toISOString(),
    lastSeen: new Date().toISOString()
  }));
}

function generateClients(): ConnectedClient[] {
  const vendors = ["Apple", "Samsung", "Google", "Microsoft", "Amazon", "Xiaomi", "OnePlus", "Sony"];
  const deviceTypes: DeviceFingerprint["deviceType"][] = ["laptop", "phone", "tablet", "iot", "desktop", "unknown"];
  const oss = ["iOS", "Android", "Windows", "macOS", "Linux"];
  
  return Array.from({ length: 20 }, (_, i) => ({
    mac: `DD:EE:FF:${(i + 1).toString(16).padStart(2, '0')}:${(i * 3).toString(16).padStart(2, '0')}:00`,
    ip: `192.168.1.${100 + i}`,
    hostname: i % 3 === 0 ? undefined : `device-${i + 1}.local`,
    vendor: vendors[i % vendors.length],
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
  }));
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

function generatePackets(): CapturedPacket[] {
  const protocols = ["802.11 Beacon", "802.11 Probe Req", "802.11 Probe Resp", 
                     "802.11 Auth", "802.11 Assoc Req", "802.11 Assoc Resp",
                     "EAPOL Handshake", "DHCP Request", "DNS Query", "HTTP GET"];
  const types = ["Management", "Control", "Data", "Control", "Management", 
                 "Management", "Data", "Data", "Data", "Data"];
  
  return Array.from({ length: 50 }, (_, i) => ({
    id: i + 1,
    timestamp: new Date(Date.now() - Math.floor(Math.random() * 60000)).toISOString(),
    sourceMac: `AA:BB:CC:${(i + 1).toString(16).padStart(2, '0')}:00:00`,
    destMac: i % 2 === 0 ? "FF:FF:FF:FF:FF:FF" : `DD:EE:FF:${(i + 1).toString(16).padStart(2, '0')}:00:00`,
    protocol: protocols[i % protocols.length],
    length: Math.floor(Math.random() * 1500) + 64,
    type: types[i % types.length],
    info: `${protocols[i % protocols.length]} frame #${i + 1}`
  }));
}

function generateDefaultDNSRules(): DNSRule[] {
  return [
    { domain: "google.com", redirectIP: "192.168.1.100", enabled: true, description: "Google phishing page", hitCount: 0 },
    { domain: "facebook.com", redirectIP: "192.168.1.100", enabled: true, description: "Facebook phishing clone", hitCount: 0 },
    { domain: "bank.com", redirectIP: "192.168.1.100", enabled: true, description: "Banking credential harvest", hitCount: 0 },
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
      actions: ["log_probe_request", "track_device"],
      conditions: {},
      priority: 2,
      triggerCount: 0
    },
    {
      id: "rule-003",
      name: "SSL Strip on High Value Targets",
      enabled: false,
      trigger: "on_connect",
      actions: ["enable_ssl_strip", "log_credentials"],
      conditions: { knownTargets: ["bank.com", "paypal.com"] },
      priority: 3,
      triggerCount: 0
    },
    {
      id: "rule-004",
      name: "Deauth for Reconnection",
      enabled: false,
      trigger: "manual",
      actions: ["send_deauth", "wait_for_reconnect"],
      conditions: { count: 10, interval: 1000 },
      priority: 4,
      triggerCount: 0
    },
    {
      id: "rule-005",
      name: "DNS Spoof on Connect",
      enabled: true,
      trigger: "on_connect",
      actions: ["activate_dns_spoof"],
      conditions: {},
      priority: 5,
      triggerCount: 0
    }
  ];
}

// Initialize simulation data
state.accessPoints = generateAccessPoints();
state.clients = generateClients();
state.karma.probeRequests = generateProbeRequests();
state.packetCapture.packets = generatePackets();
state.dnsSpoof.rules = generateDefaultDNSRules();
state.pineap.rules = generatePineAPRules();

// Helper functions
function createResponse<T>(data: T): ApiResponse<T> {
  return {
    success: true,
    data,
    metadata: {
      timestamp: new Date().toISOString(),
      simulatorId: `WP-SIM-${Date.now().toString(36).toUpperCase()}`,
      version: "7.5.1-sim",
      executionTime: Math.floor(Math.random() * 50) + 5
    }
  };
}

function addLog(module: string, level: AttackLogEntry["level"], message: string, details?: Record<string, any>, riskLevel: AttackLogEntry["riskLevel"] = "info") {
  const log: AttackLogEntry = {
    id: `log-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
    timestamp: new Date().toISOString(),
    module,
    level,
    message,
    details,
    riskLevel
  };
  state.logs.unshift(log);
  if (state.logs.length > 500) state.logs.pop(); // Keep last 500 logs
  return log;
}

// ============================================================================
// HTTP HANDLERS
// ============================================================================

async function handleEvilTwin(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<EvilTwinConfig>;
    
    // Create evil twin configuration with defaults
    const evilTwinConfig: EvilTwinConfig = {
      targetSSID: config.targetSSID || "Target_Network",
      rogueSSID: config.rogueSSID || "Target_Network",
      bssid: config.bssid || "DE:AD:BE:EF:CA:FE",
      channel: config.channel || 6,
      encryption: config.encryption || "WPA2-Personal",
      internetSharing: config.internetSharing ?? true,
      captureCredentials: config.captureCredentials ?? true,
      landingPage: config.landingPage
    };
    
    // Start evil twin simulation
    state.evilTwin = {
      ...evilTwinConfig,
      status: "running",
      connectedClients: Math.floor(Math.random() * 5),
      capturedHandshakes: Math.floor(Math.random() * 3),
      capturedCredentials: [
        {
          id: "cred-001",
          timestamp: new Date().toISOString(),
          type: "http",
          username: "victim_user",
          password: "Password123!",
          sourceUrl: "http://example.com/login",
          clientMac: "DD:EE:FF:01:00:00"
        }
      ],
      startTime: new Date().toISOString(),
      uptime: 0
    };
    
    addLog("Evil Twin", "warning", `Evil twin attack started: ${evilTwinConfig.rogueSSID}`, evilTwinConfig, "critical");
    
    return Response.json(createResponse({
      ...state.evilTwin,
      simulationNote: "This is a simulated evil twin attack for educational purposes"
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleKarma(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<KarmaConfig>;
    
    state.karma.enabled = config.enabled ?? true;
    state.karma.respondToAll = config.respondToAll ?? true;
    state.karma.autoConnect = config.autoConnect ?? false;
    state.karma.logProbes = config.logProbes ?? true;
    
    if (config.knownSSIDs) state.karma.knownSSIDs = config.knownSSIDs;
    if (config.broadcastSSIDs) state.karma.broadcastSSIDs = config.broadcastSSIDs;
    
    addLog("Karma", "warning", `Karma attack ${state.karma.enabled ? 'enabled' : 'disabled'}`, { respondToAll: state.karma.respondToAll }, "high");
    
    return Response.json(createResponse({
      status: state.karma.enabled ? "active" : "inactive",
      config: {
        enabled: state.karma.enabled,
        respondToAll: state.karma.respondToAll,
        knownSSIDs: state.karma.knownSSIDs,
        broadcastSSIDs: state.karma.broadcastSSIDs
      },
      probeRequestsCaptured: state.karma.probeRequests.length,
      devicesTracked: state.karma.trackedDevices.size,
      recentProbes: state.karma.probeRequests.slice(0, 10)
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleSSLStrip(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<SSLStripConfig>;
    
    const sslStripConfig: SSLStripConfig = {
      enabled: config.enabled ?? true,
      targets: config.targets || [],
      stripSSL: config.stripSSL ?? true,
      hstsBypass: config.hstsBypass ?? true,
      faviconProxy: config.faviconProxy ?? true,
      loggingLevel: config.loggingLevel || "standard"
    };
    
    state.sslStrip = {
      status: sslStripConfig.enabled ? "active" : "inactive",
      connectionsIntercepted: Math.floor(Math.random() * 50) + 10,
      credentialsCaptured: [
        {
          id: "ssl-cred-001",
          timestamp: new Date().toISOString(),
          type: "https",
          username: "user@example.com",
          password: "SecurePass123!",
          sourceUrl: "https://mail.example.com/login",
          clientMac: "DD:EE:FF:02:00:00"
        }
      ],
      sslDowngraded: Math.floor(Math.random() * 30) + 5,
      hstsEntriesRemoved: Math.floor(Math.random() * 20) + 3,
      startTime: new Date().toISOString()
    };
    
    addLog("SSL Strip 2.0", "critical", `SSL stripping ${sslStripConfig.enabled ? 'enabled' : 'disabled'}`, sslStripConfig, "critical");
    
    return Response.json(createResponse({
      ...state.sslStrip,
      config: sslStripConfig,
      simulationNote: "HTTPS downgrade simulation - no actual traffic intercepted"
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleDNSSpoof(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<DNSSpoofConfig>;
    
    state.dnsSpoof.enabled = config.enabled ?? true;
    state.dnsSpoof.wildcardMode = config.wildcardMode ?? false;
    state.dnsSpoof.logging = config.logging ?? true;
    
    if (config.rules) state.dnsSpoof.rules = config.rules;
    if (config.wildcardTarget) state.dnsSpoof.wildcardTarget = config.wildcardTarget;
    
    addLog("DNS Spoof", "high", `DNS spoofing ${state.dnsSpoof.enabled ? 'enabled' : 'disabled'}`, { ruleCount: state.dnsSpoof.rules.length }, "high");
    
    return Response.json(createResponse({
      status: state.dnsSpoof.enabled ? "active" : "inactive",
      rules: state.dnsSpoof.rules,
      wildcardMode: state.dnsSpoof.wildcardMode,
      totalHits: state.dnsSpoof.rules.reduce((sum, r) => sum + r.hitCount, 0)
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handlePacketCapture(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<PacketCaptureConfig>;
    
    state.packetCapture.running = !state.packetCapture.running;
    state.packetCapture.config = {
      interface: config.interface || "wlan0mon",
      filter: config.filter || "",
      maxPackets: config.maxPackets || 1000,
      promiscuous: config.promiscuous ?? true,
      captureTypes: config.captureTypes || ["management", "control", "data"]
    };
    
    if (state.packetCapture.running) {
      // Generate more packets while capturing
      state.packetCapture.packets = [...generatePackets(), ...state.packetCapture.packets].slice(0, 200);
    }
    
    addLog("Packet Capture", "info", `Packet capture ${state.packetCapture.running ? 'started' : 'stopped'}`, state.packetCapture.config, "medium");
    
    return Response.json(createResponse({
      status: state.packetCapture.running ? "capturing" : "stopped",
      config: state.packetCapture.config,
      packetsCaptured: state.packetCapture.packets.length,
      recentPackets: state.packetCapture.packets.slice(0, 20),
      statistics: {
        managementFrames: state.packetCapture.packets.filter(p => p.type === "Management").length,
        controlFrames: state.packetCapture.packets.filter(p => p.type === "Control").length,
        dataFrames: state.packetCapture.packets.filter(p => p.type === "Data").length,
        uniqueSources: new Set(state.packetCapture.packets.map(p => p.sourceMac)).size,
        uniqueDestinations: new Set(state.packetCapture.packets.map(p => p.destMac)).size
      }
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleDeauth(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const config = await req.json() as Partial<DeauthAttackConfig>;
    
    const attackId = `deauth-${Date.now()}`;
    const deauthConfig: DeauthAttackConfig = {
      targetBssid: config.targetBssid || "AA:BB:CC:01:02:FF",
      targetClient: config.targetClient,
      method: config.method || "deauth",
      reasonCode: config.reasonCode || 7,
      packetRate: config.packetRate || 100,
      duration: config.duration || 30
    };
    
    const result: DeauthAttackResult = {
      status: "running",
      packetsSent: Math.floor(Math.random() * 500) + 100,
      targetBssid: deauthConfig.targetBssid,
      targetClient: deauthConfig.targetClient,
      method: deauthConfig.method,
      startTime: new Date().toISOString(),
      duration: deauthConfig.duration,
      affectedClients: state.clients.slice(0, 3).map(c => c.mac)
    };
    
    state.deauthAttacks.set(attackId, result);
    
    addLog("Deauth Attack", "critical", `Deauthentication attack initiated against ${deauthConfig.targetBssid}`, deauthConfig, "critical");
    
    // Auto-stop after duration (simulated)
    if (deauthConfig.duration > 0) {
      setTimeout(() => {
        const attack = state.deauthAttacks.get(attackId);
        if (attack) {
          attack.status = "completed";
          addLog("Deauth Attack", "success", `Deauth attack ${attackId} completed`, { packetsSent: attack.packetsSent }, "medium");
        }
      }, deauthConfig.duration * 1000);
    }
    
    return Response.json(createResponse({
      attackId,
      ...result,
      demonstrationMode: true,
      warning: "This is a demonstration mode - no actual deauthentication frames are transmitted"
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleAPScan(_req: Request): Promise<Response> {
  // Refresh scan data
  state.accessPoints = generateAccessPoints();
  
  addLog("AP Scanner", "info", `AP scan completed - found ${state.accessPoints.length} networks`, { count: state.accessPoints.length }, "low");
  
  return Response.json(createResponse({
    scanTime: new Date().toISOString(),
    interface: "wlan0mon",
    channel: "hopping (1-13)",
    accessPoints: state.accessPoints,
    summary: {
      totalFound: state.accessPoints.length,
      openNetworks: state.accessPoints.filter(ap => ap.encryption === "Open").length,
      wpa2Networks: state.accessPoints.filter(ap => ap.encryption.includes("WPA2")).length,
      wpsEnabled: state.accessPoints.filter(ap => ap.wps).length,
      hiddenNetworks: state.accessPoints.filter(ap => ap.hidden).length,
      avgSignal: Math.round(state.accessPoints.reduce((sum, ap) => sum + ap.signal, 0) / state.accessPoints.length),
      channelsInUse: [...new Set(state.accessPoints.map(ap => ap.channel))].sort((a, b) => a - b)
    }
  }));
}

async function handleClients(_req: Request): Promise<Response> {
  // Refresh client data
  state.clients = generateClients();
  
  addLog("Client Tracker", "info", `Client enumeration complete - ${state.clients.length} devices detected`, { count: state.clients.length }, "low");
  
  return Response.json(createResponse({
    scanTime: new Date().toISOString(),
    clients: state.clients,
    summary: {
      totalClients: state.clients.length,
      uniqueVendors: [...new Set(state.clients.map(c => c.vendor))],
      deviceTypes: {
        laptops: state.clients.filter(c => c.fingerprint.deviceType === "laptop").length,
        phones: state.clients.filter(c => c.fingerprint.deviceType === "phone").length,
        tablets: state.clients.filter(c => c.fingerprint.deviceType === "tablet").length,
        iot: state.clients.filter(c => c.fingerprint.deviceType === "iot").length,
        desktops: state.clients.filter(c => c.fingerprint.deviceType === "desktop").length,
        unknown: state.clients.filter(c => c.fingerprint.deviceType === "unknown").length
      },
      operatingSystems: state.clients.reduce((acc, c) => {
        const os = c.fingerprint.os || "Unknown";
        acc[os] = (acc[os] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    }
  }));
}

async function handlePineAP(req: Request): Promise<Response> {
  if (req.method === "POST") {
    const action = await req.json() as { action: string; ruleId?: string; config?: Partial<PineAPConfig> };
    
    switch (action.action) {
      case "start":
        state.pineap.enabled = true;
        addLog("PineAP", "warning", "PineAP engine started", {}, "high");
        break;
        
      case "stop":
        state.pineap.enabled = false;
        addLog("PineAP", "info", "PineAP engine stopped", {}, "low");
        break;
        
      case "toggle_rule":
        if (action.ruleId) {
          const rule = state.pineap.rules.find(r => r.id === action.ruleId);
          if (rule) {
            rule.enabled = !rule.enabled;
            addLog("PineAP", "info", `Rule ${rule.name} ${rule.enabled ? 'enabled' : 'disabled'}`, { ruleId: action.ruleId }, "medium");
          }
        }
        break;
        
      case "update_config":
        if (action.config) {
          state.pineap = { ...state.pineap, ...action.config };
          addLog("PineAP", "info", "PineAP configuration updated", action.config, "medium");
        }
        break;
        
      case "trigger_manual":
        // Simulate manual trigger of all enabled rules
        state.pineap.rules.forEach(rule => {
          if (rule.enabled && rule.trigger === "manual") {
            rule.lastTriggered = new Date().toISOString();
            rule.triggerCount++;
          }
        });
        addLog("PineAP", "warning", "Manual rule triggers executed", {}, "high");
        break;
        
      default:
        return Response.json(createResponse({ error: "Unknown action" }), { status: 400 });
    }
    
    return Response.json(createResponse({
      engineStatus: state.pineap.enabled ? "running" : "stopped",
      mode: state.pineap.mode,
      automationEnabled: state.pineap.automationEnabled,
      rules: state.pineap.rules,
      scheduling: state.pineap.scheduling,
      statistics: {
        totalRules: state.pineap.rules.length,
        enabledRules: state.pineap.rules.filter(r => r.enabled).length,
        totalTriggers: state.pineap.rules.reduce((sum, r) => sum + r.triggerCount, 0)
      }
    }));
  }
  
  return Response.json(createResponse({ error: "Method not allowed" }), { status: 405 });
}

async function handleLogging(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const limit = parseInt(url.searchParams.get("limit") || "100");
  const level = url.searchParams.get("level");
  const module = url.searchParams.get("module");
  
  let filteredLogs = [...state.logs];
  
  if (level) {
    filteredLogs = filteredLogs.filter(log => log.level === level);
  }
  
  if (module) {
    filteredLogs = filteredLogs.filter(log => log.module.toLowerCase() === module.toLowerCase());
  }
  
  return Response.json(createResponse({
    logs: filteredLogs.slice(0, limit),
    totalCount: filteredLogs.length,
    summary: {
      critical: state.logs.filter(l => l.level === "critical").length,
      warnings: state.logs.filter(l => l.level === "warning").length,
      errors: state.logs.filter(l => l.level === "error").length,
      info: state.logs.filter(l => l.level === "info").length,
      success: state.logs.filter(l => l.level === "success").length
    }
  }));
}

async function handleStatus(_req: Request): Promise<Response> {
  const uptime = Math.floor((Date.now() - state.startTime) / 1000);
  
  return Response.json(createResponse({
    system: {
      uptime,
      cpuUsage: Math.floor(Math.random() * 30) + 20,
      memoryUsage: Math.floor(Math.random() * 40) + 35,
      temperature: Math.floor(Math.random() * 20) + 45
    },
    device: {
      firmwareVersion: "7.5.1-sim",
      deviceName: "WiFi Pineapple MK7 Simulator",
      model: "MK7-SIM",
      serialNumber: `SIM-${Date.now().toString(36).toUpperCase()}`
    },
    networking: {
      interface: "wlan0mon",
      currentChannel: 6,
      channelHopping: true,
      ipAddress: "172.16.42.1",
      subnetMask: "255.255.255.0",
      dhcpRange: "172.16.42.100-172.16.42.200"
    },
    modules: {
      evilTwin: state.evilTwin?.status || "not_running",
      karma: state.karma.enabled ? "active" : "inactive",
      sslStrip: state.sslStrip?.status || "inactive",
      dnsSpoof: state.dnsSpoof.enabled ? "active" : "inactive",
      packetCapture: state.packetCapture.running ? "capturing" : "stopped",
      pineap: state.pineap.enabled ? "running" : "stopped"
    },
    statistics: {
      clientsTracked: state.clients.length,
      packetsCaptured: state.packetCapture.packets.length,
      apsDiscovered: state.accessPoints.length,
      attacksRunning: state.deauthAttacks.size,
      credentialsCaptured: [
        ...(state.evilTwin?.capturedCredentials || []),
        ...(state.sslStrip?.credentialsCaptured || [])
      ].length,
      logEntries: state.logs.length
    }
  } as SystemStatus));
}

async function handleHealth(_req: Request): Promise<Response> {
  return Response.json(createResponse({
    status: "healthy",
    service: "wifi-pineapple-simulator",
    version: "7.5.1-sim",
    port: PORT,
    uptime: Math.floor((Date.now() - state.startTime) / 1000),
    modulesLoaded: 9,
    checks: {
      api: "pass",
      memory: "pass",
      simulationEngine: "pass",
      logging: "pass"
    }
  }));
}

// ============================================================================
// SERVER SETUP
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   🍍 WiFi PINEAPPLE SIMULATOR v7.5.1                              ║
║   ─────────────────────────────────                               ║
║   Wireless Attack Simulation Tool                                 ║
║   SECURITI Enterprise Security Audit Platform                     ║
║                                                                   ║
║   ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY  ⚠️                    ║
║                                                                   ║
╠═══════════════════════════════════════════════════════════════════╣
║   Port: ${PORT}                                                    ║
║   API Endpoints:                                                  ║
║   POST /api/evil-twin     - Configure Evil Twin Attack            ║
║   POST /api/karma         - Karma Attack Configuration           ║
║   POST /api/ssl-strip     - SSL Strip 2.0 Setup                  ║
║   POST /api/dns-spoof     - DNS Spoofing Configuration           ║
║   POST /api/packet-capture - Start Packet Capture                ║
║   POST /api/deauth        - Deauth Attack (Demo Mode)            ║
║   GET  /api/ap-scan       - Scan Access Points                   ║
║   GET  /api/clients       - List Connected Clients               ║
║   POST /api/pineap        - PineAP Automation Rules              ║
║   GET  /api/logging       - View Attack Logs                     ║
║   GET  /api/status        - System Status                        ║
║   GET  /api/health        - Health Check                         ║
╚═══════════════════════════════════════════════════════════════════╝
`);

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    
    // CORS headers
    const headers = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };
    
    // Handle preflight
    if (req.method === "OPTIONS") {
      return new Response(null, { headers, status: 204 });
    }
    
    try {
      // Route requests
      switch (path) {
        case "/api/evil-twin":
          return await handleEvilTwin(req);
          
        case "/api/karma":
          return await handleKarma(req);
          
        case "/api/ssl-strip":
          return await handleSSLStrip(req);
          
        case "/api/dns-spoof":
          return await handleDNSSpoof(req);
          
        case "/api/packet-capture":
          return await handlePacketCapture(req);
          
        case "/api/deauth":
          return await handleDeauth(req);
          
        case "/api/ap-scan":
          return await handleAPScan(req);
          
        case "/api/clients":
          return await handleClients(req);
          
        case "/api/pineap":
          return await handlePineAP(req);
          
        case "/api/logging":
          return await handleLogging(req);
          
        case "/api/status":
          return await handleStatus(req);
          
        case "/api/health":
          return await handleHealth(req);
          
        default:
          return Response.json(
            createResponse({ 
              error: "Endpoint not found",
              availableEndpoints: [
                "/api/evil-twin", "/api/karma", "/api/ssl-strip",
                "/api/dns-spoof", "/api/packet-capture", "/api/deauth",
                "/api/ap-scan", "/api/clients", "/api/pineap",
                "/api/logging", "/api/status", "/api/health"
              ]
            }),
            { status: 404, headers }
          );
      }
    } catch (error) {
      console.error("Error handling request:", error);
      return Response.json(
        createResponse({ error: "Internal server error", details: String(error) }),
        { status: 500, headers }
      );
    }
  }
});

console.log(`🚀 WiFi Pineapple Simulator running on http://localhost:${PORT}`);
console.log(`📡 Simulation engine initialized`);
console.log(`📊 Ready to accept connections...`);

export { server };
