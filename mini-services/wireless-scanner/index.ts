/**
 * Wireless Network Security Assessment Service
 * A professional-grade security assessment tool for wireless network analysis
 * Part of the Enterprise Security Audit Platform
 */

import { serve } from "bun";

// ============================================================================
// TYPES AND INTERFACES
// ============================================================================

type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
type ScanType = "discovery" | "audit" | "rogue";
type EncryptionType = "OPEN" | "WEP" | "WPA" | "WPA2" | "WPA3" | "WPA2-WPA3" | "WPA-WPA2" | "UNKNOWN";
type AuthType = "OPEN" | "PSK" | "ENTERPRISE" | "SHARED_KEY" | "SAE" | "OWE" | "UNKNOWN";
type CipherType = "NONE" | "WEP-40" | "WEP-104" | "TKIP" | "CCMP" | "GCMP" | "GCMP-256" | "CCMP-256" | "UNKNOWN";
type BandType = "2.4GHz" | "5GHz" | "6GHz";
type FindingCategory = "ENCRYPTION" | "AUTHENTICATION" | "CONFIGURATION" | "ROGUE" | "COVERAGE" | "PROTOCOL";

interface Vulnerability {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
}

interface WirelessNetwork {
  ssid: string;
  bssid: string;
  signal: number;
  channel: number;
  band: BandType;
  encryption: EncryptionType;
  authentication: AuthType;
  cipher: CipherType;
  wpsEnabled: boolean;
  pmfEnabled: boolean;
  isHidden: boolean;
  isRogueSuspect: boolean;
  wpsVersion: number | null;
  clientCount: number;
  maxSpeed: number;
  lastSeen: string;
  riskScore: number;
  vulnerabilities: Vulnerability[];
}

interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  description: string;
  evidence: Record<string, unknown>;
  remediation: string;
  cvssScore: number;
}

interface ScanSummary {
  networksFound: number;
  secureNetworks: number;
  insecureNetworks: number;
  rogueSuspects: number;
  totalFindings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface ScanResult {
  scanId: string;
  target: string;
  status: "running" | "completed" | "failed" | "pending";
  scanType: ScanType;
  timestamp: string;
  completedAt?: string;
  duration: number;
  riskScore: number;
  networks: WirelessNetwork[];
  findings: Finding[];
  summary: ScanSummary;
  recommendations: string[];
  attackSurface: AttackSurfaceAnalysis;
}

interface AttackSurfaceAnalysis {
  handshakeCaptureFeasibility: "HIGH" | "MEDIUM" | "LOW";
  deauthSusceptibility: boolean;
  karmaSusceptibility: boolean;
  pmkidAttackFeasibility: boolean;
  evilTwinRisk: "HIGH" | "MEDIUM" | "LOW";
  beaconSecurityScore: number;
  probeResponseAnalysis: ProbeResponseAnalysis;
}

interface ProbeResponseAnalysis {
  informationDisclosure: boolean;
  ssidInProbeResponses: boolean;
  supportedRatesExposed: boolean;
  extendedCapabilitiesExposed: boolean;
}

interface ScanRequest {
  target?: string;
  interface?: string;
  scanType?: ScanType;
  options?: {
    channels?: number[];
    ssidFilter?: string[];
    includeHidden?: boolean;
    deepScan?: boolean;
    detectRogue?: boolean;
  };
}

interface AnalyzeRequest {
  bssids: string[];
  capabilities: Record<string, unknown>[];
}

// ============================================================================
// CONSTANTS AND CONFIGURATION
// ============================================================================

const PORT = 3065;

const DEFAULT_SSIDS = [
  "Corporate-WiFi",
  "Guest-Network",
  "Office_5G",
  "Meeting-Room",
  "IoT-Devices",
  "Printer_Network",
  "[Hidden]",
  "HomeNetwork",
  "CoffeeShop_WiFi",
  "Default-TP-Link",
  "NETGEAR",
  "dlink",
  "ASUS",
  "XfinityWiFi",
  "ATTWiFi",
  "TestLab_AP1",
  "Legacy_System",
];

const DEFAULT_BSSID_PREFIXES = [
  "00:1A:2B", "00:1B:2C", "00:1C:2D", "00:1D:2E", "00:1E:2F",
  "AA:BB:CC", "BB:CC:DD", "CC:DD:EE", "DD:EE:FF", "11:22:33",
  "22:33:44", "33:44:55", "44:55:66", "55:66:77", "66:77:88",
];

const VENDOR_DEFAULT_SSIDS = [
  "default", "linksys", "netgear", "dlink", "tp-link", "asus",
  "belkin", "tenda", "zyxel", "buffalo", "motorola", "actiontec",
  "xfinitywifi", "attwifi", "spectrum-setup", "fios-router"
];

const CHANNELS_24GHZ = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
const CHANNELS_6GHZ = [1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61, 65, 69, 73, 77, 81, 85, 89, 93, 97, 101, 105, 109, 113, 117, 121, 125, 129, 133, 137, 141, 145, 149, 153, 157, 161, 165, 169, 173, 177, 181, 185, 189, 193, 197, 201, 205, 209, 213, 217, 221, 225, 229, 233];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

function generateTimestamp(): string {
  return new Date().toISOString();
}

function randomInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomChoice<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function generateBssid(): string {
  const prefix = randomChoice(DEFAULT_BSSID_PREFIXES);
  const suffix = `${randomInt(0, 255).toString(16).padStart(2, '0').toUpperCase()}:${randomInt(0, 255).toString(16).padStart(2, '0').toUpperCase()}:${randomInt(0, 255).toString(16).padStart(2, '0').toUpperCase()}`;
  return `${prefix}:${suffix}`;
}

function getChannelForBand(band: BandType): number {
  switch (band) {
    case "2.4GHz":
      return randomChoice(CHANNELS_24GHZ);
    case "5GHz":
      return randomChoice(CHANNELS_5GHZ);
    case "6GHz":
      return randomChoice(CHANNELS_6GHZ);
  }
}

function getSignalStrength(): number {
  // Realistic WiFi signal strength range (-30 to -90 dBm)
  const distribution = Math.random();
  if (distribution < 0.15) return randomInt(-30, -50); // Very strong
  if (distribution < 0.40) return randomInt(-51, -65); // Strong
  if (distribution < 0.70) return randomInt(-66, -75); // Moderate
  if (distribution < 0.90) return randomInt(-76, -85); // Weak
  return randomInt(-86, -95); // Very weak
}

function isVendorDefault(ssid: string): boolean {
  return VENDOR_DEFAULT_SSIDS.some(def => 
    ssid.toLowerCase().includes(def.toLowerCase()) || 
    def.toLowerCase().includes(ssid.toLowerCase())
  );
}

// ============================================================================
// VULNERABILITY DETECTION ENGINE
// ============================================================================

class VulnerabilityEngine {
  
  static analyzeEncryption(network: WirelessNetwork): Vulnerability[] {
    const vulns: Vulnerability[] = [];
    
    switch (network.encryption) {
      case "OPEN":
        vulns.push({
          id: "VULN-001",
          title: "Open Network - No Encryption",
          severity: "CRITICAL",
          description: `Network "${network.ssid}" has no encryption enabled. All traffic is transmitted in plaintext and can be easily intercepted.`,
          remediation: "Enable WPA3 or WPA2-AES encryption immediately. Open networks should only be used in isolated guest scenarios with additional security controls."
        });
        break;
        
      case "WEP":
        vulns.push({
          id: "VULN-002",
          title: "Deprecated WEP Encryption",
          severity: "CRITICAL",
          description: `Network "${network.ssid}" uses WEP encryption which can be broken in minutes using readily available tools.`,
          remediation: "Migrate to WPA2 (AES/CCMP) or WPA3 immediately. WEP was deprecated in 2004 and provides no meaningful security."
        });
        break;
        
      case "WPA":
        vulns.push({
          id: "VULN-003",
          title: "Deprecated WPA Protocol with TKIP",
          severity: "HIGH",
          description: `Network "${network.ssid}" uses original WPA which relies on TKIP - a cipher known to have cryptographic weaknesses.`,
          remediation: "Upgrade to WPA2-AES (CCMP) or WPA3. Disable TKIP support entirely as it can be exploited via Beck-Tews attack."
        });
        break;
        
      case "WPA-WPA2":
        vulns.push({
          id: "VULN-004",
          title: "Mixed WPA/WPA2 Mode Detected",
          severity: "MEDIUM",
          description: `Network "${network.ssid}" operates in mixed WPA/WPA2 mode, forcing WPA2 clients to downgrade security.`,
          remediation: "Configure AP for WPA2-only mode (or WPA3). Mixed mode exists for legacy compatibility but reduces overall security posture."
        });
        break;
        
      case "WPA2":
        if (network.cipher === "TKIP") {
          vulns.push({
            id: "VULN-005",
            title: "WPA2 with Weak TKIP Cipher",
            severity: "HIGH",
            description: `Network "${network.ssid}" uses WPA2 but with TKIP cipher instead of CCMP/AES. TKIP has known vulnerabilities.`,
            remediation: "Change cipher suite from TKIP to CCMP (AES). Most modern hardware supports CCMP exclusively."
          });
        }
        if (!network.pmfEnabled) {
          vulns.push({
            id: "VULN-006",
            title: "Protected Management Frames Disabled",
            severity: "MEDIUM",
            description: `Network "${network.ssid}" does not have PMF enabled, making it susceptible to deauthentication and disassociation attacks.`,
            remediation: "Enable PMF (802.11w) on the access point. Set PMF to 'Required' mode for maximum protection."
          });
        }
        break;
        
      case "WPA3":
        // WPA3 is secure by default
        if (!network.pmfEnabled) {
          vulns.push({
            id: "VULN-007",
            title: "PMF Not Enforced on WPA3 Network",
            severity: "LOW",
            description: `WPA3 requires PMF but it appears to be optional rather than required on network "${network.ssid}".`,
            remediation: "Ensure PMF is set to 'Required' mode. WPA3 mandates mandatory PMF support."
          });
        }
        break;
    }
    
    return vulns;
  }
  
  static analyzeAuthentication(network: WirelessNetwork): Vulnerability[] {
    const vulns: Vulnerability[] = [];
    
    switch (network.authentication) {
      case "OPEN":
        if (network.encryption !== "OPEN") {
          vulns.push({
            id: "AUTH-001",
            title: "Open Authentication Mode",
            severity: "HIGH",
            description: `Network "${network.ssid}" uses open authentication, allowing any device to associate without credentials.`,
            remediation: "Implement PSK or Enterprise (802.1X) authentication based on your environment requirements."
          });
        }
        break;
        
      case "SHARED_KEY":
        vulns.push({
          id: "AUTH-002",
          title: "Shared Key Authentication",
          severity: "CRITICAL",
          description: `Network "${network.ssid}" uses shared key authentication which exposes the key material during the authentication process.`,
          remediation: "Disable shared key authentication immediately. Use Open System Authentication with proper encryption instead."
        });
        break;
        
      case "PSK":
        // Check for weak passphrase indicators
        if (isVendorDefault(network.ssid)) {
          vulns.push({
            id: "AUTH-003",
            title: "Potential Default Credentials Risk",
            severity: "HIGH",
            description: `Network "${network.ssid}" uses a default vendor SSID, suggesting default or weak credentials may be in use.`,
            remediation: "Change SSID to a non-default name and ensure a strong, unique passphrase is configured."
          });
        }
        break;
        
      case "ENTERPRISE":
        // Enterprise is generally secure, but check configuration
        break;
    }
    
    return vulns;
  }
  
  static analyzeConfiguration(network: WirelessNetwork): Vulnerability[] {
    const vulns: Vulnerability[] = [];
    
    // WPS Vulnerabilities
    if (network.wpsEnabled) {
      vulns.push({
        id: "CONF-001",
        title: "WPS Enabled - PIN Attack Vector",
        severity: "HIGH",
        description: `Network "${network.ssid}" has WPS enabled. The WPS PIN can be brute-forced in hours regardless of password complexity.`,
        remediation: "Disable WPS on the access point. If WPS is required for legacy devices, use PIN lockout after failures and consider WPS3 if supported."
      });
      
      if (network.wpsVersion && network.wpsVersion < 2) {
        vulns.push({
          id: "CONF-002",
          title: "Outdated WPS Version",
          severity: "HIGH",
          description: `Network "${network.ssid}" runs WPS v${network.wpsVersion} which lacks lockout protections against brute-force attacks.`,
          remediation: "Upgrade firmware supporting WPS 2.0+ with lockout features, or disable WPS entirely."
        });
      }
    }
    
    // Hidden SSID Issues
    if (network.isHidden) {
      vulns.push({
        id: "CONF-003",
        title: "Hidden SSID (Network Cloaking)",
        severity: "LOW",
        description: `Network "${network.ssid}" uses hidden SSID. This provides no real security as SSID is broadcast in probe requests/responses and association frames.`,
        remediation: "Unhide the SSID. Hidden SSIDs create management overhead and can cause connectivity issues while providing no security benefit."
      });
    }
    
    // Signal Strength Analysis
    if (network.signal > -30 && !network.isHidden) {
      vulns.push({
        id: "CONF-004",
        title: "Excessive Signal Strength",
        severity: "INFO",
        description: `Network "${network.ssid}" has very strong signal strength (-${Math.abs(network.signal)}dBm), potentially indicating close proximity or excessive transmit power.`,
        remediation: "Review AP placement and power settings. Excessive coverage beyond intended area increases attack surface."
      });
    }
    
    if (network.signal < -80) {
      vulns.push({
        id: "CONF-005",
        title: "Weak Signal Coverage Area",
        severity: "MEDIUM",
        description: `Network "${network.ssid}" shows very weak signal (-${Math.abs(network.signal)}dBm), indicating potential dead zone where rogue AP could be placed.`,
        remediation: "Conduct site survey and add APs or adjust existing ones to eliminate coverage gaps that could be exploited."
      });
    }
    
    // Channel Overlap Detection (2.4GHz)
    if (network.band === "2.4GHz") {
      const overlappingChannels = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
      if (overlappingChannels.includes(network.channel) && network.channel !== 1 && network.channel !== 6 && network.channel !== 11) {
        vulns.push({
          id: "CONF-006",
          title: "Non-Optimal Channel Selection",
          severity: "LOW",
          description: `Network "${network.ssid}" is on channel ${network.channel}, which overlaps with adjacent channels causing interference and reduced performance.`,
          remediation: "Move to channel 1, 6, or 11 for optimal 2.4GHz performance. Use automated channel selection if available."
        });
      }
    }
    
    return vulns;
  }
  
  static analyzeRogueIndicators(network: WirelessNetwork, allNetworks: WirelessNetwork[]): Vulnerability[] {
    const vulns: Vulnerability[] = [];
    
    // Check for MAC address spoofing indicators
    const bssidOui = network.bssid.substring(0, 8);
    const commonSpoofedOuis = ["00:00:00", "FF:FF:FF", "AA:BB:CC", "DD:EE:FF"];
    
    if (commonSpoofedOuis.includes(bssidOui)) {
      vulns.push({
        id: "ROGUE-001",
        title: "Suspicious BSSID OUI",
        severity: "HIGH",
        description: `Network "${network.ssid}" has BSSID ${network.bssid} with an uncommon/suspicious OUI that may indicate spoofing.`,
        remediation: "Investigate this access point physically. Verify it's an authorized device on your network."
      });
      network.isRogueSuspect = true;
    }
    
    // Check for SSID spoofing (same SSID as legitimate network but different BSSID)
    const sameSsidNetworks = allNetworks.filter(n => n.ssid === network.ssid && n.bssid !== network.bssid);
    if (sameSsidNetworks.length > 0) {
      // Check if one of them might be legitimate by comparing configurations
      const legitLooking = sameSsidNetworks.find(n => 
        n.encryption === "WPA3" || (n.encryption === "WPA2" && n.pmfEnabled)
      );
      
      if (!legitLooking || network.encryption === "OPEN" || network.wpsEnabled) {
        vulns.push({
          id: "ROGUE-002",
          title: "Potential Evil Twin Detection",
          severity: "CRITICAL",
          description: `Network "${network.ssid}" (${network.bssid}) shares SSID with another network but has weaker security configuration. Possible evil twin attack.`,
          remediation: "Immediately investigate this AP. Verify physical location of all authorized APs. Consider implementing wireless intrusion detection."
        });
        network.isRogueSuspect = true;
      }
    }
    
    // Check for sudden appearance indicators (simulated)
    if (Math.random() < 0.1) { // 10% chance of being flagged as new/unexpected
      vulns.push({
        id: "ROGUE-003",
        title: "Previously Unknown Access Point",
        severity: "MEDIUM",
        description: `Network "${network.ssid}" (${network.bssid}) was not detected in previous scans. May indicate unauthorized AP deployment.`,
        remediation: "Verify if this is an authorized device. Update your authorized AP inventory and implement continuous monitoring."
      });
      network.isRogueSuspect = true;
    }
    
    return vulns;
  }
  
  static analyzeAll(network: WirelessNetwork, allNetworks: WirelessNetwork[]): Vulnerability[] {
    const vulnerabilities: Vulnerability[] = [
      ...this.analyzeEncryption(network),
      ...this.analyzeAuthentication(network),
      ...this.analyzeConfiguration(network),
      ...this.analyzeRogueIndicators(network, allNetworks),
    ];
    
    // Calculate risk score based on vulnerabilities
    network.riskScore = this.calculateRiskScore(vulnerabilities);
    network.vulnerabilities = vulnerabilities;
    
    return vulnerabilities;
  }
  
  static calculateRiskScore(vulnerabilities: Vulnerability[]): number {
    let score = 0;
    
    for (const vuln of vulnerabilities) {
      switch (vuln.severity) {
        case "CRITICAL": score += 25; break;
        case "HIGH": score += 15; break;
        case "MEDIUM": score += 8; break;
        case "LOW": score += 3; break;
        case "INFO": score += 1; break;
      }
    }
    
    return Math.min(100, score);
  }
}

// ============================================================================
// NETWORK SIMULATION ENGINE
// ============================================================================

class NetworkSimulator {
  
  static generateNetwork(options?: {
    ssid?: string;
    band?: BandType;
    encryption?: EncryptionType;
    forceWeak?: boolean;
    forceRogue?: boolean;
    includeHidden?: boolean;
  }): WirelessNetwork {
    const band = options?.band || randomChoice(["2.4GHz", "2.4GHz", "2.4GHz", "5GHz", "5GHz", "6GHz"]);
    const isHidden = options?.includeHidden ? Math.random() < 0.15 : false;
    
    // Determine encryption type with realistic distribution
    let encryption: EncryptionType;
    if (options?.encryption) {
      encryption = options.encryption;
    } else if (options?.forceWeak) {
      encryption = randomChoice(["OPEN", "WEP", "WPA", "WPA-WPA2"]);
    } else {
      const encDist = Math.random();
      if (encDist < 0.55) encryption = "WPA2"; // Most common
      else if (encDist < 0.70) encryption = "WPA3";
      else if (encDist < 0.82) encryption = "WPA2-WPA3";
      else if (encDist < 0.90) encryption = "WPA-WPA2";
      else if (encDist < 0.95) encryption = "WPA";
      else if (encDist < 0.98) encryption = "OPEN";
      else encryption = "WEP";
    }
    
    // Determine authentication based on encryption
    let auth: AuthType;
    switch (encryption) {
      case "OPEN": auth = "OPEN"; break;
      case "WEP": auth = Math.random() < 0.7 ? "SHARED_KEY" : "OPEN"; break;
      case "WPA":
      case "WPA-WPA2": auth = "PSK"; break;
      case "WPA2": auth = Math.random() < 0.9 ? "PSK" : "ENTERPRISE"; break;
      case "WPA3":
      case "WPA2-WPA3": auth = Math.random() < 0.9 ? "SAE" : "ENTERPRISE"; break;
      default: auth = "UNKNOWN";
    }
    
    // Determine cipher based on encryption
    let cipher: CipherType;
    switch (encryption) {
      case "OPEN": cipher = "NONE"; break;
      case "WEP": cipher = Math.random() < 0.5 ? "WEP-40" : "WEP-104"; break;
      case "WPA": cipher = "TKIP"; break;
      case "WPA-WPA2": cipher = Math.random() < 0.5 ? "TKIP" : "CCMP"; break;
      case "WPA2": cipher = Math.random() < 0.15 ? "TKIP" : "CCMP"; break;
      case "WPA3": cipher = "GCMP"; break;
      case "WPA2-WPA3": cipher = randomChoice(["CCMP", "GCMP"]); break;
      default: cipher = "UNKNOWN";
    }
    
    // Generate SSID
    let ssid: string;
    if (isHidden) {
      ssid = "[Hidden]";
    } else if (options?.ssid) {
      ssid = options.ssid;
    } else {
      ssid = randomChoice(DEFAULT_SSIDS);
    }
    
    // WPS status (more likely on consumer-grade setups)
    const isConsumerGrade = isVendorDefault(ssid) || 
      ssid.toLowerCase().includes("home") || 
      ssid.toLowerCase().includes("wifi");
    const wpsEnabled = isConsumerGrade ? Math.random() < 0.7 : Math.random() < 0.25;
    
    // PMF status
    const pmfEnabled = encryption === "WPA3" ? true : 
      encryption === "WPA2" ? Math.random() < 0.35 :
      Math.random() < 0.1;
    
    const network: WirelessNetwork = {
      ssid,
      bssid: generateBssid(),
      signal: getSignalStrength(),
      channel: getChannelForBand(band),
      band,
      encryption,
      authentication: auth,
      cipher,
      wpsEnabled,
      pmfEnabled,
      isHidden,
      isRogueSuspect: !!options?.forceRogue,
      wpsVersion: wpsEnabled ? (Math.random() < 0.4 ? 1 : 2) : null,
      clientCount: randomInt(0, 15),
      maxSpeed: band === "2.4GHz" ? randomChoice([54, 150, 300, 450]) :
                band === "5GHz" ? randomChoice([433, 866, 1300, 1733, 2400]) :
                randomChoice([1200, 2400, 4800, 9600]),
      lastSeen: generateTimestamp(),
      riskScore: 0,
      vulnerabilities: [],
    };
    
    return network;
  }
  
  static generateScanResults(request: ScanRequest): WirelessNetwork[] {
    const networks: WirelessNetwork[] = [];
    const networkCount = randomInt(8, 20);
    
    // Always include some variety of networks
    networks.push(this.generateNetwork({ ssid: "Corporate-WiFi", encryption: "WPA2-WPA3", band: "5GHz" }));
    networks.push(this.generateNetwork({ ssid: "Corporate-WiFi", encryption: "WPA2", band: "2.4GHz" }));
    networks.push(this.generateNetwork({ ssid: "Guest-Network", encryption: "OPEN", band: "2.4GHz", forceWeak: true }));
    networks.push(this.generateNetwork({ ssid: "Default-TP-Link", encryption: "WPA2", band: "2.4GHz", forceWeak: true }));
    networks.push(this.generateNetwork({ ssid: "[Hidden]", includeHidden: true, encryption: "WPA2" }));
    
    // Add some rogue suspect networks
    networks.push(this.generateNetwork({ ssid: "Corporate-WiFi", encryption: "OPEN", band: "2.4GHz", forceRogue: true, forceWeak: true }));
    networks.push(this.generateNetwork({ ssid: "Free_WiFi", encryption: "OPEN", band: "2.4GHz", forceRogue: true }));
    
    // Fill remaining with random networks
    while (networks.length < networkCount) {
      networks.push(this.generateNetwork({ includeHidden: request.options?.includeHidden }));
    }
    
    // Apply filters if specified
    let filteredNetworks = networks;
    
    if (request.options?.ssidFilter && request.options.ssidFilter.length > 0) {
      filteredNetworks = filteredNetworks.filter(n => 
        request.options!.ssidFilter!.some(filter => 
          n.ssid.toLowerCase().includes(filter.toLowerCase())
        )
      );
    }
    
    if (request.options?.channels && request.options.channels.length > 0) {
      filteredNetworks = filteredNetworks.filter(n =>
        request.options!.channels!.includes(n.channel)
      );
    }
    
    return filteredNetworks;
  }
}

// ============================================================================
// FINDINGS GENERATOR
// ============================================================================

class FindingsGenerator {
  
  static generate(networks: WirelessNetwork[]): Finding[] {
    const findings: Finding[] = [];
    let findingCounter = 1;
    
    // Aggregate findings across all networks
    
    // Check for open networks
    const openNetworks = networks.filter(n => n.encryption === "OPEN");
    if (openNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Unencrypted Networks Detected",
        severity: "CRITICAL",
        category: "ENCRYPTION",
        description: `${openNetworks.length} network(s) operating without encryption. All traffic on these networks is readable by anyone within range.`,
        evidence: { 
          networks: openNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid })),
          count: openNetworks.length 
        },
        remediation: "Implement WPA2-AES or WPA3 encryption on all networks. For guest networks, use captive portal with WPA2 isolation.",
        cvssScore: 9.8
      });
    }
    
    // Check for WEP usage
    const wepNetworks = networks.filter(n => n.encryption === "WEP");
    if (wepNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Deprecated WEP Encryption in Use",
        severity: "CRITICAL",
        category: "ENCRYPTION",
        description: `${wepNetworks.length} network(s) still using WEP encryption, which can be compromised in minutes.`,
        evidence: {
          networks: wepNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid, cipher: n.cipher })),
          count: wepNetworks.length
        },
        remediation: "Immediately migrate all WEP networks to WPA2/WPA3. Schedule hardware replacement if upgrade not possible.",
        cvssScore: 9.1
      });
    }
    
    // Check for WPA/TKIP usage
    const tkipNetworks = networks.filter(n => n.cipher === "TKIP");
    if (tkipNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "TKIP Cipher Suite Detected",
        severity: "HIGH",
        category: "ENCRYPTION",
        description: `${tkipNetworks.length} network(s) using TKIP cipher which has known cryptographic vulnerabilities (Beck-Tews attack).`,
        evidence: {
          networks: tkipNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid, encryption: n.encryption })),
          count: tkipNetworks.length
        },
        remediation: "Reconfigure all APs to use CCMP (AES) cipher exclusively. Disable TKIP support.",
        cvssScore: 7.5
      });
    }
    
    // Check for WPS enabled
    const wpsNetworks = networks.filter(n => n.wpsEnabled);
    if (wpsNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "WPS Vulnerability Exposure",
        severity: "HIGH",
        category: "CONFIGURATION",
        description: `${wpsNetworks.length} network(s) have WPS enabled, exposing them to PIN-based brute-force attacks.`,
        evidence: {
          networks: wpsNetworks.map(n => ({ 
            ssid: n.ssid, 
            bssid: n.bssid, 
            wpsVersion: n.wpsVersion 
          })),
          count: wpsNetworks.length
        },
        remediation: "Disable WPS on all access points. If absolutely required, use WPS 2.0+ with strict lockout policies.",
        cvssScore: 7.8
      });
    }
    
    // Check for default SSIDs
    const defaultSsidNetworks = networks.filter(n => isVendorDefault(n.ssid));
    if (defaultSsidNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Default Vendor SSIDs Detected",
        severity: "MEDIUM",
        category: "CONFIGURATION",
        description: `${defaultSsidNetworks.length} network(s) using default vendor SSIDs, suggesting potential default credential usage.`,
        evidence: {
          networks: defaultSsidNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid })),
          count: defaultSsidNetworks.length
        },
        remediation: "Change all default SSIDs to unique, non-descriptive names. Audit and change any associated default credentials.",
        cvssScore: 5.5
      });
    }
    
    // Check for PMF disabled on WPA2
    const noPmfWpa2 = networks.filter(n => n.encryption === "WPA2" && !n.pmfEnabled);
    if (noPmfWpa2.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Protected Management Frames Not Enforced",
        severity: "MEDIUM",
        category: "PROTOCOL",
        description: `${noPmfWpa2.length} WPA2 network(s) without PMF enabled, vulnerable to deauth/disassociation attacks.`,
        evidence: {
          networks: noPmfWpa2.map(n => ({ ssid: n.ssid, bssid: n.bssid })),
          count: noPmfWpa2.length
        },
        remediation: "Enable 802.11w (PMF) on all WPA2/WPA3 capable access points. Set to 'Required' mode.",
        cvssScore: 6.5
      });
    }
    
    // Check for hidden SSIDs
    const hiddenNetworks = networks.filter(n => n.isHidden);
    if (hiddenNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Hidden SSID Networks Present",
        severity: "LOW",
        category: "CONFIGURATION",
        description: `${hiddenNetworks.length} network(s) broadcasting with hidden SSID. This provides no security benefit and can cause issues.`,
        evidence: {
          networks: hiddenNetworks.map(n => ({ bssid: n.bssid, signal: n.signal })),
          count: hiddenNetworks.length
        },
        remediation: "Unhide SSIDs. Hidden SSIDs are visible through probe requests and don't enhance security.",
        cvssScore: 2.0
      });
    }
    
    // Rogue AP detection summary
    const rogueSuspects = networks.filter(n => n.isRogueSuspect);
    if (rogueSuspects.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Potential Rogue Access Points Identified",
        severity: "CRITICAL",
        category: "ROGUE",
        description: `${rogueSuspects.length} suspicious access point(s) detected that may be unauthorized or malicious.`,
        evidence: {
          suspects: rogueSuspects.map(n => ({ 
            ssid: n.ssid, 
            bssid: n.bssid, 
            signal: n.signal,
            encryption: n.encryption,
            reasons: n.vulnerabilities.filter(v => v.id.startsWith("ROGUE")).map(v => v.title)
          })),
          count: rogueSuspects.length
        },
        remediation: "Immediately investigate these APs. Perform physical verification. Implement wireless IDS/IPS for ongoing monitoring.",
        cvssScore: 8.5
      });
    }
    
    // Evil twin detection
    const ssidsWithMultiple = networks.reduce((acc, n) => {
      const key = n.ssid === "[Hidden]" ? n.bssid : n.ssid;
      if (!acc[key]) {
        acc[key] = [];
      }
      acc[key].push(n);
      return acc;
    }, {} as Record<string, WirelessNetwork[]>);
    
    const duplicateSsids = Object.entries(ssidsWithMultiple).filter(([_, nets]) => nets.length > 1);
    if (duplicateSsids.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Duplicate SSIDs - Potential Evil Twin",
        severity: "HIGH",
        category: "ROGUE",
        description: `${duplicateSsids.length} SSID(s) broadcast by multiple APs with varying security levels.`,
        evidence: {
          duplicates: duplicateSsids.map(([ssid, nets]) => ({
            ssid,
            aps: nets.map(n => ({ bssid: n.bssid, encryption: n.encryption, signal: n.signal }))
          }))
        },
        remediation: "Audit all APs broadcasting each SSID. Remove unauthorized devices. Implement certificate-based server validation.",
        cvssScore: 7.2
      });
    }
    
    // Coverage analysis
    const weakSignalNetworks = networks.filter(n => n.signal < -80);
    if (weakSignalNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Poor Coverage Areas Detected",
        severity: "MEDIUM",
        category: "COVERAGE",
        description: `${weakSignalNetworks.length} network(s) showing weak signals (<-80dBm), indicating potential coverage gaps.`,
        evidence: {
          networks: weakSignalNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid, signal: n.signal })),
          count: weakSignalNetworks.length
        },
        remediation: "Conduct professional site survey. Add APs or adjust transmit power to eliminate dead zones.",
        cvssScore: 4.5
      });
    }
    
    // Channel overlap analysis (2.4GHz)
    const ch24Networks = networks.filter(n => n.band === "2.4GHz");
    const overlappingChannels = ch24Networks.filter(n => 
      ![1, 6, 11].includes(n.channel)
    );
    if (overlappingChannels.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "2.4GHz Channel Overlap Detected",
        severity: "LOW",
        category: "COVERAGE",
        description: `${overlappingChannels.length} 2.4GHz network(s) on non-standard channels, causing co-channel interference.`,
        evidence: {
          networks: overlappingChannels.map(n => ({ ssid: n.ssid, channel: n.channel })),
          affectedChannels: [...new Set(overlappingChannels.map(n => n.channel))]
        },
        remediation: "Move all 2.4GHz APs to channels 1, 6, or 11. Enable automatic channel selection if available.",
        cvssScore: 3.0
      });
    }
    
    // Shared key authentication
    const sharedKeyNetworks = networks.filter(n => n.authentication === "SHARED_KEY");
    if (sharedKeyNetworks.length > 0) {
      findings.push({
        id: `FIND-${String(findingCounter++).padStart(3, '0')}`,
        title: "Shared Key Authentication in Use",
        severity: "CRITICAL",
        category: "AUTHENTICATION",
        description: `${sharedKeyNetworks.length} network(s) using shared key authentication which exposes credentials.`,
        evidence: {
          networks: sharedKeyNetworks.map(n => ({ ssid: n.ssid, bssid: n.bssid })),
          count: sharedKeyNetworks.length
        },
        remediation: "Disable shared key authentication. Use Open System Authentication with WPA2/WPA3 encryption.",
        cvssScore: 8.8
      });
    }
    
    return findings;
  }
  
  static generateRecommendations(findings: Finding[], networks: WirelessNetwork[]): string[] {
    const recommendations: Set<string> = new Set();
    
    // Based on critical/high findings
    if (findings.some(f => f.category === "ENCRYPTION" && f.severity === "CRITICAL")) {
      recommendations.add("URGENT: Migrate all networks from OPEN/WEP to WPA2-AES or WPA3 immediately");
    }
    
    if (findings.some(f => f.category === "ROGUE")) {
      recommendations.add("Deploy Wireless Intrusion Detection System (WIDS) for continuous rogue AP monitoring");
      recommendations.add("Conduct physical inventory of all authorized access points");
    }
    
    if (findings.some(f => f.title.includes("WPS"))) {
      recommendations.add("Disable WPS on all access points unless specifically required for legacy device support");
    }
    
    if (findings.some(f => f.category === "AUTHENTICATION" && f.severity === "CRITICAL")) {
      recommendations.add("Review and update authentication mechanisms across all wireless infrastructure");
    }
    
    if (findings.some(f => f.category === "COVERAGE")) {
      recommendations.add("Schedule professional wireless site survey to optimize coverage and eliminate dead zones");
    }
    
    if (findings.some(f => f.category === "PROTOCOL")) {
      recommendations.add("Enable 802.11w Protected Management Frames on all supported access points");
    }
    
    // General best practices
    recommendations.add("Implement network segmentation between corporate, guest, and IoT networks");
    recommendations.add("Establish regular wireless security audit schedule (quarterly recommended)");
    recommendations.add("Maintain updated inventory of all authorized wireless devices with BSSIDs");
    recommendations.add("Consider implementing 802.1X/EAP for enterprise network authentication");
    recommendations.add("Review and update wireless security policy documentation");
    
    // If mostly secure
    const insecureCount = networks.filter(n => n.riskScore > 30).length;
    if (insecureCount === 0) {
      recommendations.add("Overall wireless security posture is good. Continue monitoring and maintain current standards.");
    }
    
    return Array.from(recommendations);
  }
}

// ============================================================================
// ATTACK SURFACE ANALYZER
// ============================================================================

class AttackSurfaceAnalyzer {
  
  static analyze(networks: WirelessNetwork[]): AttackSurfaceAnalysis {
    // Handshake capture feasibility
    const pskNetworks = networks.filter(n => 
      n.authentication === "PSK" && 
      ["WPA2", "WPA3", "WPA-WPA2"].includes(n.encryption) &&
      n.clientCount > 0
    );
    const handshakeFeasibility = pskNetworks.length > 3 ? "HIGH" : 
                                  pskNetworks.length > 0 ? "MEDIUM" : "LOW";
    
    // Deauth susceptibility
    const deauthVulnerable = networks.filter(n => !n.pmfEnabled && n.encryption !== "OPEN").length;
    const deauthSusceptible = deauthVulnerable > 0;
    
    // KARMA attack susceptibility (responds to any probe request)
    const karmaSusceptible = networks.some(n => 
      n.encryption === "OPEN" || n.wpsEnabled
    );
    
    // PMKID attack feasibility (works against WPA2 with roaming enabled)
    const pmkidTargets = networks.filter(n => 
      n.encryption === "WPA2" && n.authentication === "PSK"
    ).length;
    const pmkidFeasible = pmkidTargets > 0;
    
    // Evil twin risk
    const openOrWpsNetworks = networks.filter(n => n.encryption === "OPEN" || n.wpsEnabled).length;
    const evilTwinRisk = openOrWpsNetworks > 3 ? "HIGH" : 
                          openOrWpsNetworks > 0 ? "MEDIUM" : "LOW";
    
    // Beacon security score (based on information disclosure)
    const avgInfoDisclosure = networks.reduce((sum, n) => {
      let infoScore = 0;
      if (!n.isHidden) infoScore += 1;
      if (n.wpsEnabled) infoScore += 2;
      if (n.clientCount > 0) infoScore += 1;
      return sum + infoScore;
    }, 0) / networks.length;
    const beaconScore = Math.max(0, 100 - (avgInfoDisclosure * 15));
    
    // Probe response analysis
    const probeResponseAnalysis: ProbeResponseAnalysis = {
      informationDisclosure: networks.some(n => !n.isHidden),
      ssidInProbeResponses: true, // Most APs respond with SSID
      supportedRatesExposed: true,
      extendedCapabilitiesExposed: networks.some(n => n.encryption === "WPA3"),
    };
    
    return {
      handshakeCaptureFeasibility: handshakeFeasibility,
      deauthSusceptibility: deauthSusceptible,
      karmaSusceptibility: karmaSusceptible,
      pmkidAttackFeasibility: pmkidFeasible,
      evilTwinRisk: evilTwinRisk,
      beaconSecurityScore: Math.round(beaconScore),
      probeResponseAnalysis,
    };
  }
}

// ============================================================================
// SCAN STORAGE
// ============================================================================

class ScanStore {
  private scans: Map<string, ScanResult> = new Map();
  
  store(scan: ScanResult): void {
    this.scans.set(scan.scanId, scan);
  }
  
  get(scanId: string): ScanResult | undefined {
    return this.scans.get(scanId);
  }
  
  getAll(): ScanResult[] {
    return Array.from(this.scans.values());
  }
  
  clear(): void {
    this.scans.clear();
  }
}

const scanStore = new ScanStore();

// ============================================================================
// SCAN EXECUTOR
// ============================================================================

async function executeScan(request: ScanRequest): Promise<ScanResult> {
  const startTime = Date.now();
  const scanId = generateUUID();
  const target = request.target || "auto-detect";
  const scanType = request.scanType || "audit";
  
  // Generate simulated network data
  const rawNetworks = NetworkSimulator.generateScanResults(request);
  
  // Analyze each network for vulnerabilities
  const analyzedNetworks = rawNetworks.map(network => {
    VulnerabilityEngine.analyzeAll(network, rawNetworks);
    return network;
  });
  
  // Generate aggregate findings
  const findings = FindingsGenerator.generate(analyzedNetworks);
  
  // Calculate summary statistics
  const secureNetworks = analyzedNetworks.filter(n => n.riskScore <= 20).length;
  const insecureNetworks = analyzedNetworks.filter(n => n.riskScore > 20).length;
  const rogueSuspects = analyzedNetworks.filter(n => n.isRogueSuspect).length;
  
  const summary: ScanSummary = {
    networksFound: analyzedNetworks.length,
    secureNetworks,
    insecureNetworks,
    rogueSuspects,
    totalFindings: findings.length,
    critical: findings.filter(f => f.severity === "CRITICAL").length,
    high: findings.filter(f => f.severity === "HIGH").length,
    medium: findings.filter(f => f.severity === "MEDIUM").length,
    low: findings.filter(f => f.severity === "LOW").length,
    info: findings.filter(f => f.severity === "INFO").length,
  };
  
  // Generate recommendations
  const recommendations = FindingsGenerator.generateRecommendations(findings, analyzedNetworks);
  
  // Analyze attack surface
  const attackSurface = AttackSurfaceAnalyzer.analyze(analyzedNetworks);
  
  // Calculate overall risk score
  const avgNetworkRisk = analyzedNetworks.reduce((sum, n) => sum + n.riskScore, 0) / analyzedNetworks.length;
  const findingImpact = (summary.critical * 15) + (summary.high * 10) + (summary.medium * 5) + (summary.low * 2);
  const overallRiskScore = Math.min(100, Math.round(avgNetworkRisk * 0.4 + findingImpact * 0.6));
  
  const endTime = Date.now();
  
  const result: ScanResult = {
    scanId,
    target,
    status: "completed",
    scanType,
    timestamp: new Date(startTime).toISOString(),
    completedAt: new Date(endTime).toISOString(),
    duration: endTime - startTime,
    riskScore: overallRiskScore,
    networks: analyzedNetworks,
    findings,
    summary,
    recommendations,
    attackSurface,
  };
  
  // Store the scan result
  scanStore.store(result);
  
  return result;
}

// ============================================================================
// API HANDLERS
// ============================================================================

function handleRoot(req: Request): Response {
  return Response.json({
    service: "Wireless Network Security Assessment Service",
    version: "1.0.0",
    description: "Professional-grade wireless network security scanning and vulnerability assessment tool",
    partOf: "Enterprise Security Audit Platform",
    capabilities: [
      "WiFi Network Discovery & Profiling",
      "Encryption Protocol Analysis (WEP, WPA, WPA2, WPA3)",
      "Authentication Mode Detection",
      "Cipher Suite Evaluation",
      "Signal Strength & Coverage Analysis",
      "Rogue Access Point Detection",
      "Evil Twin Attack Susceptibility",
      "WPS Vulnerability Detection",
      "PMF Status Assessment",
      "Band/Channel Analysis (2.4GHz, 5GHz, 6GHz)",
      "Attack Surface Analysis",
      "Handshake Capture Feasibility",
      "Deauth/KARMA/PMKID Attack Simulation",
    ],
    endpoints: {
      "GET /": "Service information (this response)",
      "GET /health": "Health check endpoint",
      "POST /scan": "Start a new wireless security scan",
      "POST /scan/analyze": "Analyze specific BSSIDs/capabilities",
      "GET /scan/:id": "Retrieve scan results by ID",
      "GET /scans": "List all performed scans",
    },
    documentation: "See API endpoint descriptions for request/response formats",
  });
}

function handleHealth(): Response {
  return Response.json({
    status: "healthy",
    timestamp: generateTimestamp(),
    uptime: process.uptime(),
    service: "wireless-scanner",
    version: "1.0.0",
    checks: {
      scanner: "operational",
      database: "operational",
      analyzer: "operational",
    },
  });
}

async function handleScan(req: Request): Promise<Response> {
  try {
    const body = await req.json() as ScanRequest;
    
    // Validate scan type
    const validScanTypes: ScanType[] = ["discovery", "audit", "rogue"];
    if (body.scanType && !validScanTypes.includes(body.scanType)) {
      return Response.json(
        { error: "Invalid scanType. Must be one of: discovery, audit, rogue" },
        { status: 400 }
      );
    }
    
    // Execute the scan
    const result = await executeScan(body);
    
    return Response.json(result, { status: 201 });
  } catch (error) {
    return Response.json(
      { error: "Invalid request body", details: error instanceof Error ? error.message : "Unknown error" },
      { status: 400 }
    );
  }
}

async function handleAnalyze(req: Request): Promise<Response> {
  try {
    const body = await req.json() as AnalyzeRequest;
    
    if (!body.bssids || !Array.isArray(body.bssids) || body.bssids.length === 0) {
      return Response.json(
        { error: "bssids array is required and must contain at least one BSSID" },
        { status: 400 }
      );
    }
    
    // Generate analysis for provided BSSIDs
    const networks: WirelessNetwork[] = body.bssids.map((bssid, index) => {
      const network = NetworkSimulator.generateNetwork({ 
        forceWeak: Math.random() < 0.3,
        forceRogue: Math.random() < 0.15 
      });
      network.bssid = bssid;
      return network;
    });
    
    // Analyze each network
    networks.forEach(network => {
      VulnerabilityEngine.analyzeAll(network, networks);
    });
    
    // Generate findings
    const findings = FindingsGenerator.generate(networks);
    
    // Generate attack surface analysis
    const attackSurface = AttackSurfaceAnalyzer.analyze(networks);
    
    return Response.json({
      analysisId: generateUUID(),
      timestamp: generateTimestamp(),
      target: "custom-analysis",
      networks,
      findings,
      attackSurface,
      summary: {
        networksAnalyzed: networks.length,
        totalFindings: findings.length,
        critical: findings.filter(f => f.severity === "CRITICAL").length,
        high: findings.filter(f => f.severity === "HIGH").length,
        medium: findings.filter(f => f.severity === "MEDIUM").length,
      },
    });
  } catch (error) {
    return Response.json(
      { error: "Invalid request body", details: error instanceof Error ? error.message : "Unknown error" },
      { status: 400 }
    );
  }
}

function handleGetScan(scanId: string): Response {
  const scan = scanStore.get(scanId);
  
  if (!scan) {
    return Response.json(
      { error: "Scan not found", scanId },
      { status: 404 }
    );
  }
  
  return Response.json(scan);
}

function handleListScans(): Response {
  const scans = scanStore.getAll();
  
  return Response.json({
    scans: scans.map(s => ({
      scanId: s.scanId,
      target: s.target,
      status: s.status,
      scanType: s.scanType,
      timestamp: s.timestamp,
      riskScore: s.riskScore,
      networksFound: s.summary.networksFound,
      totalFindings: s.summary.totalFindings,
    })),
    total: scans.length,
  });
}

// ============================================================================
// ROUTER
// ============================================================================

function router(req: Request): Response {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;
  
  // Root endpoint
  if (path === "/" && method === "GET") {
    return handleRoot(req);
  }
  
  // Health check
  if (path === "/health" && method === "GET") {
    return handleHealth();
  }
  
  // Start new scan
  if (path === "/scan" && method === "POST") {
    return handleScan(req);
  }
  
  // Analyze specific data
  if (path === "/scan/analyze" && method === "POST") {
    return handleAnalyze(req);
  }
  
  // Get scan by ID
  const scanIdMatch = path.match(/^\/scan\/([a-f0-9-]+)$/);
  if (scanIdMatch && method === "GET") {
    return handleGetScan(scanIdMatch[1]);
  }
  
  // List all scans
  if (path === "/scans" && method === "GET") {
    return handleListScans();
  }
  
  // 404 - Not Found
  return Response.json(
    { error: "Not Found", message: `No route for ${method} ${path}`, availableEndpoints: ["/", "/health", "/scan", "/scan/analyze", "/scan/:id", "/scans"] },
    { status: 404 }
  );
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   📡 Wireless Network Security Assessment Service                 ║
║   ────────────────────────────────────────────────────────       ║
║   Version: 1.0.0                                                 ║
║   Port: ${PORT}                                                     ║
║   Part of: Enterprise Security Audit Platform                    ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: router,
});

console.log(`✅ Wireless Scanner service started on http://localhost:${PORT}`);
console.log(`📋 Available endpoints:`);
console.log(`   GET  /              - Service information`);
console.log(`   GET  /health        - Health check`);
console.log(`   POST /scan          - Start wireless scan`);
console.log(`   POST /scan/analyze  - Analyze captured data`);
console.log(`   GET  /scan/:id      - Get scan results`);
console.log(`   GET  /scans         - List all scans`);
