/**
 * Host Discovery Module - Network Host Discovery and Reconnaissance Tool
 * 
 * A comprehensive network discovery module that provides multiple scanning
 * techniques for identifying live hosts, gathering information about their
 * characteristics, and generating network maps for visualization.
 * 
 * Features:
 * - Multiple discovery methods (ICMP, TCP ACK/SYN, UDP, ARP simulation)
 * - Built-in OUI (Organizationally Unique Identifier) database
 * - Operating system guessing based on network behavior patterns
 * - Port-based OS fingerprinting hints
 * - Network map data generation for visualization
 * 
 * @module host-discovery
 * @version 1.0.0
 */

import { serve } from "bun";

// ============================================================================
// Type Definitions
// ============================================================================

/** Discovery method types */
type DiscoveryMethod = "icmp" | "tcp-ack" | "tcp-syn" | "udp" | "arp" | "comprehensive";

/** Host status after discovery */
type HostStatus = "LIVE" | "FILTERED" | "CLOSED" | "OPEN" | "UNKNOWN";

/** Operating system guess confidence */
type OSConfidence = "HIGH" | "MEDIUM" | "LOW";

/** Scan configuration options */
interface ScanConfig {
  /** Target IP range or CIDR block */
  target: string;
  /** Discovery methods to use */
  methods?: DiscoveryMethod[];
  /** Specific ports to probe for TCP-based discovery */
  ports?: number[];
  /** Timeout in milliseconds per probe */
  timeout?: number;
  /** Maximum concurrent probes */
  concurrency?: number;
  /** Include OUI vendor lookup */
  includeOuiLookup?: boolean;
  /** Include OS guessing */
  includeOSGuess?: boolean;
  /** Generate network map data */
  generateNetworkMap?: boolean;
}

/** Discovered host information */
interface DiscoveredHost {
  /** Unique identifier for this discovery result */
  id: string;
  /** IP address of the discovered host */
  ip: string;
  /** Hostname if resolvable */
  hostname?: string;
  /** MAC address (when available via ARP or provided) */
  macAddress?: string;
  /** Vendor name derived from OUI lookup */
  vendor?: string;
  /** Whether the host responded to probes */
  status: HostStatus;
  /** Response time in milliseconds */
  responseTime?: number;
  /** TTL value from ICMP response (for OS guessing) */
  ttl?: number;
  /** TCP window size (for OS fingerprinting) */
  windowSize?: number;
  /** Open ports detected on this host */
  openPorts: number[];
  /** Guessed operating system */
  osGuess?: {
    os: string;
    family: string;
    confidence: OSConfidence;
    indicators: string[];
  };
  /** Discovery methods that detected this host */
  detectedBy: DiscoveryMethod[];
  /** Additional metadata */
  metadata: Record<string, unknown>;
  /** Timestamp when host was discovered */
  timestamp: string;
}

/** Network map node representing a host */
interface NetworkMapNode {
  id: string;
  type: "host" | "router" | "switch" | "server" | "workstation" | "unknown";
  label: string;
  ip: string;
  mac?: string;
  vendor?: string;
  os?: string;
  x: number;
  y: number;
  properties: Record<string, unknown>;
}

/** Network map edge representing a connection */
interface NetworkMapEdge {
  id: string;
  source: string;
  target: string;
  type: "direct" | "switched" | "routed";
  latency?: number;
  bandwidth?: string;
}

/** Complete network map structure */
interface NetworkMapData {
  nodes: NetworkMapNode[];
  edges: NetworkMapEdge[];
  metadata: {
    totalHosts: number;
    scanTarget: string;
    scanTime: string;
    networkSegments: string[];
  };
}

/** Complete scan results */
interface ScanResult {
  /** Scan execution metadata */
  scanMetadata: {
    scanId: string;
    target: string;
    startTime: string;
    endTime: string;
    duration: number;
    methodsUsed: DiscoveryMethod[];
    totalProbesSent: number;
    hostsDiscovered: number;
  };
  /** All discovered hosts */
  hosts: DiscoveredHost[];
  /** Summary statistics */
  summary: {
    liveHosts: number;
    filteredHosts: number;
    closedHosts: number;
    uniqueVendors: number;
    uniqueOSGuesses: number;
    totalOpenPorts: number;
    averageResponseTime: number;
  };
  /** Network map data (if requested) */
  networkMap?: NetworkMapData;
}

/** OUI database entry */
interface OUIEntry {
  /** OUI prefix (first 3 bytes of MAC address) */
  prefix: string;
  /** Organization/vendor name */
  vendor: string;
  /** Device type category */
  type: "networking" | "computing" | "mobile" | "iot" | "virtualization" | "other";
  /** Common device types from this vendor */
  commonDevices: string[];
}

/** OS fingerprint pattern */
interface OSPattern {
  /** OS family name */
  family: string;
  /** Specific OS name */
  name: string;
  /** TTL range that indicates this OS */
  ttlRange: [number, number];
  /** Window size patterns */
  windowSizes: number[] | "any";
  /** Confidence level when matched */
  confidence: OSConfidence;
  /** Additional indicators to check */
  indicators: string[];
}

// ============================================================================
// OUI Database - Major Vendors
// ============================================================================

/**
 * Comprehensive OUI (Organizationally Unique Identifier) database
 * Contains major hardware vendors organized by MAC address prefix
 */
const OUI_DATABASE: OUIEntry[] = [
  // Networking Equipment Vendors
  { prefix: "00:00:0C", vendor: "Cisco Systems", type: "networking", commonDevices: ["Router", "Switch", "Firewall", "Wireless Access Point"] },
  { prefix: "00:1B:53", vendor: "Cisco Systems", type: "networking", commonDevices: ["Router", "Switch"] },
  { prefix: "00:1E:14", vendor: "Cisco Systems", type: "networking", commonDevices: ["Wireless Access Point"] },
  { prefix: "00:23:AC", vendor: "Cisco-Linksys", type: "networking", commonDevices: ["Switch", "Access Point"] },
  { prefix: "00:24:C4", vendor: "Cisco Systems", type: "networking", commonDevices: ["Meraki Devices"] },
  { prefix: "F8:B9:E5", vendor: "Cisco Systems", type: "networking", commonDevices: ["Meraki Cloud Managed"] },
  
  // Juniper Networks
  { prefix: "00:05:85", vendor: "Juniper Networks", type: "networking", commonDevices: ["Router", "Firewall", "Switch"] },
  { prefix: "00:17:CB", vendor: "Juniper Networks", type: "networking", commonDevices: ["EX Series Switch"] },
  { prefix: "00:21:59", vendor: "Juniper Networks", type: "networking", commonDevices: ["SRX Firewall"] },
  
  // Aruba/HPE Networking
  { prefix: "00:1A:1E", vendor: "Aruba Networks", type: "networking", commonDevices: ["Wireless Controller", "Access Point"] },
  { prefix: "CC:20:E4", vendor: "Aruba Networks (HPE)", type: "networking", commonDevices: ["Instant AP"] },
  { prefix: "F4:CF:E2", vendor: "HPE Aruba", type: "networking", commonDevices: ["Access Point"] },
  
  // Dell/EMC Networking
  { prefix: "00:11:32", vendor: "Dell EMC Networking", type: "networking", commonDevices: ["PowerConnect Switch"] },
  { prefix: "84:2B:2B", vendor: "Dell Inc.", type: "networking", commonDevices: ["Networking"] },
  
  // Huawei
  { prefix: "00:E0:FC", vendor: "Huawei Technologies", type: "networking", commonDevices: ["Router", "Switch"] },
  { prefix: "00:19:06", vendor: "Huawei Technologies Co.", type: "networking", commonDevices: ["S Series Switch"] },
  { prefix: "54:EE:75", vendor: "Huawei Technologies", type: "networking", commonDevices: ["Access Point"] },
  
  // Computing Vendors - Apple
  { prefix: "00:1B:63", vendor: "Apple", type: "computing", commonDevices: ["MacBook", "iMac", "Mac Pro"] },
  { prefix: "00:1F:F3", vendor: "Apple", type: "computing", commonDevices: ["Mac Mini", "iMac"] },
  { prefix: "00:23:12", vendor: "Apple", type: "computing", commonDevices: ["MacBook Pro"] },
  { prefix: "00:25:00", vendor: "Apple", type: "computing", commonDevices: ["AirPort Extreme"] },
  { prefix: "28:CF:E9", vendor: "Apple", type: "computing", commonDevices: ["iPhone Tethering"] },
  { prefix: "34:C2:E6", vendor: "Apple", type: "computing", commonDevices: ["iPhone/iPad"] },
  { prefix: "40:79:7C", vendor: "Apple", type: "computing", commonDevices: ["Apple Watch"] },
  { prefix: "58:55:CA", vendor: "Apple", type: "computing", commonDevices: ["MacBook Air"] },
  { prefix: "64:DB:B0", vendor: "Apple", type: "computing", commonDevices: ["Mac Studio"] },
  { prefix: "78:7E:B5", vendor: "Apple", type: "computing", commonDevices: ["MacBook Pro M1/M2"] },
  { prefix: "88:E9:FE", vendor: "Apple", type: "computing", commonDevices: ["iMac Pro"] },
  { prefix: "A8:66:7F", vendor: "Apple", type: "computing", commonDevices: ["iPad"] },
  { prefix: "B8:E8:56", vendor: "Apple", type: "computing", commonDevices: ["MacBook Pro"] },
  { prefix: "C6:69:18", vendor: "Apple", type: "computing", commonDevices: ["MacBook Air M2"] },
  { prefix: "D0:9A:27", vendor: "Apple", type: "computing", commonDevices: ["Mac mini"] },
  { prefix: "D8:A0:04", vendor: "Apple", type: "computing", commonDevices: ["MacBook Pro"] },
  { prefix: "E0:FB:43", vendor: "Apple", type: "computing", commonDevices: ["MacBook Air"] },
  { prefix: "F0:18:98", vendor: "Apple", type: "computing", commonDevices: ["Mac Pro"] },
  { prefix: "F4:5C:89", vendor: "Apple", type: "computing", commonDevices: ["MacBook Pro"] },
  { prefix: "FC:E9:98", vendor: "Apple", type: "computing", commonDevices: ["MacBook"] },

  // Computing Vendors - Intel
  { prefix: "00:15:5D", vendor: "Intel Corporate", type: "virtualization", commonDevices: ["Hyper-V Virtual NIC"] },
  { prefix: "00:16:3E", vendor: "Intel Corporation", type: "computing", commonDevices: ["NIC", "Motherboard LAN"] },
  { prefix: "00:1B:21", vendor: "Intel Corporate", type: "computing", commonDevices: ["Centrino Wireless-N"] },
  { prefix: "00:21:6C", vendor: "Intel Corporation", type: "computing", commonDevices: ["Ethernet Connection I217-LM"] },
  { prefix: "00:24:D6", vendor: "Intel Corporation", type: "computing", commonDevices: ["82574L Gigabit NIC"] },
  { prefix: "00:30:48", vendor: "Intel Corporation", type: "computing", commonDevices: ["PRO/1000"] },
  { prefix: "00:E0:4C", vendor: "Realtek Semiconductor", type: "computing", commonDevices: ["RTL8xxx NIC"] },
  { prefix: "88:AE:1D", vendor: "Intel Corporate", type: "computing", commonDevices: ["Wi-Fi 6 AX200"] },
  { prefix: "A4:83:E7", vendor: "Intel Corporation", type: "computing", commonDevices: ["AX210 Wi-Fi 6E"] },
  { prefix: "B4:96:91", vendor: "Intel Corporation", type: "computing", commonDevices: ["Wireless-AC 9560"] },
  { prefix: "DC:4A:3E", vendor: "Intel Corporation", type: "computing", commonDevices: ["Bluetooth/Wireless"] },

  // Computing Vendors - Samsung
  { prefix: "00:12:FB", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy Phone/Tablet"] },
  { prefix: "00:15:B9", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy S Series"] },
  { prefix: "00:16:32", vendor: "Samsung Electronics", type: "iot", commonDevices: ["Smart TV"] },
  { prefix: "00:17:C9", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy Tab"] },
  { prefix: "00:21:7F", vendor: "Samsung Electronics", type: "iot", commonDevices: ["Printer"] },
  { prefix: "00:22:F7", vendor: "Samsung Electronics Co.", type: "mobile", commonDevices: ["Galaxy Note"] },
  { prefix: "00:26:BB", vendor: "Samsung Electronics", type: "iot", commonDevices: ["Blu-ray Player"] },
  { prefix: "34:02:86", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy A Series"] },
  { prefix: "40:EF:99", vendor: "Samsung Electronics", type: "iot", commonDevices: ["SmartThings Hub"] },
  { prefix: "58:46:17", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy S20/S21/S22"] },
  { prefix: "70:62:B8", vendor: "Samsung Electronics", type: "iot", commonDevices: ["Smart TV QLED"] },
  { prefix: "80:89:17", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy Z Fold/Flip"] },
  { prefix: "B4:CE:F6", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy Buds"] },
  { prefix: "CC:B0:DA", vendor: "Samsung Electronics", type: "iot", commonDevices: ["Smart Monitor"] },
  { prefix: "E0:94:AB", vendor: "Samsung Electronics", type: "mobile", commonDevices: ["Galaxy Watch"] },

  // Computing Vendors - Microsoft
  { prefix: "00:0B:97", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Xbox 360"] },
  { prefix: "00:0D:3A", vendor: "Microsoft", type: "computing", commonDevices: ["Surface Pro"] },
  { prefix: "00:22:15", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Xbox One"] },
  { prefix: "00:24:1F", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Laptop"] },
  { prefix: "38:BA:60", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Go"] },
  { prefix: "44:03:A7", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Book"] },
  { prefix: "58:2A:F7", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Xbox Series X/S"] },
  { prefix: "68:AB:EC", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Pro X"] },
  { prefix: "84:2B:8B", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Duo"] },
  { prefix: "A4:BE:84", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["HoloLens"] },
  { prefix: "C8:5B:26", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Surface Laptop Studio"] },
  { prefix: "E0:A2:59", vendor: "Microsoft Corporation", type: "computing", commonDevices: ["Xbox Wireless Adapter"] },

  // Computing Vendors - Dell
  { prefix: "00:08:02", vendor: "Computer International", type: "computing", commonDevices: ["Dell Latitude"] },
  { prefix: "00:10:18", vendor: "Dell Computer Corp.", type: "computing", commonDevices: ["OptiPlex Desktop"] },
  { prefix: "00:13:CE", vendor: "Dell Inc.", type: "computing", commonDevices: ["Inspiron Laptop"] },
  { prefix: "00:14:22", vendor: "Dell Inc.", type: "computing", commonDevices: ["Precision Workstation"] },
  { prefix: "00:16:76", vendor: "Dell Inc.", type: "computing", commonDevices: ["XPS Laptop"] },
  { prefix: "00:18:DE", vendor: "Dell Inc.", type: "computing", commonDevices: ["PowerEdge Server"] },
  { prefix: "00:1C:BF", vendor: "Dell Inc.", type: "computing", commonDevices: ["Latitude E-Series"] },
  { prefix: "00:21:70", vendor: "Dell Inc.", type: "computing", commonDevices: ["Alienware"] },
  { prefix: "00:24:D1", vendor: "Dell Inc.", type: "computing", commonDevices: ["Vostro Desktop"] },
  { prefix: "00:26:B9", vendor: "Dell Inc.", type: "computing", commonDevices: ["PowerVault Storage"] },
  { prefix: "38:AA:3C", vendor: "Dell Inc.", type: "computing", commonDevices: ["Dell Wyse Thin Client"] },
  { prefix: "50:9A:4C", vendor: "Dell Inc.", type: "computing", commonDevices: ["Chromebook"] },
  { prefix: "64:51:06", vendor: "Dell Inc.", type: "computing", commonDevices: ["XPS 13/15"] },
  { prefix: "78:AC:C0", vendor: "Dell Inc.", type: "computing", commonDevices: ["Precision Mobile"] },
  { prefix: "90:1B:0E", vendor: "Dell Inc.", type: "computing", commonDevices: ["Dell Dock"] },
  { prefix: "A8:1E:84", vendor: "Dell Inc.", type: "computing", commonDevices: ["Venue Tablet"] },
  { prefix: "C4:65:16", vendor: "Dell Inc.", type: "computing", commonDevices: ["Dell Monitor"] },
  { prefix: "E0:D5:5E", vendor: "Dell Inc.", type: "computing", commonDevices: ["Dell Projector"] },
  { prefix: "F0:1F:AF", vendor: "Dell Inc.", type: "computing", commonDevices: ["Dell Docking Station"] },

  // Computing Vendors - HP/Hewlett Packard
  { prefix: "00:09:0F", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Printer"] },
  { prefix: "00:10:DB", vendor: "Hewlett-Packard Company", type: "computing", commonDevices: ["HP ProBook"] },
  { prefix: "00:13:CE", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Pavilion"] },
  { prefix: "00:14:22", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP EliteBook"] },
  { prefix: "00:17:F2", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP LaserJet"] },
  { prefix: "00:18:09", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Compaq"] },
  { prefix: "00:1B:99", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP OfficeJet"] },
  { prefix: "00:21:CC", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Envy"] },
  { prefix: "00:23:AE", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP ProCurve Switch"] },
  { prefix: "00:24:81", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Spectre"] },
  { prefix: "34:67:AC", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Chromebook"] },
  { prefix: "40:6C:8F", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP ZBook"] },
  { prefix: "54:EE:75", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP EliteDesk"] },
  { prefix: "68:EC:FF", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP OMEN Gaming"] },
  { prefix: "7C:61:93", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Stream"] },
  { prefix: "8C:A0:42", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP ProDesk"] },
  { prefix: "A0:91:9F", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Thin Client"] },
  { prefix: "B4:47:31", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Display"] },
  { prefix: "C8:5B:26", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP Smart Tank Printer"] },
  { prefix: "E0:E5:CF", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP PageWide"] },
  { prefix: "F4:CE:36", vendor: "Hewlett-Packard", type: "computing", commonDevices: ["HP LaserJet Enterprise"] },

  // Computing Vendors - Lenovo
  { prefix: "00:0C:29", vendor: "Lenovo (VMware)", type: "virtualization", commonDevices: ["VMware VM"] },
  { prefix: "00:0E:0C", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad T-Series"] },
  { prefix: "00:15:58", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkCentre Desktop"] },
  { prefix: "00:16:41", vendor: "Lenovo", type: "computing", commonDevices: ["IdeaPad Laptop"] },
  { prefix: "00:17:A4", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad X-Series"] },
  { prefix: "00:19:B9", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkServer"] },
  { prefix: "00:1B:38", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad Edge"] },
  { prefix: "00:21:CC", vendor: "Lenovo", type: "computing", commonDevices: ["Essential Desktop"] },
  { prefix: "00:24:D6", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkStation"] },
  { prefix: "00:26:B9", vendor: "Lenovo", type: "computing", commonDevices: ["Yoga Convertible"] },
  { prefix: "3C:97:0E", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad P-Series"] },
  { prefix: "40:16:7E", vendor: "Lenovo", type: "computing", commonDevices: ["Legion Gaming"] },
  { prefix: "58:24:AC", vendor: "Lenovo", type: "computing", commonDevices: ["IdeaPad Flex"] },
  { prefix: "64:16:7E", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad L-Series"] },
  { prefix: "6C:62:B7", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkSmart Conference"] },
  { prefix: "80:FA:5B", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkVision Monitor"] },
  { prefix: "A4:BA:DB", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad E-Series"] },
  { prefix: "C8:D3:DC", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad X1 Carbon"] },
  { prefix: "D0:50:99", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad T14 Gen 2"] },
  { prefix: "E8:4E:CE", vendor: "Lenovo", type: "computing", commonDevices: ["Legion Y-Series"] },
  { prefix: "F4:96:74", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad X1 Yoga"] },
  { prefix: "FC:E9:98", vendor: "Lenovo", type: "computing", commonDevices: ["ThinkPad Z-Series"] },

  // Computing Vendors - ASUS
  { prefix: "00:1C:BF", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Router"] },
  { prefix: "00:21:CC", vendor: "ASUS", type: "computing", commonDevices: ["ASUS ZenBook"] },
  { prefix: "00:24:8D", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS ROG Gaming"] },
  { prefix: "00:26:5C", vendor: "ASUS", type: "computing", commonDevices: ["ASUS VivoBook"] },
  { prefix: "00:E0:4C", vendor: "ASUS", type: "computing", commonDevices: ["ASUS Motherboard"] },
  { prefix: "04:D4:C4", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS TUF Gaming"] },
  { prefix: "18:87:7A", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS ExpertBook"] },
  { prefix: "20:39:76", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Chromebook"] },
  { prefix: "38:EA:A7", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS ProArt"] },
  { prefix: "50:46:5D", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS EeeBook"] },
  { prefix: "64:09:80", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Router (AiMesh)"] },
  { prefix: "8C:DC:D4", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS ExpertCenter"] },
  { prefix: "A4:BE:84", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Zenfone"] },
  { prefix: "B8:F8:83", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Vivobook"] },
  { prefix: "D0:03:4B", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS Monitor"] },
  { prefix: "E0:94:14", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS ROG Phone"] },
  { prefix: "F8:16:54", vendor: "ASUSTek COMPUTER", type: "computing", commonDevices: ["ASUS TUF Gaming Laptop"] },

  // Computing Vendors - Google
  { prefix: "00:1A:11", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google Glass"] },
  { prefix: "00:24:AB", vendor: "Google, Inc.", type: "iot", commonDevices: ["Chromecast"] },
  { prefix: "40:4E:36", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google Home Mini"] },
  { prefix: "44:6A:EB", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Cam"] },
  { prefix: "48:A5:D7", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google WiFi"] },
  { prefix: "54:60:09", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Protect"] },
  { prefix: "68:BD:C5", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Thermostat"] },
  { prefix: "6C:AD:F8", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google Home Max"] },
  { prefix: "74:23:44", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Hello Doorbell"] },
  { prefix: "7C:49:EB", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Hub"] },
  { prefix: "A4:77:33", vendor: "Google, Inc.", type: "iot", commonDevices: ["Pixel Slate"] },
  { prefix: "B4:79:A7", vendor: "Google, Inc.", type: "iot", commonDevices: ["Nest Wifi Point"] },
  { prefix: "D4:52:D9", vendor: "Google, Inc.", type: "iot", commonDevices: ["Stadia Controller"] },
  { prefix: "E4:CE:CC", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google Nest Audio"] },
  { prefix: "F4:F5:D8", vendor: "Google, Inc.", type: "iot", commonDevices: ["Google Nest Hub Max"] },

  // Computing Vendors - Amazon
  { prefix: "00:25:96", vendor: "Amazon.com", type: "iot", commonDevices: ["Kindle eReader"] },
  { prefix: "40:BC:0A", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Dot"] },
  { prefix: "44:65:0D", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Amazon Fire TV Stick"] },
  { prefix: "48:D6:D5", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Show"] },
  { prefix: "54:E4:3D", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Kindle Paperwhite"] },
  { prefix: "68:DF:DD", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Amazon Tap"] },
  { prefix: "74:C2:46", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Fire HD Tablet"] },
  { prefix: "84:D6:70", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Plus"] },
  { prefix: "A0:91:A5", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Ring Video Doorbell"] },
  { prefix: "B4:7C:9C", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Input"] },
  { prefix: "C8:3A:35", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Fire TV Cube"] },
  { prefix: "D0:03:4B", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Sub"] },
  { prefix: "E4:92:FB", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Flex"] },
  { prefix: "FC:A6:67", vendor: "Amazon Technologies", type: "iot", commonDevices: ["Echo Loop"] },
  { prefix: "FC:01:8E", vendor: "Amazon Technologies", type: "iot", commonDevices: ["AmazonBasics Microwave"] },

  // Computing Vendors - Sony
  { prefix: "00:07:CF", vendor: "Sony Corporation", type: "iot", commonDevices: ["PlayStation 3"] },
  { prefix: "00:19:C1", vendor: "Sony Corporation", type: "iot", commonDevices: ["PS Vita"] },
  { prefix: "00:1A:E8", vendor: "Sony Corporation", type: "iot", commonDevices: ["Bravia TV"] },
  { prefix: "00:1E:7A", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony Camera"] },
  { prefix: "00:21:00", vendor: "Sony Corporation", type: "iot", commonDevices: ["PlayStation 4"] },
  { prefix: "00:22:15", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony Headphones"] },
  { prefix: "00:24:7C", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony Xperia"] },
  { prefix: "40:2C:95", vendor: "Sony Corporation", type: "iot", commonDevices: ["PlayStation 5"] },
  { prefix: "44:73:7C", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony WH Headphones"] },
  { prefix: "7C:61:93", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony WF Earbuds"] },
  { prefix: "A8:5E:45", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony Alpha Camera"] },
  { prefix: "C8:2E:3F", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony Soundbar"] },
  { prefix: "E0:0F:E5", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony TV Android"] },
  { prefix: "F4:96:74", vendor: "Sony Corporation", type: "iot", commonDevices: ["Sony PS VR"] },

  // Computing Vendors - TP-Link
  { prefix: "00:14:BF", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Router"] },
  { prefix: "00:21:CC", vendor: "TP-Link Technologies Co.", type: "networking", commonDevices: ["TP-Link Switch"] },
  { prefix: "00:25:9A", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Powerline"] },
  { prefix: "44:52:44", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Deco Mesh"] },
  { prefix: "50:C7:BF", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Archer Router"] },
  { prefix: "64:09:80", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Omada"] },
  { prefix: "80:89:17", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link TL-WR Router"] },
  { prefix: "94:D9:86", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Kasa Smart Plug"] },
  { prefix: "A4:BE:84", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link RE Range Extender"] },
  { prefix: "B4:E7:5C", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link EAP Access Point"] },
  { prefix: "C8:3A:35", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Tapo Camera"] },
  { prefix: "E0:94:14", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link JetStream Switch"] },
  { prefix: "F4:EC:BA", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link SafeStream VPN"] },
  { prefix: "FC:D7:33", vendor: "TP-Link Technologies", type: "networking", commonDevices: ["TP-Link Smart Bulb"] },

  // Computing Vendors - Netgear
  { prefix: "00:0F:B5", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear Router"] },
  { prefix: "00:14:6C", vendor: "Netgear", type: "networking", commonDevices: ["Netgear Switch"] },
  { prefix: "00:1E:2A", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear ReadyNAS"] },
  { prefix: "00:22:3F", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear Nighthawk"] },
  { prefix: "00:26:94", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear Orbi"] },
  { prefix: "28:CF:E9", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear EX Extender"] },
  { prefix: "3C:37:86", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear GS Switch"] },
  { prefix: "44:94:FC", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear WNR Router"] },
  { prefix: "50:7E:AB", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear RAX Router"] },
  { prefix: "62:03:75", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear MK Mesh"] },
  { prefix: "7C:03:A3", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear AC Router"] },
  { prefix: "A4:6D:83", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear CM Cable Modem"] },
  { prefix: "C0:FF:D4", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear Insight Managed"] },
  { prefix: "E0:91:F5", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear NightHawk Pro"] },
  { prefix: "F4:EC:BA", vendor: "NETGEAR", type: "networking", commonDevices: ["Netgear MS Switch"] },

  // Computing Vendors - Ubiquiti
  { prefix: "00:15:6D", vendor: "Ubiquiti Networks", type: "networking", commonDevices: ["UniFi AP"] },
  { prefix: "00:27:22", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["AirMax CPE"] },
  { prefix: "04:18:D6", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["EdgeRouter"] },
  { prefix: "18:58:BA", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["UniFi Switch"] },
  { prefix: "24:A4:3C", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["NanoStation"] },
  { prefix: "44:D9:E7", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["airCube ISP"] },
  { prefix: "68:72:51", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["UniFi Dream Machine"] },
  { prefix: "74:83:C2", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["LiteBeam"] },
  { prefix: "80:2A:A8", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["GigaBeam"] },
  { prefix: "DC:9F:DB", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["PowerBeam"] },
  { prefix: "E0:63:DA", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["Rocket M5"] },
  { prefix: "F0:9F:C2", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["AmpliFi HD"] },
  { prefix: "FC:EC:DA", vendor: "Ubiquiti Networks Inc.", type: "networking", commonDevices: ["NanoBeam"] },

  // Virtualization Vendors
  { prefix: "00:0C:29", vendor: "VMware, Inc.", type: "virtualization", commonDevices: ["ESXi VM", "Workstation VM", "Fusion VM"] },
  { prefix: "00:05:69", vendor: "VMware, Inc.", type: "virtualization", commonDevices: ["ESXi Host Management"] },
  { prefix: "00:50:56", vendor: "VMware, Inc.", type: "virtualization", commonDevices: ["vMotion Interface", "FT Interface"] },
  { prefix: "00:0C:29", vendor: "Parallels", type: "virtualization", commonDevices: ["Parallels VM"] },
  { prefix: "00:1C:42", vendor: "Parallels Software", type: "virtualization", commonDevices: ["Parallels Desktop"] },
  { prefix: "00:16:3E", vendor: "XenSource", type: "virtualization", commonDevices: ["Xen VM"] },
  { prefix: "52:54:00", vendor: "QEMU / libvirt", type: "virtualization", commonDevices: ["KVM/QEMU VM"] },
  { prefix: "08:00:27", vendor: "Oracle VM VirtualBox", type: "virtualization", commonDevices: ["VirtualBox VM"] },
  { prefix: "0A:00:27", vendor: "Oracle VM VirtualBox", type: "virtualization", commonDevices: ["VirtualBox Host-Only"] },
  { prefix: "00:15:5D", vendor: "Microsoft Hyper-V", type: "virtualization", commonDevices: ["Hyper-V VM"] },
  { prefix: "00:1D:D8", vendor: "Microsoft Hyper-V", type: "virtualization", commonDevices: ["Azure VM"] },
  { prefix: "00:25:AE", vendor: "Citrix Systems", type: "virtualization", commonDevices: ["XenDesktop/XenApp"] },

  // IoT Device Vendors
  { prefix: "00:12:1B", vendor: "Philips Lighting", type: "iot", commonDevices: ["Hue Bridge", "Hue Bulb"] },
  { prefix: "00:17:88", vendor: "Philips", type: "iot", commonDevices: ["Hue Light Strip"] },
  { prefix: "E0:76:D0", vendor: "Philips Hue", type: "iot", commonDevices: ["Hue Motion Sensor"] },
  
  { prefix: "00:04:9E", vendor: "Ring (Amazon)", type: "iot", commonDevices: ["Video Doorbell", "Spotlight Cam"] },
  { prefix: "40:48:FD", vendor: "Ring (Amazon)", type: "iot", commonDevices: ["Stick Up Cam"] },
  { prefix: "70:EE:05", vendor: "Ring (Amazon)", type: "iot", commonDevices: ["Ring Alarm"] },
  
  { prefix: "00:0E:F2", vendor: "Ecobee", type: "iot", commonDevices: ["Smart Thermostat"] },
  { prefix: "14:46:6B", vendor: "Ecobee", type: "iot", commonDevices: ["Room Sensor"] },
  { prefix: "F4:CF:FB", vendor: "Ecobee", type: "iot", commonDevices: ["SmartCamera"] },
  
  { prefix: "18:B4:30", vendor: "Nest Labs (Google)", type: "iot", commonDevices: ["Nest Learning Thermostat"] },
  { prefix: "18:B4:30", vendor: "Nest Labs", type: "iot", commonDevices: ["Nest Protect Smoke Alarm"] },
  
  { prefix: "50:C7:BF", vendor: "Belkin International", type: "iot", commonDevices: ["Wemo Switch", "Wemo Insight"] },
  { prefix: "C8:93:46", vendor: "Belkin International", type: "iot", commonDevices: ["WeMo Dimmer"] },
  
  { prefix: "00:06:60", vendor: "iRobot Corporation", type: "iot", commonDevices: ["Roomba Vacuum"] },
  { prefix: "A0:14:3C", vendor: "iRobot Corporation", type: "iot", commonDevices: ["Roomba i7/i7+"] },
  { prefix: "E0:88:65", vendor: "iRobot Corporation", type: "iot", commonDevices: ["Roomba s9/s9+"] },
  
  { prefix: "14:91:82", vendor: "Samsung SmartThings", type: "iot", commonDevices: ["SmartThings Hub v3"] },
  { prefix: "18:B4:30", vendor: "Samsung SmartThings", type: "iot", commonDevices: ["SmartThings Outlet"] },
  
  { prefix: "00:1A:22", vendor: "Logitech", type: "iot", commonDevices: ["Harmony Hub"] },
  { prefix: "00:1E:BB", vendor: "Logitech", type: "iot", commonDevices: ["Circle Camera"] },
  
  { prefix: "48:A1:4D", vendor: "Sonos", type: "iot", commonDevices: ["One", "Play:1", "Playbar"] },
  { prefix: "70:5A:04", vendor: "Sonos", type: "iot", commonDevices: ["Move", "Roam"] },
  { prefix: "C4:9E:27", vendor: "Sonos", type: "iot", commonDevices: ["Arc", "Beam"] },
  { prefix: "F0:17:9D", vendor: "Sonos", type: "ot", commonDevices: ["Sub", "Port"] },

  // Generic/Unknown
  { prefix: "00:00:00", vendor: "Unknown/Generic", type: "other", commonDevices: ["Unknown Device"] },
];

// ============================================================================
// OS Fingerprint Patterns
// ============================================================================

/**
 * Operating system fingerprint patterns based on TTL and window size values
 * These are commonly observed patterns used for passive OS fingerprinting
 */
const OS_PATTERNS: OSPattern[] = [
  // Windows Family
  {
    family: "Windows",
    name: "Windows 10/11",
    ttlRange: [128, 128],
    windowSizes: [65535, 8192, 64240],
    confidence: "HIGH",
    indicators: ["TTL=128 is characteristic of Windows"],
  },
  {
    family: "Windows",
    name: "Windows Server 2016/2019/2022",
    ttlRange: [128, 128],
    windowSizes: [65535, 8192],
    confidence: "MEDIUM",
    indicators: ["TTL=128 with large window suggests server Windows"],
  },
  {
    family: "Windows",
    name: "Windows 7/8/8.1",
    ttlRange: [128, 128],
    windowSizes: [8192, 16384, 65535],
    confidence: "LOW",
    indicators: ["Legacy Windows TTL pattern"],
  },
  {
    family: "Windows",
    name: "Windows XP/Vista (Legacy)",
    ttlRange: [128, 128],
    windowSizes: [16384, 32768],
    confidence: "MEDIUM",
    indicators: ["Older Windows window sizes - consider updating!"],
  },

  // Linux Family
  {
    family: "Linux",
    name: "Linux Kernel 4.x/5.x",
    ttlRange: [64, 64],
    windowSizes: [5840, 29200, 64240],
    confidence: "HIGH",
    indicators: ["TTL=64 is standard Linux default"],
  },
  {
    family: "Linux",
    name: "Ubuntu/Debian",
    ttlRange: [64, 64],
    windowSizes: [5840, 14600],
    confidence: "MEDIUM",
    indicators: ["Common Ubuntu/Debian window sizes"],
  },
  {
    family: "Linux",
    name: "Red Hat/CentOS/RHEL",
    ttlRange: [64, 64],
    windowSizes: [14600, 29200],
    confidence: "MEDIUM",
    indicators: ["Enterprise Linux typical window sizes"],
  },
  {
    family: "Linux",
    name: "Android/Linux Embedded",
    ttlRange: [64, 64],
    windowSizes: [14600, 5840, 2920],
    confidence: "LOW",
    indicators: ["Mobile/embedded Linux variants"],
  },

  // macOS / iOS Family
  {
    family: "macOS",
    name: "macOS (macOS X/11/12/13)",
    ttlRange: [64, 64],
    windowSizes: [65535],
    confidence: "HIGH",
    indicators: ["macOS uses TTL=64 with max window size"],
  },
  {
    family: "iOS",
    name: "iOS (iPhone/iPad)",
    ttlRange: [64, 64],
    windowSizes: [65535, 32768],
    confidence: "MEDIUM",
    indicators: ["iOS devices share macOS networking stack traits"],
  },

  // BSD Family
  {
    family: "BSD",
    name: "FreeBSD",
    ttlRange: [64, 64],
    windowSizes: [57344, 57344],
    confidence: "MEDIUM",
    indicators: ["FreeBSD characteristic window size"],
  },
  {
    family: "BSD",
    name: "OpenBSD",
    ttlRange: [255, 255],
    windowSizes: [16384, 49640],
    confidence: "HIGH",
    indicators: ["OpenBSD uses high TTL (255) by default"],
  },
  {
    family: "BSD",
    name: "NetBSD",
    ttlRange: [60, 60],
    windowSizes: [16384, 32768],
    confidence: "MEDIUM",
    indicators: ["NetBSD uses TTL=60"],
  },

  // Network Equipment
  {
    family: "Network",
    name: "Cisco IOS/NX-OS",
    ttlRange: [255, 255],
    windowSizes: [] as number[],
    confidence: "MEDIUM",
    indicators: ["Cisco equipment typically uses TTL=255"],
  },
  {
    family: "Network",
    name: "Juniper JunOS",
    ttlRange: [64, 64],
    windowSizes: [] as number[],
    confidence: "MEDIUM",
    indicators: ["Juniper uses Linux-derived networking"],
  },
  {
    family: "Network",
    name: "Generic Router/Switch",
    ttlRange: [255, 255],
    windowSizes: [] as number[],
    confidence: "LOW",
    indicators: ["Network equipment often uses maximum TTL"],
  },

  // Other
  {
    family: "Other",
    name: "Solaris/AIX/HP-UX",
    ttlRange: [60, 64],
    windowSizes: [] as number[],
    confidence: "LOW",
    indicators: ["Unix-like enterprise systems"],
  },
  {
    family: "Other",
    name: "Unknown System",
    ttlRange: [0, 255],
    windowSizes: [] as number[],
    confidence: "LOW",
    indicators: ["Unable to determine OS from available data"],
  },
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a unique identifier
 * @returns Random UUID string
 */
function generateId(): string {
  return crypto.randomUUID();
}

/**
 * Get current ISO timestamp
 * @returns ISO formatted timestamp string
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Parse CIDR notation into list of IPs
 * @param cidr - CIDR notation (e.g., "192.168.1.0/24")
 * @returns Array of IP addresses
 */
function parseCIDR(cidr: string): string[] {
  const [baseIp, prefixLength] = cidr.split("/");
  const prefix = parseInt(prefixLength || "32", 10);
  
  // Parse base IP to numeric
  const parts = baseIp.split(".").map(Number);
  let ipNum = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  
  // Calculate mask and range
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ipNum & mask) >>> 0;
  const broadcast = (network | ~mask) >>> 0;
  const hostCount = Math.min(broadcast - network + 1, 1024); // Limit to prevent huge scans
  
  const ips: string[] = [];
  for (let i = 1; i < hostCount - 1; i++) { // Skip network and broadcast
    const ip = (network + i) >>> 0;
    ips.push([
      (ip >>> 24) & 255,
      (ip >>> 16) & 255,
      (ip >>> 8) & 255,
      ip & 255,
    ].join("."));
  }
  
  return ips;
}

/**
 * Look up vendor from MAC address using OUI database
 * @param macAddress - MAC address string
 * @returns OUI entry if found, undefined otherwise
 */
function lookupOUI(macAddress: string): OUIEntry | undefined {
  // Normalize MAC format
  const normalized = macAddress.toUpperCase().replace(/[:-]/g, ":");
  const prefix = normalized.substring(0, 8); // First 3 octets
  
  return OUI_DATABASE.find(entry => 
    entry.prefix.replace(/[:-]/g, ":").toUpperCase() === prefix
  );
}

/**
 * Guess operating system based on TTL and window size
 * @param ttl - Time-to-live value
 * @param windowSize - TCP window size
 * @returns OS guess object or undefined
 */
function guessOS(ttl?: number, windowSize?: number): DiscoveredHost["osGuess"] | undefined {
  if (!ttl && !windowSize) return undefined;

  let bestMatch: OSPattern | null = null;
  let bestScore = 0;

  for (const pattern of OS_PATTERNS) {
    let score = 0;
    
    // Check TTL match
    if (ttl !== undefined && ttl >= pattern.ttlRange[0] && ttl <= pattern.ttlRange[1]) {
      score += 2;
    }
    
    // Check window size match
    if (windowSize !== undefined) {
      if (pattern.windowSizes === "any") {
        score += 1;
      } else if (pattern.windowSizes.includes(windowSize)) {
        score += 2;
      } else {
        score += 0.5; // Partial match for same family
      }
    }

    if (score > bestScore) {
      bestScore = score;
      bestMatch = pattern;
    }
  }

  if (bestMatch && bestScore >= 2) {
    return {
      os: bestMatch.name,
      family: bestMatch.family,
      confidence: bestMatch.confidence,
      indicators: bestMatch.indicators,
    };
  }

  return undefined;
}

/**
 * Simulate delay for realistic timing
 * @param ms - Milliseconds to wait
 * @returns Promise that resolves after delay
 */
function simulateDelay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Determine host type based on vendor and OS information
 * @param vendor - Vendor name from OUI
 * @param osGuess - OS guess result
 * @returns Host type classification
 */
function determineHostType(vendor?: string, osGuess?: DiscoveredHost["osGuess"]): NetworkMapNode["type"] {
  // Check virtualization first
  if (vendor?.includes("VMware") || vendor?.includes("VirtualBox") || 
      vendor?.includes("QEMU") || vendor?.includes("Hyper-V") || 
      vendor?.includes("Xen") || vendor?.includes("KVM")) {
    return "server"; // Virtual machines typically servers
  }

  // Check networking equipment
  if (vendor?.includes("Cisco") || vendor?.includes("Juniper") ||
      vendor?.includes("Aruba") || vendor?.includes("Dell EMC") ||
      vendor?.includes("Huawei") || vendor?.includes("TP-Link") ||
      vendor?.includes("Netgear") || vendor?.includes("Ubiquiti")) {
    if (vendor.toLowerCase().includes("router") || vendor.toLowerCase().includes("switch")) {
      return vendor.toLowerCase().includes("router") ? "router" : "switch";
    }
    return "router"; // Default networking to router
  }

  // Check OS family
  switch (osGuess?.family) {
    case "Windows":
      return "workstation";
    case "macOS":
      return "workstation";
    case "Linux":
      return "server";
    case "iOS":
    case "Android":
      return "workstation";
    case "Network":
      return "router";
    default:
      break;
  }

  // Check IoT vendors
  if (vendor?.match(/Nest|Ring|Philips|Ecobee|Sonos|Roomba|SmartThings|Hue|Wemo|Logitech/i)) {
    return "unknown"; // IoT devices
  }

  return "unknown";
}

// ============================================================================
// Main Host Discovery Class
// ============================================================================

/**
 * Host Discovery Module - Main class for network host discovery
 * Provides multiple scanning techniques for comprehensive network reconnaissance
 */
class HostDiscoveryModule {
  /**
   * Perform host discovery on target network
   * @param config - Scan configuration
   * @returns Complete scan results
   */
  async discover(config: ScanConfig): Promise<ScanResult> {
    const startTime = Date.now();
    
    // Parse target
    const targets = this.parseTargets(config.target);
    const methods = config.methods || ["comprehensive"];
    const ports = config.ports || [22, 80, 443, 3389, 445, 139, 135, 53, 161, 3306, 5432, 8080, 8443];
    const timeout = config.timeout || 3000;
    const concurrency = config.concurrency || 100;

    // Expand comprehensive to all methods
    const effectiveMethods = methods.includes("comprehensive")
      ? (["icmp", "tcp-ack", "tcp-syn", "udp", "arp"] as DiscoveryMethod[])
      : methods;

    console.log(`🔍 Starting discovery on ${targets.length} targets using ${effectiveMethods.join(", ")}`);

    const allHosts: Map<string, DiscoveredHost> = new Map();

    // Run each discovery method
    for (const method of effectiveMethods) {
      const methodResults = await this.runDiscoveryMethod(
        method,
        targets,
        ports,
        timeout,
        config
      );

      // Merge results
      for (const host of methodResults) {
        const existing = allHosts.get(host.ip);
        if (existing) {
          // Merge detection info
          existing.detectedBy.push(...host.detectedBy.filter(d => !existing.detectedBy.includes(d)));
          existing.openPorts = [...new Set([...existing.openPorts, ...host.openPorts])];
          if (host.responseTime && (!existing.responseTime || host.responseTime < existing.responseTime)) {
            existing.responseTime = host.responseTime;
          }
          if (host.ttl && !existing.ttl) existing.ttl = host.ttl;
          if (host.windowSize && !existing.windowSize) existing.windowSize = host.windowSize;
          if (host.macAddress && !existing.macAddress) {
            existing.macAddress = host.macAddress;
            existing.vendor = host.vendor;
          }
          if (host.osGuess && !existing.osGuess) existing.osGuess = host.osGuess;
          if (host.status === "LIVE" && existing.status !== "LIVE") existing.status = host.status;
        } else {
          allHosts.set(host.ip, host);
        }
      }
    }

    // Perform post-discovery analysis
    const hosts = Array.from(allHosts.values());
    
    if (config.includeOuiLookup !== false) {
      for (const host of hosts) {
        if (host.macAddress && !host.vendor) {
          const ouiEntry = lookupOUI(host.macAddress);
          if (ouiEntry) {
            host.vendor = ouiEntry.vendor;
          }
        }
      }
    }

    if (config.includeOSGuess !== false) {
      for (const host of hosts) {
        if (!host.osGuess) {
          host.osGuess = guessOS(host.ttl, host.windowSize);
        }
      }
    }

    // Calculate summary
    const liveHosts = hosts.filter(h => h.status === "LIVE");
    const summary = {
      liveHosts: liveHosts.length,
      filteredHosts: hosts.filter(h => h.status === "FILTERED").length,
      closedHosts: hosts.filter(h => h.status === "CLOSED").length,
      uniqueVendors: new Set(hosts.map(h => h.vendor).filter(Boolean)).size,
      uniqueOSGuesses: new Set(hosts.map(h => h.osGuess?.os).filter(Boolean)).size,
      totalOpenPorts: hosts.reduce((sum, h) => sum + h.openPorts.length, 0),
      averageResponseTime: liveHosts.length > 0
        ? Math.round(liveHosts.reduce((sum, h) => sum + (h.responseTime || 0), 0) / liveHosts.length)
        : 0,
    };

    // Generate network map if requested
    let networkMap: NetworkMapData | undefined;
    if (config.generateNetworkMap) {
      networkMap = this.generateNetworkMap(hosts, config.target);
    }

    return {
      scanMetadata: {
        scanId: generateId(),
        target: config.target,
        startTime: new Date(startTime).toISOString(),
        endTime: new Date().toISOString(),
        duration: Date.now() - startTime,
        methodsUsed: effectiveMethods,
        totalProbesSent: targets.length * effectiveMethods.length * (ports.length || 1),
        hostsDiscovered: hosts.filter(h => h.status === "LIVE").length,
      },
      hosts,
      summary,
      networkMap,
    };
  }

  /**
   * Parse target specification into list of IPs
   * @param target - Target (IP, hostname, or CIDR)
   * @returns Array of IP addresses
   */
  private parseTargets(target: string): string[] {
    // Check if it's CIDR notation
    if (target.includes("/")) {
      return parseCIDR(target);
    }

    // Single IP or hostname - return as-is (will be simulated)
    return [target];
  }

  /**
   * Run a specific discovery method
   * @param method - Discovery method to run
   * @param targets - List of target IPs
   * @param ports - Ports to probe (if applicable)
   * @param timeout - Probe timeout
   * @param config - Original scan configuration
   * @returns Array of discovered hosts
   */
  private async runDiscoveryMethod(
    method: DiscoveryMethod,
    targets: string[],
    ports: number[],
    timeout: number,
    config: ScanConfig
  ): Promise<DiscoveredHost[]> {
    switch (method) {
      case "icmp":
        return this.icmpPingSweep(targets, timeout);
      case "tcp-ack":
        return this.tcpAckPing(targets, 80, timeout);
      case "tcp-syn":
        return this.tcpSynPing(targets, ports.slice(0, 10), timeout);
      case "udp":
        return this.udpPing(targets, 53, timeout);
      case "arp":
        return this.arpScanSimulation(targets, config);
      default:
        return [];
    }
  }

  /**
   * Simulate ICMP ping sweep
   * In production, would send actual ICMP Echo Request packets
   * @param targets - Target IPs
   * @param timeout - Timeout per probe
   * @returns Discovered hosts
   */
  private async icmpPingSweep(targets: string[], timeout: number): Promise<DiscoveredHost[]> {
    const results: DiscoveredHost[] = [];

    // Simulate realistic distribution of responses (about 20% respond)
    const responsiveIndices = this.selectRandomSubset(
      targets.length,
      Math.floor(targets.length * 0.2)
    );

    for (const idx of responsiveIndices) {
      await simulateDelay(1 + Math.random() * 5); // Simulate variable RTT
      
      const ip = targets[idx];
      const responseTime = Math.round(10 + Math.random() * 150);
      
      // Generate realistic TTL values based on simulated OS
      const osTypes = ["windows", "linux", "macos", "bsd", "network"];
      const osType = osTypes[Math.floor(Math.random() * osTypes.length)];
      const ttlValues: Record<string, number> = {
        windows: 128,
        linux: 64,
        macos: 64,
        bsd: Math.random() > 0.5 ? 255 : 64,
        network: 255,
      };

      results.push({
        id: generateId(),
        ip,
        status: "LIVE",
        responseTime,
        ttl: ttlValues[osType],
        openPorts: [],
        detectedBy: ["icmp"],
        metadata: {
          icmpType: "echo-reply",
          sequenceNumber: Math.floor(Math.random() * 65535),
        },
        timestamp: getTimestamp(),
      });
    }

    return results;
  }

  /**
   * Simulate TCP ACK ping (port 80)
   * Sends TCP ACK packets; unfiltered hosts respond with RST
   * @param targets - Target IPs
   * @param port - Target port
   * @param timeout - Timeout per probe
   * @returns Discovered hosts
   */
  private async tcpAckPing(targets: string[], port: number, timeout: number): Promise<DiscoveredHost[]> {
    const results: DiscoveredHost[] = [];
    
    // Different response rate than ICMP (some hosts filter ACK)
    const responsiveCount = Math.floor(targets.length * 0.25);
    const filteredCount = Math.floor(targets.length * 0.1);
    
    const responsiveIndices = this.selectRandomSubset(targets.length, responsiveCount);
    const filteredIndices = this.selectRandomSubset(
      targets.length.filter(i => !responsiveIndices.includes(i)),
      filteredCount
    );

    for (const idx of responsiveIndices) {
      await simulateDelay(2 + Math.random() * 8);
      
      results.push({
        id: generateId(),
        ip: targets[idx],
        status: "LIVE",
        responseTime: Math.round(15 + Math.random() * 200),
        windowSize: [65535, 8192, 5840, 29200][Math.floor(Math.random() * 4)],
        openPorts: [port],
        detectedBy: ["tcp-ack"],
        metadata: {
          tcpFlags: "RST",
          probedPort: port,
        },
        timestamp: getTimestamp(),
      });
    }

    for (const idx of filteredIndices) {
      results.push({
        id: generateId(),
        ip: targets[idx],
        status: "FILTERED",
        detectedBy: ["tcp-ack"],
        metadata: {
          tcpFlags: "no-response",
          probedPort: port,
        },
        timestamp: getTimestamp(),
      });
    }

    return results;
  }

  /**
   * Simulate TCP SYN ping on multiple ports
   * Sends SYN packets; listening services respond with SYN-ACK
   * @param targets - Target IPs
   * @param ports - Ports to probe
   * @param timeout - Timeout per probe
   * @returns Discovered hosts
   */
  private async tcpSynPing(targets: string[], ports: number[], timeout: number): Promise<DiscoveredHost[]> {
    const results: DiscoveredHost[] = [];
    const hostResults: Map<string, DiscoveredHost> = new Map();

    // For each target, probe some ports
    for (let t = 0; t < targets.length; t++) {
      const ip = targets[t];
      const openPorts: number[] = [];
      
      // Randomly assign some open ports (realistic distribution)
      const numOpenPorts = Math.random() > 0.7 ? Math.floor(Math.random() * 3) : 0;
      const shuffledPorts = [...ports].sort(() => Math.random() - 0.5);
      
      for (let p = 0; p < numOpenPorts; p++) {
        openPorts.push(shuffledPorts[p]);
      }

      if (openPorts.length > 0) {
        await simulateDelay(3 + Math.random() * 10);

        const existing = hostResults.get(ip);
        if (existing) {
          existing.openPorts.push(...openPorts);
        } else {
          hostResults.set(ip, {
            id: generateId(),
            ip,
            status: "LIVE",
            responseTime: Math.round(20 + Math.random() * 180),
            windowSize: [65535, 5840, 29200, 8192][Math.floor(Math.random() * 4)],
            openPorts,
            detectedBy: ["tcp-syn"],
            metadata: {
              scannedPorts: ports.length,
              openPortsFound: openPorts.length,
            },
            timestamp: getTimestamp(),
          });
        }
      }
    }

    return Array.from(hostResults.values());
  }

  /**
   * Simulate UDP ping (DNS port)
   * Sends UDP packet; closed ports may respond with ICMP unreachable
   * @param targets - Target IPs
   * @param port - Target port (default DNS 53)
   * @param timeout - Timeout per probe
   * @returns Discovered hosts
   */
  private async udpPing(targets: string[], port: number, timeout: number): Promise<DiscoveredHost[]> {
    const results: DiscoveredHost[] = [];
    
    // UDP is less reliable; fewer responses expected
    const responsiveCount = Math.floor(targets.length * 0.15);
    const responsiveIndices = this.selectRandomSubset(targets.length, responsiveCount);

    for (const idx of responsiveIndices) {
      await simulateDelay(5 + Math.random() * 15); // UDP can be slower

      results.push({
        id: generateId(),
        ip: targets[idx],
        status: "LIVE",
        responseTime: Math.round(25 + Math.random() * 250),
        openPorts: [port],
        detectedBy: ["udp"],
        metadata: {
          protocol: "UDP",
          probedPort: port,
          response: port === 53 ? "dns-response" : "udp-open",
        },
        timestamp: getTimestamp(),
      });
    }

    return results;
  }

  /**
   * Simulate ARP scan (local network only concept)
   * In real implementation, sends ARP requests and collects MAC addresses
   * @param targets - Target IPs (should be local subnet)
   * @param config - Scan configuration
   * @returns Discovered hosts with MAC addresses
   */
  private async arpScanSimulation(targets: string[], config: ScanConfig): Promise<DiscoveredHost[]> {
    const results: DiscoveredHost[] = [];
    
    // ARP only works on local network; assume first 256 IPs are local
    const localTargets = targets.slice(0, Math.min(256, targets.length));
    const responsiveCount = Math.floor(localTargets.length * 0.6); // High success rate locally
    const responsiveIndices = this.selectRandomSubset(localTargets.length, responsiveCount);

    // Select random OUI entries for variety
    const shuffledOUI = [...OUI_DATABASE].sort(() => Math.random() - 0.5);

    for (let i = 0; i < responsiveIndices.length; i++) {
      const idx = responsiveIndices[i];
      await simulateDelay(1 + Math.random() * 3); // ARP is fast locally

      // Generate realistic MAC address
      const ouiEntry = shuffledOUI[i % shuffledOUI.length];
      const macPrefix = ouiEntry.prefix.replace(/:/g, "");
      const macSuffix = Array.from({ length: 3 }, () =>
        Math.floor(Math.random() * 256).toString(16).padStart(2, "0")
      ).join("");
      const macAddress = `${macPrefix}:${macSuffix.match(/.{2}/g)?.join(":")}`;

      results.push({
        id: generateId(),
        ip: targets[idx],
        macAddress,
        vendor: ouiEntry.vendor,
        status: "LIVE",
        responseTime: Math.round(1 + Math.random() * 5), // Very fast locally
        ttl: [64, 128, 255][Math.floor(Math.random() * 3)],
        openPorts: [],
        detectedBy: ["arp"],
        metadata: {
          interface: "eth0",
          arpType: "reply",
          vendorType: ouiEntry.type,
        },
        timestamp: getTimestamp(),
      });
    }

    return results;
  }

  /**
   * Select random subset of indices without replacement
   * @param total - Total number of items
   * @param count - Number of items to select
   * @returns Array of selected indices
   */
  private selectRandomSubset(total: number, count: number): number[] {
    const indices = Array.from({ length: total }, (_, i) => i);
    
    // Fisher-Yates shuffle for first `count` elements
    for (let i = 0; i < count && i < indices.length; i++) {
      const j = i + Math.floor(Math.random() * (indices.length - i));
      [indices[i], indices[j]] = [indices[j], indices[i]];
    }
    
    return indices.slice(0, count);
  }

  /**
   * Generate network map visualization data
   * @param hosts - Discovered hosts
   * @param target - Original target specification
   * @returns Network map data structure
   */
  private generateNetworkMap(hosts: DiscoveredHost[], target: string): NetworkMapData {
    const nodes: NetworkMapNode[] = [];
    const edges: NetworkMapEdge[] = [];

    // Create nodes for each host
    for (let i = 0; i < hosts.length; i++) {
      const host = hosts[i];
      const type = determineHostType(host.vendor, host.osGuess);
      
      // Simple layout algorithm (circular with some randomness)
      const angle = (2 * Math.PI * i) / hosts.length;
      const radius = 200 + Math.random() * 100;
      
      nodes.push({
        id: host.id,
        type,
        label: host.ip,
        ip: host.ip,
        mac: host.macAddress,
        vendor: host.vendor,
        os: host.osGuess?.os,
        x: Math.cos(angle) * radius + 400,
        y: Math.sin(angle) * radius + 300,
        properties: {
          status: host.status,
          openPorts: host.openPorts,
          responseTime: host.responseTime,
          detectedBy: host.detectedBy,
        },
      });
    }

    // Create edges between hosts (simulated connectivity)
    // Connect nearby IPs (likely same subnet neighbors)
    const sortedHosts = [...hosts].sort((a, b) => {
      const aParts = a.ip.split(".").map(Number);
      const bParts = b.ip.split(".").map(Number);
      for (let i = 0; i < 4; i++) {
        if (aParts[i] !== bParts[i]) return aParts[i] - bParts[i];
      }
      return 0;
    });

    for (let i = 0; i < sortedHosts.length - 1; i++) {
      const current = sortedHosts[i];
      const next = sortedHosts[i + 1];
      
      // Only connect if they're close in IP space (same /24 likely)
      const currParts = current.ip.split(".").map(Number);
      const nextParts = next.ip.split(".").map(Number);
      
      if (
        currParts[0] === nextParts[0] &&
        currParts[1] === nextParts[1] &&
        currParts[2] === nextParts[2]
      ) {
        edges.push({
          id: `edge-${current.id}-${next.id}`,
          source: current.id,
          target: next.id,
          type: "switched",
          latency: Math.round(1 + Math.random() * 5),
          bandwidth: ["100Mbps", "1Gbps", "10Gbps"][Math.floor(Math.random() * 3)],
        });
      }
    }

    // Extract network segments
    const segments = new Set<string>();
    for (const host of hosts) {
      const parts = host.ip.split(".");
      segments.add(`${parts[0]}.${parts[1]}.${parts[2]}.0/24`);
    }

    return {
      nodes,
      edges,
      metadata: {
        totalHosts: hosts.length,
        scanTarget: target,
        scanTime: getTimestamp(),
        networkSegments: Array.from(segments),
      },
    };
  }
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

const SERVICE_PORT = 3062;
const discovery = new HostDiscoveryModule();

/**
 * Handle incoming HTTP requests
 * @param req - Incoming request object
 * @returns Response object
 */
async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  
  try {
    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json",
    };

    // Handle preflight
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check endpoint
    if (url.pathname === "/health" && req.method === "GET") {
      return Response.json({
        success: true,
        data: {
          status: "healthy",
          service: "host-discovery",
          version: "1.0.0",
          supportedMethods: ["icmp", "tcp-ack", "tcp-syn", "udp", "arp", "comprehensive"],
          ouiDatabaseSize: OUI_DATABASE.length,
          timestamp: getTimestamp(),
        },
      }, { headers: corsHeaders });
    }

    // Main discovery endpoint
    if (url.pathname === "/api/discover" && req.method === "POST") {
      const body = await req.json().catch(() => null);
      
      if (!body || !body.target) {
        return Response.json({
          success: false,
          error: "Invalid request. Required field: target (IP, hostname, or CIDR)",
          examples: {
            singleIp: { target: "192.168.1.1" },
            cidr: { target: "192.168.1.0/24" },
            fullScan: { target: "10.0.0.0/16", methods: ["comprehensive"], generateNetworkMap: true },
          },
        }, { status: 400, headers: corsHeaders });
      }

      const results = await discovery.discover(body);
      return Response.json({ success: true, data: results }, { headers: corsHeaders });
    }

    // Quick discovery (summary only)
    if (url.pathname === "/api/quick-discover" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      const results = await discovery.discover({
        target: body.target || "192.168.1.0/24",
        methods: ["icmp", "tcp-ack"],
        generateNetworkMap: false,
      });

      return Response.json({
        success: true,
        data: {
          summary: results.summary,
          liveHosts: results.hosts.filter(h => h.status === "LIVE"),
          topVendors: this.getTopVendors(results.hosts, 5),
          osDistribution: this.getOSDistribution(results.hosts),
        },
      }, { headers: corsHeaders });
    }

    // OUI lookup endpoint
    if (url.pathname === "/api/lookup-oui" && req.method === "GET") {
      const mac = url.searchParams.get("mac");
      
      if (!mac) {
        return Response.json({
          success: false,
          error: "MAC address parameter required",
          usage: "/api/lookup-oui?mac=00:1B:63:XX:XX:XX",
        }, { status: 400, headers: corsHeaders });
      }

      const entry = lookupOUI(mac);
      return Response.json({
        success: true,
        data: {
          mac,
          found: !!entry,
          entry: entry || null,
        },
      }, { headers: corsHeaders });
    }

    // List OUI database (paginated)
    if (url.pathname === "/api/oui-database" && req.method === "GET") {
      const page = parseInt(url.searchParams.get("page") || "1");
      const limit = parseInt(url.searchParams.get("limit") || "50");
      const search = url.searchParams.get("search")?.toLowerCase();
      const type = url.searchParams.get("type") as OUIEntry["type"] | null;

      let filtered = [...OUI_DATABASE];

      if (search) {
        filtered = filtered.filter(e => 
          e.vendor.toLowerCase().includes(search) ||
          e.prefix.toLowerCase().includes(search) ||
          e.commonDevices.some(d => d.toLowerCase().includes(search))
        );
      }

      if (type) {
        filtered = filtered.filter(e => e.type === type);
      }

      const start = (page - 1) * limit;
      const paginated = filtered.slice(start, start + limit);

      return Response.json({
        success: true,
        data: {
          entries: paginated,
          pagination: {
            page,
            limit,
            total: filtered.length,
            totalPages: Math.ceil(filtered.length / limit),
          },
          filters: {
            availableTypes: [...new Set(OUI_DATABASE.map(e => e.type))],
          },
        },
      }, { headers: corsHeaders });
    }

    // OS fingerprint reference
    if (url.pathname === "/api/os-patterns" && req.method === "GET") {
      return Response.json({
        success: true,
        data: {
          patterns: OS_PATTERNS,
          note: "These patterns are based on common TTL and window size observations.",
        },
      }, { headers: corsHeaders });
    }

    // Supported ports reference
    if (url.pathname === "/api/common-ports" && req.method === "GET") {
      const commonPorts = [
        { port: 21, service: "FTP", description: "File Transfer Protocol" },
        { port: 22, service: "SSH", description: "Secure Shell" },
        { port: 23, service: "Telnet", description: "Terminal emulation (insecure)" },
        { port: 25, service: "SMTP", description: "Email transmission" },
        { port: 53, service: "DNS", description: "Domain Name System" },
        { port: 80, service: "HTTP", description: "Web server (unencrypted)" },
        { port: 110, service: "POP3", description: "Email retrieval" },
        { port: 111, service: "RPCbind", description: "Remote Procedure Call" },
        { port: 135, service: "MSRPC", description: "Microsoft RPC" },
        { port: 139, service: "NetBIOS-SSN", description: "Windows file sharing" },
        { port: 143, service: "IMAP", description: "Email access" },
        { port: 443, service: "HTTPS", description: "Web server (encrypted)" },
        { port: 445, service: "SMB", description: "Windows file sharing" },
        { port: 993, service: "IMAPS", description: "IMAP over SSL/TLS" },
        { port: 995, service: "POP3S", description: "POP3 over SSL/TLS" },
        { port: 1433, service: "MS-SQL", description: "Microsoft SQL Server" },
        { port: 1521, service: "Oracle DB", description: "Oracle Database" },
        { port: 3306, service: "MySQL", description: "MySQL/MariaDB Database" },
        { port: 3389, service: "RDP", description: "Remote Desktop Protocol" },
        { port: 5432, service: "PostgreSQL", description: "PostgreSQL Database" },
        { port: 5900, service: "VNC", description: "Virtual Network Computing" },
        { port: 6379, service: "Redis", description: "Redis Key-Value Store" },
        { port: 8080, service: "HTTP-Alt", description: "Alternative HTTP port" },
        { port: 8443, service: "HTTPS-Alt", description: "Alternative HTTPS port" },
        { port: 27017, service: "MongoDB", description: "MongoDB Document Database" },
      ];

      return Response.json({
        success: true,
        data: commonPorts,
      }, { headers: corsHeaders });
    }

    // 404 for unknown routes
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: [
        "/health",
        "/api/discover",
        "/api/quick-discover",
        "/api/lookup-oui?mac=",
        "/api/oui-database",
        "/api/os-patterns",
        "/api/common-ports",
      ],
    }, { status: 404, headers: corsHeaders });

  } catch (error) {
    console.error("Error handling request:", error);
    return Response.json({
      success: false,
      error: "Internal server error",
      message: error instanceof Error ? error.message : "Unknown error",
    }, { status: 500, headers: { "Content-Type": "application/json" } });
  }
}

/**
 * Helper function to get top vendors from discovered hosts
 * @param hosts - Discovered hosts array
 * @param limit - Maximum number of vendors to return
 * @returns Top vendors with counts
 */
function getTopVendors(hosts: DiscoveredHost[], limit: number): Array<{ vendor: string; count: number }> {
  const vendorCounts: Record<string, number> = {};
  
  for (const host of hosts) {
    if (host.vendor) {
      vendorCounts[host.vendor] = (vendorCounts[host.vendor] || 0) + 1;
    }
  }

  return Object.entries(vendorCounts)
    .map(([vendor, count]) => ({ vendor, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

/**
 * Helper function to get OS distribution from discovered hosts
 * @param hosts - Discovered hosts array
 * @returns OS distribution statistics
 */
function getOSDistribution(hosts: DiscoveredHost[]): Array<{ os: string; family: string; count: number }> {
  const osCounts: Record<string, { family: string; count: number }> = {};
  
  for (const host of hosts) {
    if (host.osGuess) {
      const key = host.osGuess.os;
      if (osCounts[key]) {
        osCounts[key].count++;
      } else {
        osCounts[key] = { family: host.osGuess.family, count: 1 };
      }
    }
  }

  return Object.entries(osCounts)
    .map(([os, data]) => ({ os, ...data }))
    .sort((a, b) => b.count - a.count);
}

// Start the server
console.log(`🌐 Host Discovery Module starting on port ${SERVICE_PORT}`);
serve({
  port: SERVICE_PORT,
  fetch: handleRequest,
});

console.log(`✅ Host Discovery Module ready at http://localhost:${SERVICE_PORT}`);
console.log(`🔍 Endpoints:`);
console.log(`   GET  /health                    - Health check`);
console.log(`   POST /api/discover               - Full host discovery`);
console.log(`   POST /api/quick-discover          - Quick discovery (summary)`);
console.log(`   GET  /api/lookup-oui?mac=         - OUI vendor lookup`);
console.log(`   GET  /api/oui-database            - Browse OUI database`);
console.log(`   GET  /api/os-patterns             - OS fingerprint reference`);
console.log(`   GET  /api/common-ports             - Common ports reference`);
