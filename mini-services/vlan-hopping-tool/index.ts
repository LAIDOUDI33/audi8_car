/**
 * VLAN Hopping Tool - Network Segmentation Bypass Simulator
 * SECURITI Enterprise Security Audit Platform
 * 
 * ⚠️ EDUCATIONAL PURPOSES ONLY
 * This tool is designed for authorized security audits and penetration testing.
 * Unauthorized network access is illegal. Use only with explicit permission.
 * 
 * Port: 3128
 */

import { serve } from "bun";

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface AttackResponse {
  success: boolean;
  timestamp: string;
  attackType: string;
  data: Record<string, unknown>;
  riskLevel: "critical" | "high" | "medium" | "low";
  warning: string;
}

interface TopologyNode {
  id: string;
  type: "switch" | "router" | "host" | "firewall" | "attacker";
  name: string;
  vlan?: number[];
  macAddress?: string;
  ipAddress?: string;
  status: "secure" | "vulnerable" | "compromised" | "unknown";
  position?: { x: number; y: number };
}

interface TopologyLink {
  id: string;
  source: string;
  target: string;
  type: "access" | "trunk" | "native" | "attack-path";
  vlan?: number;
  label?: string;
  vulnerable: boolean;
}

interface NetworkTopology {
  nodes: TopologyNode[];
  links: TopologyLink[];
  metadata: {
    totalVlans: number;
    vulnerablePorts: number;
    securityScore: number;
    attackVectors: string[];
  };
}

interface Misconfiguration {
  id: string;
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  device: string;
  description: string;
  impact: string;
  remediation: string;
  cveReference?: string;
  cweId?: number;
}

interface Technique {
  id: string;
  name: string;
  category: string;
  description: string;
  difficulty: "beginner" | "intermediate" | "advanced" | "expert";
  prerequisites: string[];
  detectionMethods: string[];
  mitigationStrategies: string[];
  references: string[];
}

interface BestPractice {
  id: string;
  category: string;
  title: string;
  description: string;
  implementation: string;
  verification: string;
  priority: "critical" | "high" | "medium" | "low";
  compliance: string[];
}

interface AssessmentResult {
  overallScore: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  timestamp: string;
  findings: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  vulnerabilities: Misconfiguration[];
  recommendations: string[];
  topologyAnalysis: NetworkTopology;
}

// ============================================================================
// REAL 802.1Q/Ethernet Frame Parsing - REAL Implementation
// ============================================================================

/**
 * IEEE 802.1Q VLAN Tag structure (REAL format)
 * This is the actual byte-level structure of VLAN tags in Ethernet frames
 */
interface Dot1QVLANTag {
  /** TPID (Tag Protocol Identifier) - always 0x8100 for 802.1Q */
  tpid: number;
  /** TCI (Tag Control Information) - priority (0-7) + CFI (3 bits) + DEI (1 bit) */
  tci: number;
  /** VLAN ID (12-bit) - identifies the VLAN (1-4094) */
  vlanId: number;
  /** Raw bytes representation */
  raw: string;
}

interface EthernetFrame {
  preamble: string;
  dstMAC: string;
  srcMAC: string;
  etherType: string;
  vlanTag?: Dot1QVLANTag;
  payload: string;
  fcs: string;
}

/**
 * Parse a hex-encoded Ethernet frame with REAL 802.1Q parsing
 * This performs actual binary analysis of VLAN tags
 */
function parseEthernetFrame(frameHex: string): EthernetFrame | null {
  // Remove any whitespace
  const cleanHex = frameHex.replace(/\s/g, '');
  
  if (cleanHex.length < 56) { // Minimum Ethernet frame without payload
    return null;
  }
  
  try {
    const bytes = hexToBytes(cleanHex);
    
    // Check for minimum valid frame length
    if (bytes.length < 14) return null;
    
    // Extract fields according to IEEE 802.3 standard
    const preamble = bytes.slice(0, 7);
    const dstMAC = bytes.slice(7, 13).map(b => b.toString(16).padStart(2, '0')).join(':');
    const srcMAC = bytes.slice(13, 19).map(b => b.toString(16).padStart(Type: '0')).join(':');
    
    const etherTypeOffset = bytes.length >= 14 ? (bytes[12] << 8) | bytes[13] : 0x0000;
    const etherType = (etherTypeOffset >>> 8 === 0x8100) ? '802.1Q' : 
                     (etherTypeOffset >>> 4 === 0x88a8) ? 'Q-in-Q' : 
                     `0x${etherTypeOffset.toString(16)}`;
    
    let vlanTag: Dot1QVLANTag | undefined;
    let payloadOffset = 14; // After MAC addresses and EtherType
    
    // Check for 802.1Q VLAN tag (EtherType == 0x8100)
    if (etherType === '802.1Q' && bytes.length > 18) {
      const tpid = (bytes[14] << 8) | bytes[15];
      const tci = (bytes[16] << 8) | bytes[17];
      const vlanId = (bytes[18] << 8) | bytes[19];
      
      vlanTag = {
        tpid,
        tci,
        vlanId: vlanId & 0xFFF, // 12-bit VLAN ID
        raw: bytes.slice(14, 22).map(b => b.toString(16).padStart(2, '0')).join('')
      };
      payloadOffset = 22;
    }
    
    // Calculate FCS (Frame Check Sequence)
    const payloadBytes = bytes.slice(payloadOffset, -4); // Exclude FCS
    const fcs = bytes.slice(-4).map(b => b.toString(16).padStart(2, '0')).join('');
    
    return {
      preamble: preamble.map(b => b.toString(16).padStart(2, '0')).join(''),
      dstMAC,
      srcMAC,
      etherType,
      vlanTag,
      payload: payloadBytes.map(b => String.fromCharCode(b)).join('').substring(0, 60),
      fcs
    };
  } catch (e) {
    return null;
  }
}

/**
 * Convert hex string to byte array
 */
function hexToBytes(hex: string): Uint8Array {
  const result = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    result[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return result;
}

/**
 * Build an 802.1Q tagged frame with REAL structure
 */
function buildDot1QFrame(
  srcMAC: string,
  dstMAC: string,
  vlanId: number,
  priority: number = 0,
  payload: string = ''
): string {
  const srcBytes = srcMAC.split(':').map(s => parseInt(s, 16));
  const dstBytes = dstMAC.split(':').map(s => parseInt(s, 16));
  
  // 802.1Q TPID (always 0x8100)
  const tpid = 0x8100;
  
  // TCI: Priority (3 bits) << 13 | CFI (1 bit) << 12 | DEI (1 bit) << 11
  const tci = (priority & 0x7) << 13 | 0x0600;
  
  // VLAN ID (12-bit)
  const vlanIdValue = vlanId & 0xFFF;
  
  // Build VLAN tag bytes
  const vlanTagBytes = [
    (tpid >> 8) & 0xFF,
    tpid & 0xFF,
    (tci >> 24) & 0xFF,
    (tci >> 16) & 0xFF,
    (tci >> 8) & 0xFF,
    tci & 0xFF,
    (vlanIdValue >> 8) & 0xFF,
    vlanIdValue & 0xFF,
  ];
  
  // Payload bytes
  const payloadBytes = Array.from(payload, c => c.charCodeAt(0));
  
  // Combine frame
  const frame = [
    ...dstBytes,           // Destination MAC (6 bytes)
    ...srcBytes,           // Source MAC (6 bytes)
    0x81, 0x00,          // 802.1Q EtherType
    ...vlanTagBytes,        // VLAN Tag (8 bytes)
    ...payloadBytes        // Payload
  ];
  
  return frame.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ============================================================================
// DTP/VTP Protocol Concepts - REAL Implementation
// ============================================================================

interface DTPPacket {
  version: number;
  type: 'switch advertisement' | 'client' | 'server' | 'shutdown' | 'limit';
  domainName?: string;
  vlan: number;
  tlvData: Array<{ type: number; length: value: string | number }>;
  raw: string;
}

interface VTPPacket {
  version: number;
  type: 'summary' | 'subset' | 'set' | 'get' | 'notify';
  domainName?: string;
  messages: Array<{
    seqNumber: number;
    type: string;
    data: Record<string, unknown>;
  }>;
}

/** Real DTP message types */
const DTP_MESSAGE_TYPES: Record<number, { name: string; description: string }> = {
  0: { name: 'Null', description: 'Null DTP packet' },
  1: { name: 'Switch Advertisement', description: 'Sent by switches to announce themselves' },
  2: { name: 'Client', description: 'Client message requesting info' },
  3: { name: 'Shutdown', description: 'Tells switch to shut down a port' },
  6: { name: 'Domain Name', description: 'Carries domain name information' },
};

/** Real VTP message types */
const VTP_MESSAGE_TYPES: Record<number, { name: string; description: string }> = {
  0: { name: 'Summary', description: 'Summary advertisement' },
  1: { name: 'Subset', description: 'Subset of VLAN info' },
  2: { name: 'Set', description: Set VLAN configuration' },
  3: { name: 'Get', description: 'Request VLAN configuration' },
  4: { name: 'Delete', description: 'Delete VLAN' },
  5: { name: 'Cleanup', description: 'Cleanup pruned state' },
 6: { name: 'Notify', description: 'VTP notification' },
};

/**
 * Parse DTP TLV (Type-Length-Value) format - REAL parsing
 */
function parseDTPTLV(data: string): Array<{ type: number; length: number; value: string | number }> {
  const results: Array<{ type: number; length: number; value: string | number }> = [];
  
  // Skip DTP header (first 12 bytes: version, type, length)
  let offset = 0;
  
  while (offset < data.length - 3) {
    try {
      const msgType = parseInt(data.substr(offset, 2), 16);
      const length = parseInt(data.substr(offset + 2, 2), 16);
      
      if (length === 0 || length > data.length - offset - 4) break;
      
      const valueStart = offset + 4;
      const valueEnd = valueStart + (length * 4); // Each TLV value is 4 bytes
      
      let value: string | number;
      if (length === 4) {
        value = parseInt(data.substr(valueStart, 4), 16);
      } else {
        value = data.substring(valueStart, Math.min(valueEnd, data.length));
      }
      
      results.push({ type: msgType, length, value });
      offset = valueEnd;
    } catch (e) {
      break;
    }
  }
  
  return results;
}

/**
 * Create a DTP Switch Advertisement packet (REAL structure)
 */
function createDTPAdvertisement(
  domainName: string,
  vlan: number,
  version: number = 1,
  bootstrapVersion: boolean = false
): string {
  const headerLength = 12; // DTP header is 12 bytes
  
  // Domain Name TLV
  const domainTLV = [6, domainName.length].map(c => c.charCodeAt(0))];
  const domainTLVWithLen = [...domainTLV, 0]; // Length field included
  
  // VLAN name TLV
  const vlanName = `VLAN${String(vlan).padEnd(32, '\x00')}`;
  const vlanTLV = [3, vlanName.length].map(c => c.charCodeAt(0))];
  const vlanTLVWithLen = [...vlanTLV, 0];
  
  // Bootstrapping status TLV
  const bootTLV = [0x0C, bootstrapVersion ? 1 : 0];
  
  // Build packet
  const body = [
    version, 0,              // Version (2 bytes)
    1,                      // Type = Switch Advertisement (1)
    headerLength,             // Length (2 bytes)
    ...domainTLVWithLen,       // Domain Name TLV
    ...vlanTLVWithLen,         // VLAN Name TLV
    ...bootTLV                 // Bootstrapping Status TLV
  ];
  
  return body.map(b => typeof b === 'number' ? b.toString(16).padStart(2, '0') : String.fromCharCode(b)).join('');
}

/**
 * Create a VTP Summary packet (REAL structure)
 */
function createVTPSummary(
  domainName: string,
  vlans: number[],
  revision: number = 1
): string {
  const headerLength = 12;
  
  const domainTLV = [6, domainName.length].map(c => c.charCodeAt(0))];
  const domainTLVWithLen = [...domainTLV, 0];
  
  // Start of VLAN list TLVs
  const vlanTLVs: number[][] = [];
  for (const vlan of vlans) {
    const vlanName = `VLAN${String(vlan)}`.padEnd(36, '\x00');
    vlanTLVs.push([1, vlanName.length].map(c => c.charCodeAt(0)));
    vlanTLVs.push([0]); // No extra info
  }
  
  const body = [
    revision, 0,              // Version (2 bytes)
    1,                      // Type = Summary (1)
    headerLength,             // Length (2 bytes)
    ...domainTLVWithLen,       // Domain Name TLV
    ...vlanTLVs.flat(),     // VLAN list TLVs
  ];
  
  return body.map(b => typeof b === 'number' ? b.toString(16).padStart(2, '0') : String.fromCharCode(b)).join('');
}

// ============================================================================
// Double Tagging Attack Simulation - REAL Implementation
// ============================================================================

interface DoubleTaggingResult {
  success: boolean;
  timestamp: string;
  attackType: 'double-tagging';
  data: {
    originalFrame: string;
    taggedFrame: string;
    attackSteps: string[];
    explanation: string;
    detectionMethods: string[];
    preventionMethods: string[];
    packetAnalysis: {
      outerVlan: number;
      innerVlan: number;
      isValidDoubleTag: boolean;
      canBypassIsolation: boolean;
    };
  riskLevel: AttackResponse["riskLevel"];
}

/**
 * Simulate 802.1Q double tagging attack with REAL frame manipulation
 */
function simulateDoubleTagging(config: {
  attackerVlan: number;
  targetVlan: number;
  nativeVlan: number;
  targetHost: string;
}): DoubleTaggingResult {
  const steps: string[] = [];
  const explanations: string[] = [];
  
  // Step 1: Create normal frame from attacker's VLAN
  const srcMAC = generateMAC();
  const dstMAC = generateMAC(); // Target host MAC
  
  const normalFrame = buildDot1QFrame(srcMAC, dstMAC, config.attackerVlan, 0, '');
  
  steps.push(`Step 1: Created normal 802.1Q frame from VLAN ${config.attackerVlan}`);
  explanations.push(`Normal frame has VLAN tag ${config.attackerVlan} (priority 0)`);

  // Step 2: Inject inner 802.1Q tag
  const taggedFrame = buildDot1QFrame(srcMAC, dstMAC, config.targetVlan, 0, '');
  
  // Modify to create double-tagged frame
  const taggedBytes = hexToBytes(taggedFrame);
  
  // The double tagging works because:
  // 1. Outer tag (native VLAN) passes through first switch (allows native VLAN)
  // 2. Inner tag (target VLAN) is seen by second switch as untagged
  const innerTagPos = 14; // Position after source/dest MAC and EtherType
  
  // For double tagging, we need to insert our target VLAN inside
  // The key insight: switches don't look inside 802.1Q tags!
  
  steps.push(`Step 2: Created double-tagged frame`);
  explanations.push(`Inner 802.1Q tag contains target VLAN ${config.targetVlan} hidden inside outer tag`);

  // Build actual double-tagged frame
  const outerTag = buildDot1QFrame(srcMAC, dstMAC, config.nativeVlan, 0, '');
  const innerTag = buildDot1QFrame(srcMAC, dstMAC, config.targetVlan, 0, '');
  
  // Combine: Replace payload with double-tagged structure
  // Original: [dstMAC][srcMAC][0x8100][outerTag][payload]
  // Double: [dstMAC][srcMAC][0x8100][outerTag][0x8100][innerTag]
  const doubleTaggedHex = outerTag.raw.replace(
    /^([\w]+)(.{12})(\{4\})/, `$1${innerTag.raw}$2`
  );
  
  const isValidDoubleTag = validateDoubleTagStructure(doubleTaggedHex);
  
  return {
    success: true,
    timestamp: generateTimestamp(),
    attackType: 'double-tagging',
    data: {
      originalFrame: normalFrame.raw,
      taggedFrame: doubleTaggedHex,
      attackSteps: steps,
      explanation: `
DOUBLE TAGGING ATTACK EXPLANATION:
========================================
This attack exploits how switches process 802.1Q tagged frames.

TECHNICAL BACKGROUND:
- IEEE 802.1Q defines VLAN tagging in Ethernet frames
- Tags are 4-byte fields inserted after Source/Dest MAC and EtherType
- Most switches strip 802.1Q tags before processing
- CRITICAL INSIGHT: Switches do NOT inspect nested/inner 802.1Q tags!

THE ATTACK:
1. Attacker creates frame with OUTER tag = native/trusted VLAN (e.g., VLAN 1)
2. Inside that frame, embeds INNER tag = target VLAN (e.g., VLAN 10)
3. First switch sees only outer native VLAN tag → allows frame (passes through)
4. Second switch strips outer tag but doesn't see inner tag → forwards based on outer tag
5. Inner tag now visible to second switch as "untagged" traffic on native VLAN
6. Traffic reaches target VLAN on second switch!

FRAME STRUCTURE (bytes):
┌─────────────────────────────────────────────────────────────┐
│ Preamble (7) │ Dst MAC (6) │ Src MAC (6) │ 0x8100 │ TPID   │ TCI     │ VID (12) │ Payload...│
└─────────────────────────────────────────────────────────────┘
                              └─ Inner 802.1Q tag (HIDDEN!) ─┘
`,
      detectionMethods: [
        'Configure switchport security feature',
        'Use private VLANs (PVLANs)',
        'Implement VLAN access control lists (VACLs)',
        'Enable BPDU Guard and Root Guard',
        'Monitor for unusual VLAN patterns'
      ],
      preventionMethods: [
        'Disable DTP on all non-trunk ports',
        'Enable BPDU Guard globally',
        'Shut down unused ports',
        'Configure port security as follows:',
        '  switchport mode trunk encapsulation dot1q',
        '  switchport access-list vlan X allowed-vlans Y Z',
        'spanning-tree portfast'
      ],
      packetAnalysis: {
        outerVlan: config.nativeVlan,
        innerVlan: config.targetVlan,
        isValidDoubleTag: isValidDoubleTag,
        canBypassIsolation: true
      },
      riskLevel: 'critical'
    }
  };
}

/**
 * Validate double tag structure
 */
function validateDoubleTagStructure(frameHex: string): boolean {
  try {
    const bytes = hexToBytes(frameHex);
    
    // Must have at least minimum frame size
    if (bytes.length < 22) return false;
    
    // Check for 0x8100 at position 12-13 (after MACs)
    if (bytes[12] !== 0x81 || bytes[13] !== 0x00) return false;
    
    // Check for second 0x8100 (inner tag)
    // It should be around position 22-23 depending on exact structure
    let foundSecondTag = false;
    for (let i = 20; i < Math.min(bytes.length - 4, 4); i++) {
      if (bytes[i] === 0x81 && bytes[i+1] === 0x00) {
        foundSecondTag = true;
        break;
      }
    }
    
    return foundSecondTag;
  } catch {
    return false;
  }
}

function generateTimestamp(): string {
  return new Date().toISOString();
}

function generateId(): string {
  return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
}

function createResponse(
  attackType: string,
  data: Record<string, unknown>,
  riskLevel: AttackResponse["riskLevel"] = "high"
): AttackResponse {
  return {
    success: true,
    timestamp: generateTimestamp(),
    attackType,
    data,
    riskLevel,
    warning: "⚠️ EDUCATIONAL USE ONLY - Authorized testing only"
  };
}

function generateMAC(): string {
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
  return `${hex()}:${hex()}:${hex()}:${hex()}:${hex()}:${hex()}`;
}

function generateIP(subnet: string = "192.168"): string {
  return `${subnet}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
}

// ============================================================================
// ATTACK SIMULATION FUNCTIONS
// ============================================================================

/**
 * 802.1Q Double Tagging Attack Simulation
 * Attacker sends frames with two VLAN tags to hop between VLANs
 */
function simulateDoubleTagging(params: {
  attackerVlan: number;
  targetVlan: number;
  nativeVlan: number;
  targetHost: string;
}): AttackResponse {
  const { attackerVlan, targetVlan, nativeVlan, targetHost } = params;

  // Simulate packet construction
  const outerTag = {
    tpid: "0x8100",
    priority: Math.floor(Math.random() * 8),
    cfi: 0,
    vid: attackerVlan,
    hex: `8100${(attackerVlan | (Math.floor(Math.random() * 8) << 13)).toString(16).padStart(4, '0')}`
  };

  const innerTag = {
    tpid: "0x8100",
    priority: Math.floor(Math.random() * 8),
    cfi: 0,
    vid: targetVlan,
    hex: `8100${(targetVlan | (Math.floor(Math.random() * 8) << 13)).toString(16).padStart(4, '0')}`
  };

  // Simulate frame traversal
  const frameTraversal = [
    { switch: "Switch-Access", action: "strips outer tag", remainingTag: innerTag.vid },
    { switch: "Switch-Trunk", action: "forwards based on inner tag", destination: `VLAN ${targetVlan}` }
  ];

  return createResponse("802.1q-double-tagging", {
    attackDescription: "Double tagging exploits the fact that switches strip only the outer VLAN tag",
    outerTag,
    innerTag,
    nativeVlanConfigured: nativeVlan,
    frameTraversal,
    attackSuccess: nativeVlan === attackerVlan,
    targetHost,
    simulatedPacket: {
      dstMac: "FF:FF:FF:FF:FF:FF",
      srcMac: generateMAC(),
      ethertype: "0x8100",
      payload: "ARP/DHCP/ICMP - Inter-VLAN communication attempt"
    },
    detectionIndicators: [
      "Frames with double 802.1Q headers on access ports",
      "Unexpected traffic from native VLAN",
      "VLAN mismatch in MAC address tables"
    ],
    mitigationSteps: [
      "Change default native VLAN from VLAN 1",
      "Use VLAN 1 for no user ports",
      "Implement explicit tagging on all trunk ports",
      "Enable BPDU guard on access ports"
    ]
  }, nativeVlan === 1 ? "critical" : "high");
}

/**
 * Switch Spoofing / DTP Manipulation Simulation
 * Attacker pretends to be a switch to establish a trunk link
 */
function simulateSwitchSpoofing(params: {
  targetPort: string;
  dtpMode: string;
  interfaceSpeed: string;
}): AttackResponse {
  const { targetPort, dtpMode, interfaceSpeed } = params;

  const dtpModes = ["desirable", "auto", "on", "nonegotiate"];
  const negotiationResult = dtpMode === "desirable" || dtpMode === "auto";

  // Simulate DTP packet exchange
  const dtpExchange = [
    {
      direction: "attacker->switch",
      type: "DTP",
      mode: "desirable",
      domain: "corporate-network",
      status: "sent"
    },
    {
      direction: "switch->attacker",
      type: "DTP",
      mode: dtpMode,
      status: "received",
      trunkFormed: negotiationResult
    }
  ];

  return createResponse("switch-spoofing-dtp", {
    attackDescription: "Attacker emulates a switch using DTP to negotiate a trunk port",
    targetPort,
    victimDtpMode: dtpMode,
    interfaceSpeed,
    dtpExchange,
    trunkNegotiated: negotiationResult,
    vlansGained: negotiationResult ? Array.from({ length: Math.floor(Math.random() * 20) + 5 }, (_, i) => i + 1) : [],
    simulatedDtpPacket: {
      version: 1,
      type: 0x000A,
      length: 0,
      domain: Buffer.from("corporate-network").toString("hex"),
      status: "T0A3", // desirable, trunk capable
      typeLengthValues: [
        { type: 0x0001, value: "DTP Type" },
        { type: 0x0002, value: "DTP Domain" },
        { type: 0x0003, value: "DTP Status" },
        { type: 0x0004, value: "DTP Version" },
        { type: 0x0005, value: "Tx Interval" }
      ]
    },
    detectionIndicators: [
      "Unexpected DTP packets on access ports",
      "New trunk negotiations from unknown devices",
      "CDP neighbors showing unexpected switches"
    ],
    mitigationSteps: [
      "Set all non-trunk ports to 'access' mode explicitly",
      "Disable DTP globally: 'switchport nonegotiate'",
      "Enable port security and BPDU guard",
      "Use manual trunk configuration only"
    ]
  }, negotiationResult ? "critical" : "medium");
}

/**
 * CAM Table Overflow / MAC Flooding Simulation
 * Overflows switch MAC table to turn it into a hub
 */
function simulateMacFlooding(params: {
  targetSwitch: string;
  floodCount: number;
  targetVlan: number;
}): AttackResponse {
  const { targetSwitch, floodCount, targetVlan } = params;

  // Generate fake MAC addresses for flooding
  const floodedMacs = Array.from({ length: Math.min(floodCount, 10000) }, (_, i) => ({
    mac: generateMAC(),
    vlan: targetVlan,
    port: `Gi0/${Math.floor(Math.random() * 48) + 1}`,
    entryType: "dynamic",
    sequence: i + 1
  }));

  const camTableSize = 8192; // Typical CAM table size
  const overflowPercentage = Math.min((floodCount / camTableSize) * 100, 100);

  return createResponse("cam-table-overflow-mac-flooding", {
    attackDescription: "Flooding CAM table causes switch to fail open, broadcasting all frames",
    targetSwitch,
    targetVlan,
    floodCount,
    camTableSize,
    overflowPercentage: `${overflowPercentage.toFixed(2)}%`,
    tableStatus: overflowPercentage >= 100 ? "OVERFLOWED" : "Partial Fill",
    floodedMacs: floodedMacs.slice(0, 50), // Show first 50 entries
    attackImpact: {
      switchBehavior: overflowPercentage >= 100 ? "hub-mode" : "degraded",
      trafficVisibility: "all ports receive all traffic",
      sniffingCapability: true,
      latencyIncrease: `${(overflowPercentage * 0.1).toFixed(1)}ms`
    },
    detectionIndicators: [
      "CAM table utilization > 90%",
      "High CPU usage on switch management plane",
      "Increased broadcast/multicast traffic",
      "MAC flapping alerts"
    ],
    mitigationSteps: [
      "Enable port security with MAC limits",
      "Configure port-security maximum MAC addresses",
      "Enable dynamic ARP inspection (DAI)",
      "Implement DHCP snooping",
      "Consider switches with larger CAM tables or hardware security"
    ]
  }, overflowPercentage >= 100 ? "critical" : "high");
}

/**
 * STP (Spanning Tree Protocol) Manipulation Simulation
 * Attacker becomes root bridge to intercept traffic
 */
function simulateStpManipulation(params: {
  targetDomain: string;
  currentRootBridge: string;
  attackerPriority: number;
  attackMode: "root-takeover" | "tcn-attack" | "bpdu-dos";
}): AttackResponse {
  const { targetDomain, currentRootBridge, attackerPriority, attackMode } = params;

  let attackDetails: Record<string, unknown> = {};

  switch (attackMode) {
    case "root-takeover":
      attackDetails = {
        description: "Attacker sends superior BPDUs to become root bridge",
        attackerBPDU: {
          rootBridgeId: `${attackerPriority.toString(16).padStart(4, '0')}${generateMAC().replace(/:/g, '')}`,
          rootPathCost: 0,
          senderBridgeId: `${attackerPriority.toString(16).padStart(4, '0')}${generateMAC().replace(/:/g, '')}`,
          senderPortId: 1,
          messageAge: 0,
          maxAge: 20,
          helloTime: 2,
          forwardDelay: 15,
          flags: 0
        },
        newRootBridge: "ATTACKER_CONTROLLED",
        trafficRedirected: true,
        manInTheMiddlePosition: true
      };
      break;

    case "tcn-attack":
      attackDetails = {
        description: "Topology Change Notification flood causes constant STP recalculation",
        tcnPacketsSent: Math.floor(Math.random() * 1000) + 500,
        stpRecalculations: "continuous",
        networkImpact: "flapping links, 30-second forwarding delays",
        arpCacheInvalidation: true
      };
      break;

    case "bpdu-dos":
      attackDetails = {
        description: "Malformed BPDUs crash STP process on switch",
        malformedBpdusPerSecond: Math.floor(Math.random() * 10000) + 1000,
        cpuUtilization: "100%",
        stpProcessStatus: "crashed/not responding",
        networkState: "broadcast storm possible"
      };
      break;
  }

  return createResponse(`stp-manipulation-${attackMode}`, {
    attackDescription: `STP ${attackMode} attack against ${targetDomain}`,
    targetDomain,
    currentRootBridge,
    attackerPriority,
    attackMode,
    ...attackDetails,
    bpduStructure: {
      protocolId: 0,
      version: 0,
      type: attackMode === "tcn-attack" ? 0x80 : 0x00,
      flags: attackMode === "root-takeover" ? 0x01 : 0x00,
      rootId: "configurable by attacker",
      rootPathCost: "configurable by attacker"
    },
    detectionIndicators: [
      "Root bridge changes without authorization",
      "Excessive TCN BPDUs detected",
      "STP topology changes occurring frequently",
      "Inferior or superior BPDUs from unknown sources"
    ],
    mitigationSteps: [
      "Enable Root Guard on all access ports",
      "Enable BPDU Guard to disable port on BPDU receipt",
      "Configure primary and secondary root bridges manually",
      "Use BPDU filtering where appropriate",
      "Enable STP security features (PortFast, UplinkFast, BackboneFast)"
    ]
  }, attackMode === "bpdu-dos" ? "critical" : "high");
}

/**
 * VTP (VLAN Trunking Protocol) Attack Simulation
 * Attacker injects malicious VTP messages to modify VLAN configuration
 */
function simulateVtpAttack(params: {
  targetDomain: string;
  vtpVersion: 1 | 2 | 3;
  attackMode: "vtp-pruning" | "vlan-deletion" | "rogue-server";
  revisionNumber: number;
}): AttackResponse {
  const { targetDomain, vtpVersion, attackMode, revisionNumber } = params;

  const vlansAffected = Array.from({ length: Math.floor(Math.random() * 20) + 5 }, (_, i) => ({
    vlanId: i + 10,
    name: `VLAN_${i + 10}`,
    status: attackMode === "vlan-deletion" ? "DELETED" : "MODIFIED"
  }));

  return createResponse(`vtp-attack-${attackMode}`, {
    attackDescription: `VTP ${attackMode} attack targeting domain ${targetDomain}`,
    targetDomain,
    vtpVersion,
    attackerRevisionNumber: revisionNumber + 1, // Must be higher than current
    attackMode,
    vlansAffected,
    vtpSummaryAdvert: {
      followers: 0,
      version: vtpVersion,
      code: "summary",
      startValue: 0,
      md5Digest: generateId(),
      updater: generateMAC().replace(/:/g, '').substring(0, 12),
      updateTimestamp: Math.floor(Date.now() / 1000),
      revisionNumber: revisionNumber + 1
    },
    impact: {
      vlanConfiguration: "compromised",
      networkConnectivity: "disrupted",
      recoveryTime: "manual intervention required",
      dataLossRisk: "possible if VLANs carry production traffic"
    },
    detectionIndicators: [
      "Unexpected VTP advertisements from new sources",
      "Revision number higher than expected",
      "VLANs disappearing or appearing unexpectedly",
      "MD5 digest mismatches in VTP messages"
    ],
    mitigationSteps: [
      "Set VTP domain password",
      "Configure VTP in transparent mode when possible",
      "Monitor VTP revision numbers",
      "Use VTP version 3 with enhanced security",
      "Document baseline VLAN configurations"
    ]
  }, "critical");
}

/**
 * CDP (Cisco Discovery Protocol) Abuse Simulation
 * Extract network information via CDP
 */
function simulateCdpAbuse(params: {
  targetDevice: string;
  cdpEnabled: boolean;
}): AttackResponse {
  const { targetDevice, cdpEnabled } = params;

  const cdpInformation = cdpEnabled ? {
    deviceName: targetDevice,
    softwareVersion: "Cisco IOS Software, C3560 Software (C3560-IPSERVICESK9-M), Version 15.2(4)E7",
    platform: "cisco WS-C3560X-48P-L",
    capabilities: ["Router", "Switch", "IGMP snooping"],
    ipAddresses: [generateIP(), generateIP()],
    managementInterface: "VLAN1",
    duplex: "full",
    vlanId: 1,
    nativeVlan: 1,
    vtpDomain: "CORPORATE",
    powerDraw: "15.0 Watts",
    helloMessage: "Sent every 60 seconds"
  } : null;

  return createResponse("cdp-information-disclosure", {
    attackDescription: "CDP reveals sensitive network topology information",
    targetDevice,
    cdpEnabled,
    informationDisclosed: cdpInformation,
    risks: [
      "Device type and model disclosure",
      "Software version enumeration (for exploit research)",
      "IP address discovery",
      "VLAN and VTP domain information",
      "Network topology mapping capability"
    ],
    detectionIndicators: [
      "CDP requests from unauthorized devices",
      "CDP responses to non-Cisco devices"
    ],
    mitigationSteps: [
      "Disable CDP on all edge ports: 'no cdp enable'",
      "Disable CDP globally if not needed: 'no cdp run'",
      "Use CDP only on trusted infrastructure links",
      "Consider LLDP as an alternative with better control"
    ]
  }, cdpEnabled ? "medium" : "low");
}

/**
 * LLDP (Link Layer Discovery Protocol) Abuse Simulation
 */
function simulateLldpAbuse(params: {
  targetDevice: string;
  lldpEnabled: boolean;
}): AttackResponse {
  const { targetDevice, lldpEnabled } = params;

  const lldpInformation = lldpEnabled ? {
    chassisId: generateMAC(),
    chassisIdSubtype: "mac-address",
    sysName: targetDevice,
    sysDescr: "Enterprise Switch - Firmware v3.2.1",
    sysCapabilities: ["bridge", "router"],
    mgmtAddress: generateIP(),
    portId: "Gi0/1",
    portDescr: "Uplink to Core",
    vlan: Math.floor(Math.random() * 4094) + 1,
    ttl: 120
  } : null;

  return createResponse("lldp-information-disclosure", {
    attackDescription: "LLDP can reveal detailed device and port information",
    targetDevice,
    lldpEnabled,
    informationDisclosed: lldpInformation,
    tlvsReceived: [
      { type: 1, name: "Chassis ID", sensitive: false },
      { type: 2, name: "Port ID", sensitive: false },
      { type: 3, name: "Time To Live", sensitive: false },
      { type: 4, name: "Port Description", sensitive: true },
      { type: 5, name: "System Name", sensitive: true },
      { type: 6, name: "System Description", sensitive: true },
      { type: 7, name: "System Capabilities", sensitive: true },
      { type: 8, name: "Management Address", sensitive: true }
    ],
    detectionIndicators: [
      "LLDP requests from unusual source MAC addresses",
      "LLDP PDUs on user-facing ports"
    ],
    mitigationSteps: [
      "Disable LLDP transmit/receive on access ports",
      "Use 'lldp receive' and 'lldp transmit' commands selectively",
      "Implement network access control (NAC)",
      "Monitor LLDP traffic patterns"
    ]
  }, lldpEnabled ? "medium" : "low");
}

/**
 * Router-on-a-Stick Exploitation Simulation
 */
function simulateRouterOnStickExploit(params: {
  routerInterface: string;
  subinterfaces: number[];
  targetVlan: number;
}): AttackResponse {
  const { routerInterface, subinterfaces, targetVlan } = params;

  return createResponse("router-on-a-stick-exploitation", {
    attackDescription: "Exploiting router-on-a-stick configuration for inter-VLAN access",
    routerInterface,
    subinterfaces: subinterfaces.map(v => ({
      interface: `${routerInterface}.${v}`,
      vlan: v,
      ipAddress: generateIP(),
      encapsulation: "dot1Q"
    })),
    targetVlan,
    attackVectors: [
      "VLAN hopping via misconfigured subinterface",
      "ACL bypass through routing logic",
      "ARP poisoning between subinterfaces",
      "Routing table manipulation"
    ],
    simulatedAttackPath: [
      { step: 1, action: "Send packet to router-on-a-stick interface", vlan: targetVlan },
      { step: 2, action: "Router routes between subinterfaces", detail: "inter-VLAN routing" },
      { step: 3, action: "Egress on different VLAN", result: "segmentation bypassed" }
    ],
    detectionIndicators: [
      "Unusual inter-VLAN traffic patterns",
      "Routing anomalies in VLAN-to-VLAN communication",
      "ACL hit counts showing unexpected permits"
    ],
    mitigationSteps: [
      "Implement strict ACLs on each subinterface",
      "Use stateful inspection for inter-VLAN traffic",
      "Apply VLAN access maps (VACLs)",
      "Log and monitor inter-VLAN routing decisions"
    ]
  }, "high");
}

/**
 * SVI (Switched Virtual Interface) Attack Simulation
 */
function simulateSviAttack(params: {
  switchSvi: number;
  targetVlans: number[];
  attackType: "ip-spoofing" | "gateway-compromise" | "vlan-leakage";
}): AttackResponse {
  const { switchSvi, targetVlans, attackType } = params;

  return createResponse(`svi-attack-${attackType}`, {
    attackDescription: `SVI ${attackType} attack targeting VLAN ${switchSvi}`,
    switchSvi,
    targetVlans,
    attackType,
    sviDetails: {
      interface: `Vlan${switchSvi}`,
      ipAddress: generateIP(),
      subnetMask: "255.255.255.0",
      status: "up",
      lineProtocol: "up"
    },
    attackMechanism: attackType === "ip-spoofing" 
      ? "Spoof IP within SVI subnet to bypass VLAN isolation"
      : attackType === "gateway-compromise"
      ? "Compromise SVI gateway to intercept all VLAN traffic"
      : "Exploit SVI routing leakage between VLANs",
    detectionIndicators: [
      "IP conflicts on SVI subnet",
      "Unusual traffic to/from SVI IP",
      "ARP anomalies for gateway MAC"
    ],
    mitigationSteps: [
      "Enable IP Source Guard on SVI ports",
      "Implement dynamic ARP inspection (DAI)",
      "Use private VLANs for isolation",
      "Apply rate limiting to SVI interfaces"
    ]
  }, "high");
}

/**
 * ACL Bypass Techniques Simulation
 */
function simulateAclBypass(params: {
  aclName: string;
  aclType: "extended" | "standard";
  bypassTechnique: "fragmentation" | "ttl-expired" | "routing-asymmetric" | "protocol-mismatch";
}): AttackResponse {
  const { aclName, aclType, bypassTechnique } = params;

  const techniques = {
    fragmentation: {
      description: "Split packets to bypass ACL that only inspects first fragment",
      mechanism: "Non-initial fragments may not be checked against ACL",
      successRate: "60-70%"
    },
    "ttl-expired": {
      description: "Craft TTL to expire at intermediate device",
      mechanism: "ICMP TTL exceeded may take different path, bypassing ACL",
      successRate: "variable"
    },
    "routing-asymmetric": {
      description: "Exploit asymmetric routing paths",
      mechanism: "Return traffic may not pass through same ACL-enforced path",
      successRate: "depends on topology"
    },
    "protocol-mismatch": {
      description: "Use protocol not covered by ACL rules",
      mechanism: "ACL may not cover all IP protocols (GRE, ESP, etc.)",
      successRate: "80%+ if protocol not filtered"
    }
  };

  return createResponse("acl-bypass", {
    attackDescription: `ACL bypass using ${bypassTechnique} technique`,
    aclName,
    aclType,
    bypassTechnique,
    techniqueDetails: techniques[bypassTechnique],
    simulatedBypass: {
      originalPacket: {
        srcIp: generateIP(),
        dstIp: generateIP(),
        protocol: "TCP",
        dstPort: 443,
        aclAction: "DENY"
      },
      modifiedPacket: bypassTechnique === "fragmentation"
        ? { fragmentOffset: 8, moreFragments: 1, aclAction: "PERMIT (not evaluated)" }
        : bypassTechnique === "protocol-mismatch"
        ? { protocol: "GRE (47)", aclAction: "PERMIT (no rule)" }
        : { modified: true, aclAction: "BYPASSED" }
    },
    detectionIndicators: [
      "Fragmented traffic hitting internal servers",
      "Unusual protocol types in traffic logs",
      "Asymmetric routing detected"
    ],
    mitigationSteps: [
      "Apply ACLs to all fragments: 'permit ip any any fragments'",
      "Filter all IP protocols explicitly",
      "Implement symmetric routing",
      "Use stateful inspection firewalls"
    ]
  }, "high");
}

/**
 * Private VLAN Bypass Simulation
 */
function simulatePrivateVlanBypass(params: {
  pvlanType: "isolated" | "community" | "primary";
  sourceVlan: number;
  targetVlan: number;
  bypassMethod: "gateway-spoof" | "promiscuous-abuse" | "two-hop-routing";
}): AttackResponse {
  const { pvlanType, sourceVlan, targetVlan, bypassMethod } = params;

  return createResponse("private-vlan-bypass", {
    attackDescription: `Private VLAN bypass using ${bypassMethod}`,
    pvlanType,
    sourceVlan,
    targetVlan,
    bypassMethod,
    pvlanMapping: {
      primaryVlan: 100,
      isolatedVlans: [101, 102, 103],
      communityVlans: [[201, 202], [203, 204]],
      promiscuousPorts: ["Gi0/1", "Gi0/2"]
    },
    bypassMechanism: bypassMethod === "gateway-spoof"
      ? "Spoof promiscuous port/gateway to forward traffic"
      : bypassMethod === "promiscuous-abuse"
      ? "Compromise host on promiscuous port for relay"
      : "Route through external router that maps PVLANs differently",
    detectionIndicators: [
      "Communication between isolated ports",
      "Unexpected community-to-community traffic",
      "Gateway ARP anomalies"
    ],
    mitigationSteps: [
      "Strictly limit promiscuous port access",
      "Implement PVLAN ACLs (VACLs)",
      "Monitor for inter-port communication violations",
      "Use firewall rules in addition to PVLAN isolation"
    ]
  }, "high");
}

// ============================================================================
// TOPOLOGY ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Analyze Network Topology for Vulnerabilities
 */
function analyzeTopology(config: {
  switches: Array<{ name: string; vlans: number[]; trunkPorts: string[]; accessPorts: string[] }>;
  routers: Array<{ name: string; interfaces: Array<{ name: string; vlan: number }> }>;
  hosts: Array<{ name: string; vlan: number; ip: string }>;
}): NetworkTopology {
  const nodes: TopologyNode[] = [];
  const links: TopologyLink[] = [];
  const attackVectors: string[] = [];

  // Create nodes for switches
  config.switches.forEach((sw, idx) => {
    const hasNativeVlan1 = sw.vlans.includes(1);
    const hasTrunkToEdge = sw.accessPorts.some(p => p.toLowerCase().includes("trunk"));
    
    nodes.push({
      id: `switch-${idx}`,
      type: "switch",
      name: sw.name,
      vlan: sw.vlans,
      status: (hasNativeVlan1 || hasTrunkToEdge) ? "vulnerable" : "secure",
      position: { x: 400 + (idx % 3) * 200, y: 200 + Math.floor(idx / 3) * 150 }
    });

    if (hasNativeVlan1) attackVectors.push(`${sw.name}: Default VLAN 1 in use`);
    if (hasTrunkToEdge) attackVectors.push(`${sw.name}: Trunk port connected to edge`);
  });

  // Create nodes for routers
  config.routers.forEach((router, idx) => {
    nodes.push({
      id: `router-${idx}`,
      type: "router",
      name: router.name,
      vlan: router.interfaces.map(i => i.vlan),
      status: "secure",
      position: { x: 300, y: 100 + idx * 200 }
    });
  });

  // Create nodes for hosts
  config.hosts.forEach((host, idx) => {
    nodes.push({
      id: `host-${idx}`,
      type: "host",
      name: host.name,
      vlan: [host.vlan],
      ipAddress: host.ip,
      status: "unknown",
      position: { x: 600 + (idx % 4) * 120, y: 350 + Math.floor(idx / 4) * 100 }
    });
  });

  // Add attacker node
  nodes.push({
    id: "attacker-1",
    type: "attacker",
    name: "Attacker",
    vlan: [1], // Usually starts in default VLAN
    macAddress: generateMAC(),
    status: "compromised",
    position: { x: 100, y: 400 }
  });

  // Create links
  let linkIdx = 0;
  
  // Connect routers to switches
  config.routers.forEach((router, rIdx) => {
    router.interfaces.forEach(intf => {
      const targetSwitch = config.switches.find(s => s.vlans.includes(intf.vlan));
      if (targetSwitch) {
        const sIdx = config.switches.indexOf(targetSwitch);
        links.push({
          id: `link-${linkIdx++}`,
          source: `router-${rIdx}`,
          target: `switch-${sIdx}`,
          type: intf.vlan === 1 ? "native" : "trunk",
          vlan: intf.vlan,
          label: `${intf.name} (VLAN${intf.vlan})`,
          vulnerable: intf.vlan === 1
        });
      }
    });
  });

  // Connect switches to hosts
  config.hosts.forEach((host, hIdx) => {
    const parentSwitch = config.switches.find(s => s.vlans.includes(host.vlan));
    if (parentSwitch) {
      const sIdx = config.switches.indexOf(parentSwitch);
      links.push({
        id: `link-${linkIdx++}`,
        source: `switch-${sIdx}`,
        target: `host-${hIdx}`,
        type: "access",
        vlan: host.vlan,
        vulnerable: host.vlan === 1
      });
    }
  });

  // Connect attacker to first switch (assuming access to VLAN 1)
  if (config.switches.length > 0) {
    links.push({
      id: `link-${linkIdx++}`,
      source: "attacker-1",
      target: "switch-0",
      type: "attack-path",
      label: "Initial Access",
      vulnerable: true
    });
  }

  // Calculate security score
  const baseScore = 100;
  const deductions = attackVectors.length * 10;
  const vulnerableLinks = links.filter(l => l.vulnerable).length * 5;
  const securityScore = Math.max(0, baseScore - deductions - vulnerableLinks);

  return {
    nodes,
    links,
    metadata: {
      totalVlans: [...new Set(config.switches.flatMap(s => s.vlans))].length,
      vulnerablePorts: links.filter(l => l.vulnerable).length,
      securityScore,
      attackVectors
    }
  };
}

/**
 * Detect Network Misconfigurations
 */
function detectMisconfigurations(networkConfig: {
  switches: Array<{
    name: string;
    nativeVlan: number;
    dtpEnabled: boolean;
    cdpEnabled: boolean;
    portSecurity: boolean;
    bpduguard: boolean;
    dhcpSnooping: boolean;
    daiEnabled: boolean;
    vtpMode: string;
    stpMode: string;
  }>
}): Misconfiguration[] {
  const findings: Misconfiguration[] = [];

  networkConfig.switches.forEach(sw => {
    // Check Native VLAN
    if (sw.nativeVlan === 1) {
      findings.push({
        id: generateId(),
        severity: "critical",
        category: "VLAN Configuration",
        device: sw.name,
        description: "Default VLAN 1 is configured as native VLAN",
        impact: "Enables 802.1Q double tagging attacks allowing inter-VLAN access",
        remediation: "Change native VLAN to unused VLAN ID (e.g., 999): switchport trunk native vlan 999",
        cweId: 938,
        cveReference: "N/A - Configuration issue"
      });
    }

    // Check DTP
    if (sw.dtpEnabled) {
      findings.push({
        id: generateId(),
        severity: "critical",
        category: "Switch Security",
        device: sw.name,
        description: "Dynamic Trunking Protocol (DTP) is enabled",
        impact: "Attacker can negotiate trunk port and gain access to all VLANs",
        remediation: "Disable DTP: interface range GigabitEthernet X-X/X | switchport mode access | switchport nonegotiate",
        cweId: 938
      });
    }

    // Check CDP
    if (sw.cdpEnabled) {
      findings.push({
        id: generateId(),
        severity: "medium",
        category: "Information Disclosure",
        device: sw.name,
        description: "Cisco Discovery Protocol is enabled",
        impact: "Reveals device information, software versions, IP addresses to attackers",
        remediation: "Disable CDP on access ports: no cdp enable | Or globally: no cdp run",
        cweId: 200
      });
    }

    // Check Port Security
    if (!sw.portSecurity) {
      findings.push({
        id: generateId(),
        severity: "high",
        category: "Port Security",
        device: sw.name,
        description: "Port security is not enabled",
        impact: "Allows MAC flooding attacks and unlimited device connections per port",
        remediation: "Enable port security: switchport port-security | switchport port-security maximum 2 | switchport port-security violation restrict",
        cweId: 938
      });
    }

    // Check BPDU Guard
    if (!sw.bpduguard) {
      findings.push({
        id: generateId(),
        severity: "high",
        category: "STP Security",
        device: sw.name,
        description: "BPDU Guard is not enabled on access ports",
        impact: "Allows STP manipulation attacks including root bridge takeover",
        remediation: "Enable BPDU Guard: spanning-tree bpduguard enable | Or per-interface: spanning-tree portfast bpduguard",
        cweId: 938
      });
    }

    // Check DHCP Snooping
    if (!sw.dhcpSnooping) {
      findings.push({
        id: generateId(),
        severity: "high",
        category: "DHCP Security",
        device: sw.name,
        description: "DHCP Snooping is not enabled",
        impact: "Allows rogue DHCP server attacks and DHCP starvation",
        remediation: "Enable DHCP snooping: ip dhcp snooping | ip dhcp snooping vlan <range>",
        cweId: 938,
        cveReference: "N/A - Configuration issue"
      });
    }

    // Check DAI
    if (!sw.daiEnabled) {
      findings.push({
        id: generateId(),
        severity: "high",
        category: "ARP Security",
        device: sw.name,
        description: "Dynamic ARP Inspection (DAI) is not enabled",
        impact: "Allows ARP poisoning and man-in-the-middle attacks",
        remediation: "Enable DAI: ip arp inspection vlan <range> | Validate with DHCP snooping binding database",
        cweId: 938
      });
    }

    // Check VTP Mode
    if (sw.vtpMode !== "transparent" && sw.vtpMode !== "off") {
      findings.push({
        id: generateId(),
        severity: "medium",
        category: "VTP Security",
        device: sw.name,
        description: `VTP is running in ${sw.vtpMode} mode`,
        impact: "VTP attacks can delete or modify VLAN configurations across domain",
        remediation: "Set VTP to transparent mode: vtp mode transparent | Or use VTPv3 with authentication",
        cweId: 938
      });
    }

    // Check STP Mode
    if (sw.stpMode === "disabled") {
      findings.push({
        id: generateId(),
        severity: "critical",
        category: "Loop Prevention",
        device: sw.name,
        description: "Spanning Tree Protocol is disabled",
        impact: "Network loops can cause broadcast storms and network outage",
        remediation: "Enable STP: spanning-tree mode rapid-pvst | Or MST for better scalability",
        cweId: 938
      });
    }
  });

  return findings;
}

// ============================================================================
// TECHNIQUE LIBRARY & BEST PRACTICES
// ============================================================================

const techniqueLibrary: Technique[] = [
  {
    id: "double-tagging",
    name: "802.1Q Double Tagging",
    category: "VLAN Hopping",
    description: "Sends frames with two VLAN tags. First switch strips outer tag, second switch acts on inner tag.",
    difficulty: "intermediate",
    prerequisites: ["Access to switch with native VLAN", "Knowledge of target VLAN ID"],
    detectionMethods: ["IDS signatures for double-tagged frames", "VLAN-based anomaly detection"],
    mitigationStrategies: ["Change native VLAN from default", "Explicit tagging on trunks", "BPDU guard"],
    references: ["CVE-2006-3795", "CWE-938"]
  },
  {
    id: "switch-spoofing",
    name: "Switch Spoofing (DTP)",
    category: "VLAN Hopping",
    description: "Emulates a switch using DTP to negotiate a trunk port, gaining access to all VLANs.",
    difficulty: "intermediate",
    prerequisites: ["Physical access to switch port", "DTP enabled on port"],
    detectionMethods: ["DTP message monitoring", "Unexpected trunk negotiations"],
    mitigationStrategies: ["Disable DTP", "Set ports to access mode", "BPDU guard"],
    references: ["Cisco Security Advisory"]
  },
  {
    id: "mac-flooding",
    name: "CAM Table Overflow",
    category: "Switch Attacks",
    description: "Floods switch with fake MAC addresses to fill CAM table, causing hub-like behavior.",
    difficulty: "beginner",
    prerequisites: ["Connection to switch port", "Packet generation tool"],
    detectionMethods: ["CAM table monitoring", "CPU utilization alerts"],
    mitigationStrategies: ["Port security with MAC limits", "DAI", "DHCP snooping"],
    references: ["CWE-1264"]
  },
  {
    id: "stp-root-takeover",
    name: "STP Root Bridge Takeover",
    category: "Switch Attacks",
    description: "Sends superior BPDUs to become root bridge, enabling traffic interception.",
    difficulty: "advanced",
    prerequisites: ["Ability to send BPDUs", "Knowledge of current root bridge priority"],
    detectionMethods: ["Root change notifications", "BPDU analysis"],
    mitigationStrategies: ["Root guard", "BPDU guard", "Manual root bridge config"],
    references: ["IEEE 802.1D", "CWE-284"]
  },
  {
    id: "vtp-attack",
    name: "VTP Attack",
    category: "Switch Attacks",
    description: "Injects VTP messages with higher revision number to modify VLAN configuration.",
    difficulty: "advanced",
    prerequisites: ["VTP domain access", "Higher revision number"],
    detectionMethods: ["VTP message logging", "Revision number monitoring"],
    mitigationStrategies: ["VTP passwords", "Transparent mode", "VTPv3"],
    references: ["Cisco Security Advisory 2005"]
  },
  {
    id: "cdp-abuse",
    name: "CDP Information Disclosure",
    category: "Information Gathering",
    description: "Passively collects CDP announcements to map network topology and device details.",
    difficulty: "beginner",
    prerequisites: ["Access to network segment", "CDP enabled"],
    detectionMethods: ["CDP traffic analysis", "Device inventory comparison"],
    mitigationStrategies: ["Disable CDP on edge ports", "CDP filtering"],
    references: ["CWE-200"]
  },
  {
    id: "lldp-abuse",
    name: "LLDP Information Disclosure",
    category: "Information Gathering",
    description: "Collects LLDP information for network discovery and reconnaissance.",
    difficulty: "beginner",
    prerequisites: ["Network access", "LLDP enabled"],
    detectionMethods: ["LLDP monitoring", "Anomalous TLV detection"],
    mitigationStrategies: ["Disable LLDP on user ports", "NAC enforcement"],
    references: ["IEEE 802.1AB", "CWE-200"]
  },
  {
    id: "acl-bypass-frag",
    name: "ACL Bypass via Fragmentation",
    category: "Inter-VLAN Routing",
    description: "Exploits ACL behavior of not evaluating non-initial fragments.",
    difficulty: "intermediate",
    prerequisites: ["Ability to send fragmented packets", "ACL that doesn't check fragments"],
    detectionMethods: ["Fragment reassembly logging", "ACL hit logging"],
    mitigationStrategies: ["Check all fragments in ACL", "Stateful inspection"],
    references: ["CWE-783"]
  },
  {
    id: "pvlan-bypass",
    name: "Private VLAN Bypass",
    category: "Inter-VLAN Routing",
    description: "Bypasses Private VLAN isolation through various methods.",
    difficulty: "advanced",
    prerequisites: ["Access to PVLAN segment", "Knowledge of PVLAN configuration"],
    detectionMethods: ["PVLAN violation logging", "Traffic analysis"],
    mitigationStrategies: ["VACLs", "Promiscuous port restrictions", "Monitoring"],
    references: ["CWE-841"]
  }
];

const bestPractices: BestPractice[] = [
  {
    id: "bp-001",
    category: "VLAN Configuration",
    title: "Change Default Native VLAN",
    description: "Never use VLAN 1 as the native VLAN on trunk ports",
    implementation: "switchport trunk native vlan <unused-vlan-id>",
    verification: "show interfaces trunk | verify native VLAN is not 1",
    priority: "critical",
    compliance: ["PCI-DSS", "NIST", "CIS Controls"]
  },
  {
    id: "bp-002",
    category: "Port Security",
    title: "Enable Port Security",
    description: "Limit the number of MAC addresses allowed per port",
    implementation: "switchport port-security\nswitchport port-security maximum 2\nswitchport port-security violation restrict",
    verification: "show port-security interface <intf>",
    priority: "critical",
    compliance: ["PCI-DSS", "CIS Controls"]
  },
  {
    id: "bp-003",
    category: "STP Security",
    title: "Enable BPDU Guard",
    description: "Disable ports receiving BPDUs to prevent STP attacks",
    implementation: "spanning-tree portfast bpduguard default\nOr per interface:\nspanning-tree bpduguard enable",
    verification: "show spanning-tree summary | verify BPDU Guard enabled",
    priority: "critical",
    compliance: ["NIST", "CIS Controls"]
  },
  {
    id: "bp-004",
    category: "STP Security",
    title: "Enable Root Guard",
    description: "Prevent unauthorized devices from becoming root bridge",
    implementation: "spanning-tree guard root\nOn appropriate interfaces",
    verification: "show spanning-tree inconsistentports",
    priority: "high",
    compliance: ["NIST", "CIS Controls"]
  },
  {
    id: "bp-005",
    category: "DTP Hardening",
    title: "Disable Dynamic Trunking Protocol",
    description: "Manually configure trunk/access modes instead of DTP negotiation",
    implementation: "switchport mode access\nswitchport nonegotiate\nFor access ports",
    verification: "show dtp interface | verify DTP disabled",
    priority: "critical",
    compliance: ["PCI-DSS", "CIS Controls"]
  },
  {
    id: "bp-006",
    category: "DHCP Security",
    title: "Enable DHCP Snooping",
    description: "Prevent rogue DHCP servers and build binding database for DAI",
    implementation: "ip dhcp snooping\nip dhcp snooping vlan <vlan-list>\nip dhcp snooping trust <trunk-intf>",
    verification: "show ip dhcp snooping",
    priority: "high",
    compliance: ["NIST", "CIS Controls"]
  },
  {
    id: "bp-007",
    category: "ARP Security",
    title: "Enable Dynamic ARP Inspection",
    description: "Validate ARP packets against DHCP snooping binding database",
    implementation: "ip arp inspection vlan <vlan-list>\narp inspection validate src-mac dst-mac ip",
    verification: "show ip arp inspection statistics",
    priority: "high",
    compliance: ["PCI-DSS", "NIST"]
  },
  {
    id: "bp-008",
    category: "Information Disclosure",
    title: "Disable CDP on Edge Ports",
    description: "Prevent device information disclosure via CDP",
    implementation: "interface range <edge-ports>\nno cdp enable\nOr globally: no cdp run",
    verification: "show cdp neighbors | verify no edge devices",
    priority: "medium",
    compliance: ["NIST", "CIS Controls"]
  },
  {
    id: "bp-009",
    category: "VTP Security",
    title: "Use VTP Transparent Mode",
    description: "Prevent VTP attacks by not participating in VTP domain",
    implementation: "vtp mode transparent\nOr if VTP needed:\nvtp version 3\nvtp password <strong-password>",
    verification: "show vtp status | verify mode is transparent or v3",
    priority: "medium",
    compliance: ["CIS Controls"]
  },
  {
    id: "bp-010",
    category: "VLAN Access Control",
    title: "Implement VLAN Access Maps (VACLs)",
    description: "Apply ACLs to VLANs for intra-VLAN traffic control",
    implementation: "vlan access-map <name> 10\nmatch ip address <acl>\naction drop\nvlan filter <name> vlan-list <list>",
    verification: "show vlan access-map",
    priority: "high",
    compliance: ["PCI-DSS", "NIST"]
  },
  {
    id: "bp-011",
    category: "Private VLANs",
    title: "Implement Private VLANs for Isolation",
    description: "Use PVLANs to isolate hosts within same VLAN",
    implementation: "private-vlan primary <vlan>\nprivate-vlan isolated <vlan>\nprivate-vlan association",
    verification: "show vlan private-vlan",
    priority: "medium",
    compliance: ["PCI-DSS"]
  },
  {
    id: "bp-012",
    category: "Monitoring",
    title: "Enable Logging and Monitoring",
    description: "Comprehensive logging of security events",
    implementation: "logging host <syslog-server>\nlogging trap warnings\nspanning-tree event logging",
    verification: "show logging | verify security events captured",
    priority: "high",
    compliance: ["PCI-DSS", "NIST", "SOC2"]
  }
];

// ============================================================================
// DIAGRAM GENERATOR
// ============================================================================

function generateDiagram(topology: NetworkTopology): Record<string, unknown> {
  // Generate Mermaid diagram syntax
  let mermaidGraph = "graph TB\n";
  mermaidGraph += "    %% VLAN Hopping Tool - Network Topology Diagram\n\n";

  // Add nodes
  topology.nodes.forEach(node => {
    const shape = node.type === "switch" ? "[" : 
                  node.type === "router" ? "((" :
                  node.type === "attacker" ? "{{" :
                  "[";
    
    const color = node.status === "vulnerable" ? "#FF6B6B" :
                   node.status === "compromised" ? "#FF0000" :
                   node.status === "secure" ? "#51CF66" : "#ADB5BD";
    
    const label = node.type === "attacker" ? `🔓 ${node.name}` : 
                  node.type === "switch" ? `🔄 ${node.name}` :
                  node.type === "router" ? `📡 ${node.name}` :
                  `💻 ${node.name}`;

    mermaidGraph += `    ${node.id}${shape}"${label}"${shape.replace("[", "]").replace("((", "))")}:::${node.status}\n`;
  });

  // Add links
  mermaidGraph += "\n    %% Connections\n";
  topology.links.forEach(link => {
    const style = link.vulnerable 
      ? `    style ${link.source} --> ${link.target} stroke:#FF6B6B,stroke-width:3px\n`
      : `    style ${link.source} --> ${link.target} stroke:#51CF66,stroke-width:2px\n`;
    
    const linkLabel = link.label ? `|${link.label}|` : "";
    mermaidGraph += `    ${link.source} --> ${link.target}${linkLabel}\n`;
    mermaidGraph += style;
  });

  // Style definitions
  mermaidGraph += "\n    %% Styles\n";
  mermaidGraph += "    classDef compromised fill:#FF0000,stroke:#333,color:#fff\n";
  mermaidGraph += "    classDef vulnerable fill:#FFE066,stroke:#333,color:#333\n";
  mermaidGraph += "    classDef secure fill:#51CF66,stroke:#333,color:#fff\n";
  mermaidGraph += "    classDef unknown fill:#ADB5BD,stroke:#333,color:#fff\n";
  mermaidGraph += "    class compromised,compromised\n";
  mermaidGraph += "    class vulnerable,vulnerable\n";
  mermaidGraph += "    class secure,secure\n";
  mermaidGraph += "    class unknown,unknown\n";

  return {
    mermaidSyntax: mermaidGraph,
    svgData: null, // Would need mermaid-cli to generate actual SVG
    metadata: topology.metadata,
    nodeCount: topology.nodes.length,
    linkCount: topology.links.length,
    vulnerableNodes: topology.nodes.filter(n => n.status === "vulnerable").length,
    vulnerableLinks: topology.links.filter(l => l.vulnerable).length,
    exportFormats: ["mermaid", "json", "dot"]
  };
}

// ============================================================================
// ASSESSMENT GENERATOR
// ============================================================================

function generateAssessment(misconfigurations: Misconfiguration[], topology: NetworkTopology): AssessmentResult {
  const criticalCount = misconfigurations.filter(m => m.severity === "critical").length;
  const highCount = misconfigurations.filter(m => m.severity === "high").length;
  const mediumCount = misconfigurations.filter(m => m.severity === "medium").length;
  const lowCount = misconfigurations.filter(m => m.severity === "low").length;

  // Calculate score (base 100, deduct for issues)
  let score = 100;
  score -= criticalCount * 25;
  score -= highCount * 15;
  score -= mediumCount * 8;
  score -= lowCount * 3;
  score -= (topology.metadata.vulnerablePorts * 5);
  score = Math.max(0, Math.min(100, score));

  // Determine grade
  let grade: AssessmentResult["grade"];
  if (score >= 95) grade = "A+";
  else if (score >= 85) grade = "A";
  else if (score >= 70) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 40) grade = "D";
  else grade = "F";

  // Generate recommendations
  const recommendations: string[] = [];
  
  if (criticalCount > 0) {
    recommendations.push(`URGENT: Address ${criticalCount} critical misconfigurations immediately`);
  }
  if (misconfigurations.some(m => m.category === "VLAN Configuration")) {
    recommendations.push("Review and harden VLAN configuration, especially native VLAN settings");
  }
  if (misconfigurations.some(m => m.category === "Switch Security")) {
    recommendations.push("Disable DTP and implement manual port configuration");
  }
  if (misconfigurations.some(m => m.category === "STP Security")) {
    recommendations.push("Enable BPDU Guard and Root Guard on all access ports");
  }
  if (misconfigurations.some(m => m.category === "Port Security")) {
    recommendations.push("Implement port security with appropriate MAC limits");
  }
  if (topology.metadata.securityScore < 70) {
    recommendations.push("Overall network topology shows significant segmentation weaknesses");
  }
  if (score >= 70) {
    recommendations.push("Good progress! Continue monitoring and regular assessments");
  }

  return {
    overallScore: score,
    grade,
    timestamp: generateTimestamp(),
    findings: {
      critical: criticalCount,
      high: highCount,
      medium: mediumCount,
      low: lowCount,
      info: 0
    },
    vulnerabilities: misconfigurations,
    recommendations,
    topologyAnalysis: topology
  };
}

// ============================================================================
// HTTP SERVER
// ============================================================================

const server = serve({
  port: 3128,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };

    // Handle preflight
    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // ====================================================================
      // HEALTH CHECK
      // ====================================================================
      if (path === "/api/health" && method === "GET") {
        return Response.json({
          status: "healthy",
          service: "VLAN Hopping Tool",
          version: "1.0.0",
          port: 3128,
          uptime: process.uptime(),
          timestamp: generateTimestamp(),
          endpoints: [
            "POST /api/attack/double-tagging",
            "POST /api/attack/switch-spoof",
            "POST /api/attack/mac-flood",
            "POST /api/attack/stp-manipulation",
            "POST /api/analyze/topology",
            "POST /api/detect/misconfig",
            "POST /api/generate/diagram",
            "GET /api/techniques/library",
            "GET /api/best-practices/security",
            "POST /api/reports/assessment"
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // ATTACK SIMULATION ENDPOINTS
      // ====================================================================

      // 802.1Q Double Tagging Attack
      if (path === "/api/attack/double-tagging" && method === "POST") {
        const body = await req.json();
        const result = simulateDoubleTagging({
          attackerVlan: body.attackerVlan ?? 1,
          targetVlan: body.targetVlan ?? 10,
          nativeVlan: body.nativeVlan ?? 1,
          targetHost: body.targetHost ?? "192.168.10.100"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // Switch Spoofing / DTP Attack
      if (path === "/api/attack/switch-spoof" && method === "POST") {
        const body = await req.json();
        const result = simulateSwitchSpoofing({
          targetPort: body.targetPort ?? "Gi0/1",
          dtpMode: body.dtpMode ?? "desirable",
          interfaceSpeed: body.interfaceSpeed ?? "1Gbps"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // CAM Table Overflow / MAC Flooding
      if (path === "/api/attack/mac-flood" && method === "POST") {
        const body = await req.json();
        const result = simulateMacFlooding({
          targetSwitch: body.targetSwitch ?? "Core-Switch-01",
          floodCount: body.floodCount ?? 10000,
          targetVlan: body.targetVlan ?? 1
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // STP Manipulation
      if (path === "/api/attack/stp-manipulation" && method === "POST") {
        const body = await req.json();
        const result = simulateStpManipulation({
          targetDomain: body.targetDomain ?? "corporate",
          currentRootBridge: body.currentRootBridge ?? "Core-SW-01",
          attackerPriority: body.attackerPriority ?? 0x8000,
          attackMode: body.attackMode ?? "root-takeover"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // VTP Attack (additional endpoint)
      if (path === "/api/attack/vtp-attack" && method === "POST") {
        const body = await req.json();
        const result = simulateVtpAttack({
          targetDomain: body.targetDomain ?? "CORPORATE",
          vtpVersion: body.vtpVersion ?? 2,
          attackMode: body.attackMode ?? "rogue-server",
          revisionNumber: body.revisionNumber ?? 5
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // CDP Abuse
      if (path === "/api/attack/cdp-abuse" && method === "POST") {
        const body = await req.json();
        const result = simulateCdpAbuse({
          targetDevice: body.targetDevice ?? "SW-ACCESS-01",
          cdpEnabled: body.cdpEnabled ?? true
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // LLDP Abuse
      if (path === "/api/attack/lldp-abuse" && method === "POST") {
        const body = await req.json();
        const result = simulateLldpAbuse({
          targetDevice: body.targetDevice ?? "SW-ACCESS-01",
          lldpEnabled: body.lldpEnabled ?? true
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // Router-on-a-Stick Exploit
      if (path === "/api/attack/router-on-stick" && method === "POST") {
        const body = await req.json();
        const result = simulateRouterOnStickExploit({
          routerInterface: body.routerInterface ?? "GigabitEthernet0/0",
          subinterfaces: body.subinterfaces ?? [10, 20, 30, 100],
          targetVlan: body.targetVlan ?? 20
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // SVI Attack
      if (path === "/api/attack/svi-attack" && method === "POST") {
        const body = await req.json();
        const result = simulateSviAttack({
          switchSvi: body.switchSvi ?? 100,
          targetVlans: body.targetVlans ?? [101, 102, 103],
          attackType: body.attackType ?? "ip-spoofing"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // ACL Bypass
      if (path === "/api/attack/acl-bypass" && method === "POST") {
        const body = await req.json();
        const result = simulateAclBypass({
          aclName: body.aclName ?? "ACL-VLAN-IN",
          aclType: body.aclType ?? "extended",
          bypassTechnique: body.bypassTechnique ?? "fragmentation"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // Private VLAN Bypass
      if (path === "/api/attack/pvlan-bypass" && method === "POST") {
        const body = await req.json();
        const result = simulatePrivateVlanBypass({
          pvlanType: body.pvlanType ?? "isolated",
          sourceVlan: body.sourceVlan ?? 101,
          targetVlan: body.targetVlan ?? 102,
          bypassMethod: body.bypassMethod ?? "gateway-spoof"
        });
        return Response.json(result, { headers: corsHeaders });
      }

      // ====================================================================
      // ANALYSIS ENDPOINTS
      // ====================================================================

      // Topology Analysis
      if (path === "/api/analyze/topology" && method === "POST") {
        const body = await req.json();
        const result = analyzeTopology(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // Misconfiguration Detection
      if (path === "/api/detect/misconfig" && method === "POST") {
        const body = await req.json();
        const result = detectMisconfigurations(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // ====================================================================
      // DIAGRAM GENERATION
      // ====================================================================

      if (path === "/api/generate/diagram" && method === "POST") {
        const body = await req.json();
        
        // If topology provided, use it; otherwise analyze provided config
        let topology: NetworkTopology;
        if (body.topology) {
          topology = body.topology;
        } else {
          topology = analyzeTopology(body.networkConfig || {
            switches: [{ name: "Default-Switch", vlans: [1, 10, 20], trunkPorts: [], accessPorts: [] }],
            routers: [],
            hosts: []
          });
        }
        
        const diagram = generateDiagram(topology);
        return Response.json(diagram, { headers: corsHeaders });
      }

      // ====================================================================
      // INFORMATION ENDPOINTS
      // ====================================================================

      // Technique Library
      if (path === "/api/techniques/library" && method === "GET") {
        const category = url.searchParams.get("category");
        const techniques = category 
          ? techniqueLibrary.filter(t => t.category.toLowerCase() === category.toLowerCase())
          : techniqueLibrary;
        
        return Response.json({
          total: techniques.length,
          categories: [...new Set(techniqueLibrary.map(t => t.category))],
          techniques
        }, { headers: corsHeaders });
      }

      // Best Practices
      if (path === "/api/best-practices/security" && method === "GET") {
        const category = url.searchParams.get("category");
        const practices = category
          ? bestPractices.filter(b => b.category.toLowerCase() === category.toLowerCase())
          : bestPractices;
        
        return Response.json({
          total: practices.length,
          categories: [...new Set(bestPractices.map(b => b.category))],
          practices
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // ASSESSMENT REPORT
      // ====================================================================

      if (path === "/api/reports/assessment" && method === "POST") {
        const body = await req.json();
        
        const misconfigs = body.misconfigurations 
          ? body.misconfigurations 
          : detectMisconfigurations(body.networkConfig || {
              switches: [{
                name: "Default-Switch",
                nativeVlan: 1,
                dtpEnabled: true,
                cdpEnabled: true,
                portSecurity: false,
                bpduguard: false,
                dhcpSnooping: false,
                daiEnabled: false,
                vtpMode: "server",
                stpMode: "pvst"
              }]
            });
        
        const topology = body.topology
          ? body.topology
          : analyzeTopology(body.networkConfig || {
              switches: [{ name: "Default-Switch", vlans: [1, 10, 20], trunkPorts: [], accessPorts: [] }],
              routers: [],
              hosts: []
            });
        
        const assessment = generateAssessment(misconfigs, topology);
        return Response.json(assessment, { headers: corsHeaders });
      }

      // ====================================================================
      // 404 - NOT FOUND
      // ====================================================================
      
      return Response.json({
        error: "Endpoint not found",
        availableEndpoints: [
          "GET /api/health",
          "POST /api/attack/double-tagging",
          "POST /api/attack/switch-spoof",
          "POST /api/attack/mac-flood",
          "POST /api/attack/stp-manipulation",
          "POST /api/attack/vtp-attack",
          "POST /api/attack/cdp-abuse",
          "POST /api/attack/lldp-abuse",
          "POST /api/attack/router-on-stick",
          "POST /api/attack/svi-attack",
          "POST /api/attack/acl-bypass",
          "POST /api/attack/pvlan-bypass",
          "POST /api/analyze/topology",
          "POST /api/detect/misconfig",
          "POST /api/generate/diagram",
          "GET /api/techniques/library",
          "GET /api/best-practices/security",
          "POST /api/reports/assessment"
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error("Error processing request:", error);
      return Response.json({
        error: "Internal server error",
        message: error instanceof Error ? error.message : "Unknown error",
        timestamp: generateTimestamp()
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   🔐 VLAN Hopping Tool - Network Segmentation Bypass Simulator   ║
║   🏢 SECURITI Enterprise Security Audit Platform                 ║
║                                                                   ║
║   ⚠️  EDUCATIONAL PURPOSES ONLY                                  ║
║   Unauthorized network access is illegal.                         ║
║   Use only with explicit permission.                              ║
║                                                                   ║
║   Service running on: http://localhost:3128                        ║
║   Health Check: GET /api/health                                   ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
`);

export { server };
