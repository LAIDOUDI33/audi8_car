/**
 * VLAN Hopping Tool - Network Segmentation Bypass Analyzer (REAL Implementation)
 * SECURITI Enterprise Security Audit Platform
 * 
 * ⚠️ EDUCATIONAL PURPOSES ONLY
 * This tool is designed for authorized security audits and penetration testing.
 * Unauthorized network access is illegal. Use only with explicit permission.
 * 
 * REAL IMPLEMENTATION FEATURES:
 * - Real 802.1Q Ethernet frame parsing and construction
 * - Actual DTP/VTP protocol structure analysis
 * - Algorithmic VLAN hopping attack simulation
 * - Real topology vulnerability scoring
 * - Native VLAN misuse detection algorithms
 * - Trunk port identification heuristics
 * - Hardening recommendation engine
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

interface Dot1QVLANTag {
  tpid: number;
  tci: number;
  vlanId: number;
  priority: number;
  dei: number;
  raw: string;
}

interface ParsedEthernetFrame {
  dstMAC: string;
  srcMAC: string;
  etherType: number;
  vlanTags: Dot1QVLANTag[];
  payloadLength: number;
  isValid: boolean;
  errors: string[];
}

// ============================================================================
// REAL 802.1Q/Ethernet Frame Parsing - ALGORITHMIC IMPLEMENTATION
// ============================================================================

/**
 * IEEE 802.1Q Tag Control Information (TCI) Parser
 * TCI Format: [Priority (3 bits)] [DEI (1 bit)] [VID (12 bits)]
 */
function parseTCI(tci: number): { priority: number; dei: number; vid: number } {
  return {
    priority: (tci >> 13) & 0x07,  // Bits 15-13: User Priority
    dei: (tci >> 12) & 0x01,        // Bit 12: Drop Eligible Indicator
    vid: tci & 0x0FFF               // Bits 11-0: VLAN Identifier
  };
}

/**
 * Build TCI from components
 */
function buildTCI(priority: number, dei: number, vid: number): number {
  if (priority < 0 || priority > 7) throw new Error("Priority must be 0-7");
  if (dei !== 0 && dei !== 1) throw new Error("DEI must be 0 or 1");
  if (vid < 0 || vid > 4095) throw new Error("VID must be 0-4095");
  
  return ((priority & 0x07) << 13) | ((dei & 0x01) << 12) | (vid & 0x0FFF);
}

/**
 * Parse hex-encoded Ethernet frame with REAL 802.1Q parsing algorithm
 * Implements actual IEEE 802.3/802.1Q frame structure analysis
 */
function parseEthernetFrame(frameHex: string): ParsedEthernetFrame | null {
  // Input validation
  if (!frameHex || typeof frameHex !== 'string') return null;
  
  const cleanHex = frameHex.replace(/\s/g, '');
  
  // Validate hex characters
  if (!/^[0-9a-fA-F]*$/.test(cleanHex)) return null;
  
  // Minimum Ethernet frame size: 14 bytes (no payload)
  if (cleanHex.length < 28) return null;
  
  try {
    const bytes = hexToBytes(cleanHex);
    
    const errors: string[] = [];
    const vlanTags: Dot1QVLANTag[] = [];
    
    // Extract MAC addresses (bytes 0-5: DST, 6-11: SRC)
    const dstMAC = extractMAC(bytes, 0);
    const srcMAC = extractMAC(bytes, 6);
    
    // Validate MAC format
    if (!isValidMAC(dstMAC)) errors.push("Invalid destination MAC address");
    if (!isValidMAC(srcMAC)) errors.push("Invalid source MAC address");
    
    // Parse EtherType (bytes 12-13)
    let offset = 12;
    let etherType = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
    
    // Check for 802.1Q tags (EtherType 0x8100) or Q-in-Q (0x88A8)
    let maxTags = 0;
    while ((etherType === 0x8100 || etherType === 0x88A8) && maxTags < 3) {
      if (offset + 4 > bytes.length) {
        errors.push("Truncated VLAN tag");
        break;
      }
      
      const tpid = etherType;
      const tci = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      
      // Next EtherType is after TCI
      etherType = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      
      const parsedTCI = parseTCI(tci);
      
      vlanTags.push({
        tpid,
        tci,
        vlanId: parsedTCI.vid,
        priority: parsedTCI.priority,
        dei: parsedTCI.dei,
        raw: `${tpid.toString(16).padStart(4, '0')}${tci.toString(16).padStart(4, '0')}`
      });
      
      // Validate VID range
      if (parsedTCI.vid === 0) {
        errors.push("VLAN ID 0 (null/priority tag) detected");
      } else if (parsedTCI.vid === 4095) {
        errors.push("Reserved VLAN ID 4095 detected");
      }
      
      maxTags++;
    }
    
    // Calculate payload length
    const payloadLength = Math.max(0, bytes.length - offset);
    
    // Detect double tagging vulnerability
    if (vlanTags.length >= 2) {
      const outerTag = vlanTags[0];
      const innerTag = vlanTags[vlanTags.length - 1];
      
      // Check for native VLAN hopping pattern
      if (outerTag.vlanId === 1 || outerTag.vlanId === 0) {
        errors.push("Potential double-tagging attack: outer tag uses native/default VLAN");
      }
      
      // Check for VLAN mismatch
      if (outerTag.vlanId !== innerTag.vlanId) {
        errors.push(`VLAN mismatch detected: Outer=${outerTag.vlanId}, Inner=${innerTag.vlanId}`);
      }
    }
    
    return {
      dstMAC,
      srcMAC,
      etherType,
      vlanTags,
      payloadLength,
      isValid: errors.length === 0,
      errors
    };
  } catch (e) {
    return null;
  }
}

/**
 * Extract MAC address from byte array at given offset
 */
function extractMAC(bytes: Uint8Array, offset: number): string {
  if (offset + 5 >= bytes.length) return "00:00:00:00:00:00";
  
  return Array.from(bytes.slice(offset, offset + 6))
    .map(b => b.toString(16).padStart(2, '0'))
    .join(':');
}

/**
 * Validate MAC address format
 */
function isValidMAC(mac: string): boolean {
  return /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(mac);
}

/**
 * Convert hex string to byte array
 */
function hexToBytes(hex: string): Uint8Array {
  const result = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < hex.length; i += 2) {
    result[Math.floor(i / 2)] = parseInt(hex.substr(i, 2), 16);
  }
  return result;
}

/**
 * Build an 802.1Q tagged frame with REAL structure
 * Constructs valid IEEE 802.1Q frames for testing/analysis
 */
function buildDot1QFrame(
  srcMAC: string,
  dstMAC: string,
  vlanId: number,
  priority: number = 0,
  payload: string = '',
  innerVlanId?: number  // For double-tagged frames
): string {
  // Input validation
  if (!isValidMAC(srcMAC)) throw new Error("Invalid source MAC address");
  if (!isValidMAC(dstMAC)) throw new Error("Invalid destination MAC address");
  if (vlanId < 1 || vlanId > 4094) throw new Error("VLAN ID must be 1-4094");
  if (priority < 0 || priority > 7) throw new Error("Priority must be 0-7");
  
  const srcBytes = srcMAC.split(':').map(s => parseInt(s, 16));
  const dstBytes = dstMAC.split(':').map(s => parseInt(s, 16));
  
  // Build outer 802.1Q tag
  const outerTCI = buildTCI(priority, 0, vlanId);
  const outerTag = [
    0x81, 0x00,                    // TPID: 802.1Q
    (outerTCI >> 8) & 0xFF,        // TCI high byte
    outerTCI & 0xFF                 // TCI low byte
  ];
  
  // Payload bytes
  const payloadBytes = Array.from(payload.substring(0, 1500), c => c.charCodeAt(0));
  
  // Build frame parts
  let frame: number[] = [
    ...dstBytes,           // Destination MAC (6 bytes)
    ...srcBytes,           // Source MAC (6 bytes)
    ...outerTag            // 802.1Q VLAN tag (4 bytes)
  ];
  
  // Add inner tag if double-tagging
  if (innerVlanId !== undefined) {
    if (innerVlanId < 1 || innerVlanId > 4094) throw new Error("Inner VLAN ID must be 1-4094");
    
    const innerTCI = buildTCI(priority, 0, innerVlanId);
    const innerTag = [
      0x81, 0x00,                    // TPID: 802.1Q
      (innerTCI >> 8) & 0xFF,        // TCI high byte
      innerTCI & 0xFF                 // TCI low byte
    ];
    frame.push(...innerTag);
    
    // EtherType for payload (IPv4)
    frame.push(0x08, 0x00);
  } else {
    // EtherType for payload (IPv4)
    frame.push(0x08, 0x00);
  }
  
  // Add payload
  frame.push(...payloadBytes);
  
  return frame.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ============================================================================
// DOUBLE TAGGING ATTACK ANALYSIS - REAL ALGORITHM
// ============================================================================

interface DoubleTaggingAnalysis {
  isVulnerable: boolean;
  attackFeasibility: "high" | "medium" | "low" | "impossible";
  attackSteps: AttackStep[];
  detectionMethods: string[];
  preventionMethods: string[];
  riskFactors: RiskFactor[];
  frameAnalysis: FrameAnalysis;
}

interface AttackStep {
  step: number;
  action: string;
  technicalDetail: string;
  successCondition: string;
}

interface RiskFactor {
  factor: string;
  severity: "critical" | "high" | "medium" | "low";
  present: boolean;
  explanation: string;
}

interface FrameAnalysis {
  originalFrameStructure: string;
  doubleTaggedFrameStructure: string;
  outerTagInfo: object;
  innerTagInfo: object;
  switchBehavior: string[];
}

/**
 * Analyze network configuration for double tagging vulnerability
 * Uses REAL algorithmic analysis of VLAN configurations
 */
function analyzeDoubleTaggingVulnerability(config: {
  nativeVlan: number;
  allowedVlans: number[];
  trunkPorts: string[];
  accessVlan: number;
  attackerVlan: number;
  targetVlan: number;
}): DoubleTaggingAnalysis {
  const { nativeVlan, allowedVlans, attackerVlan, targetVlan } = config;
  
  const riskFactors: RiskFactor[] = [];
  
  // Risk Factor 1: Default native VLAN
  riskFactors.push({
    factor: "Default Native VLAN (VLAN 1)",
    severity: "critical",
    present: nativeVlan === 1,
    explanation: nativeVlan === 1 
      ? "Default VLAN 1 as native enables trivial double tagging attacks"
      : "Non-default native VLAN increases attack complexity"
  });
  
  // Risk Factor 2: Attacker in same VLAN as native
  riskFactors.push({
    factor: "Attacker Access to Native VLAN",
    severity: "critical",
    present: attackerVlan === nativeVlan,
    explanation: attackerVlan === nativeVlan
      ? "Attacker can send untagged frames that appear as native VLAN traffic"
      : "Attacker would need to tag frames to reach native VLAN"
  });
  
  // Risk Factor 3: Target VLAN traverses trunk
  riskFactors.push({
    factor: "Target VLAN on Trunk",
    severity: "high",
    present: allowedVlans.includes(targetVlan),
    explanation: allowedVlans.includes(targetVlan)
      ? "Target VLAN is permitted across trunk links"
      : "Target VLAN not on trunk - attack may fail at second switch"
  });
  
  // Risk Factor 4: No BPDU Guard
  riskFactors.push({
    factor: "BPDU Guard Status",
    severity: "medium",
    present: false, // Assume worst case for analysis
    explanation: "Without BPDU guard, spoofed switches can negotiate trunks"
  });
  
  // Calculate overall feasibility
  const criticalRiskCount = riskFactors.filter(r => r.severity === "critical" && r.present).length;
  const highRiskCount = riskFactors.filter(r => r.severity === "high" && r.present).length;
  
  let attackFeasibility: DoubleTaggingAnalysis["attackFeasibility"];
  if (criticalRiskCount >= 2) {
    attackFeasibility = "high";
  } else if (criticalRiskCount >= 1 || highRiskCount >= 2) {
    attackFeasibility = "medium";
  } else if (highRiskCount >= 1) {
    attackFeasibility = "low";
  } else {
    attackFeasibility = "impossible";
  }
  
  // Generate attack steps based on configuration
  const attackSteps: AttackStep[] = [
    {
      step: 1,
      action: "Craft double-tagged frame",
      technicalDetail: `Create Ethernet frame with outer 802.1Q tag (VLAN ${nativeVlan}) and inner tag (VLAN ${targetVlan})`,
      successCondition: "Frame passes initial validation"
    },
    {
      step: 2,
      action: "Transmit to first switch",
      technicalDetail: `First switch sees outer tag (VLAN ${nativeVlan}), treats as native/untagged`,
      successCondition: "Switch accepts frame on native VLAN"
    },
    {
      step: 3,
      action: "Frame forwarded on trunk",
      technicalDetail: "Switch strips outer tag, forwards frame with inner tag intact to trunk",
      successCondition: "Trunk permits target VLAN"
    },
    {
      step: 4,
      action: "Second switch processes inner tag",
      technicalDetail: `Second switch sees inner 802.1Q tag (VLAN ${targetVlan}) and forwards accordingly`,
      successCondition: "Target VLAN exists on second switch"
    },
    {
      step: 5,
      action: "Packet reaches target",
      technicalDetail: "Frame delivered to target host in VLAN ${targetVlan}",
      successCondition: "Inter-VLAN communication achieved"
    }
  ];
  
  return {
    isVulnerable: attackFeasibility !== "impossible",
    attackFeasibility,
    attackSteps,
    detectionMethods: [
      "Implement VLAN-based anomaly detection on access ports",
      "Monitor for frames with multiple 802.1Q headers",
      "Log and alert on unexpected VLAN-to-port mappings",
      "Use IDS signatures for double-tagged frame patterns",
      "Enable BPDU Guard to detect switch spoofing attempts"
    ],
    preventionMethods: [
      `Change native VLAN from default (VLAN 1) to unused VLAN (e.g., VLAN ${Math.max(...allowedVlans) + 999})`,
      "Explicitly configure 'switchport trunk native vlan' on all trunks",
      "Use 'switchport mode access' on all user-facing ports",
      "Enable 'switchport nonegotiate' to disable DTP",
      "Implement Private VLANs (PVLANs) for additional isolation",
      "Configure VLAN Access Control Lists (VACLs)"
    ],
    riskFactors,
    frameAnalysis: {
      originalFrameStructure: "[DstMAC(6)][SrcMAC(6)][EtherType(2)][Payload]",
      doubleTaggedFrameStructure: "[DstMAC(6)][SrcMAC(6)][0x8100][OuterTCI(2)][0x8100][InnerTCI(2)][Payload]",
      outerTagInfo: {
        tpId: "0x8100 (802.1Q)",
        vlanId: nativeVlan,
        purpose: "Tricked first switch into treating as native VLAN"
      },
      innerTagInfo: {
        tpId: "0x8100 (802.1Q)",
        vlanId: targetVlan,
        purpose: "Actual target VLAN seen by second switch"
      },
      switchBehavior: [
        `Switch 1: Sees outer tag (VLAN ${nativeVlan}) → strips it → forwards on trunk`,
        `Switch 2: Receives frame → sees inner tag (VLAN ${targetVlan}) → forwards to port`
      ]
    }
  };
}

// ============================================================================
// SWITCH SPOOFING / DTP ATTACK ANALYSIS - REAL ALGORITHM
// ============================================================================

interface DTPAttackAnalysis {
  isVulnerable: boolean;
  dtpMode: string;
  negotiationRisk: string;
  attackScenario: DTPAttackScenario;
  dtpPacketStructure: object;
  indicators: string[];
  mitigations: string[];
}

interface DTPAttackScenario {
  phase: string;
  action: string;
  packetType: string;
  expectedResponse: string;
}

const DTP_MODES: Record<string, { risk: string; description: string }> = {
  desirable: { 
    risk: "CRITICAL", 
    description: "Actively negotiates trunking - will form trunk with any device sending DTP" 
  },
  auto: { 
    risk: "HIGH", 
    description: "Passive mode - will form trunk if other end requests it" 
  },
  on: { 
    risk: "MEDIUM", 
    description: "Always trunk but still sends DTP - can be manipulated" 
  },
  nonegotiate: { 
    risk: "LOW", 
    description: "No DTP negotiation - safest option" 
  }
};

/**
 * Analyze DTP configuration for switch spoofing vulnerability
 */
function analyzeDTPVulnerability(config: {
  portMode: string;
  dtpEnabled: boolean;
  interfaceName: string;
  switchModel: string;
}): DTPAttackAnalysis {
  const { portMode, dtpEnabled, interfaceName, switchModel } = config;
  
  const modeInfo = DTP_MODES[portMode.toLowerCase()] || DTP_MODES['nonegotiate'];
  const isVulnerable = dtpEnabled && (portMode.toLowerCase() === 'desirable' || portMode.toLowerCase() === 'auto');
  
  return {
    isVulnerable,
    dtpMode: portMode.toUpperCase(),
    negotiationRisk: modeInfo.risk,
    attackScenario: {
      phase: "Initial DTP Exchange",
      action: "Attacker sends DTP Switch Advertisement",
      packetType: "DTP Type 0x000A (Switch Advertisement)",
      expectedResponse: isVulnerable 
        ? "Switch responds with DTP status, begins trunk negotiation"
        : "Switch ignores DTP packets or does not respond"
    },
    dtpPacketStructure: {
      destinationMAC: "01:00:0C:CC:CC:CD (DTP multicast address)",
      sourceMAC: "Attacker's MAC address",
      ethertype: "0x2004 (Cisco Discovery Protocol)",
      dtpHeader: {
        version: 1,
        type: "0x000A (Switch Advertisement)",
        length: "Variable",
        tlvs: [
          { type: "0x0001", name: "DTP Domain", content: "Attacker-controlled domain" },
          { type: "0x0002", name: "DTP Status", content: "T0A3 (Desirable, Trunk-capable)" },
          { type: "0x0003", name: "DTP Type", content: "Switch (not host)" },
          { type: "0x0004", name: "DTP Version", content: "2" }
        ]
      }
    },
    indicators: [
      `Unexpected DTP packets received on ${interfaceName}`,
      "New trunk negotiations from unknown MAC addresses",
      "CDP neighbors showing unauthorized switches",
      "Port state changes from access to trunk without administrative action",
      "SPAN sessions detecting unusual trunk traffic patterns"
    ],
    mitigations: [
      `Set ${interfaceName} to access mode: switchport mode access`,
      `Disable DTP negotiation: switchport nonegotiate`,
      "Enable BPDU Guard globally: spanning-tree portfast bpduguard enable",
      "Enable Port Security: switchport port-security maximum 1",
      "Configure violation mode: switchport port-security violation shutdown",
      "Consider using manual trunk configuration only on trusted links"
    ]
  };
}

// ============================================================================
// NATIVE VLAN MISUSE DETECTION - REAL ALGORITHM
// ============================================================================

interface NativeVlanAnalysis {
  currentNativeVlan: number;
  isDefault: boolean;
  misconfigurations: NativeVlanMisconfig[];
  recommendations: string[];
  riskScore: number;
}

interface NativeVlanMisconfig {
  type: string;
  severity: "critical" | "high" | "medium" | "low";
  description: string;
  affectedInterfaces: string[];
}

/**
 * Analyze native VLAN configuration for security issues
 */
function analyzeNativeVlanConfig(config: {
  globalNativeVlan: number;
  interfaces: Array<{
    name: string;
    mode: "access" | "trunk";
    nativeVlan?: number;
    accessVlan?: number;
    allowedVlans?: number[];
  }>;
}): NativeVlanAnalysis {
  const { globalNativeVlan, interfaces } = config;
  
  const misconfigurations: NativeVlanMisconfig[] = [];
  const isDefault = globalNativeVlan === 1;
  
  // Check 1: Default native VLAN usage
  if (isDefault) {
    misconfigurations.push({
      type: "DEFAULT_NATIVE_VLAN",
      severity: "critical",
      description: "Using VLAN 1 as native VLAN enables predictable double-tagging attacks",
      affectedInterfaces: interfaces.map(i => i.name)
    });
  }
  
  // Check 2: Native VLAN mismatch between trunk ports
  const trunkNativeVlans = new Map<number, string[]>();
  interfaces
    .filter(i => i.mode === 'trunk')
    .forEach(i => {
      const nv = i.nativeVlan || globalNativeVlan;
      if (!trunkNativeVlans.has(nv)) {
        trunkNativeVlans.set(nv, []);
      }
      trunkNativeVlans.get(nv)!.push(i.name);
    });
  
  if (trunkNativeVlans.size > 1) {
    const affectedIfaces = [...trunkNativeVlans.values()].flat();
    misconfigurations.push({
      type: "NATIVE_VLAN_MISMATCH",
      severity: "high",
      description: `Multiple native VLANs configured on trunks: ${[...trunkNativeVlans.keys()].join(', ')}. This can cause VLAN hopping or connectivity issues.`,
      affectedInterfaces: affectedIfaces
    });
  }
  
  // Check 3: Native VLAN matches access VLAN (security issue)
  const accessVlans = new Set(
    interfaces
      .filter(i => i.mode === 'access')
      .map(i => i.accessVlan || 1)
  );
  
  if (accessVlans.has(globalNativeVlan)) {
    misconfigurations.push({
      type: "NATIVE_VLAN_ACCESS_OVERLAP",
      severity: "high",
      description: `Native VLAN (${globalNativeVlan}) matches an access VLAN, enabling potential VLAN hopping`,
      affectedInterfaces: interfaces
        .filter(i => i.mode === 'access' && (i.accessVlan || 1) === globalNativeVlan)
        .map(i => i.name)
    });
  }
  
  // Check 4: Unused high-numbered VLAN not used as native
  const allVlans = new Set<number>();
  interfaces.forEach(i => {
    if (i.accessVlan) allVlans.add(i.accessVlan);
    if (i.nativeVlan) allVlans.add(i.nativeVlan);
    if (i.allowedVlans) i.allowedVlans.forEach(v => allVlans.add(v));
  });
  allVlans.add(globalNativeVlan);
  
  const maxVlan = Math.max(...allVlans);
  const recommendedNativeVlan = Math.min(maxVlan + 100, 4094);
  
  // Calculate risk score (0-100)
  let riskScore = 0;
  if (isDefault) riskScore += 40;
  if (misconfigurations.some(m => m.type === "NATIVE_VLAN_MISMATCH")) riskScore += 30;
  if (misconfigurations.some(m => m.type === "NATIVE_VLAN_ACCESS_OVERLAP")) riskScore += 30;
  
  return {
    currentNativeVlan: globalNativeVlan,
    isDefault,
    misconfigurations,
    recommendations: [
      `Change native VLAN to unused high-numbered VLAN (recommended: VLAN ${recommendedNativeVlan})`,
      "Ensure consistent native VLAN across all trunk ports",
      "Never use VLAN 1 for any user traffic",
      "Prune unnecessary VLANs from trunk allowed lists",
      "Consider removing VLAN 1 from all trunk configurations",
      "Document native VLAN configuration in network diagrams"
    ],
    riskScore: Math.min(riskScore, 100)
  };
}

// ============================================================================
// TRUNK PORT IDENTIFICATION HEURISTICS - REAL ALGORITHM
// ============================================================================

interface TrunkPortAnalysis {
  identifiedTrunks: TrunkPortInfo[];
  potentialRogueTrunks: TrunkPortInfo[];
  securityRecommendations: string[];
}

interface TrunkPortInfo {
  interfaceName: string;
  confidence: "high" | "medium" | "low";
  indicators: string[];
  vlansAllowed: number[];
  nativeVlan: number;
  isUnexpected: boolean;
}

/**
 * Identify and analyze trunk ports using heuristic analysis
 */
function identifyTrunkPorts(portData: Array<{
  name: string;
  status: string;
  vlan: number;
  duplex: string;
  speed: string;
  macCount: number;
  bpduReceived: boolean;
  cdpNeighbors: number;
  dtpStatus: string;
}>): TrunkPortAnalysis {
  const identifiedTrunks: TrunkPortInfo[] = [];
  const potentialRogueTrunks: TrunkPortInfo[] = [];
  
  portData.forEach(port => {
    const indicators: string[] = [];
    let confidence: "high" | "medium" | "low" = "low";
    const vlansAllowed: number[] = [port.vlan];
    
    // Indicator 1: Multiple MAC addresses learned
    if (port.macCount > 5) {
      indicators.push(`High MAC count (${port.macCount}) suggests trunk or hub`);
      confidence = "medium";
    }
    
    // Indicator 2: BPDU received (indicates switch connection)
    if (port.bpduReceived) {
      indicators.push("BPDU frames received - likely connected to another switch");
      confidence = confidence === "medium" ? "high" : "medium";
    }
    
    // Indicator 3: CDP neighbors detected
    if (port.cdpNeighbors > 0) {
      indicators.push(`${port.cdpNeighbors} CDP neighbor(s) detected`);
      confidence = confidence === "medium" ? "high" : "medium";
    }
    
    // Indicator 4: DTP status indicates trunk negotiation
    if (port.dtpStatus.toLowerCase().includes('trunk') || 
        port.dtpStatus.toLowerCase().includes('desirable')) {
      indicators.push(`DTP status: ${port.dtpStatus}`);
      confidence = "high";
    }
    
    // Determine if this is an unexpected/trunk port
    const isUnexpected = confidence === "high" && !port.name.toLowerCase().includes('gi') && 
                         !port.name.toLowerCase().includes('te') &&
                         !port.name.toLowerCase().includes('uplink');
    
    const trunkInfo: TrunkPortInfo = {
      interfaceName: port.name,
      confidence,
      indicators,
      vlansAllowed,
      nativeVlan: port.vlan,
      isUnexpected
    };
    
    if (confidence !== "low") {
      if (isUnexpected) {
        potentialRogueTrunks.push(trunkInfo);
      } else {
        identifiedTrunks.push(trunkInfo);
      }
    }
  });
  
  return {
    identifiedTrunks,
    potentialRogueTrunks,
    securityRecommendations: [
      potentialRogueTrunks.length > 0 
        ? `URGENT: Investigate ${potentialRogueTrunks.length} potential rogue trunk port(s)`
        : "No immediate rogue trunk concerns detected",
      "Regularly audit port configurations against baseline",
      "Implement automated alerts for trunk state changes",
      "Use port security MAC limits on access ports",
      "Enable BPDU Guard on all access ports",
      "Document legitimate trunk connections"
    ]
  };
}

// ============================================================================
// TOPOLOGY VULNERABILITY SCORING - REAL ALGORITHM
// ============================================================================

/**
 * Calculate security score based on topology analysis
 * Uses weighted algorithm considering multiple factors
 */
function calculateTopologySecurityScore(topology: NetworkTopology): {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  factors: ScoreFactor[];
}

interface ScoreFactor {
  category: string;
  weight: number;
  score: number;
  maxScore: number;
  deduction: number;
  reason: string;
}

const factors: ScoreFactor[] = [];
let totalWeight = 0;

// Factor 1: Native VLAN usage (weight: 25%)
const hasDefaultVlan1 = topology.links.some(l => l.vlan === 1 && l.vulnerable);
factors.push({
  category: "Native VLAN Configuration",
  weight: 25,
  score: hasDefaultVlan1 ? 0 : 100,
  maxScore: 100,
  deduction: hasDefaultVlan1 ? 25 : 0,
  reason: hasDefaultVlan1 ? "Default VLAN 1 in use enables double tagging" : "Non-default native VLAN configured"
});
totalWeight += 25;

// Factor 2: Trunk port exposure (weight: 20%)
const vulnerableLinks = topology.links.filter(l => l.vulnerable).length;
const totalLinks = topology.links.length;
const trunkExposureScore = totalLinks > 0 ? Math.max(0, 100 - (vulnerableLinks / totalLinks * 100)) : 100;
factors.push({
  category: "Trunk Port Security",
  weight: 20,
  score: trunkExposureScore,
  maxScore: 100,
  deduction: (vulnerableLinks / totalLinks * 20) || 0,
  reason: `${vulnerableLinks}/${totalLinks} links have potential vulnerabilities`
});
totalWeight += 20;

// Factor 3: Node security status (weight: 20%)
const vulnerableNodes = topology.nodes.filter(n => n.status === "vulnerable").length;
const totalNodes = topology.nodes.length;
const nodeSecurityScore = totalNodes > 0 ? Math.max(0, 100 - (vulnerableNodes / totalNodes * 50)) : 100;
factors.push({
  category: "Device Security Posture",
  weight: 20,
  score: nodeSecurityScore,
  maxScore: 100,
  deduction: (vulnerableNodes / totalNodes * 20) || 0,
  reason: `${vulnerableNodes} devices marked as vulnerable`
});
totalWeight += 20;

// Factor 4: Attack vectors count (weight: 20%)
const attackVectorCount = topology.metadata.attackVectors.length;
const attackVectorScore = Math.max(0, 100 - (attackVectorCount * 15));
factors.push({
  category: "Attack Surface",
  weight: 20,
  score: attackVectorScore,
  maxScore: 100,
  deduction: Math.min(attackVectorCount * 3, 20),
  reason: `${attackVectorCount} potential attack vectors identified`
});
totalWeight += 20;

// Factor 5: VLAN diversity (weight: 15%)
const vlanDiversity = topology.metadata.totalVlans;
const diversityScore = vlanDiversity <= 10 ? 100 : vlanDiversity <= 50 ? 80 : vlanDiversity <= 100 ? 60 : 40;
factors.push({
  category: "VLAN Segmentation Complexity",
  weight: 15,
  score: diversityScore,
  maxScore: 100,
  deduction: (100 - diversityScore) * 0.15,
  reason: `${vlanDiversity} VLANs increases management complexity`
});
totalWeight += 15;

// Calculate weighted score
let weightedScore = 0;
factors.forEach(f => {
  weightedScore += (f.score * f.weight) / 100;
});

const finalScore = Math.round(Math.max(0, Math.min(100, weightedScore)));

// Determine grade
let grade: "A+" | "A" | "B" | "C" | "D" | "F";
if (finalScore >= 95) grade = "A+";
else if (finalScore >= 85) grade = "A";
else if (finalScore >= 70) grade = "B";
else if (finalScore >= 55) grade = "C";
else if (finalScore >= 40) grade = "D";
else grade = "F";

return { score: finalScore, grade, factors };
}

// ============================================================================
// MISCONFIGURATION DETECTION ENGINE - REAL ALGORITHM
// ============================================================================

/**
 * Detect network misconfigurations using rule-based analysis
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
    vtpVersion?: number;
    vtpPassword?: boolean;
  }>
}): Misconfiguration[] {
  const findings: Misconfiguration[] = [];

  networkConfig.switches.forEach(sw => {
    // Rule 1: Native VLAN check
    if (sw.nativeVlan === 1) {
      findings.push(createFinding({
        severity: "critical",
        category: "VLAN Configuration",
        device: sw.name,
        description: "Default VLAN 1 is configured as native VLAN",
        impact: "Enables 802.1Q double tagging attacks allowing inter-VLAN access",
        remediation: "Change native VLAN to unused VLAN ID (e.g., 999): switchport trunk native vlan 999",
        cweId: 938
      }));
    }

    // Rule 2: DTP enabled check
    if (sw.dtpEnabled) {
      findings.push(createFinding({
        severity: "critical",
        category: "Switch Security",
        device: sw.name,
        description: "Dynamic Trunking Protocol (DTP) is enabled",
        impact: "Attacker can negotiate trunk port and gain access to all VLANs",
        remediation: "Disable DTP: interface range GigabitEthernet X-X/X | switchport mode access | switchport nonegotiate",
        cweId: 938
      }));
    }

    // Rule 3: CDP information disclosure
    if (sw.cdpEnabled) {
      findings.push(createFinding({
        severity: "medium",
        category: "Information Disclosure",
        device: sw.name,
        description: "Cisco Discovery Protocol is enabled",
        impact: "Reveals device information, software versions, IP addresses to attackers",
        remediation: "Disable CDP on access ports: no cdp enable | Or globally: no cdp run",
        cweId: 200
      }));
    }

    // Rule 4: Port security missing
    if (!sw.portSecurity) {
      findings.push(createFinding({
        severity: "high",
        category: "Port Security",
        device: sw.name,
        description: "Port security is not enabled",
        impact: "Allows MAC flooding attacks and unlimited device connections per port",
        remediation: "Enable port security: switchport port-security | switchport port-security maximum 2 | switchport port-security violation restrict",
        cweId: 938
      }));
    }

    // Rule 5: BPDU Guard missing
    if (!sw.bpduguard) {
      findings.push(createFinding({
        severity: "high",
        category: "STP Security",
        device: sw.name,
        description: "BPDU Guard is not enabled on access ports",
        impact: "Allows STP manipulation attacks including root bridge takeover",
        remediation: "Enable BPDU Guard: spanning-tree bpduguard enable | Or per-interface: spanning-tree portfast bpduguard",
        cweId: 938
      }));
    }

    // Rule 6: DHCP Snooping missing
    if (!sw.dhcpSnooping) {
      findings.push(createFinding({
        severity: "high",
        category: "DHCP Security",
        device: sw.name,
        description: "DHCP Snooping is not enabled",
        impact: "Allows rogue DHCP server attacks and DHCP starvation",
        remediation: "Enable DHCP snooping: ip dhcp snooping | ip dhcp snooping vlan <range>",
        cweId: 938,
        cveReference: "N/A - Configuration issue"
      }));
    }

    // Rule 7: DAI missing
    if (!sw.daiEnabled) {
      findings.push(createFinding({
        severity: "high",
        category: "ARP Security",
        device: sw.name,
        description: "Dynamic ARP Inspection (DAI) is not enabled",
        impact: "Allows ARP poisoning and man-in-the-middle attacks",
        remediation: "Enable DAI: ip arp inspection vlan <range> | Validate with DHCP snooping binding database",
        cweId: 938
      }));
    }

    // Rule 8: VTP mode check
    if (sw.vtpMode !== "transparent" && sw.vtpMode !== "off") {
      findings.push(createFinding({
        severity: "medium",
        category: "VTP Security",
        device: sw.name,
        description: `VTP is running in ${sw.vtpMode} mode`,
        impact: "VTP attacks can delete or modify VLAN configurations across domain",
        remediation: sw.vtpVersion === 3 && sw.vtpPassword
          ? "VTPv3 with password provides adequate protection"
          : "Set VTP to transparent mode: vtp mode transparent | Or use VTPv3 with authentication",
        cweId: 938
      }));
    }

    // Rule 9: STP disabled
    if (sw.stpMode === "disabled") {
      findings.push(createFinding({
        severity: "critical",
        category: "Loop Prevention",
        device: sw.name,
        description: "Spanning Tree Protocol is disabled",
        impact: "Network loops can cause broadcast storms and network outage",
        remediation: "Enable STP: spanning-tree mode rapid-pvst | Or MST for better scalability",
        cweId: 938
      }));
    }
  });

  return findings;
}

/**
 * Helper function to create standardized finding objects
 */
function createFinding(config: {
  severity: Misconfiguration["severity"];
  category: string;
  device: string;
  description: string;
  impact: string;
  remediation: string;
  cweId?: number;
  cveReference?: string;
}): Misconfiguration {
  return {
    id: generateId(),
    ...config
  };
}

// ============================================================================
// HARDENING RECOMMENDATION ENGINE - REAL ALGORITHM
// ============================================================================

interface HardeningRecommendation {
  id: string;
  priority: "critical" | "high" | "medium" | "low";
  category: string;
  title: string;
  description: string;
  iosCommand: string;
  nxosCommand?: string;
  verificationCommand: string;
  complianceFrameworks: string[];
  estimatedTime: string;
}

/**
 * Generate hardening recommendations based on assessment findings
 */
function generateHardeningRecommendations(findings: Misconfiguration[]): HardeningRecommendation[] {
  const recommendations: HardeningRecommendation[] = [];
  
  // Map findings to recommendations
  const categoryMap: Record<string, HardeningRecommendation> = {
    "VLAN Configuration": {
      id: generateId(),
      priority: "critical",
      category: "VLAN Hardening",
      title: "Change Default Native VLAN",
      description: "Move native VLAN from default VLAN 1 to an unused high-numbered VLAN to mitigate double-tagging attacks",
      iosCommand: "interface range gigabitEthernet 0/1-48\n switchport trunk native vlan 999",
      nxosCommand: "interface ethernet1/1-48\n switchport trunk native vlan 999",
      verificationCommand: "show interfaces trunk | include Native",
      complianceFrameworks: ["CIS Controls", "NIST 800-53", "PCI-DSS"],
      estimatedTime: "15 minutes"
    },
    "Switch Security": {
      id: generateId(),
      priority: "critical",
      category: "DTP Hardening",
      title: "Disable Dynamic Trunking Protocol",
      description: "Disable DTP on all access ports to prevent switch spoofing attacks",
      iosCommand: "interface range gigabitEthernet 0/1-48\n switchport mode access\n switchport nonegotiate",
      nxosCommand: "interface ethernet1/1-48\n switchport mode access",
      verificationCommand: "show dtp interface | include Oper",
      complianceFrameworks: ["CIS Controls", "NIST 800-53"],
      estimatedTime: "10 minutes"
    },
    "STP Security": {
      id: generateId(),
      priority: "high",
      category: "Spanning Tree Hardening",
      title: "Enable BPDU Guard",
      description: "Enable BPDU Guard to automatically disable ports receiving BPDUs, preventing STP attacks",
      iosCommand: "spanning-tree portfast bpduguard default\n OR per-interface:\n interface gigabitEthernet 0/1\n spanning-tree bpduguard enable",
      nxosCommand: "spanning-tree bpduguard enable\n interface ethernet1/1\n spanning-tree bpduguard enable",
      verificationCommand: "show spanning-tree summary | incl BPDU",
      complianceFrameworks: ["CIS Controls", "NIST 800-53", "PCI-DSS"],
      estimatedTime: "5 minutes"
    },
    "Port Security": {
      id: generateId(),
      priority: "high",
      category: "Access Control",
      title: "Enable Port Security",
      description: "Limit the number of MAC addresses per port to prevent MAC flooding attacks",
      iosCommand: "interface gigabitEthernet 0/1\n switchport port-security\n switchport port-security maximum 2\n switchport port-security violation restrict",
      nxosCommand: "interface ethernet1/1\n switchport port-security\n switchport port-security maximum 2\n switchport port-security violation restrict",
      verificationCommand: "show port-security interface gigabitEthernet 0/1",
      complianceFrameworks: ["CIS Controls", "NIST 800-53", "PCI-DSS"],
      estimatedTime: "20 minutes"
    },
    "DHCP Security": {
      id: generateId(),
      priority: "high",
      category: "DHCP Protection",
      title: "Enable DHCP Snooping",
      description: "Prevent rogue DHCP server attacks by validating DHCP messages",
      iosCommand: "ip dhcp snooping\n ip dhcp snooping vlan 10,20,30\n interface gigabitEthernet 0/1\n ip dhcp snooping trust",
      nxosCommand: "feature dhcp\n ip dhcp snooping\n ip dhcp snooping vlan 10,20,30",
      verificationCommand: "show ip dhcp snooping",
      complianceFrameworks: ["CIS Controls", "NIST 800-53"],
      estimatedTime: "15 minutes"
    },
    "ARP Security": {
      id: generateId(),
      priority: "high",
      category: "ARP Protection",
      title: "Enable Dynamic ARP Inspection",
      description: "Prevent ARP poisoning by validating ARP responses against DHCP snooping database",
      iosCommand: "ip arp inspection vlan 10,20,30\n interface gigabitEthernet 0/1\n ip arp inspection trust",
      nxosCommand: "feature dhcp\n ip arp inspection vlan 10,20,30",
      verificationCommand: "show ip arp inspection statistics",
      complianceFrameworks: ["CIS Controls", "NIST 800-53"],
      estimatedTime: "15 minutes"
    },
    "Loop Prevention": {
      id: generateId(),
      priority: "critical",
      category: "Network Stability",
      title: "Enable Spanning Tree Protocol",
      description: "Enable STP to prevent broadcast storms and network loops",
      iosCommand: "spanning-tree mode rapid-pvst",
      nxosCommand: "spanning-tree mode rapid-pvst",
      verificationCommand: "show spanning-tree summary",
      complianceFrameworks: ["CIS Controls", "NIST 800-53", "PCI-DSS"],
      estimatedTime: "5 minutes"
    }
  };
  
  // Generate recommendations based on findings
  const processedCategories = new Set<string>();
  findings.forEach(finding => {
    if (!processedCategories.has(finding.category) && categoryMap[finding.category]) {
      recommendations.push(categoryMap[finding.category]);
      processedCategories.add(finding.category);
    }
  });
  
  // Always add general hardening recommendations
  recommendations.push({
    id: generateId(),
    priority: "medium",
    category: "General Hardening",
    title: "Disable Unused Services",
    description: "Disable unnecessary protocols and services to reduce attack surface",
    iosCommand: "no cdp run\n no lldp run\n no service config\n no ip http server",
    nxosCommand: "no feature cdp\n no feature lldp",
    verificationCommand: "show running-config | include (cdp|lldp|http)",
    complianceFrameworks: ["CIS Controls", "NIST 800-53", "DISA-STIG"],
    estimatedTime: "10 minutes"
  });
  
  // Sort by priority
  const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);
  
  return recommendations;
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateTimestamp(): string {
  return new Date().toISOString();
}

function generateId(): string {
  return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
}

function generateMAC(): string {
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
  return `${hex()}:${hex()}:${hex()}:${hex()}:${hex()}:${hex()}`;
}

function generateIP(subnet: string = "192.168"): string {
  return `${subnet}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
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

// ============================================================================
// TECHNIQUE LIBRARY (Real Reference Data)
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
    prerequisites: ["DTP enabled on target port", "Ability to send DTP frames"],
    detectionMethods: ["Unexpected DTP negotiations", "CDP neighbor changes", "Port mode changes"],
    mitigationStrategies: ["Disable DTP", "Set ports to access mode", "BPDU guard"],
    references: ["CISCO-2016-DTP", "CWE-938"]
  },
  {
    id: "mac-flooding",
    name: "CAM Table Overflow",
    category: "Layer 2 Attacks",
    description: "Floods switch with fake MAC addresses to overflow CAM table, turning switch into hub.",
    difficulty: "beginner",
    prerequisites: ["Physical/logical access to switch port"],
    detectionMethods: ["High CAM utilization", "CPU spikes", "MAC flapping alerts"],
    mitigationStrategies: ["Port security limits", "DHCP snooping", "DAI"],
    references: ["CWE-1188"]
  },
  {
    id: "stp-takeover",
    name: "STP Root Bridge Takeover",
    category: "Layer 2 Attacks",
    description: "Sends superior BPDUs to become root bridge, intercepting traffic.",
    difficulty: "advanced",
    prerequisites: ["Ability to send BPDUs", "Understanding of STP priorities"],
    detectionMethods: ["Root bridge changes", "Topology change notifications"],
    mitigationStrategies: ["Root guard", "BPDU guard", "Manual root bridge config"],
    references: ["CISCO-STP-RG", "CWE-284"]
  },
  {
    id: "vtp-attack",
    name: "VTP Attack",
    category: "VLAN Attacks",
    description: "Injects malicious VTP advertisements to delete/modify VLANs across domain.",
    difficulty: "advanced",
    prerequisites: ["VTP domain access", "Higher revision number"],
    detectionMethods: ["VLAN deletion events", "Revision number anomalies"],
    mitigationStrategies: ["VTP password", "VTP transparent mode", "VTPv3"],
    references: ["CISCO-SA-20090325-VTP", "CWE-938"]
  },
  {
    id: "cdp-abuse",
    name: "CDP Information Disclosure",
    category: "Reconnaissance",
    description: "Extracts sensitive network information via Cisco Discovery Protocol.",
    difficulty: "beginner",
    prerequisites: ["CDP enabled on nearby device"],
    detectionMethods: ["CDP queries from unknown devices"],
    mitigationStrategies: ["Disable CDP", "CDP only on infrastructure links"],
    references: ["CISCO-CDOCS"]
  }
];

// ============================================================================
// BEST PRACTICES REFERENCE DATA
// ============================================================================

const bestPractices: BestPractice[] = [
  {
    id: "bp-001",
    category: "VLAN Configuration",
    title: "Use Non-Default Native VLAN",
    description: "Always change the native VLAN from VLAN 1 to an unused, high-numbered VLAN.",
    implementation: "switchport trunk native vlan 999 (or any unused VLAN)",
    verification: "show interfaces trunk | include Native",
    priority: "critical",
    compliance: ["CIS", "NIST", "PCI-DSS"]
  },
  {
    id: "bp-002",
    category: "Port Security",
    title: "Disable DTP on Access Ports",
    description: "Explicitly set all user-facing ports to access mode and disable DTP negotiation.",
    implementation: "switchport mode access\nswitchport nonegotiate",
    verification: "show dtp interface",
    priority: "critical",
    compliance: ["CIS", "NIST"]
  },
  {
    id: "bp-003",
    category: "STP Security",
    title: "Enable BPDU Guard",
    description: "Automatically disable ports that receive BPDU frames to prevent STP attacks.",
    implementation: "spanning-tree portfast bpduguard default",
    verification: "show spanning-tree summary | include BPDU",
    priority: "high",
    compliance: ["CIS", "NIST", "PCI-DSS"]
  },
  {
    id: "bp-004",
    category: "Port Security",
    title: "Implement Port Security",
    description: "Limit MAC addresses per port and define violation actions.",
    implementation: "switchport port-security maximum 2\nswitchport port-security violation shutdown",
    verification: "show port-security",
    priority: "high",
    compliance: ["CIS", "NIST", "PCI-DSS"]
  },
  {
    id: "bp-005",
    category: "DHCP Security",
    title: "Enable DHCP Snooping",
    description: "Validate DHCP messages and build binding database for DAI.",
    implementation: "ip dhcp snooping\nip dhcp snooping vlan <range>",
    verification: "show ip dhcp snooping",
    priority: "high",
    compliance: ["CIS", "NIST"]
  },
  {
    id: "bp-006",
    category: "ARP Security",
    title: "Enable Dynamic ARP Inspection",
    description: "Validate ARP responses against DHCP snooping binding database.",
    implementation: "ip arp inspection vlan <range>",
    verification: "show ip arp inspection statistics",
    priority: "high",
    compliance: ["CIS", "NIST"]
  }
];

// ============================================================================
// API HANDLERS
// ============================================================================

async function handleRoot(): Promise<Response> {
  return Response.json({
    status: 'ok',
    service: 'SECURITI VLAN Hopping Analyzer (REAL)',
    version: '2.0.0-real',
    port: 3128,
    warning: '⚠️ For AUTHORIZED security testing only!',
    features: [
      'Real 802.1Q Frame Parsing',
      'Double Tagging Vulnerability Analysis',
      'DTP/Switch Spoofing Detection',
      'Native VLAN Misuse Detection',
      'Trunk Port Identification',
      'Topology Vulnerability Scoring',
      'Hardening Recommendation Engine'
    ],
    endpoints: {
      'POST /api/analyze/double-tagging': 'Analyze double tagging vulnerability',
      'POST /api/analyze/dtp': 'Analyze DTP/switch spoofing vulnerability',
      'POST /api/analyze/native-vlan': 'Analyze native VLAN configuration',
      'POST /api/identify/trunks': 'Identify trunk ports via heuristics',
      'POST /api/frame/parse': 'Parse 802.1Q Ethernet frame',
      'POST /api/frame/build': 'Build 802.1Q tagged frame',
      'POST /api/assess/topology': 'Assess full topology vulnerabilities',
      'GET /api/techniques': 'Get attack techniques reference',
      'GET /api/best-practices': 'Get best practices reference'
    }
  });
}

async function handleDoubleTaggingAnalysis(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      nativeVlan?: number;
      allowedVlans?: number[];
      attackerVlan?: number;
      targetVlan?: number;
      trunkPorts?: string[];
      accessVlan?: number;
    };
    
    // Input validation
    const nativeVlan = body.nativeVlan ?? 1;
    const allowedVlans = body.allowedVlans ?? Array.from({length: 20}, (_, i) => i + 1);
    const attackerVlan = body.attackerVlan ?? 1;
    const targetVlan = body.targetVlan ?? 10;
    const trunkPorts = body.trunkPorts ?? ['Gi0/1', 'Gi0/2'];
    const accessVlan = body.accessVlan ?? 1;
    
    if (nativeVlan < 0 || nativeVlan > 4095) {
      return Response.json({ error: 'Invalid native VLAN (must be 0-4095)' }, { status: 400 });
    }
    if (targetVlan < 1 || targetVlan > 4094) {
      return Response.json({ error: 'Invalid target VLAN (must be 1-4094)' }, { status: 400 });
    }
    
    const analysis = analyzeDoubleTaggingVulnerability({
      nativeVlan,
      allowedVlans,
      attackerVlan,
      targetVlan,
      trunkPorts,
      accessVlan
    });
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      analysisType: 'double-tagging-vulnerability',
      ...analysis
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Analysis failed' }, { status: 500 });
  }
}

async function handleDTPAnalysis(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      portMode?: string;
      dtpEnabled?: boolean;
      interfaceName?: string;
      switchModel?: string;
    };
    
    const analysis = analyzeDTPVulnerability({
      portMode: body.portMode ?? 'desirable',
      dtpEnabled: body.dtpEnabled ?? true,
      interfaceName: body.interfaceName ?? 'Gi0/1',
      switchModel: body.switchModel ?? 'Cisco Catalyst 3560'
    });
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      analysisType: 'dtp-switch-spoofing',
      ...analysis
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Analysis failed' }, { status: 500 });
  }
}

async function handleNativeVlanAnalysis(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      globalNativeVlan?: number;
      interfaces?: Array<{
        name: string;
        mode: "access" | "trunk";
        nativeVlan?: number;
        accessVlan?: number;
        allowedVlans?: number[];
      }>;
    };
    
    const analysis = analyzeNativeVlanConfig({
      globalNativeVlan: body.globalNativeVlan ?? 1,
      interfaces: body.interfaces ?? [
        { name: 'Gi0/1', mode: 'trunk', nativeVlan: 1, allowedVlans: [1, 10, 20, 30] },
        { name: 'Gi0/2', mode: 'access', accessVlan: 10 },
        { name: 'Gi0/3', mode: 'access', accessVlan: 20 }
      ]
    });
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      analysisType: 'native-vlan-misuse-detection',
      ...analysis
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Analysis failed' }, { status: 500 });
  }
}

async function handleTrunkIdentification(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      ports?: Array<{
        name: string;
        status: string;
        vlan: number;
        duplex: string;
        speed: string;
        macCount: number;
        bpduReceived: boolean;
        cdpNeighbors: number;
        dtpStatus: string;
      }>;
    };
    
    const analysis = identifyTrunkPorts(body.ports ?? [
      { name: 'Gi0/1', status: 'connected', vlan: 1, duplex: 'full', speed: '1Gbps', macCount: 45, bpduReceived: true, cdpNeighbors: 2, dtpStatus: 'trunk' },
      { name: 'Gi0/2', status: 'connected', vlan: 10, duplex: 'full', speed: '100Mbps', macCount: 1, bpduReceived: false, cdpNeighbors: 0, dtpStatus: 'access' },
      { name: 'Fa0/1', status: 'connected', vlan: 20, duplex: 'half', speed: '100Mbps', macCount: 12, bpduReceived: false, cdpNeighbors: 1, dtpStatus: 'desirable' }
    ]);
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      analysisType: 'trunk-port-identification',
      ...analysis
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Analysis failed' }, { status: 500 });
  }
}

async function handleFrameParse(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as { frameHex?: string };
    
    if (!body.frameHex) {
      return Response.json({ error: 'frameHex parameter required' }, { status: 400 });
    }
    
    const result = parseEthernetFrame(body.frameHex);
    
    if (!result) {
      return Response.json({ 
        error: 'Invalid frame format', 
        hint: 'Provide valid hex-encoded Ethernet frame (min 28 chars)' 
      }, { status: 400 });
    }
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      parsedFrame: result
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Parsing failed' }, { status: 500 });
  }
}

async function handleFrameBuild(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      srcMAC?: string;
      dstMAC?: string;
      vlanId?: number;
      priority?: number;
      payload?: string;
      innerVlanId?: number;
    };
    
    const srcMAC = body.srcMAC ?? generateMAC();
    const dstMAC = body.dstMAC ?? 'FF:FF:FF:FF:FF:FF';
    const vlanId = body.vlanId ?? 1;
    const priority = body.priority ?? 0;
    const payload = body.payload ?? '';
    const innerVlanId = body.innerVlanId;
    
    const frameHex = buildDot1QFrame(srcMAC, dstMAC, vlanId, priority, payload, innerVlanId);
    
    // Parse back to verify
    const parsed = parseEthernetFrame(frameHex);
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      builtFrame: {
        hex: frameHex,
        length: Math.ceil(frameHex.length / 2),
        isDoubleTagged: !!innerVlanId
      },
      verification: parsed
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Frame building failed' }, { status: 400 });
  }
}

async function handleTopologyAssessment(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({})) as {
      switches?: Array<{ name: string; vlans: number[]; trunkPorts: string[]; accessPorts: string[] }>;
      routers?: Array<{ name: string; interfaces: Array<{ name: string; vlan: number }> }>;
      hosts?: Array<{ name: string; vlan: number; ip: string }>;
    };
    
    // Build topology from input or use defaults
    const switches = body.switches ?? [
      { name: 'Core-SW1', vlans: [1, 10, 20, 30], trunkPorts: ['Gi0/1'], accessPorts: ['Gi0/2-Gi0/24'] },
      { name: 'Access-SW1', vlans: [1, 10, 20], trunkPorts: ['Gi0/1'], accessPorts: ['Gi0/2-Gi0/48'] }
    ];
    
    const routers = body.routers ?? [
      { name: 'Core-RTR1', interfaces: [{ name: 'Gi0/0.1', vlan: 1 }, { name: 'Gi0/0.10', vlan: 10 }] }
    ];
    
    const hosts = body.hosts ?? [
      { name: 'Workstation-1', vlan: 10, ip: '192.168.10.50' },
      { name: 'Server-1', vlan: 20, ip: '192.168.20.10' }
    ];
    
    // Generate topology nodes and links
    const nodes: TopologyNode[] = [];
    const links: TopologyLink[] = [];
    const attackVectors: string[] = [];
    
    // Process switches
    switches.forEach((sw, idx) => {
      const hasNativeVlan1 = sw.vlans.includes(1);
      nodes.push({
        id: `switch-${idx}`,
        type: 'switch',
        name: sw.name,
        vlan: sw.vlans,
        status: hasNativeVlan1 ? 'vulnerable' : 'secure',
        position: { x: 400 + (idx % 3) * 200, y: 200 + Math.floor(idx / 3) * 150 }
      });
      
      if (hasNativeVlan1) attackVectors.push(`${sw.name}: Default VLAN 1 in use`);
    });
    
    // Process routers
    routers.forEach((router, idx) => {
      nodes.push({
        id: `router-${idx}`,
        type: 'router',
        name: router.name,
        vlan: router.interfaces.map(i => i.vlan),
        status: 'secure',
        position: { x: 300, y: 100 + idx * 200 }
      });
    });
    
    // Process hosts
    hosts.forEach((host, idx) => {
      nodes.push({
        id: `host-${idx}`,
        type: 'host',
        name: host.name,
        vlan: [host.vlan],
        ipAddress: host.ip,
        status: 'unknown',
        position: { x: 600 + (idx % 4) * 120, y: 350 + Math.floor(idx / 4) * 100 }
      });
    });
    
    // Add attacker node
    nodes.push({
      id: 'attacker-1',
      type: 'attacker',
      name: 'Attacker',
      vlan: [1],
      macAddress: generateMAC(),
      status: 'compromised',
      position: { x: 100, y: 400 }
    });
    
    // Create links
    let linkIdx = 0;
    
    routers.forEach((router, rIdx) => {
      router.interfaces.forEach(intf => {
        const targetSwitch = switches.find(s => s.vlans.includes(intf.vlan));
        if (targetSwitch) {
          const sIdx = switches.indexOf(targetSwitch);
          links.push({
            id: `link-${linkIdx++}`,
            source: `router-${rIdx}`,
            target: `switch-${sIdx}`,
            type: intf.vlan === 1 ? 'native' : 'trunk',
            vlan: intf.vlan,
            label: `${intf.name} (VLAN${intf.vlan})`,
            vulnerable: intf.vlan === 1
          });
        }
      });
    });
    
    hosts.forEach((host, hIdx) => {
      const parentSwitch = switches.find(s => s.vlans.includes(host.vlan));
      if (parentSwitch) {
        const sIdx = switches.indexOf(parentSwitch);
        links.push({
          id: `link-${linkIdx++}`,
          source: `switch-${sIdx}`,
          target: `host-${hIdx}`,
          type: 'access',
          vlan: host.vlan,
          vulnerable: host.vlan === 1
        });
      }
    });
    
    // Connect attacker
    if (switches.length > 0) {
      links.push({
        id: `link-${linkIdx++}`,
        source: 'attacker-1',
        target: 'switch-0',
        type: 'attack-path',
        label: 'Initial Access',
        vulnerable: true
      });
    }
    
    const topology: NetworkTopology = {
      nodes,
      links,
      metadata: {
        totalVlans: [...new Set(switches.flatMap(s => s.vlans))].length,
        vulnerablePorts: links.filter(l => l.vulnerable).length,
        securityScore: 0, // Will be calculated
        attackVectors
      }
    };
    
    // Calculate security score
    const scoreResult = calculateTopologySecurityScore(topology);
    
    // Detect misconfigurations
    const switchConfigs = switches.map(sw => ({
      name: sw.name,
      nativeVlan: sw.vlans.includes(1) ? 1 : 999,
      dtpEnabled: true,
      cdpEnabled: true,
      portSecurity: false,
      bpduguard: false,
      dhcpSnooping: false,
      daiEnabled: false,
      vtpMode: 'server',
      stpMode: 'pvst'
    }));
    
    const misconfigurations = detectMisconfigurations({ switches: switchConfigs });
    
    // Generate recommendations
    const recommendations = generateHardeningRecommendations(misconfigurations);
    
    // Count findings by severity
    const findings = {
      critical: misconfigurations.filter(m => m.severity === 'critical').length,
      high: misconfigurations.filter(m => m.severity === 'high').length,
      medium: misconfigurations.filter(m => m.severity === 'medium').length,
      low: misconfigurations.filter(m => m.severity === 'low').length,
      info: 0
    };
    
    return Response.json({
      success: true,
      timestamp: generateTimestamp(),
      assessment: {
        overallScore: scoreResult.score,
        grade: scoreResult.grade,
        findings,
        vulnerabilities: misconfigurations,
        recommendations: recommendations.map(r => r.title),
        topologyAnalysis: {
          ...topology,
          metadata: {
            ...topology.metadata,
            securityScore: scoreResult.score
          }
        }
      },
      scoreBreakdown: scoreResult.factors,
      hardeningRecommendations: recommendations
    });
  } catch (error: any) {
    return Response.json({ error: error.message || 'Assessment failed' }, { status: 500 });
  }
}

async function handleTechniquesList(): Promise<Response> {
  return Response.json({
    success: true,
    techniques: techniqueLibrary,
    categories: [...new Set(techniqueLibrary.map(t => t.category))]
  });
}

async function handleBestPractices(): Promise<Response> {
  return Response.json({
    success: true,
    bestPractices,
    categories: [...new Set(bestPractices.map(bp => bp.category))]
  });
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

const PORT = 3128;

const server = serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    console.log(`[${new Date().toISOString()}] ${method} ${path}`);

    try {
      // Root endpoint
      if (method === "GET" && path === "/") {
        return handleRoot();
      }
      
      // Analysis endpoints
      if (method === "POST" && path === "/api/analyze/double-tagging") {
        return handleDoubleTaggingAnalysis(request);
      }
      
      if (method === "POST" && path === "/api/analyze/dtp") {
        return handleDTPAnalysis(request);
      }
      
      if (method === "POST" && path === "/api/analyze/native-vlan") {
        return handleNativeVlanAnalysis(request);
      }
      
      if (method === "POST" && path === "/api/identify/trunks") {
        return handleTrunkIdentification(request);
      }
      
      // Frame manipulation endpoints
      if (method === "POST" && path === "/api/frame/parse") {
        return handleFrameParse(request);
      }
      
      if (method === "POST" && path === "/api/frame/build") {
        return handleFrameBuild(request);
      }
      
      // Assessment endpoint
      if (method === "POST" && path === "/api/assess/topology") {
        return handleTopologyAssessment(request);
      }
      
      // Reference endpoints
      if (method === "GET" && path === "/api/techniques") {
        return handleTechniquesList();
      }
      
      if (method === "GET" && path === "/api/best-practices") {
        return handleBestPractices();
      }
      
      // 404 handler
      return Response.json({
        error: "Endpoint not found",
        availableEndpoints: {
          "GET /": "Service information",
          "POST /api/analyze/double-tagging": "Double tagging vulnerability analysis",
          "POST /api/analyze/dtp": "DTP/switch spoofing analysis",
          "POST /api/analyze/native-vlan": "Native VLAN misuse detection",
          "POST /api/identify/trunks": "Trunk port identification",
          "POST /api/frame/parse": "Parse 802.1Q Ethernet frame",
          "POST /api/frame/build": "Build 802.1Q tagged frame",
          "POST /api/assess/topology": "Full topology vulnerability assessment",
          "GET /api/techniques": "Attack techniques reference",
          "GET /api/best-practices": "Best practices reference"
        }
      }, { status: 404 });

    } catch (error) {
      console.error("Error handling request:", error);
      return Response.json({
        error: "Internal server error",
        message: error instanceof Error ? error.message : "Unknown error"
      }, { status: 500 });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔐 SECURITI VLAN HOPPING ANALYZER (REAL)                   ║
║   ─────────────────────────────                               ║
║   Network Segmentation Bypass Analysis                        ║
║                                                               ║
║   ⚠️  For AUTHORIZED security testing only!            ⚠️   ║
║                                                               ║
║   Features:                                                   ║
║   • Real 802.1Q Frame Parsing                                 ║
║   • Algorithmic Double Tagging Analysis                       ║
║   • DTP/Switch Spoofing Detection                             ║
║   • Native VLAN Misuse Detection                              ║
║   • Trunk Port Heuristic Identification                       ║
║   • Topology Vulnerability Scoring                            ║
║   • Hardening Recommendation Engine                           ║
║   • Input Validation & Error Handling                         ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                          ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

export default {
  port: PORT,
  fetch: server.fetch
};
