/**
 * Vehicle CAN Bus Security Testing Tool
 * SECURITI Enterprise Security Audit Platform - Automotive Cybersecurity Module
 * Port: 3146
 * 
 * Features:
 * - CAN 2.0A/B frame structure analysis
 * - Attack technique simulation (DoS, spoofing, replay, fuzzing)
 * - Vehicle system targeting (ECU, ABS, doors, etc.)
 * - Tool command generation (ICSim, candump, SavvyCAN)
 * - Security assessment and ECU hardening
 */

import { serve } from "bun";

const PORT = 3146;

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface CANFrame {
  id: string;
  idHex: string;
  isExtended: boolean;
  dlc: number;
  data: string[];
  dataHex: string;
  timestamp: string;
  bus: string;
  flags?: string;
}

interface CaptureConfig {
  interface: string;
  filters?: string[];
  duration?: number;
  maxFrames?: number;
  extended?: boolean;
}

interface InjectionPayload {
  id: string;
  data: string[];
  interval?: number;
  count?: number;
  bus?: string;
}

interface FuzzingConfig {
  targetId: string;
  strategy: 'sequential' | 'random' | 'mutation' | 'bitflip';
  range?: { start: string; end: string };
  mutationsPerId?: number;
  delayMs?: number;
}

interface TrafficAnalysis {
  frames: CANFrame[];
  analyzePatterns: boolean;
  detectAnomalies: boolean;
  identifyEcu: boolean;
}

interface ECUSecurityAssessment {
  vehicleMake?: string;
  vehicleModel?: string;
  year?: number;
  testModules?: string[];
}

interface ToolCommandRequest {
  tool: 'icsim' | 'candump' | 'cansend' | 'cangen' | 'savvycan' | 'wireshark' | 'canalyzer';
  options: Record<string, string | boolean | number>;
}

interface SecurityAssessmentReport {
  overallScore: number;
  categories: AssessmentCategory[];
  recommendations: Recommendation[];
  timestamp: string;
}

interface AssessmentCategory {
  name: string;
  score: number;
  findings: Finding[];
}

interface Finding {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  remediation: string;
}

interface Recommendation {
  priority: number;
  title: string;
  description: string;
  implementation: string;
}

// ============================================================================
// CAN FRAME LIBRARY (Common Automotive CAN IDs)
// ============================================================================

const CAN_FRAME_LIBRARY = {
  standardFrames: [
    { id: "0x000", name: "Reserved/Zero Frame", description: "Base frame, often used for testing", ecu: "Test" },
    { id: "0x0A0", name: "Steering Wheel Controls", description: "Button presses from steering wheel", ecu: "Body Control Module" },
    { id: "0x0C0", name: "Pedal Position (Accelerator)", description: "Accelerator pedal sensor data", ecu: "Engine Control Unit" },
    { id: "0x0D0", name: "Brake Pedal Position", description: "Brake pedal switch and position", ecu: "ABS/Brake System" },
    { id: "0x0E0", name: "Gear Selector Position", description: "Current gear selection (P,R,N,D)", ecu: "Transmission" },
    { id: "0x100", name: "Throttle Position", description: "Throttle body position feedback", ecu: "Engine Control Unit" },
    { id: "0x120", name: "Engine RPM", description: "Engine speed in RPM", ecu: "Engine Control Unit" },
    { id: "0x140", name: "Vehicle Speed", description: "Wheel speed / vehicle speed", ecu: "ABS/Instrument Cluster" },
    { id: "0x160", name: "Engine Temperature", description: "Coolant temperature reading", ecu: "Engine Control Unit" },
    { id: "0x180", name: "Fuel Level", description: "Fuel tank level sensor", ecu: "Instrument Cluster" },
    { id: "0x1A0", name: "Oil Pressure", description: "Engine oil pressure sensor", ecu: "Engine Control Unit" },
    { id: "0x1C0", name: "Battery Voltage", description: "System voltage monitoring", ecu: "Body Control Module" },
    { id: "0x200", name: "Door Status (Driver)", description: "Driver door open/closed/lock status", ecu: "Body Control Module" },
    { id: "0x201", name: "Door Status (Passenger)", description: "Passenger door status", ecu: "Body Control Module" },
    { id: "0x202", name: "Door Status (Rear Left)", description: "Rear left door status", ecu: "Body Control Module" },
    { id: "0x203", name: "Door Status (Rear Right)", description: "Rear right door status", ecu: "Body Control Module" },
    { id: "0x210", name: "Window Control (Driver)", description: "Driver window up/down/position", ecu: "Body Control Module" },
    { id: "0x211", name: "Window Control (Passenger)", description: "Passenger window control", ecu: "Body Control Module" },
    { id: "0x220", name: "Lock/Unlock Command", description: "Central locking system control", ecu: "Body Control Module" },
    { id: "0x230", name: "Mirror Control", description: "Side mirror adjustment", ecu: "Body Control Module" },
    { id: "0x240", name: "Light Control (Headlights)", description: "Headlight on/off/high/low beam", ecu: "Body Control Module" },
    { id: "0x241", name: "Light Control (Turn Signals)", description: "Turn signal indicator status", ecu: "Body Control Module" },
    { id: "0x250", name: "Wiper Control", description: "Windshield wiper control", ecu: "Body Control Module" },
    { id: "0x260", name: "Horn Control", description: "Horn activation", ecu: "Body Control Module" },
    { id: "0x280", name: "Seat Position (Driver)", description: "Driver seat memory/adjustment", ecu: "Body Control Module" },
    { id: "0x2A0", name: "Trunk/Hatch Release", description: "Trunk release command", ecu: "Body Control Module" },
    { id: "0x300", name: "ABS Wheel Speed (FL)", description: "Front left wheel speed sensor", ecu: "ABS Module" },
    { id: "0x301", name: "ABS Wheel Speed (FR)", description: "Front right wheel speed sensor", ecu: "ABS Module" },
    { id: "0x302", name: "ABS Wheel Speed (RL)", description: "Rear left wheel speed sensor", ecu: "ABS Module" },
    { id: "0x303", name: "ABS Wheel Speed (RR)", description: "Rear right wheel speed sensor", ecu: "ABS Module" },
    { id: "0x320", name: "Brake Pressure", description: "Hydraulic brake pressure", ecu: "ABS Module" },
    { id: "0x340", name: "Traction Control Status", description: "TCS active/inactive state", ecu: "ABS/Stability Control" },
    { id: "0x360", name: "Stability Control Status", description: "ESP/DSC intervention status", ecu: "Stability Control" },
    { id: "0x380", name: "Airbag Status", description: "SRS system readiness/status", ecu: "Airbag Module" },
    { id: "0x3A0", name: "Seatbelt Status", description: "Seatbelt buckle sensors", ecu: "Airbag Module" },
    { id: "0x400", name: "TPMS Pressure (FL)", description: "Tire pressure front left", ecu: "TPMS Module" },
    { id: "0x401", name: "TPMS Pressure (FR)", description: "Tire pressure front right", ecu: "TPMS Module" },
    { id: "0x402", name: "TPMS Pressure (RL)", description: "Tire pressure rear left", ecu: "TPMS Module" },
    { id: "0x403", name: "TPMS Pressure (RR)", description: "Tire pressure rear right", ecu: "TPMS Module" },
    { id: "0x420", name: "TPMS Temperature", description: "Tire temperature readings", ecu: "TPMS Module" },
    { id: "0x440", name: "TPMS Warning", description: "Low pressure warning trigger", ecu: "TPMS Module" },
    { id: "0x480", name: "Key Fob Status", description: "Key presence/authentication", ecu: "Immobilizer" },
    { id: "0x4A0", name: "Immobilizer Challenge", description: "Security challenge/response", ecu: "Immobilizer" },
    { id: "0x4C0", name: "Remote Start Command", description: "Key fob remote start signal", ecu: "Immobilizer/ECU" },
    { id: "0x500", name: "OBD-II Request", description: "Diagnostic request message", ecu: "OBD-II Gateway" },
    { id: "0x501", name: "OBD-II Response", description: "Diagnostic response message", ecu: "OBD-II Gateway" },
    { id: "0x520", name: "DTC Request", description: "Trouble code query", ecu: "All ECUs" },
    { id: "0x540", name: "VIN Request", description: "Vehicle Identification Number query", ecu: "OBD-II Gateway" },
    { id: "0x560", name: "ECU Reset", description: "Reset/restart ECU command", ecu: "All ECUs" },
    { id: "0x600", name: "Infotainment Volume", description: "Audio volume control", ecu: "Infotainment System" },
    { id: "0x610", name: "Radio Station/Frequency", description: "Radio tuner control", ecu: "Infotainment System" },
    { id: "0x620", name: "Climate Control Temp", description: "HVAC temperature setting", ecu: "Climate Control" },
    { id: "0x621", name: "Climate Control Fan", description: "Fan speed setting", ecu: "Climate Control" },
    { id: "0x622", name: "Climate Control Mode", description: "AC/Heat/Defrost mode", ecu: "Climate Control" },
    { id: "0x640", name: "Navigation Data", description: "GPS/navigation info display", ecu: "Infotainment System" },
    { id: "0x660", name: "Phone Connectivity", description: "Bluetooth/hands-free status", ecu: "Infotainment System" },
    { id: "0x680", name: "Display Brightness", description: "Instrument cluster brightness", ecu: "Instrument Cluster" },
    { id: "0x6A0", name: "Odometer Reading", description: "Total mileage storage", ecu: "Instrument Cluster" },
    { id: "0x700", name: "Instrument Cluster Gauges", description: "Gauge positions/values", ecu: "Instrument Cluster" },
    { id: "0x710", name: "Warning Lights", description: "Dashboard warning indicators", ecu: "Instrument Cluster" },
    { id: "0x720", name: "Check Engine Light", description: "MIL (Malfunction Indicator Lamp)", ecu: "Instrument Cluster" },
    { id: "0x730", name: "Turn Signal Indicators", description: "Dashboard turn signal lights", ecu: "Instrument Cluster" },
    { id: "0x740", name: "Door Ajar Warning", description: "Open door indicator", ecu: "Instrument Cluster" },
    { id: "0x7DF", name: "OBD-II Functional Broadcast", description: "Broadcast to all ECUs", ecu: "OBD-II Gateway" }
  ],
  extendedFrames: [
    { id: "0x18DAF110", name: "ECU1 Response (Engine)", description: "ECU address 0x10 response", ecu: "Engine Control Unit" },
    { id: "0x18DAF120", name: "ECU2 Response (Transmission)", description: "ECU address 0x20 response", ecu: "Transmission" },
    { id: "0x18DAF130", name: "ECU3 Response (ABS)", description: "ECU address 0x30 response", ecu: "ABS Module" },
    { id: "0x18DAF140", name: "ECU4 Response (SRS/Airbag)", description: "ECU address 0x40 response", ecu: "Airbag Module" },
    { id: "0x18DAF150", name: "ECU5 Response (Instrument)", description: "ECU address 0x50 response", ecu: "Instrument Cluster" },
    { id: "0x18DAF160", name: "ECU6 Response (Gateway)", description: "ECU address 0x60 response", ecu: "Central Gateway" },
    { id: "0x18DAF170", name: "ECU7 Response (Body)", description: "ECU address 0x70 response", ecu: "Body Control Module" },
    { id: "0x18DB33F1", name: "UDS Diagnostic Request", description: "Unified Diagnostic Services request", ecu: "OBD-II Gateway" },
    { id: "0x18DEF100", name: "Manufacturer Specific 1", description: "OEM proprietary message 1", ecu: "Various" },
    { id: "0x18DEF200", name: "Manufacturer Specific 2", description: "OEM proprietary message 2", ecu: "Various" }
  ],
  errorFrames: [
    { type: "Bit Error", code: "0x01", description: "Node monitors bit level while transmitting, detects mismatch" },
    { type: "Stuff Error", code: "0x02", description: "6 consecutive equal bits detected without stuffing" },
    { type: "CRC Error", code: "0x03", description: "Calculated CRC doesn't match received CRC" },
    { type: "Form Error", code: "0x04", description: "Fixed-format fields contain illegal values" },
    { type: "ACK Error", code: "0x05", description: "Transmitter didn't receive ACK delimiter dominant" },
    { type: "Bit Dominance Error", code: "0x06", description: "Attempt to send recessive but monitored dominant" }
  ]
};

// ============================================================================
// SUPPORTED VEHICLES DATABASE
// ============================================================================

const SUPPORTED_VEHICLES = [
  {
    make: "Toyota",
    model: "Camry",
    years: [2018, 2019, 2020, 2021, 2022, 2023, 2024],
    protocol: "CAN 11-bit 500kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["Unauthenticated UDS access", "Weak key fob rolling code"],
    ecus: ["Engine", "Transmission", "ABS", "SRS", "BCM", "EPS", "TPMS"],
    notes: "Common target for research, well-documented CAN matrix"
  },
  {
    make: "Honda",
    model: "Civic",
    years: [2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023],
    protocol: "CAN 11-bit 500kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["Gateway bypass possible", "DTC clearing without auth"],
    ecus: ["Engine", "Transmission", "ABS", "SRS", "BCM", "IMMO"],
    notes: "Honda-G protocol for diagnostics"
  },
  {
    make: "Ford",
    model: "F-150",
    years: [2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023],
    protocol: "HS-CAN 500kbps / MS-CAN 125kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["MSCAN access via gateway", "Unlocked UDS services"],
    ecus: ["PCM", "ABS", "SRS", "RCM", "IPC", "PAM", "FCIM"],
    notes: "Dual CAN bus architecture common in Ford vehicles"
  },
  {
    make: "Chevrolet",
    model: "Malibu",
    years: [2016, 2017, 2018, 2019, 2020, 2021, 2022],
    protocol: "CAN 11-bit 500kbps / GMLAN",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["GMLAN SW-CAN access", "Remote exploit vectors"],
    ecus: ["ECM", "TCM", "EBCM", "SDM", "BCM", "HCM", "Radio"],
    notes: "GM LAN architecture with multiple sub-buses"
  },
  {
    make: "BMW",
    model: "3 Series",
    years: [2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019],
    protocol: "PT-CAN 500kbps / K-CAN 100kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["Central Gateway weaknesses", "Comfort bus access"],
    ecus: ["DME", "EGS", "DSC", "ACSM", "FZD", "KOMBI", "Footwell"],
    notes: "Complex multi-bus architecture with gateways"
  },
  {
    make: "Mercedes-Benz",
    model: "C-Class",
    years: [2015, 2016, 2017, 2018, 2019, 2020, 2021],
    protocol: "CAN-BUS-C 500kbps / CAN-BUS-B 125kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["Diagnosis channel exposure", "Keyless entry relay"],
    ecus: ["ME-SFI", "ESM", "ESP", "AIRBAG", "SAM", "COMAND", "IC"],
    notes: "German engineering with extensive diagnostics"
  },
  {
    make: "Tesla",
    model: "Model 3",
    years: [2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024],
    protocol: "CAN 2.0B 500kbps / Ethernet (DOIP)",
    obdPort: "OBD-II + wireless access",
    knownVulnerabilities: ["BLE vulnerabilities", "WiFi attack surface", "OTA update risks"],
    ecus: ["ICE", "MCU", "BMS", "EPB", "SAS", "AP", "DI"],
    notes: "High-tech vehicle with significant attack surface"
  },
  {
    make: "Volkswagen",
    model: "Golf",
    years: [2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023],
    protocol: "CAN 500kbps / LIN sub-bus",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["MQB platform common issues", "Immobilizer bypass"],
    ecus: ["ECU", "TCU", "ABS/ESC", "Airbag", "BCM", "Gateway", "MMI"],
    notes: "MQB platform shares architecture across models"
  },
  {
    make: "Nissan",
    model: "Altima",
    years: [2016, 2017, 2018, 2019, 2020, 2021, 2022],
    protocol: "CAN-B 500kbps / CAN-C (AV)",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["CAN-C bus access", "Weak encryption keys"],
    ecus: ["ECM", "TCM", "ABS/VDC", "IPDM", "BCM", "AV Control"],
    notes: "Separate AV CAN bus for infotainment"
  },
  {
    make: "Hyundai",
    model: "Sonata",
    years: [2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022],
    protocol: "CAN 500kbps / MS-CAN 125kbps",
    obdPort: "OBD-II under dashboard",
    knownVulnerabilities: ["Smart key replay", "USB port exploits"],
    ecus: ["ECM", "TCM", "ABS/ESC", "SRS", "BCM", "AVN", "SMK"],
    notes: "Modern Hyundai with BlueLink connectivity"
  }
];

// ============================================================================
// ATTACK TECHNIQUES DATABASE
// ============================================================================

const ATTACK_TECHNIQUES = [
  {
    id: "bus-flooding",
    name: "Bus Flooding (DoS)",
    category: "Denial of Service",
    severity: "Critical",
    description: "Overwhelm the CAN bus with high-priority frames to prevent legitimate communication",
    method: "Send continuous 0x000 ID frames at maximum rate",
    detection: "Monitor bus load percentage (>90% indicates flooding)",
    mitigation: "Rate limiting, priority-based filtering, IDS alerts",
    commands: [
      "cansend can0 000#00.00.00.00.00.00.00.00 -i 0.001",
      "cangen can0 -g 0 -I 000 -D i -l 8"
    ]
  },
  {
    id: "frame-spoofing",
    name: "Frame Spoofing/Injection",
    category: "Injection",
    severity: "Critical",
    description: "Inject malicious frames that appear to come from legitimate ECUs",
    method: "Craft frames with legitimate-looking IDs and data payloads",
    detection: "Frame timing analysis, sequence number verification",
    mitigation: "Message authentication codes (MAC), ECU fingerprinting",
    commands: [
      "cansend can0 140#FF.00.00.00 -伪造车速信号",
      "cansend can0 0C0#FF.FF.FF.FF -油门全开注入"
    ]
  },
  {
    id: "replay-attack",
    name: "Replay Attack",
    category: "Injection",
    severity: "High",
    description: "Record legitimate CAN frames and replay them later to trigger actions",
    method: "Capture frames with candump, then replay with cansend or cplay",
    detection: "Timestamp analysis, freshness counters, nonces",
    mitigation: "Time-stamped messages, rolling codes, challenge-response",
    commands: [
      "candump can0 -t z -l captured.log",
      "cplay can0 captured.log"
    ]
  },
  {
    id: "fuzzing-canids",
    name: "CAN ID Fuzzing",
    category: "Fuzzing",
    severity: "Medium",
    description: "Systematically test different CAN IDs to discover undocumented functions",
    method: "Iterate through ID ranges while monitoring ECU responses",
    detection: "Unexpected ECU behavior, new frame appearances",
    mitigation: "Whitelist allowed IDs, monitor for unknown IDs",
    commands: [
      "cangen can0 -g 1 -I R:000-7FF -L 1-8",
      "for i in $(seq 0 2047); do cansend can0 $(printf '%03X' $i)#FF; done"
    ]
  },
  {
    id: "dtc-manipulation",
    name: "DTC Manipulation",
    category: "Diagnostic",
    severity: "High",
    description: "Clear or inject diagnostic trouble codes to hide evidence of tampering",
    method: "Use UDS service 0x14 (clear DTC) or manipulate stored codes",
    detection: "Audit logs, DTC history tracking",
    mitigation: "Secure DTC storage, authentication for clear operations",
    commands: [
      "isotpsend can0 7DF#02 14 FF 00 00 00 00 00 00",
      "isotprecv can0 7E8 -t"
    ]
  },
  {
    id: "ecu-reprogramming",
    name: "ECU Reprogramming Attack",
    category: "Firmware",
    severity: "Critical",
    description: "Exploit UDS programming services to upload malicious firmware",
    method: "Use UDS 0x34 (Download), 0x36 (Transfer), 0x37 (Exit)",
    detection: "Firmware integrity checks, secure boot verification",
    mitigation: "Code signing, secure boot chain, authentication required",
    commands: [
      "isotpsend can0 7DF#02 34 00 44 00 00 00 00 00",
      "isotpstream can0 7E8 malicious_firmware.bin"
    ]
  },
  {
    id: "keyfob-replay",
    name: "Key Fob Signal Replay",
    category: "Physical/Radio",
    severity: "High",
    description: "Capture and replay keyless entry signals to unlock/start vehicle",
    method: "Use SDR or specialized hardware to capture 433MHz/315MHz signals",
    detection: "Signal strength analysis, timing checks, distance bounding",
    mitigation: "Rolling codes, encrypted signals, relay attack detection",
    commands: [
      "rtl_433 -f 433.92M -s 1M captured_signals.cu8",
      "hackrf_transfer -t captured_signals.cu8 -f 433920000 -x 20"
    ]
  },
  {
    id: "suspend-injection",
    name: "Suspension Attack",
    category: "Man-in-the-Middle",
    severity: "High",
    description: "Insert device between ECUs to modify or drop messages",
    method: "Use CAN bridge/shark cable with modification capabilities",
    detection: "Timing anomalies, message integrity verification",
    mitigation: "End-to-end encryption, physical security of wiring",
    commands: [
      "cansniffer can0 -m (monitor mode)",
      "canbridge can0 can1 --modify-rule '140:*:data[0]=0xFF'"
    ]
  }
];

// ============================================================================
// ECU HARDENING CHECKLIST
// ============================================================================

const ECU_HARDENING_CHECKLIST = [
  {
    category: "Secure Boot",
    items: [
      { check: "Cryptographic signature verification on boot", status: "required", cwe: "CWE-353" },
      { check: "Root of trust established in hardware", status: "required", cwe: "CWE-1181" },
      { check: "Secure boot chain validation", status: "required", cwe: "CWE-1314" },
      { check: "Anti-rollback protection enabled", status: "recommended", cwe: "CWE-358" },
      { check: "Debug ports disabled in production", status: "recommended", cwe: "CWE-494" }
    ]
  },
  {
    category: "Communication Security",
    items: [
      { check: "CAN message authentication (SecOC/CMS)", status: "required", cwe: "CWE-326" },
      { check: "TLS/SSL for external communications", status: "required", cwe: "CWE-295" },
      { check: "Message freshness/timestamps", status: "required", cwe: "CWE-367" },
      { check: "IDS/IPS integration for anomaly detection", status: "recommended", cwe: "CWE-693" },
      { check: "Gateway filtering between bus segments", status: "required", cwe: "CWE-923" }
    ]
  },
  {
    category: "Access Control",
    items: [
      { check: "Authentication for UDS services", status: "required", cwe: "CWE-287" },
      { check: "Role-based access control implementation", status: "required", cwe: "CWE-284" },
      { check: "Security level enforcement per service", status: "required", cwe: "CWE-732" },
      { check: "Session timeout mechanisms", status: "recommended", cwe: "CWE-613" },
      { check: "Failed attempt lockout policies", status: "recommended", cwe: "CWE-307" }
    ]
  },
  {
    category: "Data Protection",
    items: [
      { check: "Sensitive data encryption at rest", status: "required", cwe: "CWE-311" },
      { check: "Secure key storage (HSM/TPM)", status: "required", cwe: "CWE-321" },
      { check: "Memory corruption protections", status: "required", cwe: "CWE-119" },
      { check: "Secure random number generation", status: "required", cwe: "CWE-330" },
      { check: "Data minimization practices", status: "recommended", cwe: "CWE-1035" }
    ]
  },
  {
    category: "Firmware Security",
    items: [
      { check: "Code signing for all firmware updates", status: "required", cwe: "CWE-494" },
      { check: "Secure OTA update mechanism", status: "required", cwe: "CWE-494" },
      { check: "Firmware integrity verification", status: "required", cwe: "CWE-1241" },
      { check: "Secure debug interface configuration", status: "recommended", cwe: "CWE-494" },
      { check: "Decommissioning/wipe capabilities", status: "recommended", cwe: "CWE-1240" }
    ]
  },
  {
    category: "Monitoring & Logging",
    items: [
      { check: "Comprehensive audit logging", status: "required", cwe: "CWE-778" },
      { check: "Real-time intrusion detection", status: "required", cwe: "CWE-223" },
      { check: "Tamper-evident log storage", status: "recommended", cwe: "CWE-1179" },
      { check: "Alert notification system", status: "recommended", cwe: "CWE-389" },
      { check: "Forensic data preservation", status: "optional", cwe: "CWE-1188" }
    ]
  }
];

// ============================================================================
// IDS RULES FOR VEHICLE NETWORKS
// ============================================================================

const IDS_RULES = [
  {
    ruleId: "CAN-0001",
    name: "High Priority Flood Detection",
    description: "Detect excessive frames with priority IDs (0x000-0x07F)",
    severity: "high",
    condition: "count(frames where id < 0x080) > threshold within time_window",
    threshold: 100,
    timeWindow: "1s",
    action: "alert + rate_limit",
    falsePositiveRate: "Low"
  },
  {
    ruleId: "CAN-0002",
    name: "Unknown CAN ID Detection",
    description: "Flag frames with IDs not in whitelist",
    severity: "medium",
    condition: "frame.id NOT IN known_ids_whitelist",
    threshold: null,
    timeWindow: null,
    action: "alert + log",
    falsePositiveRate: "Medium"
  },
  {
    ruleId: "CAN-0003",
    name: "Abnormal DLC Detection",
    description: "Detect frames with unexpected data length",
    severity: "low",
    condition: "frame.dlc != expected_dlc[frame.id]",
    threshold: null,
    timeWindow: null,
    action: "log",
    falsePositiveRate: "Medium"
  },
  {
    ruleId: "CAN-0004",
    name: "Signal Value Anomaly",
    description: "Detect out-of-range sensor values",
    severity: "high",
    condition: "decoded_value NOT IN valid_range[signal]",
    threshold: null,
    timeWindow: null,
    action: "alert + potentially_block",
    falsePositiveRate: "Low"
  },
  {
    ruleId: "CAN-0005",
    name: "Timing Anomaly Detection",
    description: "Detect messages arriving at unexpected intervals",
    severity: "medium",
    condition: "abs(frame.interval - expected_interval) > tolerance",
    threshold: "50ms",
    timeWindow: null,
    action: "alert",
    falsePositiveRate: "Medium"
  },
  {
    ruleId: "CAN-0006",
    name: "Replay Attack Detection",
    description: "Detect potential replayed frames using sequence numbers",
    severity: "critical",
    condition: "sequence_number <= last_seen_sequence[id]",
    threshold: null,
    timeWindow: null,
    action: "alert + block",
    falsePositiveRate: "Very Low"
  },
  {
    ruleId: "CAN-0007",
    name: "Bus Load Threshold Alert",
    description: "Alert when bus utilization exceeds safe limits",
    severity: "high",
    condition: "bus_load_percent > 80%",
    threshold: 80,
    timeWindow: "500ms",
    action: "alert + DoS_mitigation",
    falsePositiveRate: "Low"
  },
  {
    ruleId: "CAN-0008",
    name: "Error Frame Spike Detection",
    description: "Detect sudden increase in error frames indicating attacks",
    severity: "high",
    condition: "error_frame_count > threshold within time_window",
    threshold: 10,
    timeWindow: "1s",
    action: "alert + investigate",
    falsePositiveRate: "Low"
  },
  {
    ruleId: "CAN-0009",
    name: "UDS Unauthorized Access Attempt",
    description: "Detect authentication failures for protected UDS services",
    severity: "critical",
    condition: "uds_negative_response == SECURITY_ACCESS_DENIED",
    threshold: 3,
    timeWindow: "60s",
    action: "alert + lockout",
    falsePositiveRate: "Very Low"
  },
  {
    ruleId: "CAN-0010",
    name: "Cross-Bus Injection Detection",
    description: "Detect frames appearing on wrong bus segment",
    severity: "high",
    condition: "frame.bus != expected_bus[frame.id]",
    threshold: null,
    timeWindow: null,
    action: "alert + drop",
    falsePositiveRate: "Low"
  }
];

// ============================================================================
// TOOL COMMAND GENERATORS
// ============================================================================

function generateICSimCommands(options: Record<string, string | boolean | number>): string[] {
  const commands: string[] = [];
  
  // ICSim setup commands
  if (options.setup !== false) {
    commands.push("# ICSim Setup Commands");
    commands.push("modprobe vcan");
    commands.push("ip link add dev vcan0 type vcan");
    commands.push("ip link set up vcan0");
    commands.push("");
  }
  
  // Start ICSim
  const controlsWindow = options.controlsWindow || true;
  const dashboardWindow = options.dashboardWindow || true;
  
  commands.push("# Start ICSim Simulator");
  if (controlsWindow) { commands.push("icsim vcan0 &"); }
  if (dashboardWindow) { commands.push("controls vcan0 &"); }
  commands.push("");
  
  // Key bindings info
  if (options.keyBindings !== false) {
    commands.push("# ICSim Keyboard Controls:");
    commands.push("# Arrow Keys: Steering");
    commands.push("# W/S: Accelerate/Brake");
    commands.push("# Space: Brake hard");
    commands.push("# Q/E: Turn signals");
    commands.push("# G: Toggle GPS");
    commands.push("# R: Reset car position");
  }
  
  return commands;
}

function generateCandumpCommands(options: Record<string, string | boolean | number>): string[] {
  const commands: string[] = [];
  const iface = String(options.interface || "can0");
  const filter = options.filter as string || "";
  
  commands.push("# candump - CAN Bus Sniffer Commands");
  commands.push("");
  
  // Basic capture
  commands.push("# Basic capture all frames");
  commands.push(`candump ${iface}`);
  commands.push("");
  
  // With timestamp
  if (options.timestamp !== false) {
    commands.push("# Capture with absolute timestamps");
    commands.push(`candump ${iface} -ta`);
    commands.push("");
    
    commands.push("# Capture with delta timestamps");
    commands.push(`candump ${iface} -td`);
    commands.push("");
    
    commands.push("# Capture with zulu (UTC) timestamps");
    commands.push(`candump ${iface} -tz`);
    commands.push("");
  }
  
  // Filter support
  if (filter) {
    commands.push("# Capture with ID filter");
    commands.push(`candump ${iface},${filter}`);
    commands.push("");
  }
  
  // Output to file
  if (options.outputFile) {
    commands.push("# Capture to file (for later replay)");
    commands.push(`candump ${iface} -l ${options.outputFile}.log`);
    commands.push("");
    
    commands.push("# Capture in compact format");
    commands.push(`candump ${iface} -L ${options.outputFile}.candump`);
    commands.push("");
  }
  
  // Extended frames
  if (options.extended === true) {
    commands.push("# Include extended (29-bit) frames");
    commands.push(`candump ${iface} --ext`);
    commands.push("");
  }
  
  // Loop mode for continuous capture
  if (options.loopMode === true) {
    commands.push("# Continuous loop capture (new files each run)");
    commands.push(`candump ${iface} -l -r`);
    commands.push("");
  }
  
  return commands;
}

function generateCansendCommands(options: Record<string, string | boolean | number>): string[] {
  const commands: string[] = [];
  const iface = String(options.interface || "can0");
  const id = options.id as string || "140";
  const data = options.data as string || "00.00.00.00.00.00.00.00";
  
  commands.push("# cansend - CAN Frame Injection Commands");
  commands.push("");
  
  // Basic injection
  commands.push("# Send single frame");
  commands.push(`cansend ${iface} ${id}#${data}`);
  commands.push("");
  
  // Common attack examples
  if (options.examples !== false) {
    commands.push("# --- Attack Examples ---");
    commands.push("");
    commands.push("# Spoof vehicle speed (ID 0x140)");
    commands.push(`cansend ${iface} 140#50.00  # ~80 km/h`);
    commands.push(`cansend ${iface} 140#FF.00  # Max speed reading`);
    commands.push("");
    commands.push("# Inject throttle position (ID 0x100)");
    commands.push(`cansend ${iface} 100#FF.FF  # Full throttle`);
    commands.push(`cansend ${iface} 100#00.00  # No throttle`);
    commands.push("");
    commands.push("# Unlock doors (ID 0x220)");
    commands.push(`cansend ${iface} 220#01.00  # Unlock driver door`);
    commands.push(`cansend ${iface} 220#02.00  # Unlock all doors`);
    commands.push("");
    commands.push("# Turn on headlights (ID 0x240)");
    commands.push(`cansend ${iface} 240#FF.00  # Headlights ON`);
    commands.push("");
    commands.push("# Trigger ABS event (ID 0x320)");
    commands.push(`cansend ${iface} 320#FF.FF  # Emergency brake pressure`);
    commands.push("");
  }
  
  // Loop injection
  if (options.loop !== false) {
    commands.push("# Continuous injection (loop mode)");
    commands.push(`while true; do cansend ${iface} ${id}#${data}; sleep 0.1; done`);
    commands.push("");
  }
  
  return commands;
}

function generateCangenCommands(options: Record<string, string | boolean | number>): string[] {
  const commands: string[] = [];
  const iface = String(options.interface || "can0");
  
  commands.push("# cagen - CAN Frame Generator (Fuzzing Tool)");
  commands.push("");
  
  // Basic generation
  commands.push("# Generate random frames");
  commands.push(`cagen ${iface}`);
  commands.push("");
  
  // ID range fuzzing
  if (options.fuzzIds !== false) {
    commands.push("# Fuzz specific ID range (e.g., 0x000-0x7FF)");
    commands.push(`cgen ${iface} -g 1 -I R:000-7FF -L 8`);
    commands.push("");
  }
  
  // Extended ID fuzzing
  if (options.extended === true) {
    commands.push("# Fuzz extended (29-bit) IDs");
    commands.push(`cgen ${iface} -e -g 1 -I R:00000000-1FFFFFFF`);
    commands.push("");
  }
  
  // Data mutation
  if (options.mutation !== false) {
    commands.push("# Mutate data bytes");
    commands.push(`cgen ${iface} -g 1 -D m -L 8`);
    commands.push("");
    commands.push("# Bit flipping mutation");
    commands.push(`cgen ${iface} -g 1 -D b -L 8`);
    commands.push("");
  }
  
  // Rate limiting
  if (options.rateLimit) {
    commands.push("# Rate-limited generation");
    commands.push(`cgen ${iface} -g ${options.rateLimit}  # Gap in ms`);
    commands.push("");
  }
  
  return commands;
}

function generateSavvyCANPatterns(options: Record<string, string | boolean | number>): string[] {
  const patterns: string[] = [];
  
  patterns.push("# SavvyCAN Analysis Patterns & Filters");
  patterns.push("");
  
  // Filtering setup
  patterns.push("# --- Filter Setup ---");
  patterns.push("1. Open SavvyCAN -> Filters -> Define Filter");
  patterns.push("2. Set filter criteria:");
  patterns.push("   - ID Range: Min/Max hex values");
  patterns.push("   - Data byte matching");
  patterns.push("   - Bus source filtering");
  patterns.push("");
  
  // Common analysis scenarios
  if (options.scenarios !== false) {
    patterns.push("# --- Analysis Scenarios ---");
    patterns.push("");
    patterns.push("# Scenario 1: Identify ECU by message frequency");
    patterns.push("- Sort by ID, group identical IDs");
    patterns.push("- Note cyclic message timing (typically 10-100ms)");
    patterns.push("- High-frequency IDs = critical systems (engine, brakes)");
    patterns.push("");
    patterns.push("# Scenario 2: Reverse engineer unknown ID");
    patterns.push("- Trigger physical action (press button, move steering)");
    patterns.push("- Watch for new/changing frames");
    patterns.push("- Correlate data bytes with observed behavior");
    patterns.push("");
    patterns.push("# Scenario 3: Detect anomalous traffic");
    patterns.push("- Baseline normal traffic first");
    patterns.push("- Look for unexpected IDs");
    patterns.push("- Check for abnormal timing patterns");
    patterns.push("");
  }
  
  // Graphing
  if (options.graphing !== false) {
    patterns.push("# --- Graphing & Visualization ---");
    patterns.push("1. Select frame ID");
    patterns.push("2. Right-click -> Graph");
    patterns.push("3. Choose data bytes to plot");
    patterns.push("4. Set scaling factors for real units");
    patterns.push("");
  }
  
  // Playback
  if (options.playback !== false) {
    patterns.push("# --- Traffic Playback ---");
    patterns.push("1. File -> Load capture file");
    patterns.push("2. Select loaded file in Playback panel");
    patterns.push("3. Configure playback options:");
    patterns.push("   - Loop mode");
    patterns.push("   - Speed multiplier");
    patterns.push("   - Bus selection");
    patterns.push("4. Click Play to transmit");
    patterns.push("");
  }
  
  return patterns;
}

function generateWiresharkInfo(options: Record<string, string | boolean | number>): string[] {
  const info: string[] = [];
  
  info.push("# Wireshark CAN Bus Dissector Configuration");
  info.push("");
  
  // Setup
  info.push("--- Setup Instructions ---");
  info.push("1. Install Wireshark with CAN/TCP/UDP dissectors");
  info.push("2. For SocketCAN: Use tcpdump to pcap conversion");
  info.push("3. For PCAN/GVRET: Use native USB/serial capture");
  info.push("");
  
  // Conversion commands
  info.push("--- Convert candump to Wireshark format ---");
  info.push("# Method 1: Using candump directly");
  info.push("candump can0 -l capture.log");
  info.push("text2pcap capture.log capture.pcap");
  info.push("");
  info.push("# Method 2: Using tcpdump on vcan");
  info.push("tcpdump -i vcan0 -w capture.pcap");
  info.push("");
  
  // Display filters
  if (options.filters !== false) {
    info.push("--- Useful Wireshark Display Filters ---");
    info.push("");
    info.push("# Show only data frames");
    info.push("can.flags == 0x0");
    info.push("");
    info.push("# Show error frames");
    info.push("can.flags != 0x0");
    info.push("");
    info.push("# Filter by CAN ID");
    info.push("can.id == 0x140");
    info.push("can.id >= 0x100 && can.id <= 0x1FF");
    info.push("");
    info.push("# Extended vs Standard frames");
    info.push("can.is_extended == 1");
    info.push("can.is_extended == 0");
    info.push("");
    info.push("# Remote Transmission Request");
    info.push("can.rtr == 1");
    info.push("");
  }
  
  // Coloring rules
  if (options.coloring !== false) {
    info.push("--- Recommended Coloring Rules ---");
    info.push("# Critical safety frames (RED):");
    info.push("can.id >= 0x000 && can.id <= 0x1FF -> Red background");
    info.push("");
    info.push("# Body control (YELLOW):");
    info.push("can.id >= 0x200 && can.id <= 0x3FF -> Yellow background");
    info.push("");
    info.push("# Chassis/Powertrain (GREEN):");
    info.push("can.id >= 0x400 && can.id <= 0x5FF -> Green background");
    info.push("");
    info.push("# Diagnostic (BLUE):");
    info.push("can.id >= 0x700 && can.id <= 0x7FF -> Blue background");
    info.push("");
  }
  
  return info;
}

// ============================================================================
// SIMULATION FUNCTIONS
// ============================================================================

function generateSimulatedCANFrames(count: number, config?: Partial<CaptureConfig>): CANFrame[] {
  const frames: CANFrame[] = [];
  const now = Date.now();
  
  for (let i = 0; i < count; i++) {
    const useExtended = config?.extended && Math.random() > 0.7;
    let idNum: number;
    
    if (useExtended) {
      idNum = Math.floor(Math.random() * 0x1FFFFFFF);
    } else {
      idNum = Math.floor(Math.random() * 0x7FF);
    }
    
    const dlc = [0, 1, 2, 3, 4, 5, 6, 8][Math.floor(Math.random() * 7)];
    const data: string[] = [];
    
    for (let j = 0; j < dlc; j++) {
      data.push(Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase());
    }
    
    const idHex = useExtended 
      ? idNum.toString(16).padStart(8, '0').toUpperCase()
      : idNum.toString(16).padStart(3, '0').toUpperCase();
    
    frames.push({
      id: `0x${idHex}`,
      idHex: idHex,
      isExtended: useExtended,
      dlc: dlc,
      data: data,
      dataHex: data.join(' '),
      timestamp: new Date(now + i * (Math.random() * 10 + 1)).toISOString(),
      bus: config?.interface || "can0",
      flags: Math.random() > 0.95 ? "ERR" : undefined
    });
  }
  
  return frames.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
}

function simulateTrafficAnalysis(frames: CANFrame[], config: TrafficAnalysis): object {
  const analysis = {
    summary: {
      totalFrames: frames.length,
      uniqueIds: new Set(frames.map(f => f.id)).size,
      timeSpan: {
        start: frames[0]?.timestamp,
        end: frames[frames.length - 1]?.timestamp
      },
      errorFrames: frames.filter(f => f.flags === "ERR").length,
      extendedFrames: frames.filter(f => f.isExtended).length
    },
    idFrequency: {} as Record<string, number>,
    busLoad: 0,
    patterns: [] as string[],
    anomalies: [] as string[],
    identifiedECUs: [] as string[]
  };
  
  // Calculate ID frequency
  for (const frame of frames) {
    analysis.idFrequency[frame.id] = (analysis.idFrequency[frame.id] || 0) + 1;
  }
  
  // Simulate bus load (random but realistic)
  analysis.busLoad = Math.min(95, Math.max(15, 30 + Math.random() * 40));
  
  // Pattern detection
  if (config.analyzePatterns) {
    const sortedIds = Object.entries(analysis.idFrequency)
      .sort((a, b) => b[1] - a[1]);
    
    if (sortedIds.length > 0) {
      analysis.patterns.push({
        type: "High-frequency transmitter",
        description: `ID ${sortedIds[0][0]} transmitted ${sortedIds[0][1]} times (${((sortedIds[0][1] / frames.length) * 100).toFixed(1)}%)`,
        severity: sortedIds[0][1] > frames.length * 0.3 ? "warning" : "info"
      });
      
      // Check for cyclic patterns
      const cyclicCandidates = sortedIds.filter(([_, count]) => count > 5);
      if (cyclicCandidates.length > 0) {
        analysis.patterns.push({
          type: "Potential cyclic messages detected",
          description: `${cyclicCandidates.length} IDs show periodic transmission pattern`,
          severity: "info"
        });
      }
    }
  }
  
  // Anomaly detection
  if (config.detectAnomalies) {
    // Check for flood conditions
    const topId = Object.entries(analysis.idFrequency).sort((a, b) => b[1] - a[1])[0];
    if (topId && topId[1] > frames.length * 0.5) {
      analysis.anomalies.push({
        type: "Possible bus flooding",
        description: `ID ${topId[0]} dominates traffic (${((topId[1] / frames.length) * 100).toFixed(1)}%)`,
        severity: "critical"
      });
    }
    
    // Check for unknown/error frames
    if (analysis.summary.errorFrames > 0) {
      analysis.anomalies.push({
        type: "Error frames detected",
        description: `${analysis.summary.errorFrames} error frames in capture`,
        severity: analysis.summary.errorFrames > frames.length * 0.1 ? "high" : "medium"
      });
    }
    
    // Check for unusual extended frames
    if (analysis.summary.extendedFrames > frames.length * 0.3) {
      analysis.anomalies.push({
        type: "High extended frame ratio",
        description: `${((analysis.summary.extendedFrames / frames.length) * 100).toFixed(1)}% are extended frames`,
        severity: "low"
      });
    }
  }
  
  // ECU identification
  if (config.identifyEcu) {
    const ecuMap: Record<string, string> = {
      "0x0": "Test/Attack Frame",
      "0x0C0": "Engine Control Unit (Throttle/Pedal)",
      "0x0D0": "ABS/Brake System",
      "0x100": "Engine Control Unit (Throttle)",
      "0x120": "Engine Control Unit (RPM)",
      "0x140": "Vehicle Speed Sensor",
      "0x160": "Engine Temperature",
      "0x180": "Fuel System",
      "0x200": "Body Control Module (Doors)",
      "0x210": "Body Control Module (Windows)",
      "0x220": "Central Locking System",
      "0x240": "Lighting Control",
      "0x300": "ABS Module (Wheel Speed)",
      "0x320": "ABS Module (Brake Pressure)",
      "0x400": "TPMS Module",
      "0x500": "OBD-II Diagnostics",
      "0x600": "Infotainment System",
      "0x620": "Climate Control",
      "0x700": "Instrument Cluster",
      "0x7DF": "OBD-II Broadcast"
    };
    
    for (const [id, ecuName] of Object.entries(ecuMap)) {
      if (analysis.idFrequency[`0x${id}`]) {
        analysis.identifiedECUs.push(ecuName);
      }
    }
  }
  
  return analysis;
}

function performECUSecurityAssessment(config: ECUSecurityAssessment): SecurityAssessmentReport {
  const findings: Finding[] = [];
  const categories: AssessmentCategory[] = [];
  
  // Secure Boot Assessment
  const bootFindings: Finding[] = [
    {
      severity: "high",
      title: "Secure Boot Not Verified",
      description: "Unable to verify secure boot status through OBD-II interface",
      remediation: "Perform physical inspection and consult OEM documentation"
    },
    {
      severity: "medium",
      title: "Debug Interface Status Unknown",
      description: "Cannot determine if JTAG/debug ports are disabled",
      remediation: "Hardware teardown required to verify debug port status"
    }
  ];
  categories.push({ name: "Secure Boot", score: 45, findings: bootFindings });
  
  // Communication Security Assessment
  const commFindings: Finding[] = [
    {
      severity: "critical",
      title: "No Message Authentication Detected",
      description: "CAN frames lack SecOC/CMS authentication signatures",
      remediation: "Implement AUTOSAR SecOC or equivalent MAC scheme"
    },
    {
      severity: "high",
      title: "Plaintext Communication",
      description: "All CAN traffic readable without decryption",
      remediation: "Consider end-to-end encryption for sensitive messages"
    },
    {
      severity: "medium",
      title: "No Freshness Protection",
      description: "Messages lack timestamps or sequence numbers",
      remediation: "Add freshness tokens to prevent replay attacks"
    }
  ];
  categories.push({ name: "Communication Security", score: 25, findings: commFindings });
  
  // Access Control Assessment
  const accessFindings: Finding[] = [
    {
      severity: "critical",
      title: "UDS Services Unauthenticated",
      description: "Multiple UDS services accessible without security access",
      remediation: "Require security access (0x27) before sensitive operations"
    },
    {
      severity: "high",
      title: "No Session Timeout",
      description: "Diagnostic sessions remain active indefinitely",
      remediation: "Implement session timeout (recommend 5-10 minutes)"
    },
    {
      severity: "medium",
      title: "No Failed Attempt Lockout",
      description: "Unlimited authentication attempts allowed",
      remediation: "Implement account lockout after 5 failed attempts"
    }
  ];
  categories.push({ name: "Access Control", score: 30, findings: accessFindings });
  
  // Gateway Assessment
  const gatewayFindings: Finding[] = [
    {
      severity: "high",
      title: "Gateway Filtering Bypass Possible",
      description: "Messages may be routable between bus segments",
      remediation: "Verify gateway whitelist and routing tables"
    },
    {
      severity: "medium",
      title: "No IDS Integration Detected",
      description: "No intrusion detection system responses observed",
      remediation: "Deploy CAN IDS solution"
    }
  ];
  categories.push({ name: "Gateway Security", score: 40, findings: gatewayFindings });
  
  // Physical Security Assessment
  const physicalFindings: Finding[] = [
    {
      severity: "medium",
      title: "OBD-II Port Exposed",
      description: "Diagnostic port easily accessible inside cabin",
      remediation: "Consider OBD-II port locks or authentication"
    },
    {
      severity: "low",
      title: "CAN Wiring Accessibility",
      description: "CAN harness may be accessible under dashboard",
      remediation: "Shield wiring and use tamper-evident covers"
    }
  ];
  categories.push({ name: "Physical Security", score: 55, findings: physicalFindings });
  
  // Calculate overall score
  const totalScore = Math.round(
    categories.reduce((sum, cat) => sum + cat.score, 0) / categories.length
  );
  
  // Generate recommendations
  const recommendations: Recommendation[] = [
    {
      priority: 1,
      title: "Implement CAN Authentication",
      description: "Deploy message authentication to prevent spoofing/injection",
      implementation: "AUTOSAR SecOC specification, AES-CMAC or HMAC-based MAC"
    },
    {
      priority: 2,
      title: "Secure UDS Access",
      description: "Require authentication for all diagnostic operations",
      implementation: "ISO 14229 Security Access (service 0x27) with strong seeds"
    },
    {
      priority: 3,
      title: "Deploy Intrusion Detection",
      description: "Install CAN IDS to detect anomalous traffic patterns",
      implementation: "Rule-based IDS with machine learning anomaly detection"
    },
    {
      priority: 4,
      title: "Harden Gateway Configuration",
      description: "Restrict inter-bus communication to minimum necessary",
      implementation: "Strict whitelist-based routing with logging"
    },
    {
      priority: 5,
      title: "Physical Security Improvements",
      description: "Reduce physical attack surface",
      implementation: "OBD-II locks, shielded wiring, tamper detection"
    }
  ];
  
  return {
    overallScore: totalScore,
    categories,
    recommendations,
    timestamp: new Date().toISOString()
  };
}

// ============================================================================
// HTTP HANDLERS
// ============================================================================

async function handleCapture(request: Request): Promise<Response> {
  try {
    const config: CaptureConfig = await request.json() as CaptureConfig;
    const frameCount = config.maxFrames || 100;
    
    const frames = generateSimulatedCANFrames(frameCount, config);
    
    return Response.json({
      success: true,
      data: {
        config: {
          interface: config.interface || "can0",
          duration: config.duration || "auto",
          filters: config.filters || [],
          frameCount: frames.length
        },
        frames: frames.slice(0, 500), // Limit response size
        statistics: {
          totalCaptured: frames.length,
          standardFrames: frames.filter(f => !f.isExtended).length,
          extendedFrames: frames.filter(f => f.isExtended).length,
          errorFrames: frames.filter(f => f.flags === "ERR").length,
          uniqueIDs: new Set(frames.map(f => f.id)).size,
          captureDuration: `${frames.length * 2.5}ms (simulated)`
        }
      },
      message: "CAN capture completed successfully"
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

async function handleInject(request: Request): Promise<Response> {
  try {
    const payload: InjectionPayload = await request.json() as InjectionPayload;
    
    // Validate CAN ID format
    const idPattern = /^0x[0-9A-Fa-f]{1,8}$/;
    if (!idPattern.test(payload.id)) {
      return Response.json(
        { success: false, error: "Invalid CAN ID format. Use 0x prefix with hex value." },
        { status: 400 }
      );
    }
    
    // Validate data bytes
    if (!Array.isArray(payload.data) || payload.data.length > 8) {
      return Response.json(
        { success: false, error: "Invalid data. Must be array of 1-8 hex strings." },
        { status: 400 }
      );
    }
    
    const injectedFrame: CANFrame = {
      id: payload.id,
      idHex: payload.id.replace('0x', ''),
      isExtended: parseInt(payload.id.replace('0x', ''), 16) > 0x7FF,
      dlc: payload.data.length,
      data: payload.data.map(b => b.toString().padStart(2, '0').toUpperCase()),
      dataHex: payload.data.join(' '),
      timestamp: new Date().toISOString(),
      bus: payload.bus || "can0"
    };
    
    // Determine what this injection might affect
    const affectedSystem = identifyAffectedSystem(payload.id);
    
    return Response.json({
      success: true,
      data: {
        injectedFrame,
        injectionCount: payload.count || 1,
        interval: payload.interval || 0,
        affectedSystem,
        riskAssessment: assessInjectionRisk(payload.id, payload.data),
        generatedCommand: `cansend ${payload.bus || "can0"} ${payload.id}#${injectedFrame.dataHex.replace(/ /g, '.')}`
      },
      message: "Frame injected successfully (simulated)"
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

async function handleFuzz(request: Request): Promise<Response> {
  try {
    const config: FuzzingConfig = await request.json() as FuzzingConfig;
    
    const fuzzResults = {
      sessionId: `FUZZ-${Date.now().toString(36).toUpperCase()}`,
      config: {
        targetId: config.targetId,
        strategy: config.strategy,
        range: config.range || { start: "0x000", end: "0x7FF" },
        mutationsPerId: config.mutationsPerId || 10,
        delayMs: config.delayMs || 10
      },
      results: [] as Array<{
        id: string;
        data: string;
        response: string | null;
        anomalyDetected: boolean;
      }>,
      statistics: {
        totalMutations: 0,
        anomaliesFound: 0,
        responsiveIds: [],
        crashedSystems: []
      },
      startTime: new Date().toISOString()
    };
    
    // Simulate fuzzing process
    const startId = parseInt(config.range?.start?.replace('0x', '') || "0", 16);
    const endId = parseInt(config.range?.end?.replace('0x', '') || "7FF", 16);
    const idsToTest = Math.min(endId - startId + 1, 100); // Limit simulation
    
    for (let i = 0; i < idsToTest; i++) {
      const testId = (startId + i).toString(16).padStart(3, '0').toUpperCase();
      const mutations = Math.min(config.mutationsPerId || 10, 5); // Limit
      
      for (let j = 0; j < mutations; j++) {
        let testData: string;
        
        switch (config.strategy) {
          case 'sequential':
            testData = Array(8).fill(0).map((_, idx) => ((j * 8 + idx) % 256).toString(16).padStart(2, '0')).join(' ');
            break;
          case 'random':
            testData = Array(8).fill(0).map(() => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join(' ');
            break;
          case 'mutation':
            testData = Array(8).fill(0).map(() => {
              const base = 0xAA;
              const mutation = Math.random() > 0.8 ? Math.floor(Math.random() * 256) : base;
              return mutation.toString(16).padStart(2, '0');
            }).join(' ');
            break;
          case 'bitflip':
            testData = Array(8).fill(0).map(() => {
              const base = 0x55;
              const flipBit = 1 << (j % 8);
              return (base ^ flipBit).toString(16).padStart(2, '0');
            }).join(' ');
            break;
          default:
            testData = "00 00 00 00 00 00 00 00";
        }
        
        const hasResponse = Math.random() > 0.85;
        const isAnomaly = Math.random() > 0.95;
        
        fuzzResults.results.push({
          id: `0x${testId}`,
          data: testData,
          response: hasResponse ? `Response from ECU (${Math.floor(Math.random() * 0x7FF).toString(16).padStart(3, '0')})` : null,
          anomalyDetected: isAnomaly
        });
        
        fuzzResults.statistics.totalMutations++;
        
        if (hasResponse && !fuzzResults.statistics.responsiveIds.includes(`0x${testId}`)) {
          fuzzResults.statistics.responsiveIds.push(`0x${testId}`);
        }
        
        if (isAnomaly) {
          fuzzResults.statistics.anomaliesFound++;
          if (Math.random() > 0.7) {
            fuzzResults.statistics.crashedSystems.push(getRandomECU());
          }
        }
      }
    }
    
    fuzzResults.statistics.endTime = new Date().toISOString();
    
    return Response.json({
      success: true,
      data: fuzzResults,
      message: `Fuzzing completed: ${fuzzResults.statistics.totalMutations} mutations tested`
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

async function handleTrafficAnalysis(request: Request): Promise<Response> {
  try {
    const config: TrafficAnalysis = await request.json() as TrafficAnalysis;
    
    // Generate sample frames if not provided
    const frames = config.frames?.length ? config.frames : generateSimulatedCANFrames(200);
    
    const analysis = simulateTrafficAnalysis(frames, config);
    
    return Response.json({
      success: true,
      data: analysis,
      message: "Traffic analysis completed"
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

async function handleECUSecurity(request: Request): Promise<Response> {
  try {
    const config: ECUSecurityAssessment = await request.json() as ECUSecurityAssessment;
    
    const report = performECUSecurityAssessment(config);
    
    return Response.json({
      success: true,
      data: report,
      message: "ECU security assessment completed"
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

function handleFrameLibrary(): Response {
  return Response.json({
    success: true,
    data: {
      standardFrames: CAN_FRAME_LIBRARY.standardFrames,
      extendedFrames: CAN_FRAME_LIBRARY.extendedFrames,
      errorFrames: CAN_FRAME_LIBRARY.errorFrames,
      metadata: {
        totalStandardFrames: CAN_FRAME_LIBRARY.standardFrames.length,
        totalExtendedFrames: CAN_FRAME_LIBRARY.extendedFrames.length,
        totalErrorTypes: CAN_FRAME_LIBRARY.errorFrames.length,
        lastUpdated: "2024-01-15",
        source: "SECURITI CAN Database v2.1"
      }
    }
  });
}

function handleSupportedVehicles(): Response {
  return Response.json({
    success: true,
    data: {
      vehicles: SUPPORTED_VEHICLES,
      metadata: {
        totalVehicles: SUPPORTED_VEHICLES.length,
        supportedMakes: [...new Set(SUPPORTED_VEHICLES.map(v => v.make))],
        yearRange: "2012-2024",
        protocols: ["CAN 11-bit 500kbps", "CAN 29-bit", "GMLAN", "PT-CAN", "HS-CAN", "MS-CAN"]
      }
    }
  });
}

async function handleToolGeneration(request: Request): Promise<Response> {
  try {
    const req: ToolCommandRequest = await request.json() as ToolCommandRequest;
    
    let commands: string[] = [];
    
    switch (req.tool) {
      case 'icsim':
        commands = generateICSimCommands(req.options);
        break;
      case 'candump':
        commands = generateCandumpCommands(req.options);
        break;
      case 'cansend':
        commands = generateCansendCommands(req.options);
        break;
      case 'cangen':
        commands = generateCangenCommands(req.options);
        break;
      case 'savvycan':
        commands = generateSavvyCANPatterns(req.options);
        break;
      case 'wireshark':
        commands = generateWiresharkInfo(req.options);
        break;
      case 'canalyzer':
        commands = generateCANalyzerInfo(req.options);
        break;
      default:
        return Response.json(
          { success: false, error: `Unknown tool: ${req.tool}` },
          { status: 400 }
        );
    }
    
    return Response.json({
      success: true,
      data: {
        tool: req.tool,
        commands: commands,
        options: req.options,
        usageNotes: getToolUsageNotes(req.tool)
      }
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Invalid request body" },
      { status: 400 }
    );
  }
}

function generateCANalyzerInfo(options: Record<string, string | boolean | number>): string[] {
  const info: string[] = [];
  
  info.push("# Vector CANalyzer Configuration Guide");
  info.push("");
  info.push("--- Database Setup ---");
  info.push("1. Create/import .dbc database file");
  info.push("2. File -> Database -> .dbc File -> Import...");
  info.push("3. Verify signal definitions load correctly");
  info.push("");
  info.push("--- Measurement Setup ---");
  info.push("1. Configuration -> Measurement");
  info.push("2. Select CAN channel(s) to monitor");
  info.push("3. Set baud rate (typically 500 kbit/s)");
  info.push("4. Configure triggers if needed");
  info.push("");
  info.push("--- Windows Creation ---");
  info.push("# Trace Window: Raw frame view");
  info.push("Insert -> Trace Window");
  info.push("");
  info.push("# Graphics Window: Signal plotting");
  info.push("Insert -> Graphics Window -> New");
  info.push("Select signals to plot from database");
  info.push("");
  info.push("# Statistics Window: Bus load analysis");
  info.push("Insert -> Statistics Window -> Bus Statistics");
  info.push("");
  info.push("--- Filtering ---");
  info.push("# In Trace Window: Edit -> Filter");
  info.push("# By ID range, data content, or custom expression");
  info.push("");
  info.push("--- Recording ---");
  info.push("# Start recording: Measurement -> Start (Ctrl+F5)");
  info.push("# Export: File -> Export -> Log files (.asc/.mf4)");
  info.push("");
  
  return info;
}

function getToolUsageNotes(tool: string): string {
  const notes: Record<string, string> = {
    'icsim': 'Requires virtual CAN interface (vcan). Run modprobe vcan && ip link add dev vcan0 type vcan first.',
    'candump': 'Part of can-utils package. Install with: apt-get install can-utils',
    'cansend': 'Part of can-utils. Requires root/sudo privileges.',
    'cagen': 'Fuzzing tool - use with caution on production vehicles!',
    'savvycan': 'GUI application for Linux/Windows/Mac. Download from GitHub.',
    'wireshark': 'Requires CAN dissector. Convert candump logs using text2pcap.',
    'canalyzer': 'Commercial software from Vector. Requires license.'
  };
  return notes[tool] || '';
}

async function handleAssessmentReport(request: Request): Promise<Response> {
  try {
    const body = await request.json().catch(() => ({}));
    const config: ECUSecurityAssessment = {
      vehicleMake: body.vehicleMake,
      vehicleModel: body.vehicleModel,
      year: body.year,
      testModules: body.testModules
    };
    
    const report = performECUSecurityAssessment(config);
    
    // Add executive summary
    const executiveSummary = `
## Vehicle Security Assessment Report

**Vehicle:** ${config.vehicleMake || 'Unknown'} ${config.vehicleModel || ''} ${config.year || ''}
**Assessment Date:** ${new Date().toLocaleDateString()}
**Overall Score:** ${report.overallScore}/100

### Risk Rating: ${getRiskRating(report.overallScore)}

### Executive Summary

This assessment evaluated the vehicle's electronic control unit (ECU) security posture
against industry best practices and known automotive cybersecurity threats.

**Key Findings:**
${report.categories.flatMap(c => c.findings.map(f => `- [${f.severity.toUpperCase()}] ${f.title}: ${f.description}`)).join('\n')}

**Top Recommendations:**
${report.recommendations.slice(0, 3).map(r => `${r.priority}. ${r.title}`).join('\n')}
`.trim();

    return Response.json({
      success: true,
      data: {
        ...report,
        executiveSummary,
        reportFormat: {
          pdf: '/api/reports/download/pdf',
          json: '/api/reports/download/json',
          csv: '/api/reports/download/csv'
        }
      }
    });
  } catch (error) {
    return Response.json(
      { success: false, error: "Failed to generate report" },
      { status: 500 }
    );
  }
}

function handleHealth(): Response {
  return Response.json({
    status: "healthy",
    service: "CAN Bus Security Tool",
    version: "1.0.0",
    port: PORT,
    uptime: process.uptime(),
    features: [
      "CAN Frame Sniffing/Capture",
      "Frame Injection Simulation",
      "CAN ID Fuzzing",
      "Traffic Analysis",
      "ECU Security Assessment",
      "Vehicle Database",
      "Tool Command Generation",
      "Security Reporting"
    ],
    endpoints: {
      capture: "POST /api/sniff/capture",
      inject: "POST /api/inject/frame",
      fuzz: "POST /api/fuzz/start",
      analyze: "POST /api/analyze/traffic",
      ecu: "POST /api/systems/ecu",
      library: "GET /api/frames/library",
      vehicles: "GET /api/vehicles/supported",
      tools: "POST /api/tools/generate",
      reports: "POST /api/reports/assessment",
      health: "GET /api/health"
    },
    timestamp: new Date().toISOString()
  });
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function identifyAffectedSystem(canId: string): string {
  const idNum = parseInt(canId.replace('0x', ''), 16);
  
  if (idNum <= 0x0FF) return "Powertrain / Engine Systems";
  if (idNum <= 0x1FF) return "Powertrain / Drivetrain";
  if (idNum <= 0x2FF) return "Chassis / Body Control";
  if (idNum <= 0x3FF) return "Chassis / Safety Systems (ABS, Airbag)";
  if (idNum <= 0x4FF) return "Chassis / TPMS";
  if (idNum <= 0x5FF) return "Diagnostics / OBD-II";
  if (idNum <= 0x6FF) return "Infotainment / Comfort";
  if (idNum <= 0x7FF) return "Instrument Cluster / Telemetry";
  if (idNum <= 0x1FFFFFFF) return "Extended ID (29-bit)";
  return "Unknown System";
}

function assessInjectionRisk(id: string, data: (string | number)[]): object {
  const idNum = parseInt(id.replace('0x', ''), 16);
  const risks: string[] = [];
  let riskLevel: "critical" | "high" | "medium" | "low" = "low";
  
  // Check for safety-critical IDs
  const criticalIds = [0x0C0, 0x0D0, 0x100, 0x120, 0x140, 0x300, 0x301, 0x302, 0x303, 0x320, 0x340, 0x360, 0x380];
  if (criticalIds.includes(idNum)) {
    risks.push("Targeting safety-critical system (brakes/engine/airbag)");
    riskLevel = "critical";
  }
  
  // Check for max values that could cause issues
  const maxValues = data.every(d => parseInt(String(d), 16) >= 0xF0);
  if (maxValues) {
    risks.push("Data contains maximum values - may cause extreme actuator response");
    if (riskLevel !== "critical") riskLevel = "high";
  }
  
  // Check for door/window manipulation
  if (idNum >= 0x200 && idNum <= 0x280) {
    risks.push("Body control manipulation - may affect locks/windows");
    if (riskLevel === "low") riskLevel = "medium";
  }
  
  // Check for diagnostic manipulation
  if (idNum >= 0x500 && idNum <= 0x7DF) {
    risks.push("Diagnostic/OBD-II manipulation - may clear codes or alter settings");
    if (riskLevel === "low") riskLevel = "medium";
  }
  
  return {
    level: riskLevel,
    risks: risks.length ? risks : ["Standard frame injection - low immediate risk"],
    recommendation: riskLevel === "critical" 
      ? "EXTREME CAUTION: This injection targets a safety-critical system!"
      : riskLevel === "high"
        ? "Exercise caution - may affect vehicle operation"
        : "Proceed with standard testing protocols"
  };
}

function getRandomECU(): string {
  const ecus = [
    "Engine Control Unit (ECU)",
    "Transmission Control Module (TCM)",
    "ABS Controller",
    "Airbag Module (SRS)",
    "Body Control Module (BCM)",
    "Instrument Cluster",
    "Central Gateway",
    "Electric Power Steering (EPS)"
  ];
  return ecus[Math.floor(Math.random() * ecus.length)];
}

function getRiskRating(score: number): string {
  if (score >= 80) return "LOW RISK - Good security posture";
  if (score >= 60) return "MEDIUM RISK - Some vulnerabilities present";
  if (score >= 40) return "HIGH RISK - Significant security gaps";
  return "CRITICAL RISK - Immediate remediation required";
}

// ============================================================================
// SERVER SETUP
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║     🚗  VEHICLE CAN BUS SECURITY TESTING TOOL                     ║
║     ═════════════════════════════════════                         ║
║                                                                   ║
║     SECURITI Enterprise Security Audit Platform                   ║
║     Automotive Cybersecurity Module                               ║
║                                                                   ║
║     Features:                                                     ║
║     • CAN 2.0A/B Frame Analysis                                  ║
║     • Attack Technique Simulation                                 ║
║     • ECU Security Assessment                                     ║
║     • Tool Command Generation                                     ║
║     • Vehicle Database                                            ║
║                                                                   ║
║     Port: ${PORT}                                                    ║
║     Status: Starting...                                           ║
╚═══════════════════════════════════════════════════════════════════╝
`);

const server = serve({
  port: PORT,
  async fetch(request: Request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    
    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };
    
    // Handle preflight
    if (method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }
    
    try {
      // Route handling
      switch (path) {
        // POST endpoints
        case "/api/sniff/capture":
          if (method === "POST") return handleCapture(request);
          break;
          
        case "/api/inject/frame":
          if (method === "POST") return handleInject(request);
          break;
          
        case "/api/fuzz/start":
          if (method === "POST") return handleFuzz(request);
          break;
          
        case "/api/analyze/traffic":
          if (method === "POST") return handleTrafficAnalysis(request);
          break;
          
        case "/api/systems/ecu":
          if (method === "POST") return handleECUSecurity(request);
          break;
          
        case "/api/tools/generate":
          if (method === "POST") return handleToolGeneration(request);
          break;
          
        case "/api/reports/assessment":
          if (method === "POST") return handleAssessmentReport(request);
          break;
          
        // GET endpoints
        case "/api/frames/library":
          if (method === "GET") return handleFrameLibrary();
          break;
          
        case "/api/vehicles/supported":
          if (method === "GET") return handleSupportedVehicles();
          break;
          
        case "/api/health":
          if (method === "GET") return handleHealth();
          break;
          
        // Additional resources
        case "/api/attack/techniques":
          if (method === "GET") {
            return Response.json({ success: true, data: ATTACK_TECHNIQUES }, { headers: corsHeaders });
          }
          break;
          
        case "/api/hardening/checklist":
          if (method === "GET") {
            return Response.json({ success: true, data: ECU_HARDENING_CHECKLIST }, { headers: corsHeaders });
          }
          break;
          
        case "/api/ids/rules":
          if (method === "GET") {
            return Response.json({ success: true, data: IDS_RULES }, { headers: corsHeaders });
          }
          break;
          
        default:
          return Response.json(
            { success: false, error: "Endpoint not found", availableEndpoints: [
              "POST /api/sniff/capture",
              "POST /api/inject/frame",
              "POST /api/fuzz/start",
              "POST /api/analyze/traffic",
              "POST /api/systems/ecu",
              "GET /api/frames/library",
              "GET /api/vehicles/supported",
              "POST /api/tools/generate",
              "POST /api/reports/assessment",
              "GET /api/health",
              "GET /api/attack/techniques",
              "GET /api/hardening/checklist",
              "GET /api/ids/rules"
            ]},
            { status: 404, headers: corsHeaders }
          );
      }
      
      return Response.json(
        { success: false, error: "Method not allowed" },
        { status: 405, headers: corsHeaders }
      );
    } catch (error) {
      console.error("Server error:", error);
      return Response.json(
        { success: false, error: "Internal server error" },
        { status: 500, headers: corsHeaders }
      );
    }
  }
});

console.log(`✅ CAN Bus Tool server running on http://localhost:${PORT}`);
console.log(`📡 Health check: http://localhost:${PORT}/api/health`);
console.log(`\nAvailable Endpoints:`);
console.log(`  POST /api/sniff/capture       - Simulate CAN capture`);
console.log(`  POST /api/inject/frame         - Inject CAN frame`);
console.log(`  POST /api/fuzz/start           - Start fuzzing`);
console.log(`  POST /api/analyze/traffic      - Traffic analysis`);
console.log(`  POST /api/systems/ecu          - ECU security assess`);
console.log(`  GET  /api/frames/library       - CAN frame library`);
console.log(`  GET  /api/vehicles/supported   - Supported vehicles`);
console.log(`  POST /api/tools/generate       - Generate tool commands`);
console.log(`  POST /api/reports/assessment   - Security assessment`);
console.log(`  GET  /api/health               - Health check`);
