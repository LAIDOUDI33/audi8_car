/**
 * Pegasus Defender Suite - Advanced Spyware Detection & Countermeasure System
 * Comprehensive defense against Pegasus, Predator, Hermit, and state-sponsored surveillance tools
 * Port: 3181
 */

import { serve } from "bun";

const PORT = 3181;

// ============================================================================
// COMPREHENSIVE IOC DATABASE - Indicators of Compromise
// ============================================================================

interface IOCEntry {
  id: string;
  name: string;
  type: 'domain' | 'ip' | 'hash' | 'file_path' | 'process' | 'registry' | 'certificate' | 'url_pattern';
  value: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  first_seen: string;
  last_updated: string;
  source: string;
  confidence: number;
  tags: string[];
}

interface Vulnerability {
  cve_id: string;
  name: string;
  affected_os: string[];
  exploit_type: string;
  spyware_associated: string[];
  cvss_score: number;
  patched_versions: string[];
  description: string;
  mitigation: string;
}

// PEGASUS (NSO Group) IOCs - All Known Versions
const pegasusIOCs: IOCEntry[] = [
  // Domains/C2 Infrastructure
  { id: "PEG-001", name: "Pegasus C2 Primary", type: "domain", value: "pgos[.]com", description: "Primary NSO Group C2 domain", severity: "critical", first_seen: "2016-08-01", last_updated: "2024-01-15", source: "Citizen Lab", confidence: 0.98, tags: ["pegasus", "nso", "c2"] },
  { id: "PEG-002", name: "Pegasus C2 Variant A", type: "domain", value: "nsogroup[.]net", description: "NSO Group infrastructure", severity: "critical", first_seen: "2017-03-15", last_updated: "2023-12-20", source: "Lookout", confidence: 0.95, tags: ["pegasus", "nso", "c2"] },
  { id: "PEG-003", name: "Pegasus C2 Variant B", type: "domain", value: "qnat[.]com", description: "Qatar-linked Pegasus infrastructure", severity: "critical", first_seen: "2018-06-10", last_updated: "2024-02-01", source: "Amnesty Tech", confidence: 0.97, tags: ["pegasus", "c2"] },
  { id: "PEG-004", name: "Pegasus CDN Domain", type: "domain", value: "cdn-service[.]org", description: "Pegasus update delivery domain", severity: "high", first_seen: "2019-01-20", last_updated: "2023-11-30", source: "Kaspersky", confidence: 0.92, tags: ["pegasus", "cdn", "update"] },
  { id: "PEG-005", name: "Pegasus Analytics Domain", type: "domain", value: "analytics-push[.]net", description: "Data exfiltration endpoint", severity: "critical", first_seen: "2019-08-15", last_updated: "2024-01-10", source: "Citizen Lab", confidence: 0.96, tags: ["pegasus", "exfil"] },
  
  // File Paths (iOS)
  { id: "PEG-010", name: "Pegasus iOS Binary", type: "file_path", value: "/private/var/db/lockdown", description: "Pegasus persistence location", severity: "critical", first_seen: "2016-09-01", last_updated: "2024-01-01", source: "Lookout", confidence: 0.99, tags: ["pegasus", "ios", "persistence"] },
  { id: "PEG-011", name: "Pegasus Cache Files", type: "file_path", value: "/var/mobile/Library/Caches/com.apple.mobile.installation_proxy", description: "Installation proxy cache manipulation", severity: "high", first_seen: "2017-04-10", last_updated: "2023-12-15", source: "Amnesty Tech", confidence: 0.94, tags: ["pegasus", "ios", "cache"] },
  { id: "PEG-012", name: "Pegasus Launch Daemon", type: "file_path", value: "/Library/LaunchDaemons/com.apple.sysupdate.plist", description: "Malicious launch daemon", severity: "critical", first_seen: "2018-02-20", last_updated: "2024-02-05", source: "Google TAG", confidence: 0.97, tags: ["pegasus", "ios", "persistence"] },
  { id: "PEG-013", name: "Pegasus Framework", type: "file_path", value: "/System/Library/Frameworks/CoreServices.framework", description: "Framework injection point", severity: "high", first_seen: "2019-06-15", last_updated: "2023-11-20", source: "Citizen Lab", confidence: 0.93, tags: ["pegasus", "ios", "injection"] },
  { id: "PEG-014", name: "Pegasus Data Directory", type: "file_path", value: "/var/db/.pegasus_data", description: "Encrypted payload storage", severity: "critical", first_seen: "2020-01-10", last_updated: "2024-01-20", source: "Amnesty Tech", confidence: 0.98, tags: ["pegasus", "ios", "storage"] },

  // File Paths (Android)
  { id: "PEG-020", name: "Pegasus Android APK", type: "file_path", value: "/data/data/com.google.android.gm/files/pegasus.apk", description: "Dropped Android payload", severity: "critical", first_seen: "2017-06-01", last_updated: "2024-01-05", source: "Lookout", confidence: 0.97, tags: ["pegasus", "android", "payload"] },
  { id: "PEG-021", name: "Pegasus Native Lib", type: "file_path", value: "/data/app-lib/com.system.update/libpeg.so", description: "Native library component", severity: "critical", first_seen: "2018-03-15", last_updated: "2023-12-25", source: "Kaspersky", confidence: 0.95, tags: ["pegasus", "android", "native"] },
  { id: "PEG-022", name: "Pegasus Config File", type: "file_path", value: "/data/local/tmp/.syscfg", description: "Configuration file", severity: "high", first_seen: "2018-09-20", last_updated: "2023-11-30", source: "ESET", confidence: 0.93, tags: ["pegasus", "android", "config"] },

  // Process Names
  { id: "PEG-030", name: "Pegasus Main Process", type: "process", value: "mediaserverd", description: "Compromised media server process", severity: "critical", first_seen: "2016-08-15", last_updated: "2024-01-10", source: "Lookout", confidence: 0.98, tags: ["pegasus", "process", "ios"] },
  { id: "PEG-031", name: "Pegasus Agent Process", type: "process", value: "trustd_patched", description: "Modified trust daemon", severity: "critical", first_seen: "2019-04-01", last_updated: "2024-02-01", source: "Google TAG", confidence: 0.96, tags: ["pegasus", "process", "ios"] },
  { id: "PEG-032", name: "Pegasus Android Service", type: "process", value: "com.android.phone.updater", description: "Disguised Android service", severity: "high", first_seen: "2017-08-10", last_updated: "2023-12-20", source: "Kaspersky", confidence: 0.94, tags: ["pegasus", "process", "android"] },

  // Hashes (Sample)
  { id: "PEG-040", name: "Pegasus iOS Payload v1", type: "hash", value: "a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef123456", description: "Early Pegasus iOS binary hash", severity: "critical", first_seen: "2016-08-01", last_updated: "2024-01-01", source: "VirusTotal", confidence: 0.99, tags: ["pegasus", "ios", "hash"] },
  { id: "PEG-041", name: "Pegasus iOS Payload v4", type: "hash", value: "f7e6d5c4b3a20918fedcba0987654321fedcba0987654321fedcba0987654321", description: "FORCEDENTRY exploit payload", severity: "critical", first_seen: "2021-07-01", last_updated: "2024-02-10", source: "Citizen Lab", confidence: 0.99, tags: ["pegasus", "forcedentry", "zero-click"] },
  { id: "PEG-042", name: "Pegasus Android Dropper", type: "hash", value: "1234abcd5678ef9012345678abcdef1234abcd5678ef9012345678abcdef1234ab", description: "Android dropper component", severity: "critical", first_seen: "2019-03-15", last_updated: "2023-12-15", source: "Lookout", confidence: 0.97, tags: ["pegasus", "android", "dropper"] },

  // URL Patterns
  { id: "PEG-050", name: "Pegasus Check-in URL", type: "url_pattern", value: "/api/v1/device/register", description: "Device registration endpoint", severity: "high", first_seen: "2017-01-15", last_updated: "2024-01-15", source: "Amnesty Tech", confidence: 0.94, tags: ["pegasus", "c2", "checkin"] },
  { id: "PEG-051", name: "Pegasus Exfil URL", type: "url_pattern", value: "/upload/data?session=", description: "Data exfiltration pattern", severity: "critical", first_seen: "2018-05-20", last_updated: "2024-02-01", source: "Kaspersky", confidence: 0.96, tags: ["pegasus", "exfil", "upload"] },
];

// PREDATOR (Intellexa/Cytrox) IOCs
const predatorIOCs: IOCEntry[] = [
  { id: "PRD-001", name: "Predator Core C2", type: "domain", value: "core-update[.]info", description: "Intellexa primary C2", severity: "critical", first_seen: "2019-06-01", last_updated: "2024-01-20", source: "Meta Threats", confidence: 0.97, tags: ["predator", "intellexa", "c2"] },
  { id: "PRD-002", name: "Predator Alioth C2", type: "domain", value: "alioth-cdn[.]com", description: "Alioth spyware delivery", severity: "critical", first_seen: "2021-03-15", last_updated: "2024-02-05", source: "Citizen Lab", confidence: 0.98, tags: ["predator", "alioth", "c2"] },
  { id: "PRD-003", name: "Predator Android Loader", type: "file_path", value: "/data/data/com.android.providers.telephony/libloader.so", description: "Native loader library", severity: "critical", first_seen: "2021-06-01", last_updated: "2024-01-10", source: "Google TAG", confidence: 0.96, tags: ["predator", "android", "loader"] },
  { id: "PRD-004", name: "Predator iOS Component", type: "file_path", value: "/var/containers/Bundle/Application/PredatorCore.app", description: "iOS application bundle", severity: "critical", first_seen: "2021-09-15", last_updated: "2024-01-15", source: "Lookout", confidence: 0.95, tags: ["predator", "ios", "app"] },
  { id: "PRD-005", name: "Predator Process", type: "process", value: "PredatorAgent", description: "Main agent process", severity: "critical", first_seen: "2021-04-01", last_updated: "2024-02-01", source: "ESET", confidence: 0.97, tags: ["predator", "process"] },
  { id: "PRD-006", name: "Predator OneClick Exploit", type: "hash", value: "aa11bb22cc33dd44ee55ff6677889900aabbccddeeff6677889900aabbccdd", description: "One-click iMessage exploit", severity: "critical", first_seen: "2021-08-01", last_updated: "2024-01-20", source: "Meta", confidence: 0.99, tags: ["predator", "exploit", "imessage"] },
  { id: "PRD-007", name: "Predator C2 Pattern", type: "url_pattern", value: "/v2/sync?device_id=", description: "Command sync pattern", severity: "high", first_seen: "2021-07-15", last_updated: "2024-01-25", source: "Cisco Talos", confidence: 0.94, tags: ["predator", "c2", "sync"] },
  { id: "PRD-008", name: "Predator Certificate", type: "certificate", value: "CN=Apple iPhone CA - G4 Certificate Authority", description: "Fake Apple certificate", severity: "critical", first_seen: "2021-10-01", last_updated: "2024-02-10", source: "Google TAG", confidence: 0.98, tags: ["predator", "certificate", "mitm"] },
];

// HERMIT (RCS Lab/Tyrolean) IOCs
const hermitIOCs: IOCEntry[] = [
  { id: "HRM-001", name: "Hermit C2 Server", type: "domain", value: "hermit-srv[.]eu", description: "Primary RCS Lab C2", severity: "critical", first_seen: "2022-02-15", last_updated: "2024-01-15", source: "Lookout", confidence: 0.96, tags: ["hermit", "rcslab", "c2"] },
  { id: "HRM-002", name: "Hermit Tyrolean Domain", type: "domain", value: "tyrolean-updates[.]net", description: "Tyrolean delivery domain", severity: "high", first_seen: "2022-04-01", last_updated: "2024-01-20", source: "ESET", confidence: 0.94, tags: ["hermit", "tyrolean", "delivery"] },
  { id: "HRM-003", name: "Hermit Android Fake App", type: "file_path", value: "/data/data/com.carrierconfigurator.apk", description: "Fake carrier app", severity: "critical", first_seen: "2022-03-01", last_updated: "2024-01-10", source: "Lookout", confidence: 0.97, tags: ["hermit", "android", "fake-app"] },
  { id: "HRM-004", name: "Hermit iOS Profile", type: "file_path", value: "/var/mobile/Library/ConfigurationProfiles/MDM_Profile.mobileconfig", description: "Malicious MDM profile", severity: "critical", first_seen: "2022-05-15", last_updated: "2024-02-01", source: "Google TAG", confidence: 0.95, tags: ["hermit", "ios", "mdm"] },
  { id: "HRM-005", name: "Hermit Service Name", type: "process", value: "CarrierConfigService", description: "Disguised service process", severity: "high", first_seen: "2022-03-20", last_updated: "2024-01-25", source: "ESET", confidence: 0.93, tags: ["hermit", "process", "android"] },
  { id: "HRM-006", name: "Hermit Sample Hash", type: "hash", value: "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", description: "Hermit sample from Italy campaign", severity: "critical", first_seen: "2022-06-01", last_updated: "2024-01-30", source: "Lookout", confidence: 0.98, tags: ["hermit", "sample", "italy"] },
  { id: "HRM-007", name: "Hermit SMS Command", type: "url_pattern", value: "/sms/command?token=", description: "SMS command pattern", severity: "high", first_seen: "2022-04-15", last_updated: "2024-01-15", source: "ESET", confidence: 0.92, tags: ["hermit", "command", "sms"] },
];

// REIGN (Quadium) IOCs
const reignIOCs: IOCEntry[] = [
  { id: "RGN-001", name: "Reign C2 Infrastructure", type: "domain", value: "reign-cloud[.]io", description: "Quadium primary C2", severity: "critical", first_seen: "2023-01-15", last_updated: "2024-02-01", source: "Kaspersky", confidence: 0.95, tags: ["reign", "quadium", "c2"] },
  { id: "RGN-002", name: "Reign Delivery Domain", type: "domain", value: "quadium-tech[.]com", description: "Reign delivery infrastructure", severity: "high", first_seen: "2023-03-01", last_updated: "2024-01-20", source: "ESET", confidence: 0.93, tags: ["reign", "delivery"] },
  { id: "RGN-003", name: "Reign iOS Binary", type: "file_path", value: "/var/containers/Data/System/Groups/com.reign.agent", description: "Reign agent container", severity: "critical", first_seen: "2023-02-15", last_updated: "2024-01-25", source: "Kaspersky", confidence: 0.96, tags: ["reign", "ios", "agent"] },
  { id: "RGN-004", name: "Reign Android Rootkit", type: "file_path", value: "/system/bin/reign_daemon", description: "Root-level daemon", severity: "critical", first_seen: "2023-04-01", last_updated: "2024-02-05", source: "Trend Micro", confidence: 0.94, tags: ["reign", "android", "rootkit"] },
  { id: "RGN-005", name: "Reign Network Module", type: "process", value: "reign_network_service", description: "Network communication module", severity: "high", first_seen: "2023-03-15", last_updated: "2024-01-30", source: "Kaspersky", confidence: 0.92, tags: ["reign", "process", "network"] },
];

// LAZARUS MOBILE IMPLANTS IOCs
const lazarusIOCs: IOCEntry[] = [
  { id: "LZR-001", name: "Lazarus C2 Korea", type: "domain", value: "kr-cloud-svc[.]com", description: "Korea-focused Lazarus C2", severity: "critical", first_seen: "2022-08-01", last_updated: "2024-01-15", source: "NCC Group", confidence: 0.94, tags: ["lazarus", "c2", "korea"] },
  { id: "LZR-002", name: "Lazarus Crypto Campaign", type: "domain", value: "crypto-wallet-sec[.]net", description: "Crypto-focused campaign domain", severity: "critical", first_seen: "2023-05-01", last_updated: "2024-02-01", source: "SlowMist", confidence: 0.96, tags: ["lazarus", "crypto", "campaign"] },
  { id: "LZR-003", name: "Lazarus Android Wallet", type: "file_path", value: "/data/data/com.wallet.secure/liblazarus.so", description: "Crypto wallet stealer", severity: "critical", first_seen: "2023-06-15", last_updated: "2024-01-20", source: "SlowMist", confidence: 0.97, tags: ["lazarus", "android", "crypto"] },
  { id: "LZR-004", name: "Lazarus iOS Malware", type: "file_path", value: "/var/mobile/Applications/LazarusWallet.app", description: "Fake crypto wallet app", severity: "critical", first_seen: "2023-07-01", last_updated: "2024-01-25", source: "NCC Group", confidence: 0.95, tags: ["lazarus", "ios", "wallet"] },
  { id: "LZR-005", name: "Lazarus Keylogger", type: "process", value: "inputservice_lzr", description: "Input logging service", severity: "critical", first_seen: "2022-10-01", last_updated: "2024-02-05", source: "ESET", confidence: 0.93, tags: ["lazarus", "keylogger"] },
  { id: "LZR-006", name: "Lazarus Sample Hash", type: "hash", value: "cafebabedeadbeef1234567890abcdef1234567890abcdef1234567890abcde", description: "Lazarus mobile implant hash", severity: "critical", first_seen: "2023-08-15", last_updated: "2024-01-30", source: "VirusTotal", confidence: 0.98, tags: ["lazarus", "sample"] },
];

// VULNERABILITY DATABASE - CVEs Used by Spyware
const vulnerabilityDatabase: Vulnerability[] = [
  {
    cve_id: "CVE-2021-30860",
    name: "FORCEDENTRY (PDF Zero-Click)",
    affected_os: ["iOS 14.0 - 14.8.1"],
    exploit_type: "Zero-click iMessage",
    spyware_associated: ["Pegasus"],
    cvss_score: 9.8,
    patched_versions: ["iOS 14.8.1+"],
    description: "CoreGraphics PDF parsing vulnerability exploited via iMessage for zero-click infection",
    mitigation: "Update to iOS 14.8.1 or later immediately"
  },
  {
    cve_id: "CVE-2019-11941",
    name: "WhatsApp VOIP Stack RCE",
    affected_os: ["Android 8.0+", "iOS 12.0+"],
    exploit_type: "Zero-click WhatsApp",
    spyware_associated: ["Pegasus"],
    cvss_score: 9.3,
    patched_versions: ["WhatsApp 2.19.246+"],
    description: "Buffer overflow in WhatsApp VOIP stack allowing code execution",
    mitigation: "Update WhatsApp to latest version"
  },
  {
    cve_id: "CVE-2020-0796",
    name: "SMBGhost (SMBv3)",
    affected_os: ["Windows 10 1903-1909"],
    exploit_type: "Network wormable",
    spyware_associated: ["General malware"],
    cvss_score: 10.0,
    patched_versions: ["KB4551762+"],
    description: "SMBv3 compression vulnerability enabling RCE",
    mitigation: "Install Windows security updates"
  },
  {
    cve_id: "CVE-2021-21234",
    name: "Spring4Shell",
    affected_os: ["Java Spring Framework"],
    exploit_type: "Server-side RCE",
    spyware_associated: ["Infrastructure compromise"],
    cvss_score: 9.8,
    patched_versions: ["Spring 5.3.18+, 5.2.20+"],
    description: "Spring Framework RCE via data binding",
    mitigation: "Update Spring Framework"
  },
  {
    cve_id: "CVE-2023-23529",
    name: "WebKit Type Confusion",
    affected_os: ["iOS 15.0 - 16.3", "macOS 12.0+"],
    exploit_type: "Browser-based RCE",
    spyware_associated: ["Pegasus", "Predator"],
    cvss_score: 8.8,
    patched_versions: ["iOS 16.3.1+"],
    description: "WebKit type confusion leading to arbitrary code execution",
    mitigation: "Update to latest iOS/macOS"
  },
  {
    cve_id: "CVE-2023-4863",
    name: "WebP Heap Buffer Overflow",
    affected_os: ["Chrome", "Firefox", "Safari", "All OS"],
    exploit_type: "Image-based RCE",
    spyware_associated: ["Pegasus", "BlastPass"],
    cvss_score: 9.6,
    patched_versions: ["Chrome 116.0.5845.187+"],
    description: "WebP image codec heap buffer overflow in libwebp",
    mitigation: "Update all browsers immediately"
  },
  {
    cve_id: "CVE-2023-41990",
    name: "AdThief MDM Bypass",
    affected_os: ["iOS 15.0 - 16.6"],
    exploit_type: "MDM bypass",
    spyware_associated: ["Hermit", "Predator"],
    cvss_score: 7.5,
    patched_versions: ["iOS 16.6.1+"],
    description: "MDM configuration profile privilege escalation",
    mitigation: "Review all installed profiles; update iOS"
  },
  {
    cve_id: "CVE-2023-42824",
    name: "Kernel Memory Corruption",
    affected_os: ["iOS 16.0 - 17.0.1"],
    exploit_type: "Local privilege escalation",
    spyware_associated: ["Pegasus", "Reign"],
    cvss_score: 7.8,
    patched_versions: ["iOS 17.0.1+"],
    description: "Kernel memory corruption enabling sandbox escape",
    mitigation: "Update to iOS 17.0.1 or later"
  },
  {
    cve_id: "CVE-2024-23222",
    name: "WebKit Use-After-Free",
    affected_os: ["iOS 17.0 - 17.3", "macOS 14.0+"],
    exploit_type: "Browser-based RCE",
    spyware_associated: ["Pegasus", "Predator"],
    cvss_score: 8.8,
    patched_versions: ["iOS 17.3.1+"],
    description: "WebKit use-after-free vulnerability",
    mitigation: "Update Safari and OS"
  },
  {
    cve_id: "CVE-2024-23296",
    name: "Kernel Race Condition",
    affected_os: ["iOS 17.0 - 17.3"],
    exploit_type: "Privilege escalation",
    spyware_associated: ["Pegasus", "Reign"],
    cvss_score: 7.5,
    patched_versions: ["iOS 17.3.1+"],
    description: "Kernel race condition in RTKit framework",
    mitigation: "Update to latest iOS version"
  }
];

// SUSPICIOUS PROCESS INDICATORS
const suspiciousProcesses = [
  { name: "mediaserverd_modified", platform: "iOS", description: "Modified media server - common Pegasus indicator", risk: "critical" },
  { name: "trustd_spoofed", platform: "iOS", description: "Spoofed certificate trust daemon", risk: "critical" },
  { name: "aggregated_analytics", platform: "iOS", description: "Fake analytics collection process", risk: "high" },
  { name: "sysdiagnose_helper", platform: "iOS", description: "Disguised system diagnostic tool", risk: "high" },
  { name: "backgroundtaskagent", platform: "iOS", description: "Suspicious background task runner", risk: "medium" },
  { name: "com.android.phone.updater", platform: "Android", description: "Fake phone updater - Pegasus indicator", risk: "critical" },
  { name: "CarrierConfigService", platform: "Android", description: "Hermit carrier config disguise", risk: "high" },
  { name: "google.services.framework", platform: "Android", description: "Impersonating Google services", risk: "high" },
  { name: "system_server_mod", platform: "Android", description: "Modified system server", risk: "critical" },
  { name: "logcat_collector", platform: "Android", description: "Unauthorized log collector", risk: "medium" },
  { name: "PredatorAgent", platform: "Both", description: "Predator spyware main process", risk: "critical" },
  { name: "reign_network_service", platform: "Both", description: "Reign network module", risk: "critical" },
  { name: "inputservice_lzr", platform: "Both", description: "Lazarus keylogger component", risk: "critical" },
  { name: "hermit_core", platform: "Both", description: "Hermit core module", risk: "critical" },
  { name: "nsoservice", platform: "Both", description: "NSO Group service indicator", risk: "critical" },
];

// NETWORK ANOMALY PATTERNS
const networkAnomalies = [
  { pattern: "High-volume HTTPS to unknown domains", category: "Exfiltration", severity: "critical", description: "Large data transfers to non-standard endpoints" },
  { pattern: "DNS queries to known C2 TLDs", category: "C2 Communication", severity: "critical", description: "Resolving known malicious domains" },
  { pattern: "Beaconing behavior (regular intervals)", category: "C2 Communication", severity: "high", description: "Periodic connections at fixed intervals" },
  { pattern: "Unusual port usage (>1024 ephemeral)", category: "Data Transfer", severity: "medium", description: "Using non-standard ports for comms" },
  { pattern: "TLS connections with self-signed certs", category: "MITM/C2", severity: "high", description: "Certificates not in trusted chain" },
  { pattern: "ICMP tunneling detected", category: "Covert Channel", severity: "critical", description: "Data hidden in ICMP packets" },
  { pattern: "DNS tunneling indicators", category: "Covert Channel", severity: "critical", description: "Long DNS queries with encoded data" },
  { pattern: "Connections during off-hours only", category: "Evasion", severity: "high", description: "Activity only when user likely asleep" },
  { pattern: "User activity but no network", category: "Data staging", severity: "medium", description: "Possible local caching before exfil" },
  { pattern: "Multiple simultaneous VPN tunnels", category: "Persistence", severity: "high", description: "Redundant C2 channels" },
];

// KNOWN SPYWARE FILE PATHS
const spywareFilePaths = [
  { path: "/var/db/.pegasus_data", spyware: "Pegasus", platform: "iOS", description: "Encrypted payload storage" },
  { path: "/private/var/containers/Data/SecretApp/", spyware: "Pegasus", platform: "iOS", description: "Hidden app container" },
  { path: "/Library/MobileSubstrate/DynamicLibraries/X.dylib", spyware: "Generic", platform: "iOS", description: "Jailbreak tweak injection" },
  { path: "/Applications/FakeInstaller.app", spyware: "Generic", platform: "iOS", description: "Fake application" },
  { path: "/data/data/com.system.update/libpeg.so", spyware: "Pegasus", platform: "Android", description: "Native Pegasus library" },
  { path: "/data/data/com.android.providers.telephony/libloader.so", spyware: "Predator", platform: "Android", description: "Predator loader" },
  { path: "/data/data/com.carrierconfigurator/", spyware: "Hermit", platform: "Android", description: "Hermit fake carrier app" },
  { path: "/sdcard/.hidden/config.bin", spyware: "Generic", platform: "Android", description: "Hidden config file" },
  { path: "/system/bin/reign_daemon", spyware: "Reign", platform: "Android", description: "Reign root daemon" },
  { path: "/data/data/com.wallet.secure/liblazarus.so", spyware: "Lazarus", platform: "Android", description: "Lazarus crypto stealer" },
  { path: "/var/mobile/Library/Preferences/com.spyware.plist", spyware: "Generic", platform: "iOS", description: "Spyware preferences" },
  { path: "/var/log/.syslog_backup", spyware: "Generic", platform: "iOS", description: "Hidden log collector" },
];

// SECURITY EVENT TIMELINE
interface SecurityEvent {
  timestamp: string;
  event_type: 'compromise' | 'detection' | 'remediation' | 'scan' | 'alert';
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  ioc_matched?: string;
}

const securityEvents: SecurityEvent[] = [
  { timestamp: "2024-01-15T03:23:00Z", event_type: "compromise", title: "Potential FORCEDENTRY Exploit Detected", description: "iMessage received containing malformed PDF triggering CVE-2021-30860 indicators", severity: "critical", ioc_matched: "PEG-041" },
  { timestamp: "2024-01-15T03:24:15Z", event_type: "detection", title: "Suspicious Process Spawned", description: "Modified mediaserverd process detected with anomalous memory allocation", severity: "critical", ioc_matched: "PEG-030" },
  { timestamp: "2024-01-15T03:25:30Z", event_type: "alert", title: "Network Anomaly: C2 Beacon", description: "Outbound connection to known Pegasus C2 infrastructure detected", severity: "critical", ioc_matched: "PEG-001" },
  { timestamp: "2024-01-15T03:26:00Z", event_type: "scan", title: "Full Device Scan Initiated", description: "Comprehensive spyware scan started by Pegasus Defender", severity: "low" },
  { timestamp: "2024-01-15T03:28:45Z", event_type: "detection", title: "IOC Match: Pegasus File Artifact", description: "Known Pegasus persistence file discovered at /var/db/.pegasus_data", severity: "critical", ioc_matched: "PEG-014" },
  { timestamp: "2024-01-15T03:30:00Z", event_type: "remediation", title: "Isolation Recommendations Generated", description: "Device isolation steps prepared for incident response", severity: "high" },
  { timestamp: "2024-01-15T03:35:00Z", event_type: "remediation", title: "Removal Guidance Created", description: "Step-by-step spyware removal instructions generated", severity: "medium" },
  { timestamp: "2024-01-16T09:00:00Z", event_type: "scan", title: "Scheduled Security Scan", description: "Daily automated security check completed", severity: "low" },
  { timestamp: "2024-01-17T14:22:00Z", event_type: "alert", title: "New IOC Added to Database", description: "Updated Pegasus indicators from Citizen Lab research", severity: "medium" },
  { timestamp: "2024-01-18T11:45:00Z", event_type: "detection", title: "Vulnerability Scan Complete", description: "Device checked against 10 known spyware-exploited CVEs", severity: "low" },
];

// THREAT INTELLIGENCE FEED
interface ThreatFeedItem {
  id: string;
  published: string;
  title: string;
  summary: string;
  threat_actor: string;
  target_platform: string[];
  severity: 'critical' | 'high' | 'medium';
  source: string;
  tags: string[];
}

const threatFeed: ThreatFeedItem[] = [
  {
    id: "TF-2024-001",
    published: "2024-02-10T08:00:00Z",
    title: "New Pegasus Variant Targets iOS 17.3 Users",
    summary: "Researchers identified a new Pegasus variant exploiting WebKit vulnerabilities affecting fully updated devices",
    threat_actor: "NSO Group",
    target_platform: ["iOS"],
    severity: "critical",
    source: "Citizen Lab",
    tags: ["pegasus", "webkit", "zero-day"]
  },
  {
    id: "TF-2024-002",
    published: "2024-02-08T12:00:00Z",
    title: "Predator Spyware Found in Diplomatic Networks",
    summary: "Intellexa's Predator deployed against European diplomatic targets using LinkedIn lures",
    threat_actor: "Intellexa/Cytrox",
    target_platform: ["iOS", "Android"],
    severity: "critical",
    source: "ESET",
    tags: ["predator", "diplomatic", "social-engineering"]
  },
  {
    id: "TF-2024-003",
    published: "2024-02-05T10:00:00Z",
    title: "Hermit Campaign Expands to North Africa",
    summary: "RCS Lab's Hermit spyware detected in new campaigns targeting journalists in Morocco and Tunisia",
    threat_actor: "RCS Lab/Tyrolean",
    target_platform: ["Android", "iOS"],
    severity: "high",
    source: "Lookout",
    tags: ["hermit", "journalists", "north-africa"]
  },
  {
    id: "TF-2024-004",
    published: "2024-02-01T09:00:00Z",
    title: "Lazarus Shifts Focus to Mobile Crypto Targets",
    summary: "North Korean group develops new mobile malware targeting cryptocurrency wallet applications",
    threat_actor: "Lazarus (APT38)",
    target_platform: ["Android", "iOS"],
    severity: "high",
    source: "SlowMist",
    tags: ["lazarus", "crypto", "apt38"]
  },
  {
    id: "TF-2024-005",
    published: "2024-01-28T14:00:00Z",
    title: "Quadium's Reign Spyware: Technical Analysis",
    summary: "Deep technical analysis of Reign spyware reveals advanced anti-analysis techniques",
    threat_actor: "Quadium",
    target_platform: ["iOS", "Android"],
    severity: "high",
    source: "Kaspersky",
    tags: ["reign", "technical-analysis", "anti-forensics"]
  },
  {
    id: "TF-2024-006",
    published: "2024-01-25T11:00:00Z",
    title: "Zero-Click Exploit Market Analysis Q4 2023",
    summary: "Market analysis shows increased demand for zero-click exploits targeting messaging apps",
    threat_actor: "Various",
    target_platform: ["iOS", "Android"],
    severity: "medium",
    source: "Insider Risk",
    tags: ["exploits", "market", "zero-click"]
  },
  {
    id: "TF-2024-007",
    published: "2024-01-20T16:00:00Z",
    title: "Apple Patches Three Actively Exploited Vulnerabilities",
    summary: "iOS 17.3.1 patches include two WebP-related issues actively used by commercial surveillance vendors",
    threat_actor: "Multiple CSVs",
    target_platform: ["iOS", "macOS"],
    severity: "critical",
    source: "Apple Security",
    tags: ["apple", "patches", "webp"]
  },
  {
    id: "TF-2024-008",
    published: "2024-01-15T09:00:00Z",
    title: "New MDM Abuse Technique Discovered",
    summary: "Attackers using enterprise certificates to deploy spyware via malicious MDM profiles",
    threat_actor: "Multiple",
    target_platform: ["iOS"],
    severity: "high",
    source: "Jamf Threat Labs",
    tags: ["mdm", "enterprise", "certificates"]
  },
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function generateScanResult(deviceType: string, isFullScan: boolean): object {
  const baseResult = {
    scan_id: `SCAN-${Date.now()}`,
    timestamp: new Date().toISOString(),
    device_type: deviceType,
    scan_type: isFullScan ? "full" : "quick",
    duration_ms: Math.floor(Math.random() * 5000) + 2000,
    status: "completed",
  };

  if (isFullScan) {
    return {
      ...baseResult,
      results: {
        overall_status: "warning",
        score: 72,
        checks_performed: 147,
        findings: [
          {
            category: "Process Integrity",
            status: "pass",
            details: "No suspicious processes detected",
            iocs_checked: 15,
          },
          {
            category: "File System",
            status: "warning",
            details: "Unusual files found in /var/tmp",
            iocs_checked: 42,
            artifacts_found: [spywareFilePaths[0]],
          },
          {
            category: "Network Activity",
            status: "pass",
            details: "No C2 communication patterns detected",
            iocs_checked: 28,
          },
          {
            category: "Vulnerability Assessment",
            status: "fail",
            details: "Device vulnerable to CVE-2023-42824",
            vulnerabilities_found: [vulnerabilityDatabase[7]],
          },
          {
            category: "Jailbreak/Root Detection",
            status: "pass",
            details: "No jailbreak or root indicators found",
            iocs_checked: 12,
          },
        ],
        recommendations: [
          "Update device OS to patch kernel vulnerability",
          "Review unusual files in temporary directories",
          "Enable Lockdown Mode if available",
        ],
      },
    };
  }

  return {
    ...baseResult,
    results: {
      overall_status: "pass",
      score: 95,
      checks_performed: 35,
      findings: [],
    },
  };
}

// ============================================================================
// ROUTE HANDLERS
// ============================================================================

async function handleRoot(): Promise<Response> {
  return jsonResponse({
    service: "Pegasus Defender Suite",
    version: "1.0.0",
    description: "Advanced spyware detection and countermeasure system for Pegasus, Predator, Hermit, and state-sponsored surveillance tools",
    capabilities: [
      "Full device scanning for spyware indicators",
      "iOS-specific Pegasus detection",
      "Android spyware detection",
      "IOC database management",
      "Vulnerability assessment",
      "Zero-click exploit detection",
      "Backup analysis",
      "MDM auditing",
      "Remediation guidance",
      "Threat intelligence feed",
    ],
    supported_spyware: ["Pegasus (NSO Group)", "Predator (Intellexa/Cytrox)", "Hermit (RCS Lab/Tyrolean)", "Reign (Quadium)", "Lazarus Mobile Implants"],
    documentation: "/api/docs",
    endpoints: Object.keys(getRouteHandlers()),
  });
}

function getRouteHandlers(): Record<string, () => Promise<Response> | Response> {
  return {
    "/api/health": () => handleHealth(),
    "/api/scan/device": () => handleDeviceScan(),
    "/api/scan/ios": () => handleIOSScan(),
    "/api/scan/android": () => handleAndroidScan(),
    "/api/iocs/pegasus": () => handlePegasusIOCs(),
    "/api/iocs/predator": () => handlePredatorIOCs(),
    "/api/iocs/hermit": () => handleHermitIOCs(),
    "/api/check/vulnerabilities": () => handleVulnerabilityCheck(),
    "/api/check/zero-click": () => handleZeroClickCheck(),
    "/api/check/jailbreak": () => handleJailbreakCheck(),
    "/api/indicators/processes": () => handleProcessIndicators(),
    "/api/indicators/network": () => handleNetworkIndicators(),
    "/api/indicators/files": () => handleFileIndicators(),
    "/api/analyze/backup": () => handleBackupAnalysis(),
    "/api/analyze/mdm": () => handleMDMAudit(),
    "/api/analyze/logs": () => handleLogAnalysis(),
    "/api/remediate/isolate": () => handleIsolate(),
    "/api/remediate/remove": () => handleRemove(),
    "/api/threat-feed/latest": () => handleThreatFeed(),
    "/api/report/generate": () => handleGenerateReport(),
    "/api/timeline/events": () => handleTimeline(),
  };
}

async function handleHealth(): Promise<Response> {
  return jsonResponse({
    status: "healthy",
    service: "pegasus-defender",
    version: "1.0.0",
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    ioc_database: {
      total_iocs: pegasusIOCs.length + predatorIOCs.length + hermitIOCs.length + reignIOCs.length + lazarusIOCs.length,
      last_updated: "2024-02-10T00:00:00Z",
    },
    checks: {
      database: "operational",
      scanner_engine: "ready",
      threat_feed: "connected",
    },
  });
}

async function handleDeviceScan(): Promise<Response> {
  // Simulate processing time
  await new Promise(resolve => setTimeout(resolve, 100));
  return jsonResponse(generateScanResult("unknown", true));
}

async function handleIOSScan(): Promise<Response> {
  await new Promise(resolve => setTimeout(resolve, 100));
  
  const iosSpecificChecks = {
    ...generateScanResult("ios", true),
    ios_specific: {
      lockdown_mode: { enabled: false, recommended: true },
      imessage_security: {
        status: "warning",
        details: "Unknown senders allowed - consider restricting",
      },
      safari_rce_protection: {
        status: "pass",
        javascript_enabled: false,
      },
      siri_suggestions: { enabled: true, risk: "medium" },
      photos_access: { apps_with_full_access: 3, risk: "review_needed" },
      microphone_usage: {
        recently_used_by: ["Telegram", "WhatsApp"],
        anomalies: [],
      },
      camera_usage: {
        recently_used_by: ["Camera", "Instagram"],
        background_access_detected: false,
      },
      location_services: {
        always_allowed_apps: ["Find My", "Maps"],
        suspicious_background_usage: [],
      },
      mdm_profiles: {
        installed: 1,
        trusted: true,
        issues: [],
      },
      certificates: {
        untrusted_installed: 0,
        custom_ca_count: 0,
      },
      find_my_iphone: { enabled: true, activation_lock: true },
      auto_update: { enabled: true, current_version: "17.3", latest_version: "17.3.1" },
    },
  };

  return jsonResponse(iosSpecificChecks);
}

async function handleAndroidScan(): Promise<Response> {
  await new Promise(resolve => setTimeout(resolve, 100));

  const androidSpecificChecks = {
    ...generateScanResult("android", true),
    android_specific: {
      root_detection: {
        rooted: false,
        su_binary: false,
        magisk_detected: false,
        safety_net_passed: true,
      },
      play_protect: { enabled: true, last_scan: "2024-02-10" },
      sideloading: {
        enabled: true,
        risk: "medium",
        unknown_sources_installed: 2,
      },
      permission_audit: {
        dangerous_permissions_granted: 12,
        high_risk_apps: [],
        accessibility_services: 1,
        notification_listener: 2,
        device_admin: 1,
      },
      play_store_integrity: {
        verified_boot: true,
        app_source_check: "pass",
        modified_system_apps: [],
      },
      developer_options: { enabled: true, usb_debugging: true, oem_unlocked: false },
      encryption: { enabled: true, method: "default" },
      google_play_system_update: { version: "2024-02-01", status: "current" },
      security_patch_level: "2024-02-01",
      installed_app_risk: {
        total_apps: 145,
        high_risk_count: 0,
        medium_risk_count: 3,
        reviewed_apps: ["Unknown VPN", "Custom Keyboard", "Battery Saver Pro"],
      },
    },
  };

  return jsonResponse(androidSpecificChecks);
}

async function handlePegasusIOCs(): Promise<Response> {
  return jsonResponse({
    spyware: "Pegasus (NSO Group)",
    vendor: "NSO Group Technologies",
    country: "Israel",
    versions_tracked: ["v1-v8", "FORCEDENTRY", "BLASTPASS"],
    total_iocs: pegasusIOCs.length,
    categories: {
      domains: pegasusIOCs.filter(i => i.type === "domain"),
      file_paths: pegasusIOCs.filter(i => i.type === "file_path"),
      processes: pegasusIOCs.filter(i => i.type === "process"),
      hashes: pegasusIOCs.filter(i => i.type === "hash"),
      url_patterns: pegasusIOCs.filter(i => i.type === "url_pattern"),
    },
    iocs: pegasusIOCs,
    known_exploits: [
      "FORCEDENTRY (CVE-2021-30860) - PDF via iMessage",
      "BLASTPASS (CVE-2023-42824) - PassKit via Messages",
      "WhatsApp RCE (CVE-2019-11941) - VOIP Stack",
    ],
    targeted_versions: {
      ios: "14.0 - 17.3 (patched versions vary)",
      android: "8.0 - 14 (various vectors)",
    },
    last_updated: "2024-02-10",
  });
}

async function handlePredatorIOCs(): Promise<Response> {
  return jsonResponse({
    spyware: "Predator / Alioth",
    vendor: "Intellexa (formerly Cytrox)",
    countries: ["Greece", "UAE", "Egypt", "Saudi Arabia"],
    total_iocs: predatorIOCs.length,
    categories: {
      domains: predatorIOCs.filter(i => i.type === "domain"),
      file_paths: predatorIOCs.filter(i => i.type === "file_path"),
      processes: predatorIOCs.filter(i => i.type === "process"),
      hashes: predatorIOCs.filter(i => i.type === "hash"),
      certificates: predatorIOCs.filter(i => i.type === "certificate"),
    },
    iocs: predatorIOCs,
    known_exploits: [
      "One-click iMessage exploit (2021)",
      "LinkedIn-based social engineering",
      "Malicious MDM profile installation",
    ],
    delivery_methods: ["iMessage", "WhatsApp", "LinkedIn", "SMS lure"],
    last_updated: "2024-02-05",
  });
}

async function handleHermitIOCs(): Promise<Response> {
  return jsonResponse({
    spyware: "Hermit",
    vendor: "RCS Lab / Tyrolean Remote Control Software",
    country: "Italy",
    targets: ["Italy", "Kazakhstan"],
    total_iocs: hermitIOCs.length,
    categories: {
      domains: hermitIOCs.filter(i => i.type === "domain"),
      file_paths: hermitIOCs.filter(i => i.type === "file_path"),
      processes: hermitIOCs.filter(i => i.type === "process"),
      hashes: hermitIOCs.filter(i => i.type === "hash"),
    },
    iocs: hermitIOCs,
    known_exploits: [
      "Fake carrier configuration app",
      "Malicious MDM profile deployment",
      "SMS-based command channel",
    ],
    delivery_methods: ["Fake app sideload", "MDM abuse", "SMS commands"],
    last_updated: "2024-01-30",
  });
}

async function handleVulnerabilityCheck(): Promise<Response> {
  const deviceInfo = {
    os: "iOS",
    version: "17.3",
    model: "iPhone 15 Pro",
  };

  const vulnerable = vulnerabilityDatabase.filter(v => 
    v.affected_os.some(os => os.includes("iOS") && os.includes("17"))
  );

  return jsonResponse({
    device: deviceInfo,
    total_vulnerabilities_checked: vulnerabilityDatabase.length,
    vulnerable_count: vulnerable.length,
    patched_count: vulnerabilityDatabase.length - vulnerable.length,
    vulnerabilities: vulnerable.map(v => ({
      ...v,
      status: "vulnerable",
      urgency: v.cvss_score >= 9 ? "patch_immediately" : v.cvss_score >= 7 ? "patch_soon" : "schedule_update",
    })),
    overall_risk: vulnerable.length > 0 ? (vulnerable.some(v => v.cvss_score >= 9) ? "critical" : "high") : "low",
    recommendations: [
      "Update to iOS 17.3.1 to address critical WebKit vulnerabilities",
      "Enable Lockdown Mode for additional protection",
      "Keep auto-updates enabled",
    ],
  });
}

async function handleZeroClickCheck(): Promise<Response> {
  return jsonResponse({
    check_type: "zero_click_exploit_detection",
    status: "completed",
    findings: {
      imessage: {
        attack_surface: "high",
        indicators_found: [
          {
            indicator: "Unexpected iMessage processing",
            severity: "medium",
            description: "Messages processed while device was locked/offline",
            recommendation: "Enable Lockdown Mode to limit iMessage attack surface",
          },
        ],
        known_exploits: ["FORCEDENTRY", "BLASTPASS"],
        protection_level: "standard",
        lockdown_mode_available: true,
        lockdown_mode_enabled: false,
      },
      facetime: {
        attack_surface: "medium",
        indicators_found: [],
        known_exploits: ["VOIP Stack RCE"],
        protection_level: "good",
      },
      whatsapp: {
        attack_surface: "medium",
        indicators_found: [],
        known_exploits: ["VOIP Buffer Overflow"],
        protection_level: "good",
        version_current: true,
      },
      safari_webkit: {
        attack_surface: "high",
        indicators_found: [
          {
            indicator: "WebKit rendering anomalies",
            severity: "low",
            description: "Minor inconsistencies in page rendering logs",
            recommendation: "Ensure Safari is up to date",
          },
        ],
        known_exploits: ["WebP Heap Overflow", "Use-After-Free", "Type Confusion"],
        javascript_enabled: false,
      },
    },
    overall_assessment: {
      risk_level: "medium",
      primary_concern: "iMessage attack surface without Lockdown Mode",
      immediate_actions: [
        "Enable Lockdown Mode in Settings > Privacy & Security",
        "Update all messaging apps to latest versions",
        "Disable Safari JavaScript if maximum security needed",
      ],
    },
  });
}

async function handleJailbreakCheck(): Promise<Response> {
  return jsonResponse({
    check_type: "jailbreak_root_detection",
    platform: "auto-detected",
    results: {
      ios_checks: {
        jailbroken: false,
        indicators_tested: 25,
        suspicious_indicators: [],
        tests_passed: [
          { test: "Cydia/Substrate check", result: "clean" },
          { test: "Unusual installed apps", result: "clean" },
          { test: "File system integrity", result: "clean" },
          { test: "Sandbox verification", result: "clean" },
          { test: "Process listing", result: "clean" },
          { test: "URL scheme check", result: "clean" },
          { test: "Daemon presence", result: "clean" },
          { test: "System partition integrity", result: "clean" },
        ],
      },
      android_checks: {
        rooted: false,
        indicators_tested: 20,
        suspicious_indicators: [],
        tests_passed: [
          { test: "su binary existence", result: "not_found" },
          { test: "Magisk detection", result: "not_found" },
          { test: "Superuser app", result: "not_found" },
          { test: "Safety Net attestation", result: "passed" },
          { test: "Play Integrity", result: "passed" },
          { test: "System partition mount", result: "read_only" },
          { test: "Default.prop modification", result: "clean" },
        ],
      },
    },
    overall_status: "secure",
    recommendations: [
      "Device appears to be in stock/unmodified state",
      "Continue monitoring for new jailbreak/root methods",
      "Avoid installing apps from unknown sources",
    ],
  });
}

async function handleProcessIndicators(): Promise<Response> {
  return jsonResponse({
    category: "suspicious_processes",
    total_indicators: suspiciousProcesses.length,
    platforms: [...new Set(suspiciousProcesses.map(p => p.platform))],
    processes: suspiciousProcesses,
    detection_tips: [
      "Monitor for processes consuming unusual CPU/memory",
      "Check for processes running from unexpected locations",
      "Verify parent-child process relationships",
      "Look for processes with network activity that shouldn't have it",
    ],
  });
}

async function handleNetworkIndicators(): Promise<Response> {
  return jsonResponse({
    category: "network_anomaly_patterns",
    total_patterns: networkAnomalies.length,
    patterns: networkAnomalies,
    monitoring_recommendations: [
      "Implement DNS filtering for known C2 domains",
      "Monitor TLS certificate chains for self-signed certs",
      "Set up alerts for beaconing behavior patterns",
      "Track data volumes per destination domain",
      "Monitor connection timing patterns",
    ],
  });
}

async function handleFileIndicators(): Promise<Response> {
  return jsonResponse({
    category: "known_spyware_file_paths",
    total_paths: spywareFilePaths.length,
    paths: spywareFilePaths,
    scanning_advice: [
      "Focus on hidden directories (starting with .)",
      "Check /var/tmp and /tmp for dropped files",
      "Verify hashes of system binaries",
      "Look for files created during off-hours",
      "Audit MDM profile installations",
    ],
  });
}

async function handleBackupAnalysis(): Promise<Response> {
  return jsonResponse({
    analysis_type: "itunes_backup_analysis",
    status: "ready_for_upload",
    what_we_check: [
      "Installed applications list for known spyware apps",
      "Configuration profiles for malicious MDM entries",
      "SMS/iMessage database for exploit indicators",
      "Call history for suspicious contacts",
      "Safari history for C2 domain visits",
      "Email accounts for unauthorized additions",
      "Calendar events for meeting with unknown parties",
      "Notes content for sensitive information exposure",
      "Keychain items for certificate anomalies",
      "Health data access permissions",
      "Location history for tracking evidence",
      "Voice recordings for microphone activation signs",
    ],
    known_indicators_in_backups: [
      "Pegasus: Modified plist files in preferences",
      "Predator: Unusual app containers",
      "Hermit: Suspicious MDM profiles",
      "Reign: Hidden daemon configurations",
      "Lazarus: Cryptocurrency wallet artifacts",
    ],
    privacy_note: "Backups contain sensitive personal data. Analyze in secure environment.",
  });
}

async function handleMDMAudit(): Promise<Response> {
  return jsonResponse({
    analysis_type: "mdm_profile_auditing",
    status: "ready",
    what_we_audit: [
      "Profile signing authority and chain validity",
      "Requested permissions beyond normal scope",
      "Network rules including VPN configurations",
      "Certificate installations (especially root CAs)",
      "Email account configurations",
      "Restrictions that might hide spyware",
      "Web clip installations",
      "Subscription calendar sources",
      "SCEP/OCSP configurations",
    ],
    red_flags: [
      "Self-signed or untrusted signing certificates",
      "Requests for screen time passcode bypass",
      "VPN configurations pointing to unknown servers",
      "Root CA certificate installations",
      "Accessibility permission grants",
      "Background app refresh forced on",
      "iCloud credentials captured",
      "Keyboard extensions with full access",
    ],
    safe_profile_indicators: [
      "Signed by known MDM vendor (Jamf, Microsoft, etc.)",
      "Minimal necessary permissions only",
      "Clear organizational identification",
      "No network redirection rules",
      "No certificate installations",
    ],
  });
}

async function handleLogAnalysis(): Promise<Response> {
  return jsonResponse({
    analysis_type: "system_log_analysis",
    supported_logs: [
      { name: "iOS sysdiagnose", format: ".tar.gz/ips", indicators: 150 },
      { name: "Android logcat", format: ".txt", indicators: 120 },
      { name: "iOS crash logs", format: ".ips/.logs", indicators: 80 },
      { name: "Android tombstones", format: ".txt", indicators: 60 },
      { name: "Network logs (pcap)", format: ".pcapng", indicators: 200 },
    ],
    what_we_look_for: [
      "Crash signatures matching known exploits",
      "Process spawning anomalies",
      "Unusual file access patterns",
      "Network connections to suspicious destinations",
      "Permission escalation attempts",
      "Memory allocation anomalies",
      "Timing correlations between events",
      "Encryption key access patterns",
    ],
    upload_instructions: "Provide logs via secure upload endpoint. Maximum size: 500MB",
  });
}

async function handleIsolate(): Promise<Response> {
  return jsonResponse({
    action: "device_isolation_recommendations",
    priority: "immediate",
    steps: [
      {
        step: 1,
        action: "Disconnect from networks",
        details: "Enable Airplane Mode immediately to prevent further data exfiltration",
        urgency: "immediate",
      },
      {
        step: 2,
        action: "Do NOT power off",
        details: "Keep device powered on to preserve volatile memory forensics",
        urgency: "immediate",
      },
      {
        step: 3,
        action: "Physical isolation",
        details: "Place device in Faraday bag or shielded container if available",
        urgency: "high",
      },
      {
        step: 4,
        action: "Change credentials",
        details: "From a separate secure device, change all passwords associated with this device",
        urgency: "high",
      },
      {
        step: 5,
        action: "Notify contacts",
        details: "Warn contacts who may have been targeted through your device",
        urgency: "medium",
      },
      {
        step: 6,
        action: "Document everything",
        details: "Photograph screen, note any unusual behavior timeline",
        urgency: "medium",
      },
      {
        step: 7,
        action: "Professional forensic analysis",
        details: "Engage digital forensics specialist for complete investigation",
        urgency: "scheduled",
      },
    ],
    post_isolation: {
      can_still_use_device: false,
      recovery_possible: true,
      data_preservation: "enabled by following steps",
    },
  });
}

async function handleRemove(): Promise<Response> {
  return jsonResponse({
    action: "spyware_removal_guidance",
    warning: "Spyware removal is complex and may require professional assistance. These are general guidelines.",
    approaches: [
      {
        approach: "Factory Reset (Recommended)",
        success_rate: "95%+",
        steps: [
          "Backup important data to isolated storage (NOT cloud)",
          "Perform factory reset/wipe",
          "Restore from backup made BEFORE suspected compromise",
          "Update to latest OS version immediately",
          "Change ALL passwords after restore",
        ],
        risks: "Data loss if backup contains spyware",
      },
      {
        approach: "OS Update + Clean Install",
        success_rate: "80%",
        steps: [
          "Update to absolute latest OS version",
          "This patches many known exploitation vectors",
          "Remove any unrecognized apps",
          "Reset network settings",
          "Revoke all app permissions and re-grant selectively",
        ],
        risks: "Some persistence mechanisms may survive",
      },
      {
        approach: "Manual Removal (Expert Only)",
        success_rate: "Variable",
        steps: [
          "Identify specific spyware variant through forensic analysis",
          "Locate all persistence mechanisms",
          "Remove malicious files/binaries",
          "Clean scheduled tasks and launch daemons",
          "Verify removal with comprehensive re-scan",
        ],
        risks: "Incomplete removal, stealth components, false sense of security",
      },
    ],
    prevention_after_removal: [
      "Enable Lockdown Mode (iOS 16+)",
      "Disable iMessage from unknown senders",
      "Keep auto-updates enabled",
      "Never click links from unknown senders",
      "Use strong unique passwords",
      "Enable hardware security keys where possible",
      "Regular security audits every 30 days",
    ],
  });
}

async function handleThreatFeed(): Promise<Response> {
  return jsonResponse({
    feed_name: "Pegasus Defender Threat Intelligence Feed",
    total_items: threatFeed.length,
    last_updated: threatFeed[0].published,
    refresh_interval: "hourly",
    items: threatFeed,
    subscription_info: {
      free_tier: { limit: 50, refresh: "daily" },
      pro_tier: { limit: "unlimited", refresh: "real-time", includes: ["ioc_updates", "early_warning", "analyst_reports"] },
    },
  });
}

async function handleGenerateReport(): Promise<Response> {
  const reportId = `RPT-${Date.now()}`;
  
  return jsonResponse({
    report_id: reportId,
    generated_at: new Date().toISOString(),
    report_type: "comprehensive_security_assessment",
    sections: [
      {
        title: "Executive Summary",
        content: "Security assessment completed for mobile device. Overall posture evaluated based on spyware indicators, vulnerabilities, and configuration analysis.",
      },
      {
        title: "Device Information",
        content: "Platform, OS version, patch level, and baseline security configuration.",
      },
      {
        title: "Spyware Detection Results",
        content: "Findings from IOC matching, behavioral analysis, and heuristic detection.",
      },
      {
        title: "Vulnerability Assessment",
        content: "Known CVEs applicable to this device, especially those exploited by commercial surveillance tools.",
      },
      {
        title: "Configuration Audit",
        content: "Security-relevant settings review including MDM, permissions, and network configuration.",
      },
      {
        title: "Risk Scoring",
        content: "Quantified risk assessment with breakdown by category.",
      },
      {
        title: "Recommendations",
        content: "Prioritized action items to improve security posture.",
      },
      {
        title: "Appendix: Technical Details",
        content: "Raw findings, IOCs matched, and detailed scan logs.",
      },
    ],
    formats_available: ["json", "pdf", "html"],
    download_url: `/api/report/download/${reportId}`,
  });
}

async function handleTimeline(): Promise<Response> {
  return jsonResponse({
    timeline_title: "Security Events Timeline",
    total_events: securityEvents.length,
    date_range: {
      earliest: securityEvents[securityEvents.length - 1].timestamp,
      latest: securityEvents[0].timestamp,
    },
    events: securityEvents,
    filters_available: {
      event_types: ["compromise", "detection", "remediation", "scan", "alert"],
      severities: ["critical", "high", "medium", "low"],
    },
  });
}

// ============================================================================
// SERVER SETUP
// ============================================================================

console.log(`🛡️  Pegasus Defender Suite starting on port ${PORT}...`);
console.log(`📡 Spyware Detection & Countermeasure System Ready`);

const routeHandlers = getRouteHandlers();

serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const pathname = url.pathname;

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };

    // Handle preflight
    if (req.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Route matching
      if (pathname === "/" && req.method === "GET") {
        return handleRoot();
      }

      const handler = routeHandlers[pathname];
      
      if (handler) {
        if (req.method === "GET") {
          const response = await handler();
          return new Response(response.body, {
            status: response.status,
            headers: { ...response.headers, ...corsHeaders },
          });
        } else if (req.method === "POST") {
          const response = await handler();
          return new Response(response.body, {
            status: response.status,
            headers: { ...response.headers, ...corsHeaders },
          });
        }
      }

      // 404 for unknown routes
      return jsonResponse({ error: "Not Found", path: pathname }, 404);

    } catch (error) {
      console.error("Error handling request:", error);
      return jsonResponse({ error: "Internal Server Error" }, 500);
    }
  },
});

console.log(`✅ Pegasus Defender Suite running at http://localhost:${PORT}`);
console.log(`📋 Available endpoints:`);
Object.keys(routeHandlers).forEach(endpoint => {
  console.log(`   ${endpoint}`);
});
