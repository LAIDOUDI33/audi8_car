/**
 * Tool Registry - Shared configuration for all 60+ security tools
 * This is the SINGLE SOURCE OF TRUTH for tool definitions
 * Ports verified against actual microservice configurations
 */

export interface ToolConfig {
  port: number;
  category: string;
  description: string;
}

export const TOOL_REGISTRY: Record<string, ToolConfig> = {
  // Core Services (Ports 3008-3012)
  'port-scanner': { port: 3008, category: 'Core', description: 'TCP/UDP port scanning with banner grabbing' },
  'service-fingerprinter': { port: 3009, category: 'Core', description: 'Service detection and OS fingerprinting' },
  'web-scanner': { port: 3010, category: 'Core', description: 'Web vulnerability scanning (OWASP Top 10)' },
  'exploit-verifier': { port: 3011, category: 'Core', description: 'False positive elimination & verification' },
  'attack-mapper': { port: 3012, category: 'Core', description: 'Attack path mapping & MITRE ATT&CK' },
  'tls-analyzer': { port: 3013, category: 'Core', description: 'SSL/TLS certificate & cipher analysis' },

  // Reconnaissance Suite (Ports 3020-3023, 3062)
  'dns-enumerator': { port: 3020, category: 'Reconnaissance', description: 'DNS enumeration & zone transfer' },
  'subdomain-scanner': { port: 3021, category: 'Reconnaissance', description: 'Subdomain discovery & enumeration' },
  'tech-detector': { port: 3022, category: 'Reconnaissance', description: 'Technology stack fingerprinting' },
  'waf-detector': { port: 3023, category: 'Reconnaissance', description: 'WAF/IDS/IPS detection (50+ signatures)' },
  'host-discovery': { port: 3062, category: 'Reconnaissance', description: 'Network host discovery & ping sweep' },

  // Discovery Tools (Ports 3030-3031)
  'directory-buster': { port: 3030, category: 'Discovery', description: 'Directory/file brute forcing' },
  'fuzzer': { port: 3031, category: 'Discovery', description: 'Intelligent fuzzing engine' },

  // Vulnerability Scanners (Ports 3040-3049)
  'sqli-scanner': { port: 3040, category: 'Vulnerability Scanner', description: 'SQL Injection (500+ payloads)' },
  'xss-scanner': { port: 3041, category: 'Vulnerability Scanner', description: 'Cross-Site Scripting (1000+ payloads)' },
  'ssrf-scanner': { port: 3042, category: 'Vulnerability Scanner', description: 'Server-Side Request Forgery' },
  'cmdi-scanner': { port: 3043, category: 'Vulnerability Scanner', description: 'Command Injection detection' },
  'xxe-scanner': { port: 3044, category: 'Vulnerability Scanner', description: 'XML External Entity injection' },
  'path-traversal-scanner': { port: 3045, category: 'Vulnerability Scanner', description: 'Path Traversal/LFI/RFI' },
  'csrf-scanner': { port: 3046, category: 'Vulnerability Scanner', description: 'CSRF token analysis' },
  'headers-scanner': { port: 3047, category: 'Vulnerability Scanner', description: 'Security headers auditor' },
  'auth-scanner': { port: 3048, category: 'Vulnerability Scanner', description: 'Authentication security tester' },
  'disclosure-scanner': { port: 3049, category: 'Vulnerability Scanner', description: 'Information disclosure scanner' },

  // Attack & Exploitation Tools (Ports 3050-3054)
  'brute-forcer': { port: 3050, category: 'Attack', description: 'Credential brute force attacks' },
  'hash-cracker': { port: 3051, category: 'Attack', description: 'Hash cracking (MD5,SHA,BCrypt etc)' },
  'post-exploit': { port: 3052, category: 'Attack', description: 'Post-exploitation & privilege escalation' },
  'api-scanner': { port: 3053, category: 'Attack', description: 'REST/GraphQL API security' },
  'container-scanner': { port: 3054, category: 'Attack', description: 'Container/Docker security scanning' },

  // Cloud & Compliance (Ports 3060-3061)
  'cloud-scanner': { port: 3060, category: 'Cloud', description: 'Cloud security posture (AWS,Azure,GCP)' },
  'compliance-checker': { port: 3061, category: 'Compliance', description: 'CIS,NIST,PCI-DSS,HIPAA compliance' },

  // P0 Critical Tools (Ports 3080-3088)
  'c2-framework': { port: 3080, category: 'P0 Critical', description: 'C2 Framework Lite - Command & Control simulation' },
  'mobile-scanner': { port: 3082, category: 'P0 Critical', description: 'Mobile Application Security Scanner (iOS/Android)' },
  'iac-scanner': { port: 3087, category: 'P0 Critical', description: 'Infrastructure as Code Security Scanner' },
  'malware-sandbox': { port: 3081, category: 'P0 Critical', description: 'Malware Analysis Sandbox Environment' },
  'bloodhound-service': { port: 3083, category: 'P0 Critical', description: 'BloodHound AD Security Analysis Service' },
  'siem-engine': { port: 3084, category: 'P0 Critical', description: 'SIEM Engine - Security Event Correlation' },
  'jwt-oauth-tester': { port: 3085, category: 'P0 Critical', description: 'JWT/OAuth Security Testing Suite' },
  'osint-framework': { port: 3086, category: 'P0 Critical', description: 'OSINT Framework - Open Source Intelligence' },
  'pcap-analyzer': { port: 3088, category: 'P0 Critical', description: 'PCAP Analyzer - Network Forensics' },

  // Advanced Hacking Tools (Ports 3096-3102)
  'advanced-exploit-kit': { port: 3096, category: 'Advanced Hacking', description: 'Advanced Exploit Development Kit (shellcode, ROP, heap spray)' },
  'reverse-engineering-kit': { port: 3097, category: 'Advanced Hacking', description: 'Reverse Engineering Toolkit (binary analysis, YARA, packers)' },
  'ad-attack-suite': { port: 3098, category: 'Advanced Hacking', description: 'Active Directory Attack Suite (Kerberoasting, DCSync, Golden Ticket)' },
  'memory-forensics': { port: 3099, category: 'Advanced Hacking', description: 'Memory Forensics Suite (Volatility-style analysis)' },
  'red-team-ops': { port: 3192, category: 'Red Teaming', description: 'Full red team operations center with attack simulation and MITRE ATT&CK mapping' },
  'hardware-hacking-lab': { port: 3101, category: 'Advanced Hacking', description: 'Hardware Hacking Lab (firmware, JTAG, side-channel)' },
  'cloud-pentest-suite': { port: 3102, category: 'Advanced Hacking', description: 'Cloud Pentest Suite (AWS/Azure/GCP deep testing)' },
  
  // OSINT Module (Port 3103) - Strix-Inspired Real Intelligence
  'osint-module': { port: 3103, category: 'OSINT', description: 'Real OSINT Module (username hunt, email intel, domain recon, image analysis, phone lookup)' },
  
  // Advanced Attack Tools (Ports 3114-3142)
  'persistence-toolkit': { port: 3114, category: 'Post-Exploitation', description: 'Persistence Toolkit (Windows/Linux/macOS persistence techniques, registry, scheduled tasks)' },
  'web-shell-generator': { port: 3115, category: 'Web Attacks', description: 'Web Shell Generator (PHP/ASPX/JSP/Node.js shells, obfuscation, detection signatures)' },
  'av-evasion-suite': { port: 3118, category: 'Evasion', description: 'AV Evasion Suite (static/dynamic/memory/LotL evasion, polymorphic code, LOLBins)' },
  'phishing-portal-generator': { port: 3122, category: 'Social Engineering', description: 'Phishing Portal Generator (Gmail/Office365/AWS clones, campaign templates, training quiz)' },
  'mitm-proxy-suite': { port: 3126, category: 'Network Attacks', description: 'MITM Proxy Suite (ARP/DNS/SSL/HTTP interception, session hijacking, injection)' },
  'ddos-stress-tester': { port: 3127, category: 'Network Attacks', description: 'DDoS Stress Tester (volumetric/protocol/L7 attacks, amplification simulation)' },
  'anti-forensics-kit': { port: 3119, category: 'Anti-Forensics', description: 'Anti-Forensics Kit (log cleaning, timestamp manipulation, artifact removal, data hiding)' },
  'exfiltration-toolkit': { port: 3138, category: 'Data Exfiltration', description: 'Exfiltration Toolkit (DNS/HTTP/ICMP tunnels, steganography, covert channels)' },
  'ransomware-simulator': { port: 3190, category: 'Attack Simulation', description: 'Ransomware simulation and backup/disaster recovery testing platform' },
  'dark-web-scanner': { port: 3142, category: 'Threat Intelligence', description: 'Dark Web Scanner (credential leaks, breach detection, marketplace monitoring, threat actors)' },

  // Specialized Security Tools (Ports 3121, 3130, 3135, 3145, 3149, 3170)
  'tunneling-suite': { port: 3121, category: 'Covert Channels', description: 'Tunneling Suite (DNS/ICMP/HTTP covert channels, exfiltration simulation, DGA detection)' },
  'wifi-pineapple-sim': { port: 3130, category: 'Wireless Attacks', description: 'WiFi Pineapple Simulator (evil twin, Karma attacks, SSL strip, DNS spoofing, PineAP)' },
  'privesc-db': { port: 3135, category: 'Privilege Escalation', description: 'Privilege Escalation DB (Linux/Windows privesc techniques, kernel exploits, GTFOBins)' },
  'iot-hacking-lab': { port: 3145, category: 'IoT Security', description: 'IoT Hacking Lab (device discovery, smart home, firmware analysis, industrial IoT)' },
  'adversarial-ml-toolkit': { port: 3149, category: 'AI/ML Security', description: 'Adversarial ML Toolkit (evasion attacks, poisoning, model extraction, LLM security)' },
  'ctf-platform': { port: 3170, category: 'Training Platform', description: 'CTF Platform (challenge hosting, competitions, leaderboard, multiple categories)' },

  // ===== FULL BUILD-OUT: 22 New Specialized Tools (Batches 1-8) =====
  
  // Batch 1: Core Attack Tools (3116-3120)
  'rootkit-simulator': { port: 3116, category: 'Post-Exploitation', description: 'Rootkit Simulator (userland/kernel rootkits, LKM, detection evasion, YARA signatures)' },
  'backdoor-factory': { port: 3117, category: 'Post-Exploitation', description: 'Backdoor Factory (binary injection, shellcode, PE/ELF/Mach-O backdoors)' },
  'obfuscation-engine': { port: 3120, category: 'Evasion', description: 'Obfuscation Engine (JS/PS/Python/Bash obfuscation, encoding, polymorphic code)' },
  
  // Batch 2: Physical & Network Attacks (3124-3126)
  'usb-dropper': { port: 3124, category: 'Physical Security', description: 'USB Dropper Generator (BadUSB, autorun, HID attacks, social engineering vectors)' },
  'watering-hole-attacker': { port: 3125, category: 'Supply Chain', description: 'Watering Hole Attacker (website compromise, supply chain attacks, target analysis)' },
  
  // Batch 3: Network Stress & Segmentation (3127-3129)
  'vlan-hopping-tool': { port: 3128, category: 'Network Attacks', description: 'VLAN Hopping Tool (802.1Q double tagging, STP/DTP attacks, CAM overflow)' },
  'arp-spoofing-suite': { port: 3129, category: 'Network Attacks', description: 'ARP Spoofing Suite (MITM, cache poisoning, Ettercap/Bettercap integration)' },
  
  // Batch 4: Remote & Wireless Exploitation (3131-3134)
  'bluetooth-exploiter': { port: 3131, category: 'Wireless Attacks', description: 'Bluetooth Exploiter (BlueBorne, BLE relay, device discovery, CVE database)' },
  'rfid-nfc-cloner': { port: 3132, category: 'Wireless Attacks', description: 'RFID/NFC Cloner (Mifare, HID Prox, NFC relay, access control testing)' },
  'gps-spoofing-tool': { port: 3133, category: 'Wireless Attacks', description: 'GPS Spoofing Tool (NMEA injection, trajectory simulation, location manipulation)' },
  'rce-exploit-library': { port: 3134, category: 'Exploitation', description: 'RCE Exploit Library (35+ CVEs, reverse shells, webshells, SSTI payloads)' },
  
  // Batch 5: Specialized Attack Vectors (3136-3137)
  'deserialization-attacker': { port: 3136, category: 'Exploitation', description: 'Deserialization Attacker (Java/PHP/Python/.NET deserialization, gadget chains)' },
  'race-condition-fuzzer': { port: 3137, category: 'Exploitation', description: 'Race Condition Fuzzer (TOCTOU, web races, concurrent request testing)' },
  
  // Batch 6: Data Hiding & Emerging Tech (3141, 3143, 3146)
  'steganography-suite': { port: 3141, category: 'Data Hiding', description: 'Steganography Suite (LSB hiding, audio stego, detection, statistical analysis)' },
  'crypto-wallet-tracker': { port: 3143, category: 'Blockchain', description: 'Crypto Wallet Tracker (blockchain forensics, taint analysis, threat intelligence)' },
  'can-bus-tool': { port: 3146, category: 'Automotive', description: 'Vehicle CAN Bus Tool (automotive security, ECU hacking, fuzzing, ICSim integration)' },
  
  // Batch 7: Emerging Threats & AI (3147-3150)
  'drone-hijacker': { port: 3147, category: 'UAV Security', description: 'Drone Hijacker (UAV security, signal analysis, GPS spoofing, firmware exploits)' },
  'medical-device-security': { port: 3148, category: 'Healthcare IoT', description: 'Medical Device Security (infusion pumps, pacemakers, HL7/DICOM, FDA compliance)' },
  'deepfake-generator': { port: 3150, category: 'AI Security', description: 'Deepfake Generator (AI media detection, facial artifacts, voice cloning awareness)' },
  
  // Batch 8: Biometric Security (3167)
  'biometric-bypass': { port: 3167, category: 'Biometric Security', description: 'Biometric Bypass Tool (fingerprint/facial/voice bypass, liveness detection, NIST compliance)' },
  
  // Dark Web Monitor (Port 3183)
  'darkweb-monitor': { port: 3183, category: 'Threat Intelligence', description: 'Dark web monitoring and credential leak detection with breach database integration' },
  
  // Mobile Security & Spyware Defense (Port 3181)
  'pegasus-defender': { port: 3181, category: 'Mobile Security', description: 'Advanced spyware detection & countermeasures for Pegasus, Predator, and state-sponsored surveillance tools' },
  
  // Phishing Simulator (Port 3184)
  'phishing-simulator': { port: 3184, category: 'Security Awareness', description: 'Enterprise phishing simulation platform for security awareness training and testing' },
  
  // Malware Analysis Lab (Port 3180)
  'malware-lab': { port: 3180, category: 'Malware Analysis', description: 'Advanced malware sandbox with static/dynamic analysis, YARA scanning, and threat intelligence' },
  
  // Digital Forensics Suite (3182)
  'mobile-forensics': { port: 3182, category: 'Digital Forensics', description: 'Complete mobile device forensics toolkit for iOS/Android acquisition, extraction, and analysis' },
  
  // Threat Intelligence Platform (3187)
  'threat-intel': { port: 3187, category: 'Threat Intelligence', description: 'Comprehensive threat intelligence platform with IOC feeds, APT tracking, and MITRE ATT&CK mapping' },
  
  // Zero-Day Tracker (3188)
  'zero-day-tracker': { port: 3188, category: 'Vulnerability Management', description: 'Real-time CVE monitoring, zero-day tracking, and vulnerability intelligence platform' },
  
  // Incident Response Hub (3185)
  'incident-response': { port: 3185, category: 'Incident Response', description: 'Automated incident response platform with playbooks, evidence management, and workflow automation' },
  
  // Compliance Scanner (3186)
  'compliance-scanner': { port: 3186, category: 'Compliance & Governance', description: 'Multi-framework compliance scanner supporting GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001' },
  
  // Social Engineering Toolkit (3189)
  'social-engineering': { port: 3189, category: 'Social Engineering', description: 'Comprehensive OSINT and social engineering testing toolkit with pretexting, vishing, and spear phishing capabilities' },
  
  // Bug Bounty Portal (3194)
  'bug-bounty': { port: 3194, category: 'Vulnerability Management', description: 'Bug bounty program management and vulnerability disclosure platform' },

  // Blue Team Defender - SOC Automation Platform (3193)
  'blue-team-defender': { port: 3193, category: 'SOC & Defense', description: 'Security Operations Center automation and defense platform' },
  
  // Threat Hunting Workbench (3196)
  'threat-hunting': { port: 3196, category: 'Threat Hunting', description: 'Proactive threat hunting workbench with hypothesis-driven investigation capabilities' },
  
  // SOAR Platform (3195)
  'soar-platform': { port: 3195, category: 'SOAR', description: 'Security Orchestration, Automation and Response platform for automated incident handling' },
  
  // Insider Threat Detector (3191)
  'insider-threat': { port: 3191, category: 'Insider Threat', description: 'UEBA/DLP monitoring system for detecting insider threats and data exfiltration' },
  
  // Attack Path Analysis & Breach Simulation (3197)
  'attack-path-analysis': { port: 3197, category: 'BAS', description: 'Attack path analysis and breach simulation engine for identifying critical exposure paths' },
};

/**
 * Get default endpoints for a tool based on its name/type
 */
export function getDefaultEndpoints(toolName: string): string[] {
  const endpointMap: Record<string, string[]> = {
    'port-scanner': ['/api/scan', '/api/scan/tcp', '/api/scan/udp', '/health'],
    'service-fingerprinter': ['/api/fingerprint', '/api/banners', '/health'],
    'web-scanner': ['/api/scan', '/api/scan/sqli', '/api/scan/xss', '/api/scan/ssrf', '/health'],
    'tls-analyzer': ['/api/analyze', '/api/certificate', '/api/protocols', '/api/ciphers', '/api/vulnerabilities', '/health'],
    'exploit-verifier': ['/api/verify', '/api/verify/batch', '/health'],
    'attack-mapper': ['/api/map', '/api/paths', '/api/graph', '/health'],
    'dns-enumerator': ['/api/enumerate', '/api/records', '/health'],
    'subdomain-scanner': ['/api/scan', '/api/discover', '/health'],
    'tech-detector': ['/api/detect', '/api/stack', '/health'],
    'waf-detector': ['/api/detect', '/api/identify', '/health'],
    'host-discovery': ['/api/discover', '/api/ping', '/health'],
    'sqli-scanner': ['/api/scan', '/api/test', '/health'],
    'xss-scanner': ['/api/scan', '/api/test', '/health'],
    'ssrf-scanner': ['/api/scan', '/api/test', '/health'],
    'cmdi-scanner': ['/api/scan', '/api/test', '/health'],
    'xxe-scanner': ['/api/scan', '/api/test', '/health'],
    'path-traversal-scanner': ['/api/scan', '/api/test', '/health'],
    'csrf-scanner': ['/api/scan', '/api/generate', '/api/test', '/health'],
    'headers-scanner': ['/api/analyze', '/api/check', '/health'],
    'auth-scanner': ['/api/scan', '/api/test', '/health'],
    'disclosure-scanner': ['/api/scan', '/api/check', '/health'],
    'directory-buster': ['/api/scan', '/api/wordlists', '/health'],
    'fuzzer': ['/api/fuzz', '/api/session', '/api/dashboard', '/health'],
    'brute-forcer': ['/api/attack', '/api/sessions', '/health'],
    'hash-cracker': ['/api/crack', '/api/identify', '/health'],
    'post-exploit': ['/api/execute', '/api/collect', '/health'],
    'api-scanner': ['/api/scan', '/api/test', '/health'],
    'container-scanner': ['/api/scan', '/api/images', '/health'],
    'cloud-scanner': ['/api/scan', '/api/assets', '/health'],
    'compliance-checker': ['/api/check', '/api/report', '/health'],
    'c2-framework': ['/api/agents', '/api/tasks', '/api/payloads', '/health'],
    'mobile-scanner': ['/api/scan', '/api/analyze', '/health'],
    'iac-scanner': ['/api/scan', '/api/analyze', '/health'],
    'malware-sandbox': ['/api/submit', '/api/analysis', '/health'],
    'bloodhound-service': ['/api/analyze', '/api/paths', '/health'],
    'siem-engine': ['/api/events', '/api/alerts', '/api/rules', '/health'],
    'jwt-oauth-tester': ['/api/test/jwt', '/api/test/oauth', '/health'],
    'osint-framework': ['/api/search', '/api/recon', '/health'],
    'pcap-analyzer': ['/api/analyze', '/api/extract', '/health'],
    'advanced-exploit-kit': ['/api/generate', '/api/shellcode', '/api/encode', '/api/templates', '/health'],
    'reverse-engineering-kit': ['/api/analyze', '/api/disassemble', '/api/detect-packer', '/health'],
    'ad-attack-suite': ['/api/kerberoast', '/api/bloodhound', '/api/dcsync', '/api/users', '/health'],
    'memory-forensics': ['/api/processes', '/api/network', '/api/credentials', '/health'],
    'red-team-ops': ['/api/campaigns', '/api/ttps', '/api/phishing/create', '/health'],
    'hardware-hacking-lab': ['/api/firmware/analyze', '/api/jtag/scan', '/api/spi/read', '/health'],
    'cloud-pentest-suite': ['/api/aws/test', '/api/azure/test', '/api/gcp/test', '/api/container/escape', '/health'],
  'osint-module': ['/api/username', '/api/email', '/api/domain', '/api/image', '/api/social', '/api/footprint', '/api/phone', '/api/scan', '/health'],
  'persistence-toolkit': ['/api/techniques', '/api/simulate', '/api/detect', '/api/generate/payload', '/api/audit', '/health'],
  'web-shell-generator': ['/api/shells', '/api/generate', '/api/analyze', '/api/obfuscate', '/api/signatures', '/api/detect', '/health'],
  'av-evasion-suite': ['/api/techniques', '/api/generate', '/api/obfuscate', '/api/check/environment', '/api/lotl-binaries', '/api/test/evasion', '/health'],
  'phishing-portal-generator': ['/api/portals', '/api/generate', '/api/capture/credential', '/api/campaigns/:id/results', '/api/templates/email', '/api/training/quiz', '/api/analytics', '/health'],
  'mitm-proxy-suite': ['/api/attacks', '/api/attacks/:id', '/api/simulate', '/api/capture/start', '/api/capture/sessions', '/api/capture/credentials', '/api/inject', '/api/detection/signatures', '/api/audit/network', '/health'],
  'ddos-stress-tester': ['/api/attacks', '/api/attacks/:layer', '/api/attacks/amplification', '/api/simulate', '/api/target/analyze', '/api/mitigation/strategies', '/api/statistics/ddos', '/health'],
  'anti-forensics-kit': ['/api/techniques', '/api/techniques/:id', '/api/simulate', '/api/checklist', '/health'],
  'exfiltration-toolkit': ['/api/methods', '/api/methods/:id', '/api/test/exfiltration', '/api/detection/rules', '/health'],
  'ransomware-simulator': ['/', '/api/health', '/api/simulate/start', '/api/simulate/status/:id', '/api/simulate/stop/:id', '/api/scenarios', '/api/scenarios/create', '/api/ransomware/families', '/api/ransomware/families/:id', '/api/backup/test', '/api/backup/status', '/api/backup/verify', '/api/recovery/plans', '/api/recovery/execute', '/api/recovery/time-objectives', '/api/encrypt/simulate', '/api/encrypt/statistics', '/api/exfiltrate/simulate', '/api/detection/rules', '/api/detection/test', '/api/report/assessment', '/api/metrics/dashboard', '/api/training/module', '/api/history'],
  'dark-web-scanner': ['/api/search', '/api/check/credentials', '/api/marketplace', '/api/threat-actors', '/api/report/generate', '/health'],
  'tunneling-suite': ['/api/dns-tunnel/encode', '/api/dns-tunnel/decode', '/api/dns-tunnel/simulate', '/api/icmp-tunnel/encode', '/api/icmp-tunnel/analyze', '/api/http-tunnel/header', '/api/detect/analyze', '/api/detect/patterns', '/api/generate/payload', '/api/statistics', '/health'],
  'wifi-pineapple-sim': ['/api/evil-twin', '/api/karma', '/api/ssl-strip', '/api/dns-spoof', '/api/packet-capture', '/api/deauth', '/api/ap-scan', '/api/clients', '/api/pineap', '/api/logging', '/api/status', '/health'],
  'privesc-db': ['/api/scan/linux', '/api/scan/windows', '/api/database/linux', '/api/database/windows', '/api/exploits/kernel', '/api/gtfobins', '/api/check/suid', '/api/check/capabilities', '/api/check/services', '/api/generate/report', '/api/cve-database', '/health'],
  'iot-hacking-lab': ['/api/discovery/scan', '/api/discovery/upnp', '/api/smart-home/camera', '/api/firmware/analyze', '/api/protocol/mqtt', '/api/credentials/check', '/api/vulnerabilities/lookup', '/api/reports/iot-assessment', '/health'],
  'adversarial-ml-toolkit': ['/api/attacks/fgsm', '/api/attacks/pgd', '/api/attacks/cw', '/api/poison/backdoor', '/api/poison/label-flip', '/api/extraction/model-steal', '/api/llm/injection', '/api/llm/jailbreak', '/api/test/robustness', '/api/test/adversarial', '/api/library/techniques', '/api/reports/assessment', '/health'],
  'ctf-platform': ['/api/challenges', '/api/challenges/:id/submit', '/api/competitions', '/api/leaderboard', '/api/admin/stats', '/health'],
};

  return endpointMap[toolName] || ['/api/execute', '/health'];
}
