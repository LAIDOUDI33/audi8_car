/**
 * Container/Docker Security Scanner Service
 * Professional-grade security scanner for Docker containers (similar to Trivy, Clair)
 * 
 * Port: 3054
 * Runtime: Bun
 * 
 * Features:
 * - Configuration Analysis (privileges, volumes, network, security options, resources)
 * - Image Security Assessment (base image, vulnerabilities, secrets, best practices)
 * - Runtime Security Checks (escape vectors, side-channel, process security)
 */

import { serve } from "bun";

// ============================================================================
// Types and Interfaces
// ============================================================================

/** Severity levels for security findings */
type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Category of security finding */
type FindingCategory = 
  | "PRIVILEGE" 
  | "NETWORK" 
  | "VOLUME" 
  | "SECRETS" 
  | "ESCAPE" 
  | "IMAGE"
  | "CONFIG"
  | "RUNTIME"
  | "BEST_PRACTICE";

/** Individual security finding */
interface Finding {
  severity: Severity;
  category: FindingCategory;
  title: string;
  description: string;
  remediation: string;
  cvssScore: number;
  references: string[];
}

/** Summary counts by severity */
interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/** Complete scan result */
interface ScanResult {
  containerId: string;
  riskScore: number;
  findings: Finding[];
  summary: SeveritySummary;
  timestamp: string;
  scanDuration: number;
}

/** Docker inspect output structure (simplified) */
interface DockerInspectConfig {
  Id?: string;
  Config?: {
    User?: string;
    Image?: string;
    Env?: string[];
    ExposedPorts?: Record<string, unknown>;
    Cmd?: string[] | string;
    Entrypoint?: string[] | string;
    Healthcheck?: unknown;
    Labels?: Record<string, string>;
  };
  HostConfig?: {
    Privileged?: boolean;
    CapAdd?: string[];
    CapDrop?: string[];
    NetworkMode?: string;
    Binds?: string[];
    Mounts?: Array<{
      Source?: string;
      Destination?: string;
      Mode?: string;
      Type?: string;
    }>;
    PortBindings?: Record<string, unknown>;
    ReadonlyRootfs?: boolean;
    Tmpfs?: Record<string, string>;
    SecurityOpt?: string[];
    Memory?: number;
    NanoCpus?: number;
    PidsLimit?: number;
    Ulimits?: Array<{
      Name: string;
      Soft: number;
      Hard: number;
    }>;
    UsernsMode?: string;
    RestartPolicy?: {
      Name: string;
    };
  };
  NetworkSettings?: {
    Networks?: Record<string, unknown>;
    Ports?: Record<string, unknown>;
  };
  State?: {
    Running?: boolean;
    Status?: string;
    Pid?: number;
  };
}

/** Image configuration for analysis */
interface ImageConfig {
  id?: string;
  repoTags?: string[];
  repoDigests?: string[];
  created?: string;
  dockerVersion?: string;
  architecture?: string;
  os?: string;
  config?: {
    User?: string;
    Env?: string[];
    ExposedPorts?: Record<string, unknown>;
    Cmd?: string[] | string;
    Entrypoint?: string[] | string;
    WorkingDir?: string;
    Labels?: Record<string, string>;
    StopSignal?: string;
  };
  rootfs?: {
    type: string;
    layers?: string[];
  };
  history?: Array<{
    created?: string;
    created_by?: string;
    comment?: string;
    empty_layer?: boolean;
  }>;
}

/** Secrets detection input */
interface SecretsInput {
  environmentVariables?: Record<string, string>;
  dockerfileContent?: string;
  entrypointScript?: string;
  buildArgs?: Record<string, string>;
}

// ============================================================================
// Constants and Databases
// ============================================================================

/** Dangerous Linux capabilities that should be monitored */
const DANGEROUS_CAPABILITIES: Record<string, { risk: Severity; cvss: number; desc: string }> = {
  CAP_SYS_ADMIN: { risk: "CRITICAL", cvss: 9.0, desc: "Full administrative privileges - allows device mounting, namespace manipulation" },
  CAP_NET_RAW: { risk: "HIGH", cvss: 7.5, desc: "Allows raw socket access - enables packet spoofing, network attacks" },
  CAP_SYS_PTRACE: { risk: "HIGH", cvss: 7.8, desc: "Allows debugging any process - can inject code into other processes" },
  CAP_SYS_MODULE: { risk: "CRITICAL", cvss: 9.5, desc: "Allows kernel module loading - complete system compromise possible" },
  CAP_DAC_READ_SEARCH: { risk: "HIGH", cvss: 7.2, desc: "Bypasses file read permission checks and directory traversal restrictions" },
  CAP_DAC_OVERRIDE: { risk: "HIGH", cvss: 6.8, desc: "Bypasses all DAC (Discretionary Access Control) checks" },
  CAP_SYS_CHROOT: { risk: "MEDIUM", cvss: 5.5, desc: "Allows chroot() - can aid in escape attempts" },
  CAP_SETUID: { risk: "HIGH", cvss: 7.0, desc: "Allows UID switching - privilege escalation vector" },
  CAP_SETGID: { risk: "MEDIUM", cvss: 5.5, desc: "Allows GID switching - can affect group permissions" },
  CAP_NET_ADMIN: { risk: "HIGH", cvss: 7.3, desc: "Network configuration changes - interface manipulation, firewall bypass" },
  CAP_IPC_LOCK: { risk: "MEDIUM", cvss: 4.5, desc: "Locks memory - potential DoS via memory exhaustion" },
  CAP_SYS_BOOT: { risk: "HIGH", cvss: 8.0, desc: "Can reboot system - critical for host compromise" },
  CAP_SYS_TIME: { risk: "MEDIUM", cvss: 4.8, desc: "Can change system clock - affects authentication caching" },
  CAP_KILL: { risk: "MEDIUM", cvss: 5.0, desc: "Can kill any process - affects host processes in shared PID ns" },
  CAP_AUDIT_WRITE: { risk: "LOW", cvss: 2.5, desc: "Can write to audit log - potential log tampering" },
  CAP_MKNOD: { risk: "MEDIUM", cvss: 5.5, desc: "Can create device files - potential escape vector" },
  CAP_SYSLOG: { risk: "LOW", cvss: 2.0, desc: "Can access kernel logs - information disclosure" },
};

/** Known dangerous volume mount paths */
const DANGEROUS_MOUNTS: Record<string, { risk: Severity; cvss: number; desc: string; remediation: string }> = {
  "/var/run/docker.sock": {
    risk: "CRITICAL",
    cvss: 10.0,
    desc: "Docker socket mounted inside container - allows full host takeover by controlling Docker daemon",
    remediation: "Never mount the Docker socket. If Docker-in-Docker is needed, use docker buildx or remote API with proper auth"
  },
  "/": {
    risk: "CRITICAL",
    cvss: 10.0,
    desc: "Host root filesystem mounted - complete host filesystem access",
    remediation: "Mount only specific directories needed for the application"
  },
  "/etc": {
    risk: "HIGH",
    cvss: 8.5,
    desc: "Host /etc mounted - allows reading password files, SSH keys, certificates",
    remediation: "Mount only specific config files if absolutely required, use read-only mode"
  },
  "/var/run": {
    risk: "HIGH",
    cvss: 7.5,
    desc: "Host /var/run mounted - exposes process information, sockets",
    remediation: "Avoid mounting process directories; use specific socket files if needed"
  },
  "/proc": {
    risk: "HIGH",
    cvss: 7.8,
    desc: "Proc filesystem mounted - exposes host process information",
    remediation: "Use read-only proc mounts with specific paths only (/proc/sys for tuning)"
  },
  "/sys/fs/cgroup": {
    risk: "MEDIUM",
    cvss: 5.5,
    desc: "cgroup filesystem mounted - can affect resource limits, enable cgroup escapes",
    remediation: "Avoid unless specifically needed for monitoring; use read-only"
  },
  "/sys": {
    risk: "HIGH",
    cvss: 7.0,
    desc: "Sysfs mounted - exposes kernel parameters, hardware info",
    remediation: "Do not mount sysfs into containers"
  },
  "/var/lib/docker": {
    risk: "CRITICAL",
    cvss: 9.5,
    desc: "Docker data directory mounted - access to all images, container filesystems",
    remediation: "Never expose Docker internals to containers"
  },
  "/var/lib/kubelet": {
    risk: "CRITICAL",
    cvss: 9.8,
    desc: "Kubelet directory mounted - Kubernetes cluster takeover possible",
    remediation: "Never expose Kubernetes control plane components to workloads"
  },
  "~/.ssh": {
    risk: "CRITICAL",
    cvss: 9.5,
    desc: "SSH keys directory mounted - allows host SSH access",
    remediation: "Use Kubernetes secrets or volume-specific key injection"
  },
  "~/.aws": {
    risk: "CRITICAL",
    cvss: 9.5,
    desc: "AWS credentials directory mounted - cloud account compromise",
    remediation: "Use IAM roles for service accounts or AWS Secrets Manager"
  },
};

/** Secret patterns to detect */
const SECRET_PATTERNS: Array<{ pattern: RegExp; name: string; severity: Severity; cvss: number }> = [
  // AWS Keys
  { pattern: /AKIA[0-9A-Z]{16}/g, name: "AWS Access Key ID", severity: "CRITICAL", cvss: 9.5 },
  { pattern: /aws_secret_access_key\s*[:=]\s*["'][\w/+=]{20,}["']/gi, name: "AWS Secret Access Key", severity: "CRITICAL", cvss: 9.8 },
  // Generic API Keys
  { pattern: /api[_-]?key\s*[:=]\s*["'][\w\-]{20,}["']/gi, name: "API Key", severity: "HIGH", cvss: 7.5 },
  { pattern: /apikey\s*[:=]\s*["'][\w\-]{20,}["']/gi, name: "API Key (alt)", severity: "HIGH", cvss: 7.5 },
  // Private Keys
  { pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, name: "Private Key", severity: "CRITICAL", cvss: 10.0 },
  { pattern: /private[_-]?key\s*[:=]\s*["'][\w/+=]+["']/gi, name: "Private Key Reference", severity: "CRITICAL", cvss: 9.8 },
  // Passwords
  { pattern: /(?:password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']/gi, name: "Password", severity: "HIGH", cvss: 8.0 },
  { pattern: /db[_-]?password\s*[:=]\s*["'][^"']{8,}["']/gi, name: "Database Password", severity: "CRITICAL", cvss: 9.0 },
  // Tokens
  { pattern: /(?:token|auth[_-]?token|access[_-]?token)\s*[:=]\s*["'][\w\-\.]{20,}["']/gi, name: "Auth Token", severity: "HIGH", cvss: 8.5 },
  { pattern: /github[_-]?token\s*[:=]\s*["'][\w]{36,}["']/gi, name: "GitHub Token", severity: "HIGH", cvss: 8.0 },
  { pattern: /gitlab[_-]?token\s*[:=]\s*["'][\w\-]{20,}["']/gi, name: "GitLab Token", severity: "HIGH", cvss: 8.0 },
  // Connection URLs with credentials
  { pattern: /(?:mongodb|mysql|postgres|redis|amqps?):\/\/[^:]+:[^@]+@/gi, name: "Connection URL with Credentials", severity: "CRITICAL", cvss: 9.2 },
  { pattern: /(?:database|redis|mongo)_url\s*[:=]\s*["'][^"']+:[^"@]+@/gi, name: "Database URL with Password", severity: "CRITICAL", cvss: 9.0 },
  // JWT Tokens
  { pattern: /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g, name: "JWT Token", severity: "MEDIUM", cvss: 5.0 },
  // Generic Secrets
  { pattern: /secret[_-]?(?:key|token)?\s*[:=]\s*["'][\w\-]{16,}["']/gi, name: "Secret Key", severity: "HIGH", cvss: 8.0 },
];

/** Environment variable names that commonly contain secrets */
const SECRET_ENV_NAMES: Array<{ pattern: RegExp; name: string; severity: Severity }> = [
  { pattern: /^AWS_ACCESS_KEY_ID$/i, name: "AWS Access Key ID", severity: "CRITICAL" },
  { pattern: /^AWS_SECRET_ACCESS_KEY$/i, name: "AWS Secret Access Key", severity: "CRITICAL" },
  { pattern: /^AWS_SESSION_TOKEN$/i, name: "AWS Session Token", severity: "CRITICAL" },
  { pattern: /^API_KEY$/i, name: "API Key", severity: "HIGH" },
  { pattern: /^SECRET_KEY$/i, name: "Secret Key", severity: "HIGH" },
  { pattern: /^PRIVATE_KEY$/i, name: "Private Key", severity: "CRITICAL" },
  { pattern: /^PASSWORD$/i, name: "Password", severity: "HIGH" },
  { pattern: /^PASSWD$/i, name: "Password (alt)", severity: "HIGH" },
  { pattern: /^DB_PASSWORD$/i, name: "Database Password", severity: "CRITICAL" },
  { pattern: /^DATABASE_URL$/i, name: "Database URL", severity: "CRITICAL" },
  { pattern: /^REDIS_URL$/i, name: "Redis URL", severity: "HIGH" },
  { pattern: /^TOKEN$/i, name: "Token", severity: "HIGH" },
  { pattern: /^AUTH_TOKEN$/i, name: "Auth Token", severity: "HIGH" },
  { pattern: /^GITHUB_TOKEN$/i, name: "GitHub Token", severity: "HIGH" },
  { pattern: /^GITLAB_TOKEN$/i, name: "GitLab Token", severity: "HIGH" },
  { pattern: /^SLACK_WEBHOOK_URL$/i, name: "Slack Webhook URL", severity: "MEDIUM" },
  { pattern: /^ENCRYPTION_KEY$/i, name: "Encryption Key", severity: "CRITICAL" },
  { pattern: /^MASTER_PASSWORD$/i, name: "Master Password", severity: "CRITICAL" },
  { pattern: /^JWT_SECRET$/i, name: "JWT Secret", severity: "CRITICAL" },
  { pattern: /^OAUTH_SECRET$/i, name: "OAuth Secret", severity: "CRITICAL" },
  { pattern: /^STRIPE_[A-Z_]+$/i, name: "Stripe Credential", severity: "CRITICAL" },
  { pattern: /^SENDGRID_API_KEY$/i, name: "SendGrid API Key", severity: "HIGH" },
  { pattern: /^TWILIO_AUTH_TOKEN$/i, name: "Twilio Auth Token", severity: "HIGH" },
];

/** Base image information database */
const BASE_IMAGE_DB: Record<string, { distro: string; pkgManager: string; considerations: string[]; defaultRisk: number }> = {
  "alpine": {
    distro: "Alpine Linux",
    pkgManager: "apk",
    considerations: ["Uses musl libc (not glibc) - may cause compatibility issues", "Smaller attack surface due to minimal packages", "APK packages may lag behind upstream fixes"],
    defaultRisk: 15
  },
  "debian": {
    distro: "Debian",
    pkgManager: "apt/deb",
    considerations: ["Well-maintained with good security support", "Larger image size increases attack surface", "Check Debian security tracker for CVEs"],
    defaultRisk: 25
  },
  "ubuntu": {
    distro: "Ubuntu",
    pkgManager: "apt",
    considerations: ["Frequent updates with good security support", "Larger attack surface than Alpine", "LTS versions have extended support"],
    defaultRisk: 25
  },
  "centos": {
    distro: "CentOS/RHEL",
    pkgManager: "yum/dnf",
    considerations: ["Enterprise-focused with long support cycles", "RHEL-based images may require subscription", "CentOS Stream has rolling release model"],
    defaultRisk: 28
  },
  "rhel": {
    distro: "Red Hat Enterprise Linux",
    pkgManager: "dnf/microdnf",
    considerations: ["Enterprise support available", "Requires subscription for updates", "Strong security certifications"],
    defaultRisk: 22
  },
  "fedora": {
    distro: "Fedora",
    pkgManager: "dnf",
    considerations: ["Cutting-edge packages", "Shorter support lifecycle", "Good for development, not production"],
    defaultRisk: 30
  },
  "scratch": {
    distro: "Scratch (Empty)",
    pkgManager: "None",
    considerations: ["Minimal possible image - no OS layer", "No shell or package manager available", "Best security profile when used correctly"],
    defaultRisk: 5
  },
  "distroless": {
    distro: "Google Distroless",
    pkgManager: "None",
    considerations: ["No shell, package manager, or debug tools", "Designed for production workloads", "Extremely small attack surface"],
    defaultRisk: 8
  },
  "busybox": {
    distro: "BusyBox",
    pkgManager: "None (static binary)",
    considerations: ["Single binary with basic utilities", "Not suitable for complex applications", "May have unpatched vulnerabilities"],
    defaultRisk: 35
  },
  "node": {
    distro: "Node.js (Debian-based)",
    pkgManager: "npm/apt",
    considerations: ["Includes full Node.js runtime", "Based on Debian - inherits its issues", "Consider using Alpine variant for smaller size"],
    defaultRisk: 30
  },
  "python": {
    distro: "Python (Debian-based)",
    pkgManager: "pip/apt",
    considerations: ["Full Python installation", "Large attack surface with many packages", "Use slim or alpine variants"],
    defaultRisk: 32
  },
  "nginx": {
    distro: "Nginx (Debian/Alpine)",
    pkgManager: "apt/apk",
    considerations: ["Optimized for serving web content", "Keep updated for security patches", "Prefer official images over community builds"],
    defaultRisk: 20
  },
};

/** Known vulnerable base image versions */
const VULNERABLE_VERSIONS: Array<{ image: string; versionPattern: RegExp; cve: string; cvss: number; desc: string }> = [
  { image: "alpine", versionPattern: /^3\.(?:1[0-2]|[0-9])\.\d+$/, cve: "CVE-2021-3619", cvss: 9.8, desc: "Netfilter use-after-free vulnerability in older Alpine kernels" },
  { image: "debian", versionPattern: /^(?:jessie|stretch|buster)(?:-\w+)?$/, cve: "CVE-2021-44228", cvss: 10.0, desc: "Log4Shell - affected Java apps on old Debian versions" },
  { image: "ubuntu", versionPattern: /^(?:14\.04|12\.04|16\.04)(?:\.\d+)?$/, cve: "Multiple", cvss: 9.0, desc: "EOL Ubuntu versions with unpatched vulnerabilities" },
  { image: "centos", versionPattern: /^7(?:\.\d+)?$/, cve: "CVE-2021-20323", cvss: 7.5, desc: "Memory corruption in FUSE in CentOS 7 kernel" },
  { image: "node", versionPattern: /^(?:10|12|14)\.\d+\.\d+-(?:alpine|slim|buster)?$/, cve: "Multiple", cvss: 8.5, desc: "EOL Node.js versions with known vulnerabilities" },
  { image: "python", versionPattern: /^(?:2\.7|3\.5|3\.6)(?:\.\d+)?-(?:alpine|slim|buster)?$/, cve: "Multiple", cvss: 9.0, desc: "EOL Python versions with critical vulnerabilities" },
];

/** Critical packages to check for known vulnerabilities */
const CRITICAL_PACKAGES: Array<{ name: string; patterns: Array<{ version: RegExp; cve: string; cvss: number; desc: string }> }> = [
  {
    name: "openssl",
    patterns: [
      { version: /^1\.0\./, cve: "CVE-2016-2107", cvss: 9.8, desc: "AES-NI cache-timing attack ( Lucky13 )" },
      { version: /^1\.1\.0[a-f]$/, cve: "CVE-2016-6309", cvss: 7.8, desc: "OCSP status request extension NULL dereference" },
      { version: /^1\.1\.0/, cve: "CVE-2016-2177", cvss: 7.8, desc: "Memory leak in TSAN code" },
      { version: /^3\.0\.[0-4]/, cve: "CVE-2022-0778", cvss: 7.5, desc: "Infinite loop in BN_mod_sqrt()" },
    ]
  },
  {
    name: "libssl",
    patterns: [
      { version: /^1\.0\.(?:1|2)[a-z]?$/, cve: "CVE-2014-0160", cvss: 10.0, desc: "Heartbleed - critical information disclosure" },
      { version: /^1\.1\.0[a-e]$/, cve: "CVE-2016-0702", cvss: 5.5, desc: "Double-free in BUF_memgrow()" },
    ]
  },
  {
    name: "glibc",
    patterns: [
      { version: /^2\.(?:[0-9]|1[0-9]|2[0-2])(?:\.\d+)?$/, cve: "CVE-2018-1000001", cvss: 9.8, desc: "Realpath buffer overflow (Ghost)" },
      { version: /^2\.(?:[0-9]|1[0-8])(?:\.\d+)?$/, cve: "CVE-2015-7547", cvss: 7.1, desc: "getaddrinfo stack-based buffer overflow" },
    ]
  },
  {
    name: "bash",
    patterns: [
      { version: /^4\.[0-3](?:\.\d+)?$/, cve: "CVE-2014-6271", cvss: 10.0, desc: "Shellshock - arbitrary code execution" },
      { version: /^4\.4(?:\.\d+)?$/, cve: "CVE-2016-7543", cvss: 9.8, desc: "Popd controlled free in recursive case" },
    ]
  },
  {
    name: "curl",
    patterns: [
      { version: /^7\.(?:[0-9]|[1-4]\d|5[0-5])(?:\.\d+)?$/, cve: "CVE-2019-5481", cvss: 9.8, desc: "TFTP heap buffer overflow" },
      { version: /^7\.(?:[0-9]|[1-5]\d|6[0-5])(?:\.\d+)?$/, cve: "CVE-2020-8169", cvss: 7.5, desc: "Double-free in FTP KRB" },
    ]
  },
  {
    name: "zlib",
    patterns: [
      { version: /^1\.2\.[0-7](?:\.\d+)?$/, cve: "CVE-2018-25032", cvss: 9.8, desc: "Heap-based buffer overflow in inflate()" },
      { version: /^1\.2\.[0-8](?:\.\d+)?$/, cve: "CVE-2022-37434", cvss: 9.8, desc: "Heap buffer overflow in inflateBack()" },
    ]
  },
];

/** SUID binaries that are concerning in containers */
const SUID_BINARIES: string[] = [
  "/usr/bin/sudo",
  "/usr/bin/passwd",
  "/usr/bin/newgrp",
  "/usr/bin/chsh",
  "/usr/bin/chfn",
  "/usr/bin/gpasswd",
  "/bin/ping",
  "/bin/ping6",
  "/bin/su",
  "/bin/mount",
  "/bin/umount",
  "/usr/sbin/pppd",
  "/usr/sbin/traceroute",
  "/usr/bin/at",
  "/usr/bin/crontab",
  "/usr/bin/expiry",
  "/usr/bin/wall",
  "/usr/bin/write",
  "/usr/bin/ssh-agent",
  "/usr/lib/openssh/ssh-keysign",
  "/usr/lib/dbus-daemon-launch-helper",
  "/usr/lib/eject/dmcrypt-get-device",
  "/usr/lib/pt_chown",
];

/** Writable system directories that indicate poor hardening */
const WRITABLE_SYSTEM_DIRS: string[] = [
  "/usr/local/bin",
  "/usr/bin",
  "/usr/sbin",
  "/etc",
  "/lib",
  "/lib64",
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Creates a new finding object
 * @param severity - The severity level
 * @param category - The category of finding
 * @param title - Short title
 * @param description - Detailed description
 * @param remediation - How to fix
 * @param cvssScore - CVSS score 0-10
 * @param references - Reference URLs
 * @returns A properly formed Finding object
 */
function createFinding(
  severity: Severity,
  category: FindingCategory,
  title: string,
  description: string,
  remediation: string,
  cvssScore: number,
  references: string[] = []
): Finding {
  return {
    severity,
    category,
    title,
    description,
    remediation,
    cvssScore: Math.min(10, Math.max(0, cvssScore)),
    references
  };
}

/**
 * Calculates overall risk score from findings
 * @param findings - Array of findings
 * @returns Risk score 0-100
 */
function calculateRiskScore(findings: Finding[]): number {
  if (findings.length === 0) return 0;

  const weights: Record<Severity, number> = {
    CRITICAL: 100,
    HIGH: 70,
    MEDIUM: 40,
    LOW: 15,
    INFO: 5
  };

  const cvssSum = findings.reduce((sum, f) => sum + f.cvssScore, 0);
  const weightedSum = findings.reduce((sum, f) => sum + weights[f.severity], 0);
  
  // Combine CVSS average with weighted severity count
  const avgCvss = cvssSum / findings.length;
  const maxPossibleScore = findings.length * 100;
  const normalizedWeighted = maxPossibleScore > 0 ? (weightedSum / maxPossibleScore) * 100 : 0;
  
  return Math.min(100, Math.round((avgCvss * 5 + normalizedWeighted) / 2));
}

/**
 * Generates summary counts from findings
 * @param findings - Array of findings
 * @returns Severity summary object
 */
function generateSummary(findings: Finding[]): SeveritySummary {
  const summary: SeveritySummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  };

  for (const finding of findings) {
    summary[finding.severity.toLowerCase() as keyof SeveritySummary]++;
  }

  return summary;
}

/**
 * Extracts base image name from image tag
 * @param imageTag - Full image tag (e.g., "nginx:latest")
 * @returns Base image name without tag
 */
function extractBaseImage(imageTag?: string): string {
  if (!imageTag) return "unknown";
  
  // Remove registry prefix
  let cleaned = imageTag.replace(/^[a-zA-Z0-9.-]+(:\d+)?\//, "");
  
  // Remove tag
  const parts = cleaned.split(":");
  return parts[0].split("/").pop() || "unknown";
}

/**
 * Extracts image version/tag from image tag
 * @param imageTag - Full image tag
 * @returns Version/tag portion
 */
function extractImageVersion(imageTag?: string): string {
  if (!imageTag) return "";
  
  const parts = imageTag.split(":");
  return parts.length > 1 ? parts.slice(1).join(":") : "latest";
}

/**
 * Checks if a path matches a dangerous mount pattern
 * @param mountPath - Path to check
 * @returns Match result or null
 */
function checkDangerousMount(mountPath: string): typeof DANGEROUS_MOUNTS[string] | null {
  const normalized = mountPath.toLowerCase().trim();
  
  // Direct match
  if (DANGEROUS_MOUNTS[normalized]) {
    return DANGEROUS_MOUNTS[normalized];
  }
  
  // Check for home directory patterns
  if (normalized.includes("~/.ssh") || normalized.includes("/root/.ssh")) {
    return DANGEROUS_MOUNTS["~/.ssh"];
  }
  if (normalized.includes("~/.aws") || normalized.includes("/root/.aws")) {
    return DANGEROUS_MOUNTS["~/.aws"];
  }
  
  return null;
}

// ============================================================================
// Configuration Analysis Module
// ============================================================================

/**
 * Analyzes container privilege escalation risks
 * @param config - Docker inspect configuration
 * @returns Array of privilege-related findings
 */
function analyzePrivilegeEscalation(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Check privileged mode
  if (hostConfig.Privileged === true) {
    findings.push(createFinding(
      "CRITICAL",
      "PRIVILEGE",
      "Container Running in Privileged Mode",
      "The container is running with --privileged flag which disables almost all security isolation mechanisms. This gives the container direct access to host devices, allows loading kernel modules, and effectively provides root access to the host system.",
      "Remove the --privileged flag. Use specific capabilities instead if elevated privileges are needed: --cap-add=NET_BIND_SERVICE. Consider running as non-root user.",
      9.8,
      [
        "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
        "https://kubernetes.io/docs/concepts/policy/security-context/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule--do-not-use-the-privileged-flag"
      ]
    ));
  }

  // Check added capabilities
  const capAdd = hostConfig.CapAdd || [];
  for (const cap of capAdd) {
    const capUpper = cap.toUpperCase();
    if (DANGEROUS_CAPABILITIES[capUpper]) {
      const capInfo = DANGEROUS_CAPABILITIES[capUpper];
      findings.push(createFinding(
        capInfo.risk,
        "PRIVILEGE",
        `Dangerous Capability Added: ${cap}`,
        `Container has been granted ${cap} capability. ${capInfo.desc}`,
        `Evaluate if this capability is truly necessary. Consider alternatives like dropping all capabilities and adding only what's needed. Use --cap-drop=all followed by selective --cap-add.`,
        capInfo.cvss,
        [
          "https://man7.org/linux/man-pages/man7/capabilities.7.html",
          "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"
        ]
      ));
    }
  }

  // Check if no capabilities dropped (and not privileged)
  const capDrop = hostConfig.CapDrop || [];
  if (hostConfig.Privileged !== true && !capDrop.includes("ALL") && capDrop.length === 0) {
    findings.push(createFinding(
      "MEDIUM",
      "PRIVILEGE",
      "No Capabilities Dropped",
      "Container retains all default Linux capabilities. While not as severe as privileged mode, this still grants unnecessary privileges that could be leveraged for container escape or privilege escalation within the container.",
      "Add --cap-drop=all to remove all capabilities, then add back only those specifically needed: --cap-drop=all --cap-add=NET_BIND_SERVICE",
      5.5,
      [
        "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
        "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
      ]
    ));
  }

  // Check for CAP_SYS_MODULE specifically (extremely dangerous)
  if (capAdd.some(c => c.toUpperCase() === "CAP_SYS_MODULE")) {
    findings.push(createFinding(
      "CRITICAL",
      "PRIVILEGE",
      "Kernel Module Loading Capability Granted",
      "Container can load arbitrary kernel modules, enabling complete host compromise through malicious kernel code execution.",
      "NEVER grant CAP_SYS_MODULE. There is no legitimate use case for this capability in a container.",
      9.9,
      []
    ));
  }

  // Check for CAP_DAC_READ_SEARCH (can read any file)
  if (capAdd.some(c => c.toUpperCase() === "CAP_DAC_READ_SEARCH")) {
    findings.push(createFinding(
      "HIGH",
      "PRIVILEGE",
      "File Permission Bypass Capability",
      "Container can bypass file permission checks and traverse any directory, potentially accessing sensitive host data.",
      "Remove CAP_DAC_READ_SEARCH capability. Use volume mounts with specific paths instead.",
      7.2,
      []
    ));
  }

  return findings;
}

/**
 * Analyzes volume mount security risks
 * @param config - Docker inspect configuration
 * @returns Array of volume-related findings
 */
function analyzeVolumeMounts(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Get all mounts (from Binds and Mounts)
  const binds: string[] = hostConfig.Binds || [];
  const mounts = hostConfig.Mounts || [];
  
  // Process bind mounts
  for (const bind of binds) {
    const [source, dest] = bind.split(":");
    const dangerInfo = checkDangerousMount(source);
    
    if (dangerInfo) {
      findings.push(createFinding(
        dangerInfo.risk,
        "VOLUME",
        `Dangerous Volume Mount: ${source}`,
        dangerInfo.desc,
        dangerInfo.remediation,
        dangerInfo.cvss,
        [
          "https://docs.docker.com/storage/bind-mounts/",
          "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule--only-mount-what-is-needed"
        ]
      ));
    }
  }

  // Process explicit mounts
  for (const mount of mounts) {
    const source = mount.Source || "";
    const dest = mount.Destination || "";
    
    // Check source
    const sourceDanger = checkDangerousMount(source);
    if (sourceDanger) {
      findings.push(createFinding(
        sourceDanger.risk,
        "VOLUME",
        `Dangerous Volume Source: ${source}`,
        sourceDanger.desc,
        sourceDanger.remediation,
        sourceDanger.cvss
      ));
    }

    // Check destination for sensitive targets
    const destDanger = checkDangerousMount(dest);
    if (destDanger) {
      findings.push(createFinding(
        destDanger.risk,
        "VOLUME",
        `Sensitive Target Mount: ${dest}`,
        `Mounting to ${dest} can overwrite or expose sensitive container/host resources.`,
        destDanger.remediation,
        destDanger.cvss
      ));
    }

    // Check for writable mounts to sensitive locations
    if (mount.Mode?.includes("rw") || !mount.Mode) {
      const writableChecks = ["/etc", "/usr", "/var/log", "/opt"];
      for (const checkPath of writableChecks) {
        if (dest.startsWith(checkPath)) {
          findings.push(createFinding(
            "HIGH",
            "VOLUME",
            `Writable System Directory Mount: ${dest}`,
            `Writable mount to system directory ${dest} allows modification of critical files.`,
            "Use read-only mounts where possible: ro, or use tmpfs for temporary data.",
            7.0
          ));
          break;
        }
      }
    }
  }

  // Check for anonymous volumes (potential data persistence issues)
  if (binds.length === 0 && mounts.length === 0) {
    findings.push(createFinding(
      "INFO",
      "VOLUME",
      "No Persistent Storage Defined",
      "Container does not have any volume mounts defined. Data written to the container filesystem will be lost when the container is removed.",
      "Define appropriate volume mounts for persistent data storage if the application needs to persist state.",
      1.0
    ));
  }

  return findings;
}

/**
 * Analyzes network configuration security
 * @param config - Docker inspect configuration
 * @returns Array of network-related findings
 */
function analyzeNetworkConfiguration(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};
  const networkSettings = config.NetworkSettings || {};

  // Check host network mode
  if (hostConfig.NetworkMode === "host") {
    findings.push(createFinding(
      "CRITICAL",
      "NETWORK",
      "Host Network Mode Enabled",
      "Container shares the host's network namespace, giving it access to all host network interfaces, ports, and network stacks. This bypasses network isolation entirely and allows listening on any port.",
      "Use bridge networking (--network=bridge) or user-defined networks. Only use host networking for specific cases like monitoring agents, and ensure the container is otherwise hardened.",
      9.0,
      [
        "https://docs.docker.com/network/host/",
        "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
      ]
    ));

    // Additional context about exposed services
    const exposedPorts = config.Config?.ExposedPorts || {};
    if (Object.keys(exposedPorts).length > 0) {
      findings.push(createFinding(
        "HIGH",
        "NETWORK",
        "Services Exposed on Host Network",
        `${Object.keys(exposedPorts).length} port(s) exposed while using host network mode. These services are directly accessible on the host's network interfaces.`,
        "Ensure only necessary ports are exposed. Bind to localhost (127.0.0.1) when possible. Implement application-level authentication.",
        8.0
      ));
    }
  }

  // Check for excessive port bindings
  const portBindings = hostConfig.PortBindings || {};
  const boundPortCount = Object.keys(portBindings).length;
  if (boundPortCount > 10) {
    findings.push(createFinding(
      "MEDIUM",
      "NETWORK",
      "Excessive Port Exposures",
      `Container exposes ${boundPortCount} ports to the host. Each exposed port increases the attack surface.`,
      "Review and minimize exposed ports. Only expose ports that need external access. Use internal networks for inter-container communication.",
      4.5
    ));
  }

  // Check for binding to all interfaces (0.0.0.0)
  for (const [port, bindings] of Object.entries(portBindings)) {
    const bindingArray = bindings as Array<{ HostIp?: string; HostPort?: string }>;
    if (bindingArray && bindingArray.some(b => b.HostIp === "" || b.HostIp === "0.0.0.0")) {
      findings.push(createFinding(
        "MEDIUM",
        "NETWORK",
        `Port Bound to All Interfaces: ${port}`,
        `Port ${port} is bound to 0.0.0.0 (all interfaces), making it accessible from any network.`,
        "Bind to specific interfaces (127.0.0.1 for local-only) or use reverse proxy with proper access controls.",
        5.0
      ));
    }
  }

  // Check for MAC address considerations in custom networks
  const networks = networkSettings.Networks || {};
  if (Object.keys(networks).length > 1) {
    findings.push(createFinding(
      "INFO",
      "NETWORK",
      "Container Connected to Multiple Networks",
      `Container is connected to ${Object.keys(networks).length} networks. Multiple network attachments increase the attack surface but may be necessary for some architectures.`,
      "Ensure each network connection is necessary. Document the purpose of each network attachment.",
      2.0
    ));
  }

  return findings;
}

/**
 * Analyzes security options and hardening settings
 * @param config - Docker inspect configuration
 * @returns Array of security option findings
 */
function analyzeSecurityOptions(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Check no-new-privileges flag
  const securityOpts = hostConfig.SecurityOpt || [];
  const hasNoNewPrivileges = securityOpts.some(opt => opt.toLowerCase().includes("no-new-privileges"));
  
  if (!hasNoNewPrivileges) {
    findings.push(createFinding(
      "MEDIUM",
      "CONFIG",
      "no-new-privileges Not Set",
      "Container processes can gain additional privileges through setuid/setgid binaries or file capabilities. Without this flag, a compromised process could escalate privileges within the container.",
      "Add --security-opt=no-new-privileges to prevent privilege escalation within the container.",
      5.5,
      [
        "https://docs.docker.com/engine/reference/run/#security-configuration",
        "https://www.kernel.org/doc/html/latest/userspace-api/no_new_privs.html"
      ]
    ));
  }

  // Check read-only root filesystem
  if (hostConfig.ReadonlyRootfs !== true) {
    findings.push(createFinding(
      "MEDIUM",
      "CONFIG",
      "Root Filesystem Not Read-Only",
      "Container has a writable root filesystem. An attacker who compromises the container can modify binaries, install malware, or persist unauthorized changes.",
      "Add --read-only flag. For applications needing to write, use tmpfs mounts for specific directories: --tmpfs=/tmp --tmpfs=/run.",
      5.0,
      [
        "https://docs.docker.com/engine/reference/run/#read-only-filesystem",
        "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-security-context-for-a-pod"
      ]
    ));
  }

  // Check tmpfs mounts for writable directories
  const tmpfs = hostConfig.Tmpfs || {};
  const expectedTmpfs = ["/tmp", "/run", "/var/tmp"];
  const missingTmpfs = expectedTmpfs.filter(dir => !(dir in tmpfs));
  
  if (hostConfig.ReadonlyRootfs === true && missingTmpfs.length > 0) {
    findings.push(createFinding(
      "LOW",
      "CONFIG",
      "Missing Tmpfs for Temporary Directories",
      `With read-only root, these directories should be tmpfs-mounted: ${missingTmpfs.join(", ")}. Applications writing to these locations will fail.`,
      "Add tmpfs mounts: " + missingTmpfs.map(d => `--tmpfs=${d}`).join(" "),
      3.0
    ));
  }

  // Check Seccomp profile
  const seccompProfile = securityOpts.find(opt => opt.toLowerCase().includes("seccomp"));
  if (!seccompProfile) {
    findings.push(createFinding(
      "INFO",
      "CONFIG",
      "Using Default Seccomp Profile",
      "Container is using Docker's default seccomp profile which filters many dangerous syscalls. This is good practice.",
      "Continue using the default seccomp profile. For higher security, consider creating a custom profile tailored to your workload.",
      0,
      [
        "https://docs.docker.com/engine/security/seccomp/",
        "https://github.com/moby/moby/blob/master/profiles/seccomp/default.json"
      ]
    ));
  } else if (seccompProfile.toLowerCase().includes("unconfined") || seccompProfile.toLowerCase().includes("none")) {
    findings.push(createFinding(
      "HIGH",
      "CONFIG",
      "Seccomp Profile Disabled",
      "Seccomp syscall filtering is disabled. Container can make any syscall available to the kernel, significantly increasing the attack surface.",
      "Enable seccomp (default is fine) or create a custom restrictive profile. Never use seccomp=unconfined.",
      7.5,
      [
        "https://docs.docker.com/engine/security/seccomp/#disable-seccomp-for-a-container",
        "https://docs.docker.com/engine/security/seccomp/#profile-syntax"
      ]
    ));
  }

  // Check AppArmor profile
  const appArmorProfile = securityOpts.find(opt => opt.toLowerCase().includes("apparmor"));
  if (appArmorProfile && (appArmorProfile.toLowerCase().includes("unconfined") || appArmorProfile.toLowerCase().includes("disabled"))) {
    findings.push(createFinding(
      "HIGH",
      "CONFIG",
      "AppArmor Profile Disabled",
      "AppArmor mandatory access control is disabled. Container processes are not confined by AppArmor rules.",
      "Enable AppArmor (default profile is fine) or create a custom AppArmor profile for your container.",
      6.5,
      [
        "https://docs.docker.com/engine/security/apparmor/",
        "https://wiki.ubuntu.com/AppArmor"
      ]
    ));
  }

  // Check user namespace remapping
  if (!hostConfig.UsernsMode) {
    findings.push(createFinding(
      "LOW",
      "CONFIG",
      "User Namespace Remapping Not Enabled",
      "Container processes run as real UIDs on the host. If the container is compromised, processes run as their actual host UID.",
      "Consider enabling user namespace remapping (--userns-remap) to isolate container UIDs from host UIDs.",
      3.5,
      [
        "https://docs.docker.com/engine/security/userns-remap/"
      ]
    ));
  }

  // Check SELinux context (if applicable)
  const selinuxContext = securityOpts.find(opt => opt.includes("label:") || opt.includes(":z") || opt.includes(":Z"));
  if (!selinuxContext) {
    findings.push(createFinding(
      "INFO",
      "CONFIG",
      "No SELinux Label Specified",
      "No SELinux security label was specified for container files. On SELinux-enabled systems, this means container files inherit the default context.",
      "On SELinux systems, consider adding :Z or :z to volume mounts for automatic labeling.",
      1.0
    ));
  }

  return findings;
}

/**
 * Analyzes resource limit configurations
 * @param config - Docker inspect configuration
 * @returns Array of resource-related findings
 */
function analyzeResourceLimits(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Check memory limit
  if (!hostConfig.Memory || hostConfig.Memory === 0) {
    findings.push(createFinding(
      "MEDIUM",
      "CONFIG",
      "No Memory Limit Set",
      "Container can consume unlimited host memory. A compromised container or buggy application could exhaust host memory, causing denial of service for all containers and host processes.",
      "Set memory limits: --memory=\"512m\" or --memory=\"1g\". Also consider setting memory-swap limit.",
      6.0,
      [
        "https://docs.docker.com/engine/reference/run/#memory-update-constraints",
        "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"
      ]
    ));
  }

  // Check CPU limit
  if (!hostConfig.NanoCpus && !hostConfig.CpuShares) {
    findings.push(createFinding(
      "MEDIUM",
      "CONFIG",
      "No CPU Limit Set",
      "Container can consume unlimited CPU resources. A crypto-mining malware or busy loop could starve other workloads.",
      "Set CPU limits: --cpus=\"1.5\" or --cpu-quota=50000. Consider also setting cpu-shares for relative scheduling priority.",
      5.0
    ));
  }

  // Check PID limit
  if (!hostConfig.PidsLimit || hostConfig.PidsLimit === 0) {
    findings.push(createFinding(
      "MEDIUM",
      "CONFIG",
      "No PID Limit Set",
      "Container can fork unlimited processes. A fork bomb could exhaust the host's PID space, preventing new process creation system-wide.",
      "Set PID limit: --pids-limit=100. Typical applications rarely need more than 50-100 processes.",
      6.5,
      [
        "https://docs.docker.com/engine/reference/run/#process-limits---pids-limit",
        "https://kubernetes.io/docs/concepts/policy/pid-limiting/"
      ]
    ));
  }

  // Check file descriptor limits
  const ulimits = hostConfig.Ulimits || [];
  const nofileLimit = ulimits.find(u => u.Name.toLowerCase() === "nofile");
  if (!nofileLimit) {
    findings.push(createFinding(
      "LOW",
      "CONFIG",
      "No File Descriptor Limit Set",
      "Container uses the default (often unlimited) file descriptor limit. Could contribute to resource exhaustion.",
      "Set ulimit for nofiles: --ulimit nofile=1024:4096",
      3.5
    ));
  }

  // Check restart policy (availability concern)
  const restartPolicy = hostConfig.RestartPolicy;
  if (!restartPolicy || restartPolicy.Name === "no" || restartPolicy.Name === "") {
    findings.push(createFinding(
      "INFO",
      "CONFIG",
      "No Restart Policy Set",
      "Container will not automatically restart on failure. This may affect availability for production workloads.",
      "Set an appropriate restart policy: --restart=unless-stopped or --restart=on-failure:5",
      2.0
    ));
  }

  return findings;
}

// ============================================================================
// Image Security Analysis Module
// ============================================================================

/**
 * Analyzes base image security posture
 * @param imageConfig - Image configuration object
 * @returns Array of image-related findings
 */
function analyzeBaseImage(imageConfig: ImageConfig): Finding[] {
  const findings: Finding[] = [];

  // Get image tags
  const repoTags = imageConfig.repoTags || [];
  const primaryTag = repoTags[0] || "unknown";
  const baseImage = extractBaseImage(primaryTag);
  const version = extractImageVersion(primaryTag);

  // Look up base image info
  const imageInfo = BASE_IMAGE_DB[baseImage];
  
  if (imageInfo) {
    findings.push(createFinding(
      "INFO",
      "IMAGE",
      `Base Image Identified: ${baseImage}`,
      `Container uses ${imageInfo.distro} base image (${version || 'latest'}). Package manager: ${imageInfo.pkgManager}.`,
      `Considerations: ${imageInfo.considerations.join("; ")}`,
      imageInfo.defaultRisk / 10,
      []
    ));

    // Check for known vulnerable versions
    for (const vuln of VULNERABLE_VERSIONS) {
      if (vuln.image === baseImage && vuln.versionPattern.test(version)) {
        findings.push(createFinding(
          vuln.cvss >= 9 ? "CRITICAL" : "HIGH",
          "IMAGE",
          `Known Vulnerable Base Image Version: ${baseImage}:${version}`,
          vuln.desc + ` (${vuln.cve})`,
          `Upgrade to a patched version of ${baseImage}. Check the vendor's security advisories for the latest stable release.`,
          vuln.cvss,
          [`https://cve.mitre.org/cgi-bin/cvename.cgi?name=${vuln.cve}`]
        ));
      }
    }
  } else {
    findings.push(createFinding(
      "MEDIUM",
      "IMAGE",
      `Unknown Base Image: ${baseImage}`,
      `Base image "${baseImage}" is not in the known image database. Unable to assess its security posture automatically.`,
      "Verify the base image comes from a trusted source. Check for recent security updates. Prefer official images from Docker Hub or trusted registries.",
      4.5
    ));
  }

  // Check for 'latest' tag
  if (version === "latest" || !version) {
    findings.push(createFinding(
      "MEDIUM",
      "IMAGE",
      "Using 'latest' Tag",
      "Image uses the 'latest' tag which is mutable and can point to different versions over time. This makes reproducible builds difficult and can introduce unexpected changes.",
      "Pin to a specific version tag: e.g., nginx:1.21.6-alpine. Use semantic versioning for predictable updates.",
      5.0,
      [
        "https://vsupalovich.com/docker-image-tagging-best-practices/",
        "https://pythonspeed.com/articles/docker-tagging-best-practices/"
      ]
    ));
  }

  // Check architecture
  if (imageConfig.architecture) {
    const arch = imageConfig.architecture.toLowerCase();
    if (arch === "arm64" || arch === "aarch64") {
      findings.push(createFinding(
        "INFO",
        "IMAGE",
        `ARM64 Architecture Detected`,
        "Image is built for ARM64/aarch64 architecture. Ensure this matches your target deployment platform.",
        "Build multi-architecture images if deploying to mixed environments.",
        1.0
      ));
    }
  }

  // Check OS
  if (imageConfig.os === "windows") {
    findings.push(createFinding(
      "MEDIUM",
      "IMAGE",
      "Windows-Based Image",
      "Container is based on Windows. Windows containers have different security considerations and generally larger attack surfaces.",
      "Ensure Windows containers follow Microsoft's security best practices. Keep base images updated.",
      4.0
    ));
  }

  // Check image age
  if (imageConfig.created) {
    const createdDate = new Date(imageConfig.created);
    const ageInDays = (Date.now() - createdDate.getTime()) / (1000 * 60 * 60 * 24);
    
    if (ageInDays > 365) {
      findings.push(createFinding(
        "MEDIUM",
        "IMAGE",
        "Potentially Outdated Image",
        `Image was created approximately ${Math.round(ageInDays)} days ago. Older images may contain unpatched vulnerabilities.`,
        "Rebuild the image with updated base images and dependencies regularly.",
        5.5
      ));
    }
  }

  return findings;
}

/**
 * Simulates package vulnerability detection based on version patterns
 * Note: In production, this would integrate with vulnerability databases like NVD, GitHub Advisory Database
 * @param imageConfig - Image configuration
 * @returns Array of vulnerability findings
 */
function analyzePackageVulnerabilities(imageConfig: ImageConfig): Finding[] {
  const findings: Finding[] = [];

  // Extract version hints from history and labels
  const history = imageConfig.history || [];
  const labels = imageConfig.config?.Labels || {};
  
  // Look for package installation commands in history
  const installCommands = history
    .filter(h => h.created_by)
    .map(h => h.created_by!)
    .join("\n");

  // Check for common package installations
  for (const pkg of CRITICAL_PACKAGES) {
    // Try to find version mentions in history
    const versionPatterns = [
      new RegExp(`${pkg.name}[=:_-]?([\\d.]+)`, "gi"),
      new RegExp(`install.*${pkg.name}.*?([\\d.]+)`, "gi"),
    ];

    for (const pattern of versionPatterns) {
      const match = pattern.exec(installCommands);
      if (match && match[1]) {
        const version = match[1];
        
        // Check against known vulnerable versions
        for (const vuln of pkg.patterns) {
          if (vuln.version.test(version)) {
            findings.push(createFinding(
              vuln.cvss >= 9 ? "CRITICAL" : "HIGH",
              "IMAGE",
              `Known Vulnerable Package Version: ${pkg.name}@${version}`,
              `${vuln.desc} (${vuln.cve})`,
              `Upgrade ${pkg.name} to a patched version. Refer to the vendor's security advisory for the minimum safe version.`,
              vuln.cvss,
              [
                `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${vuln.cve}`,
                `https://nvd.nist.gov/vuln/detail/${vuln.cve}`
              ]
            ));
          }
        }
      }
    }
  }

  // Check for outdated package indicators
  const outdatedIndicators = [
    { pattern: /apt-get\s+install/gi, name: "APT packages", hint: "Run apt-get update before installing" },
    { pattern: /apk\s+add/gi, name: "APK packages", hint: "Run apk update before adding" },
    { pattern: /yum\s+install/gi, name: "YUM packages", hint: "Run yum update -y before installing" },
    { pattern: /pip\s+install/gi, name: "Python packages", hint: "Pin versions and use requirements.txt" },
    { pattern: /npm\s+install/gi, name: "NPM packages", hint: "Use package-lock.json and audit dependencies" },
  ];

  for (const indicator of outdatedIndicators) {
    if (indicator.pattern.test(installCommands)) {
      findings.push(createFinding(
        "LOW",
        "IMAGE",
        `Package Installation Detected: ${indicator.name}`,
        `${indicator.name} are being installed during image build. Ensure these are pinned to specific versions and regularly audited for vulnerabilities.`,
        indicator.hint,
        3.0,
        [
          "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#run-as-rootless",
          "https://owasp.org/www-project-vulnerability-management/"
        ]
      ));
      break; // Only report once for package installs
    }
  }

  return findings;
}

/**
 * Detects secrets in various inputs
 * @param input - Secrets detection input
 * @returns Array of secret-related findings
 */
function detectSecrets(input: SecretsInput): Finding[] {
  const findings: Finding[] = [];

  // Check environment variables for secret names
  if (input.environmentVariables) {
    for (const [envName, envValue] of Object.entries(input.environmentVariables)) {
      // Check if variable name suggests it contains a secret
      for (const secretPattern of SECRET_ENV_NAMES) {
        if (secretPattern.pattern.test(envName)) {
          const maskedValue = envValue ? `${envValue.substring(0, 3)}...${envValue.substring(envValue.length - 2)}` : "(empty)";
          
          findings.push(createFinding(
            secretPattern.severity,
            "SECRETS",
            `Potential Secret in Environment Variable: ${envName}`,
            `Environment variable "${envName}" matches a known secret pattern. Value appears to be: ${maskedValue}`,
            "Use Docker secrets, Kubernetes secrets, or a secrets management solution (HashiCorp Vault, AWS Secrets Manager). Never pass secrets as environment variables.",
            secretPattern.severity === "CRITICAL" ? 9.0 : 7.0,
            [
              "https://docs.docker.com/engine/swarm/secrets/",
              "https://kubernetes.io/docs/concepts/configuration/secret/"
            ]
          ));
          break;
        }
      }

      // Check variable value for secret patterns
      if (envValue && envValue.length > 8) {
        for (const secretPattern of SECRET_PATTERNS) {
          const matches = envValue.match(secretPattern.pattern);
          if (matches && matches.length > 0) {
            findings.push(createFinding(
              secretPattern.severity,
              "SECRETS",
              `${secretPattern.name} Detected in Environment Variable ${envName}`,
              `Found pattern matching ${secretPattern.name} in value of ${envName}. This could be a hardcoded credential or token.`,
              "Rotate the exposed credential immediately. Use proper secrets management. Audit access logs for unauthorized usage.",
              secretPattern.cvss,
              [
                "https://owasp.org/www-project-secrets-management/",
                "https://github.com/djanowski/inch"
              ]
            ));
          }
        }
      }
    }
  }

  // Check Dockerfile content for secrets
  if (input.dockerfileContent) {
    const dockerfileLines = input.dockerfileContent.split("\n");
    
    for (let i = 0; i < dockerfileLines.length; i++) {
      const line = dockerfileLines[i];
      
      // Check ENV instructions for secrets
      if (line.trim().toUpperCase().startsWith("ENV ")) {
        for (const secretPattern of SECRET_PATTERNS) {
          if (secretPattern.pattern.test(line)) {
            findings.push(createFinding(
              secretPattern.severity,
              "SECRETS",
              `${secretPattern.name} Found in Dockerfile (Line ${i + 1})`,
              `Potential ${secretPattern.name} detected in ENV instruction. Secrets in Dockerfiles end up in image layers and history.`,
              "Remove secrets from Dockerfile. Use build-time secrets (--secret), multi-stage builds, or runtime secret injection.",
              secretPattern.cvss,
              [
                "https://docs.docker.com/build/building/variables/#-build-secrets-and-forwarding",
                "https://docs.docker.com/develop/develop-images/multi-stage-build/"
              ]
            ));
          }
        }
      }

      // Check for ADD/COPY of sensitive files
      const sensitiveFilePatterns = [
        /\.pem/i, /\.key/i, /\.p12/i, /\.pfx/i,
        /id_rsa/i, /id_dsa/i, /id_ecdsa/i, /id_ed25519/i,
        /\.env/i, /credentials/i, /secrets?\./i,
        /\.htpasswd/i, /shadow/i, /passwd/i
      ];

      if (/(ADD|COPY)\s+/i.test(line)) {
        for (const filePattern of sensitiveFilePatterns) {
          if (filePattern.test(line)) {
            findings.push(createFinding(
              "HIGH",
              "SECRETS",
              `Sensitive File in Dockerfile (Line ${i + 1})`,
              `Line appears to copy/add a potentially sensitive file matching pattern: ${filePattern.source}`,
              "Ensure sensitive files are not included in the final image. Use .dockerignore, multi-stage builds, or runtime mounts.",
              7.5
            ));
          }
        }
      }
    }
  }

  // Check entrypoint script for secrets
  if (input.entrypointScript) {
    for (const secretPattern of SECRET_PATTERNS) {
      const matches = input.entrypointScript.match(secretPattern.pattern);
      if (matches && matches.length > 0) {
        findings.push(createFinding(
          secretPattern.severity,
          "SECRETS",
          `${secretPattern.name} Found in Entrypoint Script`,
          `Detected ${secretPattern.name} pattern in entrypoint/init script. Scripts are often stored in images and can be extracted.`,
          "Move secrets out of scripts. Use environment variable injection at runtime or secrets management solutions.",
          secretPattern.cvss
        ));
      }
    }
  }

  // Check build args for secrets
  if (input.buildArgs) {
    for (const [argName, argValue] of Object.entries(input.buildArgs)) {
      if (argValue && argValue.length > 8) {
        for (const secretPattern of SECRET_PATTERNS) {
          if (secretPattern.pattern.test(argValue)) {
            findings.push(createFinding(
              secretPattern.severity,
              "SECRETS",
              `${secretPattern.name} in Build Argument: ${argName}`,
              `Build argument "${argName}" contains a pattern matching ${secretPattern.name}. Build args may appear in image metadata.`,
              "Don't pass secrets as build arguments. Use build secrets or inject at runtime.",
              secretPattern.cvss
            ));
          }
        }
      }
    }
  }

  return findings;
}

/**
 * Analyzes Dockerfile best practices
 * @param imageConfig - Image configuration
 * @param dockerfileContent - Optional Dockerfile content
 * @returns Array of best practice findings
 */
function analyzeDockerfileBestPractices(imageConfig: ImageConfig, dockerfileContent?: string): Finding[] {
  const findings: Finding[] = [];

  // Check if running as root
  const user = imageConfig.config?.User;
  if (!user || user === "root" || user === "0") {
    findings.push(createFinding(
      "HIGH",
      "BEST_PRACTICE",
      "Container Runs as Root",
      "Container is configured to run as root (USER directive not set or set to root). If the container is compromised, the attacker has root privileges within the container, facilitating escape and lateral movement.",
      "Add USER directive to Dockerfile: USER appuser. Create and use a non-root user in your image.",
      7.5,
      [
        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user",
        "https://snyk.io/blog/10-docker-image-security-best-practices/"
      ]
    ));
  }

  // Check health check
  if (!imageConfig.config?.Healthcheck) {
    findings.push(createFinding(
      "MEDIUM",
      "BEST_PRACTICE",
      "No Health Check Defined",
      "Container does not have a HEALTHCHECK instruction. Without health checks, orchestrators cannot determine if the container is actually healthy.",
      "Add HEALTHCHECK instruction to Dockerfile: HEALTHCHECK --interval=30s CMD curl -f http://localhost:8080/health || exit 1",
      4.5,
      [
        "https://docs.docker.com/engine/reference/builder/#healthcheck",
        "https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/"
      ]
    ));
  }

  // Analyze Dockerfile content if provided
  if (dockerfileContent) {
    const lines = dockerfileContent.split("\n");
    let hasCopy = false;
    let hasAdd = false;
    let runCount = 0;
    let hasLatest = false;

    for (const line of lines) {
      const trimmed = line.trim();
      
      // Check COPY vs ADD
      if (trimmed.toUpperCase().startsWith("COPY ")) {
        hasCopy = true;
      }
      if (trimmed.toUpperCase().startsWith("ADD ")) {
        hasAdd = true;
        // Check if ADD is used for remote URLs (bad practice)
        if (/ADD\s+https?:\/\//i.test(trimmed)) {
          findings.push(createFinding(
            "MEDIUM",
            "BEST_PRACTICE",
            "ADD Used for Remote URL Download",
            "ADD instruction is used to download from a remote URL. This is discouraged because it makes builds less reproducible and the digest isn't verified.",
            "Use RUN curl or RUN wget instead, preferably with checksum verification.",
            4.0
          ));
        }
      }

      // Count RUN instructions
      if (trimmed.toUpperCase().startsWith("RUN ")) {
        runCount++;
      }

      // Check for 'latest' tag
      if (/FROM\s+.*:\s*latest\s*$/im.test(trimmed) || /^FROM\s+\w+$/im.test(trimmed)) {
        hasLatest = true;
      }

      // Check for apt-get/yum without clean
      if (/(apt-get|apk|yum|dnf)/i.test(trimmed) && /install/i.test(trimmed)) {
        if (!/clean/i.test(trimmed) && !/no-cache/i.test(trimmed)) {
          // Look ahead for cleanup in next few lines
          const lineIndex = lines.indexOf(line);
          const nextFewLines = lines.slice(lineIndex + 1, lineIndex + 4).join("\n");
          if (!/clean/i.test(nextFewLines) && !/no-cache/i.test(nextFewLines)) {
            findings.push(createFinding(
              "LOW",
              "BEST_PRACTICE",
              "Package Cache Not Cleaned",
              "Package manager cache is not being cleaned after installation, resulting in larger image size.",
              "Clean package cache in same RUN command: apt-get install ... && rm -rf /var/lib/apt/lists/*",
              2.5
            ));
          }
        }
      }
    }

    // Report COPY vs ADD preference
    if (hasAdd && !hasCopy) {
      findings.push(createFinding(
        "INFO",
        "BEST_PRACTICE",
        "Consider Using COPY Instead of ADD",
        "Dockerfile uses ADD but not COPY. COPY is preferred for simple file copying as its behavior is more transparent.",
        "Use COPY for local file copying. Reserve ADD for auto-extraction of tarballs.",
        1.5
      ));
    }

    // Report too many RUN instructions
    if (runCount > 10) {
      findings.push(createFinding(
        "LOW",
        "BEST_PRACTICE",
        "Many RUN Instructions (Layer Optimization)",
        `Dockerfile has ${runCount} RUN instructions. Each RUN creates a new layer, increasing image size and build time.`,
        "Combine related RUN commands using && to reduce layers. Order from least to most frequently changing.",
        3.0
      ));
    }

    // Report latest tag usage
    if (hasLatest) {
      findings.push(createFinding(
        "MEDIUM",
        "BEST_PRACTICE",
        "'latest' Tag Used in FROM Instruction",
        "Base image uses 'latest' tag which is unstable and can change unexpectedly.",
        "Pin to a specific version: FROM nginx:1.21.6-alpine",
        5.0
      ));
    }
  }

  // Check for working directory
  if (!imageConfig.config?.WorkingDir) {
    findings.push(createFinding(
      "INFO",
      "BEST_PRACTICE",
      "Working Directory Not Set",
      "No WORKDIR instruction found. Default working directory is root (/).",
      "Set WORKDIR to your application directory: WORKDIR /app",
      1.5
    ));
  }

  // Check for stop signal
  if (!imageConfig.config?.StopSignal) {
    findings.push(createFinding(
      "INFO",
      "BEST_PRACTICE",
      "Stop Signal Not Explicitly Set",
      "Container uses default stop signal. Some applications benefit from custom stop signals for graceful shutdown.",
      "Set STOPSIGNAL if your application needs special shutdown handling: STOPSIGNAL SIGTERM",
      1.0
    ));
  }

  return findings;
}

// ============================================================================
// Runtime Security Checks Module
// ============================================================================

/**
 * Analyzes container escape vectors
 * @param config - Docker inspect configuration
 * @returns Array of escape-related findings
 */
function analyzeEscapeVectors(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Check for privileged + dangerous mount combination (most dangerous)
  const isPrivileged = hostConfig.Privileged === true;
  const binds = hostConfig.Binds || [];
  const mounts = hostConfig.Mounts || [];
  const allMountPaths = [...binds.map(b => b.split(":")[0]), ...mounts.map(m => m.Source || "")];
  
  const hasDockerSocket = allMountPaths.some(p => p.includes("docker.sock"));
  const hasRootMount = allMountPaths.some(p => p === "/" || p.endsWith(":/"));

  if (isPrivileged && (hasDockerSocket || hasRootMount)) {
    findings.push(createFinding(
      "CRITICAL",
      "ESCAPE",
      "Critical Escape Vector: Privileged + Dangerous Mount",
      "Container runs in privileged mode AND has access to either the Docker socket or host root filesystem. This combination provides trivial host compromise - an attacker gains immediate root access to the entire host.",
      "IMMEDIATE ACTION REQUIRED: Remove privileged mode and dangerous mounts. This configuration is equivalent to running directly on the host.",
      10.0,
      [
        "https://blog.trailofbits.com/understanding-docker-container-escapes/",
        "https://fedoramagazine.org/container-security-what-happens-if-you-break-out/"
      ]
    ));
  }

  // Docker socket access (even without privileged)
  if (hasDockerSocket) {
    findings.push(createFinding(
      "CRITICAL",
      "ESCAPE",
      "Docker Socket Access - Host Takeover Risk",
      "Container has access to the Docker daemon socket. This allows full control of the Docker daemon, including container creation on the host, privilege escalation, and data exfiltration.",
      "NEVER mount docker.sock into application containers. Use Docker SDK/API with TLS authentication if container management is needed.",
      9.8,
      [
        "https://falconite.nl/2019/05/30/abusing-docker-api-socket/",
        "https://blog.cloudflare.com/securing-cloudflare-part-3-making-docker-secure/"
      ]
    ));
  }

  // Namespace escape indicators
  const capAdd = hostConfig.CapAdd || [];
  const dangerousForEscape = ["CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE"];
  const hasDangerousCaps = dangerousForEscape.some(c => capAdd.map(x => x.toUpperCase()).includes(c));

  if (hasDangerousCaps && !isPrivileged) {
    findings.push(createFinding(
      "HIGH",
      "ESCAPE",
      "Capabilities Present That Aid Container Escape",
      "Container has capabilities that are commonly used in container escape techniques: " +
        capAdd.filter(c => dangerousForEscape.includes(c.toUpperCase())).join(", "),
      "Remove these capabilities unless absolutely necessary. Review CIS Docker Benchmark for guidance on capability management.",
      8.0,
      [
        "https://github.com/cyberark/Kubeletmein",
        "https://blog.paloaltonetworks.com/2021/01/understanding-container-escape/"
      ]
    ));
  }

  // Check for runc overlayfs vulnerability (CVE-2019-5736)
  // This affected runc < 1.0-rc93, Docker < 18.09.2
  if (config.Config?.Labels) {
    const dockerVersion = config.Config.Labels["org.opencontainers.image.version"] ||
                          config.Config.Labels["version"] ||
                          "";
    
    // Simple heuristic - warn if we can detect old versions
    if (dockerVersion && /^1\.(?:[0-9]|1[0-2])\./.test(dockerVersion)) {
      findings.push(createFinding(
        "HIGH",
        "ESCAPE",
        "Potential CVE-2019-5736 Exposure (runc Overlayfs)",
        "Container may be running on a Docker/runc version vulnerable to CVE-2019-5736, which allows container escape by overwriting the runc binary on disk.",
        "Update Docker to v18.09.2+ and runc to v1.0-rc93+. Apply patches immediately if running older versions.",
        8.8,
        [
          "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-5736",
          "https://blog.feistyduck.com/2019/02/cve-2019-5736-runc-container-escape.html"
        ]
      ));
    }
  }

  // Syscall exploitation potential (if seccomp disabled)
  const securityOpts = hostConfig.SecurityOpt || [];
  const seccompDisabled = securityOpts.some(o => o.toLowerCase().includes("seccomp") && 
    (o.toLowerCase().includes("unconfined") || o.toLowerCase().includes("none")));
  
  if (seccompDisabled && (isPrivileged || hasDangerousCaps)) {
    findings.push(createFinding(
      "CRITICAL",
      "ESCAPE",
      "Syscall Exploitation Surface Maximized",
      "Seccomp filtering is disabled AND container has elevated privileges. Attackers can use any kernel syscall for exploitation, including unshare(), mount(), and others commonly used in escape exploits.",
      "Enable seccomp profiling immediately. At minimum, use the default Docker seccomp profile.",
      9.5,
      [
        "https://docs.docker.com/engine/security/seccomp/",
        "https://lwn.net/Articles/689399/"
      ]
    ));
  }

  return findings;
}

/**
 * Analyzes side-channel attack indicators
 * @param config - Docker inspect configuration
 * @returns Array of side-channel findings
 */
function analyzeSideChannelIndicators(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];
  const hostConfig = config.HostConfig || {};

  // Check for resource exhaustion vectors
  const hasNoMemLimit = !hostConfig.Memory || hostConfig.Memory === 0;
  const hasNoCPULimit = !hostConfig.NanoCpus && !hostConfig.CpuShares;
  const hasNoPIDLimit = !hostConfig.PidsLimit || hostConfig.PidsLimit === 0;

  // Fork bomb potential
  if (hasNoPIDLimit && hasNoMemLimit) {
    findings.push(createFinding(
      "MEDIUM",
      "RUNTIME",
      "Fork Bomb / Resource Exhaustion Potential",
      "Container has no PID or memory limits. A fork bomb (:(){ :|:& };:) or memory allocation loop could exhaust host resources, affecting all containers and host processes.",
      "Set both memory and PID limits: --memory=\"512m\" --pids-limit=100",
      6.5,
      [
        "https://en.wikipedia.org/wiki/Fork_bomb",
        "https://docs.docker.com/engine/reference/commandline/run/#resources"
      ]
    ));
  }

  // CPU covert channel potential (shared CPU without limits)
  if (hasNoCPULimit) {
    findings.push(createFinding(
      "LOW",
      "RUNTIME",
      "CPU Covert Channel Potential",
      "Without CPU limits, a malicious container could perform timing-based side-channel attacks against co-located containers sharing the same CPU cores.",
      "Set CPU limits and consider CPU pinning for sensitive workloads: --cpus=\"1.5\" --cpuset-cpus=0,1",
      3.5,
      [
        "https://arxiv.org/abs/1809.03778",
        "https://www.usenix.org/system/files/sec20-bolze.pdf"
      ]
    ));
  }

  // Cache timing attack surface
  if (hostConfig.NetworkMode === "host") {
    findings.push(createFinding(
      "MEDIUM",
      "RUNTIME",
      "Increased Side-Channel Attack Surface (Host Network)",
      "Host network mode increases exposure to network-based side-channel attacks, including cache timing attacks against cryptographic operations.",
      "Use isolated network namespaces. Implement constant-time cryptography in sensitive operations.",
      4.5
    ));
  }

  // Shared hardware concerns
  if (hostConfig.Privileged === true) {
    findings.push(createFinding(
      "HIGH",
      "RUNTIME",
      "Hardware-Level Attacks Possible",
      "Privileged containers can access hardware directly, enabling Spectre/Meltdown-style attacks against the hypervisor or other VMs/containers.",
      "Never run untrusted workloads in privileged mode. Update host kernel for speculative execution mitigations.",
      7.0,
      [
        "https://spectreattack.com/",
        "https://meltdownattack.com/"
      ]
    ));
  }

  return findings;
}

/**
 * Analyzes process-level security
 * @param config - Docker inspect configuration
 * @returns Array of process security findings
 */
function analyzeProcessSecurity(config: DockerInspectConfig): Finding[] {
  const findings: Finding[] = [];

  // Check running user
  const user = config.Config?.User;
  if (!user || user === "root" || user === "0") {
    findings.push(createFinding(
      "HIGH",
      "RUNTIME",
      "Process Running as Root",
      "Container processes run as root (uid 0). Any compromise gives attacker root access within the container, simplifying privilege escalation and container escape.",
      "Configure container to run as non-root user: USER 1000 or add --user=1000:1000 at runtime.",
      7.5,
      [
        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user",
        "https://snyk.io/blog/10-docker-image-security-best-practices/"
      ]
    ));
  }

  // Check for shell availability (indicates debug tools present)
  const cmd = config.Config?.Cmd;
  const entrypoint = config.Config?.Entrypoint;
  const cmdStr = JSON.stringify(cmd) + JSON.stringify(entrypoint);
  
  if (/sh$|bash$|\/bin\/sh|\/bin\/bash/i.test(cmdStr)) {
    findings.push(createFinding(
      "INFO",
      "RUNTIME",
      "Shell Available in Container",
      "Container appears to have shell access (sh/bash in CMD or ENTRYPOINT). While useful for debugging, shells provide attackers with a convenient environment if they gain access.",
      "For production, consider using exec form of ENTRYPOINT directly calling your application. Keep shell images for development only.",
      2.0
    ));
  }

  // Check for writable system directories (would need actual container inspection)
  // This is a heuristic based on configuration
  const hostConfig = config.HostConfig || {};
  if (hostConfig.ReadonlyRootfs !== true) {
    findings.push(createFinding(
      "MEDIUM",
      "RUNTIME",
      "Writable Root Filesystem",
      "Container has writable root filesystem. An attacker can modify system binaries, install backdoors, and persist malware.",
      "Use read-only root filesystem with tmpfs for writable paths: --read-only --tmpfs=/tmp --tmpfs=/run",
      5.5
    ));

    // Specific warning about writable system dirs
    findings.push(createFinding(
      "MEDIUM",
      "RUNTIME",
      "System Directories Are Writable",
      "With writable root, directories like /usr/bin, /etc, and /lib can be modified. This enables binary replacement attacks.",
      "Enable read-only root or use security modules (AppArmor/SELinux) to restrict writes to system paths.",
      5.0
    ));
  }

  // SUID binary presence (heuristic - would need actual fs inspection)
  // We note this as informational since we can't inspect the actual container FS
  findings.push(createFinding(
    "INFO",
    "RUNTIME",
    "SUID Binary Audit Recommended",
    "Cannot verify SUID binary presence without container access. Recommend auditing for unnecessary SUID binaries: find / -perm -4000 -type f 2>/dev/null",
    "Audit container for SUID binaries. Remove unnecessary ones. Consider using distroless images which have no SUID binaries.",
    1.5,
    [
      "https://linux.die.net/man/1/find",
      "https://github.com/GoogleContainerTools/distroless"
    ]
  ));

  // Check PID 1 process handling
  if (cmd && typeof cmd === "object" && cmd.length > 0) {
    const mainCmd = cmd[0];
    if (mainCmd && /(java|python|node|ruby|php)/i.test(mainCmd)) {
      findings.push(createFinding(
        "INFO",
        "RUNTIME",
        "Application as PID 1",
        "Application runs directly as PID 1. Most applications don't handle SIGTERM properly as PID 1, leading to ungraceful shutdowns.",
        "Use dumb-init, tini, or similar init systems: ENTRYPOINT ['tini', '--', 'your-app']",
        2.5,
        [
          "https://github.com/Yelp/dumb-init",
          "https://github.com/krallin/tini"
        ]
      ));
    }
  }

  return findings;
}

// ============================================================================
// Main Scan Functions
// ============================================================================

/**
 * Performs comprehensive container configuration scan
 * @param config - Docker inspect output
 * @returns Complete scan results
 */
function scanConfiguration(config: DockerInspectConfig): ScanResult {
  const startTime = Date.now();
  const containerId = config.Id || config.Config?.Hostname || "unknown";
  
  const findings: Finding[] = [
    ...analyzePrivilegeEscalation(config),
    ...analyzeVolumeMounts(config),
    ...analyzeNetworkConfiguration(config),
    ...analyzeSecurityOptions(config),
    ...analyzeResourceLimits(config),
    ...analyzeEscapeVectors(config),
    ...analyzeSideChannelIndicators(config),
    ...analyzeProcessSecurity(config),
  ];

  // Deduplicate findings by title (keep highest severity)
  const uniqueFindings = deduplicateFindings(findings);

  return {
    containerId,
    riskScore: calculateRiskScore(uniqueFindings),
    findings: uniqueFindings,
    summary: generateSummary(uniqueFindings),
    timestamp: new Date().toISOString(),
    scanDuration: Date.now() - startTime
  };
}

/**
 * Performs comprehensive image security analysis
 * @param imageConfig - Image configuration
 * @param dockerfileContent - Optional Dockerfile content
 * @returns Complete scan results
 */
function scanImage(imageConfig: ImageConfig, dockerfileContent?: string): ScanResult {
  const startTime = Date.now();
  const containerId = imageConfig.id || imageConfig.repoTags?.[0] || "unknown";
  
  const findings: Finding[] = [
    ...analyzeBaseImage(imageConfig),
    ...analyzePackageVulnerabilities(imageConfig),
    ...detectSecrets({
      environmentVariables: {},
      dockerfileContent,
      entrypointScript: undefined,
      buildArgs: {}
    }),
    ...analyzeDockerfileBestPractices(imageConfig, dockerfileContent),
  ];

  // Deduplicate findings
  const uniqueFindings = deduplicateFindings(findings);

  return {
    containerId,
    riskScore: calculateRiskScore(uniqueFindings),
    findings: uniqueFindings,
    summary: generateSummary(uniqueFindings),
    timestamp: new Date().toISOString(),
    scanDuration: Date.now() - startTime
  };
}

/**
 * Performs dedicated secrets detection
 * @param input - Secrets detection input
 * @returns Scan results focused on secrets
 */
function detectSecretsScan(input: SecretsInput): ScanResult {
  const startTime = Date.now();
  
  const findings = detectSecrets(input);
  const uniqueFindings = deduplicateFindings(findings);

  return {
    containerId: "secrets-scan",
    riskScore: calculateRiskScore(uniqueFindings),
    findings: uniqueFindings,
    summary: generateSummary(uniqueFindings),
    timestamp: new Date().toISOString(),
    scanDuration: Date.now() - startTime
  };
}

/**
 * Deduplicates findings, keeping the highest severity version
 * @param findings - Array of findings
 * @returns Deduplicated findings
 */
function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Map<string, Finding>();
  
  for (const finding of findings) {
    const key = `${finding.category}:${finding.title}`;
    const existing = seen.get(key);
    
    if (!existing) {
      seen.set(key, finding);
    } else {
      // Keep the one with higher severity
      const severityOrder: Record<Severity, number> = {
        CRITICAL: 5,
        HIGH: 4,
        MEDIUM: 3,
        LOW: 2,
        INFO: 1
      };
      
      if (severityOrder[finding.severity] > severityOrder[existing.severity]) {
        seen.set(key, finding);
      }
    }
  }
  
  return Array.from(seen.values());
}

// ============================================================================
// Checklist and Best Practices Data
// ============================================================================

/** Container security checklist items */
interface ChecklistItem {
  id: string;
  category: string;
  check: string;
  description: string;
  severity: Severity;
  cisReference?: string;
  remediation: string;
}

/** Returns the container security checklist */
function getSecurityChecklist(): ChecklistItem[] {
  return [
    // Privilege & Access Control
    {
      id: "CHK-001",
      category: "Privilege & Access",
      check: "Avoid --privileged flag",
      description: "Containers should never run with the --privileged flag as it disables all security mechanisms",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 5.4",
      remediation: "Remove --privileged flag. Use specific capabilities if needed."
    },
    {
      id: "CHK-002",
      category: "Privilege & Access",
      check: "Don't run as root",
      description: "Containers should run as a non-root user to limit the impact of a container compromise",
      severity: "HIGH",
      cisReference: "CIS Docker Benchmark 5.5",
      remediation: "Add USER directive to Dockerfile or use --user flag at runtime."
    },
    {
      id: "CHK-003",
      category: "Privilege & Access",
      check: "Drop all capabilities",
      description: "Start with no capabilities and add only what's needed",
      severity: "HIGH",
      cisReference: "CIS Docker Benchmark 5.1-5.3",
      remediation: "Use --cap-drop=all and selectively add required capabilities."
    },
    {
      id: "CHK-004",
      category: "Privilege & Access",
      check: "Set no-new-privileges",
      description: "Prevent processes from gaining new privileges via setuid/setgid",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.28",
      remediation: "Add --security-opt=no-new-privileges."
    },

    // Network Security
    {
      id: "CHK-005",
      category: "Network Security",
      check: "Avoid host networking",
      description: "Don't use --network=host unless absolutely necessary",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 5.14",
      remediation: "Use bridge networking or user-defined networks."
    },
    {
      id: "CHK-006",
      category: "Network Security",
      check: "Minimize exposed ports",
      description: "Only expose ports that need external access",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.15",
      remediation: "Review EXPOSE directives and port bindings."
    },
    {
      id: "CHK-007",
      category: "Network Security",
      check: "Bind to specific interfaces",
      description: "Avoid binding to 0.0.0.0 (all interfaces)",
      severity: "MEDIUM",
      cisReference: "N/A",
      remediation: "Bind to 127.0.0.1 for local-only services."
    },

    // Storage & Volumes
    {
      id: "CHK-008",
      category: "Storage & Volumes",
      check: "Never mount docker.sock",
      description: "Docker socket mount allows complete host takeover",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 5.11",
      remediation: "Remove any /var/run/docker.sock volume mounts."
    },
    {
      id: "CHK-009",
      category: "Storage & Volumes",
      check: "Avoid sensitive host mounts",
      description: "Don't mount /, /etc, /var/run, or home directories",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 5.10-5.12",
      remediation: "Mount only specific files/directories needed by the application."
    },
    {
      id: "CHK-010",
      category: "Storage & Volumes",
      check: "Use read-only root filesystem",
      description: "Prevents modification of system files within container",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.6",
      remediation: "Add --read-only flag with tmpfs for writable paths."
    },

    // Resource Limits
    {
      id: "CHK-011",
      category: "Resource Limits",
      check: "Set memory limits",
      description: "Prevent container from exhausting host memory",
      severity: "HIGH",
      cisReference: "CIS Docker Benchmark 5.18",
      remediation: "Add --memory=<limit> (e.g., --memory=512m)."
    },
    {
      id: "CHK-012",
      category: "Resource Limits",
      check: "Set CPU limits",
      description: "Prevent container from starving other workloads",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.19",
      remediation: "Add --cpus=<limit> or --cpu-quota=<microseconds>."
    },
    {
      id: "CHK-013",
      category: "Resource Limits",
      check: "Set PID limits",
      description: "Prevent fork bombs from affecting host",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.23",
      remediation: "Add --pids-limit=<max> (e.g., --pids-limit=100)."
    },

    // Security Options
    {
      id: "CHK-014",
      category: "Security Options",
      check: "Enable Seccomp",
      description: "Use seccomp to filter dangerous syscalls",
      severity: "HIGH",
      cisReference: "CIS Docker Benchmark 5.24",
      remediation: "Don't disable seccomp (avoid seccomp=unconfined)."
    },
    {
      id: "CHK-015",
      category: "Security Options",
      check: "Enable AppArmor/SELinux",
      description: "Use MAC for additional process confinement",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.2-5.3",
      remediation: "Ensure AppArmor or SELinux profiles are applied."
    },
    {
      id: "CHK-016",
      category: "Security Options",
      check: "Use user namespace remapping",
      description: "Isolate container UIDs from host UIDs",
      severity: "LOW",
      cisReference: "CIS Docker Benchmark 5.29",
      remediation: "Configure userns-remap in daemon.json."
    },

    // Image Security
    {
      id: "CHK-017",
      category: "Image Security",
      check: "Use specific image tags",
      description: "Avoid 'latest' tag for reproducible builds",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 4.8",
      remediation: "Pin to version: nginx:1.21.6-alpine"
    },
    {
      id: "CHK-018",
      category: "Image Security",
      check: "Scan images for vulnerabilities",
      description: "Regularly scan images with Trivy, Clair, etc.",
      severity: "HIGH",
      cisReference: "CIS Docker Benchmark 4.9",
      remediation: "Integrate image scanning into CI/CD pipeline."
    },
    {
      id: "CHK-019",
      category: "Image Security",
      check: "Minimize image layers",
      description: "Reduce attack surface with fewer layers",
      severity: "LOW",
      cisReference: "N/A",
      remediation: "Combine RUN commands and use multi-stage builds."
    },
    {
      id: "CHK-020",
      category: "Image Security",
      check: "Use distroless/base images",
      description: "Eliminate shells and package managers",
      severity: "MEDIUM",
      cisReference: "N/A",
      remediation: "Consider Google Distroless or scratch images."
    },

    // Secrets Management
    {
      id: "CHK-021",
      category: "Secrets Management",
      check: "No secrets in environment variables",
      description: "Env vars are visible in inspect and logs",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 4.10",
      remediation: "Use Docker secrets, Kubernetes secrets, or Vault."
    },
    {
      id: "CHK-022",
      category: "Secrets Management",
      check: "No secrets in Dockerfile",
      description: "Secrets in Dockerfile persist in image history",
      severity: "CRITICAL",
      cisReference: "CIS Docker Benchmark 4.10",
      remediation: "Use build secrets or runtime injection."
    },
    {
      id: "CHK-023",
      category: "Secrets Management",
      check: "Use .dockerignore",
      description: "Prevent accidental inclusion of sensitive files",
      severity: "MEDIUM",
      cisReference: "N/A",
      remediation: "Add .env, *.key, credentials to .dockerignore."
    },

    // Runtime Protection
    {
      id: "CHK-024",
      category: "Runtime Protection",
      check: "Implement health checks",
      description: "Enable orchestrator to detect unhealthy containers",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 4.12",
      remediation: "Add HEALTHCHECK instruction to Dockerfile."
    },
    {
      id: "CHK-025",
      category: "Runtime Protection",
      check: "Set restart policy",
      description: "Ensure containers recover from failures",
      severity: "LOW",
      cisReference: "N/A",
      remediation: "Add --restart=unless-stopped or similar policy."
    },
    {
      id: "CHK-026",
      category: "Runtime Protection",
      check: "Log to centralized system",
      description: "Collect logs for security analysis",
      severity: "MEDIUM",
      cisReference: "CIS Docker Benchmark 5.27",
      remediation: "Configure logging driver for centralized collection."
    },
  ];
}

/** Returns Docker best practices documentation */
function getBestPractices(): Array<{
  category: string;
  title: string;
  description: string;
  example: string;
  reference: string;
}> {
  return [
    {
      category: "Security",
      title: "Use Multi-Stage Builds",
      description: "Multi-stage builds allow you to use one image for building and another for running, significantly reducing the final image size and attack surface.",
      example: `FROM node:18-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:18-alpine AS runner
WORKDIR /app
COPY --from=builder /app/dist ./dist
USER node
EXPOSE 3000
CMD ["node", "dist/index.js"]`,
      reference: "https://docs.docker.com/develop/develop-images/multi-stage-build/"
    },
    {
      category: "Security",
      title: "Run as Non-Root User",
      description: "Always run your application as a non-root user to minimize the impact of a container compromise.",
      example: `FROM nginx:alpine
RUN addgroup -g 1001 -S appgroup \\
    && adduser -u 1001 -S appuser -G appgroup
USER appuser`,
      reference: "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user"
    },
    {
      category: "Security",
      title: "Use Distroless Images",
      description: "Distroless images contain only the application and its dependencies, without shells, package managers, or other tools that could be exploited.",
      example: `FROM golang:1.21 AS builder
WORKDIR /app
COPY . .
RUN go build -o server .

FROM gcr.io/distroless/static-debian12
COPY --from=builder /app/server /server
EXPOSE 8080
ENTRYPOINT ["/server"]`,
      reference: "https://github.com/GoogleContainerTools/distroless"
    },
    {
      category: "Hardening",
      title: "Read-Only Root with Tmpfs",
      description: "Make the root filesystem read-only and use tmpfs for directories that need to be writable.",
      example: `docker run --read-only \\
  --tmpfs /tmp \\
  --tmpfs /run \\
  --tmpfs /var/tmp \\
  my-image:latest`,
      reference: "https://docs.docker.com/engine/reference/run/#read-only-filesystem"
    },
    {
      category: "Hardening",
      title: "Drop All Capabilities",
      description: "Start with no capabilities and add back only what's needed for your application.",
      example: `# For a web server that only needs to bind to port 80:
docker run --cap-drop=all \\
  --cap-add=NET_BIND_SERVICE \\
  my-webserver:latest`,
      reference: "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities"
    },
    {
      category: "Secrets",
      title: "Use Build Secrets",
      description: "Pass secrets securely at build time without storing them in image layers.",
      example: `# Dockerfile
FROM node:18-alpine
RUN --mount=type=secret,id=npm_token \\
    echo "//registry.npmjs.org/:_authToken=$(cat /run/secrets/npm_token)" > .npmrc

# Build command
docker build --secret id=npm_token,npmrc=/path/to/npm/token .`,
      reference: "https://docs.docker.com/build/building/variables/#build-secrets-and-forwarding"
    },
    {
      category: "Networking",
      title: "Use User-Defined Bridge Networks",
      description: "Create isolated networks for inter-container communication with built-in DNS resolution.",
      example: `docker network create app-net
docker run --network=app-net --name=db postgres:15
docker run --network=app-net my-app:latest
# Can now connect to 'db' hostname`,
      reference: "https://docs.docker.com/network/bridge/"
    },
    {
      category: "Resources",
      title: "Set Comprehensive Resource Limits",
      description: "Always set memory, CPU, and PID limits to prevent resource exhaustion attacks.",
      example: `docker run \\
  --memory="512m" \\
  --memory-swap="600m" \\
  --cpus="1.0" \\
  --pids-limit=100 \\
  --ulimit nofile=1024:4096 \\
  my-app:latest`,
      reference: "https://docs.docker.com/engine/reference/run/#constrain-resources"
    },
    {
      category: "Scanning",
      title: "Integrate Security Scanning in CI/CD",
      description: "Automatically scan images for vulnerabilities before deployment.",
      example: `# Example CI step
- name: Scan image with Trivy
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: '\${{ github.repository }}:\${{ github.sha }}'
    format: 'table'
    exit-code: '1'
    ignore-unfixed: true
    severity: 'CRITICAL,HIGH'`,
      reference: "https://aquasecurity.github.io/trivy/latest/tutorials/ci/"
    },
    {
      category: "Monitoring",
      title: "Implement Proper Logging",
      description: "Configure logging to capture security-relevant events and forward to centralized logging.",
      example: `# docker-compose.yml
services:
  app:
    image: my-app:latest
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
        labels: "service=app,environment=prod"`,
      reference: "https://docs.docker.com/config/containers/logging/json-file/"
    },
  ];
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

/**
 * Standard success response helper
 */
function successResponse(data: unknown, statusCode = 200) {
  return Response.json({
    success: true,
    data,
    timestamp: new Date().toISOString()
  }, { status: statusCode });
}

/**
 * Standard error response helper
 */
function errorResponse(message: string, statusCode = 400) {
  return Response.json({
    success: false,
    error: message,
    timestamp: new Date().toISOString()
  }, { status: statusCode });
}

// Start the server
console.log("[Container Security Scanner] Starting service on port 3054...");

serve({
  port: 3054,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const method = request.method;
    const path = url.pathname;

    try {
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

      console.log(`[${new Date().toISOString()}] ${method} ${path}`);

      // POST /api/scan/config - Scan container configuration
      if (path === "/api/scan/config" && method === "POST") {
        let body: DockerInspectConfig;
        try {
          body = await request.json() as DockerInspectConfig;
        } catch (e) {
          return errorResponse("Invalid JSON body");
        }

        if (!body || typeof body !== "object") {
          return errorResponse("Request body must be a valid Docker inspect JSON object");
        }

        const result = scanConfiguration(body);
        return successResponse(result);
      }

      // POST /api/scan/image - Analyze image
      if (path === "/api/scan/image" && method === "POST") {
        let body: ImageConfig & { dockerfileContent?: string };
        try {
          body = await request.json() as ImageConfig & { dockerfileContent?: string };
        } catch (e) {
          return errorResponse("Invalid JSON body");
        }

        if (!body || typeof body !== "object") {
          return errorResponse("Request body must be a valid image configuration object");
        }

        const { dockerfileContent, ...imageConfig } = body;
        const result = scanImage(imageConfig, dockerfileContent);
        return successResponse(result);
      }

      // GET /api/checklist - Get security checklist
      if (path === "/api/checklist" && method === "GET") {
        const checklist = getSecurityChecklist();
        return successResponse({
          totalItems: checklist.length,
          categories: [...new Set(checklist.map(item => item.category))],
          checklist
        });
      }

      // GET /api/best-practices - Get Docker best practices
      if (path === "/api/best-practices" && method === "GET") {
        const practices = getBestPractices();
        return successResponse({
          totalPractices: practices.length,
          categories: [...new Set(practices.map(p => p.category))],
          practices
        });
      }

      // POST /api/detect-secrets - Detect secrets
      if (path === "/api/detect-secrets" && method === "POST") {
        let body: SecretsInput;
        try {
          body = await request.json() as SecretsInput;
        } catch (e) {
          return errorResponse("Invalid JSON body");
        }

        if (!body || typeof body !== "object") {
          return errorResponse("Request body must contain secrets detection input");
        }

        const result = detectSecretsScan(body);
        return successResponse(result);
      }

      // GET /api/health - Health check endpoint
      if (path === "/api/health" && method === "GET") {
        return successResponse({
          status: "healthy",
          service: "container-scanner",
          version: "1.0.0",
          uptime: process.uptime(),
          endpoints: [
            "POST /api/scan/config",
            "POST /api/scan/image",
            "GET /api/checklist",
            "GET /api/best-practices",
            "POST /api/detect-secrets"
          ]
        });
      }

      // GET / - Root endpoint with service info
      if (path === "/" && method === "GET") {
        return successResponse({
          service: "Container/Docker Security Scanner",
          version: "1.0.0",
          description: "Professional-grade container security scanner for Docker configuration and image analysis",
          endpoints: {
            "POST /api/scan/config": "Scan container configuration (pass docker inspect output)",
            "POST /api/scan/image": "Analyze image security (pass image config)",
            "GET /api/checklist": "Get container security checklist (26 items)",
            "GET /api/best-practices": "Get Docker security best practices (10 items)",
            "POST /api/detect-secrets": "Detect secrets in environment/config",
            "GET /api/health": "Service health check"
          },
          features: [
            "Privilege escalation detection",
            "Volume mount risk analysis",
            "Network configuration assessment",
            "Security options validation",
            "Resource limit checking",
            "Base image assessment",
            "Package vulnerability simulation",
            "Secrets detection (patterns + env vars)",
            "Dockerfile best practices",
            "Container escape vector analysis",
            "Side-channel indicators",
            "Process security analysis"
          ],
          documentation: "See /api/checklist and /api/best-practices for detailed guidance"
        });
      }

      // 404 for unknown routes
      return errorResponse(`Route not found: ${method} ${path}`, 404);

    } catch (error) {
      console.error("[Container Scanner Error]", error);
      return errorResponse(
        `Internal server error: ${error instanceof Error ? error.message : "Unknown error"}`,
        500
      );
    }
  }
});

console.log("[Container Security Scanner] Service ready on http://localhost:3054");
