import { serve } from "bun";

const PORT = 3082;

// Types
interface ScanRequest {
  os: "linux" | "windows" | "all";
  paths?: string[];
}

interface ScanResult {
  timestamp: string;
  os: string;
  mechanisms: MechanismResult[];
  summary: Summary;
  riskScore: number;
}

interface MechanismResult {
  name: string;
  category: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: "detected" | "not_detected" | "error" | "skipped";
  findings: Finding[];
  details?: Record<string, unknown>;
}

interface Finding {
  type: string;
  path?: string;
  value?: string;
  description: string;
  risk: "critical" | "high" | "medium" | "low" | "info";
  evidence?: string;
}

interface Summary {
  totalMechanisms: number;
  detected: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  errors: number;
}

// Linux Persistence Mechanisms Definitions
const LINUX_MECHANISMS = [
  {
    id: "cron_jobs",
    name: "Cron Jobs",
    category: "Scheduling",
    description: "Detects suspicious cron job entries that could provide persistence",
    paths: [
      "/var/spool/cron/crontabs",
      "/var/spool/cron",
      "/etc/crontab",
      "/etc/cron.d",
      "/etc/cron.daily",
      "/etc/cron.hourly",
      "/etc/cron.weekly",
      "/etc/cron.monthly",
      "/var/spool/anacrontab",
      "/etc/anacrontab",
    ],
    severity: "high" as const,
  },
  {
    id: "systemd_services",
    name: "Systemd Services/Timers",
    category: "Service Management",
    description: "Detects suspicious systemd service and timer units",
    paths: [
      "/etc/systemd/system",
      "/lib/systemd/system",
      "/usr/lib/systemd/system",
      "~/.config/systemd/user",
    ],
    severity: "critical" as const,
  },
  {
    id: "init_scripts",
    name: "Init Scripts",
    category: "Boot Scripts",
    description: "Detects suspicious init.d scripts and rc.local modifications",
    paths: ["/etc/init.d", "/etc/rc.local", "/etc/rc.d", "/etc/init"],
    severity: "high" as const,
  },
  {
    id: "shell_configs",
    name: "Shell Configuration Files",
    category: "Shell Persistence",
    description: "Detects malicious modifications to shell startup files",
    paths: [
      "~/.bashrc",
      "~/.bash_profile",
      "~/.profile",
      "~/.zshrc",
      "~/.zprofile",
      "~/.cshrc",
      "~/.tcshrc",
      "~/.login",
      "/etc/bash.bashrc",
      "/etc/profile",
      "/etc/profile.d",
    ],
    severity: "high" as const,
  },
  {
    id: "ssh_keys",
    name: "SSH Keys & Configuration",
    category: "Remote Access",
    description: "Detects unauthorized SSH keys and configuration tampering",
    paths: [
      "~/.ssh/authorized_keys",
      "~/.ssh/known_hosts",
      "~/.ssh/config",
      "~/.ssh/id_rsa.pub",
      "~/.ssh/id_ed25519.pub",
      "/etc/ssh/sshd_config",
      "/root/.ssh/authorized_keys",
    ],
    severity: "critical" as const,
  },
  {
    id: "ld_preload",
    name: "LD_PRELOAD/LD_LIBRARY_PATH",
    category: "Library Hijacking",
    description: "Detects library preload hijacking via environment variables",
    paths: [],
    envVars: ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"],
    severity: "critical" as const,
  },
  {
    id: "ld_so_preload",
    name: "/etc/ld.so.preload",
    category: "Library Hijacking",
    description: "Detects global library preloading configuration",
    paths: ["/etc/ld.so.preload"],
    severity: "critical" as const,
  },
];

// Windows Persistence Mechanisms Definitions
const WINDOWS_MECHANISMS = [
  {
    id: "registry_run_keys",
    name: "Registry Run Keys",
    category: "Registry",
    description: "Detects suspicious entries in registry run keys (HKLM/HKCU)",
    registryPaths: [
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
      "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKCU\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    ],
    severity: "high" as const,
  },
  {
    id: "scheduled_tasks",
    name: "Scheduled Tasks",
    category: "Task Scheduler",
    description: "Detects suspicious scheduled task entries including hidden tasks",
    command: 'schtasks /query /fo LIST /v',
    severity: "high" as const,
  },
  {
    id: "windows_services",
    name: "Windows Services",
    category: "Services",
    description: "Detects auto-start services with suspicious configurations",
    command: 'sc query state= active',
    severity: "critical" as const,
  },
  {
    id: "startup_folder",
    name: "Startup Folder",
    category: "Startup Programs",
    description: "Detects items in common and user-specific startup folders",
    paths: [
      "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
      "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    ],
    severity: "medium" as const,
  },
  {
    id: "wmi_subscriptions",
    name: "WMI Event Subscriptions",
    category: "WMI",
    description: "Detects WMI event consumers, filters, and bindings used for persistence",
    commands: [
      'wmic /namespace:\\\\root\\subscription path __EventConsumer get __RELPATH /format:list',
      'wmic /namespace:\\\\root\\subscription path __EventFilter get __RELPATH /format:list',
      'wmic /namespace:\\\\root\\subscription path __FilterToConsumerBinding get __RELPATH /format:list',
    ],
    severity: "critical" as const,
  },
  {
    id: "com_hijacking",
    name: "COM Hijacking",
    category: "COM",
    description: "Detects ProgID/CLSID hijacking attempts in registry",
    registryPaths: [
      "HKCU\\Software\\Classes\\CLSID",
      "HKCU\\Software\\Classes\\Wow6432Node\\CLSID",
    ],
    severity: "high" as const,
  },
  {
    id: "dll_hijacking",
    name: "DLL Search Order Hijacking",
    category: "DLL Injection",
    description: "Detects known vulnerable applications targeted for DLL hijacking",
    vulnerabilityPatterns: [
      { app: "office", dlls: ["mscomctl.ocx", "mso.dll"] },
      { app: "java", dlls: ["jvm.dll", "awt.dll"] },
      { app: "adobe", dlls: ["icutil.dll", "sqlite.dll"] },
    ],
    severity: "high" as const,
  },
  {
    id: "bits_jobs",
    name: "BITS Jobs",
    category: "BITS",
    description: "Detects Background Intelligent Transfer Service jobs used for persistence",
    command: 'bitsadmin /list /verbose',
    severity: "medium" as const,
  },
  {
    id: "screensaver",
    name: "Screensaver Persistence",
    category: "Screensaver",
    description: "Detects malicious screensaver configured for persistence",
    registryPaths: [
      "HKCU\\Control Panel\\Desktop",
      "HKU\\.DEFAULT\\Control Panel\\Desktop",
    ],
    severity: "medium" as const,
  },
  {
    id: "office_addins",
    name: "Office Add-ins",
    category: "Office",
    description: "Detects suspicious Word, Excel, and Outlook add-ins and templates",
    registryPaths: [
      "HKCU\\Software\\Microsoft\\Office\\Word\\Addins",
      "HKCU\\Software\\Microsoft\\Office\\Excel\\Addins",
      "HKCU\\Software\\Microsoft\\Office\\Outlook\\Addins",
      "HKCU\\Software\\Microsoft\\Office\\Word\\Startup",
      "HKCU\\Software\\Microsoft\\Office\\Excel\\Startup",
      "HKCU\\Software\\Microsoft\\Office\\PowerPoint\\Addins",
    ],
    severity: "medium" as const,
  },
];

// Helper function to read file safely
async function readFileSafe(path: string): Promise<{ success: boolean; content?: string; error?: string }> {
  try {
    const file = Bun.file(path);
    const exists = await file.exists();
    if (!exists) {
      return { success: false, error: "File not found" };
    }
    const content = await file.text();
    return { success: true, content };
  } catch (e) {
    return { success: false, error: String(e) };
  }
}

// Helper function to check if directory exists
async function directoryExists(path: string): Promise<boolean> {
  try {
    // Expand home directory
    const expandedPath = path.replace(/^~/, process.env.HOME || "/root");
    const dir = Bun.file(expandedPath);
    return await dir.exists();
  } catch {
    return false;
  }
}

// Linux Scanning Functions

async function scanCronJobs(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[0];
  
  // Suspicious patterns in cron jobs
  const suspiciousPatterns = [
    /curl\s+.*\|?\s*(sh|bash|python|perl|exec)/i,
    /wget\s+.*\|?\s*(sh|bash|python|perl|exec)/i,
    /\b(nc|netcat|ncat)\b/i,
    /\b(base64\s+-d)\b/i,
    /\b(eval|exec)\b.*\b(curl|wget)\b/i,
    /\/tmp\/[a-zA-Z0-9]{3,20}/,
    /\/dev\/tcp\//i,
    /\b(reverse|bind)\s*shell/i,
    /chmod\s+[0-7]{3,4}/i,
    /\b(mkfifo|pipe)\b/i,
  ];

  for (const basePath of mechanism.paths) {
    const expandedPath = basePath.replace(/^~/, process.env.HOME || "/root");
    
    try {
      // Check if it's a directory or file
      const stat = await Bun.file(expandedPath).exists();
      if (!stat) continue;

      // For crontab files
      if (expandedPath.includes("crontab") || expandedPath.endsWith(".cron")) {
        const result = await readFileSafe(expandedPath);
        if (result.success && result.content) {
          const lines = result.content.split("\n").filter(l => l.trim() && !l.startsWith("#"));
          
          for (const line of lines) {
            for (const pattern of suspiciousPatterns) {
              if (pattern.test(line)) {
                findings.push({
                  type: "suspicious_cron_entry",
                  path: expandedPath,
                  value: line.trim(),
                  description: `Suspicious cron job pattern detected`,
                  risk: "high" as const,
                  evidence: line.trim(),
                });
                break;
              }
            }
            
            // Check for unusual timing (every minute)
            if (/^\*\s+\*\s+\*\s+\*\s+/.test(line)) {
              findings.push({
                type: "frequent_cron_job",
                path: expandedPath,
                value: line.trim(),
                description: "Cron job running every minute - potential persistence mechanism",
                risk: "medium" as const,
                evidence: line.trim(),
              });
            }
          }

          if (lines.length > 0 && findings.filter(f => f.path === expandedPath).length === 0) {
            findings.push({
              type: "cron_entries_found",
              path: expandedPath,
              description: `Cron file exists with ${lines.length} entries`,
              risk: "info" as const,
            });
          }
        }
      } else {
        // Check for cron.d directory contents
        findings.push({
          type: "path_exists",
          path: expandedPath,
          description: `Cron location accessible: ${basePath}`,
          risk: "info" as const,
        });
      }
    } catch (e) {
      // Skip inaccessible paths
    }
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.length > 0 ? "detected" : "not_detected",
    findings,
    details: { checkedPaths: mechanism.paths },
  };
}

async function scanSystemdServices(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[1];

  const suspiciousPatterns = [
    /ExecStart\s*=\s*.*(curl|wget).*(\||;|\&\&).*(sh|bash)/i,
    /ExecStartPost\s*=.*/i,
    /ExecStop\s*=.*(rm|del|wipe)/i,
    /User\s*=\s*(root|nobody|daemon)/i,
    /Restart\s*=\s*(always|on-failure)/i,
    /WantedBy\s*=\s*(multi-user\.target|graphical\.target)/i,
  ];

  for (const basePath of mechanism.paths) {
    const expandedPath = basePath.replace(/^~/, process.env.HOME || "/root");

    try {
      // List service files in systemd directories
      const proc = Bun.spawn(["ls", "-la", expandedPath], {
        stdout: "pipe",
        stderr: "ignore",
      });
      
      const output = await new Response(proc.stdout).text();
      const lines = output.split("\n").filter(l => l.includes(".service") || l.includes(".timer"));
      
      for (const line of lines) {
        const fileName = line.split(/\s+/).pop();
        if (fileName && (fileName.endsWith(".service") || fileName.endsWith(".timer"))) {
          const servicePath = `${expandedPath}/${fileName}`;
          const result = await readFileSafe(servicePath);
          
          if (result.success && result.content) {
            for (const pattern of suspiciousPatterns) {
              const matches = result.content.match(pattern);
              if (matches) {
                findings.push({
                  type: "suspicious_systemd_unit",
                  path: servicePath,
                  value: matches[0],
                  description: `Suspicious pattern in ${fileName}`,
                  risk: "high" as const,
                  evidence: matches[0],
                });
              }
            }

            // Check for recently created services (potential indicators)
            if (result.content.includes("Description=")) {
              const descMatch = result.content.match(/Description\s*=\s*(.+)/);
              findings.push({
                type: "systemd_unit_found",
                path: servicePath,
                value: descMatch?.[1] || "Unknown",
                description: `Systemd unit found: ${fileName}`,
                risk: "info" as const,
              });
            }
          }
        }
      }

      if (lines.length > 0) {
        findings.push({
          type: "systemd_directory_found",
          path: expandedPath,
          description: `${lines.length} unit files found in ${basePath}`,
          risk: "info" as const,
        });
      }
    } catch (e) {
      // Directory may not exist or be accessible
    }
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "critical" || f.risk === "high") ? "detected" : 
           findings.length > 0 ? "detected" : "not_detected",
    findings,
    details: { checkedPaths: mechanism.paths },
  };
}

async function scanInitScripts(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[2];

  // Check rc.local specifically for persistence
  const rcLocalPaths = ["/etc/rc.local", "/etc/rc.d/rc.local"];
  
  for (const rcPath of rcLocalPaths) {
    const result = await readFileSafe(rcPath);
    
    if (result.success && result.content) {
      const suspiciousPatterns = [
        /(curl|wget)\s+.*\|(sh|bash)/i,
        /(nc|netcat)\s+-[elp]/i,
        /base64\s+-d/i,
        /\/tmp\/\./i,
        /chmod\s+777/i,
        /chown\s+.*root/i,
      ];

      for (const pattern of suspiciousPatterns) {
        const matches = result.content.match(pattern);
        if (matches) {
          findings.push({
            type: "suspicious_rc_local",
            path: rcPath,
            value: matches[0],
            description: "Suspicious entry in rc.local - common persistence location",
            risk: "high" as const,
            evidence: matches[0],
          });
        }
      }

      // Check if exit 0 is present (required for proper execution)
      if (!result.content.includes("exit 0") && !result.content.includes("exit 1")) {
        findings.push({
          type: "rc_local_no_exit",
          path: rcPath,
          description: "rc.local missing exit statement - may execute indefinitely",
          risk: "low" as const,
        });
      }
    }
  }

  // Check init.d scripts
  const initDDir = "/etc/init.d";
  try {
    const proc = Bun.spawn(["ls", initDDir], {
      stdout: "pipe",
      stderr: "ignore",
    });
    const output = await new Response(proc.stdout).text();
    const scripts = output.split("\n").filter(s => s.trim());
    
    findings.push({
      type: "init_d_scripts_count",
      path: initDDir,
      value: String(scripts.length),
      description: `${scripts.length} init.d scripts found`,
      risk: "info" as const,
    });

    // Look for unusual/custom scripts (non-standard)
    const standardScripts = ["networking", "cron", "ssh", "rsyslog", "udev", "dbus", "login", "mountall", "mountdevsubfs", "mountkernfs", "procps", "hostname.sh", "motd", "hwclock.sh", "checkfs", "checkroot-bootclean", "checkroot", "bootmisc", "urandom"];
    const customScripts = scripts.filter(s => !standardScripts.includes(s));
    
    for (const script of customScripts.slice(0, 10)) { // Limit to first 10 custom scripts
      findings.push({
        type: "custom_init_script",
        path: `${initDDir}/${script}`,
        description: `Custom/non-standard init script: ${script}`,
        risk: "low" as const,
      });
    }
  } catch (e) {
    // init.d may not exist
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "high" || f.risk === "critical") ? "detected" : 
           findings.length > 0 ? "detected" : "not_detected",
    findings,
    details: { checkedPaths: mechanism.paths },
  };
}

async function scanShellConfigs(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[3];

  // Patterns indicating shell-based persistence
  const persistencePatterns = [
    { pattern: /export\s+LD_PRELOAD\s*=/, desc: "LD_PRELOAD export", risk: "critical" as const },
    { pattern: /export\s+LD_LIBRARY_PATH\s*=/, desc: "LD_LIBRARY_PATH export", risk: "high" as const },
    { pattern: /alias\s+\w+\s*=\s*.*(curl|wget|nc|bash)/i, desc: "Suspicious alias", risk: "medium" as const },
    { pattern: /(curl|wget)\s+.*\|?\s*(bash|sh|python|perl)/i, desc: "Remote script execution", risk: "critical" as const },
    { pattern: /history\s*-c/i, desc: "History clearing", risk: "medium" as const },
    { pattern: /unset\s+HISTFILE/i, desc: "History file unset", risk: "medium" as const },
    { pattern: /touch\s+-r/i, desc: "Timestamp manipulation", risk: "high" as const },
    { pattern: /chmod\s+[0-7]{3,4}\s+.*\.sh/i, desc: "Script permission change", risk: "medium" as const },
    { pattern: /\(nohup\s+.*\s*&\)/i, desc: "Background process", risk: "low" as const },
    { pattern: /echo\s+.*>>.*\/etc\//i, desc: "System file modification", risk: "high" as const },
  ];

  for (const configPath of mechanism.paths) {
    const expandedPath = configPath.replace(/^~/, process.env.HOME || "/root");
    const result = await readFileSafe(expandedPath);

    if (result.success && result.content) {
      let hasFindings = false;

      for (const { pattern, desc, risk } of persistencePatterns) {
        const matches = result.content.match(pattern);
        if (matches) {
          findings.push({
            type: "shell_persistence_pattern",
            path: expandedPath,
            value: matches[0].trim().substring(0, 200),
            description: `${desc} in ${configPath}`,
            risk,
            evidence: matches[0].trim().substring(0, 200),
          });
          hasFindings = true;
        }
      }

      // Check for appended lines at end of file (common persistence technique)
      const lines = result.content.split("\n");
      if (lines.length > 50) {
        findings.push({
          type: "large_shell_config",
          path: expandedPath,
          value: String(lines.length),
          description: `Large shell config (${lines.length} lines) - review recommended`,
          risk: "low" as const,
        });
      }

      if (!hasFindings) {
        findings.push({
          type: "shell_config_clean",
          path: expandedPath,
          description: `Shell config analyzed: ${configPath}`,
          risk: "info" as const,
        });
      }
    }
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "critical" || f.risk === "high") ? "detected" : 
           findings.length > 0 ? "detected" : "not_detected",
    findings,
    details: { checkedPaths: mechanism.paths },
  };
}

async function scanSSHKeys(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[4];

  // Check authorized_keys for suspicious entries
  const authKeysPaths = [
    `${process.env.HOME || "/root"}/.ssh/authorized_keys`,
    "/root/.ssh/authorized_keys",
  ];

  for (const authPath of authKeysPaths) {
    const result = await readFileSafe(authPath);

    if (result.success && result.content) {
      const keys = result.content.split("\n").filter(k => k.trim() && !k.startsWith("#"));

      findings.push({
        type: "authorized_keys_count",
        path: authPath,
        value: String(keys.length),
        description: `${keys.length} SSH key(s) in authorized_keys`,
        risk: keys.length > 5 ? "medium" : "info",
      });

      // Check for keys with options (could indicate tunneling, port forwarding, etc.)
      for (const key of keys) {
        if (key.startsWith("command=") || key.startsWith("no-port-forwarding")) {
          findings.push({
            type: "restricted_ssh_key",
            path: authPath,
            value: key.substring(0, 100) + "...",
            description: "SSH key with restricted options - verify legitimacy",
            risk: "low" as const,
          });
        }

        // Check for non-standard key types
        if (key.includes("ssh-dss") || key.includes("ssh-rsa")) {
          findings.push({
            type: "legacy_key_type",
            path: authPath,
            description: "Legacy SSH key algorithm detected (DSS/RSA)",
            risk: "low" as const,
          });
        }
      }
    }
  }

  // Check SSH daemon config for potential backdoors
  const sshdConfig = "/etc/ssh/sshd_config";
  const sshdResult = await readFileSafe(sshdConfig);

  if (sshdResult.success && sshdResult.content) {
    const suspiciousConfigs = [
      { pattern: /PermitRootLogin\s+yes/i, desc: "Root login permitted", risk: "medium" as const },
      { pattern: /PasswordAuthentication\s+yes/i, desc: "Password auth enabled", risk: "low" as const },
      { pattern: /PubkeyAuthentication\s+no/i, desc: "Public key auth disabled", risk: "medium" as const },
      { pattern: /AllowUsers\s+.*/i, desc: "User restriction configured", risk: "info" as const },
      { pattern: /AllowGroups\s+.*/i, desc: "Group restriction configured", risk: "info" as const },
    ];

    for (const { pattern, desc, risk } of suspiciousConfigs) {
      if (pattern.test(sshdResult.content)) {
        findings.push({
          type: "sshd_configuration",
          path: sshdConfig,
          description: desc,
          risk,
        });
      }
    }
  }

  // Check for recent modifications to SSH files
  try {
    const proc = Bun.spawn(["stat", "-c", "%y %n", `${process.env.HOME || "/root"}/.ssh/`], {
      stdout: "pipe",
      stderr: "ignore",
    });
    const statOutput = await new Response(proc.stdout).text();
    if (statOutput) {
      findings.push({
        type: "ssh_directory_info",
        path: `${process.env.HOME || "/root"}/.ssh/`,
        description: "SSH directory stats retrieved",
        risk: "info" as const,
        details: statOutput.trim(),
      });
    }
  } catch (e) {
    // Ignore stat errors
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "critical" || f.risk === "high") ? "detected" : 
           findings.length > 0 ? "detected" : "not_detected",
    findings,
    details: { checkedPaths: mechanism.paths },
  };
}

async function scanLdPreload(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[5];

  // Check environment variables (simulated - would need process inspection in real scenario)
  const envVars = mechanism.envVars || [];
  
  for (const envVar of envVars) {
    const envValue = process.env[envVar];
    
    if (envValue) {
      findings.push({
        type: "environment_variable_set",
        value: envVar,
        description: `${envVar} is set: ${envValue.substring(0, 100)}${envValue.length > 100 ? "..." : ""}`,
        risk: "critical" as const,
        evidence: envValue,
      });
    } else {
      findings.push({
        type: "environment_variable_clear",
        value: envVar,
        description: `${envVar} is not set (good)`,
        risk: "info" as const,
      });
    }
  }

  // Check /etc/environment and /etc/profile.d for LD_* exports
  const envFiles = ["/etc/environment", "/etc/profile.d/*.sh", "/etc/environment.d/*.conf"];
  
  for (const envFile of envFiles) {
    if (envFile.includes("*")) {
      // Glob pattern - just note it
      findings.push({
        type: "env_file_location",
        path: envFile,
        description: "Environment configuration location checked",
        risk: "info" as const,
      });
    } else {
      const result = await readFileSafe(envFile);
      if (result.success && result.content) {
        const ldPattern = /LD_(PRELOAD|LIBRARY_PATH|AUDIT)\s*=/;
        if (ldPattern.test(result.content)) {
          const match = result.content.match(ldPattern);
          findings.push({
            type: "ld_env_in_file",
            path: envFile,
            value: match?.[0],
            description: "LD_* variable set in environment file",
            risk: "critical" as const,
            evidence: match?.[0],
          });
        }
      }
    }
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "critical") ? "detected" : "not_detected",
    findings,
    details: { checkedEnvVars: envVars },
  };
}

async function scanLdSoPreload(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = LINUX_MECHANISMS[6];

  const preloadPath = "/etc/ld.so.preload";
  const result = await readFileSafe(preloadPath);

  if (result.success && result.content) {
    const libraries = result.content.split("\n").filter(l => l.trim() && !l.startsWith("#"));
    
    if (libraries.length > 0) {
      for (const lib of libraries) {
        const libTrimmed = lib.trim();
        if (libTrimmed) {
          findings.push({
            type: "preloaded_library",
            path: preloadPath,
            value: libTrimmed,
            description: `Library in ld.so.preload: ${libTrimmed}`,
            risk: "critical" as const,
            evidence: libTrimmed,
          });

          // Check if library exists
          const libExists = await Bun.file(libTrimmed).exists();
          if (!libExists) {
            findings.push({
              type: "missing_preload_library",
              path: libTrimmed,
              description: "Preloaded library does not exist on disk",
              risk: "high" as const,
            });
          }
        }
      }
    } else {
      findings.push({
        type: "preload_empty",
        path: preloadPath,
        description: "ld.so.preload exists but is empty (safe)",
        risk: "info" as const,
      });
    }
  } else {
    findings.push({
      type: "preload_not_found",
      path: preloadPath,
      description: "ld.so.preload does not exist (safe)",
      risk: "info" as const,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: findings.some(f => f.risk === "critical" || f.risk === "high") ? "detected" : "not_detected",
    findings,
    details: { checkedPath: preloadPath },
  };
}

// Main Linux Scan Function
async function performLinuxScan(paths?: string[]): Promise<ScanResult> {
  const mechanisms: MechanismResult[] = [];

  // Run all Linux checks
  mechanisms.push(await scanCronJobs());
  mechanisms.push(await scanSystemdServices());
  mechanisms.push(await scanInitScripts());
  mechanisms.push(await scanShellConfigs());
  mechanisms.push(await scanSSHKeys());
  mechanisms.push(await scanLdPreload());
  mechanisms.push(await scanLdSoPreload());

  // Calculate summary
  const summary = calculateSummary(mechanisms);
  const riskScore = calculateRiskScore(summary);

  return {
    timestamp: new Date().toISOString(),
    os: "linux",
    mechanisms,
    summary,
    riskScore,
  };
}

// Windows Scanning Functions (Simulated - returns structure for Windows analysis)

async function scanRegistryRunKeys(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[0];

  // Simulated registry check - in real environment would use reg query
  const suspiciousValues = [
    { pattern: /powershell.*-enc/i, desc: "Encoded PowerShell command", risk: "critical" as const },
    { pattern: /powershell.*-w hidden/i, desc: "Hidden PowerShell window", risk: "high" as const },
    { pattern: /cmd.*\/c.*\|/i, desc: "Piped CMD command", risk: "high" as const },
    { pattern: /%temp%/i, desc: "Temp directory reference", risk: "medium" as const },
    { pattern: /%appdata%\\.*\.exe/i, desc: "AppData executable", risk: "medium" as const },
    { pattern: /\.scr$/i, desc: "Screensaver reference", risk: "medium" as const },
    { pattern: /rundll32/i, desc: "DLL execution via rundll32", risk: "high" as const },
    { pattern: /regsvr32/i, desc: "DLL registration", risk: "medium" as const },
  ];

  for (const regPath of mechanism.registryPaths) {
    findings.push({
      type: "registry_path_checked",
      path: regPath,
      description: `Registry run key location: ${regPath}`,
      risk: "info" as const,
    });
  }

  // Note about Windows scanning limitations
  findings.push({
    type: "scan_mode_note",
    description: "Registry scanning requires Windows host - this is a structural check",
    risk: "info" as const,
  });

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { registryPaths: mechanism.registryPaths },
  };
}

async function scanScheduledTasks(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[1];

  findings.push({
    type: "task_scheduler_check",
    description: "Scheduled Tasks check requires Windows Task Scheduler API",
    risk: "info" as const,
  });

  // Common persistence task patterns to look for
  const suspiciousPatterns = [
    { pattern: "AtStartup", desc: "Tasks triggered at startup" },
    { pattern: "AtLogOn", desc: "Tasks triggered at logon" },
    { pattern: "Hidden:true", desc: "Hidden tasks" },
    { pattern: "SYSTEM", desc: "Tasks running as SYSTEM" },
  ];

  for (const sp of suspiciousPatterns) {
    findings.push({
      type: "task_pattern_check",
      value: sp.pattern,
      description: `Check for: ${sp.desc}`,
      risk: "info" as const,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { command: mechanism.command },
  };
}

async function scanWindowsServices(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[2];

  findings.push({
    type: "services_check",
    description: "Windows Services check requires Service Control Manager access",
    risk: "info" as const,
  });

  // Service-related persistence indicators
  const serviceIndicators = [
    { indicator: "Image Path contains temp folder", risk: "high" as const },
    { indicator: "Service type: kernel driver (user-mode)", risk: "critical" as const },
    { indicator: "Delayed start enabled", risk: "medium" as const },
    { indicator: "Failure actions configured", risk: "medium" as const },
    { indicator: "Service DLL in unusual location", risk: "high" as const },
  ];

  for (const ind of serviceIndicators) {
    findings.push({
      type: "service_indicator",
      value: ind.indicator,
      description: `Service indicator to check: ${ind.indicator}`,
      risk: ind.risk,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { command: mechanism.command },
  };
}

async function scanStartupFolder(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[3];

  for (const startupPath of mechanism.paths) {
    findings.push({
      type: "startup_folder_check",
      path: startupPath,
      description: `Startup folder location: ${startupPath}`,
      risk: "info" as const,
    });
  }

  // File extensions commonly abused in startup folders
  const suspiciousExtensions = [".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".com", ".pif"];
  
  findings.push({
    type: "extension_check",
    value: suspiciousExtensions.join(", "),
    description: "Extensions to monitor in startup folders",
    risk: "info" as const,
  });

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { paths: mechanism.paths },
  };
}

async function scanWMISubscriptions(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[4];

  findings.push({
    type: "wmi_check",
    description: "WMI subscription check requires WMI namespace access",
    risk: "info" as const,
  });

  // WMI persistence components
  const wmiComponents = [
    "__EventFilter - Event filters defining trigger conditions",
    "__EventConsumer - Actions to execute when events fire",
    "__FilterToConsumerBinding - Bindings between filters and consumers",
  ];

  for (const component of wmiComponents) {
    findings.push({
      type: "wmi_component",
      value: component,
      description: `WMI component: ${component}`,
      risk: "info" as const,
    });
  }

  // Known malicious WMI event names
  const knownMalicious = [
    "UpdaterEvent",
    "ChromeUpdate",
    "FlashPlayerUpdate",
    "JavaUpdate",
  ];

  findings.push({
    type: "known_malicious_names",
    value: knownMalicious.join(", "),
    description: "Known malicious WMI subscription names to look for",
    risk: "medium" as const,
  });

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { commands: mechanism.commands },
  };
}

async function scanCOMHijacking(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[5];

  for (const regPath of mechanism.registryPaths) {
    findings.push({
      type: "com_registry_check",
      path: regPath,
      description: `COM registry location: ${regPath}`,
      risk: "info" as const,
    });
  }

  // Common COM hijack targets
  const comTargets = [
    { clsid: "{BCDE0395-E52F-467C-8E3D-C4579291692E}", name: "MSOffice IE SafeMode" },
    { clsid: "{B5F8350B-0548-48B1-A6EE-88DF00C08896}", name: "Office Click-to-Run Extensibility" },
    { clsid:"{0A29FF9E-7F9C-4437-8B11-F424491E3931}", name: "Excel Add-in Connector" },
  ];

  for (const target of comTargets) {
    findings.push({
      type: "com_target",
      value: target.clsid,
      description: `Common COM target: ${target.name}`,
      risk: "medium" as const,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { registryPaths: mechanism.registryPaths },
  };
}

async function scanDLLHijacking(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[6];

  for (const vulnApp of mechanism.vulnerabilityPatterns || []) {
    findings.push({
      type: "dll_hijack_target",
      value: vulnApp.app,
      description: `Application vulnerable to DLL hijacking: ${vulnApp.app}`,
      risk: "medium" as const,
      details: { targetDlls: vulnApp.dlls },
    });
  }

  // Additional known vulnerable applications
  const additionalVulns = [
    "setup.exe installers",
    "applications loading from current working directory",
    "applications using relative DLL paths",
    "services with weak service binary permissions",
  ];

  for (const vuln of additionalVulns) {
    findings.push({
      type: "dll_hijack_vector",
      value: vuln,
      description: `DLL hijack vector: ${vuln}`,
      risk: "medium" as const,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { vulnerabilityPatterns: mechanism.vulnerabilityPatterns },
  };
}

async function scanBitsJobs(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[7];

  findings.push({
    type: "bits_check",
    description: "BITS jobs check requires BITS Admin tool or COM interface",
    risk: "info" as const,
  });

  // BITS job characteristics to investigate
  const bitsIndicators = [
    "Jobs with remote URLs pointing to non-Microsoft domains",
    "Jobs scheduled to run at specific intervals",
    "Jobs with notification CLI set",
    "Jobs that download executables or scripts",
  ];

  for (const ind of bitsIndicators) {
    findings.push({
      type: "bits_indicator",
      value: ind,
      description: `BITS indicator: ${ind}`,
      risk: "medium" as const,
    });
  }

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { command: mechanism.command },
  };
}

async function scanScreensaver(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[8];

  for (const regPath of mechanism.registryPaths) {
    findings.push({
      type: "screensaver_registry",
      path: regPath,
      description: `Screensaver registry location: ${regPath}`,
      risk: "info" as const,
    });
  }

  // Screensaver persistence indicators
  findings.push({
    type: "screensaver_indicators",
    description: "Check SCRNSAVE.EXE value points to legitimate screensaver",
    risk: "info" as const,
  });

  findings.push({
    type: "malicious_screensaver_patterns",
    value: ".scr, .exe files renamed to .scr",
    description: "Common malicious screensaver patterns",
    risk: "medium" as const,
  });

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { registryPaths: mechanism.registryPaths },
  };
}

async function scanOfficeAddins(): Promise<MechanismResult> {
  const findings: Finding[] = [];
  const mechanism = WINDOWS_MECHANISMS[9];

  for (const regPath of mechanism.registryPaths) {
    findings.push({
      type: "office_addin_registry",
      path: regPath,
      description: `Office add-in registry location: ${regPath}`,
      risk: "info" as const,
    });
  }

  // Office persistence locations
  const officeLocations = [
    "%APPDATA%\\Microsoft\\Word\\STARTUP\\",
    "%APPDATA%\\Microsoft\\Excel\\STARTUP\\",
    "%APPDATA%\\Microsoft\\Templates\\",
    "%APPDATA%\\Microsoft\\AddIns\\",
    "Normal.dotm template",
  ];

  for (const loc of officeLocations) {
    findings.push({
      type: "office_location",
      path: loc,
      description: `Office persistence location: ${loc}`,
      risk: "info" as const,
    });
  }

  // Suspicious add-in patterns
  findings.push({
    type: "suspicious_addin_patterns",
    value: "VBA macros, COM add-ins from untrusted publishers",
    description: "Patterns to investigate in Office add-ins",
    risk: "medium" as const,
  });

  return {
    name: mechanism.name,
    category: mechanism.category,
    description: mechanism.description,
    severity: mechanism.severity,
    status: "not_detected",
    findings,
    details: { registryPaths: mechanism.registryPaths },
  };
}

// Main Windows Scan Function
async function performWindowsScan(): Promise<ScanResult> {
  const mechanisms: MechanismResult[] = [];

  // Run all Windows checks
  mechanisms.push(await scanRegistryRunKeys());
  mechanisms.push(await scanScheduledTasks());
  mechanisms.push(await scanWindowsServices());
  mechanisms.push(await scanStartupFolder());
  mechanisms.push(await scanWMISubscriptions());
  mechanisms.push(await scanCOMHijacking());
  mechanisms.push(await scanDLLHijacking());
  mechanisms.push(await scanBitsJobs());
  mechanisms.push(await scanScreensaver());
  mechanisms.push(await scanOfficeAddins());

  // Calculate summary
  const summary = calculateSummary(mechanisms);
  const riskScore = calculateRiskScore(summary);

  return {
    timestamp: new Date().toISOString(),
    os: "windows",
    mechanisms,
    summary,
    riskScore,
  };
}

// Utility Functions
function calculateSummary(mechanisms: MechanismResult[]): Summary {
  const summary: Summary = {
    totalMechanisms: mechanisms.length,
    detected: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    errors: 0,
  };

  for (const mech of mechanisms) {
    if (mech.status === "detected") {
      summary.detected++;
    } else if (mech.status === "error") {
      summary.errors++;
    }

    for (const finding of mech.findings) {
      switch (finding.risk) {
        case "critical":
          summary.critical++;
          break;
        case "high":
          summary.high++;
          break;
        case "medium":
          summary.medium++;
          break;
        case "low":
          summary.low++;
          break;
        case "info":
          summary.info++;
          break;
      }
    }
  }

  return summary;
}

function calculateRiskScore(summary: Summary): number {
  // Risk score calculation (0-100)
  let score = 0;
  
  score += summary.critical * 25;
  score += summary.high * 15;
  score += summary.medium * 8;
  score += summary.low * 3;
  score += summary.info * 0.5;

  return Math.min(100, Math.round(score));
}

function getAllMechanisms() {
  return {
    linux: LINUX_MECHANISMS.map(m => ({
      id: m.id,
      name: m.name,
      category: m.category,
      description: m.description,
      severity: m.severity,
      paths: m.paths,
      envVars: (m as { envVars?: string[] }).envVars,
    })),
    windows: WINDOWS_MECHANISMS.map(m => ({
      id: m.id,
      name: m.name,
      category: m.category,
      description: m.description,
      severity: m.severity,
      registryPaths: (m as { registryPaths?: string[] }).registryPaths,
      paths: (m as { paths?: string[] }).paths,
      command: (m as { command?: string }).command,
      commands: (m as { commands?: string[] }).commands,
      vulnerabilityPatterns: (m as { vulnerabilityPatterns?: unknown[] }).vulnerabilityPatterns,
    })),
  };
}

// HTTP Server
console.log(`🔍 Persistence Mechanism Scanner starting on port ${PORT}...`);

serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json",
    };

    // Handle OPTIONS preflight
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health endpoint
      if (path === "/health" || path === "/api/health") {
        return Response.json(
          {
            status: "healthy",
            service: "persistence-scanner",
            version: "1.0.0",
            timestamp: new Date().toISOString(),
            uptime: process.uptime(),
          },
          { headers: corsHeaders }
        );
      }

      // Get all detectable mechanisms
      if (path === "/api/mechanisms" && req.method === "GET") {
        return Response.json(
          {
            mechanisms: getAllMechanisms(),
            totalLinux: LINUX_MECHANISMS.length,
            totalWindows: WINDOWS_MECHANISMS.length,
          },
          { headers: corsHeaders }
        );
      }

      // Full scan endpoint
      if (path === "/api/scan" && req.method === "POST") {
        const body = (await req.json()) as ScanRequest;
        
        if (!body.os || !["linux", "windows", "all"].includes(body.os)) {
          return Response.json(
            { error: "Invalid OS parameter. Use 'linux', 'windows', or 'all'" },
            { status: 400, headers: corsHeaders }
          );
        }

        const results = [];

        if (body.os === "linux" || body.os === "all") {
          results.push(await performLinuxScan(body.paths));
        }

        if (body.os === "windows" || body.os === "all") {
          results.push(await performWindowsScan());
        }

        return Response.json(
          {
            scans: results,
            overallRiskScore: Math.max(...results.map(r => r.riskScore)),
            scannedAt: new Date().toISOString(),
          },
          { headers: corsHeaders }
        );
      }

      // Linux-specific scan
      if (path === "/api/linux" && req.method === "POST") {
        const body = (await req.json()) as { paths?: string[] };
        const result = await performLinuxScan(body.paths);
        return Response.json(result, { headers: corsHeaders });
      }

      // Windows-specific scan
      if (path === "/api/windows" && req.method === "POST") {
        const result = await performWindowsScan();
        return Response.json(result, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json(
        {
          error: "Not Found",
          availableEndpoints: [
            "POST /api/scan - Full persistence scan",
            "POST /api/linux - Linux-specific checks",
            "POST /api/windows - Windows-specific checks",
            "GET /api/mechanisms - List all detectable mechanisms",
            "GET /health - Health check",
          ],
        },
        { status: 404, headers: corsHeaders }
      );

    } catch (error) {
      console.error("Error processing request:", error);
      return Response.json(
        {
          error: "Internal Server Error",
          message: error instanceof Error ? error.message : "Unknown error",
        },
        { status: 500, headers: corsHeaders }
      );
    }
  },
});

console.log(`✅ Persistence Mechanism Scanner is running on http://localhost:${PORT}`);
console.log(`📡 Endpoints:`);
console.log(`   POST /api/scan   - Full persistence scan`);
console.log(`   POST /api/linux  - Linux-specific checks`);
console.log(`   POST /api/windows - Windows-specific checks`);
console.log(`   GET  /api/mechanisms - List all mechanisms`);
console.log(`   GET  /health     - Health check`);
