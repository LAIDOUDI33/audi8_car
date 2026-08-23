// ============================================================================
// C2 Framework Lite - Type Definitions
// For Authorized Security Testing and Red Team Exercises Only
// ============================================================================

// ---------- Core Types ----------

export interface ApiResponse<T = unknown> {
  success: boolean;
  data: T;
  metadata: ResponseMetadata;
}

export interface ResponseMetadata {
  tool: string;
  timestamp: string;
  operationId: string;
  warning: string;
  mitreTactics?: string[];
}

// ---------- Payload Types ----------

export type PayloadType = 
  | 'windows-exe'
  | 'powershell'
  | 'linux-elf'
  | 'macos-dylib'
  | 'dll-sideloading'
  | 'hta-html'
  | 'office-macro'
  | 'python-stager'
  | 'net-assembly';

export type Platform = 'windows' | 'linux' | 'macos' | 'cross-platform';
export type Architecture = 'x86' | 'x64' | 'arm64';

export interface PayloadConfig {
  type: PayloadType;
  platform: Platform;
  architecture: Architecture;
  listenerId?: string;
  listenerUrl?: string;
  outputFormat: OutputFormat;
  staged: boolean;
  evasionTechniques: EvasionTechnique[];
  customTemplate?: string;
  encryptionKey?: string;
}

export type OutputFormat = 'raw' | 'base64' | 'hex' | 'source-code' | 'encrypted';

export interface GeneratedPayload {
  payloadId: string;
  type: PayloadType;
  platform: Platform;
  architecture: Architecture;
  listener: string;
  outputFormat: OutputFormat;
  payload: string;
  commandToExecute: string;
  mitreTechniques: string[];
  indicators: string[];
  warnings: string[];
  size: number;
  checksum: string;
}

export interface PayloadTemplate {
  id: string;
  name: string;
  type: PayloadType;
  description: string;
  platforms: Platform[];
  architectures: Architecture[];
  defaultEvasion: EvasionTechnique[];
  mitreTechniques: string[];
  difficulty: 'basic' | 'intermediate' | 'advanced' | 'expert';
}

// ---------- Evasion Types ----------

export type EvasionTechnique =
  | 'string-obfuscation'
  | 'amsi-bypass'
  | 'sleep-obfuscation'
  | 'process-hollowing'
  | 'process-injection'
  | 'environment-keying'
  | 'anti-debugging'
  | 'sandbox-evasion'
  | 'etw-bypass'
  | 'syscall-unhooking'
  | 'module-stomping'
  | 'callback-hollowing';

export interface EvasionConfig {
  technique: EvasionTechnique;
  enabled: boolean;
  parameters?: Record<string, unknown>;
}

export interface EvasionTechniqueInfo {
  id: EvasionTechnique;
  name: string;
  description: string;
  category: 'obfuscation' | 'anti-analysis' | 'memory' | 'behavioral';
  detectionDifficulty: 'easy' | 'medium' | 'hard' | 'very-hard';
  mitreTechniques: string[];
  platforms: Platform[];
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
}

// ---------- Listener Types ----------

export type ListenerType = 
  | 'http'
  | 'https'
  | 'tcp-bind'
  | 'tcp-reverse'
  | 'dns-tunnel'
  | 'smb-named-pipe'
  | 'websocket';

export interface ListenerConfig {
  name: string;
  type: ListenerType;
  host: string;
  port: number;
  sslEnabled?: boolean;
  sslCert?: string;
  sslKey?: string;
  profile?: MalleableProfile;
  killDate?: string;
  workingHours?: WorkingHours;
  jitter: JitterConfig;
  userAgentRotation?: UserAgentRotation;
}

export interface WorkingHours {
  startHour: number;
  endHour: number;
  timezone: string;
  daysOfWeek: number[]; // 0=Sunday, 6=Saturday
}

export interface JitterConfig {
  min: number; // percentage (0-100)
  max: number; // percentage (0-100)
}

export interface UserAgentRotation {
  enabled: boolean;
  agents: string[];
  rotationInterval: number; // in requests
}

export interface MalleableProfile {
  name: string;
  version: string;
  httpGet?: HttpTransactionConfig;
  httpPost?: HttpTransactionConfig;
  headers?: Record<string, string>;
  dataTransform?: DataTransform;
}

export interface HttpTransactionConfig {
  uri: string | string[];
  headers?: Record<string, string>;
  client?: ClientBehavior;
}

export interface ClientBehavior {
  header: string;
  value: string;
}

export interface DataTransform {
  type: 'base64' | 'base64url' | 'netbios' | 'mask' | 'custom';
  key?: string;
  algorithm?: string;
}

export interface Listener {
  id: string;
  config: ListenerConfig;
  status: ListenerStatus;
  createdAt: string;
  lastActivity?: string;
  connectedBeacons: string[];
  stats: ListenerStats;
}

export type ListenerStatus = 'created' | 'starting' | 'running' | 'stopping' | 'stopped' | 'error';

export interface ListenerStats {
  totalConnections: number;
  activeConnections: number;
  bytesReceived: number;
  bytesSent: number;
  commandsExecuted: number;
  uptimeSeconds: number;
}

// ---------- Beacon Types ----------

export type BeaconStatus = 'active' | 'inactive' | 'dormant' | 'lost' | 'exited';

export interface Beacon {
  id: string;
  listenerId: string;
  sessionInfo: SessionInfo;
  systemInfo: SystemInfo;
  processInfo: ProcessInfo;
  status: BeaconStatus;
  sleepInterval: SleepInterval;
  lastCallback: string;
  firstCallback: string;
  tasks: Task[];
  notes: string;
  tags: string[];
}

export interface SessionInfo {
  internalIp: string;
  externalIp?: string;
  hostname: string;
  username: string;
  domain?: string;
  pid: number;
  integrityLevel?: IntegrityLevel;
}

export type IntegrityLevel = 'low' | 'medium' | 'high' | 'system';

export interface SystemInfo {
  os: string;
  osVersion: string;
  architecture: Architecture;
  locale: string;
  timezone: string;
  isVM: boolean;
  isDomainJoined: boolean;
  installedSoftware?: string[];
  networkInterfaces?: NetworkInterface[];
}

export interface NetworkInterface {
  name: string;
  ip: string;
  mac: string;
  gateway?: string;
  dnsServers?: string[];
}

export interface ProcessInfo {
  name: string;
  pid: number;
  ppid: number;
  architecture: Architecture;
  isElevated: boolean;
  startTime: string;
  modules?: string[];
}

export interface SleepInterval {
  base: number; // seconds
  jitter: number; // percentage (0-100)
}

// ---------- Task/Command Types ----------

export type CommandType =
  | 'shell'
  | 'upload'
  | 'download'
  | 'screenshot'
  | 'keylogger'
  | 'escalate'
  | 'lateral-move'
  | 'persist'
  | 'migrate'
  | 'memory-dump'
  | 'process-list'
  | 'file-browser'
  | 'port-scan'
  | 'hashdump'
  | 'mimikatz'
  | 'custom';

export interface Task {
  id: string;
  beaconId: string;
  type: CommandType;
  command: string;
  parameters?: Record<string, unknown>;
  status: TaskStatus;
  createdAt: string;
  completedAt?: string;
  result?: TaskResult;
  timeout?: number;
}

export type TaskStatus = 'queued' | 'sent' | 'completed' | 'error' | 'timeout' | 'cancelled';

export interface TaskResult {
  output: string;
  error?: string;
  exitCode?: number;
  duration: number;
  size: number;
}

// ---------- Post-Exploitation Types ----------

export type PrivilegeEscalationTechnique =
  | 'uac-bypass'
  | 'potato-family'
  | 'dll-hijacking'
  | 'named-pipe-impersonation'
  | 'service-permissions'
  | 'always-install-elevated'
  | 'kernel-exploit'
  | 'token-impersonation';

export type LateralMovementTechnique =
  | 'psexec'
  | 'wmi-execution'
  | 'pass-the-hash'
  | 'pass-the-ticket'
  | 'rdp-hijack'
  | 'smb-relay'
  | 'dcom-execution'
  | 'scheduled-task'
  | 'winrm'
  | 'ssh-key';

export type PersistenceMechanism =
  | 'registry-run-keys'
  | 'scheduled-task'
  | 'service-creation'
  | 'wmi-subscription'
  | 'startup-folder'
  | 'bits-job'
  | 'logon-script'
  | 'image-file-execution';

export type CredentialHarvestMethod =
  | 'browser-credentials'
  | 'sam-dump'
  | 'lsa-secrets'
  | 'kerberos-tickets'
  | 'ssh-keys'
  | 'keepass-config'
  | 'ntds-dit'
  | 'dpapi-masterkeys';

export interface PostExploitResult {
  technique: string;
  success: boolean;
  output: string;
  artifacts: Artifact[];
  mitreTechniques: string[];
  riskLevel: string;
  recommendations: string[];
}

export interface Artifact {
  type: 'file' | 'registry' | 'network' | 'memory' | 'credential';
  path: string;
  content?: string;
  hash?: string;
  size?: number;
}

// ---------- Report Types ----------

export interface AttackPathReport {
  id: string;
  generatedAt: string;
  initialAccess: AttackStep[];
  execution: AttackStep[];
  persistence: AttackStep[];
  privilegeEscalation: AttackStep[];
  defenseEvasion: AttackStep[];
  credentialAccess: AttackStep[];
  discovery: AttackStep[];
  lateralMovement: AttackStep[];
  collection: AttackStep[];
  exfiltration: AttackStep[];
  commandAndControl: AttackStep[];
  impact: AttackStep[];
  summary: ReportSummary;
}

export interface AttackStep {
  stepNumber: number;
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  description: string;
  status: 'completed' | 'in-progress' | 'planned' | 'failed';
  beaconsInvolved: string[];
  artifacts: string[];
  timestamps: { start: string; end?: string };
}

export interface ReportSummary {
  totalSteps: number;
  completedSteps: number;
  techniquesUsed: string[];
  tacticsCovered: string[];
  timeElapsed: string;
  riskScore: number;
  detectionsLikely: string[];
}

export interface TimelineEntry {
  timestamp: string;
  eventType: 'beacon-checkin' | 'command-executed' | 'file-accessed' | 'connection-made' | 'technique-used';
  source: string;
  target?: string;
  details: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  mitreTechniques?: string[];
}

// ---------- MITRE ATT&CK Types ----------

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: MitreTacticId;
  description: string;
  detection: string;
  mitigation: string;
  references: string[];
  subtechniques?: MitreSubTechnique[];
}

export interface MitreSubTechnique {
  id: string;
  name: string;
  description: string;
  detection: string;
}

export type MitreTacticId = 
  | 'TA0001' // Initial Access
  | 'TA0002' // Execution
  | 'TA0003' // Persistence
  | 'TA0004' // Privilege Escalation
  | 'TA0005' // Defense Evasion
  | 'TA0006' // Credential Access
  | 'TA0007' // Discovery
  | 'TA0008' // Lateral Movement
  | 'TA0009' // Collection
  | 'TA0010' // Exfiltration
  | 'TA0011' // Command and Control
  | 'TA0012' // Impact
  | 'TA0043'; // Reconnaissance

export interface MitreMapping {
  capability: string;
  techniqueIds: string[];
  tacticName: string;
  tacticId: MitreTacticId;
  description: string;
}

// ---------- Audit Log Types ----------

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  operation: string;
  operator?: string;
  target?: string;
  details: Record<string, unknown>;
  ipAddress?: string;
  userAgent?: string;
  success: boolean;
  riskLevel: 'info' | 'low' | 'medium' | 'high' | 'critical';
}

// ---------- Health Check Types ----------

export interface HealthStatus {
  status: 'healthy' | 'degraded' | 'unhealthy';
  version: string;
  uptime: number;
  listeners: { total: number; active: number };
  beacons: { total: number; active: number };
  pendingTasks: number;
  memoryUsage: MemoryStats;
  auditLogs: number;
  lastOperation: string;
}

export interface MemoryStats {
  usedMB: number;
  totalMB: number;
  percentage: number;
}
