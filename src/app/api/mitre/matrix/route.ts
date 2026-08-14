/**
 * MITRE ATT&CK Matrix API Route
 * 
 * Provides comprehensive ATT&CK framework data including:
 * - All 14 enterprise tactics with techniques
 * - Coverage status for each technique
 * - Sub-techniques where applicable
 * - Detection and mitigation information
 * 
 * @route GET /api/mitre/matrix
 * @version 1.0.0
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type CoverageStatus = 'detected' | 'partial' | 'gap' | 'na';

interface Technique {
  id: string;
  name: string;
  description: string;
  tactic: string;
  tacticId: string;
  platforms: string[];
  dataSources: string[];
  detection: string;
  mitigation: string;
  coverage: CoverageStatus;
  subTechniques?: Technique[];
}

interface Tactic {
  id: string;
  name: string;
  description: string;
  shortName: string;
  techniques: Technique[];
}

interface MatrixResponse {
  version: string;
  lastUpdated: string;
  tactics: Tactic[];
  statistics: {
    totalTactics: number;
    totalTechniques: number;
    totalSubTechniques: number;
    coverageBreakdown: Record<CoverageStatus, number>;
    overallCoveragePercentage: number;
  };
}

// ============================================================================
// COMPLETE MITRE ATT&CK ENTERPRISE DATA
// ============================================================================

const ATTACK_MATRIX: Tactic[] = [
  {
    id: 'TA0043',
    name: 'Reconnaissance',
    shortName: 'Recon',
    description: 'The adversary is trying to gather information they can use to plan future operations.',
    techniques: [
      { id: 'T1595', name: 'Active Scanning', description: 'Actively scan systems to gather information about their configuration, vulnerabilities, or security posture', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Netflow', 'DNS logs', 'Firewall logs'], detection: 'Network traffic analysis, IDS alerts, port scan detection', mitigation: 'Network segmentation, monitoring, rate limiting', coverage: 'detected' },
      { id: 'T1592', name: 'Gather Victim Host Information', description: 'Collect information about victim hosts including system details, software, configurations', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'API logs'], detection: 'File integrity monitoring, system info query logging', mitigation: 'Information disclosure controls, access restrictions', coverage: 'detected' },
      { id: 'T1594', name: 'Gather Victim Network Information', description: 'Collect network infrastructure details, topology, trust relationships', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Netflow', 'Firewall logs', 'DNS logs'], detection: 'Network monitoring tools, DNS query analysis', mitigation: 'Limit public information exposure, network access controls', coverage: 'partial' },
      { id: 'T1593', name: 'Gather Victim Organization Information', description: 'Research target organization structure, employees, business relationships', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Web proxy logs', 'DNS logs', 'Social media'], detection: 'DLP solutions, web filtering, brand monitoring', mitigation: 'Employee awareness training, social media policies', coverage: 'partial' },
      { id: 'T1598', name: 'Phishing for Information', description: 'Send phishing messages specifically designed to gather information rather than deliver payloads', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Email gateway logs'], detection: 'Email gateway scanning, phishing detection', mitigation: 'Security awareness training, email filtering', coverage: 'detected' },
      { id: 'T1590', name: 'Gather Victim Identity Information', description: 'Research identities of individuals associated with target organization', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS'], dataSources: ['Authentication logs', 'Identity stores'], detection: 'Identity monitoring services, credential exposure checks', mitigation: 'Social media privacy settings, data minimization', coverage: 'gap' },
      { id: 'T1596', name: 'Search Open Websites/Domains', description: 'Search open sources, websites, and domains for information about targets', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web proxy logs', 'DNS logs'], detection: 'DLP, web filtering, OSINT monitoring', mitigation: 'Minimize public information, monitor data leaks', coverage: 'na' },
      { id: 'T1597', name: 'Search Closed Technical Databases', description: 'Search technical databases, vulnerability databases for target information', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Database logs', 'Application logs'], detection: 'Database access monitoring, query logging', mitigation: 'Access controls on sensitive databases', coverage: 'na' },
      { id: 'T1599', name: 'Network Boundary Bridging', description: 'Identify and exploit connections between networks of different trust levels', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Netflow', 'Firewall logs', 'VPN logs'], detection: 'Cross-network traffic monitoring', mitigation: 'Network segmentation, DMZ isolation', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0042',
    name: 'Resource Development',
    shortName: 'Resource',
    description: 'The adversary is trying to establish resources they can use to support operations.',
    techniques: [
      { id: 'T1582', name: 'Obtain Capabilities', description: 'Acquire malware, tools, exploit code, or other capabilities for operations', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['File logs', 'Download logs'], detection: 'Malware analysis, sandboxing, file reputation', mitigation: 'Code signing requirements, application allowlisting', coverage: 'gap' },
      { id: 'T1583', name: 'Establish Infrastructure', description: 'Set up command and control infrastructure including domains, servers, services', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Netflow', 'DNS logs', 'Cloud API logs'], detection: 'Threat intelligence feeds, domain registration monitoring', mitigation: 'Domain registration monitoring, IP reputation', coverage: 'partial' },
      { id: 'T1584', name: 'Compromise Infrastructure', description: 'Take over existing infrastructure such as servers, websites, or accounts', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Authentication logs', 'Account change logs'], detection: 'Anomaly detection in account behavior', mitigation: 'MFA, account monitoring, privileged access management', coverage: 'detected' },
      { id: 'T1585', name: 'Establish Accounts', description: 'Create accounts on various platforms for use in operations', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account creation logs', 'Authentication logs'], detection: 'New account monitoring, anomaly detection', mitigation: 'Account approval processes, verification requirements', coverage: 'detected' },
      { id: 'T1587', name: 'Develop Capabilities', description: 'Create custom malware, tools, or exploits tailored to specific targets', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'Build pipelines'], detection: 'Malware sandboxing, code repository monitoring', mitigation: 'Secure development practices, supply chain security', coverage: 'gap' },
      { id: 'T1588', name: 'Obtain/Capitalize Capabilities', description: 'Acquire and modify existing publicly available malware or tools', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Download logs'], detection: 'Malware signature matching, file reputation', mitigation: 'Application whitelisting, download restrictions', coverage: 'na' },
      { id: 'T1589', name: 'Generate Personas', description: 'Create fake online identities for social engineering operations', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Authentication logs', 'Account creation logs'], detection: 'Behavioral analytics, identity verification', mitigation: 'Identity verification, social media monitoring', coverage: 'na' },
      { id: 'T1608', name: 'Stage Capabilities', description: 'Prepare payloads, tools, or files for delivery to target systems', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['File logs', 'Netflow', 'Upload logs'], detection: 'File reputation services, upload scanning', mitigation: 'Download restrictions, content inspection', coverage: 'partial' },
      { id: 'T1609', name: 'Publicly Available Information', description: 'Gather information from publicly available sources to support operations', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS'], dataSources: ['Web proxy logs', 'DNS logs'], detection: 'OSINT monitoring, data leak detection', mitigation: 'Information control policies, employee training', coverage: 'na' },
    ],
  },
  {
    id: 'TA0001',
    name: 'Initial Access',
    shortName: 'Initial',
    description: 'The adversary is trying to get into your network.',
    techniques: [
      { id: 'T1566', name: 'Phishing', description: 'Targeted phishing campaigns to gain initial access through user interaction', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Email gateway logs'], detection: 'Email gateway scanning, user reporting, link analysis', mitigation: 'Security awareness training, email filtering, MFA', coverage: 'detected', subTechniques: [
        { id: 'T1566.001', name: 'Spearphishing Attachment', description: 'Send phishing emails with malicious attachments', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'File logs', 'Antivirus logs'], detection: 'AV scanning attachments, sandbox detonation', mitigation: 'Attachment filtering, user training', coverage: 'detected' },
        { id: 'T1566.002', name: 'Spearphishing Link', description: 'Send phishing emails containing malicious links', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Web proxy logs'], detection: 'URL sandboxing, reputation checking', mitigation: 'Link filtering, URL rewriting', coverage: 'detected' },
        { id: 'T1566.003', name: 'Spearphishing via Service', description: 'Phishing through external services like cloud storage', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Authentication logs', 'Cloud service logs'], detection: 'Service-specific logging, anomaly detection', mitigation: 'MFA for all services, access reviews', coverage: 'partial' },
        { id: 'T1566.004', name: 'Spearphishing Voice (Vishing)', description: 'Voice-based social engineering attacks', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Call records', 'VoIP logs'], detection: 'Call pattern analysis, caller ID verification', mitigation: 'Callback procedures, verification protocols', coverage: 'gap' },
      ]},
      { id: 'T1190', name: 'Exploit Public-Facing Application', description: 'Exploit vulnerability in internet-facing application to gain initial access', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web application logs', 'Netflow', 'WAF logs'], detection: 'WAF, IDS/IPS alerts, application logging', mitigation: 'Patch management, WAF deployment, hardening', coverage: 'detected' },
      { id: 'T1133', name: 'External Remote Services', description: 'Exploit external remote access services like VPNs or remote desktop', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'VPN logs', 'RDP logs'], detection: 'Failed login monitoring, geo-location analysis', mitigation: 'MFA, VPN security, conditional access', coverage: 'detected' },
      { id: 'T1091', name: 'Replication Through Removable Media', description: 'Spread via removable media like USB drives to gain initial access', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'USB connection events'], detection: 'USB device monitoring, autorun blocking', mitigation: 'Port control, encryption, endpoint protection', coverage: 'partial' },
      { id: 'T0865', name: 'Supply Chain Compromise', description: 'Compromise software supply chain to distribute malicious components', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'Update logs'], detection: 'Software integrity checks, update verification', mitigation: 'Vendor verification, code review, signed updates', coverage: 'gap' },
      { id: 'T1078', name: 'Valid Accounts', description: 'Use stolen, default, or otherwise valid credentials for initial access', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account usage logs'], detection: 'Impossible travel detection, anomaly detection', mitigation: 'Password policies, MFA, credential hygiene', coverage: 'detected', subTechniques: [
        { id: 'T1078.001', name: 'Default Accounts', description: 'Use default system accounts that have not been changed', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account creation logs'], detection: 'Default credential scans, password audits', mitigation: 'Remove defaults, enforce password changes', coverage: 'detected' },
        { id: 'T1078.002', name: 'Domain Accounts', description: 'Use Active Directory domain accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows'], dataSources: ['Active Directory logs', 'Authentication logs'], detection: 'AD anomaly detection, logon pattern analysis', mitigation: 'Password policies, MFA, privileged access', coverage: 'detected' },
        { id: 'T1078.003', name: 'Local Accounts', description: 'Use local machine accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Local account logs'], detection: 'Brute force detection, local admin monitoring', mitigation: 'Account lockout, MFA, local admin restrictions', coverage: 'detected' },
        { id: 'T1078.004', name: 'Cloud Accounts', description: 'Use cloud service provider accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud audit logs', 'Authentication logs'], detection: 'Cloud access patterns, anomalous sign-ins', mitigation: 'Cloud MFA, conditional access, monitoring', coverage: 'partial' },
      ]},
      { id: 'T1189', name: 'Drive-by Compromise', description: 'Gain access by exploiting vulnerable software when user visits website', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Web proxy logs', 'Process crash logs'], detection: 'Browser exploitation detection, EDR alerts', mitigation: 'Patch browsers, use ad blockers, sandboxing', coverage: 'gap' },
      { id: 'T1187', name: 'Forced Authentication', description: 'Force authentication to capture hashes or tokens', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows'], dataSources: ['Authentication logs', 'Network traffic'], detection: 'NTLM auditing, SMB monitoring', mitigation: 'Disable LLMNR/NBT-NS, SMB signing', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0002',
    name: 'Execution',
    shortName: 'Execution',
    description: 'The adversary is trying to run malicious code.',
    techniques: [
      { id: 'T1059', name: 'Command and Scripting Interpreter', description: 'Abuse command-line interpreters and scripting languages to execute commands', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Command logs', 'Script execution logs'], detection: 'Process command-line logging, script block logging', mitigation: 'Application allowlisting, constrained environments', coverage: 'detected', subTechniques: [
        { id: 'T1059.001', name: 'PowerShell', description: 'Use PowerShell for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'PowerShell logs', 'Windows event logs'], detection: 'PowerShell logging, module loading events', mitigation: 'Constrained language mode, AMSI, JEA', coverage: 'detected' },
        { id: 'T1059.003', name: 'Windows Command Shell', description: 'Use cmd.exe for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'Command line logs'], detection: 'Command-line auditing, process creation events', mitigation: 'AppLocker rules, command-line restrictions', coverage: 'detected' },
        { id: 'T1059.004', name: 'Unix Shell', description: 'Use bash/sh/zsh/csh/tcsh for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux', 'macOS'], dataSources: ['Process logs', 'Shell history', 'Audit logs'], detection: 'Shell command logging, auditd monitoring', mitigation: 'Audit shell activity, restrict shell access', coverage: 'detected' },
        { id: 'T1059.005', name: 'Visual Basic', description: 'Use VBScript/VBA/Macros for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'Office macro logs'], detection: 'Macro scanning, WMI process tracking', mitigation: 'Disable macros, block VBS execution', coverage: 'detected' },
        { id: 'T1059.006', name: 'Python', description: 'Use Python interpreter for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Python import logs'], detection: 'Python process monitoring, module tracking', mitigation: 'Python installation control, app control', coverage: 'partial' },
        { id: 'T1059.007', name: 'JavaScript', description: 'Use JavaScript/JScript for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'macOS'], dataSources: ['Process logs', 'Browser logs'], detection: 'Script engine logging, JS runtime monitoring', mitigation: 'Restrict script engines, browser hardening', coverage: 'partial' },
        { id: 'T1059.008', name: 'Node.js', description: 'Use Node.js runtime for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'NPM logs'], detection: 'Node.js process monitoring, package tracking', mitigation: 'Runtime environment control, npm audit', coverage: 'partial' },
      ]},
      { id: 'T1204', name: 'User Execution', description: 'Trick users into executing malicious code through social engineering', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'File logs', 'Antivirus logs'], detection: 'Application execution logs, behavior monitoring', mitigation: 'User training, application allowlisting', coverage: 'detected', subTechniques: [
        { id: 'T1204.001', name: 'Malicious File', description: 'User opens malicious file', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Antivirus logs', 'Process logs'], detection: 'AV scanning, sandbox detonation', mitigation: 'File type restrictions, attachment blocking', coverage: 'detected' },
        { id: 'T1204.002', name: 'Malicious Link', description: 'User clicks malicious link', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Web proxy logs', 'Browser logs'], detection: 'URL filtering, click tracking', mitigation: 'Link inspection, browser warnings', coverage: 'detected' },
      ]},
      { id: 'T1047', name: 'Windows Management Instrumentation', description: 'Use WMI to execute commands and manage systems', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'WMI logs', 'Event logs'], detection: 'WMI event logging, permanent event subscriptions', mitigation: 'WMI namespace permissions, event subscription monitoring', coverage: 'detected' },
      { id: 'T1053', name: 'Scheduled Task/Job', description: 'Abuse scheduling mechanisms to execute code at specified times', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Scheduled task logs', 'Cron logs'], detection: 'Schedule change monitoring, new task/job alerts', mitigation: 'Restrict scheduled tasks, job permissions', coverage: 'detected', subTechniques: [
        { id: 'T1053.005', name: 'Scheduled Task', description: 'Use Windows Task Scheduler', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Scheduled task logs', 'Security event logs'], detection: 'Task creation events, schtasks monitoring', mitigation: 'Task restrictions, privileged task approval', coverage: 'detected' },
        { id: 'T1053.003', name: 'Cron', description: 'Use cron jobs on Unix/Linux/macOS', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux', 'macOS'], dataSources: ['Cron logs', 'File modification logs'], detection: 'Cron modification alerts, crontab monitoring', mitigation: 'Cron job restrictions, file integrity', coverage: 'detected' },
        { id: 'T1053.002', name: 'At', description: 'Use at command for scheduled execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux', 'macOS'], dataSources: ['Process logs', 'At job logs'], detection: 'At job creation monitoring', mitigation: 'Restrict at command usage', coverage: 'detected' },
        { id: 'T1053.006', name: 'Systemd Timers', description: 'Use systemd timers for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux'], dataSources: ['Systemd logs', 'Timer unit files'], detection: 'Timer unit file monitoring', mitigation: 'Systemd permissions, timer restrictions', coverage: 'detected' },
      ]},
      { id: 'T1559', name: 'Inter-Process Communication', description: 'Execute code via IPC mechanisms like COM objects', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'macOS'], dataSources: ['Process logs', 'API call logs', 'COM logs'], detection: 'API call monitoring, COM object tracking', mitigation: 'Component access controls, COM restrictions', coverage: 'partial' },
      { id: 'T1203', name: 'Exploitation for Client Execution', description: 'Exploit client-side vulnerability to execute code', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Antivirus logs'], detection: 'Exploit protection, EDR behavioral detection', mitigation: 'Patch applications, application sandboxing', coverage: 'gap' },
      { id: 'T1550', name: 'Use Alternate Authentication Material', description: 'Use alternate credentials like hashes or tickets for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'Pass-the-hash detection, golden ticket detection', mitigation: 'Credential protections, LSA protection', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    shortName: 'Persistence',
    description: 'The adversary is trying to maintain their foothold.',
    techniques: [
      { id: 'T1547', name: 'Boot or Logon Autostart Execution', description: 'Configure automatic execution at system boot or user logon', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Registry logs', 'File logs', 'Boot logs', 'Startup folder logs'], detection: 'Registry/file change monitoring, boot logging', mitigation: 'Startup folder restrictions, boot logging', coverage: 'detected', subTechniques: [
        { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder', description: 'Persist via registry run keys or startup folder', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Registry logs', 'File logs', 'Process logs'], detection: 'Run key monitoring, startup folder watching', mitigation: 'Registry ACLs, startup folder restrictions', coverage: 'detected' },
        { id: 'T1547.004', name: 'Winlogon Helper DLL', description: 'Load DLL via Winlogon', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Registry logs', 'DLL load logs'], detection: 'Winlogon registry key monitoring', mitigation: 'Registry key protection', coverage: 'detected' },
        { id: 'T1547.006', name: 'Kernel Modules and Drivers', description: 'Load malicious kernel drivers', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux'], dataSources: ['Driver load logs', 'Module load logs'], detection: 'Driver signature enforcement, ELAM', mitigation: 'Driver blocklist, kernel patch protection', coverage: 'partial' },
        { id: 'T1547.010', name: 'Port Monitors', description: 'Add port monitors for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Registry logs', 'Print service logs'], detection: 'Port monitor registry monitoring', mitigation: 'Port monitor restrictions', coverage: 'partial' },
        { id: 'T1547.012', name: 'Print Processors', description: 'Add print processors for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Registry logs', 'Print spooler logs'], detection: 'Print processor registry monitoring', mitigation: 'Print processor restrictions', coverage: 'gap' },
      ]},
      { id: 'T1543', name: 'Create or Modify System Process', description: 'Create or modify system-level processes/services for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Service logs', 'Process logs', 'Daemon logs'], detection: 'Service modification alerts, new service detection', mitigation: 'Service permission controls, service hardening', coverage: 'detected', subTechniques: [
        { id: 'T1543.003', name: 'Windows Service', description: 'Create or modify Windows service', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Service logs', 'Security event logs', 'Process logs'], detection: 'New service alerts, SCManager monitoring', mitigation: 'Service creation restrictions, service ACLs', coverage: 'detected' },
        { id: 'T1543.002', name: 'Systemd Service', description: 'Create systemd unit for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Linux'], dataSources: ['Systemd logs', 'Unit file modifications'], detection: 'Unit file monitoring, systemctl audit', mitigation: 'Systemd permissions, unit file protection', coverage: 'detected' },
        { id: 'T1543.001', name: 'Launch Agent', description: 'Create macOS launch agent', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['macOS'], dataSources: ['Launch agent logs', 'File modification logs'], detection: 'Launch agent directory monitoring', mitigation: 'Launch daemon restrictions', coverage: 'detected' },
      ]},
      { id: 'T1098', name: 'Account Manipulation', description: 'Manipulate accounts to maintain access', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account change logs', 'AD logs', 'IAM logs'], detection: 'Account modification alerts, privilege escalation detection', mitigation: 'Account change reviews, least privilege', coverage: 'detected', subTechniques: [
        { id: 'T1098.001', name: 'Additional Cloud Credentials', description: 'Add cloud credentials to accounts', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud IAM logs', 'API key logs'], detection: 'Credential addition monitoring', mitigation: 'Cloud credential lifecycle management', coverage: 'partial' },
        { id: 'T1098.005', name: 'Domain Account Modification', description: 'Modify domain accounts for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['AD logs', 'Domain controller logs'], detection: 'AD change monitoring, group membership alerts', mitigation: 'AD delegation controls, change approval', coverage: 'detected' },
      ]},
      { id: 'T1505', name: 'Server Software Component', description: 'Modify server software for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux'], dataSources: ['File logs', 'Web logs', 'Configuration logs'], detection: 'Web content integrity, config file monitoring', mitigation: 'Server hardening, config file protection', coverage: 'partial' },
      { id: 'T1136', name: 'Create Account', description: 'Create accounts for persistent access', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account creation logs', 'Authentication logs'], detection: 'New account alerts, anomaly detection', mitigation: 'Account provisioning controls, approvals', coverage: 'detected', subTechniques: [
        { id: 'T1136.001', name: 'Local Account', description: 'Create local user account', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Local account logs'], detection: 'New local user events, net user monitoring', mitigation: 'Local admin restrictions, account naming conventions', coverage: 'detected' },
        { id: 'T1136.002', name: 'Domain Account', description: 'Create domain account', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['AD logs', 'DC security logs'], detection: 'New domain user events, DS monitoring', mitigation: 'AD provisioning controls, delegated administration', coverage: 'detected' },
        { id: 'T1136.003', name: 'Cloud Account', description: 'Create cloud account', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud audit logs', 'IAM logs'], detection: 'Cloud account creation alerts', mitigation: 'Cloud provisioning controls, JIT access', coverage: 'partial' },
      ]},
      { id: 'T1554', name: 'Compromise Client Software Binary', description: 'Modify legitimate client executables', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File integrity logs', 'Binary hash logs'], detection: 'Binary hash monitoring, code signing validation', mitigation: 'Preload/dylib insert protection, binary whitelisting', coverage: 'gap' },
      { id: 'T1176', name: 'Browser Extensions', description: 'Install malicious browser extensions', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Browser extension logs', 'File logs'], detection: 'Extension installation monitoring', mitigation: 'Extension allowlisting, enterprise policies', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0004',
    name: 'Privilege Escalation',
    shortName: 'PrivEsc',
    description: 'The adversary is trying to gain higher-level permissions.',
    techniques: [
      { id: 'T1068', name: 'Exploitation for Privilege Escalation', description: 'Exploit software vulnerability for higher privileges', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Exploit protection logs'], detection: 'Exploit protection, EDR behavioral analysis', mitigation: 'Patch OS and software, run as non-admin', coverage: 'gap' },
      { id: 'T1548', name: 'Abuse Elevation Control Mechanism', description: 'Bypass UAC or other elevation controls', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'UAC logs', 'Sudo logs'], detection: 'UAC bypass detection, sudo abuse monitoring', mitigation: 'UAC configuration, sudo restrictions', coverage: 'detected', subTechniques: [
        { id: 'T1548.002', name: 'Bypass UAC', description: 'Bypass User Account Control', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'UAC virtualization logs'], detection: 'UAC event monitoring, elevation prompts', mitigation: 'UAC level settings, consent prompt always', coverage: 'detected' },
        { id: 'T1548.003', name: 'Sudo and Sudo Caching', description: 'Abuse sudo caching for privilege escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Linux', 'macOS'], dataSources: ['Sudo logs', 'Authentication logs'], detection: 'Sudo usage monitoring, timestamp manipulation', mitigation: 'Sudo timeout reduction, NOPASSWD restriction', coverage: 'detected' },
      ]},
      { id: 'T1078', name: 'Valid Accounts', description: 'Use privileged accounts for escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account usage logs'], detection: 'Privileged account usage monitoring', mitigation: 'PAM solutions, just-in-time access', coverage: 'detected' },
      { id: 'T1574', name: 'Hijack Execution Flow', description: 'Hijack normal execution flow to run malicious code elevated', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'DLL load logs'], detection: 'DLL hijacking detection, path interception alerts', mitigation: 'Known DLLs list, safe search mode', coverage: 'partial', subTechniques: [
        { id: 'T1574.001', name: 'DLL Search Order Hijacking', description: 'Hijack DLL loading via search order', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'File logs', 'DLL load events'], detection: 'DLL load monitoring, unsafe DLL loading', mitigation: 'Safe DLL search mode, known DLLs', coverage: 'partial' },
        { id: 'T1574.002', name: 'DLL Side-Loading', description: 'Side-load malicious DLL alongside legitimate executable', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'File logs'], detection: 'Unsigned DLL alerts, side-load detection', mitigation: 'Code signing enforcement, binary allowlist', coverage: 'partial' },
        { id: 'T1574.007', name: 'Path Interception via PATH Environment Variable', description: 'Intercept via PATH variable manipulation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux'], dataSources: ['Process logs', 'Environment variable logs'], detection: 'PATH modification alerts', mitigation: 'PATH environment controls, secure path', coverage: 'partial' },
        { id: 'T1574.008', name: 'Path Interception via Search Order Hijacking', description: 'Intercept via search order in Linux', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Linux'], dataSources: ['Process logs', 'Library load logs'], detection: 'LD_PRELOAD monitoring, library path alerts', mitigation: 'Library path restrictions, RPATH/RUNPATH', coverage: 'partial' },
        { id: 'T1574.010', name: 'Services File Permissions Weakness', description: 'Exploit weak service binary permissions', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['File logs', 'Service logs', 'Process logs'], detection: 'Service binary change alerts, permission audits', mitigation: 'Service binary permissions, regular audits', coverage: 'detected' },
        { id: 'T1574.011', name: 'Path Interception via PATH Environment Variable', description: 'Intercept executables via PATH', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux'], dataSources: ['Process logs', 'Environment variable logs'], detection: 'PATH modification alerts', mitigation: 'Secure PATH configuration', coverage: 'partial' },
        { id: 'T1574.012', name: 'Corrupt Executable for Injection', description: 'Corrupt executable to trigger repair mechanism', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'File integrity logs'], detection: 'Repair mechanism invocation alerts', mitigation: 'SFC/repair monitoring', coverage: 'gap' },
      ]},
      { id: 'T1484', name: 'Domain Policy Modification', description: 'Modify domain policies for privilege escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['AD logs', 'GPO logs', 'DC security logs'], detection: 'GPO change monitoring, domain policy alerts', mitigation: 'GPO change approvals, delegation controls', coverage: 'detected' },
      { id: 'T1547', name: 'Boot or Logon Autostart Execution', description: 'Persist with elevated privileges via boot/logon', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Registry logs', 'File logs', 'Boot logs'], detection: 'Rootkit detection, boot component monitoring', mitigation: 'Secure boot, boot component protection', coverage: 'detected' },
      { id: 'T1134', name: 'Access Token Manipulation', description: 'Manipulate access tokens for privilege escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'Token logs', 'Authentication logs'], detection: 'Token manipulation detection, privilege alerts', mitigation: 'Token protection, PPL processes', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    shortName: 'DefenseEv',
    description: 'The adversary is trying to avoid being detected.',
    techniques: [
      { id: 'T1562', name: 'Impair Defenses', description: 'Disable or impair security tools and defenses', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs', 'Firewall logs'], detection: 'Security tool status monitoring, tamper alerts', mitigation: 'Tamper protection, EDR self-protection', coverage: 'detected', subTechniques: [
        { id: 'T1562.001', name: 'Disable or Modify Tools', description: 'Disable AV/firewall/EDR', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs', 'AV logs'], detection: 'AV disablement alerts, service stop events', mitigation: 'Tamper protection enabled, password protect', coverage: 'detected' },
        { id: 'T1562.002', name: 'Disable Windows Event Logging', description: 'Disable Windows event logging', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Windows event logs', 'Registry logs'], detection: 'Log clearing events, wevtutil monitoring', mitigation: 'Log protection, SIEM forwarding', coverage: 'detected' },
        { id: 'T1562.004', name: 'Disable or Modify System Firewall', description: 'Disable host firewall', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Firewall logs', 'Rule change logs'], detection: 'Firewall rule changes, disablement events', mitigation: 'Firewall policy locks, GPO enforcement', coverage: 'detected' },
        { id: 'T1562.006', name: 'Indicate Compromise', description: 'Fake indicators of compromise', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Antivirus logs', 'EDR logs'], detection: 'Behavioral analysis, false positive detection', mitigation: 'Hunt-based detection, threat intelligence', coverage: 'gap' },
        { id: 'T1562.010', name: 'Downgrade Attack', description: 'Downgrade security features', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Protocol logs', 'TLS logs'], detection: 'Protocol downgrade detection', mitigation: 'Enforce strong protocols only', coverage: 'gap' },
      ]},
      { id: 'T1027', name: 'Obfuscated Files or Information', description: 'Obfuscate files to evade signature-based detection', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Binary analysis'], detection: 'File entropy analysis, unpacking detection', mitigation: 'File scanning, sandbox analysis', coverage: 'partial', subTechniques: [
        { id: 'T1027.002', name: 'Software Packing', description: 'Pack binaries to hide them from analysis', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Unpacking logs'], detection: 'Unpacking sandbox, packer signatures', mitigation: 'Packed binary blocking, emulation', coverage: 'partial' },
        { id: 'T1027.003', name: 'Steganography', description: 'Hide data within other files', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Image analysis'], detection: 'Steganography detection, file analysis', mitigation: 'File type validation, DLP', coverage: 'gap' },
        { id: 'T1027.004', name: 'Compile After Delivery', description: 'Compile code after delivery to evade detection', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Compiler logs'], detection: 'Compiler invocation monitoring', mitigation: 'Restrict compiler availability', coverage: 'gap' },
        { id: 'T1027.005', name: 'Indicator Removal from Tools', description: 'Remove indicators from tools/binaries', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Binary analysis'], detection: 'Binary analysis, indicator scanning', mitigation: 'Allowlisting, code signing', coverage: 'partial' },
      ]},
      { id: 'T1036', name: 'Masquerading', description: 'Masquerade as legitimate files or programs', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'Digital signature logs'], detection: 'File name/path analysis, signature validation', mitigation: 'Signed binary policy, file naming rules', coverage: 'detected', subTechniques: [
        { id: 'T1036.001', name: 'Invalid Code Signature', description: 'Use invalid or fake code signatures', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Digital signature logs', 'File logs'], detection: 'Signature validation failures', mitigation: 'Enforce signature validation', coverage: 'detected' },
        { id: 'T1036.002', name: 'Right-to-Left Override', description: 'Use RTL override to disguise file names', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['File logs', 'Process logs'], detection: 'RTL character detection', mitigation: 'RTL character filtering', coverage: 'detected' },
        { id: 'T1036.004', name: 'Masquerade Task or Service', description: 'Fake task/service name', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux'], dataSources: ['Process logs', 'Service logs'], detection: 'Service name validation, process name analysis', mitigation: 'Service naming conventions, allowlists', coverage: 'detected' },
        { id: 'T1036.005', name: 'Match Legitimate Name or Location', description: 'Match legitimate names or locations', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Known good hash comparison', mitigation: 'Allowlist approach, file integrity', coverage: 'detected' },
        { id: 'T1036.007', name: 'Double File Extension', description: 'Use double file extensions', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['File logs'], detection: 'Double extension detection', mitigation: 'File extension display policy', coverage: 'detected' },
        { id: 'T1036.008', name: 'Masquerade File Extension', description: 'Change file extension to masquerade', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'Magic number vs extension check', mitigation: 'File association controls', coverage: 'detected' },
      ]},
      { id: 'T1218', name: 'Signed Binary Proxy Execution', description: 'Use signed legitimate binaries for proxy execution', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Process logs', 'Command line logs'], detection: 'LOLBins usage monitoring, parent-child analysis', mitigation: 'AppLocker rules, Sysmon monitoring', coverage: 'detected' },
      { id: 'T1112', name: 'Modify Registry', description: 'Modify registry for evasion or persistence', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Registry logs', 'Process logs'], detection: 'Registry change monitoring, suspicious key access', mitigation: 'Registry ACLs, change auditing', coverage: 'detected' },
      { id: 'T1221', name: 'Template Injection', description: 'Inject code into Office templates', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Process logs', 'File logs', 'Office logs'], detection: 'Template macro scanning, template monitoring', mitigation: 'Template restrictions, trusted locations', coverage: 'partial' },
      { id: 'T1140', name: 'Deobfuscate/Decode Files or Information', description: 'Deobfuscate encoded content at runtime', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Memory dumps'], detection: 'Decode routine detection, memory analysis', mitigation: 'Behavioral analysis, memory scanning', coverage: 'partial' },
      { id: 'T1055', name: 'Process Injection', description: 'Inject code into legitimate processes', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API calls', 'Memory dumps'], detection: 'Injection technique detection, ETW monitoring', mitigation: 'ETW monitoring, process creation auditing', coverage: 'partial' },
      { id: 'T1070', name: 'Indicator Removal', description: 'Remove evidence of compromise', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'Audit logs'], detection: 'Log deletion alerts, artifact removal detection', mitigation: 'Centralized logging, immutable logs', coverage: 'detected' },
      { id: 'T1112', name: 'Modify Registry', description: 'Modify registry settings', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Registry logs', 'Process logs'], detection: 'Registry change monitoring', mitigation: 'Registry ACLs, change auditing', coverage: 'detected' },
      { id: 'T1202', name: 'Indirect Command Execution', description: 'Execute commands indirectly through other programs', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Process logs', 'Command line logs'], detection: 'Indirect execution patterns, LOLBins', mitigation: 'AppLocker, command-line auditing', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    shortName: 'CredAccess',
    description: 'The adversary is trying to steal account names and passwords.',
    techniques: [
      { id: 'T1003', name: 'OS Credential Dumping', description: 'Dump credentials from operating system storage', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API calls', 'LSA logs'], detection: 'Credential dump tool detection, LSASS access', mitigation: 'LSASS protection, credential guards', coverage: 'detected', subTechniques: [
        { id: 'T1003.001', name: 'LSASS Memory', description: 'Dump LSASS memory for credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Process logs', 'Handle access logs'], detection: 'LSASS access alerts, dump tool signatures', mitigation: 'Protected LSA, PPL for LSASS', coverage: 'detected' },
        { id: 'T1003.002', name: 'Security Account Manager', description: 'Dump SAM database', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['File logs', 'Registry logs'], detection: 'SAM file access alerts', mitigation: 'SAM encryption, volume encryption', coverage: 'detected' },
        { id: 'T1003.003', name: 'NTDS', description: 'Dump NTDS.dit for domain credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['File logs', 'VSS logs'], detection: 'NTDS access alerts, VSS activity', mitigation: 'DC hardening, DCSync prevention', coverage: 'detected' },
        { id: 'T1003.004', name: 'LSA Secrets', description: 'Dump LSA secrets', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Registry logs', 'Process logs'], detection: 'LSA key access alerts', mitigation: 'LSA protection, running as PPL', coverage: 'detected' },
        { id: 'T1003.005', name: 'Cached Domain Credentials', description: 'Dump cached domain credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Registry logs'], detection: 'Cached creds access alerts', mitigation: 'Cache size limits, cache disabling', coverage: 'detected' },
        { id: 'T1003.006', name: 'DCSync', description: 'Replicate domain credentials via DRS', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['AD logs', 'DRS logs'], detection: 'DCSync replication alerts', mitigation: 'DCSync detection, AD permissions', coverage: 'detected' },
        { id: 'T1003.007', name: '/etc/passwd and /etc/shadow', description: 'Read Unix credential files', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Linux', 'macOS'], dataSources: ['File access logs', 'Process logs'], detection: 'Password file access alerts', mitigation: 'File permissions, shadow group', coverage: 'detected' },
        { id: 'T1003.008', name: '/etc/passwd', description: 'Read /etc/passwd for user enumeration', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Linux', 'macOS'], dataSources: ['File access logs'], detection: 'Passwd file read alerts', mitigation: 'File permissions, PAM logging', coverage: 'detected' },
        { id: 'T1003.009', name: 'Keychain', description: 'Dump macOS keychain credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['macOS'], dataSources: ['Process logs', 'Keychain logs'], detection: 'Keychain access alerts', mitigation: 'Keychain password, MFA', coverage: 'partial' },
        { id: 'T1003.010', name: 'Credentials from Password Stores', description: 'Extract credentials from password managers', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'File logs'], detection: 'Password manager access alerts', mitigation: 'Master password, hardware token', coverage: 'partial' },
      ]},
      { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', description: 'Steal or forge Kerberos tickets for authentication', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs', 'Process logs'], detection: 'Golden/Silver ticket detection, AS-REP roasting', mitigation: 'Kerberos security features, smart cards', coverage: 'detected', subTechniques: [
        { id: 'T1558.001', name: 'Golden Ticket', description: 'Forge krbtgt ticket for any access', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'krbtgt hash use alerts, lifetime anomalies', mitigation: 'krbtgt password rotation, AES-only', coverage: 'detected' },
        { id: 'T1558.002', name: 'Silver Ticket', description: 'Forge service ticket for specific service', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'Service account misuse, SPN anomalies', mitigation: 'Service account security, managed SPNs', coverage: 'detected' },
        { id: 'T1558.003', name: 'Kerberoasting', description: 'Request and crack service tickets offline', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'Kerberos TGS requests, cracking attempts', mitigation: 'Strong service passwords, protected users', coverage: 'detected' },
        { id: 'T1558.004', name: 'AS-REP Roasting', description: 'Target accounts without pre-auth', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'AS-REQ without pre-auth', mitigation: 'Require pre-authentication, protected users', coverage: 'detected' },
        { id: 'T1558.006', name: 'Steal or Forge Kerberos Tickets', description: 'Steal tickets from memory or session', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Process logs', 'Memory dumps'], detection: 'Ticket extraction from memory', mitigation: 'Session protection, restricted sessions', coverage: 'partial' },
      ]},
      { id: 'T1557', name: 'Adversary-in-the-Middle', description: 'Intercept credentials via man-in-the-middle attack', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Network traffic', 'Certificate logs', 'LLMNR/NBT-NS logs'], detection: 'LLMNR/NBT-NS monitoring, certificate alerts', mitigation: 'Disable LLMNR/NBT-NS, certificate pinning', coverage: 'detected' },
      { id: 'T1110', name: 'Brute Force', description: 'Guess credentials through brute force methods', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account lockout logs'], detection: 'Brute force detection, failed login tracking', mitigation: 'Account lockout, rate limiting, MFA', coverage: 'detected', subTechniques: [
        { id: 'T1110.001', name: 'Password Guessing', description: 'Guess passwords against accounts', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Failed login tracking, pattern analysis', mitigation: 'Strong passwords, account lockout', coverage: 'detected' },
        { id: 'T1110.003', name: 'Password Spraying', description: 'Try common passwords across many accounts', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Same password multiple users alert', mitigation: 'Unique passwords per account, MFA', coverage: 'detected' },
        { id: 'T1110.004', name: 'Credential Stuffing', description: 'Try leaked credentials from breaches', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Breach credential check, HIBP integration', mitigation: 'Password rotation after breach, MFA', coverage: 'detected' },
      ]},
      { id: 'T1539', name: 'Steal Web Session Cookie', description: 'Steal session cookies for web authentication', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'Browser cookie logs'], detection: 'Cookie theft detection, session anomaly', mitigation: 'HttpOnly cookies, HTTPS, SameSite', coverage: 'partial' },
      { id: 'T1556', name: 'Modify Authentication Process', description: 'Modify auth process to capture credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs', 'Registry logs'], detection: 'Pluggable auth monitoring, DLL injection', mitigation: 'Auth module integrity, LSA protection', coverage: 'partial' },
      { id: 'T1621', name: 'Multi-Factor Authentication Interception', description: 'Intercept or bypass MFA codes', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'MFA logs'], detection: 'MFA bypass attempts, push fatigue', mitigation: 'FIDO2 hardware keys, number matching', coverage: 'gap' },
      { id: 'T1552', name: 'Unsecured Credentials', description: 'Find unsecured credentials in various locations', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['File logs', 'Config files', 'Clipboard logs'], detection: 'Credential scanning, file content analysis', mitigation: 'Credential management, no plaintext storage', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    shortName: 'Discovery',
    description: 'The adversary is trying to figure out your environment.',
    techniques: [
      { id: 'T1082', name: 'System Information Discovery', description: 'Gather system information like OS version, patches, architecture', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API calls'], detection: 'System info command monitoring', mitigation: 'Restrict system commands, limit visibility', coverage: 'detected' },
      { id: 'T1083', name: 'File and Directory Discovery', description: 'Find files and directories of interest', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'File enumeration monitoring', mitigation: 'Access controls, file permissions', coverage: 'detected' },
      { id: 'T1046', name: 'Network Service Discovery', description: 'Discover network services and listening ports', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Process logs'], detection: 'Port scan detection, network enumeration', mitigation: 'Network segmentation, host discovery prevention', coverage: 'detected' },
      { id: 'T1018', name: 'Remote System Discovery', description: 'Find remote systems and hosts', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Netflow'], detection: 'Network enumeration monitoring', mitigation: 'Host discovery prevention, network segmentation', coverage: 'detected' },
      { id: 'T1007', name: 'System Service Discovery', description: 'Enumerate running services and daemons', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs'], detection: 'Service query monitoring', mitigation: 'Service info hiding, restrict queries', coverage: 'detected' },
      { id: 'T1016', name: 'System Network Configuration Discovery', description: 'Get network configuration information', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Network config logs'], detection: 'Network config command monitoring', mitigation: 'Network info restrictions', coverage: 'detected' },
      { id: 'T1120', name: 'Peripheral Device Discovery', description: 'Find connected peripheral devices', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows'], dataSources: ['Process logs', 'Device logs'], detection: 'Device query monitoring', mitigation: 'Device driver restrictions', coverage: 'partial' },
      { id: 'T1049', name: 'System Network Connections Discovery', description: 'Find active network connections', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Netflow'], detection: 'Connection listing monitoring', mitigation: 'Connection info hiding', coverage: 'detected' },
      { id: 'T1057', name: 'Process Discovery', description: 'Enumerate running processes', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Process listing monitoring', mitigation: 'Process info hiding, restricted APIs', coverage: 'detected' },
      { id: 'T1069', name: 'Permission Groups Discovery', description: 'Find permission groups and memberships', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Group logs'], detection: 'Group query monitoring', mitigation: 'Group membership hiding', coverage: 'detected' },
      { id: 'T1087', name: 'Account Discovery', description: 'Find local and domain accounts', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Account logs'], detection: 'Account query monitoring', mitigation: 'Account enumeration limits', coverage: 'detected' },
      { id: 'T1518', name: 'Software Discovery', description: 'Find installed software packages', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Registry logs', 'Package logs'], detection: 'Software query monitoring', mitigation: 'Software inventory hiding', coverage: 'detected' },
      { id: 'T1497', name: 'Virtualization/Sandbox Evasion', description: 'Detect and evade sandboxes/analysis environments', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API calls'], detection: 'VM detection queries, sandbox artifacts', mitigation: 'Sandbox transparency, anti-evasion', coverage: 'partial' },
      { id: 'T1498', name: 'Network Denial of Service', description: 'Disrupt network availability', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Netflow', 'Performance logs'], detection: 'DoS detection, traffic analysis', mitigation: 'DDoS protection, rate limiting', coverage: 'detected' },
      { id: 'T1012', name: 'Query Registry', description: 'Query Windows registry for information', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows'], dataSources: ['Process logs', 'Registry access logs'], detection: 'Registry query monitoring', mitigation: 'Registry access restrictions', coverage: 'detected' },
      { id: 'T1080', name: 'Taint Shared Content', description: 'Taint shared content for tracking', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Network logs'], detection: 'Content tainting detection', mitigation: 'Content isolation, watermarking', coverage: 'gap' },
    ],
  },
  {
    id: 'TA0008',
    name: 'Lateral Movement',
    shortName: 'Lateral',
    description: 'The adversary is trying to move through your environment.',
    techniques: [
      { id: 'T1021', name: 'Remote Services', description: 'Use remote services for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Process logs', 'Service logs'], detection: 'Remote login monitoring, service usage alerts', mitigation: 'MFA, network segmentation, VPN security', coverage: 'detected', subTechniques: [
        { id: 'T1021.001', name: 'Remote Desktop Protocol', description: 'Use RDP for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs', 'RDP logs'], detection: 'RDP connection monitoring, session tracking', mitigation: 'RDP restrictions, MFA, network segmentation', coverage: 'detected' },
        { id: 'T1021.002', name: 'SMB/Windows Admin Shares', description: 'Use SMB admin shares ($IPC, $ADMIN)', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Network traffic', 'Authentication logs', 'Share access logs'], detection: 'Admin share access alerts, SMB monitoring', mitigation: 'Disable admin shares, LAPS', coverage: 'detected' },
        { id: 'T1021.003', name: 'Distributed Component Object Model', description: 'Use DCOM for remote execution', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Process logs', 'Network traffic'], detection: 'DCOM activation monitoring', mitigation: 'DCOM restrictions, firewall rules', coverage: 'partial' },
        { id: 'T1021.004', name: 'SSH', description: 'Use SSH for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Linux', 'macOS'], dataSources: ['Authentication logs', 'SSH logs'], detection: 'SSH connection monitoring, key usage', mitigation: 'SSH key management, bastion hosts', coverage: 'detected' },
        { id: 'T1021.005', name: 'VNC', description: 'Use VNC for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'Process logs'], detection: 'VNC connection monitoring', mitigation: 'VNC restrictions, network segmentation', coverage: 'partial' },
        { id: 'T1021.006', name: 'Windows Remote Management', description: 'Use WinRM for remote management', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Process logs', 'Authentication logs', 'WinRM logs'], detection: 'WinRM usage monitoring, listener alerts', mitigation: 'WinRM restrictions, listener control', coverage: 'detected' },
      ]},
      { id: 'T1570', name: 'Lateral Tool Transfer', description: 'Transfer tools between systems for movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'File logs', 'Process logs'], detection: 'Unusual file transfers, tool staging', mitigation: 'File transfer restrictions, egress filtering', coverage: 'detected' },
      { id: 'T1550', name: 'Use Alternate Authentication Material', description: 'Use alternate credentials for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'Pass-the-hash/ticket detection', mitigation: 'Credential protections, LSA protection', coverage: 'detected', subTechniques: [
        { id: 'T1550.002', name: 'Pass the Hash', description: 'Use NTLM hash for authentication', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs', 'LSA logs'], detection: 'PtH detection, overpass-the-hash alerts', mitigation: 'Restricted Admin Mode, NTLM blocking', coverage: 'detected' },
        { id: 'T1550.003', name: 'Pass the Ticket', description: 'Use Kerberos ticket for authentication', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs', 'Kerberos logs'], detection: 'PtT detection, ticket replay alerts', mitigation: 'Kerberos protections, session security', coverage: 'detected' },
        { id: 'T1550.001', name: 'Web Session Cookie', description: 'Use stolen cookies for web apps', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'Web proxy logs'], detection: 'Cookie reuse detection, session anomaly', mitigation: 'Session management, HttpOnly cookies', coverage: 'partial' },
        { id: 'T1550.004', name: 'Use Alternate Authentication Material: Web Cookies', description: 'Use stolen web session cookies', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'Application logs'], detection: 'Cookie theft detection', mitigation: 'SameSite cookies, CSRF protection', coverage: 'partial' },
        { id: 'T1550.005', name: 'Use Device Resources', description: 'Use device-bound credentials', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'Authentication logs'], detection: 'Device resource usage alerts', mitigation: 'Device binding, TPM requirements', coverage: 'gap' },
      ]},
      { id: 'T1470', name: 'Lateral Phishing', description: 'Phish internal targets for movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Email gateway logs'], detection: 'Internal phishing detection, sender analysis', mitigation: 'Email security, internal awareness', coverage: 'partial' },
      { id: 'T1534', name: 'Internal Spearphishing', description: 'Spearphishing internal targets', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Link clicks'], detection: 'Internal spearphishing detection', mitigation: 'Internal email filtering, awareness', coverage: 'partial' },
      { id: 'T1090', name: 'Proxy', description: 'Use proxy for command and control', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Proxy logs', 'Network traffic'], detection: 'Proxy chain detection, pivot detection', mitigation: 'Proxy restrictions, egress filtering', coverage: 'partial' },
      { id: 'T1021.007', name: 'Remote Services: Remote Desktop Protocol', description: 'Use RDP for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs', 'RDP logs'], detection: 'RDP connection monitoring', mitigation: 'RDP restrictions, MFA', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0009',
    name: 'Collection',
    shortName: 'Collection',
    description: 'The adversary is trying to gather data of interest to their goal.',
    techniques: [
      { id: 'T1005', name: 'Data from Local System', description: 'Collect data from local system storage', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Sensitive file access alerts, DLP', mitigation: 'DLP, file encryption, access controls', coverage: 'detected' },
      { id: 'T1039', name: 'Data from Network Shared Drive', description: 'Collect data from network shares', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Network traffic', 'Share access logs'], detection: 'Share access monitoring, bulk copy detection', mitigation: 'Share access controls, DLP', coverage: 'detected' },
      { id: 'T1025', name: 'Data from Removable Media', description: 'Collect data from USB/removable media', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'File logs'], detection: 'USB file copy alerts, device monitoring', mitigation: 'USB port control, DLP', coverage: 'detected' },
      { id: 'T1185', name: 'Data from Cloud Storage', description: 'Collect data from cloud storage services', tactic: 'Collection', tacticId: 'TA0009', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud API logs', 'Download logs'], detection: 'Cloud download monitoring, unusual access', mitigation: 'Cloud DLP, CASB', coverage: 'partial' },
      { id: 'T1113', name: 'Screen Capture', description: 'Capture screenshots for data collection', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Screenshot logs'], detection: 'Screenshot tool detection, screen capture alerts', mitigation: 'Screen capture restrictions, EDR', coverage: 'partial' },
      { id: 'T1123', name: 'Audio Capture', description: 'Capture audio from microphone', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'Audio API logs'], detection: 'Microphone access alerts', mitigation: 'Hardware disabling, privacy controls', coverage: 'gap' },
      { id: 'T1125', name: 'Video Capture', description: 'Capture video from camera', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'Camera API logs'], detection: 'Camera access alerts', mitigation: 'Camera disabling, privacy controls', coverage: 'gap' },
      { id: 'T1056', name: 'Input Capture', description: 'Capture user input like keystrokes', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Input API logs'], detection: 'Keylogger detection, input hook monitoring', mitigation: 'Input method security, EDR', coverage: 'partial', subTechniques: [
        { id: 'T1056.001', name: 'Keylogging', description: 'Capture keystrokes', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Keyboard hooks'], detection: 'Keylogger signatures, hook detection', mitigation: 'Secure keyboard input, EDR', coverage: 'partial' },
        { id: 'T1056.002', name: 'GUI Input Capture', description: 'Capture GUI interactions', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Window message hooks'], detection: 'Screen scraper detection, UI automation', mitigation: 'UI automation restrictions', coverage: 'gap' },
      ]},
      { id: 'T1560', name: 'Archive Collected Data', description: 'Archive data before exfiltration', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Archive tool usage, compression alerts', mitigation: 'Archive format restrictions, DLP', coverage: 'partial' },
      { id: 'T1114', name: 'Email Collection', description: 'Collect email data for exfiltration', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail client logs', 'PST/OST access'], detection: 'Email export monitoring, mail client alerts', mitigation: 'Email access controls, DLP', coverage: 'partial' },
      { id: 'T1605', name: 'Data from Configuration Repository', description: 'Collect data from config repositories', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Git logs', 'Config file access'], detection: 'Repository access monitoring', mitigation: 'Repo access controls, secret scanning', coverage: 'partial' },
      { id: 'T1129', name: 'Shared Modules', description: 'Load shared modules for execution', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'DLL/SO load logs'], detection: 'Module load monitoring', mitigation: 'Module allowlisting, code signing', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0010',
    name: 'Command and Control',
    shortName: 'C2',
    description: 'The adversary is trying to communicate with compromised systems to control them.',
    techniques: [
      { id: 'T1071', name: 'Application Layer Protocol', description: 'Use application layer protocols for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures', 'Proxy logs'], detection: 'Protocol anomaly detection, beaconing', mitigation: 'Traffic inspection, TLS decryption', coverage: 'detected', subTechniques: [
        { id: 'T1071.001', name: 'Web Protocols', description: 'Use HTTP/HTTPS for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Proxy logs', 'Netflow', 'SSL/TLS logs'], detection: 'HTTP beaconing detection, C2 indicators', mitigation: 'TLS inspection, proxy filtering', coverage: 'detected' },
        { id: 'T1071.004', name: 'DNS', description: 'Use DNS for C2 communications', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['DNS logs', 'Netflow'], detection: 'DNS tunneling detection, DGA detection', mitigation: 'DNS logging, filtering, RPZ', coverage: 'detected' },
        { id: 'T1071.003', name: 'Mail Protocols', description: 'Use SMTP/POP/IMAP for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Email gateway logs'], detection: 'Email pattern analysis, unusual sending', mitigation: 'Email gateway filtering, DLP', coverage: 'partial' },
        { id: 'T1071.002', name: 'File Transfer Protocols', description: 'Use FTP/SFTP/TFTP for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'FTP logs'], detection: 'FTP command monitoring, unusual transfers', mitigation: 'FTP restrictions, egress filtering', coverage: 'detected' },
      ]},
      { id: 'T1105', name: 'Ingress Tool Transfer', description: 'Download tools from C2 server', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'File logs', 'Download logs'], detection: 'Download monitoring, file reputation', mitigation: 'Download restrictions, URL filtering', coverage: 'detected' },
      { id: 'T1095', name: 'Non-Application Layer Protocol', description: 'Use non-standard protocols for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Unknown protocol detection, payload analysis', mitigation: 'Protocol allowlisting, deep inspection', coverage: 'partial' },
      { id: 'T1092', name: 'Communication through Proxy', description: 'Use proxies for C2 communication', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Proxy logs', 'Netflow'], detection: 'Proxy chain detection, multi-hop alerts', mitigation: 'Proxy restrictions, authenticated proxies', coverage: 'partial' },
      { id: 'T1102', name: 'Web Service', description: 'Use web services for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow', 'Web logs'], detection: 'Cloud service monitoring, API analysis', mitigation: 'Cloud access controls, API governance', coverage: 'partial' },
      { id: 'T1008', name: 'Fallback Channels', description: 'Fallback channels if primary fails', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Multiple channel logs'], detection: 'Multiple channel detection, failover patterns', mitigation: 'Comprehensive traffic analysis', coverage: 'gap' },
      { id: 'T1573', name: 'Encrypted Channel', description: 'Encrypt C2 communications', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Packet captures', 'SSL/TLS logs'], detection: 'Encryption anomalies, JA3/JA4 fingerprinting', mitigation: 'TLS inspection, certificate pinning', coverage: 'partial' },
      { id: 'T1132', name: 'Data Encoding', description: 'Encode C2 data to evade detection', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Packet captures', 'Netflow'], detection: 'Encoding detection, entropy analysis', mitigation: 'Traffic analysis, ML classification', coverage: 'partial' },
      { id: 'T1043', name: 'Commonly Used Port', description: 'Use common ports for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Firewall logs'], detection: 'Port usage analysis, baseline comparison', mitigation: 'Port restrictions, egress filtering', coverage: 'detected' },
      { id: 'T1571', name: 'Non-Standard Port', description: 'Use non-standard ports for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Firewall logs'], detection: 'Unusual port detection, baseline deviation', mitigation: 'Port allowlisting, egress filtering', coverage: 'detected' },
      { id: 'T1104', name: 'Multi-Protocol Communication', description: 'Use multiple protocols for resilience', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Multiple protocol logs'], detection: 'Multi-protocol correlation', mitigation: 'Comprehensive traffic analysis', coverage: 'partial' },
      { id: 'T1572', name: 'Protocol Tunneling', description: 'Tunnel traffic within other protocols', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Tunnel detection, encapsulation analysis', mitigation: 'Deep packet inspection, tunnel prevention', coverage: 'partial' },
      { id: 'T1105.003', name: 'Multimedia Files', description: 'Download multimedia files for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Download logs'], detection: 'Multimedia download monitoring', mitigation: 'Media file restrictions', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0011',
    name: 'Exfiltration',
    shortName: 'Exfil',
    description: 'The adversary is trying to steal data.',
    techniques: [
      { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', description: 'Exfiltrate over non-standard protocol', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures', 'DNS logs'], detection: 'Large transfer detection, protocol anomaly', mitigation: 'DLP, traffic analysis, egress filtering', coverage: 'detected', subTechniques: [
        { id: 'T1048.003', name: 'Exfiltration Over Unencrypted/Obfuscated Non-C2 Protocol', description: 'Exfiltrate over unencrypted channel', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Unencrypted large transfers, clear text data', mitigation: 'Encryption requirements, TLS everywhere', coverage: 'detected' },
        { id: 'T1048.002', name: 'Exfiltration Over Encrypted Non-C2 Protocol', description: 'Exfiltrate over encrypted non-C2', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'SSL/TLS logs'], detection: 'Encrypted volume analysis, data ratios', mitigation: 'TLS inspection, DLP agents', coverage: 'partial' },
      ]},
      { id: 'T1041', name: 'Exfiltration Over C2 Channel', description: 'Exfiltrate over existing C2 channel', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'C2 logs'], detection: 'C2 volume analysis, data exfil patterns', mitigation: 'C2 detection, network segmentation', coverage: 'partial' },
      { id: 'T1567', name: 'Exfiltration Over Web Service', description: 'Exfiltrate via web services', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow', 'Web proxy logs'], detection: 'Cloud upload monitoring, unusual API calls', mitigation: 'Cloud DLP, CASB, API controls', coverage: 'partial', subTechniques: [
        { id: 'T1567.002', name: 'Exfiltration to Cloud Storage', description: 'Upload to cloud storage services', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Storage upload logs'], detection: 'Storage upload alerts, personal cloud sync', mitigation: 'Cloud access controls, sanctioned apps', coverage: 'partial' },
      ]},
      { id: 'T1052', name: 'Exfiltration Over Physical Medium', description: 'Physically remove data', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'Physical access logs'], detection: 'USB/media usage alerts, large copies', mitigation: 'Media port control, DLP, physical security', coverage: 'detected' },
      { id: 'T1537', name: 'Transfer Data to Cloud Account', description: 'Transfer to personal cloud account', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow', 'Sync client logs'], detection: 'Personal cloud sync alerts, unsanctioned apps', mitigation: 'Sync app restrictions, CASB', coverage: 'partial' },
      { id: 'T1011', name: 'Exfiltration Over Other Network Medium', description: 'Exfiltrate over other medium', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Bluetooth logs', 'Wireless logs', 'IR logs'], detection: 'Non-network transfer alerts', mitigation: 'Peripheral restrictions, wireless controls', coverage: 'gap' },
      { id: 'T1532', name: 'Data Encrypted for Impact', description: 'Encrypt data for ransom/exfil', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Mass encryption detection, ransomware signs', mitigation: 'Backups, file integrity, EDR', coverage: 'detected' },
      { id: 'T1560.001', name: 'Archive via Utility', description: 'Archive data using built-in utilities', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Command line logs'], detection: 'Archive utility usage, compression alerts', mitigation: 'Utility monitoring, DLP', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact',
    shortName: 'Impact',
    description: 'The adversary is trying to manipulate, interrupt, or destroy your systems and data.',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact', description: 'Encrypt data for ransom', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Mass encryption detection, ransomware IOCs', mitigation: 'Backups, file integrity, EDR', coverage: 'detected' },
      { id: 'T1485', name: 'Data Destruction', description: 'Destroy data and systems', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Mass deletion detection, destructive commands', mitigation: 'Backups, file versioning, immutability', coverage: 'detected' },
      { id: 'T1498', name: 'Network Denial of Service', description: 'Disrupt network availability', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Netflow', 'Performance logs', 'Firewall logs'], detection: 'DoS detection, traffic spike alerts', mitigation: 'DDoS protection, rate limiting, CDN', coverage: 'detected' },
      { id: 'T1499', name: 'Endpoint Denial of Service', description: 'Disrupt endpoint availability', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Performance logs', 'Crash logs'], detection: 'Resource exhaustion detection, fork bombs', mitigation: 'Resource limits, process restrictions', coverage: 'partial' },
      { id: 'T1529', name: 'System Shutdown/Reboot', description: 'Shutdown or reboot systems', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'System logs'], detection: 'Shutdown/reboot alerts, power events', mitigation: 'Shutdown privileges, UPS', coverage: 'detected' },
      { id: 'T1565', name: 'Data Manipulation', description: 'Manipulate data for impact', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Database logs', 'Application logs'], detection: 'Data modification alerts, integrity checks', mitigation: 'Data integrity controls, backups', coverage: 'partial' },
      { id: 'T1611', name: 'Defacement', description: 'Deface websites or applications', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web logs', 'File logs', 'CMS logs'], detection: 'Content change monitoring, defacement detection', mitigation: 'CMS hardening, WAF, input validation', coverage: 'partial' },
      { id: 'T1561', name: 'Disk Content Wipe', description: 'Wipe disk contents', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Disk logs', 'Process logs', 'Partition logs'], detection: 'Disk wipe tool detection, partition changes', mitigation: 'Disk encryption, backups, recovery plans', coverage: 'detected' },
      { id: 'T1490', name: 'Inhibit System Recovery', description: 'Prevent system recovery', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Backup logs', 'Shadow copy logs'], detection: 'Backup deletion alerts, recovery tampering', mitigation: 'Offline backups, immutable storage', coverage: 'detected' },
      { id: 'T0885', name: 'Account Access Removal', description: 'Remove system access', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account change logs', 'IAM logs'], detection: 'Account removal alerts, access revocation', mitigation: 'Account recovery procedures, break-glass', coverage: 'detected' },
      { id: 'T1495', name: ' Firmware Corruption', description: 'Corrupt firmware for impact', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'IoT'], dataSources: ['Firmware logs', 'Update logs'], detection: 'Firmware modification alerts', mitigation: 'Secure boot, firmware attestation', coverage: 'gap' },
      { id: 'T1496', name: 'Resource Hijacking', description: 'Hijack computing resources', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Cloud'], dataSources: ['Performance logs', 'Process logs', 'Cloud metrics'], detection: 'High CPU/memory/crypto mining detection', mitigation: 'Resource limits, crypto mining detection', coverage: 'partial' },
      { id: 'T1499.004', name: 'Application or System Exploitation', description: 'Exploit for DoS', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Application logs', 'Error logs'], detection: 'DoS exploit detection, error spikes', mitigation: 'Patch management, WAF, rate limiting', coverage: 'partial' },
    ],
  },
];

// ============================================================================
// STATISTICS CALCULATION
// ============================================================================

function calculateMatrixStatistics(tactics: Tactic[]) {
  let totalTechniques = 0;
  let totalSubTechniques = 0;
  const coverageBreakdown: Record<CoverageStatus, number> = {
    detected: 0,
    partial: 0,
    gap: 0,
    na: 0,
  };

  tactics.forEach(tactic => {
    tactic.techniques.forEach(tech => {
      totalTechniques++;
      coverageBreakdown[tech.coverage]++;

      if (tech.subTechniques) {
        tech.subTechniques.forEach(sub => {
          totalSubTechniques++;
          coverageBreakdown[sub.coverage]++;
        });
      }
    });
  });

  const totalWithCoverage = coverageBreakdown.detected + coverageBreakdown.partial + coverageBreakdown.gap;
  const overallCoveragePercentage = totalWithCoverage > 0
    ? Math.round(((coverageBreakdown.detected + coverageBreakdown.partial * 0.5) / totalWithCoverage) * 100)
    : 0;

  return {
    totalTactics: tactics.length,
    totalTechniques,
    totalSubTechniques,
    coverageBreakdown,
    overallCoveragePercentage,
  };
}

// ============================================================================
// HANDLER
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    // Parse query parameters
    const { searchParams } = new URL(request.url);
    const tacticFilter = searchParams.get('tactic');
    const includeSubTechniques = searchParams.get('subtechniques') !== 'false';
    const format = searchParams.get('format');

    // Filter tactics if requested
    let filteredTactics = ATTACK_MATRIX;
    if (tacticFilter && tacticFilter !== 'all') {
      filteredTactics = ATTACK_MATRIX.filter(t => t.id === tacticFilter || t.shortName.toLowerCase() === tacticFilter.toLowerCase());
    }

    // Optionally exclude sub-techniques
    if (!includeSubTechniques) {
      filteredTactics = filteredTactics.map(tactic => ({
        ...tactic,
        techniques: tactic.techniques.map(tech => ({
          ...tech,
          subTechniques: undefined,
        })),
      }));
    }

    // Calculate statistics
    const statistics = calculateMatrixStatistics(filteredTactics);

    // Build response
    const response: MatrixResponse = {
      version: '14.1',
      lastUpdated: new Date().toISOString(),
      tactics: filteredTactics,
      statistics,
    };

    // Handle different response formats
    if (format === 'stix') {
      // Return STIX 2.1 formatted bundle
      const stixBundle = {
        type: 'bundle',
        id: `bundle--${Date.now()}`,
        spec_version: '2.1',
        objects: [
          {
            type: 'identity',
            spec_version: '2.1',
            id: `identity--${Date.now()}`,
            name: 'SECURITI Platform',
            identity_class: 'organization',
          },
          ...filteredTactics.flatMap(tactic =>
            tactic.techniques.flatMap(tech => {
              const stixObjects = [
                {
                  type: 'attack-pattern',
                  spec_version: '2.1',
                  id: `attack-pattern--${tech.id}`,
                  name: tech.name,
                  description: tech.description,
                  external_references: [{ source_name: 'mitre-attack', external_id: tech.id }],
                  kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: tactic.shortName.toLowerCase().replace(/\s+/g, '-') }],
                  x_mitre_detection: tech.detection,
                  x_mitre_mitigation: tech.mitigation,
                },
              ];

              if (tech.subTechniques && includeSubTechniques) {
                tech.subTechniques.forEach(sub => {
                  stixObjects.push({
                    type: 'attack-pattern',
                    spec_version: '2.1',
                    id: `attack-pattern--${sub.id}`,
                    name: sub.name,
                    description: sub.description,
                    external_references: [{ source_name: 'mitre-attack', external_id: sub.id }],
                    kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: tactic.shortName.toLowerCase().replace(/\s+/g, '-') }],
                    x_mitre_is_subtechnique: true,
                    x_mitre_parent: tech.id,
                  } as any);
                });
              }

              return stixObjects;
            })
          ),
        ],
      };

      return NextResponse.json(stixBundle, {
        headers: {
          'Content-Type': 'application/stix+json',
          'Cache-Control': 'public, max-age=3600',
        },
      });
    }

    // Default JSON response
    return NextResponse.json(response, {
      headers: {
        'Cache-Control': 'public, max-age=300',
      },
    });

  } catch (error) {
    console.error('Error serving ATT&CK matrix:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}
