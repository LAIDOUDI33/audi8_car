/**
 * Security Orchestration, Automation and Response (SOAR) Platform
 * Comprehensive API for automated security incident response
 * Port: 3195
 */

import { serve } from "bun";

// ============ DATA MODELS ============

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: "malware" | "phishing" | "data-breach" | "ddos" | "insider-threat" | "ransomware" | "apt" | "compliance";
  severity: "critical" | "high" | "medium" | "low";
  status: "active" | "draft" | "archived" | "testing";
  steps: PlaybookStep[];
  estimatedMTTR: number; // minutes
  lastExecuted?: string;
  executionCount: number;
  successRate: number;
  createdAt: string;
  updatedAt: string;
  author: string;
  tags: string[];
}

interface PlaybookStep {
  id: number;
  name: string;
  type: "manual" | "automated" | "conditional" | "parallel";
  action: string;
  integrationId?: string;
  timeout: number;
  onFailure: "continue" | "abort" | "retry";
  retryCount?: number;
}

interface Case {
  id: string;
  title: string;
  description: string;
  status: "open" | "in-progress" | "escalated" | "resolved" | "closed";
  priority: "critical" | "high" | "medium" | "low";
  severity: "critical" | "high" | "medium" | "low";
  playbookId?: string;
  assignee: string;
  creator: string;
  iocCount: number;
  artifacts: Artifact[];
  timeline: TimelineEvent[];
  tags: string[];
  source: "siem" | "edr" | "user-report" | "threat-intel" | "compliance" | "manual";
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string;
  mttr?: number;
}

interface Artifact {
  id: string;
  type: "file" | "hash" | "ip" | "domain" | "url" | "email" | "registry" | "memory-dump";
  value: string;
  classification: "malicious" | "suspicious" | "benign" | "unknown";
  extractedAt: string;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  action: string;
  actor: string;
  details: string;
  type: "status-change" | "action" | "note" | "evidence" | "alert";
}

interface Integration {
  id: string;
  name: string;
  type: "siem" | "edr" | "ticketing" | "cloud" | "threat-intel" | "soar" | "iam" | "vulnerability" | "email" | "communication";
  status: "connected" | "disconnected" | "error" | "configuring";
  version: string;
  endpoint: string;
  apiKeyConfigured: boolean;
  lastSync: string;
  actions: IntegrationAction[];
  healthStatus: "healthy" | "degraded" | "down";
  uptime: number;
}

interface IntegrationAction {
  id: string;
  name: string;
  description: string;
  method: string;
  parameters: Record<string, string>;
  category: string;
}

interface Workflow {
  id: string;
  name: string;
  description: string;
  status: "active" | "inactive" | "draft";
  trigger: WorkflowTrigger;
  steps: WorkflowStep[];
  executions: number;
  successRate: number;
  avgExecutionTime: number;
  createdAt: string;
  updatedAt: string;
}

interface WorkflowTrigger {
  type: "schedule" | "event" | "webhook" | "manual" | "alert";
  config: Record<string, string>;
}

interface WorkflowStep {
  id: number;
  name: string;
  type: "action" | "condition" | "parallel" | "delay" | "script";
  config: Record<string, unknown>;
  nextStepOnSuccess?: number;
  nextStepOnFailure?: number;
}

interface AutomationRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  trigger: AutomationTrigger;
  conditions: AutomationCondition[];
  actions: AutomationAction[];
  priority: number;
  executionCount: number;
  lastExecuted?: string;
  createdAt: string;
}

interface AutomationTrigger {
  type: "alert" | "schedule" | "case-created" | "ioc-detected" | "threshold" | "custom";
  config: Record<string, string>;
}

interface AutomationCondition {
  field: string;
  operator: "equals" | "contains" | "greater-than" | "less-than" | "in" | "regex";
  value: string | string[] | number;
}

interface AutomationAction {
  type: "execute-playbook" | "create-case" | "send-notification" | "block-ioc" | "isolate-endpoint" | "run-script" | "update-ticket" | "enrich-intel";
  config: Record<string, string>;
}

interface PlaybookRun {
  id: string;
  playbookId: string;
  playbookName: string;
  caseId?: string;
  status: "running" | "completed" | "failed" | "cancelled" | "timeout";
  triggeredBy: string;
  startedAt: string;
  completedAt?: string;
  duration?: number;
  currentStep: number;
  totalSteps: number;
  results: RunResult[];
  error?: string;
}

interface RunResult {
  stepId: number;
  stepName: string;
  status: "success" | "failed" | "skipped" | "running";
  output?: string;
  duration: number;
  startedAt: string;
  completedAt?: string;
}

// ============ MOCK DATA ============

const playbooks: Playbook[] = [
  {
    id: "pb-001",
    name: "Malware Containment & Eradication",
    description: "Automated response for malware detection including isolation, analysis, and remediation",
    category: "malware",
    severity: "critical",
    status: "active",
    steps: [
      { id: 1, name: "Isolate Endpoint", type: "automated", action: "isolate_endpoint", integrationId: "int-edr-001", timeout: 60, onFailure: "abort", retryCount: 3 },
      { id: 2, name: "Collect Artifacts", type: "automated", action: "collect_artifacts", integrationId: "int-edr-001", timeout: 300, onFailure: "continue" },
      { id: 3, name: "Submit to Sandbox", type: "automated", action: "sandbox_analysis", integrationId: "int-sb-001", timeout: 900, onFailure: "continue" },
      { id: 4, name: "Threat Intel Lookup", type: "automated", action: "lookup_ioc", integrationId: "int-ti-001", timeout: 120, onFailure: "continue" },
      { id: 5, name: "Analyst Review", type: "manual", action: "analyst_review", timeout: 1800, onFailure: "continue" },
      { id: 6, name: "Remediate", type: "conditional", action: "remediate", timeout: 600, onFailure: "retry", retryCount: 2 }
    ],
    estimatedMTTR: 45,
    lastExecuted: "2024-01-15T14:30:00Z",
    executionCount: 147,
    successRate: 94.5,
    createdAt: "2023-06-15T10:00:00Z",
    updatedAt: "2024-01-10T08:30:00Z",
    author: "SOC Team",
    tags: ["malware", "endpoint", "isolation", "remediation"]
  },
  {
    id: "pb-002",
    name: "Phishing Investigation & Response",
    description: "End-to-end handling of phishing campaigns from detection to user notification",
    category: "phishing",
    severity: "high",
    status: "active",
    steps: [
      { id: 1, name: "Extract IOCs", type: "automated", action: "extract_iocs", timeout: 60, onFailure: "continue" },
      { id: 2, name: "Check URL Reputation", type: "automated", action: "check_url", integrationId: "int-ti-001", timeout: 30, onFailure: "continue" },
      { id: 3, name: "Block Malicious URLs", type: "automated", action: "block_urls", integrationId: "int-proxy-001", timeout: 60, onFailure: "retry", retryCount: 2 },
      { id: 4, name: "Identify Affected Users", type: "automated", action: "find_recipients", integrationId: "int-email-001", timeout: 120, onFailure: "continue" },
      { id: 5, name: "Send Warning Notification", type: "automated", action: "notify_users", integrationId: "int-comm-001", timeout: 300, onFailure: "continue" },
      { id: 6, name: "Create Awareness Ticket", type: "automated", action: "create_ticket", integrationId: "int-jira-001", timeout: 60, onFailure: "continue" }
    ],
    estimatedMTTR: 30,
    lastExecuted: "2024-01-14T09:15:00Z",
    executionCount: 289,
    successRate: 97.2,
    createdAt: "2023-05-20T10:00:00Z",
    updatedAt: "2024-01-12T11:45:00Z",
    author: "Security Ops",
    tags: ["phishing", "email", "awareness", "notification"]
  },
  {
    id: "pb-003",
    name: "Data Breach Response",
    description: "Comprehensive data breach incident response with legal and compliance workflows",
    category: "data-breach",
    severity: "critical",
    status: "active",
    steps: [
      { id: 1, name: "Contain Breach", type: "automated", action: "contain_breach", integrationId: "int-siem-001", timeout: 300, onFailure: "abort" },
      { id: 2, name: "Preserve Evidence", type: "automated", action: "preserve_evidence", timeout: 600, onFailure: "abort" },
      { id: 3, name: "Assess Scope", type: "manual", action: "assess_scope", timeout: 3600, onFailure: "continue" },
      { id: 4, name: "Legal Notification", type: "manual", action: "legal_review", timeout: 7200, onFailure: "continue" },
      { id: 5, name: "Notify Affected Parties", type: "conditional", action: "notify_parties", timeout: 1440, onFailure: "continue" },
      { id: 6, name: "Post-Incident Review", type: "manual", action: "post_incident_review", timeout: 7200, onFailure: "continue" }
    ],
    estimatedMTTR: 72,
    lastExecuted: "2024-01-10T16:45:00Z",
    executionCount: 12,
    successRate: 91.7,
    createdAt: "2023-07-01T10:00:00Z",
    updatedAt: "2024-01-05T14:20:00Z",
    author: "IR Team Lead",
    tags: ["data-breach", "compliance", "legal", "gdpr"]
  },
  {
    id: "pb-004",
    name: "DDoS Mitigation",
    description: "Automated DDoS attack detection and mitigation with traffic scrubbing",
    category: "ddos",
    severity: "critical",
    status: "active",
    steps: [
      { id: 1, name: "Detect Attack Pattern", type: "automated", action: "detect_ddos", integrationId: "int-siem-001", timeout: 60, onFailure: "continue" },
      { id: 2, name: "Classify Attack Type", type: "automated", action: "classify_attack", timeout: 30, onFailure: "continue" },
      { id: 3, name: "Activate Scrubbing", type: "automated", action: "activate_scrubbing", integrationId: "int-cloud-001", timeout: 120, onFailure: "retry", retryCount: 3 },
      { id: 4, name: "Update WAF Rules", type: "automated", action: "update_waf", integrationId: "int-waf-001", timeout: 60, onFailure: "continue" },
      { id: 5, name: "Notify NOC Team", type: "automated", action: "notify_noc", integrationId: "int-comm-001", timeout: 60, onFailure: "continue" },
      { id: 6, name: "Monitor Resolution", type: "automated", action: "monitor_resolution", timeout: 3600, onFailure: "continue" }
    ],
    estimatedMTTR: 15,
    lastExecuted: "2024-01-13T03:22:00Z",
    executionCount: 34,
    successRate: 98.2,
    createdAt: "2023-08-15T10:00:00Z",
    updatedAt: "2024-01-08T09:15:00Z",
    author: "Network Security",
    tags: ["ddos", "network", "mitigation", "scrubbing"]
  },
  {
    id: "pb-005",
    name: "Insider Threat Investigation",
    description: "Investigate suspicious insider activity with behavioral analysis",
    category: "insider-threat",
    severity: "high",
    status: "active",
    steps: [
      { id: 1, name: "Collect User Activity", type: "automated", action: "collect_activity", integrationId: "int-ueba-001", timeout: 300, onFailure: "continue" },
      { id: 2, name: "Analyze Behavior Baseline", type: "automated", action: "analyze_behavior", timeout: 600, onFailure: "continue" },
      { id: 3, name: "Identify Anomalies", type: "automated", action: "detect_anomalies", timeout: 300, onFailure: "continue" },
      { id: 4, name: "HR Coordination", type: "manual", action: "hr_review", timeout: 3600, onFailure: "continue" },
      { id: 5, name: "Legal Assessment", type: "manual", action: "legal_assessment", timeout: 7200, onFailure: "continue" },
      { id: 6, name: "Take Action", type: "conditional", action: "take_action", timeout: 120, onFailure: "continue" }
    ],
    estimatedMTTR: 48,
    lastExecuted: "2024-01-11T11:30:00Z",
    executionCount: 23,
    successRate: 87.0,
    createdAt: "2023-09-01T10:00:00Z",
    updatedAt: "2024-01-09T16:40:00Z",
    author: "Insider Threat Team",
    tags: ["insider-threat", "ueba", "hr", "behavioral-analysis"]
  },
  {
    id: "pb-006",
    name: "Ransomware Response",
    description: "Critical ransomware incident response with backup recovery procedures",
    category: "ransomware",
    severity: "critical",
    status: "active",
    steps: [
      { id: 1, name: "Emergency Isolation", type: "automated", action: "emergency_isolate", integrationId: "int-edr-001", timeout: 30, onFailure: "abort" },
      { id: 2, name: "Stop Encryption Spread", type: "automated", action: "stop_spread", integrationId: "int-net-001", timeout: 60, onFailure: "abort" },
      { id: 3, name: "Identify Patient Zero", type: "automated", action: "find_patient_zero", timeout: 300, onFailure: "continue" },
      { id: 4, name: "Assess Impact", type: "manual", action: "assess_impact", timeout: 1800, onFailure: "continue" },
      { id: 5, name: "Evaluate Backups", type: "automated", action: "check_backups", integrationId: "int-backup-001", timeout: 300, onFailure: "continue" },
      { id: 6, name: "Execute Recovery", type: "conditional", action: "recovery", timeout: 14400, onFailure: "continue" },
      { id: 7, name: "Law Enforcement Coordination", type: "manual", action: "law_enforcement", timeout: 3600, onFailure: "continue" }
    ],
    estimatedMTTR: 96,
    lastExecuted: "2023-12-20T22:15:00Z",
    executionCount: 8,
    successRate: 75.0,
    createdAt: "2023-06-01T10:00:00Z",
    updatedAt: "2024-01-02T10:00:00Z",
    author: "CIRT",
    tags: ["ransomware", "backup", "recovery", "critical"]
  },
  {
    id: "pb-007",
    name: "APT Detection & Hunting",
    description: "Advanced persistent threat hunting and containment procedures",
    category: "apt",
    severity: "critical",
    status: "testing",
    steps: [
      { id: 1, name: "Initiate Threat Hunt", type: "manual", action: "initiate_hunt", timeout: 60, onFailure: "continue" },
      { id: 2, name: "Query EDR Telemetry", type: "automated", action: "query_edr", integrationId: "int-edr-001", timeout: 600, onFailure: "continue" },
      { id: 3, name: "Analyze Network Traffic", type: "automated", action: "analyze_traffic", integrationId: "int-nDR-001", timeout: 900, onFailure: "continue" },
      { id: 4, name: "Cross-reference Threat Intel", type: "automated", action: "cross_reference", integrationId: "int-ti-001", timeout: 300, onFailure: "continue" },
      { id: 5, name: "Hypothesis Testing", type: "manual", action: "test_hypothesis", timeout: 3600, onFailure: "continue" },
      { id: 6, name: "Containment Actions", type: "conditional", action: "contain_apt", timeout: 600, onFailure: "retry", retryCount: 2 }
    ],
    estimatedMTTR: 168,
    lastExecuted: "2024-01-08T10:00:00Z",
    executionCount: 5,
    successRate: 80.0,
    createdAt: "2023-10-01T10:00:00Z",
    updatedAt: "2024-01-08T14:30:00Z",
    author: "Threat Hunt Team",
    tags: ["apt", "threat-hunting", "advanced-persistent"]
  },
  {
    id: "pb-008",
    name: "Compliance Violation Response",
    description: "Handle compliance violations with proper documentation and reporting",
    category: "compliance",
    severity: "medium",
    status: "active",
    steps: [
      { id: 1, name: "Log Violation", type: "automated", action: "log_violation", integrationId: "int-grc-001", timeout: 60, onFailure: "abort" },
      { id: 2, name: "Classify Severity", type: "automated", action: "classify_severity", timeout: 30, onFailure: "continue" },
      { id: 3, name: "Notify Compliance Officer", type: "automated", action: "notify_compliance", integrationId: "int-comm-001", timeout: 60, onFailure: "continue" },
      { id: 4, name: "Gather Evidence", type: "automated", action: "gather_evidence", timeout: 300, onFailure: "continue" },
      { id: 5, name: "Generate Report", type: "automated", action: "generate_report", integrationId: "int-grc-001", timeout: 120, onFailure: "continue" },
      { id: 6, name: "Remediation Tracking", type: "automated", action: "track_remediation", timeout: 60, onFailure: "continue" }
    ],
    estimatedMTTR: 24,
    lastExecuted: "2024-01-12T14:00:00Z",
    executionCount: 156,
    successRate: 99.4,
    createdAt: "2023-04-01T10:00:00Z",
    updatedAt: "2024-01-11T09:00:00Z",
    author: "GRC Team",
    tags: ["compliance", "gdpr", "hipaa", "pci-dss"]
  }
];

const cases: Case[] = [
  {
    id: "case-001",
    title: "Emotet Malware Infection - Finance Dept",
    description: "Multiple endpoints in finance department showing Emotet malware indicators",
    status: "in-progress",
    priority: "critical",
    severity: "critical",
    playbookId: "pb-001",
    assignee: "john.smith@security.io",
    creator: "siem-alert@security.io",
    iocCount: 47,
    artifacts: [
      { id: "art-001", type: "hash", value: "a1b2c3d4e5f6...", classification: "malicious", extractedAt: "2024-01-15T14:30:00Z" },
      { id: "art-002", type: "ip", value: "185.220.101.42", classification: "malicious", extractedAt: "2024-01-15T14:32:00Z" },
      { id: "art-003", type: "domain", value: "evil-c2.xyz", classification: "suspicious", extractedAt: "2024-01-15T14:35:00Z" }
    ],
    timeline: [
      { id: "tl-001", timestamp: "2024-01-15T14:25:00Z", action: "Alert Triggered", actor: "SIEM", details: "Multiple malware alerts from finance subnet", type: "alert" },
      { id: "tl-002", timestamp: "2024-01-15T14:28:00Z", action: "Case Created", actor: "Automation", details: "Auto-created from alert correlation", type: "status-change" },
      { id: "tl-003", timestamp: "2024-01-15T14:30:00Z", action: "Playbook Executed", actor: "SOAR", details: "Malware Containment playbook initiated", type: "action" },
      { id: "tl-004", timestamp: "2024-01-15T14:31:00Z", action: "Endpoints Isolated", actor: "EDR", details: "12 endpoints isolated successfully", type: "action" }
    ],
    tags: ["emotet", "malware", "finance"],
    source: "siem",
    createdAt: "2024-01-15T14:28:00Z",
    updatedAt: "2024-01-15T14:35:00Z"
  },
  {
    id: "case-002",
    title: "CEO Fraud Phishing Campaign",
    description: "Targeted phishing campaign impersonating CEO for wire transfer requests",
    status: "open",
    priority: "high",
    severity: "high",
    playbookId: "pb-002",
    assignee: "sarah.jones@security.io",
    creator: "user-report@company.com",
    iocCount: 23,
    artifacts: [
      { id: "art-004", type: "email", value: "ceo-wire@secure-update.com", classification: "malicious", extractedAt: "2024-01-14T09:15:00Z" },
      { id: "art-005", type: "url", value: "http://secure-update.com/login", classification: "malicious", extractedAt: "2024-01-14T09:16:00Z" }
    ],
    timeline: [
      { id: "tl-005", timestamp: "2024-01-14T09:10:00Z", action: "User Report", actor: "finance-manager@company.com", details: "Received suspicious email claiming to be from CEO", type: "alert" },
      { id: "tl-006", timestamp: "2024-01-14T09:15:00Z", action: "Case Created", analyst: "sarah.jones@security.io", details: "Manual case creation after user report", type: "status-change" }
    ],
    tags: ["bec", "phishing", "ceo-fraud"],
    source: "user-report",
    createdAt: "2024-01-14T09:15:00Z",
    updatedAt: "2024-01-14T09:20:00Z"
  },
  {
    id: "case-003",
    title: "Customer Database Exfiltration Attempt",
    description: "Unusual data transfer patterns detected from customer database server",
    status: "escalated",
    priority: "critical",
    severity: "critical",
    playbookId: "pb-003",
    assignee: "ir-team@security.io",
    creator: "dlp-alert@security.io",
    iocCount: 89,
    artifacts: [
      { id: "art-006", type: "ip", value: "192.168.1.100", classification: "suspicious", extractedAt: "2024-01-13T22:00:00Z" },
      { id: "art-007", type: "file", value: "customers_backup_2024.sql", classification: "suspicious", extractedAt: "2024-01-13T22:05:00Z" }
    ],
    timeline: [
      { id: "tl-007", timestamp: "2024-01-13T21:55:00Z", action: "DLP Alert", actor: "DLP System", details: "Large data transfer to external IP detected", type: "alert" },
      { id: "tl-008", timestamp: "2024-01-13T22:00:00Z", action: "Case Created & Escalated", actor: "SOAR", details: "Critical case auto-escalated to IR team", type: "status-change" },
      { id: "tl-009", timestamp: "2024-01-13T22:10:00Z", action: "Evidence Preservation Started", actor: "Forensics", details: "Memory capture initiated on source server", type: "action" }
    ],
    tags: ["data-exfiltration", "dlp", "database"],
    source: "siem",
    createdAt: "2024-01-13T22:00:00Z",
    updatedAt: "2024-01-13T22:15:00Z"
  },
  {
    id: "case-004",
    title: "DDoS Attack Against Web Infrastructure",
    description: "Volumetric DDoS attack targeting public-facing web applications",
    status: "resolved",
    priority: "critical",
    severity: "high",
    playbookId: "pb-004",
    assignee: "noc-team@security.io",
    creator: "network-monitor@security.io",
    iocCount: 15,
    artifacts: [
      { id: "art-008", type: "ip", value: " multiple sources", classification: "malicious", extractedAt: "2024-01-13T03:20:00Z" }
    ],
    timeline: [
      { id: "tl-010", timestamp: "2024-01-13T03:15:00Z", action: "Traffic Spike Detected", actor: "NMS", details: "Incoming traffic exceeded 10Gbps threshold", type: "alert" },
      { id: "tl-011", timestamp: "2024-01-13T03:18:00Z", action: "Mitigation Activated", actor: "SOAR", details: "DDoS playbook executed, scrubbing activated", type: "action" },
      { id: "tl-012", timestamp: "2024-01-13T04:30:00Z", action: "Attack Mitigated", actor: "NOC", details: "Traffic returned to normal levels", type: "status-change" }
    ],
    tags: ["ddos", "volumetric", "web-infrastructure"],
    source: "siem",
    createdAt: "2024-01-13T03:17:00Z",
    updatedAt: "2024-01-13T04:32:00Z",
    resolvedAt: "2024-01-13T04:30:00Z",
    mttr: 73
  },
  {
    id: "case-005",
    title: "Privileged Access Anomaly - DB Admin",
    description: "Database administrator accessing unusual tables outside business hours",
    status: "in-progress",
    priority: "high",
    severity: "medium",
    playbookId: "pb-005",
    assignee: "insider-threat@security.io",
    creator: "iam-alert@security.io",
    iocCount: 12,
    artifacts: [],
    timeline: [
      { id: "tl-013", timestamp: "2024-01-12T23:45:00Z", action: "UEBA Alert", actor: "UEBA System", details: "Behavior anomaly detected for db-admin user", type: "alert" },
      { id: "tl-014", timestamp: "2024-01-12T23:50:00Z", action: "Investigation Started", actor: "Insider Threat Team", details: "Initial investigation initiated", type: "action" }
    ],
    tags: ["insider-threat", "privileged-access", "ueba"],
    source: "siem",
    createdAt: "2024-01-12T23:48:00Z",
    updatedAt: "2024-01-13T01:20:00Z"
  }
];

const integrations: Integration[] = [
  {
    id: "int-siem-001",
    name: "Splunk Enterprise Security",
    type: "siem",
    status: "connected",
    version: "8.2.0",
    endpoint: "https://splunk.internal.company.com:8089",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:40:00Z",
    actions: [
      { id: "act-001", name: "Search Events", description: "Execute SPL search queries", method: "POST", parameters: { query: "string", time_range: "string" }, category: "search" },
      { id: "act-002", name: "Create Alert", description: "Generate new security alert", method: "POST", parameters: { title: "string", severity: "string", description: "string" }, category: "alerting" },
      { id: "act-003", name: "Get Incident", description: "Retrieve incident details", method: "GET", parameters: { incident_id: "string" }, category: "retrieval" },
      { id: "act-004", name: "Update Incident", description: "Modify incident status or fields", method: "PUT", parameters: { incident_id: "string", status: "string", comment: "string" }, category: "management" },
      { id: "act-005", name: "Run Saved Search", description: "Execute pre-configured search", method: "POST", parameters: { search_name: "string" }, category: "automation" }
    ],
    healthStatus: "healthy",
    uptime: 99.95
  },
  {
    id: "int-edr-001",
    name: "CrowdStrike Falcon",
    type: "edr",
    status: "connected",
    version: "6.45.0",
    endpoint: "https://api.crowdstrike.com",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:38:00Z",
    actions: [
      { id: "act-006", name: "Isolate Host", description: "Network isolate an endpoint", method: "POST", parameters: { host_id: "string" }, category: "response" },
      { id: "act-007", name: "Lift Isolation", description: "Remove network isolation", method: "POST", parameters: { host_id: "string" }, category: "response" },
      { id: "act-008", name: "Scan Host", description: "Initiate full host scan", method: "POST", parameters: { host_id: "string", scan_type: "string" }, category: "detection" },
      { id: "act-009", name: "Get Detections", description: "Retrieve detection list", method: "GET", parameters: { filter: "string" }, category: "retrieval" },
      { id: "act-010", name: "Contain File", description: "Block file hash across fleet", method: "POST", parameters: { hash: "string" }, category: "prevention" },
      { id: "act-011", name: "Run RTR Command", description: "Execute Real-time Response command", method: "POST", parameters: { host_id: "string", command: "string", command_string: "string" }, category: "remediation" }
    ],
    healthStatus: "healthy",
    uptime: 99.98
  },
  {
    id: "int-jira-001",
    name: "Jira Service Management",
    type: "ticketing",
    status: "connected",
    version: "5.10.0",
    endpoint: "https://jira.internal.company.com",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:35:00Z",
    actions: [
      { id: "act-012", name: "Create Ticket", description: "Create new support/security ticket", method: "POST", parameters: { summary: "string", description: "string", priority: "string", assignee: "string" }, category: "creation" },
      { id: "act-013", name: "Update Ticket", description: "Modify ticket fields", method: "PUT", parameters: { ticket_id: "string", status: "string", comment: "string" }, category: "management" },
      { id: "act-014", name: "Add Comment", description: "Add comment to ticket", method: "POST", parameters: { ticket_id: "string", comment: "string" }, category: "communication" },
      { id: "act-015", name: "Search Tickets", description: "Find tickets by criteria", method: "GET", parameters: { jql: "string" }, category: "search" },
      { id: "act-016", name: "Transition Status", description: "Change ticket workflow state", method: "POST", parameters: { ticket_id: "string", transition: "string" }, category: "workflow" }
    ],
    healthStatus: "healthy",
    uptime: 99.90
  },
  {
    id: "int-ti-001",
    name: "MISP Threat Intelligence",
    type: "threat-intel",
    status: "connected",
    version: "2.4.150",
    endpoint: "https://misp.internal.company.com",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:30:00Z",
    actions: [
      { id: "act-017", name: "Lookup IOC", description: "Search for IOC in MISP", method: "GET", parameters: { value: "string", type: "string" }, category: "lookup" },
      { id: "act-018", name: "Create Attribute", description: "Add new IOC attribute", method: "POST", parameters: { value: "string", type: "string", event_id: "string" }, category: "creation" },
      { id: "act-019", name: "Get Event", description: "Retrieve threat event details", method: "GET", parameters: { event_id: "string" }, category: "retrieval" },
      { id: "act-020", name: "Query Feed", description: "Query specific intelligence feed", method: "GET", parameters: { feed_name: "string" }, category: "intelligence" }
    ],
    healthStatus: "healthy",
    uptime: 99.85
  },
  {
    id: "int-aws-001",
    name: "AWS Security Hub",
    type: "cloud",
    status: "connected",
    version: "3.0.0",
    endpoint: "https://securityhub.us-east-1.amazonaws.com",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:25:00Z",
    actions: [
      { id: "act-021", name: "Get Findings", description: "Retrieve security findings", method: "POST", parameters: { filters: "object" }, category: "retrieval" },
      { id: "act-022", name: "Update Finding", description: "Modify finding status", method: "PATCH", parameters: { finding_id: "string", workflow: "object" }, category: "management" },
      { id: "act-023", name: "Import Findings", description: "Import findings from external source", method: "POST", parameters: { findings: "array" }, category: "import" },
      { id: "act-024", name: "Enable Standard", description: "Activate compliance standard", method: "POST", parameters: { standard: "string" }, category: "configuration" }
    ],
    healthStatus: "healthy",
    uptime: 99.99
  },
  {
    id: "int-slack-001",
    name: "Slack Security Channel",
    type: "communication",
    status: "connected",
    version: "1.0.0",
    endpoint: "https://slack.com/api",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:20:00Z",
    actions: [
      { id: "act-025", name: "Send Message", description: "Post message to channel", method: "POST", parameters: { channel: "string", text: "string" }, category: "messaging" },
      { id: "act-026", name: "Send Alert", description: "Post formatted alert", method: "POST", parameters: { channel: "string", alert: "object" }, category: "alerting" },
      { id: "act-027", name: "Create Thread", description: "Start message thread", method: "POST", parameters: { channel: "string", thread_ts: "string", text: "string" }, category: "messaging" }
    ],
    healthStatus: "healthy",
    uptime: 99.95
  },
  {
    id: "int-vuln-001",
    name: "Qualys Vulnerability Management",
    type: "vulnerability",
    status: "connected",
    version: "2.8.0",
    endpoint: "https://qualysapi.qualys.com",
    apiKeyConfigured: true,
    lastSync: "2024-01-15T14:15:00Z",
    actions: [
      { id: "act-028", name: "Scan Asset", description: "Initiate vulnerability scan", method: "POST", parameters: { asset_id: "string", scan_type: "string" }, category: "scanning" },
      { id: "act-029", name: "Get Vulnerabilities", description: "List vulnerabilities for asset", method: "GET", parameters: { asset_id: "string" }, category: "retrieval" },
      { id: "act-030", name: "Patch Recommendation", description: "Get patch recommendations", method: "GET", parameters: { vuln_id: "string" }, category: "remediation" }
    ],
    healthStatus: "degraded",
    uptime: 98.50
  }
];

const workflows: Workflow[] = [
  {
    id: "wf-001",
    name: "Alert Triage Pipeline",
    description: "Automatic triage and prioritization of incoming security alerts",
    status: "active",
    trigger: { type: "event", config: { source: "siem", event_type: "security_alert" } },
    steps: [
      { id: 1, name: "Parse Alert", type: "action", config: { action: "parse_alert_data" } },
      { id: 2, name: "Enrich Context", type: "action", config: { action: "enrich_with_asset_data" } },
      { id: 3, name: "Calculate Risk Score", type: "condition", config: { condition: "risk_score > 70" }, nextStepOnSuccess: 4, nextStepOnFailure: 6 },
      { id: 4, name: "Create High Priority Case", type: "action", config: { action: "create_case", priority: "high" } },
      { id: 5, name: "Notify Analyst", type: "action", config: { action: "send_notification", channel: "slack" } },
      { id: 6, name: "Log Low Priority", type: "action", config: { action: "log_for_review" } }
    ],
    executions: 15420,
    successRate: 98.7,
    avgExecutionTime: 4.5,
    createdAt: "2023-06-01T10:00:00Z",
    updatedAt: "2024-01-10T08:00:00Z"
  },
  {
    id: "wf-002",
    name: "IOC Enrichment Chain",
    description: "Multi-source enrichment pipeline for indicators of compromise",
    status: "active",
    trigger: { type: "event", config: { source: "any", event_type: "ioc_detected" } },
    steps: [
      { id: 1, name: "Validate IOC Format", type: "condition", config: { condition: "valid_format" }, nextStepOnSuccess: 2, nextStepOnFailure: 7 },
      { id: 2, name: "Check Local DB", type: "action", config: { action: "query_local_ti" } },
      { id: 3, name: "Query MISP", type: "action", config: { action: "query_misp" }, nextStepOnSuccess: 4, nextStepOnFailure: 5 },
      { id: 4, name: "Update Score from MISP", type: "action", config: { action: "update_confidence" } },
      { id: 5, name: "Query VirusTotal", type: "action", config: { action: "query_virustotal" } },
      { id: 6, name: "Aggregate Results", type: "action", config: { action: "aggregate_intel" } },
      { id: 7, name: "Log Invalid IOC", type: "action", config: { action: "log_error" } }
    ],
    executions: 8934,
    successRate: 96.2,
    avgExecutionTime: 12.3,
    createdAt: "2023-07-15T10:00:00Z",
    updatedAt: "2024-01-05T14:00:00Z"
  },
  {
    id: "wf-003",
    name: "Weekly Security Report",
    description: "Automated weekly security posture report generation",
    status: "active",
    trigger: { type: "schedule", config: { cron: "0 8 * * 1", timezone: "UTC" } },
    steps: [
      { id: 1, name: "Gather Metrics", type: "parallel", config: { actions: ["get_case_stats", "get_alert_volume", "get_mttr"] } },
      { id: 2, name: "Generate Report", type: "action", config: { action: "generate_pdf_report" } },
      { id: 3, name: "Email Distribution", type: "action", config: { action: "send_email", recipients: ["security-leadership@company.com"] } },
      { id: 4, name: "Archive Report", type: "action", config: { action: "archive_to_s3" } }
    ],
    executions: 32,
    successRate: 100.0,
    avgExecutionTime: 185.0,
    createdAt: "2023-08-01T10:00:00Z",
    updatedAt: "2024-01-01T08:00:00Z"
  },
  {
    id: "wf-004",
    name: "Endpoint Isolation Escalation",
    description: "Progressive escalation for compromised endpoints",
    status: "active",
    trigger: { type: "alert", config: { rule: "malware_detected_on_endpoint" } },
    steps: [
      { id: 1, name: "Initial Scan", type: "action", config: { action: "quick_scan", integration: "edr" } },
      { id: 2, name: "Assess Threat Level", type: "condition", config: { condition: "threat_level == 'critical'" }, nextStepOnSuccess: 3, nextStepOnFailure: 5 },
      { id: 3, name: "Immediate Isolation", type: "action", config: { action: "isolate_host", integration: "edr" } },
      { id: 4, name: "Alert IR Team", type: "action", config: { action: "page_ir_team" } },
      { id: 5, name: "Schedule Deep Scan", type: "action", config: { action: "schedule_scan", scan_type: "full" } },
      { id: 6, name: "Create Case", type: "action", config: { action: "create_security_case" } }
    ],
    executions: 567,
    successRate: 94.5,
    avgExecutionTime: 45.0,
    createdAt: "2023-09-01T10:00:00Z",
    updatedAt: "2024-01-08T10:00:00Z"
  },
  {
    id: "wf-005",
    name: "User Offboarding Security",
    description: "Security tasks automation for employee offboarding",
    status: "active",
    trigger: { type: "event", config: { source: "hr_system", event_type: "employee_terminated" } },
    steps: [
      { id: 1, name: "Disable Account", type: "action", config: { action: "disable_ad_account", integration: "iam" } },
      { id: 2, name: "Revoke VPN Access", type: "action", config: { action: "revoke_vpn", integration: "vpn" } },
      { id: 3, name: "Remove from Groups", type: "parallel", config: { actions: ["remove_dist_groups", "remove_security_groups", "remove_mfa"] } },
      { id: 4, name: "Archive Mailbox", type: "action", config: { action: "archive_mailbox", integration: "o365" } },
      { id: 5, name: "Revoke Certificates", type: "action", config: { action: "revoke_user_certs", integration: "pki" } },
      { id: 6, name: "Log Offboarding", type: "action", config: { action: "log_to_siem" } }
    ],
    executions: 145,
    successRate: 99.3,
    avgExecutionTime: 120.0,
    createdAt: "2023-10-01T10:00:00Z",
    updatedAt: "2024-01-12T10:00:00Z"
  }
];

const automations: AutomationRule[] = [
  {
    id: "auto-001",
    name: "Critical Alert Auto-Response",
    description: "Automatically execute playbooks for critical severity alerts",
    enabled: true,
    trigger: { type: "alert", config: { severity: "critical", source: "siem" } },
    conditions: [
      { field: "severity", operator: "equals", value: "critical" },
      { field: "confidence", operator: "greater-than", value: 80 }
    ],
    actions: [
      { type: "create-case", config: { priority: "critical", auto_assign: "ir-team" } },
      { type: "execute-playbook", config: { playbook_id: "auto-select" } },
      { type: "send-notification", config: { channel: "slack", channel_id: "#security-critical" } }
    ],
    priority: 1,
    executionCount: 234,
    lastExecuted: "2024-01-15T14:30:00Z",
    createdAt: "2023-06-01T10:00:00Z"
  },
  {
    id: "auto-002",
    name: "Malicious Hash Auto-Block",
    description: "Block malicious file hashes across all endpoints automatically",
    enabled: true,
    trigger: { type: "ioc-detected", config: { ioc_type: "hash", classification: "malicious" } },
    conditions: [
      { field: "classification", operator: "equals", value: "malicious" },
      { field: "confidence_score", operator: "greater-than", value: 90 }
    ],
    actions: [
      { type: "block-ioc", config: { scope: "fleet", integration: "edr" } },
      { type: "enrich-intel", config: { add_to_threat_feed: "true" } },
      { type: "create-case", config: { priority: "high", template: "malware-response" } }
    ],
    priority: 2,
    executionCount: 1567,
    lastExecuted: "2024-01-15T13:45:00Z",
    createdAt: "2023-06-15T10:00:00Z"
  },
  {
    id: "auto-003",
    name: "After-Hours Escalation",
    description: "Escalate high-severity alerts during off-hours to on-call team",
    enabled: true,
    trigger: { type: "alert", config: { severity: "high_or_above" } },
    conditions: [
      { field: "hour_of_day", operator: "in", value: [0, 1, 2, 3, 4, 5, 6, 7, 18, 19, 20, 21, 22, 23] },
      { field: "severity", operator: "in", value: ["critical", "high"] }
    ],
    actions: [
      { type: "send-notification", config: { channel: "pagerduty", escalation_policy: "security-oncall" } },
      { type: "create-case", config: { priority: "high", tag: "after-hours" } }
    ],
    priority: 3,
    executionCount: 89,
    lastExecuted: "2024-01-15T02:30:00Z",
    createdAt: "2023-07-01T10:00:00Z"
  },
  {
    id: "auto-004",
    name: "Phishing URL Auto-Block",
    description: "Automatically block confirmed phishing URLs in proxy/DNS",
    enabled: true,
    trigger: { type: "ioc-detected", config: { ioc_type: "url", source: "phishing_analysis" } },
    conditions: [
      { field: "verdict", operator: "equals", value: "malicious" },
      { field: "false_positive_rate", operator: "less-than", value: 5 }
    ],
    actions: [
      { type: "block-ioc", config: { scope: "proxy,dns", ttl: "86400" } },
      { type: "update-ticket", config: { status: "blocked", notify_requester: "true" } }
    ],
    priority: 4,
    executionCount: 3456,
    lastExecuted: "2024-01-15T14:20:00Z",
    createdAt: "2023-08-01T10:00:00Z"
  },
  {
    id: "auto-005",
    name: "Vulnerability Critical Patch",
    description: "Create urgent patching tickets for critical CVEs",
    enabled: false,
    trigger: { type: "threshold", config: { metric: "cvss_score", threshold: "9.0" } },
    conditions: [
      { field: "cvss_score", operator: "greater-than", value: 9.0 },
      { field: "exploit_available", operator: "equals", value: true }
    ],
    actions: [
      { type: "create-case", config: { priority: "critical", template: "urgent-patching" } },
      { type: "send-notification", config: { channel: "slack,email", recipients: "patch-team,vulnerability-management" } },
      { type: "update-ticket", config: { sla_hours: "24", assignee: "patch-czar" } }
    ],
    priority: 5,
    executionCount: 23,
    lastExecuted: "2024-01-10T10:00:00Z",
    createdAt: "2023-09-01T10:00:00Z"
  },
  {
    id: "auto-006",
    name: "Threat Intel Feed Sync",
    description: "Synchronize threat intel feeds and auto-block high-confidence IOCs",
    enabled: true,
    trigger: { type: "schedule", config: { cron: "0 */6 * * *" } },
    conditions: [
      { field: "feed_status", operator: "equals", value: "active" }
    ],
    actions: [
      { type: "enrich-intel", config: { sync_feeds: "all", deduplicate: "true" } },
      { type: "block-ioc", config: { confidence_threshold: "95", auto_block: "true" } }
    ],
    priority: 6,
    executionCount: 1248,
    lastExecuted: "2024-01-15T12:00:00Z",
    createdAt: "2023-10-01T10:00:00Z"
  }
];

// Execution history
const playbookRuns: PlaybookRun[] = [
  {
    id: "run-001",
    playbookId: "pb-001",
    playbookName: "Malware Containment & Eradication",
    caseId: "case-001",
    status: "running",
    triggeredBy: "john.smith@security.io",
    startedAt: "2024-01-15T14:30:00Z",
    currentStep: 3,
    totalSteps: 6,
    results: [
      { stepId: 1, stepName: "Isolate Endpoint", status: "success", duration: 12, startedAt: "2024-01-15T14:30:00Z", completedAt: "2024-01-15T14:30:12Z" },
      { stepId: 2, stepName: "Collect Artifacts", status: "success", duration: 145, startedAt: "2024-01-15T14:30:12Z", completedAt: "2024-01-15T14:32:37Z" },
      { stepId: 3, stepName: "Submit to Sandbox", status: "running", duration: 180, startedAt: "2024-01-15T14:32:37Z" }
    ]
  },
  {
    id: "run-002",
    playbookId: "pb-002",
    playbookName: "Phishing Investigation & Response",
    caseId: "case-002",
    status: "completed",
    triggeredBy: "automation",
    startedAt: "2024-01-14T09:20:00Z",
    completedAt: "2024-01-14T09:42:00Z",
    duration: 1320,
    currentStep: 6,
    totalSteps: 6,
    results: [
      { stepId: 1, stepName: "Extract IOCs", status: "success", duration: 15, startedAt: "2024-01-14T09:20:00Z", completedAt: "2024-01-14T09:20:15Z" },
      { stepId: 2, stepName: "Check URL Reputation", status: "success", duration: 8, startedAt: "2024-01-14T09:20:15Z", completedAt: "2024-01-14T09:20:23Z" },
      { stepId: 3, stepName: "Block Malicious URLs", status: "success", duration: 45, startedAt: "2024-01-14T09:20:23Z", completedAt: "2024-01-14T09:21:08Z" },
      { stepId: 4, stepName: "Identify Affected Users", status: "success", duration: 89, startedAt: "2024-01-14T09:21:08Z", completedAt: "2024-01-14T09:22:37Z" },
      { stepId: 5, stepName: "Send Warning Notification", status: "success", duration: 1200, startedAt: "2024-01-14T09:22:37Z", completedAt: "2024-01-14T09:42:37Z" },
      { stepId: 6, stepName: "Create Awareness Ticket", status: "success", duration: 22, startedAt: "2024-01-14T09:42:37Z", completedAt: "2024-01-14T09:42:59Z" }
    ]
  },
  {
    id: "run-003",
    playbookId: "pb-004",
    playbookName: "DDoS Mitigation",
    caseId: "case-004",
    status: "completed",
    triggeredBy: "automation",
    startedAt: "2024-01-13T03:18:00Z",
    completedAt: "2024-01-13T04:28:00Z",
    duration: 4200,
    currentStep: 6,
    totalSteps: 6,
    results: [
      { stepId: 1, stepName: "Detect Attack Pattern", status: "success", duration: 5, startedAt: "2024-01-13T03:18:00Z", completedAt: "2024-01-13T03:18:05Z" },
      { stepId: 2, stepName: "Classify Attack Type", status: "success", duration: 12, startedAt: "2024-01-13T03:18:05Z", completedAt: "2024-01-13T03:18:17Z" },
      { stepId: 3, stepName: "Activate Scrubbing", status: "success", duration: 90, startedAt: "2024-01-13T03:18:17Z", completedAt: "2024-01-13T03:19:47Z" },
      { stepId: 4, stepName: "Update WAF Rules", status: "success", duration: 35, startedAt: "2024-01-13T03:19:47Z", completedAt: "2024-01-13T03:20:22Z" },
      { stepId: 5, stepName: "Notify NOC Team", status: "success", duration: 8, startedAt: "2024-01-13T03:20:22Z", completedAt: "2024-01-13T03:20:30Z" },
      { stepId: 6, stepName: "Monitor Resolution", status: "success", duration: 4050, startedAt: "2024-01-13T03:20:30Z", completedAt: "2024-01-13T04:28:00Z" }
    ]
  },
  {
    id: "run-004",
    playbookId: "pb-003",
    playbookName: "Data Breach Response",
    caseId: "case-003",
    status: "failed",
    triggeredBy: "ir-team@security.io",
    startedAt: "2024-01-13T22:10:00Z",
    completedAt: "2024-01-13T23:45:00Z",
    duration: 5700,
    currentStep: 4,
    totalSteps: 6,
    results: [
      { stepId: 1, stepName: "Contain Breach", status: "success", duration: 180, startedAt: "2024-01-13T22:10:00Z", completedAt: "2024-01-13T22:13:00Z" },
      { stepId: 2, stepName: "Preserve Evidence", status: "success", duration: 480, startedAt: "2024-01-13T22:13:00Z", completedAt: "2024-01-13T22:21:00Z" },
      { stepId: 3, stepName: "Assess Scope", status: "success", duration: 2400, startedAt: "2024-01-13T22:21:00Z", completedAt: "2024-01-13T23:01:00Z" },
      { stepId: 4, stepName: "Legal Notification", status: "failed", duration: 2640, startedAt: "2024-01-13T23:01:00Z", completedAt: "2024-01-13T23:45:00Z", error: "Legal team contact unavailable - SLA escalation required" }
    ],
    error: "Playbook failed at step 4: Legal Notification - Manual intervention required"
  }
];

// ============ UTILITY FUNCTIONS ============

function generateId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 9)}`;
}

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    }
  });
}

function handleError(message: string, status = 400) {
  return jsonResponse({ error: message, timestamp: new Date().toISOString() }, status);
}

// ============ ROUTE HANDLERS ============

function handleHealth() {
  return jsonResponse({
    status: "healthy",
    service: "SOAR Platform",
    version: "1.0.0",
    port: 3195,
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
    components: {
      playbookEngine: "operational",
      caseManagement: "operational",
      integrationHub: "operational",
      workflowEngine: "operational",
      automationEngine: "operational"
    },
    metrics: {
      totalPlaybooks: playbooks.length,
      activeCases: cases.filter(c => c.status !== "closed").length,
      activeIntegrations: integrations.filter(i => i.status === "connected").length,
      activeWorkflows: workflows.filter(w => w.status === "active").length,
      activeAutomations: automations.filter(a => a.enabled).length
    }
  });
}

function handleServiceInfo() {
  return jsonResponse({
    name: "SECURITI SOAR Platform",
    description: "Security Orchestration, Automation and Response platform for automated incident handling",
    version: "1.0.0",
    port: 3195,
    endpoints: {
      health: "/api/health",
      playbooks: {
        list: "/api/playbooks",
        create: "/api/playbooks/create",
        detail: "/api/playbooks/:id",
        update: "PUT /api/playbooks/:id",
        delete: "DELETE /api/playbooks/:id",
        execute: "POST /api/playbooks/:id/execute",
        runs: "/api/playbooks/:id/runs"
      },
      cases: {
        list: "/api/cases",
        create: "/api/cases/create",
        detail: "/api/cases/:id",
        update: "PUT /api/cases/:id/update",
        close: "POST /api/cases/:id/close"
      },
      integrations: {
        list: "/api/integrations",
        add: "/api/integrations/add",
        actions: "/api/integrations/:id/actions",
        execute: "POST /api/integrations/:id/execute"
      },
      workflows: {
        list: "/api/workflows",
        create: "/api/workflows/create",
        detail: "/api/workflows/:id",
        trigger: "POST /api/workflows/:id/trigger"
      },
      automations: {
        list: "/api/automations",
        create: "/api/automations/create"
      },
      reports: {
        metrics: "/api/metrics/soar",
        efficiency: "/api/reports/efficiency"
      }
    }
  });
}

// Playbook handlers
function handleListPlaybooks(req: Request) {
  const url = new URL(req.url);
  const category = url.searchParams.get("category");
  const status = url.searchParams.get("status");
  const severity = url.searchParams.get("severity");
  
  let filtered = [...playbooks];
  
  if (category) filtered = filtered.filter(p => p.category === category);
  if (status) filtered = filtered.filter(p => p.status === status);
  if (severity) filtered = filtered.filter(p => p.severity === severity);
  
  return jsonResponse({
    playbooks: filtered,
    total: filtered.length,
    categories: [...new Set(playbooks.map(p => p.category))],
    severities: [...new Set(playbooks.map(p => p.severity))]
  });
}

function handleCreatePlaybook(req: Request) {
  return req.json().then((body) => {
    const newPlaybook: Playbook = {
      id: generateId("pb"),
      name: body.name || "New Playbook",
      description: body.description || "",
      category: body.category || "malware",
      severity: body.severity || "high",
      status: body.status || "draft",
      steps: body.steps || [],
      estimatedMTTR: body.estimatedMTTR || 60,
      executionCount: 0,
      successRate: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      author: body.author || "Unknown",
      tags: body.tags || []
    };
    playbooks.push(newPlaybook);
    return jsonResponse({ playbook: newPlaybook, message: "Playbook created successfully" }, 201);
  }).catch(() => handleError("Invalid JSON body"));
}

function handleGetPlaybook(id: string) {
  const playbook = playbooks.find(p => p.id === id);
  if (!playbook) return handleError("Playbook not found", 404);
  return jsonResponse({ playbook });
}

function handleUpdatePlaybook(id: string, req: Request) {
  const index = playbooks.findIndex(p => p.id === id);
  if (index === -1) return handleError("Playbook not found", 404);
  
  return req.json().then((body) => {
    playbooks[index] = {
      ...playbooks[index],
      ...body,
      id: playbooks[index].id,
      updatedAt: new Date().toISOString()
    };
    return jsonResponse({ playbook: playbooks[index], message: "Playbook updated successfully" });
  }).catch(() => handleError("Invalid JSON body"));
}

function handleDeletePlaybook(id: string) {
  const index = playbooks.findIndex(p => p.id === id);
  if (index === -1) return handleError("Playbook not found", 404);
  
  const deleted = playbooks.splice(index, 1)[0];
  return jsonResponse({ message: "Playbook deleted successfully", deletedId: deleted.id });
}

function handleExecutePlaybook(id: string, req: Request) {
  const playbook = playbooks.find(p => p.id === id);
  if (!playbook) return handleError("Playbook not found", 404);
  
  return req.json().then((body) => {
    const run: PlaybookRun = {
      id: generateId("run"),
      playbookId: id,
      playbookName: playbook.name,
      caseId: body.caseId,
      status: "running",
      triggeredBy: body.triggeredBy || "system",
      startedAt: new Date().toISOString(),
      currentStep: 1,
      totalSteps: playbook.steps.length,
      results: []
    };
    
    playbookRuns.unshift(run);
    playbook.executionCount++;
    playbook.lastExecuted = run.startedAt;
    
    return jsonResponse({
      run,
      message: `Playbook '${playbook.name}' execution started`,
      estimatedDuration: playbook.estimatedMTTR * 60
    }, 202);
  }).catch(() => {
    // Execute without body
    const run: PlaybookRun = {
      id: generateId("run"),
      playbookId: id,
      playbookName: playbook.name,
      status: "running",
      triggeredBy: "system",
      startedAt: new Date().toISOString(),
      currentStep: 1,
      totalSteps: playbook.steps.length,
      results: []
    };
    
    playbookRuns.unshift(run);
    playbook.executionCount++;
    playbook.lastExecuted = run.startedAt;
    
    return jsonResponse({
      run,
      message: `Playbook '${playbook.name}' execution started`
    }, 202);
  });
}

function handlePlaybookRuns(id: string) {
  const playbook = playbooks.find(p => p.id === id);
  if (!playbook) return handleError("Playbook not found", 404);
  
  const runs = playbookRuns.filter(r => r.playbookId === id);
  
  return jsonResponse({
    runs,
    total: runs.length,
    playbook: {
      id: playbook.id,
      name: playbook.name,
      successRate: playbook.successRate,
      totalExecutions: playbook.executionCount
    },
    summary: {
      completed: runs.filter(r => r.status === "completed").length,
      running: runs.filter(r => r.status === "running").length,
      failed: runs.filter(r => r.status === "failed").length,
      averageDuration: runs.reduce((acc, r) => acc + (r.duration || 0), 0) / (runs.length || 1)
    }
  });
}

// Case handlers
function handleListCases(req: Request) {
  const url = new URL(req.url);
  const status = url.searchParams.get("status");
  const priority = url.searchParams.get("priority");
  const severity = url.searchParams.get("severity");
  const source = url.searchParams.get("source");
  
  let filtered = [...cases];
  
  if (status) filtered = filtered.filter(c => c.status === status);
  if (priority) filtered = filtered.filter(c => c.priority === priority);
  if (severity) filtered = filtered.filter(c => c.severity === severity);
  if (source) filtered = filtered.filter(c => c.source === source);
  
  return jsonResponse({
    cases: filtered,
    total: filtered.length,
    summary: {
      open: cases.filter(c => c.status === "open").length,
      inProgress: cases.filter(c => c.status === "in-progress").length,
      escalated: cases.filter(c => c.status === "escalated").length,
      resolved: cases.filter(c => c.status === "resolved").length,
      closed: cases.filter(c => c.status === "closed").length
    }
  });
}

function handleCreateCase(req: Request) {
  return req.json().then((body) => {
    const newCase: Case = {
      id: generateId("case"),
      title: body.title || "New Security Case",
      description: body.description || "",
      status: "open",
      priority: body.priority || "medium",
      severity: body.severity || "medium",
      playbookId: body.playbookId,
      assignee: body.assignee || "unassigned",
      creator: body.creator || "system",
      iocCount: 0,
      artifacts: [],
      timeline: [{
        id: generateId("tl"),
        timestamp: new Date().toISOString(),
        action: "Case Created",
        actor: body.creator || "system",
        details: "Case created via API",
        type: "status-change"
      }],
      tags: body.tags || [],
      source: body.source || "manual",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    cases.unshift(newCase);
    return jsonResponse({ case: newCase, message: "Case created successfully" }, 201);
  }).catch(() => handleError("Invalid JSON body"));
}

function handleGetCase(id: string) {
  const caseItem = cases.find(c => c.id === id);
  if (!caseItem) return handleError("Case not found", 404);
  
  const relatedPlaybook = caseItem.playbookId 
    ? playbooks.find(p => p.id === caseItem.playbookId)
    : null;
  
  const relatedRuns = caseItem.playbookId
    ? playbookRuns.filter(r => r.caseId === id)
    : [];
  
  return jsonResponse({
    case: caseItem,
    playbook: relatedPlaybook,
    executions: relatedRuns
  });
}

function handleUpdateCase(id: string, req: Request) {
  const index = cases.findIndex(c => c.id === id);
  if (index === -1) return handleError("Case not found", 404);
  
  return req.json().then((body) => {
    const oldStatus = cases[index].status;
    cases[index] = {
      ...cases[index],
      ...body,
      id: cases[index].id,
      updatedAt: new Date().toISOString()
    };
    
    // Add timeline entry for status change
    if (body.status && body.status !== oldStatus) {
      cases[index].timeline.push({
        id: generateId("tl"),
        timestamp: new Date().toISOString(),
        action: "Status Changed",
        actor: "api-user",
        details: `Status changed from ${oldStatus} to ${body.status}`,
        type: "status-change"
      });
    }
    
    return jsonResponse({ case: cases[index], message: "Case updated successfully" });
  }).catch(() => handleError("Invalid JSON body"));
}

function handleCloseCase(id: string, req: Request) {
  const index = cases.findIndex(c => c.id === id);
  if (index === -1) return handleError("Case not found", 404);
  
  return req.json().then((body) => {
    const now = new Date().toISOString();
    const created = new Date(cases[index].createdAt).getTime();
    const resolved = new Date(now).getTime();
    const mttr = Math.round((resolved - created) / 60000); // minutes
    
    cases[index].status = "closed";
    cases[index].resolvedAt = now;
    cases[index].mttr = mttr;
    cases[index].updatedAt = now;
    
    cases[index].timeline.push({
      id: generateId("tl"),
      timestamp: now,
      action: "Case Closed",
      actor: body.closedBy || "api-user",
      details: body.resolution || "Case closed via API",
      type: "status-change"
    });
    
    return jsonResponse({
      case: cases[index],
      message: "Case closed successfully",
      mttr
    });
  }).catch(() => {
    // Close without body
    const now = new Date().toISOString();
    const created = new Date(cases[index].createdAt).getTime();
    const resolved = new Date(now).getTime();
    const mttr = Math.round((resolved - created) / 60000);
    
    cases[index].status = "closed";
    cases[index].resolvedAt = now;
    cases[index].mttr = mttr;
    cases[index].updatedAt = now;
    
    return jsonResponse({
      case: cases[index],
      message: "Case closed successfully",
      mttr
    });
  });
}

// Integration handlers
function handleListIntegrations() {
  return jsonResponse({
    integrations,
    total: integrations.length,
    summary: {
      connected: integrations.filter(i => i.status === "connected").length,
      disconnected: integrations.filter(i => i.status === "disconnected").length,
      inError: integrations.filter(i => i.status === "error").length,
      healthy: integrations.filter(i => i.healthStatus === "healthy").length,
      degraded: integrations.filter(i => i.healthStatus === "degraded").length
    },
    types: [...new Set(integrations.map(i => i.type))]
  });
}

function handleAddIntegration(req: Request) {
  return req.json().then((body) => {
    const newIntegration: Integration = {
      id: generateId("int"),
      name: body.name || "New Integration",
      type: body.type || "siem",
      status: "configuring",
      version: body.version || "1.0.0",
      endpoint: body.endpoint || "",
      apiKeyConfigured: false,
      lastSync: new Date().toISOString(),
      actions: body.actions || [],
      healthStatus: "degraded",
      uptime: 0
    };
    
    integrations.push(newIntegration);
    return jsonResponse({ integration: newIntegration, message: "Integration added successfully" }, 201);
  }).catch(() => handleError("Invalid JSON body"));
}

function handleIntegrationActions(id: string) {
  const integration = integrations.find(i => i.id === id);
  if (!integration) return handleError("Integration not found", 404);
  
  return jsonResponse({
    integration: {
      id: integration.id,
      name: integration.name,
      type: integration.type,
      status: integration.status
    },
    actions: integration.actions,
    totalActions: integration.actions.length,
    categories: [...new Set(integration.actions.map(a => a.category))]
  });
}

function handleExecuteAction(id: string, req: Request) {
  const integration = integrations.find(i => i.id === id);
  if (!integration) return handleError("Integration not found", 404);
  
  return req.json().then((body) => {
    const action = integration.actions.find(a => a.id === body.actionId || a.name === body.actionName);
    if (!action) return handleError("Action not found", 404);
    
    // Simulate async execution
    const executionId = generateId("exec");
    
    return jsonResponse({
      executionId,
      integration: integration.name,
      action: action.name,
      status: "executing",
      initiatedAt: new Date().toISOString(),
      parameters: body.parameters || {},
      estimatedCompletion: "5-30 seconds",
      message: `Executing ${action.name} on ${integration.name}`
    }, 202);
  }).catch(() => handleError("Invalid JSON body"));
}

// Workflow handlers
function handleListWorkflows() {
  return jsonResponse({
    workflows,
    total: workflows.length,
    summary: {
      active: workflows.filter(w => w.status === "active").length,
      inactive: workflows.filter(w => w.status === "inactive").length,
      draft: workflows.filter(w => w.status === "draft").length,
      totalExecutions: workflows.reduce((acc, w) => acc + w.executions, 0),
      avgSuccessRate: workflows.reduce((acc, w) => acc + w.successRate, 0) / workflows.length
    }
  });
}

function handleCreateWorkflow(req: Request) {
  return req.json().then((body) => {
    const newWorkflow: Workflow = {
      id: generateId("wf"),
      name: body.name || "New Workflow",
      description: body.description || "",
      status: "draft",
      trigger: body.trigger || { type: "manual", config: {} },
      steps: body.steps || [],
      executions: 0,
      successRate: 0,
      avgExecutionTime: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    workflows.push(newWorkflow);
    return jsonResponse({ workflow: newWorkflow, message: "Workflow created successfully" }, 201);
  }).catch(() => handleError("Invalid JSON body"));
}

function handleGetWorkflow(id: string) {
  const workflow = workflows.find(w => w.id === id);
  if (!workflow) return handleError("Workflow not found", 404);
  
  return jsonResponse({ workflow });
}

function handleTriggerWorkflow(id: string, req: Request) {
  const workflow = workflows.find(w => w.id === id);
  if (!workflow) return handleError("Workflow not found", 404);
  if (workflow.status !== "active") return handleError("Workflow is not active", 400);
  
  return req.json().then((body) => {
    const executionId = generateId("wfe");
    
    return jsonResponse({
      executionId,
      workflow: {
        id: workflow.id,
        name: workflow.name
      },
      status: "triggered",
      triggeredBy: body.triggeredBy || "api-user",
      triggeredAt: new Date().toISOString(),
      input: body.input || {},
      estimatedSteps: workflow.steps.length,
      message: `Workflow '${workflow.name}' has been triggered`
    }, 202);
  }).catch(() => {
    const executionId = generateId("wfe");
    
    return jsonResponse({
      executionId,
      workflow: {
        id: workflow.id,
        name: workflow.name
      },
      status: "triggered",
      triggeredBy: "api-user",
      triggeredAt: new Date().toISOString(),
      estimatedSteps: workflow.steps.length,
      message: `Workflow '${workflow.name}' has been triggered`
    }, 202);
  });
}

// Automation handlers
function handleListAutomations() {
  return jsonResponse({
    automations,
    total: automations.length,
    summary: {
      enabled: automations.filter(a => a.enabled).length,
      disabled: automations.filter(a => !a.enabled).length,
      totalExecutions: automations.reduce((acc, a) => acc + a.executionCount, 0)
    }
  });
}

function handleCreateAutomation(req: Request) {
  return req.json().then((body) => {
    const newAutomation: AutomationRule = {
      id: generateId("auto"),
      name: body.name || "New Automation Rule",
      description: body.description || "",
      enabled: body.enabled !== undefined ? body.enabled : true,
      trigger: body.trigger || { type: "alert", config: {} },
      conditions: body.conditions || [],
      actions: body.actions || [],
      priority: body.priority || 10,
      executionCount: 0,
      createdAt: new Date().toISOString()
    };
    
    automations.push(newAutomation);
    return jsonResponse({ automation: newAutomation, message: "Automation rule created successfully" }, 201);
  }).catch(() => handleError("Invalid JSON body"));
}

// Metrics handler
function handleSOARMetrics() {
  const totalCases = cases.length;
  const openCases = cases.filter(c => !["closed", "resolved"].includes(c.status)).length;
  const resolvedCases = cases.filter(c => c.status === "resolved" || c.status === "closed");
  const avgMttr = resolvedCases.reduce((acc, c) => acc + (c.mttr || 0), 0) / (resolvedCases.length || 1);
  
  const totalRuns = playbookRuns.length;
  const successfulRuns = playbookRuns.filter(r => r.status === "completed").length;
  const failedRuns = playbookRuns.filter(r => r.status === "failed").length;
  const runningRuns = playbookRuns.filter(r => r.status === "running").length;
  
  const playbookCategories = playbooks.reduce((acc, pb) => {
    acc[pb.category] = (acc[pb.category] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  const caseSources = cases.reduce((acc, c) => {
    acc[c.source] = (acc[c.source] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  return jsonResponse({
    overview: {
      totalPlaybooks: playbooks.length,
      activePlaybooks: playbooks.filter(p => p.status === "active").length,
      totalCases,
      openCases,
      resolvedCases: resolvedCases.length,
      totalIntegrations: integrations.length,
      connectedIntegrations: integrations.filter(i => i.status === "connected").length,
      totalWorkflows: workflows.length,
      activeWorkflows: workflows.filter(w => w.status === "active").length,
      totalAutomations: automations.length,
      activeAutomations: automations.filter(a => a.enabled).length
    },
    performance: {
      avgMttr: Math.round(avgMttr),
      mttrTrend: "-12%", // Mock trend
      playbookSuccessRate: playbooks.reduce((acc, p) => acc + p.successRate, 0) / playbooks.length,
      automationEfficiency: 94.7,
      meanTimeToContain: 18, // minutes
      meanTimeToDetect: 4.2, // hours
      falsePositiveRate: 2.3
    },
    executionStats: {
      totalExecutions: totalRuns,
      successful: successfulRuns,
      failed: failedRuns,
      running: runningRuns,
      successRate: totalRuns > 0 ? (successfulRuns / totalRuns * 100).toFixed(1) : 0,
      avgExecutionTime: playbookRuns.reduce((acc, r) => acc + (r.duration || 0), 0) / (totalRuns || 1)
    },
    breakdowns: {
      byCategory: playbookCategories,
      bySource: caseSources,
      bySeverity: {
        critical: cases.filter(c => c.severity === "critical").length,
        high: cases.filter(c => c.severity === "high").length,
        medium: cases.filter(c => c.severity === "medium").length,
        low: cases.filter(c => c.severity === "low").length
      }
    },
    trends: {
      casesLast7Days: [12, 8, 15, 10, 14, 9, 11],
      automationsTriggered: [245, 312, 298, 356, 289, 334, 301],
      mttrTrend: [65, 58, 52, 48, 45, 42, 38]
    },
    topPerformers: {
      mostUsedPlaybook: playbooks.sort((a, b) => b.executionCount - a.executionCount)[0]?.name || "N/A",
      fastestPlaybook: playbooks.sort((a, b) => a.estimatedMTTR - b.estimatedMTTR)[0]?.name || "N/A",
      mostReliablePlaybook: playbooks.sort((a, b) => b.successRate - a.successRate)[0]?.name || "N/A",
      mostTriggeredAutomation: automations.sort((a, b) => b.executionCount - a.executionCount)[0]?.name || "N/A"
    },
    timestamp: new Date().toISOString()
  });
}

// Efficiency reports handler
function handleEfficiencyReports() {
  const monthlyData = [
    { month: "Aug 2023", cases: 45, avgMttr: 78, automated: 62, manual: 38 },
    { month: "Sep 2023", cases: 52, avgMttr: 71, automated: 68, manual: 32 },
    { month: "Oct 2023", cases: 48, avgMttr: 65, automated: 72, manual: 28 },
    { month: "Nov 2023", cases: 55, avgMttr: 58, automated: 76, manual: 24 },
    { month: "Dec 2023", cases: 61, avgMttr: 52, automated: 81, manual: 19 },
    { month: "Jan 2024", cases: 38, avgMttr: 44, automated: 85, manual: 15 }
  ];
  
  const latestMonth = monthlyData[monthlyData.length - 1];
  const firstMonth = monthlyData[0];
  
  return jsonResponse({
    executiveSummary: {
      overallEfficiencyScore: 87,
      improvementFromBaseline: 44, // percentage
      costSavingsEstimate: "$2.4M annually",
      analystHoursSaved: 1240,
      incidentsHandled: latestMonth.cases
    },
    mttrAnalysis: {
      currentAvgMttr: latestMonth.avgMttr,
      baselineMttr: firstMonth.avgMttr,
      improvementPercent: Math.round(((firstMonth.avgMttr - latestMonth.avgMttr) / firstMonth.avgMttr) * 100),
      targetMttr: 30,
      projectedAchievement: "Q2 2024",
      byCategory: {
        malware: { current: 42, baseline: 85, target: 35 },
        phishing: { current: 28, baseline: 55, target: 20 },
        "data-breach": { current: 68, baseline: 145, target: 48 },
        ddos: { current: 15, baseline: 35, target: 10 },
        "insider-threat": { current: 52, baseline: 95, target: 40 }
      }
    },
    automationImpact: {
      automationRate: latestMonth.automated,
      manualInterventionRate: latestMonth.manual,
      automationTrend: "+23% from baseline",
      timeSavedPerIncident: {
        automated: 34, // minutes saved vs manual
        semiAutomated: 18,
        manual: 0
      },
      roiMetrics: {
        implementationCost: "$450K",
        annualOperationalCost: "$120K",
        annualSavings: "$2.4M",
        paybackPeriod: "3 months",
        threeYearROI: "520%"
      }
    },
    playbookPerformance: playbooks.map(pb => ({
      id: pb.id,
      name: pb.name,
      category: pb.category,
      executions: pb.executionCount,
      successRate: pb.successRate,
      avgEstimatedMttr: pb.estimatedMTTR,
      efficiencyRating: pb.successRate >= 95 ? "excellent" : pb.successRate >= 85 ? "good" : pb.successRate >= 70 ? "acceptable" : "needs-improvement"
    })),
    integrationHealth: integrations.map(int => ({
      id: int.id,
      name: int.name,
      type: int.type,
      status: int.status,
      healthStatus: int.healthStatus,
      uptime: int.uptime,
      actionCount: int.actions.length,
      lastSync: int.lastSync
    })),
    workforceProductivity: {
      analystsSupported: 24,
      casesPerAnalystPerDay: (latestMonth.cases / 30 / 24).toFixed(1),
      automationHandlingRate: `${latestMonth.automated}%`,
      analystUtilization: "78%",
      trainingCompleted: "92%",
      toolAdoptionRate: "96%"
    },
    recommendations: [
      {
        priority: "high",
        category: "mttr",
        recommendation: "Implement parallel execution for Data Breach playbook steps 3-4",
        expectedImprovement: "~25% MTTR reduction",
        effort: "Medium"
      },
      {
        priority: "medium",
        category: "automation",
        recommendation: "Enable 'Vulnerability Critical Patch' automation rule",
        expectedImprovement: "~40% faster critical CVE response",
        effort: "Low"
      },
      {
        priority: "low",
        category: "training",
        recommendation: "Conduct APT playbook tabletop exercise",
        expectedImprovedReadiness: "Analyst confidence in complex scenarios",
        effort: "High"
      }
    ],
    monthlyTrend: monthlyData,
    generatedAt: new Date().toISOString()
  });
}

// ============ SERVER ============

const server = serve({
  port: 3195,
  fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS preflight
    if (method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization"
        }
      });
    }

    try {
      // Root endpoint
      if (path === "/" && method === "GET") {
        return handleServiceInfo();
      }

      // Health check
      if (path === "/api/health" && method === "GET") {
        return handleHealth();
      }

      // ============ PLAYBOOK ROUTES ============
      
      // List all playbooks
      if (path === "/api/playbooks" && method === "GET") {
        return handleListPlaybooks(req);
      }

      // Create playbook
      if (path === "/api/playbooks/create" && method === "POST") {
        return handleCreatePlaybook(req);
      }

      // Get, Update, Delete single playbook
      const playbookMatch = path.match(/^\/api\/playbooks\/([^/]+)$/);
      if (playbookMatch) {
        const id = playbookMatch[1];
        if (method === "GET") return handleGetPlaybook(id);
        if (method === "PUT") return handleUpdatePlaybook(id, req);
        if (method === "DELETE") return handleDeletePlaybook(id);
      }

      // Execute playbook
      const execMatch = path.match(/^\/api\/playbooks\/([^/]+)\/execute$/);
      if (execMatch && method === "POST") {
        return handleExecutePlaybook(execMatch[1], req);
      }

      // Get playbook runs
      const runsMatch = path.match(/^\/api\/playbooks\/([^/]+)\/runs$/);
      if (runsMatch && method === "GET") {
        return handlePlaybookRuns(runsMatch[1]);
      }

      // ============ CASE ROUTES ============
      
      // List cases
      if (path === "/api/cases" && method === "GET") {
        return handleListCases(req);
      }

      // Create case
      if (path === "/api/cases/create" && method === "POST") {
        return handleCreateCase(req);
      }

      // Get case details
      const caseMatch = path.match(/^\/api\/cases\/([^/]+)$/);
      if (caseMatch && method === "GET") {
        return handleGetCase(caseMatch[1]);
      }

      // Update case
      const caseUpdateMatch = path.match(/^\/api\/cases\/([^/]+)\/update$/);
      if (caseUpdateMatch && method === "PUT") {
        return handleUpdateCase(caseUpdateMatch[1], req);
      }

      // Close case
      const caseCloseMatch = path.match(/^\/api\/cases\/([^/]+)\/close$/);
      if (caseCloseMatch && method === "POST") {
        return handleCloseCase(caseCloseMatch[1], req);
      }

      // ============ INTEGRATION ROUTES ============
      
      // List integrations
      if (path === "/api/integrations" && method === "GET") {
        return handleListIntegrations();
      }

      // Add integration
      if (path === "/api/integrations/add" && method === "POST") {
        return handleAddIntegration(req);
      }

      // Get integration actions
      const intActionsMatch = path.match(/^\/api\/integrations\/([^/]+)\/actions$/);
      if (intActionsMatch && method === "GET") {
        return handleIntegrationActions(intActionsMatch[1]);
      }

      // Execute integration action
      const intExecMatch = path.match(/^\/api\/integrations\/([^/]+)\/execute$/);
      if (intExecMatch && method === "POST") {
        return handleExecuteAction(intExecMatch[1], req);
      }

      // ============ WORKFLOW ROUTES ============
      
      // List workflows
      if (path === "/api/workflows" && method === "GET") {
        return handleListWorkflows();
      }

      // Create workflow
      if (path === "/api/workflows/create" && method === "POST") {
        return handleCreateWorkflow(req);
      }

      // Get workflow details
      const wfMatch = path.match(/^\/api\/workflows\/([^/]+)$/);
      if (wfMatch && method === "GET") {
        return handleGetWorkflow(wfMatch[1]);
      }

      // Trigger workflow
      const wfTriggerMatch = path.match(/^\/api\/workflows\/([^/]+)\/trigger$/);
      if (wfTriggerMatch && method === "POST") {
        return handleTriggerWorkflow(wfTriggerMatch[1], req);
      }

      // ============ AUTOMATION ROUTES ============
      
      // List automations
      if (path === "/api/automations" && method === "GET") {
        return handleListAutomations();
      }

      // Create automation
      if (path === "/api/automations/create" && method === "POST") {
        return handleCreateAutomation(req);
      }

      // ============ METRICS & REPORTS ============
      
      // SOAR Metrics
      if (path === "/api/metrics/soar" && method === "GET") {
        return handleSOARMetrics();
      }

      // Efficiency Reports
      if (path === "/api/reports/efficiency" && method === "GET") {
        return handleEfficiencyReports();
      }

      // 404 for unmatched routes
      return jsonResponse({
        error: "Not Found",
        message: `Route ${method} ${path} does not exist`,
        availableEndpoints: {
          root: "GET /",
          health: "GET /api/health",
          playbooks: ["GET /api/playbooks", "POST /api/playbooks/create", "GET /api/playbooks/:id", "PUT /api/playbooks/:id", "DELETE /api/playbooks/:id", "POST /api/playbooks/:id/execute", "GET /api/playbooks/:id/runs"],
          cases: ["GET /api/cases", "POST /api/cases/create", "GET /api/cases/:id", "PUT /api/cases/:id/update", "POST /api/cases/:id/close"],
          integrations: ["GET /api/integrations", "POST /api/integrations/add", "GET /api/integrations/:id/actions", "POST /api/integrations/:id/execute"],
          workflows: ["GET /api/workflows", "POST /api/workflows/create", "GET /api/workflows/:id", "POST /api/workflows/:id/trigger"],
          automations: ["GET /api/automations", "POST /api/automations/create"],
          reports: ["GET /api/metrics/soar", "GET /api/reports/efficiency"]
        }
      }, 404);

    } catch (error) {
      console.error("SOAR Platform Error:", error);
      return jsonResponse({
        error: "Internal Server Error",
        message: error instanceof Error ? error.message : "Unknown error",
        timestamp: new Date().toISOString()
      }, 500);
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🔒 SECURITI SOAR Platform                                  ║
║   Security Orchestration, Automation and Response            ║
║                                                              ║
║   ─────────────────────────────────────────                  ║
║   Server running on http://localhost:3195                    ║
║   Health Check: http://localhost:3195/api/health              ║
║   ─────────────────────────────────────────                  ║
║                                                              ║
║   Available Endpoints:                                       ║
║   • GET  /                    - Service Info                 ║
║   • GET  /api/health           - Health Check                 ║
║   • GET  /api/playbooks        - List Playbooks               ║
║   • POST /api/playbooks/create - Create Playbook              ║
║   • GET  /api/playbooks/:id    - Playbook Details             ║
║   • PUT  /api/playbooks/:id    - Update Playbook              ║
║   • DEL  /api/playbooks/:id    - Delete Playbook              ║
║   • POST /api/playbooks/:id/execute - Execute Playbook        ║
║   • GET  /api/playbooks/:id/runs - Execution History          ║
║   • GET  /api/cases            - Security Cases               ║
║   • POST /api/cases/create     - Create Case                  ║
║   • GET  /api/cases/:id        - Case Details                 ║
║   • PUT  /api/cases/:id/update - Update Case                  ║
║   • POST /api/cases/:id/close  - Close Case                   ║
║   • GET  /api/integrations     - Connected Integrations       ║
║   • POST /api/integrations/add - Add Integration              ║
║   • GET  /api/integrations/:id/actions - Available Actions    ║
║   • POST /api/integrations/:id/execute - Execute Action       ║
║   • GET  /api/workflows        - Custom Workflows             ║
║   • POST /api/workflows/create - Create Workflow              ║
║   • GET  /api/workflows/:id    - Workflow Details             ║
║   • POST /api/workflows/:id/trigger - Trigger Workflow        ║
║   • GET  /api/automations      - Automation Rules             ║
║   • POST /api/automations/create - Create Automation          ║
║   • GET  /api/metrics/soar     - SOAR Metrics                 ║
║   • GET  /api/reports/efficiency - Efficiency Reports         ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);
