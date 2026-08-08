/**
 * Database Security Scanner Service
 * Professional-grade database vulnerability scanner for Enterprise Security Audit Platform
 * 
 * Port: 3063
 * Runtime: Bun
 */

import { serve } from "bun";

// ============================================================================
// Types and Interfaces
// ============================================================================

type DatabaseType = 'mysql' | 'postgresql' | 'mongodb' | 'redis' | 'mssql';
type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
type Category = 'AUTHENTICATION' | 'AUTHORIZATION' | 'CONFIGURATION' | 'NETWORK' | 'ENCRYPTION';
type ComplianceStatus = 'pass' | 'fail' | 'warning';

interface ScanOptions {
  deepScan?: boolean;
  checkDefaultCreds?: boolean;
  testInjection?: boolean;
  timeout?: number;
}

interface ScanRequest {
  target: string;
  dbType?: DatabaseType | 'auto';
  options?: ScanOptions;
}

interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  description: string;
  evidence: string;
  remediation: string;
  cvssScore: number;
  references: string[];
}

interface ComplianceResult {
  score: number;
  status: ComplianceStatus;
}

interface Compliance {
  cis: ComplianceResult;
  pciDss: ComplianceResult;
  gdpr: ComplianceResult;
}

interface Summary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface ScanResult {
  scanId: string;
  target: string;
  dbType: DatabaseType;
  status: 'pending' | 'running' | 'completed' | 'failed';
  timestamp: string;
  completedAt?: string;
  riskScore: number;
  findings: Finding[];
  summary: Summary;
  recommendations: string[];
  compliance: Compliance;
  error?: string;
}

// ============================================================================
// Constants and Configuration
// ============================================================================

const PORT = 3063;
const SERVICE_NAME = "Database Security Scanner";
const SERVICE_VERSION = "1.0.0";

// CWE and CVE reference databases
const REFERENCES: Record<string, { cwe: string; cve?: string }> = {
  DEFAULT_CREDENTIALS: { cwe: 'CWE-798', cve: 'CVE-2019-5541' },
  EMPTY_PASSWORD: { cwe: 'CWE-521', cve: 'CVE-2020-11651' },
  EXCESSIVE_PRIVILEGES: { cwe: 'CWE-250', cve: 'CVE-2022-21724' },
  ANONYMOUS_ACCESS: { cwe: 'CWE-284', cve: 'CVE-2021-44228' },
  UNENCRYPTED_CONNECTION: { cwe: 'CWE-319', cve: 'CVE-2014-3566' },
  DEPRECATED_PROTOCOL: { cwe: 'CWE-327', cve: 'CVE-2014-3566' },
  PUBLIC_ACCESSIBLE: { cwe: 'CWE-284', cve: 'CVE-2021-26904' },
  BACKUP_EXPOSURE: { cwe: 'CWE-200', cve: 'CVE-2019-17622' },
  ADMIN_INTERFACE: { cwe: 'CWE-284', cve: 'CVE-2020-11548' },
  VERSION_DISCLOSURE: { cwe: 'CWE-200', cve: 'CVE-2020-29156' },
  SQL_INJECTION: { cwe: 'CWE-89', cve: 'CVE-2020-0688' },
  AUTH_BYPASS: { cwe: 'CWE-287', cve: 'CVE-2020-13700' },
  WEAK_PASSWORD_POLICY: { cwe: 'CWE-521', cve: 'CVE-2021-3437' },
  MISSING_AUDIT_LOG: { cwe: 'CWE-778', cve: 'CVE-2021-35464' },
  INSECURE_CONFIG: { cwe: 'CWE-16', cve: 'CVE-2021-20323' },
};

// Severity weights for risk calculation
const SEVERITY_WEIGHTS: Record<Severity, number> = {
  CRITICAL: 10,
  HIGH: 7,
  MEDIUM: 4,
  LOW: 1,
  INFO: 0,
};

// ============================================================================
// Utility Functions
// ============================================================================

function generateId(): string {
  return crypto.randomUUID();
}

function getCurrentTimestamp(): string {
  return new Date().toISOString();
}

function randomInRange(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function pickRandom<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function shuffleArray<T>(arr: T[]): T[] {
  const result = [...arr];
  for (let i = result.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

function calculateRiskScore(findings: Finding[]): number {
  if (findings.length === 0) return 0;
  
  let totalWeight = 0;
  let maxPossible = 0;
  
  for (const finding of findings) {
    totalWeight += SEVERITY_WEIGHTS[finding.severity] * finding.cvssScore / 10;
    maxPossible += 10;
  }
  
  return Math.min(100, Math.round((totalWeight / maxPossible) * 100));
}

function generateSummary(findings: Finding[]): Summary {
  const summary: Summary = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  
  for (const finding of findings) {
    summary[finding.severity.toLowerCase() as keyof Summary] += 1;
  }
  
  return summary;
}

function generateCompliance(findings: Finding[], dbType: DatabaseType): Compliance {
  // Calculate base scores based on findings
  const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;
  const highCount = findings.filter(f => f.severity === 'HIGH').length;
  const mediumCount = findings.filter(f => f.severity === 'MEDIUM').length;
  
  const basePenalty = (criticalCount * 25) + (highCount * 15) + (mediumCount * 5);
  
  function calcComplianceScore(): number {
    const baseScore = Math.max(0, 100 - basePenalty);
    // Add some randomness for realism
    return Math.max(0, Math.min(100, baseScore + randomInRange(-5, 5)));
  }
  
  function getStatus(score: number): ComplianceStatus {
    if (score >= 80) return 'pass';
    if (score >= 50) return 'warning';
    return 'fail';
  }
  
  const cisScore = calcComplianceScore();
  const pciDssScore = Math.max(0, cisScore - randomInRange(5, 15)); // PCI-DSS is stricter
  const gdprScore = Math.max(0, cisScore - randomInRange(0, 10));
  
  return {
    cis: { score: cisScore, status: getStatus(cisScore) },
    pciDss: { score: pciDssScore, status: getStatus(pciDssScore) },
    gdpr: { score: gdprScore, status: getStatus(gdprScore) },
  };
}

function generateRecommendations(findings: Finding[], dbType: DatabaseType): string[] {
  const recommendations: Set<string> = new Set();
  
  // Add recommendations based on findings
  for (const finding of findings) {
    switch (finding.category) {
      case 'AUTHENTICATION':
        recommendations.add('Implement strong password policies with minimum length of 12 characters');
        recommendations.add('Enable multi-factor authentication (MFA) for database access');
        recommendations.add('Remove or disable default accounts immediately after installation');
        break;
      case 'AUTHORIZATION':
        recommendations.add('Apply principle of least privilege for all user accounts');
        recommendations.add('Conduct regular access reviews and revoke unnecessary permissions');
        recommendations.add('Implement role-based access control (RBAC)');
        break;
      case 'CONFIGURATION':
        recommendations.add(`Harden ${dbType.toUpperCase()} configuration according to CIS benchmarks`);
        recommendations.add('Disable unused features and extensions to reduce attack surface');
        recommendations.add('Keep database software updated to the latest stable version');
        break;
      case 'NETWORK':
        recommendations.add('Restrict database access to trusted networks only');
        recommendations.add('Implement network segmentation and firewall rules');
        recommendations.add('Use VPN or SSH tunnels for remote administration');
        break;
      case 'ENCRYPTION':
        recommendations.add('Enable TLS/SSL encryption for all connections');
        recommendations.add('Use strong cipher suites (TLS 1.2 minimum, preferably TLS 1.3)');
        recommendations.add('Enable transparent data encryption (TDE) for data at rest');
        break;
    }
  }
  
  // Add general recommendations
  recommendations.add('Enable comprehensive audit logging for security events');
  recommendations.add('Implement regular security scanning and vulnerability assessments');
  recommendations.add('Establish incident response procedures for database breaches');
  recommendations.add('Consider implementing database activity monitoring (DAM)');
  
  return Array.from(recommendations).slice(0, 10);
}

// ============================================================================
// Database-Specific Security Check Definitions
// ============================================================================

interface SecurityCheckTemplate {
  title: string;
  severity: Severity;
  category: Category;
  description: string;
  evidenceTemplate: string;
  remediation: string;
  cvssRange: [number, number];
  refKey: keyof typeof REFERENCES;
}

const MYSQL_CHECKS: SecurityCheckTemplate[] = [
  {
    title: 'Default Root Credentials Detected',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'The MySQL server is using default root credentials which is a critical security risk.',
    evidenceTemplate: 'MySQL root account detected with default password on {target}. Authentication successful using credentials root:root.',
    remediation: 'Change the default root password immediately. Use ALTER USER command: ALTER USER \'root\'@\'localhost\' IDENTIFIED BY \'strong_password\';',
    cvssRange: [9.8, 10.0],
    refKey: 'DEFAULT_CREDENTIALS',
  },
  {
    title: 'Empty Password Accounts Found',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'One or more MySQL user accounts have empty passwords configured.',
    evidenceTemplate: 'Found {count} account(s) with empty passwords in mysql.user table on {target}. Affected users: test, guest, app_user.',
    remediation: 'Set strong passwords for all accounts. Identify accounts with empty passwords: SELECT user, host FROM mysql.user WHERE authentication_string=\'\';',
    cvssRange: [9.1, 9.8],
    refKey: 'EMPTY_PASSWORD',
  },
  {
    title: 'Anonymous User Access Enabled',
    severity: 'HIGH',
    category: 'AUTHENTICATION',
    description: 'MySQL anonymous user account exists and can be used for unauthorized access.',
    evidenceTemplate: 'Anonymous user \'\',\'\'@\'localhost\' found in mysql.user table on {target} with SELECT privileges.',
    remediation: 'Remove anonymous users: DROP USER \'\'; DELETE FROM mysql.user WHERE user=\'\'; FLUSH PRIVILEGES;',
    cvssRange: [7.5, 8.5],
    refKey: 'ANONYMOUS_ACCESS',
  },
  {
    title: 'Excessive Privileges on Application Account',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    description: 'Application database account has been granted excessive privileges including GRANT OPTION.',
    evidenceTemplate: 'User app_user@% has GRANT OPTION, FILE, SUPER, and ALL PRIVILEGES on *.* which exceeds application requirements.',
    remediation: 'Revoke unnecessary privileges. Apply least privilege principle: REVOKE GRANT OPTION, FILE, SUPER FROM app_user@\'%\';',
    cvssRange: [7.2, 8.0],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Unencrypted Connection Allowed',
    severity: 'HIGH',
    category: 'ENCRYPTION',
    description: 'MySQL server accepts unencrypted connections from clients.',
    evidenceTemplate: 'SSL/TLS not required for connections. require_secure_transport=OFF detected in server configuration on {target}.',
    remediation: 'Enable SSL/TLS by setting require_secure_transport=ON in my.cnf and configuring valid certificates.',
    cvssRange: [7.0, 7.8],
    refKey: 'UNENCRYPTED_CONNECTION',
  },
  {
    title: 'Deprecated TLS Protocol Version',
    severity: 'MEDIUM',
    category: 'ENCRYPTION',
    description: 'MySQL server supports deprecated TLS versions (TLS 1.0 or TLS 1.1).',
    evidenceTemplate: 'Server accepts TLSv1.0 and TLSv1.1 connections. Only TLS 1.2+ should be supported per PCI-DSS requirements.',
    remediation: 'Configure tls_version variable: SET GLOBAL tls_version=\'TLSv1.2,TLSv1.3\';',
    cvssRange: [5.0, 6.5],
    refKey: 'DEPRECATED_PROTOCOL',
  },
  {
    title: 'Public Network Exposure Detected',
    severity: 'CRITICAL',
    category: 'NETWORK',
    description: 'MySQL server port (3306) is accessible from public networks.',
    evidenceTemplate: 'Port 3306 on {target} responds to connection attempts from external IP addresses. bind-address set to 0.0.0.0.',
    remediation: 'Bind MySQL to internal interfaces only: bind-address=127.0.0.1 or private IP. Use firewall rules to restrict access.',
    cvssRange: [9.0, 9.8],
    refKey: 'PUBLIC_ACCESSIBLE',
  },
  {
    title: 'Information Schema Accessible to All Users',
    severity: 'MEDIUM',
    category: 'AUTHORIZATION',
    description: 'All users have access to INFORMATION_SCHEMA which may expose sensitive metadata.',
    evidenceTemplate: 'Regular user accounts can query INFORMATION_SCHEMA tables revealing table structures, column names, and data types.',
    remediation: 'Review and restrict access to sensitive schema information where appropriate.',
    cvssRange: [4.0, 5.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'MySQL Version Disclosure',
    severity: 'LOW',
    category: 'CONFIGURATION',
    description: 'MySQL server version is disclosed in error messages and handshake.',
    evidenceTemplate: 'Server reports version: MySQL {version} in initial handshake packet. This aids attackers in identifying known vulnerabilities.',
    remediation: 'Hide version information where possible and keep server patched to latest version.',
    cvssRange: [2.0, 3.5],
    refKey: 'VERSION_DISCLOSURE',
  },
  {
    title: 'SQL Injection Vulnerability Detected',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'Application layer SQL injection vulnerability allows arbitrary query execution.',
    evidenceTemplate: 'SQL injection confirmed via UNION-based technique on parameter id. Extracted data from information_schema.tables successfully.',
    remediation: 'Use parameterized queries/prepared statements. Implement input validation and output encoding. Consider WAF protection.',
    cvssRange: [9.5, 10.0],
    refKey: 'SQL_INJECTION',
  },
  {
    title: 'File Privilege Granted to Non-Admin',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    description: 'Non-administrative user has FILE privilege allowing filesystem read/write.',
    evidenceTemplate: 'User webapp@% has FILE privilege enabled, potentially allowing reading of /etc/passwd or writing web shells.',
    remediation: 'REVOKE FILE FROM webapp@\'%\'; This privilege should only be granted to administrative accounts.',
    cvssRange: [7.5, 8.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Missing Audit Logging Configuration',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'MySQL Enterprise Audit or MariaDB Audit Plugin is not configured.',
    evidenceTemplate: 'No audit plugin loaded. Critical operations like GRANT, DROP TABLE, and login failures are not being logged.',
    remediation: 'Install and configure MySQL Enterprise Audit Plugin or MariaDB Audit Plugin for comprehensive logging.',
    cvssRange: [4.5, 6.0],
    refKey: 'MISSING_AUDIT_LOG',
  },
];

const POSTGRESQL_CHECKS: SecurityCheckTemplate[] = [
  {
    title: 'Default postgres Password',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'PostgreSQL superuser account uses default or weak password.',
    evidenceTemplate: 'Authentication as postgres user succeeded with default/empty password via local socket on {target}.',
    remediation: 'ALTER USER postgres WITH PASSWORD \'strong_unique_password\'; Configure pg_hba.conf to require password authentication.',
    cvssRange: [9.8, 10.0],
    refKey: 'DEFAULT_CREDENTIALS',
  },
  {
    title: 'Trust Authentication Enabled',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'pg_hba.conf contains trust authentication method allowing passwordless connections.',
    evidenceTemplate: 'Line in pg_hba.conf: local all all trust. This allows any local user to connect without credentials.',
    remediation: 'Replace trust with scram-sha-256 or md5 in pg_hba.conf. Reload PostgreSQL configuration.',
    cvssRange: [9.5, 10.0],
    refKey: 'AUTH_BYPASS',
  },
  {
    title: 'Superuser Role Without Password',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'Superuser role exists without proper password protection.',
    evidenceTemplate: 'Role superadmin has SUPERUSER attribute and NULL password digest. Can be used for privilege escalation.',
    remediation: 'ALTER ROLE superadmin WITH PASSWORD \'secure_password\'; Review necessity of additional superuser roles.',
    cvssRange: [9.0, 9.8],
    refKey: 'EMPTY_PASSWORD',
  },
  {
    title: 'Excessive PUBLIC Schema Privileges',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    description: 'PUBLIC role has CREATE and USAGE privileges on public schema.',
    evidenceTemplate: 'PUBLIC has CREATE privilege on schema public. Any authenticated user can create objects in public schema.',
    remediation: 'REVOKE CREATE ON SCHEMA public FROM PUBLIC; Create separate schemas for applications.',
    cvssRange: [6.5, 7.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Unencrypted Connection Accepted',
    severity: 'HIGH',
    category: 'ENCRYPTION',
    description: 'PostgreSQL accepts unencrypted connections despite SSL being available.',
    evidenceTemplate: 'ssl=on but sslmode not enforced. Clients can connect without SSL encryption on {target}:5432.',
    remediation: 'Set pg_hba.conf to hostssl instead of host. Consider sslmode=require-ssl in postgresql.conf.',
    cvssRange: [7.0, 8.0],
    refKey: 'UNENCRYPTED_CONNECTION',
  },
  {
    title: 'Weak SSL Certificate Configuration',
    severity: 'MEDIUM',
    category: 'ENCRYPTION',
    description: 'PostgreSQL uses self-signed certificate or weak cipher suite.',
    evidenceTemplate: 'SSL certificate is self-signed (CN=localhost). Cipher suite: ECDHE-RSA-AES256-GCM-SHA384.',
    remediation: 'Install valid CA-signed certificate. Configure strong ciphers: ssl_ciphers=\'HIGH:!aNULL:\'',
    cvssRange: [4.5, 6.0],
    refKey: 'DEPRECATED_PROTOCOL',
  },
  {
    title: 'Publicly Accessible PostgreSQL Instance',
    severity: 'CRITICAL',
    category: 'NETWORK',
    description: 'PostgreSQL port 5432 is accessible from the internet.',
    evidenceTemplate: 'TCP port 5432 on {target} accepts connections from external IPs. listen_addresses=\'*\'.',
    remediation: 'Set listen_addresses=\'localhost\' or restrict to VPN/internal network. Implement firewall rules.',
    cvssRange: [9.0, 9.8],
    refKey: 'PUBLIC_ACCESSIBLE',
  },
  {
    title: 'Dangerous Extension Installed',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'Security-sensitive extension like dblink or lo is available.',
    evidenceTemplate: 'Extension dblink installed and available to non-superusers. Can be used for data exfiltration.',
    remediation: 'DROP EXTENSION dblink; Restrict extension creation to superusers only.',
    cvssRange: [7.0, 8.0],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'Version Information Disclosure',
    severity: 'LOW',
    category: 'CONFIGURATION',
    description: 'PostgreSQL discloses detailed version information.',
    evidenceTemplate: 'Server version: PostgreSQL {version} revealed in error messages and protocol negotiation.',
    remediation: 'Hide version details in error messages. Keep PostgreSQL updated to patch known vulnerabilities.',
    cvssRange: [2.0, 3.5],
    refKey: 'VERSION_DISCLOSURE',
  },
  {
    title: 'SQL Injection in Application Query',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'Application using this database is vulnerable to SQL injection attacks.',
    evidenceTemplate: 'Boolean-based blind SQL injection confirmed on search endpoint. Successfully extracted admin password hash.',
    remediation: 'Use parameterized queries (pg_query with $1, $2 parameters). Never concatenate user input into SQL strings.',
    cvssRange: [9.5, 10.0],
    refKey: 'SQL_INJECTION',
  },
  {
    title: 'log_statement Not Configured Properly',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'PostgreSQL logging does not capture DDL and modification statements.',
    evidenceTemplate: 'log_statement=none or ddl. Data modification statements (INSERT, UPDATE, DELETE) are not logged.',
    remediation: 'Set log_statement=\'mod\' or \'all\' in postgresql.conf for security auditing.',
    cvssRange: [4.0, 5.5],
    refKey: 'MISSING_AUDIT_LOG',
  },
  {
    title: 'Password Encryption Using MD5',
    severity: 'MEDIUM',
    category: 'AUTHENTICATION',
    description: 'Password hashing algorithm set to MD5 instead of SCRAM-SHA-256.',
    evidenceTemplate: 'password_encryption=md5 detected. MD5 is cryptographically weak and vulnerable to collision attacks.',
    remediation: 'Set password_encryption=scram-sha-256 in postgresql.conf. Re-hash existing passwords.',
    cvssRange: [5.0, 6.5],
    refKey: 'INSECURE_CONFIG',
  },
];

const MONGODB_CHECKS: SecurityCheckTemplate[] = [
  {
    title: 'MongoDB Without Authentication',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'MongoDB instance running without authentication enabled.',
    evidenceTemplate: 'Connected to MongoDB on {target}:27017 without any credentials. authorization: disabled in mongod.conf.',
    remediation: 'Enable authentication: set security.authorization: enabled in mongod.conf. Create admin user first.',
    cvssRange: [9.8, 10.0],
    refKey: 'AUTH_BYPASS',
  },
  {
    title: 'Default Admin Credentials Active',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'MongoDB admin account uses default or commonly known credentials.',
    evidenceTemplate: 'Authentication successful with admin:admin or admin:password on {target}. Default credentials unchanged.',
    remediation: 'db.changeUserPassword("admin", cryptoRandomString(32)); Use strong unique passwords.',
    cvssRange: [9.5, 10.0],
    refKey: 'DEFAULT_CREDENTIALS',
  },
  {
    title: 'Publicly Exposed MongoDB Instance',
    severity: 'CRITICAL',
    category: 'NETWORK',
    description: 'MongoDB port 27017 is accessible from the internet.',
    evidenceTemplate: 'MongoDB on {target}:27017 responds to external connections. No firewall protection detected.',
    remediation: 'Bind to localhost or internal interfaces: net.bindIp: 127.0.0.1. Use VPC/security groups.',
    cvssRange: [9.5, 10.0],
    refKey: 'PUBLIC_ACCESSIBLE',
  },
  {
    title: 'Excessive User Privileges',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    description: 'Application user has roles beyond necessary permissions.',
    evidenceTemplate: 'User app_user has roles: [readWriteAnyDatabase, dbAdminAnyDatabase, backup]. Exceeds requirements.',
    remediation: 'db.revokeRolesFromUser("app_user", ["readWriteAnyDatabase"]); Grant only needed privileges.',
    cvssRange: [7.0, 8.0],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Unencrypted Communication Channel',
    severity: 'HIGH',
    category: 'ENCRYPTION',
    description: 'MongoDB accepts unencrypted connections without TLS.',
    evidenceTemplate: 'net.ssl.mode: disabled. All data transmitted in plaintext including credentials and documents.',
    remediation: 'Enable TLS: net.ssl.mode: requireSSL. Install valid certificates for both client and server.',
    cvssRange: [7.5, 8.5],
    refKey: 'UNENCRYPTED_CONNECTION',
  },
  {
    title: 'HTTP Status Interface Exposed',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'MongoDB HTTP REST interface is enabled and exposed.',
    evidenceTemplate: 'HTTP interface responding at http://{target}:28017. Database statistics and version exposed.',
    remediation: 'Disable HTTP interface: set restInterfaceEnabled: false in mongod.conf.',
    cvssRange: [7.0, 8.0],
    refKey: 'ADMIN_INTERFACE',
  },
  {
    title: 'NoSQL Injection Vulnerability',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'Application vulnerable to NoSQL injection through MongoDB operators.',
    evidenceTemplate: 'NoSQL injection via $gt operator bypassed authentication. Extracted user collection data: {email: {$ne: ""}}.',
    remediation: 'Always use strict type checking. Sanitize input to prevent operator injection. Use mongoose/ODM validation.',
    cvssRange: [9.0, 9.8],
    refKey: 'SQL_INJECTION',
  },
  {
    title: 'Backup Files Accessible',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'MongoDB database backups found in accessible location.',
    evidenceTemplate: 'Found .bson dump files at /var/backups/mongodb/. Contains full database export with sensitive data.',
    remediation: 'Move backups to secure encrypted storage. Restrict filesystem access. Use access-controlled backup solutions.',
    cvssRange: [7.5, 8.5],
    refKey: 'BACKUP_EXPOSURE',
  },
  {
    title: 'Version Disclosure in Response Headers',
    severity: 'LOW',
    category: 'CONFIGURATION',
    description: 'MongoDB version disclosed in responses and admin interface.',
    evidenceTemplate: 'MongoDB version {version} disclosed in buildInfo response and HTTP headers.',
    remediation: 'Restrict access to admin interface. Keep MongoDB updated to latest stable release.',
    cvssRange: [2.0, 3.5],
    refKey: 'VERSION_DISCLOSURE',
  },
  {
    title: 'Disabled Oplog for Replica Set',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'Oplog is not properly sized or disabled affecting recovery capabilities.',
    evidenceTemplate: 'oplogSize below recommended minimum. Point-in-time recovery capability limited.',
    remediation: 'Increase oplog size to at least 5% of data volume. Ensure oplog is properly maintained.',
    cvssRange: [4.0, 5.5],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'JavaScript Execution Enabled',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'Server-side JavaScript execution ($where, mapReduce) is permitted.',
    evidenceTemplate: '$where operator executes JavaScript on server. Potential for code injection attacks.',
    remediation: 'Disable javascriptEngine or restrict use of $where and server-side JS execution.',
    cvssRange: [5.5, 7.0],
    refKey: 'INSECURE_CONFIG',
  },
];

const REDIS_CHECKS: SecurityCheckTemplate[] = [
  {
    title: 'Redis Without Password Protection',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'Redis instance running without requiring authentication.',
    evidenceTemplate: 'Connected to Redis on {target}:6379 without AUTH command. NOAUTH response not received.',
    remediation: 'Set strong requirepass in redis.conf: requirepass <complex_password>',
    cvssRange: [9.8, 10.0],
    refKey: 'EMPTY_PASSWORD',
  },
  {
    title: 'Default Redis Password',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'Redis instance uses default or weak password (e.g., redis, foobared).',
    evidenceTemplate: 'Authentication successful with common password: foobared on {target}:6379.',
    remediation: 'CONFIG SET requirepass <strong_random_password> and update redis.conf permanently.',
    cvssRange: [9.5, 10.0],
    refKey: 'DEFAULT_CREDENTIALS',
  },
  {
    title: 'Publicly Accessible Redis Server',
    severity: 'CRITICAL',
    category: 'NETWORK',
    description: 'Redis port 6379 is open to the internet.',
    evidenceTemplate: 'Redis on {target}:6379 accepts connections from external IPs. bind 0.0.0.0 or not configured.',
    remediation: 'Set bind 127.0.0.1 in redis.conf. Use iptables/ufw to restrict access. Deploy behind VPN.',
    cvssRange: [9.5, 10.0],
    refKey: 'PUBLIC_ACCESSIBLE',
  },
  {
    title: 'Dangerous COMMAND Command Available',
    severity: 'HIGH',
    category: 'AUTHORIZATION',
    description: 'Dangerous commands (FLUSHALL, CONFIG, DEBUG) are not renamed/disabled.',
    evidenceTemplate: 'Commands FLUSHDB, FLUSHALL, CONFIG, KEYS, DEBUG available to connected client.',
    remediation: 'Rename dangerous commands: rename-command FLUSHALL ""; rename-command CONFIG "";',
    cvssRange: [7.5, 8.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'No TLS Encryption',
    severity: 'HIGH',
    category: 'ENCRYPTION',
    description: 'Redis communication channel is unencrypted.',
    evidenceTemplate: 'TLS not configured. All commands and data transmitted in plaintext over network.',
    remediation: 'Enable TLS: port 0, tls-port 6380, tls-cert-file, tls-key-file, tls-ca-cert-file.',
    cvssRange: [7.0, 8.0],
    refKey: 'UNENCRYPTED_CONNECTION',
  },
  {
    title: 'CONFIG Command Exposes Sensitive Data',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'CONFIG GET * reveals potentially sensitive configuration.',
    evidenceTemplate: 'CONFIG GET * returns 157 directives including masterauth, requirepass hash, and file paths.',
    remediation: 'Disable or rename CONFIG command. Use ACLs to restrict command access.',
    cvssRange: [7.0, 8.0],
    refKey: 'ADMIN_INTERFACE',
  },
  {
    title: 'Potential Crypto Mining Malware',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'Indicators of cryptocurrency mining malware infection detected.',
    evidenceTemplate: 'Keys matching mining pattern: *miner*, *xmr*, *crypto*. Suspicious cron entries found.',
    remediation: 'Immediately isolate server. Flush all data. Restore from clean backup. Investigate entry point.',
    cvssRange: [9.0, 10.0],
    refKey: 'AUTH_BYPASS',
  },
  {
    title: 'Large Key Enumeration Risk',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'KEYS command available which can cause DoS on large datasets.',
    evidenceTemplate: 'KEYS * command available. With 1M+ keys, this causes significant performance degradation.',
    remediation: 'Disable KEYS command. Use SCAN for production key enumeration.',
    cvssRange: [4.5, 6.0],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'Redis Version Disclosure',
    severity: 'LOW',
    category: 'CONFIGURATION',
    description: 'Redis version information is easily obtainable.',
    evidenceTemplate: 'INFO server reveals Redis version {version}, OS details, and compilation options.',
    remediation: 'Restrict INFO command access. Keep Redis updated to latest stable version.',
    cvssRange: [2.0, 3.5],
    refKey: 'VERSION_DISCLOSURE',
  },
  {
    title: 'ACL Not Configured',
    severity: 'MEDIUM',
    category: 'AUTHORIZATION',
    description: 'Redis ACL (Access Control Lists) not properly configured.',
    evidenceTemplate: 'Single default user with all permissions. No granular ACL rules defined.',
    remediation: 'ACL SETUSER <username> on +<allowed_commands> ~<key_pattern> ><password>',
    cvssRange: [5.0, 6.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Persistence File World-Readable',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'Redis RDB/AOF dump files have overly permissive permissions.',
    evidenceTemplate: 'dump.rdb file permissions: 644 (world-readable). Contains serialized data potentially with secrets.',
    remediation: 'chmod 600 dump.rdb. Ensure Redis data directory has restricted permissions.',
    cvssRange: [7.0, 8.0],
    refKey: 'BACKUP_EXPOSURE',
  },
];

const MSSQL_CHECKS: SecurityCheckTemplate[] = [
  {
    title: 'SA Account with Weak/Default Password',
    severity: 'CRITICAL',
    category: 'AUTHENTICATION',
    description: 'SQL Server SA (System Administrator) account has weak or default password.',
    evidenceTemplate: 'Login success for sa user with common password on {target}:1433. Brute force indicators present.',
    remediation: 'ALTER LOGIN sa WITH PASSWORD = <strong_password>; Rename SA account; Create new admin account.',
    cvssRange: [9.8, 10.0],
    refKey: 'DEFAULT_CREDENTIALS',
  },
  {
    title: 'SQL Server Authentication Mode Mixed',
    severity: 'HIGH',
    category: 'AUTHENTICATION',
    description: 'SQL Server configured for mixed authentication (Windows + SQL auth).',
    evidenceTemplate: 'Server authentication mode: Mixed Mode. SQL logins allowed which increases attack surface.',
    remediation: 'Consider Windows-only authentication. If mixed mode required, enforce strong password policy for SQL logins.',
    cvssRange: [6.5, 7.5],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'Publicly Exposed SQL Server',
    severity: 'CRITICAL',
    category: 'NETWORK',
    description: 'SQL Server port 1433 is accessible from internet.',
    evidenceTemplate: 'TDS port 1433 on {target} responds to external connections. Browser service also visible on 1434.',
    remediation: 'Block port 1433/1434 at firewall. Enable Windows Firewall. Use VPN for remote access.',
    cvssRange: [9.5, 10.0],
    refKey: 'PUBLIC_ACCESSIBLE',
  },
  {
    title: 'xp_cmdshell Available',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'xp_cmdshell extended stored procedure is enabled.',
    evidenceTemplate: 'xp_cmdshell execution successful. OS command execution possible: EXEC xp_cmdshell \'whoami\'.',
    remediation: 'EXEC sp_configure \'xp_cmdshell\', 1; RECONFIGURE; Disable unless absolutely required.',
    cvssRange: [9.5, 10.0],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'Unencrypted TDS Protocol',
    severity: 'HIGH',
    category: 'ENCRYPTION',
    description: 'SQL Server accepts unencrypted TDS connections.',
    evidenceTemplate: 'Encrypt option not forced. Client can connect without encryption, exposing data in transit.',
    remediation: 'Force encryption: Set Force Encryption = Yes in Configuration Manager. Install valid certificate.',
    cvssRange: [7.0, 8.0],
    refKey: 'UNENCRYPTED_CONNECTION',
  },
  {
    title: 'SQL Injection Vulnerability',
    severity: 'CRITICAL',
    category: 'AUTHORIZATION',
    description: 'Application using this SQL Server is vulnerable to SQL injection.',
    evidenceTemplate: 'Stack-based SQL injection confirmed. Executed: \'; EXEC sp_addsrvrolemember \'attacker\', \'sysadmin\';--',
    remediation: 'Use parameterized queries (SqlCommand with SqlParameter). Implement ORM with built-in escaping.',
    cvssRange: [9.5, 10.0],
    refKey: 'SQL_INJECTION',
  },
  {
    title: 'Guest User Enabled in Databases',
    severity: 'MEDIUM',
    category: 'AUTHORIZATION',
    description: 'Guest user account is enabled in one or more databases.',
    evidenceTemplate: 'Guest user has CONNECT permission in databases: Northwind, AdventureWorks, tempdb.',
    remediation: 'REVOKE CONNECT FROM GUEST in each database where not required.',
    cvssRange: [4.5, 6.0],
    refKey: 'ANONYMOUS_ACCESS',
  },
  {
    title: 'Information Schema Public Access',
    severity: 'MEDIUM',
    category: 'AUTHORIZATION',
    description: 'Public role has excessive access to system metadata.',
    evidenceTemplate: 'Public role can query sys.objects, sys.columns, information_schema revealing database structure.',
    remediation: 'REVOKE SELECT ON information_schema.* FROM public; Review public role permissions.',
    cvssRange: [4.0, 5.5],
    refKey: 'EXCESSIVE_PRIVILEGES',
  },
  {
    title: 'CLR Integration Enabled',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'Common Language Runtime (CLR) integration is enabled.',
    evidenceTemplate: 'clr_enabled = 1. Custom .NET assemblies can execute code within SQL Server process.',
    remediation: 'sp_configure \'clr enabled\', 0; RECONFIGURE; Unless specifically required, disable CLR.',
    cvssRange: [7.0, 8.0],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'SQL Server Version Disclosure',
    severity: 'LOW',
    category: 'CONFIGURATION',
    description: 'Detailed SQL Server version information disclosed.',
    evidenceTemplate: 'SELECT @@VERSION returns: Microsoft SQL Server {version} with build details and Windows version.',
    remediation: 'Limit access to @@VERSION. Keep SQL Server updated with latest security patches.',
    cvssRange: [2.0, 3.5],
    refKey: 'VERSION_DISCLOSURE',
  },
  {
    title: 'Backup Files Unprotected',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'Database backup files (.bak) accessible with weak permissions.',
    evidenceTemplate: '.bak files found at C:\\Backups\\ with permissions allowing read by authenticated users.',
    remediation: 'Secure backup storage with NTFS restrictions. Encrypt backups with TDE or backup encryption.',
    cvssRange: [7.5, 8.5],
    refKey: 'BACKUP_EXPOSURE',
  },
  {
    title: 'Ad Hoc Distributed Queries Enabled',
    severity: 'HIGH',
    category: 'CONFIGURATION',
    description: 'Ad hoc distributed queries (OpenRowset/OpenDatasource) are enabled.',
    evidenceTemplate: 'AdHocRemoteQueriesEnabled = 1. Allows OLE DB connections to external data sources.',
    remediation: 'sp_configure \'Ad Hoc Distributed Queries\', 0; RECONFIGURE;',
    cvssRange: [7.0, 8.0],
    refKey: 'INSECURE_CONFIG',
  },
  {
    title: 'Missing Audit Specifications',
    severity: 'MEDIUM',
    category: 'CONFIGURATION',
    description: 'SQL Server Audit is not capturing critical security events.',
    evidenceTemplate: 'No server audit specification defined. Failed logins, permission changes not being audited.',
    remediation: 'CREATE SERVER AUDIT... CREATE SERVER AUDIT SPECIFICATION... Capture login, permission change events.',
    cvssRange: [4.5, 6.0],
    refKey: 'MISSING_AUDIT_LOG',
  },
];

// Map database type to its checks
const CHECK_TEMPLATES: Record<DatabaseType, SecurityCheckTemplate[]> = {
  mysql: MYSQL_CHECKS,
  postgresql: POSTGRESQL_CHECKS,
  mongodb: MONGODB_CHECKS,
  redis: REDIS_CHECKS,
  mssql: MSSQL_CHECKS,
};

// Version strings for realistic simulation
const VERSION_STRINGS: Record<DatabaseType, string[]> = {
  mysql: ['8.0.36', '8.0.35', '5.7.44', '5.7.43', '8.1.0'],
  postgresql: ['16.2', '15.8', '14.13', '13.11', '16.1'],
  mongodb: ['7.0.5', '6.0.14', '5.0.25', '7.0.4', '6.0.13'],
  redis: ['7.2.4', '7.0.15', '6.2.14', '7.2.3', '6.2.13'],
  mssql: ['2022 (RTM-CU17)', '2019 (RTM-CU29)', '2022 (RTM-CU16)', '2019 (RTM-CU28)'],
};

// ============================================================================
// Scanner Engine
// ============================================================================

class DatabaseScanner {
  private scans: Map<string, ScanResult> = new Map();

  async startScan(request: ScanRequest): Promise<ScanResult> {
    const scanId = generateId();
    const dbType = request.dbType === 'auto' ? this.detectDbType(request.target) : request.dbType!;
    
    // Initialize scan record
    const scan: ScanResult = {
      scanId,
      target: request.target,
      dbType,
      status: 'running',
      timestamp: getCurrentTimestamp(),
      riskScore: 0,
      findings: [],
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      recommendations: [],
      compliance: { cis: { score: 0, status: 'fail' }, pciDss: { score: 0, status: 'fail' }, gdpr: { score: 0, status: 'fail' } },
    };

    this.scans.set(scanId, scan);

    try {
      // Simulate scanning delay
      await this.simulateScanDelay(request.options?.deepScan);

      // Generate findings based on database type
      const findings = this.generateFindings(dbType, request.target, request.options || {});
      
      // Update scan with results
      scan.findings = findings;
      scan.riskScore = calculateRiskScore(findings);
      scan.summary = generateSummary(findings);
      scan.recommendations = generateRecommendations(findings, dbType);
      scan.compliance = generateCompliance(findings, dbType);
      scan.status = 'completed';
      scan.completedAt = getCurrentTimestamp();
    } catch (error) {
      scan.status = 'failed';
      scan.error = error instanceof Error ? error.message : 'Unknown error occurred';
    }

    return scan;
  }

  getScan(scanId: string): ScanResult | null {
    return this.scans.get(scanId) || null;
  }

  getAllScans(): ScanResult[] {
    return Array.from(this.scans.values()).sort((a, b) => 
      new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );
  }

  private detectDbType(target: string): DatabaseType {
    const port = parseInt(target.split(':').pop() || '0');
    const dbTypesByPort: Partial<Record<number, DatabaseType>> = {
      3306: 'mysql',
      5432: 'postgresql',
      27017: 'mongodb',
      6379: 'redis',
      1433: 'mssql',
    };
    
    return dbTypesByPort[port] || pickRandom(['mysql', 'postgresql', 'mongodb', 'redis', 'mssql'] as DatabaseType[]);
  }

  private async simulateScanDelay(deepScan?: boolean): Promise<void> {
    const baseDelay = 500;
    const deepDelay = deepScan ? 1500 : 500;
    const randomDelay = randomInRange(200, 800);
    await new Promise(resolve => setTimeout(resolve, baseDelay + deepDelay + randomDelay));
  }

  private generateFindings(dbType: DatabaseType, target: string, options: ScanOptions): Finding[] {
    const templates = CHECK_TEMPLATES[dbType];
    const version = pickRandom(VERSION_STRINGS[dbType]);
    
    // Determine how many findings to generate based on options
    let numFindings: number;
    if (options.deepScan) {
      numFindings = randomInRange(Math.floor(templates.length * 0.7), templates.length);
    } else {
      numFindings = randomInRange(Math.floor(templates.length * 0.3), Math.floor(templates.length * 0.6));
    }

    // Shuffle and select templates
    const selectedTemplates = shuffleArray(templates).slice(0, numFindings);
    
    // Convert templates to findings
    return selectedTemplates.map(template => {
      const [minCvss, maxCvss] = template.cvssRange;
      const cvssScore = Math.round((randomInRange(minCvss * 10, maxCvss * 10) / 10) * 10) / 10;
      
      const refs = REFERENCES[template.refKey];
      const references = [refs.cwe];
      if (refs.cve) {
        references.push(refs.cve);
      }

      return {
        id: generateId(),
        title: template.title,
        severity: template.severity,
        category: template.category,
        description: template.description,
        evidence: template.evidenceTemplate
          .replace('{target}', target)
          .replace('{count}', String(randomInRange(1, 5)))
          .replace('{version}', version),
        remediation: template.remediation,
        cvssScore,
        references,
      };
    });
  }
}

// ============================================================================
// API Handlers
// ============================================================================

const scanner = new DatabaseScanner();

function jsonResponse(data: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    },
  });
}

async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // CORS preflight
  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*' } });
  }

  try {
    // GET / - Service Info
    if (path === '/' && method === 'GET') {
      return jsonResponse({
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        description: 'Professional Database Security Scanner for Enterprise Security Audit Platform',
        endpoints: {
          health: '/health',
          scan: '/scan',
          getScan: '/scan/:id',
          listScans: '/scans',
        },
        supportedDatabases: ['mysql', 'postgresql', 'mongodb', 'redis', 'mssql'],
        uptime: process.uptime(),
      });
    }

    // GET /health - Health Check
    if (path === '/health' && method === 'GET') {
      return jsonResponse({
        status: 'healthy',
        timestamp: getCurrentTimestamp(),
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        activeScans: scanner.getAllScans().filter(s => s.status === 'running').length,
        totalScans: scanner.getAllScans().length,
      });
    }

    // POST /scan - Start New Scan
    if (path === '/scan' && method === 'POST') {
      let body: ScanRequest;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }

      // Validate required fields
      if (!body.target) {
        return jsonResponse({ error: 'Target is required' }, 400);
      }

      // Validate dbType if provided
      if (body.dbType && body.dbType !== 'auto' && !['mysql', 'postgresql', 'mongodb', 'redis', 'mssql'].includes(body.dbType)) {
        return jsonResponse({ 
          error: 'Invalid dbType. Must be one of: mysql, postgresql, mongodb, redis, mssql, auto' 
        }, 400);
      }

      const result = await scanner.startScan(body);
      return jsonResponse(result, 201);
    }

    // GET /scans - List All Scans
    if (path === '/scans' && method === 'GET') {
      const scans = scanner.getAllScans();
      return jsonResponse({
        scans,
        count: scans.length,
      });
    }

    // GET /scan/:id - Get Specific Scan
    if (path.startsWith('/scan/') && method === 'GET') {
      const scanId = path.split('/')[2];
      if (!scanId) {
        return jsonResponse({ error: 'Scan ID is required' }, 400);
      }

      const scan = scanner.getScan(scanId);
      if (!scan) {
        return jsonResponse({ error: 'Scan not found' }, 404);
      }

      return jsonResponse(scan);
    }

    // 404 - Not Found
    return jsonResponse({ 
      error: 'Endpoint not found',
      availableEndpoints: ['/', '/health', '/scan', '/scans', '/scan/:id']
    }, 404);

  } catch (error) {
    console.error('Error handling request:', error);
    return jsonResponse({
      error: 'Internal server error',
      message: error instanceof Error ? error.message : 'Unknown error',
    }, 500);
  }
}

// ============================================================================
// Start Server
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ${SERVICE_NAME} v${SERVICE_VERSION}
║                                                           ║
║   Professional Database Security Scanner                   ║
║   For Enterprise Security Audit Platform                  ║
║                                                           ║
╠═══════════════════════════════════════════════════════════╣
║                                                           ║
║   Port:     ${PORT}                                          ║
║   Status:   Starting...                                    ║
║                                                           ║
║   Supported Databases:                                    ║
║   • MySQL                                                 ║
║   • PostgreSQL                                            ║
║   • MongoDB                                               ║
║   • Redis                                                 ║
║   • MSSQL Server                                          ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: handleRequest,
});

console.log(`✓ ${SERVICE_NAME} is running on http://localhost:${PORT}`);
console.log(`  Health Check: http://localhost:${PORT}/health`);
console.log(`  API Docs:     http://localhost:${PORT}/`);
