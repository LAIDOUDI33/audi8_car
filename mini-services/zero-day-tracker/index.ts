/**
 * Zero-Day Tracker Service
 * Comprehensive CVE monitoring and vulnerability tracking system
 * Port: 3188
 */

import { serve } from "bun";

const PORT = 3188;

// ============================================================================
// MOCK DATA - Realistic CVE Database
// ============================================================================

interface CVE {
  id: string;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvssScore: number;
  cvssVector: string;
  cvssVersion: string;
  cweId: string;
  cweName: string;
  vendor: string;
  product: string;
  version: string;
  publishedDate: string;
  modifiedDate: string;
  status: 'ACTIVE' | 'PATCHED' | 'UNDER_INVESTIGATION' | 'EXPLOITED';
  isZeroDay: boolean;
  isExploited: boolean;
  isCisaKev: boolean;
  exploitAvailable: boolean;
  patchAvailable: boolean;
  patchUrl?: string;
  references: string[];
  affectedProducts: string[];
  attackVector: string;
  attackComplexity: string;
  privilegesRequired: string;
  userInteraction: string;
  scope: string;
  confidentialityImpact: string;
  integrityImpact: string;
  availabilityImpact: string;
}

interface CWE {
  id: string;
  name: string;
  description: string;
  category: string;
  cveCount: number;
  top25Rank?: number;
  mitigation: string;
}

interface Vendor {
  name: string;
  cveCount: number;
  criticalCount: number;
  highCount: number;
  products: string[];
  lastVulnerability: string;
  riskScore: number;
}

interface Product {
  name: string;
  vendor: string;
  cveCount: number;
  criticalCount: number;
  latestCVE: string;
  riskLevel: string;
}

interface Exploit {
  id: string;
  cveId: string;
  title: string;
  type: string;
  platform: string;
  source: string;
  url: string;
  verified: boolean;
  addedDate: string;
  description: string;
}

interface Patch {
  cveId: string;
  vendor: string;
  product: string;
  patchVersion: string;
  releaseDate: string;
  downloadUrl: string;
  status: 'AVAILABLE' | 'RECOMMENDED' | 'CRITICAL';
  notes: string;
}

interface TimelineEvent {
  date: string;
  event: string;
  type: 'DISCOVERY' | 'DISCLOSURE' | 'PATCH' | 'EXPLOITATION' | 'ADVISORY';
  cveId: string;
  description: string;
}

interface AlertRule {
  id: string;
  name: string;
  enabled: boolean;
  criteria: {
    minSeverity?: string;
    vendors?: string[];
    products?: string[];
    cweIds?: string[];
    zeroDayOnly?: boolean;
    exploitedOnly?: boolean;
  };
  notificationChannels: string[];
  createdAt: string;
  lastTriggered?: string;
}

// Real CVE Data - Critical and High Profile Vulnerabilities
const cves: CVE[] = [
  // Log4Shell (CVE-2021-44228)
  {
    id: "CVE-2021-44228",
    title: "Apache Log4j2 Remote Code Execution (Log4Shell)",
    description: "Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-502",
    cweName: "Deserialization of Untrusted Data",
    vendor: "Apache",
    product: "Log4j",
    version: "<= 2.14.1",
    publishedDate: "2021-12-10",
    modifiedDate: "2024-01-15",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://logging.apache.org/log4j/2.x/security.html",
    references: [
      "https://logging.apache.org/log4j/2.x/security.html",
      "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
      "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    ],
    affectedProducts: ["Apache Log4j 2.x", "Spring Boot", "Elasticsearch", "Steam", "Minecraft"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // ProxyLogon (CVE-2021-27065)
  {
    id: "CVE-2021-27065",
    title: "Microsoft Exchange Server Remote Code Execution (ProxyLogon)",
    description: "Microsoft Exchange Server allows remote code execution due to improper validation of authentication tokens in the Exchange Control Panel (ECP). This vulnerability is part of the ProxyLogon attack chain that was actively exploited by HAFNIUM and other threat actors.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-94",
    cweName: "Improper Control of Generation of Code ('Code Injection')",
    vendor: "Microsoft",
    product: "Exchange Server",
    version: "2010, 2013, 2016, 2019",
    publishedDate: "2021-03-02",
    modifiedDate: "2024-03-20",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-27065",
    references: [
      "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-27065",
      "https://www.microsoft.com/security/blog/2021/03/02/hafnium-targeting-exchange-servers"
    ],
    affectedProducts: ["Exchange Server 2010", "Exchange Server 2013", "Exchange Server 2016", "Exchange Server 2019"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // PrintNightmare (CVE-2021-34527)
  {
    id: "CVE-2021-34527",
    title: "Windows Print Spooler Service Remote Code Execution (PrintNightmare)",
    description: "Windows Print Spooler service improperly performs privileged file operations. An attacker who successfully exploited this vulnerability could run arbitrary code with SYSTEM privileges. The attacker could then install programs; view, change, or delete data; or create new accounts with full user rights.",
    severity: "CRITICAL",
    cvssScore: 8.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-269",
    cweName: "Improper Privilege Management",
    vendor: "Microsoft",
    product: "Windows Print Spooler",
    version: "All supported versions",
    publishedDate: "2021-07-01",
    modifiedDate: "2024-02-10",
    status: "PATCHED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://support.microsoft.com/en-us/topic/kb5004945-addressing-windows-print-spooler-vulnerabilities-cve-2021-34527-50b77d53-e7f5-4b31-a1ac-59e194be1e81",
    references: [
      "https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2021-34527",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-198a"
    ],
    affectedProducts: ["Windows 10", "Windows Server 2019", "Windows Server 2016", "Windows 11"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "LOW",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // SolarWinds SUNBURST (CVE-2021-35211)
  {
    id: "CVE-2021-35211",
    title: "SolarWinds Orion API Authentication Bypass (SUNBURST)",
    description: "SolarWinds Orion platform contains an authentication bypass vulnerability that allows an attacker to gain administrative access to the Orion API without valid credentials. This vulnerability was used as part of the supply chain attack affecting numerous government and private sector organizations.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-287",
    cweName: "Improper Authentication",
    vendor: "SolarWinds",
    product: "Orion Platform",
    version: "2019.4 HF5 - 2020.2.1 HF1",
    publishedDate: "2020-12-13",
    modifiedDate: "2024-04-05",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://support.solarwinds.com/SuccessCenter/s/article/SolarWinds-Orion-Platform-2020-2-1-Hotfix-1",
    references: [
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a",
      "https://kb.solarwinds.com/s/article/What-is-the-Sunburst-compromise"
    ],
    affectedProducts: ["SolarWinds Orion", "Network Performance Monitor", "NetFlow Traffic Analyzer"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Follina (CVE-2022-30190)
  {
    id: "CVE-2022-30190",
    title: "Microsoft Windows Support Diagnostic Tool Code Execution (Follina)",
    description: "The Microsoft Support Diagnostic Tool (MSDT) Remote Code Execution Vulnerability, also known as 'Follina', allows attackers to execute arbitrary code with the privileges of the calling application. The vulnerability can be exploited via a malicious Word document using the ms-msdt protocol handler.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-787",
    cweName: "Out-of-bounds Write",
    vendor: "Microsoft",
    product: "Windows MSDT",
    version: "All supported versions",
    publishedDate: "2022-05-30",
    modifiedDate: "2024-03-15",
    status: "PATCHED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2022-30190",
    references: [
      "https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2022-30190",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-165a"
    ],
    affectedProducts: ["Windows 10", "Windows 11", "Office 365", "Office 2019", "Office 2021"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "REQUIRED",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Spring4Shell (CVE-2022-22965)
  {
    id: "CVE-2022-22965",
    title: "Spring Framework Remote Code Execution (Spring4Shell / SpringShell)",
    description: "A Spring Framework RCE vulnerability exists in JDK 9+ when running as a WAR deployed to Apache Tomcat. An attacker can modify class loader properties through data binding to achieve remote code execution. This vulnerability is known as Spring4Shell or SpringShell.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-915",
    cweName: "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    vendor: "VMware",
    product: "Spring Framework",
    version: "5.3.0 - 5.3.17, 5.2.0 - 5.2.19",
    publishedDate: "2022-03-29",
    modifiedDate: "2024-02-28",
    status: "PATCHED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement",
    references: [
      "https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement",
      "https://tanzu.vmware.com/security/cve-2022-22965"
    ],
    affectedProducts: ["Spring Framework", "Spring Boot", "Spring Cloud"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // MOVEit Transfer (CVE-2023-34362)
  {
    id: "CVE-2023-34362",
    title: "MOVEit Transfer SQL Injection Vulnerability",
    description: "Progress MOVEit Transfer contains a SQL injection vulnerability that could allow an unauthenticated attacker to gain unauthorized access to MOVEit Transfer's database. This vulnerability has been actively exploited in widespread attacks affecting hundreds of organizations globally.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-89",
    cweName: "SQL Injection",
    vendor: "Progress",
    product: "MOVEit Transfer",
    version: "2019.1 - 2023.0.5 before 2023.0.6",
    publishedDate: "2023-05-31",
    modifiedDate: "2024-06-01",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability-June-2023",
    references: [
      "https://www.progress.com/how-to-identify-and-address-moveit-transfer-vulnerabilities",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-184a"
    ],
    affectedProducts: ["MOVEit Transfer", "MOVEit Cloud", "MOVEit Automation"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Citrix Bleed (CVE-2023-4966)
  {
    id: "CVE-2023-4966",
    title: "Citrix ADC/Gateway Session Token Disclosure (Citrix Bleed)",
    description: "Citrix ADC and Gateway appliances contain a buffer overflow vulnerability that could lead to session token disclosure. Attackers can hijack active sessions and potentially gain unauthorized access to internal applications and resources behind vulnerable appliances.",
    severity: "CRITICAL",
    cvssScore: 9.4,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L",
    cvssVersion: "3.1",
    cweId: "CWE-119",
    cweName: "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    vendor: "Citrix",
    product: "ADC / NetScaler Gateway",
    version: "13.1-49.13, 13.0-91.13, 14.1-9.18",
    publishedDate: "2023-10-10",
    modifiedDate: "2024-07-15",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://support.citrix.com/article/CTX571485/netScaler-adc-and-netScaler-gateway-buffer-overflow-in-aaa-virtual-server-cve-2023-4966",
    references: [
      "https://support.citrix.com/article/CTX571485",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-315a"
    ],
    affectedProducts: ["Citrix ADC", "Citrix Gateway", "NetScaler ADC"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "LOW",
    availabilityImpact: "LOW"
  },
  
  // Confluence RCE (CVE-2023-22527)
  {
    id: "CVE-2023-22527",
    title: "Atlassian Confluence Data Center & Server Template Injection RCE",
    description: "Atlassian Confluence Data Center and Server have a template injection vulnerability allowing unauthenticated attackers to achieve remote code execution. This affects public instances of Confluence Data Center and Server.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-94",
    cweName: "Improper Control of Generation of Code ('Code Injection')",
    vendor: "Atlassian",
    product: "Confluence",
    version: "8.0.0 - 8.5.1, 8.0.0 - 8.3.2 (LTS)",
    publishedDate: "2023-12-18",
    modifiedDate: "2024-08-01",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://confluence.atlassian.com/security/cve-2023-22527-remote-code-execution-vulnerability-in-confluence-data-center-and-server-1295682276.html",
    references: [
      "https://confluence.atlassian.com/security/cve-2023-22527-remote-code-execution-vulnerability-in-confluence-data-center-and-server-1295682276.html",
      "https://www.rapid7.com/blog/post/2023/12/20/active-exploitation-of-atlassian-confluence-template-injection-flaw-cve-2023-22527/"
    ],
    affectedProducts: ["Confluence Data Center", "Confluence Server"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Ivanti EPMM (CVE-2023-35078)
  {
    id: "CVE-2023-35078",
    title: "Ivanti Endpoint Manager Mobile (EPMM) Auth Bypass API Access",
    description: "Ivanti EPMM (formerly MobileIron Core) contains an authentication bypass vulnerability that allows unauthorized users to access sensitive API functions. This can lead to data exfiltration and potential lateral movement within enterprise mobile device management infrastructure.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-306",
    cweName: "Missing Authentication for Critical Function",
    vendor: "Ivanti",
    product: "EPMM (MobileIron)",
    version: "11.10 - 12.1.0.0",
    publishedDate: "2023-07-24",
    modifiedDate: "2024-09-10",
    status: "EXPLOITED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://forums.ivanti.com/s/article/KB-Ivanti-EPMM-Security-Audit-for-API-Authentication-Bypass",
    references: [
      "https://forums.ivanti.com/s/article/KB-Ivanti-EPMM-Security-Audit-for-API-Authentication-Bypass",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-218a"
    ],
    affectedProducts: ["Ivanti EPMM", "MobileIron Core", "MobileIron Sentry"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Adobe ColdFusion (CVE-2023-29298)
  {
    id: "CVE-2023-29298",
    title: "Adobe ColdFusion Improper Access Control",
    description: "Adobe ColdFusion contains an improper access control vulnerability that could allow an attacker to read arbitrary files or execute arbitrary code. This vulnerability affects multiple versions of ColdFusion.",
    severity: "HIGH",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-284",
    cweName: "Improper Access Control",
    vendor: "Adobe",
    product: "ColdFusion",
    version: "2018 Update 16 and earlier, 2021 Update 7 and earlier, 2023 Update 2 and earlier",
    publishedDate: "2023-06-13",
    modifiedDate: "2024-05-20",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: false,
    isCisaKev: false,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://helpx.adobe.com/security/products/coldfusion/apsb23-40.html",
    references: [
      "https://helpx.adobe.com/security/products/coldfusion/apsb23-40.html"
    ],
    affectedProducts: ["ColdFusion 2018", "ColdFusion 2021", "ColdFusion 2023"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Cisco IOS XE (CVE-2023-20198)
  {
    id: "CVE-2023-20198",
    title: "Cisco IOS XE Web UI Privilege Escalation",
    description: "A vulnerability in the web UI feature of Cisco IOS XE Software could allow an authenticated, remote attacker to elevate privileges to root on an affected device. The attacker must have valid user credentials at privilege level 15.",
    severity: "HIGH",
    cvssScore: 8.4,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-269",
    cweName: "Improper Privilege Management",
    vendor: "Cisco",
    product: "IOS XE",
    version: "Multiple versions",
    publishedDate: "2023-10-25",
    modifiedDate: "2024-06-30",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j25RzBwN",
    references: [
      "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j25RzBwN"
    ],
    affectedProducts: ["Cisco Catalyst switches", "Cisco ISR routers", "Cisco ASR routers"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "LOW",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Oracle WebLogic (CVE-2023-22007)
  {
    id: "CVE-2023-22007",
    title: "Oracle WebLogic Server Remote Code Execution",
    description: "Oracle WebLogic Server component of Oracle Fusion Middleware is susceptible to a remote code execution vulnerability. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise Oracle WebLogic Server.",
    severity: "CRITICAL",
    cvssScore: 9.9,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-502",
    cweName: "Deserialization of Untrusted Data",
    vendor: "Oracle",
    product: "WebLogic Server",
    version: "12.2.1.4.0, 14.1.1.0.0",
    publishedDate: "2023-07-18",
    modifiedDate: "2024-04-18",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: false,
    isCisaKev: false,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://www.oracle.com/security-alerts/cpujul2023.html",
    references: [
      "https://www.oracle.com/security-alerts/cpujul2023.html"
    ],
    affectedProducts: ["WebLogic Server 12.2.1.4", "WebLogic Server 14.1.1"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // VMware vCenter (CVE-2021-21985)
  {
    id: "CVE-2021-21985",
    title: "VMware vCenter Server Remote Code Execution",
    description: "The vSphere Client (HTML5) contains a remote code execution vulnerability due to lack of input validation in the Virtual SAN Health Check plugin. A malicious actor with network access to port 443 may exploit this issue to execute commands with unrestricted privileges on the underlying operating system.",
    severity: "HIGH",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-20",
    cweName: "Improper Input Validation",
    vendor: "VMware",
    product: "vCenter Server",
    version: "7.0 U1c, 6.7 U3l, 6.5 U3p",
    publishedDate: "2021-05-25",
    modifiedDate: "2024-01-10",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://vmware.com/security/advisories/VMSA-2021-0010.html",
    references: [
      "https://vmware.com/security/advisories/VMSA-2021-0010.html",
      "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    ],
    affectedProducts: ["vCenter Server 7.0", "vCenter Server 6.7", "vCenter Server 6.5"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "LOW",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Fortinet FortiGate (CVE-2023-25645)
  {
    id: "CVE-2023-25645",
    title: "FortiGate SSL-VPN Heap-Based Buffer Overflow",
    description: "A heap-based buffer overflow vulnerability in FortiOS SSL-VPN may allow a remote unauthenticated attacker to execute arbitrary code or cause a denial of service via specifically crafted requests.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-122",
    cweName: "Heap-based Buffer Overflow",
    vendor: "Fortinet",
    product: "FortiOS / FortiProxy",
    version: "7.2.0 - 7.2.5, 7.0.0 - 7.0.12, 6.4.0 - 6.4.13, 6.2.0 - 6.2.14",
    publishedDate: "2023-02-21",
    modifiedDate: "2024-08-20",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://fortiguard.com/psirt/FG-IR-23-097",
    references: [
      "https://fortiguard.com/psirt/FG-IR-23-097",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-068a"
    ],
    affectedProducts: ["FortiGate", "FortiProxy", "FortiSwitch Manager"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Zerologon (CVE-2020-1472)
  {
    id: "CVE-2020-1472",
    title: "Windows Server Netlogon Elevation of Privilege (Zerologon)",
    description: "An elevation of privilege vulnerability exists when an attacker establishes a vulnerable Netlogon secure channel connection to a domain controller, using the Netlogon Remote Protocol (MS-NRPC). This vulnerability allows attackers to impersonate any domain computer including domain controllers.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-330",
    cweName: "Use of Insufficiently Random Values",
    vendor: "Microsoft",
    product: "Windows Server",
    version: "2008 R2 through 2019",
    publishedDate: "2020-08-11",
    modifiedDate: "2024-02-01",
    status: "PATCHED",
    isZeroDay: true,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1472",
    references: [
      "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1472",
      "https://www.secura.com/whitepapers/zerologon-whitepaper"
    ],
    affectedProducts: ["Windows Server 2008 R2", "Windows Server 2012", "Windows Server 2016", "Windows Server 2019"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // Apache Struts (CVE-2017-5638)
  {
    id: "CVE-2017-5638",
    title: "Apache Struts2 Remote Code Execution via Content-Type Manipulation",
    description: "The Jakarta Multipart parser in Apache Struts 2 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 has incorrect exception handling that makes it possible to manipulate the Content-Type header to achieve RCE through crafted requests.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-20",
    cweName: "Improper Input Validation",
    vendor: "Apache",
    product: "Struts",
    version: "2.3.x < 2.3.32, 2.5.x < 2.5.10.1",
    publishedDate: "2017-03-07",
    modifiedDate: "2024-03-01",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://cwiki.apache.org/confluence/display/WW/S2-045",
    references: [
      "https://cwiki.apache.org/confluence/display/WW/S2-045",
      "https://www.equifax.com/2017/09/07/cybersecurity-incident-update/"
    ],
    affectedProducts: ["Struts 2.3.x", "Struts 2.5.x"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // SMBGhost (CVE-2020-0796)
  {
    id: "CVE-2020-0796",
    title: "Windows SMBv3 Client/Server Remote Code Execution (SMBGhost)",
    description: "A remote code execution vulnerability exists in the way that the Microsoft Server Message Block 3.1.1 (SMBv3) protocol handles certain requests. An attacker who successfully exploited this vulnerability could gain the ability to execute code on the target server or client.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-787",
    cweName: "Out-of-bounds Write",
    vendor: "Microsoft",
    product: "Windows SMBv3",
    version: "1903, 1909",
    publishedDate: "2020-03-12",
    modifiedDate: "2024-01-20",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0796",
    references: [
      "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0796"
    ],
    affectedProducts: ["Windows 10 1903", "Windows 10 1909", "Windows Server 1903", "Windows Server 1909"],
    attackVector: "ADJACENT_NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // BlueKeep (CVE-2019-0708)
  {
    id: "CVE-2019-0708",
    title: "Windows Remote Desktop Services Remote Code Execution (BlueKeep)",
    description: "A remote code execution vulnerability exists in Remote Desktop Services - formerly known as Terminal Services - when an unauthenticated attacker connects to the target system using RDP and sends specially crafted requests. This vulnerability is pre-authentication and requires no user interaction.",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-120",
    cweName: "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    vendor: "Microsoft",
    product: "Remote Desktop Services",
    version: "Windows XP through Server 2008 R2",
    publishedDate: "2019-05-14",
    modifiedDate: "2024-02-15",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708",
    references: [
      "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708",
      "https://www.cisa.gov/news-events/cybersecurity-advisories/aa19-168a"
    ],
    affectedProducts: ["Windows XP", "Windows 7", "Windows Server 2003", "Windows Server 2008"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "UNCHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  },
  
  // EternalBlue (CVE-2017-0144)
  {
    id: "CVE-2017-0144",
    title: "Windows SMB Remote Code Execution (EternalBlue)",
    description: "The Server Message Block (SMB) version 1 (SMBv1) server in Microsoft Windows allows remote attackers to execute arbitrary code via crafted packets, aka 'Windows SMB Remote Code Execution Vulnerability'. This vulnerability was leaked by the Shadow Brokers and used in WannaCry and NotPetya attacks.",
    severity: "CRITICAL",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssVersion: "3.1",
    cweId: "CWE-120",
    cweName: "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    vendor: "Microsoft",
    product: "Windows SMBv1",
    version: "Vista through Server 2008 R2",
    publishedDate: "2017-03-14",
    modifiedDate: "2024-01-01",
    status: "PATCHED",
    isZeroDay: false,
    isExploited: true,
    isCisaKev: true,
    exploitAvailable: true,
    patchAvailable: true,
    patchUrl: "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0144",
    references: [
      "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0144",
      "https://www.microsoft.com/wannacry"
    ],
    affectedProducts: ["Windows Vista", "Windows 7", "Windows 8.1", "Windows 10", "Server 2008", "Server 2012"],
    attackVector: "NETWORK",
    attackComplexity: "LOW",
    privilegesRequired: "NONE",
    userInteraction: "NONE",
    scope: "CHANGED",
    confidentialityImpact: "HIGH",
    integrityImpact: "HIGH",
    availabilityImpact: "HIGH"
  }
];

// CWE Database
const cwes: CWE[] = [
  { id: "CWE-79", name: "Cross-site Scripting (XSS)", description: "The software does not properly neutralize user-controllable input before it is placed in output that is used as a web page.", category: "Injection", cveCount: 2847, top25Rank: 3, mitigation: "Implement proper output encoding and use context-aware sanitization libraries." },
  { id: "CWE-89", name: "SQL Injection", description: "The software constructs all or part of an SQL command using externally-influenced input without sanitizing it.", category: "Injection", cveCount: 1923, top25Rank: 4, mitigation: "Use parameterized queries or prepared statements for all database operations." },
  { id: "CWE-20", name: "Improper Input Validation", description: "The product receives input but does not validate or incorrectly validates it.", category: "Input Validation", cveCount: 3156, top25Rank: 1, mitigation: "Validate all inputs against strict allowlists and reject malformed data." },
  { id: "CWE-125", name: "Out-of-bounds Read", description: "The software reads data past the end, or before the beginning, of the intended buffer.", category: "Memory Safety", cveCount: 1234, top25Rank: 8, mitigation: "Perform bounds checking on all array accesses and pointer operations." },
  { id: "CWE-119", name: "Improper Restriction of Operations within Bounds of a Memory Buffer", description: "The software performs operations on a memory buffer, but it reads from or writes to a memory location outside the intended boundary.", category: "Memory Safety", cveCount: 1456, top25Rank: 6, mitigation: "Use memory-safe languages or implement proper bounds checking." },
  { id: "CWE-200", name: "Exposure of Sensitive Information", description: "The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.", category: "Information Disclosure", cveCount: 1876, top25Rank: 5, mitigation: "Implement proper access controls and encrypt sensitive data." },
  { id: "CWE-352", name: "Cross-Site Request Forgery (CSRF)", description: "The web application does not verify that the request was provided by the intended user.", category: "Authentication", cveCount: 876, top25Rank: 14, mitigation: "Implement anti-CSRF tokens and validate origin headers." },
  { id: "CWE-22", name: "Path Traversal", description: "The software uses external input to construct a pathname that is intended to identify a file or directory below a restricted parent directory.", category: "File Handling", cveCount: 1123, top25Rank: 10, mitigation: "Normalize paths and validate against allowed directories." },
  { id: "CWE-78", name: "OS Command Injection", description: "The software constructs all or part of an OS command using externally-influenced input from an upstream component.", category: "Injection", cveCount: 987, top25Rank: 12, mitigation: "Avoid shell commands entirely or use parameterized APIs." },
  { id: "CWE-287", name: "Improper Authentication", description: "The software does not perform authentication or incorrectly performs authentication.", category: "Authentication", cveCount: 1543, top25Rank: 7, mitigation: "Implement multi-factor authentication and secure session management." },
  { id: "CWE-502", name: "Deserialization of Untrusted Data", description: "The application deserializes untrusted data without sufficient verification.", category: "Data Processing", cveCount: 876, top25Rank: 15, mitigation: "Never deserialize untrusted data; use safe alternatives like JSON." },
  { id: "CWE-862", name: "Missing Authorization", description: "The software does not perform authorization checks on whether the user is authorized for requested resources.", category: "Authorization", cveCount: 1345, top25Rank: 9, mitigation: "Implement role-based access control (RBAC) checks." },
  { id: "CWE-269", name: "Improper Privilege Management", description: "The software does not correctly manage permissions.", category: "Privilege Management", cveCount: 1098, top25Rank: 11, mitigation: "Follow principle of least privilege and implement proper permission checks." },
  { id: "CWE-94", name: "Code Injection", description: "The software constructs all or part of a code segment using externally-influential input from an upstream component.", category: "Injection", cveCount: 765, top25Rank: 18, mitigation: "Avoid dynamic code execution; use static configurations." },
  { id: "CWE-306", name: "Missing Authentication for Critical Function", description: "The software does not perform authentication for functionality that requires provable user identity.", category: "Authentication", cveCount: 654, top25Rank: 20, mitigation: "Require authentication for all security-sensitive operations." },
  { id: "CWE-787", name: "Out-of-bounds Write", description: "The software writes data past the end, or before the beginning, of the intended buffer.", category: "Memory Safety", cveCount: 1678, top25Rank: 2, mitigation: "Use bounds-checked operations and memory-safe programming practices." },
  { id: "CWE-190", name: "Integer Overflow or Wraparound", description: "The software performs a calculation that can produce an integer overflow or wraparound.", category: "Numeric Errors", cveCount: 543, top25Rank: 22, mitigation: "Validate numeric ranges and use appropriate integer types." },
  { id: "CWE-434", name: "Unrestricted Upload of File with Dangerous Type", description: "The software allows the upload of potentially dangerous file types.", category: "File Handling", cveCount: 432, top25Rank: 24, mitigation: "Validate file types, content, and store uploads outside web root." },
  { id: "CWE-611", name: "Improper Restriction of XML External Entity Reference", description: "The software processes an XML document that can contain XML entities with URIs.", category: "XML Processing", cveCount: 387, top25Rank: 25, mitigation: "Disable external entity processing in XML parsers." },
  { id: "CWE-362", name: "Race Condition (TOCTOU)", description: "The software checks the state of a resource before using that resource, but the resource's state can change between the check and the use.", category: "Concurrency", cveCount: 298, top25Rank: null, mitigation: "Use atomic operations and avoid TOCTOU patterns." },
  { id: "CWE-284", name: "Improper Access Control", description: "The software does not restrict or incorrectly restricts access to resources.", category: "Authorization", cveCount: 2134, top25Rank: null, mitigation: "Implement comprehensive access control mechanisms." },
  { id: "CWE-330", name: "Use of Insufficiently Random Values", description: "The software uses insufficiently random numbers or values in a security context.", category: "Cryptography", cveCount: 456, top25Rank: 17, mitigation: "Use cryptographically secure random number generators." },
  { id: "CWE-120", name: "Buffer Copy without Checking Size of Input", description: "The software copies an input buffer into an output buffer without verifying that the size fits.", category: "Memory Safety", cveCount: 1567, top25Rank: null, mitigation: "Use bounded copy functions and validate sizes." },
  { id: "CWE-915", name: "Improperly Controlled Modification of Object Attributes", description: "The software does not prevent modification of object attributes that should not be modifiable.", category: "Input Validation", cveCount: 345, top25Rank: null, mitigation: "Make sensitive attributes immutable and validate modifications." },
  { id: "CWE-122", name: "Heap-based Buffer Overflow", description: "A heap-based buffer write occurs when data is written past the boundaries of a buffer allocated on the heap.", category: "Memory Safety", cveCount: 1432, top25Rank: 13, mitigation: "Use safe string handling functions and validate lengths." }
];

// Vendor Statistics
const vendors: Vendor[] = [
  { 
    name: "Microsoft", 
    cveCount: 4521, 
    criticalCount: 342, 
    highCount: 1245, 
    products: ["Windows", "Exchange Server", "Office", ".NET Framework", "Azure"], 
    lastVulnerability: "2024-08-15", 
    riskScore: 92 
  },
  { 
    name: "Adobe", 
    cveCount: 1892, 
    criticalCount: 156, 
    highCount: 543, 
    products: ["Flash Player", "Acrobat Reader", "ColdFusion", "Creative Cloud"], 
    lastVulnerability: "2024-07-20", 
    riskScore: 78 
  },
  { 
    name: "Oracle", 
    cveCount: 3156, 
    criticalCount: 287, 
    highCount: 978, 
    products: ["Java", "WebLogic", "Database", "PeopleSoft", "Siebel"], 
    lastVulnerability: "2024-07-18", 
    riskScore: 88 
  },
  { 
    name: "Cisco", 
    cveCount: 2145, 
    criticalCount: 178, 
    highCount: 654, 
    products: ["IOS", "IOS XE", "ASA", "Firepower", "AnyConnect"], 
    lastVulnerability: "2024-08-10", 
    riskScore: 82 
  },
  { 
    name: "Apache", 
    cveCount: 1234, 
    criticalCount: 98, 
    highCount: 345, 
    products: ["Log4j", "Struts", "Tomcat", "HTTP Server", "Kafka"], 
    lastVulnerability: "2024-06-25", 
    riskScore: 75 
  },
  { 
    name: "VMware", 
    cveCount: 876, 
    criticalCount: 67, 
    highCount: 234, 
    products: ["vCenter", "ESXi", "Workstation", "NSX", "Horizon"], 
    lastVulnerability: "2024-07-05", 
    riskScore: 71 
  },
  { 
    name: "Google", 
    cveCount: 1567, 
    criticalCount: 123, 
    highCount: 456, 
    products: ["Chrome", "Android", "Cloud Platform", "TensorFlow"], 
    lastVulnerability: "2024-08-18", 
    riskScore: 79 
  },
  { 
    name: "Apple", 
    cveCount: 1098, 
    criticalCount: 87, 
    highCount: 321, 
    products: ["macOS", "iOS", "Safari", "Xcode"], 
    lastVulnerability: "2024-08-12", 
    riskScore: 73 
  },
  { 
    name: "Linux Kernel", 
    cveCount: 2456, 
    criticalCount: 145, 
    highCount: 678, 
    products: ["Kernel", "Systemd", "glibc", "OpenSSL"], 
    lastVulnerability: "2024-08-16", 
    riskScore: 84 
  },
  { 
    name: "Fortinet", 
    cveCount: 543, 
    criticalCount: 54, 
    highCount: 167, 
    products: ["FortiGate", "FortiManager", "FortiAnalyzer", "FortiClient"], 
    lastVulnerability: "2024-07-28", 
    riskScore: 68 
  },
  { 
    name: "Atlassian", 
    cveCount: 234, 
    criticalCount: 34, 
    highCount: 78, 
    products: ["Confluence", "Jira", "Bitbucket", "Bamboo"], 
    lastVulnerability: "2024-06-15", 
    riskScore: 58 
  },
  { 
    name: "Citrix", 
    cveCount: 345, 
    criticalCount: 43, 
    highCount: 98, 
    products: ["ADC", "Gateway", "Workspace", "SD-WAN"], 
    lastVulnerability: "2024-07-10", 
    riskScore: 64 
  }
];

// Products
const products: Product[] = [
  { name: "Windows 10", vendor: "Microsoft", cveCount: 1234, criticalCount: 67, latestCVE: "CVE-2024-30051", riskLevel: "HIGH" },
  { name: "Exchange Server", vendor: "Microsoft", cveCount: 456, criticalCount: 45, latestCVE: "CVE-2024-21413", riskLevel: "CRITICAL" },
  { name: "Log4j", vendor: "Apache", cveCount: 234, criticalCount: 12, latestCVE: "CVE-2021-44228", riskLevel: "CRITICAL" },
  { name: "Chrome", vendor: "Google", cveCount: 890, criticalCount: 56, latestCVE: "CVE-2024-5274", riskLevel: "HIGH" },
  { name: "iOS", vendor: "Apple", cveCount: 567, criticalCount: 34, latestCVE: "CVE-2024-40855", riskLevel: "MEDIUM" },
  { name: "WebLogic", vendor: "Oracle", cveCount: 345, criticalCount: 28, latestCVE: "CVE-2023-22007", riskLevel: "CRITICAL" },
  { name: "FortiGate", vendor: "Fortinet", cveCount: 234, criticalCount: 23, latestCVE: "CVE-2023-25645", riskLevel: "HIGH" },
  { name: "Confluence", vendor: "Atlassian", cveCount: 123, criticalCount: 15, latestCVE: "CVE-2023-22527", riskLevel: "CRITICAL" },
  { name: "vCenter", vendor: "VMware", cveCount: 189, criticalCount: 18, latestCVE: "CVE-2021-21985", riskLevel: "HIGH" },
  { name: "Acrobat Reader", vendor: "Adobe", cveCount: 456, criticalCount: 34, latestCVE: "CVE-2024-23666", riskLevel: "MEDIUM" },
  { name: "Android", vendor: "Google", cveCount: 678, criticalCount: 45, latestCVE: "CVE-2024-31333", riskLevel: "HIGH" },
  { name: "Citrix ADC", vendor: "Citrix", cveCount: 156, criticalCount: 19, latestCVE: "CVE-2023-4966", riskLevel: "CRITICAL" }
];

// Exploits
const exploits: Exploit[] = [
  { id: "EXP-001", cveId: "CVE-2021-44228", title: "Log4Shell PoC Exploit", type: "Remote Code Execution", platform: "Java/Linux/Windows", source: "GitHub", url: "https://github.com/kozmer/log4j-shell-poc", verified: true, addedDate: "2021-12-10", description: "Proof of concept exploit for Log4Shell vulnerability using LDAP injection." },
  { id: "EXP-002", cveId: "CVE-2021-27065", title: "ProxyLogon Chain Exploit", type: "Remote Code Execution", platform: "Windows", source: "ExploitDB", url: "https://www.exploit-db.com/exploits/49974", verified: true, addedDate: "2021-03-05", description: "Full ProxyLogon exploitation chain for Microsoft Exchange Server." },
  { id: "EXP-003", cveId: "CVE-2021-34527", title: "PrintNightmare Exploit", type: "Local/Remote Privilege Escalation", platform: "Windows", source: "GitHub", url: "https://github.com/calebstewart/CVE-2021-34527", verified: true, addedDate: "2021-07-02", description: "Exploit for Windows Print Spooler service RCE vulnerability." },
  { id: "EXP-004", cveId: "CVE-2022-30190", title: "Follina MSDT Exploit", type: "Remote Code Execution", platform: "Windows", source: "GitHub", url: "https://github.com/JohnHammond/msdt-follina", verified: true, addedDate: "2022-06-01", description: "Exploit leveraging MSDT protocol handler for code execution." },
  { id: "EXP-005", cveId: "CVE-2022-22965", title: "Spring4Shell Exploit", type: "Remote Code Execution", platform: "Java/Tomcat", source: "GitHub", url: "https://github.com/sp4rks/Spring4Shell-POC", verified: true, addedDate: "2022-04-01", description: "Spring Framework RCE via data binding manipulation." },
  { id: "EXP-006", cveId: "CVE-2023-34362", title: "MOVEit SQL Injection", type: "SQL Injection", platform: "Windows", source: "Rapid7", url: "https://www.rapid7.com/blog/", verified: true, addedDate: "2023-06-05", description: "SQL injection exploit for MOVEit Transfer vulnerability." },
  { id: "EXP-007", cveId: "CVE-2023-4966", title: "Citrix Bleed Session Hijack", type: "Session Hijacking", platform: "Linux", source: "GitHub", url: "https://github.com/trpt0/Citrix-Bleed", verified: true, addedDate: "2023-10-15", description: "Session token extraction from Citrix ADC appliances." },
  { id: "EXP-008", cveId: "CVE-2023-22527", title: "Confluence OGNL Injection", type: "Remote Code Execution", platform: "Java/Linux", source: "GitHub", url: "https://github.com/horizon3ai/CVE-2023-22527", verified: true, addedDate: "2023-12-20", description: "OGNL template injection leading to RCE in Confluence." },
  { id: "EXP-009", cveId: "CVE-2023-35078", title: "Ivanti EPMM Auth Bypass", type: "Authentication Bypass", platform: "Linux", source: "GitHub", url: "https://github.com/pentesttools/epmm_auth_bypass", verified: true, addedDate: "2023-07-28", description: "API authentication bypass for Ivanti EPMM." },
  { id: "EXP-010", cveId: "CVE-2020-1472", title: "Zerologon Exploit", type: "Privilege Escalation", platform: "Windows", source: "Secura", url: "https://github.com/dirkjanm/CVE-2020-1472", verified: true, addedDate: "2020-09-15", description: "Netlogon cryptographic vulnerability exploit." },
  { id: "EXP-011", cveId: "CVE-2019-0708", title: "BlueKeep RCE", type: "Remote Code Execution", platform: "Windows", source: "Metasploit", url: "https://www.rapid7.com/db/modules/exploit/windows/rdp/cve_2019_0708_bluekeep_rce/", verified: true, addedDate: "2019-09-06", description: "RDS vulnerability exploit for older Windows systems." },
  { id: "EXP-012", cveId: "CVE-2017-0144", title: "EternalBlue SMB Exploit", type: "Remote Code Execution", platform: "Windows", source: "ShadowBrokers/Metasploit", url: "https://www.rapid7.com/db/modules/exploit/windows/smb/ms17_010_eternalblue/", verified: true, addedDate: "2017-04-14", description: "SMBv1 exploit used in WannaCry and NotPetya attacks." },
  { id: "EXP-013", cveId: "CVE-2023-25645", title: "FortiGate SSL-VPN RCE", type: "Remote Code Execution", platform: "Linux", source: "GitHub", url: "https://github.com/horizon3ai/CVE-2023-25645", verified: true, addedDate: "2023-03-10", description: "Heap overflow exploit for FortiGate SSL-VPN." },
  { id: "EXP-014", cveId: "CVE-2021-21985", title: "vCenter RCE", type: "Remote Code Execution", platform: "Linux/Windows", source: "GitHub", url: "https://github.com/ricardojoserf/CVE-2021-21985", verified: true, addedDate: "2021-06-01", description: "Virtual SAN Health Check plugin RCE." },
  { id: "EXP-015", cveId: "CVE-2017-5638", title: "Apache Struts RCE", type: "Remote Code Execution", platform: "Java/Linux", source: "Metasploit", url: "https://www.rapid7.com/db/modules/exploit/multi/http/struts2_content_type_ognl/", verified: true, addedDate: "2017-03-10", description: "Content-Type OGNL injection for Apache Struts 2." }
];

// Patches
const patches: Patch[] = [
  { cveId: "CVE-2021-44228", vendor: "Apache", product: "Log4j", patchVersion: "2.17.0", releaseDate: "2021-12-18", downloadUrl: "https://logging.apache.org/log4j/2.x/download.html", status: "CRITICAL", notes: "Disables message lookups and JNDI functionality by default." },
  { cveId: "CVE-2021-27065", vendor: "Microsoft", product: "Exchange Server", patchVersion: "March 2021 CU", releaseDate: "2021-03-02", downloadUrl: "https://www.microsoft.com/download/details.aspx?id=100969", status: "CRITICAL", notes: "Install cumulative updates for all affected Exchange versions immediately." },
  { cveId: "CVE-2021-34527", vendor: "Microsoft", product: "Windows Print Spooler", patchVersion: "KB5004945", releaseDate: "2021-07-06", downloadUrl: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5004945", status: "CRITICAL", notes: "Consider disabling Print Spooler if not required." },
  { cveId: "CVE-2022-30190", vendor: "Microsoft", product: "Windows MSDT", patchVersion: "KB5016132", releaseDate: "2022-06-14", downloadUrl: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5016132", status: "CRITICAL", notes: "Registry workaround available to disable MSDT URL protocol." },
  { cveId: "CVE-2022-22965", vendor: "VMware", product: "Spring Framework", patchVersion: "5.3.18 / 5.2.20", releaseDate: "2022-03-31", downloadUrl: "https://repo.spring.io/release/org/springframework/spring/", status: "CRITICAL", notes: "Apply data binder restrictions as additional hardening." },
  { cveId: "CVE-2023-34362", vendor: "Progress", product: "MOVEit Transfer", patchVersion: "2023.0.6", releaseDate: "2023-06-09", downloadUrl: "https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability-June-2023", status: "CRITICAL", notes: "Assume breach scenario and rotate credentials." },
  { cveId: "CVE-2023-4966", vendor: "Citrix", product: "ADC / Gateway", patchVersion: "14.1-9.20+", releaseDate: "2023-10-10", downloadUrl: "https://www.citrix.com/downloads/citrix-adc/", status: "CRITICAL", notes: "Rotate all sessions and credentials after patching." },
  { cveId: "CVE-2023-22527", vendor: "Atlassian", product: "Confluence", patchVersion: "8.4.0 / 8.3.3 LTS", releaseDate: "2023-12-19", downloadUrl: "https://www.atlassian.com/software/confluence/download", status: "CRITICAL", notes: "Restrict internet access to Confluence instances until patched." },
  { cveId: "CVE-2023-35078", vendor: "Ivanti", product: "EPMM", patchVersion: "12.1.1.0", releaseDate: "2023-07-25", downloadUrl: "https://forums.ivanti.com/s/article/KB-Ivanti-EPMM-Security-Audit", status: "CRITICAL", notes: "Review all API access logs for indicators of compromise." },
  { cveId: "CVE-2020-1472", vendor: "Microsoft", product: "Windows Server", patchVersion: "August 2020 Patch Tuesday", releaseDate: "2020-08-11", downloadUrl: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB4571694", status: "CRITICAL", notes: "Enable enforcement mode for Netlogon Secure Channel." },
  { cveId: "CVE-2019-0708", vendor: "Microsoft", product: "Remote Desktop Services", patchVersion: "KB4500705", releaseDate: "2019-05-14", downloadUrl: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB4500705", status: "CRITICAL", notes: "Enable Network Level Authentication (NLA) as additional protection." },
  { cveId: "CVE-2017-0144", vendor: "Microsoft", product: "Windows SMB", patchVersion: "MS17-010", releaseDate: "2017-03-14", downloadUrl: "https://www.microsoft.com/en-us/download/details.aspx=55199", status: "CRITICAL", notes: "Disable SMBv1 if not required." },
  { cveId: "CVE-2023-25645", vendor: "Fortinet", product: "FortiOS", patchVersion: "7.2.6 / 7.0.13", releaseDate: "2023-02-23", downloadUrl: "https://support.fortinet.com/Product/Download.aspx", status: "CRITICAL", notes: "Review SSL-VPN access logs for suspicious activity." },
  { cveId: "CVE-2021-21985", vendor: "VMware", product: "vCenter Server", patchVersion: "7.0 U2a / 6.7 U3n", releaseDate: "2021-05-25", downloadUrl: "https://customerconnect.vmware.com/downloads/info/slug/infrastructure_operations_management/7_0", status: "CRITICAL", notes: "Restrict port 443 access to trusted networks only." },
  { cveId: "CVE-2017-5638", vendor: "Apache", product: "Struts", patchVersion: "2.5.10.1 / 2.3.32", releaseDate: "2017-03-07", downloadUrl: "https://struts.apache.org/download.cgi#struts232", status: "CRITICAL", notes: "Update to latest Struts 2 version immediately." }
];

// Timeline Events
const timelineEvents: TimelineEvent[] = [
  { date: "2017-03-07", event: "Apache Struts S2-045 Disclosed", type: "DISCLOSURE", cveId: "CVE-2017-5638", description: "Critical RCE vulnerability in Apache Struts 2 disclosed publicly." },
  { date: "2017-03-14", event: "EternalBlue Leaked", type: "DISCLOSURE", cveId: "CVE-2017-0144", description: "Shadow Brokers leaks NSA exploits including EternalBlue." },
  { date: "2017-05-12", event: "WannaCry Outbreak", type: "EXPLOITATION", cveId: "CVE-2017-0144", description: "WannaCry ransomware spreads globally using EternalBlue." },
  { date: "2019-05-14", event: "BlueKeep Disclosed", type: "DISCLOSURE", cveId: "CVE-2019-0708", description: "Microsoft discloses critical RDP RCE vulnerability." },
  { date: "2020-08-11", event: "Zerologon Published", type: "DISCLOSURE", cveId: "CVE-2020-1472", description: "Secura publishes details of Netlogon crypto flaw." },
  { date: "2020-12-13", event: "SolarWinds Supply Chain Attack Discovered", type: "DISCOVERY", cveId: "CVE-2021-35211", description: "FireEye discovers massive supply chain attack via SolarWinds." },
  { date: "2021-03-02", event: "ProxyLogon Active Exploitation", type: "EXPLOITATION", cveId: "CVE-2021-27065", description: "HAFNIUM group actively exploiting Exchange servers worldwide." },
  { date: "2021-12-10", event: "Log4Shell Disclosed", type: "DISCLOSURE", cveId: "CVE-2021-44228", description: "Critical Log4j RCE vulnerability disclosed, global impact." },
  { date: "2021-12-14", event: "Log4Shell Mass Scanning", type: "EXPLOITATION", cveId: "CVE-2021-44228", description: "Mass scanning and exploitation attempts observed globally." },
  { date: "2022-05-30", event: "Follina Disclosed", type: "DISCLOSURE", cveId: "CVE-2022-30190", description: "Microsoft MSDT RCE vulnerability publicly documented." },
  { date: "2022-03-29", event: "Spring4Shell Disclosed", type: "DISCLOSURE", cveId: "CVE-2022-22965", description: "Spring Framework RCE vulnerability announced." },
  { date: "2023-05-31", event: "MOVEit Breach Begins", type: "EXPLOITATION", cveId: "CVE-2023-34362", description: "Cl0p ransomware gang begins exploiting MOVEit SQL injection." },
  { date: "2023-10-10", event: "Citrix Bleed Disclosed", type: "DISCLOSURE", cveId: "CVE-2023-4966", description: "Citrix ADC session token disclosure vulnerability revealed." },
  { date: "2023-12-18", event: "Confluence RCE Active", type: "EXPLOITATION", cveId: "CVE-2023-22527", description: "Active exploitation of Confluence template injection observed." },
  { date: "2024-01-15", event: "Ivanti EPMM Campaign", type: "EXPLOITATION", cveId: "CVE-2023-35078", description: "Nation-state actors targeting government EPMM deployments." }
];

// Alert Rules
let alertRules: AlertRule[] = [
  {
    id: "ALERT-001",
    name: "Critical CVEs - All Vendors",
    enabled: true,
    criteria: { minSeverity: "CRITICAL" },
    notificationChannels: ["email", "slack"],
    createdAt: "2024-01-01",
    lastTriggered: "2024-08-15"
  },
  {
    id: "ALERT-002",
    name: "Microsoft Zero-Day Alerts",
    enabled: true,
    criteria: { vendors: ["Microsoft"], zeroDayOnly: true },
    notificationChannels: ["email", "webhook"],
    createdAt: "2024-02-15",
    lastTriggered: "2024-07-20"
  },
  {
    id: "ALERT-003",
    name: "CISA KEV Updates",
    enabled: true,
    criteria: { exploitedOnly: true },
    notificationChannels: ["email", "slack", "teams"],
    createdAt: "2024-03-01",
    lastTriggered: "2024-08-10"
  },
  {
    id: "ALERT-004",
    name: "Apache Foundation CVEs",
    enabled: false,
    criteria: { vendors: ["Apache"] },
    notificationChannels: ["email"],
    createdAt: "2024-04-10"
  }
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function getCveById(id: string): CVE | undefined {
  return cves.find(c => c.id.toLowerCase() === id.toLowerCase());
}

function getCwesByCweId(id: string): CWE | undefined {
  return cwes.find(c => c.id.toLowerCase() === id.toLowerCase());
}

function getCvesByVendor(vendor: string): CVE[] {
  return cves.filter(c => c.vendor.toLowerCase() === vendor.toLowerCase());
}

function getCvesByProduct(product: string): CVE[] {
  return cves.filter(c => c.product.toLowerCase() === product.toLowerCase());
}

function getCvesByCwe(cweId: string): CVE[] {
  return cves.filter(c => c.cweId.toLowerCase() === cweId.toLowerCase());
}

function getExploitsByCve(cveId: string): Exploit[] {
  return exploits.filter(e => e.cveId.toLowerCase() === cveId.toLowerCase());
}

function getPatchesByCve(cveId: string): Patch[] {
  return patches.filter(p => p.cveId.toLowerCase() === cveId.toLowerCase());
}

function searchCves(query: string): CVE[] {
  const q = query.toLowerCase();
  return cves.filter(c => 
    c.id.toLowerCase().includes(q) ||
    c.title.toLowerCase().includes(q) ||
    c.description.toLowerCase().includes(q) ||
    c.vendor.toLowerCase().includes(q) ||
    c.product.toLowerCase().includes(q) ||
    c.cweId.toLowerCase().includes(q) ||
    c.cweName.toLowerCase().includes(q)
  );
}

function filterCves(params: URLSearchParams): CVE[] {
  let result = [...cves];
  
  const severity = params.get('severity');
  const vendor = params.get('vendor');
  const product = params.get('product');
  const cwe = params.get('cwe');
  const status = params.get('status');
  const zeroDay = params.get('zeroDay');
  const exploited = params.get('exploited');
  const cisaKev = params.get('cisaKev');
  const hasExploit = params.get('hasExploit');
  const sortBy = params.get('sortBy') || 'publishedDate';
  const sortOrder = params.get('sortOrder') || 'desc';
  const limit = parseInt(params.get('limit') || '50');
  const offset = parseInt(params.get('offset') || '0');
  
  if (severity) result = result.filter(c => c.severity === severity.toUpperCase());
  if (vendor) result = result.filter(c => c.vendor.toLowerCase() === vendor.toLowerCase());
  if (product) result = result.filter(c => c.product.toLowerCase() === product.toLowerCase());
  if (cwe) result = result.filter(c => c.cweId.toLowerCase() === cwe.toLowerCase());
  if (status) result = result.filter(c => c.status === status.toUpperCase());
  if (zeroDay === 'true') result = result.filter(c => c.isZeroDay);
  if (exploited === 'true') result = result.filter(c => c.isExploited);
  if (cisaKev === 'true') result = result.filter(c => c.isCisaKev);
  if (hasExploit === 'true') result = result.filter(c => c.exploitAvailable);
  
  result.sort((a, b) => {
    let comparison = 0;
    switch (sortBy) {
      case 'cvssScore':
        comparison = b.cvssScore - a.cvssScore;
        break;
      case 'publishedDate':
        comparison = new Date(b.publishedDate).getTime() - new Date(a.publishedDate).getTime();
        break;
      case 'modifiedDate':
        comparison = new Date(b.modifiedDate).getTime() - new Date(a.modifiedDate).getTime();
        break;
      case 'id':
        comparison = b.id.localeCompare(a.id);
        break;
      default:
        comparison = new Date(b.publishedDate).getTime() - new Date(a.publishedDate).getTime();
    }
    return sortOrder === 'asc' ? -comparison : comparison;
  });
  
  return result.slice(offset, offset + limit);
}

// ============================================================================
// ROUTES
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    
    try {
      // GET / - Service Info
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: "Zero-Day Tracker",
          version: "1.0.0",
          description: "Comprehensive CVE monitoring and vulnerability tracking system",
          endpoints: {
            health: "/api/health",
            cves: "/api/cves",
            cwes: "/api/cwes",
            vendors: "/api/vendors",
            products: "/api/products",
            exploits: "/api/exploits",
            patches: "/api/patches",
            timeline: "/api/timeline",
            statistics: "/api/statistics",
            alerts: "/api/alerts",
            feed: "/api/feed/nvd",
            report: "/api/report/exposure"
          },
          stats: {
            totalCVEs: cves.length,
            totalCWEs: cwes.length,
            totalVendors: vendors.length,
            totalProducts: products.length,
            totalExploits: exploits.length,
            totalPatches: patches.length
          }
        });
      }
      
      // GET /api/health - Health Check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: "healthy",
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          service: "zero-day-tracker",
          port: PORT,
          version: "1.0.0"
        });
      }
      
      // GET /api/cves - List CVEs with filtering/sorting
      if (path === '/api/cves' && method === 'GET') {
        const filtered = filterCves(url.searchParams);
        return Response.json({
          count: filtered.length,
          total: cves.length,
          cves: filtered
        });
      }
      
      // GET /api/cves/latest - Recently Published CVEs (must be before :id route)
      if (path === '/api/cves/latest' && method === 'GET') {
        const limit = parseInt(url.searchParams.get('limit') || '10');
        const latest = [...cves]
          .sort((a, b) => new Date(b.publishedDate).getTime() - new Date(a.publishedDate).getTime())
          .slice(0, limit);
        return Response.json({ count: latest.length, cves: latest });
      }
      
      // GET /api/cves/critical - Critical Severity Only (must be before :id route)
      if (path === '/api/cves/critical' && method === 'GET') {
        const critical = cves.filter(c => c.severity === 'CRITICAL')
          .sort((a, b) => b.cvssScore - a.cvssScore);
        return Response.json({ count: critical.length, cves: critical });
      }
      
      // GET /api/cves/exploited - Known Exploited (CISA KEV) (must be before :id route)
      if (path === '/api/cves/exploited' && method === 'GET') {
        const exploited = cves.filter(c => c.isExploited || c.isCisaKev);
        return Response.json({ 
          count: exploited.length, 
          cves: exploited,
          source: "CISA Known Exploited Vulnerabilities Catalog"
        });
      }
      
      // GET /api/cves/zero-day - Active Zero-Day Vulnerabilities (must be before :id route)
      if (path === '/api/cves/zero-day' && method === 'GET') {
        const zeroDays = cves.filter(c => c.isZeroDay && c.status !== 'PATCHED');
        return Response.json({ 
          count: zeroDays.length, 
          cves: zeroDays,
          note: "Zero-days are vulnerabilities being actively exploited before a patch is available."
        });
      }
      
      // GET /api/cves/:id - CVE Details
      if (path.match(/^\/api\/cves\/[^/]+$/) && method === 'GET') {
        const id = path.split('/').pop();
        const cve = getCveById(id!);
        if (!cve) {
          return Response.json({ error: "CVE not found" }, { status: 404 });
        }
        const relatedExploits = getExploitsByCve(cve.id);
        const relatedPatches = getPatchesByCve(cve.id);
        const cweDetails = getCwesByCweId(cve.cweId);
        
        return Response.json({
          ...cve,
          exploits: relatedExploits,
          patches: relatedPatches,
          cweDetails,
          relatedCVEs: cves.filter(r => r.cweId === cve.cweId && r.id !== cve.id).slice(0, 5)
        });
      }
      
      // POST /api/cves/search - Search CVEs
      if (path === '/api/cves/search' && method === 'POST') {
        const body = await req.json() as { query: string };
        const results = searchCves(body.query || '');
        return Response.json({
          query: body.query,
          count: results.length,
          results
        });
      }
      
      // GET /api/cwes - CWE List with Statistics
      if (path === '/api/cwes' && method === 'GET') {
        const category = url.searchParams.get('category');
        let result = [...cwes];
        if (category) {
          result = result.filter(c => c.category.toLowerCase() === category.toLowerCase());
        }
        return Response.json({ 
          count: result.length, 
          cwes: result,
          categories: [...new Set(cwes.map(c => c.category))]
        });
      }
      
      // GET /api/cwes/:id - CWE Details with Mapped CVEs
      if (path.match(/^\/api\/cwes\/[^/]+$/) && method === 'GET') {
        const id = path.split('/').pop();
        const cwe = getCwesByCweId(id!);
        if (!cwe) {
          return Response.json({ error: "CWE not found" }, { status: 404 });
        }
        const mappedCves = getCvesByCwe(cwe.id);
        return Response.json({
          ...cwe,
          mappedCVEs: mappedCves,
          mappedCVECount: mappedCves.length
        });
      }
      
      // GET /api/vendors - Vendor Stats
      if (path === '/api/vendors' && method === 'GET') {
        return Response.json({ count: vendors.length, vendors });
      }
      
      // GET /api/vendors/:name - Vendor-specific CVEs
      if (path.match(/^\/api\/vendors\/[^/]+$/) && method === 'GET') {
        const name = decodeURIComponent(path.split('/').pop()!);
        const vendor = vendors.find(v => v.name.toLowerCase() === name.toLowerCase());
        if (!vendor) {
          return Response.json({ error: "Vendor not found" }, { status: 404 });
        }
        const vendorCves = getCvesByVendor(name);
        return Response.json({
          ...vendor,
          cves: vendorCves,
          cveCount: vendorCves.length
        });
      }
      
      // GET /api/products - Product Tracking
      if (path === '/api/products' && method === 'GET') {
        return Response.json({ count: products.length, products });
      }
      
      // GET /api/products/:name - Product-specific CVEs
      if (path.match(/^\/api\/products\/[^/]+$/) && method === 'GET') {
        const name = decodeURIComponent(path.split('/').pop()!);
        const product = products.find(p => p.name.toLowerCase() === name.toLowerCase());
        if (!product) {
          return Response.json({ error: "Product not found" }, { status: 404 });
        }
        const productCves = getCvesByProduct(name);
        return Response.json({
          ...product,
          cves: productCves,
          cveCount: productCves.length
        });
      }
      
      // GET /api/exploits - Publicly Available Exploits
      if (path === '/api/exploits' && method === 'GET') {
        const cveFilter = url.searchParams.get('cveId');
        let result = [...exploits];
        if (cveFilter) {
          result = result.filter(e => e.cveId.toLowerCase() === cveFilter.toLowerCase());
        }
        return Response.json({ count: result.length, exploits: result });
      }
      
      // GET /api/exploits/:cveId - Exploits for Specific CVE
      if (path.match(/^\/api\/exploits\/[^/]+$/) && method === 'GET') {
        const cveId = path.split('/').pop();
        const cveExploits = getExploitsByCve(cveId!);
        return Response.json({ 
          cveId, 
          count: cveExploits.length, 
          exploits: cveExploits 
        });
      }
      
      // GET /api/patches - Available Patches
      if (path === '/api/patches' && method === 'GET') {
        const status = url.searchParams.get('status');
        let result = [...patches];
        if (status) {
          result = result.filter(p => p.status === status.toUpperCase());
        }
        return Response.json({ count: result.length, patches: result });
      }
      
      // GET /api/patches/:cveId - Patch Info for CVE
      if (path.match(/^\/api\/patches\/[^/]+$/) && method === 'GET') {
        const cveId = path.split('/').pop();
        const cvePatches = getPatchesByCve(cveId!);
        if (cvePatches.length === 0) {
          return Response.json({ error: "No patch information found for this CVE" }, { status: 404 });
        }
        return Response.json({ cveId, count: cvePatches.length, patches: cvePatches });
      }
      
      // GET /api/timeline - Vulnerability Disclosure Timeline
      if (path === '/api/timeline' && method === 'GET') {
        const year = url.searchParams.get('year');
        const eventType = url.searchParams.get('type');
        let result = [...timelineEvents];
        if (year) {
          result = result.filter(t => t.date.startsWith(year));
        }
        if (eventType) {
          result = result.filter(t => t.type === eventType.toUpperCase());
        }
        result.sort((a, b) => new Date(b.date).getTime() - new Date(a.date).getTime());
        return Response.json({ count: result.length, events: result });
      }
      
      // GET /api/statistics - Vulnerability Statistics Dashboard
      if (path === '/api/statistics' && method === 'GET') {
        const severityStats = {
          CRITICAL: cves.filter(c => c.severity === 'CRITICAL').length,
          HIGH: cves.filter(c => c.severity === 'HIGH').length,
          MEDIUM: cves.filter(c => c.severity === 'MEDIUM').length,
          LOW: cves.filter(c => c.severity === 'LOW').length
        };
        
        const statusStats = {
          ACTIVE: cves.filter(c => c.status === 'ACTIVE').length,
          PATCHED: cves.filter(c => c.status === 'PATCHED').length,
          EXPLOITED: cves.filter(c => c.status === 'EXPLOITED').length,
          UNDER_INVESTIGATION: cves.filter(c => c.status === 'UNDER_INVESTIGATION').length
        };
        
        const vendorStats = vendors.map(v => ({
          name: v.name,
          cveCount: v.cveCount,
          criticalCount: v.criticalCount,
          riskScore: v.riskScore
        }));
        
        const cweStats = cwes.slice(0, 10).map(c => ({
          id: c.id,
          name: c.name,
          cveCount: c.cveCount,
          top25Rank: c.top25Rank
        }));
        
        const monthlyTrend = [
          { month: "Jan", count: 45, critical: 8 },
          { month: "Feb", count: 52, critical: 10 },
          { month: "Mar", count: 67, critical: 12 },
          { month: "Apr", count: 58, critical: 9 },
          { month: "May", count: 73, critical: 15 },
          { month: "Jun", count: 61, critical: 11 },
          { month: "Jul", count: 82, critical: 18 },
          { month: "Aug", count: 76, critical: 14 },
          { month: "Sep", count: 69, critical: 13 },
          { month: "Oct", count: 71, critical: 16 },
          { month: "Nov", count: 63, critical: 12 },
          { month: "Dec", count: 78, critical: 17 }
        ];
        
        return Response.json({
          overview: {
            totalCVEs: cves.length,
            criticalCVEs: severityStats.CRITICAL,
            zeroDays: cves.filter(c => c.isZeroDay).length,
            exploited: cves.filter(c => c.isExploited).length,
            cisaKEV: cves.filter(c => c.isCisaKev).length,
            exploitsAvailable: cves.filter(c => c.exploitAvailable).length,
            patchesAvailable: cves.filter(c => c.patchAvailable).length
          },
          severityDistribution: severityStats,
          statusDistribution: statusStats,
          topVendors: vendorStats.slice(0, 10),
          topCWEs: cweStats,
          monthlyTrend,
          averageCVSS: (cves.reduce((sum, c) => sum + c.cvssScore, 0) / cves.length).toFixed(1),
          mostDangerousCVE: cves.reduce((max, c) => c.cvssScore > max.cvssScore ? c : max, cves[0])
        });
      }
      
      // GET /api/alerts/configure - Alert Configuration
      if (path === '/api/alerts/configure' && method === 'GET') {
        return Response.json({
          rules: alertRules,
          availableChannels: ['email', 'slack', 'teams', 'webhook', 'sms'],
          availableCriteria: {
            severities: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
            vendors: vendors.map(v => v.name),
            products: products.map(p => p.name),
            cweIds: cwes.map(c => c.id)
          }
        });
      }
      
      // POST /api/alerts/create - Create Alert Rule
      if (path === '/api/alerts/create' && method === 'POST') {
        const body = await req.json();
        const newRule: AlertRule = {
          id: `ALERT-${String(alertRules.length + 1).padStart(3, '0')}`,
          name: body.name || `New Alert ${alertRules.length + 1}`,
          enabled: body.enabled ?? true,
          criteria: body.criteria || {},
          notificationChannels: body.notificationChannels || ['email'],
          createdAt: new Date().toISOString()
        };
        alertRules.push(newRule);
        return Response.json({ success: true, rule: newRule }, { status: 201 });
      }
      
      // GET /api/feed/nvd - NVD Feed Integration
      if (path === '/api/feed/nvd' && method === 'GET') {
        const feedType = url.searchParams.get('type') || 'recent';
        let feedCVEs = [...cves];
        
        switch (feedType) {
          case 'recent':
            feedCVEs = feedCVEs
              .sort((a, b) => new Date(b.modifiedDate).getTime() - new Date(a.modifiedDate).getTime())
              .slice(0, 20);
            break;
          case 'critical':
            feedCVEs = feedCVEs.filter(c => c.severity === 'CRITICAL');
            break;
          case 'modified':
            feedCVEs = feedCVEs
              .filter(c => new Date(c.modifiedDate) > new Date(Date.now() - 30 * 24 * 60 * 60 * 1000))
              .sort((a, b) => new Date(b.modifiedDate).getTime() - new Date(a.modifiedDate).getTime());
            break;
        }
        
        return Response.json({
          feedType,
          generatedAt: new Date().toISOString(),
          source: "NVD Simulation Feed",
          nextUpdate: new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString(),
          entries: feedCVEs.map(c => ({
            id: c.id,
            published: c.publishedDate,
            lastModified: c.modifiedDate,
            vulnStatus: c.status,
            descriptions: [{ lang: "en", value: c.description }],
            metrics: {
              cvssMetricV31: [{
                cvssData: {
                  version: c.cvssVersion,
                  vectorString: c.cvssVector,
                  baseScore: c.cvssScore,
                  baseSeverity: c.severity
                }
              }]
            },
            weaknesses: [{ description: [{ lang: "en", value: c.cweName }], source: "cwe", type: "Primary" }],
            references: c.references.map(ref => ({ url: ref })),
            cpeMatch: [{ criteria: `cpe:2.3:a:${c.vendor}:${c.product}:${c.version}:*:*:*:*:*:*:*`, vulnerable: true }]
          }))
        });
      }
      
      // GET /api/report/exposure - Exposure Assessment Report
      if (path === '/api/report/exposure' && method === 'GET') {
        const assetCount = parseInt(url.searchParams.get('assets') || '100');
        const exposureReport = {
          generatedAt: new Date().toISOString(),
          assessmentPeriod: "Last 90 days",
          executiveSummary: {
            overallRiskScore: 78,
            riskLevel: "HIGH",
            totalAssetsScanned: assetCount,
            assetsWithVulnerabilities: Math.round(assetCount * 0.67),
            criticalVulnerabilitiesFound: 23,
            remediationPriority: "IMMEDIATE"
          },
          exposureBreakdown: {
            exposedToZeroDays: {
              count: 12,
              percentage: 18,
              assetsAffected: Math.round(assetCount * 0.12),
              topCVEs: cves.filter(c => c.isZeroDay).slice(0, 5)
            },
            exposedToKnownExploits: {
              count: 34,
              percentage: 51,
              assetsAffected: Math.round(assetCount * 0.34),
              topCVEs: cves.filter(c => c.isExploited).slice(0, 5)
            },
            cisaKEVExposure: {
              count: 28,
              percentage: 42,
              assetsAffected: Math.round(assetCount * 0.28),
              deadlineRisk: "HIGH - Multiple CISA deadlines approaching"
            },
            internetFacingAssets: {
              count: Math.round(assetCount * 0.25),
              vulnerabilities: 156,
              avgCVSS: 8.2
            }
          },
          vendorExposure: vendors.slice(0, 8).map(v => ({
            vendor: v.name,
            assetsUsing: Math.round(Math.random() * assetCount * 0.3),
            vulnerabilities: Math.min(v.cveCount, Math.round(Math.random() * 50)),
            riskScore: v.riskScore,
            priority: v.riskScore > 80 ? "CRITICAL" : v.riskScore > 60 ? "HIGH" : "MEDIUM"
          })),
          recommendations: [
            {
              priority: 1,
              action: "Patch all CISA KEV vulnerabilities immediately",
              deadline: "Per CISA directive (typically 2-3 weeks)",
              affectedAssets: 28
            },
            {
              priority: 2,
              action: "Isolate or apply compensating controls for zero-day exposures",
              deadline: "Immediate",
              affectedAssets: 12
            },
            {
              priority: 3,
              action: "Update Microsoft Exchange servers (ProxyLogon variants)",
              deadline: "Within 72 hours",
              affectedAssets: 8
            },
            {
              priority: 4,
              action: "Audit and update all Java applications for Log4j",
              deadline: "Within 1 week",
              affectedAssets: 45
            },
            {
              priority: 5,
              action: "Implement network segmentation for internet-facing assets",
              deadline: "Within 2 weeks",
              affectedAssets: 25
            }
          ],
          complianceStatus: {
            cisaBindingOperationalDirective: "PARTIAL_COMPLIANCE",
            nistCybersecurityFramework: "ALIGNMENT_SCORE: 72%",
            iso27001: "GAP_ANALYSIS_REQUIRED",
            pciDss: "COMPLIANT_WITH_EXCEPTIONS"
          }
        };
        
        return Response.json(exposureReport);
      }
      
      // 404 Handler
      return Response.json({ error: "Not Found", path }, { status: 404 });
      
    } catch (error) {
      console.error('Error:', error);
      return Response.json({ error: "Internal Server Error" }, { status: 500 });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🔒 ZERO-DAY TRACKER SERVICE                               ║
║   ─────────────────────────────────────                      ║
║   CVE Monitoring & Vulnerability Intelligence Platform       ║
║                                                              ║
║   Port: ${PORT}                                                ║
║   Status: Running                                            ║
║   CVEs Tracked: ${cves.length}                                        ║
║   CWEs Covered: ${cwes.length}                                       ║
║   Vendors Monitored: ${vendors.length}                                   ║
║   Exploits Catalogued: ${exploits.length}                                ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);
