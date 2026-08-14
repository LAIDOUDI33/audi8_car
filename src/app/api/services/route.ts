/**
 * Service Manager API Endpoint
 * 
 * Manages the 33 mini-security-scanner services
 * Provides endpoints to start, stop, and check status of services
 * 
 * NOTE: Service management works differently based on environment:
 * - Linux/Server: Uses process management (fork/exec)
 * - Windows: Generates startup commands for manual execution
 * - All: Tracks service status in memory
 */

import { NextRequest, NextResponse } from 'next/server';
import { exec } from 'child_process';
import * as path from 'path';
import * as os from 'os';

// ============================================================================
// SERVICE CONFIGURATION
// ============================================================================

export interface ServiceConfig {
  name: string;
  port: number;
  category: string;
  description: string;
  folderName: string;
}

// Complete list of all 33 mini-services
export const SERVICES: ServiceConfig[] = [
  // Core Scanning Services (Ports 3007-3013)
  { name: 'post-exploit', port: 3007, category: 'exploitation', description: 'Post-Exploitation Toolkit', folderName: 'post-exploit' },
  { name: 'port-scanner', port: 3008, category: 'reconnaissance', description: 'TCP/UDP Port Scanner', folderName: 'port-scanner' },
  { name: 'service-fingerprinter', port: 3009, category: 'reconnaissance', description: 'Service Fingerprinting', folderName: 'service-fingerprinter' },
  { name: 'xss-scanner', port: 3010, category: 'web', description: 'XSS Vulnerability Scanner', folderName: 'xss-scanner' },
  { name: 'sqli-scanner', port: 3011, category: 'web', description: 'SQL Injection Scanner', folderName: 'sqli-scanner' },
  { name: 'csrf-scanner', port: 3012, category: 'web', description: 'CSRF Vulnerability Scanner', folderName: 'csrf-scanner' },
  { name: 'exploit-verifier', port: 3013, category: 'verification', description: 'Exploit Verification Engine', folderName: 'exploit-verifier' },
  
  // Web Application Security (Ports 3014-3026)
  { name: 'xxe-scanner', port: 3014, category: 'web', description: 'XXE Vulnerability Scanner', folderName: 'xxe-scanner' },
  { name: 'attack-mapper', port: 3015, category: 'analysis', description: 'Attack Path Mapper', folderName: 'attack-mapper' },
  { name: 'headers-scanner', port: 3026, category: 'web', description: 'Security Headers Analyzer', folderName: 'headers-scanner' },
  
  // Reconnaissance Suite (Ports 3017-3025)
  { name: 'dns-enumerator', port: 3017, category: 'reconnaissance', description: 'DNS Enumeration Tool', folderName: 'dns-enumerator' },
  { name: 'tech-detector', port: 3061, category: 'reconnaissance', description: 'Technology Detection', folderName: 'tech-detector' },
  { name: 'waf-detector', port: 3053, category: 'web', description: 'WAF Detection', folderName: 'waf-detector' },
  { name: 'subdomain-scanner', port: 3060, category: 'reconnaissance', description: 'Subdomain Discovery', folderName: 'subdomain-scanner' },
  { name: 'directory-buster', port: 3030, category: 'reconnaissance', description: 'Directory Buster', folderName: 'directory-buster' },
  { name: 'web-scanner', port: 3025, category: 'web', description: 'Web Application Scanner', folderName: 'web-scanner' },
  { name: 'fuzzer', port: 3031, category: 'testing', description: 'Web Fuzzer', folderName: 'fuzzer' },
  
  // Vulnerability Scanners (Ports 3040-3049)
  { name: 'db-scanner', port: 3041, category: 'database', description: 'Database Security Scanner', folderName: 'db-scanner' },
  { name: 'ssrf-scanner', port: 3042, category: 'web', description: 'SSRF Vulnerability Scanner', folderName: 'ssrf-scanner' },
  { name: 'cmdi-scanner', port: 3044, category: 'web', description: 'Command Injection Scanner', folderName: 'cmdi-scanner' },
  { name: 'path-traversal-scanner', port: 3045, category: 'web', description: 'Path Traversal Scanner', folderName: 'path-traversal-scanner' },
  { name: 'auth-scanner', port: 3047, category: 'auth', description: 'Authentication Security Scanner', folderName: 'auth-scanner' },
  { name: 'disclosure-scanner', port: 3048, category: 'web', description: 'Information Disclosure Scanner', folderName: 'disclosure-scanner' },
  
  // Attack & Exploitation Tools (Ports 3050-3054)
  { name: 'brute-forcer', port: 3050, category: 'attack', description: 'Brute Force Attack Tool', folderName: 'brute-forcer' },
  { name: 'hash-cracker', port: 3051, category: 'attack', description: 'Password Hash Cracker', folderName: 'hash-cracker' },
  { name: 'api-scanner', port: 3052, category: 'api', description: 'API Security Scanner', folderName: 'api-scanner' },
  { name: 'container-scanner', port: 3054, category: 'container', description: 'Container Security Scanner', folderName: 'container-scanner' },
  
  // Advanced Modules (Ports 3055-3062)
  { name: 'cloud-scanner', port: 3055, category: 'cloud', description: 'Cloud Security Scanner', folderName: 'cloud-scanner' },
  { name: 'compliance-checker', port: 3056, category: 'compliance', description: 'Compliance Checker', folderName: 'compliance-checker' },
  { name: 'wireless-scanner', port: 3058, category: 'network', description: 'Wireless Network Scanner', folderName: 'wireless-scanner' },
  { name: 'host-discovery', port: 3059, category: 'reconnaissance', description: 'Host Discovery Tool', folderName: 'host-discovery' },
  { name: 'tls-analyzer', port: 3057, category: 'network', description: 'TLS/SSL Analyzer', folderName: 'tls-analyzer' },
  { name: 'ad-enumerator', port: 3062, category: 'active-directory', description: 'Active Directory Enumerator', folderName: 'ad-enumerator' },
];

// In-memory store for running services (process info)
const runningServices = new Map<string, {
  pid?: number;
  startedAt: Date;
  status: 'starting' | 'running' | 'stopping' | 'error';
}>();

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Get service config by name
 */
function getServiceByName(name: string): ServiceConfig | undefined {
  return SERVICES.find(s => s.name === name || s.folderName === name);
}

/**
 * Get service config by port
 */
function getServiceByPort(port: number): ServiceConfig | undefined {
  return SERVICES.find(s => s.port === port);
}

/**
 * Check if a port is in use (service likely running)
 */
async function isPortInUse(port: number): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 2000);
    
    try {
      const response = await fetch(`http://localhost:${port}/health`, {
        signal: controller.signal,
        method: 'GET',
      });
      clearTimeout(timeoutId);
      return response.ok || response.status !== 502;
    } catch {
      clearTimeout(timeoutId);
      // If we get ECONNREFUSED, port is not in use
      // If we get other errors, might be in use but not responding
      return false;
    }
  } catch {
    return false;
  }
}

/**
 * Get status of a single service
 */
async function getServiceStatus(service: ServiceConfig) {
  const runningInfo = runningServices.get(service.name);
  const portInUse = await isPortInUse(service.port);
  
  return {
    ...service,
    status: portInUse ? 'running' : (runningInfo?.status || 'stopped'),
    pid: runningInfo?.pid,
    startedAt: runningInfo?.startedAt,
    portInUse,
  };
}

/**
 * Start a service using child_process
 */
async function startServiceProcess(service: ServiceConfig): Promise<{ success: boolean; message: string; command?: string }> {
  const platform = os.platform();
  const projectRoot = process.cwd();
  const servicePath = path.join(projectRoot, 'mini-services', service.folderName);
  
  if (platform === 'win32') {
    // Windows: Use start command to open in new window
    const command = `cd /d "${servicePath}" && bun run index.ts`;
    const fullCommand = `start "SECURITI-${service.name}" /min cmd /c "${command} > ..\\..\\logs\\${service.name}.log 2>&1"`;
    
    return new Promise((resolve) => {
      exec(fullCommand, { cwd: projectRoot }, (error: any) => {
        if (error) {
          resolve({ 
            success: false, 
            message: `Failed to start ${service.name}: ${error.message}`,
            command 
          });
        } else {
          runningServices.set(service.name, {
            startedAt: new Date(),
            status: 'starting',
          });
          resolve({ 
            success: true, 
            message: `${service.name} starting on port ${service.port}`,
            command 
          });
        }
      });
    });
  } else {
    // Linux/Mac: Use background process
    const command = `cd "${servicePath}" && bun run index.ts > "../../logs/${service.name}.log" 2>&1 &`;
    
    return new Promise((resolve) => {
      exec(command, { cwd: projectRoot }, (error: any, stdout: string, stderr: string) => {
        if (error) {
          resolve({ 
            success: false, 
            message: `Failed to start ${service.name}: ${error.message}` 
          });
        } else {
          // Try to extract PID from output
          const pidMatch = stdout.match(/\d+/);
          runningServices.set(service.name, {
            pid: pidMatch ? parseInt(pidMatch[0]) : undefined,
            startedAt: new Date(),
            status: 'starting',
          });
          resolve({ 
            success: true, 
            message: `${service.name} starting on port ${service.port}` 
          });
        }
      });
    });
  }
}

// ============================================================================
// API HANDLERS
// ============================================================================

/**
 * GET /api/services - List all services with status
 */
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const serviceName = searchParams.get('name');
    const category = searchParams.get('category');
    
    let servicesToCheck = SERVICES;
    
    // Filter by name if specified
    if (serviceName) {
      const service = getServiceByName(serviceName);
      if (!service) {
        return NextResponse.json(
          { error: `Service '${serviceName}' not found` },
          { status: 404 }
        );
      }
      const status = await getServiceStatus(service);
      return NextResponse.json(status);
    }
    
    // Filter by category if specified
    if (category) {
      servicesToCheck = servicesToCheck.filter(s => s.category === category);
    }
    
    // Get status for all services (with concurrency limit)
    const batchSize = 10;
    const results: any[] = [];
    
    for (let i = 0; i < servicesToCheck.length; i += batchSize) {
      const batch = servicesToCheck.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        batch.map(service => getServiceStatus(service))
      );
      results.push(...batchResults);
    }
    
    // Calculate summary
    const runningCount = results.filter(r => r.status === 'running').length;
    const stoppedCount = results.filter(r => r.status === 'stopped').length;
    
    return NextResponse.json({
      services: results,
      summary: {
        total: results.length,
        running: runningCount,
        stopped: stoppedCount,
        categories: [...new Set(SERVICES.map(s => s.category))],
      },
    });
    
  } catch (error: any) {
    console.error('[SERVICES API] Error:', error);
    return NextResponse.json(
      { error: error.message || 'Failed to get service status' },
      { status: 500 }
    );
  }
}

/**
 * POST /api/services - Perform actions on services
 * Body: { action: 'start' | 'stop' | 'restart', service?: string | 'all' }
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { action, service: serviceName } = body;
    
    if (!action || !['start', 'stop', 'restart'].includes(action)) {
      return NextResponse.json(
        { error: "Invalid action. Must be 'start', 'stop', or 'restart'" },
        { status: 400 }
      );
    }
    
    // Handle 'all' services
    if (serviceName === 'all' || !serviceName) {
      const results: any[] = [];
      
      for (const service of SERVICES) {
        try {
          if (action === 'start') {
            const result = await startServiceProcess(service);
            results.push({ name: service.name, ...result });
          } else if (action === 'stop') {
            runningServices.delete(service.name);
            results.push({ name: service.name, success: true, message: `${service.name} marked as stopped` });
          } else if (action === 'restart') {
            runningServices.delete(service.name);
            await new Promise(resolve => setTimeout(resolve, 500));
            const result = await startServiceProcess(service);
            results.push({ name: service.name, ...result });
          }
        } catch (e: any) {
          results.push({ name: service.name, success: false, message: e.message });
        }
      }
      
      const succeeded = results.filter(r => r.success).length;
      const failed = results.filter(r => !r.success).length;
      
      return NextResponse.json({
        message: `${action} all services completed`,
        results,
        summary: { total: results.length, succeeded, failed },
      });
    }
    
    // Handle single service
    const service = getServiceByName(serviceName);
    if (!service) {
      return NextResponse.json(
        { error: `Service '${serviceName}' not found` },
        { status: 404 }
      );
    }
    
    if (action === 'start') {
      const result = await startServiceProcess(service);
      
      // Wait a moment then check if it's responding
      setTimeout(async () => {
        const isRunning = await isPortInUse(service.port);
        const current = runningServices.get(service.name);
        runningServices.set(service.name, {
          ...current,
          status: isRunning ? 'running' : 'error',
          startedAt: current?.startedAt ?? new Date(),
        });
      }, 3000);
      
      return NextResponse.json(result);
    }
    
    if (action === 'stop') {
      runningServices.delete(service.name);
      return NextResponse.json({
        success: true,
        message: `${service.name} stopped`,
      });
    }
    
    if (action === 'restart') {
      runningServices.delete(service.name);
      await new Promise(resolve => setTimeout(resolve, 500));
      const result = await startServiceProcess(service);
      return NextResponse.json(result);
    }
    
    return NextResponse.json({ error: 'Invalid request' }, { status: 400 });
    
  } catch (error: any) {
    console.error('[SERVICES API] Error:', error);
    return NextResponse.json(
      { error: error.message || 'Failed to perform action' },
      { status: 500 }
    );
  }
}

/**
 * DELETE /api/services - Clear service status cache
 */
export async function DELETE() {
  runningServices.clear();
  return NextResponse.json({ message: 'Service cache cleared' });
}
