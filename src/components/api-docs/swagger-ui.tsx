'use client';

/**
 * SECURITI Swagger UI Component
 * Interactive API Documentation Viewer
 * 
 * Features:
 * - Expandable sidebar with API groups/tags
 * - HTTP method badges with color coding
 * - Parameter tables with type info
 * - Request/Response schema display
 * - Try It Out functionality
 * - Code snippet generator (cURL, JS, Python, Go)
 * - Search/filter endpoints
 * - Dark mode compatible
 */

import React, { useState, useMemo, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  generateOpenAPISpec,
  getEndpointStats,
  OpenAPIPathItem,
  OpenAPIOperation,
  OpenAPIParameter,
  OpenAPIResponse,
  OpenAPITag,
} from '@/lib/openapi-spec';

// ============================================================================
// ICONS (inline SVG components)
// ============================================================================

const SearchIcon = () => (
  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
  </svg>
);

const CopyIcon = () => (
  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
  </svg>
);

const ChevronDownIcon = ({ className }: { className?: string }) => (
  <svg className={className || "w-4 h-4"} fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
  </svg>
);

const ChevronRightIcon = ({ className }: { className?: string }) => (
  <svg className={className || "w-4 h-4"} fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
  </svg>
);

const ExternalLinkIcon = () => (
  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
  </svg>
);

const PlayIcon = () => (
  <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 24 24">
    <path d="M8 5v14l11-7z" />
  </svg>
);

const CodeIcon = () => (
  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
  </svg>
);

const BookOpenIcon = () => (
  <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253" />
  </svg>
);

const ServerIcon = () => (
  <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01" />
  </svg>
);

// ============================================================================
// TYPES
// ============================================================================

interface EndpointInfo {
  path: string;
  method: string;
  operation: OpenAPIOperation;
  tag: string;
}

interface TryItOutResult {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  timestamp: Date;
}

interface ResponseHistoryEntry {
  endpoint: string;
  method: string;
  result: TryItOutResult;
}

// ============================================================================
// CONSTANTS
// ============================================================================

const METHOD_COLORS: Record<string, { bg: string; text: string; border: string }> = {
  GET: { bg: 'bg-emerald-500/10', text: 'text-emerald-600 dark:text-emerald-400', border: 'border-emerald-500/30' },
  POST: { bg: 'bg-blue-500/10', text: 'text-blue-600 dark:text-blue-400', border: 'border-blue-500/30' },
  PUT: { bg: 'bg-amber-500/10', text: 'text-amber-600 dark:text-amber-400', border: 'border-amber-500/30' },
  PATCH: { bg: 'bg-yellow-500/10', text: 'text-yellow-600 dark:text-yellow-400', border: 'border-yellow-500/30' },
  DELETE: { bg: 'bg-red-500/10', text: 'text-red-600 dark:text-red-400', border: 'border-red-500/30' },
};

const TAG_ICONS: Record<string, React.ReactNode> = {
  System: <ServerIcon />,
  Dashboard: <BookOpenIcon />,
  Scans: <ServerIcon />,
  Vulnerabilities: <CodeIcon />,
  Assets: <ServerIcon />,
  Tools: <CodeIcon />,
  Reports: <BookOpenIcon />,
  Schedules: <ServerIcon />,
  Tags: <CodeIcon />,
  Export: <CodeIcon />,
  Services: <ServerIcon />,
  Discovery: <ServerIcon />,
};

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

function MethodBadge({ method }: { method: string }) {
  const colors = METHOD_COLORS[method] || METHOD_COLORS.GET;
  return (
    <Badge 
      variant="outline" 
      className={`font-mono font-bold text-xs px-2 py-0.5 ${colors.bg} ${colors.text} ${colors.border}`}
    >
      {method}
    </Badge>
  );
}

function ParameterRow({ param }: { param: OpenAPIParameter }) {
  return (
    <tr className="border-b border-border/50 hover:bg-muted/30 transition-colors">
      <td className="py-2 px-3">
        <code className="text-sm font-mono text-primary">{param.name}</code>
        {param.required && (
          <Badge variant="destructive" className="ml-2 text-[10px] px-1 py-0">required</Badge>
        )}
      </td>
      <td className="py-2 px-3">
        <Badge variant="secondary" className="font-mono text-xs">
          {param.schema.type}
          {param.schema.enum && `: ${param.schema.enum.join(' | ')}`}
        </Badge>
      </td>
      <td className="py-2 px-3 text-sm text-muted-foreground max-w-xs">
        {param.description || '-'}
        {param.schema.example !== undefined && (
          <div className="mt-1">
            <code className="text-xs bg-muted px-1 rounded">
              Example: {JSON.stringify(param.schema.example)}
            </code>
          </div>
        )}
      </td>
    </tr>
  );
}

function JsonViewer({ data, title }: { data: any; title?: string }) {
  const jsonString = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
  
  return (
    <div className="relative">
      {title && (
        <div className="flex items-center justify-between mb-2">
          <span className="text-sm font-medium text-muted-foreground">{title}</span>
          <Button
            variant="ghost"
            size="sm"
            className="h-7 text-xs"
            onClick={() => navigator.clipboard.writeText(jsonString)}
          >
            <CopyIcon /> Copy
          </Button>
        </div>
      )}
      <pre className="bg-muted/50 rounded-lg p-4 overflow-x-auto text-sm font-mono leading-relaxed max-h-96 overflow-y-auto">
        <code>{jsonString}</code>
      </pre>
    </div>
  );
}

function CodeSnippet({ language, code }: { language: string; code: string }) {
  const [copied, setCopied] = useState(false);
  
  const handleCopy = async () => {
    await navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="relative group">
      <div className="absolute top-2 right-2 opacity-0 group-hover:opacity-100 transition-opacity">
        <Button variant="secondary" size="sm" className="h-7 text-xs" onClick={handleCopy}>
          {copied ? 'Copied!' : <><CopyIcon /> Copy</>}
        </Button>
      </div>
      <pre className={`rounded-lg p-4 overflow-x-auto text-sm font-mono leading-relaxed ${
        language === 'bash' ? 'bg-emerald-950/30 text-emerald-300' :
        language === 'javascript' ? 'bg-amber-950/30 text-amber-300' :
        language === 'python' ? 'bg-sky-950/30 text-sky-300' :
        language === 'go' ? 'bg-cyan-950/30 text-cyan-300' :
        'bg-muted/50'
      }`}>
        <code>{code}</code>
      </pre>
    </div>
  );
}

// ============================================================================
// CODE GENERATOR
// ============================================================================

function generateCodeSnippets(
  method: string,
  path: string,
  params: Record<string, string>,
  body: string | null
): Record<string, string> {
  const queryParams = new URLSearchParams(
    Object.entries(params).filter(([k]) => !path.includes(`{${k}}`))
  ).toString();
  const fullPath = queryParams ? `${path}?${queryParams}` : path;

  // cURL
  let curl = `curl -X ${method} "${fullPath}" \\\n`;
  curl += `  -H "Content-Type: application/json"`;
  if (body) {
    curl += ` \\\n  -d '${body}'`;
  }

  // JavaScript/Fetch
  const jsCode = `async function callApi() {
  const response = await fetch("${fullPath}", {
    method: "${method}",
    headers: {
      "Content-Type": "application/json",
    },${body ? `\n    body: JSON.stringify(${body}),` : ''}
  });

  const data = await response.json();
  console.log(data);
}`;

  // Python/Requests
  const pythonCode = `import requests

url = "${fullPath}"
headers = {"Content-Type": "application/json"}${body ? `\npayload = ${body}` : ''}

response = requests.${method.toLowerCase()}(url, headers=headers${body ? ', json=payload' : ''})
data = response.json()
print(data)`;

  // Go/net-http
  const goCode = `package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "net/http"
)

func main() {
    url := "${fullPath}"${body ? `
    
    payload := map[string]interface{}${body}` : ''}
    
    req, _ := http.NewRequest("${method}", url${body ? `, bytes.NewBuffer(payloadBytes)` : ''})
    req.Header.Set("Content-Type", "application/json")
    
    client := &http.Client{}
    resp, err := client.Do(req)
    // Handle response...
}`;

  return {
    curl,
    javascript: jsCode,
    python: pythonCode,
    go: goCode,
  };
}

// ============================================================================
// TRY IT OUT COMPONENT
// ============================================================================

function TryItOutPanel({
  method,
  path,
  operation,
}: {
  method: string;
  path: string;
  operation: OpenAPIOperation;
}) {
  const [params, setParams] = useState<Record<string, string>>({});
  const [body, setBody] = useState<string>('');
  const [authToken, setAuthToken] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<TryItOutResult | null>(null);
  const [showCodeSnippets, setShowCodeSnippets] = useState(false);

  // Initialize default values for parameters
  React.useEffect(() => {
    const defaults: Record<string, string> = {};
    operation.parameters?.forEach(p => {
      if (p.schema.default !== undefined) {
        defaults[p.name] = String(p.schema.default);
      } else if (p.schema.example !== undefined) {
        defaults[p.name] = String(p.schema.example);
      }
    });
    
    // Set example request body
    if (operation.requestBody?.content?.['application/json']?.example) {
      setBody(JSON.stringify(operation.requestBody.content['application/json'].example, null, 2));
    }
    
    setParams(defaults);
  }, [operation]);

  const handleExecute = useCallback(async () => {
    setLoading(true);
    setResult(null);

    try {
      // Build query parameters
      const pathParams: Record<string, string> = {};
      const queryParams = new URLSearchParams();

      operation.parameters?.forEach(param => {
        const value = params[param.name] || '';
        if (param.in === 'path') {
          pathParams[param.name] = value;
        } else if (param.in === 'query') {
          if (value) queryParams.set(param.name, value);
        }
      });

      // Replace path parameters
      let finalPath = path;
      Object.entries(pathParams).forEach(([key, value]) => {
        finalPath = finalPath.replace(`{${key}}`, value);
      });

      // Add query params
      const queryString = queryParams.toString();
      if (queryString) {
        finalPath += `?${queryString}`;
      }

      // Prepare headers
      const headers: HeadersInit = {
        'Content-Type': 'application/json',
      };
      if (authToken) {
        headers['Authorization'] = `Bearer ${authToken}`;
      }

      // Make request
      const fetchOptions: RequestInit = {
        method,
        headers,
      };

      if (['POST', 'PUT', 'PATCH'].includes(method) && body) {
        fetchOptions.body = body;
      }

      const startTime = Date.now();
      const response = await fetch(finalPath, fetchOptions);
      const responseTime = Date.now() - startTime;

      const responseBody = await response.text();
      
      // Parse headers
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });

      setResult({
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
        body: responseBody,
        timestamp: new Date(),
      });
    } catch (error) {
      setResult({
        status: 0,
        statusText: 'Network Error',
        headers: {},
        body: error instanceof Error ? error.message : 'Unknown error occurred',
        timestamp: new Date(),
      });
    } finally {
      setLoading(false);
    }
  }, [method, path, operation, params, body, authToken]);

  const codeSnippets = generateCodeSnippets(method, path, params, body);

  return (
    <div className="space-y-4 mt-4">
      {/* Auth Input */}
      <Card className="border-dashed">
        <CardContent className="p-4">
          <label className="block text-sm font-medium mb-2">Authorization (optional)</label>
          <Input
            placeholder="Bearer token..."
            value={authToken}
            onChange={(e) => setAuthToken(e.target.value)}
            className="font-mono"
          />
        </CardContent>
      </Card>

      {/* Parameters */}
      {operation.parameters && operation.parameters.length > 0 && (
        <Card className="border-dashed">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Parameters</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 space-y-3">
            {operation.parameters.map((param) => (
              <div key={param.name}>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  {param.name}
                  {param.required && <span className="text-destructive ml-1">*</span>}
                  <span className="ml-2 font-mono text-[10px]">({param.in}: {param.schema.type})</span>
                </label>
                {param.schema.enum ? (
                  <Select
                    value={params[param.name] || ''}
                    onValueChange={(value) => setParams(prev => ({ ...prev, [param.name]: value }))}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder={`Select ${param.name}`} />
                    </SelectTrigger>
                    <SelectContent>
                      {param.schema.enum.map(opt => (
                        <SelectItem key={opt} value={opt}>{opt}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    placeholder={param.description || param.name}
                    value={params[param.name] || ''}
                    onChange={(e) => setParams(prev => ({ ...prev, [param.name]: e.target.value }))}
                    className="font-mono text-sm"
                  />
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Request Body */}
      {(method === 'POST' || method === 'PUT' || method === 'PATCH') && operation.requestBody && (
        <Card className="border-dashed">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Request Body</CardTitle>
          </CardHeader>
          <CardContent className="pt-0">
            <textarea
              className="w-full min-h-[150px] p-3 rounded-lg bg-muted/50 font-mono text-sm resize-y focus:outline-none focus:ring-2 focus:ring-primary/50"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Enter JSON request body..."
              spellCheck={false}
            />
          </CardContent>
        </Card>
      )}

      {/* Execute Button */}
      <div className="flex gap-3">
        <Button onClick={handleExecute} disabled={loading} className="flex-1">
          {loading ? (
            <>
              <svg className="animate-spin -ml-1 mr-2 h-4 w-4" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
              </svg>
              Executing...
            </>
          ) : (
            <>
              <PlayIcon /> Try it out
            </>
          )}
        </Button>
        <Button variant="outline" onClick={() => setShowCodeSnippets(!showCodeSnippets)}>
          <CodeIcon /> Code Snippets
        </Button>
      </div>

      {/* Code Snippets Panel */}
      {showCodeSnippets && (
        <Card>
          <CardContent className="p-4">
            <Tabs defaultValue="curl">
              <TabsList className="mb-4">
                <TabsTrigger value="curl">cURL</TabsTrigger>
                <TabsTrigger value="javascript">JavaScript</TabsTrigger>
                <TabsTrigger value="python">Python</TabsTrigger>
                <TabsTrigger value="go">Go</TabsTrigger>
              </TabsList>
              <TabsContent value="curl"><CodeSnippet language="bash" code={codeSnippets.curl} /></TabsContent>
              <TabsContent value="javascript"><CodeSnippet language="javascript" code={codeSnippets.javascript} /></TabsContent>
              <TabsContent value="python"><CodeSnippet language="python" code={codeSnippets.python} /></TabsContent>
              <TabsContent value="go"><CodeSnippet language="go" code={codeSnippets.go} /></TabsContent>
            </Tabs>
          </CardContent>
        </Card>
      )}

      {/* Response */}
      {result && (
        <Card className={result.status >= 200 && result.status < 300 ? 'border-emerald-500/30' : 'border-red-500/30'}>
          <CardHeader className="pb-3">
            <div className="flex items-center gap-3">
              <Badge 
                variant="outline" 
                className={
                  result.status >= 200 && result.status < 300 
                    ? 'bg-emerald-500/10 text-emerald-600 border-emerald-500/30' 
                    : result.status === 0 
                      ? 'bg-amber-500/10 text-amber-600 border-amber-500/30'
                      : 'bg-red-500/10 text-red-600 border-red-500/30'
                }
              >
                {result.status} {result.statusText}
              </Badge>
              <span className="text-xs text-muted-foreground">
                {result.timestamp.toLocaleTimeString()}
              </span>
            </div>
          </CardHeader>
          <CardContent className="pt-0 space-y-4">
            {/* Response Headers */}
            <details className="group">
              <summary className="cursor-pointer text-sm font-medium text-muted-foreground hover:text-foreground transition-colors flex items-center gap-2">
                <ChevronRightIcon className="w-3 h-3 transition-transform group-open:rotate-90" />
                Response Headers
              </summary>
              <div className="mt-2 pl-5 space-y-1">
                {Object.entries(result.headers).map(([key, value]) => (
                  <div key={key} className="text-xs font-mono">
                    <span className="text-muted-foreground">{key}:</span> {value}
                  </div>
                ))}
              </div>
            </details>

            {/* Response Body */}
            <div>
              <div className="text-sm font-medium mb-2">Response Body</div>
              <JsonViewer data={result.body} />
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ============================================================================
// ENDPOINT DETAIL COMPONENT
// ============================================================================

function EndpointDetail({
  endpoint,
  isOpen,
  onToggle,
}: {
  endpoint: EndpointInfo;
  isOpen: boolean;
  onToggle: () => void;
}) {
  const { path, method, operation } = endpoint;
  const colors = METHOD_COLORS[method] || METHOD_COLORS.GET;

  return (
    <Card className={`transition-all duration-200 ${isOpen ? 'ring-2 ring-primary/20' : ''}`}>
      <button
        onClick={onToggle}
        className="w-full text-left p-4 hover:bg-muted/30 transition-colors rounded-lg"
      >
        <div className="flex items-center gap-4">
          <MethodBadge method={method} />
          <code className="text-sm font-mono flex-1 truncate">{path}</code>
          <span className="text-sm text-muted-foreground hidden md:block line-clamp-1 max-w-xs">
            {operation.summary}
          </span>
          {isOpen ? (
            <ChevronDownIcon className="w-4 h-4 text-muted-foreground shrink-0" />
          ) : (
            <ChevronRightIcon className="w-4 h-4 text-muted-foreground shrink-0" />
          )}
        </div>
      </button>

      {isOpen && (
        <Separator />
      )}

      {isOpen && (
        <CardContent className="p-4 space-y-6">
          {/* Description */}
          {operation.description && (
            <p className="text-sm text-muted-foreground leading-relaxed">
              {operation.description}
            </p>
          )}

          {/* Parameters */}
          {operation.parameters && operation.parameters.length > 0 && (
            <div>
              <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                Parameters
                <Badge variant="secondary" className="text-xs">
                  {operation.parameters.length}
                </Badge>
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border">
                      <th className="text-left py-2 px-3 font-medium">Name</th>
                      <th className="text-left py-2 px-3 font-medium">Type</th>
                      <th className="text-left py-2 px-3 font-medium">Description</th>
                    </tr>
                  </thead>
                  <tbody>
                    {operation.parameters.map((param, idx) => (
                      <ParameterRow key={idx} param={param} />
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Request Body */}
          {operation.requestBody && (
            <div>
              <h4 className="text-sm font-semibold mb-3">Request Body</h4>
              {operation.requestBody.description && (
                <p className="text-xs text-muted-foreground mb-2">{operation.requestBody.description}</p>
              )}
              
              {operation.requestBody.content?.['application/json']?.example && (
                <JsonViewer 
                  data={operation.requestBody.content['application/json'].example} 
                  title="Example Payload"
                />
              )}
              
              {operation.requestBody.content?.['application/json']?.schema && (
                <details className="mt-3 group">
                  <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground transition-colors flex items-center gap-2">
                    <ChevronRightIcon className="w-3 h-3 transition-transform group-open:rotate-90" />
                    View Schema
                  </summary>
                  <div className="mt-2 pl-5">
                    <JsonViewer data={operation.requestBody!.content!['application/json'].schema} />
                  </div>
                </details>
              )}
            </div>
          )}

          {/* Responses */}
          <div>
            <h4 className="text-sm font-semibold mb-3">Responses</h4>
            <div className="space-y-3">
              {Object.entries(operation.responses).map(([statusCode, response]: [string, OpenAPIResponse]) => {
                const isSuccessful = parseInt(statusCode) >= 200 && parseInt(statusCode) < 400;
                return (
                  <div 
                    key={statusCode}
                    className={`p-3 rounded-lg border ${
                      isSuccessful ? 'bg-emerald-500/5 border-emerald-500/20' : 'bg-red-500/5 border-red-500/20'
                    }`}
                  >
                    <div className="flex items-center gap-3 mb-2">
                      <Badge 
                        variant="outline"
                        className={
                          isSuccessful 
                            ? 'bg-emerald-500/10 text-emerald-600 border-emerald-500/30'
                            : 'bg-red-500/10 text-red-600 border-red-500/30'
                        }
                      >
                        {statusCode}
                      </Badge>
                      <span className="text-sm">{response.description}</span>
                    </div>
                    
                    {response.content?.['application/json']?.example && (
                      <JsonViewer 
                        data={response.content['application/json'].example}
                        title={`${statusCode} Response Example`}
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Try It Out */}
          <TryItOutPanel method={method} path={path} operation={operation} />
        </CardContent>
      )}
    </Card>
  );
}

// ============================================================================
// SIDEBAR TAG GROUP
// ============================================================================

function TagGroup({
  tag,
  endpoints,
  selectedEndpoint,
  onSelectEndpoint,
  isExpanded,
  onToggleExpand,
}: {
  tag: OpenAPITag;
  endpoints: EndpointInfo[];
  selectedEndpoint: string | null;
  onSelectEndpoint: (endpointId: string) => void;
  isExpanded: boolean;
  onToggleExpand: () => void;
}) {
  return (
    <div className="mb-1">
      <button
        onClick={onToggleExpand}
        className="w-full flex items-center gap-2 px-3 py-2 rounded-md hover:bg-muted transition-colors text-left"
      >
        {isExpanded ? (
          <ChevronDownIcon className="w-4 h-4 shrink-0 text-muted-foreground" />
        ) : (
          <ChevronRightIcon className="w-4 h-4 shrink-0 text-muted-foreground" />
        )}
        <span className="shrink-0">{TAG_ICONS[tag.name] || <ServerIcon />}</span>
        <span className="font-medium text-sm truncate flex-1">{tag.name}</span>
        <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
          {endpoints.length}
        </Badge>
      </button>

      {isExpanded && (
        <div className="ml-4 pl-3 border-l border-border/50 space-y-0.5">
          {endpoints.map((endpoint) => {
            const endpointId = `${endpoint.method}-${endpoint.path}`;
            const isSelected = selectedEndpoint === endpointId;
            
            return (
              <button
                key={endpointId}
                onClick={() => onSelectEndpoint(endpointId)}
                className={`w-full flex items-center gap-2 px-3 py-1.5 rounded-md text-left text-sm transition-colors ${
                  isSelected 
                    ? 'bg-primary/10 text-primary font-medium' 
                    : 'hover:bg-muted text-muted-foreground hover:text-foreground'
                }`}
              >
                <MethodBadge method={endpoint.method} />
                <span className="truncate font-mono text-xs">
                  {endpoint.path.split('/').pop()}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// MAIN SWAGGER UI COMPONENT
// ============================================================================

export function SwaggerUI() {
  const spec = useMemo(() => generateOpenAPISpec(), []);
  const stats = useMemo(() => getEndpointStats(), []);
  
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<string | null>(null);
  const [expandedTags, setExpandedTags] = useState<Set<string>>(new Set(['Scans', 'Vulnerabilities']));
  const [responseHistory, setResponseHistory] = useState<ResponseHistoryEntry[]>([]);
  const [showHistory, setShowHistory] = useState(false);

  // Extract and organize endpoints by tag
  const { tagsWithEndpoints, allEndpoints, filteredEndpoints } = useMemo(() => {
    const endpoints: EndpointInfo[] = [];
    
    Object.entries(spec.paths).forEach(([path, pathItem]) => {
      Object.entries(pathItem).forEach(([method, operation]) => {
        const op = operation as OpenAPIOperation;
        if (op.tags && op.tags.length > 0) {
          endpoints.push({
            path,
            method: method.toUpperCase(),
            operation: op,
            tag: op.tags[0],
          });
        }
      });
    });

    // Group by tag
    const grouped: Record<string, EndpointInfo[]> = {};
    endpoints.forEach(ep => {
      if (!grouped[ep.tag]) grouped[ep.tag] = [];
      grouped[ep.tag].push(ep);
    });

    // Filter by search
    const filtered = searchQuery
      ? endpoints.filter(ep =>
          ep.path.toLowerCase().includes(searchQuery.toLowerCase()) ||
          ep.operation.summary.toLowerCase().includes(searchQuery.toLowerCase()) ||
          ep.tag.toLowerCase().includes(searchQuery.toLowerCase())
        )
      : endpoints;

    return {
      tagsWithEndpoints: grouped,
      allEndpoints: endpoints,
      filteredEndpoints: filtered,
    };
  }, [spec, searchQuery]);

  // Get current selected endpoint object
  const currentEndpoint = useMemo(() => {
    if (!selectedEndpoint) return null;
    const [method, path] = selectedEndpoint.split('-').reduce((acc, part, idx, arr) => {
      if (idx === arr.length - 1) {
        acc[1] = '-' + part;
      } else {
        acc[0] = acc[0] ? acc[0] + '-' + part : part;
      }
      return acc;
    }, ['', '']);
    
    // Find the actual endpoint
    return allEndpoints.find(ep => `${ep.method}-${ep.path}` === selectedEndpoint) || null;
  }, [selectedEndpoint, allEndpoints]);

  const toggleTagExpansion = (tagName: string) => {
    setExpandedTags(prev => {
      const next = new Set(prev);
      if (next.has(tagName)) {
        next.delete(tagName);
      } else {
        next.add(tagName);
      }
      return next;
    });
  };

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="sticky top-0 z-20 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60 border-b">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-primary/10 rounded-lg">
                  <BookOpenIcon />
                </div>
                <div>
                  <h1 className="text-xl font-bold">API Documentation</h1>
                  <p className="text-sm text-muted-foreground">
                    SECURITI Enterprise Security Audit Platform v{spec.info.version}
                  </p>
                </div>
              </div>
            </div>
            
            {/* Stats Badges */}
            <div className="hidden lg:flex items-center gap-3">
              <Badge variant="outline" className="font-mono">
                {stats.totalEndpoints} Endpoints
              </Badge>
              <Badge variant="outline" className="font-mono">
                {spec.tags.length} Groups
              </Badge>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setShowHistory(true)}
                disabled={responseHistory.length === 0}
              >
                History ({responseHistory.length})
              </Button>
            </div>
          </div>
        </div>
      </header>

      <div className="container mx-auto px-4 py-6">
        <div className="grid grid-cols-1 lg:grid-cols-[280px_1fr] gap-6">
          {/* Sidebar */}
          <aside className="lg:sticky lg:top-24 lg:self-start order-2 lg:order-1">
            <Card className="lg:max-h-[calc(100vh-140px)] overflow-hidden flex flex-col">
              <CardHeader className="pb-3">
                <div className="relative">
                  <SearchIcon />
                  <div className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground">
                    <SearchIcon />
                  </div>
                  <Input
                    placeholder="Search endpoints..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-9"
                  />
                </div>
              </CardHeader>
              <CardContent className="p-0 flex-1 overflow-hidden">
                <ScrollArea className="h-[400px] lg:h-[calc(100vh-220px)]">
                  <div className="p-2">
                    {spec.tags.map((tag) => {
                      const tagEndpoints = tagsWithEndpoints[tag.name] || [];
                      const isExpanded = expandedTags.has(tag.name);
                      
                      // Filter endpoints within this tag based on search
                      const filteredTagEndpoints = searchQuery
                        ? tagEndpoints.filter(ep =>
                            ep.path.toLowerCase().includes(searchQuery.toLowerCase()) ||
                            ep.operation.summary.toLowerCase().includes(searchQuery.toLowerCase())
                          )
                        : tagEndpoints;

                      if (searchQuery && filteredTagEndpoints.length === 0) return null;

                      return (
                        <TagGroup
                          key={tag.name}
                          tag={tag}
                          endpoints={filteredTagEndpoints}
                          selectedEndpoint={selectedEndpoint}
                          onSelectEndpoint={(id) => setSelectedEndpoint(id)}
                          isExpanded={isExpanded}
                          onToggleExpand={() => toggleTagExpansion(tag.name)}
                        />
                      );
                    })}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </aside>

          {/* Main Content */}
          <main className="order-1 lg:order-2 space-y-6">
            {/* Info Section */}
            {!selectedEndpoint && (
              <>
                <Card>
                  <CardHeader>
                    <CardTitle>Welcome to SECURITI API</CardTitle>
                  </CardHeader>
                  <CardContent className="prose prose-sm dark:prose-invert max-w-none">
                    <p className="text-muted-foreground">
                      This interactive documentation allows you to explore all available API endpoints.
                      Use the sidebar to browse by category or search for specific endpoints.
                    </p>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-6">
                      {Object.entries(stats.byMethod).map(([method, count]) => (
                        <div key={method} className="text-center p-3 rounded-lg bg-muted/50">
                          <MethodBadge method={method} />
                          <div className="text-2xl font-bold mt-2">{count}</div>
                          <div className="text-xs text-muted-foreground">endpoints</div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                {/* Quick Start */}
                <Card>
                  <CardHeader>
                    <CardTitle>Quick Start</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <Tabs defaultValue="overview">
                      <TabsList>
                        <TabsTrigger value="overview">Overview</TabsTrigger>
                        <TabsTrigger value="authentication">Authentication</TabsTrigger>
                        <TabsTrigger value="errors">Errors</TabsTrigger>
                      </TabsList>
                      <TabsContent value="overview" className="mt-4">
                        <div className="space-y-4 text-sm">
                          <p>All API requests should be made to the <code className="bg-muted px-1 rounded">/api</code> base path.</p>
                          <div className="bg-muted/50 rounded-lg p-4">
                            <p className="font-mono text-xs text-muted-foreground mb-2">Base URL:</p>
                            <code className="text-sm">https://your-platform.com/api</code>
                          </div>
                          <p>Responses are always JSON with a <code className="bg-muted px-1 rounded">success</code> boolean field.</p>
                        </div>
                      </TabsContent>
                      <TabsContent value="authentication" className="mt-4">
                        <div className="space-y-4 text-sm">
                          <p>Include your session token in the Authorization header:</p>
                          <CodeSnippet
                            language="bash"
                            code='curl -H "Authorization: Bearer YOUR_TOKEN" /api/dashboard'
                          />
                        </div>
                      </TabsContent>
                      <TabsContent value="errors" className="mt-4">
                        <div className="space-y-3">
                          {[
                            { code: '200', desc: 'Success', color: 'text-emerald-600' },
                            { code: '201', desc: 'Resource created', color: 'text-emerald-600' },
                            { code: '400', desc: 'Bad request - validation error', color: 'text-amber-600' },
                            { code: '401', desc: 'Unauthorized', color: 'text-red-600' },
                            { code: '404', desc: 'Not found', color: 'text-red-600' },
                            { code: '500', desc: 'Internal server error', color: 'text-red-600' },
                          ].map(err => (
                            <div key={err.code} className="flex items-center gap-3 p-2 rounded bg-muted/30">
                              <code className={`font-mono font-bold ${err.color}`}>{err.code}</code>
                              <span className="text-sm text-muted-foreground">{err.desc}</span>
                            </div>
                          ))}
                        </div>
                      </TabsContent>
                    </Tabs>
                  </CardContent>
                </Card>

                {/* All Endpoints List */}
                <Card>
                  <CardHeader>
                    <CardTitle>All Endpoints</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2">
                      {allEndpoints.map((endpoint) => {
                        const endpointId = `${endpoint.method}-${endpoint.path}`;
                        return (
                          <EndpointDetail
                            key={endpointId}
                            endpoint={endpoint}
                            isOpen={selectedEndpoint === endpointId}
                            onToggle={() => setSelectedEndpoint(selectedEndpoint === endpointId ? null : endpointId)}
                          />
                        );
                      })}
                    </div>
                  </CardContent>
                </Card>
              </>
            )}

            {/* Selected Endpoint Detail */}
            {currentEndpoint && (
              <EndpointDetail
                endpoint={currentEndpoint}
                isOpen={true}
                onToggle={() => setSelectedEndpoint(null)}
              />
            )}
          </main>
        </div>
      </div>

      {/* History Dialog */}
      <Dialog open={showHistory} onOpenChange={setShowHistory}>
        <DialogContent className="max-w-2xl max-h-[80vh]">
          <DialogHeader>
            <DialogTitle>Request History</DialogTitle>
            <DialogDescription>
              Recent API requests made through Try It Out
            </DialogDescription>
          </DialogHeader>
          <ScrollArea className="max-h-[60vh]">
            <div className="space-y-3 pt-4">
              {responseHistory.length === 0 ? (
                <p className="text-center text-muted-foreground py-8">
                  No requests yet. Use &quot;Try it out&quot; to make requests.
                </p>
              ) : (
                responseHistory.map((entry, idx) => (
                  <Card key={idx}>
                    <CardContent className="p-3">
                      <div className="flex items-center gap-3 mb-2">
                        <MethodBadge method={entry.method} />
                        <code className="text-sm font-mono truncate">{entry.endpoint}</code>
                        <Badge 
                          variant="outline"
                          className={
                            entry.result.status >= 200 && entry.result.status < 300
                              ? 'bg-emerald-500/10 text-emerald-600'
                              : 'bg-red-500/10 text-red-600'
                          }
                        >
                          {entry.result.status}
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {entry.result.timestamp.toLocaleString()}
                      </p>
                    </CardContent>
                  </Card>
                ))
              )}
            </div>
          </ScrollArea>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Export individual components for reuse
export { MethodBadge, JsonViewer, CodeSnippet, TryItOutPanel };
export default SwaggerUI;
