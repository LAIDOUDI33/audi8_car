'use client';

import React, { useState, useRef, useEffect, useCallback } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Bot,
  User,
  Send,
  Trash2,
  Download,
  Shield,
  AlertTriangle,
  Lock,
  Eye,
  Search,
  Zap,
  FileWarning,
  Network,
  KeyRound,
  Globe,
  Terminal,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Sparkles,
  MessageSquare,
  Clock,
  Activity,
} from 'lucide-react';

// Types
export interface SecurityMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: Date;
  type?: 'text' | 'code' | 'alert' | 'analysis';
}

export interface SuggestedPrompt {
  id: string;
  text: string;
  icon: React.ReactNode;
  category: 'vulnerability' | 'threat' | 'compliance' | 'analysis';
}

export interface SecurityAssistantProps {
  className?: string;
  compact?: boolean;
}

// Mock AI Responses based on query patterns
const mockResponses: Record<string, string> = {
  vulnerability: `## 🔍 Critical Vulnerability Analysis

### Summary
Found **3 critical** and **7 high** severity vulnerabilities in your environment.

### Critical Findings

| Vulnerability | Severity | Affected Assets | Status |
|--------------|----------|-----------------|--------|
| CVE-2024-1234 (SQL Injection) | **Critical** | web-server-01, api-gateway | Open |
| CVE-2024-5678 (RCE) | **Critical** | legacy-app-03 | Patching |
| Misconfigured AWS S3 Bucket | **High** | storage-bucket-prod | Open |

### Recommended Actions

1. **Immediate**: Apply security patches for CVE-2024-1234 within 24 hours
2. **Short-term**: Implement WAF rules to block exploit attempts
3. **Long-term**: Migrate legacy-app-03 to containerized architecture

\`\`\`bash
# Quick remediation command for SQL injection prevention
npm install helmet --save
# Configure CSP headers in your application
\`\`\`

> ⚠️ **Risk Score**: 9.2/10 - Immediate action required`,
  
  attack: `## 🎯 Attack Path Analysis

### Identified Attack Vectors

#### Path 1: Credential Theft → Lateral Movement → Data Exfiltration
\`\`\`
[Phishing Email] → [Credential Capture] → [VPN Access] 
    → [Domain Admin] → [Database Access] → [Data Exfil]
\`\`\`

**Probability**: High (78%) | **Impact**: Critical

#### Path 2: Supply Chain Compromise
\`\`\`
[Compromised Dependency] → [Build Server] → [Production Deploy]
    → [Backdoor Access] → [Persistent Threat]
\`\`\`

**Probability**: Medium (45%) | **Impact**: Critical

### Key Weaknesses Exploited
- 🔄 Unenforced MFA on VPN endpoints
- 🔑 Over-privileged service accounts
- 🌐 Exposed management interfaces
- 📦 Unsigned build artifacts

### Mitigation Recommendations
1. Implement zero-trust architecture
2. Deploy deception technology
3. Enable just-in-time privileged access`,

  compliance: `## 📋 Compliance Status Report

### Overall Score: **87%** ✅

| Framework | Status | Score | Issues |
|-----------|--------|-------|--------|
| SOC 2 Type II | ✅ Compliant | 94% | 2 minor |
| GDPR | ⚠️ Attention | 82% | 5 open |
| HIPAA | ✅ Compliant | 91% | 1 minor |
| PCI-DSS | ❌ Gap Found | 73% | 8 critical |
| ISO 27001 | ✅ Compliant | 89% | 3 minor |

### Priority Remediation Items

#### PCI-DSS Gaps (Critical)
1. **Requirement 3**: Encrypt cardholder data at rest
2. **Requirement 6**: Secure systems and applications
3. **Requirement 10**: Track access to network resources

### Next Audit Date: March 15, 2024

\`\`\`
Action Items:
├── Complete encryption rollout by Feb 28
├── Update vulnerability scanner signatures
└── Schedule penetration testing
\`\`\``,

  threat: `## 🚨 Threat Intelligence Feed

### Active Threats Monitoring

#### 🎯 APT-29 (Cozy Bear)
- **Status**: Active Campaign
- **Target Sector**: Financial Services, Healthcare
- **Indicators**: 12 IOCs detected in logs
- **Recommendation**: Block associated IP ranges

#### 💀 Ransomware: LockBit 3.0
- **Threat Level**: Elevated
- **Attack Vector**: Phishing + RDP brute force
- **Your Exposure**: Medium (2 systems vulnerable)

### Today's Security Events
- **1,247** blocked phishing attempts
- **89** malware detections quarantined
- **3** suspicious login attempts flagged
- **15** firewall rule violations

### Threat Actors Tracking
| Actor | Capability | Intent | Last Seen |
|-------|------------|--------|-----------|
| APT-29 | Advanced | Espionage | 2 hours ago |
| Conti | Moderate | Financial | 1 day ago |
| Lazarus | Advanced | Crypto theft | 3 days ago |`,

  default: `I'm your AI Security Assistant. I can help you with:

- 🔍 **Vulnerability Assessment** - Identify and prioritize security weaknesses
- 🎯 **Threat Analysis** - Analyze attack paths and threat vectors
- 📋 **Compliance Review** - Check status against security frameworks
- 🛡️ **Incident Response** - Guide through security incident handling
- 🔒 **Configuration Review** - Assess security configurations
- 📊 **Security Metrics** - View dashboards and KPIs

Try asking me about:
- "Show critical vulnerabilities"
- "Analyze attack paths"
- "Check compliance status"
- "Recent security events"

How can I help secure your environment today?`,
};

// Suggested prompts for quick actions
const suggestedPrompts: SuggestedPrompt[] = [
  {
    id: '1',
    text: 'Show critical vulnerabilities',
    icon: <AlertTriangle className="h-4 w-4" />,
    category: 'vulnerability',
  },
  {
    id: '2',
    text: 'Analyze attack paths',
    icon: <Network className="h-4 w-4" />,
    category: 'threat',
  },
  {
    id: '3',
    text: 'Check compliance status',
    icon: <FileWarning className="h-4 w-4" />,
    category: 'compliance',
  },
  {
    id: '4',
    text: 'Review recent threats',
    icon: <Shield className="h-4 w-4" />,
    category: 'threat',
  },
  {
    id: '5',
    text: 'Security posture summary',
    icon: <Activity className="h-4 w-4" />,
    category: 'analysis',
  },
  {
    id: '6',
    text: 'Access control audit',
    icon: <KeyRound className="h-4 w-4" />,
    category: 'compliance',
  },
];

// Initial welcome messages
const initialMessages: SecurityMessage[] = [
  {
    id: 'welcome',
    role: 'assistant',
    content: mockResponses.default,
    timestamp: new Date(Date.now() - 60000),
    type: 'text',
  },
];

// Helper function to get response based on user input
function getAIResponse(input: string): string {
  const lowerInput = input.toLowerCase();
  
  if (lowerInput.includes('vulnerability') || lowerInput.includes('critical') || lowerInput.includes('cve')) {
    return mockResponses.vulnerability;
  }
  if (lowerInput.includes('attack') || lowerInput.includes('path') || lowerInput.includes('vector')) {
    return mockResponses.attack;
  }
  if (lowerInput.includes('compliance') || lowerInput.includes('audit') || lowerInput.includes('access control')) {
    return mockResponses.compliance;
  }
  if (lowerInput.includes('threat') || lowerInput.includes('incident') || lowerInput.includes('security event')) {
    return mockResponses.threat;
  }
  if (lowerInput.includes('posture') || lowerInput.includes('summary') || lowerInput.includes('overview')) {
    return `## 📊 Security Posture Summary

### Overall Security Score: **78/100** 🟡

#### Domain Breakdown

| Domain | Score | Trend | Status |
|--------|-------|-------|--------|
| Identity & Access | 82 | ↑ +5 | Good |
| Network Security | 71 | ↓ -2 | Needs Work |
| Endpoint Protection | 85 | ↑ +3 | Good |
| Data Protection | 68 | ↓ -4 | At Risk |
| Cloud Security | 74 | — | Fair |

### Key Metrics
- ✅ **95%** of assets have antivirus installed
- ⚠️ **23%** of systems missing latest patches
- 🔴 **8** critical alerts awaiting response
- 📈 **MTTR**: 4.2 hours (target: <2 hours)

### Top Priorities This Week
1. Complete patching cycle for critical servers
2. Review and update data classification policies
3. Implement additional network segmentation`;
  }
  
  // Default intelligent response
  return `## Analysis Complete

Based on your query about **"${input}"**, here's what I found:

### Key Insights
- Your security team has addressed **156** issues this month
- Current risk exposure is **below industry average**
- No immediate critical threats detected

### Recommendations
1. Continue monitoring the security dashboard
2. Schedule a detailed review with your security team
3. Consider implementing automated response playbooks

Would you like me to dive deeper into any specific area?`;
}

// Simple markdown renderer component
function MarkdownRenderer({ content }: { content: string }) {
  const renderContent = () => {
    const lines = content.split('\n');
    return lines.map((line, index) => {
      // Headers
      if (line.startsWith('### ')) {
        return (
          <h3 key={index} className="text-lg font-semibold mt-4 mb-2 text-primary">
            {line.replace('### ', '')}
          </h3>
        );
      }
      if (line.startsWith('## ')) {
        return (
          <h2 key={index} className="text-xl font-bold mt-4 mb-2 text-primary">
            {line.replace('## ', '')}
          </h2>
        );
      }
      if (line.startsWith('# ')) {
        return (
          <h1 key={index} className="text-2xl font-bold mt-4 mb-2">
            {line.replace('# ', '')}
          </h1>
        );
      }

      // Code blocks
      if (line.startsWith('```')) {
        return null; // Handle separately
      }

      // Tables
      if (line.startsWith('|') && line.endsWith('|')) {
        const cells = line.split('|').filter(c => c.trim());
        const isHeader = index > 0 && lines[index - 1].includes('---');
        return (
          <tr key={index}>
            {cells.map((cell, i) => (
              <td
                key={i}
                className={`px-3 py-2 text-sm ${
                  isHeader ? 'font-medium border-t' : ''
                }`}
              >
                {cell.trim()}
              </td>
            ))}
          </tr>
        );
      }
      if (line.includes('---')) {
        return null;
      }

      // Blockquotes
      if (line.startsWith('> ')) {
        return (
          <blockquote
            key={index}
            className="border-l-4 border-primary/50 pl-4 py-2 my-2 bg-muted/50 rounded-r"
          >
            {renderInlineMarkdown(line.slice(2))}
          </blockquote>
        );
      }

      // Lists
      if (line.match(/^\d+\.\s/)) {
        return (
          <li key={index} className="ml-6 list-decimal py-0.5">
            {renderInlineMarkdown(line.replace(/^\d+\.\s/, ''))}
          </li>
        );
      }
      if (line.startsWith('- ') || line.startsWith('* ')) {
        return (
          <li key={index} className="ml-6 list-disc py-0.5">
            {renderInlineMarkdown(line.replace(/^[-*]\s/, ''))}
          </li>
        );
      }

      // Empty lines
      if (line.trim() === '') {
        return <div key={index} className="h-2" />;
      }

      // Regular paragraphs
      return (
        <p key={index} className="py-0.5 leading-relaxed">
          {renderInlineMarkdown(line)}
        </p>
      );
    });
  };

  const renderInlineMarkdown = (text: string): React.ReactNode => {
    const parts: React.ReactNode[] = [];
    let remaining = text;
    let key = 0;

    while (remaining.length > 0) {
      // Bold
      const boldMatch = remaining.match(/\*\*(.+?)\*\*/);
      // Italic
      const italicMatch = remaining.match(/\*(.+?)\*/);
      // Inline code
      const codeMatch = remaining.match(/`(.+?)`/);

      let earliestMatch:
        | { type: string; content: string; index: number }
        | undefined;

      if (boldMatch && (earliestMatch === undefined || boldMatch.index! < earliestMatch.index)) {
        earliestMatch = { type: 'bold', content: boldMatch[1], index: boldMatch.index! };
      }
      if (italicMatch && (earliestMatch === undefined || italicMatch.index! < earliestMatch.index)) {
        earliestMatch = { type: 'italic', content: italicMatch[1], index: italicMatch.index! };
      }
      if (codeMatch && (earliestMatch === undefined || codeMatch.index! < earliestMatch.index)) {
        earliestMatch = { type: 'code', content: codeMatch[1], index: codeMatch.index! };
      }

      if (earliestMatch) {
        if (earliestMatch.index > 0) {
          parts.push(<span key={key++}>{remaining.slice(0, earliestMatch.index)}</span>);
        }
        switch (earliestMatch.type) {
          case 'bold':
            parts.push(
              <strong key={key++} className="font-semibold">
                {earliestMatch.content}
              </strong>
            );
            break;
          case 'italic':
            parts.push(
              <em key={key++}>{earliestMatch.content}</em>
            );
            break;
          case 'code':
            parts.push(
              <code
                key={key++}
                className="bg-muted px-1.5 py-0.5 rounded text-sm font-mono"
              >
                {earliestMatch.content}
              </code>
            );
            break;
        }
        remaining =
          remaining.slice(0, earliestMatch.index) +
          remaining.slice(earliestMatch.index + earliestMatch.content.length + (earliestMatch.type === 'bold' ? 4 : 2));
        remaining = remaining.slice(earliestMatch.index + (earliestMatch.type === 'bold' ? 4 : 2));
      } else {
        parts.push(<span key={key++}>{remaining}</span>);
        remaining = '';
      }
    }

    return parts;
  };

  // Extract and render code blocks
  const codeBlockRegex = /```(\w*)\n([\s\S]*?)```/g;
  const codeBlocks: { language: string; code: string; index: number }[] = [];
  let match;
  while ((match = codeBlockRegex.exec(content)) !== null) {
    codeBlocks.push({
      language: match[1],
      code: match[2],
      index: match.index,
    });
  }

  // Split content by code blocks
  const segments: { type: 'text' | 'code'; content: string; language?: string }[] = [];
  let lastIndex = 0;

  codeBlocks.forEach((block) => {
    if (block.index > lastIndex) {
      segments.push({
        type: 'text',
        content: content.slice(lastIndex, block.index),
      });
    }
    segments.push({
      type: 'code',
      content: block.code,
      language: block.language,
    });
    lastIndex = block.index + block.code.length + block.language.length + 7; // ```lang\n + ```
  });

  if (lastIndex < content.length) {
    segments.push({ type: 'text', content: content.slice(lastIndex) });
  }

  if (segments.length === 0) {
    segments.push({ type: 'text', content });
  }

  return (
    <div className="prose prose-sm dark:prose-invert max-w-none">
      {segments.map((segment, idx) => {
        if (segment.type === 'code') {
          return (
            <pre
              key={idx}
              className="bg-muted p-3 rounded-md my-3 overflow-x-auto text-sm"
            >
              <code className="font-mono">{(segment as { type: string; content: string; language?: string; code?: string }).code || segment.content}</code>
            </pre>
          );
        }
        
        // Check if segment contains table
        const hasTable = segment.content.includes('|');
        
        if (hasTable && segment.content.includes('---')) {
          const renderedLines = renderContent();
          return (
            <div key={idx}>
              {/* Filter out table rows from regular rendering */}
              {React.Children.map(renderedLines, (child) => {
                if (React.isValidElement(child) && Array.isArray((child.props as Record<string, unknown>).children) && ((child.props as Record<string, unknown>).children as Array<unknown>)?.some?.((c: unknown) => {
                  const str = typeof c === 'string' ? c : JSON.stringify(c);
                  return str.includes('|');
                })) {
                  return (
                    <div className="overflow-x-auto my-3">
                      <table className="w-full border-collapse">
                        <tbody>{child}</tbody>
                      </table>
                    </div>
                  );
                }
                return child;
              })}
            </div>
          );
        }
        
        return <div key={idx}>{renderContent()}</div>;
      })}
    </div>
  );
}

// Typing indicator component
function TypingIndicator() {
  return (
    <div className="flex items-center gap-2 px-4 py-3">
      <div className="flex gap-1">
        <span
          className="w-2 h-2 bg-primary rounded-full animate-bounce"
          style={{ animationDelay: '0ms' }}
        />
        <span
          className="w-2 h-2 bg-primary rounded-full animate-bounce"
          style={{ animationDelay: '150ms' }}
        />
        <span
          className="w-2 h-2 bg-primary rounded-full animate-bounce"
          style={{ animationDelay: '300ms' }}
        />
      </div>
      <span className="text-sm text-muted-foreground">Analyzing...</span>
    </div>
  );
}

// Message bubble component
function MessageBubble({ message, isCompact }: { message: SecurityMessage; isCompact: boolean }) {
  const [copied, setCopied] = useState(false);
  const isUser = message.role === 'user';

  const handleCopy = useCallback(() => {
    navigator.clipboard.writeText(message.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }, [message.content]);

  const formatTime = (date: Date) => {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  return (
    <div
      className={`flex gap-3 group ${isUser ? 'flex-row-reverse' : ''}`}
    >
      {/* Avatar */}
      <div
        className={`flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center ${
          isUser
            ? 'bg-primary text-primary-foreground'
            : 'bg-muted text-muted-foreground'
        }`}
      >
        {isUser ? <User className="w-4 h-4" /> : <Bot className="w-4 h-4" />}
      </div>

      {/* Message Content */}
      <div className={`flex flex-col gap-1 max-w-[80%] ${isUser ? 'items-end' : 'items-start'}`}>
        <div
          className={`rounded-2xl px-4 py-3 ${
            isUser
              ? 'bg-primary text-primary-foreground'
              : 'bg-muted border'
          }`}
        >
          {isUser ? (
            <p className="text-sm whitespace-pre-wrap">{message.content}</p>
          ) : (
            <div className="text-sm">
              <MarkdownRenderer content={message.content} />
            </div>
          )}
        </div>

        {/* Message Meta */}
        <div
          className={`flex items-center gap-2 px-1 opacity-0 group-hover:opacity-100 transition-opacity ${
            isUser ? 'justify-end flex-row-reverse' : ''
          }`}
        >
          <span className="text-xs text-muted-foreground flex items-center gap-1">
            <Clock className="w-3 h-3" />
            {formatTime(message.timestamp)}
          </span>
          {!isUser && (
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-6 w-6"
                    onClick={handleCopy}
                  >
                    {copied ? (
                      <Check className="w-3 h-3 text-green-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Copy message</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          )}
        </div>
      </div>
    </div>
  );
}

// Main Security Assistant Component
export function SecurityAssistant({
  className = '',
  compact = false,
}: SecurityAssistantProps) {
  const [messages, setMessages] = useState<SecurityMessage[]>(initialMessages);
  const [inputValue, setInputValue] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(!compact);
  const [showScrollButton, setShowScrollButton] = useState(false);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const scrollAreaRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  // Scroll to bottom function (defined before useEffect to avoid hoisting issues)
  const scrollToBottom = useCallback(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, []);

  // Auto-scroll to bottom when new messages arrive
  useEffect(() => {
    scrollToBottom();
  }, [messages, isLoading, scrollToBottom]);

  // Handle scroll to show/hide scroll button
  const handleScroll = useCallback(() => {
    if (!scrollAreaRef.current) return;
    const { scrollTop, scrollHeight, clientHeight } = scrollAreaRef.current;
    setShowScrollButton(scrollHeight - scrollTop - clientHeight > 100);
  }, []);

  // Send message handler
  const handleSendMessage = async (content?: string) => {
    const messageContent = content || inputValue.trim();
    if (!messageContent || isLoading) return;

    // Add user message
    const userMessage: SecurityMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      content: messageContent,
      timestamp: new Date(),
      type: 'text',
    };

    setMessages((prev) => [...prev, userMessage]);
    setInputValue('');
    setIsLoading(true);
    setShowSuggestions(false);

    // Simulate AI processing delay
    await new Promise((resolve) => setTimeout(resolve, 1000 + Math.random() * 1500));

    // Add AI response
    const aiResponse: SecurityMessage = {
      id: `ai-${Date.now()}`,
      role: 'assistant',
      content: getAIResponse(messageContent),
      timestamp: new Date(),
      type: 'text',
    };

    setMessages((prev) => [...prev, aiResponse]);
    setIsLoading(false);
  };

  // Handle suggested prompt click
  const handleSuggestionClick = (prompt: SuggestedPrompt) => {
    handleSendMessage(prompt.text);
  };

  // Clear conversation
  const handleClearConversation = () => {
    setMessages(initialMessages);
    setShowSuggestions(true);
  };

  // Export conversation as JSON
  const handleExportConversation = () => {
    const exportData = {
      title: 'SECURITI AI Security Assistant Conversation',
      exportedAt: new Date().toISOString(),
      messageCount: messages.length,
      messages: messages.map((m) => ({
        ...m,
        timestamp: m.timestamp.toISOString(),
      })),
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-conversation-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Handle keyboard shortcuts
  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  // Get category color for suggestions
  const getCategoryColor = (category: SuggestedPrompt['category']) => {
    switch (category) {
      case 'vulnerability':
        return 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/20';
      case 'threat':
        return 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20';
      case 'compliance':
        return 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20';
      case 'analysis':
        return 'bg-green-500/10 text-green-600 dark:text-green-400 border-green-500/20';
      default:
        return 'bg-muted text-muted-foreground';
    }
  };

  return (
    <Card
      className={`flex flex-col ${compact ? 'h-[500px]' : 'h-[700px]'} w-full ${className}`}
    >
      {/* Header */}
      <CardHeader className="pb-3 px-4 sm:px-6">
        <div className="flex items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-base sm:text-lg">
            <div className="relative">
              <Shield className="w-5 h-5 sm:w-6 sm:h-6 text-primary" />
              <Sparkles className="w-3 h-3 absolute -top-1 -right-1 text-yellow-500" />
            </div>
            <span>AI Security Assistant</span>
            <Badge variant="secondary" className="text-xs hidden sm:inline-flex">
              <Zap className="w-3 h-3 mr-1" />
              SECURITI AI
            </Badge>
          </CardTitle>

          <div className="flex items-center gap-1">
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-8 w-8"
                    onClick={handleExportConversation}
                  >
                    <Download className="w-4 h-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Export conversation</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-8 w-8 text-destructive hover:text-destructive"
                    onClick={handleClearConversation}
                  >
                    <Trash2 className="w-4 h-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Clear conversation</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          </div>
        </div>
      </CardHeader>

      <Separator />

      {/* Messages Area */}
      <CardContent className="flex-1 p-0 overflow-hidden">
        <div
          ref={scrollAreaRef}
          onScroll={handleScroll}
          className="h-full overflow-y-auto"
        >
          <div className="p-4 space-y-4">
            {messages.map((message) => (
              <MessageBubble
                key={message.id}
                message={message}
                isCompact={compact}
              />
            ))}

            {isLoading && (
              <div className="flex gap-3">
                <div className="flex-shrink-0 w-8 h-8 rounded-full bg-muted flex items-center justify-center">
                  <Bot className="w-4 h-4 text-muted-foreground" />
                </div>
                <TypingIndicator />
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>
        </div>

        {/* Scroll to bottom button */}
        {showScrollButton && (
          <Button
            variant="outline"
            size="sm"
            className="absolute bottom-24 left-1/2 -translate-x-1/2 rounded-full shadow-lg"
            onClick={scrollToBottom}
          >
            <ChevronDown className="w-4 h-4 mr-1" />
            Latest
          </Button>
        )}

        {/* Suggestions */}
        {showSuggestions && !isLoading && (
          <div className="px-4 pb-4">
            <Separator className="mb-4" />
            <p className="text-xs text-muted-foreground mb-3 flex items-center gap-1">
              <Sparkles className="w-3 h-3" />
              Suggested queries
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {suggestedPrompts.map((prompt) => (
                <Button
                  key={prompt.id}
                  variant="outline"
                  className="h-auto py-2.5 px-3 justify-start text-left gap-2 text-sm"
                  onClick={() => handleSuggestionClick(prompt)}
                >
                  <span className="text-primary">{prompt.icon}</span>
                  <span className="truncate">{prompt.text}</span>
                  <Badge
                    variant="outline"
                    className={`ml-auto text-[10px] ${getCategoryColor(prompt.category)}`}
                  >
                    {prompt.category}
                  </Badge>
                </Button>
              ))}
            </div>
          </div>
        )}
      </CardContent>

      <Separator />

      {/* Input Area */}
      <div className="p-4">
        <div className="flex gap-2">
          <div className="relative flex-1">
            <Input
              ref={inputRef}
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask about vulnerabilities, threats, compliance..."
              disabled={isLoading}
              className="pr-12"
            />
            <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
              {!showSuggestions && !isLoading && messages.length > 1 && (
                <TooltipProvider>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7"
                        onClick={() => setShowSuggestions(true)}
                      >
                        <ChevronUp className="w-4 h-4" />
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>Show suggestions</TooltipContent>
                  </Tooltip>
                </TooltipProvider>
              )}
            </div>
          </div>
          <Button
            size="icon"
            onClick={() => handleSendMessage()}
            disabled={!inputValue.trim() || isLoading}
            className="shrink-0"
          >
            <Send className="w-4 h-4" />
          </Button>
        </div>
        <p className="text-[10px] text-muted-foreground mt-2 text-center">
          <Lock className="w-3 h-3 inline mr-1" />
          Conversations are encrypted and processed securely
        </p>
      </div>
    </Card>
  );
}

export default SecurityAssistant;
