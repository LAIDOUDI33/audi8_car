'use client';

/**
 * Ticket Integration Component - Jira/ServiceNow/Webhook Integration
 * 
 * Provides a complete UI for:
 * - Provider configuration (Jira, ServiceNow, Generic Webhook)
 * - Connection testing
 * - Ticket creation (bulk and single)
 * - Ticket status dashboard
 */

import React, { useState, useCallback, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Progress } from '@/components/ui/progress';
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
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  CheckCircle2,
  XCircle,
  Loader2,
  ExternalLink,
  RefreshCw,
  Settings,
  Ticket as TicketIcon,
  AlertTriangle,
  Info,
  Plug,
  Webhook,
  Building2,
  Copy,
  Eye,
  Plus,
  Trash2,
  Save,
  TestTube,
  Send
} from 'lucide-react';

// Types
interface IntegrationConfig {
  id?: string;
  provider: 'JIRA' | 'SERVICENOW' | 'GENERIC_WEBHOOK';
  name: string;
  isActive: boolean;
  config: Record<string, string>;
}

interface TicketData {
  id: string;
  externalId: string;
  externalUrl?: string;
  title: string;
  status: string;
  priority: string;
  severity?: string;
  createdAt: string;
  lastSyncedAt?: string;
  syncStatus: string;
}

interface VulnerabilityItem {
  id: string;
  title: string;
  severity: string;
  cvssScore?: number;
  asset?: { hostname?: string; ipAddress?: string };
}

// Jira default config
const defaultJiraConfig = {
  url: '',
  email: '',
  apiToken: '',
  projectKey: '',
  issueType: 'Bug',
  defaultAssignee: '',
  labelPrefix: 'security-vuln-'
};

// ServiceNow default config
const defaultServiceNowConfig = {
  instanceUrl: '',
  username: '',
  password: '',
  table: 'incident',
  assignmentGroup: '',
  cmdbCiLookup: 'false'
};

// Generic webhook default config
const defaultWebhookConfig = {
  webhookUrl: '',
  authMethod: 'none',
  authToken: '',
  headers: '{}',
  payloadTemplate: ''
};

export function TicketIntegration() {
  // State
  const [activeTab, setActiveTab] = useState<'jira' | 'servicenow' | 'webhook'>('jira');
  const [integrations, setIntegrations] = useState<IntegrationConfig[]>([]);
  const [tickets, setTickets] = useState<TicketData[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityItem[]>([]);
  
  // Form states
  const [jiraConfig, setJiraConfig] = useState<Record<string, string>>(defaultJiraConfig);
  const [servicenowConfig, setServicenowConfig] = useState<Record<string, string>>(defaultServiceNowConfig);
  const [webhookConfig, setWebhookConfig] = useState<Record<string, string>>(defaultWebhookConfig);
  
  // UI states
  const [testingConnection, setTestingConnection] = useState(false);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string; details?: Record<string, unknown> } | null>(null);
  const [saving, setSaving] = useState(false);
  const [creatingTickets, setCreatingTickets] = useState(false);
  const [createProgress, setCreateProgress] = useState(0);
  const [syncing, setSyncing] = useState(false);
  
  // Selection states
  const [selectedVulns, setSelectedVulns] = useState<string[]>([]);
  const [previewDialogOpen, setPreviewDialogOpen] = useState(false);
  const [ticketPreview, setTicketPreview] = useState<string>('');

  // Load integrations on mount
  useEffect(() => {
    loadIntegrations();
    loadVulnerabilities();
    loadTickets();
  }, []);

  const loadIntegrations = async () => {
    try {
      const res = await fetch('/api/integrations');
      if (res.ok) {
        const data = await res.json();
        if (data.success && data.data) {
          setIntegrations(data.data.map((int: IntegrationConfig) => ({
            ...int,
            config: typeof int.config === 'string' ? JSON.parse(int.config) : int.config
          })));
        }
      }
    } catch (error) {
      console.error('Failed to load integrations:', error);
    }
  };

  const loadVulnerabilities = async () => {
    try {
      const res = await fetch('/api/vulnerabilities?limit=50');
      if (res.ok) {
        const data = await res.json();
        if (data.success && data.data) {
          setVulnerabilities(data.data.vulnerabilities || data.data);
        }
      }
    } catch (error) {
      console.error('Failed to load vulnerabilities:', error);
    }
  };

  const loadTickets = async () => {
    try {
      const res = await fetch('/api/integrations');
      if (res.ok) {
        const data = await res.json();
        if (data.success && data.data) {
          // Extract tickets from integrations
          const allTickets: TicketData[] = [];
          data.data.forEach((int: IntegrationConfig & { tickets?: TicketData[] }) => {
            if (int.tickets) {
              allTickets.push(...int.tickets);
            }
          });
          setTickets(allTickets.slice(0, 20));
        }
      }
    } catch (error) {
      console.error('Failed to load tickets:', error);
    }
  };

  // Test connection handler
  const handleTestConnection = async (provider: string, config: Record<string, string>) => {
    setTestingConnection(true);
    setTestResult(null);

    try {
      const res = await fetch(`/api/integrations/${provider}/test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ config })
      });

      const data = await res.json();
      setTestResult({
        success: data.success,
        message: data.message || data.error || 'Test completed',
        details: data.details
      });
    } catch (error) {
      setTestResult({
        success: false,
        message: 'Failed to test connection',
        details: { error: String(error) }
      });
    } finally {
      setTestingConnection(false);
    }
  };

  // Save integration handler
  const handleSaveIntegration = async (provider: string, name: string, config: Record<string, string>) => {
    setSaving(true);

    try {
      const existingIntegration = integrations.find(i => i.provider === provider.toUpperCase() as any);
      
      let res;
      if (existingIntegration?.id) {
        // Update existing
        res = await fetch(`/api/integrations/${provider}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: existingIntegration.id, name, config })
        });
      } else {
        // Create new
        res = await fetch('/api/integrations', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ 
            provider: provider.toUpperCase(), 
            name, 
            config,
            syncEnabled: true 
          })
        });
      }

      const data = await res.json();
      if (data.success) {
        await loadIntegrations();
        alert(`Integration saved successfully!`);
      } else {
        alert(`Error: ${data.error}`);
      }
    } catch (error) {
      alert(`Failed to save integration: ${error}`);
    } finally {
      setSaving(false);
    }
  };

  // Create tickets handler
  const handleCreateTickets = async () => {
    if (selectedVulns.length === 0) {
      alert('Please select at least one vulnerability');
      return;
    }

    setCreatingTickets(true);
    setCreateProgress(0);

    try {
      const provider = activeTab.toUpperCase();
      const res = await fetch(`/api/integrations/${activeTab}/tickets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vulnerabilityIds: selectedVulns })
      });

      const data = await res.json();
      setCreateProgress(100);

      if (data.success || data.data?.created?.length > 0) {
        alert(`${data.message || `Created ${data.data?.created?.length || 0} tickets`}`);
        setSelectedVulns([]);
        await loadTickets();
      } else {
        alert(`Error creating tickets: ${data.error}`);
      }
    } catch (error) {
      alert(`Failed to create tickets: ${error}`);
    } finally {
      setTimeout(() => {
        setCreatingTickets(false);
        setCreateProgress(0);
      }, 1500);
    }
  };

  // Sync tickets handler
  const handleSyncTickets = async () => {
    setSyncing(true);

    try {
      const res = await fetch(`/api/integrations/${activeTab}/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });

      const data = await res.json();
      if (data.success) {
        alert(data.message);
        await loadTickets();
      } else {
        alert(`Sync error: ${data.error}`);
      }
    } catch (error) {
      alert(`Failed to sync: ${error}`);
    } finally {
      setSyncing(false);
    }
  };

  // Preview ticket before creation
  const handlePreviewTicket = (vulnId: string) => {
    const vuln = vulnerabilities.find(v => v.id === vulnId);
    if (!vuln) return;

    const preview = generateTicketPreview(vuln);
    setTicketPreview(preview);
    setPreviewDialogOpen(true);
  };

  const generateTicketPreview = (vuln: VulnerabilityItem): string => {
    return `## Security Vulnerability Report

**Source:** SECURITI Security Platform  
**ID:** ${vuln.id}  
**Date:** ${new Date().toISOString().split('T')[0]}  

### Vulnerability Details
- **Title:** ${vuln.title}
- **Severity:** ${vuln.severity}
- **CVSS Score:** ${vuln.cvssScore || 'N/A'}

### Affected Asset
- **Host:** ${vuln.asset?.hostname || vuln.asset?.ipAddress || 'Unknown'}
- **IP Address:** ${vuln.asset?.ipAddress || 'N/A'}

### Description
Full vulnerability description will be included here with evidence and remediation steps.

---
*Automatically generated by SECURITI Platform*`;
  };

  // Toggle vulnerability selection
  const toggleVulnSelection = (id: string) => {
    setSelectedVulns(prev =>
      prev.includes(id) ? prev.filter(v => v !== id) : [...prev, id]
    );
  };

  // Get status badge color
  const getStatusColor = (status: string): string => {
    switch (status.toLowerCase()) {
      case 'open':
      case 'new':
        return 'bg-blue-500';
      case 'in progress':
        return 'bg-yellow-500';
      case 'resolved':
        return 'bg-green-500';
      case 'closed':
        return 'bg-gray-500';
      case 'delivered':
        return 'bg-purple-500';
      default:
        return 'bg-gray-400';
    }
  };

  // Get severity badge variant
  const getSeverityVariant = (severity: string): 'default' | 'destructive' | 'secondary' | 'outline' => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL':
        return 'destructive';
      case 'HIGH':
        return 'destructive';
      case 'MEDIUM':
        return 'secondary';
      case 'LOW':
        return 'outline';
      default:
        return 'default';
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2">
            <Plug className="w-6 h-6" />
            Ticket Integrations
          </h2>
          <p className="text-muted-foreground mt-1">
            Connect to Jira, ServiceNow, or webhooks for automated ticket creation
          </p>
        </div>
        <Button variant="outline" onClick={handleSyncTickets} disabled={syncing}>
          {syncing ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <RefreshCw className="w-4 h-4 mr-2" />}
          Sync Status
        </Button>
      </div>

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as any)}>
        <TabsList className="grid w-full grid-cols-3">
          <TabsTrigger value="jira" className="flex items-center gap-2">
            <Building2 className="w-4 h-4" />
            Jira
          </TabsTrigger>
          <TabsTrigger value="servicenow" className="flex items-center gap-2">
            <Settings className="w-4 h-4" />
            ServiceNow
          </TabsTrigger>
          <TabsTrigger value="webhook" className="flex items-center gap-2">
            <Webhook className="w-4 h-4" />
            Webhook
          </TabsTrigger>
        </TabsList>

        {/* Jira Configuration */}
        <TabsContent value="jira" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Jira Configuration</CardTitle>
              <CardDescription>
                Configure your Atlassian Jira instance for automatic issue creation
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="jira-url">Jira URL</Label>
                  <Input
                    id="jira-url"
                    placeholder="yourcompany.atlassian.net"
                    value={jiraConfig.url}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, url: e.target.value }))}
                  />
                  <p className="text-xs text-muted-foreground">Your Jira Cloud or Data Center URL</p>
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="jira-email">Email</Label>
                  <Input
                    id="jira-email"
                    type="email"
                    placeholder="security@company.com"
                    value={jiraConfig.email}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, email: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="jira-token">API Token</Label>
                  <Input
                    id="jira-token"
                    type="password"
                    placeholder="Your Jira API token"
                    value={jiraConfig.apiToken}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, apiToken: e.target.value }))}
                  />
                  <p className="text-xs text-muted-foreground">
                    Generate at id.atlassian.com/manage-profile/security/api-tokens
                  </p>
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="jira-project">Project Key</Label>
                  <Input
                    id="jira-project"
                    placeholder="SEC"
                    value={jiraConfig.projectKey}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, projectKey: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="jira-issue-type">Issue Type</Label>
                  <Select
                    value={jiraConfig.issueType}
                    onValueChange={(value) => setJiraConfig(prev => ({ ...prev, issueType: value }))}
                  >
                    <SelectTrigger id="jira-issue-type">
                      <SelectValue placeholder="Select issue type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="Bug">Bug</SelectItem>
                      <SelectItem value="Task">Task</SelectItem>
                      <SelectItem value="Story">Story</SelectItem>
                      <SelectItem value="Improvement">Improvement</SelectItem>
                      <SelectItem value="New Feature">New Feature</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="jira-assignee">Default Assignee</Label>
                  <Input
                    id="jira-assignee"
                    placeholder="username (optional)"
                    value={jiraConfig.defaultAssignee}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, defaultAssignee: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="jira-labels">Label Prefix</Label>
                  <Input
                    id="jira-labels"
                    placeholder="security-vuln-"
                    value={jiraConfig.labelPrefix}
                    onChange={(e) => setJiraConfig(prev => ({ ...prev, labelPrefix: e.target.value }))}
                  />
                  <p className="text-xs text-muted-foreground">
                    Labels will be: {jiraConfig.labelPrefix || 'security-vuln-'}critical, {jiraConfig.labelPrefix || 'security-vuln-'}high, etc.
                  </p>
                </div>
              </div>

              {/* Priority Mapping Info */}
              <div className="bg-muted p-3 rounded-lg">
                <p className="text-sm font-medium mb-2">Priority Mapping:</p>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-xs">
                  <span><Badge variant="destructive">Critical</Badge> → Highest</span>
                  <span><Badge variant="secondary">High</Badge> → High</span>
                  <span><Badge variant="outline">Medium</Badge> → Medium</span>
                  <span><Badge variant="outline">Low</Badge> → Low</span>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex gap-3 pt-4">
                <Button
                  onClick={() => handleTestConnection('jira', jiraConfig)}
                  disabled={testingConnection || !jiraConfig.url || !jiraConfig.email || !jiraConfig.apiToken}
                >
                  {testingConnection ? (
                    <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  ) : (
                    <TestTube className="w-4 h-4 mr-2" />
                  )}
                  Test Connection
                </Button>
                <Button
                  onClick={() => handleSaveIntegration('jira', 'Jira Integration', jiraConfig)}
                  disabled={saving}
                >
                  {saving ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <Save className="w-4 h-4 mr-2" />}
                  Save Configuration
                </Button>
              </div>

              {/* Test Result */}
              {testResult && (
                <div className={`p-4 rounded-lg border ${testResult.success ? 'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800' : 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800'}`}>
                  <div className="flex items-start gap-2">
                    {testResult.success ? (
                      <CheckCircle2 className="w-5 h-5 text-green-600 mt-0.5" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-600 mt-0.5" />
                    )}
                    <div>
                      <p className={`font-medium ${testResult.success ? 'text-green-800 dark:text-green-200' : 'text-red-800 dark:text-red-200'}`}>
                        {testResult.success ? 'Connection Successful!' : 'Connection Failed'}
                      </p>
                      <p className="text-sm mt-1">{testResult.message}</p>
                      {testResult.details && (
                        <pre className="text-xs mt-2 bg-background p-2 rounded overflow-auto max-h-32">
                          {JSON.stringify(testResult.details, null, 2)}
                        </pre>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ServiceNow Configuration */}
        <TabsContent value="servicenow" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>ServiceNow Configuration</CardTitle>
              <CardDescription>
                Configure your ServiceNow instance for incident/problem creation
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="sn-url">Instance URL</Label>
                  <Input
                    id="sn-url"
                    placeholder="yourcompany.service-now.com"
                    value={servicenowConfig.instanceUrl}
                    onChange={(e) => setServicenowConfig(prev => ({ ...prev, instanceUrl: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="sn-username">Username</Label>
                  <Input
                    id="sn-username"
                    placeholder="integration_user"
                    value={servicenowConfig.username}
                    onChange={(e) => setServicenowConfig(prev => ({ ...prev, username: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="sn-password">Password / OAuth Token</Label>
                  <Input
                    id="sn-password"
                    type="password"
                    placeholder="Password or access token"
                    value={servicenowConfig.password}
                    onChange={(e) => setServicenowConfig(prev => ({ ...prev, password: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="sn-table">Table</Label>
                  <Select
                    value={servicenowConfig.table}
                    onValueChange={(value) => setServicenowConfig(prev => ({ ...prev, table: value }))}
                  >
                    <SelectTrigger id="sn-table">
                      <SelectValue placeholder="Select table" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="incident">Incident</SelectItem>
                      <SelectItem value="problem">Problem</SelectItem>
                      <SelectItem value="change_request">Change Request</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="sn-assignment">Assignment Group</Label>
                  <Input
                    id="sn-assignment"
                    placeholder="Security Team (optional)"
                    value={servicenowConfig.assignmentGroup}
                    onChange={(e) => setServicenowConfig(prev => ({ ...prev, assignmentGroup: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2 flex items-end pb-2">
                  <div className="flex items-center space-x-2">
                    <Switch
                      id="sn-cmdb"
                      checked={servicenowConfig.cmdbCiLookup === 'true'}
                      onCheckedChange={(checked) => setServicenowConfig(prev => ({ ...prev, cmdbCiLookup: String(checked) }))}
                    />
                    <Label htmlFor="sn-cmdb">CMDB CI Lookup</Label>
                  </div>
                </div>
              </div>

              {/* Severity Mapping */}
              <div className="bg-muted p-3 rounded-lg">
                <p className="text-sm font-medium mb-2">Severity/Priority Mapping:</p>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-xs">
                  <span><Badge variant="destructive">Critical</Badge> → P1 (Critical)</span>
                  <span><Badge variant="secondary">High</Badge> → P2 (High)</span>
                  <span><Badge variant="outline">Medium</Badge> → P3 (Moderate)</span>
                  <span><Badge variant="outline">Low</Badge> → P4 (Low)</span>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex gap-3 pt-4">
                <Button
                  onClick={() => handleTestConnection('servicenow', servicenowConfig)}
                  disabled={testingConnection || !servicenowConfig.instanceUrl || !servicenowConfig.username || !servicenowConfig.password}
                >
                  {testingConnection ? (
                    <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  ) : (
                    <TestTube className="w-4 h-4 mr-2" />
                  )}
                  Test Connection
                </Button>
                <Button
                  onClick={() => handleSaveIntegration('servicenow', 'ServiceNow Integration', servicenowConfig)}
                  disabled={saving}
                >
                  {saving ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <Save className="w-4 h-4 mr-2" />}
                  Save Configuration
                </Button>
              </div>

              {/* Test Result */}
              {testResult && (
                <div className={`p-4 rounded-lg border ${testResult.success ? 'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800' : 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800'}`}>
                  <div className="flex items-start gap-2">
                    {testResult.success ? (
                      <CheckCircle2 className="w-5 h-5 text-green-600 mt-0.5" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-600 mt-0.5" />
                    )}
                    <div>
                      <p className={`font-medium ${testResult.success ? 'text-green-800 dark:text-green-200' : 'text-red-800 dark:text-red-200'}`}>
                        {testResult.success ? 'Connection Successful!' : 'Connection Failed'}
                      </p>
                      <p className="text-sm mt-1">{testResult.message}</p>
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Webhook Configuration */}
        <TabsContent value="webhook" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Generic Webhook Configuration</CardTitle>
              <CardDescription>
                Configure a custom webhook endpoint for ticket/notification delivery
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="wh-url">Webhook URL</Label>
                  <Input
                    id="wh-url"
                    placeholder="https://your-webhook-endpoint.com/api/tickets"
                    value={webhookConfig.webhookUrl}
                    onChange={(e) => setWebhookConfig(prev => ({ ...prev, webhookUrl: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="wh-auth">Authentication Method</Label>
                  <Select
                    value={webhookConfig.authMethod}
                    onValueChange={(value) => setWebhookConfig(prev => ({ ...prev, authMethod: value }))}
                  >
                    <SelectTrigger id="wh-auth">
                      <SelectValue placeholder="Select auth method" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">None</SelectItem>
                      <SelectItem value="bearer">Bearer Token</SelectItem>
                      <SelectItem value="basic">Basic Auth</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                
                {(webhookConfig.authMethod === 'bearer' || webhookConfig.authMethod === 'basic') && (
                  <div className="space-y-2">
                    <Label htmlFor="wh-token">Auth Token / Credentials</Label>
                    <Input
                      id="wh-token"
                      type="password"
                      placeholder={webhookConfig.authMethod === 'bearer' ? 'Bearer token' : 'username:password'}
                      value={webhookConfig.authToken}
                      onChange={(e) => setWebhookConfig(prev => ({ ...prev, authToken: e.target.value }))}
                    />
                  </div>
                )}
                
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="wh-headers">Custom Headers (JSON)</Label>
                  <Textarea
                    id="wh-headers"
                    placeholder='{"X-Custom-Header": "value"}'
                    rows={3}
                    value={webhookConfig.headers}
                    onChange={(e) => setWebhookConfig(prev => ({ ...prev, headers: e.target.value }))}
                  />
                </div>
                
                <div className="space-y-2 md:col-span-2">
                  <Label htmlFor="wh-template">Payload Template (Optional)</Label>
                  <Textarea
                    id="wh-template"
                    placeholder='{"event": "vulnerability", "title": "{{title}}", "severity": "{{severity}}"}'
                    rows={5}
                    value={webhookConfig.payloadTemplate}
                    onChange={(e) => setWebhookConfig(prev => ({ ...prev, payloadTemplate: e.target.value }))}
                  />
                  <p className="text-xs text-muted-foreground">
                    Available variables: {'{{title}}'}, {'{{severity}}'}, {'{{description}}'}, {'{{cvssScore}}'}, {'{{vulnerabilityId}}'}, {'{{date}}'}
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="flex gap-3 pt-4">
                <Button
                  onClick={() => handleTestConnection('generic_webhook', webhookConfig)}
                  disabled={testingConnection || !webhookConfig.webhookUrl}
                >
                  {testingConnection ? (
                    <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  ) : (
                    <TestTube className="w-4 h-4 mr-2" />
                  )}
                  Test Connection
                </Button>
                <Button
                  onClick={() => handleSaveIntegration('GENERIC_WEBHOOK', 'Webhook Integration', webhookConfig)}
                  disabled={saving}
                >
                  {saving ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <Save className="w-4 h-4 mr-2" />}
                  Save Configuration
                </Button>
              </div>

              {/* Test Result */}
              {testResult && (
                <div className={`p-4 rounded-lg border ${testResult.success ? 'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800' : 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800'}`}>
                  <div className="flex items-start gap-2">
                    {testResult.success ? (
                      <CheckCircle2 className="w-5 h-5 text-green-600 mt-0.5" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-600 mt-0.5" />
                    )}
                    <div>
                      <p className={`font-medium ${testResult.success ? 'text-green-800 dark:text-green-200' : 'text-red-800 dark:text-red-200'}`}>
                        {testResult.success ? 'Webhook Delivered Successfully!' : 'Delivery Failed'}
                      </p>
                      <p className="text-sm mt-1">{testResult.message}</p>
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Ticket Creation Section */}
      <Separator />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Vulnerability Selection */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <AlertTriangle className="w-5 h-5" />
              Select Vulnerabilities
            </CardTitle>
            <CardDescription>
              Choose vulnerabilities to create tickets for ({selectedVulns.length} selected)
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ScrollArea className="h-[300px] border rounded-md p-2">
              {vulnerabilities.length === 0 ? (
                <div className="flex items-center justify-center h-full text-muted-foreground">
                  No vulnerabilities found
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-12"></TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead className="w-16">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {vulnerabilities.map((vuln) => (
                      <TableRow key={vuln.id}>
                        <TableCell>
                          <input
                            type="checkbox"
                            checked={selectedVulns.includes(vuln.id)}
                            onChange={() => toggleVulnSelection(vuln.id)}
                            className="rounded"
                          />
                        </TableCell>
                        <TableCell className="max-w-[200px] truncate">{vuln.title}</TableCell>
                        <TableCell>
                          <Badge variant={getSeverityVariant(vuln.severity)}>
                            {vuln.severity}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => handlePreviewTicket(vuln.id)}
                          >
                            <Eye className="w-4 h-4" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </ScrollArea>
            
            <div className="flex justify-between items-center mt-4">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setSelectedVulns(vulnerabilities.map(v => v.id))}
              >
                Select All
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={selectedVulns.length === 0}
                onClick={() => setSelectedVulns([])}
              >
                Clear
              </Button>
            </div>
            
            {creatingTickets && (
              <div className="mt-4 space-y-2">
                <Progress value={createProgress} />
                <p className="text-sm text-center text-muted-foreground">
                  Creating tickets...
                </p>
              </div>
            )}
            
            <Button
              className="w-full mt-4"
              onClick={handleCreateTickets}
              disabled={selectedVulns.length === 0 || creatingTickets}
            >
              {creatingTickets ? (
                <>
                  <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  Creating...
                </>
              ) : (
                <>
                  <Send className="w-4 h-4 mr-2" />
                  Create {selectedVulns.length > 0 ? `${selectedVulns.length} ` : ''}Ticket{selectedVulns.length !== 1 ? 's' : ''}
                </>
              )}
            </Button>
          </CardContent>
        </Card>

        {/* Created Tickets Dashboard */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <TicketIcon className="w-5 h-5" />
              Created Tickets
            </CardTitle>
            <CardDescription>
              Track tickets created via integrations
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ScrollArea className="h-[350px] border rounded-md p-2">
              {tickets.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-full text-muted-foreground gap-2">
                  <TicketIcon className="w-10 h-10 opacity-50" />
                  <p>No tickets created yet</p>
                  <p className="text-xs">Configure an integration and create tickets</p>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Ticket ID</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="w-16"></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tickets.map((ticket) => (
                      <TableRow key={ticket.id}>
                        <TableCell className="font-mono text-xs">{ticket.externalId}</TableCell>
                        <TableCell className="max-w-[180px] truncate">{ticket.title}</TableCell>
                        <TableCell>
                          <Badge className={`${getStatusColor(ticket.status)} text-white`}>
                            {ticket.status}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          {ticket.externalUrl && (
                            <a
                              href={ticket.externalUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex"
                            >
                              <ExternalLink className="w-4 h-4 text-muted-foreground hover:text-primary" />
                            </a>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </ScrollArea>
          </CardContent>
        </Card>
      </div>

      {/* Ticket Preview Dialog */}
      <Dialog open={previewDialogOpen} onOpenChange={setPreviewDialogOpen}>
        <DialogContent className="max-w-2xl max-h-[80vh]">
          <DialogHeader>
            <DialogTitle>Ticket Preview</DialogTitle>
            <DialogDescription>
              Preview of how the ticket will appear in the target system
            </DialogDescription>
          </DialogHeader>
          <ScrollArea className="max-h-[60vh]">
            <pre className="text-sm whitespace-pre-wrap bg-muted p-4 rounded-md">
              {ticketPreview}
            </pre>
          </ScrollArea>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPreviewDialogOpen(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default TicketIntegration;
