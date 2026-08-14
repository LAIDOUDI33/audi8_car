'use client';

/**
 * CI/CD Pipeline Integration Component
 * 
 * Comprehensive CI/CD integration interface for:
 * - GitHub Actions, GitLab CI, Jenkins, Azure DevOps, Generic Webhook
 * - YAML/Config generation for each provider
 * - Webhook endpoint management
 * - Environment variables configuration
 * - Scan trigger settings (fail threshold, SARIF output, etc.)
 * - Badge generation for README files
 * - Run history and status tracking
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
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
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';

// Icons
import {
  Webhook,
  GitBranch,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Copy,
  CheckCircle2,
  XCircle,
  Clock,
  Play,
  RefreshCw,
  ExternalLink,
  Settings,
  Plus,
  Trash2,
  Edit,
  Eye,
  Terminal,
  Key,
  Globe,
  AlertTriangle,
  Info,
  Loader2,
  ChevronRight,
  Code2,
  FileCode,
  Badge as BadgeIcon,
  Zap,
  Activity,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface CicdIntegration {
  id: string;
  name: string;
  provider: string;
  projectId?: string;
  webhookSecret?: string;
  config: string;
  failThreshold: string;
  sarifOutput: boolean;
  uploadToDashboard: boolean;
  badgeEnabled: boolean;
  isActive: boolean;
  lastRunAt?: string;
  lastRunStatus?: string;
  createdAt: string;
  updatedAt: string;
  runs?: CicdRun[];
  webhookUrl?: string;
  badgeUrl?: string;
}

interface CicdRun {
  id: string;
  integrationId: string;
  triggerType: string;
  branch?: string;
  commitSha?: string;
  commitMessage?: string;
  actor?: string;
  status: string;
  scanId?: string;
  resultSummary?: string | null;
  startedAt: string;
  completedAt?: string;
  duration?: number;
  createdAt: string;
  integration?: {
    id: string;
    name: string;
    provider: string;
  };
}

type ProviderType = 'GITHUB_ACTIONS' | 'GITLAB_CI' | 'JENKINS' | 'AZURE_DEVOPS' | 'GENERIC';

const PROVIDER_CONFIG: Record<ProviderType, {
  name: string;
  icon: React.ElementType;
  color: string;
  description: string;
  docsUrl: string;
}> = {
  GITHUB_ACTIONS: {
    name: 'GitHub Actions',
    icon: GitBranch,
    color: 'text-gray-700 dark:text-gray-300',
    description: 'Integrate with GitHub Actions workflows using workflow files',
    docsUrl: 'https://docs.github.com/en/actions',
  },
  GITLAB_CI: {
    name: 'GitLab CI/CD',
    icon: GitBranch,
    color: 'text-orange-600 dark:text-orange-400',
    description: 'Integrate with GitLab CI/CD pipelines using .gitlab-ci.yml',
    docsUrl: 'https://docs.gitlab.com/ee/ci/',
  },
  JENKINS: {
    name: 'Jenkins',
    icon: Terminal,
    color: 'text-red-600 dark:text-red-400',
    description: 'Integrate with Jenkins pipelines using Jenkinsfile or pipeline scripts',
    docsUrl: 'https://www.jenkins.io/doc/',
  },
  AZURE_DEVOPS: {
    name: 'Azure DevOps',
    icon: Activity,
    color: 'text-blue-600 dark:text-blue-400',
    description: 'Integrate with Azure DevOps pipelines using azure-pipelines.yml',
    docsUrl: 'https://docs.microsoft.com/en-us/azure/devops/pipelines/',
  },
  GENERIC: {
    name: 'Generic Webhook',
    icon: Webhook,
    color: 'text-purple-600 dark:text-purple-400',
    description: 'Generic webhook-based integration for any CI/CD system',
    docsUrl: '#',
  },
};

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function CicdIntegration() {
  const [integrations, setIntegrations] = useState<CicdIntegration[]>([]);
  const [runs, setRuns] = useState<CicdRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedProvider, setSelectedProvider] = useState<ProviderType>('GITHUB_ACTIONS');
  
  // Form state
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [editingIntegration, setEditingIntegration] = useState<CicdIntegration | null>(null);
  const [formData, setFormData] = useState({
    name: '',
    provider: 'GITHUB_ACTIONS' as ProviderType,
    projectId: '',
    webhookSecret: '',
    failThreshold: 'HIGH',
    sarifOutput: false,
    uploadToDashboard: true,
    badgeEnabled: true,
    isActive: true,
  });
  
  // UI state
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [testingConnection, setTestingConnection] = useState<string | null>(null);
  const [connectionResult, setConnectionResult] = useState<{ success: boolean; message: string } | null>(null);

  // Fetch integrations on mount
  useEffect(() => {
    fetchIntegrations();
    fetchRuns();
  }, []);

  // ============================================================================
  // DATA FETCHING
  // ============================================================================

  const fetchIntegrations = async () => {
    try {
      setLoading(true);
      const response = await fetch('/api/cicd');
      const data = await response.json();
      
      if (data.success) {
        setIntegrations(data.integrations);
      }
    } catch (error) {
      console.error('Error fetching CI/CD integrations:', error);
    } finally {
      setLoading(false);
    }
  };

  const fetchRuns = async () => {
    try {
      const response = await fetch('/api/cicd/runs?limit=20');
      const data = await response.json();
      
      if (data.success) {
        setRuns(data.runs);
      }
    } catch (error) {
      console.error('Error fetching CI/CD runs:', error);
    }
  };

  // ============================================================================
  // CRUD OPERATIONS
  // ============================================================================

  const handleSaveIntegration = async () => {
    try {
      const payload = editingIntegration 
        ? { ...formData, id: editingIntegration.id }
        : formData;

      const response = await fetch('/api/cicd', {
        method: editingIntegration ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = await response.json();

      if (data.success) {
        setShowCreateDialog(false);
        setEditingIntegration(null);
        resetForm();
        await fetchIntegrations();
      } else {
        alert(data.error || 'Failed to save integration');
      }
    } catch (error) {
      console.error('Error saving integration:', error);
      alert('Failed to save integration');
    }
  };

  const handleDeleteIntegration = async (id: string) => {
    if (!confirm('Are you sure you want to delete this CI/CD integration?')) return;

    try {
      const response = await fetch(`/api/cicd?id=${id}`, { method: 'DELETE' });
      const data = await response.json();

      if (data.success) {
        await fetchIntegrations();
      } else {
        alert(data.error || 'Failed to delete integration');
      }
    } catch (error) {
      console.error('Error deleting integration:', error);
    }
  };

  const handleToggleActive = async (integration: CicdIntegration) => {
    try {
      const response = await fetch('/api/cicd', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...integration,
          id: integration.id,
          isActive: !integration.isActive,
        }),
      });

      const data = await response.json();
      if (data.success) {
        await fetchIntegrations();
      }
    } catch (error) {
      console.error('Error toggling integration:', error);
    }
  };

  const handleManualTrigger = async (integrationId: string) => {
    try {
      const response = await fetch('/api/cicd/runs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          integrationId,
          actor: 'manual',
          commitMessage: 'Manually triggered from dashboard',
        }),
      });

      const data = await response.json();
      if (data.success) {
        await fetchRuns();
        await fetchIntegrations();
      } else {
        alert(data.error || 'Failed to trigger scan');
      }
    } catch (error) {
      console.error('Error triggering scan:', error);
    }
  };

  // ============================================================================
  // CONNECTION TESTING
  // ============================================================================

  const handleTestConnection = async (integration: CicdIntegration) => {
    setTestingConnection(integration.id);
    setConnectionResult(null);

    try {
      // Test by sending a test webhook payload
      const response = await fetch('/api/cicd/webhook', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'x-cicd-provider': 'test',
        },
        body: JSON.stringify({
          event: 'test',
          actor: 'connection-test',
          commit_message: 'Test connection from SECURITI platform',
        }),
      });

      const data = await response.json();
      
      setConnectionResult({
        success: data.success || response.status === 202,
        message: data.message || (response.ok ? 'Webhook endpoint is reachable' : 'Connection failed'),
      });
    } catch (error) {
      setConnectionResult({
        success: false,
        message: 'Unable to reach webhook endpoint. Check your network configuration.',
      });
    } finally {
      setTestingConnection(null);
    }
  };

  // ============================================================================
  // COPY TO CLIPBOARD
  // ============================================================================

  const copyToClipboard = async (text: string, fieldId: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(fieldId);
      setTimeout(() => setCopiedField(null), 2000);
    } catch (error) {
      // Fallback for older browsers
      const textarea = document.createElement('textarea');
      textarea.value = text;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopiedField(fieldId);
      setTimeout(() => setCopiedField(null), 2000);
    }
  };

  // ============================================================================
  // FORM HELPERS
  // ============================================================================

  const resetForm = () => {
    setFormData({
      name: '',
      provider: selectedProvider,
      projectId: '',
      webhookSecret: '',
      failThreshold: 'HIGH',
      sarifOutput: false,
      uploadToDashboard: true,
      badgeEnabled: true,
      isActive: true,
    });
  };

  const openEditDialog = (integration: CicdIntegration) => {
    const config = JSON.parse(integration.config || '{}');
    setEditingIntegration(integration);
    setFormData({
      name: integration.name,
      provider: integration.provider as ProviderType,
      projectId: integration.projectId || '',
      webhookSecret: integration.webhookSecret || '',
      failThreshold: integration.failThreshold,
      sarifOutput: integration.sarifOutput,
      uploadToDashboard: integration.uploadToDashboard,
      badgeEnabled: integration.badgeEnabled,
      isActive: integration.isActive,
    });
    setShowCreateDialog(true);
  };

  const openCreateDialog = () => {
    resetForm();
    setEditingIntegration(null);
    setSelectedProvider(selectedProvider);
    setFormData(prev => ({ ...prev, provider: selectedProvider }));
    setShowCreateDialog(true);
  };

  // ============================================================================
  // CONFIG GENERATORS
  // ============================================================================

  const generateConfigYaml = useCallback((integration?: CicdIntegration): string => {
    const provider = integration?.provider || selectedProvider;
    const threshold = integration?.failThreshold || formData.failThreshold;
    const sarif = integration?.sarifOutput ?? formData.sarifOutput;
    const upload = integration?.uploadToDashboard ?? formData.uploadToDashboard;
    
    switch (provider) {
      case 'GITHUB_ACTIONS':
        return generateGitHubActionsConfig(threshold, sarif, upload);
      case 'GITLAB_CI':
        return generateGitLabCIConfig(threshold, sarif, upload);
      case 'JENKINS':
        return generateJenkinsConfig(threshold, sarif, upload);
      case 'AZURE_DEVOPS':
        return generateAzureDevOpsConfig(threshold, sarif, upload);
      case 'GENERIC':
        return generateGenericWebhookConfig(upload);
      default:
        return '';
    }
  }, [selectedProvider, formData]);

  const generateGitHubActionsConfig = (threshold: string, sarif: boolean, upload: boolean): string => {
    return `# Security Scan Workflow - Generated by SECURITI Platform
# Add this file to .github/workflows/security-scan.yml

name: Security Scan
on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write${sarif ? '\n  actions: read' : ''}

jobs:
  security-scan:
    name: Security Vulnerability Scan
    runs-on: ubuntu-latest
    timeout-minutes: 30
    
    steps:
      - name: Checkout code
        uses: actions/checkout@v4
      
      - name: Run Security Scan
        uses: securiti/scan-action@v1
        with:
          target: \${{ github.event.deployments[0].url || github.repository_url }}
          scan_type: 'comprehensive'
          fail_threshold: '${threshold.toLowerCase()}'
          api_key: \${{ secrets.SECURITI_API_KEY }}
          ${upload ? `upload_results: 'true'
          project_id: \${{ github.repository }}` : ''}
          ${sarif ? `output_format: 'sarif'` : ''}
      
      ${sarif ? `- name: Upload SARIF results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: security-results.sarif` : ''}
      
      - name: Display Results Summary
        if: always()
        run: |
          echo "## Security Scan Summary" >> \$GITHUB_STEP_SUMMARY
          echo "✅ Scan completed successfully" >> \$GITHUB_STEP_SUMMARY
          echo "" >> \$GITHUB_STEP_SUMMARY
          echo "| Metric | Value |" >> \$GITHUB_STEP_SUMMARY
          echo "|--------|-------|" >> \$GITHUB_STEP_SUMMARY
          echo "| Branch | \${{ github.ref_name }} |" >> \$GITHUB_STEP_SUMMARY
          echo "| Commit | \${{ github.sha }} |" >> \$GITHUB_STEP_SUMMARY
          echo "| Actor | \${{ github.actor }} |" >> \$GITHUB_STEP_SUMMARY`;
  };

  const generateGitLabCIConfig = (threshold: string, sarif: boolean, upload: boolean): string => {
    return `# Security Scan Pipeline - Generated by SECURITI Platform
# Add this file to .gitlab-ci.yml or include in existing pipeline

stages:
  - security

variables:
  SECURITI_SCAN_TYPE: "comprehensive"
  SECURITI_FAIL_THRESHOLD: "${threshold.toLowerCase()}"
  ${sarif ? `SECURITI_OUTPUT_FORMAT: "sarif"` : ''}
  ${upload ? `SECURITI_UPLOAD_RESULTS: "true"` : ''}

security-scan:
  stage: security
  image: securiti/scanner:latest
  variables:
    TARGET_URL: "$CI_PROJECT_URL"
    PROJECT_ID: "$CI_PROJECT_ID"
    COMMIT_SHA: "$CI_COMMIT_SHA"
    BRANCH_NAME: "$CI_COMMIT_REF_NAME"
    PIPELINE_ID: "$CI_PIPELINE_ID"
  script:
    - echo "Starting security scan..."
    - securiti scan \\
        --target "$TARGET_URL" \\
        --scan-type "$SECURITI_SCAN_TYPE" \\
        --fail-threshold "$SECURITI_FAIL_THRESHOLD" \\
        --commit "$COMMIT_SHA" \\
        --branch "$BRANCH_NAME" \\
        --actor "$GITLAB_USER_LOGIN"${sarif ? ' \\n        --format sarif' : ''}${upload ? ' \\n        --upload-dashboard' : ''}
    - echo "Scan completed!"
  artifacts:
    when: always
    paths:
      - security-results.*
    reports:
      ${sarif ? `sast: security-results.sarif` : '# No SAST report generated'}
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == "main"
    - if: $CI_COMMIT_BRANCH == "develop"
    - when: manual
      allow_failure: true
  interruptible: true`;
  };

  const generateJenkinsConfig = (threshold: string, sarif: boolean, upload: boolean): string => {
    return `// Jenkinsfile - Security Scan Stage
// Generated by SECURITI Platform

pipeline {
    agent any
    
    environment {
        SECURITI_API_KEY = credentials('securiti-api-key')
        FAIL_THRESHOLD = '${threshold.toLowerCase()}'
        SCAN_TYPE = 'comprehensive'
    }
    
    stages {
        stage('Security Scan') {
            steps {
                echo 'Starting security scan...'
                
                sh '''
                    docker run --rm \\
                        -e API_KEY="$SECURITI_API_KEY" \\
                        -e TARGET="\${env.GIT_URL}" \\
                        -e COMMIT="\${env.GIT_COMMIT}" \\
                        -e BRANCH="\${env.GIT_BRANCH}" \\
                        -e ACTOR="\${env.CHANGE_AUTHOR}" \\
                        -e FAIL_THRESHOLD="$FAIL_THRESHOLD" \\
                        -e SCAN_TYPE="$SCAN_TYPE" \\
                        ${sarif ? '-e OUTPUT_FORMAT="sarif" \\' : ''}
                        ${upload ? '-e UPLOAD_DASHBOARD="true" \\' : ''}
                        -v "\$(pwd)/results:/output" \\
                        securiti/scanner:latest
                '''
                
                archiveArtifacts artifacts: 'security-results.*', fingerprint: true
                
                ${sarif ? `publishSASTResults pattern: 'security-results.sarif'` : '// No SAST publishing configured'}
            }
            post {
                success {
                    echo '✅ Security scan passed!'
                }
                failure {
                    echo '❌ Security scan failed! Check results above.'
                    ${threshold !== 'CRITICAL' ? `\n                    error 'Build failed due to security findings above ${threshold} threshold'` : ''}
                }
            }
        }
    }
    
    post {
        always {
            cleanWs()
        }
    }
}`;
  };

  const generateAzureDevOpsConfig = (threshold: string, sarif: boolean, upload: boolean): string => {
    return `# azure-pipelines.yml - Security Scan Pipeline
# Generated by SECURITI Platform

trigger:
  branches:
    include:
      - main
      - develop
  paths:
    exclude:
      - docs/*
      - README.md

pr:
  branches:
    include:
      - main

pool:
  vmImage: 'ubuntu-latest'

variables:
  sec.threshold: '${threshold.toLowerCase()}'
  sec.scanType: 'comprehensive'
  ${sarif ? `sec.outputFormat: 'sarif'` : ''}
  ${upload ? `sec.uploadResults: 'true'` : ''}

jobs:
- job: security_scan
  displayName: 'Security Vulnerability Scan'
  timeoutInMinutes: 30
  continueOnError: false
  
  steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.x'
    displayName: 'Install Python'
  
  - bash: |
      pip install securiti-scanner
      
      securiti scan \\
        --target "$(System.CollectionUri)$(System.TeamProject)/_git$(Build.Repository.Name)" \\
        --scan-type "$(sec.scanType)" \\
        --fail-threshold "$(sec.threshold)" \\
        --commit "$(Build.SourceVersion)" \\
        --branch "$(Build.SourceBranchName)" \\
        --actor "$(Build.RequestedForEmail)"${sarif ? ' \\n        --format $(sec.outputFormat)' : ''}${upload ? ' \\n        --upload-dashboard' : ''}
    displayName: 'Run Security Scan'
    env:
      SECURITI_API_KEY: $(securitiApiKey)
    continueOnError: false
    
  - task: PublishBuildArtifacts@1
    condition: succeededOrFailed()
    inputs:
      PathtoPublish: './security-results'
      ArtifactName: 'security-results'
      publishLocation: 'Container'
    displayName: 'Publish Scan Results'
    
  ${sarif ? `- task: PostAnalysis@1
    condition: succeededOrFailed()
    inputs:
      SarifFile: './security-results.sarif'
    displayName: 'Upload SARIF to Security Tab'` : ''}`;
  };

  const generateGenericWebhookConfig = (upload: boolean): string => {
    return `# Generic Webhook Configuration
# Generated by SECURITI Platform
#
# This configuration can be adapted for any CI/CD system that supports webhooks.

## Webhook Endpoint
\`\`\`
POST /api/cicd/webhook?integration=YOUR_INTEGRATION_ID
Content-Type: application/json

{
  "event": "push|pull_request|manual",
  "branch": "main",
  "commit_sha": "abc123...",
  "commit_message": "Your commit message",
  "actor": "username"
}
\`\`\`

## Headers
| Header | Description | Example |
|--------|-------------|---------|
| x-cicd-provider | Override provider detection | \`github-actions\`, \`gitlab-ci\`, etc. |
| x-webhook-secret | Secret token verification | Your configured secret |

## cURL Example
\`\`\`bash
curl -X POST \\
  "https://your-securiti-instance.com/api/cicd/webhook?integration=YOUR_INTEGRATION_ID" \\
  -H "Content-Type: application/json" \\
  -H "x-cicd-provider: generic" \\
  -d '{"event": "push", "branch": "main", "commit_sha": "...", "actor": "..."}'
\`\`\`

## Shell Script Example
\`\`\`bash
#!/bin/bash
# security-scan-hook.sh

WEBHOOK_URL="https://your-securiti-instance.com/api/cicd/webhook"
INTEGRATION_ID="YOUR_INTEGRATION_ID"

# Build JSON payload (use single quotes to avoid shell variable expansion)
payload='{"event":"push","branch":"main","commit_sha":"...","actor":"ci-system"}'

echo "Triggering security scan..."
curl -s -X POST "\${WEBHOOK_URL}?integration=\${INTEGRATION_ID}" \\
  -H "Content-Type: application/json" \\
  -d "$payload"

echo ""
echo "Scan triggered! Check your SECURITI dashboard for results."
\`\`\``;
  };

  // ============================================================================
  // BADGE GENERATOR
  // ============================================================================

  const generateBadgeMarkdown = (integration: CicdIntegration): string => {
    return `[![Security Status](${integration.badgeUrl})](https://your-securiti-instance.com/cicd/${integration.id})`;
  };

  // ============================================================================
  // STATUS COMPONENTS
  // ============================================================================

  const StatusBadge = ({ status }: { status: string }) => {
    const config: Record<string, { color: string; icon: React.ElementType; label: string }> = {
      running: { color: 'bg-blue-500 animate-pulse', icon: Loader2, label: 'Running' },
      completed: { color: 'bg-green-500', icon: CheckCircle2, label: 'Completed' },
      failed: { color: 'bg-red-500', icon: XCircle, label: 'Failed' },
      pending: { color: 'bg-yellow-500', icon: Clock, label: 'Pending' },
      cancelled: { color: 'bg-gray-500', icon: XCircle, label: 'Cancelled' },
      timeout: { color: 'bg-orange-500', icon: AlertTriangle, label: 'Timeout' },
    };
    
    const cfg = config[status] || { color: 'bg-gray-500', icon: Clock, label: status };
    const Icon = cfg.icon;
    
    return (
      <Badge variant="outline" className="gap-1">
        <Icon className={`h-3 w-3 ${status === 'running' ? 'animate-spin' : ''}`} />
        {cfg.label}
      </Badge>
    );
  };

  const ProviderIcon = ({ provider }: { provider: string }) => {
    const config = PROVIDER_CONFIG[provider as ProviderType];
    if (!config) return <Webhook className="h-4 w-4" />;
    const Icon = config.icon;
    return <Icon className={`h-4 w-4 ${config.color}`} />;
  };

  // ============================================================================
  // RENDER
  // ============================================================================

  if (loading) {
    return (
      <div className="flex items-center justify-center py-12">
        <Loader2 className="h-8 w-8 animate-spin text-primary mr-3" />
        <span className="text-muted-foreground">Loading CI/CD integrations...</span>
      </div>
    );
  }

  return (
    <TooltipProvider>
      <div className="space-y-6">
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-2xl font-bold flex items-center gap-3">
              <div className="p-2 rounded-xl bg-gradient-to-br from-emerald-500 to-teal-600">
                <Webhook className="h-6 w-6 text-white" />
              </div>
              CI/CD Pipeline Integration
            </h2>
            <p className="text-muted-foreground mt-1">
              Integrate security scanning into your CI/CD pipelines
            </p>
          </div>
          
          <Dialog open={showCreateDialog} onOpenChange={setShowCreateDialog}>
            <DialogTrigger asChild>
              <Button onClick={openCreateDialog} className="gap-2">
                <Plus className="h-4 w-4" />
                New Integration
              </Button>
            </DialogTrigger>
            
            <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle>
                  {editingIntegration ? 'Edit Integration' : 'Create New Integration'}
                </DialogTitle>
                <DialogDescription>
                  Configure a new CI/CD pipeline integration for automated security scanning
                </DialogDescription>
              </DialogHeader>
              
              <div className="space-y-4 py-4">
                {/* Provider Selection */}
                <div className="space-y-2">
                  <Label>CI/CD Provider</Label>
                  <Select
                    value={formData.provider}
                    onValueChange={(value) => setFormData({ ...formData, provider: value as ProviderType })}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="Select provider" />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(PROVIDER_CONFIG).map(([key, config]) => (
                        <SelectItem key={key} value={key}>
                          <div className="flex items-center gap-2">
                            <config.icon className={`h-4 w-4 ${config.color}`} />
                            {config.name}
                          </div>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                {/* Name & Project ID */}
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Integration Name</Label>
                    <Input
                      placeholder="e.g., GitHub Actions - Main Branch"
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Project ID (Optional)</Label>
                    <Input
                      placeholder="e.g., owner/repo"
                      value={formData.projectId}
                      onChange={(e) => setFormData({ ...formData, projectId: e.target.value })}
                    />
                  </div>
                </div>

                {/* Webhook Secret */}
                <div className="space-y-2">
                  <div className="flex items-center gap-2">
                    <Label>Webhook Secret (Optional)</Label>
                    <Tooltip>
                      <TooltipTrigger>
                        <Info className="h-3.5 w-3.5 text-muted-foreground" />
                      </TooltipTrigger>
                      <TooltipContent>
                        Used to verify incoming webhooks. Leave empty for public endpoints.
                      </TooltipContent>
                    </Tooltip>
                  </div>
                  <Input
                    type="password"
                    placeholder="Enter a secret key for webhook verification"
                    value={formData.webhookSecret}
                    onChange={(e) => setFormData({ ...formData, webhookSecret: e.target.value })}
                  />
                </div>

                <Separator />

                {/* Scan Settings */}
                <div className="space-y-3">
                  <Label className="text-base font-semibold">Scan Behavior</Label>
                  
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Fail Build Threshold</Label>
                      <Select
                        value={formData.failThreshold}
                        onValueChange={(value) => setFormData({ ...formData, failThreshold: value })}
                      >
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="CRITICAL">Critical Only</SelectItem>
                          <SelectItem value="HIGH">High & Above</SelectItem>
                          <SelectItem value="MEDIUM">Medium & Above</SelectItem>
                          <SelectItem value="LOW">All Findings</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  <div className="space-y-3">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <FileCode className="h-4 w-4 text-primary" />
                        <div>
                          <p className="font-medium text-sm">SARIF Output Format</p>
                          <p className="text-xs text-muted-foreground">
                            Generate SARIF format for GitHub/GitLab security tab integration
                          </p>
                        </div>
                      </div>
                      <Switch
                        checked={formData.sarifOutput}
                        onCheckedChange={(checked) => setFormData({ ...formData, sarifOutput: checked })}
                      />
                    </div>

                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <Globe className="h-4 w-4 text-primary" />
                        <div>
                          <p className="font-medium text-sm">Upload to Dashboard</p>
                          <p className="text-xs text-muted-foreground">
                            Automatically upload scan results to SECURITI dashboard
                          </p>
                        </div>
                      </div>
                      <Switch
                        checked={formData.uploadToDashboard}
                        onCheckedChange={(checked) => setFormData({ ...formData, uploadToDashboard: checked })}
                      />
                    </div>

                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <BadgeIcon className="h-4 w-4 text-primary" />
                        <div>
                          <p className="font-medium text-sm">Enable Status Badge</p>
                          <p className="text-xs text-muted-foreground">
                            Generate Shields.io-style badge for README display
                          </p>
                        </div>
                      </div>
                      <Switch
                        checked={formData.badgeEnabled}
                        onCheckedChange={(checked) => setFormData({ ...formData, badgeEnabled: checked })}
                      />
                    </div>

                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-3">
                        <Zap className="h-4 w-4 text-primary" />
                        <div>
                          <p className="font-medium text-sm">Active</p>
                          <p className="text-xs text-muted-foreground">
                            Enable this integration to receive webhooks
                          </p>
                        </div>
                      </div>
                      <Switch
                        checked={formData.isActive}
                        onCheckedChange={(checked) => setFormData({ ...formData, isActive: checked })}
                      />
                    </div>
                  </div>
                </div>
              </div>
              
              <DialogFooter>
                <Button variant="outline" onClick={() => setShowCreateDialog(false)}>
                  Cancel
                </Button>
                <Button onClick={handleSaveIntegration} disabled={!formData.name}>
                  {editingIntegration ? 'Update' : 'Create'} Integration
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>

        {/* Provider Tabs for Config Preview */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Configuration Generator</CardTitle>
            <CardDescription>
              Preview and copy the configuration for your CI/CD provider
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Tabs value={selectedProvider} onValueChange={(value) => setSelectedProvider(value as ProviderType)}>
              <TabsList className="mb-4 flex-wrap h-auto">
                {Object.entries(PROVIDER_CONFIG).map(([key, config]) => (
                  <TabsTrigger key={key} value={key} className="gap-2">
                    <config.icon className="h-4 w-4" />
                    <span className="hidden sm:inline">{config.name}</span>
                  </TabsTrigger>
                ))}
              </TabsList>
              
              {Object.entries(PROVIDER_CONFIG).map(([key, config]) => (
                <TabsContent key={key} value={key} className="space-y-4">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <config.icon className={`h-5 w-5 ${config.color}`} />
                      <div>
                        <h4 className="font-semibold">{config.name}</h4>
                        <p className="text-sm text-muted-foreground">{config.description}</p>
                      </div>
                    </div>
                    
                    <div className="flex gap-2">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => copyToClipboard(generateConfigYaml(), `config-${key}`)}
                        className="gap-1"
                      >
                        {copiedField === `config-${key}` ? (
                          <>
                            <CheckCircle2 className="h-4 w-4 text-green-500" />
                            Copied!
                          </>
                        ) : (
                          <>
                            <Copy className="h-4 w-4" />
                            Copy
                          </>
                        )}
                      </Button>
                      
                      <a href={config.docsUrl} target="_blank" rel="noopener noreferrer">
                        <Button variant="ghost" size="sm" className="gap-1">
                          <ExternalLink className="h-4 w-4" />
                          Docs
                        </Button>
                      </a>
                    </div>
                  </div>
                  
                  <div className="relative">
                    <pre className="bg-muted/50 rounded-lg p-4 overflow-x-auto text-sm font-mono max-h-[400px] overflow-y-auto border">
                      <code>{generateConfigYaml()}</code>
                    </pre>
                  </div>
                </TabsContent>
              ))}
            </Tabs>
          </CardContent>
        </Card>

        {/* Integrations List */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Settings className="h-5 w-5" />
              Configured Integrations
              <Badge variant="secondary">{integrations.length}</Badge>
            </CardTitle>
            <CardDescription>
              Manage your CI/CD pipeline integrations and view their status
            </CardDescription>
          </CardHeader>
          <CardContent>
            {integrations.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <Webhook className="h-12 w-12 mx-auto mb-3 opacity-30" />
                <p className="font-medium">No integrations configured yet</p>
                <p className="text-sm mt-1">Click "New Integration" to get started</p>
              </div>
            ) : (
              <div className="space-y-4">
                {integrations.map((integration) => (
                  <IntegrationCard
                    key={integration.id}
                    integration={integration}
                    onEdit={() => openEditDialog(integration)}
                    onDelete={() => handleDeleteIntegration(integration.id)}
                    onToggleActive={() => handleToggleActive(integration)}
                    onManualTrigger={() => handleManualTrigger(integration.id)}
                    onTestConnection={() => handleTestConnection(integration)}
                    onCopyConfig={() => copyToClipboard(generateConfigYaml(integration), `config-${integration.id}`)}
                    onCopyBadge={() => copyToClipboard(generateBadgeMarkdown(integration), `badge-${integration.id}`)}
                    onCopyWebhook={() => copyToClipboard(integration.webhookUrl || '', `webhook-${integration.id}`)}
                    copiedField={copiedField}
                    testingConnection={testingConnection === integration.id}
                    connectionResult={testingConnection === integration.id ? connectionResult : null}
                    generateConfigYaml={generateConfigYaml}
                    generateBadgeMarkdown={generateBadgeMarkdown}
                    StatusBadge={StatusBadge}
                    ProviderIcon={ProviderIcon}
                  />
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Recent Runs */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="h-5 w-5" />
                Recent Runs
                <Badge variant="secondary">{runs.length}</Badge>
              </div>
              <Button variant="ghost" size="sm" onClick={fetchRuns} className="gap-1">
                <RefreshCw className="h-4 w-4" />
                Refresh
              </Button>
            </CardTitle>
            <CardDescription>
              History of CI/CD triggered security scans
            </CardDescription>
          </CardHeader>
          <CardContent>
            {runs.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <Clock className="h-12 w-12 mx-auto mb-3 opacity-30" />
                <p className="font-medium">No runs yet</p>
                <p className="text-sm mt-1">Runs will appear here after triggering scans</p>
              </div>
            ) : (
              <ScrollArea className="max-h-[400px]">
                <div className="space-y-2">
                  {runs.map((run) => (
                    <RunRow key={run.id} run={run} StatusBadge={StatusBadge} ProviderIcon={ProviderIcon} />
                  ))}
                </div>
              </ScrollArea>
            )}
          </CardContent>
        </Card>
      </div>
    </TooltipProvider>
  );
}

// ============================================================================
// INTEGRATION CARD COMPONENT
// ============================================================================

function IntegrationCard({
  integration,
  onEdit,
  onDelete,
  onToggleActive,
  onManualTrigger,
  onTestConnection,
  onCopyConfig,
  onCopyBadge,
  onCopyWebhook,
  copiedField,
  testingConnection,
  connectionResult,
  generateConfigYaml,
  generateBadgeMarkdown,
  StatusBadge,
  ProviderIcon,
}: {
  integration: CicdIntegration;
  onEdit: () => void;
  onDelete: () => void;
  onToggleActive: () => void;
  onManualTrigger: () => void;
  onTestConnection: () => void;
  onCopyConfig: () => void;
  onCopyBadge: () => void;
  onCopyWebhook: () => void;
  copiedField: string | null;
  testingConnection: boolean;
  connectionResult: { success: boolean; message: string } | null;
  generateConfigYaml: (integration?: CicdIntegration) => string;
  generateBadgeMarkdown: (integration: CicdIntegration) => string;
  StatusBadge: React.FC<{ status: string }>;
  ProviderIcon: React.FC<{ provider: string }>;
}) {
  const [expanded, setExpanded] = useState(false);
  const providerConfig = PROVIDER_CONFIG[integration.provider as ProviderType];

  return (
    <div className={`border rounded-lg transition-all ${integration.isActive ? 'border-border' : 'border-muted opacity-60'}`}>
      <div className="p-4">
        <div className="flex items-start justify-between">
          <div className="flex items-start gap-3">
            <div className={`p-2 rounded-lg ${
              integration.lastRunStatus === 'completed' ? 'bg-green-500/10' :
              integration.lastRunStatus === 'failed' ? 'bg-red-500/10' :
              integration.lastRunStatus === 'running' ? 'bg-blue-500/10' :
              'bg-muted'
            }`}>
              <ProviderIcon provider={integration.provider} />
            </div>
            
            <div>
              <div className="flex items-center gap-2">
                <h4 className="font-semibold">{integration.name}</h4>
                <Badge variant="outline" className="text-xs">
                  {providerConfig?.name || integration.provider}
                </Badge>
                {!integration.isActive && <Badge variant="secondary" className="text-xs">Inactive</Badge>}
              </div>
              
              <div className="flex items-center gap-3 mt-1 text-sm text-muted-foreground">
                {integration.projectId && (
                  <span className="font-mono">{integration.projectId}</span>
                )}
                {integration.lastRunAt && (
                  <>
                    <span>•</span>
                    <span>Last run: {new Date(integration.lastRunAt).toLocaleString()}</span>
                  </>
                )}
                {integration.lastRunStatus && (
                  <>
                    <span>•</span>
                    <StatusBadge status={integration.lastRunStatus} />
                  </>
                )}
              </div>
            </div>
          </div>
          
          <div className="flex items-center gap-1">
            <Button variant="ghost" size="icon" onClick={onEdit} title="Edit">
              <Edit className="h-4 w-4" />
            </Button>
            <Button variant="ghost" size="icon" onClick={onToggleActive} title={integration.isActive ? 'Disable' : 'Enable'}>
              {integration.isActive ? <Eye className="h-4 w-4" /> : <Eye className="h-4 w-4 opacity-50" />}
            </Button>
            <Button variant="ghost" size="icon" onClick={onDelete} title="Delete" className="text-destructive hover:text-destructive">
              <Trash2 className="h-4 w-4" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setExpanded(!expanded)}
              title={expanded ? 'Collapse' : 'Expand'}
            >
              <ChevronRight className={`h-4 w-4 transition-transform ${expanded ? 'rotate-90' : ''}`} />
            </Button>
          </div>
        </div>
        
        {/* Expanded Content */}
        {expanded && (
          <div className="mt-4 pt-4 border-t space-y-4">
            {/* Quick Actions */}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={onManualTrigger} disabled={!integration.isActive} className="gap-1">
                <Play className="h-3.5 w-3.5" />
                Trigger Scan
              </Button>
              <Button size="sm" variant="outline" onClick={onTestConnection} disabled={!integration.isActive || testingConnection} className="gap-1">
                {testingConnection ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5" />
                )}
                Test Connection
              </Button>
            </div>

            {/* Connection Test Result */}
            {connectionResult && (
              <div className={`p-3 rounded-lg text-sm ${
                connectionResult.success ? 'bg-green-500/10 text-green-700 dark:text-green-400' : 'bg-red-500/10 text-red-700 dark:text-red-400'
              }`}>
                {connectionResult.success ? (
                  <span className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4" />
                    {connectionResult.message}
                  </span>
                ) : (
                  <span className="flex items-center gap-2">
                    <XCircle className="h-4 w-4" />
                    {connectionResult.message}
                  </span>
                )}
              </div>
            )}

            {/* Webhook URL */}
            <div className="space-y-2">
              <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wider">Webhook Endpoint</Label>
              <div className="flex items-center gap-2">
                <code className="flex-1 px-3 py-2 bg-muted rounded-md text-xs truncate font-mono">
                  {integration.webhookUrl}
                </code>
                <Button variant="ghost" size="sm" onClick={onCopyWebhook} className="shrink-0">
                  {copiedField === `webhook-${integration.id}` ? (
                    <CheckCircle2 className="h-4 w-4 text-green-500" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                </Button>
              </div>
            </div>

            {/* Badge Markdown */}
            {integration.badgeEnabled && (
              <div className="space-y-2">
                <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wider">README Badge</Label>
                <div className="flex items-center gap-2">
                  <code className="flex-1 px-3 py-2 bg-muted rounded-md text-xs truncate font-mono">
                    {generateBadgeMarkdown(integration)}
                  </code>
                  <Button variant="ghost" size="sm" onClick={onCopyBadge} className="shrink-0">
                    {copiedField === `badge-${integration.id}` ? (
                      <CheckCircle2 className="h-4 w-4 text-green-500" />
                    ) : (
                      <Copy className="h-4 w-4" />
                    )}
                  </Button>
                </div>
              </div>
            )}

            {/* Configuration Preview */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
                  Generated Configuration
                </Label>
                <Button variant="ghost" size="sm" onClick={onCopyConfig} className="gap-1 h-7 text-xs">
                  {copiedField === `config-${integration.id}` ? (
                    <>
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Copied!
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy Config
                    </>
                  )}
                </Button>
              </div>
              <pre className="bg-muted/50 rounded-md p-3 overflow-x-auto text-xs font-mono max-h-[200px] overflow-y-auto">
                <code>{generateConfigYaml(integration)}</code>
              </pre>
            </div>

            {/* Settings Summary */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
              <div className="p-2 bg-muted/50 rounded">
                <p className="text-xs text-muted-foreground">Fail Threshold</p>
                <p className="font-medium">{integration.failThreshold}</p>
              </div>
              <div className="p-2 bg-muted/50 rounded">
                <p className="text-xs text-muted-foreground">SARIF Output</p>
                <p className="font-medium">{integration.sarifOutput ? 'Enabled' : 'Disabled'}</p>
              </div>
              <div className="p-2 bg-muted/50 rounded">
                <p className="text-xs text-muted-foreground">Upload Results</p>
                <p className="font-medium">{integration.uploadToDashboard ? 'Enabled' : 'Disabled'}</p>
              </div>
              <div className="p-2 bg-muted/50 rounded">
                <p className="text-xs text-muted-foreground">Status Badge</p>
                <p className="font-medium">{integration.badgeEnabled ? 'Enabled' : 'Disabled'}</p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ============================================================================
// RUN ROW COMPONENT
// ============================================================================

function RunRow({
  run,
  StatusBadge,
  ProviderIcon,
}: {
  run: CicdRun;
  StatusBadge: React.FC<{ status: string }>;
  ProviderIcon: React.FC<{ provider: string }>;
}) {
  const resultSummary = run.resultSummary ? JSON.parse(run.resultSummary) : null;
  const duration = run.duration || (run.completedAt 
    ? Math.round((new Date(run.completedAt).getTime() - new Date(run.startedAt).getTime()) / 1000)
    : null
  );

  return (
    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/30 hover:bg-muted/50 transition-colors">
      <div className="flex items-center gap-3 min-w-0">
        <StatusBadge status={run.status} />
        
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-medium text-sm truncate">
              {run.integration?.name || run.integrationId}
            </span>
            {run.branch && (
              <Badge variant="outline" className="text-xs gap-1 shrink-0">
                <GitBranch className="h-3 w-3" />
                {run.branch}
              </Badge>
            )}
          </div>
          
          <div className="flex items-center gap-2 mt-0.5 text-xs text-muted-foreground">
            <span>{run.triggerType}</span>
            {run.actor && (
              <>
                <span>•</span>
                <span>{run.actor}</span>
              </>
            )}
            {run.commitSha && (
              <>
                <span>•</span>
                <code className="truncate max-w-[100px]">{run.commitSha.substring(0, 7)}</code>
              </>
            )}
          </div>
        </div>
      </div>
      
      <div className="flex items-center gap-4 shrink-0">
        {resultSummary && (
          <div className="hidden sm:flex items-center gap-3 text-xs">
            {resultSummary.totalVulnerabilities > 0 && (
              <span className={resultSummary.totalVulnerabilities > 10 ? 'text-red-500' : 'text-yellow-500'}>
                {resultSummary.totalVulnerabilities} vulns
              </span>
            )}
            {resultSummary.riskScore !== undefined && (
              <span>Risk: {resultSummary.riskScore}/100</span>
            )}
          </div>
        )}
        
        {duration !== null && (
          <span className="text-xs text-muted-foreground tabular-nums">
            {duration}s
          </span>
        )}
        
        <span className="text-xs text-muted-foreground">
          {new Date(run.startedAt).toLocaleTimeString()}
        </span>
      </div>
    </div>
  );
}

export default CicdIntegration;
