'use client';

/**
 * Report Customizer Component
 * 
 * Allows users to customize report metadata before generation:
 * - Client/Company Name
 * - Auditor Name  
 * - Project Name
 * - Report Date
 * - Classification Level
 * - Additional Notes/Executive Summary
 * - Company Logo URL (optional)
 */

import React, { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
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
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Separator } from '@/components/ui/separator';
import {
  Building2,
  User,
  FileText,
  Calendar,
  Shield,
  MessageSquare,
  Image,
  Sparkles,
  RotateCcw,
  Check,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface ReportCustomization {
  // Primary identification fields
  clientName: string;
  companyName: string;
  auditorName: string;
  projectName: string;
  
  // Date fields
  reportDate: string;
  auditPeriodStart: string;
  auditPeriodEnd: string;
  
  // Classification & branding
  classification: 'public' | 'internal' | 'confidential' | 'strictly-confidential';
  logoUrl: string;
  
  // Content customization
  executiveSummary: string;
  scope: string;
  methodology: string;
  disclaimers: string;
  
  // Contact information
  auditorEmail: string;
  auditorPhone: string;
  auditorCompany: string;
}

export const DEFAULT_CUSTOMIZATION: ReportCustomization = {
  clientName: '',
  companyName: '',
  auditorName: '',
  projectName: '',
  reportDate: new Date().toISOString().split('T')[0],
  auditPeriodStart: '',
  auditPeriodEnd: '',
  classification: 'confidential',
  logoUrl: '',
  executiveSummary: '',
  scope: '',
  methodology: '',
  disclaimers: '',
  auditorEmail: '',
  auditorPhone: '',
  auditorCompany: '',
};

// Classification configuration
const CLASSIFICATION_OPTIONS = [
  {
    value: 'public' as const,
    label: 'Public',
    description: 'Can be freely distributed',
    color: 'bg-green-100 text-green-800 border-green-300',
    icon: '🌐',
  },
  {
    value: 'internal' as const,
    label: 'Internal Use Only',
    description: 'For organization members only',
    color: 'bg-blue-100 text-blue-800 border-blue-300',
    icon: '🏢',
  },
  {
    value: 'confidential' as const,
    label: 'Confidential',
    description: 'Restricted access required',
    color: 'bg-orange-100 text-orange-800 border-orange-300',
    icon: '🔒',
  },
  {
    value: 'strictly-confidential' as const,
    label: 'Strictly Confidential',
    description: 'Need-to-know basis only',
    color: 'bg-red-100 text-red-800 border-red-300',
    icon: '🔐',
  },
];

// ============================================================================
// MAIN COMPONENT
// ============================================================================

interface ReportCustomizerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  customization: ReportCustomization;
  onCustomizationChange: (customization: ReportCustomization) => void;
  onApply: () => void;
  targetUrl?: string;
}

export function ReportCustomizer({
  open,
  onOpenChange,
  customization,
  onCustomizationChange,
  onApply,
  targetUrl = '',
}: ReportCustomizerProps) {
  const [activeTab, setActiveTab] = useState<'basic' | 'details' | 'branding'>('basic');

  const updateField = <K extends keyof ReportCustomization>(
    field: K,
    value: ReportCustomization[K]
  ) => {
    onCustomizationChange({ ...customization, [field]: value });
  };

  const resetToDefaults = () => {
    onCustomizationChange({
      ...DEFAULT_CUSTOMIZATION,
      reportDate: new Date().toISOString().split('T')[0],
    });
  };

  const isFormValid = customization.clientName.trim() !== '' || 
                      customization.auditorName.trim() !== '' ||
                      customization.projectName.trim() !== '';

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-xl">
            <Sparkles className="h-6 w-6 text-amber-500" />
            Customize Your Report
          </DialogTitle>
          <DialogDescription>
            Add professional details to your security audit report. 
            All fields are optional but recommended for formal reports.
          </DialogDescription>
        </DialogHeader>

        {/* Tab Navigation */}
        <div className="flex gap-1 p-1 bg-muted rounded-lg mb-4">
          {[
            { id: 'basic', label: 'Basic Info', icon: FileText },
            { id: 'details', label: 'Details & Scope', icon: Shield },
            { id: 'branding', label: 'Branding & Contact', icon: Building2 },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as typeof activeTab)}
              className={`flex-1 flex items-center justify-center gap-2 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                activeTab === tab.id
                  ? 'bg-background shadow-sm text-foreground'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              <tab.icon className="h-4 w-4" />
              {tab.label}
            </button>
          ))}
        </div>

        {/* BASIC INFO TAB */}
        {activeTab === 'basic' && (
          <div className="space-y-4">
            {/* Target URL Display */}
            {targetUrl && (
              <Card className="bg-muted/50 border-dashed">
                <CardContent className="pt-4">
                  <div className="flex items-center gap-2 text-sm">
                    <span className="text-muted-foreground">Target:</span>
                    <code className="px-2 py-1 bg-background rounded text-xs font-mono break-all">
                      {targetUrl}
                    </code>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Primary Fields Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Client Name */}
              <div className="space-y-2">
                <Label htmlFor="clientName" className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-primary" />
                  Client / Organization Name *
                </Label>
                <Input
                  id="clientName"
                  placeholder="e.g., Acme Corporation"
                  value={customization.clientName}
                  onChange={(e) => updateField('clientName', e.target.value)}
                />
              </div>

              {/* Auditor Name */}
              <div className="space-y-2">
                <Label htmlFor="auditorName" className="flex items-center gap-2">
                  <User className="h-4 w-4 text-primary" />
                  Lead Auditor Name *
                </Label>
                <Input
                  id="auditorName"
                  placeholder="e.g., John Smith, CISSP"
                  value={customization.auditorName}
                  onChange={(e) => updateField('auditorName', e.target.value)}
                />
              </div>

              {/* Project Name */}
              <div className="space-y-2">
                <Label htmlFor="projectName" className="flex items-center gap-2">
                  <FileText className="h-4 w-4 text-primary" />
                  Project / Engagement Name
                </Label>
                <Input
                  id="projectName"
                  placeholder="e.g., Q1 2025 Security Assessment"
                  value={customization.projectName}
                  onChange={(e) => updateField('projectName', e.target.value)}
                />
              </div>

              {/* Report Date */}
              <div className="space-y-2">
                <Label htmlFor="reportDate" className="flex items-center gap-2">
                  <Calendar className="h-4 w-4 text-primary" />
                  Report Date
                </Label>
                <Input
                  id="reportDate"
                  type="date"
                  value={customization.reportDate}
                  onChange={(e) => updateField('reportDate', e.target.value)}
                />
              </div>
            </div>

            {/* Classification Selector */}
            <div className="space-y-2">
              <Label className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary" />
                Classification Level
              </Label>
              <Select
                value={customization.classification}
                onValueChange={(value: any) => updateField('classification', value)}
              >
                <SelectTrigger>
                  <SelectValue placeholder="Select classification" />
                </SelectTrigger>
                <SelectContent>
                  {CLASSIFICATION_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      <div className="flex items-center gap-2">
                        <span>{option.icon}</span>
                        <span>{option.label}</span>
                        <span className="text-xs text-muted-foreground ml-2">
                          ({option.description})
                        </span>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              
              {/* Classification Preview Badge */}
              <div className="mt-2">
                {(() => {
                  const selected = CLASSIFICATION_OPTIONS.find(
                    (o) => o.value === customization.classification
                  );
                  return selected ? (
                    <span
                      className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold border ${selected.color}`}
                    >
                      {selected.icon} {selected.label.toUpperCase()}
                    </span>
                  ) : null;
                })()}
              </div>
            </div>

            {/* Audit Period */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="auditPeriodStart">Audit Period Start</Label>
                <Input
                  id="auditPeriodStart"
                  type="date"
                  value={customization.auditPeriodStart}
                  onChange={(e) => updateField('auditPeriodStart', e.target.value)}
                  placeholder="Start date"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="auditPeriodEnd">Audit Period End</Label>
                <Input
                  id="auditPeriodEnd"
                  type="date"
                  value={customization.auditPeriodEnd}
                  onChange={(e) => updateField('auditPeriodEnd', e.target.value)}
                  placeholder="End date"
                />
              </div>
            </div>
          </div>
        )}

        {/* DETAILS & SCOPE TAB */}
        {activeTab === 'details' && (
          <div className="space-y-4">
            {/* Executive Summary */}
            <div className="space-y-2">
              <Label htmlFor="executiveSummary" className="flex items-center gap-2">
                <MessageSquare className="h-4 w-4 text-primary" />
                Executive Summary
              </Label>
              <Textarea
                id="executiveSummary"
                placeholder="Provide a high-level summary of the audit findings and overall security posture..."
                rows={4}
                value={customization.executiveSummary}
                onChange={(e) => updateField('executiveSummary', e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                This will appear at the beginning of the report. Leave empty for auto-generated summary.
              </p>
            </div>

            {/* Scope */}
            <div className="space-y-2">
              <Label htmlFor="scope">Scope of Assessment</Label>
              <Textarea
                id="scope"
                placeholder="Describe what was in scope for this assessment (URLs, IP ranges, applications tested)..."
                rows={3}
                value={customization.scope}
                onChange={(e) => updateField('scope', e.target.value)}
              />
            </div>

            {/* Methodology */}
            <div className="space-y-2">
              <Label htmlFor="methodology">Methodology</Label>
              <Textarea
                id="methodology"
                placeholder="Describe the testing methods and tools used (e.g., OWASP Testing Guide v4, NIST SP 800-115)..."
                rows={3}
                value={customization.methodology}
                onChange={(e) => updateField('methodology', e.target.value)}
              />
            </div>

            {/* Disclaimers */}
            <div className="space-y-2">
              <Label htmlFor="disclaimers">Additional Disclaimers</Label>
              <Textarea
                id="disclaimers"
                placeholder="Any additional disclaimers or legal notices to include in the report..."
                rows={3}
                value={customization.disclaimers}
                onChange={(e) => updateField('disclaimers', e.target.value)}
              />
            </div>
          </div>
        )}

        {/* BRANDING & CONTACT TAB */}
        {activeTab === 'branding' && (
          <div className="space-y-4">
            {/* Logo URL */}
            <div className="space-y-2">
              <Label htmlFor="logoUrl" className="flex items-center gap-2">
                <Image className="h-4 w-4 text-primary" />
                Company Logo URL
              </Label>
              <Input
                id="logoUrl"
                placeholder="https://example.com/logo.png"
                value={customization.logoUrl}
                onChange={(e) => updateField('logoUrl', e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                Enter a URL to your company logo. Will be displayed in the report header.
              </p>
              {customization.logoUrl && (
                <div className="mt-2 p-3 bg-muted rounded-lg">
                  <p className="text-xs text-muted-foreground mb-2">Preview:</p>
                  <img
                    src={customization.logoUrl}
                    alt="Logo preview"
                    className="max-h-20 object-contain"
                    onError={(e) => {
                      (e.target as HTMLImageElement).style.display = 'none';
                    }}
                  />
                </div>
              )}
            </div>

            <Separator />

            {/* Company Name (for report footer) */}
            <div className="space-y-2">
              <Label htmlFor="companyName">Your Company Name</Label>
              <Input
                id="companyName"
                placeholder="e.g., CyberSecurity Pro LLC"
                value={customization.companyName}
                onChange={(e) => updateField('companyName', e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                This appears in the report footer and title page.
              </p>
            </div>

            {/* Contact Information */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Auditor Contact Information</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-2">
                  <Label htmlFor="auditorCompany">Auditing Organization</Label>
                  <Input
                    id="auditorCompany"
                    placeholder="Your security consulting firm"
                    value={customization.auditorCompany}
                    onChange={(e) => updateField('auditorCompany', e.target.value)}
                  />
                </div>
                
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="space-y-2">
                    <Label htmlFor="auditorEmail">Email Address</Label>
                    <Input
                      id="auditorEmail"
                      type="email"
                      placeholder="auditor@company.com"
                      value={customization.auditorEmail}
                      onChange={(e) => updateField('auditorEmail', e.target.value)}
                    />
                  </div>
                  
                  <div className="space-y-2">
                    <Label htmlFor="auditorPhone">Phone Number</Label>
                    <Input
                      id="auditorPhone"
                      placeholder="+1 (555) 000-0000"
                      value={customization.auditorPhone}
                      onChange={(e) => updateField('auditorPhone', e.target.value)}
                    />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        )}

        <Separator />

        {/* Footer Actions */}
        <DialogFooter className="flex-col sm:flex-row gap-2 pt-2">
          <Button
            variant="outline"
            onClick={resetToDefaults}
            className="gap-2"
          >
            <RotateCcw className="h-4 w-4" />
            Reset to Defaults
          </Button>
          
          <div className="flex-1" />
          
          <Button
            variant="secondary"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          
          <Button
            onClick={onApply}
            disabled={!isFormValid}
            className="gap-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
          >
            <Check className="h-4 w-4" />
            Apply & Generate Report
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

interface ClassificationBadgeProps {
  classification: ReportCustomization['classification'];
}

export function ClassificationBadge({ classification }: ClassificationBadgeProps) {
  const config = CLASSIFICATION_OPTIONS.find((o) => o.value === classification);
  
  if (!config) return null;
  
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-bold border ${config.color}`}
    >
      {config.icon} {config.label.toUpperCase()}
    </span>
  );
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Get classification display configuration
 */
export function getClassificationConfig(classification: ReportCustomization['classification']) {
  return CLASSIFICATION_OPTIONS.find((o) => o.value === classification);
}

/**
 * Format classification for report header
 */
export function formatClassificationForReport(classification: ReportCustomization['classification']): string {
  const config = getClassificationConfig(classification);
  if (!config) return 'CONFIDENTIAL';
  return config.label.toUpperCase();
}

/**
 * Generate report title with customizations
 */
export function generateReportTitle(customization: ReportCustomization): string {
  const parts: string[] = ['Security Audit Report'];
  
  if (customization.projectName) {
    parts.push(`- ${customization.projectName}`);
  }
  if (customization.clientName) {
    parts.push(`for ${customization.clientName}`);
  }
  
  return parts.join(' ');
}

/**
 * Generate report filename with customizations
 */
export function generateReportFilename(
  customization: ReportCustomization,
  format: string
): string {
  const baseName = customization.projectName || 
                   customization.clientName?.replace(/[^a-zA-Z0-9]/g, '_') || 
                   'security-audit';
  const date = customization.reportDate || new Date().toISOString().split('T')[0];
  const ext = format.toLowerCase();
  
  return `${baseName}_${date}.${ext}`;
}
