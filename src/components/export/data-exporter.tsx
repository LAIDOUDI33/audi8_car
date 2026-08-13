'use client';

/**
 * Data Exporter Component - Phase 1 Feature
 * 
 * Provides comprehensive data export capabilities:
 * - Export vulnerabilities as CSV/JSON
 * - Export assets as CSV/JSON
 * - Export scan results as CSV/JSON
 * - Custom export options (date range, severity filter)
 */

import React, { useState, useCallback } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import {
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Filter,
  Loader2,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';

type ExportType = 'vulnerabilities' | 'assets' | 'scans' | 'full';
type ExportFormat = 'csv' | 'json';

interface ExportOptions {
  dateFrom: string;
  dateTo: string;
  severity: string[];
  includeEvidence: boolean;
  includeRemediation: boolean;
}

const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: 'Critical', color: 'text-red-500' },
  { value: 'HIGH', label: 'High', color: 'text-orange-500' },
  { value: 'MEDIUM', label: 'Medium', color: 'text-yellow-500' },
  { value: 'LOW', label: 'Low', color: 'text-blue-500' },
  { value: 'INFO', label: 'Info', color: 'text-gray-500' },
];

export function DataExporter() {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportResult, setExportResult] = useState<{ success: boolean; message: string } | null>(null);
  
  // Options
  const [exportType, setExportType] = useState<ExportType>('vulnerabilities');
  const [exportFormat, setExportFormat] = useState<ExportFormat>('csv');
  const [options, setOptions] = useState<ExportOptions>({
    dateFrom: '',
    dateTo: '',
    severity: [],
    includeEvidence: true,
    includeRemediation: true,
  });

  // Toggle severity filter
  const toggleSeverity = (severity: string) => {
    setOptions(prev => ({
      ...prev,
      severity: prev.severity.includes(severity)
        ? prev.severity.filter(s => s !== severity)
        : [...prev.severity, severity],
    }));
  };

  // Perform export
  const handleExport = async () => {
    setExporting(true);
    setExportResult(null);

    try {
      const params = new URLSearchParams({
        format: exportFormat,
        ...options.dateFrom && { dateFrom: options.dateFrom },
        ...options.dateTo && { dateTo: options.dateTo },
        ...options.severity.length > 0 && { severity: options.severity.join(',') },
        includeEvidence: String(options.includeEvidence),
        includeRemediation: String(options.includeRemediation),
      });

      const endpoint = exportType === 'full' 
        ? `/api/export/full?${params.toString()}`
        : `/api/export/${exportType}?${params.toString()}`;

      const response = await fetch(endpoint);
      
      if (!response.ok) {
        throw new Error('Export failed');
      }

      // Get filename from headers or create default
      const contentDisposition = response.headers.get('content-disposition');
      let filename = `securiti-${exportType}-${new Date().toISOString().split('T')[0]}.${exportFormat}`;
      
      if (contentDisposition) {
        const match = contentDisposition.match(/filename="(.+)"/);
        if (match) filename = match[1];
      }

      // Download file
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);

      setExportResult({ success: true, message: `${filename} downloaded successfully` });
      
      // Close dialog after short delay
      setTimeout(() => {
        setDialogOpen(false);
        setExportResult(null);
      }, 1500);
    } catch (error) {
      console.error('Export error:', error);
      setExportResult({ success: false, message: 'Failed to export data. Please try again.' });
    } finally {
      setExporting(false);
    }
  };

  // Quick export (no options)
  const handleQuickExport = async (type: ExportType, format: ExportFormat) => {
    setExporting(true);
    
    try {
      const params = new URLSearchParams({ format });
      const response = await fetch(`/api/export/${type}?${params.toString()}`);
      
      if (!response.ok) throw new Error('Export failed');
      
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `securiti-${type}-quick.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      console.error('Quick export error:', error);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex items-center gap-2">
      {/* Quick Export Buttons */}
      <Button 
        variant="outline" 
        size="sm"
        onClick={() => handleQuickExport('vulnerabilities', 'csv')}
        disabled={exporting}
        title="Quick Export Vulnerabilities (CSV)"
      >
        <FileSpreadsheet className="h-4 w-4 mr-1" />
        Vulns CSV
      </Button>
      
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogTrigger asChild>
          <Button variant="outline" size="sm" disabled={exporting}>
            {exporting ? (
              <Loader2 className="h-4 w-4 mr-1 animate-spin" />
            ) : (
              <Download className="h-4 w-4 mr-1" />
            )}
            Export
          </Button>
        </DialogTrigger>
        
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Export Data</DialogTitle>
            <DialogDescription>
              Configure and download your security data
            </DialogDescription>
          </DialogHeader>
          
          <div className="space-y-6 py-4">
            {/* Export Type */}
            <div className="space-y-2">
              <Label>Export Type</Label>
              <Select value={exportType} onValueChange={(v) => setExportType(v as ExportType)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="vulnerabilities">Vulnerabilities</SelectItem>
                  <SelectItem value="assets">Assets</SelectItem>
                  <SelectItem value="scans">Scan Results</SelectItem>
                  <SelectItem value="full">Full Backup (All Data)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {/* Format */}
            <div className="space-y-2">
              <Label>Format</Label>
              <div className="flex gap-3">
                <button
                  onClick={() => setExportFormat('csv')}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg border transition-all ${
                    exportFormat === 'csv'
                      ? 'border-primary bg-primary/10 text-primary'
                      : 'border-border hover:border-primary/50'
                  }`}
                >
                  <FileSpreadsheet className="h-4 w-4" />
                  CSV
                </button>
                <button
                  onClick={() => setExportFormat('json')}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg border transition-all ${
                    exportFormat === 'json'
                      ? 'border-primary bg-primary/10 text-primary'
                      : 'border-border hover:border-primary/50'
                  }`}
                >
                  <FileJson className="h-4 w-4" />
                  JSON
                </button>
              </div>
            </div>

            {/* Date Range */}
            {(exportType === 'vulnerabilities' || exportType === 'scans') && (
              <div className="space-y-2">
                <Label>Date Range</Label>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label className="text-xs text-muted-foreground">From</Label>
                    <input
                      type="date"
                      className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
                      value={options.dateFrom}
                      onChange={(e) => setOptions(prev => ({ ...prev, dateFrom: e.target.value }))}
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">To</Label>
                    <input
                      type="date"
                      className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
                      value={options.dateTo}
                      onChange={(e) => setOptions(prev => ({ ...prev, dateTo: e.target.value }))}
                    />
                  </div>
                </div>
              </div>
            )}

            {/* Severity Filter */}
            {exportType === 'vulnerabilities' && (
              <div className="space-y-2">
                <Label>Severity Filter</Label>
                <div className="flex flex-wrap gap-2">
                  {SEVERITY_OPTIONS.map((sev) => (
                    <button
                      key={sev.value}
                      onClick={() => toggleSeverity(sev.value)}
                      className={`px-3 py-1 rounded-full text-xs font-medium transition-all ${
                        options.severity.includes(sev.value)
                          ? 'bg-primary text-primary-foreground'
                          : 'bg-secondary text-secondary-foreground hover:bg-secondary/80'
                      } ${!options.severity.includes(sev.value) ? sev.color : ''}`}
                    >
                      {sev.label}
                    </button>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground">
                  Leave empty to include all severities
                </p>
              </div>
            )}

            {/* Include Options */}
            {exportType === 'vulnerabilities' && (
              <div className="space-y-3">
                <Label>Include in Export</Label>
                <div className="space-y-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <Checkbox
                      checked={options.includeEvidence}
                      onCheckedChange={(checked) => 
                        setOptions(prev => ({ ...prev, includeEvidence: checked === true }))
                      }
                    />
                    <span className="text-sm">Evidence & Proof of Concept</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <Checkbox
                      checked={options.includeRemediation}
                      onCheckedChange={(checked) => 
                        setOptions(prev => ({ ...prev, includeRemediation: checked === true }))
                      }
                    />
                    <span className="text-sm">Remediation Steps</span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* Result Message */}
          {exportResult && (
            <div className={`flex items-center gap-2 p-3 rounded-lg ${
              exportResult.success 
                ? 'bg-green-50 dark:bg-green-950 text-green-700 dark:text-green-300' 
                : 'bg-red-50 dark:bg-red-950 text-red-700 dark:text-red-300'
            }`}>
              {exportResult.success ? (
                <CheckCircle2 className="h-5 w-5" />
              ) : (
                <AlertCircle className="h-5 w-5" />
              )}
              <span className="text-sm">{exportResult.message}</span>
            </div>
          )}

          {/* Actions */}
          <div className="flex justify-end gap-3">
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button onClick={handleExport} disabled={exporting}>
              {exporting ? (
                <>
                  <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                  Exporting...
                </>
              ) : (
                <>
                  <Download className="h-4 w-4 mr-1" />
                  Export {exportFormat.toUpperCase()}
                </>
              )}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Standalone Quick Export Button for inline use
export function QuickExportButton({ type }: { type: ExportType }) {
  const [exporting, setExporting] = useState(false);

  const handleExport = async () => {
    setExporting(true);
    try {
      const params = new URLSearchParams({ format: 'csv' });
      const response = await fetch(`/api/export/${type}?${params.toString()}`);
      
      if (!response.ok) throw new Error('Export failed');
      
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `securiti-${type}.csv`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      console.error('Export error:', error);
    } finally {
      setExporting(false);
    }
  };

  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={handleExport}
      disabled={exporting}
      className="text-xs"
    >
      {exporting ? (
        <Loader2 className="h-3 w-3 animate-spin mr-1" />
      ) : (
        <Download className="h-3 w-3 mr-1" />
      )}
      Export
    </Button>
  );
}

export default DataExporter;
