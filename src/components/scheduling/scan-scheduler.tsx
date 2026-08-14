'use client';

/**
 * Scan Scheduler Component - Phase 1 Feature
 * 
 * Provides comprehensive scan scheduling and automation capabilities:
 * - Create recurring scans (hourly, daily, weekly, monthly)
 * - Cron-like expression builder with visual UI
 * - Enable/disable schedules
 * - View upcoming and past scheduled scans
 * - Manual schedule execution
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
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
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Calendar,
  Clock,
  Play,
  Pause,
  Trash2,
  Plus,
  RefreshCw,
  History,
  AlertCircle,
  CheckCircle2,
  Timer,
  Zap,
  Settings,
  ArrowRight,
} from 'lucide-react';

// Types
interface ScheduleConfig {
  target: string;
  toolId: string;
  scanType?: string;
  timeout?: number;
  notifyOnComplete?: boolean;
}

interface Schedule {
  id: string;
  name: string;
  description: string | null;
  target: string;
  toolId: string;
  cronExpression: string;
  scheduleType: ScheduleType;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  runCount: number;
  config: string | null;
  createdAt: string;
  updatedAt: string;
}

type ScheduleType = 'HOURLY' | 'DAILY' | 'WEEKLY' | 'MONTHLY' | 'CUSTOM';

// Tool options for scheduling
const SCHEDULABLE_TOOLS = [
  { id: 'port-scanner', name: 'Port Scanner', icon: '🔌' },
  { id: 'web-scanner', name: 'Web Vulnerability Scanner', icon: '🌐' },
  { id: 'sqli-scanner', name: 'SQL Injection Scanner', icon: '💉' },
  { id: 'xss-scanner', name: 'XSS Scanner', icon: '⚡' },
  { id: 'tech-detector', name: 'Technology Detector', icon: '🔍' },
  { id: 'headers-scanner', name: 'Security Headers Scanner', icon: '🛡️' },
  { id: 'directory-buster', name: 'Directory Buster', icon: '📁' },
  { id: 'subdomain-scanner', name: 'Subdomain Scanner', icon: '🌍' },
  { id: 'api-scanner', name: 'API Security Scanner', icon: '🔗' },
  { id: 'compliance-checker', name: 'Compliance Checker', icon: '✅' },
];

// Predefined cron expressions
const CRON_PRESETS: Record<ScheduleType, string> = {
  HOURLY: '0 * * * *',
  DAILY: '0 2 * * *',
  WEEKLY: '0 2 * * 0',
  MONTHLY: '0 2 1 * *',
  CUSTOM: '',
};

const SCHEDULE_LABELS: Record<ScheduleType, string> = {
  HOURLY: 'Every Hour',
  DAILY: 'Daily at 2 AM',
  WEEKLY: 'Weekly (Sunday 2 AM)',
  MONTHLY: 'Monthly (1st at 2 AM)',
  CUSTOM: 'Custom Cron',
};

// Parse cron to human readable
function parseCronToHuman(cron: string): string {
  const parts = cron.split(/\s+/);
  if (parts.length !== 5) return cron;
  
  const [minute, hour, dayOfMonth, month, dayOfWeek] = parts;
  
  if (cron === CRON_PRESETS.HOURLY) return 'Every hour';
  if (cron === CRON_PRESETS.DAILY) return `Daily at ${parseInt(hour)}:00`;
  if (cron === CRON_PRESETS.WEEKLY) return `Weekly on Sunday at ${parseInt(hour)}:00`;
  if (cron === CRON_PRESETS.MONTHLY) return `Monthly on the ${parseInt(dayOfMonth)}st at ${parseInt(hour)}:00`;
  
  return `${minute} ${hour} ${dayOfMonth} ${month} ${dayOfWeek}`;
}

// Format date
function formatDate(dateStr: string | null): string {
  if (!dateStr) return 'Never';
  const date = new Date(dateStr);
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

// Format relative time
function timeAgo(dateStr: string | null): string {
  if (!dateStr) return 'Never';
  const now = new Date();
  const date = new Date(dateStr);
  const seconds = Math.floor((now.getTime() - date.getTime()) / 1000);
  
  if (seconds < 60) return 'Just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

// Main Component
export function ScanScheduler() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [executingId, setExecutingId] = useState<string | null>(null);
  
  // Form state
  const [formName, setFormName] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formTarget, setFormTarget] = useState('');
  const [formToolId, setFormToolId] = useState('');
  const [formScheduleType, setFormScheduleType] = useState<ScheduleType>('DAILY');
  const [formCronExpression, setCronExpression] = useState(CRON_PRESETS.DAILY);
  const [formEnabled, setFormEnabled] = useState(true);

  // Fetch schedules
  const fetchSchedules = useCallback(async () => {
    try {
      setLoading(true);
      const response = await fetch('/api/schedules');
      if (response.ok) {
        const data = await response.json();
        setSchedules(data.schedules || []);
      }
    } catch (error) {
      console.error('Failed to fetch schedules:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchSchedules();
  }, [fetchSchedules]);

  // Handle schedule type change
  const handleScheduleTypeChange = (type: ScheduleType) => {
    setFormScheduleType(type);
    if (type !== 'CUSTOM') {
      setCronExpression(CRON_PRESETS[type]);
    }
  };

  // Create new schedule
  const handleCreateSchedule = async () => {
    if (!formName || !formTarget || !formToolId) {
      return;
    }

    const config: ScheduleConfig = {
      target: formTarget,
      toolId: formToolId,
      notifyOnComplete: true,
    };

    try {
      const response = await fetch('/api/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: formName,
          description: formDescription || null,
          target: formTarget,
          toolId: formToolId,
          cronExpression: formCronExpression,
          scheduleType: formScheduleType,
          enabled: formEnabled,
          config,
        }),
      });

      if (response.ok) {
        // Reset form
        setFormName('');
        setFormDescription('');
        setFormTarget('');
        setFormToolId('');
        setFormScheduleType('DAILY');
        setCronExpression(CRON_PRESETS.DAILY);
        setFormEnabled(true);
        setDialogOpen(false);
        
        // Refresh list
        fetchSchedules();
      }
    } catch (error) {
      console.error('Failed to create schedule:', error);
    }
  };

  // Toggle schedule enabled/disabled
  const handleToggleSchedule = async (id: string, enabled: boolean) => {
    try {
      const response = await fetch(`/api/schedules/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !enabled }),
      });

      if (response.ok) {
        fetchSchedules();
      }
    } catch (error) {
      console.error('Failed to toggle schedule:', error);
    }
  };

  // Delete schedule
  const handleDeleteSchedule = async (id: string) => {
    if (!confirm('Are you sure you want to delete this schedule?')) return;

    try {
      const response = await fetch(`/api/schedules/${id}`, {
        method: 'DELETE',
      });

      if (response.ok) {
        fetchSchedules();
      }
    } catch (error) {
      console.error('Failed to delete schedule:', error);
    }
  };

  // Execute schedule manually
  const handleExecuteNow = async (schedule: Schedule) => {
    setExecutingId(schedule.id);
    
    try {
      const response = await fetch(`/api/schedules/${schedule.id}/execute`, {
        method: 'POST',
      });

      if (response.ok) {
        fetchSchedules();
      }
    } catch (error) {
      console.error('Failed to execute schedule:', error);
    } finally {
      setExecutingId(null);
    }
  };

  // Stats
  const activeSchedules = schedules.filter(s => s.enabled).length;
  const totalRuns = schedules.reduce((sum, s) => sum + s.runCount, 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Calendar className="h-5 w-5 text-primary" />
            Scan Scheduling & Automation
          </h3>
          <p className="text-sm text-muted-foreground mt-1">
            Configure automated recurring security scans
          </p>
        </div>
        
        <div className="flex items-center gap-3">
          {/* Stats badges */}
          <Badge variant="outline" className="gap-1">
            <Zap className="h-3 w-3 text-green-500" />
            {activeSchedules} Active
          </Badge>
          <Badge variant="outline" className="gap-1">
            <History className="h-3 w-3" />
            {totalRuns} Total Runs
          </Badge>
          
          <Button onClick={fetchSchedules} variant="outline" size="sm">
            <RefreshCw className="h-4 w-4 mr-1" />
            Refresh
          </Button>
          
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plus className="h-4 w-4 mr-1" />
                New Schedule
              </Button>
            </DialogTrigger>
            
            <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle>Create Scheduled Scan</DialogTitle>
                <DialogDescription>
                  Set up an automated recurring security scan
                </DialogDescription>
              </DialogHeader>
              
              <div className="space-y-4 py-4">
                {/* Name */}
                <div className="space-y-2">
                  <Label htmlFor="name">Schedule Name *</Label>
                  <Input
                    id="name"
                    placeholder="e.g., Daily Production Scan"
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                  />
                </div>

                {/* Description */}
                <div className="space-y-2">
                  <Label htmlFor="description">Description</Label>
                  <Textarea
                    id="description"
                    placeholder="Optional description..."
                    value={formDescription}
                    onChange={(e) => setFormDescription(e.target.value)}
                    rows={2}
                  />
                </div>

                {/* Target */}
                <div className="space-y-2">
                  <Label htmlFor="target">Target URL/IP *</Label>
                  <Input
                    id="target"
                    placeholder="e.g., https://example.com or 192.168.1.0/24"
                    value={formTarget}
                    onChange={(e) => setFormTarget(e.target.value)}
                  />
                </div>

                {/* Tool Selection */}
                <div className="space-y-2">
                  <Label>Scanner Tool *</Label>
                  <Select value={formToolId} onValueChange={setFormToolId}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select a scanner..." />
                    </SelectTrigger>
                    <SelectContent>
                      {SCHEDULABLE_TOOLS.map((tool) => (
                        <SelectItem key={tool.id} value={tool.id}>
                          <span className="flex items-center gap-2">
                            <span>{tool.icon}</span>
                            {tool.name}
                          </span>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                {/* Schedule Type */}
                <div className="space-y-2">
                  <Label>Schedule Type</Label>
                  <Select 
                    value={formScheduleType} 
                    onValueChange={(v) => handleScheduleTypeChange(v as ScheduleType)}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(SCHEDULE_LABELS).map(([type, label]) => (
                        <SelectItem key={type} value={type}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                {/* Custom Cron Expression */}
                {formScheduleType === 'CUSTOM' && (
                  <div className="space-y-2">
                    <Label htmlFor="cron">Cron Expression</Label>
                    <Input
                      id="cron"
                      placeholder="e.g., */30 * * * * (every 30 minutes)"
                      value={formCronExpression}
                      onChange={(e) => setCronExpression(e.target.value)}
                    />
                    <p className="text-xs text-muted-foreground">
                      Format: minute hour day-of-month month day-of-week
                    </p>
                  </div>
                )}

                {/* Enabled toggle */}
                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div>
                    <Label className="text-sm font-medium">Enabled</Label>
                    <p className="text-xs text-muted-foreground">
                      Schedule will run automatically when enabled
                    </p>
                  </div>
                  <Switch checked={formEnabled} onCheckedChange={setFormEnabled} />
                </div>
              </div>
              
              <DialogFooter>
                <Button variant="outline" onClick={() => setDialogOpen(false)}>
                  Cancel
                </Button>
                <Button 
                  onClick={handleCreateSchedule}
                  disabled={!formName || !formTarget || !formToolId}
                >
                  Create Schedule
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {/* Schedules List */}
      {loading ? (
        <Card>
          <CardContent className="flex items-center justify-center py-12">
            <div className="flex items-center gap-2 text-muted-foreground">
              <RefreshCw className="h-5 w-5 animate-spin" />
              Loading schedules...
            </div>
          </CardContent>
        </Card>
      ) : schedules.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <Calendar className="h-12 w-12 text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">No Scheduled Scans</h3>
            <p className="text-sm text-muted-foreground mb-4 max-w-md">
              Create your first scheduled scan to automate recurring security assessments.
              Set up daily, weekly, or custom intervals.
            </p>
            <Button onClick={() => setDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-1" />
              Create Your First Schedule
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4">
          {schedules.map((schedule) => (
            <Card key={schedule.id} className={`transition-all ${!schedule.enabled ? 'opacity-60' : ''}`}>
              <CardContent className="p-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex items-start gap-4 flex-1 min-w-0">
                    {/* Status indicator */}
                    <div className={`mt-1 h-3 w-3 rounded-full ${schedule.enabled ? 'bg-green-500' : 'bg-gray-400'}`} />
                    
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <h4 className="font-medium truncate">{schedule.name}</h4>
                        <Badge variant={schedule.enabled ? 'default' : 'secondary'} className="text-xs">
                          {schedule.scheduleType}
                        </Badge>
                      </div>
                      
                      {schedule.description && (
                        <p className="text-sm text-muted-foreground mb-2 line-clamp-1">
                          {schedule.description}
                        </p>
                      )}
                      
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <ArrowRight className="h-3 w-3" />
                          {schedule.target}
                        </span>
                        <span className="flex items-center gap-1">
                          <Timer className="h-3 w-3" />
                          {parseCronToHuman(schedule.cronExpression)}
                        </span>
                        <span className="flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          Next: {formatDate(schedule.nextRunAt)}
                        </span>
                        <span className="flex items-center gap-1">
                          <History className="h-3 w-3" />
                          Last: {timeAgo(schedule.lastRunAt)}
                        </span>
                        <span>
                          Runs: {schedule.runCount}
                        </span>
                      </div>
                    </div>
                  </div>
                  
                  {/* Actions */}
                  <div className="flex items-center gap-2 shrink-0">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleExecuteNow(schedule)}
                      disabled={executingId === schedule.id}
                    >
                      {executingId === schedule.id ? (
                        <RefreshCw className="h-4 w-4 animate-spin" />
                      ) : (
                        <Play className="h-4 w-4" />
                      )}
                      Run Now
                    </Button>
                    
                    <Button
                      size="icon"
                      variant="ghost"
                      onClick={() => handleToggleSchedule(schedule.id, schedule.enabled)}
                    >
                      {schedule.enabled ? (
                        <Pause className="h-4 w-4 text-yellow-500" />
                      ) : (
                        <Play className="h-4 w-4 text-green-500" />
                      )}
                    </Button>
                    
                    <Button
                      size="icon"
                      variant="ghost"
                      onClick={() => handleDeleteSchedule(schedule.id)}
                    >
                      <Trash2 className="h-4 w-4 text-destructive" />
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

export default ScanScheduler;
