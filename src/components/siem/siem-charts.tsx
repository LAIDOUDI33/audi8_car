'use client';

/**
 * SIEM Charts Component
 * Data visualizations for SIEM analytics using pure CSS/SVG
 */

import React, { useMemo, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  SourceIPData,
  EventTypeDistribution,
  SeverityTrend,
  HourlyVolume,
  Severity,
  SEVERITY_COLORS,
} from './siem-types';
import {
  BarChart3,
  PieChart,
  TrendingUp,
  Globe,
  Clock,
  Activity,
  Maximize2,
  Minimize2,
} from 'lucide-react';

interface SIEMChartsProps {
  sourceIPs?: SourceIPData[];
  eventTypeDistribution?: EventTypeDistribution[];
  severityTrend?: SeverityTrend[];
  hourlyVolume?: HourlyVolume[];
}

// Mock data generators
function generateSourceIPData(): SourceIPData[] {
  return [
    { ip: '45.33.32.156', eventCount: 847, severity: 'critical' },
    { ip: '192.168.1.100', eventCount: 623, severity: 'high' },
    { ip: '10.0.0.55', eventCount: 512, severity: 'medium' },
    { ip: '185.220.101.0', eventCount: 445, severity: 'critical' },
    { ip: '172.16.0.25', eventCount: 389, severity: 'low' },
    { ip: '203.0.113.50', eventCount: 334, severity: 'high' },
    { ip: '192.168.2.200', eventCount: 278, severity: 'info' },
    { ip: '198.51.100.23', eventCount: 234, severity: 'medium' },
    { ip: '10.10.10.1', eventCount: 198, severity: 'high' },
    { ip: '172.20.0.100', eventCount: 167, severity: 'low' },
  ];
}

function generateEventTypeData(): EventTypeDistribution[] {
  return [
    { type: 'network', count: 2456, percentage: 28 },
    { type: 'authentication', count: 1893, percentage: 22 },
    { type: 'file', count: 1234, percentage: 14 },
    { type: 'process', count: 987, percentage: 11 },
    { type: 'dns', count: 876, percentage: 10 },
    { type: 'malware', count: 654, percentage: 7 },
    { type: 'web', count: 432, percentage: 5 },
    { type: 'privilege', count: 268, percentage: 3 },
  ];
}

function generateSeverityTrend(): SeverityTrend[] {
  const data: SeverityTrend[] = [];
  const now = new Date();
  
  for (let i = 23; i >= 0; i--) {
    const hour = new Date(now);
    hour.setHours(hour.getHours() - i);
    
    data.push({
      timestamp: hour.toISOString(),
      critical: Math.floor(Math.random() * 15) + (i > 18 ? 5 : 0),
      high: Math.floor(Math.random() * 30) + 10,
      medium: Math.floor(Math.random() * 50) + 20,
      low: Math.floor(Math.random() * 40) + 30,
      info: Math.floor(Math.random() * 60) + 40,
    });
  }
  
  return data;
}

function generateHourlyVolume(): HourlyVolume[] {
  const data: HourlyVolume[] = [];
  
  for (let i = 0; i < 24; i++) {
    // Simulate higher activity during business hours
    const baseVolume = 500;
    const businessHourBoost = (i >= 8 && i <= 18) ? 300 : 0;
    const randomVariance = Math.floor(Math.random() * 400) - 200;
    
    data.push({
      hour: i,
      volume: baseVolume + businessHourBoost + randomVariance,
    });
  }
  
  return data;
}

// Color palette for charts
const CHART_COLORS = [
  '#ef4444', // red
  '#f97316', // orange
  '#eab308', // yellow
  '#3b82f6', // blue
  '#22c55e', // green
  '#a855f7', // purple
  '#ec4899', // pink
  '#06b6d4', // cyan
];

export function SIEMCharts({
  sourceIPs: externalSourceIPs,
  eventTypeDistribution: externalEventTypeDist,
  severityTrend: externalSeverityTrend,
  hourlyVolume: externalHourlyVolume,
}: SIEMChartsProps) {
  const [expandedChart, setExpandedChart] = useState<string | null>(null);

  const sourceIPs = useMemo(() => externalSourceIPs || generateSourceIPData(), [externalSourceIPs]);
  const eventTypeDistribution = useMemo(() => externalEventTypeDist || generateEventTypeData(), [externalEventTypeDist]);
  const severityTrend = useMemo(() => externalSeverityTrend || generateSeverityTrend(), [externalSeverityTrend]);
  const hourlyVolume = useMemo(() => externalHourlyVolume || generateHourlyVolume(), [externalHourlyVolume]);

  const toggleExpand = (chartId: string) => {
    setExpandedChart(expandedChart === chartId ? null : chartId);
  };

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* Top Row: Source IPs and Event Types */}
        <div className={`grid ${expandedChart === 'source-ips' ? 'grid-cols-1' : 'grid-cols-1 lg:grid-cols-2'} gap-4`}>
          {/* Top Source IPs Chart */}
          <Card className={expandedChart === 'source-ips' ? 'col-span-1' : ''}>
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <Globe className="h-4 w-4 text-primary" />
                  Top Source IPs
                </CardTitle>
                <button onClick={() => toggleExpand('source-ips')} className="p-1 hover:bg-muted rounded">
                  {expandedChart === 'source-ips' ? (
                    <Minimize2 className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <Maximize2 className="h-4 w-4 text-muted-foreground" />
                  )}
                </button>
              </div>
            </CardHeader>
            <CardContent>
              <HorizontalBarChart 
                data={sourceIPs} 
                maxItems={expandedChart === 'source-ips' ? 20 : 8}
              />
            </CardContent>
          </Card>

          {/* Event Type Distribution */}
          <Card className={expandedChart === 'event-types' ? 'col-span-1' : ''}>
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <PieChart className="h-4 w-4 text-primary" />
                  Event Type Distribution
                </CardTitle>
                <button onClick={() => toggleExpand('event-types')} className="p-1 hover:bg-muted rounded">
                  {expandedChart === 'event-types' ? (
                    <Minimize2 className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <Maximize2 className="h-4 w-4 text-muted-foreground" />
                  )}
                </button>
              </div>
            </CardHeader>
            <CardContent>
              <DonutChart data={eventTypeDistribution} />
            </CardContent>
          </Card>
        </div>

        {/* Middle Row: Severity Trend */}
        <Card className={expandedChart === 'severity-trend' ? '' : ''}>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <TrendingUp className="h-4 w-4 text-primary" />
                Severity Trend (24 Hours)
              </CardTitle>
              <div className="flex items-center gap-2">
                {/* Legend */}
                <div className="hidden md:flex items-center gap-3 mr-4">
                  {(['critical', 'high', 'medium', 'low'] as Severity[]).map(sev => (
                    <div key={sev} className="flex items-center gap-1">
                      <span className={`w-2 h-2 rounded-full ${SEVERITY_COLORS[sev].dot}`} />
                      <span className="text-xs text-muted-foreground capitalize">{sev}</span>
                    </div>
                  ))}
                </div>
                <button onClick={() => toggleExpand('severity-trend')} className="p-1 hover:bg-muted rounded">
                  {expandedChart === 'severity-trend' ? (
                    <Minimize2 className="h-4 w-4 text-muted-foreground" />
                  ) : (
                    <Maximize2 className="h-4 w-4 text-muted-foreground" />
                  )}
                </button>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <LineChart data={severityTrend} height={expandedChart === 'severity-trend' ? 300 : 180} />
          </CardContent>
        </Card>

        {/* Bottom Row: Hourly Volume */}
        <Card className={expandedChart === 'hourly-volume' ? '' : ''}>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-primary" />
                Hourly Event Volume
              </CardTitle>
              <button onClick={() => toggleExpand('hourly-volume')} className="p-1 hover:bg-muted rounded">
                {expandedChart === 'hourly-volume' ? (
                  <Minimize2 className="h-4 w-4 text-muted-foreground" />
                ) : (
                  <Maximize2 className="h-4 w-4 text-muted-foreground" />
                )}
              </button>
            </div>
          </CardHeader>
          <CardContent>
            <BarChart data={hourlyVolume} height={expandedChart === 'hourly-volume' ? 250 : 150} />
          </CardContent>
        </Card>

        {/* Geographic Summary (Simplified) */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Activity className="h-4 w-4 text-primary" />
              Geographic Summary
            </CardTitle>
          </CardHeader>
          <CardContent>
            <GeoSummary />
          </CardContent>
        </Card>
      </div>
    </TooltipProvider>
  );
}

// Horizontal Bar Chart Component
function HorizontalBarChart({ data, maxItems = 8 }: { data: SourceIPData[]; maxItems?: number }) {
  const displayData = data.slice(0, maxItems);
  const maxValue = Math.max(...displayData.map(d => d.eventCount));

  return (
    <div className="space-y-2">
      {displayData.map((item, idx) => (
        <Tooltip key={item.ip}>
          <TooltipTrigger asChild>
            <div className="flex items-center gap-3 group cursor-pointer">
              <span className="w-[120px] font-mono text-xs truncate text-right">{item.ip}</span>
              <div className="flex-1 h-5 bg-muted rounded overflow-hidden">
                <div
                  className={`h-full rounded transition-all duration-500 ${
                    SEVERITY_COLORS[item.severity].bg.replace('/15', '/60')
                  }`}
                  style={{ width: `${(item.eventCount / maxValue) * 100}%` }}
                >
                  <div className={`h-full ${SEVERITY_COLORS[item.severity].bg} opacity-80`} style={{ width: '100%' }} />
                </div>
              </div>
              <span className="w-[50px] text-right text-xs font-mono text-muted-foreground group-hover:text-foreground">
                {item.eventCount.toLocaleString()}
              </span>
            </div>
          </TooltipTrigger>
          <TooltipContent>
            <div className="text-xs space-y-1">
              <p><strong>IP:</strong> {item.ip}</p>
              <p><strong>Events:</strong> {item.eventCount.toLocaleString()}</p>
              <p><strong>Top Severity:</strong> <span className="capitalize">{item.severity}</span></p>
            </div>
          </TooltipContent>
        </Tooltip>
      ))}
    </div>
  );
}

// Donut/Pie Chart Component
function DonutChart({ data }: { data: EventTypeDistribution[] }) {
  const total = data.reduce((sum, d) => sum + d.count, 0);

  // Create SVG donut segments - use useMemo with reduce for immutability
  const segments = useMemo(() => {
    return data.reduce<{ item: EventTypeDistribution; pathData: string; color: string; startAngle: number; endAngle: number }[]>((acc, item, idx) => {
      const percentage = item.count / total;
      const prevEndAngle = acc.length > 0 ? acc[acc.length - 1].endAngle : 0;
      const startAngle = prevEndAngle;
      const endAngle = prevEndAngle + (percentage * 360);

      const largeArcFlag = percentage > 0.5 ? 1 : 0;
      
      const x1 = 50 + 40 * Math.cos((startAngle - 90) * Math.PI / 180);
      const y1 = 50 + 40 * Math.sin((startAngle - 90) * Math.PI / 180);
      const x2 = 50 + 40 * Math.cos((endAngle - 90) * Math.PI / 180);
      const y2 = 50 + 40 * Math.sin((endAngle - 90) * Math.PI / 180);

      const pathData = [
        `M 50 50`,
        `L ${x1} ${y1}`,
        `A 40 40 0 ${largeArcFlag} 1 ${x2} ${y2}`,
        `Z`,
      ].join(' ');

      return [...acc, {
        item,
        pathData,
        color: CHART_COLORS[idx % CHART_COLORS.length],
        startAngle,
        endAngle,
      }];
    }, []);
  }, [data, total]);

  return (
    <div className="flex items-center gap-6">
      {/* Donut Chart */}
      <svg viewBox="0 0 100 100" className="w-32 h-32 shrink-0">
        {segments.map((seg, idx) => (
          <path
            key={idx}
            d={seg.pathData}
            fill={seg.color}
            className="hover:opacity-80 transition-opacity cursor-pointer"
          />
        ))}
        {/* Center circle for donut effect */}
        <circle cx="50" cy="50" r="25" fill="hsl(var(--card))" />
        <text x="50" y="47" textAnchor="middle" className="fill-foreground text-lg font-bold" fontSize="12">
          {total.toLocaleString()}
        </text>
        <text x="50" y="58" textAnchor="middle" className="fill-muted-foreground" fontSize="5">
          Total Events
        </text>
      </svg>

      {/* Legend */}
      <div className="flex-1 grid grid-cols-2 gap-x-4 gap-y-1.5">
        {data.map((item, idx) => (
          <div key={item.type} className="flex items-center gap-2">
            <span
              className="w-3 h-3 rounded-sm shrink-0"
              style={{ backgroundColor: CHART_COLORS[idx % CHART_COLORS.length] }}
            />
            <span className="text-xs capitalize truncate">{item.type}</span>
            <span className="text-xs text-muted-foreground ml-auto">
              {item.percentage}%
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

// Line Chart Component
function LineChart({ data, height = 180 }: { data: SeverityTrend[]; height?: number }) {
  if (data.length === 0) return null;

  const width = 800;
  const padding = { top: 20, right: 20, bottom: 30, left: 40 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;

  // Find max value for scaling
  const maxValue = Math.max(...data.flatMap(d => [d.critical, d.high, d.medium, d.low]));
  const yScale = (value: number) => chartHeight - (value / maxValue) * chartHeight;
  const xScale = (index: number) => (index / (data.length - 1)) * chartWidth;

  // Generate path for each severity line
  const createPath = (key: keyof Pick<SeverityTrend, 'critical' | 'high' | 'medium' | 'low'>) =>
    data.map((d, i) => `${i === 0 ? 'M' : 'L'} ${xScale(i)} ${yScale(d[key])}`).join(' ');

  // Generate area fill
  const createArea = (key: keyof Pick<SeverityTrend, 'critical' | 'high' | 'medium' | 'low'>) =>
    `${createPath(key)} L ${xScale(data.length - 1)} ${chartHeight} L ${xScale(0)} ${chartHeight} Z`;

  const severities: Array<{ key: keyof Pick<SeverityTrend, 'critical' | 'high' | 'medium' | 'low'>; color: string }> = [
    { key: 'critical', color: '#ef4444' },
    { key: 'high', color: '#f97316' },
    { key: 'medium', color: '#eab308' },
    { key: 'low', color: '#3b82f6' },
  ];

  // X-axis labels (show every 4th label)
  const xLabels = data.filter((_, i) => i % 4 === 0).map(d => {
    const date = new Date(d.timestamp);
    return date.getHours().toString().padStart(2, '0') + ':00';
  });

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ height }}>
      {/* Grid lines */}
      {[0, 0.25, 0.5, 0.75, 1].map(ratio => (
        <g key={ratio}>
          <line
            x1={padding.left}
            y1={padding.top + chartHeight * ratio}
            x2={width - padding.right}
            y2={padding.top + chartHeight * ratio}
            stroke="currentColor"
            strokeWidth="0.5"
            className="text-border"
          />
          <text
            x={padding.left - 8}
            y={padding.top + chartHeight * ratio + 3}
            textAnchor="end"
            className="fill-muted-foreground"
            fontSize="9"
          >
            {Math.round(maxValue * (1 - ratio))}
          </text>
        </g>
      ))}

      {/* Area fills and lines */}
      <g transform={`translate(${padding.left}, ${padding.top})`}>
        {severities.map(({ key, color }) => (
          <g key={key}>
            <path
              d={createArea(key)}
              fill={color}
              opacity="0.1"
            />
            <path
              d={createPath(key)}
              fill="none"
              stroke={color}
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </g>
        ))}

        {/* X-axis labels */}
        {xLabels.map((label, i) => (
          <text
            key={i}
            x={xScale(i * 4)}
            y={chartHeight + 15}
            textAnchor="middle"
            className="fill-muted-foreground"
            fontSize="9"
          >
            {label}
          </text>
        ))}
      </g>

      {/* Y-axis title */}
      <text
        x={12}
        y={height / 2}
        textAnchor="middle"
        transform={`rotate(-90, 12, ${height / 2})`}
        className="fill-muted-foreground"
        fontSize="9"
      >
        Events
      </text>
    </svg>
  );
}

// Bar Chart Component
function BarChart({ data, height = 150 }: { data: HourlyVolume[]; height?: number }) {
  if (data.length === 0) return null;

  const width = 800;
  const padding = { top: 10, right: 10, bottom: 25, left: 35 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;

  const maxValue = Math.max(...data.map(d => d.volume));
  const barWidth = (chartWidth / data.length) * 0.7;
  const barGap = (chartWidth / data.length) * 0.3;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ height }}>
      {/* Grid lines */}
      {[0, 0.25, 0.5, 0.75, 1].map(ratio => (
        <line
          key={ratio}
          x1={padding.left}
          y1={padding.top + chartHeight * ratio}
          x2={width - padding.right}
          y2={padding.top + chartHeight * ratio}
          stroke="currentColor"
          strokeWidth="0.5"
          className="text-border"
        />
      ))}

      <g transform={`translate(${padding.left}, ${padding.top})`}>
        {data.map((item, i) => {
          const barHeight = (item.volume / maxValue) * chartHeight;
          const x = i * (barWidth + barGap) + barGap / 2;
          const y = chartHeight - barHeight;

          // Determine color based on relative volume
          const intensity = item.volume / maxValue;
          let fillColor = '#3b82f6'; // blue default
          if (intensity > 0.8) fillColor = '#ef4444'; // red for high
          else if (intensity > 0.6) fillColor = '#f97316'; // orange
          else if (intensity > 0.4) fillColor = '#eab308'; // yellow

          return (
            <g key={i}>
              <rect
                x={x}
                y={y}
                width={barWidth}
                height={barHeight}
                fill={fillColor}
                rx="2"
                className="hover:opacity-80 transition-opacity cursor-pointer"
              />
              {/* Show every 4th label */}
              {i % 4 === 0 && (
                <text
                  x={x + barWidth / 2}
                  y={chartHeight + 12}
                  textAnchor="middle"
                  className="fill-muted-foreground"
                  fontSize="8"
                >
                  {item.hour.toString().padStart(2, '0')}:00
                </text>
              )}
            </g>
          );
        })}
      </g>

      {/* Y-axis labels */}
      {[0, 0.5, 1].map(ratio => (
        <text
          key={ratio}
          x={padding.left - 8}
          y={padding.top + chartHeight * (1 - ratio) + 3}
          textAnchor="end"
          className="fill-muted-foreground"
          fontSize="8"
        >
          {Math.round(maxValue * ratio)}
        </text>
      ))}
    </svg>
  );
}

// Geographic Summary Component (Simplified)
function GeoSummary() {
  const countries = [
    { code: 'US', name: 'United States', events: 3420, flag: '🇺🇸' },
    { code: 'CN', name: 'China', events: 2156, flag: '🇨🇳' },
    { code: 'RU', name: 'Russia', events: 1876, flag: '🇷🇺' },
    { code: 'DE', name: 'Germany', events: 1234, flag: '🇩🇪' },
    { code: 'BR', name: 'Brazil', events: 987, flag: '🇧🇷' },
    { code: 'IN', name: 'India', events: 876, flag: '🇮🇳' },
    { code: 'GB', name: 'United Kingdom', events: 654, flag: '🇬🇧' },
    { code: 'Other', name: 'Other', events: 2345, flag: '🌍' },
  ];

  const totalEvents = countries.reduce((sum, c) => sum + c.events, 0);

  return (
    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
      {countries.map(country => (
        <div
          key={country.code}
          className="flex items-center gap-3 p-3 bg-muted/30 rounded-lg hover:bg-muted/50 transition-colors"
        >
          <span className="text-2xl">{country.flag}</span>
          <div className="min-w-0">
            <p className="font-medium text-sm truncate">{country.name}</p>
            <div className="flex items-center gap-2">
              <div className="flex-1 h-1.5 bg-background rounded-full overflow-hidden">
                <div
                  className="h-full bg-primary rounded-full"
                  style={{ width: `${(country.events / totalEvents) * 100}%` }}
                />
              </div>
              <span className="text-xs text-muted-foreground font-mono">
                {(country.events / totalEvents * 100).toFixed(1)}%
              </span>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

export default SIEMCharts;
