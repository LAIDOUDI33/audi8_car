'use client';

import React, { useState } from 'react';
import UnifiedDashboard from '@/components/unified-dashboard';
import MedicalDeviceDashboard from '@/components/medical-device-dashboard';
// New Security Modules
import MalwareLabDashboard from '@/components/dashboard/malware-lab-dashboard';
import PegasusDefenderDashboard from '@/components/dashboard/pegasus-defender-dashboard';
import MobileForensicsDashboard from '@/components/dashboard/mobile-forensics-dashboard';
import DarkwebMonitorDashboard from '@/components/dashboard/darkweb-monitor-dashboard';
import PhishingSimulatorDashboard from '@/components/dashboard/phishing-simulator-dashboard';
import IncidentResponseDashboard from '@/components/dashboard/incident-response-dashboard';
import ComplianceScannerDashboard from '@/components/dashboard/compliance-scanner-dashboard';
import ThreatIntelDashboard from '@/components/dashboard/threat-intel-dashboard';
import ZeroDayTrackerDashboard from '@/components/dashboard/zero-day-tracker-dashboard';
import SocialEngineeringDashboard from '@/components/dashboard/social-engineering-dashboard';
// Batch 11: Advanced Security Modules
import RansomwareSimulatorDashboard from '@/components/dashboard/ransomware-simulator-dashboard';
import InsiderThreatDashboard from '@/components/dashboard/insider-threat-dashboard';
import RedTeamOpsDashboard from '@/components/dashboard/red-team-ops-dashboard';
import BlueTeamDefenderDashboard from '@/components/dashboard/blue-team-defender-dashboard';
import BugBountyDashboard from '@/components/dashboard/bug-bounty-dashboard';
import SoarPlatformDashboard from '@/components/dashboard/soar-platform-dashboard';
import ThreatHuntingDashboard from '@/components/dashboard/threat-hunting-dashboard';
import AttackPathAnalysisDashboard from '@/components/dashboard/attack-path-analysis-dashboard';
import { Crosshair, Shield, Cpu, Wifi, Smartphone, Cloud, Bug, FileText, Settings, Eye, Search, Phone, Mail, AlertTriangle, ShieldCheck, Radar, Lock, User, Target, Sword, Zap, Trophy, Puzzle, Telescope, ShieldAlert, UserCheck, GitBranch } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';

// Navigation items for all dashboards
const navItems = [
  // Core
  { id: 'unified-dashboard', label: '🎯 Command Center', icon: Crosshair, description: 'Unified Security Ops' },
  
  // NEW: Critical Security Modules (Batch 10)
  { id: 'malware-lab', label: '🦠 Malware Lab', icon: Bug, description: 'Sandbox & Analysis' },
  { id: 'pegasus-defender', label: '🛡️ Pegasus Defender', icon: Shield, description: 'Spyware Protection' },
  { id: 'mobile-forensics', label: '📱 Mobile Forensics', icon: Smartphone, description: 'iOS/Android DFIR' },
  { id: 'darkweb-monitor', label: '👁️ Dark Web Monitor', icon: Eye, description: 'Breach Detection' },
  { id: 'phishing-simulator', label: '🎣 Phishing Sim', icon: Mail, description: 'Security Training' },
  { id: 'incident-response', label: '🚨 Incident Response', icon: AlertTriangle, description: 'IR Playbooks' },
  { id: 'compliance-scanner', label: '✅ Compliance Scanner', icon: ShieldCheck, description: 'GDPR/HIPAA/PCI' },
  { id: 'threat-intel', label: '📡 Threat Intel', icon: Radar, description: 'IOC/APT Tracking' },
  { id: 'zero-day-tracker', label: '💥 Zero-Day Tracker', icon: Lock, description: 'CVE Monitoring' },
  { id: 'social-engineering', label: '🎭 Social Eng.', icon: User, description: 'OSINT & Testing' },
  
  // NEW: Advanced Security Modules (Batch 11)
  { id: 'ransomware-simulator', label: '💀 Ransomware Sim', icon: ShieldAlert, description: 'Attack Simulation' },
  { id: 'insider-threat', label: '👤 Insider Threat', icon: UserCheck, description: 'UEBA/DLP Monitor' },
  { id: 'red-team-ops', label: '⚔️ Red Team Ops', icon: Sword, description: 'Offensive Security' },
  { id: 'blue-team-defender', label: '🛡️ Blue Team SOC', icon: Shield, description: 'Defense Operations' },
  { id: 'bug-bounty', label: '🐛 Bug Bounty', icon: Trophy, description: 'Vuln Disclosure' },
  { id: 'soar-platform', label: '⚡ SOAR Platform', icon: Zap, description: 'Automation & Response' },
  { id: 'threat-hunting', label: '🔍 Threat Hunting', icon: Telescope, description: 'Proactive Search' },
  { id: 'attack-path-analysis', label: '🗺️ Attack Path', icon: GitBranch, description: 'BAS Engine' },
  
  // Existing Categories
  { id: 'medical-device', label: '🏥 Medical Devices', icon: Shield, description: 'IoMT Security' },
  { id: 'network-security', label: '🌐 Network Security', icon: Wifi, description: 'Network Analysis' },
  { id: 'iot-hacking', label: '🔌 IoT Hacking', icon: Cpu, description: 'Embedded Systems' },
  { id: 'mobile-security', label: '📲 Mobile Security', icon: Phone, description: 'App Testing' },
  { id: 'cloud-security', label: '☁️ Cloud Security', icon: Cloud, description: 'AWS/Azure/GCP' },
  { id: 'reports', label: '📊 Reports', icon: FileText, description: 'Compliance & Audit' },
];

export default function Home() {
  const [activeView, setActiveView] = useState('unified-dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div className="min-h-screen bg-background flex">
      {/* Sidebar Navigation */}
      <aside className={`${sidebarOpen ? 'w-64' : 'w-16'} transition-all duration-300 border-r bg-card/50 backdrop-blur-sm flex flex-col`}>
        {/* Logo/Brand */}
        <div className="p-4 border-b">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-primary to-primary/60 flex items-center justify-center shrink-0">
              <Crosshair className="h-5 w-5 text-primary-foreground" />
            </div>
            {sidebarOpen && (
              <div>
                <h1 className="font-bold text-lg leading-tight">SECURITI</h1>
                <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Enterprise Security</p>
              </div>
            )}
          </div>
        </div>

        {/* Navigation Items */}
        <nav className="flex-1 p-2 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const IconComponent = item.icon;
            const isActive = activeView === item.id;
            
            return (
              <button
                key={item.id}
                onClick={() => setActiveView(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-all ${
                  isActive 
                    ? 'bg-primary text-primary-foreground shadow-lg shadow-primary/25' 
                    : 'hover:bg-accent text-muted-foreground hover:text-foreground'
                }`}
              >
                <IconComponent className="h-5 w-5 shrink-0" />
                {sidebarOpen && (
                  <div className="min-w-0">
                    <span className="block text-sm font-medium truncate">{item.label}</span>
                    <span className={`block text-[10px] ${isActive ? 'text-primary-foreground/80' : 'text-muted-foreground'} truncate`}>
                      {item.description}
                    </span>
                  </div>
                )}
                {isActive && sidebarOpen && (
                  <Badge variant="secondary" className="ml-auto text-[10px] px-1.5 py-0 h-5">
                    Active
                  </Badge>
                )}
              </button>
            );
          })}
        </nav>

        {/* Footer */}
        <div className="p-4 border-t">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="w-full justify-center"
          >
            {sidebarOpen ? '← Collapse' : '→'}
          </Button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-auto">
        {/* Core Views */}
        {activeView === 'unified-dashboard' && <UnifiedDashboard />}
        {activeView === 'medical-device' && <MedicalDeviceDashboard />}
        
        {/* NEW: Critical Security Module Dashboards */}
        {activeView === 'malware-lab' && <MalwareLabDashboard />}
        {activeView === 'pegasus-defender' && <PegasusDefenderDashboard />}
        {activeView === 'mobile-forensics' && <MobileForensicsDashboard />}
        {activeView === 'darkweb-monitor' && <DarkwebMonitorDashboard />}
        {activeView === 'phishing-simulator' && <PhishingSimulatorDashboard />}
        {activeView === 'incident-response' && <IncidentResponseDashboard />}
        {activeView === 'compliance-scanner' && <ComplianceScannerDashboard />}
        {activeView === 'threat-intel' && <ThreatIntelDashboard />}
        {activeView === 'zero-day-tracker' && <ZeroDayTrackerDashboard />}
        {activeView === 'social-engineering' && <SocialEngineeringDashboard />}
        
        {/* NEW: Advanced Security Module Dashboards (Batch 11) */}
        {activeView === 'ransomware-simulator' && <RansomwareSimulatorDashboard />}
        {activeView === 'insider-threat' && <InsiderThreatDashboard />}
        {activeView === 'red-team-ops' && <RedTeamOpsDashboard />}
        {activeView === 'blue-team-defender' && <BlueTeamDefenderDashboard />}
        {activeView === 'bug-bounty' && <BugBountyDashboard />}
        {activeView === 'soar-platform' && <SoarPlatformDashboard />}
        {activeView === 'threat-hunting' && <ThreatHuntingDashboard />}
        {activeView === 'attack-path-analysis' && <AttackPathAnalysisDashboard />}
        
        {/* Placeholder views for other navigation items */}
        {!['unified-dashboard', 'medical-device', 'malware-lab', 'pegasus-defender', 'mobile-forensics', 'darkweb-monitor', 'phishing-simulator', 'incident-response', 'compliance-scanner', 'threat-intel', 'zero-day-tracker', 'social-engineering', 'ransomware-simulator', 'insider-threat', 'red-team-ops', 'blue-team-defender', 'bug-bounty', 'soar-platform', 'threat-hunting', 'attack-path-analysis'].includes(activeView) && (
          <div className="flex items-center justify-center min-h-[calc(100vh-200px)] p-8">
            <div className="text-center space-y-4 max-w-md">
              <div className="w-20 h-20 rounded-full bg-muted flex items-center justify-center mx-auto">
                <Settings className="h-10 w-10 text-muted-foreground" />
              </div>
              <h2 className="text-2xl font-bold">
                {navItems.find(item => item.id === activeView)?.label || 'Module'}
              </h2>
              <p className="text-muted-foreground">
                This module is currently under development. Check back soon for updates.
              </p>
              <Button 
                variant="outline" 
                onClick={() => setActiveView('unified-dashboard')}
                className="mt-4"
              >
                Return to Command Center
              </Button>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
