'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Activity,
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Search,
  Cpu,
  Heart,
  Droplets,
  Monitor,
  Scan,
  X,
  Network,
  Bug,
  FileText,
  BarChart3,
  Lock,
  Unlock,
  Zap,
  Eye,
  Target,
  ClipboardList,
  Database,
  Radio,
  Wifi,
  Stethoscope,
  Syringe,
  Pill,
  Crosshair,
  AlertOctagon,
  Info,
  ChevronRight,
  Download,
  RefreshCw,
  Terminal
} from 'lucide-react';

// Types
interface MedicalDevice {
  id: string;
  name: string;
  category: string;
  manufacturer: string;
  model: string;
  firmwareVersion: string;
  protocols: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  knownCVEs: string[];
  description: string;
}

interface AttackScenario {
  id: string;
  name: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  attackVector: string;
  affectedDevices: string[];
  mitigation: string;
  cweId: string;
}

interface ProtocolAnalysis {
  protocol: string;
  version: string;
  description: string;
  securityConcerns: string[];
  commonVulnerabilities: string[];
  testingMethods: string[];
}

interface ComplianceRequirement {
  framework: string;
  requirement: string;
  category: string;
  priority: 'mandatory' | 'recommended' | 'optional';
  status: 'compliant' | 'partial' | 'non_compliant' | 'not_assessed';
}

interface CaseStudy {
  id: string;
  title: string;
  date: string;
  source: string;
  deviceType: string;
  vulnerability: string;
  impact: string;
  remediation: string;
  references: string[];
}

const API_BASE = '/api?XTransformPort=3148';

// Category icons mapping
const categoryIcons: Record<string, React.ReactNode> = {
  infusion_pump: <Droplets className="h-5 w-5" />,
  pacemaker_icd: <Heart className="h-5 w-5" />,
  insulin_pump: <Syringe className="h-5 w-5" />,
  patient_monitor: <Monitor className="h-5 w-5" />,
  mri_ct_scanner: <Scan className="h-5 w-5" />,
  xray_system: <X className="h-5 w-5" />,
  hospital_network: <Network className="h-5 w-5" />
};

const categoryColors: Record<string, string> = {
  infusion_pump: 'bg-blue-100 text-blue-800',
  pacemaker_icd: 'bg-red-100 text-red-800',
  insulin_pump: 'bg-purple-100 text-purple-800',
  patient_monitor: 'bg-green-100 text-green-800',
  mri_ct_scanner: 'bg-orange-100 text-orange-800',
  xray_system: 'bg-yellow-100 text-yellow-800',
  hospital_network: 'bg-gray-100 text-gray-800'
};

const riskColors: Record<string, string> = {
  critical: 'bg-red-500 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-yellow-500 text-black',
  low: 'bg-green-500 text-white'
};

export default function MedicalDeviceDashboard() {
  const [activeTab, setActiveTab] = useState('devices');
  
  // Devices state
  const [devices, setDevices] = useState<MedicalDevice[]>([]);
  const [selectedDevice, setSelectedDevice] = useState<MedicalDevice | null>(null);
  const [deviceAnalysis, setDeviceAnalysis] = useState<any>(null);
  const [deviceSearch, setDeviceSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [loadingDevices, setLoadingDevices] = useState(false);

  // Attack simulation state
  const [attackScenarios, setAttackScenarios] = useState<AttackScenario[]>([]);
  const [selectedAttack, setSelectedAttack] = useState<string>('');
  const [selectedTarget, setSelectedTarget] = useState<string>('');
  const [simulationResult, setSimulationResult] = useState<any>(null);
  const [simulating, setSimulating] = useState(false);

  // Protocol state
  const [protocols, setProtocols] = useState<ProtocolAnalysis[]>([]);
  const [selectedProtocol, setSelectedProtocol] = useState<ProtocolAnalysis | null>(null);
  const [hl7Message, setHl7Message] = useState('');
  const [hl7Result, setHl7Result] = useState<any>(null);
  const [testingHL7, setTestingHL7] = useState(false);

  // Compliance state
  const [complianceReqs, setComplianceReqs] = useState<ComplianceRequirement[]>([]);
  const [frameworkFilter, setFrameworkFilter] = useState('all');

  // Case studies state
  const [caseStudies, setCaseStudies] = useState<CaseStudy[]>([]);

  // Risk assessment state
  const [riskAssessment, setRiskAssessment] = useState<any>(null);
  const [assessingRisk, setAssessingRisk] = useState(false);

  // Audit report state
  const [auditReport, setAuditReport] = useState<any>(null);
  const [generatingReport, setGeneratingReport] = useState(false);

  // Health check
  const [healthStatus, setHealthStatus] = useState<any>(null);

  // Fetch functions - defined before useEffect to avoid lint errors
  const fetchHealth = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/health`);
      if (res.ok) {
        const data = await res.json();
        setHealthStatus(data);
      }
    } catch (error) {
      console.error('Failed to fetch health:', error);
    }
  };

  const fetchDevices = async () => {
    setLoadingDevices(true);
    try {
      const res = await fetch(`${API_BASE}/api/devices/database`);
      if (res.ok) {
        const data = await res.json();
        setDevices(data.devices || []);
      }
    } catch (error) {
      console.error('Failed to fetch devices:', error);
    }
    setLoadingDevices(false);
  };

  const fetchAttackScenarios = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/attacks/scenarios`);
      if (res.ok) {
        const data = await res.json();
        setAttackScenarios(data.scenarios || []);
      }
    } catch (error) {
      console.error('Failed to fetch attack scenarios:', error);
    }
  };

  const fetchProtocols = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/protocols`);
      if (res.ok) {
        const data = await res.json();
        setProtocols(data.protocols || []);
      }
    } catch (error) {
      console.error('Failed to fetch protocols:', error);
    }
  };

  const fetchCompliance = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/compliance/checklist`);
      if (res.ok) {
        const data = await res.json();
        setComplianceReqs(data.requirements || []);
      }
    } catch (error) {
      console.error('Failed to fetch compliance:', error);
    }
  };

  const fetchCaseStudies = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/case-studies`);
      if (res.ok) {
        const data = await res.json();
        setCaseStudies(data.caseStudies || []);
      }
    } catch (error) {
      console.error('Failed to fetch case studies:', error);
    }
  };

  // Initialize data fetching on mount
  useEffect(() => {
    fetchHealth();
    fetchDevices();
    fetchAttackScenarios();
    fetchProtocols();
    fetchCompliance();
    fetchCaseStudies();
  }, []);

  const analyzeDevice = async (deviceId: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/analyze/device`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId })
      });
      if (res.ok) {
        const data = await res.json();
        setDeviceAnalysis(data);
      }
    } catch (error) {
      console.error('Failed to analyze device:', error);
    }
  };

  const simulateAttack = async () => {
    if (!selectedAttack || !selectedTarget) return;
    
    setSimulating(true);
    try {
      const res = await fetch(`${API_BASE}/api/simulate/attack`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          attackType: selectedAttack,
          targetDevice: selectedTarget
        })
      });
      if (res.ok) {
        const data = await res.json();
        setSimulationResult(data);
      }
    } catch (error) {
      console.error('Failed to simulate attack:', error);
    }
    setSimulating(false);
  };

  const testHL7 = async () => {
    if (!hl7Message.trim()) return;
    
    setTestingHL7(true);
    try {
      const res = await fetch(`${API_BASE}/api/protocol/hl7`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: hl7Message, testType: 'analysis' })
      });
      if (res.ok) {
        const data = await res.json();
        setHl7Result(data);
      }
    } catch (error) {
      console.error('Failed to test HL7:', error);
    }
    setTestingHL7(false);
  };

  const assessRisk = async (scope: string = 'all') => {
    setAssessingRisk(true);
    try {
      const res = await fetch(`${API_BASE}/api/assess/risk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope })
      });
      if (res.ok) {
        const data = await res.json();
        setRiskAssessment(data);
      }
    } catch (error) {
      console.error('Failed to assess risk:', error);
    }
    setAssessingRisk(false);
  };

  const generateAuditReport = async () => {
    setGeneratingReport(true);
    try {
      const res = await fetch(`${API_BASE}/api/reports/audit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          organization: 'SECURITI Healthcare Assessment',
          auditor: 'Automated Security Auditor',
          scope: 'full',
          includeRecommendations: true
        })
      });
      if (res.ok) {
        const data = await res.json();
        setAuditReport(data);
      }
    } catch (error) {
      console.error('Failed to generate report:', error);
    }
    setGeneratingReport(false);
  };

  const filteredDevices = devices.filter(d => {
    const matchesSearch = !deviceSearch || 
      d.name.toLowerCase().includes(deviceSearch.toLowerCase()) ||
      d.manufacturer.toLowerCase().includes(deviceSearch.toLowerCase()) ||
      d.model.toLowerCase().includes(deviceSearch.toLowerCase());
    const matchesCategory = categoryFilter === 'all' || d.category === categoryFilter;
    return matchesSearch && matchesCategory;
  });

  const sampleHL7Message = `MSH|^~\\&|EHRSystem|Hospital|LabSystem|CentralLab|202401151030||ADT^A01|MSG000123|P|2.5.1
EVN|A01|202401151030|||
PID|1||123456^^^HospitalMRN^MR||DOE^JOHN^^^^||19700115|M|||123 Main Street^^Springfield^IL^62701^USA||(555)123-4567|||M||||||||||||||N
PV1|1|I|ICU^101^1^U||||0104^DOCTOR^JANE^^^^^^MD|||||||||||ADM^ADMITTING|^|||||||||10|||||||||||||||||||||||||202401151030`;

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-slate-100 to-slate-200 p-4 md:p-6">
      {/* Header */}
      <div className="max-w-7xl mx-auto mb-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-gradient-to-br from-emerald-500 to-teal-600 rounded-xl shadow-lg">
              <Stethoscope className="h-8 w-8 text-white" />
            </div>
            <div>
              <h1 className="text-2xl md:text-3xl font-bold text-slate-900">Medical Device Security</h1>
              <p className="text-slate-600 flex items-center gap-2">
                <Shield className="h-4 w-4" />
                Healthcare IoT Security Testing Platform
              </p>
            </div>
          </div>
          
          <div className="flex items-center gap-3">
            {healthStatus && (
              <Badge variant={healthStatus.status === 'healthy' ? 'default' : 'destructive'} 
                     className="flex items-center gap-1">
                <Activity className="h-3 w-3" />
                {healthStatus.status.toUpperCase()}
              </Badge>
            )}
            <Button variant="outline" size="sm" onClick={() => window.location.reload()}>
              <RefreshCw className="h-4 w-4 mr-1" /> Refresh
            </Button>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <div className="max-w-7xl mx-auto">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid grid-cols-3 lg:grid-cols-6 gap-2 h-auto bg-white p-2 rounded-xl shadow-sm">
            <TabsTrigger value="devices" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <Cpu className="h-4 w-4 mr-1 hidden sm:inline" /> Devices
            </TabsTrigger>
            <TabsTrigger value="protocols" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <Radio className="h-4 w-4 mr-1 hidden sm:inline" /> Protocols
            </TabsTrigger>
            <TabsTrigger value="simulation" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <Bug className="h-4 w-4 mr-1 hidden sm:inline" /> Simulation
            </TabsTrigger>
            <TabsTrigger value="compliance" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <ClipboardList className="h-4 w-4 mr-1 hidden sm:inline" /> Compliance
            </TabsTrigger>
            <TabsTrigger value="cases" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <FileText className="h-4 w-4 mr-1 hidden sm:inline" /> Cases
            </TabsTrigger>
            <TabsTrigger value="reports" className="data-[state=active]:bg-emerald-600 data-[state=active]:text-white">
              <BarChart3 className="h-4 w-4 mr-1 hidden sm:inline" /> Reports
            </TabsTrigger>
          </TabsList>

          {/* DEVICES TAB */}
          <TabsContent value="devices" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Device List */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Database className="h-5 w-5 text-emerald-600" />
                    Medical Device Database
                  </CardTitle>
                  <CardDescription>Browse and analyze medical devices in your environment</CardDescription>
                  
                  <div className="flex flex-col sm:flex-row gap-3 mt-4">
                    <div className="relative flex-1">
                      <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
                      <Input 
                        placeholder="Search devices..." 
                        value={deviceSearch}
                        onChange={(e) => setDeviceSearch(e.target.value)}
                        className="pl-9"
                      />
                    </div>
                    <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                      <SelectTrigger className="w-full sm:w-48">
                        <SelectValue placeholder="All Categories" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Categories</SelectItem>
                        <SelectItem value="infusion_pump">Infusion Pumps</SelectItem>
                        <SelectItem value="pacemaker_icd">Pacemakers/ICDs</SelectItem>
                        <SelectItem value="insulin_pump">Insulin Pumps</SelectItem>
                        <SelectItem value="patient_monitor">Patient Monitors</SelectItem>
                        <SelectItem value="mri_ct_scanner">MRI/CT Scanners</SelectItem>
                        <SelectItem value="xray_system">X-Ray Systems</SelectItem>
                        <SelectItem value="hospital_network">Network Equipment</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[500px] pr-4">
                    <div className="space-y-3">
                      {loadingDevices ? (
                        <div className="flex items-center justify-center py-12">
                          <RefreshCw className="h-8 w-8 animate-spin text-slate-400" />
                        </div>
                      ) : filteredDevices.length === 0 ? (
                        <div className="text-center py-12 text-slate-500">
                          <Cpu className="h-12 w-12 mx-auto mb-3 opacity-50" />
                          <p>No devices found matching your criteria</p>
                        </div>
                      ) : (
                        filteredDevices.map((device) => (
                          <Card key={device.id} 
                                className={`cursor-pointer transition-all hover:shadow-md ${
                                  selectedDevice?.id === device.id ? 'ring-2 ring-emerald-500' : ''
                                }`}
                                onClick={() => {
                                  setSelectedDevice(device);
                                  analyzeDevice(device.id);
                                }}>
                            <CardContent className="p-4">
                              <div className="flex items-start justify-between gap-3">
                                <div className="flex items-start gap-3 min-w-0">
                                  <div className={`p-2 rounded-lg ${categoryColors[device.category] || 'bg-gray-100'}`}>
                                    {categoryIcons[device.category] || <Cpu className="h-5 w-5" />}
                                  </div>
                                  <div className="min-w-0">
                                    <h4 className="font-semibold text-slate-900 truncate">{device.name}</h4>
                                    <p className="text-sm text-slate-500">{device.manufacturer} • {device.model}</p>
                                    <div className="flex flex-wrap gap-1 mt-2">
                                      {device.protocols.slice(0, 3).map((proto) => (
                                        <Badge key={proto} variant="outline" className="text-xs">{proto}</Badge>
                                      ))}
                                      {device.protocols.length > 3 && (
                                        <Badge variant="outline" className="text-xs">+{device.protocols.length - 3}</Badge>
                                      )}
                                    </div>
                                  </div>
                                </div>
                                <Badge className={`${riskColors[device.riskLevel]} shrink-0`}>
                                  {device.riskLevel.toUpperCase()}
                                </Badge>
                              </div>
                            </CardContent>
                          </Card>
                        ))
                      )}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Device Analysis Panel */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="h-5 w-5 text-emerald-600" />
                    Device Analysis
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!deviceAnalysis ? (
                    <div className="text-center py-12 text-slate-500">
                      <Eye className="h-12 w-12 mx-auto mb-3 opacity-50" />
                      <p>Select a device to view analysis</p>
                    </div>
                  ) : (
                    <ScrollArea className="h-[450px]">
                      <div className="space-y-4">
                        {/* Device Info */}
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm text-slate-700">Device Information</h4>
                          <div className="bg-slate-50 rounded-lg p-3 space-y-1 text-sm">
                            <div className="flex justify-between"><span className="text-slate-500">ID:</span><span>{deviceAnalysis.device?.id}</span></div>
                            <div className="flex justify-between"><span className="text-slate-500">Firmware:</span><span>{deviceAnalysis.device?.firmwareVersion}</span></div>
                            <div className="flex justify-between"><span className="text-slate-500">CVEs:</span><span className="text-orange-600 font-medium">{deviceAnalysis.device?.knownCVEs?.length || 0} known</span></div>
                          </div>
                        </div>

                        {/* Risk Score */}
                        {deviceAnalysis.riskAssessment && (
                          <div className="space-y-2">
                            <h4 className="font-semibold text-sm text-slate-700">Risk Score</h4>
                            <div className="bg-gradient-to-r from-emerald-50 to-teal-50 rounded-lg p-4">
                              <div className="flex items-center justify-between mb-2">
                                <span className="text-3xl font-bold text-emerald-700">
                                  {deviceAnalysis.riskAssessment.overallScore}
                                </span>
                                <Badge className={
                                  deviceAnalysis.riskAssessment.threatLevel === 'critical' ? 'bg-red-500 text-white' :
                                  deviceAnalysis.riskAssessment.threatLevel === 'high' ? 'bg-orange-500 text-white' :
                                  deviceAnalysis.riskAssessment.threatLevel === 'medium' ? 'bg-yellow-500 text-black' :
                                  'bg-green-500 text-white'
                                }>
                                  {deviceAnalysis.riskAssessment.threatLevel?.toUpperCase()}
                                </Badge>
                              </div>
                              <Progress value={deviceAnalysis.riskAssessment.overallScore} className="h-2" />
                              
                              {/* Category Scores */}
                              <div className="mt-4 space-y-2">
                                {Object.entries(deviceAnalysis.riskAssessment.categories).map(([cat, score]) => (
                                  <div key={cat} className="flex items-center gap-2 text-xs">
                                    <span className="w-24 capitalize truncate">{cat.replace(/([A-Z])/g, ' $1')}</span>
                                    <Progress value={score as number} className="h-1.5 flex-1" />
                                    <span className="w-8 text-right">{score}%</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </div>
                        )}

                        {/* Security Findings */}
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm text-slate-700">Security Findings</h4>
                          <div className="space-y-2">
                            {deviceAnalysis.securityFindings?.map((finding: string, idx: number) => (
                              <div key={idx} className="flex items-start gap-2 text-xs bg-amber-50 border border-amber-200 rounded-md p-2">
                                <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0 mt-0.5" />
                                <span className="text-amber-800">{finding}</span>
                              </div>
                            ))}
                          </div>
                        </div>

                        {/* Recommendations */}
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm text-slate-700">Recommendations</h4>
                          <div className="space-y-2">
                            {deviceAnalysis.recommendations?.slice(0, 4).map((rec: string, idx: number) => (
                              <div key={idx} className="flex items-start gap-2 text-xs bg-blue-50 border border-blue-200 rounded-md p-2">
                                <CheckCircle2 className="h-4 w-4 text-blue-600 shrink-0 mt-0.5" />
                                <span className="text-blue-800">{rec}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    </ScrollArea>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* PROTOCOLS TAB */}
          <TabsContent value="protocols" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Protocol List */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Radio className="h-5 w-5 text-emerald-600" />
                    Healthcare Protocols
                  </CardTitle>
                  <CardDescription>Analyzed protocols and their security profiles</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[550px]">
                    <div className="space-y-3">
                      {protocols.map((protocol, idx) => (
                        <Card key={idx} 
                              className={`cursor-pointer transition-all hover:shadow-md ${
                                selectedProtocol?.protocol === protocol.protocol ? 'ring-2 ring-emerald-500' : ''
                              }`}
                              onClick={() => setSelectedProtocol(protocol)}>
                          <CardContent className="p-4">
                            <div className="flex items-start justify-between">
                              <div>
                                <h4 className="font-semibold text-slate-900">{protocol.protocol}</h4>
                                <p className="text-xs text-slate-500 mt-1">Version: {protocol.version}</p>
                                <p className="text-sm text-slate-600 mt-2 line-clamp-2">{protocol.description}</p>
                              </div>
                              <Badge variant="outline" className="shrink-0 ml-2">
                                {protocol.securityConcerns.length} risks
                              </Badge>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Protocol Details & HL7 Tester */}
              <div className="space-y-6">
                {selectedProtocol && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Wifi className="h-5 w-5 text-emerald-600" />
                        {selectedProtocol.protocol}
                      </CardTitle>
                      <CardDescription>{selectedProtocol.version}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <ScrollArea className="h-[250px]">
                        <div className="space-y-4">
                          <div>
                            <h4 className="font-semibold text-sm text-slate-700 mb-2">Security Concerns</h4>
                            <div className="space-y-1">
                              {selectedProtocol.securityConcerns.map((concern, idx) => (
                                <div key={idx} className="flex items-start gap-2 text-xs bg-red-50 border border-red-200 rounded-md p-2">
                                  <XCircle className="h-4 w-4 text-red-600 shrink-0 mt-0.5" />
                                  <span className="text-red-800">{concern}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                          
                          <Separator />
                          
                          <div>
                            <h4 className="font-semibold text-sm text-slate-700 mb-2">Common Vulnerabilities</h4>
                            <div className="space-y-1">
                              {selectedProtocol.commonVulnerabilities.map((vuln, idx) => (
                                <div key={idx} className="flex items-start gap-2 text-xs bg-orange-50 border border-orange-200 rounded-md p-2">
                                  <AlertTriangle className="h-4 w-4 text-orange-600 shrink-0 mt-0.5" />
                                  <span className="text-orange-800">{vuln}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                          
                          <Separator />
                          
                          <div>
                            <h4 className="font-semibold text-sm text-slate-700 mb-2">Testing Methods</h4>
                            <div className="space-y-1">
                              {selectedProtocol.testingMethods.map((method, idx) => (
                                <div key={idx} className="flex items-start gap-2 text-xs bg-blue-50 border border-blue-200 rounded-md p-2">
                                  <Terminal className="h-4 w-4 text-blue-600 shrink-0 mt-0.5" />
                                  <span className="text-blue-800">{method}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>
                      </ScrollArea>
                    </CardContent>
                  </Card>
                )}

                {/* HL7 Security Tester */}
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Terminal className="h-5 w-5 text-emerald-600" />
                      HL7 Message Analyzer
                    </CardTitle>
                    <CardDescription>Paste an HL7 message for security analysis</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <Textarea 
                      placeholder="Paste HL7 message here..."
                      value={hl7Message}
                      onChange={(e) => setHl7Message(e.target.value)}
                      rows={6}
                      className="font-mono text-xs"
                    />
                    
                    <div className="flex gap-2">
                      <Button 
                        onClick={() => setHl7Message(sampleHL7Message)} 
                        variant="outline"
                        size="sm"
                      >
                        Load Sample
                      </Button>
                      <Button 
                        onClick={testHL7}
                        disabled={!hl7Message.trim() || testingHL7}
                        className="flex-1"
                      >
                        {testingHL7 ? <><RefreshCw className="h-4 w-4 mr-2 animate-spin" /> Analyzing...</> : <><Zap className="h-4 w-4 mr-2" /> Analyze HL7</>}
                      </Button>
                    </div>

                    {hl7Result && (
                      <div className="space-y-3 mt-4 border-t pt-4">
                        <div className="flex items-center justify-between">
                          <span className="text-sm font-semibold">Analysis Result</span>
                          <Badge className={
                            hl7Result.riskScore > 50 ? 'bg-red-500 text-white' :
                            hl7Result.riskScore > 25 ? 'bg-yellow-500 text-black' :
                            'bg-green-500 text-white'
                          }>
                            Risk: {hl7Result.riskScore}%
                          </Badge>
                        </div>
                        
                        {hl7Result.messageType && (
                          <div className="bg-slate-50 rounded-lg p-3 text-xs space-y-1">
                            <div className="flex justify-between"><span>Type:</span><span className="font-mono">{hl7Result.messageType}</span></div>
                            <div className="flex justify-between"><span>Sending App:</span><span className="font-mono">{hl7Result.sendingApp}</span></div>
                            <div className="flex justify-between"><span>Patient ID:</span><span className="font-mono">{hl7Result.patientId || 'N/A'}</span></div>
                          </div>
                        )}

                        {hl7Result.securityIssues?.length > 0 && (
                          <div className="space-y-1">
                            {hl7Result.securityIssues.map((issue: string, idx: number) => (
                              <div key={idx} className="flex items-start gap-2 text-xs bg-red-50 border border-red-200 rounded-md p-2">
                                <AlertTriangle className="h-3 w-3 text-red-600 shrink-0 mt-0.5" />
                                <span className="text-red-800">{issue}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </CardContent>
                </Card>
              </div>
            </div>
          </TabsContent>

          {/* SIMULATION TAB */}
          <TabsContent value="simulation" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Attack Configuration */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Crosshair className="h-5 w-5 text-red-600" />
                    Attack Simulator
                  </CardTitle>
                  <CardDescription>Configure and run security simulations</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label>Attack Scenario</Label>
                    <Select value={selectedAttack} onValueChange={setSelectedAttack}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select attack type" />
                      </SelectTrigger>
                      <SelectContent>
                        {attackScenarios.map((scenario) => (
                          <SelectItem key={scenario.id} value={scenario.id}>
                            <div className="flex items-center gap-2">
                              <Badge className={`scale-75 ${riskColors[scenario.severity]}`}>{scenario.severity}</Badge>
                              {scenario.name}
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Target Device</Label>
                    <Select value={selectedTarget} onValueChange={setSelectedTarget}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select target device" />
                      </SelectTrigger>
                      <SelectContent>
                        {devices.map((device) => (
                          <SelectItem key={device.id} value={device.id}>
                            {device.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <Button 
                    onClick={simulateAttack}
                    disabled={!selectedAttack || !selectedTarget || simulating}
                    className="w-full bg-red-600 hover:bg-red-700"
                  >
                    {simulating ? (
                      <><RefreshCw className="h-4 w-4 mr-2 animate-spin" /> Simulating...</>
                    ) : (
                      <><Zap className="h-4 w-4 mr-2" /> Run Simulation</>
                    )}
                  </Button>

                  {attackScenarios.find(s => s.id === selectedAttack) && (
                    <div className="border-t pt-4 space-y-2">
                      <h4 className="text-sm font-semibold">Selected Attack Details</h4>
                      <p className="text-xs text-slate-600">
                        {attackScenarios.find(s => s.id === selectedAttack)?.description}
                      </p>
                      <div className="text-xs">
                        <span className="text-slate-500">CWE:</span>{' '}
                        <code className="bg-slate-100 px-1 rounded">
                          {attackScenarios.find(s => s.id === selectedAttack)?.cweId}
                        </code>
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Simulation Results */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Activity className="h-5 w-5 text-emerald-600" />
                    Simulation Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!simulationResult ? (
                    <div className="text-center py-16 text-slate-500">
                      <Crosshair className="h-16 w-16 mx-auto mb-4 opacity-30" />
                      <p>Configure and run a simulation to see results</p>
                    </div>
                  ) : (
                    <ScrollArea className="h-[500px]">
                      <div className="space-y-4">
                        {/* Summary */}
                        <div className="bg-gradient-to-r from-slate-50 to-slate-100 rounded-lg p-4">
                          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
                            <div>
                              <p className="text-2xl font-bold text-slate-900">{simulationResult.attackName}</p>
                              <p className="text-xs text-slate-500">Attack Type</p>
                            </div>
                            <div>
                              <p className="text-2xl font-bold text-red-600">{simulationResult.successProbability}%</p>
                              <p className="text-xs text-slate-500">Success Probability</p>
                            </div>
                            <div>
                              <p className="text-2xl font-bold text-slate-900">{simulationResult.steps?.length || 0}</p>
                              <p className="text-xs text-slate-500">Steps Executed</p>
                            </div>
                            <div>
                              <p className="text-2xl font-bold text-slate-900">{simulationResult.simulationStatus}</p>
                              <p className="text-xs text-slate-500">Status</p>
                            </div>
                          </div>
                        </div>

                        {/* Steps */}
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm text-slate-700">Execution Steps</h4>
                          <div className="space-y-2">
                            {simulationResult.steps?.map((step: any, idx: number) => (
                              <div key={idx} className={`flex items-center gap-3 p-3 rounded-lg border ${
                                step.status === 'completed' ? 'bg-green-50 border-green-200' :
                                step.status === 'simulated' ? 'bg-yellow-50 border-yellow-200' :
                                'bg-slate-50 border-slate-200'
                              }`}>
                                <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${
                                  step.status === 'completed' ? 'bg-green-500 text-white' :
                                  step.status === 'simulated' ? 'bg-yellow-500 text-black' :
                                  'bg-slate-300 text-white'
                                }`}>
                                  {step.step}
                                </div>
                                <div className="flex-1">
                                  <p className="text-sm font-medium">{step.action}</p>
                                  <p className="text-xs text-slate-500">{step.duration}</p>
                                </div>
                                {step.status === 'completed' ? (
                                  <CheckCircle2 className="h-5 w-5 text-green-600" />
                                ) : step.status === 'simulated' ? (
                                  <AlertTriangle className="h-5 w-5 text-yellow-600" />
                                ) : (
                                  <XCircle className="h-5 w-5 text-slate-400" />
                                )}
                              </div>
                            ))}
                          </div>
                        </div>

                        {/* Indicators */}
                        {simulationResult.indicators?.length > 0 && (
                          <div className="space-y-2">
                            <h4 className="font-semibold text-sm text-slate-700">Detection Indicators</h4>
                            <div className="space-y-1">
                              {simulationResult.indicators.map((indicator: string, idx: number) => (
                                <div key={idx} className="flex items-center gap-2 text-xs bg-amber-50 border border-amber-200 rounded-md p-2">
                                  <Eye className="h-4 w-4 text-amber-600" />
                                  <span className="text-amber-800">{indicator}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {/* Mitigations */}
                        {simulationResult.mitations?.length > 0 && (
                          <div className="space-y-2">
                            <h4 className="font-semibold text-sm text-slate-700">Recommended Mitigations</h4>
                            <div className="space-y-1">
                              {simulationResult.mitations.map((mitigation: string, idx: number) => (
                                <div key={idx} className="flex items-start gap-2 text-xs bg-emerald-50 border border-emerald-200 rounded-md p-2">
                                  <Shield className="h-4 w-4 text-emerald-600 shrink-0 mt-0.5" />
                                  <span className="text-emerald-800">{mitigation}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </ScrollArea>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* COMPLIANCE TAB */}
          <TabsContent value="compliance" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
              {/* Framework Overview */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <ClipboardList className="h-5 w-5 text-emerald-600" />
                    Frameworks
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {['FDA Cybersecurity', 'HIPAA', 'MDR (EU)', 'IEC 62304', 'NIST'].map((fw) => {
                      const count = complianceReqs.filter(r => r.framework.startsWith(fw.split(' ')[0])).length;
                      return (
                        <button
                          key={fw}
                          onClick={() => setFrameworkFilter(frameworkFilter === fw ? 'all' : fw)}
                          className={`w-full text-left p-3 rounded-lg border transition-all ${
                            frameworkFilter === fw ? 'border-emerald-500 bg-emerald-50' : 'hover:bg-slate-50'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-medium text-sm">{fw}</span>
                            <Badge variant="outline">{count}</Badge>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>

              {/* Requirements List */}
              <Card className="lg:col-span-3">
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle className="flex items-center gap-2">
                      <Lock className="h-5 w-5 text-emerald-600" />
                      Compliance Requirements
                    </CardTitle>
                    <Button size="sm" onClick={() => assessRisk('all')} disabled={assessingRisk}>
                      {assessingRisk ? <RefreshCw className="h-4 w-4 animate-spin" /> : <BarChart3 className="h-4 w-4 mr-1" />}
                      Assess All
                    </Button>
                  </div>
                  <CardDescription>
                    {frameworkFilter === 'all' ? 'All frameworks' : frameworkFilter} requirements
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[500px]">
                    <div className="space-y-2">
                      {(frameworkFilter === 'all' ? complianceReqs : complianceReqs.filter(r => r.framework.includes(frameworkFilter)))
                        .map((req, idx) => (
                          <div key={idx} className="flex items-start gap-3 p-3 rounded-lg border bg-white hover:shadow-sm transition-all">
                            <div className={`w-2 h-2 rounded-full mt-2 shrink-0 ${
                              req.priority === 'mandatory' ? 'bg-red-500' :
                              req.priority === 'recommended' ? 'bg-yellow-500' : 'bg-slate-300'
                            }`} />
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                <Badge variant="outline" className="text-xs">{req.framework.split(' ')[0]}</Badge>
                                <Badge variant="secondary" className="text-xs">{req.category}</Badge>
                                <Badge className={`text-xs ${riskColors[req.status === 'non_compliant' ? 'high' : req.status === 'partial' ? 'medium' : 'low']}`}>
                                  {req.status.replace('_', ' ').toUpperCase()}
                                </Badge>
                              </div>
                              <p className="text-sm text-slate-700 mt-1">{req.requirement}</p>
                            </div>
                          </div>
                        ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>

            {/* Risk Assessment Results */}
            {riskAssessment && (
              <Card>
                <CardHeader>
                  <CardTitle>Risk Assessment Summary</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
                    <div className="bg-red-50 border border-red-200 rounded-lg p-4 text-center">
                      <p className="text-3xl font-bold text-red-600">{riskAssessment.threatDistribution.critical}</p>
                      <p className="text-sm text-red-700">Critical</p>
                    </div>
                    <div className="bg-orange-50 border border-orange-200 rounded-lg p-4 text-center">
                      <p className="text-3xl font-bold text-orange-600">{riskAssessment.threatDistribution.high}</p>
                      <p className="text-sm text-orange-700">High</p>
                    </div>
                    <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 text-center">
                      <p className="text-3xl font-bold text-yellow-600">{riskAssessment.threatDistribution.medium}</p>
                      <p className="text-sm text-yellow-700">Medium</p>
                    </div>
                    <div className="bg-green-50 border border-green-200 rounded-lg p-4 text-center">
                      <p className="text-3xl font-bold text-green-600">{riskAssessment.threatDistribution.low}</p>
                      <p className="text-sm text-green-700">Low</p>
                    </div>
                  </div>
                  <div className="bg-slate-50 rounded-lg p-4">
                    <p className="text-sm font-semibold text-slate-700 mb-1">Executive Summary</p>
                    <p className="text-sm text-slate-600">{riskAssessment.executiveSummary}</p>
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* CASE STUDIES TAB */}
          <TabsContent value="cases" className="space-y-6">
            <div className="grid grid-cols-1 gap-4">
              {caseStudies.map((study) => (
                <Card key={study.id} className="overflow-hidden">
                  <CardContent className="p-6">
                    <div className="flex flex-col md:flex-row md:items-start gap-4">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                          <Badge variant="outline">{study.date}</Badge>
                          <Badge variant="secondary">{study.deviceType}</Badge>
                        </div>
                        <h3 className="text-lg font-semibold text-slate-900 mb-2">{study.title}</h3>
                        <p className="text-sm text-slate-600 mb-3">{study.source}</p>
                        
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
                          <div className="bg-red-50 border border-red-200 rounded-lg p-3">
                            <h4 className="text-xs font-semibold text-red-700 mb-1 flex items-center gap-1">
                              <AlertOctagon className="h-3 w-3" /> VULNERABILITY
                            </h4>
                            <p className="text-xs text-red-800">{study.vulnerability}</p>
                          </div>
                          <div className="bg-orange-50 border border-orange-200 rounded-lg p-3">
                            <h4 className="text-xs font-semibold text-orange-700 mb-1 flex items-center gap-1">
                              <AlertTriangle className="h-3 w-3" /> IMPACT
                            </h4>
                            <p className="text-xs text-orange-800">{study.impact}</p>
                          </div>
                          <div className="bg-emerald-50 border border-emerald-200 rounded-lg p-3">
                            <h4 className="text-xs font-semibold text-emerald-700 mb-1 flex items-center gap-1">
                              <CheckCircle2 className="h-3 w-3" /> REMEDIATION
                            </h4>
                            <p className="text-xs text-emerald-800">{study.remediation}</p>
                          </div>
                        </div>
                        
                        {study.references.length > 0 && (
                          <div className="mt-4 pt-4 border-t">
                            <p className="text-xs text-slate-500">
                              <strong>References:</strong> {study.references.join(' | ')}
                            </p>
                          </div>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* REPORTS TAB */}
          <TabsContent value="reports" className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-xl font-semibold text-slate-900">Security Audit Reports</h2>
                <p className="text-slate-600">Generate comprehensive security audit reports</p>
              </div>
              <Button onClick={generateAuditReport} disabled={generatingReport} className="bg-emerald-600 hover:bg-emerald-700">
                {generatingReport ? (
                  <><RefreshCw className="h-4 w-4 mr-2 animate-spin" /> Generating...</>
                ) : (
                  <><Download className="h-4 w-4 mr-2" /> Generate Report</>
                )}
              </Button>
            </div>

            {!auditReport ? (
              <Card>
                <CardContent className="py-16 text-center">
                  <FileText className="h-16 w-16 mx-auto mb-4 text-slate-300" />
                  <h3 className="text-lg font-semibold text-slate-700 mb-2">No Report Generated</h3>
                  <p className="text-slate-500 max-w-md mx-auto">
                    Click &quot;Generate Report&quot; to create a comprehensive security audit covering all devices, 
                    protocols, compliance status, and risk assessments.
                  </p>
                </CardContent>
              </Card>
            ) : (
              <div className="space-y-6">
                {/* Executive Summary */}
                <Card>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="flex items-center gap-2">
                        <BarChart3 className="h-5 w-5 text-emerald-600" />
                        Executive Summary
                      </CardTitle>
                      <Badge variant="outline">{auditReport.metadata.reportId}</Badge>
                    </div>
                    <CardDescription>
                      Generated: {new Date(auditReport.metadata.generatedAt).toLocaleString()}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
                      <div className="bg-red-50 border border-red-200 rounded-lg p-4 text-center">
                        <p className="text-2xl font-bold text-red-600">{auditReport.executiveSummary.criticalFindings}</p>
                        <p className="text-xs text-red-700">Critical</p>
                      </div>
                      <div className="bg-orange-50 border border-orange-200 rounded-lg p-4 text-center">
                        <p className="text-2xl font-bold text-orange-600">{auditReport.executiveSummary.highFindings}</p>
                        <p className="text-xs text-orange-700">High</p>
                      </div>
                      <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 text-center">
                        <p className="text-2xl font-bold text-yellow-600">{auditReport.executiveSummary.mediumFindings}</p>
                        <p className="text-xs text-yellow-700">Medium</p>
                      </div>
                      <div className="bg-green-50 border border-green-200 rounded-lg p-4 text-center">
                        <p className="text-2xl font-bold text-green-600">{auditReport.executiveSummary.lowFindings}</p>
                        <p className="text-xs text-green-700">Low</p>
                      </div>
                      <div className="bg-slate-100 border border-slate-200 rounded-lg p-4 text-center">
                        <p className="text-2xl font-bold text-slate-700">{auditReport.executiveSummary.totalDevicesScanned}</p>
                        <p className="text-xs text-slate-700">Devices</p>
                      </div>
                    </div>

                    <div className="bg-slate-50 rounded-lg p-4">
                      <h4 className="font-semibold text-sm text-slate-700 mb-2">Overall Risk Rating</h4>
                      <div className="flex items-center gap-3">
                        <Badge className={`${
                          auditReport.executiveSummary.overallRiskRating === 'CRITICAL' ? 'bg-red-500' :
                          auditReport.executiveSummary.overallRiskRating === 'HIGH' ? 'bg-orange-500' :
                          auditReport.executiveSummary.overallRiskRating === 'MODERATE' ? 'bg-yellow-500' :
                          'bg-green-500'
                        } text-white text-lg px-4 py-1`}>
                          {auditReport.executiveSummary.overallRiskRating}
                        </Badge>
                      </div>
                      
                      <div className="mt-4 space-y-2">
                        <h5 className="text-sm font-medium text-slate-700">Key Findings:</h5>
                        <ul className="space-y-1">
                          {auditReport.executiveSummary.keyFindings.map((finding: string, idx: number) => (
                            <li key={idx} className="flex items-start gap-2 text-sm text-slate-600">
                              <ChevronRight className="h-4 w-4 text-slate-400 shrink-0 mt-0.5" />
                              {finding}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Protocol Security Status */}
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Radio className="h-5 w-5 text-emerald-600" />
                      Protocol Security Status
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                      {Object.entries(auditReport.protocolSecurity).map(([key, protocol]: [string, any]) => (
                        <div key={key} className={`border rounded-lg p-4 ${
                          protocol.status === 'AT_RISK' ? 'border-red-200 bg-red-50' :
                          protocol.status === 'MODERATE' ? 'border-yellow-200 bg-yellow-50' :
                          'border-green-200 bg-green-50'
                        }`}>
                          <div className="flex items-center justify-between mb-2">
                            <h4 className="font-semibold uppercase text-sm">{key}</h4>
                            <Badge className={
                              protocol.status === 'AT_RISK' ? 'bg-red-500 text-white' :
                              protocol.status === 'MODERATE' ? 'bg-yellow-500 text-black' :
                              'bg-green-500 text-white'
                            }>
                              {protocol.status.replace('_', ' ')}
                            </Badge>
                          </div>
                          <ul className="space-y-1">
                            {protocol.findings.map((f: string, idx: number) => (
                              <li key={idx} className="text-xs text-slate-600 flex items-start gap-1">
                                <span className="text-slate-400">•</span> {f}
                              </li>
                            ))}
                          </ul>
                          <p className="text-xs text-slate-500 mt-2 italic">{protocol.recommendation}</p>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                {/* Compliance Matrix */}
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <ClipboardList className="h-5 w-5 text-emerald-600" />
                      Compliance Status Matrix
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
                      {Object.entries(auditReport.complianceStatus).map(([framework, data]: [string, any]) => (
                        <div key={framework} className="text-center p-4 border rounded-lg">
                          <h4 className="font-semibold text-sm mb-2">{framework.toUpperCase()}</h4>
                          <div className={`inline-flex items-center justify-center w-16 h-16 rounded-full text-xl font-bold ${
                            data.score >= 80 ? 'bg-green-100 text-green-700' :
                            data.score >= 60 ? 'bg-yellow-100 text-yellow-700' :
                            'bg-red-100 text-red-700'
                          }`}>
                            {data.score}
                          </div>
                          <p className={`text-xs mt-2 font-medium ${
                            data.status === 'COMPLIANT' ? 'text-green-600' :
                            data.status === 'PARTIAL' ? 'text-yellow-600' :
                            'text-red-600'
                          }`}>
                            {data.status}
                          </p>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                {/* Recommendations */}
                {auditReport.recommendations && auditReport.recommendations.length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <CheckCircle2 className="h-5 w-5 text-emerald-600" />
                        Remediation Recommendations
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-4">
                        {auditReport.recommendations.map((rec: any, idx: number) => (
                          <div key={idx} className="flex gap-4 p-4 border rounded-lg">
                            <div className={`w-10 h-10 rounded-full flex items-center justify-center text-white font-bold shrink-0 ${
                              rec.priority <= 2 ? 'bg-red-500' : rec.priority <= 4 ? 'bg-yellow-500' : 'bg-green-500'
                            }`}>
                              {rec.priority}
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <h4 className="font-semibold">{rec.title}</h4>
                                <Badge variant="outline">{rec.category}</Badge>
                              </div>
                              <p className="text-sm text-slate-600 mb-2">{rec.description}</p>
                              <div className="flex flex-wrap gap-2 text-xs">
                                <span className="text-slate-500">Effort: <strong>{rec.effort}</strong></span>
                                <span className="text-slate-500">Timeline: <strong>{rec.timeline}</strong></span>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
