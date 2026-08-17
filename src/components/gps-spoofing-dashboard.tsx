'use client';

import React, { useState, useCallback } from 'react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Badge } from '@/components/ui/badge';
import { Slider } from '@/components/ui/slider';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { Separator } from '@/components/ui/separator';
import { 
  MapPin, Radio, Smartphone, Shield, AlertTriangle, 
  Satellite, Navigation, Route, Target, Activity,
  CheckCircle2, XCircle, Info, Zap, Lock, Unlock,
  Clock, Gauge, Compass, Waves
} from 'lucide-react';

// Types
interface GPSCoords {
  latitude: number;
  longitude: number;
  altitude?: number;
}

interface NMEAOutput {
  gga: string;
  rmc: string;
  gsa: string;
  gsv: string[];
  rawStream: string;
}

interface TrajectoryPoint {
  timestamp: string;
  coordinates: GPSCoords;
  speed: number;
  heading: number;
}

interface AttackScenario {
  id: string;
  name: string;
  description: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  targetSystem: string;
  technique: string;
  prerequisites: string[];
  detectionDifficulty: number;
  impactLevel: 'low' | 'medium' | 'high' | 'critical';
  mitigation: string;
}

interface DetectionResult {
  isAnomalous: boolean;
  confidence: number;
  anomalies: string[];
  riskScore: number;
  recommendations: string[];
  detectionMethodsUsed: string[];
}

// API helper
const gpsApi = {
  generateNMEA: async (coords: GPSCoords & { speed?: number; course?: number; satellites?: number }) => {
    const res = await fetch('/api/spoof/generate-nmea?XTransformPort=3133', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(coords)
    });
    return res.json();
  },
  
  generateTrajectory: async (config: {
    startLocation: GPSCoords;
    endLocation: GPSCoords;
    duration: number;
    speedVariation?: boolean;
    realisticAcceleration?: boolean;
  }) => {
    const res = await fetch('/api/spoof/trajectory?XTransformPort=3133', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config)
    });
    return res.json();
  },
  
  simulateAttack: async (scenarioId: string, target: GPSCoords, spoof: GPSCoords) => {
    const res = await fetch('/api/simulate/attack?XTransformPort=3133', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenarioId, targetLocation: target, spoofLocation: spoof })
    });
    return res.json();
  },
  
  detectAnomaly: async (data: {
    coordinates: GPSCoords[];
    timestamps: string[];
    speeds?: number[];
    signalStrengths?: number[];
  }) => {
    const res = await fetch('/api/detect/anomaly?XTransformPort=3133', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    return res.json();
  },
  
  getScenarios: async () => {
    const res = await fetch('/api/scenarios/library?XTransformPort=3133');
    return res.json();
  },
  
  assessVulnerability: async (assessment: {
    systemType: string;
    gpsVersion: string;
    hasMultiConstellation: boolean;
    hasAntiSpoofing: boolean;
    usesEncryptedSignals: boolean;
    hasInertialBackup: boolean;
    signalMonitoringEnabled: boolean;
  }) => {
    const res = await fetch('/api/assess/vulnerability?XTransformPort=3133', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(assessment)
    });
    return res.json();
  }
};

// Difficulty badge color
const getDifficultyColor = (difficulty: string) => {
  switch (difficulty) {
    case 'easy': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
    case 'medium': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
    case 'hard': return 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200';
    case 'expert': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
    default: return 'bg-gray-100 text-gray-800';
  }
};

const getImpactColor = (impact: string) => {
  switch (impact) {
    case 'low': return 'bg-blue-100 text-blue-800';
    case 'medium': return 'bg-yellow-100 text-yellow-800';
    case 'high': return 'bg-orange-100 text-orange-800';
    case 'critical': return 'bg-red-100 text-red-800';
    default: return 'bg-gray-100 text-gray-800';
  }
};

// Simulated Map Component
const SimulatedMap: React.FC<{ 
  points: Array<{ lat: number; lng: number; label?: string; isSpoofed?: boolean }>;
  center?: GPSCoords;
}> = ({ points, center }) => {
  // Calculate bounds for visualization
  const lats = points.map(p => p.lat);
  const lngs = points.map(p => p.lng);
  const minLat = Math.min(...lats, center?.latitude ?? 0);
  const maxLat = Math.max(...lats, center?.latitude ?? 0);
  const minLng = Math.min(...lngs, center?.longitude ?? 0);
  const maxLng = Math.max(...lngs, center?.longitude ?? 0);
  
  const normalizeLat = (lat: number) => ((lat - minLat) / (maxLat - minLat || 1)) * 80 + 10;
  const normalizeLng = (lng: number) => ((lng - minLng) / (maxLng - minLng || 1)) * 90 + 5;

  return (
    <div className="relative w-full h-[400px] bg-gradient-to-br from-slate-100 to-slate-200 dark:from-slate-800 dark:to-slate-900 rounded-lg overflow-hidden border border-slate-300 dark:border-slate-700">
      {/* Grid lines */}
      <div className="absolute inset-0 opacity-20">
        {[...Array(10)].map((_, i) => (
          <React.Fragment key={i}>
            <div className="absolute bg-slate-400" style={{ left: `${i * 10}%`, top: 0, width: 1, height: '100%' }} />
            <div className="absolute bg-slate-400" style={{ top: `${i * 10}%`, left: 0, height: 1, width: '100%' }} />
          </React.Fragment>
        ))}
      </div>
      
      {/* Points */}
      {points.map((point, idx) => (
        <div
          key={idx}
          className={`absolute transform -translate-x-1/2 -translate-y-1/2 transition-all duration-300 ${
            point.isSpoofed ? 'animate-pulse' : ''
          }`}
          style={{ left: `${normalizeLng(point.lng)}%`, top: `${normalizeLat(point.lat)}%` }}
        >
          <div className={`w-4 h-4 rounded-full shadow-lg ${
            point.isSpoofed 
              ? 'bg-red-500 ring-4 ring-red-200' 
              : idx === 0 
                ? 'bg-green-500 ring-4 ring-green-200'
                : 'bg-blue-500 ring-2 ring-blue-200'
          }`} />
          {point.label && (
            <span className={`absolute top-6 left-1/2 -translate-x-1/2 whitespace-nowrap text-xs font-medium px-2 py-1 rounded ${
              point.isSpoofed ? 'bg-red-100 text-red-700' : 'bg-white text-gray-700 shadow'
            }`}>
              {point.label}
            </span>
          )}
        </div>
      ))}
      
      {/* Legend */}
      <div className="absolute bottom-3 right-3 bg-white/90 dark:bg-slate-800/90 rounded-lg p-2 text-xs space-y-1">
        <div className="flex items-center gap-2"><div className="w-3 h-3 rounded-full bg-green-500" /> Start</div>
        <div className="flex items-center gap-2"><div className="w-3 h-3 rounded-full bg-blue-500" /> Waypoint</div>
        <div className="flex items-center gap-2"><div className="w-3 h-3 rounded-full bg-red-500" /> Spoofed</div>
      </div>
      
      {/* Coordinates display */}
      {center && (
        <div className="absolute top-3 left-3 bg-white/90 dark:bg-slate-800/90 rounded-lg px-3 py-2 text-xs font-mono">
          <div>Center: {center.latitude.toFixed(4)}, {center.longitude.toFixed(4)}</div>
        </div>
      )}
    </div>
  );
};

// NMEA Generator Tab Content
const NMEAGeneratorTab: React.FC = () => {
  const [coords, setCoords] = useState<GPSCoords & { speed?: number; course?: number; satellites?: number }>({
    latitude: 37.7749,
    longitude: -122.4194,
    altitude: 50,
    speed: 15,
    course: 45,
    satellites: 8
  });
  const [output, setOutput] = useState<NMEAOutput | null>(null);
  const [loading, setLoading] = useState(false);

  const handleGenerate = useCallback(async () => {
    setLoading(true);
    try {
      const result = await gpsApi.generateNMEA(coords);
      if (result.success) {
        setOutput(result.output);
      }
    } catch (error) {
      console.error('Error generating NMEA:', error);
    }
    setLoading(false);
  }, [coords]);

  const presetLocations = [
    { name: 'San Francisco', lat: 37.7749, lon: -122.4194 },
    { name: 'New York', lat: 40.7128, lon: -74.0060 },
    { name: 'London', lat: 51.5074, lon: -0.1278 },
    { name: 'Tokyo', lat: 35.6762, lon: 139.6503 },
    { name: 'Sydney', lat: -33.8688, lon: 151.2093 },
    { name: 'Dubai', lat: 25.2048, lon: 55.2708 },
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Input Panel */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Satellite className="w-5 h-5" /> Location Parameters
          </CardTitle>
          <CardDescription>Configure GPS coordinates and signal parameters</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Preset Locations */}
          <div>
            <Label className="text-sm font-medium">Quick Presets</Label>
            <div className="flex flex-wrap gap-2 mt-2">
              {presetLocations.map(loc => (
                <Button
                  key={loc.name}
                  variant="outline"
                  size="sm"
                  onClick={() => setCoords(prev => ({ ...prev, latitude: loc.lat, longitude: loc.lon }))}
                >
                  {loc.name}
                </Button>
              ))}
            </div>
          </div>

          <Separator />

          {/* Coordinates */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <Label htmlFor="lat">Latitude</Label>
              <Input
                id="lat"
                type="number"
                step="0.0001"
                value={coords.latitude}
                onChange={(e) => setCoords(prev => ({ ...prev, latitude: parseFloat(e.target.value) || 0 }))}
              />
            </div>
            <div>
              <Label htmlFor="lon">Longitude</Label>
              <Input
                id="lon"
                type="number"
                step="0.0001"
                value={coords.longitude}
                onChange={(e) => setCoords(prev => ({ ...prev, longitude: parseFloat(e.target.value) || 0 }))}
              />
            </div>
          </div>

          <div className="grid grid-cols-3 gap-4">
            <div>
              <Label htmlFor="alt">Altitude (m)</Label>
              <Input
                id="alt"
                type="number"
                value={coords.altitude || 0}
                onChange={(e) => setCoords(prev => ({ ...prev, altitude: parseFloat(e.target.value) || 0 }))}
              />
            </div>
            <div>
              <Label htmlFor="speed">Speed (m/s)</Label>
              <Input
                id="speed"
                type="number"
                step="0.1"
                value={coords.speed || 0}
                onChange={(e) => setCoords(prev => ({ ...prev, speed: parseFloat(e.target.value) || 0 }))}
              />
            </div>
            <div>
              <Label htmlFor="course">Course (°)</Label>
              <Input
                id="course"
                type="number"
                value={coords.course || 0}
                onChange={(e) => setCoords(prev => ({ ...prev, course: parseFloat(e.target.value) || 0 }))}
              />
            </div>
          </div>

          {/* Satellites slider */}
          <div>
            <Label>Satellites Visible: {coords.satellites}</Label>
            <Slider
              value={[coords.satellites || 8]}
              onValueChange={([v]) => setCoords(prev => ({ ...prev, satellites: v }))}
              min={4}
              max={12}
              step={1}
              className="mt-2"
            />
          </div>

          <Button onClick={handleGenerate} disabled={loading} className="w-full">
            {loading ? (
              <><Activity className="w-4 h-4 mr-2 animate-spin" /> Generating...</>
            ) : (
              <><Radio className="w-4 h-4 mr-2" /> Generate NMEA Sentences</>
            )}
          </Button>
        </CardContent>
      </Card>

      {/* Output Panel */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Waves className="w-5 h-5" /> NMEA Output
          </CardTitle>
          <CardDescription>Generated GPS sentences</CardDescription>
        </CardHeader>
        <CardContent>
          {output ? (
            <div className="space-y-4">
              {/* Mini map preview */}
              <SimulatedMap 
                points={[{ lat: coords.latitude, lng: coords.longitude, label: 'Target Location' }]}
                center={{ latitude: coords.latitude, longitude: coords.longitude }}
              />

              {/* Sentence outputs */}
              <div className="space-y-2">
                <div>
                  <Badge variant="outline" className="mb-1">GGA</Badge>
                  <pre className="text-xs bg-slate-100 dark:bg-slate-800 p-2 rounded overflow-x-auto font-mono">{output.gga}</pre>
                </div>
                <div>
                  <Badge variant="outline" className="mb-1">RMC</Badge>
                  <pre className="text-xs bg-slate-100 dark:bg-slate-800 p-2 rounded overflow-x-auto font-mono">{output.rmc}</pre>
                </div>
                <div>
                  <Badge variant="outline" className="mb-1">GSA</Badge>
                  <pre className="text-xs bg-slate-100 dark:bg-slate-800 p-2 rounded overflow-x-auto font-mono">{output.gsa}</pre>
                </div>
                <div>
                  <Badge variant="outline" className="mb-1">GSV</Badge>
                  <pre className="text-xs bg-slate-100 dark:bg-slate-800 p-2 rounded overflow-x-auto font-mono max-h-24 overflow-y-auto">
                    {output.gsv.join('\n')}
                  </pre>
                </div>
              </div>

              <Separator />

              <div>
                <Label className="text-sm font-medium">Raw Stream</Label>
                <Textarea
                  value={output.rawStream}
                  readOnly
                  className="mt-1 font-mono text-xs h-32"
                />
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
              <MapPin className="w-12 h-12 mb-4 opacity-50" />
              <p>Configure parameters and click Generate to create NMEA sentences</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

// Trajectory Builder Tab Content
const TrajectoryBuilderTab: React.FC = () => {
  const [startLoc, setStartLoc] = useState<GPSCoords>({ latitude: 37.7749, longitude: -122.4194, altitude: 10 });
  const [endLoc, setEndLoc] = useState<GPSCoords>({ latitude: 34.0522, longitude: -118.2437, altitude: 80 });
  const [duration, setDuration] = useState(3600); // 1 hour in seconds
  const [speedVariation, setSpeedVariation] = useState(true);
  const [realisticAccel, setRealisticAccel] = useState(true);
  const [trajectory, setTrajectory] = useState<TrajectoryPoint[] | null>(null);
  const [loading, setLoading] = useState(false);

  const handleGenerate = useCallback(async () => {
    setLoading(true);
    try {
      const result = await gpsApi.generateTrajectory({
        startLocation: startLoc,
        endLocation: endLoc,
        duration,
        speedVariation,
        realisticAcceleration: realisticAccel
      });
      if (result.success) {
        setTrajectory(result.trajectory.points);
      }
    } catch (error) {
      console.error('Error generating trajectory:', error);
    }
    setLoading(false);
  }, [startLoc, endLoc, duration, speedVariation, realisticAccel]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Configuration */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Route className="w-5 h-5" /> Route Configuration
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <Label className="text-sm font-medium mb-2 block">Start Location</Label>
            <div className="grid grid-cols-2 gap-2">
              <Input placeholder="Lat" value={startLoc.latitude} onChange={(e) => setStartLoc(prev => ({ ...prev, latitude: parseFloat(e.target.value) || 0 }))} />
              <Input placeholder="Lon" value={startLoc.longitude} onChange={(e) => setStartLoc(prev => ({ ...prev, longitude: parseFloat(e.target.value) || 0 }))} />
            </div>
          </div>
          
          <div>
            <Label className="text-sm font-medium mb-2 block">End Location</Label>
            <div className="grid grid-cols-2 gap-2">
              <Input placeholder="Lat" value={endLoc.latitude} onChange={(e) => setEndLoc(prev => ({ ...prev, latitude: parseFloat(e.target.value) || 0 }))} />
              <Input placeholder="Lon" value={endLoc.longitude} onChange={(e) => setEndLoc(prev => ({ ...prev, longitude: parseFloat(e.target.value) || 0 }))} />
            </div>
          </div>

          <div>
            <Label>Duration: {(duration / 3600).toFixed(1)} hours</Label>
            <Slider
              value={[duration]}
              onValueChange={([v]) => setDuration(v)}
              min={60}
              max={28800}
              step={60}
              className="mt-2"
            />
          </div>

          <div className="flex items-center justify-between">
            <Label>Speed Variation</Label>
            <Switch checked={speedVariation} onCheckedChange={setSpeedVariation} />
          </div>
          
          <div className="flex items-center justify-between">
            <Label>Realistic Acceleration</Label>
            <Switch checked={realisticAccel} onCheckedChange={setRealisticAccel} />
          </div>

          <Button onClick={handleGenerate} disabled={loading} className="w-full">
            {loading ? 'Generating...' : 'Generate Trajectory'}
          </Button>
        </CardContent>
      </Card>

      {/* Map Visualization */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Navigation className="w-5 h-5" /> Trajectory Visualization
          </CardTitle>
        </CardHeader>
        <CardContent>
          {trajectory && trajectory.length > 0 ? (
            <div className="space-y-4">
              <SimulatedMap 
                points={[
                  { lat: startLoc.latitude, lng: startLoc.longitude, label: 'Start' },
                  { lat: endLoc.latitude, lng: endLoc.longitude, label: 'End' },
                  ...trajectory.filter((_, i) => i % Math.floor(trajectory.length / 20) === 0).map(p => ({
                    lat: p.coordinates.latitude,
                    lng: p.coordinates.longitude
                  }))
                ]}
                center={{ 
                  latitude: (startLoc.latitude + endLoc.latitude) / 2, 
                  longitude: (startLoc.longitude + endLoc.longitude) / 2 
                }}
              />
              
              <div className="grid grid-cols-4 gap-4 text-center">
                <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                  <div className="text-2xl font-bold text-primary">{trajectory.length}</div>
                  <div className="text-xs text-muted-foreground">Data Points</div>
                </div>
                <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                  <div className="text-2xl font-bold text-primary">
                    {(trajectory.reduce((sum, p) => sum + p.speed, 0) / trajectory.length * 3.6).toFixed(1)}
                  </div>
                  <div className="text-xs text-muted-foreground">Avg Speed (km/h)</div>
                </div>
                <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                  <div className="text-2xl font-bold text-primary">{(duration / 60).toFixed(0)}</div>
                  <div className="text-xs text-muted-foreground">Duration (min)</div>
                </div>
                <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                  <div className="text-2xl font-bold text-primary">
                    {Math.sqrt(Math.pow(endLoc.latitude - startLoc.latitude, 2) + Math.pow(endLoc.longitude - startLoc.longitude, 2) * 111).toFixed(0)}
                  </div>
                  <div className="text-xs text-muted-foreground">Est. Distance (km)</div>
                </div>
              </div>

              {/* Sample trajectory data */}
              <div>
                <Label className="text-sm font-medium">Sample Data Points</Label>
                <div className="mt-2 max-h-40 overflow-y-auto rounded border">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-100 dark:bg-slate-800 sticky top-0">
                      <tr>
                        <th className="p-2 text-left">Time</th>
                        <th className="p-2 text-left">Latitude</th>
                        <th className="p-2 text-left">Longitude</th>
                        <th className="p-2 text-left">Speed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {trajectory.slice(0, 10).map((point, idx) => (
                        <tr key={idx} className="border-t">
                          <td className="p-2 font-mono">{new Date(point.timestamp).toLocaleTimeString()}</td>
                          <td className="p-2 font-mono">{point.coordinates.latitude.toFixed(6)}</td>
                          <td className="p-2 font-mono">{point.coordinates.longitude.toFixed(6)}</td>
                          <td className="p-2 font-mono">{point.speed.toFixed(2)} m/s</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-96 text-muted-foreground">
              <Route className="w-16 h-16 mb-4 opacity-50" />
              <p>Configure route parameters and generate a fake trajectory</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

// Attack Scenarios Tab Content
const ScenariosTab: React.FC = () => {
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<AttackScenario | null>(null);
  const [filterCategory, setFilterCategory] = useState<string>('all');
  const [simulationResult, setSimulationResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const targetLoc = { latitude: 37.7749, longitude: -122.4194 };
  const spoofLoc = { latitude: 51.5074, longitude: -0.1278 };

  React.useEffect(() => {
    gpsApi.getScenarios().then(result => {
      if (result.success) {
        setScenarios(result.scenarios);
      }
    });
  }, []);

  const filteredScenarios = filterCategory === 'all' 
    ? scenarios 
    : scenarios.filter(s => s.category.toLowerCase() === filterCategory.toLowerCase());

  const handleSimulate = async () => {
    if (!selectedScenario) return;
    setLoading(true);
    try {
      const result = await gpsApi.simulateAttack(selectedScenario.id, targetLoc, spoofLoc);
      if (result.success) {
        setSimulationResult(result.simulation);
      }
    } catch (error) {
      console.error('Error simulating attack:', error);
    }
    setLoading(false);
  };

  const categories = [...new Set(scenarios.map(s => s.category))];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Scenario List */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Target className="w-5 h-5" /> Attack Scenarios
          </CardTitle>
          <Select value={filterCategory} onValueChange={setFilterCategory}>
            <SelectTrigger className="mt-2">
              <SelectValue placeholder="Filter by category" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Categories</SelectItem>
              {categories.map(cat => (
                <SelectItem key={cat} value={cat.toLowerCase()}>{cat}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </CardHeader>
        <CardContent>
          <div className="space-y-2 max-h-[600px] overflow-y-auto">
            {filteredScenarios.map(scenario => (
              <button
                key={scenario.id}
                onClick={() => setSelectedScenario(scenario)}
                className={`w-full text-left p-3 rounded-lg border transition-colors ${
                  selectedScenario?.id === scenario.id 
                    ? 'border-primary bg-primary/5' 
                    : 'border-border hover:border-primary/50'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <h4 className="font-medium text-sm">{scenario.name}</h4>
                  <Badge className={`${getDifficultyColor(scenario.difficulty)} text-xs shrink-0`}>
                    {scenario.difficulty}
                  </Badge>
                </div>
                <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{scenario.description}</p>
                <div className="flex gap-1 mt-2">
                  <Badge variant="outline" className="text-xs">{scenario.category}</Badge>
                  <Badge className={`${getImpactColor(scenario.impactLevel)} text-xs`}>{scenario.impactLevel}</Badge>
                </div>
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Scenario Details & Simulation */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Zap className="w-5 h-5" /> Scenario Details & Simulation
          </CardTitle>
        </CardHeader>
        <CardContent>
          {selectedScenario ? (
            <div className="space-y-6">
              {/* Scenario Info */}
              <div className="space-y-3">
                <h3 className="text-lg font-semibold">{selectedScenario.name}</h3>
                <p className="text-sm text-muted-foreground">{selectedScenario.description}</p>
                
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <Label className="text-xs text-muted-foreground">Target System</Label>
                    <p className="font-medium text-sm">{selectedScenario.targetSystem}</p>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Technique</Label>
                    <p className="font-medium text-sm">{selectedScenario.technique}</p>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Detection Difficulty</Label>
                    <div className="flex items-center gap-2">
                      <div className="flex-1 h-2 bg-slate-200 rounded-full overflow-hidden">
                        <div 
                          className="h-full bg-orange-500" 
                          style={{ width: `${selectedScenario.detectionDifficulty * 10}%` }} 
                        />
                      </div>
                      <span className="text-sm font-medium">{selectedScenario.detectionDifficulty}/10</span>
                    </div>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Prerequisites</Label>
                    <ul className="list-disc list-inside text-sm">
                      {selectedScenario.prerequisites.slice(0, 2).map((p, i) => (
                        <li key={i}>{p}</li>
                      ))}
                    </ul>
                  </div>
                </div>

                <div className="bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg p-3">
                  <div className="flex items-start gap-2">
                    <Shield className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
                    <div>
                      <Label className="text-amber-800 dark:text-amber-200 text-sm">Mitigation Strategy</Label>
                      <p className="text-sm text-amber-700 dark:text-amber-300 mt-1">{selectedScenario.mitigation}</p>
                    </div>
                  </div>
                </div>
              </div>

              <Separator />

              {/* Simulation Controls */}
              <div>
                <h4 className="font-medium mb-3">Run Simulation</h4>
                <div className="grid grid-cols-2 gap-4 mb-4">
                  <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                    <Label className="text-xs text-muted-foreground">Actual Location</Label>
                    <p className="font-mono text-sm">{targetLoc.latitude}, {targetLoc.longitude}</p>
                    <span className="text-xs text-muted-foreground">(San Francisco)</span>
                  </div>
                  <div className="bg-red-50 dark:bg-red-900/20 p-3 rounded-lg border border-red-200 dark:border-red-800">
                    <Label className="text-xs text-red-600 dark:text-red-400">Spoofed Location</Label>
                    <p className="font-mono text-sm">{spoofLoc.latitude}, {spoofLoc.longitude}</p>
                    <span className="text-xs text-red-500">(London)</span>
                  </div>
                </div>

                <Button onClick={handleSimulate} disabled={loading}>
                  {loading ? 'Simulating...' : 'Run Attack Simulation'}
                </Button>
              </div>

              {/* Simulation Results */}
              {simulationResult && (
                <div className="space-y-4">
                  <Separator />
                  <h4 className="font-medium">Simulation Results</h4>
                  
                  <SimulatedMap 
                    points={[
                      { lat: simulationResult.target.actualLocation.latitude, lng: simulationResult.target.actualLocation.longitude, label: 'Actual' },
                      { lat: simulationResult.target.perceivedLocation.latitude, lng: simulationResult.target.perceivedLocation.longitude, label: 'Perceived', isSpoofed: true }
                    ]}
                    center={simulationResult.target.actualLocation}
                  />

                  <div className="grid grid-cols-2 gap-4">
                    <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg">
                      <Label className="text-xs">Distance Offset</Label>
                      <p className="text-xl font-bold">{(simulationResult.target.distanceFromActual / 1000).toFixed(0)} km</p>
                    </div>
                    <div className="bg-orange-50 dark:bg-orange-900/20 p-3 rounded-lg">
                      <Label className="text-xs">Detection Probability</Label>
                      <p className="text-xl font-bold text-orange-600">{simulationResult.detectionAnalysis.detectionProbability}</p>
                    </div>
                  </div>

                  <div className="bg-slate-100 dark:bg-slate-800 p-3 rounded-lg">
                    <Label className="text-xs mb-2 block">Before Attack (Real NMEA)</Label>
                    <pre className="text-xs font-mono truncate">{simulationResult.beforeAttack.rawStream.substring(0, 100)}...</pre>
                  </div>
                  <div className="bg-red-50 dark:bg-red-900/20 p-3 rounded-lg border border-red-200">
                    <Label className="text-xs text-red-600 mb-2 block">After Attack (Spoofed NMEA)</Label>
                    <pre className="text-xs font-mono truncate text-red-700">{simulationResult.afterAttack.rawStream.substring(0, 100)}...</pre>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
              <Target className="w-12 h-12 mb-4 opacity-50" />
              <p>Select an attack scenario to view details</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

// Detection Tab Content
const DetectionTab: React.FC = () => {
  const [testData, setTestData] = useState({
    coordinates: [
      { latitude: 37.7749, longitude: -122.4194 },
      { latitude: 37.7750, longitude: -122.4195 },
      { latitude: 37.7751, longitude: -122.4196 },
      { latitude: 51.5074, longitude: -0.1278 }, // Teleportation!
      { latitude: 51.5075, longitude: -0.1279 },
    ],
    timestamps: ['2024-01-15T10:00:00Z', '2024-01-15T10:00:05Z', '2024-01-15T10:00:10Z', '2024-01-15T10:00:15Z', '2024-01-15T10:00:20Z'],
    speeds: [0, 2.5, 5.0, 850000, 2.5], // Impossible speed!
    signalStrengths: [45, 46, 45, 46, 45]
  });
  const [detectionResult, setDetectionResult] = useState<DetectionResult | null>(null);
  const [loading, setLoading] = useState(false);

  const handleDetect = async () => {
    setLoading(true);
    try {
      const result = await gpsApi.detectAnomaly(testData);
      if (result.success) {
        setDetectionResult(result.detectionResult);
      }
    } catch (error) {
      console.error('Error detecting anomalies:', error);
    }
    setLoading(false);
  };

  const anomalyPresets = [
    { name: 'Teleportation', data: { coordinates: [{ latitude: 37.7749, longitude: -122.4194 }, { latitude: 51.5074, longitude: -0.1278 }], timestamps: ['2024-01-15T10:00:00Z', '2024-01-15T10:00:05Z'], speeds: [0, 850000] }},
    { name: 'Normal Movement', data: { coordinates: [{ latitude: 37.7749, longitude: -122.4194 }, { latitude: 37.7750, longitude: -122.4195 }, { latitude: 37.7751, longitude: -122.4196 }], timestamps: ['2024-01-15T10:00:00Z', '2024-01-15T10:00:05Z', '2024-01-15T10:00:10Z'], speeds: [0, 2.5, 5.0] }},
    { name: 'Constant Signal', data: { coordinates: [{ latitude: 37.7749, longitude: -122.4194 }], timestamps: ['2024-01-15T10:00:00Z'], signalStrengths: [50, 50, 50, 50, 50], satelliteCounts: [12, 12, 12, 12, 12] }},
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Test Data Configuration */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Activity className="w-5 h-5" /> Anomaly Detection Test
          </CardTitle>
          <CardDescription>Submit location data for anomaly analysis</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Presets */}
          <div>
            <Label className="text-sm font-medium mb-2 block">Test Presets</Label>
            <div className="flex flex-wrap gap-2">
              {anomalyPresets.map(preset => (
                <Button
                  key={preset.name}
                  variant="outline"
                  size="sm"
                  onClick={() => setTestData(preset.data as any)}
                >
                  {preset.name}
                </Button>
              ))}
            </div>
          </div>

          <Separator />

          {/* Coordinate Preview */}
          <div>
            <Label className="text-sm font-medium mb-2 block">Test Coordinates ({testData.coordinates.length} points)</Label>
            <div className="bg-slate-50 dark:bg-slate-800 p-3 rounded-lg max-h-32 overflow-y-auto">
              {testData.coordinates.map((coord, idx) => (
                <div key={idx} className="text-xs font-mono py-1 border-b last:border-0">
                  Point {idx + 1}: {coord.latitude.toFixed(6)}, {coord.longitude.toFixed(6)}
                </div>
              ))}
            </div>
          </div>

          {/* Speed Data */}
          {testData.speeds && (
            <div>
              <Label className="text-sm font-medium mb-2 block">Speed Data (m/s)</Label>
              <div className="flex flex-wrap gap-2">
                {testData.speeds.map((speed, idx) => (
                  <Badge key={idx} variant={speed > 340 ? "destructive" : "secondary"}>
                    {speed > 1000 ? `${(speed/1000).toFixed(0)}k` : speed.toFixed(1)}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          <Button onClick={handleDetect} disabled={loading} className="w-full">
            {loading ? 'Analyzing...' : 'Run Anomaly Detection'}
          </Button>
        </CardContent>
      </Card>

      {/* Detection Results */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <AlertTriangle className="w-5 h-5" /> Detection Results
          </CardTitle>
        </CardHeader>
        <CardContent>
          {detectionResult ? (
            <div className="space-y-4">
              {/* Overall Status */}
              <div className={`p-4 rounded-lg ${detectionResult.isAnomalous ? 'bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800' : 'bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800'}`}>
                <div className="flex items-center gap-3">
                  {detectionResult.isAnomalous ? (
                    <XCircle className="w-8 h-8 text-red-500" />
                  ) : (
                    <CheckCircle2 className="w-8 h-8 text-green-500" />
                  )}
                  <div>
                    <h3 className={`font-semibold ${detectionResult.isAnomalous ? 'text-red-700 dark:text-red-300' : 'text-green-700 dark:text-green-300'}`}>
                      {detectionResult.isAnomalous ? 'ANOMALIES DETECTED' : 'No Significant Anomalies'}
                    </h3>
                    <p className="text-sm text-muted-foreground">
                      Confidence: {detectionResult.confidence}% | Risk Score: {detectionResult.riskScore}/100
                    </p>
                  </div>
                </div>
              </div>

              {/* Confidence Bar */}
              <div>
                <Label>Confidence Level</Label>
                <div className="mt-2 h-3 bg-slate-200 rounded-full overflow-hidden">
                  <div 
                    className={`h-full transition-all duration-500 ${
                      detectionResult.confidence > 70 ? 'bg-red-500' :
                      detectionResult.confidence > 40 ? 'bg-yellow-500' : 'bg-green-500'
                    }`}
                    style={{ width: `${detectionResult.confidence}%` }}
                  />
                </div>
              </div>

              {/* Detected Anomalies */}
              {detectionResult.anomalies.length > 0 && (
                <div>
                  <Label className="text-sm font-medium mb-2 block">Detected Issues</Label>
                  <div className="space-y-2">
                    {detectionResult.anomalies.map((anomaly, idx) => (
                      <div key={idx} className="flex items-start gap-2 p-2 bg-red-50 dark:bg-red-900/20 rounded text-sm">
                        <AlertTriangle className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />
                        <span>{anomaly}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Methods Used */}
              <div>
                <Label className="text-sm font-medium mb-2 block">Detection Methods Applied</Label>
                <div className="flex flex-wrap gap-1">
                  {detectionResult.detectionMethodsUsed.map((method, idx) => (
                    <Badge key={idx} variant="outline">{method}</Badge>
                  ))}
                </div>
              </div>

              {/* Recommendations */}
              <div>
                <Label className="text-sm font-medium mb-2 block">Recommendations</Label>
                <ul className="space-y-1">
                  {detectionResult.recommendations.map((rec, idx) => (
                    <li key={idx} className="flex items-start gap-2 text-sm">
                      <Info className="w-4 h-4 text-blue-500 mt-0.5 shrink-0" />
                      {rec}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
              <Activity className="w-12 h-12 mb-4 opacity-50" />
              <p>Configure test data and run detection analysis</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

// Vulnerability Assessment Tab Content
const AssessmentTab: React.FC = () => {
  const [assessment, setAssessment] = useState({
    systemType: 'smartphone',
    gpsVersion: '2.0',
    hasMultiConstellation: false,
    hasAntiSpoofing: false,
    usesEncryptedSignals: false,
    hasInertialBackup: false,
    signalMonitoringEnabled: false
  });
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const handleAssess = async () => {
    setLoading(true);
    try {
      const response = await gpsApi.assessVulnerability(assessment);
      if (response.success) {
        setResult(response.vulnerabilityResult);
      }
    } catch (error) {
      console.error('Error assessing vulnerability:', error);
    }
    setLoading(false);
  };

  const riskColors: Record<string, string> = {
    CRITICAL: 'bg-red-500 text-white',
    HIGH: 'bg-orange-500 text-white',
    MEDIUM: 'bg-yellow-500 text-black',
    LOW: 'bg-blue-500 text-white',
    MINIMAL: 'bg-green-500 text-white'
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Assessment Form */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="w-5 h-5" /> System Configuration
          </CardTitle>
          <CardDescription>Describe your GPS system for vulnerability assessment</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <Label>System Type</Label>
            <Select value={assessment.systemType} onValueChange={(v) => setAssessment(prev => ({ ...prev, systemType: v }))}>
              <SelectTrigger className="mt-1"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="smartphone">Smartphone</SelectItem>
                <SelectItem value="automotive">Automotive</SelectItem>
                <SelectItem value="aviation">Aviation</SelectItem>
                <SelectItem value="marine">Marine</SelectItem>
                <SelectItem value="military">Military</SelectItem>
                <SelectItem value="iot">IoT Device</SelectItem>
                <SelectItem value="generic">Generic Receiver</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div>
            <Label>GPS Firmware Version</Label>
            <Input 
              value={assessment.gpsVersion} 
              onChange={(e) => setAssessment(prev => ({ ...prev, gpsVersion: e.target.value }))}
              className="mt-1"
              placeholder="e.g., 2.0, 3.1"
            />
          </div>

          <Separator />

          <div className="space-y-3">
            <Label className="text-base">Security Features</Label>
            
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {assessment.hasMultiConstellation ? <Lock className="w-4 h-4 text-green-500" /> : <Unlock className="w-4 h-4 text-red-500" />}
                <span className="text-sm">Multi-GNSS Support</span>
              </div>
              <Switch 
                checked={assessment.hasMultiConstellation} 
                onCheckedChange={(v) => setAssessment(prev => ({ ...prev, hasMultiConstellation: v }))} 
              />
            </div>

            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {assessment.hasAntiSpoofing ? <Lock className="w-4 h-4 text-green-500" /> : <Unlock className="w-4 h-4 text-red-500" />}
                <span className="text-sm">Anti-Spoofing Measures</span>
              </div>
              <Switch 
                checked={assessment.hasAntiSpoofing} 
                onCheckedChange={(v) => setAssessment(prev => ({ ...prev, hasAntiSpoofing: v }))} 
              />
            </div>

            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {assessment.usesEncryptedSignals ? <Lock className="w-4 h-4 text-green-500" /> : <Unlock className="w-4 h-4 text-red-500" />}
                <span className="text-sm">Encrypted Signals</span>
              </div>
              <Switch 
                checked={assessment.usesEncryptedSignals} 
                onCheckedChange={(v) => setAssessment(prev => ({ ...prev, usesEncryptedSignals: v }))} 
              />
            </div>

            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {assessment.hasInertialBackup ? <Lock className="w-4 h-4 text-green-500" /> : <Unlock className="w-4 h-4 text-red-500" />}
                <span className="text-sm">Inertial Backup (IMU)</span>
              </div>
              <Switch 
                checked={assessment.hasInertialBackup} 
                onCheckedChange={(v) => setAssessment(prev => ({ ...prev, hasInertialBackup: v }))} 
              />
            </div>

            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {assessment.signalMonitoringEnabled ? <Lock className="w-4 h-4 text-green-500" /> : <Unlock className="w-4 h-4 text-red-500" />}
                <span className="text-sm">Signal Monitoring</span>
              </div>
              <Switch 
                checked={assessment.signalMonitoringEnabled} 
                onCheckedChange={(v) => setAssessment(prev => ({ ...prev, signalMonitoringEnabled: v }))} 
              />
            </div>
          </div>

          <Button onClick={handleAssess} disabled={loading} className="w-full">
            {loading ? 'Assessing...' : 'Assess Vulnerabilities'}
          </Button>
        </CardContent>
      </Card>

      {/* Assessment Results */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Gauge className="w-5 h-5" /> Vulnerability Assessment Report
          </CardTitle>
        </CardHeader>
        <CardContent>
          {result ? (
            <div className="space-y-6">
              {/* Overall Risk */}
              <div className="text-center p-6 rounded-lg bg-slate-50 dark:bg-slate-800">
                <Label className="text-sm text-muted-foreground">Overall Risk Level</Label>
                <div className={`inline-block mt-2 px-6 py-2 rounded-lg text-2xl font-bold ${riskColors[result.overallRisk]}`}>
                  {result.overallRisk}
                </div>
                <div className="mt-4">
                  <Label>Risk Score</Label>
                  <div className="mt-2 h-4 bg-slate-200 rounded-full overflow-hidden max-w-md mx-auto">
                    <div 
                      className={`h-full transition-all duration-500 ${
                        result.riskScore >= 75 ? 'bg-red-500' :
                        result.riskScore >= 55 ? 'bg-orange-500' :
                        result.riskScore >= 35 ? 'bg-yellow-500' : 'bg-green-500'
                      }`}
                      style={{ width: `${result.riskScore}%` }}
                    />
                  </div>
                  <span className="text-lg font-semibold mt-1 block">{result.riskScore}/100</span>
                </div>
              </div>

              {/* Findings */}
              <div>
                <h4 className="font-medium mb-2 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-orange-500" /> Findings
                </h4>
                <div className="space-y-2">
                  {result.findings.map((finding: string, idx: number) => (
                    <div key={idx} className="flex items-start gap-2 p-2 bg-orange-50 dark:bg-orange-900/20 rounded text-sm">
                      <XCircle className="w-4 h-4 text-orange-500 mt-0.5 shrink-0" />
                      {finding}
                    </div>
                  ))}
                </div>
              </div>

              {/* Recommendations */}
              <div>
                <h4 className="font-medium mb-2 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-green-500" /> Recommendations
                </h4>
                <div className="space-y-2">
                  {result.recommendations.map((rec: string, idx: number) => (
                    <div key={idx} className="flex items-start gap-2 p-2 bg-green-50 dark:bg-green-900/20 rounded text-sm">
                      <CheckCircle2 className="w-4 h-4 text-green-500 mt-0.5 shrink-0" />
                      {rec}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
              <Shield className="w-12 h-12 mb-4 opacity-50" />
              <p>Configure your system and run vulnerability assessment</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

// Main Dashboard Component
export default function GPSSpoofingDashboard() {
  const [activeTab, setActiveTab] = useState('nmea');

  return (
    <div className="min-h-screen bg-background p-6">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-primary/10 rounded-lg">
            <Satellite className="w-6 h-6 text-primary" />
          </div>
          <div>
            <h1 className="text-3xl font-bold">GPS Spoofing Tool</h1>
            <p className="text-muted-foreground">Location Spoofing Simulator for Security Testing</p>
          </div>
        </div>
        
        {/* Warning Banner */}
        <div className="mt-4 p-4 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
          <div className="text-sm">
            <strong>Authorized Security Testing Only.</strong> This tool is designed for security professionals conducting authorized penetration tests and security audits. Unauthorized use of GPS spoofing techniques may violate laws in your jurisdiction.
          </div>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="nmea" className="gap-2">
            <Radio className="w-4 h-4" />
            <span className="hidden sm:inline">NMEA Generator</span>
          </TabsTrigger>
          <TabsTrigger value="trajectory" className="gap-2">
            <Route className="w-4 h-4" />
            <span className="hidden sm:inline">Trajectory Builder</span>
          </TabsTrigger>
          <TabsTrigger value="scenarios" className="gap-2">
            <Target className="w-4 h-4" />
            <span className="hidden sm:inline">Scenarios</span>
          </TabsTrigger>
          <TabsTrigger value="detection" className="gap-2">
            <Activity className="w-4 h-4" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
          <TabsTrigger value="assessment" className="gap-2">
            <Shield className="w-4 h-4" />
            <span className="hidden sm:inline">Assessment</span>
          </TabsTrigger>
        </TabsList>

        <div className="mt-6">
          <TabsContent value="nmea">
            <NMEAGeneratorTab />
          </TabsContent>
          
          <TabsContent value="trajectory">
            <TrajectoryBuilderTab />
          </TabsContent>
          
          <TabsContent value="scenarios">
            <ScenariosTab />
          </TabsContent>
          
          <TabsContent value="detection">
            <DetectionTab />
          </TabsContent>
          
          <TabsContent value="assessment">
            <AssessmentTab />
          </TabsContent>
        </div>
      </Tabs>

      {/* Footer Info */}
      <div className="mt-8 pt-6 border-t">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm text-muted-foreground">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4" />
            <span>Service Port: 3133</span>
          </div>
          <div className="flex items-center gap-2">
            <Compass className="w-4 h-4" />
            <span>NMEA 0183 Compatible</span>
          </div>
          <div className="flex items-center gap-2">
            <Satellite className="w-4 h-4" />
            <span>SECURITI Platform v1.0</span>
          </div>
        </div>
      </div>
    </div>
  );
}
