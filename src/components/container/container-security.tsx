'use client';

/**
 * Kubernetes Security Scanning Platform - ContainerSecurityDashboard
 * 
 * Comprehensive K8s/Container security scanning interface providing:
 * - Cluster configuration scanning & RBAC analysis
 * - Network policy validation & Pod security standards
 * - Image vulnerability scanning & base image analysis
 * - Runtime security (container escape, privileged containers)
 * - Namespace isolation, resource quotas, service account config
 * 
 * Design: DevOps/Platform engineering aesthetic with Kubernetes-style branding
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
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
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';

// Icons - Kubernetes and container focused
import {
  Container, 
  Box, 
  Shield, 
  ShieldCheck, 
  ShieldAlert, 
  ShieldOff, 
  Lock, 
  Unlock, 
  Cpu, 
  Network, 
  Server, 
  Database, 
  GitBranch, 
  Eye, 
  EyeOff, 
  AlertTriangle, 
  AlertCircle, 
  CheckCircle2, 
  XCircle, 
  Clock, 
  Play, 
  RefreshCw, 
  Settings, 
  Plus, 
  Trash2, 
  Search, 
  Filter, 
  Download, 
  Upload, 
  Terminal, 
  Key, 
  Globe, 
  Info, 
  Loader2, 
  ChevronRight, 
  ChevronDown, 
  Layers, 
  Package, 
  HardDrive, 
  Activity, 
  Zap, 
  Radio, 
  Anchor, 
  Ship, 
  Hexagon, 
  Boxes, 
  Workflow, 
  TreePine, 
  FolderTree, 
  UserCheck, 
  Users, 
  KeyRound, 
  FileCode, 
  Bug, 
  ScanLine, 
  Radar, 
  Crosshair, 
  Target, 
  Ban, 
  CheckSquare, 
  Square, 
  MoreVertical, 
  ExternalLink, 
  Copy, 
  Maximize2, 
  Minimize2, 
  ArrowUpRight, 
  ArrowDownRight, 
  Minus, 
  LayoutGrid} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface K8sCluster {
  id: string;
  name: string;
  version: string;
  provider: 'aws' | 'gcp' | 'azure' | 'on-prem' | 'minikube' | 'eks' | 'gke' | 'aks';
  status: 'healthy' | 'warning' | 'critical' | 'disconnected';
  nodeCount: number;
  podCount: number;
  namespaceCount: number;
  lastScanAt?: string;
  riskScore: number;
  endpoint: string;
  createdAt: string;
}

interface K8sNode {
  name: string;
  status: 'Ready' | 'NotReady' | 'Unknown';
  roles: string[];
  osImage: string;
  kernelVersion: string;
  containerRuntime: string;
  cpuCapacity: string;
  memoryCapacity: string;
  podsRunning: number;
  podsCapacity: number;
  age: string;
  conditions: NodeCondition[];
}

interface NodeCondition {
  type: string;
  status: boolean;
  reason?: string;
}

interface K8sPod {
  name: string;
  namespace: string;
  status: 'Running' | 'Pending' | 'Failed' | 'Succeeded' | 'Unknown';
  ready: string;
  restartCount: number;
  nodeName: string;
  ip: string;
  createdAt: string;
  labels: Record<string, string>;
  containers: PodContainer[];
  securityContext?: PodSecurityContext;
  podSecurityStandard: 'privileged' | 'baseline' | 'restricted' | 'custom';
  vulnerabilities: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

interface PodContainer {
  name: string;
  image: string;
  imagePullPolicy: string;
  ports: number[];
  resources?: ContainerResources;
  securityContext?: ContainerSecurityContext;
}

interface ContainerResources {
  requests?: { cpu: string; memory: string };
  limits?: { cpu: string; memory: string };
}

interface PodSecurityContext {
  runAsNonRoot?: boolean;
  runAsUser?: number;
  runAsGroup?: number;
  fsGroup?: number;
}

interface ContainerSecurityContext {
  privileged?: boolean;
  allowPrivilegeEscalation?: boolean;
  readOnlyRootFilesystem?: boolean;
  runAsNonRoot?: boolean;
  runAsUser?: number;
  capabilities?: {
    add?: string[];
    drop?: string[];
  };
  seccompProfile?: string;
}

interface Deployment {
  name: string;
  namespace: string;
  replicas: number;
  readyReplicas: number;
  updatedReplicas: number;
  availableReplicas: number;
  strategy: 'RollingUpdate' | 'Recreate';
  createdAt: string;
  labels: Record<string, string>;
  selector: Record<string, string>;
  podTemplate: {
    containers: PodContainer[];
    securityContext?: PodSecurityContext;
  };
}

interface ServiceAccount {
  name: string;
  namespace: string;
  secrets: number;
  imagePullSecrets: string[];
  automountServiceAccountToken: boolean;
  createdAt: string;
}

interface RBACRole {
  name: string;
  kind: 'Role' | 'ClusterRole';
  namespace?: string;
  rules: RBACRule[];
  isSystemRole: boolean;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
}

interface RBACRule {
  apiGroups: string[];
  resources: string[];
  verbs: string[];
  resourceNames?: string[];
}

interface RBACBinding {
  name: string;
  kind: 'RoleBinding' | 'ClusterRoleBinding';
  roleRef: { kind: string; name: string };
  subjects: RBACSubject[];
  namespace?: string;
  isOverlyPermissive: boolean;
  riskReason?: string;
}

interface RBACSubject {
  kind: 'User' | 'Group' | 'ServiceAccount';
  name: string;
  namespace?: string;
}

interface NetworkPolicy {
  name: string;
  namespace: string;
  podSelector: Record<string, string>;
  ingressRules: number;
  egressRules: number;
  types: ('Ingress' | 'Egress')[];
  isDefaultDeny: boolean;
}

interface ContainerImage {
  id: string;
  repository: string;
  tag: string;
  digest: string;
  size: string;
  layers: number;
  baseImage: string;
  os: string;
  architecture: string;
  createdAt: string;
  lastScannedAt: string;
  vulnerabilitySummary: VulnerabilitySummary;
  packages: ImagePackage[];
  secretsDetected: DetectedSecret[];
  malwareScanResult: MalwareScanResult;
}

interface VulnerabilitySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  total: number;
  score: number;
}

interface ImagePackage {
  name: string;
  version: string;
  type: 'apk' | 'deb' | 'rpm' | 'pip' | 'npm' | 'gem' | 'go' | 'java';
  vulnerabilities: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'none';
}

interface DetectedSecret {
  type: 'api_key' | 'password' | 'token' | 'private_key' | 'certificate' | 'ssh_key';
  location: string;
  confidence: 'high' | 'medium' | 'low';
  description: string;
}

interface MalwareScanResult {
  scanned: boolean;
  threatsFound: number;
  signaturesMatched: string[];
  scanTime: string;
  status: 'clean' | 'suspicious' | 'infected' | 'error';
}

interface SecurityFinding {
  id: string;
  category: 'rbac' | 'network' | 'pod_security' | 'image' | 'runtime' | 'configuration' | 'secrets';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  remediation: string;
  affectedResource: {
    kind: string;
    name: string;
    namespace?: string;
  };
  cveId?: string;
  cvssScore?: number;
  status: 'open' | 'acknowledged' | 'resolved' | 'false_positive';
  discoveredAt: string;
  references?: string[];
}

interface NamespaceQuota {
  name: string;
  hard: Record<string, string>;
  used: Record<string, string>;
  utilization: number;
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

const formatTimeAgo = (dateString: string): string => {
  const date = new Date(dateString);
  const now = new Date();
  const seconds = Math.floor((now.getTime() - date.getTime()) / 1000);

  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
};

// ============================================================================
// MOCK DATA GENERATORS
// ============================================================================

const generateMockClusters = (): K8sCluster[] => [
  {
    id: 'cluster-1',
    name: 'production-us-east-1',
    version: 'v1.28.3-eks-a64b66',
    provider: 'eks',
    status: 'healthy',
    nodeCount: 12,
    podCount: 187,
    namespaceCount: 24,
    lastScanAt: new Date(Date.now() - 3600000).toISOString(),
    riskScore: 72,
    endpoint: 'https://ABCDEF.gr7.us-east-1.eks.amazonaws.com',
    createdAt: '2024-01-15T10:00:00Z',
  },
  {
    id: 'cluster-2',
    name: 'staging-gcp-central1',
    version: 'v1.27.9-gke.1800000',
    provider: 'gke',
    status: 'warning',
    nodeCount: 6,
    podCount: 84,
    namespaceCount: 18,
    lastScanAt: new Date(Date.now() - 7200000).toISOString(),
    riskScore: 58,
    endpoint: 'https://35.192.x.x',
    createdAt: '2024-02-20T14:30:00Z',
  },
  {
    id: 'cluster-3',
    name: 'dev-azure-west-europe',
    version: 'v1.28.5',
    provider: 'aks',
    status: 'healthy',
    nodeCount: 4,
    podCount: 52,
    namespaceCount: 12,
    lastScanAt: new Date(Date.now() - 14400000).toISOString(),
    riskScore: 45,
    endpoint: 'https://dev-cluster.westeurope.azmk8s.io:443',
    createdAt: '2024-03-10T09:15:00Z',
  },
  {
    id: 'cluster-4',
    name: 'onprem-datacenter-01',
    version: 'v1.27.11+k3s1',
    provider: 'on-prem',
    status: 'critical',
    nodeCount: 8,
    podCount: 134,
    namespaceCount: 32,
    lastScanAt: new Date(Date.now() - 28800000).toISOString(),
    riskScore: 85,
    endpoint: 'https://k8s.internal.corp.local:6443',
    createdAt: '2023-12-05T08:00:00Z',
  },
];

const generateMockNodes = (): K8sNode[] => [
  {
    name: 'ip-10-0-1-100.ec2.internal',
    status: 'Ready',
    roles: ['worker'],
    osImage: 'Amazon Linux 2',
    kernelVersion: '5.10.192-183.736.amzn2.x86_64',
    containerRuntime: 'containerd://1.6.25',
    cpuCapacity: '16',
    memoryCapacity: '64Gi',
    podsRunning: 42,
    podsCapacity: 234,
    age: '45d',
    conditions: [
      { type: 'Ready', status: true },
      { type: 'MemoryPressure', status: false },
      { type: 'DiskPressure', status: false },
      { type: 'PIDPressure', status: false },
    ],
  },
  {
    name: 'ip-10-0-1-101.ec2.internal',
    status: 'Ready',
    roles: ['worker'],
    osImage: 'Amazon Linux 2',
    kernelVersion: '5.10.192-183.736.amzn2.x86_64',
    containerRuntime: 'containerd://1.6.25',
    cpuCapacity: '16',
    memoryCapacity: '64Gi',
    podsRunning: 38,
    podsCapacity: 234,
    age: '45d',
    conditions: [
      { type: 'Ready', status: true },
      { type: 'MemoryPressure', status: false },
      { type: 'DiskPressure', status: true, reason: 'Disk usage exceeded 85%' },
      { type: 'PIDPressure', status: false },
    ],
  },
  {
    name: 'control-plane-0',
    status: 'Ready',
    roles: ['control-plane', 'master'],
    osImage: 'Amazon Linux 2',
    kernelVersion: '5.10.192-183.736.amzn2.x86_64',
    containerRuntime: 'containerd://1.6.25',
    cpuCapacity: '8',
    memoryCapacity: '32Gi',
    podsRunning: 18,
    podsCapacity: 110,
    age: '45d',
    conditions: [
      { type: 'Ready', status: true },
      { type: 'MemoryPressure', status: false },
      { type: 'DiskPressure', status: false },
      { type: 'PIDPressure', status: false },
    ],
  },
  {
    name: 'worker-node-03.internal',
    status: 'NotReady',
    roles: ['worker'],
    osImage: 'Ubuntu 22.04.3 LTS',
    kernelVersion: '5.15.0-91-generic',
    containerRuntime: 'cri-o://1.27.3',
    cpuCapacity: '8',
    memoryCapacity: '32Gi',
    podsRunning: 0,
    podsCapacity: 110,
    age: '30d',
    conditions: [
      { type: 'Ready', status: false, reason: 'Kubelet not ready' },
      { type: 'MemoryPressure', status: false },
      { type: 'DiskPressure', status: false },
      { type: 'PIDPressure', status: false },
    ],
  },
];

const generateMockPods = (): K8sPod[] => [
  {
    name: 'api-server-7d9f8c6b4-kx2mp',
    namespace: 'production',
    status: 'Running',
    ready: '1/1',
    restartCount: 0,
    nodeName: 'ip-10-0-1-100.ec2.internal',
    ip: '10.0.2.45',
    createdAt: '2024-04-01T08:30:00Z',
    labels: { app: 'api-server', tier: 'backend', environment: 'production' },
    containers: [{
      name: 'api-server',
      image: 'registry.corp.internal/api-server:v2.4.1',
      imagePullPolicy: 'IfNotPresent',
      ports: [8080, 8443],
      resources: { requests: { cpu: '500m', memory: '512Mi' }, limits: { cpu: '2000m', memory: '2Gi' } },
      securityContext: { privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 1000, capabilities: { drop: ['ALL'] }, seccompProfile: 'runtime/default' },
    }],
    securityContext: { runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000 },
    podSecurityStandard: 'restricted',
    vulnerabilities: 2,
    riskLevel: 'low',
  },
  {
    name: 'legacy-app-deployment-5a8c9d2e1-fgh34',
    namespace: 'legacy',
    status: 'Running',
    ready: '1/1',
    restartCount: 5,
    nodeName: 'ip-10-0-1-101.ec2.internal',
    ip: '10.0.2.67',
    createdAt: '2024-03-20T14:15:00Z',
    labels: { app: 'legacy-app', tier: 'application' },
    containers: [{
      name: 'legacy-app',
      image: 'docker.io/library/legacy-app:latest',
      imagePullPolicy: 'Always',
      ports: [3000],
      securityContext: { privileged: true, allowPrivilegeEscalation: true, readOnlyRootFilesystem: false, runAsNonRoot: false, runAsUser: 0, capabilities: { add: ['SYS_ADMIN', 'NET_RAW', 'NET_ADMIN'], drop: [] } },
    }],
    podSecurityStandard: 'privileged',
    vulnerabilities: 47,
    riskLevel: 'critical',
  },
  {
    name: 'monitoring-prometheus-0',
    namespace: 'monitoring',
    status: 'Running',
    ready: '1/1',
    restartCount: 0,
    nodeName: 'control-plane-0',
    ip: '10.0.1.200',
    createdAt: '2024-04-05T06:00:00Z',
    labels: { app: 'prometheus', component: 'monitoring' },
    containers: [{
      name: 'prometheus',
      image: 'quay.io/prometheus/prometheus:v2.48.0',
      imagePullPolicy: 'IfNotPresent',
      ports: [9090],
      resources: { requests: { cpu: '250m', memory: '256Mi' }, limits: { cpu: '500m', memory: '1Gi' } },
      securityContext: { privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 65534, capabilities: { drop: ['ALL'] } },
    }],
    securityContext: { runAsNonRoot: true, runAsUser: 65534, fsGroup: 65534 },
    podSecurityStandard: 'restricted',
    vulnerabilities: 0,
    riskLevel: 'info',
  },
  {
    name: 'database-postgresql-primary-0',
    namespace: 'database',
    status: 'Running',
    ready: '1/1',
    restartCount: 1,
    nodeName: 'ip-10-0-1-100.ec2.internal',
    ip: '10.0.3.50',
    createdAt: '2024-03-15T10:00:00Z',
    labels: { app: 'postgresql', role: 'primary' },
    containers: [
      { name: 'postgres', image: 'registry.corp.internal/postgres:15.3-custom', imagePullPolicy: 'IfNotPresent', ports: [5432], resources: { requests: { cpu: '1000m', memory: '2Gi' }, limits: { cpu: '4000m', memory: '8Gi' } }, securityContext: { privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: false, runAsNonRoot: true, runAsUser: 999 } },
      { name: 'sidecar-exporter', image: 'quay.io/prometheus/postgres-exporter:v0.14.0', imagePullPolicy: 'IfNotPresent', ports: [9187] },
    ],
    securityContext: { runAsNonRoot: true, runAsGroup: 999, fsGroup: 999 },
    podSecurityStandard: 'baseline',
    vulnerabilities: 8,
    riskLevel: 'medium',
  },
  {
    name: 'nginx-ingress-controller-abc123',
    namespace: 'ingress-nginx',
    status: 'Running',
    ready: '1/1',
    restartCount: 2,
    nodeName: 'ip-10-0-1-101.ec2.internal',
    ip: '10.0.1.10',
    createdAt: '2024-04-02T12:00:00Z',
    labels: { app: 'ingress-nginx', component: 'controller' },
    containers: [{
      name: 'controller',
      image: 'registry.k8s.io/ingress-nginx/controller:v1.9.4',
      imagePullPolicy: 'IfNotPresent',
      ports: [80, 443],
      securityContext: { privileged: false, allowPrivilegeEscalation: true, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 101, capabilities: { add: ['NET_BIND_SERVICE'], drop: ['ALL'] } },
    }],
    podSecurityStandard: 'baseline',
    vulnerabilities: 3,
    riskLevel: 'low',
  },
  {
    name: 'debug-tool-pod-temp',
    namespace: 'default',
    status: 'Failed',
    ready: '0/1',
    restartCount: 0,
    nodeName: 'worker-node-03.internal',
    ip: '',
    createdAt: '2024-04-07T09:45:00Z',
    labels: { run: 'debug-tool' },
    containers: [{
      name: 'debug-container',
      image: 'nicolaka/netshoot:latest',
      imagePullPolicy: 'Always',
      ports: [],
      securityContext: { privileged: true, hostNetwork: true, hostPID: true, hostIPC: true } as Record<string, boolean | string>,
    }],
    podSecurityStandard: 'privileged',
    vulnerabilities: 12,
    riskLevel: 'high',
  },
];

const generateMockDeployments = (): Deployment[] => [
  {
    name: 'api-server',
    namespace: 'production',
    replicas: 3,
    readyReplicas: 3,
    updatedReplicas: 3,
    availableReplicas: 3,
    strategy: 'RollingUpdate',
    createdAt: '2024-04-01T08:30:00Z',
    labels: { app: 'api-server', tier: 'backend' },
    selector: { app: 'api-server' },
    podTemplate: {
      containers: [{ name: 'api-server', image: 'registry.corp.internal/api-server:v2.4.1', imagePullPolicy: 'IfNotPresent', ports: [8080, 8443], resources: { requests: { cpu: '500m', memory: '512Mi' }, limits: { cpu: '2000m', memory: '2Gi' } }, securityContext: { privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, capabilities: { drop: ['ALL'] } } }],
      securityContext: { runAsNonRoot: true, runAsUser: 1000, fsGroup: 1000 },
    },
  },
  {
    name: 'frontend-web',
    namespace: 'production',
    replicas: 4,
    readyReplicas: 4,
    updatedReplicas: 4,
    availableReplicas: 4,
    strategy: 'RollingUpdate',
    createdAt: '2024-03-25T10:00:00Z',
    labels: { app: 'frontend', tier: 'web' },
    selector: { app: 'frontend-web' },
    podTemplate: {
      containers: [{ name: 'nginx', image: 'nginx:1.25-alpine', imagePullPolicy: 'IfNotPresent', ports: [80, 443], resources: { requests: { cpu: '100m', memory: '128Mi' }, limits: { cpu: '500m', memory: '256Mi' } }, securityContext: { readOnlyRootFilesystem: true, runAsNonRoot: true } }],
    },
  },
  {
    name: 'legacy-app',
    namespace: 'legacy',
    replicas: 2,
    readyReplicas: 2,
    updatedReplicas: 2,
    availableReplicas: 1,
    strategy: 'Recreate',
    createdAt: '2024-03-20T14:15:00Z',
    labels: { app: 'legacy-app' },
    selector: { app: 'legacy-app' },
    podTemplate: {
      containers: [{ name: 'legacy-app', image: 'docker.io/library/legacy-app:latest', imagePullPolicy: 'Always', ports: [3000], securityContext: { privileged: true, allowPrivilegeEscalation: true, capabilities: { add: ['SYS_ADMIN', 'NET_RAW'], drop: [] } } }],
    },
  },
  {
    name: 'worker-jobs',
    namespace: 'processing',
    replicas: 5,
    readyReplicas: 5,
    updatedReplicas: 5,
    availableReplicas: 5,
    strategy: 'RollingUpdate',
    createdAt: '2024-04-05T08:00:00Z',
    labels: { app: 'worker', component: 'jobs' },
    selector: { app: 'worker-jobs' },
    podTemplate: {
      containers: [{ name: 'worker', image: 'registry.corp.internal/worker:v1.2.0', imagePullPolicy: 'IfNotPresent', ports: [], resources: { requests: { cpu: '250m', memory: '256Mi' }, limits: { cpu: '1000m', memory: '1Gi' } } }],
    },
  },
];

const generateMockRBACRoles = (): RBACRole[] => [
  { name: 'cluster-admin', kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }], isSystemRole: true, riskLevel: 'critical' },
  { name: 'admin-user-role', kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'] }], isSystemRole: false, riskLevel: 'critical' },
  { name: 'deployer-role', kind: 'Role', namespace: 'production', rules: [
    { apiGroups: ['', 'apps', 'batch'], resources: ['deployments', 'replicasets', 'pods', 'jobs'], verbs: ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'] },
    { apiGroups: [''], resources: ['configmaps', 'secrets'], verbs: ['get', 'list', 'create', 'update'] },
  ], isSystemRole: false, riskLevel: 'high' },
  { name: 'viewer-role', kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['get', 'list', 'watch'] }], isSystemRole: false, riskLevel: 'medium' },
  { name: 'secret-reader', kind: 'Role', namespace: 'default', rules: [{ apiGroups: [''], resources: ['secrets'], verbs: ['get', 'list'] }], isSystemRole: false, riskLevel: 'medium' },
];

const generateMockRBACBindings = (): RBACBinding[] => [
  { name: 'admin-binding', kind: 'ClusterRoleBinding', roleRef: { kind: 'ClusterRole', name: 'cluster-admin' }, subjects: [{ kind: 'User', name: 'john@corp.com' }, { kind: 'ServiceAccount', name: 'deploy-bot', namespace: 'kube-system' }], isOverlyPermissive: true, riskReason: 'Grants cluster-admin to individual user and service account' },
  { name: 'deployer-binding', kind: 'RoleBinding', namespace: 'production', roleRef: { kind: 'Role', name: 'deployer-role' }, subjects: [{ kind: 'Group', name: 'dev-team' }, { kind: 'ServiceAccount', name: 'ci-cd', namespace: 'ci-cd' }], isOverlyPermissive: false },
  { name: 'view-all-binding', kind: 'ClusterRoleBinding', roleRef: { kind: 'ClusterRole', name: 'viewer-role' }, subjects: [{ kind: 'Group', name: 'readonly-users' }], isOverlyPermissive: false },
  { name: 'dangerous-sa-binding', kind: 'ClusterRoleBinding', roleRef: { kind: 'ClusterRole', name: 'admin-user-role' }, subjects: [{ kind: 'ServiceAccount', name: 'legacy-service', namespace: 'legacy' }], isOverlyPermissive: true, riskReason: 'Service account has admin privileges across entire cluster' },
];

const generateMockNetworkPolicies = (): NetworkPolicy[] => [
  { name: 'default-deny-all', namespace: 'production', podSelector: {}, ingressRules: 0, egressRules: 0, types: ['Ingress', 'Egress'], isDefaultDeny: true },
  { name: 'allow-api-traffic', namespace: 'production', podSelector: { app: 'api-server' }, ingressRules: 2, egressRules: 1, types: ['Ingress', 'Egress'], isDefaultDeny: false },
  { name: 'allow-database-access', namespace: 'database', podSelector: { app: 'postgresql' }, ingressRules: 1, egressRules: 0, types: ['Ingress'], isDefaultDeny: false },
];

const generateMockImages = (): ContainerImage[] => [
  {
    id: 'img-001', repository: 'registry.corp.internal/api-server', tag: 'v2.4.1', digest: 'sha256:a1b2c3d4e5f6...', size: '245MB', layers: 8, baseImage: 'debian:bullseye-slim', os: 'linux', architecture: 'amd64',
    createdAt: '2024-04-01T06:00:00Z', lastScannedAt: new Date(Date.now() - 3600000).toISOString(),
    vulnerabilitySummary: { critical: 0, high: 1, medium: 3, low: 5, unknown: 0, total: 9, score: 5.2 },
    packages: [
      { name: 'openssl', version: '1.1.1n-0+deb11u4', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'libssl1.1', version: '1.1.1n-0+deb11u4', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'nodejs', version: '18.19.0-1nodesource1', type: 'deb', vulnerabilities: 2, severity: 'medium' },
      { name: 'express', version: '4.18.2', type: 'npm', vulnerabilities: 1, severity: 'low' },
    ],
    secretsDetected: [],
    malwareScanResult: { scanned: true, threatsFound: 0, signaturesMatched: [], scanTime: '2.3s', status: 'clean' },
  },
  {
    id: 'img-002', repository: 'docker.io/library/legacy-app', tag: 'latest', digest: 'sha256:f7e8h9i0j1k2...', size: '1.2GB', layers: 15, baseImage: 'ubuntu:20.04', os: 'linux', architecture: 'amd64',
    createdAt: '2024-03-15T12:00:00Z', lastScannedAt: new Date(Date.now() - 7200000).toISOString(),
    vulnerabilitySummary: { critical: 5, high: 18, medium: 34, low: 21, unknown: 2, total: 80, score: 8.7 },
    packages: [
      { name: 'python3', version: '3.8.10-0ubuntu1~20.04.7', type: 'deb', vulnerabilities: 3, severity: 'critical' },
      { name: 'flask', version: '2.0.1', type: 'pip', vulnerabilities: 4, severity: 'high' },
      { name: 'django', version: '3.2.13', type: 'pip', vulnerabilities: 5, severity: 'critical' },
      { name: 'requests', version: '2.26.0', type: 'pip', vulnerabilities: 2, severity: 'medium' },
      { name: 'openssl', version: '1.1.1f-1ubuntu2.16', type: 'deb', vulnerabilities: 2, severity: 'critical' },
    ],
    secretsDetected: [
      { type: 'api_key', location: '/app/config/settings.py:45', confidence: 'high', description: 'AWS Access Key ID detected' },
      { type: 'password', location: '/app/.env:12', confidence: 'high', description: 'Database password in plaintext' },
      { type: 'token', location: '/app/secrets/token.json:8', confidence: 'medium', description: 'Possible JWT secret' },
    ],
    malwareScanResult: { scanned: true, threatsFound: 1, signaturesMatched: ['XMRig.CryptoMiner'], scanTime: '8.5s', status: 'infected' },
  },
  {
    id: 'img-003', repository: 'quay.io/prometheus/prometheus', tag: 'v2.48.0', digest: 'sha256:m3n4o5p6q7r8...', size: '89MB', layers: 6, baseImage: 'alpine:3.19', os: 'linux', architecture: 'amd64',
    createdAt: '2024-03-28T18:00:00Z', lastScannedAt: new Date(Date.now() - 1800000).toISOString(),
    vulnerabilitySummary: { critical: 0, high: 0, medium: 1, low: 2, unknown: 0, total: 3, score: 2.1 },
    packages: [
      { name: 'musl', version: '1.2.4-r3', type: 'apk', vulnerabilities: 1, severity: 'low' },
      { name: 'busybox', version: '1.36.1-r6', type: 'apk', vulnerabilities: 1, severity: 'low' },
    ],
    secretsDetected: [],
    malwareScanResult: { scanned: true, threatsFound: 0, signaturesMatched: [], scanTime: '1.1s', status: 'clean' },
  },
  {
    id: 'img-004', repository: 'registry.corp.internal/postgres', tag: '15.3-custom', digest: 'sha256:s9t0u1v2w3x4...', size: '412MB', layers: 10, baseImage: 'debian:bookworm-slim', os: 'linux', architecture: 'amd64',
    createdAt: '2024-03-20T09:00:00Z', lastScannedAt: new Date(Date.now() - 5400000).toISOString(),
    vulnerabilitySummary: { critical: 1, high: 3, medium: 8, low: 6, unknown: 1, total: 19, score: 6.8 },
    packages: [
      { name: 'libpq5', version: '15.3-1.pgdg120+1', type: 'deb', vulnerabilities: 1, severity: 'critical' },
      { name: 'postgresql-15', version: '15.3-1.pgdg120+1', type: 'deb', vulnerabilities: 2, severity: 'high' },
      { name: 'openssl', version: '3.0.11-1', type: 'deb', vulnerabilities: 1, severity: 'high' },
    ],
    secretsDetected: [{ type: 'certificate', location: '/var/lib/postgresql/server.crt', confidence: 'medium', description: 'Self-signed certificate detected' }],
    malwareScanResult: { scanned: true, threatsFound: 0, signaturesMatched: [], scanTime: '3.2s', status: 'clean' },
  },
  {
    id: 'img-005', repository: 'nginx', tag: '1.25-alpine', digest: 'sha256:y5z6a7b8c9d0...', size: '43MB', layers: 5, baseImage: 'alpine:3.19', os: 'linux', architecture: 'amd64',
    createdAt: '2024-04-01T00:00:00Z', lastScannedAt: new Date(Date.now() - 900000).toISOString(),
    vulnerabilitySummary: { critical: 0, high: 0, medium: 0, low: 1, unknown: 0, total: 1, score: 1.0 },
    packages: [{ name: 'nginx', version: '1.25.4-r0', type: 'apk', vulnerabilities: 1, severity: 'low' }],
    secretsDetected: [],
    malwareScanResult: { scanned: true, threatsFound: 0, signaturesMatched: [], scanTime: '0.8s', status: 'clean' },
  },
];

const generateMockFindings = (): SecurityFinding[] => [
  {
    id: 'find-001', category: 'pod_security', severity: 'critical', title: 'Privileged Container Detected',
    description: 'The legacy-app deployment runs containers in privileged mode, which gives the container full access to the host system. This can lead to container escape and host compromise.',
    remediation: 'Remove privileged: true from the container security context. Use minimal capabilities instead.',
    affectedResource: { kind: 'Deployment', name: 'legacy-app', namespace: 'legacy' }, cvssScore: 9.8, status: 'open',
    discoveredAt: '2024-04-07T10:00:00Z', references: ['https://kubernetes.io/docs/tasks/configure-pod-container/security-context/'],
  },
  {
    id: 'find-002', category: 'rbac', severity: 'critical', title: 'Overly Permissive ClusterRole Binding',
    description: 'A ClusterRoleBinding grants cluster-admin privileges to an individual user (john@corp.com) and a service account (deploy-bot). This violates least privilege principles.',
    remediation: 'Create a custom ClusterRole with only required permissions. Revoke cluster-admin access for non-admin users.',
    affectedResource: { kind: 'ClusterRoleBinding', name: 'admin-binding' }, cvssScore: 9.1, status: 'open',
    discoveredAt: '2024-04-07T09:30:00Z', references: ['https://kubernetes.io/docs/reference/access-authn-authz/rbac/#risk-of-using-cluster-admin-and-create-roles'],
  },
  {
    id: 'find-003', category: 'image', severity: 'critical', title: 'Critical Vulnerabilities in Legacy Image',
    description: 'The legacy-app:latest image contains 5 CVE-rated critical vulnerabilities including CVE-2023-38545 (curl SOCKS5 heap buffer overflow) and CVE-2023-43646 (Django SQL injection).',
    remediation: 'Update base image to Ubuntu 22.04 or newer. Upgrade all dependencies to patched versions.',
    affectedResource: { kind: 'ContainerImage', name: 'docker.io/library/legacy-app:latest' }, cveId: 'CVE-2023-38545', cvssScore: 9.8, status: 'open',
    discoveredAt: '2024-04-07T08:00:00Z',
  },
  {
    id: 'find-004', category: 'secrets', severity: 'high', title: 'Secrets Detected in Container Image',
    description: 'AWS credentials and database passwords found embedded in the legacy-app container image. These secrets can be extracted by anyone with image pull access.',
    remediation: 'Remove hardcoded secrets from images. Use Kubernetes Secrets or external secret management (Vault, AWS Secrets Manager). Rotate exposed credentials immediately.',
    affectedResource: { kind: 'ContainerImage', name: 'docker.io/library/legacy-app:latest' }, cvssScore: 7.5, status: 'acknowledged',
    discoveredAt: '2024-04-07T07:45:00Z',
  },
  {
    id: 'find-005', category: 'network', severity: 'high', title: 'Namespace Without Default Deny Policy',
    description: 'The "default" namespace does not have default deny network policies. Pods can communicate freely without restrictions.',
    remediation: 'Implement default deny all network policies for each namespace. Create explicit allow rules for required traffic.',
    affectedResource: { kind: 'Namespace', name: 'default' }, cvssScore: 6.5, status: 'open',
    discoveredAt: '2024-04-07T07:00:00Z',
  },
  {
    id: 'find-006', category: 'runtime', severity: 'high', title: 'Container Escape Risk - Host Mounts',
    description: 'Debug pod mounts host filesystem paths (/var/run/docker.sock, /proc, /sys) enabling potential container escape.',
    remediation: 'Remove hostPath volume mounts. If debugging is needed, use ephemeral debug containers with restricted scope.',
    affectedResource: { kind: 'Pod', name: 'debug-tool-pod-temp', namespace: 'default' }, cvssScore: 8.8, status: 'open',
    discoveredAt: '2024-04-07T06:30:00Z',
  },
  {
    id: 'find-007', category: 'configuration', severity: 'medium', title: 'API Server Anonymous Auth Enabled',
    description: 'Kubernetes API server allows anonymous authentication. While RBAC still applies, this increases attack surface for reconnaissance.',
    remediation: 'Disable anonymous auth by setting --anonymous-auth=false on API server startup arguments.',
    affectedResource: { kind: 'APIServer', name: 'api-server' }, cvssScore: 5.3, status: 'open',
    discoveredAt: '2024-04-06T15:00:00Z',
  },
  {
    id: 'find-008', category: 'pod_security', severity: 'medium', title: 'Pod Missing Resource Limits',
    description: 'Worker deployment pods do not have CPU/memory limits defined. A single misbehaving pod could starve other workloads.',
    remediation: 'Define appropriate resource limits for all containers. Consider implementing LimitRanges at namespace level.',
    affectedResource: { kind: 'Deployment', name: 'worker-jobs', namespace: 'processing' }, cvssScore: 5.0, status: 'open',
    discoveredAt: '2024-04-06T14:00:00Z',
  },
  {
    id: 'find-009', category: 'image', severity: 'medium', title: 'Malware Signature Detected',
    description: 'Legacy application image contains signature matching XMRig cryptocurrency miner. The image may have been compromised during build process.',
    remediation: 'Rebuild image from known-good source. Audit CI/CD pipeline for supply chain attacks. Rotate all credentials used in builds.',
    affectedResource: { kind: 'ContainerImage', name: 'docker.io/library/legacy-app:latest' }, cvssScore: 7.0, status: 'open',
    discoveredAt: '2024-04-06T12:00:00Z',
  },
  {
    id: 'find-010', category: 'rbac', severity: 'medium', title: 'Service Account with Automount Token',
    description: 'Multiple service accounts have automountServiceAccountToken set to true by default. Unnecessary token mounting increases credential exposure risk.',
    remediation: 'Set automountServiceAccountToken: false on service accounts that do not need API access.',
    affectedResource: { kind: 'ServiceAccount', name: 'default', namespace: 'production' }, cvssScore: 4.3, status: 'open',
    discoveredAt: '2024-04-06T10:00:00Z',
  },
];

const generateMockServiceAccounts = (): ServiceAccount[] => [
  { name: 'default', namespace: 'production', secrets: 1, imagePullSecrets: ['registry-creds'], automountServiceAccountToken: true, createdAt: '2024-01-15T10:00:00Z' },
  { name: 'ci-cd', namespace: 'ci-cd', secrets: 2, imagePullSecrets: ['registry-creds', 'artifact-creds'], automountServiceAccountToken: true, createdAt: '2024-02-01T08:00:00Z' },
  { name: 'deploy-bot', namespace: 'kube-system', secrets: 1, imagePullSecrets: [], automountServiceAccountToken: true, createdAt: '2024-01-10T12:00:00Z' },
  { name: 'prometheus', namespace: 'monitoring', secrets: 1, imagePullSecrets: [], automountServiceAccountToken: false, createdAt: '2024-03-01T09:00:00Z' },
];

const generateMockNamespaceQuotas = (): NamespaceQuota[] => [
  {
    name: 'production',
    hard: { cpu: '32', memory: '128Gi', pods: '100', services: '20', secrets: '50', persistentvolumeclaims: '20' },
    used: { cpu: '18.5', memory: '78Gi', pods: '67', services: '12', secrets: '35', persistentvolumeclaims: '8' },
    utilization: 62,
  },
  {
    name: 'staging',
    hard: { cpu: '16', memory: '64Gi', pods: '50', services: '10', secrets: '30', persistentvolumeclaims: '10' },
    used: { cpu: '8.2', memory: '32Gi', pods: '28', services: '6', secrets: '18', persistentvolumeclaims: '4' },
    utilization: 51,
  },
  {
    name: 'development',
    hard: { cpu: '8', memory: '32Gi', pods: '30', services: '10', secrets: '20', persistentvolumeclaims: '5' },
    used: { cpu: '12.5', memory: '48Gi', pods: '45', services: '15', secrets: '28', persistentvolumeclaims: '8' },
    utilization: 156,
  },
];

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const config: Record<string, { className: string }> = {
    critical: { className: 'bg-red-600 text-white border-red-700' },
    high: { className: 'bg-orange-600 text-white border-orange-700' },
    medium: { className: 'bg-yellow-600 text-white border-yellow-700' },
    low: { className: 'bg-blue-600 text-white border-blue-700' },
    info: { className: 'bg-gray-600 text-white border-gray-700' },
  };
  const c = config[severity] || config.info;
  return <Badge className={c.className}>{severity.toUpperCase()}</Badge>;
};

const StatusIndicator: React.FC<{ status: string }> = ({ status }) => {
  const config: Record<string, { color: string; icon: React.ElementType; label: string }> = {
    healthy: { color: 'text-green-500', icon: ShieldCheck, label: 'Healthy' },
    warning: { color: 'text-yellow-500', icon: AlertTriangle, label: 'Warning' },
    critical: { color: 'text-red-500', icon: ShieldAlert, label: 'Critical' },
    disconnected: { color: 'text-gray-400', icon: ShieldOff, label: 'Disconnected' },
    Running: { color: 'text-green-500', icon: CheckCircle2, label: 'Running' },
    Ready: { color: 'text-green-500', icon: CheckCircle2, label: 'Ready' },
    Pending: { color: 'text-yellow-500', icon: Clock, label: 'Pending' },
    Failed: { color: 'text-red-500', icon: XCircle, label: 'Failed' },
    NotReady: { color: 'text-red-500', icon: XCircle, label: 'NotReady' },
    Unknown: { color: 'text-gray-400', icon: AlertCircle, label: 'Unknown' },
    Succeeded: { color: 'text-blue-500', icon: CheckCircle2, label: 'Succeeded' },
    completed: { color: 'text-green-500', icon: CheckCircle2, label: 'Completed' },
    running: { color: 'text-blue-500', icon: Loader2, label: 'Running' },
    failed: { color: 'text-red-500', icon: XCircle, label: 'Failed' },
    clean: { color: 'text-green-500', icon: ShieldCheck, label: 'Clean' },
    suspicious: { color: 'text-yellow-500', icon: AlertTriangle, label: 'Suspicious' },
    infected: { color: 'text-red-500', icon: ShieldAlert, label: 'Infected' },
    open: { color: 'text-red-500', icon: AlertCircle, label: 'Open' },
    acknowledged: { color: 'text-yellow-500', icon: Eye, label: 'Acknowledged' },
    resolved: { color: 'text-green-500', icon: CheckCircle2, label: 'Resolved' },
  };

  const c = config[status] || { color: 'text-gray-400', icon: AlertCircle, label: status };
  const Icon = c.icon;

  return (
    <div className="flex items-center gap-1.5">
      <Icon className={`h-4 w-4 ${c.color}`} />
      <span className="text-sm">{c.label}</span>
    </div>
  );
};

// Cloud icon component (defined outside render to avoid static component error)
const CloudIcon: React.FC<React.SVGProps<SVGSVGElement>> = (props) => (
  <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
    <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>
  </svg>
);

const ProviderIcon: React.FC<{ provider: string }> = ({ provider }) => {
  const colors: Record<string, string> = {
    aws: 'text-orange-500', eks: 'text-orange-500',
    gcp: 'text-blue-500', gke: 'text-blue-500',
    azure: 'text-cyan-500', aks: 'text-cyan-500',
    'on-prem': 'text-gray-500', minikube: 'text-purple-500',
  };
  
  return <CloudIcon className={`h-4 w-4 ${colors[provider] || 'text-gray-500'}`} />;
};

const RiskScoreGauge: React.FC<{ score: number; size?: 'sm' | 'md' | 'lg' }> = ({ score, size = 'md' }) => {
  const getColor = (s: number) => s >= 80 ? 'text-red-500' : s >= 60 ? 'text-orange-500' : s >= 40 ? 'text-yellow-500' : 'text-green-500';
  const sizes = { sm: 16, md: 24, lg: 32 };
  const radius = sizes[size];
  const circumference = 2 * Math.PI * (radius - 3);
  
  return (
    <div className="relative inline-flex items-center justify-center">
      <svg className={`${getColor(score)} transform -rotate-90`} width={radius * 2} height={radius * 2}>
        <circle cx={radius} cy={radius} r={radius - 3} fill="none" stroke="currentColor" strokeWidth="3" opacity="0.2" />
        <circle cx={radius} cy={radius} r={radius - 3} fill="none" stroke="currentColor" strokeWidth="3"
          strokeDasharray={`${(score / 100) * circumference} ${circumference}`} strokeLinecap="round" />
      </svg>
      <span className={`absolute font-bold ${size === 'sm' ? 'text-xs' : size === 'md' ? 'text-sm' : 'text-lg'} ${getColor(score)}`}>{score}</span>
    </div>
  );
};

const PodSecurityStandardBadge: React.FC<{ standard: string }> = ({ standard }) => {
  const config: Record<string, { label: string; className: string }> = {
    restricted: { label: 'Restricted', className: 'bg-green-600 text-white' },
    baseline: { label: 'Baseline', className: 'bg-blue-600 text-white' },
    privileged: { label: 'Privileged', className: 'bg-red-600 text-white' },
    custom: { label: 'Custom', className: 'bg-gray-600 text-white' },
  };
  const c = config[standard] || config.custom;
  return <Badge className={c.className}>{c.label}</Badge>;
};

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export default function ContainerSecurityDashboard() {
  // State management
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedCluster, setSelectedCluster] = useState<string>('cluster-1');
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [showDetailsDialog, setShowDetailsDialog] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<SecurityFinding | null>(null);

  // Data state
  const [clusters, setClusters] = useState<K8sCluster[]>([]);
  const [nodes, setNodes] = useState<K8sNode[]>([]);
  const [pods, setPods] = useState<K8sPod[]>([]);
  const [deployments, setDeployments] = useState<Deployment[]>([]);
  const [images, setImages] = useState<ContainerImage[]>([]);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [rbacRoles, setRbacRoles] = useState<RBACRole[]>([]);
  const [rbacBindings, setRbacBindings] = useState<RBACBinding[]>([]);
  const [networkPolicies, setNetworkPolicies] = useState<NetworkPolicy[]>([]);
  const [serviceAccounts, setServiceAccounts] = useState<ServiceAccount[]>([]);
  const [namespaceQuotas, setNamespaceQuotas] = useState<NamespaceQuota[]>([]);

  // Load data function (defined before useEffect to avoid access-before-declare error)
  const loadInitialData = async () => {
    try {
      const clustersRes = await fetch('/api/kubernetes/clusters');
      if (clustersRes.ok) {
        const data = await clustersRes.json();
        setClusters(data.clusters || generateMockClusters());
      } else {
        setClusters(generateMockClusters());
      }

      const imagesRes = await fetch('/api/kubernetes/images');
      if (imagesRes.ok) {
        const data = await imagesRes.json();
        setImages(data.images || generateMockImages());
      } else {
        setImages(generateMockImages());
      }
      
      // Set mock data for other resources
      setNodes(generateMockNodes());
      setPods(generateMockPods());
      setDeployments(generateMockDeployments());
      setFindings(generateMockFindings());
      setRbacRoles(generateMockRBACRoles());
      setRbacBindings(generateMockRBACBindings());
      setNetworkPolicies(generateMockNetworkPolicies());
      setServiceAccounts(generateMockServiceAccounts());
      setNamespaceQuotas(generateMockNamespaceQuotas());
    } catch (error) {
      console.error('Error loading data:', error);
      // Fallback to mock data
      setClusters(generateMockClusters());
      setNodes(generateMockNodes());
      setPods(generateMockPods());
      setDeployments(generateMockDeployments());
      setImages(generateMockImages());
      setFindings(generateMockFindings());
      setRbacRoles(generateMockRBACRoles());
      setRbacBindings(generateMockRBACBindings());
      setNetworkPolicies(generateMockNetworkPolicies());
      setServiceAccounts(generateMockServiceAccounts());
      setNamespaceQuotas(generateMockNamespaceQuotas());
    }
  };

  // Load data on mount
  /* eslint-disable react-hooks/set-state-in-effect -- Data fetch on mount is intentional */
  useEffect(() => {
    loadInitialData();
  }, []);
  /* eslint-enable react-hooks/set-state-in-effect */

  const handleScan = async () => {
    setIsScanning(true);
    setScanProgress(0);

    const interval = setInterval(() => {
      setScanProgress(prev => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsScanning(false);
          return 100;
        }
        return prev + Math.random() * 15;
      });
    }, 500);

    try {
      const response = await fetch('/api/kubernetes/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clusterId: selectedCluster, scanType: 'full' }),
      });

      if (response.ok) {
        const result = await response.json();
        if (result.findings) {
          setFindings(result.findings);
        }
      }
    } catch (error) {
      console.error('Scan error:', error);
    }
  };

  // Computed values
  const filteredFindings = useMemo(() => {
    let result = findings;
    if (searchQuery) {
      result = result.filter(f =>
        f.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.description.toLowerCase().includes(searchQuery.toLowerCase())
      );
    }
    if (selectedSeverity !== 'all') {
      result = result.filter(f => f.severity === selectedSeverity);
    }
    return result;
  }, [findings, searchQuery, selectedSeverity]);

  const findingStats = useMemo(() => ({
    total: findings.length,
    critical: findings.filter(f => f.severity === 'critical').length,
    high: findings.filter(f => f.severity === 'high').length,
    medium: findings.filter(f => f.severity === 'medium').length,
    open: findings.filter(f => f.status === 'open').length,
  }), [findings]);

  const currentCluster = useMemo(() => clusters.find(c => c.id === selectedCluster), [clusters, selectedCluster]);

  const imageStats = useMemo(() => ({
    total: images.length,
    vulnerable: images.filter(i => i.vulnerabilitySummary.total > 0).length,
    criticalVulns: images.reduce((sum, i) => sum + i.vulnerabilitySummary.critical, 0),
    infected: images.filter(i => i.malwareScanResult.status === 'infected').length,
    withSecrets: images.filter(i => i.secretsDetected.length > 0).length,
  }), [images]);

  const podSecurityStats = useMemo(() => ({
    total: pods.length,
    restricted: pods.filter(p => p.podSecurityStandard === 'restricted').length,
    baseline: pods.filter(p => p.podSecurityStandard === 'baseline').length,
    privileged: pods.filter(p => p.podSecurityStandard === 'privileged').length,
  }), [pods]);

  // ============================================================================
  // RENDER
  // ============================================================================

  return (
    <TooltipProvider>
      <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 text-white p-4 md:p-6">
        {/* Header */}
        <header className="mb-6">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
            <div className="flex items-center gap-4">
              <div className="p-3 bg-blue-600 rounded-xl">
                <Ship className="h-8 w-8 text-white" />
              </div>
              <div>
                <h1 className="text-2xl md:text-3xl font-bold bg-gradient-to-r from-blue-400 to-cyan-400 bg-clip-text text-transparent">
                  Kubernetes Security Scanner
                </h1>
                <p className="text-slate-400 text-sm mt-1">Container & Cluster Security Assessment Platform</p>
              </div>
            </div>

            <div className="flex items-center gap-3">
              {/* Cluster Selector */}
              <Select value={selectedCluster} onValueChange={setSelectedCluster}>
                <SelectTrigger className="w-64 bg-slate-800 border-slate-700 text-white">
                  <Server className="h-4 w-4 mr-2 text-slate-400" />
                  <SelectValue placeholder="Select cluster" />
                </SelectTrigger>
                <SelectContent className="bg-slate-800 border-slate-700">
                  {clusters.map(cluster => (
                    <SelectItem key={cluster.id} value={cluster.id} className="text-white focus:bg-slate-700">
                      <div className="flex items-center gap-2">
                        <ProviderIcon provider={cluster.provider} />
                        <span>{cluster.name}</span>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              {/* Scan Button */}
              <Button onClick={handleScan} disabled={isScanning} className="bg-blue-600 hover:bg-blue-700 text-white gap-2">
                {isScanning ? (
                  <><Loader2 className="h-4 w-4 animate-spin" /> Scanning... {Math.min(Math.round(scanProgress), 100)}%</>
                ) : (
                  <><ScanLine className="h-4 w-4" /> Run Scan</>
                )}
              </Button>

              <Button variant="outline" className="border-slate-700 text-slate-300 hover:bg-slate-800">
                <Settings className="h-4 w-4" />
              </Button>
            </div>
          </div>

          {/* Progress Bar */}
          {isScanning && (
            <div className="mt-4">
              <Progress value={Math.min(scanProgress, 100)} className="h-2 bg-slate-700" />
              <p className="text-xs text-slate-400 mt-1">Scanning cluster resources, configurations, images, and runtime security...</p>
            </div>
          )}
        </header>

        {/* Main Content */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="bg-slate-800 border border-slate-700 p-1 h-auto flex-wrap">
            <TabsTrigger value="overview" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><LayoutGrid className="h-4 w-4 mr-1 hidden sm:inline" /> Overview</TabsTrigger>
            <TabsTrigger value="clusters" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><Server className="h-4 w-4 mr-1 hidden sm:inline" /> Clusters</TabsTrigger>
            <TabsTrigger value="workloads" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><Boxes className="h-4 w-4 mr-1 hidden sm:inline" /> Workloads</TabsTrigger>
            <TabsTrigger value="images" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><Package className="h-4 w-4 mr-1 hidden sm:inline" /> Images</TabsTrigger>
            <TabsTrigger value="rbac" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><Shield className="h-4 w-4 mr-1 hidden sm:inline" /> RBAC</TabsTrigger>
            <TabsTrigger value="network" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm"><Network className="h-4 w-4 mr-1 hidden sm:inline" /> Network</TabsTrigger>
            <TabsTrigger value="findings" className="data-[state=active]:bg-blue-600 text-xs sm:text-sm relative">
              <AlertTriangle className="h-4 w-4 mr-1 hidden sm:inline" /> Findings
              {findingStats.open > 0 && <span className="absolute -top-1 -right-1 h-4 w-4 bg-red-500 rounded-full text-[10px] flex items-center justify-center">{findingStats.open}</span>}
            </TabsTrigger>
          </TabsList>

          {/* ==================== OVERVIEW TAB ==================== */}
          <TabsContent value="overview" className="space-y-6">
            {/* Summary Cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-slate-400 flex items-center gap-2"><Server className="h-4 w-4" /> Cluster Health</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center justify-between">
                    <StatusIndicator status={currentCluster?.status || 'unknown'} />
                    <RiskScoreGauge score={currentCluster?.riskScore || 0} size="lg" />
                  </div>
                  <p className="text-xs text-slate-500 mt-2">Last scan: {currentCluster?.lastScanAt ? formatTimeAgo(currentCluster.lastScanAt) : 'Never'}</p>
                </CardContent>
              </Card>

              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-slate-400 flex items-center gap-2"><Box className="h-4 w-4" /> Workloads</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div><p className="text-2xl font-bold text-white">{currentCluster?.podCount || 0}</p><p className="text-xs text-slate-500">Pods</p></div>
                    <div><p className="text-2xl font-bold text-white">{deployments.length}</p><p className="text-xs text-slate-500">Deployments</p></div>
                    <div><p className="text-2xl font-bold text-white">{currentCluster?.namespaceCount || 0}</p><p className="text-xs text-slate-500">Namespaces</p></div>
                  </div>
                </CardContent>
              </Card>

              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-slate-400 flex items-center gap-2"><Bug className="h-4 w-4" /> Vulnerabilities</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between"><span className="text-xs text-red-400">Critical</span><span className="font-bold text-red-400">{imageStats.criticalVulns}</span></div>
                    <div className="flex items-center justify-between"><span className="text-xs text-orange-400">High</span><span className="font-bold text-orange-400">{images.reduce((sum, i) => sum + i.vulnerabilitySummary.high, 0)}</span></div>
                    <div className="flex items-center justify-between"><span className="text-xs text-slate-400">Total Findings</span><span className="font-bold text-white">{findingStats.total}</span></div>
                  </div>
                </CardContent>
              </Card>

              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-slate-400 flex items-center gap-2"><ShieldAlert className="h-4 w-4" /> Security Posture</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between"><span className="text-xs text-green-400">Restricted Pods</span><span className="font-bold text-green-400">{podSecurityStats.restricted}/{podSecurityStats.total}</span></div>
                    <div className="flex items-center justify-between"><span className="text-xs text-red-400">Privileged Pods</span><span className="font-bold text-red-400">{podSecurityStats.privileged}</span></div>
                    <div className="flex items-center justify-between"><span className="text-xs text-purple-400">Infected Images</span><span className="font-bold text-purple-400">{imageStats.infected}</span></div>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Two Column Layout */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Critical Findings */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><AlertTriangle className="h-5 w-5 text-yellow-500" /> Critical Findings</CardTitle>
                  <CardDescription>Most severe security issues requiring immediate attention</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="max-h-80">
                    <div className="space-y-3">
                      {findings.filter(f => f.severity === 'critical' || f.severity === 'high').slice(0, 5).map(finding => (
                        <div key={finding.id} onClick={() => { setSelectedFinding(finding); setShowDetailsDialog(true); }} className="p-3 rounded-lg bg-slate-700/50 hover:bg-slate-700 cursor-pointer transition-colors">
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 mb-1">
                                <SeverityBadge severity={finding.severity} />
                                <span className="text-xs text-slate-400">{finding.category}</span>
                              </div>
                              <p className="text-sm font-medium truncate">{finding.title}</p>
                              <p className="text-xs text-slate-400 mt-1 line-clamp-2">{finding.description}</p>
                            </div>
                          </div>
                          <div className="mt-2 flex items-center gap-2 text-xs text-slate-500">
                            <Box className="h-3 w-3" /><span>{finding.affectedResource.kind}: {finding.affectedResource.name}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* PSS Compliance */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><ShieldCheck className="h-5 w-5 text-green-500" /> Pod Security Standards</CardTitle>
                  <CardDescription>Kubernetes Pod Security Standard compliance overview</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="flex items-center gap-4">
                      <div className="flex-1 space-y-2">
                        <div className="flex items-center justify-between text-sm">
                          <span className="text-green-400 flex items-center gap-1"><Lock className="h-3 w-3" /> Restricted</span>
                          <span>{podSecurityStats.restricted} pods</span>
                        </div>
                        <Progress value={(podSecurityStats.restricted / Math.max(podSecurityStats.total, 1)) * 100} className="h-2 bg-slate-700 [&>div]:bg-green-500" />

                        <div className="flex items-center justify-between text-sm">
                          <span className="text-blue-400 flex items-center gap-1"><Lock className="h-3 w-3" /> Baseline</span>
                          <span>{podSecurityStats.baseline} pods</span>
                        </div>
                        <Progress value={(podSecurityStats.baseline / Math.max(podSecurityStats.total, 1)) * 100} className="h-2 bg-slate-700 [&>div]:bg-blue-500" />

                        <div className="flex items-center justify-between text-sm">
                          <span className="text-red-400 flex items-center gap-1"><Unlock className="h-3 w-3" /> Privileged</span>
                          <span>{podSecurityStats.privileged} pods</span>
                        </div>
                        <Progress value={(podSecurityStats.privileged / Math.max(podSecurityStats.total, 1)) * 100} className="h-2 bg-slate-700 [&>div]:bg-red-500" />
                      </div>
                    </div>

                    <Separator className="bg-slate-700" />
                    <div className="grid grid-cols-3 gap-2 text-center text-xs">
                      <div className="p-2 rounded bg-green-500/10 border border-green-500/30">
                        <p className="font-bold text-green-400">{Math.round((podSecurityStats.restricted / Math.max(podSecurityStats.total, 1)) * 100)}%</p>
                        <p className="text-slate-400">Restricted</p>
                      </div>
                      <div className="p-2 rounded bg-blue-500/10 border border-blue-500/30">
                        <p className="font-bold text-blue-400">{Math.round((podSecurityStats.baseline / Math.max(podSecurityStats.total, 1)) * 100)}%</p>
                        <p className="text-slate-400">Baseline</p>
                      </div>
                      <div className="p-2 rounded bg-red-500/10 border border-red-500/30">
                        <p className="font-bold text-red-400">{Math.round((podSecurityStats.privileged / Math.max(podSecurityStats.total, 1)) * 100)}%</p>
                        <p className="text-slate-400">Privileged</p>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Nodes Overview */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><Server className="h-5 w-5 text-blue-400" /> Cluster Nodes</CardTitle>
                <CardDescription>{nodes.length} nodes in cluster</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-slate-700 hover:bg-transparent">
                        <TableHead className="text-slate-400">Name</TableHead>
                        <TableHead className="text-slate-400">Status</TableHead>
                        <TableHead className="text-slate-400">Roles</TableHead>
                        <TableHead className="text-slate-400">Runtime</TableHead>
                        <TableHead className="text-slate-400">CPU/Memory</TableHead>
                        <TableHead className="text-slate-400">Pods</TableHead>
                        <TableHead className="text-slate-400">Conditions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {nodes.map(node => (
                        <TableRow key={node.name} className="border-slate-700/50">
                          <TableCell className="font-mono text-sm">{node.name}</TableCell>
                          <TableCell><StatusIndicator status={node.status} /></TableCell>
                          <TableCell>
                            <div className="flex gap-1">
                              {node.roles.map(role => (<Badge key={role} variant="outline" className="text-xs border-slate-600">{role}</Badge>))}
                            </div>
                          </TableCell>
                          <TableCell className="text-sm text-slate-300">{node.containerRuntime.split('://')[0]}</TableCell>
                          <TableCell className="text-sm"><span className="text-slate-300">{node.cpuCapacity} cores</span><span className="text-slate-500 mx-1">/</span><span className="text-slate-300">{node.memoryCapacity}</span></TableCell>
                          <TableCell><span className={node.podsRunning > node.podsCapacity * 0.8 ? 'text-yellow-400' : 'text-slate-300'}>{node.podsRunning}/{node.podsCapacity}</span></TableCell>
                          <TableCell>
                            <div className="flex gap-1">
                              {node.conditions.filter(c => !c.status).map(c => (
                                <Tooltip key={c.type}>
                                  <TooltipTrigger><AlertCircle className="h-4 w-4 text-yellow-500" /></TooltipTrigger>
                                  <TooltipContent><p>{c.type}: {c.reason}</p></TooltipContent>
                                </Tooltip>
                              ))}
                              {node.conditions.every(c => c.status) && <CheckCircle2 className="h-4 w-4 text-green-500" />}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== CLUSTERS TAB ==================== */}
          <TabsContent value="clusters" className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
              {clusters.map(cluster => (
                <Card key={cluster.id} className={`bg-slate-800/50 border-slate-700 backdrop-blur cursor-pointer transition-all hover:border-blue-500/50 ${selectedCluster === cluster.id ? 'ring-2 ring-blue-500' : ''}`} onClick={() => setSelectedCluster(cluster.id)}>
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2">
                        <ProviderIcon provider={cluster.provider} />
                        <CardTitle className="text-base">{cluster.name}</CardTitle>
                      </div>
                      <RiskScoreGauge score={cluster.riskScore} size="sm" />
                    </div>
                    <CardDescription className="flex items-center gap-2">
                      <StatusIndicator status={cluster.status} /><span>v{cluster.version}</span>
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div className="flex items-center gap-2 text-slate-400"><Server className="h-4 w-4" /><span>{cluster.nodeCount} nodes</span></div>
                      <div className="flex items-center gap-2 text-slate-400"><Box className="h-4 w-4" /><span>{cluster.podCount} pods</span></div>
                      <div className="flex items-center gap-2 text-slate-400"><FolderTree className="h-4 w-4" /><span>{cluster.namespaceCount} namespaces</span></div>
                      <div className="flex items-center gap-2 text-slate-400"><Clock className="h-4 w-4" /><span>{cluster.lastScanAt ? formatTimeAgo(cluster.lastScanAt) : 'Never'}</span></div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>

            {currentCluster && (
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Activity className="h-5 w-5 text-cyan-400" /> Cluster Details: {currentCluster.name}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                    <div>
                      <h4 className="text-sm font-medium text-slate-400 mb-3">Configuration</h4>
                      <dl className="space-y-2 text-sm">
                        <div className="flex justify-between"><dt className="text-slate-500">Provider</dt><dd className="capitalize flex items-center gap-1"><ProviderIcon provider={currentCluster.provider} />{currentCluster.provider}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Version</dt><dd className="font-mono text-xs">{currentCluster.version}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Endpoint</dt><dd className="font-mono text-xs max-w-[200px] truncate">{currentCluster.endpoint}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Created</dt><dd>{new Date(currentCluster.createdAt).toLocaleDateString()}</dd></div>
                      </dl>
                    </div>
                    <div>
                      <h4 className="text-sm font-medium text-slate-400 mb-3">Resources</h4>
                      <dl className="space-y-2 text-sm">
                        <div className="flex justify-between"><dt className="text-slate-500">Nodes</dt><dd>{currentCluster.nodeCount}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Pods</dt><dd>{currentCluster.podCount}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Namespaces</dt><dd>{currentCluster.namespaceCount}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Avg Pods/Node</dt><dd>{Math.round(currentCluster.podCount / currentCluster.nodeCount)}</dd></div>
                      </dl>
                    </div>
                    <div>
                      <h4 className="text-sm font-medium text-slate-400 mb-3">Security Metrics</h4>
                      <dl className="space-y-2 text-sm">
                        <div className="flex justify-between"><dt className="text-slate-500">Risk Score</dt><dd className="flex items-center gap-2"><RiskScoreGauge score={currentCluster.riskScore} size="sm" /><span className={currentCluster.riskScore >= 70 ? 'text-red-400' : currentCluster.riskScore >= 40 ? 'text-yellow-400' : 'text-green-400'}>{currentCluster.riskScore >= 70 ? 'High Risk' : currentCluster.riskScore >= 40 ? 'Medium' : 'Low'}</span></dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Last Scan</dt><dd>{currentCluster.lastScanAt ? formatTimeAgo(currentCluster.lastScanAt) : 'Never'}</dd></div>
                        <div className="flex justify-between"><dt className="text-slate-500">Open Findings</dt><dd className="text-red-400">{findingStats.open}</dd></div>
                      </dl>
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Namespace Quotas */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><HardDrive className="h-5 w-5 text-purple-400" /> Namespace Resource Quotas</CardTitle>
                <CardDescription>Resource utilization per namespace</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {namespaceQuotas.map(quota => (
                    <div key={quota.name} className="p-4 rounded-lg bg-slate-700/50">
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2"><FolderTree className="h-4 w-4 text-slate-400" /><span className="font-medium">{quota.name}</span></div>
                        <Badge variant="outline" className={quota.utilization > 100 ? 'border-red-500 text-red-400' : quota.utilization > 80 ? 'border-yellow-500 text-yellow-400' : 'border-green-500 text-green-400'}>{quota.utilization}% utilized</Badge>
                      </div>
                      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 text-sm">
                        {Object.entries(quota.hard).map(([resource, limit]) => {
                          const used = quota.used[resource] || '0';
                          const utilPercent = parseFloat(used) / parseFloat(limit) * 100;
                          return (
                            <div key={resource}>
                              <p className="text-xs text-slate-500 capitalize">{resource.replace(/([A-Z])/g, ' $1')}</p>
                              <p className="font-mono text-xs"><span className={utilPercent > 90 ? 'text-red-400' : 'text-slate-300'}>{used}</span><span className="text-slate-500">/{limit}</span></p>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== WORKLOADS TAB ==================== */}
          <TabsContent value="workloads" className="space-y-6">
            <Tabs defaultValue="pods">
              <TabsList className="bg-slate-800 border border-slate-700">
                <TabsTrigger value="pods" className="data-[state=active]:bg-slate-700"><Box className="h-4 w-4 mr-1" /> Pods ({pods.length})</TabsTrigger>
                <TabsTrigger value="deployments" className="data-[state=active]:bg-slate-700"><Layers className="h-4 w-4 mr-1" /> Deployments ({deployments.length})</TabsTrigger>
                <TabsTrigger value="serviceaccounts" className="data-[state=active]:bg-slate-700"><KeyRound className="h-4 w-4 mr-1" /> Service Accounts ({serviceAccounts.length})</TabsTrigger>
              </TabsList>

              <TabsContent value="pods" className="mt-4">
                <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="flex items-center gap-2"><Box className="h-5 w-5 text-blue-400" /> Running Pods</CardTitle>
                      <Input placeholder="Search pods..." value={searchQuery} onChange={e => setSearchQuery(e.target.value)} className="w-64 bg-slate-700 border-slate-600 text-white placeholder:text-slate-500" />
                    </div>
                  </CardHeader>
                  <CardContent>
                    <ScrollArea className="max-h-[600px]">
                      <Table>
                        <TableHeader>
                          <TableRow className="border-slate-700 hover:bg-transparent">
                            <TableHead className="text-slate-400">Name</TableHead>
                            <TableHead className="text-slate-400">Namespace</TableHead>
                            <TableHead className="text-slate-400">Status</TableHead>
                            <TableHead className="text-slate-400">Ready</TableHead>
                            <TableHead className="text-slate-400">PSS</TableHead>
                            <TableHead className="text-slate-400">Vulns</TableHead>
                            <TableHead className="text-slate-400">Risk</TableHead>
                            <TableHead className="text-slate-400">Node</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {pods.filter(p => p.name.toLowerCase().includes(searchQuery.toLowerCase())).map(pod => (
                            <TableRow key={pod.name} className="border-slate-700/50">
                              <TableCell className="font-mono text-sm font-medium">{pod.name}</TableCell>
                              <TableCell><Badge variant="outline" className="border-slate-600 text-xs">{pod.namespace}</Badge></TableCell>
                              <TableCell><StatusIndicator status={pod.status} /></TableCell>
                              <TableCell className="text-sm">{pod.ready}</TableCell>
                              <TableCell><PodSecurityStandardBadge standard={pod.podSecurityStandard} /></TableCell>
                              <TableCell>
                                <span className={pod.vulnerabilities > 10 ? 'text-red-400' : pod.vulnerabilities > 0 ? 'text-yellow-400' : 'text-green-400'}>
                                  {pod.vulnerabilities}
                                </span>
                              </TableCell>
                              <TableCell><SeverityBadge severity={pod.riskLevel} /></TableCell>
                              <TableCell className="font-mono text-xs text-slate-400">{pod.nodeName.split('.')[0]}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </ScrollArea>
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="deployments" className="mt-4">
                <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2"><Layers className="h-5 w-5 text-purple-400" /> Deployments</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ScrollArea className="max-h-[500px]">
                      <Table>
                        <TableHeader>
                          <TableRow className="border-slate-700 hover:bg-transparent">
                            <TableHead className="text-slate-400">Name</TableHead>
                            <TableHead className="text-slate-400">Namespace</TableHead>
                            <TableHead className="text-slate-400">Replicas</TableHead>
                            <TableHead className="text-slate-400">Ready</TableHead>
                            <TableHead className="text-slate-400">Strategy</TableHead>
                            <TableHead className="text-slate-400">Containers</TableHead>
                            <TableHead className="text-slate-400">Age</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {deployments.map(dep => (
                            <TableRow key={`${dep.name}-${dep.namespace}`} className="border-slate-700/50">
                              <TableCell className="font-mono text-sm font-medium">{dep.name}</TableCell>
                              <TableCell><Badge variant="outline" className="border-slate-600 text-xs">{dep.namespace}</Badge></TableCell>
                              <TableCell className="text-sm">{dep.replicas}</TableCell>
                              <TableCell><span className={dep.readyReplicas === dep.replicas ? 'text-green-400' : 'text-yellow-400'}>{dep.readyReplicas}/{dep.replicas}</span></TableCell>
                              <TableCell><Badge variant="secondary" className="text-xs">{dep.strategy}</Badge></TableCell>
                              <TableCell className="text-sm">{dep.podTemplate.containers.length}</TableCell>
                              <TableCell className="text-sm text-slate-400">{formatTimeAgo(dep.createdAt)}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </ScrollArea>
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="serviceaccounts" className="mt-4">
                <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2"><KeyRound className="h-5 w-5 text-yellow-400" /> Service Accounts</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ScrollArea className="max-h-[400px]">
                      <Table>
                        <TableHeader>
                          <TableRow className="border-slate-700 hover:bg-transparent">
                            <TableHead className="text-slate-400">Name</TableHead>
                            <TableHead className="text-slate-400">Namespace</TableHead>
                            <TableHead className="text-slate-400">Secrets</TableHead>
                            <TableHead className="text-slate-400">Automount Token</TableHead>
                            <TableHead className="text-slate-400">Age</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {serviceAccounts.map(sa => (
                            <TableRow key={`${sa.name}-${sa.namespace}`} className="border-slate-700/50">
                              <TableCell className="font-mono text-sm font-medium">{sa.name}</TableCell>
                              <TableCell><Badge variant="outline" className="border-slate-600 text-xs">{sa.namespace}</Badge></TableCell>
                              <TableCell className="text-sm">{sa.secrets}</TableCell>
                              <TableCell>
                                {sa.automountServiceAccountToken ? (
                                  <Badge className="bg-yellow-600 text-white text-xs">Enabled</Badge>
                                ) : (
                                  <Badge className="bg-green-600 text-white text-xs">Disabled</Badge>
                                )}
                              </TableCell>
                              <TableCell className="text-sm text-slate-400">{formatTimeAgo(sa.createdAt)}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </ScrollArea>
                  </CardContent>
                </Card>
              </TabsContent>
            </Tabs>
          </TabsContent>

          {/* ==================== IMAGES TAB ==================== */}
          <TabsContent value="images" className="space-y-6">
            {/* Image Stats */}
            <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <Package className="h-8 w-8 mx-auto text-blue-400 mb-2" />
                  <p className="text-2xl font-bold">{imageStats.total}</p>
                  <p className="text-xs text-slate-400">Total Images</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <Bug className="h-8 w-8 mx-auto text-orange-400 mb-2" />
                  <p className="text-2xl font-bold">{imageStats.vulnerable}</p>
                  <p className="text-xs text-slate-400">Vulnerable</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <AlertTriangle className="h-8 w-8 mx-auto text-red-400 mb-2" />
                  <p className="text-2xl font-bold">{imageStats.criticalVulns}</p>
                  <p className="text-xs text-slate-400">Critical Vulns</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <ShieldAlert className="h-8 w-8 mx-auto text-purple-400 mb-2" />
                  <p className="text-2xl font-bold">{imageStats.infected}</p>
                  <p className="text-xs text-slate-400">Infected</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <Key className="h-8 w-8 mx-auto text-yellow-400 mb-2" />
                  <p className="text-2xl font-bold">{imageStats.withSecrets}</p>
                  <p className="text-xs text-slate-400">With Secrets</p>
                </CardContent>
              </Card>
            </div>

            {/* Images Table */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><Package className="h-5 w-5 text-cyan-400" /> Container Images</CardTitle>
                <CardDescription>Vulnerability scan results for container images</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[600px]">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-slate-700 hover:bg-transparent">
                        <TableHead className="text-slate-400">Image</TableHead>
                        <TableHead className="text-slate-400">Size</TableHead>
                        <TableHead className="text-slate-400">Base</TableHead>
                        <TableHead className="text-slate-400">Vulnerabilities</TableHead>
                        <TableHead className="text-slate-400">Score</TableHead>
                        <TableHead className="text-slate-400">Malware</TableHead>
                        <TableHead className="text-slate-400">Secrets</TableHead>
                        <TableHead className="text-slate-400">Last Scanned</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {images.map(image => (
                        <TableRow key={image.id} className="border-slate-700/50">
                          <TableCell>
                            <div className="flex flex-col">
                              <span className="font-mono text-sm font-medium">{image.repository}:{image.tag}</span>
                              <span className="text-xs text-slate-500 truncate max-w-[200px]">{image.digest}</span>
                            </div>
                          </TableCell>
                          <TableCell className="text-sm">{image.size}</TableCell>
                          <TableCell className="text-sm text-slate-300">{image.baseImage}</TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex gap-1">
                                {image.vulnerabilitySummary.critical > 0 && <Badge className="bg-red-600 text-white text-xs">{image.vulnerabilitySummary.critical}C</Badge>}
                                {image.vulnerabilitySummary.high > 0 && <Badge className="bg-orange-600 text-white text-xs">{image.vulnerabilitySummary.high}H</Badge>}
                                {image.vulnerabilitySummary.medium > 0 && <Badge className="bg-yellow-600 text-white text-xs">{image.vulnerabilitySummary.medium}M</Badge>}
                                {image.vulnerabilitySummary.total === 0 && <Badge className="bg-green-600 text-white text-xs">Clean</Badge>}
                              </div>
                              <span className="text-xs text-slate-500">{image.vulnerabilitySummary.total} total</span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <span className={`font-bold ${image.vulnerabilitySummary.score >= 7 ? 'text-red-400' : image.vulnerabilitySummary.score >= 4 ? 'text-yellow-400' : 'text-green-400'}`}>
                              {image.vulnerabilitySummary.score}
                            </span>
                          </TableCell>
                          <TableCell><StatusIndicator status={image.malwareScanResult.status} /></TableCell>
                          <TableCell>
                            {image.secretsDetected.length > 0 ? (
                              <Badge variant="outline" className="border-yellow-500 text-yellow-400 text-xs">{image.secretsDetected.length} found</Badge>
                            ) : (
                              <span className="text-xs text-slate-500">None</span>
                            )}
                          </TableCell>
                          <TableCell className="text-sm text-slate-400">{formatTimeAgo(image.lastScannedAt)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== RBAC TAB ==================== */}
          <TabsContent value="rbac" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Roles */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Shield className="h-5 w-5 text-orange-400" /> Roles & ClusterRoles</CardTitle>
                  <CardDescription>RBAC role definitions and permission levels</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-3">
                      {rbacRoles.map(role => (
                        <div key={`${role.kind}-${role.name}-${role.namespace || ''}`} className="p-3 rounded-lg bg-slate-700/50">
                          <div className="flex items-center justify-between mb-2">
                            <div className="flex items-center gap-2">
                              <Badge variant={role.kind === 'ClusterRole' ? 'default' : 'secondary'} className="text-xs">{role.kind}</Badge>
                              <span className="font-medium text-sm">{role.name}</span>
                              {role.isSystemRole && <Badge variant="outline" className="border-slate-500 text-xs">System</Badge>}
                            </div>
                            <SeverityBadge severity={role.riskLevel} />
                          </div>
                          {role.namespace && <p className="text-xs text-slate-400 mb-2">Namespace: {role.namespace}</p>}
                          <div className="space-y-1">
                            {role.rules.slice(0, 2).map((rule, idx) => (
                              <div key={idx} className="text-xs text-slate-400 bg-slate-800/50 p-2 rounded font-mono">
                                <span className="text-blue-400">{rule.apiGroups.join(', ') || 'core'}</span>::<span className="text-green-400">{rule.resources.join(', ')}</span> → <span className="text-yellow-400">{rule.verbs.join(', ')}</span>
                              </div>
                            ))}
                            {role.rules.length > 2 && <p className="text-xs text-slate-500">+{role.rules.length - 2} more rules...</p>}
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Bindings */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Users className="h-5 w-5 text-green-400" /> Role Bindings</CardTitle>
                  <CardDescription>Role assignments to users, groups, and service accounts</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-3">
                      {rbacBindings.map(binding => (
                        <div key={`${binding.kind}-${binding.name}`} className={`p-3 rounded-lg ${binding.isOverlyPermissive ? 'bg-red-900/20 border border-red-500/30' : 'bg-slate-700/50'}`}>
                          <div className="flex items-center justify-between mb-2">
                            <div className="flex items-center gap-2">
                              <Badge variant={binding.kind === 'ClusterRoleBinding' ? 'default' : 'secondary'} className="text-xs">{binding.kind}</Badge>
                              <span className="font-medium text-sm">{binding.name}</span>
                            </div>
                            {binding.isOverlyPermissive && <Badge className="bg-red-600 text-white text-xs">Overly Permissive</Badge>}
                          </div>
                          {binding.namespace && <p className="text-xs text-slate-400 mb-2">Namespace: {binding.namespace}</p>}
                          
                          <div className="text-xs space-y-1 mb-2">
                            <p className="text-slate-400">Role: <span className="text-cyan-400">{binding.roleRef.name}</span></p>
                          </div>

                          <div className="space-y-1">
                            <p className="text-xs text-slate-500">Subjects:</p>
                            {binding.subjects.map((subject, idx) => (
                              <div key={idx} className="flex items-center gap-2 text-xs bg-slate-800/50 p-1.5 rounded">
                                <Badge variant="outline" className="text-[10px] border-slate-600">{subject.kind}</Badge>
                                <span>{subject.name}</span>
                                {subject.namespace && <span className="text-slate-500">({subject.namespace})</span>}
                              </div>
                            ))}
                          </div>

                          {binding.riskReason && (
                            <p className="text-xs text-red-400 mt-2 flex items-center gap-1">
                              <AlertTriangle className="h-3 w-3" />{binding.riskReason}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ==================== NETWORK TAB ==================== */}
          <TabsContent value="network" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Network Policies */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Network className="h-5 w-5 text-green-400" /> Network Policies</CardTitle>
                  <CardDescription>Traffic rules for namespace isolation</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {networkPolicies.map(policy => (
                      <div key={`${policy.namespace}-${policy.name}`} className={`p-4 rounded-lg ${policy.isDefaultDeny ? 'bg-green-900/20 border border-green-500/30' : 'bg-slate-700/50'}`}>
                        <div className="flex items-center justify-between mb-2">
                          <div className="flex items-center gap-2">
                            <span className="font-medium">{policy.name}</span>
                            {policy.isDefaultDeny && <Badge className="bg-green-600 text-white text-xs">Default Deny</Badge>}
                          </div>
                          <Badge variant="outline" className="border-slate-600 text-xs">{policy.namespace}</Badge>
                        </div>
                        <div className="grid grid-cols-2 gap-4 text-sm mt-3">
                          <div className="flex items-center gap-2">
                            <ArrowDownRight className="h-4 w-4 text-blue-400" />
                            <span>Ingress Rules: <strong>{policy.ingressRules}</strong></span>
                          </div>
                          <div className="flex items-center gap-2">
                            <ArrowUpRight className="h-4 w-4 text-orange-400" />
                            <span>Egress Rules: <strong>{policy.egressRules}</strong></span>
                          </div>
                        </div>
                        {Object.keys(policy.podSelector).length > 0 && (
                          <p className="text-xs text-slate-400 mt-2">
                            Selector: <code className="bg-slate-800 px-1 rounded">{JSON.stringify(policy.podSelector)}</code>
                          </p>
                        )}
                      </div>
                    ))}
                  </div>

                  <Separator className="bg-slate-700 my-4" />

                  <div className="p-3 rounded-lg bg-yellow-900/20 border border-yellow-500/30">
                    <div className="flex items-center gap-2 mb-1">
                      <AlertTriangle className="h-4 w-4 text-yellow-500" />
                      <span className="font-medium text-yellow-400">Namespaces Without Default Deny</span>
                    </div>
                    <p className="text-xs text-yellow-300/80">
                      The following namespaces lack default deny network policies: <strong>default, legacy, development</strong>. 
                      Consider implementing default deny policies to improve security posture.
                    </p>
                  </div>
                </CardContent>
              </Card>

              {/* Ingress/Egress Summary */}
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2"><Globe className="h-5 w-5 text-blue-400" /> Traffic Analysis</CardTitle>
                  <CardDescription>Ingress controller and external access points</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="p-4 rounded-lg bg-slate-700/50">
                      <h4 className="font-medium mb-3 flex items-center gap-2">
                        <Ship className="h-4 w-4 text-cyan-400" /> Ingress Controllers
                      </h4>
                      <div className="space-y-2">
                        <div className="flex items-center justify-between p-2 bg-slate-800/50 rounded">
                          <span className="text-sm">nginx-ingress-controller</span>
                          <div className="flex items-center gap-2">
                            <Badge className="bg-green-600 text-white text-xs">Healthy</Badge>
                            <span className="text-xs text-slate-400">ingress-nginx</span>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="p-4 rounded-lg bg-slate-700/50">
                      <h4 className="font-medium mb-3 flex items-center gap-2">
                        <ExternalLink className="h-4 w-4 text-purple-400" /> External Endpoints
                      </h4>
                      <div className="space-y-2 text-sm">
                        <div className="flex items-center justify-between p-2 bg-slate-800/50 rounded">
                          <span>api.production.corp.com</span>
                          <Badge variant="outline" className="border-green-500 text-green-400 text-xs">HTTPS</Badge>
                        </div>
                        <div className="flex items-center justify-between p-2 bg-slate-800/50 rounded">
                          <span>grafana.production.corp.com</span>
                          <Badge variant="outline" className="border-green-500 text-green-400 text-xs">HTTPS</Badge>
                        </div>
                      </div>
                    </div>

                    <div className="p-4 rounded-lg bg-red-900/20 border border-red-500/30">
                      <div className="flex items-center gap-2 mb-1">
                        <ShieldOff className="h-4 w-4 text-red-400" />
                        <span className="font-medium text-red-400">Unprotected Services</span>
                      </div>
                      <p className="text-xs text-red-300/80">
                        3 services are exposed as LoadBalancer without network policies. 
                        Review exposure of: <strong>legacy-app, debug-tool, test-endpoint</strong>.
                      </p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ==================== FINDINGS TAB ==================== */}
          <TabsContent value="findings" className="space-y-6">
            {/* Finding Stats */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <AlertTriangle className="h-8 w-8 mx-auto text-slate-400 mb-2" />
                  <p className="text-2xl font-bold">{findingStats.total}</p>
                  <p className="text-xs text-slate-400">Total Findings</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-red-900/30 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <XCircle className="h-8 w-8 mx-auto text-red-500 mb-2" />
                  <p className="text-2xl font-bold text-red-400">{findingStats.critical}</p>
                  <p className="text-xs text-slate-400">Critical</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-orange-900/30 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <AlertTriangle className="h-8 w-8 mx-auto text-orange-500 mb-2" />
                  <p className="text-2xl font-bold text-orange-400">{findingStats.high}</p>
                  <p className="text-xs text-slate-400">High</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-yellow-900/30 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <AlertCircle className="h-8 w-8 mx-auto text-yellow-500 mb-2" />
                  <p className="text-2xl font-bold text-yellow-400">{findingStats.medium}</p>
                  <p className="text-xs text-slate-400">Medium</p>
                </CardContent>
              </Card>
              <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
                <CardContent className="pt-6 text-center">
                  <Eye className="h-8 w-8 mx-auto text-blue-400 mb-2" />
                  <p className="text-2xl font-bold text-blue-400">{findingStats.open}</p>
                  <p className="text-xs text-slate-400">Open</p>
                </CardContent>
              </Card>
            </div>

            {/* Filters */}
            <Card className="bg-slate-800/50 border-slate-700 backdrop-blur">
              <CardHeader>
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <CardTitle className="flex items-center gap-2"><Search className="h-5 w-5 text-slate-400" /> Security Findings</CardTitle>
                  <div className="flex items-center gap-3">
                    <Input placeholder="Search findings..." value={searchQuery} onChange={e => setSearchQuery(e.target.value)} className="w-64 bg-slate-700 border-slate-600 text-white placeholder:text-slate-500" />
                    <Select value={selectedSeverity} onValueChange={setSelectedSeverity}>
                      <SelectTrigger className="w-36 bg-slate-700 border-slate-600 text-white">
                        <Filter className="h-4 w-4 mr-2" />
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="bg-slate-800 border-slate-700">
                        <SelectItem value="all">All Severities</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="info">Info</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[600px]">
                  <div className="space-y-3">
                    {filteredFindings.map(finding => {
                      const borderColors: Record<string, string> = {
                        critical: 'border-red-500',
                        high: 'border-orange-500',
                        medium: 'border-yellow-500',
                        low: 'border-blue-500',
                        info: 'border-slate-500',
                      };
                      const borderColor = borderColors[finding.severity] || 'border-slate-500';
                      
                      return (
                      <div 
                        key={finding.id} 
                        onClick={() => { setSelectedFinding(finding); setShowDetailsDialog(true); }} 
                        className={`p-4 rounded-lg bg-slate-700/50 hover:bg-slate-700 cursor-pointer transition-colors border-l-4 ${borderColor}`}
                      >
                        <div className="flex items-start justify-between gap-4">
                          <div className="flex-1">
                            <div className="flex items-center gap-2 mb-2">
                              <SeverityBadge severity={finding.severity} />
                              <Badge variant="outline" className="border-slate-600 text-xs capitalize">{finding.category.replace('_', ' ')}</Badge>
                              {finding.cveId && <Badge variant="outline" className="border-red-500 text-red-400 text-xs font-mono">{finding.cveId}</Badge>}
                              <Badge variant="outline" className={
                                finding.status === 'open' ? 'border-red-500 text-red-400' :
                                finding.status === 'acknowledged' ? 'border-yellow-500 text-yellow-400' :
                                finding.status === 'resolved' ? 'border-green-500 text-green-400' : 'border-slate-500'
                              }>{finding.status}</Badge>
                            </div>
                            <h3 className="font-medium mb-1">{finding.title}</h3>
                            <p className="text-sm text-slate-400 line-clamp-2">{finding.description}</p>
                            <div className="flex items-center gap-4 mt-3 text-xs text-slate-500">
                              <span className="flex items-center gap-1"><Box className="h-3 w-3" />{finding.affectedResource.kind}: {finding.affectedResource.name}</span>
                              {finding.cvssScore && <span className="flex items-center gap-1"><Target className="h-3 w-3" />CVSS: {finding.cvssScore}</span>}
                              <span className="flex items-center gap-1"><Clock className="h-3 w-3" />{formatTimeAgo(finding.discoveredAt)}</span>
                            </div>
                          </div>
                          <ChevronRight className="h-5 w-5 text-slate-500 flex-shrink-0" />
                        </div>
                      </div>
                      );
                    })}
                    {filteredFindings.length === 0 && (
                      <div className="text-center py-12 text-slate-500">
                        <ShieldCheck className="h-12 w-12 mx-auto mb-3 opacity-50" />
                        <p>No findings match your filters</p>
                      </div>
                    )}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* Finding Details Dialog */}
        <Dialog open={showDetailsDialog} onOpenChange={setShowDetailsDialog}>
          <DialogContent className="bg-slate-800 border-slate-700 text-white max-w-2xl max-h-[80vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                {selectedFinding && <SeverityBadge severity={selectedFinding.severity} />}
                {selectedFinding?.title}
              </DialogTitle>
              <DialogDescription className="text-slate-400">
                {selectedFinding?.category.replace('_', ' ')} • Discovered {selectedFinding ? formatTimeAgo(selectedFinding.discoveredAt) : ''}
              </DialogDescription>
            </DialogHeader>
            
            {selectedFinding && (
              <div className="space-y-4">
                <div className="p-3 rounded-lg bg-slate-700/50">
                  <h4 className="text-sm font-medium text-slate-300 mb-2">Description</h4>
                  <p className="text-sm text-slate-400">{selectedFinding.description}</p>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="p-3 rounded-lg bg-slate-700/50">
                    <h4 className="text-sm font-medium text-slate-300 mb-2">Affected Resource</h4>
                    <p className="text-sm"><Badge variant="outline" className="border-slate-600">{selectedFinding.affectedResource.kind}</Badge></p>
                    <p className="font-mono text-sm mt-1">{selectedFinding.affectedResource.name}</p>
                    {selectedFinding.affectedResource.namespace && <p className="text-xs text-slate-500 mt-1">Namespace: {selectedFinding.affectedResource.namespace}</p>}
                  </div>
                  <div className="p-3 rounded-lg bg-slate-700/50">
                    <h4 className="text-sm font-medium text-slate-300 mb-2">Risk Assessment</h4>
                    {selectedFinding.cvssScore && <p className="text-sm">CVSS Score: <span className="font-bold text-red-400">{selectedFinding.cvssScore}</span></p>}
                    {selectedFinding.cveId && <p className="text-sm font-mono mt-1">{selectedFinding.cveId}</p>}
                    <p className="text-sm mt-1">Status: <StatusIndicator status={selectedFinding.status} /></p>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-green-900/20 border border-green-500/30">
                  <h4 className="text-sm font-medium text-green-400 mb-2 flex items-center gap-1">
                    <CheckCircle2 className="h-4 w-4" /> Remediation
                  </h4>
                  <p className="text-sm text-green-300/90">{selectedFinding.remediation}</p>
                </div>

                {selectedFinding.references && selectedFinding.references.length > 0 && (
                  <div className="p-3 rounded-lg bg-slate-700/50">
                    <h4 className="text-sm font-medium text-slate-300 mb-2">References</h4>
                    <ul className="space-y-1">
                      {selectedFinding.references.map((ref, idx) => (
                        <li key={idx} className="text-sm text-blue-400 hover:underline cursor-pointer break-all">{ref}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            <DialogFooter>
              <Button variant="outline" className="border-slate-600" onClick={() => setShowDetailsDialog(false)}>Close</Button>
              <Button className="bg-blue-600 hover:bg-blue-700">
                <ExternalLink className="h-4 w-4 mr-2" /> View in Context
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </TooltipProvider>
  );
}
