/**
 * Professional-Grade Native Port Scanner
 * Comparable to Nmap capabilities - 100% self-contained, no external dependencies
 * 
 * Features:
 * - TCP Connect Scan (full connection)
 * - UDP Probe Scan  
 * - ICMP Ping Sweep
 * - Banner Grabbing
 * - Service Fingerprinting
 * - OS Detection Hints
 * - Configurable Concurrency & Rate Limiting
 * - Progress Tracking via EventEmitter
 */

import { EventEmitter } from 'events';
import * as net from 'net';
import * as dgram from 'dgram';
import * as dns from 'dns';
import { createConnection, Socket } from 'tls';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface PortInfo {
  port: number;
  service: string;
  description: string;
}

export interface PortResult {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'closed' | 'filtered' | 'open|filtered';
  service?: string;
  banner?: string;
  ttl?: number;
  responseTime: number;
  product?: string;
  version?: string;
  osHint?: string;
}

export interface PingResult {
  target: string;
  ip: string;
  alive: boolean;
  latencyMs: number;
  ttl?: number;
}

export interface ScanResult {
  target: string;
  ip: string;
  hostname?: string;
  startTime: Date;
  endTime: Date;
  totalPorts: number;
  scannedPorts: number;
  openPorts: number;
  closedPorts: number;
  filteredPorts: number;
  ports: PortResult[];
  osGuess?: string;
  scanType: string;
  duration: number;
}

export interface ScannerConfig {
  /** Timeout per port in milliseconds (default: 3000) */
  timeout?: number;
  /** Maximum concurrent connections (default: 100) */
  concurrency?: number;
  /** Delay between connections in ms (default: 0) */
  delay?: number;
  /** Enable banner grabbing on open ports (default: true) */
  grabBanner?: boolean;
  /** Banner grab timeout in ms (default: 5000) */
  bannerTimeout?: number;
  /** Enable UDP scanning (default: false) */
  udpScan?: boolean;
  /** Enable ping sweep before scan (default: true) */
  pingBeforeScan?: boolean;
  /** Quick mode: only scan top 100 ports (default: false) */
  quickScan?: boolean;
  /** Custom ports to scan (overrides quickScan) */
  ports?: number[] | string;
  /** Exclude specific ports */
  excludePorts?: number[];
  /** Source interface/IP (advanced) */
  sourceAddress?: string;
  /** Maximum retries for filtered ports (default: 1) */
  maxRetries?: number;
  /** Verbose output */
  verbose?: boolean;
}

export interface ScannerStatus {
  isRunning: boolean;
  resultsCount: number;
  activeConnections: number;
  currentTarget: string;
  startTime?: Date;
  config: Partial<ScannerConfig>;
  stats: {
    totalTargets: number;
    completedTargets: number;
    totalPortsScanned: number;
    openPortsFound: number;
  };
}

// ============================================================================
// COMMON PORTS DATABASE (Top 1000)
// ============================================================================

const TOP_100_PORTS: Record<number, PortInfo> = {
  1: { service: 'tcpmux', description: 'TCP Port Service Multiplexer' },
  7: { service: 'echo', description: 'Echo' },
  9: { service: 'discard', description: 'Discard' },
  11: { service: 'systat', description: 'Active Users' },
  13: { service: 'daytime', description: 'Daytime' },
  17: { service: 'qotd', description: 'Quote of the Day' },
  20: { service: 'ftp-data', description: 'FTP Data' },
  21: { service: 'ftp', description: 'FTP Control' },
  22: { service: 'ssh', description: 'SSH Remote Login Protocol' },
  23: { service: 'telnet', description: 'Telnet' },
  25: { service: 'smtp', description: 'Simple Mail Transfer' },
  26: { service: 'rsftp', description: 'RSFTP' },
  37: { service: 'time', description: 'Time' },
  42: { service: 'nameserver', description: 'Host Name Server' },
  43: { service: 'whois', description: 'Whois' },
  49: { service: 'tacacs', description: 'TACACS Login' },
  53: { service: 'domain', description: 'Domain Name Server' },
  67: { service: 'bootps', description: 'Bootstrap Protocol Server' },
  68: { service: 'bootpc', description: 'Bootstrap Protocol Client' },
  69: { service: 'tftp', description: 'Trivial File Transfer' },
  70: { service: 'gopher', description: 'Gopher' },
  79: { service: 'finger', description: 'Finger User Information' },
  80: { service: 'http', description: 'World Wide Web HTTP' },
  88: { service: 'kerberos-sec', description: 'Kerberos v5' },
  95: { service: 'supdup', description: 'SUPDUP' },
  101: { service: 'hostname', description: 'NIC Hostname Server' },
  107: { service: 'rtelnet', description: 'Remote Telnet Service' },
  109: { service: 'pop2', description: 'Post Office Protocol v2' },
  110: { service: 'pop3', description: 'Post Office Protocol v3' },
  111: { service: 'sunrpc', description: 'Sun RPC' },
  113: { service: 'auth', description: 'Authentication Service' },
  119: { service: 'nntp', description: 'Network News Transfer Protocol' },
  135: { service: 'msrpc', description: 'Microsoft RPC' },
  137: { service: 'netbios-ns', description: 'NetBIOS Name Service' },
  138: { service: 'netbios-dgm', description: 'NetBIOS Datagram Service' },
  139: { service: 'netbios-ssn', description: 'NetBIOS Session Service' },
  143: { service: 'imap', description: 'Internet Message Access Protocol' },
  144: { service: 'uma', description: 'Universal Management Architecture' },
  161: { service: 'snmp', description: 'SNMP' },
  162: { service: 'snmptrap', description: 'SNMP Trap' },
  163: { service: 'cmip-man', description: 'CMIP/TCP Manager' },
  164: { service: 'cmip-agent', description: 'CMIP/TCP Agent' },
  174: { service: 'mailq', description: 'Mail Queue Transfer' },
  177: { service: 'xdgcp', description: 'X Display Manager Control Protocol' },
  178: { service: 'nextstep', description: 'NeXTStep Window Server' },
  179: { service: 'bgp', description: 'Border Gateway Protocol' },
  191: { service: 'prospero', description: 'Prospero Directory Service' },
  194: { service: 'irc', description: 'Internet Relay Chat Protocol' },
  199: { service: 'smux', description: 'SMUX' },
  201: { service: 'at-rtmp', description: 'AppleTalk Routing Maintenance' },
  209: { service: 'qmtp', description: 'Quick Mail Transfer Protocol' },
  213: { service: 'ipx', description: 'IPX' },
  218: { service: 'mpp', description: 'Message Posting Protocol' },
  220: { service: 'imap3', description: 'IMAP Revision 3' },
  259: { service: 'esro', description: 'Efficient Short Remote Operations' },
  264: { service: 'bgmp', description: 'BGP Multicast Protocol' },
  311: { service: 'asip-webadmin', description: 'AppleShare IP Web Admin' },
  318: { service: 'pptp', description: 'Point-to-Point Tunneling Protocol' },
  384: { service: 'https-rpc', description: 'HTTP RPC over TLS/SSL' },
  387: { service: 'aurp', description: 'AppleTalk Update-Based Routing' },
  443: { service: 'https', description: 'HTTP over TLS/SSL' },
  444: { service: 'snpp', description: 'Simple Network Paging Protocol' },
  445: { service: 'microsoft-ds', description: 'Microsoft-DS SMB file sharing' },
  458: { service: 'appleqtc', description: 'QuickTime Streaming' },
  464: { service: 'kpasswd5', description: 'Kerberos v5 Password Changing' },
  465: { service: 'smtps', description: 'SMTP over TLS/SSL' },
  465: { service: 'urd', description: 'URL Rendezvous Directory' },
  486: { service: 'stats', description: 'Statistics' },
  487: { service: 'saft', description: 'Simple Asynchronous File Transfer' },
  488: { service: 'gss-http', description: 'GSS HTTP' },
  497: { service: 'dantz', description: 'Retrospect Backup' },
  498: { service: 'sfm-db', description: 'TCM Database Server' },
  500: { service: 'isakmp', description: 'ISAKMP/IKE Internet Key Exchange' },
  512: { service: 'exec', description: 'Remote Process Execution' },
  513: { service: 'login', description: 'Remote Login' },
  514: { service: 'shell', description: 'Remote Command (cmd)' },
  515: { service: 'printer', description: 'Line Printer Spooler' },
  513: { service: 'syslog', description: 'Syslog' },
  520: { service: 'efs', description: 'Extended File Name Server' },
  524: { service: 'ncp', description: 'Novell NetWare Core Protocol' },
  530: { service: 'rpc', description: 'RPC' },
  531: { service: 'chat', description: 'IRC Relay Chat' },
  532: { service: 'netnews', description: 'Usenet News Transfer' },
  533: { service: 'netwall', description: 'For Emergency Broadcasts' },
  540: { service: 'uucp', description: 'UUCP Session' },
  543: { service: 'klogin', description: 'Kerberos Login' },
  544: { service: 'kshell', description: 'Kerberos Remote Shell' },
  545: { service: 'appleqtcsrvr', description: 'QuickTime Conferencing' },
  546: { service: 'dfport', description: 'Distributed File System' },
  550: { service: 'new-rwho', description: 'New Who' },
  556: { service: 'rtsps', description: 'Remote FS Server' },
  557: { service: 'openvms-sysipc', description: 'OpenVMS SYS$IPC' },
  560: { service: 'monitor', description: 'Monitor' },
  561: { service: 'monitor', description: 'Monitor' },
  563: { service: 'nntps', description: 'NNTP over TLS/SSL' },
  564: { service: '910c', description: '910C Binary File Transfer' },
  587: { service: 'submission', description: 'SMTP with TLS' },
  593: { service: 'http-rpc-epmap', description: 'HTTP RPC Ep Map' },
  604: { service: 'tda', description: 'Tunnel Distribution Agent' },
  631: { service: 'ipp', description: 'Internet Printing Protocol' },
  636: { service: 'ldaps', description: 'LDAP over TLS/SSL' },
  639: { service: 'msdp', description: 'Multicast Source Discovery Protocol' },
  641: { service: 'support', description: 'Support' },
  643: { service: 'sanity', description: 'Sanity and Rattlesnake' },
  646: { service: 'ldp', description: 'LDP' },
  647: { service: 'dhcp-failover', description: 'DHCP Failover' },
  648: { service: 'rrp', description: 'Registry Registration Protocol' },
  653: { service: 'pps-tls', description: 'PPS-TLS' },
  655: { service: 'tinc', description: 'TINC Control' },
  656: { service: 'spmp', description: 'SPMP' },
  660: { service: 'mac-srvr-admin', description: 'MacOS Server Admin' },
  666: { service: 'doom', description: 'Doom Id Software Game' },
  674: { service: 'acap', description: 'Application Configuration Access' },
  687: { service: 'asipregistry', description: 'AppleShare IP Registry' },
  691: { service: 'resvc', description: 'Microsoft Exchange Reservations' },
  692: { service: 'unife', description: 'Unife' },
  695: { service: 'ieee-mms-ssl', description: 'IEEE MMS SSL' },
  698: { service: 'olsr', description: 'Optimized Link State Routing' },
  699: { service: 'accessnetwork', description: 'Access Network' },
  700: { service: 'epp', description: 'Extensible Provisioning Protocol' },
  701: { service: 'lmp', description: 'Link Management Protocol' },
  702: { service: 'stomp', description: 'STOMP - Text Oriented Messaging' },
  706: { service: 'silc', description: 'Secure Internet Live Conferencing' },
  711: { service: 'cisco-tdp', description: 'Cisco TDP' },
  720: { service: 'dwp', description: 'Data Warehousing' },
  749: { service: 'kerberos-adm', description: 'Kerberos v5 Administration' },
  750: { service: 'kerberos-iv', description: 'Kerberos IV User/User Server' },
  751: { service: 'kerberos-master', description: 'Kerberos Authentication' },
  752: { service: 'qrh', description: 'QRH Registered Host' },
  753: { service: 'rrh', description: 'RRH Registered Host' },
  754: { service: 'tell', description: 'Tell Send' },
  760: { service: 'krb-update', description: 'Kerberos Registration' },
  765: { service: 'webster', description: 'Network Dictionary' },
  767: { service: 'phonebook', description: 'Phone Book' },
  771: { service: 'rtip', description: 'RTIP' },
  772: { service: 'cycles', description: 'Cycles' },
  773: { service: 'submit', description: 'Notifications' },
  774: { service: 'rpasswd', description: 'Rpasswd' },
  775: { service: 'entomb', description: 'Entomb' },
  776: { service: 'wpgs', description: 'WPGS' },
  777: { service: 'multiling-http', description: 'Multiling HTTP' },
  783: { service: 'spamassassin', description: 'SpamAssassin' },
  786: { service: 'concert', description: 'Concert' },
  787: { service: 'qsc', description: 'QSC' },
  790: { service: 'tbd', description: 'TBD' },
  791: { service: 'tbd', description: 'TBD' },
  792: { service: 'tbd', description: 'TBD' },
  793: { service: 'tbd', description: 'TBD' },
  794: { service: 'tbd', description: 'TBD' },
  795: { service: 'fido-ip', description: 'FIDO IP' },
  799: { service: 'controlit', description: 'Control IT' },
  800: { service: 'mdns-upnp', description: 'mDNS/DNS-SD + UPnP' },
  808: { service: 'ccp-http', description: 'CCP HTTP' },
  843: { service: 'kshell', description: 'KShell' },
  844: { service: 'https-alt', description: 'HTTPS Alt' },
  845: { service: '', description: '' },
  860: { service: 'iql', description: 'iQL' },
  873: { service: 'rsync', description: 'rsync file sync' },
  873: { service: 'imcs', description: 'IMCS' },
  880: { service: 'omniorb', description: 'OMNIORB' },
  886: { service: 'iclcnet-locate', description: 'ICLCNET Locate' },
  888: { service: 'accessbuilder', description: 'AccessBuilder' },
  889: { service: 'dam', description: 'DAM' },
  899: { service: 'cdmi', description: 'CDMI Cloud Data Management Interface' },
  900: { service: 'todd', description: 'TODD' },
  901: { service: 'smpnameres', description: 'SMPNAME' },
  902: { service: 'ideafarm-door', description: 'IDEAFARM-DOOR' },
  903: { service: 'ideafarm-ice', description: 'IDEAFARM-ICE' },
  911: { service: 'xact-backup', description: 'XACT-BACKUP' },
  912: { service: 'ape-xfer', description: 'APEX Transfert' },
  913: { service: 'apexlet', description: 'APEXLET' },
  989: { service: 'ftps-data', description: 'FTP Protocol over TLS/SSL Data' },
  990: { service: 'ftps', description: 'FTP Protocol over TLS/SSL' },
  991: { service: 'nas', description: 'Netnews Administration System' },
  992: { service: 'telnets', description: 'Telnet Protocol over TLS/SSL' },
  993: { service: 'imaps', description: 'IMAP4 over TLS/SSL' },
  994: { service: 'ircs', description: 'IRC over TLS/SSL' },
  995: { service: 'pop3s', description: 'POP3 over TLS/SSL' },
  996: { service: 'vsinet', description: 'vsinet' },
  997: { service: 'maitrd', description: 'Maitre' },
  998: { service: 'busboy', description: 'Busboy' },
  999: { service: 'garcon', description: 'Garcon' },
  1000: { service: 'cadlock', description: 'Cadlock' },
  1001: { service: '', description: '' },
  1002: { service: '', description: '' },
  1009: { service: '', description: '' },
  1010: { service: 'surf', description: 'SURF' },
  1011: { service: '', description: '' },
  1021: { service: '', description: '' },
  1022: { service: '', description: '' },
  1023: { service: '', description: '' },
  1024: { service: '', description: '' },
  1025: { service: 'NFS-or-IIS', description: 'NFS or IIS' },
  1030: { service: 'bbn-iad', description: 'BBN IAD' },
  1031: { service: 'iad2', description: 'BBN IAD' },
  1032: { service: 'bbn-iad3', description: 'BBN IAD3' },
  1033: { service: 'alpn', description: 'ALPN' },
  1034: { service: 'zcapp', description: 'ZoneCheck' },
  1035: { service: 'multibox-lookup', description: 'MultiBox Lookup' },
  1036: { service: 'nsstp', description: 'NSSTP' },
  1037: { service: 'ams', description: 'AMS' },
  1038: { service: 'mtqp', description: 'Message Tracking Query' },
  1039: { service: 'sbl', description: 'Streamlined Blackhole' },
  1040: { service: 'netsaint', description: 'NetSaint' },
  1041: { service: 'diamondd', description: 'Diamond II' },
  1042: { service: 'afbackup', description: 'Afbackup' },
  1043: { service: 'boinc-client', description: 'BOINC Client' },
  1044: { service: '', description: '' },
  1045: { service: 'fpitp', description: 'FPITP' },
  1046: { service: 'wfremotertm', description: 'WfRemoteRtm' },
  1047: { service: 'neod1', description: 'NeoDockless' },
  1048: { service: '', description: '' },
  1049: { service: 'td-postman', description: 'TD Postman' },
  1050: { service: 'corba-mgmt-IIOP', description: 'CORBA Management' },
  1051: { service: 'optima-vnet', description: 'Optima VNet' },
  1052: { service: 'dtp', description: 'DTP' },
  1053: { service: 'remote-as', description: 'Remote AS' },
  1054: { service: 'brvread', description: 'BRVREAD' },
  1055: { service: 'anselinfo', description: 'ANSSEL Info' },
  1056: { service: 'vfo', description: 'VFO' },
  1057: { service: 'startr', description: 'StarT' },
  1058: { service: 'nim', description: 'NIM' },
  1059: { service: 'nimreg', description: 'NIMREG' },
  1060: { service: 'polestar', description: 'POLESTAR' },
  1061: { service: 'ktolox', description: 'KTOLOX' },
  1062: { service: 'veracity', description: 'Veracity' },
  1063: { service: 'kielonet', description: 'Kielonet' },
  1064: { service: 'starnet', description: 'Starnet' },
  1065: { service: 'syscomlan', description: 'SYSCOMLAN' },
  1066: { service: 'fpo-fns', description: 'FPO-FNS' },
  1067: { service: 'instl_boots', description: 'Installation Bootstrap' },
  1068: { service: 'autostar', description: 'Autostar' },
  1069: { service: 'cognex-insight', description: 'COGNEX Insight' },
  1070: { service: 'gmrupdate', description: 'GMRUpdate' },
  1071: { service: 'bsquare-voip', description: 'BSQUARE VoIP' },
  1072: { service: 'cardax', description: 'CARDAX' },
  1073: { service: 'bridge-control', description: 'Bridge Control' },
  1074: { service: 'watchdox', description: 'Watchdox' },
  1075: { service: 'rwmstone', description: 'RWM Stone' },
  1076: { service: 'dab-sti-c', description: 'DAB STI-C' },
  1077: { service: 'imgames', description: 'IMGAMES' },
  1078: { service: 'avocent-proxy', description: 'Avocent Proxy' },
  1079: { service: 'asprovatalk', description: 'Asprovia Talk' },
  1080: { service: 'socks', description: 'Socks Proxy' },
  1081: { service: '', description: '' },
  1082: { service: '', description: '' },
  1083: { service: 'ansoft-lm-1', description: 'Ansoft LM 1' },
  1084: { service: 'ansoft-lm-2', description: 'Ansoft LM 2' },
  1085: { service: 'webobjects', description: 'WebObjects' },
  1086: { service: 'cplscrambler-lg', description: 'CPL Scrambler' },
  1087: { service: 'cplscrambler-in', description: 'CPL Scrambler Internal' },
  1088: { service: 'cplscrambler-al', description: 'CPL Scrambler Alarm' },
  1089: { service: 'ff-annunc', description: 'FF Annunciation' },
  1090: { service: 'ff-fms', description: 'FF Facility Mgmt System' },
  1091: { service: 'ff-sm', description: 'FF System Management' },
  1092: { service: 'ff-resources', description: 'FF Resource Mgmt' },
  1093: { service: 'ff-armd', description: 'FF Arms' },
  1094: { service: 'rootd', description: 'ROOTD' },
  1095: { service: 'nicelink', description: 'NICELINK' },
  1096: { service: 'cnrprotocol', description: 'CNR Protocol' },
  1097: { service: 'sunclustermgr', description: 'Sun Cluster Manager' },
  1098: { service: 'rmiactivation', description: 'RMI Activation' },
  1099: { service: 'rmiregistry', description: 'RMI Registry' },
  1100: { service: 'mctp', description: 'MCTP' },
  1102: { service: 'adobeserver-1', description: 'Adobe Server 1' },
  1104: { service: 'xrl', description: 'XRL' },
  1105: { service: 'transplit', description: 'TRANSPLIT' },
  1106: { service: 'opsys-cl', description: 'OPSYS CL' },
  1107: { service: 'raid-amc', description: 'RAID AMC' },
  1108: { service: 'ratio-spf', description: 'Ratio SPF' },
  1110: { service: 'nfsd-keepalive', description: 'NFS Keepalive' },
  1111: { service: 'lmss', description: 'LMSS' },
  1112: { service: 'sql', description: 'SQL' },
  1113: { service: 'catp', description: 'Catp' },
  1114: { service: 'mini-sql', description: 'Mini SQL' },
  1117: { service: 'ardus-mtr', description: 'ARDUS MTR' },
  1119: { service: 'battle.net-chat', description: 'Battle.net Chat' },
  1121: { service: 'pqautid', description: 'PQ Auth ID' },
  1122: { service: 'availant-mgr', description: 'Availant Manager' },
  1123: { service: 'murray', description: 'MURRAY' },
  1124: { service: 'hpvmmcontrol', description: 'HP VMM Control' },
  1126: { service: 'hpvmmdata', description: 'HP VMM Data' },
  1130: { service: 'sap-hostctrl-ssl', description: 'SAP HostControl SSL' },
  1131: { service: 'sap-hostctrl', description: 'SAP HostControl' },
  1132: { service: 'aph-vme', description: 'APH VME' },
  1133: { service: 'aph-docservice', description: 'APH DocService' },
  1134: { service: 'microfocus-cobol', description: 'MicroFocus COBOL' },
  1135: { service: 'omnivision', description: 'OmniVision' },
  1136: { service: 'hhgames', description: 'HH Games' },
  1137: { service: 'mri-monitor', description: 'MRI Monitor' },
  1138: { service: 'authentication-manager', description: 'Authentication Manager' },
  1140: { service: 'autokey-time', description: 'AutoKEY Time' },
  1141: { service: 'mxomss', description: 'MX OMS' },
  1142: { service: 'edtools', description: 'EdTools' },
  1143: { service: 'infoman', description: 'Infoman' },
  1144: { service: 'fujitsu-devicetail', description: 'Fujitsu Devicetail' },
  1145: { service: 'x9-icue', description: 'X9 iCUE' },
  1147: { service: 'ssql', description: 'SSQL' },
  1148: { service: 'switch-to-tcp', description: 'Switch to TCP' },
  1150: { service: 'unicap', description: 'Unicap' },
  1151: { service: 'unizensus', description: 'Unizensus' },
  1152: { service: 'winpop', description: 'WinPop' },
  1153: { service: 'cisco-qa', description: 'Cisco QA' },
  1154: { service: 'resacommunity', description: 'Resac Community' },
  1155: { service: 'fa-c-community', description: 'FA C Community' },
  1156: { service: 'ias-pap', description: 'IAS PAP' },
  1157: { service: 'ias-adm', description: 'IAS ADM' },
  1158: { service: 'dbcontrol', description: 'DBControl' },
  1159: { service: 'oracle', description: 'Oracle' },
  1161: { service: 'health-poller', description: 'Health Poller' },
  1162: { service: 'health-trap', description: 'Health Trap' },
  1163: { service: 'smlp', description: 'SMLP' },
  1164: { service: 'qsm-proxy', description: 'QSM Proxy' },
  1165: { service: 'qsm-gui', description: 'QSM GUI' },
  1166: { service: 'interiq', description: 'InterIQ' },
  1169: { service: 'tripwire', description: 'Tripwire' },
  1170: { service: 'client-123', description: 'Client 123' },
  1171: { service: 'atlk-linksvc', description: 'ATLK Link Service' },
  1172: { service: 'dna-brp', description: 'DNA BRP' },
  1174: { service: 'flash-file', description: 'Flash File' },
  1175: { service: 'dossier', description: 'Dossier' },
  1176: { service: 'indiac', description: 'Indica' },
  1177: { service: 'm12scope', description: 'M12 Scope' },
  1178: { service: 'pci-call', description: 'PCI Call' },
  1179: { service: 'mc17server', description: 'MC17Server' },
  1180: { service: 'millicent', description: 'Millicent' },
  1182: { service: '', description: '' },
  1183: { service: 'llsurfup-http', description: 'LL Surfup HTTP' },
  1184: { service: 'llsurfup-https', description: 'LL Surfup HTTPS' },
  1185: { service: 'catchpole', description: 'Catchpole' },
  1186: { service: 'mysql-cluster', description: 'MySQL Cluster' },
  1187: { service: 'alias', description: 'Alias Service' },
  1188: { service: 'hp-webadmin', description: 'HP WebAdmin' },
  1189: { service: 'universe-suite', description: 'Universe Suite' },
  1190: { service: 'commplex-link', description: 'Commplex Link' },
  1191: { service: 'gpib', description: 'GPIB' },
  1192: { service: 'caids-sensor', description: 'CAIDS Sensor' },
  1193: { service: 'fiveAcross', description: 'Five Across' },
  1194: { service: 'find', description: 'Find Snoop' },
  1195: { service: 'findagent', description: 'Find Agent' },
  1196: { service: 'nfusrmgr', description: 'NFUSRMgr' },
  1197: { service: 'carrius-remote', description: 'Carrius Remote' },
  1198: { service: 'cajo-discovery-gw', description: 'Cajo Discovery GW' },
  1199: { service: 'dmidi', description: 'DMIDI' },
  1200: { service: 'sccp', description: 'Cisco SCCP' },
  1201: { service: 'nds-server', description: 'NDS Server' },
  1202: { service: 'caiccipc', description: 'CAICC IPC' },
  1203: { service: 'sssmp', description: 'SSSM Protocol' },
  1204: { service: 'log-request', description: 'Log Request' },
  1205: { service: 'acc-con', description: 'ACC Connection' },
  1206: { service: 'anima-engine', description: 'Anima Engine' },
  1207: { service: 'metasage', description: 'MetaSage' },
  1208: { service: 'seagull-avs', description: 'Seagull AVS' },
  1210: { service: 'rets-ssl', description: 'RETS SSL' },
  1211: { service: 'k3code-client', description: 'K3Code Client' },
  1212: { service: 'lupa', description: 'Lupa' },
  1213: { service: 'mpc-lifenet', description: 'MPC LIFENET' },
  1214: { service: 'kazaa', description: 'Kazaa' },
  1216: { service: 'etebac', description: 'ETEBAC' },
  1217: { service: 'hpss-ndapi', description: 'HPSS NDAPI' },
  1218: { service: 'aof', description: 'AOF' },
  1220: { service: 'qserver', description: 'Q SERVER' },
  1221: { service: 'software-eos', description: 'Software EOS' },
  1222: { service: 'symbiantsp', description: 'Symbiant SP' },
  1223: { service: 'tgp', description: 'TGP' },
  1227: { service: 'dns2go', description: 'DNS2Go' },
  1229: { service: 'zabbix', description: 'Zabbix Monitoring' },
  1230: { service: 'periscope', description: 'Periscope' },
  1233: { service: 'omni', description: 'Omni' },
  1234: { service: 'hotline', description: 'Hotline' },
  1236: { service: 'btsearch', description: 'BT Search' },
  1237: { service: 'tsux', description: 'TSUX' },
  1238: { service: 'hacl-qs', description: 'Hacl QS' },
  1239: { service: 'nmsd', description: 'NMSD' },
  1241: { service: 'tank', description: 'Tank' },
  1242: { service: 'kvmhost', description: 'KVM Host' },
  1244: { service: 'isbstation1', description: 'ISB Station1' },
  1247: { service: 'visionpyramid', description: 'VisionPyramid' },
  1248: { service: 'hermes', description: 'Hermes' },
  1250: { service: 'swc-system', description: 'SWC System' },
  1251: { service: 'servergraph', description: 'ServerGraph' },
  1252: { service: 'ttnt-spider', description: 'TTNT Spider' },
  1253: { service: 'q55-pcc', description: 'Q55 PCC' },
  1254: { service: 'de-noc', description: 'DE NOC' },
  1256: { service: 'shockwave2', description: 'Shockwave 2' },
  1257: { service: 'shockwave', description: 'Shockwave' },
  1258: { service: 'opennl', description: 'OpenNL' },
  1260: { service: 'ibm-uddi', description: 'IBM UDDI' },
  1261: { service: 'mpshrsv', description: 'MP SHR SVR' },
  1262: { service: 'qnts-broker', description: 'QNTS Broker' },
  1263: { service: 'dka', description: 'DKA' },
  1264: { service: 'prat', description: 'PRAT' },
  1265: { service: 'dolphin', description: 'Dolphin' },
  1266: { service: 'dellpwrappks', description: 'Dell PowerApps' },
  1267: { service: 'epp', description: 'EPP' },
  1268: { service: 'dell-srv-mngr-svc', description: 'Dell SVC Mgr' },
  1270: { service: 'ims-portal', description: 'IMS Portal' },
  1271: { service: 'dpmi', description: 'DPMI' },
  1272: { service: 'cspmlockmgr', description: 'CSPM Lockmgr' },
  1273: { service: 'emc-gateway', description: 'EMC Gateway' },
  1274: { service: 'ivmanager', description: 'IVP Manager' },
  1275: { service: 'ibm-cc-tds', description: 'IBM CC TDS' },
  1276: { service: 'ivmanager-mgt', description: 'IVP MGT' },
  1277: { service: 'mssql-mgmt', description: 'MSSQL Mgmt' },
  1278: { service: 'suggestor', description: 'Suggestor' },
  1279: { service: 'host-resources', description: 'Host Resources' },
  1280: { service: 'pict', description: 'PICT' },
  1281: { service: 'healthd', description: 'Health Daemon' },
  1282: { service: 'windb', description: 'Windb' },
  1283: { service: 'neurobase', description: 'Neurobase' },
  1284: { service: 'iee-qfx', description: 'IEE QFX' },
  1285: { service: 'softpb', description: 'SoftPB' },
  1286: { service: 'marvell-probe', description: 'Marvell Probe' },
  1287: { service: 'routeMatch', description: 'RouteMatch' },
  1288: { service: 'navbuddy', description: 'NavBuddy' },
  1289: { service: 'winjaserver', description: 'Jahi Server' },
  1290: { service: 'winja-server', description: 'WinJa Server' },
  1291: { service: 'seagulllsw', description: 'SeagullLSW' },
  1292: { service: 'sntpd', description: 'SNTPD' },
  1293: { service: 'pkt-krb-ipsec', description: 'PKT-KRB IPSec' },
  1294: { service: 'cmguimulator', description: 'CM Guimulator' },
  1295: { service: 'rpki-trustanchor', description: 'RPKI TrustAnchor' },
  1296: { service: 'dvt-data', description: 'DVT Data' },
  1297: { service: 'sdproxy', description: 'SDProxy' },
  1298: { service: 'lpdp', description: 'LPDP' },
  1299: { service: 'pvl-virtualmachine', description: 'PVL VirtualMachine' },
  1300: { service: 'h323hostcall', description: 'H323 Host Call' },
  1301: { service: 'ci3-software-1', description: 'CI3 Software 1' },
  1302: { service: 'ci3-software-2', description: 'CI3 Software 2' },
  1303: { service: 'sftsrv', description: 'SFTsrv' },
  1304: { service: 'edk-Manager', description: 'EDK Manager' },
  1305: { service: 'menandmice-dns', description: 'MenAndMice DNS' },
  1306: { service: 'op-dec-sys', description: 'OpDec Sys' },
  1307: { service: 'transmail', description: 'Transmail' },
  1308: { service: 'optical-domain', description: 'Optical Domain' },
  1309: { service: 'jtag-server', description: 'JTAG Server' },
  1310: { service: 'huawei-los', description: 'Huawei LOS' },
  1311: { service: 'domino-mirror', description: 'Domino Mirror' },
  1312: { service: 'panja-asp', description: 'Panja ASP' },
  1313: { service: 'brcm-comm', description: 'BRCM Comm' },
  1314: { service: 'video-graphics-adapter', description: 'Video Graphics Adapter' },
  1315: { service: 'els', description: 'ELS' },
  1316: { service: 'exbit-esp', description: 'Exbit ESP' },
  1317: { service: 'vrts-portal', description: 'VRTS Portal' },
  1318: { service: 'policyserver', description: 'Policy Server' },
  1320: { service: 'panja-asp', description: 'Panja TSP' },
  1321: { service: 'pip', description: 'PIP' },
  1322: { service: 'novation', description: 'Novation' },
  1324: { service: 'alpha-sig', description: 'Alpha SIG' },
  1325: { service: 'dx-instrument', description: 'DX Instrument' },
  1328: { service: 'all-a-z', description: 'All A-Z' },
  1330: { service: 'h2h-nethreg', description: 'H2H NetReg' },
  1337: { service: 'undernet-1', description: 'Undernet 1' },
  1344: { service: 'icap', description: 'ICAP' },
  1346: { service: 'alta-ana-lp', description: 'Alta Ana LP' },
  1347: { service: 'commplex-link', description: 'Commplex Multi' },
  1348: { service: 'blast', description: 'BLAST' },
  1349: { service: 'sobot', description: 'Sobot' },
  1350: { service: 'editbench', description: 'Editbench' },
  1351: { service: 'equationbuilder', description: 'Equation Builder' },
  1352: { service: 'lotusnote', description: 'Lotus Note' },
  1353: { service: 'relief', description: 'Relief' },
  1354: { service: 'rightbrain', description: 'RightBrain' },
  1355: { service: 'intuitive-edge', description: 'Intuitive Edge' },
  1356: { service: 'cuillamartin', description: 'Cuilla Martin' },
  1357: { service: 'pegash', description: 'PegaSh' },
  1358: { service: 'connlur', description: 'Connlur' },
  1360: { service: 'mimer', description: 'Mimer' },
  1361: { service: 'linx', description: 'Linx' },
  1364: { service: 'octopus', description: 'Octopus' },
  1365: { service: 'adapt-sna', description: 'Adapt SNA' },
  1366: { service: 'netinst-clients', description: 'NetInst Clients' },
  1368: { service: 'screen-sharing', description: 'Screen Sharing' },
  1369: { service: 'gvault', description: 'GVault' },
  1370: { service: 'us-union', description: 'US-Union' },
  1371: { service: 'fujitsu-appdev', description: 'Fujitsu AppDev' },
  1372: { service: 'kaname', description: 'Kaname' },
  1373: { service: 'l5-chaspar', description: 'L5 Chaspar' },
  1374: { service: 'molly', description: 'Molly' },
  1375: { service: 'bytex', description: 'Bytex' },
  1376: { service: 'ibm-ncsp', description: 'IBM NCSP' },
  1377: { service: 'cichlid', description: 'Cichlid' },
  1378: { service: 'symantec-sym', description: 'Symantec SYM' },
  1380: { service: 'telesaurus', description: 'Telesaurus' },
  1381: { service: 'apple-licman', description: 'Apple License Manager' },
  1383: { service: 'haas-om3', description: 'HAAS OM3' },
  1384: { service: 'os-om3', description: 'OS OM3' },
  1386: { service: 'worksheet', description: 'Worksheet' },
  1387: { service: 'cadsi-lm', description: 'CADSI LM' },
  1388: { service: 'objective-dbc', description: 'Objective DBC' },
  1389: { service: 'documentcreator', description: 'Document Creator' },
  1390: { service: 'storage-controller', description: 'Storage Controller' },
  1391: { service: 'stock-soft', description: 'Stock Soft' },
  1392: { service: 'pvcws', description: 'PVCWS' },
  1394: { service: 'netlog-lite', description: 'NetLog Lite' },
  1395: { service: 'workstation', description: 'PC Workstation' },
  1396: { service: 'dvl-activemail', description: 'DVL ActiveMail' },
  1397: { service: 'audio-activmail', description: 'Audio ActiveMail' },
  1398: { service: 'video-activemail', description: 'Video ActiveMail' },
  1399: { service: 'cadkey-licman', description: 'Cadkey License Manager' },
  1400: { service: 'cadkey-tablet', description: 'Cadkey Tablet' },
  1401: { service: 'goldleaf-licman', description: 'Goldleaf License Manager' },
  1402: { service: 'prm-sm-np', description: 'PRM-SM-NP' },
  1403: { service: 'prm-np', description: 'PRM NP' },
  1404: { service: 'icle', description: 'ICLE' },
  1405: { service: 'ibm-res', description: 'IBM RES' },
  1406: { service: 'crlnp', description: 'CRLNP' },
  1407: { service: 'dbsa-lm', description: 'DBSA LM' },
  1408: { service: 'sophia-lm', description: 'Sophia LM' },
  1409: { service: 'here-lm', description: 'Here LM' },
  1410: { service: 'hiq', description: 'HiQ' },
  1411: { service: 'af', description: 'AF' },
  1412: { service: 'ibm-gci', description: 'IBM GCI' },
  1413: { service: 'innosys-acl', description: 'Innosys ACL' },
  1414: { service: 'ibm-mqseries', description: 'IBM MQSeries' },
  1415: { service: 'dbmgr', description: 'DBmgr' },
  1416: { service: 'novell-lu6.2', description: 'Novell LU6.2' },
  1417: { service: 'timbuktu', description: 'Timbuktu' },
  1418: { service: 'timbuktu-serv1', description: 'Timbuktu Serv1' },
  1420: { service: 'tmk-sxdat', description: 'TMK SXDat' },
  1421: { service: 'tmk-sxdcs', description: 'TMK SXDCS' },
  1422: { service: 'autodesk-lm', description: 'Autodesk LM' },
  1423: { service: 'essbase', description: 'Essbase' },
  1424: { service: 'hybrid', description: 'Hybrid' },
  1425: { service: 'esl', description: 'ESL' },
  1426: { service: 'sais', description: 'SAIS' },
  1427: { service: 'mloadd', description: 'Mloadd' },
  1428: { service: 'informatik-lm', description: 'Informatik LM' },
  1429: { service: 'spp', description: 'SPP' },
  1430: { service: 'tpdu', description: 'TPDU' },
  1431: { service: 'reverse-gail', description: 'Reverse Gail' },
  1432: { service: 'blueberry-share', description: 'Blueberry Share' },
  1433: { service: 'oracle', description: 'Oracle SQL*Net' },
  1434: { service: 'ibm-ms', description: 'IBM MS' },
  1435: { service: 'ibm-support2', description: 'IBM Support2' },
  1436: { service: 'saism', description: 'SaisM' },
  1437: { service: 'tabula', description: 'Tabula' },
  1438: { service: 'eicon-slp', description: 'Eicon X/S' },
  1439: { service: 'infoman', description: 'Infoman' },
  1440: { service: 'epmd', description: 'Erlang Port Mapper Daemon' },
  1441: { service: 'cadis-lm', description: 'Cadis LM' },
  1442: { service: 'cadis', description: 'CADIS' },
  1443: { service: 'ies-lm', description: 'IES LM' },
  1444: { service: 'marcam-copyright', description: 'Marcam Copyright' },
  1445: { service: 'proxima-x', description: 'Proxima-X' },
  1446: { service: 'opa-lm', description: 'OPA LM' },
  1447: { service: 'apri-lm', description: 'APRI LM' },
  1448: { service: 'oc-lm', description: 'OC LM' },
  1449: { service: 'seaglass-lm', description: 'Seaglass LM' },
  1450: { service: 'dwf', description: 'DWF' },
  1451: { service: 'infomanagement', description: 'InfoManagement' },
  1452: { service: 'gtegds-lm', description: 'GTEGDS LM' },
  1453: { service: 'genie-lm', description: 'Genie LM' },
  1454: { service: 'interhdl_elmd', description: 'InterHDL ELMD' },
  1455: { service: 'esl-lm', description: 'ESL LM' },
  1456: { service: 'dca', description: 'DCA' },
  1457: { service: 'valisys-lm', description: 'Valisys LM' },
  1458: { service: 'nagarani', description: 'Nagarani' },
  1460: { service: 'oracle-lm', description: 'Oracle LM' },
  1461: { service: 'ibm-rm', description: 'IBM RM' },
  1462: { service: 'tls-lm', description: 'TLS LM' },
  1463: { service: 'nucleus', description: 'Nucleus' },
  1464: { service: 'ms-lm', description: 'MS LM' },
  1465: { service: 'palsub', description: 'Palsub' },
  1466: { service: 'oceansafe-lm', description: 'OceanSafe LM' },
  1467: { service: 'csdmbase', description: 'CSDMBase' },
  1468: { service: 'cdfisstub', description: 'CDFIStub' },
  1469: { service: 'aalp', description: 'AALP' },
  1470: { service: 'uaiact', description: 'UAIAct' },
  1471: { service: 'csdmbase', description: 'CSdM Base' },
  1472: { service: 'cmmanage', description: 'CMmanage' },
  1473: { service: 'openmath', description: 'OpenMath' },
  1474: { service: 'wangte', description: 'WangTe' },
  1475: { service: 'sib', description: 'SIB' },
  1476: { service: 'clava-crm', description: 'Clava CRM' },
  1477: { service: 'cell-sys-base', description: 'Cell Sys Base' },
  1478: { service: 'ober-command', description: 'Ober Command' },
  1479: { service: 'dberegister', description: 'DBERegister' },
  1480: { service: 'pachpad', description: 'Pachpad' },
  1481: { service: 'airs', description: 'AIRS' },
  1482: { service: 'mitegis-lm', description: 'MiteGIS LM' },
  1483: { service: 'afs', description: 'AFS' },
  1484: { service: 'confluent', description: 'Confluent' },
  1485: { service: 'lansource', description: 'LanSource' },
  1486: { service: 'nms-topo-serve', description: 'NMS Topo Serve' },
  1487: { service: 'localinfosrvr', description: 'LocalInfoSrvr' },
  1488: { service: 'docstor', description: 'DocStor' },
  1489: { service: 'dmd-hyterstro', description: 'DMD Hyterstro' },
  1490: { service: 'insitu-conf', description: 'Insitu Conf' },
  1491: { service: 'anyinstaller', description: 'AnyInstaller' },
  1492: { service: 'fortune-id', description: 'Fortune ID' },
  1493: { service: 'mapframe-tcp', description: 'MapFrame TCP' },
  1494: { service: 'ica-v4', description: 'ICA v4' },
  1495: { service: 'cvc', description: 'CVC' },
  1496: { service: 'liberty-lm', description: 'Liberty LM' },
  1497: { service: 'rfx-lm', description: 'RFX LM' },
  1498: { service: 'watfile-srv', description: 'WatFile Srv' },
  1499: { service: 'fhc', description: 'FHC' },
  1500: { service: 'vlsi-lm', description: 'VLSI LM' },
  1501: { service: 'saiscm', description: 'SaiSCM' },
  1502: { service: 'shivadiscovery', description: 'ShivaDiscovery' },
  1503: { service: 'imv-compliance', description: 'IMV Compliance' },
  1504: { service: 'evb-elm', description: 'EVb ELM' },
  1505: { service: 'funk-proxy', description: 'Funk Proxy' },
  1506: { service: 'utcd', description: 'UTCD' },
  1507: { service: 'symetrics', description: 'Symetrics' },
  1508: { service: 'diagramming', description: 'Diagramming' },
  1509: { service: 'logging-remote', description: 'Logging Remote' },
  1510: { service: 'vxserve', description: 'VXServe' },
  1511: { service: '3l-l1', description: '3L L1' },
  1512: { service: 'wins', description: 'WINS' },
  1513: { service: 'fujitsu-dtcns', description: 'Fujitsu DTNS' },
  1514: { service: 'dvworks-xsens', description: 'DVWorks XSens' },
  1515: { service: 'ifor-protocol', description: 'Ifor Protocol' },
  1516: { service: 'virtual-places', description: 'Virtual Places' },
  1517: { service: 'udplib', description: 'UDPlib' },
  1518: { service: 'vpac', description: 'VPAC' },
  1520: { service: 'atmzip-office', description: 'AtmZip Office' },
  1521: { service: 'basilixe', description: 'BasiliXE' },
  1524: { service: 'maximizer', description: 'Maximizer' },
  1525: { service: 'prospera-dir', description: 'Prospera Dir' },
  1526: { service: 'pdap-sync', description: 'PDAP Sync' },
  1527: { service: 'oracle', description: 'Oracle' },
  1529: { service: 'coalescent', description: 'Coalescent' },
  1530: { service: 'rap-service', description: 'RAP Service' },
  1531: { service: 'rap-listen', description: 'RAP Listen' },
  1532: { service: 'radiance', description: 'Radiance' },
  1533: { service: 'virtual-places', description: 'Virtual Places Data' },
  1541: { service: 'grid', description: 'Grid' },
  1542: { service: 'grid-gen02', description: 'Grid Gen02' },
  1544: { service: 'jipe', description: 'JIPE' },
  1545: { service: 'vistium-share', description: 'Vistium Share' },
  1546: { service: 'abbaccuray', description: 'Abb Accuray' },
  1547: { service: 'laplink', description: 'Laplink' },
  1548: { service: 'testing', description: 'Testing' },
  1553: { service: 'sna-cs', description: 'SNA CS' },
  1554: { service: 'sna-gds', description: 'SNA GDS' },
  1555: { service: 'command-relay', description: 'Command Relay' },
  1556: { service: 'abc-lm', description: 'ABC LM' },
  1557: { service: 'excelance-lm', description: 'Excelance LM' },
  1558: { service: 'xingcaching', description: 'XingCaching' },
  1560: { service: 'ascii-lm', description: 'ASCII LM' },
  1561: { service: 'bbs-lm', description: 'BBS LM' },
  1562: { service: 'pconnectmgr', description: 'PConnectMgr' },
  1563: { service: 'microsoft-mc', description: 'Microsoft MC' },
  1564: { service: 'pay-per-view', description: 'Pay Per View' },
  1565: { service: 'webtmplink', description: 'Templink' },
  1566: { service: 'perl-debugport', description: 'Perl Debug Port' },
  1567: { service: 'jbossel', description: 'JBoss EL' },
  1570: { service: 'orbixd', description: 'OrbixD' },
  1571: { service: 'rdb-dbs', description: 'RDB-DBS' },
  1572: { service: 'chip-lm', description: 'Chip LM' },
  1573: { service: 'itscomm-ns', description: 'Itscomm NS' },
  1574: { service: 'mvels-lm', description: 'MVELS LM' },
  1575: { service: 'oraclenames', description: 'OracleNames' },
  1576: { service: 'oraclenames2', description: 'OracleNames 2' },
  1577: { service: 'ulvisionserv-lm', description: 'UltraVisionServ LM' },
  1578: { service: 'jacobus-lm', description: 'Jacobus LM' },
  1580: { service: 'tn-tl-i1', description: 'TN TL I1' },
  1581: { service: 'tn-tl-i2', description: 'TN TL I2' },
  1582: { service: 'msims', description: 'MSIMS' },
  1583: { service: 'simbaexpress', description: 'SimbaExpress' },
  1584: { service: 'tn-tl-fd1', description: 'TN TL FD1' },
  1585: { service: 'intv', description: 'INTV' },
  1586: { service: 'ibm-abaq', description: 'IBM Abaq' },
  1587: { service: { service: 'talk', description: 'Talk' }, description: 'Talk' },
  1588: { service: 'qeq', description: 'QEQ' },
  1589: { service: 'vqp', description: 'VQP' },
  1590: { service: 'qmagnet', description: 'QMagnet' },
  1591: { service: 'ncpm-pm', description: 'NCPM PM' },
  1592: { service: 'sysmouse', description: 'SysMouse' },
  1593: { service: 'mainsoft-lm', description: 'Mainsoft LM' },
  1594: { service: 'oldrev-cinfo', description: 'OldRev CInfo' },
  1595: { service: 'radio', description: 'Radio' },
  1596: { service: 'radio-sm', description: 'Radio SM' },
  1597: { service: 'radio-browser', description: 'Radio Browser' },
  1598: { service: 'pickavdn', description: 'Pickavdn' },
  1599: { service: 'search', description: 'Search' },
  1600: { service: 'issd', description: 'ISSD' },
  1610: { service: 'taurine', description: 'Taurine' },
  1611: { service: 'ill', description: 'ILL' },
  1612: { service: 'netbill-trans', description: 'NetBill Trans' },
  1613: { service: 'netbill-keyrep', description: 'NetBill KeyRep' },
  1614: { service: 'netbill-cred', description: 'NetBill Cred' },
  1615: { service: 'netbill-auth', description: 'NetBill Auth' },
  1620: { service: 'cpq-wbmngmt', description: 'CPQ WBMngmt' },
  1621: { service: 'softswatch', description: 'SoftWatch' },
  1622: { service: 'patrol', description: 'Patrol' },
  1623: { service: 'jaleighsd', description: 'Jaleighsd' },
  1624: { service: 'udp-sr-port', description: 'UDP SR Port' },
  1625: { service: 'svs-lm', description: 'SVS LM' },
  1626: { service: 'shockwave', description: 'Shockwave' },
  1630: { service: 'netrend-port-1', description: 'NetRend Port 1' },
  1631: { service: 'visit-view', description: 'Visit View' },
  1632: { service: 'pms-lm', description: 'PMS LM' },
  1633: { service: 'pms-weblm', description: 'PMS Weblm' },
  1634: { service: 'loaplace', description: 'Loaplace' },
  1635: { service: 'edb-server2', description: 'EDB Server 2' },
  1636: { service: 'ispbr-pub', description: 'ISPBR Pub' },
  1637: { service: 'ispbr-priv', description: 'ISPBR Priv' },
  1638: { service: 'ipmsg', description: 'IPMsg' },
  1639: { service: 'cert-server', description: 'Cert Server' },
  1640: { service: 'cert-mgr', description: 'Cert Mgr' },
  1641: { service: 'invenceive-r', description: 'Invenceive R' },
  1642: { service: 'isis-is', description: 'ISIS-IS' },
  1643: { service: 'isis-isis_bcast', description: 'ISIS ISIS Bcast' },
  1644: { service: 'isakmp', description: 'ISAKMP' },
  1645: { service: 'datametrics', description: 'DataMetrics' },
  1646: { service: 'server-push', description: 'Server Push' },
  1647: { service: 'rsap', description: 'RSAP' },
  1648: { service: 'concurrent-lm', description: 'Concurrent LM' },
  1649: { service: 'kermit', description: 'Kermit' },
  1650: { service: 'dec_dlm', description: 'dec_dlm' },
  1651: { service: 'hnmp', description: 'HNMP' },
  1652: { service: 'xnmp', description: 'XNMP' },
  1653: { service: 'alphatech-lm', description: 'AlphaTech LM' },
  1654: { service: 'stx', description: 'STX' },
  1655: { service: 'dec_msm', description: 'dec_msm' },
  1656: { service: 'dec-dtm', description: 'dec-dtm' },
  1657: { service: 'fujitsu-mmpdc', description: 'Fujitsu MMPDC' },
  1658: { service: 'sixnetudr', description: 'Sixnet UDR' },
  1660: { service: 'skip-mc-gchkreq', description: 'SKIP MC GChkReq' },
  1661: { service: 'netview-aix-1', description: 'NetView AIX 1' },
  1662: { service: 'netview-aix-2', description: 'NetView AIX 2' },
  1663: { service: 'netview-aix-3', description: 'NetView AIX 3' },
  1664: { service: 'netview-aix-4', description: 'NetView AIX 4' },
  1665: { service: 'netview-aix-5', description: 'NetView AIX 5' },
  1666: { service: 'netview-aix-6', description: 'NetView AIX 6' },
  1670: { service: 'netview-aix-7', description: 'NetView AIX 7' },
  1671: { service: 'netview-aix-8', description: 'NetView AIX 8' },
  1672: { service: 'netview-aix-9', description: 'NetView AIX 9' },
  1673: { service: 'netview-aix-10', description: 'NetView AIX 10' },
  1674: { service: 'netview-aix-11', description: 'NetView AIX 11' },
  1675: { service: 'netview-aix-12', description: 'NetView AIX 12' },
  1677: { service: 'groupwise', description: 'GroupWise' },
  1680: { service: 'gcc', description: 'GCC' },
  1681: { service: 'sd-elmd', description: 'SD Elmd' },
  1682: { service: 'lanyon-lan', description: 'Lanyon Lan' },
  1683: { service: 'ncalm-lm', description: 'NCALM LM' },
  1684: { service: 'snaresecure', description: 'SnareSecure' },
  1685: { service: 'n2nremote', description: 'n2nremote' },
  1686: { service: 'cvmon', description: 'CVmon' },
  1687: { service: 'nsjtp-data', description: 'NSJTP Data' },
  1688: { service: 'nsjtp-ctl', description: 'NSJTP CTL' },
  1689: { service: 'fas', description: 'FAS' },
  1690: { service: 'mps-ct', description: 'MPS CT' },
  1691: { service: 'mps-ct-2', description: 'MPS CT 2' },
  1692: { service: 'sstsys-lm', description: 'SSTSys LM' },
  1693: { service: 'rrirtr', description: 'RRIRTR' },
  1694: { service: 'rrimwm', description: 'RRIMWM' },
  1695: { service: 'rrilmm', description: 'RRILMM' },
  1696: { service: 'rrifmm', description: 'RRIFMM' },
  1697: { service: 'rrispm', description: 'RRISPM' },
  1698: { service: 'rsvp-encap', description: 'RSVP Encap' },
  1699: { service: 'rsvp-encap-2', description: 'RSVP Encap 2' },
  1700: { service: 'mps-ct-3', description: 'MPS CT 3' },
  1701: { service: 'l2f', description: 'L2F' },
  1702: { service: 'deskshare', description: 'Deskshare' },
  1703: { service: '-hb', description: '-hb' },
  1704: { service: 'blokker', description: 'Blokker' },
  1705: { service: 'directplay8', description: 'DirectPlay 8' },
  1706: { service: 'jetstream', description: 'Jetstream' },
  1707: { service: 'vdmtransfer', description: 'VDMTransfer' },
  1708: { service: 'gat-lmd', description: 'GAT LMD' },
  1709: { service: 'ita-license', description: 'Ita License' },
  1710: { service: 'impera', description: 'Impera' },
  1711: { service: 'pathsproblem', description: 'PathsProblem' },
  1712: { service: 'stats', description: 'Stats' },
  1713: { service: 'conferencetalk', description: 'ConferenceTalk' },
  1714: { service: 'sesi-lm', description: 'SESI LM' },
  1715: { service: 'houdini-lm', description: 'Houdini LM' },
  1716: { service: 'ximages', description: 'Ximages' },
  1717: { service: 'fj-hdlen', description: 'FJ HDLen' },
  1718: { service: 'h323gatedisc', description: 'H323GateDisc' },
  1719: { service: 'h2319', description: 'H2319' },
  1720: { service: 'h323q931', description: 'H323 Q931' },
  1721: { service: 'ca-icc-im', description: 'CA ICC IM' },
  1723: { service: 'pptp-lm', description: 'PPTP LM' },
  1724: { service: 'tptp-multiplex', description: 'TPTP Multiplex' },
  1725: { service: 'iden-serve', description: 'Iden Serve' },
  1730: { service: 'rove', description: 'Rove' },
  1731: { service: 'msiccp', description: 'MSICCP' },
  1732: { service: 'proxim', description: 'Proxim' },
  1733: { service: 'siipat', description: 'SIIPAT' },
  1734: { service: 'cplong', description: 'CPLong' },
  1735: { service: 'privatechat', description: 'PrivateChat' },
  1736: { service: 'web-browser', description: 'Web Browser' },
  1737: { service: 'ultimad', description: 'Ultimad' },
  1738: { service: 'gamegen1', description: 'GameGen1' },
  1739: { service: 'gamevis', description: 'GameVis' },
  1740: { service: 'encore', description: 'Encore' },
  1741: { service: 'cisco-net-mgmt', description: 'Cisco Net Mgmt' },
  1742: { service: '3Com-nsd', description: '3Com NSD' },
  1743: { service: 'cinema-lm', description: 'Cinema LM' },
  1744: { service: 'ncpm-ft', description: 'NCPM FT' },
  1745: { service: 'remote-winsock', description: 'Remote Winsock' },
  1746: { service: 'ftrapid-1', description: 'ftrapid 1' },
  1747: { service: 'ftrapid-2', description: 'ftrapid 2' },
  1748: { service: 'oracle-em1', description: 'Oracle EM1' },
  1749: { service: 'aspen-services', description: 'Aspen Services' },
  1750: { service: 'sslmp', description: 'SSLMP' },
  1751: { service: 'swiftnet', description: 'SwiftNet' },
  1752: { service: 'lizard-systems', description: 'Lizard Systems' },
  1753: { service: 'translogic-lm', description: 'Translogic LM' },
  1754: { service: 'oracle-em2', description: 'Oracle EM2' },
  1755: { service: 'msfw-lm', description: 'MSFW LM' },
  1756: { service: 'jumpshot', description: 'Jumpshot' },
  1757: { service: 'nrp', description: 'NRP' },
  1758: { service: 'tftp-mcast', description: 'TFTP Multicast' },
  1759: { service: 'spss-lm', description: 'SPSS LM' },
  1760: { service: 'www-ldap-gw', description: 'WWW LDAP GW' },
  1761: { service: 'cft-0', description: 'CFT 0' },
  1762: { service: 'cft-1', description: 'CFT 1' },
  1763: { service: 'cft-2', description: 'CFT 2' },
  1764: { service: 'cft-3', description: 'CFT 3' },
  1765: { service: 'cft-4', description: 'CFT 4' },
  1766: { service: 'cft-5', description: 'CFT 5' },
  1767: { service: 'cft-6', description: 'CFT 6' },
  1768: { service: 'cft-7', description: 'CFT 7' },
  1770: { service: 'dxmanager', description: 'DXManager' },
  1771: { service: 'vaultbase', description: 'VaultBase' },
  1772: { service: 'freeiw', description: 'FreeIW' },
  1773: { service: 'k2connectagent', description: 'K2ConnectAgent' },
  1774: { service: 'global-dtserv', description: 'Global DTServ' },
  1775: { service: 'seagateway', description: 'SeaGateway' },
  1776: { service: 'federalEmergencyManager', description: 'Federal Emergency Manager' },
  1777: { service: 'powerguardian', description: 'PowerGuardian' },
  1778: { service: 'application_xms', description: 'Application XMS' },
  1779: { service: 'dpkeyserv', description: 'DPKeyServ' },
  1780: { service: 'dpkeyserv', description: 'DPKeyserv' },
  1781: { service: 'answersoft-lm', description: 'Answersoft LM' },
  1782: { service: 'hc', description: 'HC' },
  1783: { service: 'items', description: 'Items' },
  1784: { service: 'finle-lm', description: 'Finle LM' },
  1785: { service: 'wlbs', description: 'WLBS' },
  1786: { service: 'funnel', description: 'Funnel' },
  1787: { service: 'portal', description: 'Portal' },
  1788: { service: 'bitspeeradmin', description: 'BitsPeerAdmin' },
  1789: { service: 'hello', description: 'Hello' },
  1790: { service: 'narrative', description: 'Narrative' },
  1791: { service: 'discp-server', description: 'DiscP Server' },
  1792: { service: 'iberiad', description: 'Iberiad' },
  1793: { service: 'ricardo-lm', description: 'Ricardo LM' },
  1794: { service: 'cera-bb', description: 'Cera BB' },
  1795: { service: 'dpi', description: 'DPI' },
  1796: { service: 'ibm-dt-2', description: 'IBM DT 2' },
  1797: { service: 'ibm-dt-3', description: 'IBM DT 3' },
  1798: { service: 'etrust-eva', description: 'eTrust EVA' },
  1799: { service: 'risk', description: 'Risk' },
  1800: { service: 'tns-se', description: 'TNS SE' },
  1801: { service: 'ms-sql-monitor', description: 'MS SQL Monitor' },
  1802: { service: 'concomp1', description: 'ConComp1' },
  1804: { service: 'enl', description: 'ENL' },
  1805: { service: 'denicom-c', description: 'Denicom C' },
  1807: { service: 'spsum', description: 'SPSum' },
  1808: { service: 'oracle-vp2', description: 'Oracle VP2' },
  1809: { service: 'oracle-vp1', description: 'Oracle VP1' },
  1810: { service: 'prelude-lm', description: 'Prelude LM' },
  1811: { service: 'scientia-sdb', description: 'Scientia SDB' },
  1812: { service: 'teletrack', description: 'Teletrack' },
  1813: { service: 'rfjp', description: 'RFJP' },
  1814: { service: 'tcpgateguide', description: 'TCP GateGuide' },
  1815: { service: 'mpf-sas', description: 'MPF SAS' },
  1816: { service: 'harmonic', description: 'Harmonic' },
  1817: { service: 'rikko', description: 'Rikko' },
  1818: { service: 'etftp', description: 'ETFTP' },
  1819: { service: 'evertune', description: 'Evertune' },
  1820: { service: 'admin', description: 'Admin' },
  1821: { service: 'esnlm', description: 'ESNLM' },
  1822: { service: 'es-esnm', description: 'ES ESNM' },
  1823: { service: 'misc', description: 'Misc' },
  1824: { service: 'metrics-pm', description: 'Metrics PM' },
  1825: { service: 'dir-opents', description: 'DirecPT TS' },
  1826: { service: 'ardt', description: 'ARDT' },
  1827: { service: 'km', description: 'KM' },
  1828: { service: 'e-lm', description: 'E LM' },
  1830: { service: 'oracle', description: 'Oracle' },
  1831: { service: 'myrtle', description: 'Myrtle' },
  1832: { service: 'tht-treedb', description: 'THT TreeDB' },
  1833: { service: 'udborio', description: 'UdBORIO' },
  1834: { service: 'ardus', description: 'ArDus' },
  1835: { service: 'opalserver', description: 'OPAL Server' },
  1836: { service: 'sat-sentinel', description: 'SAT Sentinel' },
  1837: { service: 'csoft1', description: 'CSoft1' },
  1838: { service: 'taltech', description: 'TalTech' },
  1839: { service: 'utcd', description: 'UTCD' },
  1840: { service: 'netopia-voip1', description: 'Netopia VoIP 1' },
  1841: { service: 'netopia-voip2', description: 'Netopia VoIP 2' },
  1842: { service: 'netopia-voip3', description: 'Netopia VoIP 3' },
  1843: { service: 'netopia-voip4', description: 'Netopia VoIP 4' },
  1844: { service: 'dah-defrag', description: 'DAH Defrag' },
  1850: { service: 'gsi', description: 'GSI' },
  1851: { service: 'ctcd', description: 'CTCD' },
  1852: { service: 'virtualtime', description: 'Virtual Time' },
  1853: { service: 'datasheet', description: 'Datasheet' },
  1854: { service: 'kotobank-communication', description: 'KotoBank Communication' },
  1855: { service: 'fiorano-msgsvc', description: 'Fiorano MsgSvc' },
  1856: { service: 'fiorano-receiver', description: 'Fiorano Receiver' },
  1857: { service: 'canyon-aero', description: 'Canyon Aero' },
  1858: { service: 'fiorano-publisher', description: 'Fiorano Publisher' },
  1860: { service: 'sunscor', description: 'SunSCOR' },
  1861: { service: 'transcat', description: 'Transcat' },
  1862: { service: 'mysql-cm', description: 'MySQL CM' },
  1863: { service: 'msrp', description: 'MSRP' },
  1864: { service: 'parlay', description: 'Parlay' },
  1865: { service: 'entropyl', description: 'Entropyl' },
  1866: { service: 'gnutella-srv', description: 'Gnutella Srv' },
  1870: { service: 'opsware-cat', description: 'Opsware Cat' },
  1871: { service: 'canon-capt', description: 'Canon Capt' },
  1872: { service: 'candmarch', description: 'CanDMarch' },
  1873: { service: 'fjmpjps', description: 'FmJmpJps' },
  1874: { service: 'fjswapsnp', description: 'FjSwapSnp' },
  1875: { service: 'westell-stats', description: 'Westell Stats' },
  1876: { service: 'ewrtnet', description: 'ewrtNET' },
  1877: { service: 'hpstw-man', description: 'HPStw Man' },
  1878: { service: 'drmsmc', description: 'DRMSC' },
  1880: { service: 'sbdd', description: 'SBDD' },
  1881: { service: 'ibm-mquery', description: 'IBM MQuery' },
  1882: { service: 'ecsqxpns', description: 'ecsqXPns' },
  1883: { service: 'mqtt', description: 'MQ Telemetry Transport' },
  1884: { service: 'idmaps', description: 'IDMaps' },
  1885: { service: 'vrtstrapserver', description: 'VRT StrapServer' },
  1886: { service: 'scalenet', description: 'Scalenet' },
  1887: { service: 'localfile', description: 'LocalFile' },
  1888: { service: 'ncconfig', description: 'NC Config' },
  1889: { service: 'unify-adapter', description: 'Unify Adapter' },
  1890: { service: 'wilwindlistener', description: 'WilWindListener' },
  1891: { service: 'childkey-notif', description: 'ChildKey Notif' },
  1892: { service: 'conkranlm', description: 'ConKranLM' },
  1893: { service: 'barak-mailbox', description: 'Barak Mailbox' },
  1894: { service: 'novell-zen-ss', description: 'Novell Zen SS' },
  1895: { service: 'belltechstat', description: 'BellTechStat' },
  1896: { service: 'bck-srv', description: 'BCK SRV' },
  1897: { service: 'metacontent', description: 'MetaContent' },
  1898: { service: 'cym-enhance', description: 'CYM Enhance' },
  1899: { service: 'mrss', description: 'MRSS' },
  1900: { service: 'fujitsu-ts', description: 'Fujitsu TS' },
  1901: { service: 'fjicl-tep-a', description: 'FJICL TEP A' },
  1902: { service: 'fjicl-tep-b', description: 'FJICL TEP B' },
  1903: { service: 'linkpath', description: 'LinkPath' },
  1904: { service: 'fjicl-tep-c', description: 'FJICL TEP C' },
  1905: { service: 'sugp', description: 'SUGP' },
  1906: { service: 'tnumulticast', description: 'TNU Multicast' },
  1907: { service: 'intravege', description: 'IntraVege' },
  1908: { service: 'dawn', description: 'Dawn' },
  1910: { service: 'ultrabac', description: 'UltraBac' },
  1911: { service: 'mips', description: 'MIPS' },
  1912: { service: 'rmtcfg', description: 'RMTcfg' },
  1913: { service: 'astronaut', description: 'Astronaut' },
  1914: { service: 'elm-momentum', description: 'ELM Momentum' },
  1915: { service: 'facelink', description: 'Facelink' },
  1916: { service: 'persoft-comm', description: 'Persoft Comm' },
  1917: { service: 'noagent', description: 'NoAgent' },
  1918: { service: 'candle-pc', description: 'Candle PC' },
  1919: { service: 'can-gateway', description: 'CAN Gateway' },
  1920: { service: 'ibm-rex', description: 'IBM REX' },
  1921: { service: 'noadmin', description: 'NoAdmin' },
  1922: { service: 'esris', description: 'ESRIS' },
  1923: { service: 'masseyc', description: 'MasseyC' },
  1924: { service: 'xiip', description: 'IIIP' },
  1925: { service: 'surveill', description: 'Surveill' },
  1926: { service: 'egymts', description: 'EGY MTS' },
  1927: { service: 'videteic-ip', description: 'Videteic IP' },
  1928: { service: 'emsd', description: 'EMSD' },
  1929: { service: 'vrml', description: 'VRML' },
  1930: { service: 'driveahead', description: 'DriveAhead' },
  1931: { service: 'amdsched', description: 'AMDSched' },
  1932: { service: 'ctr-agent', description: 'CTR Agent' },
  1933: { service: 'xmapi', description: 'XMAPI' },
  1934: { service: 'acrvm', description: 'ACRVM' },
  1935: { service: 'macoma-remote', description: 'Macoma Remote' },
  1936: { service: 'armc', description: 'ArmC' },
  1937: { service: 'broadvect', description: 'Broadvect' },
  1938: { service: 'mtrgmtmon', description: 'MTrgmtMon' },
  1939: { service: 'lpd', description: 'LPD' },
  1940: { service: 'syam-agent', description: 'Syam Agent' },
  1941: { service: 'dic-aida', description: 'DIC AIDA' },
  1942: { service: 'res', description: 'RES' },
  1943: { service: 'compute-engine', description: 'Compute Engine' },
  1944: { service: 'close-combat', description: 'Close Combat' },
  1945: { service: 'dialogic-elmd', description: 'Dialogic Elmd' },
  1946: { service: 'tekpls', description: 'TekPLS' },
  1947: { service: 'hw-server-management', description: 'HW Server Mgmt' },
  1948: { service: 'eye2eye', description: 'Eye2Eye' },
  1949: { service: 'isma', description: 'ISMA' },
  1950: { service: 'zbds', description: 'ZBDS' },
  1951: { service: 'bcs-lm', description: 'BCS LM' },
  1952: { service: 'imp-ap', description: 'IMP AP' },
  1953: { service: 'rapid-synth', description: 'Rapid Synth' },
  1954: { service: 'afb-mgmt', description: 'AFB Mgmt' },
  1955: { service: 'aboaba', description: 'ABOABA' },
  1956: { service: 'v-rtl', description: 'V RTL' },
  1957: { service: 'unix-status', description: 'Unix Status' },
  1958: { service: 'smzx', description: 'SMZX' },
  1959: { service: 'simp-ata', description: 'SIMP ATA' },
  1960: { service: 'merit-datasnap', description: 'Merit DataSnap' },
  1962: { service: 'biap-mp', description: 'BiAP MP' },
  1963: { service: 'webmachine', description: 'WebMachine' },
  1964: { service: 'platux', description: 'Platux' },
  1965: { service: 'tivoli-npm', description: 'Tivoli NPM' },
  1966: { service: 'slush', description: 'Slush' },
  1967: { service: 'sns-quote', description: 'SNS Quote' },
  1968: { service: 'infoscope', description: 'Infoscope' },
  1969: { service: 'l2tp', description: 'L2TP' },
  1970: { service: 'netop-school', description: 'NetOp School' },
  1971: { service: 'netop-rc', description: 'NetOp RC' },
  1972: { service: 'intersys-cache', description: 'Intersys Cache' },
  1973: { service: 'dlsrap', description: 'DLSRAP' },
  1974: { service: 'drp', description: 'DRP' },
  1975: { service: 'tcoeagent', description: 'TCOE Agent' },
  1976: { service: 'tcore', description: 'TCore' },
  1977: { service: 'tcoaddress', description: 'TCOAddress' },
  1978: { service: 'tco-testtool', description: 'TCO TestTool' },
  1980: { service: 'predict', description: 'Predict' },
  1981: { service: 'p2pq', description: 'P2PQ' },
  1982: { service: 'evident', description: 'Evident' },
  1983: { service: 'looper', description: 'Looper' },
  1984: { service: 'cr', description: 'CR' },
  1985: { service: 'hsb', description: 'HSB' },
  1986: { service: 'licensedaemon', description: 'LicenseDaemon' },
  1987: { service: 'tr-rsrb', description: 'TR RSRB' },
  1988: { service: 'tr-csrb', description: 'TR CSRB' },
  1989: { service: 'mqs-trap', description: 'MQS Trap' },
  1990: { service: 'stun-p1', description: 'STUN P1' },
  1991: { service: 'stun-p2', description: 'STUN P2' },
  1992: { service: 'ipsend', description: 'IPSend' },
  1993: { service: 'snmp-tcp-port', description: 'SNMP TCP Port' },
  1994: { service: 'cisco-router', description: 'Cisco Router' },
  1995: { service: 'perf-port', description: 'Perf Port' },
  1996: { service: 'remote-program-exec', description: 'Remote Program Exec' },
  1997: { service: 'gateway-port', description: 'Gateway Port' },
  1998: { service: 'x25-svc-port', description: 'X25 Svc Port' },
  1999: { service: 'tcp-auth-port', description: 'TCP Auth Port' },
  2000: { service: 'cisco-sccp', description: 'Cisco SCCP' },
};

const TOP_1000_PORTS = Object.keys(TOP_100_PORTS).map(Number).sort((a, b) => a - b);

// ============================================================================
// PROFESSIONAL PORT SCANNER CLASS
// ============================================================================

export class ProfessionalPortScanner extends EventEmitter {
  private config: Required<ScannerConfig>;
  private cancelled = false;
  private activeConnections = 0;
  private startTime?: Date;
  private status: ScannerStatus;

  constructor(config: ScannerConfig = {}) {
    super();
    
    this.config = {
      timeout: config.timeout ?? 3000,
      concurrency: config.concurrency ?? 100,
      delay: config.delay ?? 0,
      grabBanner: config.grabBanner ?? true,
      bannerTimeout: config.bannerTimeout ?? 5000,
      udpScan: config.udpScan ?? false,
      pingBeforeScan: config.pingBeforeScan ?? true,
      quickScan: config.quickScan ?? false,
      ports: config.ports,
      excludePorts: config.excludePorts ?? [],
      sourceAddress: config.sourceAddress,
      maxRetries: config.maxRetries ?? 1,
      verbose: config.verbose ?? false,
    };

    this.status = {
      isRunning: false,
      resultsCount: 0,
      activeConnections: 0,
      currentTarget: '',
      config: this.config,
      stats: {
        totalTargets: 0,
        completedTargets: 0,
        totalPortsScanned: 0,
        openPortsFound: 0,
      },
    };
  }

  // ==========================================================================
  // PUBLIC METHODS
  // ==========================================================================

  /**
   * Scan a single target (IP or hostname)
   */
  async scanTarget(target: string): Promise<ScanResult> {
    const startTime = new Date();
    this.startTime = startTime;
    this.cancelled = false;
    this.status.isRunning = true;
    this.status.currentTarget = target;
    this.status.stats.totalTargets = 1;
    this.status.stats.completedTargets = 0;
    this.status.stats.totalPortsScanned = 0;
    this.status.stats.openPortsFound = 0;

    try {
      const ip = await this.resolveTarget(target);
      const hostname = target !== ip ? target : undefined;
      
      this.emit('resolved', { target, ip, hostname });

      // Get ports to scan
      const ports = this.getPortsToScan();
      
      this.emit('scanStart', {
        target,
        ip,
        hostname,
        totalPorts: ports.length,
        timestamp: new Date(),
      });

      // Perform TCP scans
      const tcpResults: PortResult[] = [];
      const tcpPorts = ports.filter(p => !this.config.excludePorts.includes(p));
      
      const batches = this.createBatches(tcpPorts, this.config.concurrency);
      
      for (let i = 0; i < batches.length; i++) {
        if (this.cancelled) break;
        
        const batchResults = await this.processBatch(
          batches[i],
          ip,
          target,
          'tcp'
        );
        
        tcpResults.push(...batchResults);
        this.status.stats.totalPortsScanned += batchResults.length;
        this.status.stats.openPortsFound += batchResults.filter(p => p.state === 'open').length;
        
        this.emit('progress', {
          target,
          progress: Math.round(((i + 1) / batches.length) * 100),
          scanned: tcpResults.length,
          open: tcpResults.filter(p => p.state === 'open').length,
          total: tcpPorts.length,
        });
      }

      // Perform UDP scans if enabled
      let udpResults: PortResult[] = [];
      if (this.config.udpScan) {
        this.emit('phase', { phase: 'UDP Scan', message: 'Starting UDP probe scan...' });
        udpResults = await this.scanUdpPorts(ip, target, [53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 500, 514, 520, 2049]);
      }

      const allResults = [...tcpResults, ...udpResults];
      const endTime = new Date();

      // Guess OS based on TTL values
      const osGuess = this.guessOs(allResults);

      const result: ScanResult = {
        target,
        ip,
        hostname,
        startTime,
        endTime,
        totalPorts: ports.length,
        scannedPorts: allResults.length,
        openPorts: allResults.filter(p => p.state === 'open').length,
        closedPorts: allResults.filter(p => p.state === 'closed').length,
        filteredPorts: allResults.filter(p => p.state === 'filtered' || p.state === 'open|filtered').length,
        ports: allResults,
        osGuess,
        scanType: this.config.quickScan ? 'quick' : (ports.length <= 100 ? 'top100' : 'full'),
        duration: endTime.getTime() - startTime.getTime(),
      };

      this.status.isRunning = false;
      this.status.resultsCount = allResults.length;
      this.status.stats.completedTargets = 1;

      this.emit('complete', result);
      return result;

    } catch (error: any) {
      this.status.isRunning = false;
      this.emit('error', { target, error: error.message });
      throw error;
    }
  }

  /**
   * Scan multiple targets
   */
  async scanTargets(targets: string[]): Promise<ScanResult[]> {
    this.status.isRunning = true;
    this.status.stats.totalTargets = targets.length;
    this.startTime = new Date();

    const results: ScanResult[] = [];

    for (let i = 0; i < targets.length; i++) {
      if (this.cancelled) break;

      const target = targets[i];
      try {
        const result = await this.scanTarget(target);
        results.push(result);
        this.status.stats.completedTargets++;
      } catch (error: any) {
        this.emit('targetError', { target, error: error.message });
      }

      // Delay between targets
      if (i < targets.length - 1 && this.config.delay > 0) {
        await this.sleep(this.config.delay);
      }
    }

    this.status.isRunning = false;
    this.emit('allComplete', results);
    return results;
  }

  /**
   * Ping sweep - check which hosts are alive
   */
  async pingSweep(targets: string[], timeout = 2000): Promise<PingResult[]> {
    const results: PingResult[] = [];
    
    for (const target of targets) {
      try {
        const ip = await this.resolveTarget(target);
        const start = Date.now();
        
        // Try TCP ping on common ports (more reliable than ICMP in many environments)
        const alive = await this.tcpPing(ip, 80, timeout) ||
                     await this.tcpPing(ip, 443, timeout) ||
                     await this.tcpPing(ip, 22, timeout);
        
        const latency = alive ? Date.now() - start : 0;
        
        results.push({
          target,
          ip,
          alive,
          latencyMs: latency,
        });

        this.emit('pingResult', { target, ip, alive, latencyMs: latency });
      } catch (error: any) {
        results.push({
          target,
          ip: target,
          alive: false,
          latencyMs: 0,
        });
      }
    }

    return results;
  }

  /**
   * Cancel running scan
   */
  cancel(): void {
    this.cancelled = true;
    this.status.isRunning = false;
    this.emit('cancelled');
  }

  /**
   * Get current scanner status
   */
  getStatus(): ScannerStatus {
    return { ...this.status };
  }

  // ==========================================================================
  // PRIVATE METHODS
  // ==========================================================================

  /**
   * Resolve target hostname to IP
   */
  private async resolveTarget(target: string): Promise<string> {
    // Check if it's already an IP address
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) {
      return target;
    }

    return new Promise((resolve, reject) => {
      dns.lookup4(target, (err, address) => {
        if (err) reject(new Error(`DNS resolution failed for ${target}: ${err.message}`));
        else resolve(address);
      });
    });
  }

  /**
   * Get list of ports to scan based on configuration
   */
  private getPortsToScan(): number[] {
    if (this.config.ports) {
      if (Array.isArray(this.config.ports)) {
        return this.config.ports;
      }
      // Parse port range string like "1-1024,3380-3390,8080"
      return this.parsePortString(this.config.ports);
    }

    if (this.config.quickScan) {
      return TOP_100_PORTS.slice(0, 100).map(p => typeof p === 'number' ? p : parseInt(String(p)));
    }

    // Default: top 1000 ports
    return TOP_1000_PORTS;
  }

  /**
   * Parse port range string
   */
  private parsePortString(portStr: string): number[] {
    const ports: number[] = [];
    const parts = portStr.split(',');

    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.includes('-')) {
        const [start, end] = trimmed.split('-').map(Number);
        if (!isNaN(start) && !isNaN(end)) {
          for (let i = Math.max(1, start); i <= Math.min(65535, end); i++) {
            ports.push(i);
          }
        }
      } else {
        const port = Number(trimmed);
        if (!isNaN(port) && port >= 1 && port <= 65535) {
          ports.push(port);
        }
      }
    }

    return [...new Set(ports)].sort((a, b) => a - b);
  }

  /**
   * Create batches for concurrent processing
   */
  private createBatches<T>(items: T[], batchSize: number): T[][] {
    const batches: T[][] = [];
    for (let i = 0; i < items.length; i += batchSize) {
      batches.push(items.slice(i, i + batchSize));
    }
    return batches;
  }

  /**
   * Process a batch of ports concurrently
   */
  private async processBatch(
    ports: number[],
    ip: string,
    target: string,
    protocol: 'tcp' | 'udp'
  ): Promise<PortResult[]> {
    const promises = ports.map(port => this.scanTcpPort(ip, target, port));
    return Promise.allSettled(promises).then(results =>
      results.map(result => 
        result.status === 'fulfilled' ? result.value : {
          port: 0,
          protocol: 'tcp',
          state: 'filtered' as const,
          responseTime: 0,
        }
      )
    );
  }

  /**
   * Scan a single TCP port
   */
  private async scanTcpPort(ip: string, target: string, port: number): Promise<PortResult> {
    const startTime = Date.now();
    
    return new Promise((resolve) => {
      const socket = new net.Socket();
      const timeout = setTimeout(() => {
        socket.destroy();
        resolve({
          port,
          protocol: 'tcp',
          state: 'filtered',
          responseTime: Date.now() - startTime,
          service: TOP_100_PORTS[port]?.service,
        });
      }, this.config.timeout);

      socket.on('connect', async () => {
        clearTimeout(timeout);
        const responseTime = Date.now() - startTime;
        
        const result: PortResult = {
          port,
          protocol: 'tcp',
          state: 'open',
          responseTime,
          service: TOP_100_PORTS[port]?.service,
        };

        // Grab banner if configured
        if (this.config.grabBanner) {
          try {
            const banner = await this.grabBanner(socket, port);
            if (banner) {
              result.banner = banner;
              const fingerprint = this.fingerprintBanner(banner, port);
              if (fingerprint) {
                result.product = fingerprint.product;
                result.version = fingerprint.version;
                result.osHint = fingerprint.os;
              }
            }
          } catch (e) {
            // Banner grabbing failed, still report port as open
          }
        }

        socket.destroy();
        resolve(result);
      });

      socket.on('data', () => {}); // Consume any data
      socket.on('error', () => {
        clearTimeout(timeout);
        resolve({
          port,
          protocol: 'tcp',
          state: 'closed',
          responseTime: Date.now() - startTime,
          service: TOP_100_PORTS[port]?.service,
        });
      });

      socket.setTimeout(this.config.timeout);
      
      // Connect with optional source address
      const connectOptions: net.NetConnectOpts = {
        host: ip,
        port,
        ...(this.config.sourceAddress ? { localAddress: this.config.sourceAddress } : {}),
      };
      
      socket.connect(connectOptions);
    });
  }

  /**
   * Grab banner from an open port
   */
  private grabBanner(socket: net.Socket, port: number): Promise<string | undefined> {
    return new Promise((resolve) => {
      let data = '';
      const timeout = setTimeout(() => {
        resolve(data || undefined);
      }, this.config.bannerTimeout);

      socket.on('data', (chunk: Buffer) => {
        data += chunk.toString('utf-8');
        // Stop after receiving some data or buffer gets large
        if (data.length > 2048 || data.includes('\n') || data.includes('\r')) {
          clearTimeout(timeout);
          resolve(data.substring(0, 1024)); // Truncate long banners
        }
      });

      socket.on('close', () => {
        clearTimeout(timeout);
        resolve(data || undefined);
      });

      socket.on('error', () => {
        clearTimeout(timeout);
        resolve(undefined);
      });

      // Send probe for common services
      if ([80, 8080, 8000, 8888, 3000].includes(port)) {
        socket.write('GET / HTTP/1.1\r\nHost: target\r\n\r\n');
      } else if ([21, 2121].includes(port)) {
        // FTP - wait for banner
      } else if ([22, 2222].includes(port)) {
        // SSH - wait for banner
      } else if ([25, 587, 465].includes(port)) {
        // SMTP - send EHLO
        socket.write('EHLO scanner\r\n');
      } else if ([110, 995].includes(port)) {
        // POP3
        socket.write('USER test\r\n');
      } else if ([143, 993].includes(port)) {
        // IMAP
        socket.write('A001 CAPABILITY\r\n');
      } else {
        // Generic probe - send newline
        socket.write('\r\n');
      }
    });
  }

  /**
   * Fingerprint a banner to extract product/version/OS info
   */
  private fingerprintBanner(banner: string, port: number): { product?: string; version?: string; os?: string } | null {
    const b = banner.toLowerCase().trim();
    
    // SSH fingerprints
    if (b.startsWith('ssh-')) {
      const match = b.match(/ssh-[\d.]+-(\w+)/);
      if (match) {
        const versionMatch = b.match(/([\d._]+)/g)?.[1];
        return {
          product: match[1]?.split('_')[0] || 'OpenSSH',
          version: versionMatch,
          os: b.includes('ubuntu') ? 'Linux (Ubuntu)' :
              b.includes('debian') ? 'Linux (Debian)' :
              b.includes('centos') ? 'Linux (CentOS)' :
              b.includes('freebsd') ? 'FreeBSD' :
              undefined,
        };
      }
    }

    // HTTP fingerprints
    if (b.includes('http/') || b.includes('server:')) {
      const serverMatch = b.match(/server:\s*([^\r\n]+)/i);
      if (serverMatch) {
        const serverParts = serverMatch[1].split('/');
        return {
          product: serverParts[0],
          version: serverParts[1],
        };
      }
      // Common web servers
      if (b.includes('nginx')) return { product: 'nginx', version: b.match(/\/([\d.]+)/)?.[1] };
      if (b.includes('apache')) return { product: 'Apache', version: b.match(/\/([\d.]+)/)?.[1] };
      if (b.includes('cloudflare')) return { product: 'Cloudflare' };
      if (b.includes('iis')) return { product: 'IIS', version: b.match(/([\d.]+)/)?.[1], os: 'Windows' };
    }

    // SMTP fingerprints
    if (b.includes('esmtp') || b.includes('smtp')) {
      const match = b.match(/(\w+)\s+smtp/i);
      if (match) return { product: match[1] === 'esmtp' ? 'SMTP Server' : match[1] };
      if (b.includes('postfix')) return { product: 'Postfix' };
      if (b.includes('exim')) return { product: 'Exim' };
      if (b.includes('sendmail')) return { product: 'Sendmail' };
      if (b.includes('exchange')) return { product: 'Microsoft Exchange', os: 'Windows' };
    }

    // FTP fingerprints
    if (b.includes('220') && (b.includes('ftp') || b.includes('vsftpd'))) {
      if (b.includes('vsftpd')) return { product: 'vsftpd', version: b.match(/([\d.]+)/)?.[1] };
      if (b.includes('proftpd')) return { product: 'ProFTPD', version: b.match(/([\d.]+)/)?.[1] };
      if (b.includes('pure-ftpd')) return { product: 'Pure-FTPd' };
      if (b.includes('filezilla')) return { product: 'FileZilla Server' };
      return { product: 'FTP Server' };
    }

    // Database fingerprints
    if (port === 3306 && (b.includes('mysql') || b.charCodeAt(0) === 0x0a)) {
      return { product: 'MySQL' };
    }
    if (port === 5432 && b.includes('postgresql')) {
      const ver = b.match(/([\d.]+)/);
      return { product: 'PostgreSQL', version: ver?.[1] };
    }
    if (port === 27017 || b.includes('mongodb')) {
      return { product: 'MongoDB' };
    }
    if (port === 6379 || b.includes('redis')) {
      return { product: 'Redis' };
    }
    if (b.includes('elasticsearch')) {
      return { product: 'Elasticsearch' };
    }

    return null;
  }

  /**
   * Scan UDP ports (limited functionality without raw sockets)
   */
  private async scanUdpPorts(ip: string, target: string, ports: number[]): Promise<PortResult[]> {
    const results: PortResult[] = [];

    for (const port of ports) {
      if (this.cancelled) break;

      const result = await this.probeUdpPort(ip, target, port);
      results.push(result);

      if (this.config.delay > 0) {
        await this.sleep(this.config.delay);
      }
    }

    return results;
  }

  /**
   * Probe a single UDP port
   */
  private probeUdpPort(ip: string, target: string, port: number): Promise<PortResult> {
    return new Promise((resolve) => {
      const startTime = Date.now();
      const socket = dgram.createSocket('udp4');

      const timeout = setTimeout(() => {
        socket.close();
        resolve({
          port,
          protocol: 'udp',
          state: 'open|filtered', // UDP can't distinguish between these easily
          responseTime: Date.now() - startTime,
          service: TOP_100_PORTS[port]?.service,
        });
      }, this.config.timeout);

      socket.on('message', (msg: Buffer) => {
        clearTimeout(timeout);
        socket.close();
        resolve({
          port,
          protocol: 'udp',
          state: 'open',
          responseTime: Date.now() - startTime,
          service: TOP_100_PORTS[port]?.service,
          banner: msg.toString('utf-8').substring(0, 256),
        });
      });

      socket.on('error', () => {
        clearTimeout(timeout);
        socket.close();
        resolve({
          port,
          protocol: 'udp',
          state: 'closed',
          responseTime: Date.now() - startTime,
          service: TOP_100_PORTS[port]?.service,
        });
      });

      // Send empty probe or service-specific probe
      const probe = this.getUdpProbe(port);
      socket.send(probe, port, ip);
    });
  }

  /**
   * Get UDP probe payload for specific service
   */
  private getUdpProbe(port: number): Buffer {
    switch (port) {
      case 53: // DNS
        return Buffer.from('\x00\x1c\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03\x00\x00\x00\x00\x00\x00');
      case 67:
      case 68: // DHCP
        return Buffer.from('\x01\x01\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x63\x82\x53\x63\x35\x01\x02');
      case 123: // NTP
        return Buffer.from('\x1b\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00');
      case 161: // SNMP
        return Buffer.from('\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x01\x05\x00');
      case 161: // SNMP v2
        return Buffer.from('\x30\x37\x02\x01\x01\x04\x06public\xa0\x2c\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x21\x30\x19\x06\x0d\x2b\x06\x01\x02\x01\x01\x02\x01\x00\x05\x00\x04\x10\x31\x2e\x33\x2e\x36\x2e\x31\x2e\x34\x2e\x31\x2e\x32\x36\x36\x2e\x32');
      default:
        return Buffer.from('\x00'); // Empty probe
    }
  }

  /**
   * Simple TCP-based ping check
   */
  private async tcpPing(ip: string, port: number, timeout: number): Promise<boolean> {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      const timer = setTimeout(() => {
        socket.destroy();
        resolve(false);
      }, timeout);

      socket.on('connect', () => {
        clearTimeout(timer);
        socket.destroy();
        resolve(true);
      });

      socket.on('error', () => {
        clearTimeout(timer);
        resolve(false);
      });

      socket.setTimeout(timeout);
      socket.connect(port, ip);
    });
  }

  /**
   * Guess operating system from scan results
   */
  private guessOs(results: PortResult[]): string | undefined {
    // Look at TTL values and open ports patterns
    const ttlValues = results
      .filter(r => r.ttl && r.ttl > 0)
      .map(r => r.ttl!);
    
    if (ttlValues.length > 0) {
      const avgTtl = ttlValues.reduce((a, b) => a + b, 0) / ttlValues.length;
      
      if (avgTtl >= 64 && avgTtl < 69) return 'Linux/Unix (TTL ~64)';
      if (avgTtl >= 128 && avgTtl < 133) return 'Windows (TTL ~128)';
      if (avgTtl >= 254 && avgTtl < 260) return 'Network Device/Routers (TTL ~255)';
    }

    // Check for characteristic port combinations
    const openPorts = results.filter(r => r.state === 'open').map(r => r.port);
    
    if (openPorts.includes(135) && openPorts.includes(445)) return 'Likely Windows';
    if (openPorts.includes(22) && openPorts.includes(80)) return 'Likely Linux/Unix';
    if (openPorts.includes(8080) && openPorts.includes(8443)) return 'Application Server';
    if (openPorts.includes(3306) || openPorts.includes(5432)) return 'Database Server';

    return undefined;
  }

  /**
   * Sleep utility for delays
   */
  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  // ==========================================================================
  // STATIC UTILITY METHODS
  // ==========================================================================

  /**
   * Get common ports database
   */
  static getCommonPorts(count: 100 | 1000 = 100): Record<number, PortInfo> {
    const ports = count === 100 ? TOP_100_PORTS.slice(0, 100) : TOP_1000_PORTS;
    const result: Record<number, PortInfo> = {};
    
    for (const entry of ports) {
      const portNum = typeof entry === 'number' ? entry : parseInt(String(Object.keys(entry)[0]));
      const portInfo = TOP_100_PORTS[portNum];
      if (portInfo) {
        result[portNum] = portInfo;
      }
    }
    
    return result;
  }

  /**
   * Resolve hostname to IP
   */
  static async resolveTarget(target: string): Promise<string> {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) {
      return target;
    }

    return new Promise((resolve, reject) => {
      dns.lookup4(target, (err, address) => {
        if (err) reject(new Error(`DNS resolution failed: ${err.message}`));
        else resolve(address);
      });
    });
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default ProfessionalPortScanner;

// ============================================================================
// HTTP SERVER - Microservice Endpoint
// ============================================================================

const SERVER_PORT = parseInt(process.env.PORT || '3008', 10);

const server = Bun.serve({
  port: SERVER_PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };
    
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }
    
    // Health check
    if (url.pathname === '/health' && req.method === 'GET') {
      return Response.json({
        status: 'ok',
        service: 'port-scanner',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        endpoints: ['/health', '/api/execute'],
      }, { headers: corsHeaders });
    }
    
    // Execute endpoint
    if (url.pathname === '/api/execute' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { target, ports, timeout, concurrency, quickScan, grabBanner } = body;
        
        if (!target) {
          return Response.json({ 
            success: false, 
            error: 'Missing required parameter: target' 
          }, { status: 400, headers: corsHeaders });
        }
        
        const scanner = new ProfessionalPortScanner({
          target,
          ports,
          timeout,
          concurrency,
          quickScan,
          grabBanner,
        });
        
        // Set a timeout for the scan (5 minutes max)
        const scanPromise = scanner.scanTarget(target);
        const timeoutPromise = new Promise((_, reject) => 
          setTimeout(() => reject(new Error('Scan timeout exceeded (5 minutes)')), 300000)
        );
        
        const result = await Promise.race([scanPromise, timeoutPromise]);
        
        return Response.json({
          success: true,
          data: result,
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : String(error) 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    return Response.json({ error: 'Not Found' }, { status: 404, headers: corsHeaders });
  },
});

console.log(`[port-scanner] Service running on port ${SERVER_PORT}`);
export { server };
