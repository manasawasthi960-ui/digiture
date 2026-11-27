import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import "./App.css";

type FirewallProfile = {
  Name?: string;
  Enabled?: boolean | string;
};

type AntivirusProduct = {
  displayName?: string;
  productState?: number;
};

type AntivirusStatus = {
  success: boolean;
  products: string;
  details: string;
};

type FirewallStatus = {
  success: boolean;
  profiles: string;
  details: string;
};

type RealTimeProtectionStatus = {
  success: boolean;
  antivirus_enabled: boolean | null;
  real_time_protection_enabled: boolean | null;
  service_enabled: boolean | null;
  details: string;
};



type FileScanResult = {
  name: string;
  path: string;
  extension: string;
  size: number;
  sha256: string | null;
  status: string;
  severity: string;
  findings: string[];
};

type ScanReport = {
  success: boolean;
  scanned: number;
  skipped: number;
  results: FileScanResult[];
  details: string;
};

type PrivacyPermission = {
  category: string;
  application: string;
  access: string;
};

type PrivacyAuditStatus = {
  success: boolean;
  permissions: PrivacyPermission[];
  details: string;
};

type JunkFileCandidate = {
  name: string;
  path: string;
  size_bytes: number;
  modified_days: number;
   modified_unix_secs: number;
   sha256: string;
};

type JunkScanReport = {
  success: boolean;
  scanned_files: number;
  candidate_files: number;
  skipped_files: number;
  total_candidate_bytes: number;
  candidates: JunkFileCandidate[];
  details: string;
};

type JunkFileVerification = {
  name: string;
  path: string;
  verified: boolean;
  details: string;
};

type JunkVerificationReport = {
  success: boolean;
  verified_files: number;
  rejected_files: number;
  results: JunkFileVerification[];
  details: string;
};

type JunkCleanupFileResult = {
  name: string;
  path: string;
  moved_to_recycle_bin: boolean;
  details: string;
};

type JunkCleanupReport = {
  success: boolean;
  moved_files: number;
  failed_files: number;
  results: JunkCleanupFileResult[];
  details: string;
};

type NetworkAdapterInfo = {
  name: string;
  description: string;
  status: string;
  ipv4_addresses: string[];
  mac_address: string;
  interface_type: string;
  default_gateways: string[];
};

type ActiveConnectionInfo = {
  local_address: string;
  local_port: number;
  remote_address: string;
  remote_port: number;
  state: string;
  owning_process_id: number;
  process_name: string | null;
};

type ActiveConnectionsReport = {
  success: boolean;
  connections: ActiveConnectionInfo[];
  details: string;
};

type IPConfigurationInfo = {
  adapter_name: string;
  interface_index: number;
  ipv4_addresses: string[];
  ipv4_prefix_lengths: number[];
  ipv6_addresses: string[];
  ipv6_prefix_lengths: number[];
  default_gateways: string[];
  dhcp_ipv4_enabled: boolean | null;
  dhcp_ipv6_enabled: boolean | null;
  dhcp_server: string | null;
};

type IPConfigurationReport = {
  success: boolean;
  configurations: IPConfigurationInfo[];
  details: string;
};

type DNSAdapterInfo = {
  adapter_name: string;
  interface_index: number;
  dns_servers: string[];
  connection_specific_suffix: string | null;
};

type DNSAuditReport = {
  success: boolean;
  adapters: DNSAdapterInfo[];
  details: string;
};

type WiFiSecurityInfo = {
  interface_name: string;
  state: string;
  ssid: string;
  authentication: string;
  cipher: string;
  signal: string;
  radio_type: string;
};

type WiFiSecurityReport = {
  success: boolean;
  networks: WiFiSecurityInfo[];
  details: string;
};

type NetworkFinding = {
  title: string;
  description: string;
  severity: string;
  confidence: string;
  source: string;
  evidence: string[];
  recommendation: string;
};

type NetworkDetectionReport = {
  success: boolean;
  total_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  findings: NetworkFinding[];
  details: string;
};

type StartupEntry = {
  name: string | null;
  command: string | null;
  location: string | null;
  user: string | null;
};

type StartupInspectionReport = {
  success: boolean;
  total_entries: number;
  entries: StartupEntry[];
  details: string;
};

type StartupFolderEntry = {
  name: string;
  path: string;
  extension: string;
  folder_type: string;
};

type StartupFolderReport = {
  success: boolean;
  total_entries: number;
  entries: StartupFolderEntry[];
  details: string;
};

type RegistryStartupEntry = {
  name: string;
  command: string;
  registry_path: string;
  scope: string;
};

type RegistryStartupReport = {
  success: boolean;
  total_entries: number;
  entries: RegistryStartupEntry[];
  details: string;
};

type StartupFinding = {
  name: string;
  command: string;
  source: string;
  severity: string;
  confidence: string;
  reasons: string[];
  recommendation: string;
};

type StartupDetectionReport = {
  success: boolean;
  total_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  findings: StartupFinding[];
  details: string;
};

type DashboardFinding = {
  name: string;
  path: string;
  severity: string;
  findings: string[];
};

type NetworkAuditReport = {
  success: boolean;
  adapters: NetworkAdapterInfo[];
  details: string;
};

function App() {
  const [checking, setChecking] = useState(false);
  const [firewall, setFirewall] = useState<FirewallStatus | null>(null);
  const [error, setError] = useState("");

  const [checkingAntivirus, setCheckingAntivirus] = useState(false);
  const [antivirus, setAntivirus] = useState<AntivirusStatus | null>(null);
  const [antivirusError, setAntivirusError] = useState("");

  const [checkingProtection, setCheckingProtection] = useState(false);
  const [protection, setProtection] = useState<RealTimeProtectionStatus | null>(null);
  const [protectionError, setProtectionError] = useState("");

  const [checkingAll, setCheckingAll] = useState(false);
  const [scanningFiles, setScanningFiles] = useState(false);
  const [selectedPath, setSelectedPath] = useState("");
  const [scanReport, setScanReport] = useState<ScanReport | null>(null);
  const [scanError, setScanError] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [privacyAudit, setPrivacyAudit] = useState<PrivacyAuditStatus | null>(null);
const [privacyAuditing, setPrivacyAuditing] = useState(false);
const [privacyError, setPrivacyError] = useState("");
const [junkReport, setJunkReport] = useState<JunkScanReport | null>(null);
const [junkScanning, setJunkScanning] = useState(false);
const [junkError, setJunkError] = useState("");
const [junkVerification, setJunkVerification] =
  useState<JunkVerificationReport | null>(null);
  const [junkCleanup, setJunkCleanup] = useState<JunkCleanupReport | null>(null);
const [junkCleaning, setJunkCleaning] = useState(false);
const [junkCleanupError, setJunkCleanupError] = useState("");
const [showFinalCleanupConfirmation, setShowFinalCleanupConfirmation] = useState(false);

const [junkVerifying, setJunkVerifying] = useState(false);

const [junkVerificationError, setJunkVerificationError] = useState("");
const [selectedJunkFiles, setSelectedJunkFiles] = useState<string[]>([]);
const [showCleanupReview, setShowCleanupReview] = useState(false);
const [networkReport, setNetworkReport] =
  useState<NetworkAuditReport | null>(null);
  const [connectionsReport, setConnectionsReport] =
  useState<ActiveConnectionsReport | null>(null);

const [connectionsScanning, setConnectionsScanning] = useState(false);

const [connectionsError, setConnectionsError] = useState("");
const [ipConfigReport, setIpConfigReport] =
  useState<IPConfigurationReport | null>(null);

const [dnsReport, setDnsReport] =
  useState<DNSAuditReport | null>(null);
const [wifiReport, setWifiReport] =
  useState<WiFiSecurityReport | null>(null);
const [wifiScanning, setWifiScanning] = useState(false);
const [wifiError, setWifiError] = useState("");

const [networkDetectionReport, setNetworkDetectionReport] =
  useState<NetworkDetectionReport | null>(null);

  const [startupReport, setStartupReport] =
  useState<StartupInspectionReport | null>(null);

const [startupScanning, setStartupScanning] = useState(false);

const [startupError, setStartupError] = useState("");

const [startupFolderReport, setStartupFolderReport] =
  useState<StartupFolderReport | null>(null);

const [startupFolderScanning, setStartupFolderScanning] =
  useState(false);

const [startupFolderError, setStartupFolderError] = useState("");

const [registryStartupReport, setRegistryStartupReport] =
  useState<RegistryStartupReport | null>(null);

const [registryStartupScanning, setRegistryStartupScanning] =
  useState(false);

const [registryStartupError, setRegistryStartupError] = useState("");

const [startupDetectionReport, setStartupDetectionReport] =
  useState<StartupDetectionReport | null>(null);

const [startupDetectionScanning, setStartupDetectionScanning] =
  useState(false);

const [startupDetectionError, setStartupDetectionError] = useState("");

const [networkDetectionScanning, setNetworkDetectionScanning] =
  useState(false);

const [networkDetectionError, setNetworkDetectionError] = useState("");

const [dnsScanning, setDnsScanning] = useState(false);
const [dnsError, setDnsError] = useState("");

const [ipConfigScanning, setIpConfigScanning] = useState(false);

const [ipConfigError, setIpConfigError] = useState("");

const [networkScanning, setNetworkScanning] = useState(false);

const [networkError, setNetworkError] = useState("");


const selectedJunkCandidates =
  junkReport?.candidates.filter((file) =>
    selectedJunkFiles.includes(file.path)
  ) ?? [];

const selectedJunkBytes = selectedJunkCandidates.reduce(
  (total, file) => total + file.size_bytes,
  0
);
const threatFindings: DashboardFinding[] =
  scanReport?.results
    .filter(
      (result) =>
        result.findings.length > 0 || result.severity === "Low"
    )
    .map((result) => ({
      name: result.name,
      path: result.path,
      severity: result.severity || "Unknown",
      findings: result.findings,
    })) ?? [];

const networkFindings: DashboardFinding[] =
  networkDetectionReport?.findings.map((finding) => ({
    name: finding.title,
    path: `Network Auditor | ${finding.source}`,
    severity: finding.severity,
    findings: [
      finding.description,
      ...finding.evidence,
      `Recommendation: ${finding.recommendation}`,
    ],
  })) ?? [];

const allFindings: DashboardFinding[] = [
  ...threatFindings,
  ...networkFindings,
];

const filteredFindings =
  severityFilter === "All"
    ? allFindings
    : allFindings.filter(
        (item) => (item.severity || "Unknown") === severityFilter
      );

async function runStartupInspection() {
  if (startupScanning) return;

  setStartupScanning(true);
  setStartupError("");
  setStartupReport(null);

  try {
    const result = await invoke<StartupInspectionReport>(
      "inspect_startup_entries"
    );

    setStartupReport(result);

    if (!result.success) {
      setStartupError(result.details);
    }
  } catch (error) {
    setStartupError(String(error));
  } finally {
    setStartupScanning(false);
  }
}

async function runStartupFolderInspection() {
  if (startupFolderScanning) return;

  setStartupFolderScanning(true);
  setStartupFolderError("");
  setStartupFolderReport(null);

  try {
    const result = await invoke<StartupFolderReport>(
      "inspect_startup_folders"
    );

    setStartupFolderReport(result);

    if (!result.success) {
      setStartupFolderError(result.details);
    }
  } catch (error) {
    setStartupFolderError(String(error));
  } finally {
    setStartupFolderScanning(false);
  }
}

async function runRegistryStartupInspection() {
  if (registryStartupScanning) return;

  setRegistryStartupScanning(true);
  setRegistryStartupError("");
  setRegistryStartupReport(null);

  try {
    const result = await invoke<RegistryStartupReport>(
      "inspect_startup_registry"
    );

    setRegistryStartupReport(result);

    if (!result.success) {
      setRegistryStartupError(result.details);
    }
  } catch (error) {
    setRegistryStartupError(String(error));
  } finally {
    setRegistryStartupScanning(false);
  }
}

async function runStartupDetection() {
  if (startupDetectionScanning) return;

  setStartupDetectionScanning(true);
  setStartupDetectionError("");
  setStartupDetectionReport(null);

  try {
    // Collect fresh startup inspection results.
    const [applications, folders, registry] = await Promise.all([
      invoke<StartupInspectionReport>("inspect_startup_entries"),
      invoke<StartupFolderReport>("inspect_startup_folders"),
      invoke<RegistryStartupReport>("inspect_startup_registry"),
    ]);

    if (!applications.success || !folders.success || !registry.success) {
      throw new Error("One or more startup inspections failed. Please inspect each section for details.");
    }

    // Update the displayed inspection reports.
    setStartupReport(applications);
    setStartupFolderReport(folders);
    setRegistryStartupReport(registry);

    // Send all collected entries to the Rust detection engine.
    const result = await invoke<StartupDetectionReport>(
      "analyze_startup_entries",
      {
        applications: applications.entries,
        folderEntries: folders.entries,
        registryEntries: registry.entries,
      }
    );

    setStartupDetectionReport(result);

    if (!result.success) {
      setStartupDetectionError(result.details);
    }
  } catch (error) {
    setStartupDetectionError(String(error));
  } finally {
    setStartupDetectionScanning(false);
  }
}

  async function checkFirewall() {
    if (checking) return;
    setChecking(true);
    setError("");

    try {
      const result = await invoke<FirewallStatus>("check_firewall_status");
      setFirewall(result);
      if (!result.success) setError(result.details || "Firewall check failed.");
    } catch (err) {
      setFirewall(null);
      setError(String(err));
    } finally {
      setChecking(false);
    }
  }



  async function checkAntivirus() {
    if (checkingAntivirus) return;
    setCheckingAntivirus(true);
    setAntivirusError("");

    try {
      const result = await invoke<AntivirusStatus>("check_antivirus_status");
      setAntivirus(result);
      if (!result.success) setAntivirusError(result.details || "Antivirus check failed.");
    } catch (err) {
      setAntivirus(null);
      setAntivirusError(String(err));
    } finally {
      setCheckingAntivirus(false);
    }
  }

  async function checkRealTimeProtection() {
    if (checkingProtection) return;
    setCheckingProtection(true);
    setProtectionError("");

    try {
      const result = await invoke<RealTimeProtectionStatus>("check_real_time_protection");
      setProtection(result);
      if (!result.success) {
        setProtectionError(result.details || "Real-time protection check failed.");
      }
    } catch (err) {
      setProtection(null);
      setProtectionError(String(err));
    } finally {
      setCheckingProtection(false);
    }
  }

  async function refreshAllChecks() {
    if (checkingAll) return;
    setCheckingAll(true);
    try {
      await Promise.all([
        checkFirewall(),
        checkAntivirus(),
        checkRealTimeProtection(),
      ]);
    } finally {
      setCheckingAll(false);
    }
  }

  async function selectFile() {
  setScanError("");

  try {
    const selected = await open({
      multiple: false,
      directory: false,
      title: "Select a file to inspect",
    });

    if (typeof selected === "string") {
      setSelectedPath(selected);
      setScanReport(null);
    }
  } catch (err) {
    setScanError(String(err));
  }
}

async function selectFolder() {
  setScanError("");

  try {
    const selected = await open({
      multiple: false,
      directory: true,
      title: "Select a folder to inspect",
    });

    if (typeof selected === "string") {
      setSelectedPath(selected);
      setScanReport(null);
    }
  } catch (err) {
    setScanError(String(err));
  }
}

async function startFileScan() {
  if (!selectedPath || scanningFiles) return;

  setScanningFiles(true);
  setScanError("");
  setScanReport(null);

  try {
    const result = await invoke<ScanReport>("scan_selected_path", {
      path: selectedPath,
    });

    setScanReport(result);

    if (!result.success) {
      setScanError(result.details || "File scan failed.");
    }
  } catch (err) {
    setScanError(String(err));
  } finally {
    setScanningFiles(false);
  }
}

async function runPrivacyAudit() {
  if (privacyAuditing) return;

  setPrivacyAuditing(true);
  setPrivacyError("");
  setPrivacyAudit(null);

  try {
    const result = await invoke<PrivacyAuditStatus>(
      "audit_privacy_permissions"
    );

    setPrivacyAudit(result);

    if (!result.success) {
      setPrivacyError(result.details || "Privacy audit failed.");
    }
  } catch (err) {
    setPrivacyAudit(null);
    setPrivacyError(String(err));
  } finally {
    setPrivacyAuditing(false);
  }
}

async function runJunkScan() {
  if (junkScanning) return;

  setJunkScanning(true);
  setJunkError("");
  setJunkReport(null);
  setSelectedJunkFiles([]);

  try {
    const result = await invoke<JunkScanReport>("scan_junk_files");

    setJunkReport(result);

    if (!result.success) {
      setJunkError(result.details || "Junk scan failed.");
    }
  } catch (err) {
    setJunkReport(null);
    setJunkError(String(err));
  } finally {
    setJunkScanning(false);
  }
}

async function verifySelectedJunkFiles() {
  if (junkVerifying || selectedJunkCandidates.length === 0) return;

  setJunkVerifying(true);
  setJunkVerificationError("");
  setJunkVerification(null);

  try {
    const result = await invoke<JunkVerificationReport>(
      "verify_junk_files",
      {
        candidates: selectedJunkCandidates,
      }
    );

    setJunkVerification(result);

    if (!result.success) {
      setJunkVerificationError(
        result.details || "File verification failed."
      );
    }
  } catch (err) {
    setJunkVerification(null);
    setJunkVerificationError(String(err));
  } finally {
    setJunkVerifying(false);
  }
}

async function runJunkCleanup() {
  if (junkCleaning || selectedJunkCandidates.length === 0) return;

  const selectedPaths = selectedJunkCandidates
    .map((file) => file.path)
    .sort();

  const verifiedPaths =
    junkVerification?.results
      .filter((result) => result.verified)
      .map((result) => result.path)
      .sort() ?? [];

  const allVerified =
    junkVerification !== null &&
    junkVerification.rejected_files === 0 &&
    junkVerification.verified_files === selectedJunkCandidates.length &&
    JSON.stringify(selectedPaths) === JSON.stringify(verifiedPaths);

  if (!allVerified) {
    setJunkCleanupError(
      "Please verify all currently selected files before cleanup."
    );
    return;
  }

  setJunkCleaning(true);
  setJunkCleanupError("");
  setJunkCleanup(null);

  try {
    const result = await invoke<JunkCleanupReport>(
      "cleanup_junk_files",
      {
        candidates: selectedJunkCandidates,
        confirmed: true,
      }
    );

    setJunkCleanup(result);
    setShowFinalCleanupConfirmation(false);

    if (!result.success) {
      setJunkCleanupError(
        result.details || "Some files could not be moved."
      );
    }
  } catch (err) {
    setJunkCleanupError(String(err));
  } finally {
    setJunkCleaning(false);
  }
}

async function runNetworkInspection() {
  if (networkScanning) return;

  setNetworkScanning(true);
  setNetworkError("");
  setNetworkReport(null);

  try {
    const result = await invoke<NetworkAuditReport>(
      "inspect_network_adapters"
    );

    setNetworkReport(result);

    if (!result.success) {
      setNetworkError(result.details || "Network inspection failed.");
    }
  } catch (error) {
    setNetworkReport(null);
    setNetworkError(String(error));
  } finally {
    setNetworkScanning(false);
  }
}

async function runConnectionsInspection() {
  if (connectionsScanning) return;

  setConnectionsScanning(true);
  setConnectionsError("");
  setConnectionsReport(null);

  try {
    const result = await invoke<ActiveConnectionsReport>(
      "inspect_active_connections"
    );

    setConnectionsReport(result);

    if (!result.success) {
      setConnectionsError(
        result.details || "Connection inspection failed."
      );
    }
  } catch (error) {
    setConnectionsReport(null);
    setConnectionsError(String(error));
  } finally {
    setConnectionsScanning(false);
  }
}

async function runIPConfigurationInspection() {
  if (ipConfigScanning) return;

  setIpConfigScanning(true);
  setIpConfigError("");
  setIpConfigReport(null);

  try {
    const result = await invoke<IPConfigurationReport>(
      "inspect_ip_configuration"
    );

    setIpConfigReport(result);

    if (!result.success) {
      setIpConfigError(
        result.details || "IP configuration inspection failed."
      );
    }
  } catch (error) {
    setIpConfigReport(null);
    setIpConfigError(String(error));
  } finally {
    setIpConfigScanning(false);
  }
}

async function runDNSInspection() {
  if (dnsScanning) return;

  setDnsScanning(true);
  setDnsError("");
  setDnsReport(null);

  try {
    const result = await invoke<DNSAuditReport>(
      "inspect_dns_configuration"
    );

    setDnsReport(result);

    if (!result.success) {
      setDnsError(
        result.details || "DNS inspection failed."
      );
    }
  } catch (error) {
    setDnsReport(null);
    setDnsError(String(error));
  } finally {
    setDnsScanning(false);
  }
}

async function runWiFiInspection() {
  if (wifiScanning) return;

  setWifiScanning(true);
  setWifiError("");
  setWifiReport(null);

  try {
    const result = await invoke<WiFiSecurityReport>(
      "inspect_wifi_security"
    );

    setWifiReport(result);

    if (!result.success) {
      setWifiError(
        result.details || "Wi-Fi security inspection failed."
      );
    }
  } catch (error) {
    setWifiReport(null);
    setWifiError(String(error));
  } finally {
    setWifiScanning(false);
  }


}

async function runNetworkDetection() {
  if (networkDetectionScanning) return;

  setNetworkDetectionScanning(true);
  setNetworkDetectionError("");
  setNetworkDetectionReport(null);

  try {
    // Collect fresh network inspection results.
    const [
      adapterResult,
      ipResult,
      dnsResult,
      wifiResult,
    ] = await Promise.all([
      invoke<NetworkAuditReport>("inspect_network_adapters"),
      invoke<IPConfigurationReport>("inspect_ip_configuration"),
      invoke<DNSAuditReport>("inspect_dns_configuration"),
      invoke<WiFiSecurityReport>("inspect_wifi_security"),
    ]);

    if (
      !adapterResult.success ||
      !ipResult.success ||
      !dnsResult.success ||
      !wifiResult.success
    ) {
      throw new Error(
        "One or more network inspections could not be completed."
      );
    }

    // Analyze the collected information.
    const result = await invoke<NetworkDetectionReport>(
      "analyze_network_configuration",
      {
        adapters: adapterResult.adapters.map((adapter) => ({
          name: adapter.name,
          status: adapter.status,
        })),

        ipConfigurations: ipResult.configurations.map((config) => ({
          adapter_name: config.adapter_name,
          interface_index: config.interface_index,
          default_gateways: config.default_gateways,
        })),

        dnsAdapters: dnsResult.adapters.map((dns) => ({
          adapter_name: dns.adapter_name,
          interface_index: dns.interface_index,
          dns_servers: dns.dns_servers,
        })),

        wifiNetworks: wifiResult.networks.map((wifi) => ({
          state: wifi.state,
          ssid: wifi.ssid,
          authentication: wifi.authentication,
          cipher: wifi.cipher,
        })),
      }
    );

    setNetworkDetectionReport(result);

    if (!result.success) {
      setNetworkDetectionError(result.details);
    }
  } catch (error) {
    setNetworkDetectionError(String(error));
  } finally {
    setNetworkDetectionScanning(false);
  }
}

function toggleJunkFileSelection(path: string) {
  setSelectedJunkFiles((previous) =>
    previous.includes(path)
      ? previous.filter((item) => item !== path)
      : [...previous, path]
  );
}

function selectAllJunkFiles() {
  setSelectedJunkFiles(
    junkReport?.candidates.map((file) => file.path) ?? []
  );
}

function clearJunkFileSelection() {
  setSelectedJunkFiles([]);
}

function openCleanupReview() {
  if (selectedJunkCandidates.length === 0) {
    return;
  }

  setShowCleanupReview(true);
}

  function getAntivirusProducts(): AntivirusProduct[] {
    if (!antivirus?.success || !antivirus.products) return [];

    try {
      const parsed: unknown = JSON.parse(antivirus.products);
      if (Array.isArray(parsed)) return parsed as AntivirusProduct[];
      if (parsed && typeof parsed === "object") return [parsed as AntivirusProduct];
      return [];
    } catch {
      return [];
    }
  }

  function getProfiles(): FirewallProfile[] {
    if (!firewall?.success || !firewall.profiles) return [];

    try {
      const parsed: unknown = JSON.parse(firewall.profiles);
      return Array.isArray(parsed)
        ? (parsed as FirewallProfile[])
        : [parsed as FirewallProfile];
    } catch {
      return [];
    }
  }

  const profiles = getProfiles();
  const antivirusProducts = getAntivirusProducts();

  const disabledCount = profiles.filter(
    (profile) => String(profile.Enabled).toLowerCase() === "false"
  ).length;

  const allChecksSuccessful =
    firewall?.success === true &&
    antivirus?.success === true &&
    protection?.success === true;

  const securityScore = allChecksSuccessful
    ? (profiles.length > 0 && profiles.every(
        (profile) => String(profile.Enabled).toLowerCase() === "true"
      ) ? 40 : 0) +
      (antivirusProducts.length > 0 ? 30 : 0) +
      (protection?.real_time_protection_enabled === true ? 30 : 0)
    : null;

  const completedChecks =
    (firewall !== null ? 1 : 0) +
    (antivirus !== null ? 1 : 0) +
    (protection !== null ? 1 : 0);

  function getFirewallSummary(): string {
    if (!firewall?.success) return "Not checked";
    if (profiles.length === 0) return "No profiles returned";
    return disabledCount > 0
      ? `${disabledCount} profile(s) disabled`
      : "All returned profiles enabled";
  }

  const isAnyChecking =
    checkingAll || checking || checkingAntivirus || checkingProtection;

  const statusText = isAnyChecking
    ? "Running diagnostics..."
    : allChecksSuccessful
    ? "All checks completed"
    : completedChecks > 0
    ? `${completedChecks} of 3 checks completed`
    : "Ready to inspect";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </div>
          <div className="brand-text">
            <span className="brand-name">Digiture</span>
            <span className="brand-badge">Digital Security</span>
          </div>
        </div>

        <p className="nav-label">Workspace</p>

        <nav className="navigation" aria-label="Main navigation">
          <button className="nav-item active" type="button">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="14" width="7" height="7" rx="1.5" />
              <rect x="3" y="14" width="7" height="7" rx="1.5" />
            </svg>
            <span>Overview</span>
          </button>

          <button className="nav-item" type="button" onClick={runNetworkInspection} disabled={networkScanning}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M5 12h14" />
              <path d="M12 5v14" />
            </svg>
            <span>Network Inspection</span>
          </button>

          <button className="nav-item" type="button" onClick={() => document.getElementById("security-results")?.scrollIntoView({ behavior: "smooth" })}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
              <line x1="12" y1="9" x2="12" y2="13" />
              <line x1="12" y1="17" x2="12.01" y2="17" />
            </svg>
            <span>Findings</span>
          </button>

          <button className="nav-item" type="button" onClick={() => document.getElementById("security-results")?.scrollIntoView({ behavior: "smooth" })}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <polyline points="9 12 11 14 15 10" />
            </svg>
            <span>Verification</span>
          </button>

          <button className="nav-item" type="button" onClick={() => document.getElementById("security-results")?.scrollIntoView({ behavior: "smooth" })}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="10" />
              <polyline points="12 6 12 12 16 14" />
            </svg>
            <span>Activity History</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="privacy-card">
            <div className="privacy-card-header">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
              <span>Read-only inspection</span>
            </div>
            <p>Checks your system without changing its security settings.</p>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace <span>/</span> <strong>Overview</strong>
          </div>
          <div className={`live-status-pill ${isAnyChecking ? "is-checking" : ""}`}>
            <span className={`status-dot ${allChecksSuccessful ? "is-success" : isAnyChecking ? "is-checking" : ""}`} />
            <span>{statusText}</span>
          </div>
        </header>

        <section className="welcome-section">
          <div className="welcome-content">
            <div className="eyebrow">Your Digital Safety Workspace</div>
            <h1>Security, made <span>clear.</span></h1>
            <p>
              Understand your device&apos;s security status, review potential
              issues, and verify improvements with zero disruption.
            </p>
          </div>
          <div className="welcome-visual" aria-hidden="true">
            <div className="shield-graphic">
              <div className="shield-ring" />
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="m9 12 2 2 4-4" />
              </svg>
            </div>
          </div>
        </section>

        <section className="notice">
          <div className="notice-icon-box" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="10" />
              <line x1="12" y1="16" x2="12" y2="12" />
              <line x1="12" y1="8" x2="12.01" y2="8" />
            </svg>
          </div>
          <div className="notice-body">
            <strong>Read-only security checks</strong>
            <p>
              Digiture reads Windows Firewall profiles, registered antivirus
              products, and Microsoft Defender real-time protection status.
              It does not change security settings. The score is an informational
              indicator based only on these checks, not a complete security assessment.
            </p>
          </div>
        </section>

        <section className="section-heading">
          <div className="section-title-row">
            <div>
              <h2>Security overview</h2>
              <p>Your device status at a glance</p>
            </div>
          </div>

          <div className="action-buttons">
            <button className="primary-button" type="button" onClick={refreshAllChecks} disabled={checkingAll}>
              <svg className={checkingAll ? "spin-icon" : ""} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67" />
              </svg>
              <span>{checkingAll ? "Refreshing all..." : "Refresh all checks"}</span>
            </button>

            <button className="secondary-button" type="button" onClick={checkFirewall} disabled={checking}>
              <svg className={checking ? "spin-icon" : ""} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="3" width="18" height="18" rx="2" />
                <path d="M3 9h18M3 15h18M9 3v6M15 9v6M9 15v6" />
              </svg>
              <span>{checking ? "Checking firewall..." : "Check firewall"}</span>
            </button>

            <button className="secondary-button" type="button" onClick={checkAntivirus} disabled={checkingAntivirus}>
              <svg className={checkingAntivirus ? "spin-icon" : ""} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
              <span>{checkingAntivirus ? "Checking antivirus..." : "Check antivirus"}</span>
            </button>

            <button className="secondary-button" type="button" onClick={checkRealTimeProtection} disabled={checkingProtection}>
              <svg className={checkingProtection ? "spin-icon" : ""} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
              </svg>
              <span>{checkingProtection ? "Checking protection..." : "Check real-time protection"}</span>
            </button>
          </div>
        </section>

        <section className="stats-grid">
          <article className="stat-card">
            <div className="stat-header">
              <span className="stat-label">Security score</span>
              <span className="stat-icon">
                <svg viewBox="0 0 24 24" fill="currentColor"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" /></svg>
              </span>
            </div>
            <div className={`stat-value ${securityScore !== null ? "accent" : ""}`}>
              {securityScore === null ? "—" : `${securityScore}%`}
            </div>
            <div className="stat-caption">
              {securityScore === null ? `${completedChecks}/3 checks returned results` : "Based on these three checks only"}
            </div>
          </article>

          <article className="stat-card">
            <div className="stat-header">
              <span className="stat-label">Security checks</span>
              <span className="stat-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
                </svg>
              </span>
            </div>
            <div className="stat-value">
              {(firewall?.success ? 1 : 0) + (antivirus?.success ? 1 : 0) + (protection?.success ? 1 : 0)}
              <span className="stat-suffix"> / 3</span>
            </div>
            <div className="stat-caption">Successful checks completed</div>
          </article>

          <article className="stat-card">
            <div className="stat-header">
              <span className="stat-label">Firewall profiles</span>
              <span className="stat-icon green">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12" /></svg>
              </span>
            </div>
            <div className="stat-value">{firewall?.success ? profiles.length : "—"}</div>
            <div className="stat-caption">Profiles reported by Windows</div>
          </article>

          <article className="stat-card">
            <div className="stat-header">
              <span className="stat-label">Firewall status</span>
              <span className={`stat-icon ${disabledCount > 0 ? "amber" : "green"}`}>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  {disabledCount > 0 ? <><circle cx="12" cy="12" r="10" /><line x1="12" y1="8" x2="12" y2="12" /><line x1="12" y1="16" x2="12.01" y2="16" /></> : <polyline points="20 6 9 17 4 12" />}
                </svg>
              </span>
            </div>
            <div className="stat-value stat-value-compact">
              {firewall?.success ? disabledCount > 0 ? `${disabledCount} disabled` : "Active" : "—"}
            </div>
            <div className="stat-caption">{getFirewallSummary()}</div>
          </article>

          <article className="stat-card">
            <div className="stat-header">
              <span className="stat-label">Antivirus products</span>
              <span className="stat-icon green">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
              </span>
            </div>
            <div className="stat-value">{antivirus?.success ? antivirusProducts.length : "—"}</div>
            <div className="stat-caption">
              {checkingAntivirus ? "Checking antivirus..." : antivirus?.success ? "Registered with Windows" : "Not checked"}
            </div>
          </article>
        </section>


        {/* THREAT SCANNER */}
<section className="checks-panel" id="threat-scanner">
  <div className="panel-heading">
    <div>
      <h3>Threat Scanner</h3>
      <p>Inspect selected files and folders for basic suspicious indicators.</p>
    </div>
    <span className="check-count">READ-ONLY</span>
  </div>

  <div style={{ padding: "20px" }}>
    <div style={{ display: "flex", gap: "12px", flexWrap: "wrap" }}>
      <button
        className="primary-button"
        type="button"
        onClick={selectFile}
        disabled={scanningFiles}
      >
        Select File
      </button>

      <button
        className="secondary-button"
        type="button"
        onClick={selectFolder}
        disabled={scanningFiles}
      >
        Select Folder
      </button>

      <button
        className="primary-button"
        type="button"
        onClick={startFileScan}
        disabled={!selectedPath || scanningFiles}
      >
        {scanningFiles ? "Scanning..." : "Start Scan"}
      </button>
    </div>

    {selectedPath && (
      <p style={{ marginTop: "16px", overflowWrap: "anywhere" }}>
        <strong>Selected path:</strong> {selectedPath}
      </p>
    )}

    {scanError && (
      <div className="notice error-notice" role="alert">
        <div className="notice-body">
          <strong>Scanner error</strong>
          <p>{scanError}</p>
        </div>
      </div>
    )}

    {scanReport && (
      <div style={{ marginTop: "24px" }}>
        <h4>Scan Results</h4>

        <p>
          Files inspected: <strong>{scanReport.scanned}</strong>
          {" · "}
          Skipped: <strong>{scanReport.skipped}</strong>
        </p>

        <p>{scanReport.details}</p>

        {scanReport.results.map((file, index) => (
          <article
            className="check-row"
            key={`${file.path}-${index}`}
            style={{ alignItems: "flex-start" }}
          >
            <div className="check-info">
              <strong>{file.name}</strong>

              <p>Size: {(file.size / 1024).toFixed(2)} KB</p>

              <p>Extension: {file.extension || "None"}</p>

<p>
  <strong>Status:</strong> {file.status}
</p>

<p>
  <strong>Severity:</strong>{" "}
  <span
    style={{
      display: "inline-block",
      padding: "4px 10px",
      borderRadius: "6px",
      fontWeight: 700,
      backgroundColor:
        file.severity === "High"
          ? "#fee2e2"
          : file.severity === "Medium"
          ? "#fef3c7"
          : file.severity === "Unknown"
          ? "#e5e7eb"
          : "#dcfce7",
      color:
        file.severity === "High"
          ? "#b91c1c"
          : file.severity === "Medium"
          ? "#92400e"
          : file.severity === "Unknown"
          ? "#374151"
          : "#166534",
    }}
  >
    {file.severity}
  </span>
</p>
              {file.sha256 && (
                <p style={{ overflowWrap: "anywhere" }}>
                  SHA-256: {file.sha256}
                </p>
              )}

              {file.findings.length > 0 && (
                <ul>
                  {file.findings.map((finding, findingIndex) => (
                    <li key={findingIndex}>{finding}</li>
                  ))}
                </ul>
              )}
            </div>
          </article>
        ))}
      </div>
    )}
  </div>

  <div className="panel-footer">
    <span className="footer-dot" />
    Read-only inspection. No files are deleted, modified, or quarantined.
    Heuristic findings are not confirmed malware detections.
  </div>

  </section>

{/* FINDINGS DASHBOARD */}
<section className="checks-panel" id="findings-dashboard">
  <div className="panel-heading">
    <div>
      <h3>Findings Dashboard</h3>
      <p>Review suspicious indicators identified during your scans.</p>
    </div>

    <span className="check-count">
      {allFindings.length} findings
    </span>
  </div>

  <div style={{ padding: "20px" }}>

    {/* SEVERITY FILTERS */}
    <div
      style={{
        display: "flex",
        gap: "10px",
        flexWrap: "wrap",
        marginBottom: "24px",
      }}
    >
      {["All", "High", "Medium", "Low", "Unknown"].map((level) => (
        <button
          key={level}
          type="button"
          className={
            severityFilter === level
              ? "primary-button"
              : "secondary-button"
          }
          onClick={() => setSeverityFilter(level)}
        >
          {level}
          {level === "All"
            ? ` (${allFindings.length})`
            : ` (${allFindings.filter(
                (item) => (item.severity || "Unknown") === level
              ).length})`}
        </button>
      ))}
    </div>

    {/* FINDINGS LIST */}
    {filteredFindings.length > 0 ? (
      filteredFindings.map((file, index) => (
        <article
          className="check-row"
          key={`${file.path}-${index}`}
          style={{
            alignItems: "flex-start",
            marginBottom: "14px",
          }}
        >
          <div className="check-info">
            <strong>{file.name}</strong>

            <p style={{ overflowWrap: "anywhere" }}>
              <strong>Location:</strong> {file.path}
            </p>

            <p>
              <strong>Severity:</strong>{" "}
              <span
                style={{
                  fontWeight: 700,
                  color:
                    file.severity === "High"
                      ? "#dc2626"
                      : file.severity === "Medium"
                      ? "#d97706"
                      : file.severity === "Unknown"
                      ? "#6b7280"
                      : "#16a34a",
                }}
              >
                {file.severity || "Unknown"}
              </span>
            </p>

            <strong>Why it was flagged:</strong>

            <ul>
              {file.findings.map((finding, findingIndex) => (
                <li key={findingIndex}>{finding}</li>
              ))}
            </ul>
          </div>
        </article>
      ))
    ) : (
      <div className="panel-footer">
        <span className="footer-dot" />
        {scanReport
          ? "No findings match this severity filter."
          : "Run a Threat Scanner scan to populate your findings dashboard."}
      </div>
    )}

  </div>

  <div className="panel-footer">
    <span className="footer-dot" />
    Findings are heuristic indicators, not confirmed malware detections.
    Review each result before taking action.
  </div>
</section>

{/* PRIVACY AUDITOR */}
<section className="checks-panel" id="privacy-auditor">
  <div className="panel-heading">
    <div>
      <h3>Privacy Auditor</h3>
      <p>
        Review Windows permission records for Camera, Microphone and Location.
      </p>
    </div>

    <span className="check-count">READ-ONLY</span>
  </div>

  <div style={{ padding: "20px" }}>
    <button
      className="primary-button"
      type="button"
      onClick={runPrivacyAudit}
      disabled={privacyAuditing}
    >
      {privacyAuditing ? "Auditing permissions..." : "Run Privacy Audit"}
    </button>

    {privacyError && (
      <div className="notice error-notice" role="alert">
        <div className="notice-body">
          <strong>Privacy audit failed</strong>
          <p>{privacyError}</p>
        </div>
      </div>
    )}

    {privacyAudit && (
      <div style={{ marginTop: "24px" }}>
        <h4>Permission Records</h4>

        <p>
          Records retrieved:{" "}
          <strong>{privacyAudit.permissions.length}</strong>
        </p>

        <p>{privacyAudit.details}</p>

        {privacyAudit.permissions.length > 0 ? (
          privacyAudit.permissions.map((permission, index) => (
            <article
              className="check-row"
              key={`${permission.category}-${permission.application}-${index}`}
              style={{ alignItems: "flex-start" }}
            >
              <div className="check-info">
                <strong>{permission.category}</strong>
                <p>
                  <strong>Application:</strong> {permission.application}
                </p>
                <p>
                  <strong>Recorded access:</strong> {permission.access}
                </p>
              </div>
            </article>
          ))
        ) : (
          <p>No permission records were returned by Windows.</p>
        )}
      </div>
    )}
  </div>

  <div className="panel-footer">
    <span className="footer-dot" />
    Read-only registry inspection. These records may not represent every
    installed application or prove that an application is currently using a
    permission.
  </div>
</section>

<section className="checks-panel" id="junk-cleaner">
  <div className="panel-header">
    <div>
      <h2>Junk Cleaner</h2>
      <p>Find old temporary files taking up storage space.</p>
    </div>

    <button
      onClick={runJunkScan}
      disabled={junkScanning}
    >
      {junkScanning ? "Scanning..." : "Scan Temporary Files"}
    </button>
  </div>

  <p>
    Read-only scan · Current user's temporary folder · Files older
    than 7 days
  </p>

  {junkError && (
    <p role="alert">{junkError}</p>
  )}

  {junkReport && (
    <>
      <div>
        <div className="junk-summary-grid">
  <div className="junk-stat-card">
    <span>Files Inspected</span>
    <h3>{junkReport.scanned_files}</h3>
  </div>

  <div className="junk-stat-card">
    <span>Potential Candidates</span>
    <h3>{junkReport.candidate_files}</h3>
  </div>

  <div className="junk-stat-card">
    <span>Skipped Entries</span>
    <h3>{junkReport.skipped_files}</h3>
  </div>

  <div className="junk-stat-card">
    <span>Potential Storage</span>
    <h3>
      {(junkReport.total_candidate_bytes / (1024 * 1024)).toFixed(2)} MB
    </h3>
  </div>
</div>
      </div>

      <div className="junk-selection-summary">

        <div className="junk-selection-actions">
  <button
    onClick={selectAllJunkFiles}
    disabled={!junkReport || junkReport.candidates.length === 0}
  >
    Select All
  </button>

  <button
    onClick={clearJunkFileSelection}
    disabled={selectedJunkFiles.length === 0}
  >
    Clear Selection
  </button>

  <button
  onClick={openCleanupReview}
  disabled={selectedJunkFiles.length === 0}
>
  Review Selected Files ({selectedJunkFiles.length})
</button>
</div>


  <div>
    <span>Selected Files</span>
    <h3>{selectedJunkCandidates.length}</h3>
  </div>

  <div>
    <span>Selected Storage</span>
    <h3>
      {(selectedJunkBytes / (1024 * 1024)).toFixed(2)} MB
    </h3>
  </div>
</div>

      <p>{junkReport.details}</p>

      {showCleanupReview && (
  <div className="junk-review-panel">
    <h3>Cleanup Review</h3>

    <p>
      Review the files you selected before taking any action.
    </p>

    <div className="junk-review-summary">
      <p>
        Selected Files: {selectedJunkCandidates.length}
      </p>

      <p>
        Selected Storage:
        {" "}
        {(selectedJunkBytes / (1024 * 1024)).toFixed(2)} MB
      </p>
    </div>

    {selectedJunkCandidates.map((file) => (
      <div key={file.path} className="junk-review-file">
        <h4>{file.name}</h4>
        <p>{file.path}</p>
        <p>
          Size: {(file.size_bytes / 1024).toFixed(2)} KB
        </p>
      </div>
    ))}

    <p>
      ⚠️ No files have been deleted. This is a review-only screen.
    </p>

    <button
  className="primary-button"
  onClick={verifySelectedJunkFiles}
  disabled={junkVerifying || selectedJunkCandidates.length === 0}
>
  {junkVerifying ? "Verifying Files..." : "Verify Selected Files"}
</button>

{junkVerificationError && (
  <div className="error-message">
    {junkVerificationError}
  </div>
)}

{junkVerification && (
  <div className="junk-verification-results">
    <h3>File Verification Results</h3>

    <p>{junkVerification.details}</p>

    <div className="junk-review-summary">
      <div>
        <strong>{junkVerification.verified_files}</strong>
        <span>Verified Files</span>
      </div>

      <div>
        <strong>{junkVerification.rejected_files}</strong>
        <span>Rejected Files</span>
      </div>
    </div>

    {junkVerification.results.map((file) => (
      <div
        key={file.path}
        className="junk-review-file"
      >
        <strong>{file.name}</strong>

        <p>
          Status: {file.verified ? "Verified" : "Rejected"}
        </p>

        <p>{file.details}</p>

        {junkVerification.verified_files === selectedJunkCandidates.length &&
  junkVerification.rejected_files === 0 &&
  selectedJunkCandidates.length > 0 && (
    <div className="cleanup-confirmation">
      <h3>Ready for Cleanup</h3>

      <p>
        All {selectedJunkCandidates.length} selected files have passed
        verification.
      </p>

      <button
        onClick={() => {
          setJunkCleanupError("");
          setJunkCleanup(null);
          setShowFinalCleanupConfirmation(true);
        }}
      >
        Review Recycle Bin Action
      </button>
    </div>
  )}

{showFinalCleanupConfirmation && (
  <div className="cleanup-confirmation">
    <h3>Confirm Cleanup</h3>

    <p>
      You are about to move {selectedJunkCandidates.length} files to the
      Windows Recycle Bin.
    </p>

    <p>
      This is not a permanent deletion. No automatic permanent-delete
      fallback will be used.
    </p>

    <p>Please review carefully before proceeding.</p>

    <button
      onClick={() => setShowFinalCleanupConfirmation(false)}
      disabled={junkCleaning}
    >
      Cancel
    </button>

    <button
      onClick={runJunkCleanup}
      disabled={junkCleaning}
    >
      {junkCleaning ? "Moving Files..." : "Confirm & Move to Recycle Bin"}
    </button>
  </div>
)}

{junkCleanupError && (
  <p className="error-message">{junkCleanupError}</p>
)}

{junkCleanup && (
  <div className="cleanup-results">
    <h3>Cleanup Results</h3>

    <p>{junkCleanup.details}</p>

    <div>
      <strong>Moved to Recycle Bin:</strong>{" "}
      {junkCleanup.moved_files}
    </div>

    <div>
      <strong>Failed:</strong>{" "}
      {junkCleanup.failed_files}
    </div>

    {junkCleanup.results.map((result, index) => (
      <div key={`${result.path}-${index}`}>
        <strong>{result.name}</strong>

        <p>
          Status:{" "}
          {result.moved_to_recycle_bin
            ? "Moved to Recycle Bin"
            : "Not moved"}
        </p>

        <p>{result.details}</p>
      </div>
    ))}

    <button
      onClick={runJunkScan}
      disabled={junkScanning || junkCleaning}
    >
      Rescan Temporary Files
    </button>
  </div>
)}


      </div>


    ))}
  </div>
)}

    <button onClick={() => setShowCleanupReview(false)}>
      Back to Scanner
    </button>
  </div>
)}

      {junkReport.candidates.length > 0 ? (
        <div>
          {junkReport.candidates.map((file, index) => (
            <div key={`${file.path}-${index}`}
             className="junk-file-card"
             >
              <label className="junk-file-select">
  <input
    type="checkbox"
    checked={selectedJunkFiles.includes(file.path)}
    onChange={() => toggleJunkFileSelection(file.path)}
  />
  Select this file
</label>
              <h3>{file.name}</h3>
              <p>{file.path}</p>
              <p>Last modified: {file.modified_days} days ago</p>
              <p>
                Size: {(file.size_bytes / 1024).toFixed(2)} KB
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p>No potential cleanup candidates were found.</p>
      )}
    </>
  )}

  <p>
    ⚠️ These are only potential cleanup candidates. Some files may
    still be required by running applications. Digiture has not
    deleted or modified any files.
  </p>
</section>

{/* STARTUP INSPECTOR */}
<section className="checks-panel" id="startup-inspector">

  <div className="panel-heading">
    <div>
      <h2>Startup Inspector</h2>
      <p>
        Review applications and commands configured to run when Windows starts.
      </p>
    </div>

    <button
      onClick={runStartupInspection}
      disabled={startupScanning}
    >
      {startupScanning ? "Inspecting..." : "Inspect Startup"}
    </button>
  </div>

  {startupError && (
    <div className="notice error-notice" role="alert">
      <strong>Startup inspection failed</strong>
      <p>{startupError}</p>
    </div>
  )}

  {startupReport?.success && (
    <div className="firewall-results">

      <h3>Detected Startup Applications</h3>

      <p>
        Total startup entries: {startupReport.total_entries}
      </p>

      {startupReport.entries.length > 0 ? (
        startupReport.entries.map((entry, index) => (
          <article
            className="detail-row"
            key={`${entry.name}-${index}`}
          >
            <div className="check-info">

              <strong>{entry.name || "Unnamed application"}</strong>

              <p>
                <strong>Launch Command:</strong>{" "}
                {entry.command || "Not available"}
              </p>

              <p>
                <strong>Startup Location:</strong>{" "}
                {entry.location || "Not available"}
              </p>

              <p>
                <strong>User:</strong>{" "}
                {entry.user || "Not available"}
              </p>

            </div>
          </article>
        ))
      ) : (
        <p>No startup entries were reported.</p>
      )}

      <div className="panel-footer">
        <span className="footer-dot" />
        Startup inspection is read-only. No applications or startup settings
        have been modified.
      </div>

    </div>
  )}

  {/* STARTUP FOLDER INSPECTION */}
  <div className="panel-divider" style={{ marginTop: "24px" }} />

  <div className="panel-heading">
    <div>
      <h3>Startup Folder Inspection</h3>
      <p>
        Inspect files configured to launch automatically through Windows
        startup folders.
      </p>
    </div>

    <button
      onClick={runStartupFolderInspection}
      disabled={startupFolderScanning}
    >
      {startupFolderScanning
        ? "Inspecting..."
        : "Inspect Startup Folders"}
    </button>
  </div>

  {startupFolderError && (
    <div className="notice error-notice" role="alert">
      <strong>Startup folder inspection failed</strong>
      <p>{startupFolderError}</p>
    </div>
  )}

  {startupFolderReport?.success && (
    <div className="firewall-results">

      <h3>Detected Startup Folder Files</h3>

      <p>
        Total files: {startupFolderReport.total_entries}
      </p>

      {startupFolderReport.entries.length > 0 ? (
        startupFolderReport.entries.map((entry, index) => (
          <article
            className="detail-row"
            key={`${entry.path}-${index}`}
          >
            <div className="check-info">

              <strong>{entry.name}</strong>

              <p>
                <strong>Full Path:</strong> {entry.path}
              </p>

              <p>
                <strong>Extension:</strong>{" "}
                {entry.extension || "No extension"}
              </p>

              <p>
                <strong>Folder Type:</strong> {entry.folder_type}
              </p>

            </div>
          </article>
        ))
      ) : (
        <p>No files were found in the inspected startup folders.</p>
      )}

      <div className="panel-footer">
        <span className="footer-dot" />
        Read-only inspection. No startup files were opened, executed,
        deleted or modified.
      </div>

    </div>
  )}

{/* REGISTRY STARTUP INSPECTION */}
<div className="firewall-results">
  <div className="panel-heading">
    <div>
      <h3>Registry Startup Inspection</h3>
      <p>
        Inspect Windows Registry locations that configure applications
        to run during startup.
      </p>
    </div>

    <button
      onClick={runRegistryStartupInspection}
      disabled={registryStartupScanning}
    >
      {registryStartupScanning
        ? "Inspecting..."
        : "Inspect Registry"}
    </button>
  </div>

  {registryStartupError && (
    <div className="notice error-notice" role="alert">
      <strong>Registry inspection failed</strong>
      <p>{registryStartupError}</p>
    </div>
  )}

  {registryStartupReport?.success && (
    <>
      <h3>Detected Registry Startup Entries</h3>

      <p>
        Total Registry entries: {registryStartupReport.total_entries}
      </p>

      {registryStartupReport.entries.length > 0 ? (
        registryStartupReport.entries.map((entry, index) => (
          <article
            className="detail-row"
            key={`${entry.registry_path}-${entry.name}-${index}`}
          >
            <div className="check-info">
              <strong>{entry.name}</strong>

              <p>
                <strong>Launch Command:</strong>{" "}
                {entry.command || "Not available"}
              </p>

              <p>
                <strong>Registry Location:</strong>{" "}
                {entry.registry_path}
              </p>

              <p>
                <strong>Scope:</strong> {entry.scope}
              </p>
            </div>
          </article>
        ))
      ) : (
        <p>No Registry startup entries were reported.</p>
      )}

      <div className="panel-footer">
        <span className="footer-dot" />
        Registry inspection is read-only. No Registry keys or values
        have been modified.
      </div>
    </>
  )}
</div>

{/* STARTUP SUSPICIOUS ENTRY DETECTION */}
<div className="firewall-results">
  <div className="panel-heading">
    <div>
      <h3>Suspicious Startup Detection</h3>
      <p>
        Analyse startup applications, folders and Registry entries
        for potentially suspicious behaviour.
      </p>
    </div>

    <button
      onClick={runStartupDetection}
      disabled={startupDetectionScanning}
    >
      {startupDetectionScanning
        ? "Analysing..."
        : "Analyse Startup Entries"}
    </button>
  </div>

  {startupDetectionError && (
    <div className="notice error-notice" role="alert">
      <strong>Startup analysis failed</strong>
      <p>{startupDetectionError}</p>
    </div>
  )}

  {startupDetectionReport?.success && (
    <>
      <h3>Analysis Results</h3>

      <div className="startup-info-banner">
  <strong>How Digiture analyses startup entries</strong>
  <p>
    Digiture checks startup commands for potentially suspicious
    patterns. Findings are based on predefined indicators and do
    not confirm malicious activity. Always review the application
    and its publisher before taking action.
  </p>
</div>

      <p>
        Potentially suspicious entries:{" "}
        {startupDetectionReport.total_findings}
      </p>

      <div className="security-grid">
  <article className="security-card">
    <h3>High</h3>
    <p>{startupDetectionReport.high_findings}</p>
  </article>

  <article className="security-card">
    <h3>Medium</h3>
    <p>{startupDetectionReport.medium_findings}</p>
  </article>

  <article className="security-card">
    <h3>Low</h3>
    <p>{startupDetectionReport.low_findings}</p>
  </article>
</div>

      {startupDetectionReport.findings.length > 0 ? (
        startupDetectionReport.findings.map((finding, index) => (
          <article
            className="detail-row"
            key={`${finding.source}-${finding.name}-${index}`}
          >
            <div className="check-info">
              <strong>{finding.name}</strong>

              <p>
  <strong>Severity:</strong>{" "}
  <span
    className={`startup-severity-badge startup-severity-${finding.severity.toLowerCase()}`}
  >
    {finding.severity}
  </span>
</p>

              <p>
                <strong>Confidence:</strong> {finding.confidence}
              </p>

              <p>
                <strong>Source:</strong> {finding.source}
              </p>

              <p>
                <strong>Command:</strong> {finding.command}
              </p>

              <strong>Reasons:</strong>
              <ul>
                {finding.reasons.map((reason, reasonIndex) => (
                  <li key={reasonIndex}>{reason}</li>
                ))}
              </ul>

              <p>
                <strong>Recommendation:</strong>{" "}
                {finding.recommendation}
              </p>
            </div>
          </article>
        ))
      ) : (
        <p>
          No suspicious startup patterns were detected by the
          current checks.
        </p>
      )}

      <div className="panel-footer">
        <span className="footer-dot" />
        Findings are heuristic warnings, not proof of malware.
        No startup settings were modified.
      </div>
    </>
  )}
</div>

</section>

<section className="checks-panel" id="network-auditor">

  <div className="panel-heading">
    <div>
      <h2>Network Auditor</h2>
      <p>Inspect your device's network adapters and configurations.</p>
    </div>

    <button
      onClick={runNetworkInspection}
      disabled={networkScanning}
    >
      {networkScanning ? "Inspecting..." : "Inspect Network"}
    </button>
  </div>

  {networkError && (
    <div className="notice error-notice" role="alert">
      <strong>Network inspection failed</strong>
      <p>{networkError}</p>
    </div>
  )}

  {networkReport?.success && (
    <div className="firewall-results">

      <h3>Detected Network Adapters</h3>

      {networkReport.adapters.length > 0 ? (
        networkReport.adapters.map((adapter, index) => (
          <article className="detail-row" key={`${adapter.name}-${index}`}>
            <div className="check-info">

              <strong>{adapter.name || "Unnamed adapter"}</strong>

              <p>
                Description: {adapter.description || "Not available"}
              </p>

              <p>
                Status: {adapter.status || "Unknown"}
              </p>

              <p>
                IPv4 Addresses:{" "}
                {adapter.ipv4_addresses.length > 0
                  ? adapter.ipv4_addresses.join(", ")
                  : "Not assigned"}
              </p>

              <p>
                MAC Address: {adapter.mac_address || "Not available"}
              </p>

              <p>
                Interface Type: {adapter.interface_type || "Unknown"}
              </p>

              <p>
                Default Gateway:{" "}
                {adapter.default_gateways.length > 0
                  ? adapter.default_gateways.join(", ")
                  : "Not available"}
              </p>

            </div>

            <span
              className={`check-status ${
                adapter.status.toLowerCase() === "up"
                  ? "success"
                  : "warning"
              }`}
            >
              <span className="small-dot" />
              {adapter.status || "Unknown"}
            </span>

          </article>
        ))
      ) : (
        <p>No network adapters were detected.</p>
      )}

      <p className="result-detail-note">
        Network information was retrieved in read-only mode.
        No network settings were modified.
      </p>

    </div>
  )}

  {/* Active Network Connections */}

  <div className="panel-heading">
    <div>
      <h3>Active Network Connections</h3>
      <p>Inspect active TCP connections and their associated processes.</p>
    </div>

    <button
      onClick={runConnectionsInspection}
      disabled={connectionsScanning}
    >
      {connectionsScanning ? "Inspecting..." : "Inspect Connections"}
    </button>
  </div>

  {connectionsError && (
    <div className="notice error-notice" role="alert">
      <strong>Connection inspection failed</strong>
      <p>{connectionsError}</p>
    </div>
  )}

  {connectionsReport?.success && (
    <div className="firewall-results">

      <h3>
        Detected TCP Connections ({connectionsReport.connections.length})
      </h3>

      {connectionsReport.connections.length > 0 ? (
        connectionsReport.connections.map((connection, index) => (
          <article
            className="detail-row"
            key={`${connection.local_address}-${connection.local_port}-${index}`}
          >
            <div className="check-info">

              <strong>
                {connection.process_name || "Unknown Process"}
              </strong>

              <p>
                Process ID: {connection.owning_process_id}
              </p>

              <p>
                Local Address: {connection.local_address}:{connection.local_port}
              </p>

              <p>
                Remote Address: {connection.remote_address}:{connection.remote_port}
              </p>

              <p>
                Connection State: {connection.state}
              </p>

            </div>

            <span className="check-status">
              <span className="small-dot" />
              {connection.state}
            </span>

          </article>
        ))
      ) : (
        <p>No TCP connections were detected.</p>
      )}

      <p className="result-detail-note">
        Connection information was retrieved in read-only mode.
        No connections or processes were modified.
      </p>

    </div>
 
   )}

  {/* IP Configuration Inspection */}

  <div className="panel-heading">
    <div>
      <h3>IP Configuration Inspection</h3>
      <p>Inspect IPv4, IPv6, DHCP and gateway settings.</p>
    </div>

    <button
      onClick={runIPConfigurationInspection}
      disabled={ipConfigScanning}
    >
      {ipConfigScanning ? "Inspecting..." : "Inspect IP Configuration"}
    </button>
  </div>

  {ipConfigError && (
    <div className="notice error-notice" role="alert">
      <strong>IP inspection failed</strong>
      <p>{ipConfigError}</p>
    </div>
  )}

  {ipConfigReport?.success && (
    <div className="firewall-results">

      <h3>
        Detected IP Configurations ({ipConfigReport.configurations.length})
      </h3>

      {ipConfigReport.configurations.length > 0 ? (
        ipConfigReport.configurations.map((config, index) => (
          <article
            className="detail-row"
            key={`${config.interface_index}-${index}`}
          >
            <div className="check-info">

              <strong>{config.adapter_name}</strong>

              <p>Interface Index: {config.interface_index}</p>

              <p>
                IPv4 Addresses:{" "}
                {config.ipv4_addresses.length > 0
                  ? config.ipv4_addresses.map((address, i) =>
                      `${address}/${config.ipv4_prefix_lengths[i] ?? "?"}`
                    ).join(", ")
                  : "Not assigned"}
              </p>

              <p>
                IPv6 Addresses:{" "}
                {config.ipv6_addresses.length > 0
                  ? config.ipv6_addresses.map((address, i) =>
                      `${address}/${config.ipv6_prefix_lengths[i] ?? "?"}`
                    ).join(", ")
                  : "Not assigned"}
              </p>

              <p>
                Default Gateways:{" "}
                {config.default_gateways.length > 0
                  ? config.default_gateways.join(", ")
                  : "Not available"}
              </p>

              <p>
                IPv4 DHCP:{" "}
                {config.dhcp_ipv4_enabled === null
                  ? "Unknown"
                  : config.dhcp_ipv4_enabled ? "Enabled" : "Disabled"}
              </p>

              <p>
                IPv6 DHCP:{" "}
                {config.dhcp_ipv6_enabled === null
                  ? "Unknown"
                  : config.dhcp_ipv6_enabled ? "Enabled" : "Disabled"}
              </p>

              <p>
                DHCP Server: {config.dhcp_server || "Not available"}
              </p>

            </div>
          </article>
        ))
      ) : (
        <p>No IP configurations were detected.</p>
      )}

      <p className="result-detail-note">
        IP configuration was retrieved in read-only mode.
        No network settings were modified.
      </p>

    </div>
  )}

  <div className="check-card">
  <div className="check-card-header">
    <div>
      <h3>DNS Configuration Audit</h3>
      <p>Inspect DNS servers configured on your network adapters.</p>
    </div>

    <button
      className="primary-button"
      onClick={runDNSInspection}
      disabled={dnsScanning}
    >
      {dnsScanning ? "Inspecting DNS..." : "Inspect DNS Configuration"}
    </button>
  </div>

  {dnsError && (
    <div className="error-message">
      {dnsError}
    </div>
  )}

  {dnsReport?.success && (
    <div className="network-results">
      <h4>DNS Inspection Results</h4>

      <p>
        Adapters inspected: {dnsReport.adapters.length}
      </p>

      {dnsReport.adapters.map((adapter, index) => (
        <div className="result-card" key={`${adapter.interface_index}-${index}`}>
          <h4>{adapter.adapter_name}</h4>

          <p>
            <strong>Interface Index:</strong>{" "}
            {adapter.interface_index}
          </p>

          <p><strong>DNS Servers:</strong></p>

          {adapter.dns_servers.length > 0 ? (
            <ul>
              {adapter.dns_servers.map((server, serverIndex) => (
                <li key={serverIndex}>{server}</li>
              ))}
            </ul>
          ) : (
            <p>No DNS servers reported.</p>
          )}

          <p>
            <strong>Connection-specific DNS suffix:</strong>{" "}
            {adapter.connection_specific_suffix || "Not configured"}
          </p>
        </div>
      ))}
    </div>
  )}

  <p className="security-notice">
    Read-only inspection. Digiture will not modify your DNS settings.
  </p>
</div>

<div className="check-card">
  <div className="check-card-header">
    <div>
      <h3>Wi-Fi Security Inspection</h3>
      <p>Inspect connected Wi-Fi security and encryption settings.</p>
    </div>
<div className="check-card">
  <div className="check-card-header">
    <div>
      <h3>Suspicious Configuration Detection</h3>
      <p>
        Analyze network settings for potential security concerns.
      </p>
    </div>

    <button
      className="primary-button"
      onClick={runNetworkDetection}
      disabled={networkDetectionScanning}
    >
      {networkDetectionScanning
        ? "Analyzing..."
        : "Analyze Network Configuration"}
    </button>
  </div>

  {networkDetectionError && (
    <p className="error-message">{networkDetectionError}</p>
  )}

  {networkDetectionReport && (
    <div className="network-results">
      <h4>Analysis Summary</h4>

      <p>
        Total Findings: {networkDetectionReport.total_findings}
      </p>

      <p>
        High: {networkDetectionReport.high_findings} | Medium:{" "}
        {networkDetectionReport.medium_findings} | Low:{" "}
        {networkDetectionReport.low_findings}
      </p>

      {networkDetectionReport.findings.length === 0 ? (
        <p>No potential configuration concerns were detected.</p>
      ) : (
        networkDetectionReport.findings.map((finding, index) => (
          <div className="result-card" key={index}>
            <h4>{finding.title}</h4>

            <p>{finding.description}</p>

            <p>
              <strong>Severity:</strong> {finding.severity}
            </p>

            <p>
              <strong>Confidence:</strong> {finding.confidence}
            </p>

            <p>
              <strong>Source:</strong> {finding.source}
            </p>

            <p><strong>Evidence:</strong></p>

            <ul>
              {finding.evidence.map((item, evidenceIndex) => (
                <li key={evidenceIndex}>{item}</li>
              ))}
            </ul>

            <p>
              <strong>Recommendation:</strong>{" "}
              {finding.recommendation}
            </p>
          </div>
        ))
      )}

      <p>{networkDetectionReport.details}</p>
    </div>
  )}

  <p className="security-notice">
    This analysis identifies potential configuration concerns.
    Findings are not proof of malicious activity. No network
    settings are changed.
  </p>
</div>


    <button
      className="primary-button"
      onClick={runWiFiInspection}
      disabled={wifiScanning}
    >
      {wifiScanning ? "Inspecting Wi-Fi..." : "Inspect Wi-Fi Security"}
    </button>
  </div>

  {wifiError && (
    <div className="error-message">
      {wifiError}
    </div>
  )}

  {wifiReport?.success && (
    <div className="network-results">
      <h4>Wi-Fi Inspection Results</h4>

      <p>
        Interfaces detected: {wifiReport.networks.length}
      </p>

      {wifiReport.networks.length === 0 && (
        <p>No Wi-Fi interfaces were reported by Windows.</p>
      )}

      {wifiReport.networks.map((network, index) => (
        <div className="result-card" key={`${network.interface_name}-${index}`}>
          <h4>{network.interface_name}</h4>

          <p>
            <strong>Connection Status:</strong> {network.state}
          </p>

          <p>
            <strong>Network Name (SSID):</strong> {network.ssid}
          </p>

          <p>
            <strong>Authentication:</strong> {network.authentication}
          </p>

          <p>
            <strong>Encryption Cipher:</strong> {network.cipher}
          </p>

          <p>
            <strong>Signal Strength:</strong> {network.signal}
          </p>

          <p>
            <strong>Radio Type:</strong> {network.radio_type}
          </p>
        </div>
      ))}
    </div>
  )}

  <p className="security-notice">
    Read-only inspection. Digiture will not connect to, disconnect
    from, or modify any Wi-Fi network.
  </p>
</div>

</section>




<section className="checks-panel" id="security-results">

          <div className="panel-heading">
            <div>
              <h2>Security checkup</h2>
              <p>Results from available read-only checks</p>
            </div>
            <span className="check-count">
              {(firewall?.success ? 1 : 0) + (antivirus?.success ? 1 : 0) + (protection?.success ? 1 : 0)} / 3 verified
            </span>
          </div>

          <article className="check-row">
            <div className="check-symbol" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="3" width="18" height="18" rx="2" /><path d="M3 9h18M3 15h18M9 3v6M15 9v6M9 15v6" />
              </svg>
            </div>
            <div className="check-info">
              <strong>Windows Firewall</strong>
              <p>Reads the status of Windows Firewall profiles.</p>
            </div>
            <span className={`check-status ${firewall?.success ? "success" : error ? "error" : ""}`}>
              <span className="small-dot" />
              {checking ? "Checking" : firewall?.success ? "Retrieved" : error ? "Failed" : "Not checked"}
            </span>
          </article>

          {firewall?.success && profiles.length > 0 && (
            <div className="firewall-results">
              <h3>Firewall profile results</h3>
              {profiles.map((profile, index) => {
                const enabled = String(profile.Enabled).toLowerCase() === "true";
                return (
                  <article className="detail-row" key={`${profile.Name ?? "profile"}-${index}`}>
                    <div className="check-info">
                      <strong>{profile.Name ?? `Profile ${index + 1}`}</strong>
                      <p>{enabled ? "Windows reports this profile is enabled." : "Windows reports this profile is disabled. Review this setting."}</p>
                    </div>
                    <span className={`check-status ${enabled ? "success" : "warning"}`}>
                      <span className="small-dot" />{enabled ? "Enabled" : "Disabled"}
                    </span>
                  </article>
                );
              })}
            </div>
          )}

          <article className="check-row">
            <div className="check-symbol" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>
            </div>
            <div className="check-info">
              <strong>Registered antivirus</strong>
              <p>Lists antivirus products reported by Windows Security Center. Registration alone does not confirm active real-time protection.</p>
            </div>
            <span className={`check-status ${antivirus?.success ? "success" : antivirusError ? "error" : ""}`}>
              <span className="small-dot" />
              {checkingAntivirus ? "Checking" : antivirus?.success ? "Retrieved" : antivirusError ? "Failed" : "Not checked"}
            </span>
          </article>

          {antivirus?.success && (
            <div className="firewall-results">
              <h3>Registered antivirus products</h3>
              {antivirusProducts.length > 0 ? antivirusProducts.map((product, index) => (
                <article className="detail-row" key={`${product.displayName ?? "antivirus"}-${index}`}>
                  <div className="check-info">
                    <strong>{product.displayName ?? "Unnamed antivirus product"}</strong>
                    <p>
                      Registered with Windows Security Center. Product state:{" "}
                      {typeof product.productState === "number" ? product.productState : "not provided"}.
                      This value alone does not confirm active real-time protection.
                    </p>
                  </div>
                  <span className="check-status success"><span className="small-dot" />Registered</span>
                </article>
              )) : <p>Windows returned no registered antivirus products.</p>}
              {antivirus.details && <p className="result-detail-note">{antivirus.details}</p>}
            </div>
          )}

          <article className="check-row">
            <div className="check-symbol" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2" /></svg>
            </div>
            <div className="check-info">
              <strong>Windows Defender Real-Time Protection</strong>
              <p>Checks whether Microsoft Defender reports that real-time threat monitoring is active.</p>
            </div>
            <span className={`check-status ${protection?.success ? protection.real_time_protection_enabled === true ? "success" : "warning" : protectionError ? "error" : ""}`}>
              <span className="small-dot" />
              {checkingProtection ? "Checking" : protection?.success ? protection.real_time_protection_enabled === true ? "Enabled" : protection.real_time_protection_enabled === false ? "Disabled" : "Unknown" : protectionError ? "Failed" : "Not checked"}
            </span>
          </article>

          {protection?.success && (
            <div className="firewall-results">
              <h3>Real-time protection details</h3>
              <div className="detail-row">
                <div className="check-info">
                  <strong>Antivirus engine service</strong>
                  <p>Whether Windows reports the Defender antivirus service as enabled.</p>
                </div>
                <span className={`check-status ${protection.antivirus_enabled === true ? "success" : protection.antivirus_enabled === false ? "warning" : ""}`}>
                  <span className="small-dot" />
                  {protection.antivirus_enabled === true ? "Enabled" : protection.antivirus_enabled === false ? "Disabled" : "Unknown"}
                </span>
              </div>
              <div className="detail-row">
                <div className="check-info">
                  <strong>Real-time threat monitoring</strong>
                  <p>Whether Windows reports Defender real-time protection as actively scanning.</p>
                </div>
                <span className={`check-status ${protection.real_time_protection_enabled === true ? "success" : protection.real_time_protection_enabled === false ? "warning" : ""}`}>
                  <span className="small-dot" />
                  {protection.real_time_protection_enabled === true ? "Enabled" : protection.real_time_protection_enabled === false ? "Disabled" : "Unknown"}
                </span>
              </div>
              {protection.details && <p className="result-detail-note">{protection.details}</p>}
            </div>
          )}

          {error && <div className="notice error-notice" role="alert"><strong>Firewall check failed</strong><p>{error}</p></div>}
          {antivirusError && <div className="notice error-notice" role="alert"><strong>Antivirus check failed</strong><p>{antivirusError}</p></div>}
          {protectionError && <div className="notice error-notice" role="alert"><strong>Real-time protection check failed</strong><p>{protectionError}</p></div>}

          {(firewall?.success || antivirus?.success || protection?.success) && (
            <div className="panel-footer">
              <span className="footer-dot" />
              Read-only results retrieved. No security settings were changed.
            </div>
          )}
          {!firewall && !antivirus && !protection && !error && !antivirusError && !protectionError && (
            <div className="panel-footer">
              <span className="footer-dot" />
              Select a diagnostic check above to inspect your current security status.
            </div>
          )}
        </section>

        <footer className="app-footer">
          <span>Digiture</span>
          <span>Transparency · User control · Read-only diagnostics</span>
        </footer>
      </main>
    </div>
  );



}

export default App;
