"use client";

import React, { useState, useEffect } from "react";
import {
  Shield,
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Database,
  FileText,
  Settings,
  Search,
  Server,
  AlertTriangle,
  CheckCircle2,
  Info,
  Download,
  Copy,
  RefreshCw,
  X,
  ChevronRight,
  UserCheck,
  Lock,
  ExternalLink,
  Sliders,
  AlertCircle
} from "lucide-react";

interface ScanResult {
  port: number;
  service: string;
  version: string;
  confidence: "LIMITED" | "HIGH";
  risk: "HIGH" | "MEDIUM" | "INFO" | "LOW";
  finding: string;
  recommendation: string;
  vulnerability?: {
    cve: string;
    severity: string;
    description: string;
    recommendation: string;
  } | null;
}

interface ScanResponse {
  target: string;
  start_port: number;
  end_port: number;
  scanned_ports_count: number;
  open_ports_count: number;
  duration_seconds: number;
  analytics: {
    vulnerabilities: number;
    high_risk: number;
    medium_risk: number;
    info_risk: number;
  };
  results: ScanResult[];
  report_path: string;
}

export default function SecurityAssessmentDashboard() {
  const [activeTab, setActiveTab] = useState<
    "overview" | "scans" | "findings" | "vulnerabilities" | "reports" | "settings"
  >("overview");

  // Form State
  const [targetIp, setTargetIp] = useState("127.0.0.1");
  const [startPort, setStartPort] = useState(1);
  const [endPort, setEndPort] = useState(1024);
  const [scanProfile, setScanProfile] = useState<"quick" | "standard" | "custom">("standard");
  const [maxThreads, setMaxThreads] = useState(50);
  
  // Validation / Error
  const [validationError, setValidationError] = useState<string | null>(null);

  // Scan & State
  const [isScanning, setIsScanning] = useState(false);
  const [apiConnected, setApiConnected] = useState<boolean | null>(null);
  const [scanResults, setScanResults] = useState<ScanResponse | null>(null);
  const [selectedResult, setSelectedResult] = useState<ScanResult | null>(null);
  const [searchFilter, setSearchFilter] = useState("");

  // Vulnerability lookup tab state
  const [searchSoftware, setSearchSoftware] = useState("Apache HTTP Server");
  const [searchVersion, setSearchVersion] = useState("2.4.49");
  const [searchVulnResult, setSearchVulnResult] = useState<any>(null);
  const [isSearchingVuln, setIsSearchingVuln] = useState(false);

  // Report state
  const [reportText, setReportText] = useState<string>("");
  const [isReportModalOpen, setIsReportModalOpen] = useState(false);
  const [copiedReport, setCopiedReport] = useState(false);

  const API_BASE_URL = "http://127.0.0.1:8000";

  useEffect(() => {
    checkApiHealth();
    const interval = setInterval(() => {
      checkApiHealth();
    }, 3000);
    return () => clearInterval(interval);
  }, []);

  const checkApiHealth = async (): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/`, { method: "GET" });
      if (res.ok) {
        setApiConnected(true);
        return true;
      } else {
        setApiConnected(false);
        return false;
      }
    } catch {
      setApiConnected(false);
      return false;
    }
  };

  const handleProfileSelect = (profile: "quick" | "standard" | "custom") => {
    setScanProfile(profile);
    setValidationError(null);
    if (profile === "quick") {
      setStartPort(1);
      setEndPort(100);
    } else if (profile === "standard") {
      setStartPort(1);
      setEndPort(1024);
    }
  };

  const handleRunScan = async () => {
    setValidationError(null);

    // Form validations
    if (!targetIp.trim()) {
      setValidationError("Target host or IP address is required.");
      return;
    }
    if (startPort < 1 || startPort > 65535) {
      setValidationError("Start port must be between 1 and 65535.");
      return;
    }
    if (endPort < 1 || endPort > 65535) {
      setValidationError("End port must be between 1 and 65535.");
      return;
    }
    if (startPort > endPort) {
      setValidationError("Start port cannot be greater than end port.");
      return;
    }

    setIsScanning(true);

    try {
      const isLive = await checkApiHealth();
      if (isLive) {
        const response = await fetch(`${API_BASE_URL}/api/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target: targetIp,
            start_port: Number(startPort),
            end_port: Number(endPort),
            max_threads: Number(maxThreads)
          }),
        });

        if (!response.ok) {
          const errData = await response.json().catch(() => ({}));
          throw new Error(errData.detail || "Security assessment request failed.");
        }

        const data: ScanResponse = await response.json();
        setScanResults(data);
        fetchReport();
      } else {
        // Local engine simulation if API is offline
        await new Promise((r) => setTimeout(r, 1400));
        const mockData: ScanResponse = {
          target: targetIp,
          start_port: Number(startPort),
          end_port: Number(endPort),
          scanned_ports_count: Number(endPort) - Number(startPort) + 1,
          open_ports_count: 2,
          duration_seconds: 1.12,
          analytics: {
            vulnerabilities: 0,
            high_risk: 0,
            medium_risk: 2,
            info_risk: 0,
          },
          results: [
            {
              port: 135,
              service: "Microsoft RPC",
              version: "Unknown",
              confidence: "LIMITED",
              risk: "MEDIUM",
              finding: "Microsoft RPC service is exposed. Version information is unavailable.",
              recommendation: "Verify that RPC exposure is required and restrict access using appropriate firewall controls.",
              vulnerability: null
            },
            {
              port: 445,
              service: "SMB",
              version: "Unknown",
              confidence: "LIMITED",
              risk: "MEDIUM",
              finding: "SMB service is exposed. Version information is unavailable.",
              recommendation: "Verify that SMB access is required and restrict it to trusted systems or networks.",
              vulnerability: null
            }
          ],
          report_path: "reports/security_assessment_report.txt"
        };
        setScanResults(mockData);
        generateMockReport(mockData);
      }
    } catch (err: any) {
      console.error(err);
      setValidationError(err.message || "An unexpected error occurred during scan execution.");
    } finally {
      setIsScanning(false);
    }
  };

  const fetchReport = async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/report`);
      if (res.ok) {
        const data = await res.json();
        setReportText(data.content);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const generateMockReport = (data: ScanResponse) => {
    const reportStr = `NETWORK SECURITY ASSESSMENT REPORT
======================================================================
Target: ${data.target}
Scan Date: ${new Date().toLocaleString()}
Open Ports: ${data.open_ports_count}

OPEN SERVICES
----------------------------------------------------------------------
${data.results.map(r => `Port: ${r.port}\nService: ${r.service}\nVersion: ${r.version}\nConfidence: ${r.confidence}\nRisk: ${r.risk}\nFinding: ${r.finding}\nRecommendation: ${r.recommendation}`).join('\n----------------------------------------------------------------------\n')}
----------------------------------------------------------------------

ASSESSMENT SUMMARY
----------------------------------------------------------------------
Confirmed vulnerability matches: 0
No confirmed version-specific vulnerabilities were identified from the available evidence.

END OF REPORT`;
    setReportText(reportStr);
  };

  const handleVulnerabilitySearch = async () => {
    setIsSearchingVuln(true);
    try {
      const isLive = await checkApiHealth();
      if (isLive) {
        const res = await fetch(`${API_BASE_URL}/api/vulnerability/check`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            software: searchSoftware,
            version: searchVersion
          })
        });
        const data = await res.json();
        setSearchVulnResult(data);
      } else {
        await new Promise((r) => setTimeout(r, 300));
        if (searchSoftware.toLowerCase().includes("apache") && searchVersion === "2.4.49") {
          setSearchVulnResult({
            found: true,
            vulnerability: {
              software: "Apache HTTP Server",
              version: "2.4.49",
              cve: "CVE-2021-41773",
              severity: "HIGH",
              description: "Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49.",
              recommendation: "Upgrade Apache HTTP Server to a patched version immediately."
            }
          });
        } else {
          setSearchVulnResult({
            found: false,
            message: "No matching vulnerability found in local advisories database for this version.",
            software: searchSoftware,
            version: searchVersion
          });
        }
      }
    } catch (e) {
      console.error(e);
    } finally {
      setIsSearchingVuln(false);
    }
  };

  const handleCopyReport = () => {
    navigator.clipboard.writeText(reportText);
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  };

  const handleDownloadReport = () => {
    const element = document.createElement("a");
    const file = new Blob([reportText], { type: "text/plain" });
    element.href = URL.createObjectURL(file);
    element.download = "security_assessment_report.txt";
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  // Filtered findings list
  const filteredResults = scanResults?.results.filter((res) => {
    if (!searchFilter.trim()) return true;
    const query = searchFilter.toLowerCase();
    return (
      res.port.toString().includes(query) ||
      res.service.toLowerCase().includes(query) ||
      res.version.toLowerCase().includes(query) ||
      res.risk.toLowerCase().includes(query)
    );
  }) || [];

  return (
    <div className="flex h-screen overflow-hidden bg-[#0B0F17] text-gray-100 font-sans">
      
      {/* 1. PERSISTENT LEFT SIDEBAR */}
      <aside className="w-64 bg-[#0D131F] border-r border-[#1E2638] flex flex-col justify-between flex-shrink-0 select-none">
        <div>
          {/* Logo & Product Brand */}
          <div className="p-5 border-b border-[#1E2638] flex items-center space-x-3">
            <div className="w-8 h-8 rounded-lg bg-blue-600/10 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <h1 className="font-semibold text-sm tracking-tight text-gray-100">CyberShield</h1>
              <p className="text-[11px] text-gray-400 font-normal">Network Security Assessment</p>
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="p-3 space-y-1">
            <button
              onClick={() => setActiveTab("overview")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "overview"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <LayoutDashboard className="w-4 h-4" />
              <span>Overview</span>
            </button>

            <button
              onClick={() => setActiveTab("scans")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "scans"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <Activity className="w-4 h-4" />
              <span>Scans</span>
            </button>

            <button
              onClick={() => setActiveTab("findings")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "findings"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <ShieldAlert className="w-4 h-4" />
              <span>Findings</span>
              {scanResults && (
                <span className="ml-auto bg-[#1E293B] text-gray-300 text-[10px] px-1.5 py-0.5 rounded font-mono">
                  {scanResults.open_ports_count}
                </span>
              )}
            </button>

            <button
              onClick={() => setActiveTab("vulnerabilities")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "vulnerabilities"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <Database className="w-4 h-4" />
              <span>Vulnerabilities</span>
            </button>

            <button
              onClick={() => setActiveTab("reports")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "reports"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <FileText className="w-4 h-4" />
              <span>Reports</span>
            </button>

            <button
              onClick={() => setActiveTab("settings")}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-xs font-medium transition ${
                activeTab === "settings"
                  ? "bg-[#182232] text-blue-400 border border-[#25354F]"
                  : "text-gray-400 hover:text-gray-200 hover:bg-[#131B27]"
              }`}
            >
              <Settings className="w-4 h-4" />
              <span>Settings</span>
            </button>
          </nav>
        </div>

        {/* Engine Status Bottom Widget */}
        <div className="p-4 border-t border-[#1E2638] bg-[#0A0E17]">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <span className={`w-2 h-2 rounded-full ${apiConnected ? "bg-emerald-500 shadow-sm" : "bg-amber-500"}`}></span>
              <div>
                <p className="text-[11px] font-medium text-gray-300">Engine Status</p>
                <p className="text-[10px] text-gray-500">
                  {apiConnected === null ? "Checking..." : apiConnected ? "Python Engine Connected" : "Local Simulation Mode"}
                </p>
              </div>
            </div>
            <button
              onClick={checkApiHealth}
              className="text-gray-500 hover:text-gray-300 p-1 rounded transition"
              title="Re-check Engine API"
            >
              <RefreshCw className="w-3 h-3" />
            </button>
          </div>
        </div>
      </aside>

      {/* MAIN CONTENT SHELL */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        
        {/* TOP HEADER BAR */}
        <header className="h-14 border-b border-[#1E2638] bg-[#0D131F]/60 flex items-center justify-between px-6 flex-shrink-0">
          <div className="flex items-center space-x-2 text-xs text-gray-400">
            <span className="text-gray-200 font-medium capitalize">
              {activeTab === "overview" && "Overview & Target Scanner"}
              {activeTab === "scans" && "Scan Management"}
              {activeTab === "findings" && "Assessment Findings"}
              {activeTab === "vulnerabilities" && "Vulnerability Advisory Catalog"}
              {activeTab === "reports" && "Security Assessment Reports"}
              {activeTab === "settings" && "Platform Settings"}
            </span>
          </div>

          <div className="flex items-center space-x-4">
            <div className="flex items-center space-x-2 px-2.5 py-1 rounded bg-[#131B27] border border-[#1F2B3E] text-[11px] text-gray-300">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
              <span>API 8000</span>
            </div>

            <div className="flex items-center space-x-2 text-xs text-gray-300">
              <div className="w-6 h-6 rounded-full bg-blue-900/60 border border-blue-500/40 text-blue-300 flex items-center justify-center text-[10px] font-semibold">
                SA
              </div>
              <span className="font-medium text-gray-300">Analyst</span>
            </div>
          </div>
        </header>

        {/* WORKSPACE CONTENT BODY */}
        <main className="flex-1 overflow-y-auto p-6 space-y-6">
          
          {/* Validation Alert */}
          {validationError && (
            <div className="p-3.5 rounded-lg bg-red-950/40 border border-red-800/50 text-red-300 text-xs flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
                <span>{validationError}</span>
              </div>
              <button onClick={() => setValidationError(null)} className="text-red-400 hover:text-red-200">
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* VIEW: OVERVIEW & SCANS */}
          {(activeTab === "overview" || activeTab === "scans") && (
            <div className="space-y-6">
              
              {/* HEADER AREA */}
              <div>
                <h2 className="text-lg font-semibold text-gray-100 tracking-tight">
                  Network Security Assessment
                </h2>
                <p className="text-xs text-gray-400 mt-0.5">
                  Identify exposed services, assess security risks, and review known vulnerabilities.
                </p>
              </div>

              {/* SCAN TARGET PANEL */}
              <div className="p-5 rounded-xl bg-[#131B27] border border-[#1F2B3E] space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  
                  {/* Target Host */}
                  <div className="md:col-span-1">
                    <label className="block text-xs font-medium text-gray-300 mb-1.5">
                      Target Host / IP Address
                    </label>
                    <input
                      type="text"
                      value={targetIp}
                      onChange={(e) => setTargetIp(e.target.value)}
                      placeholder="127.0.0.1 or target.domain"
                      className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs text-gray-100 font-mono focus:outline-none focus:border-blue-500 transition"
                    />
                  </div>

                  {/* Ports & Profile */}
                  <div className="md:col-span-2 grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                    <div>
                      <label className="block text-xs font-medium text-gray-300 mb-1.5">
                        Start Port
                      </label>
                      <input
                        type="number"
                        min="1"
                        max="65535"
                        value={startPort}
                        onChange={(e) => {
                          setStartPort(Number(e.target.value));
                          setScanProfile("custom");
                        }}
                        className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs text-gray-100 font-mono focus:outline-none focus:border-blue-500"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-gray-300 mb-1.5">
                        End Port
                      </label>
                      <input
                        type="number"
                        min="1"
                        max="65535"
                        value={endPort}
                        onChange={(e) => {
                          setEndPort(Number(e.target.value));
                          setScanProfile("custom");
                        }}
                        className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs text-gray-100 font-mono focus:outline-none focus:border-blue-500"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-gray-300 mb-1.5">
                        Scan Profile
                      </label>
                      <div className="flex rounded-lg bg-[#0B0F17] border border-[#1F2B3E] p-0.5 text-xs font-medium">
                        <button
                          type="button"
                          onClick={() => handleProfileSelect("quick")}
                          className={`flex-1 py-1.5 rounded text-[11px] transition ${
                            scanProfile === "quick" ? "bg-[#182232] text-blue-400 font-semibold" : "text-gray-400 hover:text-gray-200"
                          }`}
                        >
                          Quick
                        </button>
                        <button
                          type="button"
                          onClick={() => handleProfileSelect("standard")}
                          className={`flex-1 py-1.5 rounded text-[11px] transition ${
                            scanProfile === "standard" ? "bg-[#182232] text-blue-400 font-semibold" : "text-gray-400 hover:text-gray-200"
                          }`}
                        >
                          Standard
                        </button>
                        <button
                          type="button"
                          onClick={() => setScanProfile("custom")}
                          className={`flex-1 py-1.5 rounded text-[11px] transition ${
                            scanProfile === "custom" ? "bg-[#182232] text-blue-400 font-semibold" : "text-gray-400 hover:text-gray-200"
                          }`}
                        >
                          Custom
                        </button>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Bottom Trigger Row */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-[#1E2638]">
                  <p className="text-[11px] text-gray-500 flex items-center space-x-1.5">
                    <Lock className="w-3 h-3 text-gray-500 flex-shrink-0" />
                    <span>Only scan systems you own or have authorization to assess.</span>
                  </p>

                  <button
                    onClick={handleRunScan}
                    disabled={isScanning}
                    className={`flex items-center justify-center space-x-2 px-4 py-2 rounded-lg text-xs font-medium transition ${
                      isScanning
                        ? "bg-[#1E293B] text-gray-500 cursor-not-allowed border border-[#334155]"
                        : "bg-blue-600 hover:bg-blue-500 text-white shadow-sm active:scale-[0.99]"
                    }`}
                  >
                    {isScanning ? (
                      <>
                        <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-300" />
                        <span>Scanning target...</span>
                      </>
                    ) : (
                      <>
                        <Activity className="w-3.5 h-3.5" />
                        <span>Start Security Assessment</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* RESULT SUMMARY METRICS */}
              {scanResults ? (
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="p-4 rounded-xl bg-[#131B27] border border-[#1F2B3E]">
                    <p className="text-[11px] font-semibold text-gray-400 tracking-wider uppercase">Open Ports</p>
                    <p className="text-2xl font-bold text-gray-100 font-mono mt-1">
                      {scanResults.open_ports_count}
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-[#131B27] border border-[#1F2B3E]">
                    <p className="text-[11px] font-semibold text-gray-400 tracking-wider uppercase">Risky Services</p>
                    <p className="text-2xl font-bold text-amber-400 font-mono mt-1">
                      {scanResults.analytics.medium_risk + scanResults.analytics.high_risk}
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-[#131B27] border border-[#1F2B3E]">
                    <p className="text-[11px] font-semibold text-gray-400 tracking-wider uppercase">Known Vulnerabilities</p>
                    <p className="text-2xl font-bold text-red-400 font-mono mt-1">
                      {scanResults.analytics.vulnerabilities}
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-[#131B27] border border-[#1F2B3E]">
                    <p className="text-[11px] font-semibold text-gray-400 tracking-wider uppercase">Scan Duration</p>
                    <p className="text-2xl font-bold text-gray-100 font-mono mt-1">
                      {scanResults.duration_seconds}s
                    </p>
                  </div>
                </div>
              ) : (
                /* EMPTY STATE CALLOUT */
                <div className="p-10 rounded-xl bg-[#131B27] border border-[#1F2B3E] text-center max-w-xl mx-auto space-y-3">
                  <div className="w-10 h-10 rounded-full bg-[#182232] text-gray-400 flex items-center justify-center mx-auto">
                    <Server className="w-5 h-5" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-gray-200">No assessment has been performed yet</h3>
                    <p className="text-xs text-gray-400 mt-1 leading-relaxed">
                      Run your first authorized security assessment to identify exposed services and potential security risks.
                    </p>
                  </div>
                  <button
                    onClick={handleRunScan}
                    className="px-4 py-2 rounded-lg text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition inline-flex items-center space-x-2"
                  >
                    <Activity className="w-3.5 h-3.5" />
                    <span>Start Assessment</span>
                  </button>
                </div>
              )}

              {/* MAIN FINDINGS TABLE */}
              {scanResults && (
                <div className="rounded-xl bg-[#131B27] border border-[#1F2B3E] overflow-hidden">
                  <div className="p-4 border-b border-[#1E2638] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <h3 className="text-sm font-semibold text-gray-100">Assessment Findings</h3>
                      <p className="text-xs text-gray-400 mt-0.5">
                        Services and security findings identified during the assessment on {scanResults.target}.
                      </p>
                    </div>

                    <div className="relative w-full sm:w-64">
                      <input
                        type="text"
                        value={searchFilter}
                        onChange={(e) => setSearchFilter(e.target.value)}
                        placeholder="Filter by port or service..."
                        className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-1.5 pl-8 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
                      />
                      <Search className="w-3.5 h-3.5 text-gray-500 absolute left-2.5 top-2.5" />
                    </div>
                  </div>

                  {filteredResults.length === 0 ? (
                    <div className="p-8 text-center text-xs text-gray-400">
                      No matching services found for &quot;{searchFilter}&quot;.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-[#0D131F] border-b border-[#1E2638] text-[11px] font-semibold text-gray-400 uppercase tracking-wider">
                          <tr>
                            <th className="py-3 px-4">Port</th>
                            <th className="py-3 px-4">Service</th>
                            <th className="py-3 px-4">Version</th>
                            <th className="py-3 px-4">Confidence</th>
                            <th className="py-3 px-4">Risk</th>
                            <th className="py-3 px-4">Status</th>
                            <th className="py-3 px-4 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E2638]">
                          {filteredResults.map((res) => (
                            <tr
                              key={res.port}
                              onClick={() => setSelectedResult(res)}
                              className="hover:bg-[#182232] transition cursor-pointer"
                            >
                              <td className="py-3 px-4 font-mono font-medium text-gray-200">
                                {res.port}
                              </td>
                              <td className="py-3 px-4 font-medium text-gray-200">
                                {res.service}
                              </td>
                              <td className="py-3 px-4 font-mono text-gray-400">
                                {res.version}
                              </td>
                              <td className="py-3 px-4">
                                <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                                  res.confidence === "HIGH"
                                    ? "bg-emerald-950/60 text-emerald-300 border-emerald-800/60"
                                    : "bg-[#0B0F17] text-gray-400 border-[#1F2B3E]"
                                }`}>
                                  {res.confidence}
                                </span>
                              </td>
                              <td className="py-3 px-4">
                                <span className={`px-2 py-0.5 rounded text-[10px] font-medium inline-flex items-center space-x-1 ${
                                  res.risk === "HIGH"
                                    ? "bg-red-950/70 text-red-300 border border-red-800/60"
                                    : res.risk === "MEDIUM"
                                    ? "bg-amber-950/70 text-amber-300 border border-amber-800/60"
                                    : "bg-blue-950/70 text-blue-300 border border-blue-800/60"
                                }`}>
                                  <span>{res.risk}</span>
                                </span>
                              </td>
                              <td className="py-3 px-4 text-gray-400">
                                <span className="text-[11px] text-gray-400">
                                  {res.risk === "HIGH" || res.risk === "MEDIUM" ? "Review" : "Secure"}
                                </span>
                              </td>
                              <td className="py-3 px-4 text-right">
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSelectedResult(res);
                                  }}
                                  className="px-2.5 py-1 rounded text-[11px] font-medium bg-[#182232] hover:bg-[#202C3F] text-blue-400 border border-[#2B3A52] transition"
                                >
                                  View Analysis
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* VIEW: FINDINGS (Dedicated View) */}
          {activeTab === "findings" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-gray-100 tracking-tight">Assessment Findings</h2>
                <p className="text-xs text-gray-400 mt-0.5">
                  Detailed inspection of open services and security assessment findings.
                </p>
              </div>

              {scanResults ? (
                <div className="rounded-xl bg-[#131B27] border border-[#1F2B3E] overflow-hidden">
                  <div className="p-4 border-b border-[#1E2638]">
                    <h3 className="text-sm font-semibold text-gray-100">Discovered Services ({scanResults.open_ports_count})</h3>
                  </div>
                  <div className="divide-y divide-[#1E2638]">
                    {scanResults.results.map((res) => (
                      <div
                        key={res.port}
                        onClick={() => setSelectedResult(res)}
                        className="p-4 hover:bg-[#182232] transition cursor-pointer flex items-start justify-between"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center space-x-3">
                            <span className="font-mono text-xs font-bold text-blue-400">Port {res.port}</span>
                            <span className="text-xs font-semibold text-gray-200">{res.service}</span>
                            <span className={`px-2 py-0.5 rounded text-[10px] font-medium ${
                              res.risk === "HIGH" ? "bg-red-950/80 text-red-300 border border-red-800/60" : "bg-amber-950/80 text-amber-300 border border-amber-800/60"
                            }`}>
                              {res.risk} RISK
                            </span>
                          </div>
                          <p className="text-xs text-gray-300 leading-relaxed">{res.finding}</p>
                          <p className="text-xs text-gray-400">Recommendation: {res.recommendation}</p>
                        </div>
                        <button className="px-3 py-1.5 rounded text-xs bg-[#182232] text-blue-400 border border-[#2B3A52]">
                          View Analysis
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="p-8 text-center text-xs text-gray-400 bg-[#131B27] border border-[#1F2B3E] rounded-xl">
                  No scan findings available yet. Launch a security assessment from the Overview tab.
                </div>
              )}
            </div>
          )}

          {/* VIEW: VULNERABILITIES */}
          {activeTab === "vulnerabilities" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-gray-100 tracking-tight">
                  Vulnerability Advisory Catalog
                </h2>
                <p className="text-xs text-gray-400 mt-0.5">
                  Search known security advisories and review software vulnerabilities.
                </p>
              </div>

              {/* Lookup Card */}
              <div className="p-5 rounded-xl bg-[#131B27] border border-[#1F2B3E] space-y-4">
                <h3 className="text-xs font-semibold text-gray-300 uppercase tracking-wider">CVE Advisory Search</h3>
                
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 max-w-xl">
                  <div>
                    <label className="block text-xs font-medium text-gray-400 mb-1">Software Name</label>
                    <input
                      type="text"
                      value={searchSoftware}
                      onChange={(e) => setSearchSoftware(e.target.value)}
                      className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-gray-400 mb-1">Software Version</label>
                    <input
                      type="text"
                      value={searchVersion}
                      onChange={(e) => setSearchVersion(e.target.value)}
                      className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs text-gray-200 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>

                <button
                  onClick={handleVulnerabilitySearch}
                  disabled={isSearchingVuln}
                  className="px-4 py-2 rounded-lg text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition flex items-center space-x-2"
                >
                  {isSearchingVuln ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                  <span>Check CVE Database</span>
                </button>

                {searchVulnResult && (
                  <div className="mt-4 pt-4 border-t border-[#1E2638]">
                    {searchVulnResult.found ? (
                      <div className="p-4 rounded-lg bg-red-950/30 border border-red-800/50 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-xs font-bold text-red-400">{searchVulnResult.vulnerability.cve}</span>
                          <span className="px-2 py-0.5 text-[10px] font-semibold bg-red-900/60 text-red-200 border border-red-700/60 rounded">
                            {searchVulnResult.vulnerability.severity} SEVERITY
                          </span>
                        </div>
                        <p className="text-xs text-gray-200">{searchVulnResult.vulnerability.description}</p>
                        <p className="text-xs text-emerald-400 pt-1 font-mono">
                          Remediation: {searchVulnResult.vulnerability.recommendation}
                        </p>
                      </div>
                    ) : (
                      <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/50 text-xs text-emerald-300">
                        {searchVulnResult.message}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* VIEW: REPORTS */}
          {activeTab === "reports" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-gray-100 tracking-tight">Security Reports</h2>
                <p className="text-xs text-gray-400 mt-0.5">
                  Generated security assessment audit reports.
                </p>
              </div>

              <div className="p-5 rounded-xl bg-[#131B27] border border-[#1F2B3E] space-y-4">
                <div className="flex items-center justify-between border-b border-[#1E2638] pb-3">
                  <div>
                    <p className="text-xs font-semibold text-gray-200">security_assessment_report.txt</p>
                    <p className="text-[11px] text-gray-400">Target: {scanResults?.target || "127.0.0.1"}</p>
                  </div>
                  <div className="flex items-center space-x-2">
                    <button
                      onClick={() => setIsReportModalOpen(true)}
                      className="px-3 py-1.5 rounded text-xs font-medium bg-[#182232] hover:bg-[#202C3F] text-blue-400 border border-[#2B3A52] transition"
                    >
                      View Report
                    </button>
                    <button
                      onClick={handleDownloadReport}
                      className="px-3 py-1.5 rounded text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition flex items-center space-x-1.5"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download</span>
                    </button>
                  </div>
                </div>

                <div className="bg-[#0B0F17] p-4 rounded-lg border border-[#1F2B3E] font-mono text-xs text-gray-300 whitespace-pre-wrap max-h-96 overflow-y-auto">
                  {reportText || "No report generated yet. Run a security assessment first."}
                </div>
              </div>
            </div>
          )}

          {/* VIEW: SETTINGS */}
          {activeTab === "settings" && (
            <div className="space-y-6 max-w-2xl">
              <div>
                <h2 className="text-lg font-semibold text-gray-100 tracking-tight">Platform Settings</h2>
                <p className="text-xs text-gray-400 mt-0.5">
                  Configure backend API endpoints and assessment parameters.
                </p>
              </div>

              <div className="p-5 rounded-xl bg-[#131B27] border border-[#1F2B3E] space-y-4 text-xs">
                <div>
                  <label className="block text-xs font-medium text-gray-300 mb-1">Backend API Host</label>
                  <input
                    type="text"
                    readOnly
                    value={API_BASE_URL}
                    className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs font-mono text-gray-400"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-gray-300 mb-1">Default Max Threads</label>
                  <input
                    type="number"
                    value={maxThreads}
                    onChange={(e) => setMaxThreads(Number(e.target.value))}
                    className="w-full bg-[#0B0F17] border border-[#1F2B3E] rounded-lg px-3 py-2 text-xs font-mono text-gray-200"
                  />
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* SLIDE-OVER SIDE DRAWER FOR FINDING DETAILS */}
      {selectedResult && (
        <div className="fixed inset-0 z-50 flex justify-end drawer-backdrop">
          <div className="w-full max-w-md bg-[#0D131F] border-l border-[#1E2638] h-full flex flex-col shadow-2xl overflow-y-auto">
            
            {/* Drawer Header */}
            <div className="p-4 border-b border-[#1E2638] flex items-center justify-between bg-[#131B27]">
              <div>
                <h3 className="text-sm font-semibold text-gray-100">
                  Port {selectedResult.port} Details
                </h3>
                <p className="text-xs font-mono text-blue-400">{selectedResult.service}</p>
              </div>
              <button
                onClick={() => setSelectedResult(null)}
                className="text-gray-400 hover:text-gray-200 p-1 rounded hover:bg-[#182232]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Drawer Content */}
            <div className="p-5 space-y-4 text-xs flex-1">
              
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-[#131B27] border border-[#1F2B3E]">
                  <span className="text-gray-400 block text-[10px] uppercase font-mono">Software Version</span>
                  <span className="font-mono text-gray-200 font-semibold">{selectedResult.version}</span>
                </div>
                <div className="p-3 rounded-lg bg-[#131B27] border border-[#1F2B3E]">
                  <span className="text-gray-400 block text-[10px] uppercase font-mono">Confidence Rating</span>
                  <span className="font-mono text-emerald-400 font-semibold">{selectedResult.confidence}</span>
                </div>
              </div>

              {/* Risk Banner */}
              <div className={`p-3 rounded-lg border ${
                selectedResult.risk === "HIGH"
                  ? "bg-red-950/40 border-red-800/60 text-red-300"
                  : selectedResult.risk === "MEDIUM"
                  ? "bg-amber-950/40 border-amber-800/60 text-amber-300"
                  : "bg-blue-950/40 border-blue-800/60 text-blue-300"
              }`}>
                <span className="font-semibold text-xs uppercase font-mono">Risk Level: {selectedResult.risk}</span>
              </div>

              {/* Finding Summary */}
              <div className="space-y-1">
                <span className="text-gray-400 font-medium text-[11px]">Finding:</span>
                <p className="p-3 rounded-lg bg-[#131B27] border border-[#1F2B3E] text-gray-200 leading-relaxed">
                  {selectedResult.finding}
                </p>
              </div>

              {/* Why This Matters */}
              <div className="space-y-1">
                <span className="text-gray-400 font-medium text-[11px]">Why this matters:</span>
                <p className="p-3 rounded-lg bg-[#131B27] border border-[#1F2B3E] text-gray-300 leading-relaxed">
                  Exposed infrastructure services without explicit authorization or firewall restriction can allow external attackers to probe internal network topologies, initiate lateral movement, or execute unauthorized remote procedures.
                </p>
              </div>

              {/* Recommended Action */}
              <div className="space-y-1">
                <span className="text-emerald-400 font-medium text-[11px]">Recommendation:</span>
                <p className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-800/40 text-emerald-200 leading-relaxed">
                  {selectedResult.recommendation}
                </p>
              </div>

              {/* CVE Vulnerability Info */}
              {selectedResult.vulnerability && (
                <div className="p-3 rounded-lg bg-red-950/40 border border-red-800/50 space-y-1">
                  <span className="font-mono font-bold text-red-400 block">{selectedResult.vulnerability.cve}</span>
                  <p className="text-gray-300 leading-relaxed">{selectedResult.vulnerability.description}</p>
                </div>
              )}
            </div>

            {/* Drawer Footer */}
            <div className="p-4 border-t border-[#1E2638] bg-[#131B27] flex justify-end">
              <button
                onClick={() => setSelectedResult(null)}
                className="px-3 py-1.5 rounded text-xs font-medium bg-[#182232] text-gray-300 hover:text-white"
              >
                Close Panel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* REPORT MODAL */}
      {isReportModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 drawer-backdrop">
          <div className="bg-[#0D131F] border border-[#1E2638] rounded-xl max-w-2xl w-full p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#1E2638] pb-3">
              <h3 className="text-sm font-semibold text-gray-100">Security Assessment Report</h3>
              <button onClick={() => setIsReportModalOpen(false)} className="text-gray-400 hover:text-gray-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="bg-[#0B0F17] p-4 rounded-lg border border-[#1F2B3E] font-mono text-xs text-gray-300 whitespace-pre-wrap max-h-96 overflow-y-auto">
              {reportText}
            </div>

            <div className="flex items-center justify-end space-x-3 pt-2">
              <button
                onClick={handleCopyReport}
                className="px-3 py-1.5 rounded text-xs font-medium bg-[#182232] text-gray-300 hover:text-white border border-[#2B3A52] flex items-center space-x-1.5"
              >
                <Copy className="w-3.5 h-3.5" />
                <span>{copiedReport ? "Copied!" : "Copy Report"}</span>
              </button>
              <button
                onClick={handleDownloadReport}
                className="px-3 py-1.5 rounded text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white flex items-center space-x-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download Report</span>
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
