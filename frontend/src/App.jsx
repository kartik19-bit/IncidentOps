import React, { useState, useEffect, useRef } from 'react';
import ReactMarkdown from 'react-markdown';
import { 
  ShieldCheck, 
  Terminal, 
  Search, 
  Cpu, 
  Coins, 
  Activity, 
  ExternalLink, 
  CheckCircle2, 
  AlertCircle, 
  FileText, 
  Loader2, 
  FolderGit2, 
  History, 
  Lock, 
  User as UserIcon, 
  LogOut, 
  ChevronRight, 
  ShieldAlert, 
  Server, 
  Zap, 
  Clock, 
  Layers,
  Copy,
  Check,
  Filter,
  Code2,
  Bug,
  KeyRound,
  Container,
  GitBranch,
  X,
  Gauge,
  Sparkles,
  SlidersHorizontal,
  ChevronDown,
  FileCheck2,
  AlertTriangle,
  ArrowRight,
  Download,
  MessageSquare,
  Send,
  Bot
} from 'lucide-react';

const API_BASE_URL = window.location.port === '8000' ? '' : 'http://127.0.0.1:8000';

export default function App() {
  const [repoUrl, setRepoUrl] = useState('https://github.com/pallets/flask');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [data, setData] = useState(null);
  const [copied, setCopied] = useState(false);

  // Drawer States
  const [trajectoryDrawerOpen, setTrajectoryDrawerOpen] = useState(false);
  const [tracingDrawerOpen, setTracingDrawerOpen] = useState(false);
  const [historyDrawerOpen, setHistoryDrawerOpen] = useState(false);
  const [chatDrawerOpen, setChatDrawerOpen] = useState(false);

  // Q&A Chat State
  const [messages, setMessages] = useState([
    { role: 'assistant', content: 'Hello! I am your Autonomous Repository Advisor. Ask me anything about this repo\'s architecture, vulnerabilities, or remediation patches!' }
  ]);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const chatBottomRef = useRef(null);

  // Filter for Tool Trajectory
  const [selectedToolFilter, setSelectedToolFilter] = useState('ALL');

  // Presentation Active Tab: 'executive' | 'raw_markdown'
  const [viewMode, setViewMode] = useState('executive');

  // User auth state
  const [token, setToken] = useState(() => localStorage.getItem('token') || '');
  const [currentUser, setCurrentUser] = useState(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [isRegistering, setIsRegistering] = useState(false);
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authName, setAuthName] = useState('');
  const [authError, setAuthError] = useState('');

  // History state
  const [history, setHistory] = useState([]);

  useEffect(() => {
    checkCurrentUser();
    loadHistory();
  }, [token]);

  useEffect(() => {
    if (chatDrawerOpen) {
      chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, chatDrawerOpen]);

  const checkCurrentUser = async () => {
    if (!token) {
      setCurrentUser(null);
      return;
    }
    try {
      const res = await fetch(`${API_BASE_URL}/api/auth/me`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      const resData = await res.json();
      if (resData.authenticated) {
        setCurrentUser(resData.user);
      } else {
        setToken('');
        localStorage.removeItem('token');
        setCurrentUser(null);
      }
    } catch {
      // offline fallback
    }
  };

  const loadHistory = async () => {
    if (!token) {
      setHistory([]);
      return;
    }
    try {
      const res = await fetch(`${API_BASE_URL}/api/audits/history`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const hist = await res.json();
        setHistory(hist);
      } else {
        setHistory([]);
      }
    } catch {
      setHistory([]);
    }
  };

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');
    const endpoint = isRegistering ? '/api/auth/register' : '/api/auth/login';
    const payload = isRegistering 
      ? { email: authEmail, password: authPassword, name: authName || 'Security Lead' }
      : { email: authEmail, password: authPassword };

    try {
      const res = await fetch(`${API_BASE_URL}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const authData = await res.json();
      if (!res.ok) throw new Error(authData.detail || 'Authentication failed');

      localStorage.setItem('token', authData.access_token);
      setToken(authData.access_token);
      setCurrentUser({ id: authData.user_id, email: authData.email, name: authData.name });
      setAuthModalOpen(false);
      setAuthEmail('');
      setAuthPassword('');
      loadHistory();
    } catch (err) {
      setAuthError(err.message);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    setToken('');
    setCurrentUser(null);
    setData(null);
    setHistory([]);
    setHistoryDrawerOpen(false);
    setChatDrawerOpen(false);
    setTrajectoryDrawerOpen(false);
    setTracingDrawerOpen(false);
  };

  const handleAudit = async (e) => {
    e?.preventDefault();
    if (!currentUser || !token) {
      setAuthModalOpen(true);
      return;
    }
    if (!repoUrl.trim()) return;

    setLoading(true);
    setError(null);
    setData(null);

    try {
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers['Authorization'] = `Bearer ${token}`;

      const response = await fetch(`${API_BASE_URL}/api/audit`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ repo_url: repoUrl, max_iterations: 6 }),
      });

      const resJson = await response.json();
      if (!response.ok) {
        throw new Error(resJson.detail || 'Audit execution encountered an error.');
      }

      setData(resJson);
      // Reset chat for new audit
      setMessages([
        { 
          role: 'assistant', 
          content: `Audit complete for ${resJson.repo_target}! All findings are indexed in the RAG Vector DB. Ask me anything about this repository's security, modules, or dependencies.` 
        }
      ]);
      loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const loadPastAudit = async (auditId) => {
    if (!token) return;
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE_URL}/api/audits/${auditId}`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const audit = await res.json();
        setData(audit);
        setRepoUrl(audit.repo_target);
        setMessages([
          { 
            role: 'assistant', 
            content: `Loaded past audit #${audit.audit_id} for ${audit.repo_target}. Ask me any technical questions about its findings!` 
          }
        ]);
        setHistoryDrawerOpen(false);
      } else {
        setError('Could not load past audit (access denied).');
      }
    } catch (err) {
      setError('Could not load past audit.');
    } finally {
      setLoading(false);
    }
  };

  const handleSendMessage = async (e) => {
    e?.preventDefault();
    if (!chatInput.trim() || !data?.audit_id || chatLoading) return;

    const userQ = chatInput.trim();
    setChatInput('');
    setMessages(prev => [...prev, { role: 'user', content: userQ }]);
    setChatLoading(true);

    try {
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers['Authorization'] = `Bearer ${token}`;

      const res = await fetch(`${API_BASE_URL}/api/audit/chat`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          audit_id: data.audit_id,
          repo_target: data.repo_target,
          question: userQ
        })
      });

      const answerData = await res.json();
      if (!res.ok) throw new Error(answerData.detail || 'Error getting answer');

      setMessages(prev => [...prev, { 
        role: 'assistant', 
        content: answerData.answer,
        sources: answerData.sources_used
      }]);
    } catch (err) {
      setMessages(prev => [...prev, { 
        role: 'assistant', 
        content: `Error retrieving answer: ${err.message}` 
      }]);
    } finally {
      setChatLoading(false);
    }
  };

  const downloadPdf = async () => {
    if (!data?.audit_id || !token) return;
    try {
      const res = await fetch(`${API_BASE_URL}/api/audits/${data.audit_id}/pdf`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (!res.ok) throw new Error('Failed to download PDF');
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit_report_#${data.audit_id}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  };

  const copyReport = () => {
    if (!data?.audit_report_markdown) return;
    navigator.clipboard.writeText(data.audit_report_markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const getToolMeta = (tool) => {
    const t = tool.toLowerCase();
    if (t.includes('pypi') || t.includes('package_registry')) return { label: 'PyPI Registry', color: 'text-cyan-400 bg-cyan-950/40 border-cyan-800/60', icon: Server };
    if (t.includes('cve')) return { label: 'CVE Security', color: 'text-rose-400 bg-rose-950/40 border-rose-800/60', icon: Bug };
    if (t.includes('quality') || t.includes('ast')) return { label: 'AST Code Quality', color: 'text-emerald-400 bg-emerald-950/40 border-emerald-800/60', icon: Code2 };
    if (t.includes('secret')) return { label: 'Secret Scanner', color: 'text-amber-400 bg-amber-950/40 border-amber-800/60', icon: KeyRound };
    if (t.includes('cicd') || t.includes('docker')) return { label: 'CI/CD & Docker', color: 'text-purple-400 bg-purple-950/40 border-purple-800/60', icon: Container };
    if (t.includes('arch')) return { label: 'Architecture Graph', color: 'text-blue-400 bg-blue-950/40 border-blue-800/60', icon: GitBranch };
    return { label: tool, color: 'text-gray-400 bg-gray-900 border-gray-800', icon: Terminal };
  };

  const formatFindingResult = (raw) => {
    if (!raw) return 'No output returned.';
    if (typeof raw === 'object') return JSON.stringify(raw, null, 2);
    try {
      const parsed = JSON.parse(raw);
      return JSON.stringify(parsed, null, 2);
    } catch {
      return String(raw);
    }
  };

  const filteredFindings = data?.mcp_findings?.filter(f => {
    if (selectedToolFilter === 'ALL') return true;
    const t = f.tool.toLowerCase();
    if (selectedToolFilter === 'pypi') return t.includes('pypi') || t.includes('package_registry');
    return t.includes(selectedToolFilter.toLowerCase());
  }) || [];

  const computeAuditOverview = (auditData) => {
    const findings = auditData?.mcp_findings || [];
    const md = auditData?.audit_report_markdown || '';

    // 1. Architecture & Code Quality
    const archFinding = findings.find(f => f.tool.includes('arch'));
    const qualityFindings = findings.filter(f => f.tool.includes('quality'));
    const antiPatterns = qualityFindings.filter(f => {
      const r = String(f.result || '');
      return r.includes('Anti-pattern') || r.includes('High-risk') || r.includes('SyntaxError');
    });
    const cleanMd = md.replace(/\*\*/g, '');
    const gradeMatch = cleanMd.match(/(?:Architecture\s*Rating|Overall\s*Grade|Risk\s*Grade)\s*[:\-]\s*(?:Grade\s*)?([A-F][+-]?|Low|Medium|High)\b/);
    let archTitle = gradeMatch ? `Rating: ${gradeMatch[1]}` : (antiPatterns.length === 0 ? 'Healthy' : `${antiPatterns.length} Smell(s)`);
    let archDesc = archFinding
      ? `Analyzed ${qualityFindings.length} source file(s) and module coupling graph.`
      : qualityFindings.length > 0
        ? `AST inspected ${qualityFindings.length} file(s); ${antiPatterns.length} anti-pattern warning(s).`
        : 'Repository structure and module layout inspected.';

    // 2. Security & CVE Advisories
    const cveFindings = findings.filter(f => f.tool.includes('cve'));
    const pypiFindings = findings.filter(f => f.tool.includes('pypi') || f.tool.includes('package_registry'));
    const cveHits = cveFindings.filter(f => String(f.result || '').includes('cve_id'));
    const pkgVulns = pypiFindings.filter(f => String(f.result || '').includes("'has_vulnerabilities': True"));
    const totalAlerts = cveHits.length + pkgVulns.length;
    const cveTitle = totalAlerts > 0
      ? `${totalAlerts} Advisory Hit(s)`
      : cveFindings.length + pypiFindings.length > 0
        ? `Clean (${cveFindings.length + pypiFindings.length} Checked)`
        : 'No CVE Scan';
    const cveColor = totalAlerts > 0 ? 'text-rose-400' : 'text-emerald-400';
    const cveDesc = totalAlerts > 0
      ? `Detected ${cveHits.length} CVE match(es) and ${pkgVulns.length} vulnerable PyPI release(s).`
      : `Verified ${pypiFindings.length} PyPI package(s) and ${cveFindings.length} CIRCL CVE query(s).`;

    // 3. Secrets & Credentials
    const secretFindings = findings.filter(f => f.tool.includes('secret'));
    let secretsCount = 0;
    let filesScanned = 0;
    secretFindings.forEach(f => {
      const r = String(f.result || '');
      const secMatch = r.match(/'secrets_detected':\s*(\d+)/);
      const filesMatch = r.match(/'files_scanned':\s*(\d+)/);
      if (secMatch) secretsCount += parseInt(secMatch[1], 10);
      if (filesMatch) filesScanned += parseInt(filesMatch[1], 10);
    });
    const secretTitle = secretFindings.length === 0
      ? 'Not Scanned'
      : secretsCount > 0
        ? `${secretsCount} Exposed`
        : 'Clean Entropy';
    const secretColor = secretsCount > 0 ? 'text-rose-400' : 'text-white';
    const secretDesc = secretFindings.length === 0
      ? 'Secret scanner was not triggered for this audit.'
      : secretsCount > 0
        ? `Detected ${secretsCount} potential secret(s) across ${filesScanned} scanned file(s).`
        : `Scanned ${filesScanned} file(s); no high-entropy keys or PEM blocks detected.`;

    return {
      archTitle, archDesc,
      cveTitle, cveColor, cveDesc,
      secretTitle, secretColor, secretDesc
    };
  };

  const overview = data ? computeAuditOverview(data) : null;

  return (
    <div className="min-h-screen bg-[#07090e] text-gray-100 flex flex-col font-sans selection:bg-indigo-600 selection:text-white">
      
      {/* Top Navbar */}
      <header className="border-b border-gray-800/80 bg-gray-950/90 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-indigo-600 via-indigo-500 to-cyan-400 flex items-center justify-center shadow-lg shadow-indigo-500/20 ring-1 ring-white/10">
              <ShieldCheck className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm sm:text-base font-bold text-white tracking-tight">
                  Multi-MCP Repo Auditor
                </h1>
                <span className="text-[10px] font-mono font-medium px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-400 border border-indigo-500/25">
                  RAG + PDF
                </span>
              </div>
              <p className="text-[11px] text-gray-400 font-mono hidden sm:block">
                Autonomous Architecture, Vector Q&A & Security Intelligence
              </p>
            </div>
          </div>

          {/* Action Hub & Drawer Triggers */}
          <div className="flex items-center space-x-2.5">
            {data && (
              <>
                <button
                  onClick={() => setChatDrawerOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white shadow-md shadow-indigo-600/25 transition-all cursor-pointer animate-pulse"
                >
                  <MessageSquare className="w-3.5 h-3.5" />
                  <span>Ask Repo RAG</span>
                </button>

                <button
                  onClick={downloadPdf}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-gray-900 hover:bg-gray-800 text-emerald-300 border border-gray-800 hover:border-emerald-500/50 transition-all cursor-pointer shadow-sm"
                  title="Download stylized PDF audit report"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="hidden sm:inline">PDF Report</span>
                </button>

                <button
                  onClick={() => setTrajectoryDrawerOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-gray-900 hover:bg-gray-800 text-indigo-300 border border-gray-800 hover:border-indigo-500/50 transition-all cursor-pointer shadow-sm"
                >
                  <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                  <span className="hidden sm:inline">MCP Trajectory</span>
                  <span className="px-1.5 py-0.2 rounded-full bg-indigo-500/20 text-indigo-300 text-[10px] font-mono">
                    {data.mcp_findings?.length || 0}
                  </span>
                </button>

                <button
                  onClick={() => setTracingDrawerOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-gray-900 hover:bg-gray-800 text-cyan-300 border border-gray-800 hover:border-cyan-500/50 transition-all cursor-pointer shadow-sm"
                >
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span className="hidden sm:inline">Trace</span>
                  <span className="px-1.5 py-0.2 rounded-full bg-cyan-500/20 text-cyan-300 text-[10px] font-mono">
                    {data.trace_spans?.length || 0}
                  </span>
                </button>
              </>
            )}

            {currentUser && (
              <button
                onClick={() => setHistoryDrawerOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-gray-900 hover:bg-gray-800 text-gray-300 border border-gray-800 transition-all cursor-pointer"
              >
                <History className="w-3.5 h-3.5 text-gray-400" />
                <span className="hidden sm:inline">My History ({history.length})</span>
              </button>
            )}

            {currentUser ? (
              <div className="flex items-center space-x-2 bg-indigo-950/50 border border-indigo-800/50 px-3 py-1.5 rounded-lg">
                <UserIcon className="w-3.5 h-3.5 text-indigo-400" />
                <span className="text-xs text-indigo-200 font-medium truncate max-w-[120px]">{currentUser.email}</span>
                <button 
                  onClick={handleLogout}
                  title="Sign out"
                  className="text-gray-400 hover:text-rose-400 ml-1 transition-colors cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              </div>
            ) : (
              <button
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-gray-900 hover:bg-gray-800 text-white border border-gray-800 transition-all cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5 text-indigo-400" />
                Sign In
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Main Page Layout */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 flex flex-col gap-6">
        
        {/* Repo Search & Audit Bar */}
        <div className="bg-gray-900/40 rounded-2xl border border-gray-800/80 p-5 shadow-xl backdrop-blur-md">
          <form onSubmit={handleAudit} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-gray-500">
                <FolderGit2 className="w-5 h-5 text-indigo-400" />
              </div>
              <input
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder={currentUser ? "Enter GitHub URL (e.g. https://github.com/tiangolo/fastapi)..." : "Sign in to unlock repository auditing..."}
                disabled={loading || !currentUser}
                className="w-full pl-11 pr-4 py-3 bg-gray-950/90 border border-gray-800 rounded-xl text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed transition-all font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !currentUser}
              title={!currentUser ? "Please sign in first to audit a repository" : "Start Multi-MCP Audit"}
              className="inline-flex items-center justify-center px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-45 disabled:cursor-not-allowed text-white text-sm font-semibold shadow-lg shadow-indigo-600/30 transition-all cursor-pointer min-w-[210px]"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 mr-2 animate-spin text-white" />
                  Auditing & Indexing...
                </>
              ) : !currentUser ? (
                <>
                  <Lock className="w-4 h-4 mr-2 text-indigo-200" />
                  Sign In to Audit
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4 mr-2 text-indigo-300 fill-indigo-300" />
                  Audit Repository
                </>
              )}
            </button>
          </form>

          {!currentUser && (
            <div className="mt-3 p-3 rounded-xl bg-indigo-950/40 border border-indigo-800/50 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs text-indigo-200">
                <Lock className="w-4 h-4 text-indigo-400 shrink-0" />
                <span>Authentication required. Sign in or create an account to audit repositories and access your private audit history.</span>
              </div>
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shrink-0 cursor-pointer transition-all"
              >
                Sign In / Register
              </button>
            </div>
          )}

          {/* Quick Preset Buttons */}
          <div className="mt-3.5 flex items-center gap-2 flex-wrap text-xs text-gray-400">
            <span className="font-medium text-gray-500">Presets:</span>
            {[
              'https://github.com/pallets/flask',
              'https://github.com/psf/requests',
              'https://github.com/tiangolo/fastapi',
              'https://github.com/encode/uvicorn'
            ].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => setRepoUrl(preset)}
                className="px-2.5 py-1 rounded-md bg-gray-950 hover:bg-gray-800 text-gray-300 hover:text-white border border-gray-800 transition-all cursor-pointer font-mono"
              >
                {preset.replace('https://github.com/', '')}
              </button>
            ))}
          </div>
        </div>

        {/* Error Alert */}
        {error && (
          <div className="p-4 bg-rose-500/10 border border-rose-500/20 rounded-xl flex items-start gap-3">
            <AlertCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-medium text-rose-300">Audit Failed</h3>
              <p className="text-xs text-rose-400/90 mt-1">{error}</p>
            </div>
          </div>
        )}

        {/* Loading Spinner */}
        {loading && (
          <div className="p-16 bg-gray-900/30 rounded-2xl border border-gray-800/80 flex flex-col items-center justify-center text-center">
            <div className="relative">
              <div className="w-16 h-16 rounded-full border-4 border-indigo-500/20 border-t-indigo-500 animate-spin"></div>
              <Cpu className="w-6 h-6 text-indigo-400 absolute inset-0 m-auto" />
            </div>
            <h3 className="text-base font-semibold text-white mt-5">Autonomous Multi-MCP Swarm Active</h3>
            <p className="text-xs text-gray-400 max-w-lg mt-1 font-mono">
              Querying PyPI Live Registry, CIRCL CVEs, AST Quality Scanner, Secret Scanner, and storing audit chunks in ChromaDB...
            </p>
          </div>
        )}

        {/* Main Content Area */}
        {data && (
          <div className="flex flex-col gap-6">
            
            {/* KPI Cards Row */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
              <div 
                onClick={() => setChatDrawerOpen(true)}
                className="p-4 rounded-xl bg-indigo-950/30 hover:bg-indigo-950/60 border border-indigo-800/60 hover:border-indigo-500 transition-all cursor-pointer group"
              >
                <div className="text-[11px] font-medium text-indigo-300 flex items-center justify-between">
                  <span>RAG Vector Q&A</span>
                  <MessageSquare className="w-3.5 h-3.5 text-indigo-400 group-hover:scale-110 transition-transform" />
                </div>
                <div className="mt-2 text-lg font-bold text-white font-mono flex items-baseline gap-2">
                  Ready to Chat
                  <span className="text-[10px] text-indigo-300 font-sans font-normal flex items-center">
                    Open <ArrowRight className="w-3 h-3 ml-0.5" />
                  </span>
                </div>
                <div className="text-[10px] text-indigo-400/80 mt-1">ChromaDB Indexed</div>
              </div>

              <div 
                onClick={() => setTrajectoryDrawerOpen(true)}
                className="p-4 rounded-xl bg-gray-900/50 hover:bg-gray-900/80 border border-gray-800/80 hover:border-indigo-500/40 transition-all cursor-pointer group"
              >
                <div className="text-[11px] font-medium text-gray-400 flex items-center justify-between">
                  <span>MCP Calls</span>
                  <Server className="w-3.5 h-3.5 text-indigo-400 group-hover:scale-110 transition-transform" />
                </div>
                <div className="mt-2 text-2xl font-bold text-white font-mono flex items-baseline gap-2">
                  {data.cost_telemetry.total_calls}
                  <span className="text-[10px] text-indigo-400 font-sans font-normal flex items-center">
                    Drawer <ArrowRight className="w-3 h-3 ml-0.5" />
                  </span>
                </div>
                <div className="text-[10px] text-gray-500 mt-1">Parallel executed across 6 servers</div>
              </div>

              <div 
                onClick={() => setTracingDrawerOpen(true)}
                className="p-4 rounded-xl bg-gray-900/50 hover:bg-gray-900/80 border border-gray-800/80 hover:border-cyan-500/40 transition-all cursor-pointer group"
              >
                <div className="text-[11px] font-medium text-gray-400 flex items-center justify-between">
                  <span>Trace Spans</span>
                  <Activity className="w-3.5 h-3.5 text-cyan-400 group-hover:scale-110 transition-transform" />
                </div>
                <div className="mt-2 text-2xl font-bold text-white font-mono flex items-baseline gap-2">
                  {data.trace_spans?.length || 0}
                  <span className="text-[10px] text-cyan-400 font-sans font-normal flex items-center">
                    Trace <ArrowRight className="w-3 h-3 ml-0.5" />
                  </span>
                </div>
                <div className="text-[10px] text-gray-500 mt-1">LangGraph execution spans</div>
              </div>

              <div className="p-4 rounded-xl bg-gray-900/50 border border-gray-800/80">
                <div className="text-[11px] font-medium text-gray-400 flex items-center justify-between">
                  <span>Audit Cost & DB</span>
                  <Coins className="w-3.5 h-3.5 text-emerald-400" />
                </div>
                <div className="mt-2 text-2xl font-bold text-emerald-400 font-mono">
                  ${data.cost_telemetry.actual_cost_usd.toFixed(4)}
                </div>
                <div className="text-[10px] text-emerald-500 mt-1">
                  Audit #{data.audit_id || 'Live'} • Saved to DB
                </div>
              </div>
            </div>

            {/* Executive Report & Remediation Patch Deck */}
            <div className="bg-gray-900/50 rounded-2xl border border-gray-800/80 shadow-2xl backdrop-blur-md overflow-hidden">
              
              {/* Header with View Tabs */}
              <div className="px-6 py-4 border-b border-gray-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-gray-950/60">
                <div className="flex items-center space-x-3">
                  <FileText className="w-5 h-5 text-indigo-400" />
                  <div>
                    <h2 className="text-base font-bold text-white tracking-tight">Audit Findings & Remediation Plan</h2>
                    <p className="text-xs text-gray-400 font-mono">{data.repo_target}</p>
                  </div>
                </div>

                <div className="flex items-center space-x-2">
                  <button
                    onClick={downloadPdf}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white shadow-md shadow-emerald-600/20 transition-all cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download PDF
                  </button>

                  <div className="flex bg-gray-900 p-1 rounded-xl border border-gray-800">
                    <button
                      onClick={() => setViewMode('executive')}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                        viewMode === 'executive' 
                          ? 'bg-indigo-600 text-white shadow-sm font-semibold' 
                          : 'text-gray-400 hover:text-gray-200'
                      }`}
                    >
                      Executive View
                    </button>
                    <button
                      onClick={() => setViewMode('raw_markdown')}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                        viewMode === 'raw_markdown' 
                          ? 'bg-indigo-600 text-white shadow-sm font-semibold' 
                          : 'text-gray-400 hover:text-gray-200'
                      }`}
                    >
                      Full Report
                    </button>
                  </div>

                  <button
                    onClick={copyReport}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono bg-gray-800 hover:bg-gray-700 text-gray-300 hover:text-white border border-gray-700/60 transition-all cursor-pointer"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>

              {/* Body Content */}
              <div className="p-6">
                
                {viewMode === 'executive' && (
                  <div className="space-y-6">
                    {/* Top Overview Cards */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div className="p-4 bg-gray-950/80 rounded-xl border border-gray-800/80">
                        <div className="text-xs font-medium text-gray-400 flex items-center gap-2">
                          <Gauge className="w-4 h-4 text-emerald-400" />
                          Architecture Health
                        </div>
                        <div className="text-xl font-bold text-white mt-2">{overview?.archTitle}</div>
                        <p className="text-xs text-gray-400 mt-1 leading-relaxed">
                          {overview?.archDesc}
                        </p>
                      </div>

                      <div className="p-4 bg-gray-950/80 rounded-xl border border-gray-800/80">
                        <div className="text-xs font-medium text-gray-400 flex items-center gap-2">
                          <Bug className="w-4 h-4 text-rose-400" />
                          Security & CVE Advisories
                        </div>
                        <div className={`text-xl font-bold mt-2 ${overview?.cveColor}`}>{overview?.cveTitle}</div>
                        <p className="text-xs text-gray-400 mt-1 leading-relaxed">
                          {overview?.cveDesc}
                        </p>
                      </div>

                      <div className="p-4 bg-gray-950/80 rounded-xl border border-gray-800/80">
                        <div className="text-xs font-medium text-gray-400 flex items-center gap-2">
                          <KeyRound className="w-4 h-4 text-amber-400" />
                          Secrets & Credentials
                        </div>
                        <div className={`text-xl font-bold mt-2 ${overview?.secretColor}`}>{overview?.secretTitle}</div>
                        <p className="text-xs text-gray-400 mt-1 leading-relaxed">
                          {overview?.secretDesc}
                        </p>
                      </div>
                    </div>

                    {/* Formatted Markdown Body */}
                    <div className="prose prose-invert prose-indigo max-w-none text-xs sm:text-sm text-gray-300 leading-relaxed overflow-x-auto">
                      <ReactMarkdown
                        components={{
                          h1: ({node, ...props}) => <h1 className="text-lg font-bold text-white mt-6 mb-3 pb-2 border-b border-gray-800" {...props} />,
                          h2: ({node, ...props}) => <h2 className="text-base font-bold text-indigo-300 mt-6 mb-2 flex items-center gap-2" {...props} />,
                          h3: ({node, ...props}) => <h3 className="text-sm font-semibold text-gray-200 mt-4 mb-1" {...props} />,
                          ul: ({node, ...props}) => <ul className="list-disc pl-5 my-2.5 space-y-1.5 text-gray-300" {...props} />,
                          ol: ({node, ...props}) => <ol className="list-decimal pl-5 my-2.5 space-y-1.5 text-gray-300" {...props} />,
                          table: ({node, ...props}) => (
                            <div className="my-4 overflow-x-auto rounded-xl border border-gray-800 bg-gray-950/60 shadow-inner">
                              <table className="min-w-full divide-y divide-gray-800 text-left text-xs" {...props} />
                            </div>
                          ),
                          thead: ({node, ...props}) => <thead className="bg-gray-900 text-gray-200 font-semibold font-mono" {...props} />,
                          th: ({node, ...props}) => <th className="px-3.5 py-2.5 text-xs font-semibold" {...props} />,
                          td: ({node, ...props}) => <td className="px-3.5 py-2.5 text-xs border-t border-gray-800/60 font-mono text-gray-300" {...props} />,
                          code: ({node, inline, ...props}) => (
                            inline 
                              ? <code className="px-1.5 py-0.5 rounded bg-gray-800 text-indigo-300 font-mono text-[11px]" {...props} />
                              : <div className="p-3 my-2.5 rounded-xl bg-gray-950 font-mono text-xs overflow-x-auto border border-gray-800/80 text-gray-200"><code {...props} /></div>
                          )
                        }}
                      >
                        {data.audit_report_markdown}
                      </ReactMarkdown>
                    </div>
                  </div>
                )}

                {viewMode === 'raw_markdown' && (
                  <div className="prose prose-invert prose-indigo max-w-none text-xs sm:text-sm text-gray-300 leading-relaxed overflow-x-auto">
                    <ReactMarkdown>{data.audit_report_markdown}</ReactMarkdown>
                  </div>
                )}

              </div>
            </div>

          </div>
        )}

      </main>

      {/* ======================================================== */}
      {/* DRAWER: CHAT WITH REPO RAG (VECTOR STORE Q&A)            */}
      {/* ======================================================== */}
      {chatDrawerOpen && (
        <div className="fixed inset-0 z-50 overflow-hidden">
          <div 
            onClick={() => setChatDrawerOpen(false)}
            className="absolute inset-0 bg-black/60 backdrop-blur-sm transition-opacity"
          />

          <div className="fixed inset-y-0 right-0 max-w-full flex pl-10">
            <div className="w-screen max-w-xl bg-gray-950 border-l border-gray-800 shadow-2xl flex flex-col">
              
              {/* Header */}
              <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between bg-gray-900/60">
                <div className="flex items-center space-x-2.5">
                  <div className="w-7 h-7 rounded-lg bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
                    <Bot className="w-4 h-4 text-indigo-400" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white">Repository RAG Assistant</h3>
                    <p className="text-[11px] text-gray-400 font-mono truncate max-w-xs">{data?.repo_target}</p>
                  </div>
                </div>
                <button 
                  onClick={() => setChatDrawerOpen(false)}
                  className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Chat Message List */}
              <div className="p-6 overflow-y-auto space-y-4 flex-1">
                {messages.map((msg, i) => (
                  <div 
                    key={i} 
                    className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
                  >
                    <div className={`max-w-[85%] rounded-2xl px-4 py-3 text-xs sm:text-sm leading-relaxed ${
                      msg.role === 'user'
                        ? 'bg-indigo-600 text-white rounded-br-none shadow-md shadow-indigo-600/20'
                        : 'bg-gray-900 border border-gray-800/90 text-gray-200 rounded-bl-none shadow-sm'
                    }`}>
                      <ReactMarkdown
                        components={{
                          code: ({node, inline, ...props}) => (
                            inline
                              ? <code className="px-1.5 py-0.5 rounded bg-black/40 font-mono text-[11px]" {...props} />
                              : <div className="p-2 my-2 rounded bg-black/60 font-mono text-xs overflow-x-auto"><code {...props} /></div>
                          )
                        }}
                      >
                        {msg.content}
                      </ReactMarkdown>
                    </div>

                    {msg.sources && (
                      <span className="text-[10px] text-gray-500 font-mono mt-1 px-1">
                        Synthesized from {msg.sources} ChromaDB audit vectors
                      </span>
                    )}
                  </div>
                ))}
                {chatLoading && (
                  <div className="flex items-center gap-2 text-xs text-indigo-400 font-mono p-2 bg-gray-900/40 rounded-xl border border-gray-800/60 max-w-[200px]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    Querying vector knowledge...
                  </div>
                )}
                <div ref={chatBottomRef} />
              </div>

              {/* Chat Input Bar */}
              <form onSubmit={handleSendMessage} className="p-4 border-t border-gray-800 bg-gray-900/60 flex items-center gap-2">
                <input
                  type="text"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Ask about vulnerabilities, modularity, or patches..."
                  disabled={chatLoading}
                  className="flex-1 px-4 py-2.5 bg-gray-950 border border-gray-800 rounded-xl text-xs sm:text-sm text-gray-200 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                />
                <button
                  type="submit"
                  disabled={chatLoading || !chatInput.trim()}
                  className="p-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white shadow-md shadow-indigo-600/30 transition-all cursor-pointer"
                >
                  <Send className="w-4 h-4" />
                </button>
              </form>

            </div>
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* DRAWER: SLIDING MULTI-MCP TRAJECTORY SIDE DRAWER         */}
      {/* ======================================================== */}
      {trajectoryDrawerOpen && (
        <div className="fixed inset-0 z-50 overflow-hidden">
          <div 
            onClick={() => setTrajectoryDrawerOpen(false)}
            className="absolute inset-0 bg-black/60 backdrop-blur-sm transition-opacity"
          />

          <div className="fixed inset-y-0 right-0 max-w-full flex pl-10">
            <div className="w-screen max-w-xl bg-gray-950 border-l border-gray-800 shadow-2xl flex flex-col">
              
              <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between bg-gray-900/60">
                <div className="flex items-center space-x-2.5">
                  <Terminal className="w-4 h-4 text-indigo-400" />
                  <h3 className="text-sm font-bold text-white tracking-wide">Multi-MCP Trajectory Stream</h3>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                    {data?.mcp_findings?.length || 0} Events
                  </span>
                </div>
                <button 
                  onClick={() => setTrajectoryDrawerOpen(false)}
                  className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="px-6 py-2.5 border-b border-gray-800/80 flex items-center gap-1.5 overflow-x-auto bg-gray-900/20 text-[11px]">
                {[
                  { id: 'ALL', label: 'All' },
                  { id: 'pypi', label: 'PyPI' },
                  { id: 'cve', label: 'CVE' },
                  { id: 'quality', label: 'AST' },
                  { id: 'secret', label: 'Secrets' },
                  { id: 'cicd', label: 'CI/CD' },
                  { id: 'arch', label: 'Arch' }
                ].map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => setSelectedToolFilter(tab.id)}
                    className={`px-2.5 py-1 rounded-lg font-mono text-[11px] transition-all cursor-pointer ${
                      selectedToolFilter === tab.id 
                        ? 'bg-indigo-600 text-white font-semibold shadow-md shadow-indigo-600/30' 
                        : 'bg-gray-900 text-gray-400 hover:text-gray-200 border border-gray-800/80'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="p-6 overflow-y-auto space-y-3.5 flex-1">
                {filteredFindings.length === 0 ? (
                  <div className="p-10 text-center text-xs text-gray-500 font-mono">
                    No events matching filter "{selectedToolFilter}".
                  </div>
                ) : (
                  filteredFindings.map((finding, idx) => {
                    const meta = getToolMeta(finding.tool);
                    const Icon = meta.icon;
                    const formattedRes = formatFindingResult(finding.result);

                    return (
                      <div
                        key={idx}
                        className="p-4 bg-gray-900/60 border border-gray-800 hover:border-gray-700 rounded-xl transition-all flex flex-col gap-2.5 shadow-sm"
                      >
                        <div className="flex items-center justify-between">
                          <span className={`inline-flex items-center gap-1.5 text-[10px] font-mono font-medium px-2.5 py-0.5 rounded-full border ${meta.color}`}>
                            <Icon className="w-3 h-3" />
                            {finding.tool}
                          </span>
                          <span className="text-[10px] font-mono text-gray-500">#{idx + 1}</span>
                        </div>

                        {finding.args && Object.keys(finding.args).length > 0 && (
                          <div className="text-[11px] font-mono text-gray-400 bg-gray-950 px-2.5 py-1.5 rounded-lg border border-gray-800/60 truncate">
                            <span className="text-gray-500">Query: </span>
                            {JSON.stringify(finding.args)}
                          </div>
                        )}

                        <div className="relative group">
                          <pre className="text-[11px] font-mono text-gray-200 bg-gray-950 p-3 rounded-lg border border-gray-800/80 overflow-x-auto max-h-48 whitespace-pre-wrap leading-relaxed">
                            {formattedRes}
                          </pre>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

            </div>
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* DRAWER: SLIDING EXECUTION TRACING SIDE DRAWER            */}
      {/* ======================================================== */}
      {tracingDrawerOpen && (
        <div className="fixed inset-0 z-50 overflow-hidden">
          <div 
            onClick={() => setTracingDrawerOpen(false)}
            className="absolute inset-0 bg-black/60 backdrop-blur-sm transition-opacity"
          />

          <div className="fixed inset-y-0 right-0 max-w-full flex pl-10">
            <div className="w-screen max-w-xl bg-gray-950 border-l border-gray-800 shadow-2xl flex flex-col">
              
              <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between bg-gray-900/60">
                <div className="flex items-center space-x-2.5">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-sm font-bold text-white tracking-wide">Execution Trace & Spans</h3>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                    {data?.trace_spans?.length || 0} Spans
                  </span>
                </div>
                <button 
                  onClick={() => setTracingDrawerOpen(false)}
                  className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-6 overflow-y-auto space-y-4 flex-1">
                {(!data?.trace_spans || data.trace_spans.length === 0) ? (
                  <div className="p-10 text-center text-xs text-gray-500 font-mono">
                    No trace spans recorded for this audit.
                  </div>
                ) : (
                  <div className="relative border-l border-gray-800 ml-3 space-y-6">
                    {data.trace_spans.map((span, idx) => (
                      <div key={idx} className="relative pl-6">
                        <div className="absolute -left-1.5 top-1.5 w-3 h-3 rounded-full bg-cyan-500/40 border-2 border-cyan-400"></div>
                        
                        <div className="p-3.5 bg-gray-900/60 border border-gray-800 rounded-xl space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-semibold text-white font-mono flex items-center gap-1.5">
                              {span.step}
                            </span>
                            {span.duration_ms && (
                              <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-800/60">
                                {span.duration_ms} ms
                              </span>
                            )}
                          </div>

                          <div className="text-xs text-gray-300 font-medium">{span.action}</div>

                          {span.details && (
                            <div className="text-[11px] font-mono text-gray-400 bg-gray-950 p-2 rounded-lg border border-gray-800/60">
                              {span.details}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

            </div>
          </div>
        </div>
      )}

      {/* ======================================================== */}
      {/* DRAWER: AUDIT HISTORY SIDE DRAWER                        */}
      {/* ======================================================== */}
      {historyDrawerOpen && (
        <div className="fixed inset-0 z-50 overflow-hidden">
          <div 
            onClick={() => setHistoryDrawerOpen(false)}
            className="absolute inset-0 bg-black/60 backdrop-blur-sm transition-opacity"
          />

          <div className="fixed inset-y-0 right-0 max-w-full flex pl-10">
            <div className="w-screen max-w-md bg-gray-950 border-l border-gray-800 shadow-2xl flex flex-col">
              
              <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between bg-gray-900/60">
                <div className="flex items-center space-x-2">
                  <Clock className="w-4 h-4 text-indigo-400" />
                  <h3 className="text-sm font-bold text-white">PostgreSQL Audit History</h3>
                </div>
                <button 
                  onClick={() => setHistoryDrawerOpen(false)}
                  className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-6 overflow-y-auto space-y-3 flex-1">
                {history.length === 0 ? (
                  <div className="p-8 text-center text-xs text-gray-500 font-mono">No audits recorded yet.</div>
                ) : (
                  history.map((h) => (
                    <div
                      key={h.id}
                      onClick={() => loadPastAudit(h.id)}
                      className="p-3.5 bg-gray-900/60 hover:bg-indigo-950/40 border border-gray-800 hover:border-indigo-600/50 rounded-xl cursor-pointer transition-all flex flex-col justify-between"
                    >
                      <div className="font-mono text-xs font-semibold text-indigo-300 truncate">{h.repo_target}</div>
                      <div className="text-[11px] text-gray-500 mt-1">{h.created_at}</div>
                      <div className="mt-2.5 flex items-center justify-between text-[11px] text-gray-400 font-mono">
                        <span>Calls: {h.total_calls}</span>
                        <span className="text-emerald-400 font-semibold">${h.actual_cost_usd?.toFixed(4)}</span>
                      </div>
                    </div>
                  ))
                )}
              </div>

            </div>
          </div>
        </div>
      )}

      {/* User Auth Modal */}
      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-gray-900 border border-gray-800 rounded-2xl w-full max-w-md p-6 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-gray-800">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Lock className="w-4 h-4 text-indigo-400" />
                {isRegistering ? 'Create Security Account' : 'Sign In'}
              </h3>
              <button 
                onClick={() => setAuthModalOpen(false)}
                className="text-gray-400 hover:text-white text-xs cursor-pointer"
              >
                Cancel
              </button>
            </div>

            {authError && (
              <div className="mt-3 p-2.5 bg-rose-500/10 border border-rose-500/20 rounded-lg text-xs text-rose-400">
                {authError}
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="mt-4 space-y-3">
              {isRegistering && (
                <div>
                  <label className="text-[11px] text-gray-400 block mb-1">Full Name</label>
                  <input
                    type="text"
                    value={authName}
                    onChange={(e) => setAuthName(e.target.value)}
                    placeholder="Security Lead"
                    className="w-full px-3 py-2 bg-gray-950 border border-gray-800 rounded-lg text-xs text-white focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                </div>
              )}

              <div>
                <label className="text-[11px] text-gray-400 block mb-1">Email Address</label>
                <input
                  type="email"
                  required
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                  placeholder="analyst@domain.com"
                  className="w-full px-3 py-2 bg-gray-950 border border-gray-800 rounded-lg text-xs text-white focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              <div>
                <label className="text-[11px] text-gray-400 block mb-1">Password</label>
                <input
                  type="password"
                  required
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full px-3 py-2 bg-gray-950 border border-gray-800 rounded-lg text-xs text-white focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              <button
                type="submit"
                className="w-full mt-4 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-medium text-xs transition-all shadow-md shadow-indigo-600/30 cursor-pointer"
              >
                {isRegistering ? 'Register Account' : 'Sign In'}
              </button>
            </form>

            <div className="mt-4 pt-3 border-t border-gray-800 text-center text-xs text-gray-400">
              {isRegistering ? 'Already have an account?' : "Don't have an account?"}{' '}
              <button
                type="button"
                onClick={() => { setIsRegistering(!isRegistering); setAuthError(''); }}
                className="text-indigo-400 hover:underline font-medium cursor-pointer"
              >
                {isRegistering ? 'Sign In here' : 'Register now'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Footer */}
      <footer className="border-t border-gray-800/80 bg-gray-950/60 py-4 mt-auto">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-gray-500">
          <div className="flex items-center gap-2">
            <span>Powered by Multi-Server MCP Architecture</span>
            <span>•</span>
            <span className="text-gray-400">ChromaDB Vector Q&A</span>
          </div>
          <div className="font-mono text-[11px]">
            LangGraph Agent Machine • RAG Vector Store & PDF Exporter
          </div>
        </div>
      </footer>
    </div>
  );
}
