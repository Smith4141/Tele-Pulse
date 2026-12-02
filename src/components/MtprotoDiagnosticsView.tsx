import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Trash2,
  Wifi,
  WifiOff,
  XCircle,
} from 'lucide-react';
import { MTProtoConfig, UserbotSession } from '../types';
import {
  clearMTProtoInitLogs,
  exportMTProtoInitLogsToJson,
  fetchMTProtoInitLogs,
  MTProtoDiagnosticResult,
  MTProtoInitLogEntry,
  pingUserbotSession,
} from '../services/telegramService';

interface MtprotoDiagnosticsViewProps {
  userbotSessions: UserbotSession[];
  mtprotoConfig: MTProtoConfig;
  onUpdateUserbotSessions: (sessions: UserbotSession[]) => void;
  onNavigateToGateways?: () => void;
}

type LogFilterMode = 'all' | 'errors' | 'flood' | 'auth';

interface SessionPingSnapshot {
  latencyMs: number;
  statusCode: number;
  statusLabel: string;
  dcId: number | null;
  dcServer: string;
  pingOk: boolean;
  sessionAuthorized: boolean;
  errorMessage: string | null;
  checkedAt: string;
}

const ACTION_LABELS: Record<MTProtoInitLogEntry['action'], string> = {
  diagnostic_ping: 'Ping Server',
  test_connection: 'Test Connection',
  otp_request: 'OTP Request',
  otp_sign_in: 'OTP Sign-In',
  connect_session: 'StringSession Import',
  auto_reconnect: 'Auto-Reconnect',
  session_ping: 'Session Ping',
  dispatch_error: 'Runtime Dispatch Error',
};

function getSessionStatusDisplay(session: UserbotSession): {
  label: string;
  toneClass: string;
  category: 'healthy' | 'warning' | 'error' | 'offline';
} {
  if (session.healthStatus === 'auth_key_unregistered') {
    return {
      label: 'AuthKeyUnregistered (401)',
      toneClass: 'text-rose-600 dark:text-rose-400',
      category: 'error',
    };
  }
  if (session.healthStatus === 'user_deactivated') {
    return {
      label: 'UserDeactivated (403)',
      toneClass: 'text-rose-600 dark:text-rose-400',
      category: 'error',
    };
  }
  if (session.healthStatus === 'flood_wait') {
    return {
      label: session.floodWaitSeconds
        ? `FloodWait (${session.floodWaitSeconds}s)`
        : 'FloodWait Active',
      toneClass: 'text-amber-600 dark:text-amber-400',
      category: 'warning',
    };
  }
  if (session.healthStatus === 'flagged_spambot' || session.spambotStatus === 'limited') {
    return {
      label: 'PEER_FLOOD / SpamBot Limited',
      toneClass: 'text-amber-600 dark:text-amber-400',
      category: 'warning',
    };
  }
  if (session.healthStatus === 'active' && session.isConnected && session.isLiveTelegramClient) {
    return {
      label: 'Connected & Authorized',
      toneClass: 'text-emerald-600 dark:text-emerald-400',
      category: 'healthy',
    };
  }
  if (session.healthStatus === 'active' && session.isConnected) {
    return {
      label: 'Authorized (Standby)',
      toneClass: 'text-emerald-600 dark:text-emerald-400',
      category: 'healthy',
    };
  }
  return {
    label: 'Disconnected / OTP Needed',
    toneClass: 'text-neutral-500 dark:text-neutral-400',
    category: 'offline',
  };
}

export const MtprotoDiagnosticsView: React.FC<MtprotoDiagnosticsViewProps> = ({
  userbotSessions,
  mtprotoConfig,
  onUpdateUserbotSessions,
  onNavigateToGateways,
}) => {
  const [logs, setLogs] = useState<MTProtoInitLogEntry[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [pingingIds, setPingingIds] = useState<Record<string, boolean>>({});
  const [pingingAll, setPingingAll] = useState(false);
  const [sessionPings, setSessionPings] = useState<Record<string, SessionPingSnapshot>>({});
  const [logFilter, setLogFilter] = useState<LogFilterMode>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedLogIds, setExpandedLogIds] = useState<Record<string, boolean>>({});
  const [exporting, setExporting] = useState(false);
  const [lastDiagnostic, setLastDiagnostic] = useState<MTProtoDiagnosticResult | null>(null);

  const loadData = useCallback(async () => {
    setLogsLoading(true);
    try {
      const [fetchedLogs, ubRes] = await Promise.all([
        fetchMTProtoInitLogs(),
        fetch('/api/userbots').then((r) => (r.ok ? r.json() : null)).catch(() => null),
      ]);
      setLogs(fetchedLogs);
      if (Array.isArray(ubRes?.userbots)) {
        onUpdateUserbotSessions(ubRes.userbots);
      }
    } finally {
      setLogsLoading(false);
    }
  }, [onUpdateUserbotSessions]);

  useEffect(() => {
    void loadData();
  }, []);

  useEffect(() => {
    const es = new EventSource('/api/events');
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);

    const onConnected = () => setSseConnected(true);
    const onInitLog = (e: Event) => {
      try {
        const entry: MTProtoInitLogEntry = JSON.parse((e as MessageEvent).data);
        if (!entry?.id) return;
        setLogs((prev) => {
          if (prev.some((item) => item.id === entry.id)) return prev;
          return [entry, ...prev].slice(0, 100);
        });
      } catch {}
    };

    es.addEventListener('connected', onConnected);
    es.addEventListener('mtproto:init_log', onInitLog);
    return () => es.close();
  }, []);

  const handlePingSession = useCallback(
    async (session: UserbotSession) => {
      setPingingIds((prev) => ({ ...prev, [session.id]: true }));
      try {
        const res = await pingUserbotSession(session.id);
        if (res.diagnostic) {
          setLastDiagnostic(res.diagnostic);
          setSessionPings((prev) => ({
            ...prev,
            [session.id]: {
              latencyMs: res.diagnostic!.latencyMs,
              statusCode: res.diagnostic!.statusCode,
              statusLabel: res.diagnostic!.statusLabel,
              dcId: res.diagnostic!.dcId,
              dcServer: res.diagnostic!.dcServer,
              pingOk: res.diagnostic!.pingOk,
              sessionAuthorized: res.diagnostic!.sessionAuthorized,
              errorMessage: res.diagnostic!.errorMessage,
              checkedAt: res.diagnostic!.checkedAt,
            },
          }));
        }
        if (res.userbot) {
          onUpdateUserbotSessions(
            userbotSessions.map((u) => (u.id === res.userbot.id ? res.userbot : u))
          );
        }
        const refreshedLogs = await fetchMTProtoInitLogs();
        setLogs(refreshedLogs);
      } finally {
        setPingingIds((prev) => ({ ...prev, [session.id]: false }));
      }
    },
    [onUpdateUserbotSessions, userbotSessions]
  );

  const handlePingAll = async () => {
    if (userbotSessions.length === 0) return;
    setPingingAll(true);
    try {
      for (const session of userbotSessions) {
        await handlePingSession(session);
      }
    } finally {
      setPingingAll(false);
    }
  };

  const handleClearLogs = async () => {
    await clearMTProtoInitLogs();
    setLogs([]);
    setExpandedLogIds({});
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      await exportMTProtoInitLogsToJson(logs, lastDiagnostic);
    } finally {
      setExporting(false);
    }
  };

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((entry) => {
      const hay = `${entry.resultLabel} ${entry.errorMessage || ''} ${entry.phone} ${entry.dc}`.toLowerCase();
      if (logFilter === 'errors' && entry.result === 'success') return false;
      if (logFilter === 'flood' && !/flood|peer_flood|420|429/i.test(hay)) return false;
      if (
        logFilter === 'auth' &&
        !/auth|401|403|deactivated|unregistered|otp|session/i.test(hay)
      ) {
        return false;
      }
      if (q && !hay.includes(q)) return false;
      return true;
    });
  }, [logs, logFilter, searchQuery]);

  const connectedCount = useMemo(
    () =>
      userbotSessions.filter(
        (u) => u.healthStatus === 'active' && (u.isConnected || u.isLiveTelegramClient)
      ).length,
    [userbotSessions]
  );

  const issueSessionCount = useMemo(
    () =>
      userbotSessions.filter((u) =>
        ['flood_wait', 'flagged_spambot', 'auth_key_unregistered', 'user_deactivated'].includes(
          u.healthStatus
        )
      ).length,
    [userbotSessions]
  );

  const errorLogCount = useMemo(
    () => logs.filter((l) => l.result !== 'success').length,
    [logs]
  );

  const latestLatencyMs = useMemo(() => {
    const pingValues = Object.values(sessionPings) as SessionPingSnapshot[];
    if (pingValues.length > 0) {
      return pingValues[pingValues.length - 1].latencyMs;
    }
    const recentWithLatency = logs.find((l) => l.latencyMs > 0);
    return recentWithLatency?.latencyMs ?? null;
  }, [sessionPings, logs]);

  return (
    <div className="space-y-6">
      {/* Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-neutral-900 dark:text-white">
            MTProto Diagnostics
          </h1>
          <div className="mt-1 flex items-center flex-wrap gap-2 text-xs text-neutral-500 dark:text-neutral-400">
            <span>Real-time session telemetry, FloodWait &amp; AuthKeyUnregistered log monitor, and Telegram DC ping testing</span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5 font-medium text-neutral-700 dark:text-neutral-300">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  sseConnected ? 'bg-emerald-500' : 'bg-amber-500'
                }`}
              />
              {sseConnected ? 'Live Stream Active' : 'Connecting Stream'}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          {onNavigateToGateways && (
            <button
              type="button"
              onClick={onNavigateToGateways}
              className="px-3 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-50 dark:hover:bg-neutral-800 whitespace-nowrap shrink-0"
            >
              Manage Gateways
            </button>
          )}
          <button
            type="button"
            onClick={loadData}
            disabled={logsLoading}
            className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-50 dark:hover:bg-neutral-800 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${logsLoading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={handlePingAll}
            disabled={pingingAll || userbotSessions.length === 0}
            className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Activity className={`w-3.5 h-3.5 ${pingingAll ? 'animate-pulse' : ''}`} />
            <span>{pingingAll ? 'Pinging Sessions...' : 'Ping All Sessions'}</span>
          </button>
        </div>
      </div>

      {/* Summary Metric Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900">
          <div className="text-xs text-neutral-500 dark:text-neutral-400">Registered Sessions</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-neutral-900 dark:text-white">
            {userbotSessions.length}
          </div>
          <div className="mt-1 text-[11px] text-neutral-500 tabular-nums">
            API ID: {mtprotoConfig.apiId || 'Configured on Server'}
          </div>
        </div>

        <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900">
          <div className="text-xs text-neutral-500 dark:text-neutral-400">Live Connected</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {connectedCount} / {userbotSessions.length}
          </div>
          <div className="mt-1 text-[11px] text-neutral-500">
            Authorized MTProto sockets
          </div>
        </div>

        <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900">
          <div className="text-xs text-neutral-500 dark:text-neutral-400">Flagged / Error Logs</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
            {issueSessionCount} · {errorLogCount}
          </div>
          <div className="mt-1 text-[11px] text-neutral-500">
            Flagged lines · Logged errors
          </div>
        </div>

        <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900">
          <div className="text-xs text-neutral-500 dark:text-neutral-400">Latest Telegram RTT</div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
            {latestLatencyMs !== null ? `${latestLatencyMs} ms` : '—'}
          </div>
          <div className="mt-1 text-[11px] text-neutral-500">
            MTProto Api.Ping response
          </div>
        </div>
      </div>

      {/* Registered MTProto Sessions Table with Per-Session Ping Server Button */}
      <div className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 overflow-hidden">
        <div className="px-5 py-4 border-b border-neutral-200 dark:border-neutral-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-neutral-900 dark:text-white">
              Registered MTProto Sessions
            </h2>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">
              Test individual session reachability, DC routing, and authorization status directly against Telegram servers.
            </p>
          </div>
          <div className="text-xs text-neutral-500 font-mono tabular-nums">
            {userbotSessions.length} session{userbotSessions.length === 1 ? '' : 's'}
          </div>
        </div>

        {userbotSessions.length === 0 ? (
          <div className="p-8 text-center space-y-3">
            <p className="text-sm font-medium text-neutral-700 dark:text-neutral-300">
              No MTProto sessions registered yet.
            </p>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">
              Connect a Telegram phone number or import a StringSession on the server to run live diagnostics.
            </p>
            {onNavigateToGateways && (
              <button
                type="button"
                onClick={onNavigateToGateways}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white"
              >
                Open Gateways &amp; APIs
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs tabular-nums">
              <thead className="bg-neutral-50 dark:bg-neutral-950 border-b border-neutral-200 dark:border-neutral-800 text-[11px] text-neutral-500">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Session &amp; Phone</th>
                  <th className="py-2.5 px-4 font-medium">Real-Time Status</th>
                  <th className="py-2.5 px-4 font-medium">Data Center &amp; Transport</th>
                  <th className="py-2.5 px-4 font-medium">Last Ping Result</th>
                  <th className="py-2.5 px-4 font-medium text-right">Connectivity Test</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/70">
                {userbotSessions.map((session) => {
                  const statusInfo = getSessionStatusDisplay(session);
                  const pingSnap = sessionPings[session.id];
                  const isPinging = Boolean(pingingIds[session.id]);
                  const dcId = pingSnap?.dcId ?? session.account?.dcId ?? null;

                  return (
                    <tr
                      key={session.id}
                      className="hover:bg-neutral-50/70 dark:hover:bg-neutral-800/30 align-top"
                    >
                      <td className="py-3 px-4">
                        <div className="font-semibold text-neutral-900 dark:text-white">
                          {session.label}
                        </div>
                        <div className="mt-0.5 text-[11px] font-mono text-neutral-500 flex items-center gap-1.5 flex-wrap">
                          <span>{session.phone || 'No Phone'}</span>
                          <span aria-hidden="true">·</span>
                          <span>ID: {session.id}</span>
                          {session.apiId && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>API {session.apiId}</span>
                            </>
                          )}
                        </div>
                      </td>

                      <td className="py-3 px-4">
                        <div className={`inline-flex items-center gap-1.5 font-semibold ${statusInfo.toneClass}`}>
                          {statusInfo.category === 'healthy' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          ) : statusInfo.category === 'warning' ? (
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          ) : statusInfo.category === 'error' ? (
                            <XCircle className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <WifiOff className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{statusInfo.label}</span>
                        </div>
                        {session.spambotMessage && (
                          <div className="mt-1 text-[11px] text-neutral-500 dark:text-neutral-400 max-w-xs break-words">
                            {session.spambotMessage}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 font-mono text-[11px] text-neutral-700 dark:text-neutral-300">
                        <div className="flex items-center gap-1.5">
                          <Server className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                          <span>{dcId ? `DC ${dcId}` : 'DC Unassigned'}</span>
                        </div>
                        <div className="mt-0.5 text-neutral-500">
                          {session.proxy?.enabled && session.proxy.host
                            ? `${session.proxy.type.toUpperCase()} ${session.proxy.host}:${session.proxy.port}`
                            : 'Direct TCP Socket'}
                        </div>
                      </td>

                      <td className="py-3 px-4">
                        {pingSnap ? (
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-1.5 font-mono text-[11px]">
                              <span
                                className={
                                  pingSnap.pingOk
                                    ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                                    : 'font-semibold text-rose-600 dark:text-rose-400'
                                }
                              >
                                {pingSnap.pingOk ? 'Pong OK' : `Code ${pingSnap.statusCode}`}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="text-neutral-700 dark:text-neutral-300">
                                {pingSnap.latencyMs} ms
                              </span>
                            </div>
                            <div className="text-[11px] text-neutral-500 truncate max-w-[220px]" title={pingSnap.statusLabel}>
                              {pingSnap.dcServer || pingSnap.statusLabel}
                            </div>
                          </div>
                        ) : (
                          <span className="text-[11px] text-neutral-400">
                            Not pinged this session
                          </span>
                        )}
                      </td>

                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handlePingSession(session)}
                          disabled={isPinging}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-950/70 whitespace-nowrap shrink-0 disabled:opacity-50"
                        >
                          <Wifi className={`w-3.5 h-3.5 ${isPinging ? 'animate-pulse' : ''}`} />
                          <span>{isPinging ? 'Pinging...' : 'Ping Server'}</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Real-Time Error & MTProto Event Logs */}
      <div className="rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 overflow-hidden">
        <div className="px-5 py-4 border-b border-neutral-200 dark:border-neutral-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-neutral-900 dark:text-white">
              MTProto Connection &amp; Error Logs ({filteredLogs.length})
            </h2>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">
              Live trace of FloodWait, PEER_FLOOD, AuthKeyUnregistered, UserDeactivated, and Ping Server responses.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-neutral-100 dark:bg-neutral-950">
              {(
                [
                  { id: 'all', label: 'All Logs' },
                  { id: 'errors', label: 'Errors Only' },
                  { id: 'flood', label: 'FloodWait / PEER_FLOOD' },
                  { id: 'auth', label: 'AuthKey / 401' },
                ] as { id: LogFilterMode; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setLogFilter(tab.id)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    logFilter === tab.id
                      ? 'bg-white dark:bg-neutral-800 text-neutral-900 dark:text-white shadow-xs'
                      : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter phone, error, DC..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:border-sky-500 w-44"
              />
            </div>

            <button
              type="button"
              onClick={handleExport}
              disabled={exporting}
              className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-50 dark:hover:bg-neutral-800 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exporting ? 'Exporting...' : 'Export JSON'}</span>
            </button>

            {logs.length > 0 && (
              <button
                type="button"
                onClick={handleClearLogs}
                className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-600 dark:text-neutral-300 hover:text-rose-600 dark:hover:text-rose-400 whitespace-nowrap shrink-0"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="bg-neutral-50 dark:bg-neutral-950 border-b border-neutral-200 dark:border-neutral-800 text-[11px] text-neutral-500">
              <tr>
                <th className="py-2.5 px-4 font-medium whitespace-nowrap">Timestamp</th>
                <th className="py-2.5 px-4 font-medium">Event &amp; Error Detail</th>
                <th className="py-2.5 px-4 font-medium whitespace-nowrap">Phone / Action</th>
                <th className="py-2.5 px-4 font-medium whitespace-nowrap">Code</th>
                <th className="py-2.5 px-4 font-medium whitespace-nowrap">Data Center &amp; Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/70">
              {logsLoading && logs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-neutral-400">
                    Loading MTProto diagnostic logs...
                  </td>
                </tr>
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-neutral-400">
                    No matching diagnostic events recorded. Click &quot;Ping Server&quot; on any session above to test Telegram connectivity.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => {
                  const ts = new Date(log.timestamp);
                  const timeStr = Number.isNaN(ts.getTime())
                    ? log.timestamp
                    : `${ts.toLocaleDateString()} ${ts.toLocaleTimeString()}`;
                  const hasTrace = Boolean(log.stackTrace || log.errorDetails);
                  const isExpanded = Boolean(expandedLogIds[log.id]);

                  return (
                    <React.Fragment key={log.id}>
                      <tr className="hover:bg-neutral-50/70 dark:hover:bg-neutral-800/30 align-top">
                        <td className="py-2.5 px-4 font-mono text-[11px] text-neutral-500 whitespace-nowrap">
                          <span className="inline-flex items-center gap-1">
                            <Clock className="w-3 h-3 text-neutral-400" />
                            {timeStr}
                          </span>
                        </td>
                        <td className="py-2.5 px-4">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {log.result === 'success' ? (
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                            ) : log.result === 'partial' ? (
                              <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                            ) : (
                              <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                            )}
                            <span className="font-semibold text-neutral-900 dark:text-white">
                              {log.resultLabel}
                            </span>
                            {hasTrace && (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedLogIds((prev) => ({
                                    ...prev,
                                    [log.id]: !prev[log.id],
                                  }))
                                }
                                className="inline-flex items-center gap-0.5 text-[11px] font-medium text-sky-600 dark:text-sky-400 hover:underline ml-1"
                              >
                                {isExpanded ? (
                                  <>
                                    <ChevronUp className="w-3 h-3" />
                                    <span>Hide Trace</span>
                                  </>
                                ) : (
                                  <>
                                    <ChevronDown className="w-3 h-3" />
                                    <span>Inspect Trace</span>
                                  </>
                                )}
                              </button>
                            )}
                          </div>
                          {log.errorMessage && (
                            <div className="mt-0.5 text-[11px] text-neutral-500 dark:text-neutral-400 max-w-xl break-words">
                              {log.errorMessage}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-[11px] text-neutral-600 dark:text-neutral-300 whitespace-nowrap">
                          <div className="font-mono">{log.phone || '—'}</div>
                          <div className="text-neutral-400">
                            {ACTION_LABELS[log.action] || log.action}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] whitespace-nowrap">
                          {log.errorCode === null ? (
                            <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                              200 OK
                            </span>
                          ) : (
                            <span
                              className={`font-semibold ${
                                log.result === 'partial'
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-rose-600 dark:text-rose-400'
                              }`}
                            >
                              {log.errorCode}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-neutral-600 dark:text-neutral-300 whitespace-nowrap">
                          <span>{log.dc || 'DC —'}</span>
                          {log.latencyMs > 0 && (
                            <span className="text-neutral-400"> · {log.latencyMs}ms</span>
                          )}
                        </td>
                      </tr>
                      {isExpanded && hasTrace && (
                        <tr className="bg-neutral-50 dark:bg-neutral-950/70">
                          <td colSpan={5} className="p-4 space-y-2">
                            {log.errorDetails && (
                              <div>
                                <div className="text-[11px] font-semibold text-neutral-500 mb-1">
                                  Error Payload
                                </div>
                                <pre className="p-3 rounded-lg bg-neutral-900 text-emerald-300 font-mono text-[11px] overflow-x-auto max-h-44">
                                  {JSON.stringify(log.errorDetails, null, 2)}
                                </pre>
                              </div>
                            )}
                            {log.stackTrace && (
                              <div>
                                <div className="text-[11px] font-semibold text-neutral-500 mb-1">
                                  Stack Trace
                                </div>
                                <pre className="p-3 rounded-lg bg-neutral-900 text-amber-200 font-mono text-[11px] overflow-x-auto max-h-44 whitespace-pre-wrap break-all">
                                  {log.stackTrace}
                                </pre>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
