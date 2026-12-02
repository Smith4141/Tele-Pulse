import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FlaskConical,
  KeyRound,
  Radio,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Wifi,
  WifiOff,
  Zap,
} from 'lucide-react';
import {
  clearOtpGatewayEvents,
  fetchOtpGatewayEvents,
  OtpGatewayEvent,
  OtpHandshakeState,
  triggerSimulatedOtp,
} from '../services/telegramService';

interface OtpGatewayDiagnosticPanelProps {
  defaultPhone?: string;
  onUseCapturedOtp?: (code: string, phone?: string) => void;
}

const INITIAL_HANDSHAKE: OtpHandshakeState = {
  phase: 'idle',
  handshakeCompleted: false,
  phone: '',
  dcId: null,
  deliveryChannel: 'none',
  simulated: false,
  lastEventAt: null,
  completedAt: null,
  message: 'Waiting for OTP request or incoming SMS verification stream...',
};

function formatChannelLabel(ch: string): string {
  switch (ch) {
    case 'telegram_app':
      return 'Telegram App (+42777)';
    case 'sms':
      return 'SMS Gateway';
    case 'simulated_sms':
      return 'Simulated SMS';
    case 'call':
      return 'Voice Call';
    case 'string_session':
      return 'StringSession';
    case 'mtproto':
      return 'MTProto';
    default:
      return ch || '—';
  }
}

export const OtpGatewayDiagnosticPanel: React.FC<OtpGatewayDiagnosticPanelProps> = ({
  defaultPhone,
  onUseCapturedOtp,
}) => {
  const [events, setEvents] = useState<OtpGatewayEvent[]>([]);
  const [handshakeState, setHandshakeState] = useState<OtpHandshakeState>(INITIAL_HANDSHAKE);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'sse_fallback' | 'reconnecting'>('connecting');
  const [filterType, setFilterType] = useState<'all' | 'sms_code' | 'handshake' | 'errors'>('all');
  const [simulating, setSimulating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchOtpGatewayEvents();
      setEvents(data.events);
      if (data.handshakeState) {
        setHandshakeState(data.handshakeState);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot();

    let unmounted = false;
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/otp-gateway`;

    const connectWs = () => {
      if (unmounted) return;
      try {
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        ws.onopen = () => {
          if (unmounted) return;
          setWsStatus('connected');
        };

        ws.onmessage = (msg) => {
          if (unmounted) return;
          try {
            const parsed = JSON.parse(String(msg.data || '{}'));
            if (parsed.type === 'snapshot') {
              if (Array.isArray(parsed.events)) setEvents(parsed.events);
              if (parsed.handshakeState) setHandshakeState(parsed.handshakeState);
            } else if (parsed.type === 'otp_event' && parsed.event) {
              const incoming: OtpGatewayEvent = parsed.event;
              setEvents((prev) => [
                incoming,
                ...prev.filter((item) => item.id !== incoming.id),
              ].slice(0, 100));
              if (parsed.handshakeState) {
                setHandshakeState(parsed.handshakeState);
              }
            } else if (parsed.type === 'cleared') {
              setEvents([]);
              if (parsed.handshakeState) setHandshakeState(parsed.handshakeState);
            }
          } catch {
            // ignore malformed frames
          }
        };

        ws.onclose = () => {
          if (unmounted) return;
          setWsStatus('reconnecting');
          reconnectTimerRef.current = setTimeout(connectWs, 3000);
        };

        ws.onerror = () => {
          if (!unmounted) {
            setWsStatus((curr) => (curr === 'connected' ? 'sse_fallback' : curr));
          }
        };
      } catch {
        setWsStatus('sse_fallback');
      }
    };

    connectWs();

    // SSE secondary listener ensures events are received even if an upstream proxy strips WebSocket upgrades
    const es = new EventSource('/api/events');
    const onSseOtpEvent = (e: Event) => {
      try {
        const payload = JSON.parse((e as MessageEvent).data);
        if (payload?.event) {
          const incoming: OtpGatewayEvent = payload.event;
          setEvents((prev) => [
            incoming,
            ...prev.filter((item) => item.id !== incoming.id),
          ].slice(0, 100));
        }
        if (payload?.handshakeState) {
          setHandshakeState(payload.handshakeState);
        }
      } catch {}
    };
    const onSseCleared = (e: Event) => {
      try {
        const payload = JSON.parse((e as MessageEvent).data);
        setEvents([]);
        if (payload?.handshakeState) setHandshakeState(payload.handshakeState);
      } catch {}
    };
    es.addEventListener('otp:gateway_event', onSseOtpEvent);
    es.addEventListener('otp:gateway_cleared', onSseCleared);

    return () => {
      unmounted = true;
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
      try {
        wsRef.current?.close();
      } catch {}
      es.close();
    };
  }, [loadSnapshot]);

  const handleTriggerSimulated = async () => {
    setSimulating(true);
    try {
      await triggerSimulatedOtp(defaultPhone);
    } finally {
      setTimeout(() => setSimulating(false), 850);
    }
  };

  const handleClear = async () => {
    const res = await clearOtpGatewayEvents();
    setEvents(res.events);
    if (res.handshakeState) setHandshakeState(res.handshakeState);
  };

  const handleCopyCode = async (id: string, code: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedId(id);
      setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
    } catch {}
  };

  const filteredEvents = events.filter((ev) => {
    if (filterType === 'sms_code') {
      return Boolean(ev.otpCode) || ev.eventType === 'sms_code_received';
    }
    if (filterType === 'handshake') {
      return ev.eventType === 'handshake_complete' || ev.handshakeCompleted;
    }
    if (filterType === 'errors') {
      return ev.eventType === 'otp_error';
    }
    return true;
  });

  const latestCodeEvent = events.find((e) => Boolean(e.otpCode));

  const handshakeBannerStyle =
    handshakeState.phase === 'handshake_complete'
      ? 'border-emerald-200 dark:border-emerald-800/80 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
      : handshakeState.phase === 'code_received'
      ? 'border-sky-200 dark:border-sky-800/80 bg-sky-50/70 dark:bg-sky-950/30 text-sky-800 dark:text-sky-200'
      : handshakeState.phase === 'awaiting_code'
      ? 'border-amber-200 dark:border-amber-800/80 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-200'
      : handshakeState.phase === 'error'
      ? 'border-rose-200 dark:border-rose-800/80 bg-rose-50/70 dark:bg-rose-950/30 text-rose-800 dark:text-rose-200'
      : 'border-neutral-200 dark:border-neutral-800 bg-neutral-50/70 dark:bg-neutral-950/60 text-neutral-700 dark:text-neutral-300';

  return (
    <div className="p-4 sm:p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 space-y-4">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2 flex-wrap">
            <Radio className="w-4 h-4 text-sky-500" />
            <h2 className="text-sm font-bold text-neutral-900 dark:text-white">
              OTP Gateway Diagnostic
            </h2>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${
                wsStatus === 'connected'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
                  : wsStatus === 'sse_fallback'
                  ? 'bg-sky-50 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 border-sky-200 dark:border-sky-800'
                  : 'bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800'
              }`}
            >
              {wsStatus === 'connected' ? (
                <Wifi className="w-3 h-3" />
              ) : (
                <WifiOff className="w-3 h-3" />
              )}
              <span>
                {wsStatus === 'connected'
                  ? 'WebSocket Live (/ws/otp-gateway)'
                  : wsStatus === 'sse_fallback'
                  ? 'API Stream Active (/api/events)'
                  : 'Connecting Stream...'}
              </span>
            </span>
          </div>
          <p className="text-xs text-neutral-500 dark:text-neutral-400">
            Monitors the real-time WebSocket &amp; API event stream for incoming SMS/Telegram verification codes and MTProto handshake completion events.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={handleTriggerSimulated}
            disabled={simulating}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white disabled:opacity-50"
          >
            <FlaskConical className={`w-3.5 h-3.5 ${simulating ? 'animate-pulse' : ''}`} />
            <span>{simulating ? 'Simulating OTP Flow...' : 'Trigger Simulated OTP'}</span>
          </button>
          <button
            type="button"
            onClick={loadSnapshot}
            disabled={loading}
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-50 dark:hover:bg-neutral-800"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={handleClear}
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-neutral-200 dark:border-neutral-700 text-neutral-600 dark:text-neutral-300 hover:bg-neutral-50 dark:hover:bg-neutral-800"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Real-Time Handshake Completion & SMS Code Status Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div className={`lg:col-span-2 p-3.5 rounded-lg border ${handshakeBannerStyle} flex flex-col sm:flex-row sm:items-center justify-between gap-3`}>
          <div className="flex items-start gap-2.5 min-w-0">
            {handshakeState.handshakeCompleted ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
            ) : handshakeState.phase === 'error' ? (
              <ShieldAlert className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" />
            ) : handshakeState.phase === 'code_received' || handshakeState.phase === 'awaiting_code' ? (
              <Zap className="w-5 h-5 text-sky-500 shrink-0 mt-0.5 animate-pulse" />
            ) : (
              <Activity className="w-5 h-5 text-neutral-400 shrink-0 mt-0.5" />
            )}
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-[11px] font-bold uppercase tracking-wider">
                  Handshake Completion Status:
                </span>
                <span className="text-xs font-bold">
                  {handshakeState.handshakeCompleted
                    ? 'HANDSHAKE COMPLETE'
                    : handshakeState.phase === 'code_received'
                    ? 'VERIFICATION CODE RECEIVED'
                    : handshakeState.phase === 'awaiting_code'
                    ? 'AWAITING OTP VERIFICATION'
                    : handshakeState.phase === 'error'
                    ? 'OTP HANDSHAKE ERROR'
                    : 'IDLE / LISTENING'}
                </span>
                {handshakeState.simulated && handshakeState.phase !== 'idle' && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30">
                    Simulated Test
                  </span>
                )}
              </div>
              <p className="text-xs opacity-90 break-words">{handshakeState.message}</p>
              <div className="text-[11px] font-mono opacity-80 flex flex-wrap items-center gap-2 pt-0.5 tabular-nums">
                <span>Phone: {handshakeState.phone || defaultPhone || '—'}</span>
                <span>·</span>
                <span>Channel: {formatChannelLabel(handshakeState.deliveryChannel)}</span>
                {handshakeState.dcId && (
                  <>
                    <span>·</span>
                    <span>DC {handshakeState.dcId}</span>
                  </>
                )}
                {handshakeState.completedAt && (
                  <>
                    <span>·</span>
                    <span>Completed: {new Date(handshakeState.completedAt).toLocaleTimeString()}</span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="shrink-0 flex items-center gap-1.5 self-start sm:self-center">
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                handshakeState.handshakeCompleted
                  ? 'bg-emerald-500 shadow-xs shadow-emerald-500/60'
                  : handshakeState.phase === 'awaiting_code' || handshakeState.phase === 'code_received'
                  ? 'bg-amber-400 animate-ping'
                  : handshakeState.phase === 'error'
                  ? 'bg-rose-500'
                  : 'bg-neutral-400'
              }`}
            />
            <span className="text-[11px] font-mono font-semibold">
              {handshakeState.handshakeCompleted ? '200 VERIFIED' : handshakeState.phase.toUpperCase()}
            </span>
          </div>
        </div>

        {/* Latest Verification Code Captured */}
        <div className="p-3.5 rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50/70 dark:bg-neutral-950/60 flex flex-col justify-between gap-2">
          <div className="text-[11px] font-medium uppercase tracking-wide text-neutral-500 flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-sky-500" />
            <span>Last Captured SMS/OTP Code</span>
          </div>
          {latestCodeEvent?.otpCode ? (
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-lg font-mono font-bold tracking-widest text-neutral-900 dark:text-white tabular-nums">
                  {latestCodeEvent.otpCode}
                </div>
                <div className="text-[10px] font-mono text-neutral-500">
                  {latestCodeEvent.phone} · {latestCodeEvent.simulated ? 'Simulated' : 'Live Stream'}
                </div>
              </div>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => handleCopyCode(latestCodeEvent.id, latestCodeEvent.otpCode!)}
                  className="px-2 py-1 text-[11px] font-semibold rounded border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 flex items-center gap-1"
                >
                  {copiedId === latestCodeEvent.id ? (
                    <Check className="w-3 h-3 text-emerald-500" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copiedId === latestCodeEvent.id ? 'Copied' : 'Copy'}</span>
                </button>
                {onUseCapturedOtp && (
                  <button
                    type="button"
                    onClick={() => onUseCapturedOtp(latestCodeEvent.otpCode!, latestCodeEvent.phone)}
                    className="px-2 py-1 text-[11px] font-semibold rounded bg-emerald-600 hover:bg-emerald-500 text-white"
                  >
                    Fill
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="text-xs text-neutral-500 dark:text-neutral-400">
              No SMS verification code captured yet. Click <strong>Trigger Simulated OTP</strong> or configure an external webhook to <code className="font-mono text-[10px]">POST /api/otp-gateway/webhook</code>.
            </div>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-neutral-100 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800">
          {(
            [
              { id: 'all', label: `All Events (${events.length})` },
              { id: 'sms_code', label: 'SMS Verification Codes' },
              { id: 'handshake', label: 'Handshake Events' },
              { id: 'errors', label: 'Errors' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFilterType(f.id)}
              className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors ${
                filterType === f.id
                  ? 'bg-white dark:bg-neutral-800 text-sky-600 dark:text-sky-400 shadow-xs'
                  : 'text-neutral-500 hover:text-neutral-900 dark:hover:text-white'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="text-[11px] font-mono text-neutral-500">
          WS Endpoint: /ws/otp-gateway · Webhook: /api/otp-gateway/webhook
        </div>
      </div>

      {/* Event Stream Log Table */}
      <div className="overflow-x-auto max-h-[320px] overflow-y-auto rounded-lg border border-neutral-200 dark:border-neutral-800">
        <table className="w-full text-left text-xs tabular-nums">
          <thead className="sticky top-0 z-10 text-[11px] text-neutral-500 border-b border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950">
            <tr>
              <th className="py-2 px-3 font-medium">Timestamp</th>
              <th className="py-2 px-3 font-medium">Event / Message</th>
              <th className="py-2 px-3 font-medium">Source / Channel</th>
              <th className="py-2 px-3 font-medium">OTP Code</th>
              <th className="py-2 px-3 font-medium text-right">Handshake</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/70">
            {filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-7 text-center text-neutral-400">
                  No WebSocket or API OTP stream events recorded yet. Click <strong>Trigger Simulated OTP</strong> to test locally or initiate a live OTP request.
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev) => {
                const isExpanded = expandedId === ev.id;
                return (
                  <React.Fragment key={ev.id}>
                    <tr className="hover:bg-neutral-50/70 dark:hover:bg-neutral-800/40">
                      <td className="py-2 px-3 font-mono text-[11px] text-neutral-500 whitespace-nowrap align-top">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-2 px-3 align-top">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-mono text-[10px] font-semibold px-1.5 py-0.5 rounded bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300">
                            {ev.eventType}
                          </span>
                          {ev.simulated && (
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-50 dark:bg-sky-950/60 text-sky-600 dark:text-sky-300 border border-sky-200 dark:border-sky-800">
                              SIMULATED
                            </span>
                          )}
                          {ev.payload && (
                            <button
                              type="button"
                              onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                              className="inline-flex items-center gap-0.5 text-[10px] font-semibold text-sky-600 dark:text-sky-400 hover:underline"
                            >
                              {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                              <span>Payload</span>
                            </button>
                          )}
                        </div>
                        <div className="text-[11px] text-neutral-700 dark:text-neutral-300 mt-0.5">
                          {ev.message}
                        </div>
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-neutral-500 whitespace-nowrap align-top">
                        <div>{ev.source}</div>
                        <div className="text-[10px] text-neutral-400">
                          {formatChannelLabel(ev.deliveryChannel)}{ev.dcId ? ` · DC ${ev.dcId}` : ''}
                        </div>
                      </td>
                      <td className="py-2 px-3 font-mono align-top whitespace-nowrap">
                        {ev.otpCode ? (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-sky-50 dark:bg-sky-950/60 border border-sky-200 dark:border-sky-800 text-sky-700 dark:text-sky-300 font-bold tracking-wider">
                            {ev.otpCode}
                          </span>
                        ) : (
                          <span className="text-neutral-400">—</span>
                        )}
                      </td>
                      <td className="py-2 px-3 text-right whitespace-nowrap align-top">
                        {ev.handshakeCompleted ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300 text-[10px] font-bold">
                            <CheckCircle2 className="w-3 h-3" />
                            Complete
                          </span>
                        ) : ev.eventType === 'otp_error' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-rose-700 dark:text-rose-300 text-[10px] font-bold">
                            Error
                          </span>
                        ) : (
                          <span className="text-[11px] text-neutral-400 font-mono">Pending</span>
                        )}
                      </td>
                    </tr>
                    {isExpanded && ev.payload && (
                      <tr>
                        <td colSpan={5} className="px-4 py-2.5 bg-neutral-950/90 text-neutral-200">
                          <pre className="p-2.5 rounded bg-black/50 border border-neutral-800 font-mono text-[10px] overflow-x-auto">
                            {JSON.stringify(ev.payload, null, 2)}
                          </pre>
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
  );
};
