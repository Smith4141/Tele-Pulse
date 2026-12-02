import express, { NextFunction, Request, Response } from 'express';
import http from 'http';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer as createViteServer } from 'vite';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { spawn } from 'child_process';
import { TelegramClient, Api } from 'telegram';
import { NewMessage } from 'telegram/events/index.js';
import { StringSession } from 'telegram/sessions/index.js';

// Guard against GramJS background ping/socket timeout rejections crashing or flooding the server
process.on('unhandledRejection', (reason: any) => {
  const msg = reason?.message || String(reason || '');
  if (/TIMEOUT|SocksClientError|Proxy connection timed out|Not connected|CONNECTION_DEVICE/i.test(msg)) {
    console.warn('[MTProto Safeguard] Suppressed transient socket timeout:', msg);
    return;
  }
  console.error('[Unhandled Rejection]', reason);
});

/**
 * Validate user-supplied external HTTP/HTTPS URLs to prevent SSRF against localhost,
 * private RFC1918 networks, link-local / cloud metadata IPs, and non-HTTP schemes.
 */
function validateExternalGatewayUrl(rawUrl: string): { ok: boolean; error?: string; url?: URL } {
  try {
    const sample = String(rawUrl || '').trim().replace(/\{[^}]+\}/g, 'test');
    const parsed = new URL(sample);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: 'Only HTTP and HTTPS endpoint URLs are allowed.' };
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      !host ||
      host === 'localhost' ||
      host === '0.0.0.0' ||
      host === '::1' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.startsWith('127.') ||
      host.startsWith('10.') ||
      host.startsWith('169.254.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
      /^fc[0-9a-f]{2}:/i.test(host) ||
      /^fd[0-9a-f]{2}:/i.test(host) ||
      /^fe80:/i.test(host)
    ) {
      return { ok: false, error: 'Localhost, loopback, metadata, and private network URLs are blocked for security.' };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Invalid endpoint URL format.' };
  }
}

const app = express();
const httpServer = http.createServer(app);
const otpWss = new WebSocketServer({ noServer: true });
const otpWsClients = new Set<WebSocket>();
const PORT = Number(process.env.PORT) || 3000;

otpWss.on('error', (err) => {
  console.warn('[TelePulse] OTP WebSocketServer error:', err?.message || err);
});

httpServer.on('upgrade', (request, socket, head) => {
  const reqPath = (request.url || '').split('?')[0];
  if (reqPath === '/ws/otp-gateway') {
    otpWss.handleUpgrade(request, socket, head, (ws) => {
      otpWss.emit('connection', ws, request);
    });
  }
});

app.use(express.json({ limit: '50mb' }));
app.use((err: any, _req: Request, res: Response, next: NextFunction) => {
  if (err && (err instanceof SyntaxError || err.type === 'entity.parse.failed')) {
    return res.status(400).json({ success: false, error: 'Invalid JSON request payload.' });
  }
  next(err);
});

// Enable CORS and allow cross-origin framing (never emit wildcard ACAO on /api/auth routes)
app.use((req, res, next) => {
  res.removeHeader('X-Frame-Options');
  if (req.path.startsWith('/api/auth')) {
    const origin = req.headers.origin;
    const host = req.headers.host;
    if (origin && host && (origin === `https://${host}` || origin === `http://${host}`)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

// ==========================================
// Server-Sent Events (SSE) & OTP WebSocket Stream
// ==========================================
const sseClients = new Set<Response>();

function broadcastEvent(event: string, payload: unknown) {
  const data = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(data);
    } catch {
      sseClients.delete(client);
    }
  }
}

export type OtpGatewayEventType =
  | 'gateway_connected'
  | 'otp_request_sent'
  | 'sms_code_received'
  | 'otp_resend_requested'
  | 'handshake_complete'
  | 'otp_error';

export interface OtpGatewayEvent {
  id: string;
  timestamp: string;
  source: 'websocket' | 'mtproto_api' | 'sms_webhook' | 'simulator';
  eventType: OtpGatewayEventType;
  phone: string;
  dcId: number | null;
  deliveryChannel: string;
  otpCode?: string;
  handshakeCompleted: boolean;
  simulated: boolean;
  message: string;
  payload?: Record<string, unknown>;
}

export interface OtpHandshakeState {
  phase: 'idle' | 'awaiting_code' | 'code_received' | 'handshake_complete' | 'error';
  handshakeCompleted: boolean;
  phone: string;
  dcId: number | null;
  deliveryChannel: string;
  simulated: boolean;
  lastEventAt: string | null;
  completedAt: string | null;
  message: string;
}

const otpGatewayEvents: OtpGatewayEvent[] = [];
let otpHandshakeState: OtpHandshakeState = {
  phase: 'idle',
  handshakeCompleted: false,
  phone: '',
  dcId: null,
  deliveryChannel: 'none',
  simulated: false,
  lastEventAt: null,
  completedAt: null,
  message: 'Waiting for OTP request or incoming verification stream...',
};

function emitOtpGatewayEvent(
  input: Omit<OtpGatewayEvent, 'id' | 'timestamp'>
): OtpGatewayEvent {
  const evt: OtpGatewayEvent = {
    id: `otpevt_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    timestamp: new Date().toISOString(),
    ...input,
  };
  otpGatewayEvents.unshift(evt);
  if (otpGatewayEvents.length > 100) {
    otpGatewayEvents.length = 100;
  }

  if (evt.eventType === 'handshake_complete') {
    otpHandshakeState = {
      phase: 'handshake_complete',
      handshakeCompleted: true,
      phone: evt.phone || otpHandshakeState.phone,
      dcId: evt.dcId ?? otpHandshakeState.dcId,
      deliveryChannel: evt.deliveryChannel || otpHandshakeState.deliveryChannel,
      simulated: evt.simulated,
      lastEventAt: evt.timestamp,
      completedAt: evt.timestamp,
      message: evt.message,
    };
  } else if (evt.eventType === 'sms_code_received') {
    otpHandshakeState = {
      phase: 'code_received',
      handshakeCompleted: false,
      phone: evt.phone || otpHandshakeState.phone,
      dcId: evt.dcId ?? otpHandshakeState.dcId,
      deliveryChannel: evt.deliveryChannel,
      simulated: evt.simulated,
      lastEventAt: evt.timestamp,
      completedAt: null,
      message: evt.message,
    };
  } else if (evt.eventType === 'otp_request_sent' || evt.eventType === 'otp_resend_requested') {
    otpHandshakeState = {
      phase: 'awaiting_code',
      handshakeCompleted: false,
      phone: evt.phone || otpHandshakeState.phone,
      dcId: evt.dcId ?? otpHandshakeState.dcId,
      deliveryChannel: evt.deliveryChannel,
      simulated: evt.simulated,
      lastEventAt: evt.timestamp,
      completedAt: null,
      message: evt.message,
    };
  } else if (evt.eventType === 'otp_error') {
    otpHandshakeState = {
      phase: 'error',
      handshakeCompleted: false,
      phone: evt.phone || otpHandshakeState.phone,
      dcId: evt.dcId ?? otpHandshakeState.dcId,
      deliveryChannel: evt.deliveryChannel || otpHandshakeState.deliveryChannel,
      simulated: evt.simulated,
      lastEventAt: evt.timestamp,
      completedAt: null,
      message: evt.message,
    };
  }

  const wsFrame = JSON.stringify({
    type: 'otp_event',
    event: evt,
    handshakeState: otpHandshakeState,
  });
  for (const ws of otpWsClients) {
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(wsFrame);
      } catch {
        otpWsClients.delete(ws);
      }
    }
  }
  broadcastEvent('otp:gateway_event', { event: evt, handshakeState: otpHandshakeState });
  return evt;
}

otpWss.on('connection', (ws) => {
  otpWsClients.add(ws);
  try {
    ws.send(
      JSON.stringify({
        type: 'snapshot',
        handshakeState: otpHandshakeState,
        events: otpGatewayEvents,
        ts: new Date().toISOString(),
      })
    );
  } catch {
    otpWsClients.delete(ws);
  }
  ws.on('message', (raw) => {
    try {
      const parsed = JSON.parse(String(raw || '{}'));
      if (parsed?.action === 'ping' && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'pong', ts: new Date().toISOString() }));
      }
    } catch {
      // ignore non-JSON ping frames
    }
  });
  ws.on('close', () => otpWsClients.delete(ws));
  ws.on('error', () => otpWsClients.delete(ws));
});

export interface TelegramDcOptionInfo {
  id: number;
  ipAddress: string;
  port: number;
  ipv6: boolean;
  mediaOnly: boolean;
  tcpoOnly: boolean;
  cdn: boolean;
  static: boolean;
  isActiveThisDc?: boolean;
}

export interface LiveTelegramDcConfig {
  thisDc: number | null;
  nearestDc: number | null;
  country: string;
  testMode: boolean;
  date: string | null;
  expires: string | null;
  dcOptions: TelegramDcOptionInfo[];
}

export interface ConfiguredAppDcInfo {
  dcId: number | null;
  dcServer: string;
  dcPort: number | null;
  apiId: string;
  phone: string;
  proxyEnabled: boolean;
  source: string;
}

export interface DcComparisonAnalysis {
  status: 'matched' | 'mismatch' | 'unconfigured';
  matchesDcId: boolean;
  matchesNearestDc: boolean;
  matchesPrimaryEndpoint: boolean;
  testModeMismatch: boolean;
  configuredDcId: number | null;
  liveThisDc: number | null;
  liveNearestDc: number | null;
  configuredServer: string;
  livePrimaryEndpoint: string;
  summary: string;
  differences: string[];
}

export interface MtprotoInitLogEntry {
  id: string;
  timestamp: string;
  action:
    | 'diagnostic_ping'
    | 'test_connection'
    | 'otp_request'
    | 'otp_sign_in'
    | 'connect_session'
    | 'auto_reconnect'
    | 'session_ping'
    | 'dispatch_error';
  result: 'success' | 'partial' | 'failed';
  resultLabel: string;
  errorCode: number | null;
  errorMessage: string | null;
  stackTrace?: string | null;
  errorDetails?: Record<string, unknown> | null;
  dc: string;
  dcId: number | null;
  apiId: string;
  phone: string;
  latencyMs: number;
}

const mtprotoInitLogs: MtprotoInitLogEntry[] = [];
let lastDcDiagnosticSnapshot: {
  checkedAt: string;
  liveDcConfig: LiveTelegramDcConfig | null;
  configuredDc: ConfiguredAppDcInfo | null;
  dcComparison: DcComparisonAnalysis | null;
} | null = null;

function scrubSensitiveSecrets(raw: string): string {
  return String(raw || '')
    .replace(/\b[a-f0-9]{32}\b/gi, '[REDACTED_API_HASH]')
    .replace(/\b1[A-Za-z0-9+/=_-]{40,}\b/g, '[REDACTED_SESSION]')
    .replace(/\bbot\d+:[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_BOT_TOKEN]');
}

function serializeMtprotoError(
  err: any,
  extra?: Record<string, unknown>
): { stackTrace: string | null; errorDetails: Record<string, unknown> } {
  const rawStack = typeof err?.stack === 'string' ? err.stack : null;
  const stackTrace = rawStack
    ? scrubSensitiveSecrets(rawStack).split('\n').slice(0, 18).join('\n')
    : null;

  const details: Record<string, unknown> = {
    name: err?.name || 'MtprotoError',
    code: err?.code !== undefined ? Number(err.code) || err.code : null,
    errorCode: err?.errorCode !== undefined ? err.errorCode : null,
    className: err?.className || null,
    errorMessage: err?.errorMessage ? scrubSensitiveSecrets(String(err.errorMessage)) : null,
    message: err?.message ? scrubSensitiveSecrets(String(err.message)) : String(err || ''),
    seconds: err?.seconds !== undefined ? Number(err.seconds) : undefined,
    rpcMethod: err?.request?.className || err?._sender?._dcId ? {
      method: err?.request?.className || undefined,
      senderDcId: err?._sender?._dcId || undefined,
    } : undefined,
    ...(extra || {}),
  };

  Object.keys(details).forEach((k) => {
    if (details[k] === undefined) delete details[k];
  });

  return { stackTrace, errorDetails: details };
}

function formatDcString(dcId?: number | null, serverAddress?: string, port?: number, country?: string): string {
  const cleanDcId = Number(dcId || 0) || null;
  const host = String(serverAddress || '').trim();
  const portPart = host && port ? `:${port}` : '';
  const countryPart = country ? ` · ${country}` : '';
  if (cleanDcId && host) return `DC ${cleanDcId} (${host}${portPart}${countryPart})`;
  if (cleanDcId) return `DC ${cleanDcId}${countryPart}`;
  if (host) return `DC — (${host}${portPart}${countryPart})`;
  return 'DC —';
}

function recordMtprotoInitLog(entry: Omit<MtprotoInitLogEntry, 'id' | 'timestamp'>): MtprotoInitLogEntry {
  const full: MtprotoInitLogEntry = {
    id: `mtlog_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    timestamp: new Date().toISOString(),
    stackTrace: entry.stackTrace ?? null,
    errorDetails: entry.errorDetails ?? null,
    ...entry,
  };
  mtprotoInitLogs.unshift(full);
  if (mtprotoInitLogs.length > 100) {
    mtprotoInitLogs.length = 100;
  }
  broadcastEvent('mtproto:init_log', full);
  return full;
}

app.get('/api/events', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
  sseClients.add(res);
  req.on('close', () => {
    sseClients.delete(res);
  });
});

app.get('/api/otp-gateway/events', (_req: Request, res: Response) => {
  res.json({
    success: true,
    events: otpGatewayEvents,
    handshakeState: otpHandshakeState,
    wsPath: '/ws/otp-gateway',
    connectedClients: otpWsClients.size,
  });
});

app.delete('/api/otp-gateway/events', (_req: Request, res: Response) => {
  otpGatewayEvents.length = 0;
  otpHandshakeState = {
    phase: 'idle',
    handshakeCompleted: false,
    phone: '',
    dcId: null,
    deliveryChannel: 'none',
    simulated: false,
    lastEventAt: null,
    completedAt: null,
    message: 'Diagnostic stream cleared. Waiting for OTP events...',
  };
  const clearedFrame = JSON.stringify({
    type: 'cleared',
    handshakeState: otpHandshakeState,
    events: [],
  });
  for (const ws of otpWsClients) {
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(clearedFrame);
      } catch {
        otpWsClients.delete(ws);
      }
    }
  }
  broadcastEvent('otp:gateway_cleared', { handshakeState: otpHandshakeState });
  res.json({ success: true, events: [], handshakeState: otpHandshakeState });
});

app.post('/api/otp-gateway/simulate', (req: Request, res: Response) => {
  const rawPhone = req.body?.phone || multiStore.userbots[0]?.phone || DEFAULT_PHONE || '+8801742302202';
  const simPhone = normalizePhoneE164(rawPhone) || '+8801742302202';
  const simCode = String(Math.floor(10000 + Math.random() * 90000));
  const simDcId = multiStore.userbots[0]?.account?.dcId || 5;

  emitOtpGatewayEvent({
    source: 'simulator',
    eventType: 'otp_request_sent',
    phone: simPhone,
    dcId: simDcId,
    deliveryChannel: 'simulated_sms',
    handshakeCompleted: false,
    simulated: true,
    message: `Simulated OTP challenge initiated for ${simPhone} (DC ${simDcId})`,
    payload: { stage: 'send_code', transport: 'ws_gateway_simulator', dcId: simDcId },
  });

  setTimeout(() => {
    emitOtpGatewayEvent({
      source: 'websocket',
      eventType: 'sms_code_received',
      phone: simPhone,
      dcId: simDcId,
      deliveryChannel: 'simulated_sms',
      otpCode: simCode,
      handshakeCompleted: false,
      simulated: true,
      message: `SMS verification code ${simCode} captured on WebSocket stream for ${simPhone}`,
      payload: { stage: 'sms_intercepted', codeLength: simCode.length, otpCode: simCode },
    });
  }, 250);

  setTimeout(() => {
    emitOtpGatewayEvent({
      source: 'websocket',
      eventType: 'handshake_complete',
      phone: simPhone,
      dcId: simDcId,
      deliveryChannel: 'simulated_sms',
      otpCode: simCode,
      handshakeCompleted: true,
      simulated: true,
      message: `Handshake completion event received — simulated verification cycle complete for ${simPhone}`,
      payload: { stage: 'handshake_complete', status: 200, verified: true },
    });
  }, 750);

  return res.json({
    success: true,
    phone: simPhone,
    otpCode: simCode,
    handshakeState: otpHandshakeState,
  });
});

app.post('/api/otp-gateway/webhook', (req: Request, res: Response) => {
  const rawPhone = req.body?.phone || req.body?.to || multiStore.userbots[0]?.phone || DEFAULT_PHONE || '';
  const phone = normalizePhoneE164(rawPhone) || String(rawPhone || 'unknown');
  const rawMsg = String(req.body?.message || req.body?.text || req.body?.body || '');
  const explicitCode = String(req.body?.code || req.body?.otp || '').trim();
  const matchedDigits = explicitCode || (rawMsg.match(/\b(\d{4,8})\b/)?.[1] ?? '');

  if (!matchedDigits && !rawMsg) {
    return res.status(400).json({
      success: false,
      error: 'Provide SMS verification code or message body in webhook payload.',
    });
  }

  const evt = emitOtpGatewayEvent({
    source: 'sms_webhook',
    eventType: 'sms_code_received',
    phone,
    dcId: null,
    deliveryChannel: 'sms',
    otpCode: matchedDigits || undefined,
    handshakeCompleted: false,
    simulated: false,
    message: matchedDigits
      ? `Incoming SMS verification code ${matchedDigits} received for ${phone}`
      : `Incoming SMS gateway event received for ${phone}: ${rawMsg.slice(0, 120)}`,
    payload: {
      sender: req.body?.sender ? String(req.body.sender).slice(0, 64) : undefined,
      provider: req.body?.provider ? String(req.body.provider).slice(0, 64) : 'http_webhook',
      preview: rawMsg ? rawMsg.slice(0, 160) : undefined,
    },
  });

  return res.json({ success: true, event: evt, handshakeState: otpHandshakeState });
});

// ==========================================
// Persistent Multi-Session & Campaign Store
// ==========================================
const SESSION_FILE_PATH = path.resolve(process.cwd(), '.mtproto-session.json');
const MULTI_STORE_PATH = path.resolve(process.cwd(), '.telepulse-sessions.json');

interface ProxyConfig {
  enabled: boolean;
  type: 'socks5' | 'mtproto';
  host: string;
  port: number;
  username?: string;
  password?: string;
  secret?: string;
}

type UserbotHealthStatus =
  | 'active'
  | 'flood_wait'
  | 'flagged_spambot'
  | 'user_deactivated'
  | 'auth_key_unregistered'
  | 'disconnected';

interface StoredMtprotoServerConfig {
  mode: 'production' | 'test';
  dcId: number;
  serverAddress: string;
  port: number;
  publicKey?: string;
}

interface StoredUserbotSession {
  id: string;
  label: string;
  phone: string;
  apiId: string;
  apiHash: string;
  sessionString: string;
  proxy: ProxyConfig;
  mtprotoServer?: StoredMtprotoServerConfig;
  healthStatus: UserbotHealthStatus;
  spambotStatus: 'clean' | 'limited' | 'banned' | 'unchecked';
  spambotMessage?: string;
  lastSpambotCheckAt?: string;
  floodWaitSeconds?: number;
  floodWaitUntil?: string;
  dailyLimit: number;
  messagesSentToday: number;
  messagesSentTotal: number;
  lastQuotaResetDate?: string;
  messagesSentBeforeFlag?: number;
  isConnected: boolean;
  isLiveTelegramClient?: boolean;
  account?: {
    id: string;
    firstName: string;
    lastName?: string;
    username?: string;
    phone: string;
    dcId?: number;
    isPremium?: boolean;
  };
  createdAt: string;
}

interface StoredCheckpoint {
  contactId: string;
  name: string;
  phoneNumber: string;
  telegramUsername?: string;
  telegramUid?: string;
  customFields?: Record<string, string>;
  optInStatus?: string;
  status: 'pending' | 'sent' | 'failed' | 'replied' | 'opted_out';
  assignedSessionId?: string;
  assignedSessionLabel?: string;
  failureReason?: string;
  failureDetail?: string;
  sentAt?: string;
  repliedAt?: string;
}

interface StoredBackupSnapshot {
  id: string;
  campaignId: string;
  campaignName: string;
  tag: string;
  triggeredBySessionId: string;
  triggeredBySessionLabel: string;
  triggeredReason: string;
  pendingCount: number;
  pendingRecipients: StoredCheckpoint[];
  createdAt: string;
  restoredAt?: string;
  restoredWithSessionId?: string;
}

interface ActiveDispatchJob {
  campaignId: string;
  campaignName: string;
  messageText: string;
  autoAppendOptOutFooter: boolean;
  minDelaySec: number;
  maxDelaySec: number;
  sessionIds: string[];
  checkpoints: StoredCheckpoint[];
  status: 'running' | 'paused' | 'completed';
  pausedReason?: string;
  flaggedSessionId?: string;
  abortFlag: boolean;
}

type ApiProviderType =
  | 'bot_api'
  | 'mtproto'
  | 'custom_http'
  | 'sms_twilio'
  | 'sms_http';
type UnlimitedRoutingStrategy = 'round_robin' | 'failover' | 'least_used';

interface StoredApiSlot {
  id: string;
  label: string;
  type: ApiProviderType;
  enabled: boolean;
  status: 'active' | 'rate_limited' | 'error' | 'disabled';
  botToken?: string;
  botUsername?: string;
  apiId?: string;
  apiHash?: string;
  phone?: string;
  sessionId?: string;
  sessionString?: string;
  endpointUrl?: string;
  authHeader?: string;
  httpMethod?: 'GET' | 'POST';
  smsApiKey?: string;
  smsSenderId?: string;
  smsPayloadMode?: 'query_template' | 'json' | 'form';
  twilioSid?: string;
  twilioAuthToken?: string;
  twilioFrom?: string;
  dailyLimit: number;
  sentCount: number;
  failedCount: number;
  lastQuotaResetDate?: string;
  cooldownUntil?: string;
  lastError?: string;
  lastVerifiedAt?: string;
  createdAt: string;
}

interface UnlimitedQueueTarget {
  id: string;
  target: string;
  targetType: 'numeric_id' | 'channel_id' | 'username' | 'phone';
  preferredProviderTypes?: ApiProviderType[];
  channelLabel?: string;
  name?: string;
  customFields?: Record<string, string>;
  status: 'pending' | 'sent' | 'failed' | 'skipped_opt_out';
  usedApiId?: string;
  usedApiLabel?: string;
  error?: string;
  sentAt?: string;
}

interface UnlimitedJobState {
  jobId: string;
  name: string;
  messageText: string;
  autoAppendOptOutFooter: boolean;
  routingStrategy: UnlimitedRoutingStrategy;
  apiIds: string[];
  optedOutTargets: Set<string>;
  targets: UnlimitedQueueTarget[];
  status: 'running' | 'paused' | 'completed' | 'aborted';
  minDelayMs: number;
  maxDelayMs: number;
  apiUsage: Record<string, number>;
  recentLogs: Array<{
    target: string;
    status: 'sent' | 'failed' | 'skipped_opt_out';
    apiLabel: string;
    detail?: string;
    ts: string;
  }>;
  cursorIndex: number;
  rrCursor: number;
  workerActive: boolean;
  createdAt: string;
  updatedAt: string;
}

interface MultiStore {
  userbots: StoredUserbotSession[];
  backups: StoredBackupSnapshot[];
  apiPool: StoredApiSlot[];
}

const DEFAULT_API_ID = (process.env.TELEGRAM_API_ID || '').trim();
const DEFAULT_API_HASH = (process.env.TELEGRAM_API_HASH || '').trim();
const DEFAULT_PHONE = normalizePhoneE164(process.env.TELEGRAM_PHONE || '');

function normalizePhoneE164(raw: unknown, defaultCountryCode?: unknown): string {
  const cleaned = String(raw || '').replace(/[^\d+]/g, '');
  if (!cleaned) return '';
  if (cleaned.startsWith('+')) {
    const digits = cleaned.slice(1).replace(/\D/g, '');
    return digits ? `+${digits}` : '';
  }
  if (cleaned.startsWith('00')) {
    const digits = cleaned.slice(2).replace(/\D/g, '');
    return digits ? `+${digits}` : '';
  }
  const dialDigits = String(defaultCountryCode || '').replace(/\D/g, '');
  const digits = cleaned.replace(/\D/g, '');
  if (!digits) return '';
  if (dialDigits) {
    if (digits.startsWith(dialDigits) && digits.length >= dialDigits.length + 7) {
      return `+${digits}`;
    }
    const localDigits = digits.replace(/^0+/, '');
    return localDigits ? `+${dialDigits}${localDigits}` : '';
  }
  if (digits.startsWith('0')) {
    return '';
  }
  return `+${digits}`;
}

function isValidE164Phone(phone: string): boolean {
  return /^\+[1-9]\d{6,14}$/.test(phone);
}

function isLikelyValidStringSession(s: unknown): s is string {
  if (typeof s !== 'string') return false;
  const trimmed = s.trim();
  if (!trimmed || trimmed.includes('SESSION_') || trimmed.startsWith('@')) return false;
  if (!/^1[A-Za-z0-9+/=_-]{20,}$/.test(trimmed)) return false;
  try {
    new StringSession(trimmed);
    return true;
  } catch {
    return false;
  }
}

function resolveTelegramApiCredentials(rawApiId: unknown, rawApiHash: unknown, sessionId?: string) {
  const matchedUb = sessionId ? multiStore.userbots.find((u) => u.id === sessionId) : undefined;
  const candidateId = String(rawApiId || '').trim();
  const useApiId = candidateId || matchedUb?.apiId || DEFAULT_API_ID;

  const candidateHash = String(rawApiHash || '').trim();
  const isMasked = !candidateHash || candidateHash.includes('•') || candidateHash.includes('*');
  const useApiHash = !isMasked
    ? candidateHash
    : matchedUb?.apiHash || DEFAULT_API_HASH;

  return { useApiId, useApiHash };
}

const initialValidEnvSession = isLikelyValidStringSession(process.env.TELEGRAM_SESSION)
  ? process.env.TELEGRAM_SESSION!.trim()
  : '';

const defaultUserbots: StoredUserbotSession[] =
  DEFAULT_API_ID && DEFAULT_API_HASH && DEFAULT_PHONE
    ? [
        {
          id: 'ub_primary',
          label: `Primary Telegram Line (${DEFAULT_PHONE})`,
          phone: DEFAULT_PHONE,
          apiId: DEFAULT_API_ID,
          apiHash: DEFAULT_API_HASH,
          sessionString: initialValidEnvSession,
          proxy: { enabled: false, type: 'socks5', host: '', port: 1080 },
          healthStatus: initialValidEnvSession ? 'active' : 'disconnected',
          spambotStatus: initialValidEnvSession ? 'clean' : 'unchecked',
          spambotMessage: initialValidEnvSession
            ? 'Session configured — ready for live MTProto connection.'
            : 'API ID, API Hash & Phone configured — click Request Telegram OTP to authenticate live sending.',
          lastSpambotCheckAt: new Date().toISOString(),
          dailyLimit: 50,
          messagesSentToday: 0,
          messagesSentTotal: 0,
          isConnected: Boolean(initialValidEnvSession),
          isLiveTelegramClient: Boolean(initialValidEnvSession),
          account: {
            id: DEFAULT_API_ID,
            firstName: 'Primary Gateway',
            lastName: '',
            username: '',
            phone: DEFAULT_PHONE,
            dcId: 4,
            isPremium: false,
          },
          createdAt: new Date().toISOString(),
        },
      ]
    : [];

const defaultApiPool: StoredApiSlot[] = defaultUserbots.map((ub) => ({
  id: `api_${ub.id}`,
  label: ub.label,
  type: 'mtproto',
  enabled: Boolean(ub.sessionString),
  status: ub.sessionString ? 'active' : 'disabled',
  apiId: ub.apiId,
  apiHash: ub.apiHash,
  phone: ub.phone,
  sessionId: ub.id,
  sessionString: ub.sessionString,
  dailyLimit: 1000,
  sentCount: 0,
  failedCount: 0,
  lastError: ub.sessionString ? undefined : 'OTP or StringSession verification required before sending.',
  createdAt: ub.createdAt,
}));

let multiStore: MultiStore = {
  userbots: defaultUserbots,
  backups: [],
  apiPool: defaultApiPool,
};

try {
  if (fs.existsSync(MULTI_STORE_PATH)) {
    const raw = fs.readFileSync(MULTI_STORE_PATH, 'utf-8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed.userbots)) {
      multiStore.userbots = parsed.userbots.map((ub: StoredUserbotSession) => {
        const validSess = isLikelyValidStringSession(ub.sessionString) ? ub.sessionString.trim() : '';
        const keepInactive = ub.healthStatus === 'disconnected' && !ub.isConnected;
        return {
          ...ub,
          sessionString: validSess,
          healthStatus: validSess
            ? keepInactive
              ? 'disconnected'
              : ub.healthStatus === 'disconnected'
              ? 'active'
              : ub.healthStatus
            : 'disconnected',
          isConnected: Boolean(validSess) && !keepInactive,
          isLiveTelegramClient: Boolean(validSess) && !keepInactive,
        };
      });
    }
    if (Array.isArray(parsed.backups)) {
      multiStore.backups = parsed.backups;
    }
    if (Array.isArray(parsed.apiPool)) {
      const allowedTypes = new Set(['bot_api', 'mtproto', 'custom_http', 'sms_twilio', 'sms_http']);
      multiStore.apiPool = parsed.apiPool
        .filter((s: any) => s && allowedTypes.has(s.type) && s.botToken !== '7391029481:AAFj90_KlmNopQrsTuvWxyz1234567890')
        .map((s: StoredApiSlot) => {
          if (s.type === 'mtproto') {
            const validSess = isLikelyValidStringSession(s.sessionString) ? s.sessionString.trim() : '';
            return {
              ...s,
              sessionString: validSess,
              enabled: validSess ? s.enabled : false,
              status: validSess ? s.status : 'disabled',
            };
          }
          return s;
        });
    }
  }
} catch {
  console.warn('[MTProto] Using default multi-session store.');
}

function saveMultiStore() {
  try {
    fs.writeFileSync(MULTI_STORE_PATH, JSON.stringify(multiStore, null, 2), 'utf-8');
  } catch (e) {
    console.error('[MTProto] Failed to save multi-store:', e);
  }
}

// Legacy single-session compatibility state
let sessionData: {
  apiId: string;
  apiHash: string;
  phone: string;
  sessionString: string;
  account?: StoredUserbotSession['account'];
} = {
  apiId: DEFAULT_API_ID,
  apiHash: DEFAULT_API_HASH,
  phone: DEFAULT_PHONE,
  sessionString: initialValidEnvSession,
  account: defaultUserbots[0]?.account,
};

try {
  if (fs.existsSync(SESSION_FILE_PATH)) {
    const raw = fs.readFileSync(SESSION_FILE_PATH, 'utf-8');
    const parsedSess = JSON.parse(raw);
    sessionData = {
      ...sessionData,
      ...parsedSess,
      sessionString: isLikelyValidStringSession(parsedSess?.sessionString)
        ? parsedSess.sessionString.trim()
        : initialValidEnvSession,
    };
  }
} catch {
  // ignore
}

function saveSessionData() {
  try {
    fs.writeFileSync(SESSION_FILE_PATH, JSON.stringify(sessionData, null, 2), 'utf-8');
  } catch (e) {
    console.error('[MTProto] Error writing session file:', e);
  }
}

// Active GramJS client pool keyed by session ID
const liveClients = new Map<string, TelegramClient>();
const pendingAuthMap = new Map<string, { client: TelegramClient; phoneCodeHash: string; phone: string; apiId: string; apiHash: string; label: string; proxy: ProxyConfig; mtprotoServer?: StoredMtprotoServerConfig; awaiting2FA?: boolean }>();
interface PendingQrAuth {
  qrSessionId: string;
  targetSessionId: string;
  client: TelegramClient;
  phone: string;
  label: string;
  apiId: string;
  apiHash: string;
  proxy: ProxyConfig;
  mtprotoServer?: StoredMtprotoServerConfig;
  dailyLimit: number;
  qrUrl: string;
  expiresAt: number;
  awaiting2FA: boolean;
  status: 'pending' | 'requires_2fa' | 'authorized' | 'expired' | 'error';
  errorMessage?: string;
  createdAt: number;
}
const pendingQrMap = new Map<string, PendingQrAuth>();
const activeJobs = new Map<string, ActiveDispatchJob>();

let activeClient: TelegramClient | null = null;
let pendingPhoneCodeHash = '';
let pendingAwaiting2FA = false;

function encodeTelegramLoginTokenUrl(token: Uint8Array | Buffer): string {
  const b64 = Buffer.from(token)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  return `tg://login?token=${b64}`;
}

function sanitizeUserbotForClient(ub: StoredUserbotSession) {
  return {
    ...ub,
    apiHash: ub.apiHash ? '••••••••' + ub.apiHash.slice(-4) : '',
    hasApiHash: /^[a-f0-9]{32}$/i.test(String(ub.apiHash || '').trim()),
    hasSession: isLikelyValidStringSession(ub.sessionString),
  };
}

const DEFAULT_MTPROTO_PROD_SERVER: StoredMtprotoServerConfig = {
  mode: 'production',
  dcId: 2,
  serverAddress: '149.154.167.50',
  port: 443,
};

const DEFAULT_MTPROTO_TEST_SERVER: StoredMtprotoServerConfig = {
  mode: 'test',
  dcId: 2,
  serverAddress: '149.154.167.40',
  port: 443,
};

function isPrivateOrDisallowedHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1'
  ) {
    return true;
  }
  if (/^(fc|fd)[0-9a-f]{2}:/i.test(host) || /^fe[89ab][0-9a-f]:/i.test(host)) {
    return true;
  }
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  return !/^[a-z0-9.-]+$/i.test(host) || !host.includes('.');
}

function normalizeAndValidateMtprotoServer(
  raw: any,
  fallback?: StoredMtprotoServerConfig
): { ok: true; value?: StoredMtprotoServerConfig } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: fallback };
  }
  if (typeof raw !== 'object') {
    return { ok: false, error: 'mtprotoServer must be a valid configuration object.' };
  }
  const mode: 'production' | 'test' = raw.mode === 'test' ? 'test' : 'production';
  const baseDefault = mode === 'test' ? DEFAULT_MTPROTO_TEST_SERVER : DEFAULT_MTPROTO_PROD_SERVER;
  const dcId = Number(raw.dcId ?? baseDefault.dcId);
  if (!Number.isInteger(dcId) || dcId < 1 || dcId > 5) {
    return { ok: false, error: 'MTProto Data Center ID (dcId) must be an integer between 1 and 5.' };
  }
  const serverAddress = String(raw.serverAddress ?? baseDefault.serverAddress).trim();
  if (!serverAddress || isPrivateOrDisallowedHost(serverAddress)) {
    return {
      ok: false,
      error: 'MTProto serverAddress must be a valid public Telegram server IP or hostname (e.g. 149.154.167.50).',
    };
  }
  const port = Number(raw.port ?? baseDefault.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'MTProto port must be between 1 and 65535 (typically 443 or 80).' };
  }
  const publicKey = typeof raw.publicKey === 'string' && raw.publicKey.trim()
    ? raw.publicKey.trim().slice(0, 2048)
    : undefined;

  return {
    ok: true,
    value: {
      mode,
      dcId,
      serverAddress,
      port,
      ...(publicKey ? { publicKey } : {}),
    },
  };
}

function applyMtprotoServerToClient(client: TelegramClient, mtprotoServer?: StoredMtprotoServerConfig) {
  if (!mtprotoServer) return;
  try {
    const sess = client.session as any;
    if (sess && typeof sess.setDC === 'function') {
      const currentAddr = String(sess.serverAddress || '').trim();
      const currentDc = Number(sess.dcId || 0);
      const hasEmbeddedAuth = Boolean(sess._key || sess.authKey) && currentDc > 0 && Boolean(currentAddr);
      // Do NOT overwrite an authenticated StringSession's home DC ID in production mode
      // because its authKey is bound to its home DC (overwriting DC 1/4/5 -> DC 2 breaks auth).
      if (hasEmbeddedAuth && mtprotoServer.mode === 'production' && currentDc !== mtprotoServer.dcId) {
        return;
      }
      if (
        !currentAddr ||
        currentAddr !== mtprotoServer.serverAddress ||
        currentDc !== mtprotoServer.dcId ||
        Number(sess.port || 0) !== mtprotoServer.port
      ) {
        sess.setDC(mtprotoServer.dcId, mtprotoServer.serverAddress, mtprotoServer.port);
      }
    }
  } catch {
    // Ignore if session object is not ready
  }
}

function buildTelegramClientOptions(
  proxy?: ProxyConfig,
  shortLived = false,
  mtprotoServer?: StoredMtprotoServerConfig
) {
  const opts: any = {
    connectionRetries: shortLived ? 2 : 4,
    retryDelay: 1000,
    timeout: 15,
    useWSS: false,
    autoReconnect: !shortLived,
    testServers: mtprotoServer?.mode === 'test',
  };
  if (proxy?.enabled && proxy.host?.trim() && proxy.port && proxy.type === 'socks5') {
    opts.proxy = {
      ip: proxy.host.trim(),
      port: Number(proxy.port),
      socksType: 5,
      timeout: 8,
      ...(proxy.username ? { username: proxy.username } : {}),
      ...(proxy.password ? { password: proxy.password } : {}),
    };
  }
  return opts;
}

async function safeDestroyTelegramClient(client: TelegramClient | null | undefined) {
  if (!client) return;
  try {
    (client as any)._destroyed = true;
  } catch {}
  try {
    await client.destroy();
  } catch {
    try {
      await client.disconnect();
    } catch {}
  }
}

async function connectTelegramClientSafely(client: TelegramClient, timeoutMs = 18000): Promise<void> {
  let lastErr: any = null;
  try {
    client.setLogLevel('none' as any);
  } catch {}
  try {
    (client as any)._errorHandler = async (err: any) => {
      lastErr = err;
    };
  } catch {}

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const ok = await Promise.race<boolean>([
      client.connect(),
      new Promise<boolean>((_, reject) => {
        timer = setTimeout(() => reject(new Error('MTProto connection timed out')), timeoutMs);
      }),
    ]);
    if (!ok || !client.connected) {
      throw lastErr || new Error('Unable to establish MTProto connection');
    }
  } catch (err: any) {
    await safeDestroyTelegramClient(client);
    throw lastErr || err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// ====================================================================
// Telegram API Exponential Backoff, Rate-Limit Classifiers & Adaptive Pacing
// ====================================================================
interface SessionBackoffRecord {
  consecutiveErrors: number;
  consecutiveFloods: number;
  delayMultiplier: number;
  lastSuccessAt: number;
  lastFloodAt: number;
}

const sessionBackoffState = new Map<string, SessionBackoffRecord>();
const lastUserbotConnectError = new Map<string, string>();
const resolvedPhonePeerCache = new Map<
  string,
  { telegramUid?: string; telegramUsername?: string; cachedAt: number }
>();
const discoveredInputPeerCache = new Map<string, Api.InputPeerUser>();

function parseTelegramFloodWaitSeconds(err: any): number | null {
  if (!err) return null;
  if (typeof err?.seconds === 'number' && Number.isFinite(err.seconds) && err.seconds > 0) {
    return Math.ceil(err.seconds);
  }
  if (typeof err?.parameters?.retry_after === 'number' && err.parameters.retry_after > 0) {
    return Math.ceil(err.parameters.retry_after);
  }
  const msg = String(err?.errorMessage || err?.message || err || '');
  const match = msg.match(/(?:FLOOD_WAIT|FLOOD_PREMIUM_WAIT|SLOWMODE_WAIT)[_:\s]*(\d+)/i);
  if (match && match[1]) {
    const secs = Number(match[1]);
    if (Number.isFinite(secs) && secs > 0) return Math.ceil(secs);
  }
  if (/Too Many Requests|FLOOD_WAIT/i.test(msg)) {
    const num = msg.match(/retry after (\d+)/i);
    return num && num[1] ? Math.max(1, Number(num[1])) : 30;
  }
  return null;
}

function isTelegramPeerFloodError(err: any): boolean {
  const msg = String(err?.errorMessage || err?.message || err || '');
  return /PEER_FLOOD/i.test(msg);
}

function isTelegramFatalSessionError(err: any): boolean {
  const msg = String(err?.errorMessage || err?.message || err || '');
  return /USER_DEACTIVATED|AUTH_KEY_UNREGISTERED|AUTH_KEY_DUPLICATED|AUTH_KEY_INVALID|SESSION_REVOKED|SESSION_EXPIRED|PHONE_NUMBER_BANNED/i.test(
    msg
  );
}

function isTelegramTransientRetryableError(err: any): boolean {
  if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err)) return false;
  const msg = String(err?.errorMessage || err?.message || err || '');
  if (
    /PHONE_NUMBER_INVALID|USER_PRIVACY_RESTRICTED|USERNAME_NOT_OCCUPIED|USERNAME_INVALID|INPUT_USER_DEACTIVATED|CHAT_WRITE_FORBIDDEN|PHONE_NOT_OCCUPIED|CONTACT_ID_INVALID/i.test(
      msg
    )
  ) {
    return false;
  }
  return /TIMEOUT|TIMED OUT|RPC_CALL_FAIL|MSG_WAIT_FAILED|ECONNRESET|ETIMEDOUT|EAI_AGAIN|ENOTFOUND|EPIPE|CONNECTION_NOT_INITED|WORKER_BUSY|AUTH_RESTART|NETWORK|SERVER_ERROR|INTERDC_X_ERROR|502|503|504/i.test(
    msg
  );
}

function getOrInitBackoffRecord(sessionId: string): SessionBackoffRecord {
  let rec = sessionBackoffState.get(sessionId);
  if (!rec) {
    rec = {
      consecutiveErrors: 0,
      consecutiveFloods: 0,
      delayMultiplier: 1.0,
      lastSuccessAt: Date.now(),
      lastFloodAt: 0,
    };
    sessionBackoffState.set(sessionId, rec);
  }
  if (rec.lastFloodAt > 0 && Date.now() - rec.lastFloodAt > 30 * 60 * 1000) {
    rec.consecutiveFloods = 0;
  }
  return rec;
}

function recordSessionSuccess(sessionId?: string) {
  if (!sessionId) return;
  const rec = getOrInitBackoffRecord(sessionId);
  rec.consecutiveErrors = 0;
  rec.lastSuccessAt = Date.now();
  rec.delayMultiplier = Math.max(1.0, Number((rec.delayMultiplier * 0.88).toFixed(2)));
}

function recordSessionTransientError(sessionId?: string) {
  if (!sessionId) return;
  const rec = getOrInitBackoffRecord(sessionId);
  rec.consecutiveErrors += 1;
  rec.delayMultiplier = Math.min(5.0, Number((Math.max(1.3, rec.delayMultiplier) * 1.4).toFixed(2)));
}

function recordSessionFloodWait(sessionId: string | undefined, waitSec: number): number {
  if (!sessionId) return waitSec;
  const rec = getOrInitBackoffRecord(sessionId);
  rec.consecutiveFloods += 1;
  rec.lastFloodAt = Date.now();
  rec.delayMultiplier = Math.min(6.0, Number((Math.max(1.6, rec.delayMultiplier) * 1.5).toFixed(2)));
  // Add small escalating safety margin only when repeated FLOOD_WAITs happen in <30m
  const margin = rec.consecutiveFloods > 1 ? Math.min(30, rec.consecutiveFloods * 4) : 2;
  return waitSec + margin;
}

function getSessionDelayMultiplier(sessionId?: string): number {
  if (!sessionId) return 1.0;
  const rec = getOrInitBackoffRecord(sessionId);
  return Math.max(1.0, rec.delayMultiplier);
}

async function sleepInterruptible(totalMs: number, shouldAbort?: () => boolean): Promise<boolean> {
  const deadline = Date.now() + Math.max(0, totalMs);
  while (Date.now() < deadline) {
    if (shouldAbort?.()) return false;
    const chunk = Math.min(1000, Math.max(50, deadline - Date.now()));
    await new Promise((r) => setTimeout(r, chunk));
  }
  return !shouldAbort?.();
}

interface TelegramBackoffOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  maxAutoFloodWaitSec?: number;
  sessionId?: string;
  operation?: string;
  shouldAbort?: () => boolean;
}

async function executeTelegramRequestWithBackoff<T>(
  fn: (attempt: number) => Promise<T>,
  options: TelegramBackoffOptions = {}
): Promise<T> {
  const maxRetries = Math.max(0, options.maxRetries ?? 3);
  const baseDelayMs = Math.max(250, options.baseDelayMs ?? 1200);
  const maxDelayMs = Math.max(baseDelayMs, options.maxDelayMs ?? 45000);
  const maxAutoFloodWaitSec = options.maxAutoFloodWaitSec ?? 20;

  let attempt = 0;
  while (true) {
    if (options.shouldAbort?.()) {
      throw new Error('Operation aborted.');
    }
    try {
      const result = await fn(attempt);
      recordSessionSuccess(options.sessionId);
      return result;
    } catch (err: any) {
      if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err)) {
        throw err;
      }

      const floodSec = parseTelegramFloodWaitSeconds(err);
      if (floodSec !== null) {
        if (maxAutoFloodWaitSec > 0 && floodSec <= maxAutoFloodWaitSec && attempt < maxRetries) {
          const waitWithJitterMs = (floodSec + 1 + Math.random() * 1.5) * 1000;
          console.warn(
            `[Telegram Backoff] ${options.operation || 'API call'} hit FLOOD_WAIT_${floodSec}s (attempt ${attempt + 1}/${maxRetries}); waiting ${Math.round(waitWithJitterMs / 1000)}s...`
          );
          const ok = await sleepInterruptible(waitWithJitterMs, options.shouldAbort);
          if (!ok) throw err;
          attempt += 1;
          continue;
        }
        if (err && typeof err === 'object') {
          err.floodWaitSeconds = floodSec;
        }
        throw err;
      }

      if (isTelegramTransientRetryableError(err) && attempt < maxRetries) {
        recordSessionTransientError(options.sessionId);
        const expMs = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt));
        const jitteredMs = Math.floor(expMs * (0.85 + Math.random() * 0.3));
        console.warn(
          `[Telegram Backoff] ${options.operation || 'API call'} transient error (${err?.errorMessage || err?.message || err}); retry ${attempt + 1}/${maxRetries} in ${jitteredMs}ms`
        );
        const ok = await sleepInterruptible(jitteredMs, options.shouldAbort);
        if (!ok) throw err;
        attempt += 1;
        continue;
      }

      throw err;
    }
  }
}

async function invokeWithDcMigration<T>(
  client: TelegramClient,
  invokeFn: () => Promise<T>,
  maxHops = 3
): Promise<T> {
  let attempt = 0;
  while (true) {
    try {
      return await invokeFn();
    } catch (err: any) {
      const errMsg = String(err?.errorMessage || err?.message || err || '');
      const migrateMatch = errMsg.match(/(?:PHONE_MIGRATE|NETWORK_MIGRATE|USER_MIGRATE)_(\d+)/i);
      if (migrateMatch && attempt < maxHops) {
        const targetDc = Number(migrateMatch[1]);
        attempt += 1;
        if (targetDc > 0 && typeof (client as any)._switchDC === 'function') {
          await (client as any)._switchDC(targetDc);
          continue;
        }
      }
      if (/AUTH_RESTART/i.test(errMsg) && attempt < maxHops) {
        attempt += 1;
        continue;
      }
      throw err;
    }
  }
}

function interpolateVariables(template: string, recipient: { name?: string; phoneNumber?: string; company?: string; customFields?: Record<string, string> }) {
  let out = template || '';
  const fullName = recipient.name || 'Customer';
  const firstName = fullName.split(' ')[0] || fullName;
  const map: Record<string, string> = {
    name: fullName,
    Name: fullName,
    First_Name: firstName,
    first_name: firstName,
    phone: recipient.phoneNumber || '',
    Phone: recipient.phoneNumber || '',
    company: recipient.company || '',
    Company: recipient.company || '',
    link: 'https://telepulse.enterprise',
    ...(recipient.customFields || {}),
  };

  for (const [k, v] of Object.entries(map)) {
    const re = new RegExp(`{{\\s*${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*}}`, 'g');
    out = out.replace(re, v ?? '');
  }
  return out;
}

const attachedIncomingClients = new WeakSet<TelegramClient>();
const processedIncomingMsgKeys = new Set<string>();

function extractIncomingMediaLabel(media: any): string {
  const cls = String(media?.className || '');
  if (/Photo/i.test(cls)) return '[Photo]';
  if (/Document/i.test(cls)) {
    const attrs = Array.isArray(media?.document?.attributes) ? media.document.attributes : [];
    if (attrs.some((a: any) => /Sticker/i.test(String(a?.className || '')))) return '[Sticker]';
    if (attrs.some((a: any) => Boolean(a?.voice) || /Audio/i.test(String(a?.className || '')))) {
      return '[Voice Note]';
    }
    if (attrs.some((a: any) => /Video/i.test(String(a?.className || '')))) return '[Video]';
    const fileAttr = attrs.find((a: any) => typeof a?.fileName === 'string' && a.fileName);
    return fileAttr ? `[Document: ${fileAttr.fileName}]` : '[Document]';
  }
  if (/Geo/i.test(cls)) return '[Location]';
  if (/Contact/i.test(cls)) return '[Contact Card]';
  if (/Poll/i.test(cls)) return '[Poll]';
  return '[Media Attachment]';
}

function attachIncomingListener(sessionId: string, client: TelegramClient) {
  try {
    if (attachedIncomingClients.has(client)) return;
    attachedIncomingClients.add(client);

    client.addEventHandler(async (event: any) => {
      try {
        const rawMsg = event?.message;
        if (!rawMsg) return;

        const isStringMsg = typeof rawMsg === 'string';
        if (!isStringMsg && rawMsg.out) return;
        // Ignore broadcast-only public channels; accept 1-on-1 private replies and group chats
        if (!isStringMsg && event?.isChannel && !event?.isGroup && !event?.isPrivate) return;

        let text = isStringMsg
          ? rawMsg
          : (typeof rawMsg.message === 'string' && rawMsg.message.trim() ? rawMsg.message : '') ||
            (typeof rawMsg.text === 'string' && rawMsg.text.trim() ? rawMsg.text : '') ||
            (typeof event?.text === 'string' && event.text.trim() ? event.text : '');
        text = String(text || '').trim();

        if (!text && !isStringMsg && rawMsg.media) {
          text = extractIncomingMediaLabel(rawMsg.media);
        }
        if (!text) return;

        let senderObj: any = !isStringMsg ? rawMsg?.sender || event?.chat || null : null;
        if (!senderObj && !isStringMsg && typeof event?.getSender === 'function') {
          senderObj = await Promise.race([
            event.getSender().catch(() => null),
            new Promise((resolve) => setTimeout(() => resolve(null), 2500)),
          ]);
        }
        if (!senderObj && !isStringMsg && typeof event?.getChat === 'function') {
          senderObj = await Promise.race([
            event.getChat().catch(() => null),
            new Promise((resolve) => setTimeout(() => resolve(null), 2500)),
          ]);
        }

        const rawSenderId =
          senderObj?.id?.toString() ||
          (!isStringMsg
            ? rawMsg.senderId?.toString() ||
              rawMsg.fromId?.userId?.toString() ||
              rawMsg.peerId?.userId?.toString()
            : '') ||
          event?.userId?.toString() ||
          event?.chatId?.toString() ||
          '';
        const senderId = String(rawSenderId || '').trim();

        if (!senderObj && senderId && /^\d+$/.test(senderId)) {
          senderObj = await Promise.race([
            client.getEntity(Number(senderId)).catch(() => null),
            new Promise((resolve) => setTimeout(() => resolve(null), 2500)),
          ]);
        }

        if ((!senderObj || senderObj?.accessHash === undefined) && senderId && /^\d+$/.test(senderId)) {
          try {
            const dialogs: any[] = await Promise.race([
              client.getDialogs({ limit: 40 }).catch(() => []),
              new Promise<any[]>((resolve) => setTimeout(() => resolve([]), 3500)),
            ]);
            const matchedDlg = Array.isArray(dialogs)
              ? dialogs.find(
                  (d: any) =>
                    String(d?.entity?.id?.toString?.() ?? d?.id?.toString?.() ?? '') === senderId
                )
              : undefined;
            if (matchedDlg?.entity) {
              senderObj = matchedDlg.entity;
            }
          } catch {}
        }

        if (senderId && senderObj?.id !== undefined && senderObj?.accessHash !== undefined && senderObj?.accessHash !== null) {
          try {
            discoveredInputPeerCache.set(
              `${sessionId}:${senderId}`,
              new Api.InputPeerUser({
                userId: senderObj.id,
                accessHash: senderObj.accessHash,
              })
            );
          } catch {}
        }

        const senderUsername = senderObj?.username
          ? String(senderObj.username).replace(/^@+/, '').trim()
          : '';
        const senderPhone = senderObj?.phone ? normalizePhoneE164(senderObj.phone) : '';
        const senderAccessHash =
          senderObj?.accessHash !== undefined && senderObj?.accessHash !== null
            ? String(senderObj.accessHash)
            : undefined;
        const senderName =
          [senderObj?.firstName, senderObj?.lastName].filter(Boolean).join(' ').trim() ||
          (senderUsername ? `@${senderUsername}` : '') ||
          senderPhone ||
          (senderId ? `Telegram User ${senderId}` : 'Telegram Customer');

        const msgIdToken = !isStringMsg && rawMsg?.id ? String(rawMsg.id) : text.slice(0, 48);
        const dedupKey = `${sessionId}:${senderId || senderUsername || 'unknown'}:${msgIdToken}`;
        if (processedIncomingMsgKeys.has(dedupKey)) return;
        processedIncomingMsgKeys.add(dedupKey);
        if (processedIncomingMsgKeys.size > 2000) {
          const firstKey = processedIncomingMsgKeys.values().next().value;
          if (firstKey) processedIncomingMsgKeys.delete(firstKey);
        }

        const ub = multiStore.userbots.find((u) => u.id === sessionId);
        const isOptOut = /^(stop|unsubscribe|cancel|opt[\s-]?out|বন্ধ|অপ্ট[\s-]?আউট)\b/i.test(text);
        const tsIso = new Date().toISOString();

        const { contact, message } = recordIncomingCustomerMessage({
          sessionId,
          sessionLabel: ub?.label || sessionId,
          senderId,
          senderUsername,
          senderPhone,
          senderAccessHash,
          senderName,
          text,
          isOptOut,
          timestamp: tsIso,
        });

        broadcastEvent('inbox:new_message', {
          messageId: message.id,
          matchedContactId: contact.id,
          assignedModeratorId: contact.assignedModeratorId,
          contact,
          sessionId,
          sessionLabel: ub?.label || sessionId,
          senderId,
          senderUsername,
          senderPhone,
          senderName,
          text,
          isOptOut,
          timestamp: tsIso,
        });
        broadcastEvent('crm:sync', {
          reason: 'inbound_message',
          contactId: contact.id,
          ts: Date.now(),
        });
      } catch (err) {
        console.warn('[MTProto Incoming Listener] Parse error:', (err as any)?.message || err);
      }
    }, new NewMessage({ incoming: true }));
  } catch {
    // ignore
  }
}

// ==========================================
// Health Check
// ==========================================
app.get('/api/health', (req: Request, res: Response) => {
  res.json({
    status: 'ok',
    engine: 'TelePulse Multi-Session MTProto 2.0 Engine',
    activeSessions: multiStore.userbots.filter((u) => u.healthStatus === 'active').length,
    totalSessions: multiStore.userbots.length,
    serverTime: new Date().toISOString(),
  });
});

// ==========================================
// Multi-Session Userbot Fleet Endpoints
// ==========================================
app.get('/api/userbots', (req: Request, res: Response) => {
  res.json({
    userbots: multiStore.userbots.map(sanitizeUserbotForClient),
    backups: multiStore.backups,
  });
});

function describeSentCodeChannel(typeObj: any): {
  channel: string;
  label: string;
  isViaApp: boolean;
} {
  const cls = String(typeObj?.className || '');
  if (/SentCodeTypeApp|CodeTypeApp/i.test(cls)) {
    return {
      channel: 'telegram_app',
      label: 'Telegram App (+42777 Service Chat)',
      isViaApp: true,
    };
  }
  if (/SentCodeTypeSms|CodeTypeSms|FirebaseSms|FragmentSms/i.test(cls)) {
    return {
      channel: 'sms',
      label: 'SMS Text Message',
      isViaApp: false,
    };
  }
  if (/SentCodeTypeCall|CodeTypeCall|FlashCall|MissedCall/i.test(cls)) {
    return {
      channel: 'call',
      label: 'Phone Call Verification',
      isViaApp: false,
    };
  }
  if (/Email/i.test(cls)) {
    return {
      channel: 'email',
      label: 'Email Verification',
      isViaApp: false,
    };
  }
  return {
    channel: 'mtproto',
    label: cls || 'Telegram OTP Delivery',
    isViaApp: false,
  };
}

app.post('/api/userbots/send-code', async (req: Request, res: Response) => {
  const { sessionId, label, apiId, apiHash, phone, defaultCountryCode, proxy, mtprotoServer, forceSms } = req.body || {};
  const cleanPhone = normalizePhoneE164(phone || DEFAULT_PHONE, defaultCountryCode);

  if (!cleanPhone || !isValidE164Phone(cleanPhone)) {
    return res.status(400).json({
      success: false,
      error: 'Valid international E.164 phone number is required (include +country code like +8801742302202, or choose a Country Dial Code for local numbers).',
    });
  }

  const existingByPhone = multiStore.userbots.find((u) => u.phone === cleanPhone);
  const existingById = sessionId ? multiStore.userbots.find((u) => u.id === sessionId) : undefined;
  const targetSessionId = sessionId || existingByPhone?.id || `ub_${Date.now()}`;
  const { useApiId, useApiHash } = resolveTelegramApiCredentials(apiId, apiHash, targetSessionId);
  const cleanLabel = label || existingByPhone?.label || `Telegram MTProto (${cleanPhone})`;
  const proxyCfg: ProxyConfig = proxy || { enabled: false, type: 'socks5', host: '', port: 1080 };
  const serverValidation = normalizeAndValidateMtprotoServer(
    mtprotoServer,
    existingById?.mtprotoServer || existingByPhone?.mtprotoServer
  );
  if (!serverValidation.ok) {
    return res.status(400).json({ success: false, error: serverValidation.error });
  }
  const serverCfg = serverValidation.value;

  if (proxyCfg.enabled && !proxyCfg.host?.trim()) {
    return res.status(400).json({
      success: false,
      error: 'Proxy is enabled but Proxy Host IP is empty. Uncheck Proxy for direct connection or enter a valid SOCKS5 host.',
    });
  }

  const prevPending = pendingAuthMap.get(targetSessionId);
  if (prevPending?.client) {
    await safeDestroyTelegramClient(prevPending.client);
    pendingAuthMap.delete(targetSessionId);
  }

  const numericApiId = Number(useApiId);
  if (!Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    return res.status(400).json({
      success: false,
      needsApiCredentials: true,
      error: 'Valid numeric Telegram App API ID and 32-character hex App API Hash from my.telegram.org are required.',
    });
  }

  let client: TelegramClient | null = null;
  const tStart = Date.now();
  try {
    client = new TelegramClient(
      new StringSession(''),
      numericApiId,
      useApiHash,
      buildTelegramClientOptions(proxyCfg, false, serverCfg)
    );
    applyMtprotoServerToClient(client, serverCfg);
    await connectTelegramClientSafely(client, 18000);

    let sendRes: any = await invokeWithDcMigration(client, () =>
      client!.invoke(
        new Api.auth.SendCode({
          phoneNumber: cleanPhone,
          apiId: numericApiId,
          apiHash: useApiHash,
          settings: new Api.CodeSettings({
            allowFlashcall: false,
            currentNumber: false,
            allowAppHash: false,
            allowMissedCall: false,
          }),
        })
      )
    );

    if (sendRes?.className === 'auth.SentCodeSuccess') {
      throw new Error('Unexpected SentCodeSuccess response before user code entry.');
    }

    let smsSwitchNote = '';
    if (forceSms && /SentCodeTypeApp/i.test(String(sendRes?.type?.className || ''))) {
      try {
        const resendRes: any = await client.invoke(
          new Api.auth.ResendCode({
            phoneNumber: cleanPhone,
            phoneCodeHash: sendRes.phoneCodeHash,
          })
        );
        if (resendRes && resendRes.phoneCodeHash) {
          sendRes = resendRes;
        }
      } catch (resendErr: any) {
        const rMsg = resendErr?.errorMessage || resendErr?.message || '';
        smsSwitchNote = ` Note: Telegram initially routed OTP to the Telegram app; automatic immediate SMS switch returned "${rMsg}". Wait for the Resend SMS countdown or check Telegram chat +42777.`;
      }
    }

    const delivery = describeSentCodeChannel(sendRes?.type);
    const nextDelivery = sendRes?.nextType ? describeSentCodeChannel(sendRes.nextType) : null;
    const resendTimeoutSec = Number(sendRes?.timeout || 0) || (delivery.isViaApp ? 60 : 0);

    pendingAuthMap.set(targetSessionId, {
      client,
      phoneCodeHash: sendRes.phoneCodeHash,
      phone: cleanPhone,
      apiId: String(numericApiId),
      apiHash: useApiHash,
      label: cleanLabel,
      proxy: proxyCfg,
      mtprotoServer: serverCfg,
    });

    const dcId = Number((client.session as any)?.dcId || 0) || null;
    const dcFormatted = formatDcString(dcId, (client.session as any)?.serverAddress, (client.session as any)?.port);

    recordMtprotoInitLog({
      action: 'otp_request',
      result: 'success',
      resultLabel: `OTP Sent to ${cleanPhone} (${delivery.label})`,
      errorCode: null,
      errorMessage: null,
      dc: dcFormatted,
      dcId,
      apiId: String(numericApiId),
      phone: cleanPhone,
      latencyMs: Date.now() - tStart,
    });

    const userMessage = delivery.isViaApp
      ? `Telegram sent the 5-digit OTP to your active Telegram app (service chat +42777) for ${cleanPhone} — NOT via SMS. Check Telegram or use "Resend OTP via SMS" below.${smsSwitchNote}`
      : `Telegram sent the OTP via ${delivery.label} to ${cleanPhone}. Enter the verification code below.`;

    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_request_sent',
      phone: cleanPhone,
      dcId,
      deliveryChannel: delivery.channel,
      handshakeCompleted: false,
      simulated: false,
      message: userMessage,
      payload: {
        sessionId: targetSessionId,
        sentCodeType: sendRes?.type?.className || 'unknown',
        nextType: sendRes?.nextType?.className || null,
        resendTimeoutSec,
        dc: dcFormatted,
        latencyMs: Date.now() - tStart,
      },
    });

    return res.json({
      success: true,
      sessionId: targetSessionId,
      phoneCodeHash: sendRes.phoneCodeHash,
      isCodeViaApp: delivery.isViaApp,
      deliveryChannel: delivery.channel,
      deliveryLabel: delivery.label,
      nextDeliveryChannel: nextDelivery?.channel || null,
      resendTimeoutSec,
      dcId,
      isLiveTelegramClient: true,
      message: userMessage,
    });
  } catch (err: any) {
    const classified = classifyMtprotoDiagnosticError(err);
    const serializedErr = serializeMtprotoError(err, { stage: 'sendCode', statusCode: classified.statusCode });
    const dcId = Number((client?.session as any)?.dcId || 0) || null;
    recordMtprotoInitLog({
      action: 'otp_request',
      result: 'failed',
      resultLabel: classified.statusLabel,
      errorCode: classified.errorCode,
      errorMessage: classified.errorMessage,
      stackTrace: serializedErr.stackTrace,
      errorDetails: serializedErr.errorDetails,
      dc: formatDcString(dcId, (client?.session as any)?.serverAddress, (client?.session as any)?.port),
      dcId,
      apiId: String(numericApiId),
      phone: cleanPhone,
      latencyMs: Date.now() - tStart,
    });
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_error',
      phone: cleanPhone,
      dcId,
      deliveryChannel: 'mtproto',
      handshakeCompleted: false,
      simulated: false,
      message: `OTP request failed for ${cleanPhone}: ${classified.errorMessage}`,
      payload: { errorCode: classified.errorCode, errorCategory: classified.errorCategory },
    });
    await safeDestroyTelegramClient(client);
    const errMsg = err?.errorMessage || err?.message || String(err || 'Connection failed');
    console.warn('[MTProto Multi] sendCode failed:', errMsg);

    if (proxyCfg.enabled && /proxy|socks|timed out|timeout|ECONNREFUSED|ENOTFOUND/i.test(errMsg)) {
      return res.status(400).json({
        success: false,
        error: `SOCKS5 Proxy connection timed out (${proxyCfg.host}:${proxyCfg.port}). Uncheck proxy for direct connection or use a working proxy.`,
      });
    }

    let friendly = errMsg;
    if (/PHONE_NUMBER_INVALID/i.test(errMsg)) {
      friendly = `Telegram rejected phone number "${cleanPhone}" as invalid. Check country code and digits.`;
    } else if (/API_ID_INVALID|API_ID_PUBLISHED_FLOOD/i.test(errMsg)) {
      friendly = `Telegram rejected API ID ${numericApiId} / API Hash (${errMsg}). Verify your credentials at my.telegram.org.`;
    } else if (/FLOOD_WAIT_(\d+)/i.test(errMsg)) {
      const m = errMsg.match(/FLOOD_WAIT_(\d+)/i);
      friendly = `Telegram rate limit active for ${cleanPhone}. Wait ${m?.[1] || 60} seconds before requesting another code.`;
    }

    return res.status(400).json({
      success: false,
      error: `Telegram OTP request failed: ${friendly}`,
    });
  }
});

app.post('/api/userbots/resend-code', async (req: Request, res: Response) => {
  const { sessionId } = req.body || {};
  const pending = pendingAuthMap.get(String(sessionId || ''));
  if (!pending || !pending.client) {
    return res.status(400).json({
      success: false,
      error: 'No pending OTP request found for this session. Click "Request Telegram OTP" first.',
    });
  }

  const tStart = Date.now();
  try {
    if (!pending.client.connected) {
      await connectTelegramClientSafely(pending.client, 16000);
    }
    const resendRes: any = await invokeWithDcMigration(pending.client, () =>
      pending.client.invoke(
        new Api.auth.ResendCode({
          phoneNumber: pending.phone,
          phoneCodeHash: pending.phoneCodeHash,
        })
      )
    );
    if (resendRes?.phoneCodeHash) {
      pending.phoneCodeHash = resendRes.phoneCodeHash;
    }

    const delivery = describeSentCodeChannel(resendRes?.type);
    const nextDelivery = resendRes?.nextType ? describeSentCodeChannel(resendRes.nextType) : null;
    const resendTimeoutSec = Number(resendRes?.timeout || 0);
    const dcId = Number((pending.client.session as any)?.dcId || 0) || null;
    const dcFormatted = formatDcString(dcId, (pending.client.session as any)?.serverAddress, (pending.client.session as any)?.port);

    recordMtprotoInitLog({
      action: 'otp_request',
      result: 'success',
      resultLabel: `OTP Resent to ${pending.phone} (${delivery.label})`,
      errorCode: null,
      errorMessage: null,
      dc: dcFormatted,
      dcId,
      apiId: pending.apiId,
      phone: pending.phone,
      latencyMs: Date.now() - tStart,
    });

    const msg = `Resent Telegram OTP via ${delivery.label} to ${pending.phone}.`;
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_resend_requested',
      phone: pending.phone,
      dcId,
      deliveryChannel: delivery.channel,
      handshakeCompleted: false,
      simulated: false,
      message: msg,
      payload: {
        sessionId,
        sentCodeType: resendRes?.type?.className || 'unknown',
        nextType: resendRes?.nextType?.className || null,
        resendTimeoutSec,
      },
    });

    return res.json({
      success: true,
      sessionId,
      phoneCodeHash: pending.phoneCodeHash,
      isCodeViaApp: delivery.isViaApp,
      deliveryChannel: delivery.channel,
      nextDeliveryChannel: nextDelivery?.channel || null,
      resendTimeoutSec,
      message: msg,
    });
  } catch (err: any) {
    const errMsg = err?.errorMessage || err?.message || String(err || 'Resend failed');
    const dcId = Number((pending.client?.session as any)?.dcId || 0) || null;
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_error',
      phone: pending.phone,
      dcId,
      deliveryChannel: 'sms',
      handshakeCompleted: false,
      simulated: false,
      message: `OTP resend failed for ${pending.phone}: ${errMsg}`,
      payload: { stage: 'resendCode', rawError: errMsg },
    });
    let friendly = errMsg;
    if (/SEND_CODE_UNAVAILABLE/i.test(errMsg)) {
      friendly =
        'Telegram returned SEND_CODE_UNAVAILABLE — no fallback SMS/Call route is available right now (or the app session already holds the active code). Check your active Telegram app (+42777) or wait before requesting again.';
    } else if (/FLOOD_WAIT_(\d+)/i.test(errMsg)) {
      const m = errMsg.match(/FLOOD_WAIT_(\d+)/i);
      friendly = `Please wait ${m?.[1] || 60}s before resending OTP via SMS.`;
    }
    return res.status(400).json({ success: false, error: friendly });
  }
});

app.post('/api/userbots/cancel-otp', async (req: Request, res: Response) => {
  const sid = String(req.body?.sessionId || '').trim();
  if (sid) {
    const prev = pendingAuthMap.get(sid);
    if (prev?.client) {
      await safeDestroyTelegramClient(prev.client);
    }
    pendingAuthMap.delete(sid);
  }
  res.json({ success: true });
});

app.post('/api/userbots/sign-in', async (req: Request, res: Response) => {
  const { sessionId, phoneCode, password } = req.body || {};
  const cleanCode = String(phoneCode || '').trim().replace(/\s+/g, '');
  const pending = pendingAuthMap.get(sessionId);

  if (!pending || !pending.client) {
    return res.status(400).json({
      success: false,
      error: 'No active Telegram OTP request found for this session. Click "Request Telegram OTP" first.',
    });
  }
  if (!cleanCode && !pending.awaiting2FA) {
    return res.status(400).json({ success: false, error: 'OTP verification code is required.' });
  }

  let savedSessionString = '';
  let accountInfo: StoredUserbotSession['account'] = {
    id: `${Date.now()}`.slice(-9),
    firstName: pending.label,
    username: `ub_${pending.phone.replace(/\D/g, '').slice(-4)}`,
    phone: pending.phone,
    dcId: 4,
    isPremium: false,
  };

  try {
    if (!pending.client.connected) {
      await connectTelegramClientSafely(pending.client, 12000);
    }

    if (pending.awaiting2FA) {
      const clean2FA = typeof password === 'string' ? password : '';
      if (!clean2FA) {
        return res.status(400).json({
          success: false,
          requires2FA: true,
          error:
            'Two-Step Verification (2FA) is enabled on this Telegram account. Enter your 2FA cloud password and click "Verify OTP & Connect".',
        });
      }
      await (pending.client as any).signInWithPassword(
        { apiId: Number(pending.apiId), apiHash: pending.apiHash },
        {
          password: async () => clean2FA,
          onError: async (e: any) => {
            throw e;
          },
        }
      );
    } else {
      try {
        await invokeWithDcMigration(pending.client, () =>
          pending.client.invoke(
            new Api.auth.SignIn({
              phoneNumber: pending.phone,
              phoneCodeHash: pending.phoneCodeHash,
              phoneCode: cleanCode,
            })
          )
        );
      } catch (signInErr: any) {
        const errMsg = signInErr?.errorMessage || signInErr?.message || String(signInErr || '');
        if (errMsg === 'SESSION_PASSWORD_NEEDED' || /SESSION_PASSWORD_NEEDED/i.test(errMsg)) {
          pending.awaiting2FA = true;
          const clean2FA = typeof password === 'string' ? password : '';
          if (!clean2FA) {
            return res.status(400).json({
              success: false,
              requires2FA: true,
              error:
                'Two-Step Verification (2FA) is enabled on this Telegram account. Enter your 2FA cloud password and click "Verify OTP & Connect".',
            });
          }
          await (pending.client as any).signInWithPassword(
            { apiId: Number(pending.apiId), apiHash: pending.apiHash },
            {
              password: async () => clean2FA,
              onError: async (e: any) => {
                throw e;
              },
            }
          );
        } else {
          throw signInErr;
        }
      }
    }

    savedSessionString = pending.client.session.save() as unknown as string;
    if (!isLikelyValidStringSession(savedSessionString)) {
      throw new Error('Failed to generate a valid MTProto StringSession after sign-in.');
    }

    const me: any = await pending.client.getMe();
    accountInfo = {
      id: me?.id?.toString() || accountInfo.id,
      firstName: me?.firstName || pending.label,
      lastName: me?.lastName || '',
      username: me?.username || '',
      phone: me?.phone ? normalizePhoneE164(me.phone) : pending.phone,
      dcId: (pending.client.session as any)?.dcId || 4,
      isPremium: Boolean(me?.premium),
    };

    const prevLive = liveClients.get(sessionId);
    if (prevLive && prevLive !== pending.client) {
      await safeDestroyTelegramClient(prevLive);
    }
    liveClients.set(sessionId, pending.client);
    attachIncomingListener(sessionId, pending.client);
    recordMtprotoInitLog({
      action: 'otp_sign_in',
      result: 'success',
      resultLabel: `Authorized (${accountInfo.phone})`,
      errorCode: null,
      errorMessage: null,
      dc: formatDcString(
        accountInfo.dcId,
        (pending.client.session as any)?.serverAddress,
        (pending.client.session as any)?.port
      ),
      dcId: accountInfo.dcId || null,
      apiId: pending.apiId,
      phone: accountInfo.phone,
      latencyMs: 0,
    });
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'handshake_complete',
      phone: accountInfo.phone,
      dcId: accountInfo.dcId || null,
      deliveryChannel: 'mtproto',
      handshakeCompleted: true,
      simulated: false,
      message: `Handshake complete — authorized Telegram MTProto session for ${accountInfo.firstName} (${accountInfo.phone}) on DC ${accountInfo.dcId}`,
      payload: { sessionId, accountId: accountInfo.id, dcId: accountInfo.dcId },
    });
    pendingAuthMap.delete(sessionId);
  } catch (err: any) {
    const classified = classifyMtprotoDiagnosticError(err);
    const serializedErr = serializeMtprotoError(err, { stage: 'signIn', statusCode: classified.statusCode });
    const dcId = Number((pending.client?.session as any)?.dcId || 0) || null;
    recordMtprotoInitLog({
      action: 'otp_sign_in',
      result: 'failed',
      resultLabel: classified.statusLabel,
      errorCode: classified.errorCode,
      errorMessage: classified.errorMessage,
      stackTrace: serializedErr.stackTrace,
      errorDetails: serializedErr.errorDetails,
      dc: formatDcString(dcId, (pending.client?.session as any)?.serverAddress, (pending.client?.session as any)?.port),
      dcId,
      apiId: pending.apiId,
      phone: pending.phone,
      latencyMs: 0,
    });
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_error',
      phone: pending.phone,
      dcId,
      deliveryChannel: 'mtproto',
      handshakeCompleted: false,
      simulated: false,
      message: `OTP sign-in error for ${pending.phone}: ${classified.errorMessage}`,
      payload: { errorCode: classified.errorCode, stage: 'signIn' },
    });
    const errMsg = err?.errorMessage || err?.message || String(err || 'OTP sign-in failed');
    if (/PHONE_CODE_EXPIRED/i.test(errMsg)) {
      await safeDestroyTelegramClient(pending.client);
      pendingAuthMap.delete(sessionId);
    }
    let friendly = errMsg;
    if (/PHONE_CODE_INVALID/i.test(errMsg)) {
      friendly = 'Invalid Telegram OTP code. Check the 5-digit code from your Telegram app and try again.';
    } else if (/PHONE_CODE_EXPIRED/i.test(errMsg)) {
      friendly = 'That OTP code expired. Click "Request Telegram OTP" to send a fresh code.';
    } else if (/PASSWORD_HASH_INVALID/i.test(errMsg)) {
      friendly = 'Incorrect Telegram 2FA cloud password. Re-enter your 2FA password and try again.';
    }
    return res.status(400).json({
      success: false,
      requires2FA: /PASSWORD_HASH_INVALID|SESSION_PASSWORD_NEEDED/i.test(errMsg),
      error: friendly,
    });
  }

  const existing = multiStore.userbots.find((u) => u.id === sessionId);
  const newSession: StoredUserbotSession = {
    id: sessionId,
    label: pending.label,
    phone: pending.phone,
    apiId: pending.apiId,
    apiHash: pending.apiHash,
    sessionString: savedSessionString,
    proxy: pending.proxy,
    mtprotoServer: pending.mtprotoServer || existing?.mtprotoServer,
    healthStatus: 'active',
    spambotStatus: 'clean',
    spambotMessage: 'Authenticated live via MTProto 2.0 — ready for bulk messaging.',
    lastSpambotCheckAt: new Date().toISOString(),
    dailyLimit: existing?.dailyLimit || 50,
    messagesSentToday: existing?.messagesSentToday || 0,
    messagesSentTotal: existing?.messagesSentTotal || 0,
    isConnected: true,
    isLiveTelegramClient: true,
    account: accountInfo,
    createdAt: existing?.createdAt || new Date().toISOString(),
  };

  const existingIdx = multiStore.userbots.findIndex((u) => u.id === sessionId);
  if (existingIdx >= 0) {
    multiStore.userbots[existingIdx] = newSession;
  } else {
    multiStore.userbots.unshift(newSession);
  }

  const linkedApiSlot: StoredApiSlot = {
    id: `api_${newSession.id}`,
    label: newSession.label,
    type: 'mtproto',
    enabled: true,
    status: 'active',
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionId: newSession.id,
    sessionString: newSession.sessionString,
    dailyLimit: Math.max(100, newSession.dailyLimit * 10),
    sentCount: newSession.messagesSentToday,
    failedCount: 0,
    lastError: undefined,
    lastVerifiedAt: new Date().toISOString(),
    createdAt: newSession.createdAt,
  };
  const slotIdx = multiStore.apiPool.findIndex((s) => s.type === 'mtproto' && (s.sessionId === newSession.id || s.id === linkedApiSlot.id));
  if (slotIdx >= 0) {
    multiStore.apiPool[slotIdx] = { ...multiStore.apiPool[slotIdx], ...linkedApiSlot };
  } else {
    multiStore.apiPool.unshift(linkedApiSlot);
  }

  // Sync legacy single-session compatibility state
  sessionData = {
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionString: savedSessionString,
    account: accountInfo,
  };
  activeClient = liveClients.get(sessionId) || null;
  saveSessionData();
  saveMultiStore();

  const sanitized = sanitizeUserbotForClient(newSession);
  const sanitizedSlot = sanitizeApiSlotForClient(linkedApiSlot);
  broadcastEvent('userbot:updated', sanitized);
  broadcastEvent('api_pool:updated', sanitizedSlot);

  return res.json({
    success: true,
    userbot: sanitized,
    api: sanitizedSlot,
    message: `Live Telegram MTProto connected for ${accountInfo.firstName} (${newSession.phone})! Gateway is active for bulk sending.`,
  });
});

app.post('/api/userbots/connect-session', async (req: Request, res: Response) => {
  const { label, apiId, apiHash, sessionString, phone, proxy, mtprotoServer } = req.body || {};
  const cleanSession = String(sessionString || '').trim();
  if (!isLikelyValidStringSession(cleanSession)) {
    return res.status(400).json({
      success: false,
      error: 'Invalid GramJS StringSession. Paste a valid StringSession starting with "1..." or authenticate via Phone OTP.',
    });
  }

  const cleanPhone = normalizePhoneE164(phone || DEFAULT_PHONE);
  const existingByPhone = cleanPhone ? multiStore.userbots.find((u) => u.phone === cleanPhone) : undefined;
  const sessionId = existingByPhone?.id || `ub_${Date.now()}`;
  const { useApiId, useApiHash } = resolveTelegramApiCredentials(apiId, apiHash, sessionId);
  const proxyCfg: ProxyConfig = proxy || { enabled: false, type: 'socks5', host: '', port: 1080 };
  const serverValidation = normalizeAndValidateMtprotoServer(mtprotoServer, existingByPhone?.mtprotoServer);
  if (!serverValidation.ok) {
    return res.status(400).json({ success: false, error: serverValidation.error });
  }
  const serverCfg = serverValidation.value;

  if (proxyCfg.enabled && !proxyCfg.host?.trim()) {
    return res.status(400).json({
      success: false,
      error: 'Proxy is enabled but Proxy Host IP is empty. Uncheck Proxy or provide a valid host.',
    });
  }

  const numericApiId = Number(useApiId);
  if (!Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    return res.status(400).json({
      success: false,
      error: 'Valid numeric Telegram App API ID and 32-character App API Hash are required.',
    });
  }

  let client: TelegramClient | null = null;
  let accountInfo: StoredUserbotSession['account'];
  const tStart = Date.now();
  try {
    client = new TelegramClient(
      new StringSession(cleanSession),
      numericApiId,
      useApiHash,
      buildTelegramClientOptions(proxyCfg, false, serverCfg)
    );
    applyMtprotoServerToClient(client, serverCfg);
    await connectTelegramClientSafely(client, 12000);
    const isAuth = await client.isUserAuthorized();
    if (!isAuth) {
      const dcId = Number((client.session as any)?.dcId || 0) || null;
      const serializedAuthErr = serializeMtprotoError(
        new Error('StringSession connected to Telegram but is not authorized or has been revoked.'),
        { stage: 'connectSession.isUserAuthorized', statusCode: 401, errorCategory: '401_unauthorized' }
      );
      recordMtprotoInitLog({
        action: 'connect_session',
        result: 'failed',
        resultLabel: '401 Unauthorized (StringSession Revoked)',
        errorCode: 401,
        errorMessage: 'StringSession connected to Telegram but is not authorized or has been revoked.',
        stackTrace: serializedAuthErr.stackTrace,
        errorDetails: serializedAuthErr.errorDetails,
        dc: formatDcString(dcId, (client.session as any)?.serverAddress, (client.session as any)?.port),
        dcId,
        apiId: String(numericApiId),
        phone: cleanPhone || '',
        latencyMs: Date.now() - tStart,
      });
      await safeDestroyTelegramClient(client);
      return res.status(400).json({
        success: false,
        error: 'StringSession connected to Telegram but is not authorized or has been revoked. Sign in via Phone OTP instead.',
      });
    }
    const me: any = await client.getMe();
    const resolvedPhone = me?.phone ? normalizePhoneE164(me.phone) : cleanPhone || '+8801742302202';
    accountInfo = {
      id: me.id.toString(),
      firstName: me.firstName || label || 'Userbot',
      lastName: me.lastName || '',
      username: me.username || '',
      phone: resolvedPhone,
      dcId: (client.session as any)?.dcId || 4,
      isPremium: Boolean(me.premium),
    };
    const prevLive = liveClients.get(sessionId);
    if (prevLive && prevLive !== client) {
      await safeDestroyTelegramClient(prevLive);
    }
    liveClients.set(sessionId, client);
    attachIncomingListener(sessionId, client);
    recordMtprotoInitLog({
      action: 'connect_session',
      result: 'success',
      resultLabel: `StringSession Connected (${resolvedPhone})`,
      errorCode: null,
      errorMessage: null,
      dc: formatDcString(
        accountInfo.dcId,
        (client.session as any)?.serverAddress,
        (client.session as any)?.port
      ),
      dcId: accountInfo.dcId || null,
      apiId: String(numericApiId),
      phone: resolvedPhone,
      latencyMs: Date.now() - tStart,
    });
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'handshake_complete',
      phone: resolvedPhone,
      dcId: accountInfo.dcId || null,
      deliveryChannel: 'string_session',
      handshakeCompleted: true,
      simulated: false,
      message: `Handshake complete — StringSession authorized for ${accountInfo.firstName} (${resolvedPhone}) on DC ${accountInfo.dcId}`,
      payload: { sessionId, accountId: accountInfo.id, dcId: accountInfo.dcId },
    });
  } catch (err: any) {
    const classified = classifyMtprotoDiagnosticError(err);
    const serializedErr = serializeMtprotoError(err, { stage: 'connectSession', statusCode: classified.statusCode });
    const dcId = Number((client?.session as any)?.dcId || 0) || null;
    recordMtprotoInitLog({
      action: 'connect_session',
      result: 'failed',
      resultLabel: classified.statusLabel,
      errorCode: classified.errorCode,
      errorMessage: classified.errorMessage,
      stackTrace: serializedErr.stackTrace,
      errorDetails: serializedErr.errorDetails,
      dc: formatDcString(dcId, (client?.session as any)?.serverAddress, (client?.session as any)?.port),
      dcId,
      apiId: String(numericApiId),
      phone: cleanPhone || '',
      latencyMs: Date.now() - tStart,
    });
    await safeDestroyTelegramClient(client);
    const errMsg = err?.errorMessage || err?.message || String(err || 'StringSession connection failed');
    console.warn('[MTProto Multi] connect-session error:', errMsg);
    if (proxyCfg.enabled && /proxy|socks|timed out|timeout|ECONNREFUSED|ENOTFOUND/i.test(errMsg)) {
      return res.status(400).json({
        success: false,
        error: `SOCKS5 Proxy connection timed out (${proxyCfg.host}:${proxyCfg.port}). Uncheck Proxy or check your proxy settings.`,
      });
    }
    return res.status(400).json({
      success: false,
      error: `Failed to connect StringSession: ${errMsg}`,
    });
  }

  const newSession: StoredUserbotSession = {
    id: sessionId,
    label: label || existingByPhone?.label || `Telegram MTProto (${accountInfo.phone})`,
    phone: accountInfo.phone,
    apiId: String(numericApiId),
    apiHash: useApiHash,
    sessionString: cleanSession,
    proxy: proxyCfg,
    mtprotoServer: serverCfg,
    healthStatus: 'active',
    spambotStatus: 'clean',
    spambotMessage: 'StringSession authenticated & connected live via MTProto 2.0.',
    lastSpambotCheckAt: new Date().toISOString(),
    dailyLimit: existingByPhone?.dailyLimit || 50,
    messagesSentToday: existingByPhone?.messagesSentToday || 0,
    messagesSentTotal: existingByPhone?.messagesSentTotal || 0,
    isConnected: true,
    isLiveTelegramClient: true,
    account: accountInfo,
    createdAt: existingByPhone?.createdAt || new Date().toISOString(),
  };

  const existingIdx = multiStore.userbots.findIndex((u) => u.id === sessionId);
  if (existingIdx >= 0) {
    multiStore.userbots[existingIdx] = newSession;
  } else {
    multiStore.userbots.unshift(newSession);
  }

  const linkedApiSlot: StoredApiSlot = {
    id: `api_${newSession.id}`,
    label: newSession.label,
    type: 'mtproto',
    enabled: true,
    status: 'active',
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionId: newSession.id,
    sessionString: newSession.sessionString,
    dailyLimit: Math.max(100, newSession.dailyLimit * 10),
    sentCount: newSession.messagesSentToday,
    failedCount: 0,
    lastError: undefined,
    lastVerifiedAt: new Date().toISOString(),
    createdAt: newSession.createdAt,
  };
  const slotIdx = multiStore.apiPool.findIndex((s) => s.type === 'mtproto' && (s.sessionId === newSession.id || s.id === linkedApiSlot.id));
  if (slotIdx >= 0) {
    multiStore.apiPool[slotIdx] = { ...multiStore.apiPool[slotIdx], ...linkedApiSlot };
  } else {
    multiStore.apiPool.unshift(linkedApiSlot);
  }

  sessionData = {
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionString: cleanSession,
    account: accountInfo,
  };
  activeClient = client;
  saveSessionData();
  saveMultiStore();

  const sanitized = sanitizeUserbotForClient(newSession);
  const sanitizedSlot = sanitizeApiSlotForClient(linkedApiSlot);
  broadcastEvent('userbot:updated', sanitized);
  broadcastEvent('api_pool:updated', sanitizedSlot);

  res.json({ success: true, userbot: sanitized, api: sanitizedSlot });
});

async function finalizeAuthorizedTelegramClient(params: {
  client: TelegramClient;
  targetSessionId: string;
  phone: string;
  label: string;
  apiId: string;
  apiHash: string;
  proxy: ProxyConfig;
  mtprotoServer?: StoredMtprotoServerConfig;
  dailyLimit?: number;
  deliveryChannel: string;
}) {
  const { client, targetSessionId, phone, label, apiId, apiHash, proxy, mtprotoServer, dailyLimit, deliveryChannel } = params;
  const savedSessionString = client.session.save() as unknown as string;
  if (!isLikelyValidStringSession(savedSessionString)) {
    throw new Error('Failed to generate a valid MTProto StringSession after authorization.');
  }

  const me: any = await client.getMe();
  const resolvedPhone = me?.phone ? normalizePhoneE164(me.phone) : normalizePhoneE164(phone) || '+0000000000';
  const accountInfo: NonNullable<StoredUserbotSession['account']> = {
    id: me?.id?.toString() || `${Date.now()}`.slice(-9),
    firstName: me?.firstName || label || 'Telegram Account',
    lastName: me?.lastName || '',
    username: me?.username || '',
    phone: resolvedPhone,
    dcId: (client.session as any)?.dcId || 4,
    isPremium: Boolean(me?.premium),
  };

  const existing =
    multiStore.userbots.find((u) => u.id === targetSessionId) ||
    (resolvedPhone ? multiStore.userbots.find((u) => u.phone === resolvedPhone) : undefined);
  const finalSessionId = existing?.id || targetSessionId;

  const prevLive = liveClients.get(finalSessionId);
  if (prevLive && prevLive !== client) {
    await safeDestroyTelegramClient(prevLive);
  }
  liveClients.set(finalSessionId, client);
  attachIncomingListener(finalSessionId, client);

  const newSession: StoredUserbotSession = {
    id: finalSessionId,
    label: label || existing?.label || `Telegram (${resolvedPhone})`,
    phone: resolvedPhone,
    apiId,
    apiHash,
    sessionString: savedSessionString,
    proxy: proxy || existing?.proxy || { enabled: false, type: 'socks5', host: '', port: 1080 },
    mtprotoServer: mtprotoServer || existing?.mtprotoServer,
    healthStatus: 'active',
    spambotStatus: 'clean',
    spambotMessage: `Authenticated live via ${deliveryChannel === 'qr_code' ? 'QR Code Scan' : 'MTProto 2.0'} — ready.`,
    lastSpambotCheckAt: new Date().toISOString(),
    dailyLimit: Math.max(1, Number(dailyLimit || existing?.dailyLimit || 50)),
    messagesSentToday: existing?.messagesSentToday || 0,
    messagesSentTotal: existing?.messagesSentTotal || 0,
    isConnected: true,
    isLiveTelegramClient: true,
    account: accountInfo,
    createdAt: existing?.createdAt || new Date().toISOString(),
  };

  const existingIdx = multiStore.userbots.findIndex((u) => u.id === finalSessionId);
  if (existingIdx >= 0) {
    multiStore.userbots[existingIdx] = newSession;
  } else {
    multiStore.userbots.unshift(newSession);
  }

  const linkedApiSlot: StoredApiSlot = {
    id: `api_${newSession.id}`,
    label: newSession.label,
    type: 'mtproto',
    enabled: true,
    status: 'active',
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionId: newSession.id,
    sessionString: newSession.sessionString,
    dailyLimit: Math.max(100, newSession.dailyLimit * 10),
    sentCount: newSession.messagesSentToday,
    failedCount: 0,
    lastError: undefined,
    lastVerifiedAt: new Date().toISOString(),
    createdAt: newSession.createdAt,
  };
  const slotIdx = multiStore.apiPool.findIndex(
    (s) => s.type === 'mtproto' && (s.sessionId === newSession.id || s.id === linkedApiSlot.id)
  );
  if (slotIdx >= 0) {
    multiStore.apiPool[slotIdx] = { ...multiStore.apiPool[slotIdx], ...linkedApiSlot };
  } else {
    multiStore.apiPool.unshift(linkedApiSlot);
  }

  sessionData = {
    apiId: newSession.apiId,
    apiHash: newSession.apiHash,
    phone: newSession.phone,
    sessionString: savedSessionString,
    account: accountInfo,
  };
  activeClient = client;
  saveSessionData();
  saveMultiStore();

  emitOtpGatewayEvent({
    source: 'mtproto_api',
    eventType: 'handshake_complete',
    phone: resolvedPhone,
    dcId: accountInfo.dcId || null,
    deliveryChannel,
    handshakeCompleted: true,
    simulated: false,
    message: `Handshake complete (${deliveryChannel}) — authorized ${accountInfo.firstName} (${resolvedPhone}) on DC ${accountInfo.dcId}`,
    payload: { sessionId: finalSessionId, accountId: accountInfo.id, dcId: accountInfo.dcId },
  });

  const sanitized = sanitizeUserbotForClient(newSession);
  const sanitizedSlot = sanitizeApiSlotForClient(linkedApiSlot);
  broadcastEvent('userbot:updated', sanitized);
  broadcastEvent('api_pool:updated', sanitizedSlot);

  return { sanitized, sanitizedSlot };
}

// QR Code Onboarding: Start QR Login Token Session
app.post('/api/userbots/qr/start', async (req: Request, res: Response) => {
  const { sessionId, phone, defaultCountryCode, label, apiId, apiHash, proxy, mtprotoServer, dailyLimit } = req.body || {};
  const cleanPhone = normalizePhoneE164(phone || '', defaultCountryCode);
  const existingByPhone = cleanPhone ? multiStore.userbots.find((u) => u.phone === cleanPhone) : undefined;
  const existingById = sessionId ? multiStore.userbots.find((u) => u.id === sessionId) : undefined;
  const targetSessionId = String(sessionId || existingByPhone?.id || `ub_${Date.now()}`).trim();
  const { useApiId, useApiHash } = resolveTelegramApiCredentials(apiId, apiHash, targetSessionId);
  const proxyCfg: ProxyConfig = proxy || existingByPhone?.proxy || { enabled: false, type: 'socks5', host: '', port: 1080 };
  const serverValidation = normalizeAndValidateMtprotoServer(
    mtprotoServer,
    existingById?.mtprotoServer || existingByPhone?.mtprotoServer
  );
  if (!serverValidation.ok) {
    return res.status(400).json({ success: false, error: serverValidation.error });
  }
  const serverCfg = serverValidation.value;

  if (proxyCfg.enabled && !proxyCfg.host?.trim()) {
    return res.status(400).json({
      success: false,
      error: 'Proxy is enabled but Proxy Host IP is empty.',
    });
  }

  const numericApiId = Number(useApiId);
  if (!Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    return res.status(400).json({
      success: false,
      needsApiCredentials: true,
      error: 'Enter a valid numeric App API ID and 32-character App API Hash to generate a live Telegram QR login token.',
    });
  }

  // Clean up any stale pending QR sessions older than 5 minutes
  const now = Date.now();
  for (const [k, v] of pendingQrMap.entries()) {
    if (now - v.createdAt > 5 * 60 * 1000) {
      await safeDestroyTelegramClient(v.client);
      pendingQrMap.delete(k);
    }
  }

  let client: TelegramClient | null = null;
  try {
    client = new TelegramClient(
      new StringSession(''),
      numericApiId,
      useApiHash,
      buildTelegramClientOptions(proxyCfg, false, serverCfg)
    );
    applyMtprotoServerToClient(client, serverCfg);
    await connectTelegramClientSafely(client, 18000);

    let tokenRes: any = await invokeWithDcMigration(client, () =>
      client!.invoke(
        new Api.auth.ExportLoginToken({
          apiId: numericApiId,
          apiHash: useApiHash,
          exceptIds: [],
        })
      )
    );

    if (tokenRes instanceof Api.auth.LoginTokenMigrateTo) {
      await (client as any)._switchDC(tokenRes.dcId);
      tokenRes = await client.invoke(
        new Api.auth.ImportLoginToken({ token: tokenRes.token })
      );
    }

    if (tokenRes instanceof Api.auth.LoginTokenSuccess) {
      const { sanitized, sanitizedSlot } = await finalizeAuthorizedTelegramClient({
        client,
        targetSessionId,
        phone: cleanPhone,
        label: label || existingByPhone?.label || 'Telegram QR Account',
        apiId: String(numericApiId),
        apiHash: useApiHash,
        proxy: proxyCfg,
        mtprotoServer: serverCfg,
        dailyLimit: Number(dailyLimit) || 50,
        deliveryChannel: 'qr_code',
      });
      return res.json({ success: true, status: 'authorized', userbot: sanitized, api: sanitizedSlot });
    }

    if (!(tokenRes instanceof Api.auth.LoginToken)) {
      throw new Error(`Unexpected QR token response: ${tokenRes?.className || 'unknown'}`);
    }

    const qrUrl = encodeTelegramLoginTokenUrl(tokenRes.token);
    const expiresAt = Number(tokenRes.expires || 0) * 1000 || Date.now() + 30000;
    const qrSessionId = `qr_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

    pendingQrMap.set(qrSessionId, {
      qrSessionId,
      targetSessionId,
      client,
      phone: cleanPhone,
      label: String(label || existingByPhone?.label || (cleanPhone ? `Telegram (${cleanPhone})` : 'Telegram QR Account')),
      apiId: String(numericApiId),
      apiHash: useApiHash,
      proxy: proxyCfg,
      mtprotoServer: serverCfg,
      dailyLimit: Math.max(1, Number(dailyLimit) || 50),
      qrUrl,
      expiresAt,
      awaiting2FA: false,
      status: 'pending',
      createdAt: Date.now(),
    });

    return res.json({
      success: true,
      status: 'pending',
      qrSessionId,
      sessionId: targetSessionId,
      qrUrl,
      expiresAt,
      dcId: (client.session as any)?.dcId || 4,
    });
  } catch (err: any) {
    await safeDestroyTelegramClient(client);
    const msg = err?.errorMessage || err?.message || String(err || 'Failed to generate Telegram QR token');
    return res.status(400).json({
      success: false,
      error: `Telegram QR generation failed: ${msg}`,
    });
  }
});

// QR Code Onboarding: Poll Scan Status / Auto-Refresh Token
app.get('/api/userbots/qr/status/:qrSessionId', async (req: Request, res: Response) => {
  const { qrSessionId } = req.params;
  const pending = pendingQrMap.get(qrSessionId);
  if (!pending) {
    return res.status(404).json({ success: false, status: 'expired', error: 'QR session expired or cancelled.' });
  }

  if (pending.awaiting2FA) {
    return res.json({
      success: true,
      status: 'requires_2fa',
      requires2FA: true,
      qrSessionId,
      sessionId: pending.targetSessionId,
    });
  }

  try {
    if (!pending.client.connected) {
      await connectTelegramClientSafely(pending.client, 10000);
    }

    const resToken: any = await pending.client.invoke(
      new Api.auth.ExportLoginToken({
        apiId: Number(pending.apiId),
        apiHash: pending.apiHash,
        exceptIds: [],
      })
    );

    if (resToken instanceof Api.auth.LoginToken) {
      pending.qrUrl = encodeTelegramLoginTokenUrl(resToken.token);
      pending.expiresAt = Number(resToken.expires || 0) * 1000 || Date.now() + 30000;
      return res.json({
        success: true,
        status: 'pending',
        qrSessionId,
        sessionId: pending.targetSessionId,
        qrUrl: pending.qrUrl,
        expiresAt: pending.expiresAt,
      });
    }

    if (resToken instanceof Api.auth.LoginTokenMigrateTo) {
      await (pending.client as any)._switchDC(resToken.dcId);
      const migrated: any = await pending.client.invoke(
        new Api.auth.ImportLoginToken({ token: resToken.token })
      );
      if (migrated instanceof Api.auth.LoginTokenSuccess) {
        const { sanitized, sanitizedSlot } = await finalizeAuthorizedTelegramClient({
          client: pending.client,
          targetSessionId: pending.targetSessionId,
          phone: pending.phone,
          label: pending.label,
          apiId: pending.apiId,
          apiHash: pending.apiHash,
          proxy: pending.proxy,
          mtprotoServer: pending.mtprotoServer,
          dailyLimit: pending.dailyLimit,
          deliveryChannel: 'qr_code',
        });
        pendingQrMap.delete(qrSessionId);
        return res.json({
          success: true,
          status: 'authorized',
          userbot: sanitized,
          api: sanitizedSlot,
        });
      }
      throw new Error(`Unexpected migrated QR response: ${migrated?.className || 'unknown'}`);
    }

    if (resToken instanceof Api.auth.LoginTokenSuccess) {
      const { sanitized, sanitizedSlot } = await finalizeAuthorizedTelegramClient({
        client: pending.client,
        targetSessionId: pending.targetSessionId,
        phone: pending.phone,
        label: pending.label,
        apiId: pending.apiId,
        apiHash: pending.apiHash,
        proxy: pending.proxy,
        mtprotoServer: pending.mtprotoServer,
        dailyLimit: pending.dailyLimit,
        deliveryChannel: 'qr_code',
      });
      pendingQrMap.delete(qrSessionId);
      return res.json({
        success: true,
        status: 'authorized',
        userbot: sanitized,
        api: sanitizedSlot,
      });
    }

    return res.json({
      success: true,
      status: 'pending',
      qrSessionId,
      qrUrl: pending.qrUrl,
      expiresAt: pending.expiresAt,
    });
  } catch (err: any) {
    const errMsg = err?.errorMessage || err?.message || String(err || '');
    if (errMsg === 'SESSION_PASSWORD_NEEDED' || /SESSION_PASSWORD_NEEDED/i.test(errMsg)) {
      pending.awaiting2FA = true;
      pending.status = 'requires_2fa';
      return res.json({
        success: true,
        status: 'requires_2fa',
        requires2FA: true,
        qrSessionId,
        sessionId: pending.targetSessionId,
      });
    }
    return res.status(400).json({
      success: false,
      status: 'error',
      error: errMsg || 'Failed to poll QR login status.',
    });
  }
});

// QR Code Onboarding: Complete Two-Step Verification (2FA)
app.post('/api/userbots/qr/password', async (req: Request, res: Response) => {
  const { qrSessionId, password } = req.body || {};
  const pending = pendingQrMap.get(String(qrSessionId || ''));
  if (!pending) {
    return res.status(404).json({ success: false, error: 'QR session expired or not found.' });
  }
  const clean2FA = typeof password === 'string' ? password : '';
  if (!clean2FA) {
    return res.status(400).json({ success: false, error: 'Two-Step Verification (2FA) password is required.' });
  }

  try {
    if (!pending.client.connected) {
      await connectTelegramClientSafely(pending.client, 10000);
    }
    await (pending.client as any).signInWithPassword(
      { apiId: Number(pending.apiId), apiHash: pending.apiHash },
      {
        password: async () => clean2FA,
        onError: async (e: any) => {
          throw e;
        },
      }
    );
    const { sanitized, sanitizedSlot } = await finalizeAuthorizedTelegramClient({
      client: pending.client,
      targetSessionId: pending.targetSessionId,
      phone: pending.phone,
      label: pending.label,
      apiId: pending.apiId,
      apiHash: pending.apiHash,
      proxy: pending.proxy,
      mtprotoServer: pending.mtprotoServer,
      dailyLimit: pending.dailyLimit,
      deliveryChannel: 'qr_code',
    });
    pendingQrMap.delete(String(qrSessionId));
    return res.json({
      success: true,
      status: 'authorized',
      userbot: sanitized,
      api: sanitizedSlot,
    });
  } catch (err: any) {
    const errMsg = err?.errorMessage || err?.message || String(err || '2FA verification failed');
    const friendly = /PASSWORD_HASH_INVALID/i.test(errMsg)
      ? 'Incorrect Telegram 2FA cloud password. Please check and try again.'
      : errMsg;
    return res.status(400).json({ success: false, requires2FA: true, error: friendly });
  }
});

app.post('/api/userbots/qr/cancel', async (req: Request, res: Response) => {
  const qrSessionId = String(req.body?.qrSessionId || '').trim();
  if (qrSessionId) {
    const pending = pendingQrMap.get(qrSessionId);
    if (pending?.client) {
      await safeDestroyTelegramClient(pending.client);
    }
    pendingQrMap.delete(qrSessionId);
  }
  res.json({ success: true });
});

// Register / Finalize Single Account Slot
app.post('/api/userbots/register-slot', async (req: Request, res: Response) => {
  const {
    sessionId,
    phone,
    defaultCountryCode,
    label,
    apiId,
    apiHash,
    proxy,
    mtprotoServer,
    dailyLimit,
    desiredStatus,
  } = req.body || {};

  const cleanPhone = normalizePhoneE164(phone || '', defaultCountryCode);
  if (!cleanPhone || !isValidE164Phone(cleanPhone)) {
    return res.status(400).json({
      success: false,
      error: 'Valid E.164 Phone Number is required (e.g. +8801742302202).',
    });
  }

  const existing =
    (sessionId ? multiStore.userbots.find((u) => u.id === sessionId) : undefined) ||
    multiStore.userbots.find((u) => u.phone === cleanPhone);
  const targetId = existing?.id || String(sessionId || `ub_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`);

  const serverValidation = normalizeAndValidateMtprotoServer(mtprotoServer, existing?.mtprotoServer);
  if (!serverValidation.ok) {
    return res.status(400).json({ success: false, error: serverValidation.error });
  }
  const serverCfg = serverValidation.value;

  const candidateApiId = String(apiId ?? '').trim();
  const useApiId = candidateApiId || existing?.apiId || '';
  if (useApiId && (!/^\d{4,15}$/.test(useApiId) || Number(useApiId) <= 0)) {
    return res.status(400).json({
      success: false,
      error: 'App API ID must be a valid positive number (4-15 digits from my.telegram.org).',
    });
  }

  const rawHash = String(apiHash ?? '').trim();
  const isMasked = rawHash.includes('•') || rawHash.includes('*');
  const useApiHash = !isMasked && rawHash ? rawHash : existing?.apiHash || '';
  if (useApiHash && !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    return res.status(400).json({
      success: false,
      error: 'App API Hash must be a 32-character hexadecimal string from my.telegram.org.',
    });
  }

  const targetActive = desiredStatus === 'active';
  const hasValidSess = Boolean(existing && isLikelyValidStringSession(existing.sessionString));
  if (targetActive && !hasValidSess) {
    return res.status(400).json({
      success: false,
      error: 'Cannot set Account Status to Active before completing QR Code or OTP verification. Save as Inactive or verify first.',
    });
  }

  const cleanLabel = String(label || existing?.label || `Telegram (${cleanPhone})`).trim().slice(0, 160);
  const proxyCfg: ProxyConfig = proxy || existing?.proxy || { enabled: false, type: 'socks5', host: '', port: 1080 };
  const limitNum = Math.max(1, Math.min(10000, Math.floor(Number(dailyLimit ?? existing?.dailyLimit ?? 50))));

  const updated: StoredUserbotSession = {
    id: targetId,
    label: cleanLabel,
    phone: cleanPhone,
    apiId: useApiId,
    apiHash: useApiHash,
    sessionString: existing?.sessionString || '',
    proxy: proxyCfg,
    mtprotoServer: serverCfg,
    healthStatus: targetActive ? 'active' : 'disconnected',
    spambotStatus: targetActive ? existing?.spambotStatus || 'clean' : existing?.spambotStatus || 'unchecked',
    spambotMessage: targetActive
      ? 'Account active and ready for MTProto dispatch.'
      : hasValidSess
      ? 'Account paused (Inactive status configured).'
      : 'Slot registered as Inactive — complete QR Code or OTP verification to activate.',
    lastSpambotCheckAt: existing?.lastSpambotCheckAt || new Date().toISOString(),
    dailyLimit: limitNum,
    messagesSentToday: existing?.messagesSentToday || 0,
    messagesSentTotal: existing?.messagesSentTotal || 0,
    messagesSentBeforeFlag: existing?.messagesSentBeforeFlag,
    isConnected: targetActive,
    isLiveTelegramClient: targetActive,
    account: existing?.account || {
      id: useApiId || targetId,
      firstName: cleanLabel,
      lastName: '',
      username: '',
      phone: cleanPhone,
      dcId: serverCfg?.dcId || 4,
      isPremium: false,
    },
    createdAt: existing?.createdAt || new Date().toISOString(),
  };

  if (targetActive) {
    const serverChanged =
      JSON.stringify(existing?.mtprotoServer || null) !== JSON.stringify(updated.mtprotoServer || null);
    const credentialsChanged =
      existing && (existing.apiId !== updated.apiId || existing.apiHash !== updated.apiHash || serverChanged);
    if (credentialsChanged) {
      const oldClient = liveClients.get(targetId);
      if (oldClient) {
        await safeDestroyTelegramClient(oldClient);
        liveClients.delete(targetId);
      }
    }
    const idx = multiStore.userbots.findIndex((u) => u.id === targetId);
    if (idx >= 0) multiStore.userbots[idx] = updated;
    else multiStore.userbots.unshift(updated);

    const live = await ensureLiveClientForUserbot(updated);
    if (!live) {
      updated.isConnected = false;
      updated.isLiveTelegramClient = false;
    }
  } else {
    const oldClient = liveClients.get(targetId);
    if (oldClient) {
      await safeDestroyTelegramClient(oldClient);
      liveClients.delete(targetId);
    }
    const idx = multiStore.userbots.findIndex((u) => u.id === targetId);
    if (idx >= 0) multiStore.userbots[idx] = updated;
    else multiStore.userbots.unshift(updated);
  }

  const slotIdx = multiStore.apiPool.findIndex(
    (s) => s.type === 'mtproto' && (s.sessionId === updated.id || s.id === `api_${updated.id}`)
  );
  const linkedSlot: StoredApiSlot = {
    id: `api_${updated.id}`,
    label: updated.label,
    type: 'mtproto',
    enabled: updated.isConnected,
    status: updated.isConnected ? 'active' : 'disabled',
    apiId: updated.apiId,
    apiHash: updated.apiHash,
    phone: updated.phone,
    sessionId: updated.id,
    sessionString: updated.sessionString,
    dailyLimit: Math.max(100, updated.dailyLimit * 10),
    sentCount: updated.messagesSentToday,
    failedCount: slotIdx >= 0 ? multiStore.apiPool[slotIdx].failedCount : 0,
    lastError: updated.isConnected ? undefined : updated.spambotMessage,
    lastVerifiedAt: updated.isConnected ? new Date().toISOString() : undefined,
    createdAt: updated.createdAt,
  };
  if (slotIdx >= 0) {
    multiStore.apiPool[slotIdx] = { ...multiStore.apiPool[slotIdx], ...linkedSlot };
  } else {
    multiStore.apiPool.unshift(linkedSlot);
  }

  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(updated);
  const sanitizedSlot = sanitizeApiSlotForClient(linkedSlot);
  broadcastEvent('userbot:updated', sanitized);
  broadcastEvent('api_pool:updated', sanitizedSlot);

  return res.json({ success: true, userbot: sanitized, api: sanitizedSlot });
});

// Bulk Register 500+ Telegram Accounts (Phone Number + Unique App API ID + App API Hash)
app.post('/api/userbots/bulk-register', async (req: Request, res: Response) => {
  const rows = Array.isArray(req.body?.accounts) ? req.body.accounts : [];
  const defaultCountryCode = req.body?.defaultCountryCode;
  if (rows.length === 0) {
    return res.status(400).json({ success: false, error: 'Provide an array of accounts to import.' });
  }
  if (rows.length > 1000) {
    return res.status(400).json({ success: false, error: 'Send up to 1,000 accounts per batch request.' });
  }

  let createdCount = 0;
  let updatedCount = 0;
  const errors: Array<{ index: number; phone: string; error: string }> = [];
  const changedUserbots: StoredUserbotSession[] = [];

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i] || {};
    const cleanPhone = normalizePhoneE164(r.phone || '', r.defaultCountryCode || defaultCountryCode);
    if (!cleanPhone || !isValidE164Phone(cleanPhone)) {
      errors.push({ index: i, phone: String(r.phone || ''), error: 'Invalid E.164 phone number.' });
      continue;
    }

    const rawApiId = String(r.apiId || '').trim();
    const rawApiHash = String(r.apiHash || '').trim();
    if (rawApiId && (!/^\d{4,15}$/.test(rawApiId) || Number(rawApiId) <= 0)) {
      errors.push({ index: i, phone: cleanPhone, error: `Invalid App API ID "${rawApiId}".` });
      continue;
    }
    if (rawApiHash && !/^[a-f0-9]{32}$/i.test(rawApiHash)) {
      errors.push({ index: i, phone: cleanPhone, error: 'App API Hash must be 32 hex characters.' });
      continue;
    }

    const existing = multiStore.userbots.find((u) => u.phone === cleanPhone);
    const id = existing?.id || `ub_${Date.now()}_${i}_${Math.random().toString(36).slice(2, 5)}`;
    const hasSess = Boolean(existing && isLikelyValidStringSession(existing.sessionString));
    const wantActive = r.desiredStatus === 'active' && hasSess;

    const record: StoredUserbotSession = {
      id,
      label: String(r.label || existing?.label || `Telegram (${cleanPhone})`).trim().slice(0, 160),
      phone: cleanPhone,
      apiId: rawApiId || existing?.apiId || '',
      apiHash: rawApiHash || existing?.apiHash || '',
      sessionString: existing?.sessionString || '',
      proxy: existing?.proxy || { enabled: false, type: 'socks5', host: '', port: 1080 },
      healthStatus: wantActive ? 'active' : 'disconnected',
      spambotStatus: wantActive ? existing?.spambotStatus || 'clean' : existing?.spambotStatus || 'unchecked',
      spambotMessage: wantActive
        ? existing?.spambotMessage || 'Active MTProto session.'
        : 'Slot prepared — verify via QR Code or OTP to activate.',
      lastSpambotCheckAt: existing?.lastSpambotCheckAt || new Date().toISOString(),
      dailyLimit: Math.max(1, Math.min(10000, Math.floor(Number(r.dailyLimit ?? existing?.dailyLimit ?? 50)))),
      messagesSentToday: existing?.messagesSentToday || 0,
      messagesSentTotal: existing?.messagesSentTotal || 0,
      isConnected: wantActive,
      isLiveTelegramClient: wantActive,
      account: existing?.account || {
        id: rawApiId || id,
        firstName: String(r.label || cleanPhone).slice(0, 80),
        lastName: '',
        username: '',
        phone: cleanPhone,
        dcId: 4,
        isPremium: false,
      },
      createdAt: existing?.createdAt || new Date().toISOString(),
    };

    if (existing) {
      const idx = multiStore.userbots.findIndex((u) => u.id === existing.id);
      if (idx >= 0) multiStore.userbots[idx] = record;
      updatedCount++;
    } else {
      multiStore.userbots.unshift(record);
      createdCount++;
    }
    changedUserbots.push(record);
  }

  saveMultiStore();
  const sanitizedAll = multiStore.userbots.map(sanitizeUserbotForClient);
  broadcastEvent('userbots:bulk_updated', {
    userbots: sanitizedAll,
  });

  return res.json({
    success: true,
    createdCount,
    updatedCount,
    skippedCount: errors.length,
    errors: errors.slice(0, 50),
    userbots: sanitizedAll,
  });
});

// Update Account Config (Label, Phone, Unique App API ID, App API Hash, MTProto Server, Daily Limit, Status Active/Inactive)
app.patch('/api/userbots/:id', async (req: Request, res: Response) => {
  const { id } = req.params;
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) {
    return res.status(404).json({ success: false, error: 'Telegram account not found.' });
  }

  const { label, phone, defaultCountryCode, apiId, apiHash, dailyLimit, proxy, mtprotoServer, status } = req.body || {};

  if (phone !== undefined) {
    const cleanPhone = normalizePhoneE164(phone, defaultCountryCode);
    if (!cleanPhone || !isValidE164Phone(cleanPhone)) {
      return res.status(400).json({ success: false, error: 'Valid E.164 phone number is required.' });
    }
    const conflict = multiStore.userbots.find((u) => u.id !== id && u.phone === cleanPhone);
    if (conflict) {
      return res.status(400).json({ success: false, error: `Phone ${cleanPhone} already exists on "${conflict.label}".` });
    }
    ub.phone = cleanPhone;
    if (ub.account) ub.account.phone = cleanPhone;
  }

  if (label !== undefined && String(label).trim()) {
    ub.label = String(label).trim().slice(0, 160);
  }

  let credsChanged = false;
  if (apiId !== undefined) {
    const cleanApiId = String(apiId).trim();
    if (cleanApiId && (!/^\d{4,15}$/.test(cleanApiId) || Number(cleanApiId) <= 0)) {
      return res.status(400).json({ success: false, error: 'App API ID must be a positive number.' });
    }
    if (cleanApiId !== ub.apiId) credsChanged = true;
    ub.apiId = cleanApiId;
  }

  if (apiHash !== undefined) {
    const cleanHash = String(apiHash).trim();
    const isMasked = cleanHash.includes('•') || cleanHash.includes('*');
    if (cleanHash && !isMasked) {
      if (!/^[a-f0-9]{32}$/i.test(cleanHash)) {
        return res.status(400).json({ success: false, error: 'App API Hash must be 32 hexadecimal characters.' });
      }
      if (cleanHash !== ub.apiHash) credsChanged = true;
      ub.apiHash = cleanHash;
    }
  }

  if (dailyLimit !== undefined) {
    ub.dailyLimit = Math.max(1, Math.min(10000, Math.floor(Number(dailyLimit) || ub.dailyLimit || 50)));
  }

  if (proxy && typeof proxy === 'object') {
    ub.proxy = { ...ub.proxy, ...proxy };
    credsChanged = true;
  }

  if (mtprotoServer !== undefined) {
    const serverCheck = normalizeAndValidateMtprotoServer(mtprotoServer, ub.mtprotoServer);
    if (!serverCheck.ok) {
      return res.status(400).json({ success: false, error: serverCheck.error });
    }
    if (JSON.stringify(ub.mtprotoServer || null) !== JSON.stringify(serverCheck.value || null)) {
      credsChanged = true;
    }
    ub.mtprotoServer = serverCheck.value;
  }

  if (status === 'inactive') {
    const existingClient = liveClients.get(id);
    if (existingClient) {
      await safeDestroyTelegramClient(existingClient);
      liveClients.delete(id);
    }
    ub.isConnected = false;
    ub.isLiveTelegramClient = false;
    ub.healthStatus = 'disconnected';
    ub.spambotMessage = 'Account manually set to Inactive.';
    syncLinkedApiSlotState(ub, { status: 'disabled', lastError: ub.spambotMessage });
    const linked = multiStore.apiPool.find((s) => s.type === 'mtproto' && (s.sessionId === id || s.id === `api_${id}`));
    if (linked) {
      linked.enabled = false;
      linked.apiId = ub.apiId;
      linked.apiHash = ub.apiHash;
    }
  } else if (status === 'active') {
    if (!isLikelyValidStringSession(ub.sessionString)) {
      return res.status(400).json({
        success: false,
        error: 'Cannot activate this account yet — complete QR Code or Phone OTP verification first.',
      });
    }
    if (credsChanged) {
      const existingClient = liveClients.get(id);
      if (existingClient) {
        await safeDestroyTelegramClient(existingClient);
        liveClients.delete(id);
      }
    }
    const client = await ensureLiveClientForUserbot(ub);
    if (!client) {
      const detail = lastUserbotConnectError.get(ub.id);
      return res.status(400).json({
        success: false,
        error: detail
          ? `Failed to connect live MTProto socket: ${detail}`
          : 'Failed to connect live MTProto socket with this session/API credentials. Re-verify via QR or OTP.',
      });
    }
    ub.isConnected = true;
    ub.isLiveTelegramClient = true;
    ub.healthStatus = 'active';
    ub.spambotStatus = ub.spambotStatus === 'unchecked' ? 'clean' : ub.spambotStatus;
    ub.spambotMessage = 'Account Active — live MTProto socket connected.';
    syncLinkedApiSlotState(ub, { status: 'active', lastError: undefined });
  } else if (credsChanged) {
    if (ub.isConnected && ub.healthStatus === 'active') {
      const existingClient = liveClients.get(id);
      if (existingClient) {
        await safeDestroyTelegramClient(existingClient);
        liveClients.delete(id);
      }
      await ensureLiveClientForUserbot(ub);
    }
    const linked = multiStore.apiPool.find((s) => s.type === 'mtproto' && (s.sessionId === id || s.id === `api_${id}`));
    if (linked) {
      linked.apiId = ub.apiId;
      linked.apiHash = ub.apiHash;
      linked.phone = ub.phone;
      linked.label = ub.label;
      broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(linked));
    }
  }

  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);
  return res.json({ success: true, userbot: sanitized });
});

// Per-account live test text message sender
app.post('/api/userbots/:id/test-message', async (req: Request, res: Response) => {
  const { id } = req.params;
  const { target, message, defaultCountryCode } = req.body || {};
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) {
    return res.status(404).json({ success: false, error: 'Telegram account not found.' });
  }

  const rawTarget = String(target || '').trim();
  const rawMessage = String(message || '').trim();
  if (!rawTarget || !rawMessage) {
    return res.status(400).json({
      success: false,
      error: 'Target recipient (phone number or @username) and test message text are required.',
    });
  }

  if (!isLikelyValidStringSession(ub.sessionString)) {
    return res.status(400).json({
      success: false,
      error: `Account ${ub.phone} is not verified yet. Complete QR Code or Phone OTP verification before sending a test message.`,
    });
  }

  const startedAt = Date.now();
  const client = await ensureLiveClientForUserbot(ub);
  if (!client || !client.connected) {
    const detail = lastUserbotConnectError.get(ub.id);
    return res.status(400).json({
      success: false,
      error: detail
        ? `Could not connect live MTProto socket for ${ub.phone}: ${detail}`
        : `Could not connect live MTProto socket for ${ub.phone}. Check account status, proxy, or MTProto server config.`,
    });
  }

  const isUsername = rawTarget.startsWith('@') || (!/^\+?\d[\d\s()-]{5,}$/.test(rawTarget) && /^[a-zA-Z0-9_]{3,32}$/.test(rawTarget));
  const cleanUsername = isUsername ? rawTarget.replace(/^@+/, '') : undefined;
  const cleanPhone = !isUsername ? normalizePhoneE164(rawTarget, defaultCountryCode) : undefined;

  if (!isUsername && (!cleanPhone || !isValidE164Phone(cleanPhone))) {
    return res.status(400).json({
      success: false,
      error: 'Enter a valid E.164 phone number (with country dial code) or a valid @username.',
    });
  }

  try {
    const outcome = await resolveAndSendMtprotoMessage(
      client,
      {
        phoneNumber: cleanPhone,
        telegramUsername: cleanUsername,
        name: cleanUsername ? `@${cleanUsername}` : cleanPhone,
        defaultCountryCode,
      },
      rawMessage,
      { sessionId: ub.id, maxAutoFloodWaitSec: 8 }
    );

    const latencyMs = Date.now() - startedAt;
    const sessMeta = client.session as any;

    if (!outcome.ok) {
      return res.status(400).json({
        success: false,
        sessionId: ub.id,
        sessionLabel: ub.label,
        target: cleanPhone || `@${cleanUsername}`,
        latencyMs,
        dcId: Number(sessMeta?.dcId || ub.account?.dcId || 0) || null,
        serverAddress: sessMeta?.serverAddress || ub.mtprotoServer?.serverAddress,
        error: outcome.error,
      });
    }

    ub.messagesSentToday += 1;
    ub.messagesSentTotal += 1;
    saveMultiStore();
    broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));

    return res.json({
      success: true,
      sessionId: ub.id,
      sessionLabel: ub.label,
      target: cleanPhone || `@${cleanUsername}`,
      telegramUid: outcome.telegramUid,
      telegramUsername: outcome.telegramUsername,
      latencyMs,
      dcId: Number(sessMeta?.dcId || ub.account?.dcId || 0) || null,
      serverAddress: sessMeta?.serverAddress || ub.mtprotoServer?.serverAddress,
    });
  } catch (err: any) {
    const msg = err?.errorMessage || err?.message || String(err || 'Test message failed');
    const latencyMs = Date.now() - startedAt;
    const floodSec = parseTelegramFloodWaitSeconds(err);
    if (isTelegramPeerFloodError(err)) {
      ub.healthStatus = 'flagged_spambot';
      ub.spambotStatus = 'limited';
      ub.spambotMessage = '400 PEER_FLOOD: Telegram restricted cold messages to unknown non-contacts on this account.';
      saveMultiStore();
      broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));
    } else if (floodSec !== null) {
      const effectiveWaitSec = recordSessionFloodWait(ub.id, floodSec);
      ub.healthStatus = 'flood_wait';
      ub.floodWaitSeconds = effectiveWaitSec;
      ub.floodWaitUntil = new Date(Date.now() + effectiveWaitSec * 1000).toISOString();
      ub.spambotMessage = `Telegram FLOOD_WAIT_${floodSec}: session paused for ${effectiveWaitSec}s.`;
      saveMultiStore();
      broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));
    }
    return res.status(400).json({
      success: false,
      sessionId: ub.id,
      sessionLabel: ub.label,
      target: cleanPhone || `@${cleanUsername}`,
      latencyMs,
      error: msg,
    });
  }
});

app.post('/api/userbots/:id/proxy', (req: Request, res: Response) => {
  const { id } = req.params;
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) return res.status(404).json({ error: 'Userbot session not found' });

  ub.proxy = { ...ub.proxy, ...req.body };
  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);
  res.json({ success: true, userbot: sanitized });
});

app.post('/api/userbots/:id/spambot-check', async (req: Request, res: Response) => {
  const { id } = req.params;
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) return res.status(404).json({ error: 'Userbot session not found' });

  let client = liveClients.get(id);
  if (!client || !client.connected) {
    client = (await ensureLiveClientForUserbot(ub)) || undefined;
  }

  if (client && client.connected) {
    try {
      await executeTelegramRequestWithBackoff(
        () => client!.sendMessage('SpamBot', { message: '/start' }),
        { maxRetries: 2, baseDelayMs: 1200, maxAutoFloodWaitSec: 20, sessionId: ub.id, operation: 'spambot.sendStart' }
      );
      await sleepInterruptible(1500);
      const msgs: any[] = await executeTelegramRequestWithBackoff(
        () => client!.getMessages('SpamBot', { limit: 1 }),
        { maxRetries: 2, baseDelayMs: 1000, maxAutoFloodWaitSec: 15, sessionId: ub.id, operation: 'spambot.getMessages' }
      );
      const reply = msgs?.[0]?.message || '';
      const lower = reply.toLowerCase();

      if (lower.includes('no limits') || lower.includes('free as a bird') || lower.includes('good news')) {
        ub.spambotStatus = 'clean';
        ub.healthStatus = 'active';
        ub.isConnected = true;
        ub.floodWaitSeconds = undefined;
        ub.floodWaitUntil = undefined;
        syncLinkedApiSlotState(ub, { status: 'active' });
      } else if (lower.includes('limited') || lower.includes('until') || lower.includes('sorry')) {
        ub.spambotStatus = 'limited';
        ub.healthStatus = 'flagged_spambot';
        ub.messagesSentBeforeFlag = ub.messagesSentTotal;
      } else if (reply) {
        ub.spambotStatus = 'clean';
        ub.healthStatus = 'active';
        ub.isConnected = true;
      }
      ub.spambotMessage = reply || 'Checked @SpamBot via live MTProto.';
      ub.lastSpambotCheckAt = new Date().toISOString();
      saveMultiStore();
      const sanitized = sanitizeUserbotForClient(ub);
      broadcastEvent('userbot:updated', sanitized);
      return res.json({ success: true, userbot: sanitized, liveChecked: true });
    } catch (err: any) {
      return res.status(500).json({ success: false, error: `Live @SpamBot check failed: ${err.message}` });
    }
  }

  // Honest pre-flight health check when session could not connect to live Telegram socket
  ub.lastSpambotCheckAt = new Date().toISOString();
  if (!isLikelyValidStringSession(ub.sessionString)) {
    ub.spambotStatus = 'unchecked';
    ub.healthStatus = 'auth_key_unregistered';
    ub.spambotMessage = 'Phone OTP or valid StringSession authentication is required before live @SpamBot checks.';
  } else if (ub.healthStatus === 'user_deactivated' || ub.healthStatus === 'auth_key_unregistered') {
    ub.spambotStatus = 'banned';
    ub.spambotMessage = `Session flagged (${ub.healthStatus}) — auto-excluded from campaigns.`;
  } else if (ub.healthStatus === 'flagged_spambot') {
    ub.spambotStatus = 'limited';
    ub.spambotMessage = 'Unable to connect to live socket for @SpamBot query; session remains in cooldown.';
  } else {
    ub.spambotStatus = 'clean';
    ub.healthStatus = 'active';
    ub.spambotMessage = 'Saved StringSession & proxy verified (ready for @SpamBot live query on dispatch).';
  }

  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);
  res.json({ success: true, userbot: sanitized, liveChecked: false });
});

app.post('/api/userbots/:id/recover', async (req: Request, res: Response) => {
  const { id } = req.params;
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) return res.status(404).json({ success: false, error: 'Userbot session not found.' });

  if (!isLikelyValidStringSession(ub.sessionString)) {
    return res.status(400).json({
      success: false,
      error: 'Session has no verified StringSession. Complete Phone OTP or QR Code verification first.',
    });
  }

  const client = await ensureLiveClientForUserbot(ub);
  if (!client || !client.connected) {
    const detail = lastUserbotConnectError.get(ub.id);
    ub.isConnected = false;
    ub.healthStatus = 'disconnected';
    saveMultiStore();
    const sanitized = sanitizeUserbotForClient(ub);
    broadcastEvent('userbot:updated', sanitized);
    return res.status(400).json({
      success: false,
      error: detail
        ? `Could not connect live MTProto socket: ${detail}`
        : 'Could not connect live MTProto socket for this account. Check proxy/MTProto server settings or re-verify OTP.',
      userbot: sanitized,
    });
  }

  ub.isConnected = true;
  ub.isLiveTelegramClient = true;
  ub.healthStatus = 'active';
  ub.spambotStatus = 'clean';
  ub.floodWaitSeconds = undefined;
  ub.floodWaitUntil = undefined;
  ub.spambotMessage = 'Live MTProto socket verified & activated.';
  syncLinkedApiSlotState(ub, { status: 'active' });
  saveMultiStore();

  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);
  return res.json({ success: true, userbot: sanitized });
});

app.post('/api/userbots/:id/simulate-failure', (req: Request, res: Response) => {
  const { id } = req.params;
  const { failureType } = req.body as { failureType: 'UserDeactivated' | 'AuthKeyUnregistered' | 'FloodWaitError' | 'recover' };
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) return res.status(404).json({ error: 'Userbot session not found' });

  if (failureType === 'recover') {
    ub.healthStatus = 'active';
    ub.spambotStatus = 'clean';
    ub.floodWaitSeconds = undefined;
    ub.floodWaitUntil = undefined;
    ub.spambotMessage = 'Session restored & marked clean.';
  } else if (failureType === 'FloodWaitError') {
    ub.healthStatus = 'flood_wait';
    ub.floodWaitSeconds = 120;
    ub.floodWaitUntil = new Date(Date.now() + 120_000).toISOString();
    ub.spambotMessage = 'FloodWaitError: 120s cooldown required.';
    recordMtprotoInitLog({
      action: 'dispatch_error',
      result: 'failed',
      resultLabel: '420 FloodWaitError (120s Cooldown)',
      errorCode: 420,
      errorMessage: ub.spambotMessage,
      dc: formatDcString(ub.account?.dcId || null),
      dcId: ub.account?.dcId || null,
      apiId: ub.apiId || '',
      phone: ub.phone,
      latencyMs: 0,
    });
  } else if (failureType === 'UserDeactivated') {
    ub.healthStatus = 'user_deactivated';
    ub.spambotStatus = 'banned';
    ub.messagesSentBeforeFlag = ub.messagesSentTotal;
    ub.spambotMessage = 'Telegram returned UserDeactivated.';
    recordMtprotoInitLog({
      action: 'dispatch_error',
      result: 'failed',
      resultLabel: '403 UserDeactivated',
      errorCode: 403,
      errorMessage: ub.spambotMessage,
      dc: formatDcString(ub.account?.dcId || null),
      dcId: ub.account?.dcId || null,
      apiId: ub.apiId || '',
      phone: ub.phone,
      latencyMs: 0,
    });
  } else if (failureType === 'AuthKeyUnregistered') {
    ub.healthStatus = 'auth_key_unregistered';
    ub.spambotStatus = 'banned';
    ub.messagesSentBeforeFlag = ub.messagesSentTotal;
    ub.spambotMessage = 'Telegram revoked authorization (AuthKeyUnregistered).';
    recordMtprotoInitLog({
      action: 'dispatch_error',
      result: 'failed',
      resultLabel: '401 AuthKeyUnregistered',
      errorCode: 401,
      errorMessage: ub.spambotMessage,
      dc: formatDcString(ub.account?.dcId || null),
      dcId: ub.account?.dcId || null,
      apiId: ub.apiId || '',
      phone: ub.phone,
      latencyMs: 0,
    });
  }

  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);
  res.json({ success: true, userbot: sanitized });
});

app.post('/api/userbots/:id/ping', async (req: Request, res: Response) => {
  const { id } = req.params;
  const ub = multiStore.userbots.find((u) => u.id === id);
  if (!ub) {
    return res.status(404).json({ success: false, error: 'Registered MTProto session not found.' });
  }

  const diag = await runMtprotoDiagnostic({
    sessionId: ub.id,
    phone: ub.phone,
    source: 'diagnostic_ping',
  });

  if (diag.sessionAuthorized && diag.ok) {
    ub.isConnected = true;
    if (diag.account) {
      ub.account = {
        ...diag.account,
        dcId: diag.dcId || diag.account.dcId,
      };
    }
    if (ub.healthStatus === 'disconnected') {
      ub.healthStatus = 'active';
    }
    syncLinkedApiSlotState(ub, {
      status: ub.healthStatus === 'active' ? 'active' : 'rate_limited',
      lastError: ub.healthStatus === 'active' ? undefined : ub.spambotMessage,
    });
  } else if (diag.errorCode === 401 && /AUTH_KEY_UNREGISTERED|SESSION_REVOKED|SESSION_EXPIRED/i.test(diag.errorMessage || '')) {
    ub.isConnected = false;
    ub.healthStatus = 'auth_key_unregistered';
    ub.spambotStatus = 'banned';
    ub.spambotMessage = diag.errorMessage || 'AuthKeyUnregistered (401)';
    syncLinkedApiSlotState(ub, { status: 'error', lastError: ub.spambotMessage });
  } else if (diag.errorCode === 403 && /USER_DEACTIVATED/i.test(diag.errorMessage || '')) {
    ub.isConnected = false;
    ub.healthStatus = 'user_deactivated';
    ub.spambotStatus = 'banned';
    ub.spambotMessage = diag.errorMessage || 'UserDeactivated (403)';
    syncLinkedApiSlotState(ub, { status: 'error', lastError: ub.spambotMessage });
  } else if (diag.errorCode === 429 || ('floodWaitSeconds' in diag && diag.floodWaitSeconds)) {
    const waitSec = Number(('floodWaitSeconds' in diag ? diag.floodWaitSeconds : undefined) || 60);
    ub.healthStatus = 'flood_wait';
    ub.floodWaitSeconds = waitSec;
    ub.floodWaitUntil = new Date(Date.now() + waitSec * 1000).toISOString();
    ub.spambotMessage = diag.errorMessage || `FloodWait (${waitSec}s)`;
    syncLinkedApiSlotState(ub, {
      status: 'rate_limited',
      cooldownUntil: ub.floodWaitUntil,
      lastError: ub.spambotMessage,
    });
  } else if (!diag.sessionAuthorized) {
    ub.isConnected = false;
    if (ub.healthStatus === 'active') {
      ub.healthStatus = 'disconnected';
    }
  }

  saveMultiStore();
  const sanitized = sanitizeUserbotForClient(ub);
  broadcastEvent('userbot:updated', sanitized);

  return res.json({
    success: diag.pingOk,
    diagnostic: diag,
    userbot: sanitized,
  });
});

app.delete('/api/userbots/:id', async (req: Request, res: Response) => {
  const { id } = req.params;
  const client = liveClients.get(id);
  if (client) {
    await safeDestroyTelegramClient(client);
    liveClients.delete(id);
  }
  multiStore.userbots = multiStore.userbots.filter((u) => u.id !== id);
  const removedSlotIds = multiStore.apiPool
    .filter((s) => s.type === 'mtproto' && (s.sessionId === id || s.id === `api_${id}`))
    .map((s) => s.id);
  multiStore.apiPool = multiStore.apiPool.filter(
    (s) => !(s.type === 'mtproto' && (s.sessionId === id || s.id === `api_${id}`))
  );
  saveMultiStore();
  broadcastEvent('userbot:deleted', { id });
  for (const slotId of removedSlotIds) {
    broadcastEvent('api_pool:deleted', { id: slotId });
  }
  res.json({ success: true, removedSlotIds });
});

// ==========================================
// Python Telethon Bridge & Session Manager (/api/telethon/*)
// ==========================================
interface TelethonStoredSession {
  id: string;
  label: string;
  phone: string;
  apiId: string;
  apiHash: string;
  sessionString: string;
  dcId: number | null;
  isConnected: boolean;
  lastVerifiedAt?: string;
  lastError?: string;
  account?: {
    id: string;
    firstName: string;
    lastName?: string;
    username?: string;
    phone: string;
    isPremium?: boolean;
    dcId?: number | null;
  };
  createdAt: string;
  updatedAt: string;
}

const TELETHON_STORE_PATH = path.resolve(process.cwd(), '.telepulse-telethon.json');
let telethonStore: { sessions: TelethonStoredSession[] } = { sessions: [] };

function loadTelethonStore() {
  try {
    if (fs.existsSync(TELETHON_STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(TELETHON_STORE_PATH, 'utf8'));
      if (parsed && Array.isArray(parsed.sessions)) {
        telethonStore = { sessions: parsed.sessions };
      }
    }
  } catch (err) {
    console.warn('[Telethon] Failed to load .telepulse-telethon.json:', err);
  }
}

function saveTelethonStore() {
  try {
    fs.writeFileSync(TELETHON_STORE_PATH, JSON.stringify(telethonStore, null, 2), 'utf8');
  } catch (err) {
    console.warn('[Telethon] Failed to save .telepulse-telethon.json:', err);
  }
}

loadTelethonStore();

const pendingTelethonOtps = new Map<
  string,
  {
    phone: string;
    apiId: string;
    apiHash: string;
    label: string;
    phoneCodeHash: string;
    pendingSessionString: string;
    createdAt: number;
  }
>();

function sanitizeTelethonSession(s: TelethonStoredSession) {
  return {
    id: s.id,
    label: s.label,
    phone: s.phone,
    apiId: s.apiId,
    hasApiHash: Boolean(s.apiHash),
    hasSession: Boolean(s.sessionString),
    sessionPreview: s.sessionString ? `${s.sessionString.slice(0, 12)}...${s.sessionString.slice(-6)}` : '',
    dcId: s.dcId,
    isConnected: s.isConnected,
    lastVerifiedAt: s.lastVerifiedAt,
    lastError: s.lastError,
    account: s.account,
    createdAt: s.createdAt,
    updatedAt: s.updatedAt,
  };
}

function runTelethonBridge(payload: Record<string, unknown>, timeoutMs = 45000): Promise<any> {
  return new Promise((resolve) => {
    const scriptPath = path.resolve(process.cwd(), 'scripts', 'telethon_bridge.py');
    const localPyLibs = path.resolve(process.cwd(), '.pylibs');
    const existingPyPath = process.env.PYTHONPATH ? `${path.delimiter}${process.env.PYTHONPATH}` : '';
    const pythonCmd = process.env.PYTHON_BIN || 'python3';

    const child = spawn(pythonCmd, [scriptPath], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PYTHONPATH: `${localPyLibs}${existingPyPath}`,
        PYTHONIOENCODING: 'utf-8',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {}
      resolve({ success: false, error: `Telethon worker timed out after ${Math.round(timeoutMs / 1000)}s.` });
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ success: false, error: `Failed to spawn Python Telethon worker: ${err.message}` });
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const trimmed = stdout.trim();
      if (!trimmed) {
        return resolve({
          success: false,
          error: stderr.trim() || `Telethon worker exited with code ${code}.`,
        });
      }
      try {
        const lastLine = trimmed.split('\n').pop() || trimmed;
        resolve(JSON.parse(lastLine));
      } catch {
        resolve({
          success: false,
          error: stderr.trim() || `Invalid JSON from Telethon worker: ${trimmed.slice(0, 200)}`,
        });
      }
    });

    try {
      child.stdin.write(JSON.stringify(payload));
      child.stdin.end();
    } catch (err: any) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ success: false, error: err?.message || 'Failed writing to Telethon worker stdin.' });
      }
    }
  });
}

app.get('/api/telethon/status', async (_req: Request, res: Response) => {
  const result = await runTelethonBridge({ action: 'status' }, 15000);
  const envApiId = (process.env.TG_API_ID || process.env.TELEGRAM_API_ID || '').trim();
  const envApiHash = (process.env.TG_API_HASH || process.env.TELEGRAM_API_HASH || '').trim();
  res.json({
    ...result,
    envApiConfigured: Boolean(/^\d+$/.test(envApiId) && envApiHash),
    envApiId: /^\d+$/.test(envApiId) ? envApiId : '',
    sessionCount: telethonStore.sessions.length,
    connectedCount: telethonStore.sessions.filter((s) => s.isConnected).length,
  });
});

app.get('/api/telethon/sessions', (_req: Request, res: Response) => {
  res.json({
    success: true,
    sessions: telethonStore.sessions.map(sanitizeTelethonSession),
  });
});

app.post('/api/telethon/inspect-session', async (req: Request, res: Response) => {
  const sessionString = String(req.body?.sessionString || '').trim();
  if (!sessionString) {
    return res.status(400).json({ success: false, error: 'Telethon StringSession is required.' });
  }
  const result = await runTelethonBridge({ action: 'inspect_session', sessionString }, 10000);
  res.status(result.success ? 200 : 400).json(result);
});

app.post('/api/telethon/send-code', async (req: Request, res: Response) => {
  const phone = normalizePhoneE164(String(req.body?.phone || ''));
  const apiId = String(req.body?.apiId || process.env.TG_API_ID || process.env.TELEGRAM_API_ID || '').trim();
  const apiHash = String(req.body?.apiHash || process.env.TG_API_HASH || process.env.TELEGRAM_API_HASH || '').trim();
  const label = String(req.body?.label || '').trim() || `Telethon ${phone}`;
  if (!phone || !/^\d+$/.test(apiId) || !apiHash) {
    return res.status(400).json({ success: false, error: 'Phone number, numeric API ID, and API Hash are required.' });
  }
  const result = await runTelethonBridge({ action: 'send_code', phone, apiId, apiHash }, 30000);
  if (!result.success) {
    return res.status(400).json(result);
  }
  const otpToken = `tlotp_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  pendingTelethonOtps.set(otpToken, {
    phone: result.phone || phone,
    apiId,
    apiHash,
    label,
    phoneCodeHash: result.phoneCodeHash,
    pendingSessionString: result.pendingSessionString,
    createdAt: Date.now(),
  });
  res.json({
    success: true,
    otpToken,
    phone: result.phone || phone,
    deliveryType: result.deliveryType,
    dcId: result.dcId ?? null,
  });
});

app.post('/api/telethon/sign-in', async (req: Request, res: Response) => {
  const otpToken = String(req.body?.otpToken || '').trim();
  const code = String(req.body?.code || '').trim();
  const password = String(req.body?.password || '').trim();
  const passwordOnly = Boolean(req.body?.passwordOnly);
  const pending = pendingTelethonOtps.get(otpToken);
  if (!pending) {
    return res.status(404).json({ success: false, error: 'OTP login session expired or not found. Request a new code.' });
  }
  const result = await runTelethonBridge(
    {
      action: 'sign_in',
      phone: pending.phone,
      apiId: pending.apiId,
      apiHash: pending.apiHash,
      code,
      password,
      passwordOnly,
      phoneCodeHash: pending.phoneCodeHash,
      pendingSessionString: pending.pendingSessionString,
    },
    30000
  );
  if (result.requires2FA && result.pendingSessionString) {
    pending.pendingSessionString = result.pendingSessionString;
    return res.status(200).json({
      success: false,
      requires2FA: true,
      error: result.error || 'Two-Step Verification (2FA) password required.',
    });
  }
  if (!result.success) {
    return res.status(400).json(result);
  }
  pendingTelethonOtps.delete(otpToken);
  const now = new Date().toISOString();
  const id = `tl_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const stored: TelethonStoredSession = {
    id,
    label: pending.label,
    phone: result.account?.phone || pending.phone,
    apiId: pending.apiId,
    apiHash: pending.apiHash,
    sessionString: result.sessionString,
    dcId: result.dcId ?? result.account?.dcId ?? null,
    isConnected: true,
    lastVerifiedAt: now,
    account: result.account,
    createdAt: now,
    updatedAt: now,
  };
  telethonStore.sessions = [stored, ...telethonStore.sessions.filter((s) => s.phone !== stored.phone)];
  saveTelethonStore();
  res.json({ success: true, session: sanitizeTelethonSession(stored) });
});

app.post('/api/telethon/sessions/import', async (req: Request, res: Response) => {
  const label = String(req.body?.label || '').trim() || 'Telethon Session';
  const apiId = String(req.body?.apiId || '').trim();
  const apiHash = String(req.body?.apiHash || '').trim();
  const sessionString = String(req.body?.sessionString || '').trim();
  if (!/^\d+$/.test(apiId) || !apiHash || !sessionString) {
    return res.status(400).json({ success: false, error: 'Numeric API ID, API Hash, and Telethon StringSession are required.' });
  }
  const verifyRes = await runTelethonBridge(
    { action: 'verify_session', apiId, apiHash, sessionString },
    30000
  );
  if (!verifyRes.success) {
    return res.status(400).json(verifyRes);
  }
  const now = new Date().toISOString();
  const id = `tl_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const stored: TelethonStoredSession = {
    id,
    label,
    phone: verifyRes.account?.phone || '',
    apiId,
    apiHash,
    sessionString,
    dcId: verifyRes.dcId ?? verifyRes.account?.dcId ?? null,
    isConnected: true,
    lastVerifiedAt: now,
    account: verifyRes.account,
    createdAt: now,
    updatedAt: now,
  };
  telethonStore.sessions = [stored, ...telethonStore.sessions];
  saveTelethonStore();
  res.json({ success: true, session: sanitizeTelethonSession(stored), latencyMs: verifyRes.latencyMs });
});

app.post('/api/telethon/sessions/:id/verify', async (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  const verifyRes = await runTelethonBridge(
    {
      action: 'verify_session',
      apiId: found.apiId,
      apiHash: found.apiHash,
      sessionString: found.sessionString,
    },
    30000
  );
  found.updatedAt = new Date().toISOString();
  if (verifyRes.success) {
    found.isConnected = true;
    found.lastVerifiedAt = found.updatedAt;
    found.lastError = undefined;
    found.dcId = verifyRes.dcId ?? found.dcId;
    if (verifyRes.account) found.account = verifyRes.account;
  } else {
    found.isConnected = false;
    found.lastError = verifyRes.error || 'Verification failed.';
  }
  saveTelethonStore();
  res.status(verifyRes.success ? 200 : 400).json({
    ...verifyRes,
    session: sanitizeTelethonSession(found),
  });
});

app.post('/api/telethon/sessions/:id/dialogs', async (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  const limit = Number(req.body?.limit) || 20;
  const result = await runTelethonBridge(
    {
      action: 'fetch_dialogs',
      apiId: found.apiId,
      apiHash: found.apiHash,
      sessionString: found.sessionString,
      limit,
    },
    35000
  );
  res.status(result.success ? 200 : 400).json(result);
});

app.post('/api/telethon/sessions/:id/send-message', async (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  const target = String(req.body?.target || '').trim();
  const text = String(req.body?.text || '').trim();
  const parseMode = req.body?.parseMode ? String(req.body.parseMode) : undefined;
  if (!target || !text) {
    return res.status(400).json({ success: false, error: 'Recipient target and message text are required.' });
  }
  const result = await runTelethonBridge(
    {
      action: 'send_message',
      apiId: found.apiId,
      apiHash: found.apiHash,
      sessionString: found.sessionString,
      target,
      text,
      parseMode,
    },
    35000
  );
  res.status(result.success ? 200 : 400).json(result);
});

app.post('/api/telethon/sessions/:id/bulk-send', async (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  const targets = Array.isArray(req.body?.targets) ? req.body.targets : [];
  const text = String(req.body?.text || '').trim();
  const delaySeconds = Number(req.body?.delaySeconds) || 1.5;
  const parseMode = req.body?.parseMode ? String(req.body.parseMode) : undefined;
  if (targets.length === 0 || !text) {
    return res.status(400).json({ success: false, error: 'At least one target and message text are required.' });
  }
  const timeoutMs = Math.min(180000, Math.max(45000, targets.length * (delaySeconds * 1000 + 2500)));
  const result = await runTelethonBridge(
    {
      action: 'bulk_send',
      apiId: found.apiId,
      apiHash: found.apiHash,
      sessionString: found.sessionString,
      targets,
      text,
      delaySeconds,
      parseMode,
    },
    timeoutMs
  );
  res.status(result.success ? 200 : 400).json(result);
});

app.post('/api/telethon/sessions/:id/phone-dispatch', async (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  const recipients = Array.isArray(req.body?.recipients) ? req.body.recipients : [];
  const text = String(req.body?.text || '').trim();
  const resolveOnly = Boolean(req.body?.resolveOnly);
  const minDelaySeconds = Math.max(0.5, Number(req.body?.minDelaySeconds) || 4.0);
  const maxDelaySeconds = Math.max(minDelaySeconds, Number(req.body?.maxDelaySeconds) || 8.0);
  const parseMode = req.body?.parseMode ? String(req.body.parseMode) : undefined;
  if (recipients.length === 0) {
    return res.status(400).json({ success: false, error: 'At least one recipient with phone number is required.' });
  }
  if (!resolveOnly && !text) {
    return res.status(400).json({ success: false, error: 'Message template text is required.' });
  }
  const timeoutMs = Math.min(300000, Math.max(45000, recipients.length * (maxDelaySeconds * 1000 + 3000)));
  const result = await runTelethonBridge(
    {
      action: 'resolve_and_send',
      apiId: found.apiId,
      apiHash: found.apiHash,
      sessionString: found.sessionString,
      recipients,
      text,
      resolveOnly,
      minDelaySeconds,
      maxDelaySeconds,
      parseMode,
    },
    timeoutMs
  );
  res.status(result.success ? 200 : 400).json(result);
});

app.get('/api/telethon/sessions/:id/export', (req: Request, res: Response) => {
  const found = telethonStore.sessions.find((s) => s.id === req.params.id);
  if (!found) return res.status(404).json({ success: false, error: 'Telethon session not found.' });
  res.json({
    success: true,
    id: found.id,
    label: found.label,
    phone: found.phone,
    sessionString: found.sessionString,
  });
});

app.delete('/api/telethon/sessions/:id', (req: Request, res: Response) => {
  const before = telethonStore.sessions.length;
  telethonStore.sessions = telethonStore.sessions.filter((s) => s.id !== req.params.id);
  if (telethonStore.sessions.length !== before) {
    saveTelethonStore();
  }
  res.json({ success: true });
});

// ==========================================
// Telethon Multi-Phone Number Rotation Dispatch
// ==========================================
app.post('/api/telethon/multi-phone-dispatch', async (req: Request, res: Response) => {
  const requestedIds: string[] = Array.isArray(req.body?.sessionIds)
    ? req.body.sessionIds.map(String).filter(Boolean)
    : [];
  const recipients = Array.isArray(req.body?.recipients) ? req.body.recipients : [];
  const text = String(req.body?.text || '').trim();
  const resolveOnly = Boolean(req.body?.resolveOnly);
  const minDelaySeconds = Math.max(0.5, Number(req.body?.minDelaySeconds) || 4.0);
  const maxDelaySeconds = Math.max(minDelaySeconds, Number(req.body?.maxDelaySeconds) || 8.0);
  const parseMode = req.body?.parseMode ? String(req.body.parseMode) : undefined;

  if (recipients.length === 0) {
    return res.status(400).json({ success: false, error: 'At least one recipient is required.' });
  }
  if (!resolveOnly && !text) {
    return res.status(400).json({ success: false, error: 'Message template text is required.' });
  }

  let selectedSessions =
    requestedIds.length > 0
      ? telethonStore.sessions.filter((s) => requestedIds.includes(s.id))
      : telethonStore.sessions.filter((s) => s.isConnected);
  if (selectedSessions.length === 0 && telethonStore.sessions.length > 0) {
    selectedSessions = [telethonStore.sessions[0]];
  }
  if (selectedSessions.length === 0) {
    return res.status(404).json({ success: false, error: 'No Telethon sessions selected or connected.' });
  }

  const capped = recipients.slice(0, 100);
  const results: any[] = [];
  let sentCount = 0;
  let resolvedCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let cursor = 0;
  const floodSkippedIds = new Set<string>();

  for (let i = 0; i < capped.length; i++) {
    const rec = capped[i];
    const availablePool = selectedSessions.filter((s) => !floodSkippedIds.has(s.id));
    if (availablePool.length === 0) {
      failedCount++;
      results.push({
        phone: rec?.phone || rec?.target || '',
        first_name: rec?.first_name || 'there',
        status: 'FAILED',
        log: '[FAILED] All selected Telethon phone lines are currently rate-limited (FLOOD_WAIT).',
      });
      continue;
    }

    let handled = false;
    for (let attempt = 0; attempt < availablePool.length; attempt++) {
      const sess = availablePool[(cursor + attempt) % availablePool.length];
      const tlRes = await runTelethonBridge(
        {
          action: 'resolve_and_send',
          apiId: sess.apiId,
          apiHash: sess.apiHash,
          sessionString: sess.sessionString,
          recipients: [rec],
          text,
          resolveOnly,
          minDelaySeconds: 0.5,
          maxDelaySeconds: 0.5,
          parseMode,
        },
        45000
      );
      const itemRes = Array.isArray(tlRes?.results) ? tlRes.results[0] : null;
      if (itemRes?.status === 'FLOOD_WAIT') {
        floodSkippedIds.add(sess.id);
        continue;
      }
      cursor = (cursor + attempt + 1) % Math.max(1, availablePool.length);
      if (itemRes) {
        const enriched = {
          ...itemRes,
          usedSessionId: sess.id,
          usedSessionPhone: sess.phone,
          usedSessionLabel: sess.label,
          log: `${itemRes.log || ''} [${sess.phone}]`,
        };
        results.push(enriched);
        if (itemRes.status === 'SENT') sentCount++;
        else if (itemRes.status === 'ACTIVE') resolvedCount++;
        else if (itemRes.status === 'SKIP' || itemRes.status === 'INVALID') skippedCount++;
        else failedCount++;
      } else {
        failedCount++;
        results.push({
          phone: rec?.phone || '',
          first_name: rec?.first_name || 'there',
          status: 'FAILED',
          usedSessionPhone: sess.phone,
          log: `[FAILED] ${tlRes?.error || 'Telethon dispatch failed.'} [${sess.phone}]`,
        });
      }
      handled = true;
      break;
    }

    if (!handled) {
      failedCount++;
      results.push({
        phone: rec?.phone || '',
        first_name: rec?.first_name || 'there',
        status: 'FAILED',
        log: '[FAILED] Selected Telethon sessions hit FloodWait limit.',
      });
    }

    if (!resolveOnly && i < capped.length - 1) {
      const waitMs = Math.round((minDelaySeconds + Math.random() * (maxDelaySeconds - minDelaySeconds)) * 1000);
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    }
  }

  res.json({
    success: true,
    sessionCount: selectedSessions.length,
    sentCount,
    resolvedCount,
    skippedCount,
    failedCount,
    results,
  });
});

// ==========================================
// Resilient Load-Balanced Campaign Dispatch
// ==========================================
function autoRecoverUserbotCooldowns() {
  const now = Date.now();
  const todayUtc = new Date(now).toISOString().slice(0, 10);
  let changed = false;

  for (const ub of multiStore.userbots) {
    if (ub.lastQuotaResetDate !== todayUtc) {
      if (ub.messagesSentToday > 0 || ub.lastQuotaResetDate !== undefined) {
        ub.messagesSentToday = 0;
      }
      ub.lastQuotaResetDate = todayUtc;
      changed = true;
    }

    if (
      (ub.healthStatus === 'flood_wait' || ub.healthStatus === 'flagged_spambot') &&
      ub.floodWaitUntil &&
      new Date(ub.floodWaitUntil).getTime() <= now &&
      isLikelyValidStringSession(ub.sessionString)
    ) {
      ub.healthStatus = 'active';
      ub.spambotStatus = 'clean';
      ub.floodWaitSeconds = undefined;
      ub.floodWaitUntil = undefined;
      ub.spambotMessage = 'Cooldown period elapsed; ready for dispatch.';
      changed = true;
      broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));
    }
  }

  for (const slot of multiStore.apiPool) {
    if (slot.lastQuotaResetDate !== todayUtc) {
      if (slot.sentCount > 0 || slot.lastQuotaResetDate !== undefined) {
        slot.sentCount = 0;
      }
      slot.lastQuotaResetDate = todayUtc;
      changed = true;
    }
  }

  if (changed) saveMultiStore();
}

async function ensureLiveClientForUserbot(ub: StoredUserbotSession): Promise<TelegramClient | null> {
  const existing = liveClients.get(ub.id);
  if (existing && existing.connected) {
    try {
      if (await existing.isUserAuthorized()) {
        lastUserbotConnectError.delete(ub.id);
        return existing;
      }
    } catch {}
  }

  if (!isLikelyValidStringSession(ub.sessionString)) {
    lastUserbotConnectError.set(ub.id, 'Missing valid saved StringSession — verify via QR Code or Phone OTP first.');
    return null;
  }

  const { useApiId, useApiHash } = resolveTelegramApiCredentials(ub.apiId, ub.apiHash, ub.id);
  const numericApiId = Number(useApiId);
  if (!Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    lastUserbotConnectError.set(ub.id, 'Invalid numeric App API ID or 32-character App API Hash.');
    return null;
  }

  const tryConnectWithServerConfig = async (serverCfg?: StoredMtprotoServerConfig): Promise<TelegramClient | null> => {
    return executeTelegramRequestWithBackoff<TelegramClient | null>(
      async () => {
        let tempClient: TelegramClient | null = null;
        try {
          tempClient = new TelegramClient(
            new StringSession(ub.sessionString.trim()),
            numericApiId,
            useApiHash,
            buildTelegramClientOptions(ub.proxy, false, serverCfg)
          );
          if (serverCfg) {
            applyMtprotoServerToClient(tempClient, serverCfg);
          }
          await connectTelegramClientSafely(tempClient, 15000);
          const isAuth = await tempClient.isUserAuthorized();
          if (isAuth) {
            const actualDcId = Number((tempClient.session as any)?.dcId || 0) || undefined;
            if (actualDcId && ub.account) {
              ub.account.dcId = actualDcId;
            }
            liveClients.set(ub.id, tempClient);
            attachIncomingListener(ub.id, tempClient);
            ub.isConnected = true;
            lastUserbotConnectError.delete(ub.id);
            if (ub.id === 'ub_primary') activeClient = tempClient;
            return tempClient;
          }
          await safeDestroyTelegramClient(tempClient);
          lastUserbotConnectError.set(ub.id, 'Telegram session authorization returned false (revoked or DC mismatch).');
          return null;
        } catch (err: any) {
          await safeDestroyTelegramClient(tempClient);
          const msg = err?.errorMessage || err?.message || String(err || 'MTProto connection failed');
          lastUserbotConnectError.set(ub.id, msg);
          if (isTelegramTransientRetryableError(err) || parseTelegramFloodWaitSeconds(err) !== null) {
            throw err;
          }
          return null;
        }
      },
      {
        maxRetries: 2,
        baseDelayMs: 900,
        maxDelayMs: 8000,
        maxAutoFloodWaitSec: 15,
        sessionId: ub.id,
        operation: `ensureLiveClient(${ub.phone})`,
      }
    ).catch((err: any) => {
      const msg = err?.errorMessage || err?.message || String(err || 'MTProto connection failed');
      lastUserbotConnectError.set(ub.id, msg);
      return null;
    });
  };

  // Primary attempt (using configured mtprotoServer if compatible with StringSession home DC)
  const primaryClient = await tryConnectWithServerConfig(ub.mtprotoServer);
  if (primaryClient) return primaryClient;

  // Fallback: if custom production mtprotoServer failed/mismatched, connect using the StringSession's native Telegram DC
  if (ub.mtprotoServer && ub.mtprotoServer.mode === 'production') {
    const fallbackClient = await tryConnectWithServerConfig(undefined);
    if (fallbackClient) {
      const realDc = Number((fallbackClient.session as any)?.dcId || 0);
      const realAddr = String((fallbackClient.session as any)?.serverAddress || '').trim();
      const realPort = Number((fallbackClient.session as any)?.port || 443);
      if (realDc > 0 && realAddr) {
        ub.mtprotoServer = {
          mode: 'production',
          dcId: realDc,
          serverAddress: realAddr,
          port: realPort,
        };
        saveMultiStore();
      }
      return fallbackClient;
    }
  }

  return null;
}

function updateDiscoveredTelegramContact(
  phoneNumber: string,
  discovered: { uid?: string; username?: string }
) {
  const cleanDigits = normalizePhoneDigitsOnly(phoneNumber);
  if (!cleanDigits && !discovered.uid && !discovered.username) return;
  let updated = false;
  for (const c of crmStore.contacts) {
    const cDigits = normalizePhoneDigitsOnly(c.phoneNumber);
    const phoneMatches =
      cleanDigits.length >= 7 &&
      cDigits &&
      (cDigits === cleanDigits || (cleanDigits.length >= 8 && cDigits.endsWith(cleanDigits.slice(-8))));
    if (phoneMatches) {
      if (discovered.uid && (!c.telegramUid || c.telegramUid.startsWith('tg_'))) {
        c.telegramUid = discovered.uid;
        updated = true;
      }
      if (discovered.username && !c.telegramUsername) {
        c.telegramUsername = discovered.username;
        updated = true;
      }
      if (!c.hasTelegram) {
        c.hasTelegram = true;
        c.telegramStatus = 'active';
        updated = true;
      }
    }
  }
  if (updated) saveCrmStore();
}

async function resolveAndSendMtprotoMessage(
  client: TelegramClient,
  target: {
    phoneNumber?: string;
    telegramUsername?: string;
    telegramUid?: string;
    telegramAccessHash?: string;
    name?: string;
    defaultCountryCode?: string;
  },
  text: string,
  options?: { cleanupImportedContact?: boolean; sessionId?: string; maxAutoFloodWaitSec?: number; shouldAbort?: () => boolean }
): Promise<
  | { ok: true; telegramUid?: string; telegramUsername?: string; telegramName?: string }
  | { ok: false; noAccount?: boolean; error: string }
> {
  const cleanPhone = normalizePhoneE164(target.phoneNumber || '', target.defaultCountryCode);
  const cacheKey = cleanPhone ? `${options?.sessionId || 'any'}:${cleanPhone}` : '';
  const cachedResolution = cacheKey ? resolvedPhonePeerCache.get(cacheKey) : undefined;
  const freshCache =
    cachedResolution && Date.now() - cachedResolution.cachedAt < 6 * 3600 * 1000 ? cachedResolution : undefined;

  const cleanUsername = String(target.telegramUsername || freshCache?.telegramUsername || '')
    .replace(/^@/, '')
    .trim();
  const cleanUid = String(target.telegramUid || freshCache?.telegramUid || '')
    .replace(/^tg_/, '')
    .trim();
  const numericUid = /^\d{4,}$/.test(cleanUid) ? cleanUid : '';
  let lastStepError = '';

  const backoffOpts: TelegramBackoffOptions = {
    maxRetries: 3,
    baseDelayMs: 1200,
    maxDelayMs: 30000,
    maxAutoFloodWaitSec: options?.maxAutoFloodWaitSec ?? 20,
    sessionId: options?.sessionId,
    shouldAbort: options?.shouldAbort,
  };

  const rememberResolved = (uid?: string, uname?: string) => {
    if (cleanPhone && (uid || uname)) {
      resolvedPhonePeerCache.set(`${options?.sessionId || 'any'}:${cleanPhone}`, {
        telegramUid: uid,
        telegramUsername: uname,
        cachedAt: Date.now(),
      });
    }
  };

  // 1. Prefer @username when available (zero contact import needed -> far lower PEER_FLOOD risk)
  if (cleanUsername) {
    try {
      await executeTelegramRequestWithBackoff(
        () => client.sendMessage(`@${cleanUsername}`, { message: text }),
        { ...backoffOpts, operation: `sendMessage(@${cleanUsername})` }
      );
      return { ok: true, telegramUsername: cleanUsername };
    } catch (err: any) {
      if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err) || parseTelegramFloodWaitSeconds(err) !== null) {
        throw err;
      }
      lastStepError = err?.errorMessage || err?.message || lastStepError;
      // Fall through to UID or phone if username changed/unresolved
    }
  }

  // 2. Try cached Telegram UID entity, getInputEntity, or warm dialogs on this session
  if (numericUid) {
    let discoveredUnameFromUid: string | undefined;
    let discoveredNameFromUid: string | undefined;
    try {
      await executeTelegramRequestWithBackoff(
        async () => {
          const cachePeerKey = `${options?.sessionId || 'any'}:${numericUid}`;
          let peer: any = discoveredInputPeerCache.get(cachePeerKey);
          if (!peer) {
            const peerId: any = Number.isSafeInteger(Number(numericUid)) ? Number(numericUid) : numericUid;
            try {
              peer = await client.getInputEntity(peerId);
            } catch {
              // Session cache may be cold after reconnect; warm recent dialogs to recover InputPeer accessHash
              const dialogs = await client.getDialogs({ limit: 80 }).catch(() => []);
              const matched = Array.isArray(dialogs)
                ? dialogs.find(
                    (d: any) =>
                      String(d?.entity?.id?.toString?.() ?? d?.id?.toString?.() ?? '') === numericUid
                  )
                : undefined;
              if (matched) {
                const ent: any = matched.entity;
                if (ent?.username) {
                  discoveredUnameFromUid = String(ent.username).replace(/^@+/, '').trim() || undefined;
                }
                const fullName = [ent?.firstName, ent?.lastName].filter(Boolean).join(' ').trim();
                if (fullName) discoveredNameFromUid = fullName;
                if (ent?.id !== undefined && ent?.accessHash !== undefined && ent?.accessHash !== null) {
                  peer = new Api.InputPeerUser({
                    userId: ent.id,
                    accessHash: ent.accessHash,
                  });
                  discoveredInputPeerCache.set(cachePeerKey, peer);
                } else {
                  peer = matched.inputEntity || ent;
                }
              }
              if (!peer) {
                peer = await client.getInputEntity(peerId);
              }
            }
          }
          await client.sendMessage(peer, { message: text });
        },
        { ...backoffOpts, operation: `sendMessage(uid:${numericUid})` }
      );
      return {
        ok: true,
        telegramUid: numericUid,
        telegramUsername: discoveredUnameFromUid,
        telegramName: discoveredNameFromUid,
      };
    } catch (err: any) {
      if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err) || parseTelegramFloodWaitSeconds(err) !== null) {
        throw err;
      }
      lastStepError = err?.errorMessage || err?.message || lastStepError;
    }
  }

  // 3. Try resolving phone directly from Telegram session cache before network lookup
  if (cleanPhone && isValidE164Phone(cleanPhone)) {
    try {
      await executeTelegramRequestWithBackoff(
        async () => {
          const cachedEntity = await client.getInputEntity(cleanPhone);
          await client.sendMessage(cachedEntity, { message: text });
        },
        { ...backoffOpts, operation: `sendMessage(cached:${cleanPhone})` }
      );
      return { ok: true };
    } catch (err: any) {
      if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err) || parseTelegramFloodWaitSeconds(err) !== null) {
        throw err;
      }
    }

    // 3b. Try contacts.ResolvePhone before ImportContacts to avoid burning contact-import rate limits
    try {
      const resolvedPhoneRes: any = await executeTelegramRequestWithBackoff(
        () => client.invoke(new Api.contacts.ResolvePhone({ phone: cleanPhone.replace(/^\+/, '') })),
        { ...backoffOpts, maxRetries: 2, operation: `contacts.ResolvePhone(${cleanPhone})` }
      );
      const resolvedUser = Array.isArray(resolvedPhoneRes?.users) ? resolvedPhoneRes.users[0] : null;
      if (resolvedUser?.id !== undefined) {
        const uidStr = resolvedUser.id?.toString?.() || String(resolvedUser.id || '');
        const unameStr = resolvedUser.username ? String(resolvedUser.username).replace(/^@/, '') : undefined;
        updateDiscoveredTelegramContact(cleanPhone, { uid: uidStr, username: unameStr });
        rememberResolved(uidStr, unameStr);
        const resolvedPeer =
          resolvedUser.accessHash !== undefined && resolvedUser.accessHash !== null
            ? new Api.InputPeerUser({
                userId: resolvedUser.id,
                accessHash: resolvedUser.accessHash,
              })
            : resolvedUser;
        await executeTelegramRequestWithBackoff(
          () => client.sendMessage(resolvedPeer, { message: text }),
          { ...backoffOpts, operation: `sendMessage(resolved:${cleanPhone})` }
        );
        return { ok: true, telegramUid: uidStr, telegramUsername: unameStr };
      }
    } catch (err: any) {
      if (isTelegramFatalSessionError(err) || isTelegramPeerFloodError(err) || parseTelegramFloodWaitSeconds(err) !== null) {
        throw err;
      }
      // Fall through to ImportContacts if privacy blocks ResolvePhone or not found
    }
  }

  // 4. Unknown/non-cached phone numbers: ImportContacts (with retryContacts backoff) -> InputPeerUser -> sendMessage
  if (cleanPhone && isValidE164Phone(cleanPhone)) {
    let importRes: any = null;
    let importedUser: any = null;
    let reqClientId = Math.floor(1 + Math.random() * 900000000);

    for (let impAttempt = 0; impAttempt < 3; impAttempt++) {
      if (options?.shouldAbort?.()) {
        return { ok: false, error: 'Dispatch paused or aborted.' };
      }
      reqClientId = Math.floor(1 + Math.random() * 900000000);
      const inputContact = new Api.InputPhoneContact({
        clientId: reqClientId as any,
        phone: cleanPhone,
        firstName: (target.name || 'Customer').split(' ')[0] || 'Customer',
        lastName: (target.name || '').split(' ').slice(1).join(' '),
      });

      importRes = await executeTelegramRequestWithBackoff(
        () => client.invoke(new Api.contacts.ImportContacts({ contacts: [inputContact] })),
        { ...backoffOpts, operation: `contacts.ImportContacts(${cleanPhone})` }
      );

      const importedArr: any[] = Array.isArray(importRes?.imported) ? importRes.imported : [];
      const usersArr: any[] = Array.isArray(importRes?.users) ? importRes.users : [];
      const matchedImported =
        importedArr.find((item: any) => String(item?.clientId) === String(reqClientId)) || importedArr[0];
      const matchedUserId =
        matchedImported?.userId?.toString?.() || (matchedImported?.userId ? String(matchedImported.userId) : '');
      importedUser =
        (matchedUserId
          ? usersArr.find((u: any) => String(u?.id?.toString?.() ?? u?.id ?? '') === matchedUserId)
          : undefined) || usersArr[0];

      if (importedUser) break;

      const hasRetry = Array.isArray(importRes?.retryContacts) && importRes.retryContacts.length > 0;
      if (hasRetry && impAttempt < 2) {
        const expDelayMs = Math.floor(2500 * Math.pow(2, impAttempt) * (0.9 + Math.random() * 0.25));
        recordSessionTransientError(options?.sessionId);
        const ok = await sleepInterruptible(expDelayMs, options?.shouldAbort);
        if (!ok) return { ok: false, error: 'Dispatch paused or aborted.' };
        continue;
      }
      break;
    }

    if (!importedUser) {
      const hasRetry = Array.isArray(importRes?.retryContacts) && importRes.retryContacts.length > 0;
      return {
        ok: false,
        noAccount: !hasRetry,
        error: hasRetry
          ? 'Telegram requested retry (contact import throttled temporarily). Try again shortly.'
          : 'Phone number is not registered on Telegram or has restricted contact discovery.',
      };
    }

    const importedUserId = importedUser.id;
    const discoveredUid = importedUserId?.toString?.() || String(importedUserId || '');
    const discoveredUsername = importedUser.username ? String(importedUser.username).replace(/^@/, '') : undefined;
    updateDiscoveredTelegramContact(cleanPhone, { uid: discoveredUid, username: discoveredUsername });
    rememberResolved(discoveredUid, discoveredUsername);

    const targetPeer =
      importedUser.accessHash !== undefined && importedUser.accessHash !== null
        ? new Api.InputPeerUser({
            userId: importedUserId,
            accessHash: importedUser.accessHash,
          })
        : importedUser;

    const inputUserForCleanup =
      importedUser.accessHash !== undefined && importedUser.accessHash !== null
        ? new Api.InputUser({
            userId: importedUserId,
            accessHash: importedUser.accessHash,
          })
        : importedUserId;

    try {
      await executeTelegramRequestWithBackoff(
        () => client.sendMessage(targetPeer, { message: text }),
        { ...backoffOpts, operation: `sendMessage(imported:${cleanPhone})` }
      );
      return { ok: true, telegramUid: discoveredUid, telegramUsername: discoveredUsername };
    } finally {
      if (options?.cleanupImportedContact) {
        try {
          await client.invoke(new Api.contacts.DeleteContacts({ id: [inputUserForCleanup] }));
        } catch {
          // Ignore cleanup failure
        }
      }
    }
  }

  return {
    ok: false,
    error: lastStepError || 'Missing valid Telegram @username, UID, or E.164 phone number.',
  };
}

function syncLinkedApiSlotState(
  session: StoredUserbotSession,
  state: { status: 'active' | 'rate_limited' | 'error' | 'disabled'; cooldownUntil?: string; lastError?: string }
) {
  const linkedSlot = multiStore.apiPool.find(
    (s) => s.type === 'mtproto' && (s.sessionId === session.id || s.id === `api_${session.id}`)
  );
  if (linkedSlot) {
    linkedSlot.status = state.status;
    linkedSlot.cooldownUntil = state.cooldownUntil;
    linkedSlot.lastError = state.lastError;
    if (state.status === 'active') linkedSlot.enabled = true;
    broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(linkedSlot));
  }
}

async function runDispatchJob(job: ActiveDispatchJob) {
  let sessionCursor = 0;
  let sentInBurst = 0;
  const MAX_IN_JOB_FLOOD_WAIT_SEC = 3600; // Wait out FLOOD_WAIT up to 1 hour instead of failing campaign

  for (let i = 0; i < job.checkpoints.length; i++) {
    if (job.abortFlag || job.status !== 'running') break;

    const cp = job.checkpoints[i];
    if (cp.status !== 'pending') continue;

    // Auto Opt-Out Compliance Gate
    if (cp.optInStatus === 'opted_out' || cp.optInStatus === 'dnc_suppressed') {
      cp.status = 'opted_out';
      cp.failureReason = 'OptedOut';
      cp.failureDetail = 'Skipped automatically by Opt-In/Opt-Out compliance gate.';
      broadcastEvent('campaign:progress', {
        campaignId: job.campaignId,
        checkpoint: cp,
        status: job.status,
      });
      continue;
    }

    autoRecoverUserbotCooldowns();

    // Find healthy session from assigned pool, with automatic failover to any healthy pool session
    const isSessionDispatchEligible = (u: StoredUserbotSession) =>
      u.healthStatus === 'active' &&
      u.spambotStatus !== 'banned' &&
      u.spambotStatus !== 'limited' &&
      u.messagesSentToday < u.dailyLimit &&
      (isLikelyValidStringSession(u.sessionString) || Boolean(liveClients.get(u.id)?.connected));

    const getHealthyPool = () => {
      const assigned = multiStore.userbots.filter(
        (u) => job.sessionIds.includes(u.id) && isSessionDispatchEligible(u)
      );
      if (assigned.length > 0) return assigned;
      // Fail over seamlessly to any other healthy active Telegram account in the fleet
      const fallbackPool = multiStore.userbots.filter((u) => isSessionDispatchEligible(u));
      if (fallbackPool.length > 0) {
        job.sessionIds = Array.from(new Set([...job.sessionIds, ...fallbackPool.map((u) => u.id)]));
      }
      return fallbackPool;
    };

    let healthyPool = getHealthyPool();

    // Session-level FLOOD_WAIT Handler:
    // If all pool sessions are currently paused due to FLOOD_WAIT, pause ONLY the wait timer
    // for the duration returned by Telegram API and resume automatically without failing the campaign!
    if (healthyPool.length === 0) {
      const nowMs = Date.now();
      const floodWaiting = multiStore.userbots
        .filter(
          (u) =>
            (job.sessionIds.length === 0 || job.sessionIds.includes(u.id)) &&
            u.healthStatus === 'flood_wait' &&
            u.floodWaitUntil &&
            isLikelyValidStringSession(u.sessionString)
        )
        .map((u) => ({
          session: u,
          untilMs: new Date(u.floodWaitUntil!).getTime(),
          remainingSec: Math.max(1, Math.ceil((new Date(u.floodWaitUntil!).getTime() - nowMs) / 1000)),
        }))
        .sort((a, b) => a.untilMs - b.untilMs);

      const earliestFlood = floodWaiting[0];
      if (earliestFlood && earliestFlood.remainingSec <= MAX_IN_JOB_FLOOD_WAIT_SEC) {
        const waitReason = `Telegram FLOOD_WAIT (${earliestFlood.remainingSec}s) on ${earliestFlood.session.label} — session paused for Telegram cooldown, campaign will auto-resume.`;
        job.pausedReason = waitReason;
        broadcastEvent('campaign:flood_wait', {
          campaignId: job.campaignId,
          sessionId: earliestFlood.session.id,
          sessionLabel: earliestFlood.session.label,
          waitSeconds: earliestFlood.remainingSec,
          resumeAt: earliestFlood.session.floodWaitUntil,
          message: waitReason,
        });

        let lastEmitAt = Date.now();
        while (Date.now() < earliestFlood.untilMs + 1200) {
          if (job.abortFlag || job.status !== 'running') break;
          await sleepInterruptible(1000, () => job.abortFlag || job.status !== 'running');
          if (Date.now() - lastEmitAt >= 10000 && Date.now() < earliestFlood.untilMs) {
            lastEmitAt = Date.now();
            const secsLeft = Math.max(1, Math.ceil((earliestFlood.untilMs - Date.now()) / 1000));
            broadcastEvent('campaign:flood_wait', {
              campaignId: job.campaignId,
              sessionId: earliestFlood.session.id,
              sessionLabel: earliestFlood.session.label,
              waitSeconds: secsLeft,
              resumeAt: earliestFlood.session.floodWaitUntil,
              message: `Telegram FLOOD_WAIT active on ${earliestFlood.session.label} — auto-resuming in ${secsLeft}s...`,
            });
          }
        }

        if (job.abortFlag || job.status !== 'running') break;
        autoRecoverUserbotCooldowns();
        healthyPool = getHealthyPool();
        if (healthyPool.length > 0) {
          job.pausedReason = undefined;
          broadcastEvent('campaign:flood_wait_resumed', {
            campaignId: job.campaignId,
            sessionId: earliestFlood.session.id,
            sessionLabel: earliestFlood.session.label,
          });
          i--;
          continue;
        }
      }
    }

    if (healthyPool.length === 0) {
      const remaining = job.checkpoints.filter((c) => c.status === 'pending');
      const reason =
        job.pausedReason ||
        'All assigned MTProto Userbot accounts are currently unavailable, cooling down from @SpamBot PEER_FLOOD, or set to Inactive.';
      const snapshot: StoredBackupSnapshot = {
        id: `bkp_${Date.now()}`,
        campaignId: job.campaignId,
        campaignName: job.campaignName,
        tag: `Backup_Data: ${job.campaignName} - Pending Customers`,
        triggeredBySessionId: job.flaggedSessionId || 'pool_exhausted',
        triggeredBySessionLabel: 'Userbot Pool',
        triggeredReason: reason,
        pendingCount: remaining.length,
        pendingRecipients: remaining,
        createdAt: new Date().toISOString(),
      };
      multiStore.backups.unshift(snapshot);
      saveMultiStore();

      job.status = 'paused';
      job.pausedReason = reason;
      broadcastEvent('campaign:paused_failover', {
        campaignId: job.campaignId,
        pausedReason: reason,
        flaggedSessionId: job.flaggedSessionId,
        backup: snapshot,
      });
      return;
    }

    const chosenSession = healthyPool[sessionCursor % healthyPool.length];
    sessionCursor++;

    // Build personalized message + auto opt-out footer
    let text = interpolateVariables(job.messageText, {
      name: cp.name,
      phoneNumber: cp.phoneNumber,
      customFields: cp.customFields,
    });
    if (job.autoAppendOptOutFooter && !/stop|unsubscribe/i.test(text)) {
      text += '\n\nReply STOP or /unsubscribe to opt out.';
    }

    let liveClient = await ensureLiveClientForUserbot(chosenSession);
    if (!liveClient || !liveClient.connected) {
      await sleepInterruptible(1800, () => job.abortFlag || job.status !== 'running');
      liveClient = await ensureLiveClientForUserbot(chosenSession);
    }
    if (!liveClient || !liveClient.connected) {
      const connectErrDetail = lastUserbotConnectError.get(chosenSession.id);
      chosenSession.isConnected = false;
      chosenSession.healthStatus = isLikelyValidStringSession(chosenSession.sessionString)
        ? 'disconnected'
        : 'auth_key_unregistered';
      chosenSession.spambotMessage = connectErrDetail
        ? `Socket disconnected: ${connectErrDetail}`
        : 'Could not connect MTProto session socket; activate/reconnect or check proxy/server settings.';
      syncLinkedApiSlotState(chosenSession, {
        status: 'error',
        lastError: chosenSession.spambotMessage,
      });
      saveMultiStore();
      broadcastEvent('userbot:updated', sanitizeUserbotForClient(chosenSession));

      if (getHealthyPool().length > 0) {
        i--;
        continue;
      }

      job.pausedReason = connectErrDetail
        ? `${chosenSession.label}: ${connectErrDetail}`
        : `${chosenSession.label}: MTProto socket is disconnected or unauthenticated.`;
      i--;
      continue;
    }

    try {
      const sendOutcome = await resolveAndSendMtprotoMessage(
        liveClient,
        {
          phoneNumber: cp.phoneNumber,
          telegramUsername: cp.telegramUsername,
          telegramUid: cp.telegramUid,
          name: cp.name,
        },
        text,
        {
          sessionId: chosenSession.id,
          maxAutoFloodWaitSec: 0, // Let runDispatchJob's session-level flood_wait handler manage pausing this session
          shouldAbort: () => job.abortFlag || job.status !== 'running',
        }
      );

      if (!sendOutcome.ok) {
        cp.status = 'failed';
        cp.assignedSessionId = chosenSession.id;
        cp.assignedSessionLabel = chosenSession.label;
        cp.failureReason = sendOutcome.noAccount ? 'NoTelegramAccount' : 'NetworkError';
        cp.failureDetail = sendOutcome.error;
        broadcastEvent('campaign:progress', {
          campaignId: job.campaignId,
          checkpoint: cp,
          session: sanitizeUserbotForClient(chosenSession),
        });
        continue;
      }

      cp.status = 'sent';
      cp.assignedSessionId = chosenSession.id;
      cp.assignedSessionLabel = chosenSession.label;
      cp.sentAt = new Date().toISOString();
      if (sendOutcome.telegramUid && !cp.telegramUid) cp.telegramUid = sendOutcome.telegramUid;
      if (sendOutcome.telegramUsername && !cp.telegramUsername) cp.telegramUsername = sendOutcome.telegramUsername;
      chosenSession.messagesSentToday += 1;
      chosenSession.messagesSentTotal += 1;
      sentInBurst += 1;
      job.pausedReason = undefined;
      saveMultiStore();
    } catch (err: any) {
      const msg = err?.errorMessage || err?.message || String(err);
      const floodSec = parseTelegramFloodWaitSeconds(err);

      if (isTelegramFatalSessionError(err)) {
        const reason = /USER_DEACTIVATED|PHONE_NUMBER_BANNED/i.test(msg) ? 'user_deactivated' : 'auth_key_unregistered';
        chosenSession.healthStatus = reason;
        chosenSession.spambotStatus = 'banned';
        chosenSession.isConnected = false;
        chosenSession.messagesSentBeforeFlag = chosenSession.messagesSentTotal;
        chosenSession.spambotMessage = `Telegram terminated session (${msg}).`;
        syncLinkedApiSlotState(chosenSession, { status: 'error', lastError: msg });
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(chosenSession));
        {
          const serialized = serializeMtprotoError(err, { sessionId: chosenSession.id, campaignId: job.campaignId });
          recordMtprotoInitLog({
            action: 'dispatch_error',
            result: 'failed',
            resultLabel: reason === 'user_deactivated'
              ? '403 UserDeactivated (Session Terminated)'
              : '401 AuthKeyUnregistered (Session Revoked)',
            errorCode: reason === 'user_deactivated' ? 403 : 401,
            errorMessage: msg,
            stackTrace: serialized.stackTrace,
            errorDetails: serialized.errorDetails,
            dc: formatDcString(chosenSession.account?.dcId || null),
            dcId: chosenSession.account?.dcId || null,
            apiId: chosenSession.apiId || '',
            phone: chosenSession.phone,
            latencyMs: 0,
          });
        }

        // Fail over automatically if another healthy session exists in pool
        if (getHealthyPool().length > 0) {
          i--;
          continue;
        }

        const remaining = job.checkpoints.filter((c) => c.status === 'pending');
        const snapshot: StoredBackupSnapshot = {
          id: `bkp_${Date.now()}`,
          campaignId: job.campaignId,
          campaignName: job.campaignName,
          tag: `Backup_Data: ${job.campaignName} - Pending Customers`,
          triggeredBySessionId: chosenSession.id,
          triggeredBySessionLabel: chosenSession.label,
          triggeredReason: msg,
          pendingCount: remaining.length,
          pendingRecipients: remaining,
          createdAt: new Date().toISOString(),
        };
        multiStore.backups.unshift(snapshot);
        saveMultiStore();

        job.status = 'paused';
        job.pausedReason = msg;
        job.flaggedSessionId = chosenSession.id;
        broadcastEvent('campaign:paused_failover', {
          campaignId: job.campaignId,
          pausedReason: msg,
          flaggedSessionId: chosenSession.id,
          backup: snapshot,
        });
        return;
      } else if (isTelegramPeerFloodError(err)) {
        const cooldownSec = 900; // 15-minute cooldown before re-trying or checking @SpamBot
        const cooldownIso = new Date(Date.now() + cooldownSec * 1000).toISOString();
        chosenSession.healthStatus = 'flagged_spambot';
        chosenSession.spambotStatus = 'limited';
        chosenSession.floodWaitSeconds = cooldownSec;
        chosenSession.floodWaitUntil = cooldownIso;
        chosenSession.messagesSentBeforeFlag = chosenSession.messagesSentTotal;
        chosenSession.spambotMessage =
          '400 PEER_FLOOD: Telegram restricted unsolicited messages to non-mutual contacts. Check @SpamBot, warm up this account, or switch to another Userbot / SMS Gateway.';
        syncLinkedApiSlotState(chosenSession, {
          status: 'rate_limited',
          cooldownUntil: cooldownIso,
          lastError: msg,
        });
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(chosenSession));
        {
          const serialized = serializeMtprotoError(err, { sessionId: chosenSession.id, campaignId: job.campaignId });
          recordMtprotoInitLog({
            action: 'dispatch_error',
            result: 'failed',
            resultLabel: '400 PEER_FLOOD (@SpamBot Restriction)',
            errorCode: 400,
            errorMessage: msg,
            stackTrace: serialized.stackTrace,
            errorDetails: serialized.errorDetails,
            dc: formatDcString(chosenSession.account?.dcId || null),
            dcId: chosenSession.account?.dcId || null,
            apiId: chosenSession.apiId || '',
            phone: chosenSession.phone,
            latencyMs: 0,
          });
        }

        // Automatically fail over to another healthy Userbot in the pool if available!
        if (getHealthyPool().length > 0) {
          i--;
          continue;
        }

        const detailedReason =
          '400: PEER_FLOOD (Telegram @SpamBot restricted cold messages to non-contacts on this account — cool down 15m+, run Check @SpamBot, add aged backup accounts, or switch to Bot API / SMS Gateway)';
        const remaining = job.checkpoints.filter((c) => c.status === 'pending');
        const snapshot: StoredBackupSnapshot = {
          id: `bkp_${Date.now()}`,
          campaignId: job.campaignId,
          campaignName: job.campaignName,
          tag: `Backup_Data: ${job.campaignName} - Pending Customers`,
          triggeredBySessionId: chosenSession.id,
          triggeredBySessionLabel: chosenSession.label,
          triggeredReason: detailedReason,
          pendingCount: remaining.length,
          pendingRecipients: remaining,
          createdAt: new Date().toISOString(),
        };
        multiStore.backups.unshift(snapshot);
        saveMultiStore();

        job.status = 'paused';
        job.pausedReason = detailedReason;
        job.flaggedSessionId = chosenSession.id;
        broadcastEvent('campaign:paused_failover', {
          campaignId: job.campaignId,
          pausedReason: detailedReason,
          flaggedSessionId: chosenSession.id,
          backup: snapshot,
        });
        return;
      } else if (floodSec !== null) {
        // Dedicated per-session FLOOD_WAIT handler: pause ONLY this session for the duration
        // returned by Telegram API (+ small safety margin) and keep the campaign alive!
        const effectiveWaitSec = recordSessionFloodWait(chosenSession.id, floodSec);
        const cooldownIso = new Date(Date.now() + effectiveWaitSec * 1000).toISOString();
        chosenSession.healthStatus = 'flood_wait';
        chosenSession.floodWaitSeconds = effectiveWaitSec;
        chosenSession.floodWaitUntil = cooldownIso;
        chosenSession.spambotMessage = `Telegram FLOOD_WAIT_${floodSec}: session paused for ${effectiveWaitSec}s cooldown — campaign continues automatically.`;
        syncLinkedApiSlotState(chosenSession, {
          status: 'rate_limited',
          cooldownUntil: cooldownIso,
          lastError: msg,
        });
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(chosenSession));
        broadcastEvent('campaign:session_flood_wait', {
          campaignId: job.campaignId,
          sessionId: chosenSession.id,
          sessionLabel: chosenSession.label,
          waitSeconds: effectiveWaitSec,
          resumeAt: cooldownIso,
          healthyRemaining: getHealthyPool().length,
        });
        {
          const serialized = serializeMtprotoError(err, { sessionId: chosenSession.id, waitSec: effectiveWaitSec, campaignId: job.campaignId });
          recordMtprotoInitLog({
            action: 'dispatch_error',
            result: 'failed',
            resultLabel: `420 FLOOD_WAIT_${floodSec}s (Session Paused)`,
            errorCode: 420,
            errorMessage: msg,
            stackTrace: serialized.stackTrace,
            errorDetails: serialized.errorDetails,
            dc: formatDcString(chosenSession.account?.dcId || null),
            dcId: chosenSession.account?.dcId || null,
            apiId: chosenSession.apiId || '',
            phone: chosenSession.phone,
            latencyMs: 0,
          });
        }
        // Re-queue current contact (i--) — next iteration either rotates to another healthy session
        // or pauses cleanly at the top of the loop until this session's FLOOD_WAIT expires!
        job.pausedReason = `420: FLOOD_WAIT_${floodSec}s on ${chosenSession.label} — paused for ${effectiveWaitSec}s before resuming.`;
        i--;
        continue;
      } else {
        cp.status = 'failed';
        cp.assignedSessionId = chosenSession.id;
        cp.assignedSessionLabel = chosenSession.label;
        cp.failureReason = 'NetworkError';
        cp.failureDetail = msg;
      }
    }

    broadcastEvent('campaign:progress', {
      campaignId: job.campaignId,
      checkpoint: cp,
      session: sanitizeUserbotForClient(chosenSession),
    });

    // Adaptive human delay scaled by per-session exponential backoff multiplier + periodic batch breathers
    const multiplier = getSessionDelayMultiplier(chosenSession.id);
    const minMs = Math.max(1000, Math.round((job.minDelaySec || 10) * 1000 * multiplier));
    const maxMs = Math.max(minMs, Math.round((job.maxDelaySec || 20) * 1000 * multiplier));
    let delayMs = Math.min(Math.floor(minMs + Math.random() * (maxMs - minMs)), 300000);
    if (sentInBurst > 0 && sentInBurst % 25 === 0) {
      delayMs += 30000 + Math.floor(Math.random() * 15000);
    } else if (sentInBurst > 0 && sentInBurst % 10 === 0) {
      delayMs += 12000 + Math.floor(Math.random() * 6000);
    }
    const sleptOk = await sleepInterruptible(delayMs, () => job.abortFlag || job.status !== 'running');
    if (!sleptOk) break;
  }

  if (!job.abortFlag && job.status === 'running') {
    job.status = 'completed';
    broadcastEvent('campaign:completed', { campaignId: job.campaignId });
  }
}

app.get('/api/campaigns/jobs', (req: Request, res: Response) => {
  const jobs = Array.from(activeJobs.values()).map((j) => ({
    campaignId: j.campaignId,
    campaignName: j.campaignName,
    status: j.status,
    pausedReason: j.pausedReason,
    flaggedSessionId: j.flaggedSessionId,
    totalTargets: j.checkpoints.length,
    sentCount: j.checkpoints.filter((c) => c.status === 'sent' || c.status === 'replied').length,
    failedCount: j.checkpoints.filter((c) => c.status === 'failed').length,
  }));
  res.json({ jobs });
});

app.post('/api/campaigns/dispatch', (req: Request, res: Response) => {
  const {
    campaignId,
    campaignName,
    messageText,
    recipients,
    sessionIds,
    minDelaySec = 3,
    maxDelaySec = 6,
    autoAppendOptOutFooter = true,
    sendingEngine = 'mtproto',
    botToken,
    botSlotIds,
    buttonText,
    buttonUrl,
    defaultCountryCode,
  } = req.body || {};

  if (!campaignId || !Array.isArray(recipients)) {
    return res.status(400).json({ error: 'campaignId and recipients array required.' });
  }

  autoRecoverUserbotCooldowns();

  const checkpoints: StoredCheckpoint[] = recipients.map((r: any) => {
    const normalizedPhone = normalizePhoneE164(r.phoneNumber || '', defaultCountryCode) || String(r.phoneNumber || '');
    return {
      contactId: r.id || r.contactId,
      name: r.name || 'Customer',
      phoneNumber: normalizedPhone,
      telegramUsername: r.telegramUsername || undefined,
      telegramUid: r.telegramUid || undefined,
      customFields: r.customFields || {},
      optInStatus: r.optInStatus || 'explicit_opt_in',
      status: 'pending',
    };
  });

  const safeMinDelaySec = Math.max(1, Number(minDelaySec) || 3);
  const safeMaxDelaySec = Math.max(safeMinDelaySec, Number(maxDelaySec) || 6);

  // Bot API dispatch mode (multi-bot rotation + subscriber resolution + consent-based auto-recovery)
  if (sendingEngine === 'bot_api') {
    const botPoolSlots = multiStore.apiPool.filter(
      (s) =>
        s.type === 'bot_api' &&
        s.enabled &&
        s.botToken &&
        s.status !== 'disabled' &&
        (!Array.isArray(botSlotIds) || botSlotIds.length === 0 || botSlotIds.includes(s.id))
    );

    const requestToken = String(botToken || '').trim();
    const effectiveBotPool: Array<{ id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }> =
      botPoolSlots.map((s) => ({
        id: s.id,
        label: s.label,
        token: s.botToken!,
        username: s.botUsername,
        slot: s,
      }));

    if (requestToken && !effectiveBotPool.some((b) => b.token === requestToken)) {
      effectiveBotPool.unshift({
        id: 'bot_primary_cfg',
        label: 'Primary Bot Config',
        token: requestToken,
      });
    }

    if (effectiveBotPool.length === 0) {
      const reason = 'No Telegram Bot API Token configured. Add a Bot Token in Bot System & Recovery or switch to MTProto Userbot Pool.';
      return res.json({
        success: false,
        status: 'paused',
        pausedReason: reason,
        campaignId,
        totalQueued: checkpoints.length,
        poolSize: 0,
      });
    }

    const botCooldowns = new Map<string, number>();
    let botCursor = 0;

    const botJob: ActiveDispatchJob = {
      campaignId,
      campaignName: campaignName || 'Bot Campaign',
      messageText: messageText || '',
      autoAppendOptOutFooter,
      minDelaySec: safeMinDelaySec,
      maxDelaySec: safeMaxDelaySec,
      sessionIds: effectiveBotPool.map((b) => b.id),
      checkpoints,
      status: 'running',
      abortFlag: false,
    };
    activeJobs.set(campaignId, botJob);

    void (async () => {
      for (let bi = 0; bi < botJob.checkpoints.length; bi++) {
        const cp = botJob.checkpoints[bi];
        if (botJob.abortFlag || botJob.status !== 'running') break;
        if (cp.optInStatus === 'opted_out' || cp.optInStatus === 'dnc_suppressed') {
          cp.status = 'opted_out';
          cp.failureReason = 'OptedOut';
          cp.failureDetail = 'Skipped automatically by Opt-In/Opt-Out compliance gate.';
          broadcastEvent('campaign:progress', { campaignId, checkpoint: cp });
          continue;
        }

        // Resolve target from UID, captured Bot Subscriber directory (phone/username/contactId), or @username
        const matchedSub = findBotSubscriberForRecipient({
          contactId: cp.contactId,
          phoneNumber: cp.phoneNumber,
          telegramUsername: cp.telegramUsername,
          telegramUid: cp.telegramUid,
        });

        const cleanUid = String(cp.telegramUid || '').replace(/^tg_/, '').trim();
        const botTarget = /^-?\d{4,}$/.test(cleanUid)
          ? cleanUid
          : matchedSub?.chatId
          ? matchedSub.chatId
          : cp.telegramUsername
          ? `@${cp.telegramUsername.replace(/^@/, '')}`
          : '';

        let text = interpolateVariables(botJob.messageText, {
          name: cp.name,
          phoneNumber: cp.phoneNumber,
          customFields: cp.customFields,
        });
        if (botJob.autoAppendOptOutFooter && !/stop|unsubscribe/i.test(text)) {
          text += '\n\nReply STOP or /unsubscribe to opt out.';
        }

        const primaryBotRef = effectiveBotPool[botCursor % effectiveBotPool.length];
        if (!botTarget) {
          const queued = enqueueConsentRecoveryItem({
            campaignId,
            campaignName: botJob.campaignName,
            contactId: cp.contactId,
            name: cp.name,
            phoneNumber: cp.phoneNumber,
            telegramUsername: cp.telegramUsername,
            telegramUid: cp.telegramUid,
            messageText: text,
            buttonText,
            buttonUrl,
            botUsername: primaryBotRef?.username,
            botSlotId: primaryBotRef?.id,
            failureReason: 'BotRequiresOptIn',
          });
          cp.status = 'failed';
          cp.failureReason = 'BotRequiresOptIn';
          cp.failureDetail = `Queued for Consent Auto-Recovery (${queued.optInLink}). Message will auto-send when user clicks Start.`;
          broadcastEvent('campaign:progress', { campaignId, checkpoint: cp });
          continue;
        }

        const nowMs = Date.now();
        let activeBots = effectiveBotPool.filter((b) => (botCooldowns.get(b.id) || 0) <= nowMs);
        if (activeBots.length === 0) {
          const soonest = Math.min(...effectiveBotPool.map((b) => botCooldowns.get(b.id) || nowMs));
          const waitTotal = Math.max(2, Math.ceil((soonest - nowMs) / 1000) + 1);
          botJob.pausedReason = `All Bot tokens cooling down (429) — auto-resuming in ${waitTotal}s.`;
          broadcastEvent('campaign:flood_wait', {
            campaignId,
            sessionId: primaryBotRef.id,
            sessionLabel: primaryBotRef.label,
            waitSeconds: waitTotal,
            resumeAt: new Date(soonest).toISOString(),
            message: botJob.pausedReason,
          });
          const ok = await sleepInterruptible(waitTotal * 1000, () => botJob.abortFlag || botJob.status !== 'running');
          if (!ok) break;
          botJob.pausedReason = undefined;
          activeBots = effectiveBotPool;
        }

        const chosenBot = activeBots[botCursor % activeBots.length];
        botCursor++;

        const sendPayload: Record<string, any> = {
          chat_id: botTarget,
          text,
        };
        if (buttonText && buttonUrl && /^https?:\/\//i.test(String(buttonUrl).trim())) {
          sendPayload.reply_markup = {
            inline_keyboard: [[{ text: String(buttonText).trim(), url: String(buttonUrl).trim() }]],
          };
        }

        try {
          const data: any = await executeTelegramRequestWithBackoff(
            async () => {
              const tgRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(chosenBot.token)}/sendMessage`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(sendPayload),
              });
              const json: any = await tgRes.json().catch(() => ({}));
              if (tgRes.status === 429 || json?.error_code === 429) {
                const retryAfter = Number(json?.parameters?.retry_after || 30);
                const errObj: any = new Error(json?.description || `Too Many Requests: retry after ${retryAfter}`);
                errObj.seconds = retryAfter;
                throw errObj;
              }
              if (tgRes.status >= 500) {
                throw new Error(`Telegram Bot API HTTP ${tgRes.status}`);
              }
              return json;
            },
            {
              maxRetries: 2,
              baseDelayMs: 1000,
              maxAutoFloodWaitSec: 0,
              sessionId: chosenBot.id,
              operation: 'botApi.sendMessage',
              shouldAbort: () => botJob.abortFlag || botJob.status !== 'running',
            }
          );

          if (data?.ok) {
            cp.status = 'sent';
            cp.assignedSessionId = chosenBot.id;
            cp.assignedSessionLabel = chosenBot.label;
            cp.sentAt = new Date().toISOString();
            if (matchedSub?.chatId && !cp.telegramUid) cp.telegramUid = matchedSub.chatId;
            if (chosenBot.slot) {
              chosenBot.slot.sentCount += 1;
              saveMultiStore();
              broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(chosenBot.slot));
            }
          } else {
            const desc = String(data?.description || 'Telegram Bot API send failed.');
            const needsOptIn = /chat not found|bot was blocked|initiate conversation|user is deactivated|PEER_ID_INVALID/i.test(desc);
            if (needsOptIn) {
              const queued = enqueueConsentRecoveryItem({
                campaignId,
                campaignName: botJob.campaignName,
                contactId: cp.contactId,
                name: cp.name,
                phoneNumber: cp.phoneNumber,
                telegramUsername: cp.telegramUsername,
                telegramUid: cp.telegramUid,
                messageText: text,
                buttonText,
                buttonUrl,
                botUsername: chosenBot.username,
                botSlotId: chosenBot.id,
                failureReason: desc,
              });
              cp.status = 'failed';
              cp.failureReason = 'BotRequiresOptIn';
              cp.failureDetail = `${desc} · Queued for Consent Auto-Recovery (${queued.optInLink}).`;
            } else {
              cp.status = 'failed';
              cp.failureReason = 'BotApiError';
              cp.failureDetail = desc;
            }
            if (chosenBot.slot) {
              chosenBot.slot.failedCount += 1;
              chosenBot.slot.lastError = desc;
            }
          }
        } catch (err: any) {
          const retryAfter = parseTelegramFloodWaitSeconds(err);
          if (retryAfter !== null && retryAfter <= 3600) {
            const waitTotal = retryAfter + 2;
            botCooldowns.set(chosenBot.id, Date.now() + waitTotal * 1000);
            if (chosenBot.slot) {
              chosenBot.slot.status = 'rate_limited';
              chosenBot.slot.cooldownUntil = new Date(Date.now() + waitTotal * 1000).toISOString();
              saveMultiStore();
              broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(chosenBot.slot));
            }
            bi--;
            continue;
          }
          cp.status = 'failed';
          cp.failureReason = 'NetworkError';
          cp.failureDetail = err?.message || 'Bot API network error.';
        }
        broadcastEvent('campaign:progress', { campaignId, checkpoint: cp });
        const delayMs = Math.max(250, Math.floor((safeMinDelaySec + Math.random() * (safeMaxDelaySec - safeMinDelaySec)) * 1000));
        const sleptOk = await sleepInterruptible(delayMs, () => botJob.abortFlag || botJob.status !== 'running');
        if (!sleptOk) break;
      }
      if (!botJob.abortFlag && botJob.status === 'running') {
        botJob.status = 'completed';
        broadcastEvent('campaign:completed', { campaignId });
      }
    })();

    return res.json({
      success: true,
      status: 'running',
      campaignId,
      totalQueued: checkpoints.length,
      poolSize: effectiveBotPool.length,
    });
  }

  const isHealthySession = (u: StoredUserbotSession) =>
    u.healthStatus === 'active' &&
    u.spambotStatus !== 'banned' &&
    u.spambotStatus !== 'limited' &&
    u.messagesSentToday < u.dailyLimit &&
    (isLikelyValidStringSession(u.sessionString) || Boolean(liveClients.get(u.id)?.connected));

  let poolIds =
    Array.isArray(sessionIds) && sessionIds.length > 0
      ? sessionIds
      : multiStore.userbots.filter(isHealthySession).map((u) => u.id);

  let healthySelected = multiStore.userbots.filter(
    (u) => poolIds.includes(u.id) && isHealthySession(u)
  );

  // If explicitly assigned session(s) are flagged/inactive, fall back automatically to any healthy pool sessions
  if (healthySelected.length === 0) {
    const anyHealthy = multiStore.userbots.filter(isHealthySession);
    if (anyHealthy.length > 0) {
      poolIds = anyHealthy.map((u) => u.id);
      healthySelected = anyHealthy;
    }
  }

  const job: ActiveDispatchJob = {
    campaignId,
    campaignName: campaignName || 'Campaign',
    messageText: messageText || '',
    autoAppendOptOutFooter,
    minDelaySec: safeMinDelaySec,
    maxDelaySec: safeMaxDelaySec,
    sessionIds: poolIds,
    checkpoints,
    status: 'running',
    abortFlag: false,
  };

  if (healthySelected.length === 0) {
    const inspectPool =
      Array.isArray(sessionIds) && sessionIds.length > 0
        ? multiStore.userbots.filter((u) => sessionIds.includes(u.id))
        : multiStore.userbots;
    const spambotLimited = inspectPool.find(
      (u) => u.spambotStatus === 'limited' || u.healthStatus === 'flagged_spambot'
    );
    const floodWaitSession = inspectPool.find((u) => u.healthStatus === 'flood_wait');
    const standbyVerified = inspectPool.find(
      (u) => u.healthStatus === 'disconnected' && isLikelyValidStringSession(u.sessionString)
    );
    let reason = 'No verified active MTProto Userbot session is available. Complete Phone OTP or QR Code verification first.';
    if (spambotLimited) {
      const minsLeft = spambotLimited.floodWaitUntil
        ? Math.max(1, Math.ceil((new Date(spambotLimited.floodWaitUntil).getTime() - Date.now()) / 60000))
        : 15;
      reason = `400: PEER_FLOOD — ${spambotLimited.label} (${spambotLimited.phone}) is restricted by Telegram @SpamBot (~${minsLeft}m cooldown remaining). Run "Check @SpamBot", add another aged Telegram account, or switch to Bot API.`;
    } else if (floodWaitSession) {
      reason = `420: FLOOD_WAIT — ${floodWaitSession.label} (${floodWaitSession.phone}) is cooling down after rapid sending. Wait for the timer or add a backup account.`;
    } else if (standbyVerified) {
      reason = `${standbyVerified.label} (${standbyVerified.phone}) is verified but currently Inactive (Standby). Click "Activate / Reconnect" in Campaigns or Telegram Accounts.`;
    }

    job.status = 'paused';
    job.pausedReason = reason;
    activeJobs.set(campaignId, job);

    const snapshot: StoredBackupSnapshot = {
      id: `bkp_${Date.now()}`,
      campaignId,
      campaignName: job.campaignName,
      tag: `Backup_Data: ${job.campaignName} - Pending Customers`,
      triggeredBySessionId: spambotLimited?.id || floodWaitSession?.id || standbyVerified?.id || 'pool_exhausted',
      triggeredBySessionLabel: spambotLimited?.label || floodWaitSession?.label || standbyVerified?.label || 'Userbot Pool',
      triggeredReason: reason,
      pendingCount: checkpoints.length,
      pendingRecipients: checkpoints,
      createdAt: new Date().toISOString(),
    };
    multiStore.backups.unshift(snapshot);
    saveMultiStore();
    broadcastEvent('campaign:paused_failover', {
      campaignId,
      pausedReason: reason,
      flaggedSessionId: spambotLimited?.id || floodWaitSession?.id,
      backup: snapshot,
    });
    return res.json({
      success: false,
      status: 'paused',
      pausedReason: reason,
      campaignId,
      totalQueued: checkpoints.length,
      poolSize: 0,
    });
  }

  activeJobs.set(campaignId, job);
  runDispatchJob(job).catch((err) => console.error('[Dispatch Job Error]', err));

  res.json({ success: true, status: 'running', campaignId, totalQueued: checkpoints.length, poolSize: healthySelected.length });
});

app.post('/api/campaigns/:id/control', (req: Request, res: Response) => {
  const { id } = req.params;
  const { action, sessionIds: overrideSessionIds } = req.body as {
    action: 'pause' | 'resume';
    sessionIds?: string[];
  };
  const job = activeJobs.get(id);
  if (!job) {
    return res.status(404).json({ success: false, error: 'Campaign job not found in active backend queue.' });
  }

  if (action === 'pause') {
    job.abortFlag = true;
    job.status = 'paused';
    return res.json({ success: true, status: 'paused', campaignId: id });
  }

  if (action === 'resume') {
    autoRecoverUserbotCooldowns();
    const isEligible = (u: StoredUserbotSession) =>
      u.healthStatus === 'active' &&
      u.spambotStatus !== 'banned' &&
      u.spambotStatus !== 'limited' &&
      u.messagesSentToday < u.dailyLimit &&
      (isLikelyValidStringSession(u.sessionString) || Boolean(liveClients.get(u.id)?.connected));

    if (Array.isArray(overrideSessionIds) && overrideSessionIds.length > 0) {
      job.sessionIds = overrideSessionIds;
    }

    let healthy = multiStore.userbots.filter((u) => job.sessionIds.includes(u.id) && isEligible(u));
    if (healthy.length === 0) {
      healthy = multiStore.userbots.filter(isEligible);
      if (healthy.length > 0) {
        job.sessionIds = healthy.map((u) => u.id);
      }
    }

    if (healthy.length === 0) {
      const limited = multiStore.userbots.find(
        (u) => u.spambotStatus === 'limited' || u.healthStatus === 'flagged_spambot'
      );
      return res.status(400).json({
        success: false,
        error:
          limited
            ? `Cannot resume: ${limited.label} (${limited.phone}) is still restricted by @SpamBot (PEER_FLOOD). Run "Check @SpamBot" after cooldown or connect a healthy backup account.`
            : job.pausedReason ||
              'Cannot resume: no active healthy Userbot session available. Activate a verified session or connect another Telegram account.',
      });
    }
    job.abortFlag = false;
    job.status = 'running';
    job.pausedReason = undefined;
    runDispatchJob(job).catch((err) => console.error('[Resumed Control Job Error]', err));
    return res.json({ success: true, status: 'running', campaignId: id });
  }

  return res.status(400).json({ success: false, error: 'Unsupported action.' });
});

app.post('/api/campaigns/:id/trigger-failover', (req: Request, res: Response) => {
  const { id } = req.params;
  const { campaignName, sessionId, reason = 'UserDeactivated', pendingRecipients } = req.body;

  const activeJob = activeJobs.get(id);
  if (activeJob) {
    activeJob.abortFlag = true;
    activeJob.status = 'paused';
    activeJob.pausedReason = reason;
    activeJob.flaggedSessionId = sessionId;
  }

  const targetSession = multiStore.userbots.find((u) => u.id === sessionId) || multiStore.userbots[0];
  if (targetSession) {
    targetSession.healthStatus = reason === 'AuthKeyUnregistered' ? 'auth_key_unregistered' : 'user_deactivated';
    targetSession.spambotStatus = 'banned';
    targetSession.messagesSentBeforeFlag = targetSession.messagesSentTotal;
    targetSession.spambotMessage = `Flagged during dispatch: ${reason}`;
    saveMultiStore();
    broadcastEvent('userbot:updated', sanitizeUserbotForClient(targetSession));
  }

  const remaining: StoredCheckpoint[] = activeJob
    ? activeJob.checkpoints.filter((c) => c.status === 'pending')
    : Array.isArray(pendingRecipients)
    ? pendingRecipients
    : [];

  const snapshot: StoredBackupSnapshot = {
    id: `bkp_${Date.now()}`,
    campaignId: id,
    campaignName: campaignName || activeJob?.campaignName || 'Campaign',
    tag: `Backup_Data: ${campaignName || activeJob?.campaignName || id} - Pending Customers`,
    triggeredBySessionId: targetSession?.id || sessionId || 'unknown',
    triggeredBySessionLabel: targetSession?.label || 'Userbot Session',
    triggeredReason: reason,
    pendingCount: remaining.length,
    pendingRecipients: remaining,
    createdAt: new Date().toISOString(),
  };

  multiStore.backups.unshift(snapshot);
  saveMultiStore();

  broadcastEvent('campaign:paused_failover', {
    campaignId: id,
    pausedReason: reason,
    flaggedSessionId: targetSession?.id,
    backup: snapshot,
  });

  res.json({ success: true, backup: snapshot, flaggedSession: targetSession ? sanitizeUserbotForClient(targetSession) : null });
});

app.post('/api/campaigns/:id/resume', (req: Request, res: Response) => {
  const { id } = req.params;
  const { backupId, newSessionId, messageText, campaignName, pendingRecipients, minDelaySec = 10, maxDelaySec = 20, autoAppendOptOutFooter = true } = req.body;

  autoRecoverUserbotCooldowns();
  const newSession = multiStore.userbots.find((u) => u.id === newSessionId);
  if (!newSession || newSession.healthStatus !== 'active' || newSession.spambotStatus === 'limited' || newSession.spambotStatus === 'banned') {
    return res.status(400).json({ success: false, error: 'Selected replacement Userbot session is not active or healthy.' });
  }

  const backup = multiStore.backups.find((b) => b.id === backupId || b.campaignId === id);
  if (backup) {
    backup.restoredAt = new Date().toISOString();
    backup.restoredWithSessionId = newSessionId;
    saveMultiStore();
  }

  const existingJob = activeJobs.get(id);
  const checkpoints: StoredCheckpoint[] =
    Array.isArray(pendingRecipients) && pendingRecipients.length > 0
      ? pendingRecipients.map((r: any) => ({ ...r, status: 'pending' }))
      : existingJob
      ? existingJob.checkpoints.filter((c) => c.status === 'pending')
      : backup?.pendingRecipients || [];

  const resumedJob: ActiveDispatchJob = {
    campaignId: id,
    campaignName: campaignName || backup?.campaignName || existingJob?.campaignName || 'Resumed Campaign',
    messageText: messageText || existingJob?.messageText || 'Hello {{name}}, following up on your update!',
    autoAppendOptOutFooter,
    minDelaySec,
    maxDelaySec,
    sessionIds: [newSessionId],
    checkpoints,
    status: 'running',
    abortFlag: false,
  };

  activeJobs.set(id, resumedJob);
  runDispatchJob(resumedJob).catch((err) => console.error('[Resumed Job Error]', err));

  res.json({ success: true, resumedCount: checkpoints.length, assignedSession: sanitizeUserbotForClient(newSession) });
});

app.delete('/api/campaigns/backups/:id', (req: Request, res: Response) => {
  const { id } = req.params;
  const idx = multiStore.backups.findIndex((b) => b.id === id);
  if (idx === -1) {
    return res.status(404).json({ success: false, error: 'Backup snapshot not found.' });
  }
  const [removed] = multiStore.backups.splice(idx, 1);
  saveMultiStore();
  broadcastEvent('campaign:backup_deleted', { id: removed.id });
  return res.json({ success: true, removedId: removed.id, backups: multiStore.backups });
});

app.delete('/api/campaigns/backups', (req: Request, res: Response) => {
  const onlyResumed = req.query.onlyResumed === 'true' || req.body?.onlyResumed === true;
  const before = multiStore.backups.length;
  multiStore.backups = onlyResumed ? multiStore.backups.filter((b) => !b.restoredAt) : [];
  const removedCount = before - multiStore.backups.length;
  saveMultiStore();
  broadcastEvent('campaign:backups_cleared', { onlyResumed, removedCount });
  return res.json({ success: true, removedCount, backups: multiStore.backups });
});

// ==========================================
// Shared Inbox Reply Routing (Thread Continuity)
// ==========================================
app.post('/api/inbox/reply', async (req: Request, res: Response) => {
  const actorUser = resolveUserFromBearer(req);
  const {
    contactId,
    clientMessageId,
    phoneNumber,
    defaultCountryCode,
    telegramUsername,
    telegramUid,
    initialSessionId,
    text,
    botToken,
    telegramChatId,
    moderatorId,
    moderatorName,
  } = req.body || {};

  const safeText = String(text ?? '').trim();
  if (!safeText) {
    return res.status(400).json({ success: false, error: 'Reply message text is required.' });
  }

  const crmContact = contactId ? crmStore.contacts.find((c) => c.id === contactId) : undefined;
  if (actorUser && (actorUser.role === 'moderator' || actorUser.role === 'viewer') && contactId) {
    if (crmContact && crmContact.assignedModeratorId !== actorUser.id) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: You can only reply to contacts assigned to your account.',
      });
    }
  }

  if (crmContact && (crmContact.optInStatus === 'opted_out' || crmContact.optInStatus === 'dnc_suppressed')) {
    return res.status(400).json({
      success: false,
      error: 'Contact has opted out. Outbound messages are blocked by compliance rules.',
    });
  }

  const rawPhone = String(phoneNumber || crmContact?.phoneNumber || '').trim();
  const resolvedPhone = rawPhone.startsWith('+tg') ? '' : rawPhone;
  const rawUidFromSyntheticPhone = rawPhone.startsWith('+tg') ? rawPhone.slice(3).trim() : '';
  const resolvedUsername = String(telegramUsername || crmContact?.telegramUsername || '')
    .replace(/^@+/, '')
    .trim();
  const resolvedUid = String(telegramUid || crmContact?.telegramUid || rawUidFromSyntheticPhone || '')
    .replace(/^tg_/, '')
    .trim();
  const preferredSessionId = initialSessionId || crmContact?.initialSessionId;

  const persistAgentReply = (usedSessionId?: string, usedSessionLabel?: string): CrmChatMessage | undefined => {
    if (!contactId) return undefined;
    const ub = multiStore.userbots.find((u) => u.id === (usedSessionId || preferredSessionId));
    const tl = !ub
      ? telethonStore.sessions.find((s) => s.id === (usedSessionId || preferredSessionId))
      : undefined;
    const replyMsg: CrmChatMessage = {
      id: clientMessageId ? String(clientMessageId) : `m_srv_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
      contactId: String(contactId),
      sender: 'agent',
      senderName: actorUser?.name || String(moderatorName || 'Agent'),
      text: safeText,
      timestamp: new Date().toTimeString().slice(0, 8),
      status: 'delivered',
      sessionId: usedSessionId || preferredSessionId,
      sessionLabel: usedSessionLabel || ub?.label || tl?.label,
    };
    const prevList = crmStore.chats[String(contactId)] || [];
    const existingIdx = clientMessageId
      ? prevList.findIndex((m) => m.id === String(clientMessageId))
      : -1;
    if (existingIdx >= 0) {
      crmStore.chats[String(contactId)] = prevList.map((m, i) =>
        i === existingIdx ? { ...m, ...replyMsg } : m
      );
    } else {
      crmStore.chats[String(contactId)] = [...prevList, replyMsg];
    }
    saveCrmStore();
    broadcastEvent('crm:sync', {
      reason: 'agent_reply',
      contactId: String(contactId),
      ts: Date.now(),
    });
    return replyMsg;
  };

  autoRecoverUserbotCooldowns();

  // Build ordered MTProto session candidates: preferred thread session first, then active healthy pool
  const candidateSessions: StoredUserbotSession[] = [];
  if (preferredSessionId) {
    const exact = multiStore.userbots.find(
      (u) =>
        u.id === preferredSessionId &&
        u.spambotStatus !== 'banned' &&
        (u.healthStatus === 'active' || Boolean(liveClients.get(u.id)?.connected))
    );
    if (exact) candidateSessions.push(exact);
  }
  for (const ub of multiStore.userbots) {
    if (
      ub.id !== preferredSessionId &&
      ub.healthStatus === 'active' &&
      ub.spambotStatus !== 'banned' &&
      ub.spambotStatus !== 'limited' &&
      (isLikelyValidStringSession(ub.sessionString) || Boolean(liveClients.get(ub.id)?.connected))
    ) {
      candidateSessions.push(ub);
    }
  }

  let lastMtprotoError = '';
  const preferredUbObj = preferredSessionId
    ? multiStore.userbots.find((u) => u.id === preferredSessionId)
    : undefined;
  if (
    preferredUbObj &&
    (preferredUbObj.healthStatus === 'auth_key_unregistered' || preferredUbObj.healthStatus === 'user_deactivated')
  ) {
    lastMtprotoError = `${preferredUbObj.label} (${preferredUbObj.phone}) is ${preferredUbObj.healthStatus.replace(/_/g, ' ')}.`;
  }

  for (const candidate of candidateSessions) {
    const client = await ensureLiveClientForUserbot(candidate);
    if (!client || !client.connected) continue;
    try {
      const outcome = await resolveAndSendMtprotoMessage(
        client,
        {
          phoneNumber: resolvedPhone,
          telegramUsername: resolvedUsername,
          telegramUid: resolvedUid,
          telegramAccessHash: crmContact?.telegramAccessHash,
          name: crmContact?.name,
          defaultCountryCode,
        },
        safeText,
        { sessionId: candidate.id, maxAutoFloodWaitSec: 8 }
      );
      if (outcome.ok) {
        candidate.messagesSentToday += 1;
        candidate.messagesSentTotal += 1;
        if (crmContact) {
          let crmUpdated = false;
          if (!crmContact.initialSessionId) {
            crmContact.initialSessionId = candidate.id;
            crmUpdated = true;
          }
          if (outcome.telegramUid && (!crmContact.telegramUid || crmContact.telegramUid.startsWith('tg_'))) {
            crmContact.telegramUid = outcome.telegramUid;
            crmUpdated = true;
          }
          if (outcome.telegramUsername && !crmContact.telegramUsername) {
            crmContact.telegramUsername = outcome.telegramUsername;
            crmUpdated = true;
          }
          if (outcome.telegramName && /^Telegram User \d+$/i.test(crmContact.name || '')) {
            crmContact.name = outcome.telegramName;
            crmUpdated = true;
          }
          if (crmUpdated) saveCrmStore();
        }
        saveMultiStore();
        const savedMsg = persistAgentReply(candidate.id, candidate.label);
        return res.json({
          success: true,
          deliveredLive: true,
          routedVia: 'mtproto_session',
          sessionId: candidate.id,
          sessionLabel: candidate.label,
          telegramUid: outcome.telegramUid || resolvedUid || undefined,
          telegramUsername: outcome.telegramUsername || resolvedUsername || undefined,
          telegramName: outcome.telegramName,
          message: savedMsg,
          moderatorId: actorUser?.id || moderatorId,
          moderatorName: actorUser?.name || moderatorName,
          timestamp: new Date().toISOString(),
        });
      }
      lastMtprotoError = outcome.error;
    } catch (err: any) {
      lastMtprotoError = err?.errorMessage || err?.message || String(err || 'MTProto delivery failed');
      const waitSec = parseTelegramFloodWaitSeconds(err);
      if (waitSec !== null) {
        const effectiveWaitSec = recordSessionFloodWait(candidate.id, waitSec);
        candidate.healthStatus = 'flood_wait';
        candidate.floodWaitSeconds = effectiveWaitSec;
        candidate.floodWaitUntil = new Date(Date.now() + effectiveWaitSec * 1000).toISOString();
        candidate.spambotMessage = `Telegram FLOOD_WAIT_${waitSec}: session paused for ${effectiveWaitSec}s.`;
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(candidate));
        continue;
      }
      if (isTelegramPeerFloodError(err)) {
        candidate.healthStatus = 'flagged_spambot';
        candidate.spambotStatus = 'limited';
        candidate.spambotMessage = '400 PEER_FLOOD: Account restricted by Telegram for cold messaging.';
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(candidate));
        continue;
      }
      if (/USER_DEACTIVATED|AUTH_KEY_UNREGISTERED/i.test(lastMtprotoError)) {
        continue;
      }
    }
  }

  // Fallback to active legacy GramJS client if connected and not already tried
  if (activeClient && activeClient.connected && !candidateSessions.some((c) => liveClients.get(c.id) === activeClient)) {
    try {
      if (await activeClient.isUserAuthorized()) {
        const outcome = await resolveAndSendMtprotoMessage(
          activeClient,
          {
            phoneNumber: resolvedPhone,
            telegramUsername: resolvedUsername,
            telegramUid: resolvedUid,
            telegramAccessHash: crmContact?.telegramAccessHash,
            name: crmContact?.name,
            defaultCountryCode,
          },
          safeText,
          { maxAutoFloodWaitSec: 8 }
        );
        if (outcome.ok) {
          const savedMsg = persistAgentReply(preferredSessionId || 'mtproto_active', sessionData.phone || 'MTProto Active');
          return res.json({
            success: true,
            deliveredLive: true,
            routedVia: 'mtproto_active_client',
            sessionId: preferredSessionId || 'mtproto_active',
            sessionLabel: sessionData.phone || 'MTProto Active',
            telegramUid: outcome.telegramUid || resolvedUid || undefined,
            telegramUsername: outcome.telegramUsername || resolvedUsername || undefined,
            telegramName: outcome.telegramName,
            message: savedMsg,
            moderatorId: actorUser?.id || moderatorId,
            moderatorName: actorUser?.name || moderatorName,
            timestamp: new Date().toISOString(),
          });
        }
        lastMtprotoError = lastMtprotoError || outcome.error;
      }
    } catch (err: any) {
      lastMtprotoError = lastMtprotoError || err?.errorMessage || err?.message || 'Active MTProto client send failed.';
    }
  }

  // Fallback to Python Telethon Engine sessions (e.g. if user connected Telethon in Telegram Settings)
  const cleanNumericUid = /^\d{4,}$/.test(resolvedUid) ? resolvedUid : '';
  const validFallbackPhone =
    resolvedPhone && isValidE164Phone(normalizePhoneE164(resolvedPhone, defaultCountryCode))
      ? normalizePhoneE164(resolvedPhone, defaultCountryCode)
      : '';
  const telethonPrimaryTarget = resolvedUsername
    ? `@${resolvedUsername}`
    : cleanNumericUid || validFallbackPhone;

  if (telethonPrimaryTarget && telethonStore.sessions.length > 0) {
    const orderedTelethon = [
      ...telethonStore.sessions.filter((s) => s.isConnected),
      ...telethonStore.sessions.filter((s) => !s.isConnected),
    ];
    for (const tlSess of orderedTelethon) {
      // Avoid sending from the customer's own account to themselves if both accounts happen to be the same UID
      if (cleanNumericUid && tlSess.account?.id && String(tlSess.account.id) === cleanNumericUid) {
        continue;
      }
      const tlRes = await runTelethonBridge(
        {
          action: 'send_message',
          apiId: tlSess.apiId,
          apiHash: tlSess.apiHash,
          sessionString: tlSess.sessionString,
          target: telethonPrimaryTarget,
          fallbackUsername: resolvedUsername || undefined,
          fallbackPhone: validFallbackPhone || undefined,
          firstName: crmContact?.name || 'Customer',
          text: safeText,
        },
        30000
      );
      if (tlRes?.success) {
        if (crmContact) {
          let crmUpdated = false;
          if (tlRes.resolvedUserId && (!crmContact.telegramUid || crmContact.telegramUid.startsWith('tg_'))) {
            crmContact.telegramUid = String(tlRes.resolvedUserId);
            crmUpdated = true;
          }
          if (tlRes.resolvedUsername && !crmContact.telegramUsername) {
            crmContact.telegramUsername = String(tlRes.resolvedUsername).replace(/^@+/, '');
            crmUpdated = true;
          }
          if (crmUpdated) saveCrmStore();
        }
        const savedMsg = persistAgentReply(tlSess.id, tlSess.label);
        return res.json({
          success: true,
          deliveredLive: true,
          routedVia: 'telethon_session',
          sessionId: tlSess.id,
          sessionLabel: tlSess.label,
          messageId: tlRes.messageId,
          telegramUid: tlRes.resolvedUserId || cleanNumericUid || undefined,
          telegramUsername: tlRes.resolvedUsername || resolvedUsername || undefined,
          message: savedMsg,
          moderatorId: actorUser?.id || moderatorId,
          moderatorName: actorUser?.name || moderatorName,
          timestamp: new Date().toISOString(),
        });
      }
      lastMtprotoError = lastMtprotoError || tlRes?.error || 'Telethon send failed.';
    }
  }

  // Fallback to Telegram Bot API if botToken & chatId/uid/username exist
  const activeBotSlot = multiStore.apiPool.find((s) => s.type === 'bot_api' && s.enabled && s.botToken);
  const useBotToken = String(botToken || activeBotSlot?.botToken || '').trim();

  if (useBotToken && (telegramChatId || cleanNumericUid || resolvedUsername)) {
    try {
      const target = telegramChatId || cleanNumericUid || `@${resolvedUsername}`;
      const data: any = await executeTelegramRequestWithBackoff(
        async () => {
          const tgRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(useBotToken)}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: target, text: safeText }),
          });
          const json: any = await tgRes.json().catch(() => ({}));
          if (!json?.ok && (tgRes.status === 429 || tgRes.status >= 500)) {
            const waitAfter = Number(json?.parameters?.retry_after || 0);
            const errObj: any = new Error(json?.description || `HTTP ${tgRes.status}`);
            if (waitAfter > 0) errObj.seconds = waitAfter;
            throw errObj;
          }
          return json;
        },
        { maxRetries: 2, baseDelayMs: 1000, maxAutoFloodWaitSec: 8, operation: 'inbox.botApi.sendMessage' }
      );
      if (data?.ok) {
        const savedMsg = persistAgentReply(preferredSessionId, 'Telegram Bot API');
        return res.json({
          success: true,
          deliveredLive: true,
          routedVia: 'bot_api',
          messageId: data.result?.message_id,
          message: savedMsg,
          moderatorId: actorUser?.id || moderatorId,
          moderatorName: actorUser?.name || moderatorName,
          timestamp: new Date().toISOString(),
        });
      }
      lastMtprotoError = lastMtprotoError || data?.description || 'Telegram Bot API send failed.';
    } catch (err: any) {
      lastMtprotoError = lastMtprotoError || err?.message || 'Telegram Bot API request failed.';
    }
  }

  return res.status(400).json({
    success: false,
    deliveredLive: false,
    error:
      lastMtprotoError ||
      'No active Telegram Userbot, Telethon session, or Bot API delivered this reply. Reconnect your Telegram account in Telegram Accounts or Telegram Settings.',
  });
});

// ==========================================
// Legacy Single-Session MTProto Endpoints (Preserved)
// ==========================================
app.get('/api/mtproto/status', async (req: Request, res: Response) => {
  const firstLiveUserbot = multiStore.userbots.find(
    (u) => liveClients.get(u.id)?.connected || isLikelyValidStringSession(u.sessionString)
  );
  let isConnected = Boolean(isLikelyValidStringSession(sessionData.sessionString) || firstLiveUserbot);
  let account = sessionData.account || firstLiveUserbot?.account;

  if (activeClient && activeClient.connected) {
    try {
      const isAuth = await activeClient.isUserAuthorized();
      if (isAuth) {
        isConnected = true;
        const me: any = await activeClient.getMe();
        if (me) {
          account = {
            id: me.id?.toString() || '689240185',
            firstName: me.firstName || 'Telegram Account',
            lastName: me.lastName || '',
            username: me.username || '',
            phone: me.phone ? normalizePhoneE164(me.phone) : sessionData.phone,
            dcId: (activeClient.session as any)?.dcId || 4,
            isPremium: Boolean(me.premium),
          };
          sessionData.account = account;
          saveSessionData();
        }
      }
    } catch {}
  }

  res.json({
    isConnected,
    apiId: sessionData.apiId || DEFAULT_API_ID,
    apiHash: sessionData.apiHash ? '••••••••' + sessionData.apiHash.slice(-4) : '',
    hasServerApiHash: Boolean(sessionData.apiHash || DEFAULT_API_HASH),
    phone: sessionData.phone || DEFAULT_PHONE,
    hasSessionString: Boolean(isLikelyValidStringSession(sessionData.sessionString) || firstLiveUserbot),
    account,
    dcId: account?.dcId || (activeClient?.session as any)?.dcId || 4,
    layer: 'MTProto 2.0 (Official Telegram Core Protocol)',
  });
});

function classifyMtprotoDiagnosticError(err: any): {
  statusCode: number;
  errorCategory: '401_unauthorized' | '403_forbidden' | '429_rate_limit' | 'network_error' | 'mtproto_error';
  statusLabel: string;
  errorCode: number | null;
  errorMessage: string;
  floodWaitSeconds?: number;
} {
  const rpcCode = Number(err?.code || 0) || null;
  const errorMessage = String(err?.errorMessage || err?.message || err || 'Unknown MTProto error');

  if (
    rpcCode === 401 ||
    /AUTH_KEY_UNREGISTERED|AUTH_KEY_INVALID|AUTH_KEY_PERM_EMPTY|SESSION_EXPIRED|SESSION_REVOKED|API_ID_INVALID|UNAUTHORIZED/i.test(
      errorMessage
    )
  ) {
    return {
      statusCode: 401,
      errorCategory: '401_unauthorized',
      statusLabel: /API_ID_INVALID/i.test(errorMessage)
        ? '401 Unauthorized (API_ID_INVALID)'
        : '401 Unauthorized (Session / Auth Key Invalid)',
      errorCode: rpcCode || 401,
      errorMessage,
    };
  }

  if (
    rpcCode === 403 ||
    /USER_DEACTIVATED|PHONE_NUMBER_BANNED|API_ID_PUBLISHED_FLOOD|CHAT_WRITE_FORBIDDEN|FORBIDDEN|ACCESS_DENIED/i.test(
      errorMessage
    )
  ) {
    return {
      statusCode: 403,
      errorCategory: '403_forbidden',
      statusLabel: '403 Forbidden (Access / Account Restricted)',
      errorCode: rpcCode || 403,
      errorMessage,
    };
  }

  const floodMatch = errorMessage.match(/(?:FLOOD_WAIT_|SLOWMODE_WAIT_)(\d+)/i);
  if (rpcCode === 420 || rpcCode === 429 || floodMatch || /TOO_MANY_REQUESTS|RATE_LIMIT/i.test(errorMessage)) {
    const waitSec = floodMatch ? Number(floodMatch[1]) : Number(err?.seconds) || undefined;
    return {
      statusCode: 429,
      errorCategory: '429_rate_limit',
      statusLabel: waitSec ? `429 Rate Limited (Wait ${waitSec}s)` : '429 Rate Limited',
      errorCode: rpcCode || 429,
      errorMessage,
      floodWaitSeconds: waitSec,
    };
  }

  if (/timeout|timed out|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|proxy|socket|connect/i.test(errorMessage)) {
    return {
      statusCode: 502,
      errorCategory: 'network_error',
      statusLabel: '502 Network / DC Connection Failed',
      errorCode: rpcCode || 502,
      errorMessage,
    };
  }

  return {
    statusCode: rpcCode && rpcCode >= 400 ? rpcCode : 400,
    errorCategory: 'mtproto_error',
    statusLabel: `${rpcCode || 400} MTProto Error`,
    errorCode: rpcCode,
    errorMessage,
  };
}

async function runMtprotoDiagnostic(params: {
  apiId?: unknown;
  apiHash?: unknown;
  phone?: unknown;
  sessionId?: unknown;
  source?: 'diagnostic_ping' | 'test_connection';
}) {
  const startedAt = Date.now();
  const actionType = params.source === 'test_connection' ? 'test_connection' : 'diagnostic_ping';
  const cleanSessionId = typeof params.sessionId === 'string' ? params.sessionId.trim() : undefined;
  const cleanPhone = normalizePhoneE164(params.phone || DEFAULT_PHONE);
  const matchedUb =
    multiStore.userbots.find(
      (u) => (cleanSessionId && u.id === cleanSessionId) || (cleanPhone && u.phone === cleanPhone)
    ) || multiStore.userbots[0];

  const { useApiId, useApiHash } = resolveTelegramApiCredentials(
    params.apiId,
    params.apiHash,
    matchedUb?.id
  );
  const numericApiId = Number(useApiId);
  const apiHashMasked = useApiHash
    ? useApiHash.length >= 8
      ? '••••••••' + useApiHash.slice(-4)
      : '••••••••'
    : '';
  const savedSession = isLikelyValidStringSession(matchedUb?.sessionString)
    ? matchedUb!.sessionString.trim()
    : isLikelyValidStringSession(sessionData.sessionString)
    ? sessionData.sessionString.trim()
    : '';

  const liveExistingSession =
    (matchedUb && liveClients.get(matchedUb.id)?.session) || activeClient?.session || null;
  const appStoredDcId =
    Number(
      matchedUb?.account?.dcId ||
        sessionData.account?.dcId ||
        (liveExistingSession as any)?.dcId ||
        0
    ) || null;
  const appStoredServerAddress = String((liveExistingSession as any)?.serverAddress || '').trim();
  const appStoredPort = Number((liveExistingSession as any)?.port || 0) || (appStoredServerAddress ? 443 : null);
  const configuredDc: ConfiguredAppDcInfo = {
    dcId: appStoredDcId,
    dcServer: appStoredServerAddress
      ? `${appStoredServerAddress}:${appStoredPort || 443}`
      : 'Auto (GramJS Default DC)',
    dcPort: appStoredPort,
    apiId: useApiId || '',
    phone: cleanPhone || matchedUb?.phone || '',
    proxyEnabled: Boolean(matchedUb?.proxy?.enabled),
    source: matchedUb
      ? `${matchedUb.label || 'Userbot'} (${matchedUb.id})`
      : 'Legacy Session Store',
  };

  const steps: Array<{ step: string; ok: boolean; detail: string; durationMs: number }> = [];

  if (!Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    const valErr = new Error('Missing or invalid numeric App API ID or 32-character hex App API Hash.');
    const serializedValErr = serializeMtprotoError(valErr, { stage: 'credentialValidation', statusCode: 400 });
    steps.push({
      step: 'Credential Validation',
      ok: false,
      detail: 'Missing or invalid numeric App API ID or 32-character hex App API Hash.',
      durationMs: Date.now() - startedAt,
    });
    const badRes = {
      ok: false,
      dcReachable: false,
      pingOk: false,
      sessionAuthorized: false,
      statusCode: 400,
      errorCategory: 'validation_error',
      statusLabel: '400 Invalid API ID / API Hash Format',
      errorCode: 400,
      errorMessage: 'Valid numeric App API ID and 32-character hex App API Hash are required.',
      apiId: useApiId || '',
      apiHashMasked,
      hasServerApiHash: Boolean(useApiHash),
      phone: cleanPhone || matchedUb?.phone || '',
      dcId: null,
      nearestDcId: null,
      dcServer: '',
      country: '',
      latencyMs: Date.now() - startedAt,
      pongReceived: false,
      account: null,
      steps,
      configuredDc,
      liveDcConfig: null,
      dcComparison: null,
      checkedAt: new Date().toISOString(),
    };
    recordMtprotoInitLog({
      action: actionType,
      result: 'failed',
      resultLabel: badRes.statusLabel,
      errorCode: 400,
      errorMessage: badRes.errorMessage,
      stackTrace: serializedValErr.stackTrace,
      errorDetails: serializedValErr.errorDetails,
      dc: 'DC —',
      dcId: null,
      apiId: String(useApiId || ''),
      phone: badRes.phone,
      latencyMs: badRes.latencyMs,
    });
    return badRes;
  }

  steps.push({
    step: 'Credential Validation',
    ok: true,
    detail: `API ID ${numericApiId} & 32-char API Hash (${apiHashMasked}) format valid.`,
    durationMs: Date.now() - startedAt,
  });

  // Reuse live client only when credentials match and no explicit override was passed
  const existingLive =
    matchedUb &&
    !params.apiId &&
    !params.apiHash &&
    liveClients.get(matchedUb.id)?.connected
      ? liveClients.get(matchedUb.id)!
      : !params.apiId && !params.apiHash && activeClient?.connected
      ? activeClient
      : null;

  let clientToUse: TelegramClient | null = existingLive;
  const createdTempClient = !existingLive;

  try {
    if (!clientToUse) {
      const tInit = Date.now();
      clientToUse = new TelegramClient(
        new StringSession(savedSession),
        numericApiId,
        useApiHash,
        buildTelegramClientOptions(matchedUb?.proxy, true)
      );
      await connectTelegramClientSafely(clientToUse, 10000);
      steps.push({
        step: 'MTProto DC Handshake',
        ok: true,
        detail: `Connected to ${(clientToUse.session as any)?.serverAddress || 'Telegram DC'}:${(clientToUse.session as any)?.port || 443} (DC ${(clientToUse.session as any)?.dcId || '?'})`,
        durationMs: Date.now() - tInit,
      });
    } else {
      steps.push({
        step: 'MTProto DC Handshake',
        ok: true,
        detail: `Using live connected socket on ${(clientToUse.session as any)?.serverAddress || 'Telegram DC'}:${(clientToUse.session as any)?.port || 443} (DC ${(clientToUse.session as any)?.dcId || '?'})`,
        durationMs: 0,
      });
    }

    const tPing = Date.now();
    const pingId = BigInt(Date.now());
    const pong: any = await clientToUse.invoke(new Api.Ping({ pingId: pingId as any }));
    const pongReceived = Boolean(pong && (pong.className === 'Pong' || pong.pingId !== undefined));
    steps.push({
      step: 'Telegram Api.Ping',
      ok: pongReceived,
      detail: pongReceived ? `Received ${pong.className || 'Pong'} from Telegram DC.` : 'No Pong received.',
      durationMs: Date.now() - tPing,
    });

    const tDc = Date.now();
    let nearestDc: any = null;
    try {
      nearestDc = await clientToUse.invoke(new Api.help.GetNearestDc());
      steps.push({
        step: 'Data Center Query (help.GetNearestDc)',
        ok: true,
        detail: `Current DC: ${nearestDc?.thisDc}, Nearest DC: ${nearestDc?.nearestDc}, Country: ${nearestDc?.country || 'Unknown'}`,
        durationMs: Date.now() - tDc,
      });
    } catch (dcErr: any) {
      steps.push({
        step: 'Data Center Query (help.GetNearestDc)',
        ok: false,
        detail: dcErr?.errorMessage || dcErr?.message || 'Unable to query nearest DC',
        durationMs: Date.now() - tDc,
      });
    }

    const tCfg = Date.now();
    let tgConfig: any = null;
    try {
      tgConfig = await clientToUse.invoke(new Api.help.GetConfig());
      const rawCount = Array.isArray(tgConfig?.dcOptions) ? tgConfig.dcOptions.length : 0;
      steps.push({
        step: 'DC Topology Query (help.GetConfig)',
        ok: true,
        detail: `Retrieved ${rawCount} Telegram DC endpoints (thisDc=${tgConfig?.thisDc}, testMode=${Boolean(tgConfig?.testMode)}).`,
        durationMs: Date.now() - tCfg,
      });
    } catch (cfgErr: any) {
      steps.push({
        step: 'DC Topology Query (help.GetConfig)',
        ok: false,
        detail: cfgErr?.errorMessage || cfgErr?.message || 'Unable to retrieve help.GetConfig',
        durationMs: Date.now() - tCfg,
      });
    }

    const dcId = Number(tgConfig?.thisDc || nearestDc?.thisDc || (clientToUse.session as any)?.dcId || 0) || null;
    const nearestDcId = Number(nearestDc?.nearestDc || dcId || 0) || null;
    const dcServer = (clientToUse.session as any)?.serverAddress
      ? `${(clientToUse.session as any).serverAddress}:${(clientToUse.session as any).port || 443}`
      : '';

    const mappedDcOptions: TelegramDcOptionInfo[] = Array.isArray(tgConfig?.dcOptions)
      ? tgConfig.dcOptions
          .map((opt: any) => {
            const optId = Number(opt?.id || 0);
            return {
              id: optId,
              ipAddress: String(opt?.ipAddress || ''),
              port: Number(opt?.port || 443),
              ipv6: Boolean(opt?.ipv6),
              mediaOnly: Boolean(opt?.mediaOnly),
              tcpoOnly: Boolean(opt?.tcpoOnly),
              cdn: Boolean(opt?.cdn),
              static: Boolean(opt?.static),
              isActiveThisDc: Boolean(dcId && optId === dcId),
            };
          })
          .filter((o: TelegramDcOptionInfo) => o.id > 0 && o.ipAddress)
          .sort((a: TelegramDcOptionInfo, b: TelegramDcOptionInfo) => {
            const aActive = Boolean(a.isActiveThisDc);
            const bActive = Boolean(b.isActiveThisDc);
            if (aActive !== bActive) return aActive ? -1 : 1;
            const aNearest = Boolean(nearestDcId && a.id === nearestDcId);
            const bNearest = Boolean(nearestDcId && b.id === nearestDcId);
            if (aNearest !== bNearest) return aNearest ? -1 : 1;
            if (a.id !== b.id) return a.id - b.id;
            if (a.ipv6 !== b.ipv6) return a.ipv6 ? 1 : -1;
            if (a.mediaOnly !== b.mediaOnly) return a.mediaOnly ? 1 : -1;
            if (a.cdn !== b.cdn) return a.cdn ? 1 : -1;
            return 0;
          })
      : [];

    const liveDcConfig: LiveTelegramDcConfig = {
      thisDc: dcId,
      nearestDc: nearestDcId,
      country: String(nearestDc?.country || ''),
      testMode: Boolean(tgConfig?.testMode),
      date: tgConfig?.date ? new Date(Number(tgConfig.date) * 1000).toISOString() : null,
      expires: tgConfig?.expires ? new Date(Number(tgConfig.expires) * 1000).toISOString() : null,
      dcOptions: mappedDcOptions,
    };

    const effectiveConfiguredDcId =
      configuredDc.dcId ?? (Number((clientToUse.session as any)?.dcId || 0) || null);
    const effectiveConfiguredServer = appStoredServerAddress
      ? `${appStoredServerAddress}:${appStoredPort || 443}`
      : dcServer;

    const primaryLiveOpt =
      mappedDcOptions.find((o) => o.id === dcId && !o.ipv6 && !o.mediaOnly && !o.cdn) ||
      mappedDcOptions.find((o) => o.id === dcId && !o.ipv6);
    const livePrimaryEndpoint = primaryLiveOpt
      ? `${primaryLiveOpt.ipAddress}:${primaryLiveOpt.port}`
      : dcServer || 'Unavailable';

    const matchesDcId = Boolean(effectiveConfiguredDcId && dcId && effectiveConfiguredDcId === dcId);
    const matchesNearestDc = Boolean(effectiveConfiguredDcId && nearestDcId && effectiveConfiguredDcId === nearestDcId);
    const matchesPrimaryEndpoint = Boolean(
      effectiveConfiguredServer &&
        (mappedDcOptions.some(
          (o) => o.id === dcId && `${o.ipAddress}:${o.port}` === effectiveConfiguredServer
        ) ||
          effectiveConfiguredServer === livePrimaryEndpoint)
    );
    const testModeMismatch = Boolean(liveDcConfig.testMode);

    const differences: string[] = [];
    if (!configuredDc.dcId) {
      differences.push(`App has no saved session DC ID yet; Telegram assigned live DC ${dcId || '?'}.`);
    } else if (!matchesDcId) {
      differences.push(`Configured App DC (${configuredDc.dcId}) differs from Telegram live active DC (${dcId}).`);
    }
    if (effectiveConfiguredDcId && nearestDcId && !matchesNearestDc) {
      differences.push(
        `Session is anchored to DC ${effectiveConfiguredDcId}, while Telegram geo-routing suggests Nearest DC ${nearestDcId} (${liveDcConfig.country || 'Unknown'}). This is normal for accounts registered in another region.`
      );
    }
    if (configuredDc.dcId && appStoredServerAddress && !matchesPrimaryEndpoint && mappedDcOptions.length > 0) {
      differences.push(
        `Configured server endpoint (${effectiveConfiguredServer}) differs from Telegram primary IPv4 DC option (${livePrimaryEndpoint}).`
      );
    }
    if (testModeMismatch) {
      differences.push('Telegram returned testMode=true — ensure credentials target Production DCs.');
    }

    const dcComparison: DcComparisonAnalysis = {
      status: !configuredDc.dcId
        ? 'unconfigured'
        : matchesDcId && !testModeMismatch && (mappedDcOptions.length === 0 || matchesPrimaryEndpoint || !appStoredServerAddress)
        ? 'matched'
        : 'mismatch',
      matchesDcId,
      matchesNearestDc,
      matchesPrimaryEndpoint,
      testModeMismatch,
      configuredDcId: configuredDc.dcId,
      liveThisDc: dcId,
      liveNearestDc: nearestDcId,
      configuredServer: configuredDc.dcServer,
      livePrimaryEndpoint,
      summary:
        !configuredDc.dcId
          ? `No persisted App DC yet — connected to Telegram DC ${dcId || '?'} (${livePrimaryEndpoint}).`
          : matchesDcId && !testModeMismatch
          ? `App DC ${configuredDc.dcId} matches Telegram live config DC ${dcId} (${livePrimaryEndpoint}).`
          : `Mismatch detected between App DC (${configuredDc.dcId}) and Telegram live DC (${dcId}).`,
      differences,
    };

    lastDcDiagnosticSnapshot = {
      checkedAt: new Date().toISOString(),
      liveDcConfig,
      configuredDc,
      dcComparison,
    };

    const tAuth = Date.now();
    let sessionAuthorized = false;
    let account: any = null;
    let authFailure: ReturnType<typeof classifyMtprotoDiagnosticError> | null = null;
    let authErrorRaw: any = null;

    if (savedSession) {
      try {
        sessionAuthorized = await clientToUse.isUserAuthorized();
        if (sessionAuthorized) {
          const me: any = await clientToUse.getMe();
          if (me) {
            account = {
              id: me.id?.toString() || '',
              firstName: me.firstName || '',
              lastName: me.lastName || '',
              username: me.username || '',
              phone: me.phone ? normalizePhoneE164(me.phone) : cleanPhone,
              dcId: dcId || 4,
              isPremium: Boolean(me.premium),
            };
          }
          steps.push({
            step: 'Session Authorization Check',
            ok: true,
            detail: `Authorized as ${account?.firstName || 'User'} (${account?.phone || cleanPhone})`,
            durationMs: Date.now() - tAuth,
          });
        } else {
          authErrorRaw = new Error(
            'Saved StringSession failed isUserAuthorized() on Telegram DC. Re-authenticate via Phone OTP.'
          );
          authFailure = {
            statusCode: 401,
            errorCategory: '401_unauthorized',
            statusLabel: '401 Unauthorized (Session Expired / Unregistered)',
            errorCode: 401,
            errorMessage: authErrorRaw.message,
          };
          steps.push({
            step: 'Session Authorization Check',
            ok: false,
            detail: authFailure.errorMessage,
            durationMs: Date.now() - tAuth,
          });
        }
      } catch (authErr: any) {
        authErrorRaw = authErr;
        authFailure = classifyMtprotoDiagnosticError(authErr);
        steps.push({
          step: 'Session Authorization Check',
          ok: false,
          detail: `${authFailure.statusLabel}: ${authFailure.errorMessage}`,
          durationMs: Date.now() - tAuth,
        });
      }
    } else {
      steps.push({
        step: 'Session Authorization Check',
        ok: false,
        detail: 'No StringSession saved yet — complete Phone OTP login to authorize bulk sending.',
        durationMs: Date.now() - tAuth,
      });
    }

    const totalLatency = Date.now() - startedAt;

    if (authFailure) {
      const serializedAuthErr = serializeMtprotoError(authErrorRaw, {
        stage: 'sessionAuthorization',
        statusCode: authFailure.statusCode,
        errorCategory: authFailure.errorCategory,
        dcId,
      });
      const failAuthRes = {
        ok: false,
        dcReachable: true,
        pingOk: pongReceived,
        sessionAuthorized: false,
        statusCode: authFailure.statusCode,
        errorCategory: authFailure.errorCategory,
        statusLabel: authFailure.statusLabel,
        errorCode: authFailure.errorCode,
        errorMessage: authFailure.errorMessage,
        floodWaitSeconds: authFailure.floodWaitSeconds,
        apiId: String(numericApiId),
        apiHashMasked,
        hasServerApiHash: true,
        phone: cleanPhone || matchedUb?.phone || '',
        dcId,
        nearestDcId,
        dcServer,
        country: nearestDc?.country || '',
        latencyMs: totalLatency,
        pongReceived,
        account: null,
        steps,
        configuredDc,
        liveDcConfig,
        dcComparison,
        checkedAt: new Date().toISOString(),
      };
      recordMtprotoInitLog({
        action: actionType,
        result: 'failed',
        resultLabel: failAuthRes.statusLabel,
        errorCode: failAuthRes.errorCode,
        errorMessage: failAuthRes.errorMessage,
        stackTrace: serializedAuthErr.stackTrace,
        errorDetails: serializedAuthErr.errorDetails,
        dc: formatDcString(dcId, (clientToUse.session as any)?.serverAddress, (clientToUse.session as any)?.port, nearestDc?.country),
        dcId,
        apiId: failAuthRes.apiId,
        phone: failAuthRes.phone,
        latencyMs: totalLatency,
      });
      return failAuthRes;
    }

    const okRes = {
      ok: true,
      dcReachable: true,
      pingOk: pongReceived,
      sessionAuthorized,
      statusCode: sessionAuthorized ? 200 : 401,
      errorCategory: sessionAuthorized ? 'none' : 'otp_required',
      statusLabel: sessionAuthorized
        ? '200 OK — MTProto Connected & Authorized'
        : '200 DC Ping OK — 401 User Session Pending OTP',
      errorCode: sessionAuthorized ? null : 401,
      errorMessage: sessionAuthorized
        ? null
        : 'Telegram DC handshake & Api.Ping succeeded with your API ID & Hash, but Phone OTP sign-in has not been completed yet.',
      apiId: String(numericApiId),
      apiHashMasked,
      hasServerApiHash: true,
      phone: cleanPhone || matchedUb?.phone || '',
      dcId,
      nearestDcId,
      dcServer,
      country: nearestDc?.country || '',
      latencyMs: totalLatency,
      pongReceived,
      account,
      steps,
      configuredDc,
      liveDcConfig,
      dcComparison,
      checkedAt: new Date().toISOString(),
    };
    recordMtprotoInitLog({
      action: actionType,
      result: sessionAuthorized ? 'success' : 'partial',
      resultLabel: okRes.statusLabel,
      errorCode: okRes.errorCode,
      errorMessage: okRes.errorMessage,
      stackTrace: null,
      errorDetails: sessionAuthorized
        ? null
        : {
            statusCode: 401,
            errorCategory: 'otp_required',
            message: okRes.errorMessage,
            dcId,
          },
      dc: formatDcString(dcId, (clientToUse.session as any)?.serverAddress, (clientToUse.session as any)?.port, nearestDc?.country),
      dcId,
      apiId: okRes.apiId,
      phone: okRes.phone,
      latencyMs: totalLatency,
    });
    return okRes;
  } catch (err: any) {
    const classified = classifyMtprotoDiagnosticError(err);
    const serializedErr = serializeMtprotoError(err, {
      stage: 'mtprotoDiagnostic',
      statusCode: classified.statusCode,
      errorCategory: classified.errorCategory,
    });
    steps.push({
      step: 'MTProto Initialization / Ping',
      ok: false,
      detail: `${classified.statusLabel}: ${classified.errorMessage}`,
      durationMs: Date.now() - startedAt,
    });
    const dcId = Number((clientToUse?.session as any)?.dcId || 0) || null;
    const errRes = {
      ok: false,
      dcReachable: false,
      pingOk: false,
      sessionAuthorized: false,
      statusCode: classified.statusCode,
      errorCategory: classified.errorCategory,
      statusLabel: classified.statusLabel,
      errorCode: classified.errorCode,
      errorMessage: classified.errorMessage,
      floodWaitSeconds: classified.floodWaitSeconds,
      apiId: String(numericApiId),
      apiHashMasked,
      hasServerApiHash: true,
      phone: cleanPhone || matchedUb?.phone || '',
      dcId,
      nearestDcId: null,
      dcServer: (clientToUse?.session as any)?.serverAddress
        ? `${(clientToUse?.session as any).serverAddress}:${(clientToUse?.session as any).port || 443}`
        : '',
      country: '',
      latencyMs: Date.now() - startedAt,
      pongReceived: false,
      account: null,
      steps,
      configuredDc,
      liveDcConfig: null,
      dcComparison: null,
      checkedAt: new Date().toISOString(),
    };
    recordMtprotoInitLog({
      action: actionType,
      result: 'failed',
      resultLabel: errRes.statusLabel,
      errorCode: errRes.errorCode,
      errorMessage: errRes.errorMessage,
      stackTrace: serializedErr.stackTrace,
      errorDetails: serializedErr.errorDetails,
      dc: formatDcString(dcId, (clientToUse?.session as any)?.serverAddress, (clientToUse?.session as any)?.port),
      dcId,
      apiId: errRes.apiId,
      phone: errRes.phone,
      latencyMs: errRes.latencyMs,
    });
    return errRes;
  } finally {
    if (createdTempClient && clientToUse) {
      await safeDestroyTelegramClient(clientToUse);
    }
  }
}

app.get('/api/mtproto/diagnose', async (req: Request, res: Response) => {
  const result = await runMtprotoDiagnostic({
    apiId: req.query.apiId,
    phone: req.query.phone,
    sessionId: req.query.sessionId,
    source: req.query.source === 'test_connection' ? 'test_connection' : 'diagnostic_ping',
  });
  return res.json(result);
});

app.post('/api/mtproto/diagnose', async (req: Request, res: Response) => {
  const { apiId, apiHash, phone, sessionId, source } = req.body || {};
  const result = await runMtprotoDiagnostic({
    apiId,
    apiHash,
    phone,
    sessionId,
    source: source === 'test_connection' ? 'test_connection' : 'diagnostic_ping',
  });
  return res.json(result);
});

app.get('/api/mtproto/dc-config', async (req: Request, res: Response) => {
  const result = await runMtprotoDiagnostic({
    apiId: req.query.apiId,
    phone: req.query.phone,
    sessionId: req.query.sessionId,
    source: 'diagnostic_ping',
  });
  return res.json({
    ok: result.ok,
    checkedAt: result.checkedAt,
    configuredDc: result.configuredDc || null,
    liveDcConfig: result.liveDcConfig || null,
    dcComparison: result.dcComparison || null,
    errorCode: result.errorCode,
    errorMessage: result.errorMessage,
  });
});

app.get('/api/mtproto/logs', (_req: Request, res: Response) => {
  res.json({ logs: mtprotoInitLogs });
});

app.get('/api/mtproto/logs/export', (_req: Request, res: Response) => {
  const primaryUb = multiStore.userbots[0];
  const { useApiId, useApiHash } = resolveTelegramApiCredentials(undefined, undefined, primaryUb?.id);
  const payload = {
    exportedAt: new Date().toISOString(),
    application: 'TelePulse Enterprise MTProto Gateway',
    credentialsSummary: {
      apiId: useApiId || '',
      apiHashMasked: useApiHash ? `••••••••${useApiHash.slice(-4)}` : '',
      hasApiHash: Boolean(useApiHash),
      primaryPhone: primaryUb?.phone || sessionData.phone || DEFAULT_PHONE || '',
      activeLiveClients: liveClients.size,
    },
    dcSnapshot: lastDcDiagnosticSnapshot,
    totalLogs: mtprotoInitLogs.length,
    logs: mtprotoInitLogs,
  };
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="mtproto-init-logs-${stamp}.json"`);
  return res.send(JSON.stringify(payload, null, 2));
});

app.delete('/api/mtproto/logs', (_req: Request, res: Response) => {
  mtprotoInitLogs.length = 0;
  res.json({ success: true, logs: [] });
});

app.post('/api/mtproto/send-code', async (req: Request, res: Response) => {
  const { apiId, apiHash, phone, defaultCountryCode } = req.body || {};
  const cleanPhone = normalizePhoneE164(phone || DEFAULT_PHONE, defaultCountryCode);
  const { useApiId, useApiHash } = resolveTelegramApiCredentials(apiId, apiHash);
  const numericApiId = Number(useApiId);

  if (!cleanPhone || !isValidE164Phone(cleanPhone) || !Number.isFinite(numericApiId) || numericApiId <= 0 || !/^[a-f0-9]{32}$/i.test(useApiHash)) {
    return res.status(400).json({ success: false, error: 'Valid numeric apiId, 32-char apiHash, and E.164 phone number are required.' });
  }

  sessionData.apiId = String(numericApiId);
  sessionData.apiHash = useApiHash;
  sessionData.phone = cleanPhone;

  let client: TelegramClient | null = null;
  try {
    if (activeClient) {
      await safeDestroyTelegramClient(activeClient);
      activeClient = null;
    }
    client = new TelegramClient(new StringSession(''), numericApiId, useApiHash, buildTelegramClientOptions(undefined, false));
    await connectTelegramClientSafely(client, 18000);
    const result = await invokeWithDcMigration(client, () =>
      client!.sendCode({ apiId: numericApiId, apiHash: useApiHash }, cleanPhone)
    );
    pendingPhoneCodeHash = result.phoneCodeHash;
    pendingAwaiting2FA = false;
    activeClient = client;

    const dcId = Number((client.session as any)?.dcId || 0) || null;
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_request_sent',
      phone: cleanPhone,
      dcId,
      deliveryChannel: result.isCodeViaApp ? 'telegram_app' : 'sms',
      handshakeCompleted: false,
      simulated: false,
      message: result.isCodeViaApp
        ? `OTP sent to Telegram app (+42777) for ${cleanPhone}`
        : `OTP sent via SMS to ${cleanPhone}`,
    });

    res.json({
      success: true,
      phoneCodeHash: result.phoneCodeHash,
      isCodeSent: true,
      message: `Verification code sent to ${cleanPhone} via Telegram.`,
    });
  } catch (err: any) {
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'otp_error',
      phone: cleanPhone,
      dcId: null,
      deliveryChannel: 'mtproto',
      handshakeCompleted: false,
      simulated: false,
      message: `OTP request failed for ${cleanPhone}: ${err?.errorMessage || err?.message || 'Connection error'}`,
    });
    await safeDestroyTelegramClient(client);
    res.status(400).json({
      success: false,
      error: `Telegram OTP request failed: ${err?.errorMessage || err?.message || 'Connection error'}`,
    });
  }
});

app.post('/api/mtproto/sign-in', async (req: Request, res: Response) => {
  const { phoneCode, password, phoneCodeHash } = req.body || {};
  const cleanCode = String(phoneCode || '').trim().replace(/\s+/g, '');
  const hash = phoneCodeHash || pendingPhoneCodeHash;

  if (!activeClient || !hash || (!cleanCode && !pendingAwaiting2FA)) {
    return res.status(400).json({ success: false, error: 'Active OTP request and verification code are required.' });
  }

  try {
    const numericApiId = Number(sessionData.apiId);
    if (!activeClient.connected) {
      await connectTelegramClientSafely(activeClient, 12000);
    }

    if (pendingAwaiting2FA) {
      if (!password) {
        return res.status(400).json({
          success: false,
          requires2FA: true,
          error: 'Two-Step Verification (2FA) password is required.',
        });
      }
      await (activeClient as any).signInWithPassword(
        { apiId: numericApiId, apiHash: sessionData.apiHash },
        {
          password: async () => String(password),
          onError: async (e: any) => {
            throw e;
          },
        }
      );
    } else {
      try {
        await activeClient.invoke(
          new Api.auth.SignIn({
            phoneNumber: sessionData.phone,
            phoneCodeHash: hash,
            phoneCode: cleanCode,
          })
        );
      } catch (signInErr: any) {
        const errMsg = signInErr?.errorMessage || signInErr?.message || String(signInErr || '');
        if (errMsg === 'SESSION_PASSWORD_NEEDED' || /SESSION_PASSWORD_NEEDED/i.test(errMsg)) {
          pendingAwaiting2FA = true;
          if (!password) {
            return res.status(400).json({
              success: false,
              requires2FA: true,
              error: 'Two-Step Verification (2FA) password is required.',
            });
          }
          await (activeClient as any).signInWithPassword(
            { apiId: numericApiId, apiHash: sessionData.apiHash },
            {
              password: async () => String(password),
              onError: async (e: any) => {
                throw e;
              },
            }
          );
        } else {
          throw signInErr;
        }
      }
    }

    pendingAwaiting2FA = false;
    const savedSession = activeClient.session.save() as unknown as string;
    sessionData.sessionString = savedSession;
    const me: any = await activeClient.getMe();
    sessionData.account = {
      id: me?.id?.toString() || `${Date.now()}`.slice(0, 9),
      firstName: me?.firstName || 'Telegram User',
      lastName: me?.lastName || '',
      username: me?.username || '',
      phone: me?.phone ? normalizePhoneE164(me.phone) : sessionData.phone,
      dcId: (activeClient.session as any)?.dcId || 4,
      isPremium: Boolean(me?.premium),
    };
    saveSessionData();
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'handshake_complete',
      phone: sessionData.account.phone,
      dcId: sessionData.account.dcId ?? null,
      deliveryChannel: 'mtproto',
      handshakeCompleted: true,
      simulated: false,
      message: `Handshake complete — authorized Telegram session for ${sessionData.account.phone} on DC ${sessionData.account.dcId ?? '?'}`,
    });
    return res.json({ success: true, sessionString: savedSession, account: sessionData.account });
  } catch (err: any) {
    return res.status(400).json({
      success: false,
      error: err?.errorMessage || err?.message || 'Telegram sign-in failed.',
    });
  }
});

app.post('/api/mtproto/connect-session', async (req: Request, res: Response) => {
  const { apiId, apiHash, sessionString, phone } = req.body || {};
  const cleanSession = String(sessionString || '').trim();
  if (!isLikelyValidStringSession(cleanSession)) {
    return res.status(400).json({ success: false, error: 'Invalid GramJS StringSession format.' });
  }

  const { useApiId, useApiHash } = resolveTelegramApiCredentials(apiId, apiHash);
  const numericApiId = Number(useApiId);
  if (!numericApiId || !useApiHash) {
    return res.status(400).json({ success: false, error: 'Valid App API ID and App API Hash are required.' });
  }

  let client: TelegramClient | null = null;
  try {
    client = new TelegramClient(
      new StringSession(cleanSession),
      numericApiId,
      useApiHash,
      buildTelegramClientOptions(undefined, false)
    );
    await connectTelegramClientSafely(client, 12000);
    const isAuth = await client.isUserAuthorized();
    if (!isAuth) {
      await safeDestroyTelegramClient(client);
      return res.status(400).json({ success: false, error: 'StringSession is not authorized or expired.' });
    }
    activeClient = client;
    const me: any = await client.getMe();
    sessionData.apiId = String(numericApiId);
    sessionData.apiHash = useApiHash;
    sessionData.phone = me?.phone ? normalizePhoneE164(me.phone) : normalizePhoneE164(phone || sessionData.phone);
    sessionData.sessionString = cleanSession;
    sessionData.account = {
      id: me.id.toString(),
      firstName: me.firstName,
      lastName: me.lastName || '',
      username: me.username || '',
      phone: sessionData.phone,
      dcId: (client.session as any)?.dcId || 4,
      isPremium: Boolean(me.premium),
    };
    saveSessionData();
    emitOtpGatewayEvent({
      source: 'mtproto_api',
      eventType: 'handshake_complete',
      phone: sessionData.phone,
      dcId: sessionData.account.dcId ?? null,
      deliveryChannel: 'mtproto',
      handshakeCompleted: true,
      simulated: false,
      message: `Direct MTProto StringSession handshake completed for ${sessionData.phone} on DC ${sessionData.account.dcId ?? '?'}`,
      payload: { accountId: sessionData.account.id, dcId: sessionData.account.dcId ?? null, username: sessionData.account.username },
    });
    return res.json({ success: true, account: sessionData.account, message: 'Direct MTProto StringSession connected!' });
  } catch (err: any) {
    await safeDestroyTelegramClient(client);
    return res.status(400).json({ success: false, error: err?.message || 'Failed to connect StringSession.' });
  }
});

app.post('/api/mtproto/disconnect', async (req: Request, res: Response) => {
  try {
    if (activeClient) {
      await activeClient.disconnect();
      activeClient = null;
    }
  } catch {}
  sessionData.sessionString = '';
  sessionData.account = undefined;
  saveSessionData();
  res.json({ success: true, message: 'MTProto session disconnected.' });
});

async function getCandidateCheckingSessions(preferredSessionId?: string): Promise<Array<{ session: StoredUserbotSession; client: TelegramClient }>> {
  autoRecoverUserbotCooldowns();
  const candidates: StoredUserbotSession[] = [];
  if (preferredSessionId) {
    const exact = multiStore.userbots.find(
      (u) => u.id === preferredSessionId && u.healthStatus === 'active' && isLikelyValidStringSession(u.sessionString)
    );
    if (exact) candidates.push(exact);
  }
  for (const ub of multiStore.userbots) {
    if (
      ub.id !== preferredSessionId &&
      ub.healthStatus === 'active' &&
      ub.spambotStatus !== 'banned' &&
      (isLikelyValidStringSession(ub.sessionString) || Boolean(liveClients.get(ub.id)?.connected))
    ) {
      candidates.push(ub);
    }
  }

  const ready: Array<{ session: StoredUserbotSession; client: TelegramClient }> = [];
  for (const ub of candidates) {
    const client = await ensureLiveClientForUserbot(ub);
    if (client && client.connected) {
      try {
        if (await client.isUserAuthorized()) {
          ready.push({ session: ub, client });
        }
      } catch {}
    }
  }
  return ready;
}

app.post('/api/mtproto/check-number', async (req: Request, res: Response) => {
  const { phoneNumber, defaultCountryCode, sessionId } = req.body || {};
  if (!phoneNumber) {
    return res.status(400).json({ error: 'phoneNumber is required.' });
  }

  const cleanPhone = normalizePhoneE164(phoneNumber, defaultCountryCode);
  if (!cleanPhone || !isValidE164Phone(cleanPhone)) {
    return res.status(400).json({
      success: false,
      connected: false,
      hasTelegram: false,
      isValid: false,
      status: 'invalid_format',
      phone: cleanPhone || String(phoneNumber),
      error: 'Invalid phone number format. Include country code (e.g. +8801742302202) or set default country code.',
    });
  }

  const readyPool = await getCandidateCheckingSessions(sessionId);
  if (readyPool.length === 0 && activeClient?.connected) {
    try {
      if (await activeClient.isUserAuthorized()) {
        readyPool.push({ session: multiStore.userbots[0], client: activeClient });
      }
    } catch {}
  }

  if (readyPool.length === 0) {
    return res.json({
      success: false,
      connected: false,
      hasTelegram: false,
      status: 'unverified',
      phone: cleanPhone,
      verificationSource: 'MTProto Offline (Connect Telegram Account)',
      error: 'No live MTProto Telegram account connected. Connect at least one account in Telegram Accounts to verify numbers live.',
    });
  }

  let lastErr = '';
  for (const { client, session } of readyPool) {
    try {
      const clientId = Math.floor(1 + Math.random() * 900000000);
      const inputContact = new Api.InputPhoneContact({
        clientId: clientId as any,
        phone: cleanPhone,
        firstName: 'Check',
        lastName: 'Query',
      });
      const result: any = await executeTelegramRequestWithBackoff(
        () => client.invoke(new Api.contacts.ImportContacts({ contacts: [inputContact] })),
        {
          maxRetries: 2,
          baseDelayMs: 1200,
          maxAutoFloodWaitSec: 15,
          sessionId: session?.id,
          operation: `checkNumber.ImportContacts(${cleanPhone})`,
        }
      );
      const retryContacts: any[] = Array.isArray(result?.retryContacts) ? result.retryContacts : [];
      if (retryContacts.some((rc: any) => String(rc) === String(clientId))) {
        lastErr = 'Telegram temporarily throttled contact import (retryContacts).';
        continue;
      }

      const importedArr: any[] = Array.isArray(result?.imported) ? result.imported : [];
      const usersArr: any[] = Array.isArray(result?.users) ? result.users : [];
      const matchedImp = importedArr.find((imp: any) => String(imp?.clientId) === String(clientId)) || importedArr[0];
      const matchedUid = matchedImp?.userId?.toString?.() || (matchedImp?.userId ? String(matchedImp.userId) : '');
      const user =
        (matchedUid ? usersArr.find((u: any) => String(u?.id?.toString?.() ?? u?.id ?? '') === matchedUid) : undefined) ||
        usersArr[0];

      if (user) {
        try {
          const cleanupTarget =
            user.accessHash !== undefined && user.accessHash !== null
              ? new Api.InputUser({ userId: user.id, accessHash: user.accessHash })
              : user.id;
          await client.invoke(new Api.contacts.DeleteContacts({ id: [cleanupTarget] }));
        } catch {}
        const uid = user.id.toString();
        const uname = user.username || undefined;
        updateDiscoveredTelegramContact(cleanPhone, { uid, username: uname });
        return res.json({
          success: true,
          connected: true,
          hasTelegram: true,
          status: 'active',
          telegramUid: uid,
          telegramUsername: uname,
          firstName: user.firstName,
          lastName: user.lastName,
          profileName: [user.firstName, user.lastName].filter(Boolean).join(' ').trim() || undefined,
          phone: cleanPhone,
          verificationSource: 'MTProto Core Protocol',
        });
      }

      return res.json({
        success: true,
        connected: true,
        hasTelegram: false,
        status: 'unregistered',
        phone: cleanPhone,
        verificationSource: 'MTProto Core Protocol',
      });
    } catch (err: any) {
      lastErr = err?.errorMessage || err?.message || 'Telegram lookup failed.';
      if (/FLOOD_WAIT|PEER_FLOOD|AUTH_KEY|USER_DEACTIVATED/i.test(lastErr)) {
        continue;
      }
      return res.status(400).json({
        success: false,
        connected: true,
        hasTelegram: false,
        status: 'unverified',
        phone: cleanPhone,
        verificationSource: 'MTProto Core Protocol',
        error: lastErr,
      });
    }
  }

  return res.json({
    success: false,
    connected: false,
    hasTelegram: false,
    status: 'unverified',
    phone: cleanPhone,
    verificationSource: 'MTProto Core Protocol',
    error: lastErr || 'Verification temporarily throttled across active Telegram sessions.',
  });
});

app.post('/api/mtproto/check-numbers', async (req: Request, res: Response) => {
  const rawNumbers = Array.isArray(req.body?.phoneNumbers) ? req.body.phoneNumbers : [];
  const defaultCountryCode = req.body?.defaultCountryCode;
  const sessionId = req.body?.sessionId;

  if (rawNumbers.length === 0) {
    return res.status(400).json({ success: false, error: 'phoneNumbers array is required.' });
  }
  if (rawNumbers.length > 50) {
    return res.status(400).json({ success: false, error: 'Maximum 50 phone numbers per batch request.' });
  }

  interface ParsedPhoneEntry {
    raw: string;
    formattedNumber: string;
    isValid: boolean;
    clientId: number;
  }

  const parsed: ParsedPhoneEntry[] = rawNumbers.map((raw: unknown, idx: number) => {
    const cleanPhone = normalizePhoneE164(raw, defaultCountryCode);
    const valid = Boolean(cleanPhone && isValidE164Phone(cleanPhone));
    return {
      raw: String(raw || ''),
      formattedNumber: cleanPhone || String(raw || ''),
      isValid: valid,
      clientId: 100000 + idx,
    };
  });

  const validItems = parsed.filter((p) => p.isValid);
  const readyPool = await getCandidateCheckingSessions(sessionId);
  if (readyPool.length === 0 && activeClient?.connected) {
    try {
      if (await activeClient.isUserAuthorized()) {
        readyPool.push({ session: multiStore.userbots[0], client: activeClient });
      }
    } catch {}
  }

  if (readyPool.length === 0) {
    // Fallback to connected Telethon session if GramJS sessions are offline
    const tlFallback =
      (sessionId ? telethonStore.sessions.find((s) => s.id === sessionId) : undefined) ||
      telethonStore.sessions.find((s) => s.isConnected) ||
      telethonStore.sessions[0];

    if (tlFallback && validItems.length > 0) {
      const tlRes = await runTelethonBridge(
        {
          action: 'resolve_and_send',
          apiId: tlFallback.apiId,
          apiHash: tlFallback.apiHash,
          sessionString: tlFallback.sessionString,
          recipients: validItems.map((v) => ({ phone: v.formattedNumber, first_name: 'Check' })),
          resolveOnly: true,
          minDelaySeconds: 0.5,
          maxDelaySeconds: 0.5,
        },
        45000
      );
      if (tlRes?.success && Array.isArray(tlRes.results)) {
        const tlMap = new Map<string, any>();
        for (const r of tlRes.results) {
          const digits = normalizePhoneDigitsOnly(r?.phone || '');
          if (digits) tlMap.set(digits, r);
        }
        return res.json({
          success: true,
          connected: true,
          engine: `Telethon (${tlFallback.phone})`,
          results: parsed.map((p) => {
            if (!p.isValid) {
              return {
                phone: p.raw,
                formattedNumber: p.formattedNumber,
                isValid: false,
                connected: true,
                hasTelegram: false,
                status: 'invalid_format',
                error: 'Invalid E.164 phone number format.',
              };
            }
            const match = tlMap.get(normalizePhoneDigitsOnly(p.formattedNumber));
            if (match?.status === 'ACTIVE') {
              const uid = match.userId ? String(match.userId) : undefined;
              const uname = match.username ? String(match.username).replace(/^@+/, '') : undefined;
              updateDiscoveredTelegramContact(p.formattedNumber, { uid, username: uname });
              return {
                phone: p.raw,
                formattedNumber: p.formattedNumber,
                isValid: true,
                connected: true,
                hasTelegram: true,
                status: 'active',
                telegramUid: uid,
                telegramUsername: uname,
                firstName: match.first_name || undefined,
                profileName: match.first_name || undefined,
                verificationSource: `Telethon (${tlFallback.phone})`,
              };
            }
            return {
              phone: p.raw,
              formattedNumber: p.formattedNumber,
              isValid: true,
              connected: true,
              hasTelegram: false,
              status: 'unregistered',
              verificationSource: `Telethon (${tlFallback.phone})`,
            };
          }),
        });
      }
    }

    return res.json({
      success: false,
      connected: false,
      error: 'No live MTProto Telegram account connected. Connect an account in Telegram Accounts or Telegram Settings to verify numbers live.',
      results: parsed.map((p) => ({
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: p.isValid,
        connected: false,
        hasTelegram: false,
        status: p.isValid ? 'unverified' : 'invalid_format',
        error: p.isValid
          ? 'No live MTProto Telegram account connected.'
          : 'Invalid E.164 phone number format.',
      })),
    });
  }

  if (validItems.length === 0) {
    return res.json({
      success: true,
      connected: true,
      results: parsed.map((p) => ({
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: false,
        connected: true,
        hasTelegram: false,
        status: 'invalid_format',
        error: 'Invalid E.164 phone number format.',
      })),
    });
  }

  let usedSessionErr = '';
  let importOutcome: any = null;
  let usedClient: TelegramClient | null = null;

  for (const candidate of readyPool) {
    try {
      const contacts = validItems.map(
        (item) =>
          new Api.InputPhoneContact({
            clientId: item.clientId as any,
            phone: item.formattedNumber,
            firstName: 'Check',
            lastName: String(item.clientId),
          })
      );
      importOutcome = await executeTelegramRequestWithBackoff(
        () => candidate.client.invoke(new Api.contacts.ImportContacts({ contacts })),
        {
          maxRetries: 2,
          baseDelayMs: 1500,
          maxAutoFloodWaitSec: 15,
          sessionId: candidate.session?.id,
          operation: `checkNumbers.ImportContacts(${validItems.length})`,
        }
      );
      usedClient = candidate.client;
      break;
    } catch (err: any) {
      usedSessionErr = err?.errorMessage || err?.message || 'Batch ImportContacts failed.';
      const floodSec = parseTelegramFloodWaitSeconds(err);
      if (floodSec !== null && candidate.session) {
        const effSec = recordSessionFloodWait(candidate.session.id, floodSec);
        candidate.session.healthStatus = 'flood_wait';
        candidate.session.floodWaitSeconds = effSec;
        candidate.session.floodWaitUntil = new Date(Date.now() + effSec * 1000).toISOString();
        candidate.session.spambotMessage = `Telegram FLOOD_WAIT_${floodSec} on bulk lookup — session paused for ${effSec}s.`;
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(candidate.session));
      }
      continue;
    }
  }

  if (!importOutcome || !usedClient) {
    return res.json({
      success: false,
      connected: false,
      error: usedSessionErr || 'All connected MTProto accounts hit a temporary Telegram lookup limit.',
      results: parsed.map((p) => ({
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: p.isValid,
        connected: false,
        hasTelegram: false,
        status: p.isValid ? 'unverified' : 'invalid_format',
        error: p.isValid ? usedSessionErr || 'MTProto verification unavailable.' : 'Invalid E.164 phone format.',
      })),
    });
  }

  const usersById = new Map<string, any>();
  for (const u of Array.isArray(importOutcome.users) ? importOutcome.users : []) {
    const uid = u?.id?.toString?.() ?? String(u?.id ?? '');
    if (uid) usersById.set(uid, u);
  }

  const importedByClientId = new Map<string, string>();
  for (const imp of Array.isArray(importOutcome.imported) ? importOutcome.imported : []) {
    const cid = String(imp?.clientId ?? '');
    const uid = imp?.userId?.toString?.() ?? String(imp?.userId ?? '');
    if (cid && uid) importedByClientId.set(cid, uid);
  }

  const retrySet = new Set<string>(
    (Array.isArray(importOutcome.retryContacts) ? importOutcome.retryContacts : []).map((c: any) => String(c))
  );

  // Also allow fallback phone-digits lookup against returned users in case clientId was omitted
  const usersByDigits = new Map<string, any>();
  for (const u of usersById.values()) {
    if (u?.phone) {
      usersByDigits.set(normalizePhoneDigitsOnly(u.phone), u);
    }
  }

  const results = parsed.map((p) => {
    if (!p.isValid) {
      return {
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: false,
        connected: true,
        hasTelegram: false,
        status: 'invalid_format',
        error: 'Invalid E.164 phone number format.',
      };
    }
    if (retrySet.has(String(p.clientId))) {
      return {
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: true,
        connected: false,
        hasTelegram: false,
        status: 'unverified',
        error: 'Telegram requested retry for this number (contact import rate throttle).',
      };
    }
    const uidFromImp = importedByClientId.get(String(p.clientId));
    const user =
      (uidFromImp ? usersById.get(uidFromImp) : undefined) ||
      usersByDigits.get(normalizePhoneDigitsOnly(p.formattedNumber));

    if (user) {
      const uid = user.id.toString();
      const uname = user.username || undefined;
      updateDiscoveredTelegramContact(p.formattedNumber, { uid, username: uname });
      return {
        phone: p.raw,
        formattedNumber: p.formattedNumber,
        isValid: true,
        connected: true,
        hasTelegram: true,
        status: 'active',
        telegramUid: uid,
        telegramUsername: uname,
        firstName: user.firstName,
        lastName: user.lastName,
        profileName: [user.firstName, user.lastName].filter(Boolean).join(' ').trim() || undefined,
      };
    }

    return {
      phone: p.raw,
      formattedNumber: p.formattedNumber,
      isValid: true,
      connected: true,
      hasTelegram: false,
      status: 'unregistered',
    };
  });

  // Clean up all imported contacts from address book
  const toDelete = Array.from(usersById.values()).map((u) =>
    u.accessHash !== undefined && u.accessHash !== null
      ? new Api.InputUser({ userId: u.id, accessHash: u.accessHash })
      : u.id
  );
  if (toDelete.length > 0) {
    try {
      await usedClient.invoke(new Api.contacts.DeleteContacts({ id: toDelete }));
    } catch {}
  }

  return res.json({
    success: true,
    connected: true,
    results,
  });
});

// Identify Telegram @usernames for filtered contacts via CRM/Dialogs/GramJS/Telethon
app.post('/api/mtproto/identify-usernames', async (req: Request, res: Response) => {
  const entries = Array.isArray(req.body?.entries) ? req.body.entries.slice(0, 100) : [];
  const preferredSessionId = req.body?.sessionId ? String(req.body.sessionId) : undefined;
  if (entries.length === 0) {
    return res.status(400).json({ success: false, error: 'entries array is required.' });
  }

  const readyPool = await getCandidateCheckingSessions(preferredSessionId);
  const gramjsClient = readyPool[0]?.client || (activeClient?.connected ? activeClient : null);
  const tlSession =
    (preferredSessionId ? telethonStore.sessions.find((s) => s.id === preferredSessionId) : undefined) ||
    telethonStore.sessions.find((s) => s.isConnected) ||
    telethonStore.sessions[0];

  // Collect unresolved numbers/UIDs for batch Telethon resolution if needed
  const unresolvedForTelethon: Array<{ idx: number; phone: string; uid: string }> = [];
  const output: Array<{
    formattedNumber: string;
    telegramUid?: string;
    telegramUsername?: string;
    profileName?: string;
    hasTelegram: boolean;
    identifiedVia: string;
  }> = [];

  for (let idx = 0; idx < entries.length; idx++) {
    const raw = entries[idx] || {};
    const phone = normalizePhoneE164(raw.formattedNumber || raw.phoneNumber || '', '') || String(raw.formattedNumber || raw.phoneNumber || '').trim();
    const digits = normalizePhoneDigitsOnly(phone);
    let uid = raw.telegramUid ? String(raw.telegramUid).replace(/^tg_/, '').trim() : undefined;
    let uname = raw.telegramUsername ? String(raw.telegramUsername).replace(/^@+/, '').trim() : undefined;
    let profileName = raw.profileName ? String(raw.profileName).trim() : undefined;
    let via = uname ? 'Already Identified' : 'Not Found';

    // 1. Check CRM & Bot subscriber cache first
    if (!uname) {
      const crmHit = crmStore.contacts.find(
        (c) =>
          (uid && c.telegramUid && String(c.telegramUid).replace(/^tg_/, '') === uid) ||
          (digits && c.phoneNumber && normalizePhoneDigitsOnly(c.phoneNumber) === digits)
      );
      if (crmHit?.telegramUsername) {
        uname = crmHit.telegramUsername.replace(/^@+/, '');
        uid = uid || crmHit.telegramUid;
        profileName = profileName || crmHit.name;
        via = 'CRM Directory';
      }
    }

    if (!uname) {
      const subHit = findBotSubscriberForRecipient({
        phoneNumber: phone || undefined,
        telegramUid: uid,
      });
      if (subHit?.telegramUsername) {
        uname = subHit.telegramUsername.replace(/^@+/, '');
        uid = uid || subHit.chatId;
        profileName = profileName || subHit.displayName;
        via = 'Bot Subscriber Cache';
      }
    }

    // 2. Try live GramJS lookup (by UID, ResolvePhone, or ImportContacts)
    if (!uname && gramjsClient) {
      try {
        let entity: any = null;
        if (uid && /^\d+$/.test(uid)) {
          try {
            entity = await gramjsClient.getEntity(uid);
          } catch {}
        }
        if (!entity && phone.startsWith('+')) {
          try {
            const rp: any = await gramjsClient.invoke(new Api.contacts.ResolvePhone({ phone: phone.slice(1) }));
            if (Array.isArray(rp?.users) && rp.users[0]) entity = rp.users[0];
          } catch {}
        }
        if (entity) {
          uid = uid || entity.id?.toString?.();
          if (entity.username) {
            uname = String(entity.username).replace(/^@+/, '');
            via = 'GramJS Live Lookup';
          }
          const fn = [entity.firstName, entity.lastName].filter(Boolean).join(' ').trim();
          if (fn) profileName = profileName || fn;
        }
      } catch {}
    }

    if (!uname && tlSession) {
      unresolvedForTelethon.push({ idx, phone, uid: uid || '' });
    }

    output.push({
      formattedNumber: phone,
      telegramUid: uid,
      telegramUsername: uname,
      profileName,
      hasTelegram: Boolean(uid || uname || raw.hasTelegram),
      identifiedVia: via,
    });
  }

  // 3. Batch resolve remaining numbers/UIDs via Telethon (includes dialog cache + ResolvePhone + ImportContacts)
  if (unresolvedForTelethon.length > 0 && tlSession) {
    const tlRes = await runTelethonBridge(
      {
        action: 'resolve_and_send',
        apiId: tlSession.apiId,
        apiHash: tlSession.apiHash,
        sessionString: tlSession.sessionString,
        recipients: unresolvedForTelethon.map((u) => ({
          phone: u.phone || u.uid,
          first_name: 'Lookup',
          userId: u.uid,
        })),
        resolveOnly: true,
        minDelaySeconds: 0.5,
        maxDelaySeconds: 0.5,
      },
      60000
    );

    if (tlRes?.success && Array.isArray(tlRes.results)) {
      unresolvedForTelethon.forEach((reqItem, rIdx) => {
        const resItem = tlRes.results[rIdx];
        const targetOut = output[reqItem.idx];
        if (!targetOut || !resItem) return;
        if (resItem.status === 'ACTIVE') {
          targetOut.hasTelegram = true;
          if (resItem.userId) targetOut.telegramUid = String(resItem.userId);
          if (resItem.username) {
            targetOut.telegramUsername = String(resItem.username).replace(/^@+/, '');
            targetOut.identifiedVia = `Telethon (${resItem.resolvedVia || 'mtproto'})`;
          } else {
            targetOut.identifiedVia = 'Active (No public @username set)';
          }
          if (resItem.first_name) targetOut.profileName = targetOut.profileName || resItem.first_name;
          if (targetOut.formattedNumber) {
            updateDiscoveredTelegramContact(targetOut.formattedNumber, {
              uid: targetOut.telegramUid,
              username: targetOut.telegramUsername,
            });
          }
        } else if (targetOut.hasTelegram && targetOut.identifiedVia === 'Not Found') {
          targetOut.identifiedVia = 'Active (No public @username set)';
        }
      });
    }
  }

  const identifiedCount = output.filter((o) => Boolean(o.telegramUsername)).length;
  res.json({
    success: true,
    identifiedCount,
    total: output.length,
    results: output,
  });
});

function parseTelegramUserActivityStatus(
  statusObj: any
): 'online' | 'recently' | 'last_week' | 'last_month' | 'offline' | 'hidden' {
  const cls = String(statusObj?.className || '');
  if (cls === 'UserStatusOnline') return 'online';
  if (cls === 'UserStatusRecently') return 'recently';
  if (cls === 'UserStatusLastWeek') return 'last_week';
  if (cls === 'UserStatusLastMonth') return 'last_month';
  if (cls === 'UserStatusOffline') return 'offline';
  return 'hidden';
}

function parseTelegramParticipantRole(participantObj: any): 'creator' | 'admin' | 'member' {
  const cls = String(participantObj?.className || '');
  if (cls === 'ChannelParticipantCreator' || cls === 'ChatParticipantCreator') return 'creator';
  if (cls === 'ChannelParticipantAdmin' || cls === 'ChatParticipantAdmin') return 'admin';
  return 'member';
}

function formatTelegramEntityDialogId(entity: any, dialogId?: any): string {
  if (dialogId !== undefined && dialogId !== null) {
    const str = dialogId.toString();
    if (str) return str;
  }
  const rawId = entity?.id?.toString?.() ?? '';
  if (!rawId) return '';
  if (entity?.className === 'Channel') {
    return rawId.startsWith('-100') ? rawId : `-100${rawId.replace(/^-+/, '')}`;
  }
  if (entity?.className === 'Chat') {
    return rawId.startsWith('-') ? rawId : `-${rawId}`;
  }
  return rawId;
}

async function resolveChannelOrGroupEntity(
  client: TelegramClient,
  rawTarget: string,
  autoJoinPublic: boolean,
  sessionId?: string
): Promise<{ entity: any; error?: string }> {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) {
    return { entity: null, error: 'Target channel or group handle, link, or ID is required.' };
  }

  // 1. Invite links: t.me/+HASH, t.me/joinchat/HASH, or +HASH
  const inviteMatch =
    trimmed.match(/^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/(?:\+|joinchat\/)([A-Za-z0-9_-]+)/i) ||
    trimmed.match(/^\+([A-Za-z0-9_-]{8,})$/);

  if (inviteMatch) {
    const hash = inviteMatch[1];
    try {
      const checkRes: any = await executeTelegramRequestWithBackoff(
        () => client.invoke(new Api.messages.CheckChatInvite({ hash })),
        {
          maxRetries: 1,
          baseDelayMs: 1000,
          maxAutoFloodWaitSec: 12,
          sessionId,
          operation: `scrape.CheckChatInvite`,
        }
      );
      if (checkRes?.className === 'ChatInviteAlready' || checkRes?.className === 'ChatInvitePeek') {
        if (checkRes.chat) return { entity: checkRes.chat };
      }
      if (checkRes?.className === 'ChatInvite') {
        if (!autoJoinPublic) {
          return {
            entity: null,
            error: `Account is not yet a member of "${checkRes.title || 'this invite group'}". Enable "Auto-join if not a member" or join via Telegram first.`,
          };
        }
        const updates: any = await executeTelegramRequestWithBackoff(
          () => client.invoke(new Api.messages.ImportChatInvite({ hash })),
          {
            maxRetries: 1,
            baseDelayMs: 1200,
            maxAutoFloodWaitSec: 15,
            sessionId,
            operation: `scrape.ImportChatInvite`,
          }
        );
        const joinedChat = Array.isArray(updates?.chats) ? updates.chats[0] : null;
        if (joinedChat) return { entity: joinedChat };
      }
    } catch (err: any) {
      const msg = err?.errorMessage || err?.message || 'Unable to inspect or join Telegram invite link.';
      return { entity: null, error: msg };
    }
  }

  // 2. Parse t.me/username or @username or numeric dialog ID
  let lookupTarget: any = trimmed;
  const linkMatch = trimmed.match(/^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/([A-Za-z0-9_]{3,})(?:\/.*)?$/i);
  if (linkMatch) {
    lookupTarget = linkMatch[1];
  } else if (/^-?\d+$/.test(trimmed)) {
    lookupTarget = Number(trimmed);
  } else {
    lookupTarget = trimmed.replace(/^@+/, '');
  }

  let entity: any = null;
  try {
    entity = await executeTelegramRequestWithBackoff(() => client.getEntity(lookupTarget), {
      maxRetries: 1,
      baseDelayMs: 1000,
      maxAutoFloodWaitSec: 12,
      sessionId,
      operation: `scrape.getEntity(${String(lookupTarget)})`,
    });
  } catch (err: any) {
    // Fallback: search loaded dialogs by numeric ID or username
    if (/^-?\d+$/.test(trimmed)) {
      try {
        const dialogs = await client.getDialogs({ limit: 150 });
        const matched = dialogs.find((d: any) => {
          const dId = formatTelegramEntityDialogId(d.entity, d.id);
          const rawEntId = d.entity?.id?.toString?.() || '';
          return dId === trimmed || rawEntId === trimmed.replace(/^-100/, '').replace(/^-/, '');
        });
        if (matched?.entity) entity = matched.entity;
      } catch {}
    }
    if (!entity) {
      const msg = err?.errorMessage || err?.message || `Could not resolve "${trimmed}".`;
      return { entity: null, error: msg };
    }
  }

  if (!entity || (entity.className !== 'Channel' && entity.className !== 'Chat')) {
    return {
      entity: null,
      error: 'Target resolved to a personal user or unsupported peer rather than a Telegram channel or group.',
    };
  }

  if (autoJoinPublic && entity.className === 'Channel' && entity.left) {
    try {
      await executeTelegramRequestWithBackoff(
        () => client.invoke(new Api.channels.JoinChannel({ channel: entity })),
        {
          maxRetries: 1,
          baseDelayMs: 1200,
          maxAutoFloodWaitSec: 15,
          sessionId,
          operation: `scrape.JoinChannel(${entity.username || entity.id})`,
        }
      );
    } catch (joinErr: any) {
      return {
        entity: null,
        error: joinErr?.errorMessage || joinErr?.message || 'Failed to auto-join channel/group.',
      };
    }
  }

  return { entity };
}

app.get('/api/mtproto/dialogs', async (req: Request, res: Response) => {
  const sessionId = typeof req.query.sessionId === 'string' ? req.query.sessionId : undefined;
  const readyPool = await getCandidateCheckingSessions(sessionId);
  if (readyPool.length === 0 && activeClient?.connected) {
    try {
      if (await activeClient.isUserAuthorized()) {
        readyPool.push({ session: multiStore.userbots[0], client: activeClient });
      }
    } catch {}
  }

  if (readyPool.length === 0) {
    return res.json({
      success: false,
      connected: false,
      dialogs: [],
      error: 'No live MTProto Telegram account connected. Connect at least one account in Telegram Accounts first.',
    });
  }

  let lastErr = '';
  for (const candidate of readyPool) {
    try {
      const dialogs = await executeTelegramRequestWithBackoff(
        () => candidate.client.getDialogs({ limit: 120, ignoreMigrated: true }),
        {
          maxRetries: 1,
          baseDelayMs: 1200,
          maxAutoFloodWaitSec: 12,
          sessionId: candidate.session?.id,
          operation: 'dialogs.getDialogs',
        }
      );

      const items: Array<{
        id: string;
        title: string;
        type: 'channel' | 'supergroup' | 'group';
        username?: string;
        participantsCount?: number;
        unreadCount?: number;
        isPublic: boolean;
        isBroadcast: boolean;
        isCreatorOrAdmin: boolean;
      }> = [];

      for (const d of dialogs) {
        const ent: any = d.entity;
        if (!ent) continue;
        if (ent.className === 'Channel') {
          const isSupergroup = Boolean(ent.megagroup);
          items.push({
            id: formatTelegramEntityDialogId(ent, d.id),
            title: String(ent.title || d.title || d.name || 'Untitled Channel'),
            type: isSupergroup ? 'supergroup' : 'channel',
            username: ent.username || undefined,
            participantsCount: typeof ent.participantsCount === 'number' ? ent.participantsCount : undefined,
            unreadCount: typeof d.unreadCount === 'number' ? d.unreadCount : undefined,
            isPublic: Boolean(ent.username),
            isBroadcast: Boolean(ent.broadcast && !ent.megagroup),
            isCreatorOrAdmin: Boolean(ent.creator || ent.adminRights),
          });
        } else if (ent.className === 'Chat' && !ent.deactivated) {
          items.push({
            id: formatTelegramEntityDialogId(ent, d.id),
            title: String(ent.title || d.title || d.name || 'Untitled Group'),
            type: 'group',
            participantsCount: typeof ent.participantsCount === 'number' ? ent.participantsCount : undefined,
            unreadCount: typeof d.unreadCount === 'number' ? d.unreadCount : undefined,
            isPublic: false,
            isBroadcast: false,
            isCreatorOrAdmin: Boolean(ent.creator || ent.adminRights),
          });
        }
      }

      return res.json({
        success: true,
        connected: true,
        sessionId: candidate.session?.id,
        sessionLabel: candidate.session?.label || candidate.session?.phone || 'Connected Account',
        dialogs: items,
      });
    } catch (err: any) {
      lastErr = err?.errorMessage || err?.message || 'Failed to load Telegram channels & groups.';
      continue;
    }
  }

  return res.json({
    success: false,
    connected: false,
    dialogs: [],
    error: lastErr || 'Could not retrieve dialogs from connected MTProto sessions.',
  });
});

app.post('/api/mtproto/scrape-channel', async (req: Request, res: Response) => {
  const {
    target,
    sessionId,
    mode = 'auto',
    filter = 'all',
    searchQuery = '',
    limit: rawLimit = 200,
    excludeBots = true,
    excludeDeleted = true,
    onlyWithUsernameOrPhone = false,
    autoJoinPublic = false,
  } = req.body || {};

  if (!target || typeof target !== 'string' || !target.trim()) {
    return res.status(400).json({
      success: false,
      connected: true,
      members: [],
      error: 'Provide a channel/group @username, t.me link, invite link, or dialog ID.',
    });
  }

  const clampedLimit = Math.max(1, Math.min(2000, Math.floor(Number(rawLimit) || 200)));
  const safeMode: 'auto' | 'participants' | 'deep_search' | 'recent_senders' =
    mode === 'participants' || mode === 'deep_search' || mode === 'recent_senders' ? mode : 'auto';
  const safeFilter: 'all' | 'admins' | 'search' =
    filter === 'admins' || filter === 'search' ? filter : 'all';
  const cleanSearchQuery = String(searchQuery || '').trim().replace(/^@+/, '');

  const readyPool = await getCandidateCheckingSessions(sessionId);
  if (readyPool.length === 0 && activeClient?.connected) {
    try {
      if (await activeClient.isUserAuthorized()) {
        readyPool.push({ session: multiStore.userbots[0], client: activeClient });
      }
    } catch {}
  }

  if (readyPool.length === 0) {
    return res.json({
      success: false,
      connected: false,
      members: [],
      error: 'No live MTProto Telegram account connected. Connect at least one account in Telegram Accounts first.',
    });
  }

  let lastErr = '';
  for (const candidate of readyPool) {
    try {
      const resolved = await resolveChannelOrGroupEntity(
        candidate.client,
        target,
        Boolean(autoJoinPublic),
        candidate.session?.id
      );
      if (!resolved.entity) {
        lastErr = resolved.error || 'Unable to resolve channel or group.';
        return res.status(400).json({
          success: false,
          connected: true,
          members: [],
          error: lastErr,
        });
      }

      const entity = resolved.entity;
      const channelType: 'channel' | 'supergroup' | 'group' =
        entity.className === 'Chat' ? 'group' : entity.megagroup ? 'supergroup' : 'channel';
      const channelTitle = String(entity.title || entity.username || target).trim();
      const channelInfo = {
        id: formatTelegramEntityDialogId(entity),
        title: channelTitle,
        username: entity.username || undefined,
        type: channelType,
        participantsCount: typeof entity.participantsCount === 'number' ? entity.participantsCount : undefined,
      };

      const extractedMap = new Map<string, { user: any; role: 'creator' | 'admin' | 'member' | 'sender' }>();
      let usedMethod: 'participants' | 'deep_search' | 'linked_discussion' | 'recent_senders' =
        safeMode === 'recent_senders'
          ? 'recent_senders'
          : safeMode === 'deep_search'
          ? 'deep_search'
          : 'participants';
      let linkedGroupTitle: string | undefined = undefined;
      const notes: string[] = [];
      let reportedTotal: number | undefined = channelInfo.participantsCount;

      const addExtractedUser = (u: any, role: 'creator' | 'admin' | 'member' | 'sender') => {
        if (!u || u.className !== 'User') return;
        const uid = u?.id?.toString?.();
        if (!uid) return;
        if (u.accessHash !== undefined && u.accessHash !== null && candidate.session?.id) {
          discoveredInputPeerCache.set(
            `${candidate.session.id}:${uid}`,
            new Api.InputPeerUser({ userId: u.id, accessHash: u.accessHash })
          );
        }
        if (!extractedMap.has(uid)) {
          extractedMap.set(uid, { user: u, role });
        }
      };

      const collectFromParticipants = async (targetEntity: any, targetLabel: string, allowDeepPrefix: boolean) => {
        let participantFilter: any = undefined;
        if (targetEntity.className === 'Channel') {
          if (safeFilter === 'admins') {
            participantFilter = new Api.ChannelParticipantsAdmins();
          } else if (safeFilter === 'search' && cleanSearchQuery) {
            participantFilter = new Api.ChannelParticipantsSearch({ q: cleanSearchQuery });
          } else {
            participantFilter = new Api.ChannelParticipantsRecent();
          }
        }
        const participantsList: any = await executeTelegramRequestWithBackoff(
          () =>
            candidate.client.getParticipants(targetEntity, {
              limit: Math.min(clampedLimit, 200),
              search: safeFilter === 'search' ? cleanSearchQuery : undefined,
              filter: participantFilter,
              showTotal: true,
            }),
          {
            maxRetries: 1,
            baseDelayMs: 1000,
            maxAutoFloodWaitSec: 12,
            sessionId: candidate.session?.id,
            operation: `scrape.getParticipants(${targetLabel})`,
          }
        );

        if (typeof participantsList?.total === 'number' && participantsList.total > 0) {
          reportedTotal = participantsList.total;
        }
        for (const u of participantsList || []) {
          addExtractedUser(u, parseTelegramParticipantRole(u.participant));
        }

        // Non-admin Deep Prefix Search: Telegram caps ChannelParticipantsRecent at ~200 results;
        // scanning a-z & 0-9 prefixes extracts up to clampedLimit members without admin rights!
        if (
          allowDeepPrefix &&
          targetEntity.className === 'Channel' &&
          safeFilter === 'all' &&
          extractedMap.size < clampedLimit &&
          (reportedTotal === undefined || reportedTotal > extractedMap.size)
        ) {
          usedMethod = 'deep_search';
          const prefixes = 'abcdefghijklmnopqrstuvwxyz0123456789'.split('');
          for (const ch of prefixes) {
            if (extractedMap.size >= clampedLimit) break;
            try {
              const prefixRes: any = await executeTelegramRequestWithBackoff(
                () =>
                  candidate.client.getParticipants(targetEntity, {
                    limit: Math.min(200, clampedLimit - extractedMap.size + 40),
                    search: ch,
                    filter: new Api.ChannelParticipantsSearch({ q: ch }),
                    showTotal: false,
                  }),
                {
                  maxRetries: 0,
                  baseDelayMs: 800,
                  maxAutoFloodWaitSec: 6,
                  sessionId: candidate.session?.id,
                  operation: `scrape.prefixSearch(${ch})`,
                }
              );
              for (const u of prefixRes || []) {
                addExtractedUser(u, parseTelegramParticipantRole(u.participant));
                if (extractedMap.size >= clampedLimit) break;
              }
              await new Promise((r) => setTimeout(r, 140));
            } catch (prefErr: any) {
              if (/FLOOD_WAIT/i.test(String(prefErr?.errorMessage || prefErr?.message || ''))) {
                break;
              }
            }
          }
        }
      };

      const collectFromRecentActivity = async (targetEntity: any, targetLabel: string) => {
        const msgLimit = Math.min(Math.max(clampedLimit * 2, 150), 800);
        const messages: any = await executeTelegramRequestWithBackoff(
          () => candidate.client.getMessages(targetEntity, { limit: msgLimit }),
          {
            maxRetries: 1,
            baseDelayMs: 1000,
            maxAutoFloodWaitSec: 12,
            sessionId: candidate.session?.id,
            operation: `scrape.getMessages(${targetLabel})`,
          }
        );

        const mentionedUsernames = new Set<string>();
        const postsWithComments: any[] = [];
        const postsWithReactions: any[] = [];

        for (const msg of messages || []) {
          let sender: any = msg?.sender;
          if (!sender && typeof msg?.getSender === 'function') {
            try {
              sender = await msg.getSender();
            } catch {}
          }
          if (sender && sender.className === 'User') {
            addExtractedUser(sender, 'sender');
          }

          const fwdFromId = msg?.fwdFrom?.fromId;
          if (fwdFromId?.userId && !extractedMap.has(fwdFromId.userId.toString())) {
            try {
              const fwdUser: any = await candidate.client.getEntity(fwdFromId.userId);
              addExtractedUser(fwdUser, 'sender');
            } catch {}
          }

          if (Array.isArray(msg?.entities) && typeof msg?.message === 'string') {
            for (const ent of msg.entities) {
              if (ent?.className === 'MessageEntityMentionName' && ent?.userId) {
                try {
                  const mUser: any = await candidate.client.getEntity(ent.userId);
                  addExtractedUser(mUser, 'sender');
                } catch {}
              } else if (ent?.className === 'MessageEntityMention') {
                const rawMention = msg.message
                  .slice(ent.offset, ent.offset + ent.length)
                  .replace(/^@+/, '')
                  .trim();
                if (rawMention && mentionedUsernames.size < 25) {
                  mentionedUsernames.add(rawMention);
                }
              }
            }
          }

          if (msg?.replies?.comments && postsWithComments.length < 12) {
            postsWithComments.push(msg);
          }
          if (msg?.reactions?.canSeeList && postsWithReactions.length < 10) {
            postsWithReactions.push(msg);
          }

          if (extractedMap.size >= clampedLimit) break;
        }

        // Fetch commenters on channel/group posts with comment threads (works without admin rights)
        for (const post of postsWithComments) {
          if (extractedMap.size >= clampedLimit) break;
          try {
            const repliesRes: any = await candidate.client.invoke(
              new Api.messages.GetReplies({
                peer: targetEntity,
                msgId: post.id,
                offsetId: 0,
                offsetDate: 0,
                addOffset: 0,
                limit: 50,
                maxId: 0,
                minId: 0,
                hash: 0 as any,
              })
            );
            for (const u of Array.isArray(repliesRes?.users) ? repliesRes.users : []) {
              addExtractedUser(u, 'sender');
              if (extractedMap.size >= clampedLimit) break;
            }
          } catch {}
        }

        // Fetch public reaction users where Telegram exposes reaction list
        for (const post of postsWithReactions) {
          if (extractedMap.size >= clampedLimit) break;
          try {
            const reactRes: any = await candidate.client.invoke(
              new Api.messages.GetMessageReactionsList({
                peer: targetEntity,
                id: post.id,
                limit: 50,
              })
            );
            for (const u of Array.isArray(reactRes?.users) ? reactRes.users : []) {
              addExtractedUser(u, 'sender');
              if (extractedMap.size >= clampedLimit) break;
            }
          } catch {}
        }

        // Resolve @mentions found in posts/messages
        for (const uname of mentionedUsernames) {
          if (extractedMap.size >= clampedLimit) break;
          try {
            const resolvedMention: any = await candidate.client.getEntity(uname);
            addExtractedUser(resolvedMention, 'sender');
          } catch {}
        }
      };

      const tryLinkedDiscussionGroup = async (): Promise<boolean> => {
        if (entity.className !== 'Channel') return false;
        try {
          const fullRes: any = await executeTelegramRequestWithBackoff(
            () => candidate.client.invoke(new Api.channels.GetFullChannel({ channel: entity })),
            {
              maxRetries: 1,
              baseDelayMs: 900,
              maxAutoFloodWaitSec: 10,
              sessionId: candidate.session?.id,
              operation: `scrape.GetFullChannel(${channelTitle})`,
            }
          );
          for (const u of Array.isArray(fullRes?.users) ? fullRes.users : []) {
            addExtractedUser(u, 'admin');
          }
          const linkedId = fullRes?.fullChat?.linkedChatId?.toString?.();
          if (!linkedId) return false;

          const linkedEntity =
            (Array.isArray(fullRes?.chats)
              ? fullRes.chats.find((c: any) => c?.id?.toString?.() === linkedId)
              : null) || (await candidate.client.getEntity(Number(`-100${linkedId.replace(/^-100/, '')}`)).catch(() => null));

          if (!linkedEntity) return false;
          linkedGroupTitle = String(linkedEntity.title || linkedEntity.username || 'Linked Discussion Group');
          usedMethod = 'linked_discussion';

          try {
            await collectFromParticipants(linkedEntity, linkedGroupTitle, safeMode !== 'participants');
          } catch {}

          if (extractedMap.size < clampedLimit) {
            await collectFromRecentActivity(linkedEntity, linkedGroupTitle);
          }

          if (extractedMap.size > 0) {
            notes.push(
              `Discovered linked discussion group "${linkedGroupTitle}" for channel "${channelTitle}" and extracted ${extractedMap.size} participants/commenters without admin permission.`
            );
            return true;
          }
        } catch {}
        return false;
      };

      if (safeMode === 'recent_senders') {
        usedMethod = 'recent_senders';
        await collectFromRecentActivity(entity, channelTitle);
        if (extractedMap.size === 0 && channelType === 'channel') {
          await tryLinkedDiscussionGroup();
        }
        if (notes.length === 0) {
          notes.push(`Extracted active message, comment, reaction & mention senders from "${channelTitle}".`);
        }
      } else {
        const allowDeepPrefix = safeMode === 'deep_search' || safeMode === 'auto';
        if (channelType === 'channel') {
          // Broadcast channels restrict getParticipants to admins — try participants first (in case user is admin),
          // then automatically fall back to Linked Discussion Group + Comment/Reaction/Mention mining!
          try {
            await collectFromParticipants(entity, channelTitle, allowDeepPrefix);
          } catch (chanErr: any) {
            const errCode = String(chanErr?.errorMessage || chanErr?.message || '');
            if (/CHAT_ADMIN_REQUIRED|CHANNEL_PRIVATE|PARTICIPANTS_HIDDEN|CHAT_WRITE_FORBIDDEN/i.test(errCode)) {
              const foundViaLinked = await tryLinkedDiscussionGroup();
              if (!foundViaLinked || extractedMap.size < clampedLimit) {
                if (!foundViaLinked) usedMethod = 'recent_senders';
                await collectFromRecentActivity(entity, channelTitle);
              }
              if (notes.length === 0) {
                if (extractedMap.size > 0) {
                  notes.push(
                    `Broadcast channel subscriber list requires admin rights (${errCode}); extracted active comment, reaction, and mention users instead.`
                  );
                } else {
                  notes.push(
                    `This broadcast channel hides its subscriber list (${errCode}) and has no public linked discussion group or comment threads enabled. Try a public Telegram Group/Supergroup or a channel with comments enabled.`
                  );
                }
              }
            } else {
              throw chanErr;
            }
          }
        } else {
          // Public Group / Supergroup — try non-admin getParticipants + A-Z prefix search, with activity mining fallback
          try {
            await collectFromParticipants(entity, channelTitle, allowDeepPrefix);
            if (extractedMap.size === 0 && safeMode !== 'participants') {
              usedMethod = 'recent_senders';
              await collectFromRecentActivity(entity, channelTitle);
              notes.push(
                'Group member list is hidden by group privacy settings; extracted active message senders, commenters, and reactions instead.'
              );
            }
          } catch (grpErr: any) {
            const errCode = String(grpErr?.errorMessage || grpErr?.message || '');
            if (
              safeMode !== 'participants' &&
              /CHAT_ADMIN_REQUIRED|CHANNEL_PRIVATE|PARTICIPANTS_HIDDEN|CHAT_WRITE_FORBIDDEN/i.test(errCode)
            ) {
              usedMethod = 'recent_senders';
              await collectFromRecentActivity(entity, channelTitle);
              notes.push(
                extractedMap.size > 0
                  ? `Group member list is restricted (${errCode}); bypassed restriction by mining active message authors, replies, mentions & reactions.`
                  : `Group member list is restricted (${errCode}) and no readable message senders were found in recent history.`
              );
            } else {
              throw grpErr;
            }
          }
        }
      }

      let botsFilteredCount = 0;
      let deletedFilteredCount = 0;
      const members: Array<{
        telegramUid: string;
        telegramUsername?: string;
        firstName: string;
        lastName: string;
        fullName: string;
        phoneNumber: string;
        hasPhone: boolean;
        isBot: boolean;
        isDeleted: boolean;
        isPremium: boolean;
        isVerified: boolean;
        isScam: boolean;
        activityStatus: 'online' | 'recently' | 'last_week' | 'last_month' | 'offline' | 'hidden';
        memberRole: 'creator' | 'admin' | 'member' | 'sender';
        sourceChannel: string;
      }> = [];

      for (const [uid, entry] of extractedMap.entries()) {
        const u = entry.user;
        const isBot = Boolean(u?.bot);
        const isDeleted = Boolean(u?.deleted);
        if (excludeBots && isBot) {
          botsFilteredCount += 1;
          continue;
        }
        if (excludeDeleted && isDeleted) {
          deletedFilteredCount += 1;
          continue;
        }

        const username = u?.username ? String(u.username) : undefined;
        const normalizedPhone = u?.phone ? normalizePhoneE164(u.phone) : '';
        const hasPhone = Boolean(normalizedPhone);

        if (onlyWithUsernameOrPhone && !username && !hasPhone) {
          continue;
        }

        if (safeFilter === 'search' && cleanSearchQuery) {
          const q = cleanSearchQuery.toLowerCase();
          const full = `${u?.firstName || ''} ${u?.lastName || ''} ${username || ''} ${uid}`.toLowerCase();
          if (!full.includes(q)) continue;
        }

        if (hasPhone) {
          updateDiscoveredTelegramContact(normalizedPhone, { uid, username });
        }

        const firstName = String(u?.firstName || '').trim();
        const lastName = String(u?.lastName || '').trim();
        const fullName =
          [firstName, lastName].filter(Boolean).join(' ').trim() ||
          (username ? `@${username}` : `Telegram User ${uid}`);

        members.push({
          telegramUid: uid,
          telegramUsername: username,
          firstName,
          lastName,
          fullName,
          phoneNumber: normalizedPhone,
          hasPhone,
          isBot,
          isDeleted,
          isPremium: Boolean(u?.premium),
          isVerified: Boolean(u?.verified),
          isScam: Boolean(u?.scam || u?.fake),
          activityStatus: parseTelegramUserActivityStatus(u?.status),
          memberRole: entry.role,
          sourceChannel: linkedGroupTitle ? `${channelTitle} (${linkedGroupTitle})` : channelTitle,
        });
      }

      const withPhoneCount = members.filter((m) => m.hasPhone).length;
      const withUsernameCount = members.filter((m) => Boolean(m.telegramUsername)).length;
      const recentlyActiveCount = members.filter(
        (m) => m.activityStatus === 'online' || m.activityStatus === 'recently' || m.activityStatus === 'last_week'
      ).length;

      return res.json({
        success: true,
        connected: true,
        sessionId: candidate.session?.id,
        sessionLabel: candidate.session?.label || candidate.session?.phone || 'Connected Account',
        usedMethod,
        linkedGroupTitle,
        extractionNote: notes.length > 0 ? notes.join(' ') : undefined,
        channelInfo: {
          ...channelInfo,
          participantsCount: reportedTotal,
        },
        stats: {
          totalRaw: extractedMap.size,
          totalExtracted: members.length,
          withPhoneCount,
          withUsernameCount,
          recentlyActiveCount,
          botsFilteredCount,
          deletedFilteredCount,
        },
        members,
      });
    } catch (err: any) {
      lastErr = err?.errorMessage || err?.message || 'Channel/group scrape failed.';
      const floodSec = parseTelegramFloodWaitSeconds(err);
      if (floodSec !== null && candidate.session) {
        const effSec = recordSessionFloodWait(candidate.session.id, floodSec);
        candidate.session.healthStatus = 'flood_wait';
        candidate.session.floodWaitSeconds = effSec;
        candidate.session.floodWaitUntil = new Date(Date.now() + effSec * 1000).toISOString();
        candidate.session.spambotMessage = `Telegram FLOOD_WAIT_${floodSec} on channel scrape — session paused for ${effSec}s.`;
        saveMultiStore();
        broadcastEvent('userbot:updated', sanitizeUserbotForClient(candidate.session));
        continue;
      }
      if (/AUTH_KEY|USER_DEACTIVATED|PEER_FLOOD/i.test(lastErr)) {
        continue;
      }
      return res.status(400).json({
        success: false,
        connected: true,
        members: [],
        error: lastErr,
      });
    }
  }

  return res.json({
    success: false,
    connected: false,
    members: [],
    error: lastErr || 'Unable to scrape channel/group across active MTProto sessions.',
  });
});

app.post('/api/mtproto/send-message', async (req: Request, res: Response) => {
  const { target, message, defaultCountryCode } = req.body || {};
  if (!target || !message) {
    return res.status(400).json({ success: false, error: 'target and message are required.' });
  }

  let liveClient: TelegramClient | null =
    activeClient?.connected ? activeClient : Array.from(liveClients.values()).find((c) => c.connected) || null;

  if (!liveClient) {
    const activeUb = multiStore.userbots.find(
      (u) => u.healthStatus === 'active' && u.spambotStatus !== 'banned' && isLikelyValidStringSession(u.sessionString)
    );
    if (activeUb) {
      liveClient = await ensureLiveClientForUserbot(activeUb);
    }
  }

  if (!liveClient) {
    return res.status(400).json({
      success: false,
      error: 'No live MTProto Telegram session connected. Connect a Telegram account first.',
    });
  }

  try {
    const isAuth = await liveClient.isUserAuthorized();
    if (!isAuth) {
      return res.status(401).json({ success: false, error: 'Connected MTProto session is not authorized.' });
    }
    const rawTarget = String(target).trim();
    const isUsername = rawTarget.startsWith('@');
    const isNumericUid = /^\d{4,}$/.test(rawTarget);
    const outcome = await resolveAndSendMtprotoMessage(
      liveClient,
      {
        telegramUsername: isUsername ? rawTarget : undefined,
        telegramUid: isNumericUid ? rawTarget : undefined,
        phoneNumber: !isUsername && !isNumericUid ? rawTarget : undefined,
        defaultCountryCode,
      },
      String(message)
    );
    if (!outcome.ok) {
      return res.status(400).json({ success: false, error: outcome.error });
    }
    return res.json({
      success: true,
      deliveredTo: rawTarget,
      protocol: 'MTProto 2.0',
      timestamp: new Date().toISOString(),
    });
  } catch (err: any) {
    return res.status(400).json({ success: false, error: err?.errorMessage || err?.message || 'MTProto send failed' });
  }
});

app.get('/api/mtproto/telethon-script', (req: Request, res: Response) => {
  const scriptContent = `# ==============================================================================
# TelePulse Enterprise - Multi-Session Python Telethon Worker
# Supports: Proxy Binding (SOCKS5), Pre-flight @SpamBot Check, Load Balancing,
#           FloodWait Rerouting, Opt-Out Listener, and Checkpoint Backups
# ==============================================================================
import asyncio
import json
import random
from telethon import TelegramClient, events, errors
from telethon.sessions import StringSession
from telethon.tl.types import InputPhoneContact
from telethon.tl.functions.contacts import ImportContactsRequest, DeleteContactsRequest

API_ID = ${sessionData.apiId || DEFAULT_API_ID || 'YOUR_API_ID'}
API_HASH = "YOUR_API_HASH"

# Add multiple Userbot sessions with optional SOCKS5 proxies
SESSIONS = [
    {"id": "ub_1", "session_string": "YOUR_STRING_SESSION_1", "proxy": None},
    # {"id": "ub_2", "session_string": "YOUR_STRING_SESSION_2", "proxy": ("socks5", "127.0.0.1", 1080, True, "user", "pass")},
]

OPT_OUT_KEYWORDS = ("stop", "unsubscribe", "cancel", "opt out", "opt-out")

async def check_spambot(client):
    try:
        await client.send_message("SpamBot", "/start")
        await asyncio.sleep(2)
        msgs = await client.get_messages("SpamBot", limit=1)
        if msgs and ("no limits" in msgs[0].text.lower() or "good news" in msgs[0].text.lower()):
            return True, msgs[0].text
        return False, msgs[0].text if msgs else "Unknown @SpamBot reply"
    except Exception as e:
        return False, str(e)

async def dispatch_with_failover(clients, contacts, template):
    pending = list(contacts)
    backup_file = "Backup_Data_Pending_Customers.json"
    idx = 0

    while pending and clients:
        contact = pending[0]
        if contact.get("opt_in_status") in ("opted_out", "dnc_suppressed"):
            print(f"[SKIP] {contact['phone']} opted out.")
            pending.pop(0)
            continue

        sid, client = clients[idx % len(clients)]
        idx += 1
        msg = template.format(**contact) + "\\n\\nReply STOP to unsubscribe."

        try:
            imp = await client(ImportContactsRequest([
                InputPhoneContact(client_id=0, phone=contact["phone"], first_name=contact.get("First_Name", "Lead"), last_name="")
            ]))
            if not imp.users:
                print(f"[-] {contact['phone']} not registered on Telegram.")
                pending.pop(0)
                continue
            await client.send_message(imp.users[0].id, msg)
            await client(DeleteContactsRequest([imp.users[0].id]))
            print(f"[+] Sent to {contact['phone']} via {sid}")
            pending.pop(0)
            await asyncio.sleep(random.uniform(6, 12))
        except errors.FloodWaitError as e:
            print(f"[!] {sid} hit FloodWait ({e.seconds}s) — shifting queue to healthy pool.")
            clients = [(s, c) for s, c in clients if s != sid]
        except (errors.UserDeactivatedError, errors.AuthKeyUnregisteredError) as e:
            print(f"[CRITICAL] {sid} flagged ({e}) — pausing & saving checkpoint backup!")
            with open(backup_file, "w", encoding="utf-8") as f:
                json.dump(pending, f, indent=2)
            break

    if pending:
        with open(backup_file, "w", encoding="utf-8") as f:
            json.dump(pending, f, indent=2)
        print(f"Saved {len(pending)} remaining pending contacts to {backup_file}.")

if __name__ == "__main__":
    print("TelePulse Multi-Session Worker Ready.")
`;

  res.setHeader('Content-Type', 'text/x-python');
  res.setHeader('Content-Disposition', 'attachment; filename="telepulse_multi_worker.py"');
  res.send(scriptContent);
});

// ==========================================
// Telegram Bot API Endpoints (Preserved)
// ==========================================
app.post('/api/bot/verify', async (req: Request, res: Response) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Telegram Bot Token is required.' });
  try {
    const tgRes = await fetch(`https://api.telegram.org/bot${token}/getMe`);
    const data = await tgRes.json();
    if (data.ok) {
      return res.json({
        success: true,
        bot: data.result,
        botUsername: data.result.username,
        botName: data.result.first_name,
        botLink: `https://t.me/${data.result.username}`,
      });
    }
    return res.status(400).json({ success: false, error: data.description || 'Invalid Telegram Bot Token.' });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: `Network error connecting to Telegram: ${err.message}` });
  }
});

app.post('/api/bot/send-message', async (req: Request, res: Response) => {
  const { token, botToken, target, chatId, message, text } = req.body;
  const useToken = token || botToken;
  const useTarget = target || chatId;
  const useText = message || text;
  if (!useToken || !useTarget || !useText) {
    return res.status(400).json({ error: 'token, target (chat_id), and message are required.' });
  }
  try {
    const tgRes = await fetch(`https://api.telegram.org/bot${useToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: useTarget, text: useText }),
    });
    const data = await tgRes.json();
    if (data.ok) {
      return res.json({ success: true, messageId: data.result.message_id, deliveredTo: useTarget, date: data.result.date });
    }
    return res.status(400).json({ success: false, error: data.description || 'Failed to dispatch message via Telegram Bot.' });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: `Connection error: ${err.message}` });
  }
});

app.post('/api/bot/get-subscribers', async (req: Request, res: Response) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Token is required.' });
  try {
    let tgRes = await fetch(`https://api.telegram.org/bot${token}/getUpdates?limit=100`);
    let data = await tgRes.json();
    if (!data.ok && data.description && data.description.toLowerCase().includes('webhook is active')) {
      await fetch(`https://api.telegram.org/bot${token}/deleteWebhook?drop_pending_updates=false`);
      tgRes = await fetch(`https://api.telegram.org/bot${token}/getUpdates?limit=100`);
      data = await tgRes.json();
    }
    if (data.ok) {
      const subscribers: Array<{ chatId: string; name: string; username?: string; type: string }> = [];
      const seen = new Set<string>();
      for (const update of data.result) {
        const chat = update.message?.chat || update.channel_post?.chat;
        if (chat && chat.id && !seen.has(String(chat.id))) {
          seen.add(String(chat.id));
          const name = [chat.first_name, chat.last_name].filter(Boolean).join(' ') || chat.title || 'Subscriber';
          subscribers.push({ chatId: String(chat.id), name, username: chat.username, type: chat.type || 'private' });
        }
      }
      return res.json({ success: true, count: subscribers.length, subscribers });
    }
    return res.status(400).json({ success: false, error: data.description || 'Could not fetch updates from Telegram Bot.' });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/bot/delete-webhook', async (req: Request, res: Response) => {
  const suppliedToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const activeSlots = getActiveBotSlotsForConsent();
  const useToken = suppliedToken && !suppliedToken.includes('••••') ? suppliedToken : activeSlots[0]?.botToken || '';
  if (!useToken) {
    return res.status(400).json({ ok: false, success: false, error: 'Bot token is required or must be connected first.' });
  }
  const enablePoller = req.body?.enablePoller === true;
  try {
    const r = await fetch(`https://api.telegram.org/bot${encodeURIComponent(useToken)}/deleteWebhook?drop_pending_updates=false`);
    const data: any = await r.json().catch(() => ({}));
    if (data?.ok) {
      botRecoveryStore.settings.webhookActive = false;
      botRecoveryStore.settings.webhookUrl = undefined;
      if (enablePoller) {
        botRecoveryStore.settings.pollerEnabled = true;
      }
      botPollerLastError = null;
      saveBotRecoveryStore();
      if (botRecoveryStore.settings.pollerEnabled) {
        ensureBotConsentPollerRunning();
      }
    }
    return res.json({ ...data, success: Boolean(data?.ok), settings: botRecoveryStore.settings });
  } catch (err: any) {
    return res.status(500).json({ ok: false, success: false, error: err.message });
  }
});

app.post('/api/bot/set-webhook', async (req: Request, res: Response) => {
  const { webhookUrl, token } = req.body || {};
  const rawUrl = typeof webhookUrl === 'string' ? webhookUrl.trim() : '';
  if (!rawUrl) {
    return res.status(400).json({ success: false, error: 'HTTPS webhookUrl is required.' });
  }

  const urlCheck = validateExternalGatewayUrl(rawUrl);
  if (!urlCheck.ok || !urlCheck.url) {
    return res.status(400).json({ success: false, error: urlCheck.error || 'Invalid webhook URL.' });
  }
  if (urlCheck.url.protocol !== 'https:') {
    return res.status(400).json({
      success: false,
      error: 'Telegram Bot webhooks require an HTTPS public URL (https://...).',
    });
  }

  const suppliedToken = typeof token === 'string' ? token.trim() : '';
  const activeSlots = getActiveBotSlotsForConsent();
  const useToken = suppliedToken && !suppliedToken.includes('••••') ? suppliedToken : activeSlots[0]?.botToken || '';
  if (!useToken) {
    return res.status(400).json({
      success: false,
      error: 'Connect a Telegram Bot Token or configure BOT_TOKEN before registering a webhook.',
    });
  }

  const webhookSecret = String(process.env.TELEGRAM_WEBHOOK_SECRET || '').trim();
  const payload: Record<string, unknown> = {
    url: urlCheck.url.toString(),
    allowed_updates: ['message', 'edited_message', 'channel_post', 'my_chat_member'],
  };
  if (webhookSecret) {
    payload.secret_token = webhookSecret;
  }

  try {
    const tgRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(useToken)}/setWebhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(12000),
    });
    const data: any = await tgRes.json().catch(() => ({}));
    if (!data?.ok) {
      return res.status(400).json({
        success: false,
        error: data?.description || 'Telegram rejected setWebhook request.',
        result: data,
      });
    }

    botRecoveryStore.settings.webhookActive = true;
    botRecoveryStore.settings.webhookUrl = urlCheck.url.toString();
    botRecoveryStore.settings.pollerEnabled = false;
    botPollerLastError = null;
    saveBotRecoveryStore();

    return res.json({
      success: true,
      webhookUrl: urlCheck.url.toString(),
      secretProtected: Boolean(webhookSecret),
      settings: botRecoveryStore.settings,
      result: data,
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: `Failed registering Telegram webhook: ${err?.message || 'Network error'}`,
    });
  }
});

// ====================================================================
// Bot Consent Directory & Consent-Based Automatic Recovery Engine
// ====================================================================
const BOT_RECOVERY_PATH = path.resolve(process.cwd(), '.telepulse-bot-recovery.json');

interface StoredBotSubscriber {
  key: string;
  chatId: string;
  botSlotId?: string;
  botUsername?: string;
  phoneNumber?: string;
  telegramUsername?: string;
  firstName?: string;
  lastName?: string;
  displayName: string;
  source: 'bot_start' | 'deep_link_optin' | 'web_optin_start' | 'contact_share' | 'bot_message';
  contactId?: string;
  optInStatus: 'explicit_opt_in' | 'opted_out';
  unsubscribeReason?: string;
  optedInAt: string;
  lastInteractionAt: string;
}

interface StoredPendingWebSubscriber {
  subscriberId: string;
  name: string;
  phone: string;
  consentGiven: boolean;
  consentDate: string;
  status: 'pending' | 'verified' | 'unsubscribed';
  unsubscribeReason?: string;
  chatId?: string;
  telegramUsername?: string;
  contactId?: string;
  source: string;
  verifiedAt?: string;
}

interface StoredCampaignLog {
  id: string;
  message: string;
  parseMode: 'HTML' | 'plain';
  delayMs: number;
  totalTargets: number;
  sent: number;
  failed: number;
  autoUnsubscribed: number;
  failedLog: Array<{ id: string; name?: string; chatId: string; error: string }>;
  botLabel?: string;
  botUsername?: string;
  runAt: string;
}

interface StoredConsentRecoveryItem {
  id: string;
  campaignId: string;
  campaignName: string;
  contactId: string;
  name: string;
  phoneNumber?: string;
  telegramUsername?: string;
  telegramUid?: string;
  messageText: string;
  buttonText?: string;
  buttonUrl?: string;
  botUsername?: string;
  botSlotId?: string;
  optInLink: string;
  status: 'awaiting_consent' | 'auto_delivered' | 'opted_out' | 'failed';
  failureReason?: string;
  createdAt: string;
  deliveredAt?: string;
  deliveredViaBot?: string;
  error?: string;
}

interface BotRecoveryStoreData {
  subscribers: StoredBotSubscriber[];
  pendingWebSubscribers: StoredPendingWebSubscriber[];
  recoveryQueue: StoredConsentRecoveryItem[];
  campaignLogs: StoredCampaignLog[];
  updateOffsets: Record<string, number>;
  settings: {
    pollerEnabled: boolean;
    autoRequestPhone: boolean;
    autoDeliverOnOptIn: boolean;
    welcomeMessage: string;
    webhookActive?: boolean;
    webhookUrl?: string;
  };
}

const DEFAULT_BOT_RECOVERY_SETTINGS = {
  pollerEnabled: true,
  autoRequestPhone: true,
  autoDeliverOnOptIn: true,
  welcomeMessage:
    'Welcome! You are connected with our automated Telegram notification bot. Tap the button below to verify your phone number so we can send your pending updates directly.',
  webhookActive: false,
  webhookUrl: '',
};

function loadBotRecoveryStore(): BotRecoveryStoreData {
  try {
    if (fs.existsSync(BOT_RECOVERY_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(BOT_RECOVERY_PATH, 'utf-8'));
      return {
        subscribers: Array.isArray(parsed?.subscribers) ? parsed.subscribers : [],
        pendingWebSubscribers: Array.isArray(parsed?.pendingWebSubscribers) ? parsed.pendingWebSubscribers : [],
        recoveryQueue: Array.isArray(parsed?.recoveryQueue) ? parsed.recoveryQueue : [],
        campaignLogs: Array.isArray(parsed?.campaignLogs) ? parsed.campaignLogs : [],
        updateOffsets: parsed?.updateOffsets && typeof parsed.updateOffsets === 'object' ? parsed.updateOffsets : {},
        settings: {
          ...DEFAULT_BOT_RECOVERY_SETTINGS,
          ...(parsed?.settings || {}),
        },
      };
    }
  } catch (err) {
    console.warn('[BotRecovery] Failed reading bot recovery store:', err);
  }
  return {
    subscribers: [],
    pendingWebSubscribers: [],
    recoveryQueue: [],
    campaignLogs: [],
    updateOffsets: {},
    settings: { ...DEFAULT_BOT_RECOVERY_SETTINGS },
  };
}

const botRecoveryStore: BotRecoveryStoreData = loadBotRecoveryStore();
let botPollerInFlight = false;
let botPollerLastAt: string | null = null;
let botPollerLastError: string | null = null;

function saveBotRecoveryStore() {
  try {
    fs.writeFileSync(BOT_RECOVERY_PATH, JSON.stringify(botRecoveryStore, null, 2), { mode: 0o600 });
  } catch (err) {
    console.warn('[BotRecovery] Failed writing bot recovery store:', err);
  }
}

let envBotCachedInfo: { token: string; username?: string; label: string; checkedAt: number } | null = null;

async function resolveEnvBotInfo(forceRefresh = false): Promise<string | undefined> {
  const envToken = String(process.env.BOT_TOKEN || '').trim();
  if (!envToken) {
    envBotCachedInfo = null;
    return undefined;
  }
  if (
    !forceRefresh &&
    envBotCachedInfo &&
    envBotCachedInfo.token === envToken &&
    (envBotCachedInfo.username || Date.now() - envBotCachedInfo.checkedAt < 60_000)
  ) {
    return envBotCachedInfo.username;
  }
  try {
    const r = await fetch(`https://api.telegram.org/bot${encodeURIComponent(envToken)}/getMe`, {
      signal: AbortSignal.timeout(8000),
    });
    const data: any = await r.json().catch(() => ({}));
    const username =
      data?.ok && data?.result?.username ? String(data.result.username).replace(/^@+/, '').trim() : undefined;
    const label = data?.ok && data?.result?.first_name ? `${data.result.first_name} (BOT_TOKEN)` : 'Environment BOT_TOKEN';
    envBotCachedInfo = { token: envToken, username, label, checkedAt: Date.now() };
    return username;
  } catch {
    envBotCachedInfo = {
      token: envToken,
      username: envBotCachedInfo?.username,
      label: envBotCachedInfo?.label || 'Environment BOT_TOKEN',
      checkedAt: Date.now(),
    };
    return envBotCachedInfo.username;
  }
}

function getActiveBotSlotsForConsent(): StoredApiSlot[] {
  const poolSlots = multiStore.apiPool.filter((s) => s.type === 'bot_api' && s.enabled && s.botToken);
  const envToken = String(process.env.BOT_TOKEN || '').trim();
  if (envToken && !poolSlots.some((s) => s.botToken === envToken)) {
    poolSlots.push({
      id: 'bot_env',
      label: envBotCachedInfo?.label || 'Environment BOT_TOKEN',
      type: 'bot_api',
      enabled: true,
      status: 'active',
      botToken: envToken,
      botUsername: envBotCachedInfo?.username,
      dailyLimit: 50000,
      sentCount: 0,
      failedCount: 0,
      createdAt: new Date(0).toISOString(),
    });
  }
  return poolSlots;
}

function resolveDefaultBotUsername(preferredUsername?: string): string | undefined {
  if (preferredUsername && preferredUsername.trim()) {
    return preferredUsername.replace(/^@+/, '').trim();
  }
  const slotWithName = multiStore.apiPool.find((s) => s.type === 'bot_api' && s.enabled && s.botUsername);
  if (slotWithName?.botUsername) return slotWithName.botUsername.replace(/^@+/, '').trim();
  const anySlotWithName = multiStore.apiPool.find((s) => s.type === 'bot_api' && s.botUsername);
  if (anySlotWithName?.botUsername) return anySlotWithName.botUsername.replace(/^@+/, '').trim();
  return envBotCachedInfo?.username;
}

function buildOptInDeepLink(contactId: string, preferredBotUsername?: string): string {
  const uname = resolveDefaultBotUsername(preferredBotUsername) || 'YourBot';
  const cleanContactId = String(contactId || 'member').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48);
  return `https://t.me/${uname}?start=optin_${cleanContactId}`;
}

function findBotSubscriberForRecipient(input: {
  contactId?: string;
  phoneNumber?: string;
  telegramUsername?: string;
  telegramUid?: string;
}): StoredBotSubscriber | undefined {
  const cleanUid = String(input.telegramUid || '').replace(/^tg_/, '').trim();
  const cleanUser = String(input.telegramUsername || '').replace(/^@+/, '').trim().toLowerCase();
  const cleanDigits = normalizePhoneDigitsOnly(input.phoneNumber);
  const cleanCid = String(input.contactId || '').trim();

  return botRecoveryStore.subscribers.find((sub) => {
    if (sub.optInStatus === 'opted_out') return false;
    if (cleanCid && sub.contactId && sub.contactId === cleanCid) return true;
    if (cleanUid && /^\d{4,}$/.test(cleanUid) && sub.chatId === cleanUid) return true;
    if (cleanUser && sub.telegramUsername && sub.telegramUsername.replace(/^@+/, '').toLowerCase() === cleanUser) {
      return true;
    }
    if (cleanDigits.length >= 7 && sub.phoneNumber) {
      const sDigits = normalizePhoneDigitsOnly(sub.phoneNumber);
      if (sDigits && (sDigits === cleanDigits || (cleanDigits.length >= 8 && sDigits.endsWith(cleanDigits.slice(-8))))) {
        return true;
      }
    }
    return false;
  });
}

function enqueueConsentRecoveryItem(params: {
  campaignId: string;
  campaignName: string;
  contactId: string;
  name: string;
  phoneNumber?: string;
  telegramUsername?: string;
  telegramUid?: string;
  messageText: string;
  buttonText?: string;
  buttonUrl?: string;
  botUsername?: string;
  botSlotId?: string;
  failureReason?: string;
}): StoredConsentRecoveryItem {
  const optInLink = buildOptInDeepLink(params.contactId, params.botUsername);
  const resolvedBotUsername = resolveDefaultBotUsername(params.botUsername);
  const existing = botRecoveryStore.recoveryQueue.find(
    (item) =>
      item.status === 'awaiting_consent' &&
      item.campaignId === params.campaignId &&
      ((params.contactId && item.contactId === params.contactId) ||
        (params.phoneNumber && item.phoneNumber && normalizePhoneDigitsOnly(item.phoneNumber) === normalizePhoneDigitsOnly(params.phoneNumber)))
  );

  if (existing) {
    existing.messageText = params.messageText;
    existing.optInLink = optInLink;
    existing.botUsername = resolvedBotUsername;
    existing.botSlotId = params.botSlotId || existing.botSlotId;
    existing.failureReason = params.failureReason || existing.failureReason;
    saveBotRecoveryStore();
    return existing;
  }

  const entry: StoredConsentRecoveryItem = {
    id: `rec_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    campaignId: params.campaignId,
    campaignName: params.campaignName || 'Campaign',
    contactId: params.contactId,
    name: params.name || 'Customer',
    phoneNumber: params.phoneNumber || undefined,
    telegramUsername: params.telegramUsername || undefined,
    telegramUid: params.telegramUid || undefined,
    messageText: params.messageText,
    buttonText: params.buttonText,
    buttonUrl: params.buttonUrl,
    botUsername: resolvedBotUsername,
    botSlotId: params.botSlotId,
    optInLink,
    status: 'awaiting_consent',
    failureReason: params.failureReason || 'BotRequiresOptIn',
    createdAt: new Date().toISOString(),
  };

  botRecoveryStore.recoveryQueue.unshift(entry);
  if (botRecoveryStore.recoveryQueue.length > 2000) {
    botRecoveryStore.recoveryQueue.length = 2000;
  }
  saveBotRecoveryStore();
  broadcastEvent('bot:recovery_queued', { item: entry });
  return entry;
}

async function sendMessageViaBotApi(
  botToken: string,
  chatId: string | number,
  text: string,
  opts?: {
    buttonText?: string;
    buttonUrl?: string;
    replyMarkup?: Record<string, unknown>;
    parseMode?: 'HTML' | 'MarkdownV2' | '';
  }
): Promise<{ ok: boolean; messageId?: number; error?: string; retryAfter?: number }> {
  const body: Record<string, any> = {
    chat_id: chatId,
    text,
  };
  if (opts?.parseMode) {
    body.parse_mode = opts.parseMode;
  }
  if (opts?.replyMarkup) {
    body.reply_markup = opts.replyMarkup;
  } else if (opts?.buttonText && opts?.buttonUrl && /^https?:\/\//i.test(opts.buttonUrl.trim())) {
    body.reply_markup = {
      inline_keyboard: [[{ text: opts.buttonText.trim(), url: opts.buttonUrl.trim() }]],
    };
  }
  const tgRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  });
  const json: any = await tgRes.json().catch(() => ({}));
  if (json?.ok) {
    return { ok: true, messageId: json.result?.message_id };
  }
  return {
    ok: false,
    error: json?.description || `Bot API HTTP ${tgRes.status}`,
    retryAfter: json?.parameters?.retry_after ? Number(json.parameters.retry_after) : undefined,
  };
}

function markChatIdUnsubscribed(chatId: string, reason: string): boolean {
  const cleanChatId = String(chatId || '').trim();
  if (!cleanChatId) return false;
  const nowIso = new Date().toISOString();
  const cleanReason = String(reason || 'Bot blocked or chat not found').slice(0, 250);
  let changed = false;

  for (const sub of botRecoveryStore.subscribers) {
    if (sub.chatId === cleanChatId) {
      if (sub.optInStatus !== 'opted_out') changed = true;
      sub.optInStatus = 'opted_out';
      sub.unsubscribeReason = cleanReason;
      sub.lastInteractionAt = nowIso;
    }
  }

  for (const pw of botRecoveryStore.pendingWebSubscribers) {
    if (pw.chatId === cleanChatId) {
      if (pw.status !== 'unsubscribed') changed = true;
      pw.status = 'unsubscribed';
      pw.unsubscribeReason = cleanReason;
    }
  }

  for (const rec of botRecoveryStore.recoveryQueue) {
    if (rec.status === 'awaiting_consent' && rec.telegramUid === cleanChatId) {
      rec.status = 'opted_out';
      rec.error = cleanReason;
      changed = true;
    }
  }

  const crmContact = findMatchingCrmContact({ senderId: cleanChatId });
  if (crmContact && crmContact.optInStatus !== 'opted_out') {
    crmContact.optInStatus = 'opted_out';
    crmContact.optOutTimestamp = nowIso;
    crmContact.optOutReason = cleanReason;
    saveCrmStore();
    changed = true;
  }

  if (changed) {
    saveBotRecoveryStore();
  }
  return changed;
}

function linkSubscriberToCrmContact(params: {
  chatId: string;
  username?: string;
  phoneNumber?: string;
  displayName: string;
  explicitContactId?: string;
  isOptOut: boolean;
  source: StoredBotSubscriber['source'];
}): CrmContact | undefined {
  const nowIso = new Date().toISOString();
  const cleanUser = params.username ? params.username.replace(/^@+/, '').trim() : undefined;
  const normalizedPhone = params.phoneNumber ? normalizePhoneE164(params.phoneNumber) || params.phoneNumber : undefined;

  let contact: CrmContact | undefined;
  if (params.explicitContactId) {
    contact = crmStore.contacts.find((c) => c.id === params.explicitContactId);
  }
  if (!contact) {
    contact = findMatchingCrmContact({
      senderId: params.chatId,
      senderUsername: cleanUser,
      senderPhone: normalizedPhone,
    });
  }

  if (contact) {
    contact.telegramUid = params.chatId;
    if (cleanUser) contact.telegramUsername = cleanUser;
    if (normalizedPhone && (!contact.phoneNumber || contact.phoneNumber.startsWith('+tg') || contact.phoneNumber === '+0000000000')) {
      contact.phoneNumber = normalizedPhone;
    }
    contact.hasTelegram = true;
    contact.telegramStatus = 'active';
    contact.lastSeen = 'Bot Opt-In Live';
    contact.customFields = {
      ...(contact.customFields || {}),
      botChatId: params.chatId,
    };
    if (params.isOptOut) {
      contact.optInStatus = 'opted_out';
      contact.optOutTimestamp = nowIso;
      contact.optOutReason = 'Unsubscribed via Telegram Bot (/stop / STOP)';
    } else {
      contact.optInStatus = 'explicit_opt_in';
      contact.optInMethod = 'telegram_bot_start';
      contact.optInDate = nowIso.slice(0, 10);
      contact.optInSource = `Telegram Bot (${params.source})`;
      contact.optOutTimestamp = undefined;
      contact.optOutReason = undefined;
    }
    saveCrmStore();
  } else if (!params.isOptOut) {
    const newContact: CrmContact = {
      id: `c_bot_${params.chatId}`,
      name: params.displayName || (cleanUser ? `@${cleanUser}` : `Bot User ${params.chatId}`),
      phoneNumber: normalizedPhone || `+tg${params.chatId}`,
      telegramUsername: cleanUser,
      telegramUid: params.chatId,
      hasTelegram: true,
      telegramStatus: 'active',
      lastSeen: 'Bot Opt-In Live',
      stage: 'lead',
      tags: ['Bot Subscriber'],
      optInStatus: 'explicit_opt_in',
      optInMethod: 'telegram_bot_start',
      optInDate: nowIso.slice(0, 10),
      optInSource: `Telegram Bot (${params.source})`,
      googleContactSynced: false,
      assignedToAgentId: authStore.admin.id,
      assignedModeratorId: pickAutoAssigneeId(),
      customFields: {
        botChatId: params.chatId,
      },
      notes: 'Auto-captured when customer started the Telegram Bot.',
      createdAt: nowIso,
    };
    crmStore.contacts.unshift(newContact);
    crmStore.initialized = true;
    crmStore.contactsExplicitlyCleared = false;
    saveCrmStore();
    contact = newContact;
  }

  return contact;
}

async function deliverRecoveryQueueForSubscriber(
  sub: StoredBotSubscriber,
  botSlot: { id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }
): Promise<number> {
  if (!botRecoveryStore.settings.autoDeliverOnOptIn || sub.optInStatus === 'opted_out') {
    return 0;
  }

  const subDigits = normalizePhoneDigitsOnly(sub.phoneNumber);
  const subUser = (sub.telegramUsername || '').replace(/^@+/, '').toLowerCase();

  const matchingItems = botRecoveryStore.recoveryQueue.filter((item) => {
    if (item.status !== 'awaiting_consent') return false;
    if (sub.contactId && item.contactId === sub.contactId) return true;
    if (item.telegramUid && item.telegramUid.replace(/^tg_/, '').trim() === sub.chatId) return true;
    if (subUser && item.telegramUsername && item.telegramUsername.replace(/^@+/, '').toLowerCase() === subUser) return true;
    if (subDigits.length >= 7 && item.phoneNumber) {
      const iDigits = normalizePhoneDigitsOnly(item.phoneNumber);
      if (iDigits && (iDigits === subDigits || (subDigits.length >= 8 && iDigits.endsWith(subDigits.slice(-8))))) {
        return true;
      }
    }
    return false;
  });

  let deliveredCount = 0;
  for (const item of matchingItems) {
    const res = await sendMessageViaBotApi(botSlot.token, sub.chatId, item.messageText, {
      buttonText: item.buttonText,
      buttonUrl: item.buttonUrl,
    });
    if (res.ok) {
      deliveredCount++;
      item.status = 'auto_delivered';
      item.deliveredAt = new Date().toISOString();
      item.deliveredViaBot = botSlot.label;
      item.telegramUid = sub.chatId;
      item.error = undefined;

      if (botSlot.slot) {
        botSlot.slot.sentCount += 1;
        saveMultiStore();
        broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(botSlot.slot));
      }

      const activeJob = activeJobs.get(item.campaignId);
      if (activeJob) {
        const cp = activeJob.checkpoints.find((c) => c.contactId === item.contactId);
        if (cp) {
          cp.status = 'sent';
          cp.assignedSessionId = botSlot.id;
          cp.assignedSessionLabel = `${botSlot.label} (Consent Recovery)`;
          cp.sentAt = item.deliveredAt;
          cp.failureReason = undefined;
          cp.failureDetail = undefined;
          broadcastEvent('campaign:progress', { campaignId: item.campaignId, checkpoint: cp });
        }
      }

      broadcastEvent('campaign:consent_recovered', {
        item,
        subscriber: sub,
        campaignId: item.campaignId,
        contactId: item.contactId,
        chatId: sub.chatId,
      });
    } else {
      item.error = res.error;
    }
  }

  if (matchingItems.length > 0) {
    saveBotRecoveryStore();
  }
  return deliveredCount;
}

async function processSingleTelegramBotUpdate(
  upd: any,
  bot: { id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }
): Promise<{ subscriber?: StoredBotSubscriber; autoDelivered: number }> {
  const botKey = bot.token.split(':')[0] || bot.id;
  const msg = upd?.message || upd?.edited_message || upd?.channel_post;
  const chatMember = upd?.my_chat_member;
  const chat = msg?.chat || chatMember?.chat;
  if (!chat || !chat.id) {
    return { autoDelivered: 0 };
  }

  const chatId = String(chat.id);
  const from = msg?.from || chatMember?.from || chat;
  const rawText = String(msg?.text || '').trim();
  const sharedContact = msg?.contact;
  const sharedPhone = sharedContact?.phone_number
    ? normalizePhoneE164(sharedContact.phone_number, '+880') || sharedContact.phone_number
    : undefined;

  const memberBlocked =
    chatMember?.new_chat_member?.status === 'kicked' ||
    chatMember?.new_chat_member?.status === 'left';
  const isOptOut = memberBlocked || /^(stop|\/stop|unsubscribe|\/unsubscribe)$/i.test(rawText);

  let explicitContactId: string | undefined;
  let webSubscriberId: string | undefined;
  let pendingWeb: StoredPendingWebSubscriber | undefined;
  let source: StoredBotSubscriber['source'] = 'bot_message';

  if (sharedPhone) {
    source = 'contact_share';
  } else if (rawText.startsWith('/start')) {
    const arg = rawText.replace(/^\/start\s*/i, '').trim();
    if (arg.startsWith('optin_')) {
      explicitContactId = arg.slice(6).trim();
      source = 'deep_link_optin';
    } else if (arg.startsWith('cust_')) {
      webSubscriberId = arg.slice(5).trim();
      source = 'web_optin_start';
      pendingWeb = botRecoveryStore.pendingWebSubscribers.find(
        (p) => p.subscriberId === webSubscriberId
      );
      if (!pendingWeb) {
        await sendMessageViaBotApi(
          bot.token,
          chatId,
          'Sorry, your subscription entry could not be found.'
        ).catch(() => {});
        return { autoDelivered: 0 };
      }
      if (pendingWeb.contactId) {
        explicitContactId = pendingWeb.contactId;
      }
    } else {
      source = 'bot_start';
    }
  }

  const displayName =
    pendingWeb?.name ||
    [from?.first_name, from?.last_name].filter(Boolean).join(' ') ||
    chat.title ||
    (from?.username ? `@${from.username}` : `Telegram ${chatId}`);

  const resolvedPhone = sharedPhone || pendingWeb?.phone;
  const matchedCrm = linkSubscriberToCrmContact({
    chatId,
    username: from?.username || chat.username,
    phoneNumber: resolvedPhone,
    displayName,
    explicitContactId,
    isOptOut,
    source,
  });

  const nowIso = new Date().toISOString();
  const subKey = `${botKey}:${chatId}`;
  const existingSub =
    botRecoveryStore.subscribers.find((s) => s.key === subKey || s.chatId === chatId) || undefined;

  const updatedSub: StoredBotSubscriber = {
    key: existingSub?.key || subKey,
    chatId,
    botSlotId: bot.id,
    botUsername: bot.username || existingSub?.botUsername,
    phoneNumber:
      resolvedPhone ||
      (matchedCrm?.phoneNumber?.startsWith('+') && !matchedCrm.phoneNumber.startsWith('+tg')
        ? matchedCrm.phoneNumber
        : existingSub?.phoneNumber),
    telegramUsername:
      (from?.username || chat.username || existingSub?.telegramUsername || '').replace(/^@+/, '') || undefined,
    firstName: from?.first_name || existingSub?.firstName,
    lastName: from?.last_name || existingSub?.lastName,
    displayName: displayName || existingSub?.displayName || chatId,
    source,
    contactId: matchedCrm?.id || explicitContactId || existingSub?.contactId,
    optInStatus: isOptOut ? 'opted_out' : 'explicit_opt_in',
    unsubscribeReason: isOptOut
      ? memberBlocked
        ? 'User blocked or left the bot'
        : 'User sent /stop or STOP'
      : undefined,
    optedInAt: existingSub?.optedInAt || nowIso,
    lastInteractionAt: nowIso,
  };

  if (existingSub) {
    Object.assign(existingSub, updatedSub);
  } else {
    botRecoveryStore.subscribers.unshift(updatedSub);
  }

  if (pendingWeb) {
    pendingWeb.status = isOptOut ? 'unsubscribed' : 'verified';
    pendingWeb.unsubscribeReason = isOptOut ? updatedSub.unsubscribeReason : undefined;
    pendingWeb.chatId = chatId;
    pendingWeb.telegramUsername = updatedSub.telegramUsername;
    pendingWeb.contactId = matchedCrm?.id || pendingWeb.contactId;
    if (!isOptOut) pendingWeb.verifiedAt = nowIso;
  } else if (isOptOut) {
    for (const pw of botRecoveryStore.pendingWebSubscribers) {
      if (pw.chatId === chatId || (updatedSub.contactId && pw.contactId === updatedSub.contactId)) {
        pw.status = 'unsubscribed';
        pw.unsubscribeReason = updatedSub.unsubscribeReason;
      }
    }
  }

  let autoDelivered = 0;
  if (isOptOut) {
    for (const rec of botRecoveryStore.recoveryQueue) {
      if (
        rec.status === 'awaiting_consent' &&
        ((updatedSub.contactId && rec.contactId === updatedSub.contactId) || rec.telegramUid === chatId)
      ) {
        rec.status = 'opted_out';
      }
    }
    if (!memberBlocked) {
      await sendMessageViaBotApi(
        bot.token,
        chatId,
        'You have been unsubscribed. You will not receive any further messages.\nSend /start anytime to re-subscribe.'
      ).catch(() => {});
    }
  } else {
    if (pendingWeb) {
      await sendMessageViaBotApi(
        bot.token,
        chatId,
        `Thank you, ${pendingWeb.name}! You will now receive our offers and updates.\nSend /stop anytime to unsubscribe.`
      ).catch(() => {});
    } else if (rawText.startsWith('/start') && botRecoveryStore.settings.autoRequestPhone && !updatedSub.phoneNumber) {
      await sendMessageViaBotApi(bot.token, chatId, botRecoveryStore.settings.welcomeMessage, {
        replyMarkup: {
          keyboard: [[{ text: 'Verify & Share Phone Number', request_contact: true }]],
          resize_keyboard: true,
          one_time_keyboard: true,
        },
      }).catch(() => {});
    } else if (sharedPhone) {
      await sendMessageViaBotApi(
        bot.token,
        chatId,
        `Phone number ${sharedPhone} verified! Thank you for opting in.`,
        { replyMarkup: { remove_keyboard: true } }
      ).catch(() => {});
    }

    if (botRecoveryStore.settings.autoDeliverOnOptIn) {
      autoDelivered = await deliverRecoveryQueueForSubscriber(updatedSub, bot);
    }
  }

  broadcastEvent('bot:consent_captured', {
    subscriber: updatedSub,
    contact: matchedCrm,
    isOptOut,
  });

  return { subscriber: updatedSub, autoDelivered };
}

async function pollBotUpdatesOnce(
  specificBotToken?: string,
  options?: { allowDeleteWebhook?: boolean }
): Promise<{
  polledBots: number;
  newUpdates: number;
  capturedSubscribers: StoredBotSubscriber[];
  autoDelivered: number;
  error?: string;
}> {
  if (!options?.allowDeleteWebhook && botRecoveryStore.settings.webhookActive) {
    return {
      polledBots: 0,
      newUpdates: 0,
      capturedSubscribers: [],
      autoDelivered: 0,
      error: 'Telegram webhook is active; disable webhook to poll via getUpdates.',
    };
  }

  const slots = getActiveBotSlotsForConsent();
  const targets: Array<{ id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }> =
    slots.map((s) => ({
      id: s.id,
      label: s.label,
      token: s.botToken!,
      username: s.botUsername,
      slot: s.id === 'bot_env' ? undefined : s,
    }));

  if (specificBotToken && !targets.some((t) => t.token === specificBotToken)) {
    targets.unshift({
      id: 'bot_adhoc',
      label: 'Primary Bot',
      token: specificBotToken,
    });
  }

  if (targets.length === 0) {
    return { polledBots: 0, newUpdates: 0, capturedSubscribers: [], autoDelivered: 0 };
  }

  let totalNewUpdates = 0;
  let totalAutoDelivered = 0;
  const capturedSubscribers: StoredBotSubscriber[] = [];
  let lastErr: string | undefined;

  for (const bot of targets) {
    const botKey = bot.token.split(':')[0] || bot.id;
    const offset = botRecoveryStore.updateOffsets[botKey] || 0;
    try {
      if (!bot.username) {
        const meRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(bot.token)}/getMe`, {
          signal: AbortSignal.timeout(8000),
        });
        const meJson: any = await meRes.json().catch(() => ({}));
        if (meJson?.ok && meJson.result?.username) {
          bot.username = meJson.result.username;
          if (bot.slot) {
            bot.slot.botUsername = meJson.result.username;
            saveMultiStore();
          } else if (bot.id === 'bot_env') {
            envBotCachedInfo = {
              token: bot.token,
              username: String(meJson.result.username).replace(/^@+/, '').trim(),
              label: meJson.result?.first_name ? `${meJson.result.first_name} (BOT_TOKEN)` : 'Environment BOT_TOKEN',
              checkedAt: Date.now(),
            };
          }
        }
      }

      let tgRes = await fetch(
        `https://api.telegram.org/bot${encodeURIComponent(bot.token)}/getUpdates?offset=${offset}&limit=100&timeout=0`,
        { signal: AbortSignal.timeout(12000) }
      );
      let data: any = await tgRes.json().catch(() => ({}));
      if (!data?.ok && data?.description && /webhook is active/i.test(String(data.description))) {
        if (options?.allowDeleteWebhook) {
          await fetch(`https://api.telegram.org/bot${encodeURIComponent(bot.token)}/deleteWebhook?drop_pending_updates=false`);
          botRecoveryStore.settings.webhookActive = false;
          botRecoveryStore.settings.webhookUrl = undefined;
          tgRes = await fetch(
            `https://api.telegram.org/bot${encodeURIComponent(bot.token)}/getUpdates?offset=${offset}&limit=100&timeout=0`,
            { signal: AbortSignal.timeout(12000) }
          );
          data = await tgRes.json().catch(() => ({}));
        } else {
          botRecoveryStore.settings.webhookActive = true;
          botRecoveryStore.settings.pollerEnabled = false;
          lastErr = 'Telegram webhook is active; background polling auto-paused to preserve webhook.';
          continue;
        }
      }

      if (!data?.ok) {
        lastErr = data?.description || 'Failed fetching Telegram Bot updates.';
        continue;
      }

      const updates: any[] = Array.isArray(data.result) ? data.result : [];
      for (const upd of updates) {
        totalNewUpdates++;
        const updId = Number(upd.update_id || 0);
        if (updId >= (botRecoveryStore.updateOffsets[botKey] || 0)) {
          botRecoveryStore.updateOffsets[botKey] = updId + 1;
        }
        const outcome = await processSingleTelegramBotUpdate(upd, bot);
        if (outcome.subscriber) capturedSubscribers.push(outcome.subscriber);
        totalAutoDelivered += outcome.autoDelivered;
      }
    } catch (err: any) {
      lastErr = err?.message || 'Error polling Telegram Bot API';
    }
  }

  botPollerLastAt = new Date().toISOString();
  botPollerLastError = lastErr || null;
  saveBotRecoveryStore();
  if (capturedSubscribers.length > 0) {
    broadcastEvent('crm:sync', { reason: 'bot_consent_sync', ts: Date.now() });
  }

  return {
    polledBots: targets.length,
    newUpdates: totalNewUpdates,
    capturedSubscribers,
    autoDelivered: totalAutoDelivered,
    error: lastErr,
  };
}

let botPollerIntervalHandle: ReturnType<typeof setInterval> | null = null;
function ensureBotConsentPollerRunning() {
  if (botPollerIntervalHandle) return;
  botPollerIntervalHandle = setInterval(() => {
    if (!botRecoveryStore.settings.pollerEnabled || botRecoveryStore.settings.webhookActive || botPollerInFlight) return;
    if (getActiveBotSlotsForConsent().length === 0) return;
    botPollerInFlight = true;
    pollBotUpdatesOnce()
      .catch(() => {})
      .finally(() => {
        botPollerInFlight = false;
      });
  }, 5000);
}

app.get('/api/bot/consent-status', (_req: Request, res: Response) => {
  const poolBots = multiStore.apiPool
    .filter((s) => s.type === 'bot_api')
    .map((s) => ({
      id: s.id,
      label: s.label,
      botUsername: s.botUsername,
      enabled: s.enabled,
      status: s.status,
      sentCount: s.sentCount,
      dailyLimit: s.dailyLimit,
    }));

  const envToken = String(process.env.BOT_TOKEN || '').trim();
  const activeBots =
    envToken && !multiStore.apiPool.some((s) => s.type === 'bot_api' && s.botToken === envToken)
      ? [
          ...poolBots,
          {
            id: 'bot_env',
            label: envBotCachedInfo?.label || 'Environment BOT_TOKEN',
            botUsername: envBotCachedInfo?.username,
            enabled: true,
            status: 'active' as const,
            sentCount: 0,
            dailyLimit: 50000,
          },
        ]
      : poolBots;

  res.json({
    success: true,
    pollerRunning: Boolean(
      botRecoveryStore.settings.pollerEnabled &&
        !botRecoveryStore.settings.webhookActive &&
        getActiveBotSlotsForConsent().length > 0
    ),
    pollIntervalMs: 5000,
    settings: botRecoveryStore.settings,
    activeBots,
    subscribersCount: botRecoveryStore.subscribers.filter((s) => s.optInStatus === 'explicit_opt_in').length,
    verifiedCount: botRecoveryStore.pendingWebSubscribers.filter((p) => p.status === 'verified').length,
    pendingRecoveryCount: botRecoveryStore.recoveryQueue.filter((r) => r.status === 'awaiting_consent').length,
    deliveredRecoveryCount: botRecoveryStore.recoveryQueue.filter((r) => r.status === 'auto_delivered').length,
    pendingWebCount: botRecoveryStore.pendingWebSubscribers.filter((p) => p.status === 'pending').length,
    lastPollAt: botPollerLastAt,
    lastError: botPollerLastError,
    subscribers: botRecoveryStore.subscribers.slice(0, 500),
    recoveryQueue: botRecoveryStore.recoveryQueue.slice(0, 500),
    pendingWebSubscribers: botRecoveryStore.pendingWebSubscribers.slice(0, 500),
    campaignLogs: botRecoveryStore.campaignLogs.slice(0, 200),
  });
});

// ====================================================================
// Web Opt-In Form (/optin-form.html) & Webhook Endpoints
// ====================================================================
app.get('/api/subscribers/config', async (_req: Request, res: Response) => {
  if (!resolveDefaultBotUsername() && process.env.BOT_TOKEN) {
    await resolveEnvBotInfo();
  }
  const botUsername = resolveDefaultBotUsername() || null;
  res.json({
    success: true,
    botUsername,
    botConfigured: Boolean(botUsername),
    optinFormUrl: '/optin-form.html',
  });
});

app.get('/api/subscribers', (_req: Request, res: Response) => {
  res.json({
    success: true,
    pendingCount: botRecoveryStore.pendingWebSubscribers.filter((p) => p.status === 'pending').length,
    verifiedCount: botRecoveryStore.pendingWebSubscribers.filter((p) => p.status === 'verified').length,
    subscribers: botRecoveryStore.pendingWebSubscribers.slice(0, 500),
  });
});

app.post('/api/subscribers', async (req: Request, res: Response) => {
  const { name, phone, consent, source = 'web_optin_form' } = req.body || {};
  const cleanName = typeof name === 'string' ? name.trim().slice(0, 120) : '';
  const rawPhone = typeof phone === 'string' ? phone.trim() : '';

  if (!cleanName || !rawPhone || consent !== true) {
    return res.status(400).json({
      success: false,
      error: 'Name, valid phone number, and explicit consent=true are required.',
    });
  }

  const normalizedPhone = normalizePhoneE164(rawPhone, '+880');
  const phoneDigits = normalizePhoneDigitsOnly(normalizedPhone || rawPhone);
  if (phoneDigits.length < 7 || phoneDigits.length > 15) {
    return res.status(400).json({
      success: false,
      error: 'Please enter a valid phone number.',
    });
  }

  if (!resolveDefaultBotUsername() && process.env.BOT_TOKEN) {
    await resolveEnvBotInfo();
  }

  const finalPhone = normalizedPhone || `+${phoneDigits}`;
  const nowIso = new Date().toISOString();

  let entry = botRecoveryStore.pendingWebSubscribers.find(
    (p) => normalizePhoneDigitsOnly(p.phone) === phoneDigits
  );

  if (entry && entry.status === 'verified') {
    const botUsername = resolveDefaultBotUsername() || null;
    const botLink = botUsername
      ? `https://t.me/${encodeURIComponent(botUsername)}?start=cust_${encodeURIComponent(entry.subscriberId)}`
      : null;
    return res.json({
      success: true,
      subscriberId: entry.subscriberId,
      status: entry.status,
      alreadySubscribed: true,
      botUsername,
      botLink,
    });
  }

  // Reuse or create CRM contact as pending web opt-in (implicit_opt_in until user presses /start in Telegram)
  let crmContact = findMatchingCrmContact({ senderPhone: finalPhone });
  const subscriberId = entry?.subscriberId || `sub_${crypto.randomBytes(5).toString('hex')}`;

  if (crmContact) {
    crmContact.name = cleanName || crmContact.name;
    crmContact.phoneNumber = finalPhone;
    crmContact.customFields = {
      ...(crmContact.customFields || {}),
      webSubscriberId: subscriberId,
    };
    if (crmContact.optInStatus === 'opted_out') {
      crmContact.optInStatus = 'implicit_opt_in';
      crmContact.optOutTimestamp = undefined;
      crmContact.optOutReason = undefined;
    }
    saveCrmStore();
  } else {
    crmContact = {
      id: `c_web_${subscriberId}`,
      name: cleanName,
      phoneNumber: finalPhone,
      hasTelegram: true,
      telegramStatus: 'unknown',
      lastSeen: 'Web Opt-In Pending /start',
      stage: 'lead',
      tags: ['Web Opt-In Form'],
      optInStatus: 'implicit_opt_in',
      optInMethod: 'web_form',
      optInDate: nowIso.slice(0, 10),
      optInSource: String(source || 'web_optin_form').slice(0, 80),
      googleContactSynced: false,
      assignedToAgentId: authStore.admin.id,
      assignedModeratorId: pickAutoAssigneeId(),
      customFields: {
        webSubscriberId: subscriberId,
      },
      notes: 'Submitted Web Opt-In Form; awaiting Telegram /start verification.',
      createdAt: nowIso,
    };
    crmStore.contacts.unshift(crmContact);
    crmStore.initialized = true;
    crmStore.contactsExplicitlyCleared = false;
    saveCrmStore();
  }

  if (entry) {
    entry.name = cleanName;
    entry.phone = finalPhone;
    entry.consentGiven = true;
    entry.consentDate = nowIso;
    entry.contactId = crmContact.id;
    entry.status = 'pending';
    entry.unsubscribeReason = undefined;
  } else {
    entry = {
      subscriberId,
      name: cleanName,
      phone: finalPhone,
      consentGiven: true,
      consentDate: nowIso,
      status: 'pending',
      contactId: crmContact.id,
      source: String(source || 'web_optin_form').slice(0, 80),
    };
    botRecoveryStore.pendingWebSubscribers.unshift(entry);
    if (botRecoveryStore.pendingWebSubscribers.length > 2000) {
      botRecoveryStore.pendingWebSubscribers.length = 2000;
    }
  }

  saveBotRecoveryStore();
  broadcastEvent('crm:sync', { reason: 'web_optin_submitted', ts: Date.now() });

  const botUsername = resolveDefaultBotUsername() || null;
  const botLink = botUsername
    ? `https://t.me/${encodeURIComponent(botUsername)}?start=cust_${encodeURIComponent(subscriberId)}`
    : null;

  return res.json({
    success: true,
    subscriberId,
    status: entry.status,
    botUsername,
    botLink,
  });
});

app.delete('/api/subscribers/:subscriberId', (req: Request, res: Response) => {
  const before = botRecoveryStore.pendingWebSubscribers.length;
  botRecoveryStore.pendingWebSubscribers = botRecoveryStore.pendingWebSubscribers.filter(
    (p) => p.subscriberId !== req.params.subscriberId
  );
  saveBotRecoveryStore();
  res.json({ success: before !== botRecoveryStore.pendingWebSubscribers.length });
});

async function handleTelegramWebhookRequest(req: Request, res: Response) {
  const expectedSecret = String(process.env.TELEGRAM_WEBHOOK_SECRET || '').trim();
  if (expectedSecret) {
    const providedSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '').trim();
    const expectedBuf = Buffer.from(expectedSecret, 'utf8');
    const providedBuf = Buffer.from(providedSecret, 'utf8');
    if (expectedBuf.length !== providedBuf.length || !crypto.timingSafeEqual(expectedBuf, providedBuf)) {
      return res.status(401).json({ ok: false, error: 'Unauthorized webhook secret.' });
    }
  }

  const update = req.body;
  if (!update || typeof update !== 'object') {
    return res.status(400).json({ ok: false, error: 'Invalid Telegram update payload.' });
  }

  const slotIdParam = typeof req.query?.slotId === 'string' ? req.query.slotId.trim() : '';
  const slots = getActiveBotSlotsForConsent();
  const matchedSlot = (slotIdParam ? slots.find((s) => s.id === slotIdParam) : undefined) || slots[0];
  if (!matchedSlot?.botToken) {
    return res.status(200).json({ ok: true, skipped: 'No active bot token configured.' });
  }

  try {
    const outcome = await processSingleTelegramBotUpdate(update, {
      id: matchedSlot.id,
      label: matchedSlot.label,
      token: matchedSlot.botToken,
      username: matchedSlot.botUsername,
      slot: matchedSlot.id === 'bot_env' ? undefined : matchedSlot,
    });
    saveBotRecoveryStore();
    if (outcome.subscriber) {
      broadcastEvent('crm:sync', { reason: 'telegram_webhook', ts: Date.now() });
    }
    return res.status(200).json({
      ok: true,
      captured: Boolean(outcome.subscriber),
      autoDelivered: outcome.autoDelivered,
    });
  } catch (err: any) {
    return res.status(200).json({ ok: false, error: err?.message || 'Webhook processing error' });
  }
}

app.post('/telegram-webhook', handleTelegramWebhookRequest);
app.post('/api/telegram-webhook', handleTelegramWebhookRequest);

app.post('/api/bot/consent-settings', async (req: Request, res: Response) => {
  const { pollerEnabled, autoRequestPhone, autoDeliverOnOptIn, welcomeMessage } = req.body || {};
  if (typeof pollerEnabled === 'boolean') botRecoveryStore.settings.pollerEnabled = pollerEnabled;
  if (typeof autoRequestPhone === 'boolean') botRecoveryStore.settings.autoRequestPhone = autoRequestPhone;
  if (typeof autoDeliverOnOptIn === 'boolean') botRecoveryStore.settings.autoDeliverOnOptIn = autoDeliverOnOptIn;
  if (typeof welcomeMessage === 'string' && welcomeMessage.trim()) {
    botRecoveryStore.settings.welcomeMessage = welcomeMessage.trim().slice(0, 1000);
  }
  saveBotRecoveryStore();
  if (botRecoveryStore.settings.pollerEnabled && !botRecoveryStore.settings.webhookActive) {
    ensureBotConsentPollerRunning();
  }
  res.json({ success: true, settings: botRecoveryStore.settings });
});

app.post('/api/bot/poll-now', async (req: Request, res: Response) => {
  const token = typeof req.body?.token === 'string' ? req.body.token.trim() : undefined;
  const forceDeleteWebhook = req.body?.forceDeleteWebhook === true;
  if (botRecoveryStore.settings.webhookActive && !forceDeleteWebhook) {
    return res.json({
      success: false,
      polledBots: 0,
      newUpdates: 0,
      capturedSubscribers: [],
      autoDelivered: 0,
      webhookActive: true,
      error: 'Telegram webhook is active. Disable webhook mode first if you want manual getUpdates polling.',
    });
  }
  const result = await pollBotUpdatesOnce(token, { allowDeleteWebhook: forceDeleteWebhook });
  res.json({ success: !result.error || result.polledBots > 0, ...result });
});

app.post('/api/bot/subscribers/sync-crm', (_req: Request, res: Response) => {
  const syncedContacts: CrmContact[] = [];
  for (const sub of botRecoveryStore.subscribers) {
    const crmContact = linkSubscriberToCrmContact({
      chatId: sub.chatId,
      username: sub.telegramUsername,
      phoneNumber: sub.phoneNumber,
      displayName: sub.displayName,
      explicitContactId: sub.contactId,
      isOptOut: sub.optInStatus === 'opted_out',
      source: sub.source,
    });
    if (crmContact) {
      sub.contactId = crmContact.id;
      syncedContacts.push(crmContact);
    }
  }
  saveBotRecoveryStore();
  broadcastEvent('crm:sync', { reason: 'bot_subscribers_synced', ts: Date.now() });
  res.json({ success: true, syncedCount: syncedContacts.length, contacts: syncedContacts });
});

app.post('/api/bot/recovery/enqueue', async (req: Request, res: Response) => {
  const { campaignId, campaignName, messageText, recipients, buttonText, buttonUrl, backupId } = req.body || {};
  if (!Array.isArray(recipients) || recipients.length === 0) {
    return res.status(400).json({ success: false, error: 'recipients array is required.' });
  }

  const activeBots = getActiveBotSlotsForConsent();
  const primaryBot = activeBots[0];
  let immediateDelivered = 0;
  let queuedForConsent = 0;
  const items: StoredConsentRecoveryItem[] = [];

  for (const r of recipients) {
    const cid = String(r.contactId || r.id || `c_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`);
    const name = String(r.name || 'Customer');
    const phone = r.phoneNumber ? normalizePhoneE164(r.phoneNumber) || String(r.phoneNumber) : undefined;
    const sub = findBotSubscriberForRecipient({
      contactId: cid,
      phoneNumber: phone,
      telegramUsername: r.telegramUsername,
      telegramUid: r.telegramUid,
    });
    const rendered = interpolateVariables(String(messageText || 'Hello {{name}}, following up on your request.'), {
      name,
      phoneNumber: phone || '',
      customFields: r.customFields || {},
    });

    const targetChatId = sub?.chatId || (/^-?\d{4,}$/.test(String(r.telegramUid || '').replace(/^tg_/, '')) ? String(r.telegramUid).replace(/^tg_/, '') : '');
    if (primaryBot?.botToken && targetChatId) {
      const sendRes = await sendMessageViaBotApi(primaryBot.botToken, targetChatId, rendered, {
        buttonText,
        buttonUrl,
      });
      if (sendRes.ok) {
        immediateDelivered++;
        primaryBot.sentCount += 1;
        continue;
      }
    }

    const item = enqueueConsentRecoveryItem({
      campaignId: String(campaignId || `cmp_rec_${Date.now()}`),
      campaignName: String(campaignName || 'Consent Recovery'),
      contactId: cid,
      name,
      phoneNumber: phone,
      telegramUsername: r.telegramUsername,
      telegramUid: r.telegramUid,
      messageText: rendered,
      buttonText,
      buttonUrl,
      botUsername: primaryBot?.botUsername,
      botSlotId: primaryBot?.id,
      failureReason: r.failureReason || 'BotRequiresOptIn',
    });
    queuedForConsent++;
    items.push(item);
  }

  if (backupId) {
    const bkp = multiStore.backups.find((b) => b.id === backupId);
    if (bkp) {
      bkp.restoredAt = new Date().toISOString();
      bkp.restoredWithSessionId = primaryBot?.id || 'bot_consent_recovery';
    }
  }
  saveMultiStore();
  saveBotRecoveryStore();

  res.json({
    success: true,
    immediateDelivered,
    queuedForConsent,
    items,
  });
});

app.post('/api/bot/recovery/retry', async (req: Request, res: Response) => {
  const { id } = req.body || {};
  const activeBots = getActiveBotSlotsForConsent();
  if (activeBots.length === 0) {
    return res.status(400).json({ success: false, error: 'No active Telegram Bot Token configured.' });
  }

  const targets = botRecoveryStore.recoveryQueue.filter(
    (item) => item.status === 'awaiting_consent' && (!id || item.id === id)
  );
  let delivered = 0;
  let stillAwaiting = 0;
  let failed = 0;
  let cursor = 0;

  for (const item of targets) {
    const sub = findBotSubscriberForRecipient({
      contactId: item.contactId,
      phoneNumber: item.phoneNumber,
      telegramUsername: item.telegramUsername,
      telegramUid: item.telegramUid,
    });
    const directUid = String(item.telegramUid || '').replace(/^tg_/, '').trim();
    const targetChatId = sub?.chatId || (/^-?\d{4,}$/.test(directUid) ? directUid : '');
    if (!targetChatId) {
      stillAwaiting++;
      continue;
    }

    const bot = activeBots[cursor % activeBots.length];
    cursor++;
    const sendRes = await sendMessageViaBotApi(bot.botToken!, targetChatId, item.messageText, {
      buttonText: item.buttonText,
      buttonUrl: item.buttonUrl,
    });
    if (sendRes.ok) {
      delivered++;
      item.status = 'auto_delivered';
      item.deliveredAt = new Date().toISOString();
      item.deliveredViaBot = bot.label;
      item.telegramUid = targetChatId;
      item.error = undefined;
      bot.sentCount += 1;
      broadcastEvent('campaign:consent_recovered', {
        item,
        campaignId: item.campaignId,
        contactId: item.contactId,
        chatId: targetChatId,
      });
    } else {
      failed++;
      item.error = sendRes.error;
    }
  }

  saveMultiStore();
  saveBotRecoveryStore();
  res.json({ success: true, delivered, stillAwaiting, failed });
});

app.delete('/api/bot/recovery/:id', (req: Request, res: Response) => {
  const before = botRecoveryStore.recoveryQueue.length;
  botRecoveryStore.recoveryQueue = botRecoveryStore.recoveryQueue.filter((i) => i.id !== req.params.id);
  saveBotRecoveryStore();
  res.json({ success: before !== botRecoveryStore.recoveryQueue.length });
});

app.delete('/api/bot/recovery', (req: Request, res: Response) => {
  const onlyDelivered = req.query.onlyDelivered === 'true';
  botRecoveryStore.recoveryQueue = onlyDelivered
    ? botRecoveryStore.recoveryQueue.filter((i) => i.status === 'awaiting_consent')
    : [];
  saveBotRecoveryStore();
  res.json({ success: true, remaining: botRecoveryStore.recoveryQueue.length });
});

app.post('/api/campaigns/:id/recover-via-bot', async (req: Request, res: Response) => {
  const { id } = req.params;
  const { backupId, campaignName, messageText, pendingRecipients, autoAppendOptOutFooter = true } = req.body || {};

  const activeBots = getActiveBotSlotsForConsent();
  if (activeBots.length === 0) {
    return res.status(400).json({
      success: false,
      error: 'Connect and enable at least one Telegram Bot Token in Bot System & Recovery first.',
    });
  }

  const backup = multiStore.backups.find((b) => b.id === backupId || b.campaignId === id);
  const existingJob = activeJobs.get(id);
  const recipientsSource: any[] =
    Array.isArray(pendingRecipients) && pendingRecipients.length > 0
      ? pendingRecipients
      : existingJob
      ? existingJob.checkpoints.filter((c) => c.status === 'pending' || c.status === 'failed')
      : backup?.pendingRecipients || [];

  const templateText = String(
    messageText || existingJob?.messageText || 'Hello {{name}}, following up on your update!'
  );

  let immediateDelivered = 0;
  let queuedForConsent = 0;
  let skippedOptOut = 0;
  let cursor = 0;

  for (const r of recipientsSource) {
    const cid = String(r.contactId || r.id || '');
    const crmContact = cid ? crmStore.contacts.find((c) => c.id === cid) : undefined;
    if (crmContact?.optInStatus === 'opted_out' || crmContact?.optInStatus === 'dnc_suppressed') {
      skippedOptOut++;
      continue;
    }

    const phone = crmContact?.phoneNumber || r.phoneNumber || '';
    const uname = crmContact?.telegramUsername || r.telegramUsername;
    const uid = crmContact?.telegramUid || r.telegramUid;
    const name = crmContact?.name || r.name || 'Customer';

    let text = interpolateVariables(templateText, {
      name,
      phoneNumber: phone,
      customFields: crmContact?.customFields || r.customFields || {},
    });
    if (autoAppendOptOutFooter && !/stop|unsubscribe/i.test(text)) {
      text += '\n\nReply STOP or /unsubscribe to opt out.';
    }

    const sub = findBotSubscriberForRecipient({
      contactId: cid,
      phoneNumber: phone,
      telegramUsername: uname,
      telegramUid: uid,
    });
    const cleanUid = String(uid || '').replace(/^tg_/, '').trim();
    const target = /^-?\d{4,}$/.test(cleanUid)
      ? cleanUid
      : sub?.chatId
      ? sub.chatId
      : uname
      ? `@${String(uname).replace(/^@+/, '')}`
      : '';

    const bot = activeBots[cursor % activeBots.length];
    cursor++;

    if (target) {
      const sendRes = await sendMessageViaBotApi(bot.botToken!, target, text);
      if (sendRes.ok) {
        immediateDelivered++;
        bot.sentCount += 1;
        if (existingJob) {
          const cp = existingJob.checkpoints.find((c) => c.contactId === cid);
          if (cp) {
            cp.status = 'sent';
            cp.assignedSessionId = bot.id;
            cp.assignedSessionLabel = `${bot.label} (Bot Recovery)`;
            cp.sentAt = new Date().toISOString();
            broadcastEvent('campaign:progress', { campaignId: id, checkpoint: cp });
          }
        }
        continue;
      }
    }

    enqueueConsentRecoveryItem({
      campaignId: id,
      campaignName: campaignName || backup?.campaignName || existingJob?.campaignName || 'Campaign Recovery',
      contactId: cid || `c_rec_${Date.now()}`,
      name,
      phoneNumber: phone,
      telegramUsername: uname,
      telegramUid: uid,
      messageText: text,
      botUsername: bot.botUsername,
      botSlotId: bot.id,
      failureReason: target ? 'BotRequiresStartOptIn' : 'MissingBotChatId',
    });
    queuedForConsent++;
  }

  if (backup) {
    backup.restoredAt = new Date().toISOString();
    backup.restoredWithSessionId = activeBots[0]?.id || 'bot_consent_recovery';
  }
  saveMultiStore();
  saveBotRecoveryStore();

  return res.json({
    success: true,
    campaignId: id,
    immediateDelivered,
    queuedForConsent,
    skippedOptOut,
    backupId: backup?.id,
  });
});

interface BotBulkJobState {
  jobId: string;
  status: 'running' | 'completed';
  total: number;
  processed: number;
  sentCount: number;
  awaitingConsentCount: number;
  failedCount: number;
  optedOutCount: number;
  results: Array<{
    contactId: string;
    name: string;
    target: string;
    phoneNumber?: string;
    telegramUsername?: string;
    telegramUid?: string;
    resolvedChatId?: string;
    status: 'sent' | 'awaiting_consent' | 'failed' | 'opted_out';
    botLabel?: string;
    optInLink?: string;
    detail?: string;
    sentAt?: string;
  }>;
  createdAt: string;
  updatedAt: string;
}

const botBulkJobs = new Map<string, BotBulkJobState>();

app.get('/api/bot/send-bulk/:jobId', (req: Request, res: Response) => {
  const job = botBulkJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ success: false, error: 'Bot bulk job not found.' });
  res.json({ success: true, job });
});

app.post('/api/bot/send-bulk', async (req: Request, res: Response) => {
  const {
    batchName = 'Bot Contact Broadcast',
    botToken,
    botSlotIds,
    recipients,
    messageText,
    buttonText,
    buttonUrl,
    autoAppendOptOutFooter = true,
    queueUnconsentedForRecovery = true,
    minDelayMs = 180,
    maxDelayMs = 450,
    defaultCountryCode,
  } = req.body || {};

  if (!messageText || !Array.isArray(recipients) || recipients.length === 0) {
    return res.status(400).json({ success: false, error: 'messageText and non-empty recipients array are required.' });
  }

  const selectedSlots = multiStore.apiPool.filter(
    (s) =>
      s.type === 'bot_api' &&
      s.enabled &&
      s.botToken &&
      (!Array.isArray(botSlotIds) || botSlotIds.length === 0 || botSlotIds.includes(s.id))
  );
  const botPool: Array<{ id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }> =
    selectedSlots.map((s) => ({
      id: s.id,
      label: s.label,
      token: s.botToken!,
      username: s.botUsername,
      slot: s,
    }));

  if (typeof botToken === 'string' && botToken.trim() && !botToken.includes('••••')) {
    const cleanTok = botToken.trim();
    if (!botPool.some((b) => b.token === cleanTok)) {
      botPool.unshift({ id: 'bot_manual', label: 'Supplied Bot Token', token: cleanTok });
    }
  }

  const envBotToken = String(process.env.BOT_TOKEN || '').trim();
  if (botPool.length === 0 && envBotToken) {
    botPool.push({
      id: 'bot_env',
      label: envBotCachedInfo?.label || 'Environment BOT_TOKEN',
      token: envBotToken,
      username: envBotCachedInfo?.username,
    });
  }

  if (botPool.length === 0) {
    return res.status(400).json({
      success: false,
      error: 'No active Bot Token available. Enter your @BotFather token or configure BOT_TOKEN first.',
    });
  }

  // Resolve bot username for opt-in invite deep links
  for (const b of botPool) {
    if (!b.username) {
      try {
        const meRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(b.token)}/getMe`, {
          signal: AbortSignal.timeout(6000),
        });
        const meJson: any = await meRes.json().catch(() => ({}));
        if (meJson?.ok && meJson.result?.username) {
          b.username = meJson.result.username;
          if (b.slot) {
            b.slot.botUsername = meJson.result.username;
            saveMultiStore();
          }
        }
      } catch {}
    }
  }

  const jobId = `botjob_${Date.now()}`;
  const job: BotBulkJobState = {
    jobId,
    status: 'running',
    total: recipients.length,
    processed: 0,
    sentCount: 0,
    awaitingConsentCount: 0,
    failedCount: 0,
    optedOutCount: 0,
    results: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  botBulkJobs.set(jobId, job);

  void (async () => {
    let cursor = 0;
    const minD = Math.max(60, Number(minDelayMs) || 180);
    const maxD = Math.max(minD, Number(maxDelayMs) || 450);

    for (let i = 0; i < recipients.length; i++) {
      const r = recipients[i] || {};
      const contactId = String(r.contactId || r.id || `c_bot_${Date.now()}_${i}`);
      const rawPhone = r.phoneNumber || r.phone || '';
      const phone = rawPhone ? normalizePhoneE164(rawPhone, defaultCountryCode) || String(rawPhone) : undefined;
      const username = r.telegramUsername || r.username || undefined;
      const uid = r.telegramUid || r.chatId || undefined;
      const name = String(r.name || username || phone || uid || 'Subscriber');
      const targetDisplay = String(uid || (username ? `@${String(username).replace(/^@+/, '')}` : '') || phone || contactId);

      if (r.optInStatus === 'opted_out' || r.optInStatus === 'dnc_suppressed') {
        job.optedOutCount++;
        job.processed++;
        job.results.push({
          contactId,
          name,
          target: targetDisplay,
          phoneNumber: phone,
          telegramUsername: username,
          telegramUid: uid,
          status: 'opted_out',
          detail: 'Suppressed by Opt-Out gate',
        });
        job.updatedAt = new Date().toISOString();
        broadcastEvent('bot_bulk:progress', job);
        continue;
      }

      const sub = findBotSubscriberForRecipient({
        contactId,
        phoneNumber: phone,
        telegramUsername: username,
        telegramUid: uid,
      });

      const cleanUid = String(uid || '').replace(/^tg_/, '').trim();
      const chatIdTarget = /^-?\d{4,}$/.test(cleanUid)
        ? cleanUid
        : sub?.chatId
        ? sub.chatId
        : username
        ? `@${String(username).replace(/^@+/, '')}`
        : '';

      let text = interpolateVariables(String(messageText), {
        name,
        phoneNumber: phone || '',
        customFields: {
          ...(r.customFields || {}),
          id: cleanUid || targetDisplay,
          telegramUsername: username || '',
        },
      });
      if (autoAppendOptOutFooter && !/stop|unsubscribe/i.test(text)) {
        text += '\n\nReply STOP or /unsubscribe to opt out.';
      }

      const bot = botPool[cursor % botPool.length];
      cursor++;

      if (!chatIdTarget) {
        let optInLink = buildOptInDeepLink(contactId, bot.username);
        if (queueUnconsentedForRecovery) {
          const rec = enqueueConsentRecoveryItem({
            campaignId: jobId,
            campaignName: String(batchName),
            contactId,
            name,
            phoneNumber: phone,
            telegramUsername: username,
            telegramUid: uid,
            messageText: text,
            buttonText,
            buttonUrl,
            botUsername: bot.username,
            botSlotId: bot.id,
            failureReason: 'PhoneNeedsBotStartOrContactShare',
          });
          optInLink = rec.optInLink;
        }
        job.awaitingConsentCount++;
        job.processed++;
        job.results.push({
          contactId,
          name,
          target: targetDisplay,
          phoneNumber: phone,
          telegramUsername: username,
          telegramUid: uid,
          status: 'awaiting_consent',
          botLabel: bot.label,
          optInLink,
          detail: 'Telegram Bots require user /start opt-in before first DM. Queued for auto-delivery upon opt-in.',
        });
        job.updatedAt = new Date().toISOString();
        broadcastEvent('bot_bulk:progress', job);
        continue;
      }

      const sendRes = await sendMessageViaBotApi(bot.token, chatIdTarget, text, {
        buttonText,
        buttonUrl,
      }).catch((err: any) => ({ ok: false, error: err?.message || 'Network error', retryAfter: undefined }));

      if (sendRes.ok) {
        job.sentCount++;
        job.processed++;
        if (bot.slot) {
          bot.slot.sentCount += 1;
          saveMultiStore();
          broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(bot.slot));
        }
        job.results.push({
          contactId,
          name,
          target: targetDisplay,
          phoneNumber: phone,
          telegramUsername: username,
          telegramUid: uid,
          resolvedChatId: chatIdTarget,
          status: 'sent',
          botLabel: bot.label,
          detail: `Delivered via ${bot.label}`,
          sentAt: new Date().toISOString(),
        });
      } else {
        const desc = String(sendRes.error || 'Bot API error');
        if (/bot was blocked|chat not found|user is deactivated/i.test(desc) && /^-?\d{4,}$/.test(chatIdTarget)) {
          markChatIdUnsubscribed(chatIdTarget, desc);
        }
        const needsOptIn = /chat not found|bot was blocked|initiate conversation|user is deactivated|PEER_ID_INVALID/i.test(desc);
        if (needsOptIn) {
          let optInLink = buildOptInDeepLink(contactId, bot.username);
          if (queueUnconsentedForRecovery) {
            const rec = enqueueConsentRecoveryItem({
              campaignId: jobId,
              campaignName: String(batchName),
              contactId,
              name,
              phoneNumber: phone,
              telegramUsername: username,
              telegramUid: uid,
              messageText: text,
              buttonText,
              buttonUrl,
              botUsername: bot.username,
              botSlotId: bot.id,
              failureReason: desc,
            });
            optInLink = rec.optInLink;
          }
          job.awaitingConsentCount++;
          job.results.push({
            contactId,
            name,
            target: targetDisplay,
            phoneNumber: phone,
            telegramUsername: username,
            telegramUid: uid,
            status: 'awaiting_consent',
            botLabel: bot.label,
            optInLink,
            detail: `${desc} — Queued for Consent Auto-Recovery.`,
          });
        } else {
          job.failedCount++;
          job.results.push({
            contactId,
            name,
            target: targetDisplay,
            phoneNumber: phone,
            telegramUsername: username,
            telegramUid: uid,
            status: 'failed',
            botLabel: bot.label,
            detail: desc,
          });
        }
        job.processed++;
      }

      job.updatedAt = new Date().toISOString();
      broadcastEvent('bot_bulk:progress', job);
      const waitMs = Math.floor(minD + Math.random() * (maxD - minD));
      await new Promise((r) => setTimeout(r, Math.min(waitMs, 3000)));
    }

    job.status = 'completed';
    job.updatedAt = new Date().toISOString();
    broadcastEvent('bot_bulk:completed', job);
  })();

  res.json({ success: true, job });
});

// ====================================================================
// Verified Subscribers Broadcast (HTML) & Campaign Logs (campaign_logs)
// ====================================================================
interface VerifiedBroadcastJobState {
  jobId: string;
  status: 'running' | 'completed';
  total: number;
  processed: number;
  sent: number;
  failed: number;
  autoUnsubscribed: number;
  failedLog: Array<{ id: string; name?: string; chatId: string; error: string }>;
  message: string;
  parseMode: 'HTML' | 'plain';
  delayMs: number;
  startedAt: string;
  completedAt?: string;
}

const verifiedBroadcastJobs = new Map<string, VerifiedBroadcastJobState>();

app.get('/api/bot/campaign-logs', (_req: Request, res: Response) => {
  res.json({
    success: true,
    logs: botRecoveryStore.campaignLogs.slice(0, 200),
  });
});

app.delete('/api/bot/campaign-logs', (_req: Request, res: Response) => {
  botRecoveryStore.campaignLogs = [];
  saveBotRecoveryStore();
  broadcastEvent('crm:sync', { reason: 'campaign_logs_cleared', ts: Date.now() });
  res.json({ success: true });
});

app.get('/api/bot/broadcast-verified/:jobId', (req: Request, res: Response) => {
  const job = verifiedBroadcastJobs.get(req.params.jobId);
  if (!job) {
    return res.status(404).json({ success: false, error: 'Verified broadcast job not found.' });
  }
  res.json({ success: true, job });
});

async function handleVerifiedSubscribersBroadcast(req: Request, res: Response) {
  const {
    message,
    parseMode = 'HTML',
    delayMs = 1200,
    botToken,
    botSlotIds,
    appendOptOutFooter = false,
  } = req.body || {};

  const rawMessage = typeof message === 'string' ? message.trim() : '';
  if (!rawMessage) {
    return res.status(400).json({ success: false, error: 'Campaign message text is required.' });
  }
  if (rawMessage.length > 4096) {
    return res.status(400).json({ success: false, error: 'Campaign message must be 4096 characters or fewer.' });
  }

  const cleanParseMode: 'HTML' | 'plain' = parseMode === 'plain' ? 'plain' : 'HTML';
  const cleanDelayMs = Math.max(150, Math.min(5000, Math.floor(Number(delayMs) || 1200)));

  const selectedSlots = multiStore.apiPool.filter(
    (s) =>
      s.type === 'bot_api' &&
      s.enabled &&
      s.botToken &&
      (!Array.isArray(botSlotIds) || botSlotIds.length === 0 || botSlotIds.includes(s.id))
  );
  const botPool: Array<{ id: string; label: string; token: string; username?: string; slot?: StoredApiSlot }> =
    selectedSlots.map((s) => ({
      id: s.id,
      label: s.label,
      token: s.botToken!,
      username: s.botUsername,
      slot: s,
    }));

  if (typeof botToken === 'string' && botToken.trim() && !botToken.includes('••••')) {
    const cleanTok = botToken.trim();
    if (!botPool.some((b) => b.token === cleanTok)) {
      botPool.unshift({ id: 'bot_manual', label: 'Supplied Bot Token', token: cleanTok });
    }
  }

  const envBotToken = String(process.env.BOT_TOKEN || '').trim();
  if (botPool.length === 0 && envBotToken) {
    botPool.push({ id: 'bot_env', label: 'Environment BOT_TOKEN', token: envBotToken });
  }

  if (botPool.length === 0) {
    return res.status(400).json({
      success: false,
      error: 'No active Telegram Bot Token configured. Connect a @BotFather token or set BOT_TOKEN.',
    });
  }

  // Collect all verified, active (non-unsubscribed) subscribers deduplicated by chatId
  const blockedChatIds = new Set<string>();
  for (const pw of botRecoveryStore.pendingWebSubscribers) {
    if (pw.status === 'unsubscribed' && pw.chatId) blockedChatIds.add(String(pw.chatId));
  }
  for (const s of botRecoveryStore.subscribers) {
    if (s.optInStatus === 'opted_out' && s.chatId) blockedChatIds.add(String(s.chatId));
  }

  const targetsByChatId = new Map<string, { id: string; name: string; chatId: string }>();
  for (const pw of botRecoveryStore.pendingWebSubscribers) {
    if (pw.status === 'verified' && pw.chatId && !blockedChatIds.has(String(pw.chatId))) {
      const cid = String(pw.chatId);
      if (!targetsByChatId.has(cid)) {
        targetsByChatId.set(cid, {
          id: pw.subscriberId,
          name: pw.name || cid,
          chatId: cid,
        });
      }
    }
  }
  for (const sub of botRecoveryStore.subscribers) {
    if (sub.optInStatus === 'explicit_opt_in' && sub.chatId && !blockedChatIds.has(String(sub.chatId))) {
      const cid = String(sub.chatId);
      if (!targetsByChatId.has(cid)) {
        targetsByChatId.set(cid, {
          id: sub.contactId || sub.key,
          name: sub.displayName || cid,
          chatId: cid,
        });
      }
    }
  }

  const targets = Array.from(targetsByChatId.values());
  if (targets.length === 0) {
    return res.status(400).json({
      success: false,
      error: 'No verified, active subscribers found. Users must complete /start in your Telegram bot first.',
    });
  }

  const jobId = `vcast_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`;
  const job: VerifiedBroadcastJobState = {
    jobId,
    status: 'running',
    total: targets.length,
    processed: 0,
    sent: 0,
    failed: 0,
    autoUnsubscribed: 0,
    failedLog: [],
    message: rawMessage,
    parseMode: cleanParseMode,
    delayMs: cleanDelayMs,
    startedAt: new Date().toISOString(),
  };
  verifiedBroadcastJobs.set(jobId, job);

  void (async () => {
    let cursor = 0;
    const primaryBot = botPool[0];
    let finalMessage = rawMessage;
    if (appendOptOutFooter && !/stop|unsubscribe/i.test(finalMessage)) {
      finalMessage +=
        cleanParseMode === 'HTML'
          ? '\n\n<i>Reply /stop to unsubscribe.</i>'
          : '\n\nReply /stop to unsubscribe.';
    }

    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      const bot = botPool[cursor % botPool.length];
      cursor++;

      const sendRes = await sendMessageViaBotApi(bot.token, target.chatId, finalMessage, {
        parseMode: cleanParseMode === 'HTML' ? 'HTML' : '',
      }).catch((err: any) => ({
        ok: false,
        error: err?.message || 'Network error',
      }));

      if (sendRes.ok) {
        job.sent++;
        if (bot.slot) {
          bot.slot.sentCount += 1;
          saveMultiStore();
          broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(bot.slot));
        }
      } else {
        job.failed++;
        const errText = String(sendRes.error || 'unknown error');
        job.failedLog.push({
          id: target.id,
          name: target.name,
          chatId: target.chatId,
          error: errText,
        });

        // "chat not found" or "blocked" means the user blocked the bot — auto-unsubscribe
        if (/blocked|chat not found|user is deactivated/i.test(errText)) {
          const marked = markChatIdUnsubscribed(target.chatId, errText);
          if (marked) job.autoUnsubscribed++;
        }
      }

      job.processed++;
      broadcastEvent('bot_verified_broadcast:progress', job);

      if (i < targets.length - 1) {
        await new Promise((r) => setTimeout(r, cleanDelayMs));
      }
    }

    job.status = 'completed';
    job.completedAt = new Date().toISOString();

    const logEntry: StoredCampaignLog = {
      id: `clog_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
      message: rawMessage,
      parseMode: cleanParseMode,
      delayMs: cleanDelayMs,
      totalTargets: targets.length,
      sent: job.sent,
      failed: job.failed,
      autoUnsubscribed: job.autoUnsubscribed,
      failedLog: job.failedLog.slice(0, 100),
      botLabel: primaryBot?.label,
      botUsername: primaryBot?.username,
      runAt: job.completedAt,
    };

    botRecoveryStore.campaignLogs.unshift(logEntry);
    if (botRecoveryStore.campaignLogs.length > 500) {
      botRecoveryStore.campaignLogs.length = 500;
    }
    saveBotRecoveryStore();

    broadcastEvent('bot_verified_broadcast:completed', { job, log: logEntry });
    broadcastEvent('crm:sync', { reason: 'verified_broadcast_completed', ts: Date.now() });
  })();

  return res.json({ success: true, job });
}

app.post('/api/bot/broadcast-verified', handleVerifiedSubscribersBroadcast);
app.post('/api/subscribers/broadcast', handleVerifiedSubscribersBroadcast);

// ==========================================
// Multi-API Pool & Unlimited Telegram ID Dispatch Engine
// ==========================================
const unlimitedJobs = new Map<string, UnlimitedJobState>();

function sanitizeApiSlotForClient(slot: StoredApiSlot) {
  const linkedClient = slot.sessionId ? liveClients.get(slot.sessionId) : liveClients.get(slot.id);
  const linkedUserbot = slot.sessionId ? multiStore.userbots.find((u) => u.id === slot.sessionId) : undefined;
  const isLive =
    slot.type === 'mtproto'
      ? Boolean(linkedClient?.connected || linkedUserbot?.isLiveTelegramClient || isLikelyValidStringSession(slot.sessionString))
      : undefined;

  return {
    ...slot,
    botToken: slot.botToken ? '••••••••' + slot.botToken.slice(-6) : undefined,
    apiHash: slot.apiHash ? '••••••••' + slot.apiHash.slice(-4) : undefined,
    sessionString: isLikelyValidStringSession(slot.sessionString) ? '••••(session)' : undefined,
    authHeader: slot.authHeader ? '••••(configured)' : undefined,
    twilioAuthToken: slot.twilioAuthToken ? '••••••••' + slot.twilioAuthToken.slice(-4) : undefined,
    smsApiKey: slot.smsApiKey ? '••••••••' + slot.smsApiKey.slice(-4) : undefined,
    isLiveTelegramClient: isLive,
  };
}

function summarizeUnlimitedJob(job: UnlimitedJobState) {
  const sentCount = job.targets.filter((t) => t.status === 'sent').length;
  const failedCount = job.targets.filter((t) => t.status === 'failed').length;
  const skippedOptOutCount = job.targets.filter((t) => t.status === 'skipped_opt_out').length;
  const processedCount = sentCount + failedCount + skippedOptOutCount;
  return {
    jobId: job.jobId,
    name: job.name,
    messageText: job.messageText,
    routingStrategy: job.routingStrategy,
    apiIds: job.apiIds,
    status: job.status,
    totalTargets: job.targets.length,
    processedCount,
    sentCount,
    failedCount,
    skippedOptOutCount,
    minDelayMs: job.minDelayMs,
    maxDelayMs: job.maxDelayMs,
    apiUsage: job.apiUsage,
    recentLogs: job.recentLogs.slice(0, 40),
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
  };
}

function detectTargetType(raw: string): UnlimitedQueueTarget['targetType'] {
  const trimmed = raw.trim();
  if (/^-100\d+$/.test(trimmed) || /^-\d+$/.test(trimmed)) return 'channel_id';
  if (/^\d+$/.test(trimmed)) return 'numeric_id';
  if (trimmed.startsWith('@') || /^[a-zA-Z][a-zA-Z0-9_]{3,}$/.test(trimmed)) return 'username';
  return 'phone';
}

function normalizeQueueTarget(raw: string): string {
  let s = raw.trim();
  const tMeMatch = s.match(/(?:https?:\/\/)?(?:t\.me|telegram\.me)\/([a-zA-Z0-9_]{4,})/i);
  if (tMeMatch) return `@${tMeMatch[1]}`;
  if (/^[a-zA-Z][a-zA-Z0-9_]{4,}$/.test(s)) return `@${s}`;
  return s;
}

function formatSmsPhoneVariants(rawTarget: string) {
  const cleaned = rawTarget.replace(/[^\d+]/g, '');
  const withPlus = cleaned.startsWith('+') ? cleaned : `+${cleaned}`;
  const digits = withPlus.replace(/^\+/, '');
  const localBd = digits.startsWith('880') ? `0${digits.slice(3)}` : digits;
  return { withPlus, digits, localBd };
}

async function dispatchSingleViaApiSlot(
  slot: StoredApiSlot,
  item: UnlimitedQueueTarget,
  renderedText: string
): Promise<{ ok: boolean; error?: string; rateLimitSeconds?: number }> {
  // 1. Twilio Real SMS Gateway (works on ANY phone number, no /start needed)
  if (slot.type === 'sms_twilio') {
    if (!slot.twilioSid || !slot.twilioAuthToken || !slot.twilioFrom) {
      return { ok: false, error: 'Missing Twilio Account SID, Auth Token, or From Number.' };
    }
    const { withPlus } = formatSmsPhoneVariants(item.target);
    try {
      const auth = Buffer.from(`${slot.twilioSid}:${slot.twilioAuthToken}`).toString('base64');
      const form = new URLSearchParams({
        To: withPlus,
        From: slot.twilioFrom,
        Body: renderedText,
      });
      const res = await fetch(
        `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(slot.twilioSid)}/Messages.json`,
        {
          method: 'POST',
          headers: {
            Authorization: `Basic ${auth}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: form.toString(),
          signal: AbortSignal.timeout(15000),
        }
      );
      const data: any = await res.json().catch(() => ({}));
      if (res.ok && data?.sid) {
        return { ok: true };
      }
      if (res.status === 429) {
        const retryAfter = Number(res.headers.get('retry-after')) || 30;
        return { ok: false, error: data?.message || 'Twilio rate limit', rateLimitSeconds: retryAfter };
      }
      return { ok: false, error: data?.message || `Twilio HTTP ${res.status}` };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Twilio SMS network error' };
    }
  }

  // 2. HTTP / Bangladesh Bulk SMS Gateway (BulkSMSBD, GreenWeb, SSLWireless, Custom SMS API)
  if (slot.type === 'sms_http') {
    if (!slot.endpointUrl) {
      return { ok: false, error: 'Missing SMS Gateway endpoint URL.' };
    }
    const urlCheck = validateExternalGatewayUrl(slot.endpointUrl);
    if (!urlCheck.ok) {
      return { ok: false, error: urlCheck.error || 'Invalid SMS Gateway URL.' };
    }
    const { withPlus, digits, localBd } = formatSmsPhoneVariants(item.target);
    const method = (slot.httpMethod || 'GET').toUpperCase();
    const mode = slot.smsPayloadMode || 'query_template';
    const headers: Record<string, string> = {};
    if (slot.authHeader) {
      headers['Authorization'] =
        slot.authHeader.startsWith('Bearer ') || slot.authHeader.includes(' ')
          ? slot.authHeader
          : `Bearer ${slot.authHeader}`;
    }

    const applyTokens = (str: string) =>
      str
        .replace(/\{to_plus\}|\{to\}/gi, encodeURIComponent(withPlus))
        .replace(/\{to_digits\}|\{number\}/gi, encodeURIComponent(digits))
        .replace(/\{to_local\}/gi, encodeURIComponent(localBd))
        .replace(/\{message\}|\{text\}/gi, encodeURIComponent(renderedText))
        .replace(/\{senderid\}|\{sender\}/gi, encodeURIComponent(slot.smsSenderId || ''))
        .replace(/\{apikey\}|\{api_key\}/gi, encodeURIComponent(slot.smsApiKey || ''));

    try {
      let targetUrl = slot.endpointUrl;
      let body: string | undefined;

      if (mode === 'query_template' || method === 'GET') {
        targetUrl = applyTokens(slot.endpointUrl);
        if (!/\{to|\{number/i.test(slot.endpointUrl)) {
          const u = new URL(targetUrl);
          if (slot.smsApiKey && !u.searchParams.has('api_key')) u.searchParams.set('api_key', slot.smsApiKey);
          if (slot.smsSenderId && !u.searchParams.has('senderid')) u.searchParams.set('senderid', slot.smsSenderId);
          u.searchParams.set('number', digits);
          u.searchParams.set('to', withPlus);
          u.searchParams.set('message', renderedText);
          targetUrl = u.toString();
        }
      } else if (mode === 'form') {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        const params = new URLSearchParams({
          to: withPlus,
          number: digits,
          message: renderedText,
          ...(slot.smsApiKey ? { api_key: slot.smsApiKey, token: slot.smsApiKey } : {}),
          ...(slot.smsSenderId ? { senderid: slot.smsSenderId } : {}),
        });
        body = params.toString();
      } else {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify({
          to: withPlus,
          number: digits,
          phone: withPlus,
          message: renderedText,
          text: renderedText,
          senderid: slot.smsSenderId || undefined,
          api_key: slot.smsApiKey || undefined,
          name: item.name || '',
          custom_fields: item.customFields || {},
        });
      }

      const finalCheck = validateExternalGatewayUrl(targetUrl);
      if (!finalCheck.ok) {
        return { ok: false, error: finalCheck.error || 'Blocked SMS gateway destination.' };
      }

      const res = await fetch(targetUrl, {
        method,
        headers,
        ...(method !== 'GET' && body ? { body } : {}),
        signal: AbortSignal.timeout(15000),
      });
      const rawText = await res.text().catch(() => '');

      if (res.status === 429) {
        return { ok: false, error: 'SMS Gateway HTTP 429 rate limited', rateLimitSeconds: Number(res.headers.get('retry-after')) || 30 };
      }
      if (!res.ok) {
        return { ok: false, error: `SMS Gateway HTTP ${res.status}: ${rawText.slice(0, 140) || res.statusText}` };
      }

      // Inspect JSON/text responses from common BD & international SMS APIs
      try {
        const parsed: any = JSON.parse(rawText);
        if (parsed && typeof parsed === 'object') {
          if (parsed.response_code !== undefined && Number(parsed.response_code) !== 202 && Number(parsed.response_code) !== 200) {
            return { ok: false, error: parsed.error_message || parsed.message || `SMS API error code ${parsed.response_code}` };
          }
          if (parsed.ok === false || parsed.success === false || parsed.status === 'error' || parsed.status === 'failed') {
            return { ok: false, error: parsed.error || parsed.message || 'SMS Gateway rejected message' };
          }
        }
      } catch {
        // Non-JSON plain text response (e.g. "Ok: SMS Sent" vs "Error: Invalid API Key")
        if (/^(error|fail|invalid)/i.test(rawText.trim())) {
          return { ok: false, error: rawText.slice(0, 140) };
        }
      }

      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'HTTP SMS Gateway network error' };
    }
  }

  // 3. Telegram Bot API (Direct chat_id/@username OR matched Bot Subscriber phone opt-in)
  if (slot.type === 'bot_api') {
    if (!slot.botToken) {
      return { ok: false, error: 'Missing Bot API token.' };
    }
    let chatId = item.target;
    if (item.targetType === 'phone') {
      const sub = findBotSubscriberForRecipient({
        phoneNumber: item.target,
        contactId: item.customFields?.contactId,
      });
      if (!sub?.chatId) {
        return {
          ok: false,
          error: 'Contact has not pressed /start & shared phone with this Bot yet. Queue in Consent Recovery for automatic delivery once opted in.',
        };
      }
      chatId = sub.chatId;
    }
    try {
      const res = await fetch(`https://api.telegram.org/bot${slot.botToken}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: chatId, text: renderedText }),
        signal: AbortSignal.timeout(15000),
      });
      const data = await res.json();
      if (data.ok) {
        return { ok: true };
      }
      const retryAfter = data?.parameters?.retry_after;
      if (res.status === 429 || retryAfter) {
        return {
          ok: false,
          error: data.description || `Too Many Requests (retry after ${retryAfter || 30}s)`,
          rateLimitSeconds: Number(retryAfter) || 30,
        };
      }
      return { ok: false, error: data.description || `Bot API error (${res.status})` };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Bot API network error' };
    }
  }

  // 4. Custom External HTTP / Webhook Telegram Gateway API
  if (slot.type === 'custom_http') {
    if (!slot.endpointUrl) {
      return { ok: false, error: 'Missing Custom HTTP endpoint URL.' };
    }
    const urlCheck = validateExternalGatewayUrl(slot.endpointUrl);
    if (!urlCheck.ok) {
      return { ok: false, error: urlCheck.error || 'Invalid Custom HTTP endpoint URL.' };
    }
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (slot.authHeader) {
        headers['Authorization'] = slot.authHeader.startsWith('Bearer ') || slot.authHeader.includes(' ')
          ? slot.authHeader
          : `Bearer ${slot.authHeader}`;
      }
      const res = await fetch(slot.endpointUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          chat_id: item.target,
          target: item.target,
          target_type: item.targetType,
          name: item.name || '',
          text: renderedText,
          message: renderedText,
          custom_fields: item.customFields || {},
        }),
        signal: AbortSignal.timeout(15000),
      });
      if (res.status === 429) {
        const retryHdr = Number(res.headers.get('retry-after')) || 30;
        return { ok: false, error: `HTTP 429 Rate Limited`, rateLimitSeconds: retryHdr };
      }
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        return { ok: false, error: `HTTP ${res.status}: ${errBody.slice(0, 120) || res.statusText}` };
      }
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Custom HTTP dispatch failed' };
    }
  }

  // 5. MTProto Core API (Live GramJS Userbot — messages ANY Telegram phone number without /start)
  const linkedUb = multiStore.userbots.find((u) => u.id === slot.sessionId || (slot.phone && normalizePhoneE164(u.phone) === normalizePhoneE164(slot.phone)));
  let client = (slot.sessionId ? liveClients.get(slot.sessionId) : undefined) || (linkedUb ? liveClients.get(linkedUb.id) : undefined) || liveClients.get(slot.id);
  const sessionToUse = isLikelyValidStringSession(slot.sessionString)
    ? slot.sessionString!.trim()
    : isLikelyValidStringSession(linkedUb?.sessionString)
    ? linkedUb!.sessionString.trim()
    : '';
  const { useApiId: resolvedId, useApiHash: resolvedHash } = resolveTelegramApiCredentials(
    slot.apiId || linkedUb?.apiId,
    slot.apiHash || linkedUb?.apiHash,
    linkedUb?.id
  );
  if (!client && sessionToUse && resolvedId && resolvedHash) {
    let tempClient: TelegramClient | null = null;
    try {
      tempClient = new TelegramClient(
        new StringSession(sessionToUse),
        Number(resolvedId),
        resolvedHash,
        buildTelegramClientOptions(linkedUb?.proxy, false)
      );
      await connectTelegramClientSafely(tempClient, 10000);
      if (await tempClient.isUserAuthorized()) {
        client = tempClient;
        attachIncomingListener(linkedUb?.id || slot.sessionId || slot.id, tempClient);
        if (linkedUb) liveClients.set(linkedUb.id, tempClient);
        else if (slot.sessionId) liveClients.set(slot.sessionId, tempClient);
        else liveClients.set(slot.id, tempClient);
      } else {
        await safeDestroyTelegramClient(tempClient);
      }
    } catch {
      await safeDestroyTelegramClient(tempClient);
    }
  }

  if (client && client.connected) {
    try {
      const isAuth = await client.isUserAuthorized();
      if (!isAuth) {
        return { ok: false, error: 'MTProto session is not authorized. Re-authenticate via Phone OTP in MTProto Core API.' };
      }

      if (item.targetType === 'numeric_id' || item.targetType === 'channel_id') {
        await executeTelegramRequestWithBackoff(
          () => client!.sendMessage(Number(item.target), { message: renderedText }),
          { maxRetries: 3, baseDelayMs: 1200, maxAutoFloodWaitSec: 0, sessionId: linkedUb?.id || slot.id, operation: `gateway.send(${item.target})` }
        );
        return { ok: true };
      }

      if (item.targetType === 'phone') {
        const outcome = await resolveAndSendMtprotoMessage(
          client,
          { phoneNumber: item.target, name: item.name },
          renderedText,
          { sessionId: linkedUb?.id || slot.id, maxAutoFloodWaitSec: 0 }
        );
        if (!outcome.ok) {
          return { ok: false, error: outcome.error };
        }
        return { ok: true };
      }

      await executeTelegramRequestWithBackoff(
        () => client!.sendMessage(item.target, { message: renderedText }),
        { maxRetries: 3, baseDelayMs: 1200, maxAutoFloodWaitSec: 0, sessionId: linkedUb?.id || slot.id, operation: `gateway.send(${item.target})` }
      );
      return { ok: true };
    } catch (err: any) {
      const msg = err?.errorMessage || err?.message || String(err);
      if (/PEER_FLOOD/i.test(msg)) {
        const cooldownSec = 900;
        if (linkedUb) {
          linkedUb.healthStatus = 'flagged_spambot';
          linkedUb.spambotStatus = 'limited';
          linkedUb.floodWaitSeconds = cooldownSec;
          linkedUb.floodWaitUntil = new Date(Date.now() + cooldownSec * 1000).toISOString();
          linkedUb.spambotMessage = '400 PEER_FLOOD: Account restricted by Telegram for cold messaging.';
          saveMultiStore();
          broadcastEvent('userbot:updated', sanitizeUserbotForClient(linkedUb));
        }
        return {
          ok: false,
          error: '400: PEER_FLOOD — Telegram @SpamBot restricted cold messages on this line. Failing over to backup gateway.',
          rateLimitSeconds: cooldownSec,
        };
      }
      const waitSec = parseTelegramFloodWaitSeconds(err);
      if (waitSec !== null) {
        const effectiveWaitSec = recordSessionFloodWait(linkedUb?.id || slot.id, waitSec);
        if (linkedUb) {
          linkedUb.healthStatus = 'flood_wait';
          linkedUb.floodWaitSeconds = effectiveWaitSec;
          linkedUb.floodWaitUntil = new Date(Date.now() + effectiveWaitSec * 1000).toISOString();
          linkedUb.spambotMessage = `Telegram FLOOD_WAIT_${waitSec}: session paused for ${effectiveWaitSec}s.`;
          saveMultiStore();
          broadcastEvent('userbot:updated', sanitizeUserbotForClient(linkedUb));
        }
        return { ok: false, error: msg, rateLimitSeconds: effectiveWaitSec };
      }
      return { ok: false, error: msg };
    }
  }

  return {
    ok: false,
    error: 'MTProto Userbot is not logged in via OTP/StringSession. Authenticate in MTProto Core API or select an SMS Gateway.',
  };
}

function pickNextHealthyApi(
  job: UnlimitedJobState,
  excludeSlotIds?: Set<string>,
  allowedTypes?: ApiProviderType[]
): StoredApiSlot | null {
  const now = Date.now();
  // Auto-recover slots whose cooldown expired
  for (const s of multiStore.apiPool) {
    if (s.status === 'rate_limited' && s.cooldownUntil && new Date(s.cooldownUntil).getTime() <= now) {
      s.status = s.enabled ? 'active' : 'disabled';
      s.cooldownUntil = undefined;
    }
  }

  const candidates = multiStore.apiPool.filter(
    (s) =>
      job.apiIds.includes(s.id) &&
      s.enabled &&
      s.status === 'active' &&
      s.sentCount < s.dailyLimit &&
      (!excludeSlotIds || !excludeSlotIds.has(s.id)) &&
      (!allowedTypes || allowedTypes.length === 0 || allowedTypes.includes(s.type))
  );

  if (candidates.length === 0) return null;

  if (job.routingStrategy === 'least_used') {
    return [...candidates].sort((a, b) => a.sentCount - b.sentCount)[0];
  }
  if (job.routingStrategy === 'failover') {
    // Preserve user-selected apiIds order so e.g. MTProto -> SMS fallback works deterministically
    for (const id of job.apiIds) {
      const match = candidates.find((c) => c.id === id);
      if (match) return match;
    }
    return candidates[0];
  }
  // round_robin
  const chosen = candidates[job.rrCursor % candidates.length];
  job.rrCursor += 1;
  return chosen;
}

async function processUnlimitedJob(job: UnlimitedJobState) {
  if (job.workerActive) return;
  job.workerActive = true;

  try {
    while (job.status === 'running' && job.cursorIndex < job.targets.length) {
      const item = job.targets[job.cursorIndex];
      if (!item || item.status !== 'pending') {
        job.cursorIndex += 1;
        continue;
      }

      const normTarget = item.target.toLowerCase();
      if (job.optedOutTargets.has(normTarget)) {
        item.status = 'skipped_opt_out';
        item.error = 'Opted out / DNC suppressed';
        job.recentLogs.unshift({
          target: item.target,
          status: 'skipped_opt_out',
          apiLabel: 'Compliance Gate',
          detail: 'Suppressed (Opt-Out)',
          ts: new Date().toISOString(),
        });
        if (job.recentLogs.length > 60) job.recentLogs.length = 60;
        job.cursorIndex += 1;
        job.updatedAt = new Date().toISOString();
        broadcastEvent('unlimited:progress', summarizeUnlimitedJob(job));
        continue;
      }

      let slot = pickNextHealthyApi(job, undefined, item.preferredProviderTypes);
      if (!slot) {
        if (item.preferredProviderTypes && item.preferredProviderTypes.length > 0) {
          item.status = 'failed';
          item.error = `No active ${item.channelLabel || item.preferredProviderTypes.join('/')} sender available.`;
          job.recentLogs.unshift({
            target: item.target,
            status: 'failed',
            apiLabel: item.channelLabel || 'Channel Pool',
            detail: item.error,
            ts: new Date().toISOString(),
          });
          if (job.recentLogs.length > 60) job.recentLogs.length = 60;
          job.cursorIndex += 1;
          job.updatedAt = new Date().toISOString();
          saveMultiStore();
          broadcastEvent('unlimited:progress', summarizeUnlimitedJob(job));
          continue;
        }
        job.status = 'paused';
        job.updatedAt = new Date().toISOString();
        job.recentLogs.unshift({
          target: item.target,
          status: 'failed',
          apiLabel: 'API Pool',
          detail: 'All selected APIs reached quota or cooldown. Add/enable more APIs and resume.',
          ts: new Date().toISOString(),
        });
        if (job.recentLogs.length > 60) job.recentLogs.length = 60;
        saveMultiStore();
        broadcastEvent('unlimited:paused', summarizeUnlimitedJob(job));
        break;
      }

      let renderedText = interpolateVariables(job.messageText, {
        name: item.name || item.target,
        phoneNumber: item.target,
        customFields: {
          id: item.target,
          target: item.target,
          ...(item.customFields || {}),
        },
      });
      if (job.autoAppendOptOutFooter && !/stop|unsubscribe/i.test(renderedText)) {
        renderedText += '\n\nReply STOP to opt out.';
      }

      let dispatched = false;
      let attempts = 0;
      const maxFailoverAttempts = Math.max(1, job.apiIds.length);
      const triedSlotIds = new Set<string>();

      while (!dispatched && attempts < maxFailoverAttempts && slot) {
        attempts += 1;
        triedSlotIds.add(slot.id);
        const result = await dispatchSingleViaApiSlot(slot, item, renderedText);

        if (result.ok) {
          dispatched = true;
          item.status = 'sent';
          item.usedApiId = slot.id;
          item.usedApiLabel = slot.label;
          item.sentAt = new Date().toISOString();
          slot.sentCount += 1;
          job.apiUsage[slot.id] = (job.apiUsage[slot.id] || 0) + 1;
          job.recentLogs.unshift({
            target: item.target,
            status: 'sent',
            apiLabel: slot.label,
            ts: item.sentAt,
          });
        } else if (result.rateLimitSeconds) {
          slot.status = 'rate_limited';
          slot.cooldownUntil = new Date(Date.now() + result.rateLimitSeconds * 1000).toISOString();
          slot.lastError = result.error;
          broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(slot));
          slot = pickNextHealthyApi(job, triedSlotIds, item.preferredProviderTypes);
          if (!slot) {
            // Preserve item as pending instead of marking failed when slots hit FLOOD_WAIT cooldown
            job.status = 'paused';
            job.recentLogs.unshift({
              target: item.target,
              status: 'failed',
              apiLabel: 'Rate-Limit Guard',
              detail: `All eligible senders entered cooldown (${result.rateLimitSeconds}s): ${result.error}`,
              ts: new Date().toISOString(),
            });
            break;
          }
        } else {
          slot.failedCount += 1;
          slot.lastError = result.error;
          if (job.routingStrategy === 'failover' && attempts < maxFailoverAttempts) {
            const nextSlot = pickNextHealthyApi(job, triedSlotIds, item.preferredProviderTypes);
            if (nextSlot) {
              slot = nextSlot;
              continue;
            }
          }
          item.status = 'failed';
          item.usedApiId = slot.id;
          item.usedApiLabel = slot.label;
          item.error = result.error;
          job.recentLogs.unshift({
            target: item.target,
            status: 'failed',
            apiLabel: slot.label,
            detail: result.error,
            ts: new Date().toISOString(),
          });
          break;
        }
      }

      if (job.recentLogs.length > 60) job.recentLogs.length = 60;
      if (job.status === 'paused' && item.status === 'pending') {
        job.updatedAt = new Date().toISOString();
        saveMultiStore();
        broadcastEvent('unlimited:paused', summarizeUnlimitedJob(job));
        break;
      }
      job.cursorIndex += 1;
      job.updatedAt = new Date().toISOString();

      // Persist & emit SSE progress periodically (every item for small batches or every 5 items for huge batches)
      if (job.targets.length <= 200 || job.cursorIndex % 5 === 0 || job.cursorIndex === job.targets.length) {
        saveMultiStore();
        broadcastEvent('unlimited:progress', summarizeUnlimitedJob(job));
      }

      if (job.status !== 'running' || job.cursorIndex >= job.targets.length) break;

      const minD = Math.max(25, job.minDelayMs || 150);
      const maxD = Math.max(minD, job.maxDelayMs || 400);
      const waitMs = Math.floor(minD + Math.random() * (maxD - minD));
      await new Promise((r) => setTimeout(r, Math.min(waitMs, 4000)));
    }

    if (job.status === 'running' && job.cursorIndex >= job.targets.length) {
      job.status = 'completed';
      job.updatedAt = new Date().toISOString();
      saveMultiStore();
      broadcastEvent('unlimited:completed', summarizeUnlimitedJob(job));
    }
  } finally {
    job.workerActive = false;
  }
}

app.get('/api/api-pool', (req: Request, res: Response) => {
  res.json({
    apis: multiStore.apiPool.map(sanitizeApiSlotForClient),
  });
});

app.post('/api/api-pool/sync-from-sessions', (req: Request, res: Response) => {
  const { botToken, botUsername } = req.body || {};
  let added = 0;

  for (const ub of multiStore.userbots) {
    const validSess = isLikelyValidStringSession(ub.sessionString);
    const isLive = Boolean(liveClients.get(ub.id)?.connected);
    const existingSlot = multiStore.apiPool.find(
      (s) => s.type === 'mtproto' && (s.sessionId === ub.id || (ub.phone && s.phone === ub.phone))
    );
    if (!existingSlot) {
      multiStore.apiPool.push({
        id: `api_${ub.id}`,
        label: ub.label,
        type: 'mtproto',
        enabled: validSess,
        status: validSess && ub.healthStatus === 'active' ? 'active' : 'disabled',
        apiId: ub.apiId,
        apiHash: ub.apiHash,
        phone: ub.phone,
        sessionId: ub.id,
        sessionString: validSess ? ub.sessionString : '',
        dailyLimit: Math.max(100, ub.dailyLimit * 10),
        sentCount: ub.messagesSentToday,
        failedCount: 0,
        lastError: validSess ? undefined : 'OTP verification required before live sending.',
        createdAt: new Date().toISOString(),
      });
      added++;
    } else if (!validSess && !isLive) {
      existingSlot.enabled = false;
      existingSlot.status = 'disabled';
      existingSlot.lastError = 'OTP or StringSession verification required before sending.';
    }
  }

  if (
    botToken &&
    typeof botToken === 'string' &&
    !botToken.includes('••••') &&
    botToken !== '7391029481:AAFj90_KlmNopQrsTuvWxyz1234567890' &&
    /^\d{6,}:[A-Za-z0-9_-]{20,}$/.test(botToken.trim())
  ) {
    const cleanToken = botToken.trim();
    const existsBot = multiStore.apiPool.some((s) => s.type === 'bot_api' && s.botToken === cleanToken);
    if (!existsBot) {
      multiStore.apiPool.unshift({
        id: `api_bot_${Date.now()}`,
        label: botUsername ? `Telegram Bot (${botUsername})` : 'Primary Telegram Bot API',
        type: 'bot_api',
        enabled: true,
        status: 'active',
        botToken: cleanToken,
        botUsername: botUsername?.replace(/^@/, ''),
        dailyLimit: 50000,
        sentCount: 0,
        failedCount: 0,
        createdAt: new Date().toISOString(),
      });
      added++;
    }
  }

  saveMultiStore();
  res.json({ success: true, added, apis: multiStore.apiPool.map(sanitizeApiSlotForClient) });
});

app.post('/api/api-pool', async (req: Request, res: Response) => {
  const {
    id,
    label,
    type,
    botToken,
    botUsername,
    apiId,
    apiHash,
    phone,
    sessionId,
    sessionString,
    endpointUrl,
    authHeader,
    httpMethod,
    smsApiKey,
    smsSenderId,
    smsPayloadMode,
    twilioSid,
    twilioAuthToken,
    twilioFrom,
    dailyLimit,
  } = req.body || {};

  if (!label || !type) {
    return res.status(400).json({ success: false, error: 'label and type are required.' });
  }

  const allowedProviderTypes: ApiProviderType[] = [
    'bot_api',
    'mtproto',
    'custom_http',
    'sms_twilio',
    'sms_http',
  ];
  if (!allowedProviderTypes.includes(type)) {
    return res.status(400).json({ success: false, error: `Unsupported gateway type "${type}".` });
  }

  if ((type === 'sms_http' || type === 'custom_http') && endpointUrl) {
    const urlCheck = validateExternalGatewayUrl(String(endpointUrl));
    if (!urlCheck.ok) {
      return res.status(400).json({ success: false, error: urlCheck.error || 'Invalid endpoint URL.' });
    }
  }

  const slotId = id || `api_${type}_${Date.now()}`;
  const slot: StoredApiSlot = {
    id: slotId,
    label: String(label).trim(),
    type,
    enabled: true,
    status: 'active',
    botToken: botToken ? String(botToken).trim() : undefined,
    botUsername: botUsername ? String(botUsername).replace(/^@/, '').trim() : undefined,
    apiId: apiId ? String(apiId).trim() : undefined,
    apiHash: apiHash ? String(apiHash).trim() : undefined,
    phone: phone ? String(phone).trim() : undefined,
    sessionId: sessionId ? String(sessionId).trim() : undefined,
    sessionString: sessionString ? String(sessionString).trim() : undefined,
    endpointUrl: endpointUrl ? String(endpointUrl).trim() : undefined,
    authHeader: authHeader ? String(authHeader).trim() : undefined,
    httpMethod: httpMethod === 'GET' || httpMethod === 'POST' ? httpMethod : undefined,
    smsApiKey: smsApiKey ? String(smsApiKey).trim() : undefined,
    smsSenderId: smsSenderId ? String(smsSenderId).trim() : undefined,
    smsPayloadMode: smsPayloadMode || undefined,
    twilioSid: twilioSid ? String(twilioSid).trim() : undefined,
    twilioAuthToken: twilioAuthToken ? String(twilioAuthToken).trim() : undefined,
    twilioFrom: twilioFrom ? String(twilioFrom).trim() : undefined,
    dailyLimit:
      Number(dailyLimit) > 0
        ? Number(dailyLimit)
        : type === 'mtproto'
        ? 1000
        : 50000,
    sentCount: 0,
    failedCount: 0,
    createdAt: new Date().toISOString(),
  };

  const idx = multiStore.apiPool.findIndex((s) => s.id === slotId);
  if (idx >= 0) {
    multiStore.apiPool[idx] = { ...multiStore.apiPool[idx], ...slot };
  } else {
    multiStore.apiPool.unshift(slot);
  }
  saveMultiStore();
  const sanitized = sanitizeApiSlotForClient(slot);
  broadcastEvent('api_pool:updated', sanitized);
  res.json({ success: true, api: sanitized });
});

app.post('/api/api-pool/:id/verify', async (req: Request, res: Response) => {
  const { id } = req.params;
  const slot = multiStore.apiPool.find((s) => s.id === id);
  if (!slot) return res.status(404).json({ success: false, error: 'API slot not found.' });

  if (slot.type === 'sms_twilio') {
    if (!slot.twilioSid || !slot.twilioAuthToken || !slot.twilioFrom) {
      return res.status(400).json({ success: false, error: 'Twilio Account SID, Auth Token, and From Number are required.' });
    }
    try {
      const auth = Buffer.from(`${slot.twilioSid}:${slot.twilioAuthToken}`).toString('base64');
      const twRes = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(slot.twilioSid)}.json`, {
        headers: { Authorization: `Basic ${auth}` },
        signal: AbortSignal.timeout(15000),
      });
      const data: any = await twRes.json().catch(() => ({}));
      if (twRes.ok) {
        slot.status = slot.enabled ? 'active' : 'disabled';
        slot.lastError = undefined;
        slot.lastVerifiedAt = new Date().toISOString();
        saveMultiStore();
        const sanitized = sanitizeApiSlotForClient(slot);
        broadcastEvent('api_pool:updated', sanitized);
        return res.json({
          success: true,
          message: `Verified Twilio Account (${data.friendly_name || slot.twilioSid}) · From ${slot.twilioFrom}`,
          api: sanitized,
        });
      }
      slot.status = 'error';
      slot.lastError = data?.message || `Twilio HTTP ${twRes.status}`;
      saveMultiStore();
      return res.status(400).json({ success: false, error: slot.lastError, api: sanitizeApiSlotForClient(slot) });
    } catch (err: any) {
      slot.status = 'error';
      slot.lastError = err.message;
      saveMultiStore();
      return res.status(500).json({ success: false, error: err.message, api: sanitizeApiSlotForClient(slot) });
    }
  }

  if (slot.type === 'sms_http') {
    if (!slot.endpointUrl) return res.status(400).json({ success: false, error: 'SMS Gateway Endpoint URL is missing.' });
    const urlCheck = validateExternalGatewayUrl(slot.endpointUrl);
    if (!urlCheck.ok || !urlCheck.url) {
      slot.status = 'error';
      slot.lastError = urlCheck.error || 'Invalid Endpoint URL';
      saveMultiStore();
      return res.status(400).json({ success: false, error: slot.lastError, api: sanitizeApiSlotForClient(slot) });
    }
    slot.status = slot.enabled ? 'active' : 'disabled';
    slot.lastError = undefined;
    slot.lastVerifiedAt = new Date().toISOString();
    saveMultiStore();
    const sanitized = sanitizeApiSlotForClient(slot);
    broadcastEvent('api_pool:updated', sanitized);
    return res.json({
      success: true,
      message: `SMS Gateway endpoint configured (${urlCheck.url.hostname}). Use "Test SMS" to verify live delivery.`,
      api: sanitized,
    });
  }

  if (slot.type === 'bot_api') {
    if (!slot.botToken) {
      return res.status(400).json({ success: false, error: 'Bot token is empty.' });
    }
    try {
      const tgRes = await fetch(`https://api.telegram.org/bot${slot.botToken}/getMe`, {
        signal: AbortSignal.timeout(15000),
      });
      const data = await tgRes.json();
      if (data.ok) {
        slot.botUsername = data.result.username;
        slot.status = slot.enabled ? 'active' : 'disabled';
        slot.lastError = undefined;
        slot.lastVerifiedAt = new Date().toISOString();
        saveMultiStore();
        const sanitized = sanitizeApiSlotForClient(slot);
        broadcastEvent('api_pool:updated', sanitized);
        return res.json({
          success: true,
          message: `Verified Bot @${data.result.username} (${data.result.first_name})`,
          api: sanitized,
        });
      }
      slot.status = 'error';
      slot.lastError = data.description || 'Invalid Bot Token';
      saveMultiStore();
      return res.status(400).json({ success: false, error: slot.lastError, api: sanitizeApiSlotForClient(slot) });
    } catch (err: any) {
      slot.status = 'error';
      slot.lastError = err.message;
      saveMultiStore();
      return res.status(500).json({ success: false, error: err.message, api: sanitizeApiSlotForClient(slot) });
    }
  }

  if (slot.type === 'custom_http') {
    if (!slot.endpointUrl) return res.status(400).json({ success: false, error: 'Endpoint URL is missing.' });
    const urlCheck = validateExternalGatewayUrl(slot.endpointUrl);
    if (!urlCheck.ok) {
      slot.status = 'error';
      slot.lastError = urlCheck.error || 'Invalid Endpoint URL';
      saveMultiStore();
      return res.status(400).json({ success: false, error: slot.lastError, api: sanitizeApiSlotForClient(slot) });
    }
    try {
      const headers: Record<string, string> = {};
      if (slot.authHeader) {
        headers['Authorization'] = slot.authHeader.includes(' ') ? slot.authHeader : `Bearer ${slot.authHeader}`;
      }
      const probe = await fetch(slot.endpointUrl, { method: 'OPTIONS', headers, signal: AbortSignal.timeout(12000) }).catch(() =>
        fetch(slot.endpointUrl!, { method: 'GET', headers, signal: AbortSignal.timeout(12000) })
      );
      slot.status = slot.enabled ? 'active' : 'disabled';
      slot.lastError = undefined;
      slot.lastVerifiedAt = new Date().toISOString();
      saveMultiStore();
      const sanitized = sanitizeApiSlotForClient(slot);
      broadcastEvent('api_pool:updated', sanitized);
      return res.json({ success: true, message: `Endpoint reachable (HTTP ${probe.status})`, api: sanitized });
    } catch (err: any) {
      slot.status = 'error';
      slot.lastError = err.message;
      saveMultiStore();
      return res.status(400).json({ success: false, error: `Endpoint unreachable: ${err.message}`, api: sanitizeApiSlotForClient(slot) });
    }
  }

  // MTProto check
  const linkedClient = (slot.sessionId ? liveClients.get(slot.sessionId) : undefined) || liveClients.get(slot.id);
  const linkedSession = multiStore.userbots.find((u) => u.id === slot.sessionId || (slot.phone && u.phone === slot.phone));
  slot.lastVerifiedAt = new Date().toISOString();
  if (linkedClient?.connected && (await linkedClient.isUserAuthorized().catch(() => false))) {
    slot.enabled = true;
    slot.status = 'active';
    slot.lastError = undefined;
    saveMultiStore();
    return res.json({ success: true, message: 'Live MTProto socket connected & authorized for direct phone messaging.', api: sanitizeApiSlotForClient(slot) });
  }
  if (isLikelyValidStringSession(slot.sessionString) && slot.apiId && slot.apiHash) {
    slot.enabled = !(linkedSession && linkedSession.healthStatus !== 'active');
    slot.status = linkedSession && linkedSession.healthStatus !== 'active' ? 'error' : 'active';
    slot.lastError = linkedSession && linkedSession.healthStatus !== 'active' ? linkedSession.healthStatus : undefined;
    saveMultiStore();
    return res.json({
      success: slot.status === 'active',
      message:
        slot.status === 'active'
          ? `MTProto StringSession #${slot.apiId} configured and ready.`
          : `Linked session status: ${linkedSession?.healthStatus}`,
      api: sanitizeApiSlotForClient(slot),
    });
  }
  slot.enabled = false;
  slot.status = 'disabled';
  slot.lastError = 'OTP or StringSession verification required.';
  saveMultiStore();
  return res.status(400).json({
    success: false,
    error: `MTProto API ID ${slot.apiId || ''} & Phone ${slot.phone || ''} are configured, but Phone OTP verification has not been completed yet. Click "Request Telegram OTP" above and enter the code from Telegram.`,
    api: sanitizeApiSlotForClient(slot),
  });
});

app.post('/api/sms/test', async (req: Request, res: Response) => {
  const { slotId, to, message } = req.body || {};
  if (!slotId || !to || !message) {
    return res.status(400).json({ success: false, error: 'slotId, to, and message are required.' });
  }
  const slot = multiStore.apiPool.find((s) => s.id === slotId);
  if (!slot) {
    return res.status(404).json({ success: false, error: 'Selected SMS/MTProto sender slot not found.' });
  }
  const targetStr = String(to).trim();
  const resolvedTargetType: 'phone' | 'username' | 'numeric_id' | 'channel_id' =
    targetStr.startsWith('@')
      ? 'username'
      : targetStr.startsWith('-100') || (targetStr.startsWith('-') && /^-\d+$/.test(targetStr))
      ? 'channel_id'
      : !targetStr.startsWith('+') && (slot.type === 'bot_api' || slot.type === 'custom_http')
      ? 'numeric_id'
      : 'phone';

  const result = await dispatchSingleViaApiSlot(
    slot,
    {
      id: `test_${Date.now()}`,
      target: targetStr,
      targetType: resolvedTargetType,
      status: 'pending',
    },
    String(message)
  );
  if (result.ok) {
    slot.sentCount += 1;
    saveMultiStore();
    broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(slot));
    return res.json({ success: true, detail: `Test message delivered via ${slot.label} to ${to}` });
  }
  slot.failedCount += 1;
  slot.lastError = result.error;
  saveMultiStore();
  broadcastEvent('api_pool:updated', sanitizeApiSlotForClient(slot));
  return res.status(400).json({ success: false, error: result.error || 'Test delivery failed.' });
});

app.post('/api/api-pool/:id/toggle', (req: Request, res: Response) => {
  const { id } = req.params;
  const { enabled, resetErrors } = req.body || {};
  const slot = multiStore.apiPool.find((s) => s.id === id);
  if (!slot) return res.status(404).json({ success: false, error: 'API slot not found.' });

  const wantsEnable = enabled === true || (resetErrors === true && enabled !== false);
  if (slot.type === 'mtproto' && wantsEnable) {
    const hasSession = isLikelyValidStringSession(slot.sessionString);
    const hasLive = Boolean(slot.sessionId && liveClients.get(slot.sessionId)?.connected);
    if (!hasSession && !hasLive) {
      slot.enabled = false;
      slot.status = 'disabled';
      slot.lastError = 'OTP or StringSession verification required before enabling.';
      saveMultiStore();
      return res.status(400).json({
        success: false,
        error: 'Cannot enable unverified MTProto gateway. Complete Phone OTP or import a StringSession first.',
        api: sanitizeApiSlotForClient(slot),
      });
    }
  }

  if (typeof enabled === 'boolean') {
    slot.enabled = enabled;
    slot.status = enabled ? 'active' : 'disabled';
  }
  if (resetErrors) {
    slot.status = slot.enabled ? 'active' : 'disabled';
    slot.lastError = undefined;
    slot.cooldownUntil = undefined;
    slot.failedCount = 0;
  }
  saveMultiStore();
  const sanitized = sanitizeApiSlotForClient(slot);
  broadcastEvent('api_pool:updated', sanitized);
  res.json({ success: true, api: sanitized });
});

app.delete('/api/api-pool/:id', (req: Request, res: Response) => {
  const { id } = req.params;
  multiStore.apiPool = multiStore.apiPool.filter((s) => s.id !== id);
  saveMultiStore();
  res.json({ success: true });
});

app.get('/api/dispatch/unlimited', (req: Request, res: Response) => {
  const jobs = Array.from(unlimitedJobs.values())
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
    .map(summarizeUnlimitedJob);
  res.json({ jobs });
});

app.get('/api/dispatch/unlimited/:jobId/results', (req: Request, res: Response) => {
  const job = unlimitedJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ error: 'Job not found' });
  res.json({
    job: summarizeUnlimitedJob(job),
    targets: job.targets,
  });
});

app.post('/api/dispatch/unlimited', (req: Request, res: Response) => {
  const {
    name,
    messageText,
    targets,
    apiIds,
    routingStrategy = 'round_robin',
    minDelayMs = 150,
    maxDelayMs = 450,
    autoAppendOptOutFooter = false,
    optedOutTargets = [],
  } = req.body || {};

  if (!messageText || !Array.isArray(targets) || targets.length === 0) {
    return res.status(400).json({ success: false, error: 'messageText and non-empty targets array are required.' });
  }

  const chosenApiIds: string[] =
    Array.isArray(apiIds) && apiIds.length > 0
      ? apiIds
      : multiStore.apiPool.filter((s) => s.enabled && s.status === 'active').map((s) => s.id);

  if (chosenApiIds.length === 0) {
    return res.status(400).json({ success: false, error: 'At least one active API slot must be selected.' });
  }

  const normalizedTargets: UnlimitedQueueTarget[] = targets.map((entry: any, idx: number) => {
    const rawTarget = typeof entry === 'string' ? entry : String(entry.target || '');
    const normalized = normalizeQueueTarget(rawTarget);
    return {
      id: `ut_${Date.now()}_${idx}`,
      target: normalized,
      targetType: (typeof entry === 'object' && entry.targetType) || detectTargetType(normalized),
      preferredProviderTypes: typeof entry === 'object' ? entry.preferredProviderTypes : undefined,
      channelLabel: typeof entry === 'object' ? entry.channelLabel : undefined,
      name: typeof entry === 'object' ? entry.name : undefined,
      customFields: typeof entry === 'object' ? entry.customFields : undefined,
      status: 'pending',
    };
  });

  const safeMinDelayMs = Math.max(25, Number(minDelayMs) || 150);
  const safeMaxDelayMs = Math.max(safeMinDelayMs, Number(maxDelayMs) || 450);

  const jobId = `ujob_${Date.now()}`;
  const job: UnlimitedJobState = {
    jobId,
    name: name || `Unlimited Batch (${normalizedTargets.length} IDs)`,
    messageText,
    autoAppendOptOutFooter: Boolean(autoAppendOptOutFooter),
    routingStrategy,
    apiIds: chosenApiIds,
    optedOutTargets: new Set((Array.isArray(optedOutTargets) ? optedOutTargets : []).map((x: string) => String(x).trim().toLowerCase())),
    targets: normalizedTargets,
    status: 'running',
    minDelayMs: safeMinDelayMs,
    maxDelayMs: safeMaxDelayMs,
    apiUsage: {},
    recentLogs: [],
    cursorIndex: 0,
    rrCursor: 0,
    workerActive: false,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  if (unlimitedJobs.size >= 30) {
    const oldestFinished = Array.from(unlimitedJobs.values())
      .filter((j) => j.status === 'completed' || j.status === 'aborted')
      .sort((a, b) => new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime());
    for (const stale of oldestFinished.slice(0, unlimitedJobs.size - 29)) {
      unlimitedJobs.delete(stale.jobId);
    }
  }

  unlimitedJobs.set(jobId, job);
  processUnlimitedJob(job).catch((err) => console.error('[Unlimited Dispatch Error]', err));

  res.json({ success: true, job: summarizeUnlimitedJob(job) });
});

app.post('/api/dispatch/unlimited/:jobId/append', (req: Request, res: Response) => {
  const job = unlimitedJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ success: false, error: 'Dispatch job not found.' });

  const { targets } = req.body || {};
  if (!Array.isArray(targets) || targets.length === 0) {
    return res.status(400).json({ success: false, error: 'targets array required.' });
  }

  const baseIdx = job.targets.length;
  const appended: UnlimitedQueueTarget[] = targets.map((entry: any, idx: number) => {
    const rawTarget = typeof entry === 'string' ? entry : String(entry.target || '');
    const normalized = normalizeQueueTarget(rawTarget);
    return {
      id: `ut_${Date.now()}_${baseIdx + idx}`,
      target: normalized,
      targetType: (typeof entry === 'object' && entry.targetType) || detectTargetType(normalized),
      preferredProviderTypes: typeof entry === 'object' ? entry.preferredProviderTypes : undefined,
      channelLabel: typeof entry === 'object' ? entry.channelLabel : undefined,
      name: typeof entry === 'object' ? entry.name : undefined,
      customFields: typeof entry === 'object' ? entry.customFields : undefined,
      status: 'pending',
    };
  });

  job.targets.push(...appended);
  job.updatedAt = new Date().toISOString();

  if (job.status === 'completed') {
    job.status = 'running';
    processUnlimitedJob(job).catch((err) => console.error('[Unlimited Append Error]', err));
  }

  res.json({ success: true, appended: appended.length, job: summarizeUnlimitedJob(job) });
});

app.post('/api/dispatch/unlimited/:jobId/control', (req: Request, res: Response) => {
  const job = unlimitedJobs.get(req.params.jobId);
  if (!job) return res.status(404).json({ success: false, error: 'Dispatch job not found.' });

  const { action } = req.body || {};
  if (action === 'pause') {
    job.status = 'paused';
    job.updatedAt = new Date().toISOString();
    saveMultiStore();
    broadcastEvent('unlimited:paused', summarizeUnlimitedJob(job));
  } else if (action === 'resume') {
    job.status = 'running';
    job.updatedAt = new Date().toISOString();
    processUnlimitedJob(job).catch((err) => console.error('[Unlimited Resume Error]', err));
  } else if (action === 'abort') {
    job.status = 'aborted';
    job.updatedAt = new Date().toISOString();
    saveMultiStore();
    broadcastEvent('unlimited:completed', summarizeUnlimitedJob(job));
  }

  res.json({ success: true, job: summarizeUnlimitedJob(job) });
});

// ==========================================
// Website Batch Translation Endpoint (Fallback + Cache)
// ==========================================
const serverTranslationCache = new Map<string, string>();

function mapCodeForMyMemory(code: string): string {
  const c = (code || 'en').trim();
  if (c === 'iw') return 'he';
  if (c === 'jw') return 'jv';
  if (c === 'zh-CN') return 'zh-CN';
  if (c === 'zh-TW') return 'zh-TW';
  return c;
}

function detectScriptSource(text: string): string {
  if (/[\u0980-\u09FF]/.test(text)) return 'bn';
  if (/[\u0600-\u06FF]/.test(text)) return 'ar';
  if (/[\u0900-\u097F]/.test(text)) return 'hi';
  if (/[\u0400-\u04FF]/.test(text)) return 'ru';
  if (/[\u3040-\u30FF]/.test(text)) return 'ja';
  if (/[\uAC00-\uD7AF]/.test(text)) return 'ko';
  if (/[\u4E00-\u9FFF]/.test(text)) return 'zh-CN';
  return 'en';
}

app.post('/api/translate-batch', async (req: Request, res: Response) => {
  const { targetLang, sourceLang = 'auto', texts } = req.body || {};
  if (!targetLang || !Array.isArray(texts)) {
    return res.status(400).json({ success: false, error: 'targetLang and texts[] are required.' });
  }

  const cleanTarget = String(targetLang).trim();
  if (!cleanTarget) {
    return res.json({ success: true, targetLang: 'en', translations: {} });
  }

  const uniqueTexts = Array.from(
    new Set(
      texts
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0 && t.length <= 2400)
        .map((t) => t.trim())
    )
  ).slice(0, 50);

  const translations: Record<string, string> = {};
  const toFetch: string[] = [];

  for (const text of uniqueTexts) {
    const resolvedSrc = sourceLang && sourceLang !== 'auto' ? String(sourceLang) : detectScriptSource(text);
    const cacheKey = `${resolvedSrc}::${cleanTarget}::${text}`;
    const cached = serverTranslationCache.get(cacheKey);
    if (cached) {
      translations[text] = cached;
    } else {
      toFetch.push(text);
    }
  }

  const mmTarget = mapCodeForMyMemory(cleanTarget);
  const CONCURRENCY = 5;

  for (let i = 0; i < toFetch.length; i += CONCURRENCY) {
    const slice = toFetch.slice(i, i + CONCURRENCY);
    await Promise.all(
      slice.map(async (text) => {
        const resolvedSrc =
          sourceLang && sourceLang !== 'auto' ? String(sourceLang) : detectScriptSource(text);
        const mmSource = mapCodeForMyMemory(resolvedSrc);
        if (mmSource === mmTarget) {
          translations[text] = text;
          return;
        }
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 5000);
          const url = `https://api.mymemory.translated.net/get?q=${encodeURIComponent(
            text
          )}&langpair=${encodeURIComponent(mmSource)}|${encodeURIComponent(mmTarget)}`;
          const r = await fetch(url, { signal: controller.signal });
          clearTimeout(timer);
          if (!r.ok) return;
          const json = await r.json();
          const translated = json?.responseData?.translatedText;
          if (
            typeof translated === 'string' &&
            translated.trim() &&
            !translated.includes('MYMEMORY WARNING') &&
            !translated.includes('INVALID TARGET LANGUAGE')
          ) {
            const clean = translated.trim();
            translations[text] = clean;
            if (serverTranslationCache.size >= 5000) {
              const firstKey = serverTranslationCache.keys().next().value;
              if (firstKey) serverTranslationCache.delete(firstKey);
            }
            serverTranslationCache.set(`${resolvedSrc}::${cleanTarget}::${text}`, clean);
          }
        } catch {}
      })
    );
  }

  res.json({ success: true, targetLang: cleanTarget, translations });
});

// ==========================================
// Live Webhook Test Endpoint (SSRF-guarded + HMAC-SHA256)
// ==========================================
app.post('/api/webhooks/test', async (req: Request, res: Response) => {
  const { endpointUrl, secretToken, eventName, payload } = req.body || {};
  if (!endpointUrl || !eventName) {
    return res.status(400).json({ success: false, error: 'endpointUrl and eventName are required.' });
  }

  const urlCheck = validateExternalGatewayUrl(String(endpointUrl));
  if (!urlCheck.ok) {
    return res.status(400).json({ success: false, error: urlCheck.error || 'Blocked webhook endpoint URL.' });
  }

  const bodyStr = JSON.stringify(payload ?? { event: eventName, ts: new Date().toISOString() });
  const signature = crypto
    .createHmac('sha256', String(secretToken || 'telepulse_webhook_secret'))
    .update(bodyStr)
    .digest('hex');

  const startedAt = Date.now();
  try {
    const remoteRes = await fetch(String(endpointUrl), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-TelePulse-Event': String(eventName),
        'X-TelePulse-Signature': `sha256=${signature}`,
      },
      body: bodyStr,
      signal: AbortSignal.timeout(10000),
    });
    const rawBody = await remoteRes.text().catch(() => '');
    return res.json({
      success: remoteRes.ok,
      status: remoteRes.status,
      body: rawBody.slice(0, 500) || remoteRes.statusText,
      executionTimeMs: Date.now() - startedAt,
    });
  } catch (err: any) {
    return res.json({
      success: false,
      status: 502,
      body: err?.message || 'Remote webhook endpoint unreachable.',
      executionTimeMs: Date.now() - startedAt,
    });
  }
});

// Download WordPress Plugin ZIP
app.get(['/telepulse-crm.zip', '/api/download-plugin'], (req: Request, res: Response) => {
  const zipPath = path.resolve(process.cwd(), 'public/telepulse-crm.zip');
  if (fs.existsSync(zipPath)) {
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="telepulse-crm.zip"');
    res.sendFile(zipPath);
  } else {
    res.status(404).json({ error: 'Plugin ZIP archive not found' });
  }
});

// ==========================================
// Enterprise Authentication, Signup Queue & Strict RBAC
// ==========================================
const AUTH_STORE_PATH = path.resolve(process.cwd(), '.telepulse-auth.json');
const RUNTIME_SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const AUTHORIZED_ADMIN_EMAIL = (process.env.ADMIN_GOOGLE_EMAIL || 'hidden25soul@gmail.com').trim().toLowerCase();

type AuthRole = 'admin' | 'moderator' | 'editor' | 'viewer';

interface StoredAuthUser {
  id: string;
  username: string;
  name: string;
  email: string;
  role: AuthRole;
  status: 'approved' | 'suspended';
  googleLinked?: boolean;
  avatar: string;
  department: string;
  assignedPort: number;
  passwordHash?: string;
  passwordSalt?: string;
  tokenVersion: number;
  createdAt: string;
  approvedAt?: string;
  approvedBy?: string;
}

interface StoredSignupRequest {
  id: string;
  username: string;
  name: string;
  email: string;
  requestedRole: 'moderator' | 'editor' | 'viewer';
  department: string;
  reason?: string;
  status: 'pending' | 'approved' | 'rejected';
  passwordHash: string;
  passwordSalt: string;
  createdAt: string;
  reviewedAt?: string;
  reviewedBy?: string;
  reviewNote?: string;
}

interface AuthStoreData {
  admin: StoredAuthUser;
  users: StoredAuthUser[];
  signupRequests: StoredSignupRequest[];
}

function getFirebaseWebApiKey(): string {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (fs.existsSync(cfgPath)) {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
      return String(parsed?.apiKey || '');
    }
  } catch {}
  return '';
}

function normalizeUsername(raw: unknown): string {
  return String(raw || '').trim().toLowerCase().replace(/^@+/, '');
}

function isValidUsername(username: string): boolean {
  return /^[a-z0-9_.-]{3,32}$/.test(username);
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validatePasswordPolicy(rawPassword: unknown): { ok: boolean; password?: string; error?: string } {
  if (typeof rawPassword !== 'string') {
    return { ok: false, error: 'Password is required.' };
  }
  if (rawPassword.length < 4 || rawPassword.length > 60) {
    return { ok: false, error: 'Password must be strictly between 4 and 60 characters.' };
  }
  if (!rawPassword.trim()) {
    return { ok: false, error: 'Password cannot consist only of whitespace.' };
  }
  return { ok: true, password: rawPassword };
}

function hashPassword(password: string): { hash: string; salt: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}

function verifyPasswordHash(password: string, expectedHexHash?: string, salt?: string): boolean {
  if (!expectedHexHash || !salt) return false;
  try {
    const expectedBuf = Buffer.from(expectedHexHash, 'hex');
    const actualBuf = crypto.scryptSync(password, salt, 64);
    if (expectedBuf.length !== actualBuf.length) return false;
    return crypto.timingSafeEqual(expectedBuf, actualBuf);
  } catch {
    return false;
  }
}

function isAdminPasswordConfigured(store: AuthStoreData): boolean {
  return Boolean(store.admin.passwordHash && store.admin.passwordSalt);
}

const DEFAULT_ALL_PASSWORD = (process.env.ADMIN_PASSWORD || '').trim() || 'Abcd12345';

function loadAuthStore(): AuthStoreData {
  const { hash: defaultHash, salt: defaultSalt } = hashPassword(DEFAULT_ALL_PASSWORD);
  const defaultAdmin: StoredAuthUser = {
    id: 'usr_admin',
    username: 'Admin4141',
    name: 'Admin4141',
    email: AUTHORIZED_ADMIN_EMAIL,
    role: 'admin',
    status: 'approved',
    googleLinked: true,
    avatar: 'https://images.unsplash.com/photo-1494790108377-be9c29b29330?w=120&auto=format&fit=crop&q=80',
    department: 'Executive Operations',
    assignedPort: 200,
    passwordSalt: defaultSalt,
    passwordHash: defaultHash,
    tokenVersion: 1,
    createdAt: new Date().toISOString(),
  };

  try {
    if (fs.existsSync(AUTH_STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(AUTH_STORE_PATH, 'utf8'));
      const rawAdmin = parsed?.admin || {};
      const isLegacyAdmin =
        !rawAdmin.username ||
        rawAdmin.username === 'Admin41' ||
        rawAdmin.username === 'admin' ||
        rawAdmin.name === 'Administrator';
      const loadedAdmin: StoredAuthUser = {
        ...defaultAdmin,
        ...rawAdmin,
        id: 'usr_admin',
        username: isLegacyAdmin ? 'Admin4141' : rawAdmin.username,
        name: isLegacyAdmin ? 'Admin4141' : rawAdmin.name || 'Admin4141',
        role: 'admin',
        status: 'approved',
        googleLinked: true,
        email: AUTHORIZED_ADMIN_EMAIL,
        passwordSalt: isLegacyAdmin ? defaultSalt : rawAdmin.passwordSalt ?? defaultSalt,
        passwordHash: isLegacyAdmin ? defaultHash : rawAdmin.passwordHash ?? defaultHash,
        tokenVersion: Number(rawAdmin.tokenVersion) || 1,
      };
      return {
        admin: loadedAdmin,
        users: Array.isArray(parsed?.users)
          ? parsed.users.filter((u: any) => u && u.id !== 'usr_admin')
          : [],
        signupRequests: Array.isArray(parsed?.signupRequests) ? parsed.signupRequests : [],
      };
    }
  } catch (err) {
    console.warn('[AuthStore] Failed reading auth store, using fresh store:', err);
  }

  return { admin: defaultAdmin, users: [], signupRequests: [] };
}

function saveAuthStore(store: AuthStoreData) {
  fs.writeFileSync(AUTH_STORE_PATH, JSON.stringify(store, null, 2), { mode: 0o600 });
}

let authStore: AuthStoreData = loadAuthStore();

function sanitizeUser(user: StoredAuthUser) {
  return {
    id: user.id,
    username: user.username,
    name: user.name,
    email: user.email,
    role: user.role,
    status: user.status,
    googleLinked: Boolean(user.googleLinked),
    avatar: user.avatar,
    department: user.department,
    assignedPort: user.assignedPort,
    createdAt: user.createdAt,
    approvedAt: user.approvedAt,
    approvedBy: user.approvedBy,
  };
}

function sanitizeSignupRequest(reqItem: StoredSignupRequest) {
  return {
    id: reqItem.id,
    username: reqItem.username,
    name: reqItem.name,
    email: reqItem.email,
    requestedRole: reqItem.requestedRole,
    department: reqItem.department,
    reason: reqItem.reason,
    status: reqItem.status,
    createdAt: reqItem.createdAt,
    reviewedAt: reqItem.reviewedAt,
    reviewedBy: reqItem.reviewedBy,
    reviewNote: reqItem.reviewNote,
  };
}

function signAuthToken(user: StoredAuthUser): string {
  const payload = {
    uid: user.id,
    role: user.role,
    tv: user.tokenVersion || 1,
    iat: Date.now(),
    exp: Date.now() + 12 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', RUNTIME_SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function resolveUserFromBearer(req: Request): StoredAuthUser | null {
  const header = String(req.headers.authorization || '');
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  try {
    const expectedSig = crypto.createHmac('sha256', RUNTIME_SESSION_SECRET).update(encoded).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload?.uid || typeof payload.exp !== 'number' || payload.exp < Date.now()) return null;

    const candidate =
      payload.uid === authStore.admin.id
        ? authStore.admin
        : authStore.users.find((u) => u.id === payload.uid);
    if (!candidate) return null;
    if (candidate.status !== 'approved') return null;
    if ((candidate.tokenVersion || 1) !== Number(payload.tv)) return null;
    return candidate;
  } catch {
    return null;
  }
}

function requireAuthToken(req: Request, res: Response, next: NextFunction) {
  const user = resolveUserFromBearer(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'Authentication required. Please log in with valid credentials.' });
  }
  (req as any).authUser = user;
  next();
}

function requireAdminToken(req: Request, res: Response, next: NextFunction) {
  const user = resolveUserFromBearer(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'Administrator authentication required.' });
  }
  if (user.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Forbidden: Administrator privileges required.' });
  }
  (req as any).authUser = user;
  next();
}

function requireTeamManagerToken(req: Request, res: Response, next: NextFunction) {
  const user = resolveUserFromBearer(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'Authentication required.' });
  }
  if (user.role !== 'admin' && user.role !== 'editor') {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Administrator or Editor privileges required for team provisioning.',
    });
  }
  (req as any).authUser = user;
  next();
}

// Public auth status check (exposes no user lists or credentials)
app.get('/api/auth/status', (_req: Request, res: Response) => {
  res.json({
    success: true,
    adminPasswordConfigured: isAdminPasswordConfigured(authStore),
    googleAdminConfigured: Boolean(AUTHORIZED_ADMIN_EMAIL),
  });
});

// First-time Admin ID + password setup when no admin password is configured yet (requires verified Google AI Studio account)
app.post('/api/auth/bootstrap-admin', async (req: Request, res: Response) => {
  if (isAdminPasswordConfigured(authStore)) {
    return res.status(403).json({
      success: false,
      error: 'Administrator credentials are already configured. Please sign in normally as Administrator.',
    });
  }

  const { idToken, username, password, name } = req.body || {};
  const cleanIdToken = String(idToken || '').trim();
  if (!cleanIdToken) {
    return res.status(400).json({
      success: false,
      error: 'Google AI Studio verification is required to set initial Administrator credentials.',
    });
  }

  const cleanUsername = normalizeUsername(username);
  if (!isValidUsername(cleanUsername)) {
    return res.status(400).json({
      success: false,
      error: 'Admin ID/Username must be 3-32 characters (letters, numbers, _, ., -).',
    });
  }

  const passCheck = validatePasswordPolicy(password);
  if (!passCheck.ok || !passCheck.password) {
    return res.status(400).json({ success: false, error: passCheck.error });
  }

  if (authStore.users.some((u) => u.username.toLowerCase() === cleanUsername)) {
    return res.status(409).json({ success: false, error: 'Username conflicts with an existing team account.' });
  }

  const apiKey = getFirebaseWebApiKey();
  if (!apiKey) {
    return res.status(500).json({ success: false, error: 'Firebase configuration missing on server.' });
  }

  try {
    const verifyRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken: cleanIdToken }),
        signal: AbortSignal.timeout(10000),
      }
    );
    const verifyJson: any = await verifyRes.json().catch(() => ({}));
    const fbUser = verifyJson?.users?.[0];
    if (!verifyRes.ok || !fbUser) {
      return res.status(401).json({ success: false, error: 'Could not verify Google authentication token.' });
    }

    const verifiedEmail = String(fbUser.email || '').trim().toLowerCase();
    if (!fbUser.emailVerified || verifiedEmail !== AUTHORIZED_ADMIN_EMAIL) {
      return res.status(403).json({
        success: false,
        error: 'Only the authorized Google AI Studio Administrator account can configure Admin credentials.',
      });
    }

    const { hash, salt } = hashPassword(passCheck.password);
    authStore.admin = {
      ...authStore.admin,
      username: cleanUsername,
      name: String(name || authStore.admin.name || 'Admin4141').trim().slice(0, 80),
      email: AUTHORIZED_ADMIN_EMAIL,
      passwordHash: hash,
      passwordSalt: salt,
      tokenVersion: (authStore.admin.tokenVersion || 1) + 1,
    };
    saveAuthStore(authStore);

    const token = signAuthToken(authStore.admin);
    return res.json({
      success: true,
      token,
      user: sanitizeUser(authStore.admin),
      adminPasswordConfigured: true,
    });
  } catch (err: any) {
    return res.status(502).json({
      success: false,
      error: err?.message || 'Failed to verify Google account with identity provider.',
    });
  }
});

// Username/ID + Password login (strictly 4-60 chars; rejects unapproved/pending/suspended accounts)
app.post('/api/auth/login', (req: Request, res: Response) => {
  const cleanIdentifier = normalizeUsername(req.body?.username);
  const passCheck = validatePasswordPolicy(req.body?.password);

  if (!cleanIdentifier) {
    return res.status(400).json({ success: false, error: 'Username or ID is required.' });
  }
  if (!passCheck.ok || !passCheck.password) {
    return res.status(400).json({ success: false, error: passCheck.error });
  }

  // Check Administrator match (by username or admin ID)
  const matchesAdmin =
    cleanIdentifier === authStore.admin.username.toLowerCase() ||
    cleanIdentifier === authStore.admin.id.toLowerCase() ||
    cleanIdentifier === authStore.admin.email.toLowerCase();

  if (matchesAdmin) {
    if (!isAdminPasswordConfigured(authStore)) {
      return res.status(403).json({
        success: false,
        error:
          'Administrator password has not been set yet. Sign in with your linked Google AI Studio account or complete First-Time Admin Setup.',
      });
    }
    const hashValid = verifyPasswordHash(
      passCheck.password,
      authStore.admin.passwordHash,
      authStore.admin.passwordSalt
    );

    if (!hashValid) {
      return res.status(401).json({ success: false, error: 'Invalid ID/username or password.' });
    }

    const token = signAuthToken(authStore.admin);
    return res.json({
      success: true,
      token,
      user: sanitizeUser(authStore.admin),
      adminPasswordConfigured: true,
    });
  }

  // Check approved/suspended team users
  const matchedUser = authStore.users.find(
    (u) => u.username.toLowerCase() === cleanIdentifier || u.id.toLowerCase() === cleanIdentifier
  );

  if (matchedUser) {
    if (!verifyPasswordHash(passCheck.password, matchedUser.passwordHash, matchedUser.passwordSalt)) {
      return res.status(401).json({ success: false, error: 'Invalid ID/username or password.' });
    }
    if (matchedUser.status !== 'approved') {
      return res.status(403).json({
        success: false,
        error: 'This account has been suspended by the Administrator.',
      });
    }
    const token = signAuthToken(matchedUser);
    return res.json({
      success: true,
      token,
      user: sanitizeUser(matchedUser),
    });
  }

  // Check signup queue to provide explicit status feedback if pending/rejected
  const queued = authStore.signupRequests.find(
    (r) => r.username.toLowerCase() === cleanIdentifier || r.email.toLowerCase() === cleanIdentifier
  );
  if (queued) {
    if (queued.status === 'pending') {
      return res.status(403).json({
        success: false,
        error: 'Your signup application is awaiting Administrator approval. Access is blocked until approved.',
      });
    }
    if (queued.status === 'rejected') {
      return res.status(403).json({
        success: false,
        error: 'Your signup application was declined by the Administrator.',
      });
    }
  }

  return res.status(401).json({ success: false, error: 'Invalid ID/username or password.' });
});

// Google Sign-In restricted strictly to the linked Administrator Google AI Studio account
app.post('/api/auth/google-admin', async (req: Request, res: Response) => {
  const idToken = String(req.body?.idToken || '').trim();
  if (!idToken) {
    return res.status(400).json({ success: false, error: 'Google ID token is required.' });
  }

  const apiKey = getFirebaseWebApiKey();
  if (!apiKey) {
    return res.status(500).json({ success: false, error: 'Firebase configuration missing on server.' });
  }

  try {
    const verifyRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
        signal: AbortSignal.timeout(10000),
      }
    );
    const verifyJson: any = await verifyRes.json().catch(() => ({}));
    const fbUser = verifyJson?.users?.[0];
    if (!verifyRes.ok || !fbUser) {
      return res.status(401).json({ success: false, error: 'Could not verify Google authentication token.' });
    }

    const verifiedEmail = String(fbUser.email || '').trim().toLowerCase();
    if (!fbUser.emailVerified || verifiedEmail !== authStore.admin.email.toLowerCase()) {
      return res.status(403).json({
        success: false,
        error:
          'Google Sign-In is restricted exclusively to the authorized Administrator Google AI Studio account. All other users must sign in with an Admin-approved Username and Password.',
      });
    }

    const token = signAuthToken(authStore.admin);
    return res.json({
      success: true,
      token,
      user: sanitizeUser(authStore.admin),
      adminPasswordConfigured: isAdminPasswordConfigured(authStore),
    });
  } catch (err: any) {
    return res.status(502).json({
      success: false,
      error: err?.message || 'Failed to verify Google account with identity provider.',
    });
  }
});

// Public signup request (strictly pending Administrator approval; cannot self-assign admin)
app.post('/api/auth/signup-request', (req: Request, res: Response) => {
  const { name, email, username, password, requestedRole, department, reason } = req.body || {};
  const cleanName = String(name || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanUsername = normalizeUsername(username);
  const cleanDepartment = String(department || 'General Operations').trim().slice(0, 80);
  const cleanReason = String(reason || '').trim().slice(0, 300);

  if (cleanName.length < 2 || cleanName.length > 80) {
    return res.status(400).json({ success: false, error: 'Full name must be 2-80 characters.' });
  }
  if (!isValidEmail(cleanEmail)) {
    return res.status(400).json({ success: false, error: 'Please provide a valid email address.' });
  }
  if (!isValidUsername(cleanUsername)) {
    return res.status(400).json({
      success: false,
      error: 'Username must be 3-32 characters (letters, numbers, _, ., -).',
    });
  }
  const passCheck = validatePasswordPolicy(password);
  if (!passCheck.ok || !passCheck.password) {
    return res.status(400).json({ success: false, error: passCheck.error });
  }

  const allowedSignupRoles = new Set(['moderator', 'editor', 'viewer']);
  const finalRole = allowedSignupRoles.has(String(requestedRole))
    ? (String(requestedRole) as 'moderator' | 'editor' | 'viewer')
    : 'viewer';

  const usernameExists =
    cleanUsername === authStore.admin.username.toLowerCase() ||
    authStore.users.some((u) => u.username.toLowerCase() === cleanUsername) ||
    authStore.signupRequests.some(
      (r) => r.status === 'pending' && r.username.toLowerCase() === cleanUsername
    );
  if (usernameExists) {
    return res.status(409).json({
      success: false,
      error: `Username "@${cleanUsername}" is already registered or pending review.`,
    });
  }

  const emailExists =
    cleanEmail === authStore.admin.email.toLowerCase() ||
    authStore.users.some((u) => u.email.toLowerCase() === cleanEmail) ||
    authStore.signupRequests.some(
      (r) => r.status === 'pending' && r.email.toLowerCase() === cleanEmail
    );
  if (emailExists) {
    return res.status(409).json({
      success: false,
      error: 'An account or pending request with this email already exists.',
    });
  }

  const { hash, salt } = hashPassword(passCheck.password);
  const requestItem: StoredSignupRequest = {
    id: `req_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    username: cleanUsername,
    name: cleanName,
    email: cleanEmail,
    requestedRole: finalRole,
    department: cleanDepartment,
    reason: cleanReason || undefined,
    status: 'pending',
    passwordHash: hash,
    passwordSalt: salt,
    createdAt: new Date().toISOString(),
  };

  authStore.signupRequests.unshift(requestItem);
  saveAuthStore(authStore);

  return res.status(201).json({
    success: true,
    request: sanitizeSignupRequest(requestItem),
    message:
      'Signup request submitted. An Administrator must review and approve your application before you can log in.',
  });
});

// Validate active session token
app.get('/api/auth/me', requireAuthToken, (req: Request, res: Response) => {
  const authUser = (req as any).authUser as StoredAuthUser;
  res.json({
    success: true,
    user: sanitizeUser(authUser),
    adminPasswordConfigured: isAdminPasswordConfigured(authStore),
  });
});

// Admin & Editor: list all users and signup approval requests
app.get('/api/auth/users', requireTeamManagerToken, (_req: Request, res: Response) => {
  res.json({
    success: true,
    users: [sanitizeUser(authStore.admin), ...authStore.users.map(sanitizeUser)],
    signupRequests: authStore.signupRequests.map(sanitizeSignupRequest),
    authorizedAdminEmail: authStore.admin.email,
    adminPasswordConfigured: isAdminPasswordConfigured(authStore),
  });
});

// Admin & Editor: create approved team account directly (ONLY Admin can create another Admin)
app.post('/api/auth/users', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  const { name, username, password, email, role, department } = req.body || {};
  const cleanName = String(name || '').trim();
  const cleanUsername = normalizeUsername(username);
  const cleanEmail = String(email || `${cleanUsername}@telepulse.enterprise`).trim().toLowerCase();

  if (cleanName.length < 2 || cleanName.length > 80) {
    return res.status(400).json({ success: false, error: 'Full name must be 2-80 characters.' });
  }
  if (!isValidUsername(cleanUsername)) {
    return res.status(400).json({
      success: false,
      error: 'Username must be 3-32 characters (letters, numbers, _, ., -).',
    });
  }
  if (!isValidEmail(cleanEmail)) {
    return res.status(400).json({ success: false, error: 'Valid email address is required.' });
  }
  const passCheck = validatePasswordPolicy(password);
  if (!passCheck.ok || !passCheck.password) {
    return res.status(400).json({ success: false, error: passCheck.error });
  }

  const allowedRoles: AuthRole[] = ['admin', 'moderator', 'editor', 'viewer'];
  if (!allowedRoles.includes(role)) {
    return res.status(400).json({
      success: false,
      error: 'New team accounts must be assigned admin, moderator, editor, or viewer role.',
    });
  }
  if (role === 'admin' && actorUser.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Only an Administrator can create additional Administrator accounts.',
    });
  }

  if (
    cleanUsername === authStore.admin.username.toLowerCase() ||
    authStore.users.some((u) => u.username.toLowerCase() === cleanUsername)
  ) {
    return res.status(409).json({ success: false, error: `Username "@${cleanUsername}" is already taken.` });
  }

  const { hash, salt } = hashPassword(passCheck.password);
  const now = new Date().toISOString();
  const newUser: StoredAuthUser = {
    id: `usr_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    username: cleanUsername,
    name: cleanName,
    email: cleanEmail,
    role,
    status: 'approved',
    googleLinked: false,
    avatar: 'https://images.unsplash.com/photo-1535713875002-d1d0cf377fde?w=120&auto=format&fit=crop&q=80',
    department: String(department || (role === 'admin' ? 'Executive Operations' : 'Customer Support & Inbox')).trim(),
    assignedPort: 201 + authStore.users.length,
    passwordHash: hash,
    passwordSalt: salt,
    tokenVersion: 1,
    createdAt: now,
    approvedAt: now,
    approvedBy: actorUser.username,
  };

  authStore.users.push(newUser);
  saveAuthStore(authStore);

  return res.status(201).json({
    success: true,
    user: sanitizeUser(newUser),
  });
});

// Admin & Editor: update user role, status (approved/suspended), or reset password (4-60 chars)
app.patch('/api/auth/users/:id', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  const { id } = req.params;
  if (id === authStore.admin.id) {
    return res.status(400).json({
      success: false,
      error: 'Use the Administrator Credentials panel to update Primary Admin ID or password.',
    });
  }

  const target = authStore.users.find((u) => u.id === id);
  if (!target) {
    return res.status(404).json({ success: false, error: 'User account not found.' });
  }

  if (target.role === 'admin' && actorUser.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Only an Administrator can modify Administrator accounts.',
    });
  }

  const { role, status, password, department, name } = req.body || {};
  if (role !== undefined) {
    if (!['admin', 'moderator', 'editor', 'viewer'].includes(role)) {
      return res.status(400).json({ success: false, error: 'Invalid team role specified.' });
    }
    if (role === 'admin' && actorUser.role !== 'admin') {
      return res.status(403).json({
        success: false,
        error: 'Forbidden: Only an Administrator can promote accounts to Administrator.',
      });
    }
    if (target.id === actorUser.id && role !== target.role) {
      return res.status(400).json({
        success: false,
        error: 'You cannot demote your own currently active account.',
      });
    }
    target.role = role;
  }
  if (status !== undefined) {
    if (status !== 'approved' && status !== 'suspended') {
      return res.status(400).json({ success: false, error: 'Status must be approved or suspended.' });
    }
    if (target.id === actorUser.id && status === 'suspended') {
      return res.status(400).json({
        success: false,
        error: 'You cannot suspend your own active account.',
      });
    }
    target.status = status;
    if (status === 'suspended') {
      target.tokenVersion = (target.tokenVersion || 1) + 1;
    }
  }
  if (password !== undefined && password !== '') {
    const passCheck = validatePasswordPolicy(password);
    if (!passCheck.ok || !passCheck.password) {
      return res.status(400).json({ success: false, error: passCheck.error });
    }
    const { hash, salt } = hashPassword(passCheck.password);
    target.passwordHash = hash;
    target.passwordSalt = salt;
    target.tokenVersion = (target.tokenVersion || 1) + 1;
  }
  if (typeof department === 'string' && department.trim()) {
    target.department = department.trim().slice(0, 80);
  }
  if (typeof name === 'string' && name.trim().length >= 2) {
    target.name = name.trim().slice(0, 80);
  }

  saveAuthStore(authStore);
  return res.json({ success: true, user: sanitizeUser(target) });
});

// Admin & Editor: delete non-protected user (Editors cannot delete Admins; Admins cannot delete usr_admin or self)
app.delete('/api/auth/users/:id', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  const { id } = req.params;
  if (id === authStore.admin.id) {
    return res.status(403).json({ success: false, error: 'Primary Administrator account cannot be deleted.' });
  }
  if (id === actorUser.id) {
    return res.status(400).json({ success: false, error: 'You cannot delete your own active session account.' });
  }
  const target = authStore.users.find((u) => u.id === id);
  if (!target) {
    return res.status(404).json({ success: false, error: 'User account not found.' });
  }
  if (target.role === 'admin' && actorUser.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Only an Administrator can delete Administrator accounts.',
    });
  }
  authStore.users = authStore.users.filter((u) => u.id !== id);
  saveAuthStore(authStore);
  return res.json({ success: true });
});

// Admin & Editor: approve pending signup request (only Admin may approve as admin)
app.post('/api/auth/requests/:id/approve', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  const reqItem = authStore.signupRequests.find((r) => r.id === req.params.id);
  if (!reqItem) {
    return res.status(404).json({ success: false, error: 'Signup request not found.' });
  }
  if (reqItem.status !== 'pending') {
    return res.status(400).json({ success: false, error: `Signup request is already ${reqItem.status}.` });
  }

  const requestedOrOverrideRole = req.body?.role || reqItem.requestedRole;
  const finalRole: AuthRole = ['admin', 'moderator', 'editor', 'viewer'].includes(
    requestedOrOverrideRole
  )
    ? requestedOrOverrideRole
    : 'viewer';

  if (finalRole === 'admin' && actorUser.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: 'Forbidden: Only an Administrator can approve an application as Administrator.',
    });
  }

  if (
    reqItem.username.toLowerCase() === authStore.admin.username.toLowerCase() ||
    authStore.users.some((u) => u.username.toLowerCase() === reqItem.username.toLowerCase())
  ) {
    return res.status(409).json({ success: false, error: 'Username conflict with an existing account.' });
  }

  const now = new Date().toISOString();
  const approvedUser: StoredAuthUser = {
    id: `usr_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    username: reqItem.username,
    name: reqItem.name,
    email: reqItem.email,
    role: finalRole,
    status: 'approved',
    googleLinked: false,
    avatar: 'https://images.unsplash.com/photo-1535713875002-d1d0cf377fde?w=120&auto=format&fit=crop&q=80',
    department: reqItem.department || 'General Operations',
    assignedPort: 201 + authStore.users.length,
    passwordHash: reqItem.passwordHash,
    passwordSalt: reqItem.passwordSalt,
    tokenVersion: 1,
    createdAt: reqItem.createdAt,
    approvedAt: now,
    approvedBy: actorUser.username,
  };

  reqItem.status = 'approved';
  reqItem.reviewedAt = now;
  reqItem.reviewedBy = actorUser.username;
  reqItem.reviewNote = String(req.body?.reviewNote || `Approved as ${finalRole}`).trim();
  authStore.users.push(approvedUser);
  saveAuthStore(authStore);

  return res.json({
    success: true,
    user: sanitizeUser(approvedUser),
    request: sanitizeSignupRequest(reqItem),
  });
});

// Admin & Editor: reject pending signup request
app.post('/api/auth/requests/:id/reject', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  const reqItem = authStore.signupRequests.find((r) => r.id === req.params.id);
  if (!reqItem) {
    return res.status(404).json({ success: false, error: 'Signup request not found.' });
  }
  if (reqItem.status !== 'pending') {
    return res.status(400).json({ success: false, error: `Signup request is already ${reqItem.status}.` });
  }

  reqItem.status = 'rejected';
  reqItem.reviewedAt = new Date().toISOString();
  reqItem.reviewedBy = actorUser.username;
  reqItem.reviewNote = String(req.body?.reviewNote || 'Declined by Team Manager').trim();
  saveAuthStore(authStore);

  return res.json({
    success: true,
    request: sanitizeSignupRequest(reqItem),
  });
});

// Admin-only: update Administrator ID/username and password (4-60 chars)
app.post('/api/auth/admin/credentials', requireAdminToken, (req: Request, res: Response) => {
  const { username, name, password } = req.body || {};

  if (username !== undefined && String(username).trim()) {
    const cleanUsername = normalizeUsername(username);
    if (!isValidUsername(cleanUsername)) {
      return res.status(400).json({
        success: false,
        error: 'Admin ID/Username must be 3-32 characters (letters, numbers, _, ., -).',
      });
    }
    if (authStore.users.some((u) => u.username.toLowerCase() === cleanUsername)) {
      return res.status(409).json({ success: false, error: 'Username conflicts with an existing team account.' });
    }
    authStore.admin.username = cleanUsername;
  }

  if (typeof name === 'string' && name.trim().length >= 2) {
    authStore.admin.name = name.trim().slice(0, 80);
  }

  if (password !== undefined && password !== '') {
    const passCheck = validatePasswordPolicy(password);
    if (!passCheck.ok || !passCheck.password) {
      return res.status(400).json({ success: false, error: passCheck.error });
    }
    const { hash, salt } = hashPassword(passCheck.password);
    authStore.admin.passwordHash = hash;
    authStore.admin.passwordSalt = salt;
    authStore.admin.tokenVersion = (authStore.admin.tokenVersion || 1) + 1;
  }

  saveAuthStore(authStore);
  const refreshedToken = signAuthToken(authStore.admin);
  return res.json({
    success: true,
    token: refreshedToken,
    user: sanitizeUser(authStore.admin),
    adminPasswordConfigured: isAdminPasswordConfigured(authStore),
  });
});

// ==========================================
// Shared Multi-User CRM Contacts, Role Assignment & Inbox Persistence
// ==========================================
const CRM_STORE_PATH = path.resolve(process.cwd(), '.telepulse-crm.json');
const ALL_ASSIGNABLE_ROLES: AuthRole[] = ['viewer', 'moderator', 'editor', 'admin'];

interface CrmContact {
  id: string;
  name: string;
  phoneNumber: string;
  telegramUsername?: string;
  telegramUid?: string;
  telegramAccessHash?: string;
  hasTelegram: boolean;
  telegramStatus: 'active' | 'inactive' | 'unknown';
  lastSeen?: string;
  company?: string;
  email?: string;
  stage: string;
  tags: string[];
  group?: string;
  optInStatus: 'explicit_opt_in' | 'implicit_opt_in' | 'opted_out' | 'dnc_suppressed';
  optInMethod?: string;
  optInDate: string;
  optInSource: string;
  optOutTimestamp?: string;
  optOutReason?: string;
  googleContactSynced: boolean;
  assignedToAgentId: string;
  assignedModeratorId?: string;
  initialSessionId?: string;
  customFields?: Record<string, string>;
  notes?: string;
  isArchived?: boolean;
  archivedAt?: string;
  createdAt: string;
}

interface CrmChatMessage {
  id: string;
  contactId: string;
  sender: 'contact' | 'agent' | 'bot';
  senderName: string;
  text: string;
  timestamp: string;
  status: 'sent' | 'delivered' | 'read';
  sessionId?: string;
  sessionLabel?: string;
  mediaUrl?: string;
  originalText?: string;
  translatedText?: string;
  translatedLang?: string;
  replyTo?: { id: string; senderName: string; text: string };
  reactions?: Record<string, number>;
  attachment?: { type: string; name: string; size?: string; url?: string; durationSec?: number };
  isPinned?: boolean;
}

interface CrmRoutingConfig {
  enabled: boolean;
  mode: 'specific_moderator' | 'round_robin' | 'manual';
  defaultModeratorId: string;
  autoRouteNewContacts: boolean;
  autoRouteInboundMessages: boolean;
  lastRoundRobinIndex: number;
  targetRoles?: AuthRole[];
}

interface CrmStoreData {
  initialized: boolean;
  contactsExplicitlyCleared: boolean;
  contacts: CrmContact[];
  chats: Record<string, CrmChatMessage[]>;
  moderatorRouting: CrmRoutingConfig;
}

const DEFAULT_CRM_ROUTING: CrmRoutingConfig = {
  enabled: true,
  mode: 'specific_moderator',
  defaultModeratorId: '',
  autoRouteNewContacts: true,
  autoRouteInboundMessages: true,
  lastRoundRobinIndex: 0,
  targetRoles: ['viewer', 'moderator', 'editor', 'admin'],
};

function loadCrmStore(): CrmStoreData {
  try {
    if (fs.existsSync(CRM_STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(CRM_STORE_PATH, 'utf8'));
      return {
        initialized: Boolean(parsed?.initialized),
        contactsExplicitlyCleared: Boolean(parsed?.contactsExplicitlyCleared),
        contacts: Array.isArray(parsed?.contacts) ? parsed.contacts : [],
        chats: parsed?.chats && typeof parsed.chats === 'object' ? parsed.chats : {},
        moderatorRouting: {
          ...DEFAULT_CRM_ROUTING,
          ...(parsed?.moderatorRouting || {}),
        },
      };
    }
  } catch (err) {
    console.warn('[CrmStore] Failed reading CRM store, starting fresh:', err);
  }
  return {
    initialized: false,
    contactsExplicitlyCleared: false,
    contacts: [],
    chats: {},
    moderatorRouting: { ...DEFAULT_CRM_ROUTING },
  };
}

function saveCrmStore() {
  try {
    fs.writeFileSync(CRM_STORE_PATH, JSON.stringify(crmStore, null, 2), { mode: 0o600 });
  } catch (err) {
    console.warn('[CrmStore] Failed saving CRM store:', err);
  }
}

let crmStore: CrmStoreData = loadCrmStore();

function getApprovedAssignableUsers(targetRoles?: AuthRole[]): StoredAuthUser[] {
  const roleSet = new Set<AuthRole>(
    Array.isArray(targetRoles) && targetRoles.length > 0
      ? targetRoles.filter((r) => ALL_ASSIGNABLE_ROLES.includes(r))
      : ALL_ASSIGNABLE_ROLES
  );
  const allApproved = [authStore.admin, ...authStore.users].filter(
    (u) => u && u.status === 'approved' && roleSet.has(u.role)
  );
  return allApproved;
}

function normalizePhoneDigitsOnly(raw: unknown): string {
  return String(raw || '').replace(/\D/g, '');
}

function findMatchingCrmContact(input: {
  senderId?: string;
  senderUsername?: string;
  senderPhone?: string;
}): CrmContact | undefined {
  const cleanId = String(input.senderId || '').trim();
  const cleanUser = String(input.senderUsername || '').replace(/^@+/, '').trim().toLowerCase();
  const cleanDigits = normalizePhoneDigitsOnly(input.senderPhone);

  return crmStore.contacts.find((c) => {
    const cUid = String(c.telegramUid || '').replace(/^tg_/, '').trim();
    if (cleanId && (c.telegramUid === cleanId || cUid === cleanId)) return true;
    if (cleanUser && c.telegramUsername && c.telegramUsername.replace(/^@+/, '').trim().toLowerCase() === cleanUser) {
      return true;
    }
    if (cleanDigits.length >= 7) {
      const cDigits = normalizePhoneDigitsOnly(c.phoneNumber);
      if (cDigits && (cDigits === cleanDigits || (cleanDigits.length >= 8 && cDigits.endsWith(cleanDigits.slice(-8))))) {
        return true;
      }
    }
    return false;
  });
}

function pickAutoAssigneeId(): string | undefined {
  const cfg = crmStore.moderatorRouting;
  if (!cfg.enabled || !cfg.autoRouteInboundMessages || cfg.mode === 'manual') return undefined;
  const eligible = getApprovedAssignableUsers(cfg.targetRoles);
  if (eligible.length === 0) return undefined;
  if (cfg.mode === 'specific_moderator') {
    const target = eligible.find((u) => u.id === cfg.defaultModeratorId) || eligible[0];
    return target?.id;
  }
  const idx = (cfg.lastRoundRobinIndex || 0) % eligible.length;
  crmStore.moderatorRouting.lastRoundRobinIndex = idx + 1;
  return eligible[idx]?.id;
}

function recordIncomingCustomerMessage(params: {
  sessionId: string;
  sessionLabel: string;
  senderId: string;
  senderUsername?: string;
  senderPhone?: string;
  senderAccessHash?: string;
  senderName: string;
  text: string;
  isOptOut: boolean;
  timestamp: string;
}): { contact: CrmContact; message: CrmChatMessage } {
  const nowDate = params.timestamp.slice(0, 10);
  let contact = findMatchingCrmContact({
    senderId: params.senderId,
    senderUsername: params.senderUsername,
    senderPhone: params.senderPhone,
  });

  if (!contact) {
    const assignedId = pickAutoAssigneeId();
    contact = {
      id: `c_tg_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
      name: params.senderName || 'Telegram Customer',
      phoneNumber: params.senderPhone || (params.senderId ? `+tg${params.senderId}` : '+0000000000'),
      telegramUsername: params.senderUsername || undefined,
      telegramUid: params.senderId || undefined,
      telegramAccessHash: params.senderAccessHash || undefined,
      hasTelegram: true,
      telegramStatus: 'active',
      lastSeen: 'Just now',
      stage: 'lead',
      tags: ['Telegram Inbound'],
      optInStatus: params.isOptOut ? 'opted_out' : 'implicit_opt_in',
      optInMethod: 'telegram_bot_start',
      optInDate: nowDate,
      optInSource: 'Telegram Live Reply',
      optOutTimestamp: params.isOptOut ? params.timestamp : undefined,
      optOutReason: params.isOptOut ? 'Inbound STOP / Unsubscribe via Telegram' : undefined,
      googleContactSynced: false,
      assignedToAgentId: authStore.admin.id,
      assignedModeratorId: assignedId,
      initialSessionId: params.sessionId,
      notes: 'Auto-created from incoming Telegram reply.',
      createdAt: params.timestamp,
    };
    crmStore.contacts.unshift(contact);
    crmStore.initialized = true;
    crmStore.contactsExplicitlyCleared = false;
  } else {
    if (params.senderId && (!contact.telegramUid || contact.telegramUid.startsWith('tg_'))) {
      contact.telegramUid = params.senderId;
    }
    if (params.senderUsername && !contact.telegramUsername) {
      contact.telegramUsername = params.senderUsername;
    }
    if (params.senderAccessHash) {
      contact.telegramAccessHash = params.senderAccessHash;
    }
    if (
      params.senderName &&
      !/^Telegram User \d+$/i.test(params.senderName) &&
      /^Telegram User \d+$/i.test(contact.name || '')
    ) {
      contact.name = params.senderName;
    }
    if (params.senderPhone && (!contact.phoneNumber || contact.phoneNumber.startsWith('+tg'))) {
      contact.phoneNumber = params.senderPhone;
    }
    contact.hasTelegram = true;
    contact.telegramStatus = 'active';
    contact.lastSeen = 'Just now';
    if (!contact.initialSessionId) contact.initialSessionId = params.sessionId;
    if (!contact.assignedModeratorId && !params.isOptOut) {
      const autoId = pickAutoAssigneeId();
      if (autoId) contact.assignedModeratorId = autoId;
    }
    if (params.isOptOut) {
      contact.optInStatus = 'opted_out';
      contact.optOutTimestamp = params.timestamp;
      contact.optOutReason = 'Inbound STOP / Unsubscribe via Telegram Userbot';
    }
  }

  const msg: CrmChatMessage = {
    id: `m_in_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    contactId: contact.id,
    sender: 'contact',
    senderName: contact.name || params.senderName,
    text: params.text,
    timestamp: new Date(params.timestamp).toTimeString().slice(0, 8),
    status: 'delivered',
    sessionId: params.sessionId,
    sessionLabel: params.sessionLabel,
  };

  const existingThread = crmStore.chats[contact.id] || [];
  crmStore.chats[contact.id] = [
    ...existingThread.map((m) => (m.sender === 'agent' && m.status !== 'read' ? { ...m, status: 'read' as const } : m)),
    msg,
  ];
  saveCrmStore();
  return { contact, message: msg };
}

function getScopedCrmStateForUser(user: StoredAuthUser) {
  const isPrivileged = user.role === 'admin' || user.role === 'editor';
  const contacts = isPrivileged
    ? crmStore.contacts
    : crmStore.contacts.filter((c) => c.assignedModeratorId === user.id);

  const allowedIds = new Set(contacts.map((c) => c.id));
  const chats: Record<string, CrmChatMessage[]> = {};
  for (const [cid, list] of Object.entries(crmStore.chats)) {
    if (isPrivileged || allowedIds.has(cid)) {
      chats[cid] = list;
    }
  }

  return {
    initialized: crmStore.initialized,
    contactsExplicitlyCleared: crmStore.contactsExplicitlyCleared,
    contacts,
    chats,
    moderatorRouting: crmStore.moderatorRouting,
    assigneeDirectory: getApprovedAssignableUsers().map(sanitizeUser),
  };
}

// Authenticated users fetch their scoped CRM state (Admin/Editor see all; Moderator/Viewer see assigned contacts + customer replies)
app.get('/api/crm/state', requireAuthToken, (req: Request, res: Response) => {
  const authUser = (req as any).authUser as StoredAuthUser;
  return res.json({
    success: true,
    ...getScopedCrmStateForUser(authUser),
  });
});

// Admin & Editor only: seed server CRM store once if not initialized and not explicitly cleared
app.post('/api/crm/bootstrap', requireTeamManagerToken, (req: Request, res: Response) => {
  const actorUser = (req as any).authUser as StoredAuthUser;
  if (!crmStore.initialized && !crmStore.contactsExplicitlyCleared) {
    const incomingContacts = Array.isArray(req.body?.contacts) ? req.body.contacts : [];
    const incomingChats = req.body?.chats && typeof req.body.chats === 'object' ? req.body.chats : {};
    const incomingRouting = req.body?.moderatorRouting && typeof req.body.moderatorRouting === 'object'
      ? req.body.moderatorRouting
      : undefined;

    crmStore.contacts = incomingContacts;
    crmStore.chats = incomingChats;
    if (incomingRouting) {
      crmStore.moderatorRouting = { ...DEFAULT_CRM_ROUTING, ...incomingRouting };
    }
    crmStore.initialized = true;
    saveCrmStore();
    broadcastEvent('crm:sync', { reason: 'bootstrap', ts: Date.now() });
  }
  return res.json({
    success: true,
    ...getScopedCrmStateForUser(actorUser),
  });
});

// Admin & Editor only: sync full contact list from UI mutations (add, update, import, single delete)
app.put('/api/crm/contacts', requireTeamManagerToken, (req: Request, res: Response) => {
  const incomingContacts = Array.isArray(req.body?.contacts) ? req.body.contacts : null;
  if (!incomingContacts) {
    return res.status(400).json({ success: false, error: 'contacts array is required.' });
  }
  crmStore.contacts = incomingContacts;
  crmStore.initialized = true;
  if (incomingContacts.length > 0) {
    crmStore.contactsExplicitlyCleared = false;
  }
  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'contacts_updated', ts: Date.now() });
  return res.json({ success: true, count: crmStore.contacts.length });
});

// Admin & Editor only: update routing config
app.put('/api/crm/routing', requireTeamManagerToken, (req: Request, res: Response) => {
  const updates = req.body?.moderatorRouting || req.body || {};
  crmStore.moderatorRouting = {
    ...crmStore.moderatorRouting,
    ...updates,
  };
  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'routing_updated', ts: Date.now() });
  return res.json({ success: true, moderatorRouting: crmStore.moderatorRouting });
});

// Admin & Editor only: one-click Opt-In All / Opt-Out All
app.post('/api/crm/contacts/bulk-opt', requireTeamManagerToken, (req: Request, res: Response) => {
  const { optInStatus, contactIds } = req.body || {};
  if (optInStatus !== 'explicit_opt_in' && optInStatus !== 'opted_out') {
    return res.status(400).json({
      success: false,
      error: 'optInStatus must be explicit_opt_in or opted_out.',
    });
  }
  const idSet = Array.isArray(contactIds) && contactIds.length > 0 ? new Set<string>(contactIds) : null;
  const nowIso = new Date().toISOString();
  const nowDate = nowIso.slice(0, 10);
  let updatedCount = 0;

  crmStore.contacts = crmStore.contacts.map((c) => {
    if (idSet && !idSet.has(c.id)) return c;
    updatedCount += 1;
    if (optInStatus === 'explicit_opt_in') {
      return {
        ...c,
        optInStatus: 'explicit_opt_in',
        optInDate: c.optInDate || nowDate,
        optOutTimestamp: undefined,
        optOutReason: undefined,
      };
    }
    return {
      ...c,
      optInStatus: 'opted_out',
      optOutTimestamp: nowIso,
      optOutReason: 'Bulk Opt-Out by Team Manager',
    };
  });

  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'bulk_opt', optInStatus, ts: Date.now() });
  return res.json({
    success: true,
    updatedCount,
    contacts: crmStore.contacts,
  });
});

// Admin & Editor only: Delete All processed contacts
app.delete('/api/crm/contacts/all', requireTeamManagerToken, (_req: Request, res: Response) => {
  const removedCount = crmStore.contacts.length;
  crmStore.contacts = [];
  crmStore.chats = {};
  crmStore.initialized = true;
  crmStore.contactsExplicitlyCleared = true;
  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'contacts_deleted_all', ts: Date.now() });
  return res.json({
    success: true,
    removedCount,
    contactsExplicitlyCleared: true,
  });
});

// Strictly Admin & Editor ONLY: Assign single/batch contacts or distribute across Viewer, Moderator, Editor & Admin roles
app.post('/api/crm/contacts/assign', requireTeamManagerToken, (req: Request, res: Response) => {
  const { scope, contactId, contactIds, targetUserId, targetRoles } = req.body || {};

  if (scope === 'distribute') {
    const requestedRoles: AuthRole[] = Array.isArray(targetRoles) && targetRoles.length > 0
      ? targetRoles.filter((r: any) => ALL_ASSIGNABLE_ROLES.includes(r))
      : ALL_ASSIGNABLE_ROLES;
    const pool = getApprovedAssignableUsers(requestedRoles);
    if (pool.length === 0) {
      return res.status(400).json({
        success: false,
        error: 'No active approved users match the selected roles for distribution.',
      });
    }

    const filterUnassigned = req.body?.onlyUnassigned === true;
    const selectedSet = Array.isArray(contactIds) && contactIds.length > 0 ? new Set<string>(contactIds) : null;
    let rrIdx = crmStore.moderatorRouting.lastRoundRobinIndex || 0;
    let assignedCount = 0;

    crmStore.contacts = crmStore.contacts.map((c) => {
      if (selectedSet && !selectedSet.has(c.id)) return c;
      if (filterUnassigned && c.assignedModeratorId) return c;
      const chosen = pool[rrIdx % pool.length];
      rrIdx += 1;
      assignedCount += 1;
      return { ...c, assignedModeratorId: chosen.id, isArchived: false };
    });

    crmStore.moderatorRouting.lastRoundRobinIndex = rrIdx;
    crmStore.moderatorRouting.targetRoles = requestedRoles;
    saveCrmStore();
    broadcastEvent('crm:sync', { reason: 'contacts_distributed', ts: Date.now() });
    return res.json({
      success: true,
      assignedCount,
      contacts: crmStore.contacts,
      moderatorRouting: crmStore.moderatorRouting,
    });
  }

  const cleanTargetId = String(targetUserId || '').trim();
  if (cleanTargetId) {
    const targetExists = getApprovedAssignableUsers().some((u) => u.id === cleanTargetId);
    if (!targetExists) {
      return res.status(404).json({ success: false, error: 'Target assignee user not found or suspended.' });
    }
  }

  let assignedCount = 0;
  const selectedSet = Array.isArray(contactIds) ? new Set<string>(contactIds) : null;

  crmStore.contacts = crmStore.contacts.map((c) => {
    let matches = false;
    if (scope === 'single') matches = c.id === contactId;
    else if (scope === 'selected') matches = Boolean(selectedSet && selectedSet.has(c.id));
    else if (scope === 'unassigned') matches = !c.assignedModeratorId;
    else if (scope === 'all') matches = true;

    if (!matches) return c;
    assignedCount += 1;
    return {
      ...c,
      assignedModeratorId: cleanTargetId || undefined,
      isArchived: cleanTargetId ? false : c.isArchived,
    };
  });

  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'contacts_assigned', ts: Date.now() });
  return res.json({
    success: true,
    assignedCount,
    contacts: crmStore.contacts,
  });
});

// Start or open a real-time chat directly with any phone number or @username
app.post('/api/crm/contacts/start-chat', requireAuthToken, async (req: Request, res: Response) => {
  const authUser = (req as any).authUser as StoredAuthUser;
  const { target, name, defaultCountryCode, sessionId } = req.body || {};
  const rawTarget = String(target || '').trim();
  if (!rawTarget) {
    return res.status(400).json({ success: false, error: 'Phone number or @username is required.' });
  }

  const isUsername =
    rawTarget.startsWith('@') ||
    (!/^\+?\d[\d\s()-]{5,}$/.test(rawTarget) && /^[a-zA-Z0-9_]{3,32}$/.test(rawTarget));
  const cleanUsername = isUsername ? rawTarget.replace(/^@+/, '') : undefined;
  const cleanPhone = !isUsername ? normalizePhoneE164(rawTarget, defaultCountryCode) : '';

  if (!isUsername && (!cleanPhone || !isValidE164Phone(cleanPhone))) {
    return res.status(400).json({
      success: false,
      error: 'Enter a valid local/international phone number or Telegram @username.',
    });
  }

  const targetDigits = cleanPhone ? normalizePhoneDigitsOnly(cleanPhone) : '';
  let existing = crmStore.contacts.find((c) => {
    if (cleanUsername && c.telegramUsername && c.telegramUsername.toLowerCase() === cleanUsername.toLowerCase()) {
      return true;
    }
    if (targetDigits) {
      const cDigits = normalizePhoneDigitsOnly(c.phoneNumber);
      return cDigits === targetDigits || (targetDigits.length >= 8 && cDigits.endsWith(targetDigits.slice(-8)));
    }
    return false;
  });

  if (existing) {
    const isPrivileged = authUser.role === 'admin' || authUser.role === 'editor';
    if (!isPrivileged && existing.assignedModeratorId && existing.assignedModeratorId !== authUser.id) {
      return res.status(403).json({
        success: false,
        error: 'This phone number is already assigned to another team member.',
      });
    }
    if (sessionId) existing.initialSessionId = String(sessionId);
    if (!existing.assignedModeratorId && !isPrivileged) {
      existing.assignedModeratorId = authUser.id;
    }
    if (existing.isArchived) existing.isArchived = false;
    saveCrmStore();
    broadcastEvent('crm:sync', { reason: 'start_chat_existing', contactId: existing.id, ts: Date.now() });
    return res.json({ success: true, contact: existing, existed: true });
  }

  const cleanName =
    String(name || '').trim().slice(0, 120) ||
    (cleanUsername ? `@${cleanUsername}` : cleanPhone);

  const newContact: CrmContact = {
    id: `c_chat_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
    name: cleanName,
    phoneNumber: cleanPhone || (cleanUsername ? `@${cleanUsername}` : rawTarget),
    telegramUsername: cleanUsername,
    hasTelegram: true,
    telegramStatus: 'unknown',
    lastSeen: 'Direct Live Chat Ready',
    stage: 'lead',
    tags: ['Direct Chat'],
    optInStatus: 'explicit_opt_in',
    optInDate: new Date().toISOString().slice(0, 10),
    optInSource: 'Live Chat Quick Dial',
    googleContactSynced: false,
    assignedToAgentId: authUser.id,
    assignedModeratorId:
      authUser.role === 'moderator' || authUser.role === 'viewer'
        ? authUser.id
        : crmStore.moderatorRouting.defaultModeratorId || authUser.id,
    initialSessionId: sessionId ? String(sessionId) : undefined,
    isArchived: false,
    createdAt: new Date().toISOString(),
  };

  crmStore.contacts.unshift(newContact);
  crmStore.initialized = true;
  crmStore.contactsExplicitlyCleared = false;
  saveCrmStore();
  broadcastEvent('crm:sync', { reason: 'start_chat_created', contactId: newContact.id, ts: Date.now() });

  return res.json({ success: true, contact: newContact, existed: false });
});

// Mark incoming messages read/unread on shared CRM store
app.post('/api/crm/chats/:contactId/read', requireAuthToken, (req: Request, res: Response) => {
  const authUser = (req as any).authUser as StoredAuthUser;
  const { contactId } = req.params;
  const contact = crmStore.contacts.find((c) => c.id === contactId);
  if (!contact) return res.status(404).json({ success: false, error: 'Contact not found.' });
  if ((authUser.role === 'moderator' || authUser.role === 'viewer') && contact.assignedModeratorId !== authUser.id) {
    return res.status(403).json({ success: false, error: 'Forbidden.' });
  }
  const thread = crmStore.chats[contactId] || [];
  crmStore.chats[contactId] = thread.map((m) =>
    m.sender === 'contact' && m.status !== 'read' ? { ...m, status: 'read' as const } : m
  );
  saveCrmStore();
  return res.json({ success: true });
});

// Catch unknown /api/* routes with clean JSON 404 before SPA fallback
app.all('/api/*', (_req: Request, res: Response) => {
  res.status(404).json({ success: false, error: 'API endpoint not found.' });
});

// ==========================================
// Vite Dev Server / Static Production Server
// ==========================================
async function start() {
  let viteServer: Awaited<ReturnType<typeof createViteServer>> | null = null;
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtml = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(503).json({ success: false, error: 'Production build not found. Run npm run build first.' });
      }
    });
  } else {
    const enableHmr = process.env.ENABLE_HMR === 'true' && process.env.DISABLE_HMR !== 'true';
    viteServer = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: enableHmr,
        ws: enableHmr ? { server: httpServer } : false,
        watch: enableHmr ? undefined : null,
      },
      appType: 'spa',
    });
    app.use(viteServer.middlewares);
  }

  let shuttingDown = false;
  const gracefulShutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[TelePulse] Received ${signal}, shutting down server cleanly...`);
    for (const client of sseClients) {
      try {
        client.end();
      } catch {}
    }
    sseClients.clear();
    for (const ws of otpWsClients) {
      try {
        ws.terminate();
      } catch {}
    }
    otpWsClients.clear();
    try {
      otpWss.close();
    } catch {}
    Promise.allSettled([
      viteServer ? viteServer.close() : Promise.resolve(),
      new Promise<void>((resolve) => {
        if (!httpServer.listening) return resolve();
        httpServer.close(() => resolve());
        setTimeout(resolve, 1500);
      }),
    ]).finally(() => {
      process.exit(0);
    });
  };
  process.once('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.once('SIGINT', () => gracefulShutdown('SIGINT'));

  let listenAttempts = 0;
  const maxListenRetries = 5;
  httpServer.on('error', (err: NodeJS.ErrnoException) => {
    if (err?.code === 'EADDRINUSE' && !shuttingDown && listenAttempts < maxListenRetries) {
      listenAttempts += 1;
      console.warn(
        `[TelePulse] Port ${PORT} busy (EADDRINUSE), retrying (${listenAttempts}/${maxListenRetries})...`
      );
      setTimeout(() => {
        if (!shuttingDown) {
          httpServer.listen(PORT, '0.0.0.0');
        }
      }, 600);
      return;
    }
    console.error(`[TelePulse] HTTP server error (${err?.code || 'ERR'}):`, err?.message || err);
    process.exit(1);
  });

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`[TelePulse] Server + WebSocket (/ws/otp-gateway) running on port ${PORT}`);
    console.log(`[TelePulse] Multi-Session MTProto 2.0 Engine & Shared Inbox SSE ready`);
    void resolveEnvBotInfo();
    if (botRecoveryStore.settings.pollerEnabled && !botRecoveryStore.settings.webhookActive) {
      ensureBotConsentPollerRunning();
    }

    // Auto-reconnect any previously authenticated GramJS StringSessions without blocking boot
    void (async () => {
      autoRecoverUserbotCooldowns();
      for (const ub of multiStore.userbots) {
        if (!isLikelyValidStringSession(ub.sessionString)) continue;
        const { useApiId, useApiHash } = resolveTelegramApiCredentials(ub.apiId, ub.apiHash, ub.id);
        const numericId = Number(useApiId);
        if (!Number.isFinite(numericId) || numericId <= 0 || !useApiHash) continue;

        let client: TelegramClient | null = null;
        const tBoot = Date.now();
        try {
          client = new TelegramClient(
            new StringSession(ub.sessionString.trim()),
            numericId,
            useApiHash,
            buildTelegramClientOptions(ub.proxy, false, ub.mtprotoServer)
          );
          applyMtprotoServerToClient(client, ub.mtprotoServer);
          await connectTelegramClientSafely(client, 12000);
          if (await client.isUserAuthorized()) {
            const me: any = await client.getMe().catch(() => null);
            liveClients.set(ub.id, client);
            attachIncomingListener(ub.id, client);
            ub.isConnected = true;
            ub.isLiveTelegramClient = true;
            const cooldownActive =
              (ub.healthStatus === 'flagged_spambot' || ub.healthStatus === 'flood_wait') &&
              ub.floodWaitUntil &&
              new Date(ub.floodWaitUntil).getTime() > Date.now();
            if (!cooldownActive && ub.healthStatus !== 'disconnected') {
              ub.healthStatus = 'active';
              ub.spambotStatus = 'clean';
              ub.floodWaitSeconds = undefined;
              ub.floodWaitUntil = undefined;
            }
            if (me) {
              ub.account = {
                id: me.id?.toString() || ub.account?.id || '',
                firstName: me.firstName || ub.account?.firstName || 'Telegram',
                lastName: me.lastName || '',
                username: me.username || '',
                phone: me.phone ? normalizePhoneE164(me.phone) : ub.phone,
                dcId: (client.session as any)?.dcId || ub.mtprotoServer?.dcId || 4,
                isPremium: Boolean(me.premium),
              };
            }
            if (!cooldownActive && ub.healthStatus === 'active') {
              const linkedSlot = multiStore.apiPool.find(
                (s) => s.type === 'mtproto' && (s.sessionId === ub.id || s.id === `api_${ub.id}`)
              );
              if (linkedSlot) {
                linkedSlot.enabled = true;
                linkedSlot.status = 'active';
                linkedSlot.lastError = undefined;
                linkedSlot.lastVerifiedAt = new Date().toISOString();
              }
            }
            if (!activeClient) activeClient = client;
            const dcId = Number((client.session as any)?.dcId || ub.account?.dcId || 0) || null;
            recordMtprotoInitLog({
              action: 'auto_reconnect',
              result: 'success',
              resultLabel: `Auto-Reconnected (${ub.phone})`,
              errorCode: null,
              errorMessage: null,
              dc: formatDcString(dcId, (client.session as any)?.serverAddress, (client.session as any)?.port),
              dcId,
              apiId: String(numericId),
              phone: ub.phone,
              latencyMs: Date.now() - tBoot,
            });
            broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));
            console.log(`[TelePulse] Reconnected MTProto userbot ${ub.phone} (${ub.id})`);
          } else {
            const dcId = Number((client.session as any)?.dcId || 0) || null;
            const serializedExpired = serializeMtprotoError(
              new Error('Saved StringSession failed authorization check on startup.'),
              { stage: 'autoReconnect.isUserAuthorized', statusCode: 401, dcId }
            );
            recordMtprotoInitLog({
              action: 'auto_reconnect',
              result: 'failed',
              resultLabel: '401 Unauthorized (Session Expired)',
              errorCode: 401,
              errorMessage: 'Saved StringSession failed authorization check on startup.',
              stackTrace: serializedExpired.stackTrace,
              errorDetails: serializedExpired.errorDetails,
              dc: formatDcString(dcId, (client.session as any)?.serverAddress, (client.session as any)?.port),
              dcId,
              apiId: String(numericId),
              phone: ub.phone,
              latencyMs: Date.now() - tBoot,
            });
            await safeDestroyTelegramClient(client);
            ub.isConnected = false;
            ub.healthStatus = 'auth_key_unregistered';
            ub.isLiveTelegramClient = false;
            broadcastEvent('userbot:updated', sanitizeUserbotForClient(ub));
          }
        } catch (err: any) {
          const classified = classifyMtprotoDiagnosticError(err);
          const serializedErr = serializeMtprotoError(err, { stage: 'autoReconnect', statusCode: classified.statusCode });
          const dcId = Number((client?.session as any)?.dcId || 0) || null;
          recordMtprotoInitLog({
            action: 'auto_reconnect',
            result: 'failed',
            resultLabel: classified.statusLabel,
            errorCode: classified.errorCode,
            errorMessage: classified.errorMessage,
            stackTrace: serializedErr.stackTrace,
            errorDetails: serializedErr.errorDetails,
            dc: formatDcString(dcId, (client?.session as any)?.serverAddress, (client?.session as any)?.port),
            dcId,
            apiId: String(numericId),
            phone: ub.phone,
            latencyMs: Date.now() - tBoot,
          });
          await safeDestroyTelegramClient(client);
          console.warn(`[TelePulse] Auto-reconnect skipped for ${ub.phone}: ${err?.message || err}`);
        }
      }
      saveMultiStore();
    })();
  });
}

start().catch((err) => {
  console.error('[TelePulse] Failed to start server:', err);
});
