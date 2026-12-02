import React, { useMemo, useState } from 'react';
import {
  Search,
  Upload,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  FileSpreadsheet,
  FileText,
  UserPlus,
  RefreshCw,
  Copy,
  Check,
  Sparkles,
  Globe,
  Users,
  Radio,
  ShieldCheck,
  Phone,
  AtSign,
  Send,
  Hash,
  MessageSquare,
} from 'lucide-react';
import {
  ChannelScrapeResponse,
  Contact,
  ScrapedTelegramMember,
  TelegramDialogSummary,
  TelegramLookupResult,
  TelethonQueuedTarget,
  UserAccount,
  UserbotSession,
} from '../types';
import {
  COUNTRY_DIAL_CODES,
  batchFilterPhoneNumbers,
  batchFilterWithMTProto,
  exportToCSV,
  exportToExcel,
  fetchMtprotoDialogs,
  getSavedDefaultCountryCode,
  identifyTelegramUsernames,
  parseUploadedSpreadsheet,
  saveDefaultCountryCode,
  scrapeTelegramChannelOrGroup,
  sendMTProtoDirectMessage,
} from '../services/telegramService';
import { translations, SupportedLanguage } from '../translations';

interface PhoneFilterViewProps {
  currentUser: UserAccount;
  lang: SupportedLanguage;
  userbotSessions?: UserbotSession[];
  onAddContactsToCrm: (newContacts: Partial<Contact>[]) => void;
  onOpenGoogleSync: () => void;
  onSendToTelethonEngine?: (targets: TelethonQueuedTarget[]) => void;
  onSendBroadcastToScraped?: (payload: {
    campaignName: string;
    messageText: string;
    groupTag?: string;
    minDelaySeconds: number;
    maxDelaySeconds: number;
    sessionId?: string;
    recipients: Partial<Contact>[];
  }) => Promise<void> | void;
}

const ACTIVITY_LABELS: Record<ScrapedTelegramMember['activityStatus'], string> = {
  online: 'Online Now',
  recently: 'Recently Active',
  last_week: 'Within 7 Days',
  last_month: 'Within 30 Days',
  offline: 'Offline',
  hidden: 'Hidden',
};

export const PhoneFilterView: React.FC<PhoneFilterViewProps> = ({
  currentUser,
  lang,
  userbotSessions = [],
  onAddContactsToCrm,
  onOpenGoogleSync,
  onSendToTelethonEngine,
  onSendBroadcastToScraped,
}) => {
  const t = translations[lang] || translations.en;

  const [viewTab, setViewTab] = useState<'phone_checker' | 'channel_scraper'>('phone_checker');

  // Phone Filter & Checker State
  const [defaultCountryCode, setDefaultCountryCode] = useState<string>(() =>
    getSavedDefaultCountryCode()
  );
  const [rawInput, setRawInput] = useState<string>(
    `01712345678\n+1 (415) 555-2671\n+33 6 12 34 56 78\n+49 152 01234567\n+971 50 123 4567\n+44 7911 123456\n+81 90 1234 5678\n555-NOT-VALID`
  );
  const [isProcessing, setIsProcessing] = useState(false);
  const [results, setResults] = useState<TelegramLookupResult[]>([]);
  const [activeFilter, setActiveFilter] = useState<
    'all' | 'telegram' | 'with_username' | 'unregistered' | 'unverified' | 'invalid'
  >('all');
  const [selectedFormattedNumbers, setSelectedFormattedNumbers] = useState<string[]>([]);
  const [onlyActiveWithUsername, setOnlyActiveWithUsername] = useState<boolean>(true);
  const [isIdentifyingUsernames, setIsIdentifyingUsernames] = useState(false);
  const [usernameStatusMsg, setUsernameStatusMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [addedSuccess, setAddedSuccess] = useState(false);
  const [useMTProtoEngine, setUseMTProtoEngine] = useState(true);
  const [uploadError, setUploadError] = useState<string | null>(null);

  // Channel & Group Scraper State
  const [selectedSessionId, setSelectedSessionId] = useState<string>('');
  const [targetChannel, setTargetChannel] = useState<string>('');
  const [scrapeMode, setScrapeMode] = useState<
    'auto' | 'deep_search' | 'participants' | 'recent_senders'
  >('auto');
  const [scrapeFilter, setScrapeFilter] = useState<'all' | 'admins' | 'search'>('all');
  const [scrapeSearchKeyword, setScrapeSearchKeyword] = useState<string>('');
  const [scrapeLimit, setScrapeLimit] = useState<number>(200);
  const [excludeBots, setExcludeBots] = useState<boolean>(true);
  const [excludeDeleted, setExcludeDeleted] = useState<boolean>(true);
  const [onlyWithUsernameOrPhone, setOnlyWithUsernameOrPhone] = useState<boolean>(false);
  const [autoJoinPublic, setAutoJoinPublic] = useState<boolean>(false);

  const [isLoadingDialogs, setIsLoadingDialogs] = useState<boolean>(false);
  const [dialogs, setDialogs] = useState<TelegramDialogSummary[]>([]);
  const [dialogSearch, setDialogSearch] = useState<string>('');
  const [dialogsLoadedSessionLabel, setDialogsLoadedSessionLabel] = useState<string>('');

  const [isScraping, setIsScraping] = useState<boolean>(false);
  const [scrapeError, setScrapeError] = useState<string | null>(null);
  const [scrapeResponse, setScrapeResponse] = useState<ChannelScrapeResponse | null>(null);
  const [selectedScrapedUids, setSelectedScrapedUids] = useState<string[]>([]);
  const [onlyScrapedWithUsername, setOnlyScrapedWithUsername] = useState<boolean>(true);
  const [memberFilterTab, setMemberFilterTab] = useState<
    'all' | 'username' | 'phone' | 'recent' | 'admins'
  >('all');
  const [memberTableSearch, setMemberTableSearch] = useState<string>('');
  const [copiedUsernames, setCopiedUsernames] = useState<boolean>(false);
  const [addedScrapedSuccess, setAddedScrapedSuccess] = useState<boolean>(false);

  // Direct / Bulk Messaging to Scraped Members State
  const [showBulkComposer, setShowBulkComposer] = useState<boolean>(false);
  const [bulkMessageText, setBulkMessageText] = useState<string>(
    'Hello {{name}}, thanks for connecting on Telegram!'
  );
  const [bulkMinDelay, setBulkMinDelay] = useState<number>(4);
  const [bulkMaxDelay, setBulkMaxDelay] = useState<number>(8);
  const [isDispatchingBulk, setIsDispatchingBulk] = useState<boolean>(false);
  const [bulkDispatchFeedback, setBulkDispatchFeedback] = useState<string | null>(null);

  const [dmTargetMember, setDmTargetMember] = useState<ScrapedTelegramMember | null>(null);
  const [dmText, setDmText] = useState<string>('');
  const [isSendingDm, setIsSendingDm] = useState<boolean>(false);
  const [dmFeedback, setDmFeedback] = useState<string | null>(null);

  const activeUserbotSessions = useMemo(
    () => userbotSessions.filter((u) => u.healthStatus === 'active' || u.isConnected),
    [userbotSessions]
  );

  const handleCountryCodeChange = (code: string) => {
    setDefaultCountryCode(code);
    saveDefaultCountryCode(code);
  };

  const handleRunCheck = async () => {
    setUploadError(null);
    const lines = rawInput
      .split(/[\n,;]+/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) {
      setUploadError('Enter or upload at least one phone number before scanning.');
      return;
    }
    setIsProcessing(true);
    setAddedSuccess(false);
    setUsernameStatusMsg(null);
    setSelectedFormattedNumbers([]);
    const dialCode = defaultCountryCode || undefined;

    if (useMTProtoEngine) {
      try {
        let checked = await batchFilterWithMTProto(
          lines,
          dialCode,
          selectedSessionId || undefined
        );

        // Automatically identify @usernames for valid/active numbers missing a username
        const needUsername = checked.filter((r) => r.isValid && !r.telegramUsername);
        if (needUsername.length > 0) {
          try {
            const idRes = await identifyTelegramUsernames(
              needUsername.map((c) => ({
                phoneNumber: c.phoneNumber,
                formattedNumber: c.formattedNumber,
                telegramUid: c.telegramUid,
                telegramUsername: c.telegramUsername,
                profileName: c.profileName,
                hasTelegram: c.hasTelegram,
              })),
              selectedSessionId || undefined
            );
            if (idRes.success && idRes.results.length > 0) {
              const byPhone = new Map(idRes.results.map((item) => [item.formattedNumber, item]));
              checked = checked.map((row) => {
                const hit = byPhone.get(row.formattedNumber);
                if (!hit) return row;
                return {
                  ...row,
                  hasTelegram: row.hasTelegram || hit.hasTelegram,
                  telegramUid: hit.telegramUid || row.telegramUid,
                  telegramUsername: hit.telegramUsername || row.telegramUsername,
                  profileName: hit.profileName || row.profileName,
                  status: row.hasTelegram || hit.hasTelegram ? 'active' : row.status,
                };
              });
            }
          } catch {
            // keep base MTProto check results if username enrichment fails
          }
        }

        setResults(checked);
        const activeWithUsername = checked
          .filter((c) => c.hasTelegram && Boolean(c.telegramUsername))
          .map((c) => c.formattedNumber);
        setSelectedFormattedNumbers(activeWithUsername);
        if (checked.some((c) => c.hasTelegram)) {
          setUsernameStatusMsg(
            `Found ${checked.filter((c) => c.hasTelegram).length} active Telegram account(s), ${activeWithUsername.length} with confirmed @username selected.`
          );
        }
      } catch {
        const checked = batchFilterPhoneNumbers(lines, dialCode);
        setResults(checked);
        setSelectedFormattedNumbers([]);
      } finally {
        setIsProcessing(false);
      }
    } else {
      const checked = batchFilterPhoneNumbers(lines, dialCode);
      setResults(checked);
      setSelectedFormattedNumbers([]);
      setIsProcessing(false);
    }
  };

  const handleIdentifyUsernames = async () => {
    const validWithoutHandle = filteredResults.filter((r) => r.isValid && !r.telegramUsername);
    const candidates =
      validWithoutHandle.length > 0
        ? validWithoutHandle
        : filteredResults.filter((r) => r.isValid);
    if (candidates.length === 0) {
      setUsernameStatusMsg('Filter or paste at least one valid phone number to identify usernames.');
      return;
    }
    setIsIdentifyingUsernames(true);
    setUsernameStatusMsg(null);
    try {
      const res = await identifyTelegramUsernames(
        candidates.map((c) => ({
          phoneNumber: c.phoneNumber,
          formattedNumber: c.formattedNumber,
          telegramUid: c.telegramUid,
          telegramUsername: c.telegramUsername,
          profileName: c.profileName,
          hasTelegram: c.hasTelegram,
        })),
        selectedSessionId || undefined
      );
      if (!res.success) {
        setUsernameStatusMsg(res.error || 'Could not identify Telegram usernames.');
        return;
      }
      const byPhone = new Map(res.results.map((item) => [item.formattedNumber, item]));
      const newlyConfirmed: string[] = [];
      setResults((prev) =>
        prev.map((row) => {
          const hit = byPhone.get(row.formattedNumber);
          if (!hit) return row;
          const nextHasTg = row.hasTelegram || hit.hasTelegram;
          const nextUname = hit.telegramUsername || row.telegramUsername;
          if (nextHasTg && nextUname) {
            newlyConfirmed.push(row.formattedNumber);
          }
          return {
            ...row,
            hasTelegram: nextHasTg,
            telegramUid: hit.telegramUid || row.telegramUid,
            telegramUsername: nextUname,
            profileName: hit.profileName || row.profileName,
            status: nextHasTg ? 'active' : row.status,
            verificationSource:
              hit.telegramUsername && row.verificationSource === 'Format Check Only'
                ? 'MTProto Core Protocol'
                : row.verificationSource,
          };
        })
      );
      if (newlyConfirmed.length > 0) {
        setSelectedFormattedNumbers((prev) => Array.from(new Set([...prev, ...newlyConfirmed])));
      }
      setUsernameStatusMsg(
        res.identifiedCount > 0
          ? `Identified ${res.identifiedCount} Telegram @username(s) across ${res.results.length} filtered contact(s) and auto-selected them.`
          : `Checked ${res.results.length} contact(s) — no public @usernames returned (users may not have a public @username set or phone privacy is restricted).`
      );
    } finally {
      setIsIdentifyingUsernames(false);
    }
  };

  const getEligibleTelethonFilteredRows = () => {
    const basePool =
      selectedFormattedNumbers.length > 0
        ? results.filter((r) => selectedFormattedNumbers.includes(r.formattedNumber))
        : filteredResults;
    return onlyActiveWithUsername
      ? basePool.filter((r) => r.isValid && r.hasTelegram && Boolean(r.telegramUsername && r.telegramUsername.trim()))
      : basePool.filter((r) => r.isValid && r.hasTelegram);
  };

  const handleSendFilteredToTelethon = () => {
    if (!onSendToTelethonEngine) return;
    const picked = getEligibleTelethonFilteredRows();
    if (picked.length === 0) {
      setUsernameStatusMsg(
        onlyActiveWithUsername
          ? 'No selected active Telegram accounts with a @username found. Identify @Usernames first or select active contacts with @usernames.'
          : 'Select at least one active Telegram account to add to Telethon Message Dispatch.'
      );
      return;
    }
    const payload: TelethonQueuedTarget[] = picked.map((r, idx) => ({
      id: `pf_${Date.now()}_${idx}_${r.formattedNumber.replace(/[^a-zA-Z0-9]/g, '')}`,
      phone: r.formattedNumber,
      firstName: r.profileName || `Lead ${r.formattedNumber.slice(-4)}`,
      username: r.telegramUsername ? r.telegramUsername.replace(/^@+/, '') : undefined,
      userId: r.telegramUid,
      source: 'Phone Filter',
    }));
    onSendToTelethonEngine(payload);
  };

  const handleLoadDemoDataset = () => {
    const demo = [
      '01711000001',
      '+14155550199',
      '+447911123456',
      '+33612345678',
      '+4915201234567',
      '+971501234567',
      '+966509876543',
      '+525512345678',
      '+34600123456',
      '+819012345678',
      '+5511987654321',
      '123-INVALID',
    ].join('\n');
    setRawInput(demo);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setIsProcessing(true);
      const rows = await parseUploadedSpreadsheet(file);
      const phoneValues: string[] = [];
      for (const row of rows) {
        const val =
          row.phone ||
          row.Phone ||
          row.phoneNumber ||
          row['Phone Number'] ||
          row.mobile ||
          row.Mobile ||
          row.contact ||
          row.tel ||
          Object.values(row)[0];
        if (val) phoneValues.push(String(val));
      }

      if (phoneValues.length > 0) {
        setRawInput(phoneValues.slice(0, 1000).join('\n'));
      } else {
        setUploadError('No phone numbers were found in the uploaded spreadsheet.');
      }
    } catch (err: any) {
      setUploadError(err?.message || 'Could not parse uploaded file. Check CSV/Excel formatting.');
    } finally {
      setIsProcessing(false);
      e.target.value = '';
    }
  };

  const handleExportExcel = () => {
    const exportData = results.map((r) => ({
      'Raw Input': r.phoneNumber,
      'Formatted E.164': r.formattedNumber,
      'Has Telegram': r.hasTelegram ? 'YES' : r.status === 'unverified' ? 'UNVERIFIED' : 'NO',
      'Telegram Status': r.status,
      'Telegram UID': r.telegramUid || 'N/A',
      'Telegram Handle': r.telegramUsername ? `@${r.telegramUsername}` : 'N/A',
      'Country / Region': r.countryCode,
      'Validation Status': r.isValid ? 'Valid E.164 Format' : 'Invalid Format',
      'Gateway Source': r.verificationSource,
      'Verified At': new Date().toISOString(),
    }));

    exportToExcel(exportData, `TelePulse_Telegram_Filter_${Date.now()}.xlsx`, 'Verified_Numbers');
  };

  const handleExportCSV = () => {
    const exportData = results.map((r) => ({
      raw_phone: r.phoneNumber,
      formatted_e164: r.formattedNumber,
      has_telegram: r.hasTelegram,
      status: r.status,
      telegram_uid: r.telegramUid || '',
      telegram_username: r.telegramUsername || '',
      country: r.countryCode,
    }));
    exportToCSV(exportData, `TelePulse_Telegram_Filter_${Date.now()}.csv`);
  };

  const handleAddVerifiedToCRM = () => {
    const verifiedOnly = results.filter((r) => r.hasTelegram);
    if (verifiedOnly.length === 0) return;
    const newContacts: Partial<Contact>[] = verifiedOnly.map((r) => ({
      name: r.profileName || `Lead ${r.formattedNumber.slice(-4)}`,
      phoneNumber: r.formattedNumber,
      telegramUsername: r.telegramUsername,
      telegramUid: r.telegramUid,
      hasTelegram: true,
      telegramStatus: r.status === 'active' ? 'active' : 'inactive',
      lastSeen: r.status === 'active' ? 'Active recently' : 'Inactive',
      stage: 'lead',
      tags: ['Telegram Verified', 'Batch Filter'],
      optInStatus: 'implicit_opt_in',
      optInDate: new Date().toISOString().slice(0, 10),
      optInSource: 'Phone Filter Tool',
      googleContactSynced: false,
      assignedToAgentId: currentUser.id,
      notes: `Verified via MTProto Gateway (Port ${currentUser.assignedPort}).`,
    }));

    onAddContactsToCrm(newContacts);
    setAddedSuccess(true);
    setTimeout(() => setAddedSuccess(false), 3500);
  };

  const handleAddValidFormatToCRM = () => {
    const validOnly = results.filter((r) => r.isValid && !r.hasTelegram && r.status === 'unverified');
    if (validOnly.length === 0) return;
    const newContacts: Partial<Contact>[] = validOnly.map((r) => ({
      name: `Lead ${r.formattedNumber.slice(-4)}`,
      phoneNumber: r.formattedNumber,
      hasTelegram: true,
      telegramStatus: 'unknown',
      lastSeen: 'E.164 Validated (Pending Live Check)',
      stage: 'lead',
      tags: ['E.164 Normalized', 'Batch Filter'],
      optInStatus: 'implicit_opt_in',
      optInDate: new Date().toISOString().slice(0, 10),
      optInSource: 'Phone Filter Tool',
      googleContactSynced: false,
      assignedToAgentId: currentUser.id,
    }));

    onAddContactsToCrm(newContacts);
    setAddedSuccess(true);
    setTimeout(() => setAddedSuccess(false), 3500);
  };

  const handleCopyNumbers = async () => {
    const targetNums = results
      .filter((r) => (activeTelegramCount > 0 ? r.hasTelegram : r.isValid))
      .map((r) => r.formattedNumber)
      .join('\n');
    try {
      await navigator.clipboard.writeText(targetNums);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = targetNums;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
      } finally {
        document.body.removeChild(ta);
      }
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  // Channel & Group Scraper Handlers
  const handleLoadJoinedDialogs = async () => {
    setScrapeError(null);
    setIsLoadingDialogs(true);
    try {
      const res = await fetchMtprotoDialogs(selectedSessionId || undefined);
      if (!res.success) {
        setScrapeError(
          res.error ||
            'Connect an active MTProto account in Telegram Accounts to browse joined channels and groups.'
        );
        setDialogs([]);
      } else {
        setDialogs(res.dialogs);
        setDialogsLoadedSessionLabel(res.sessionLabel || 'Active Account');
        if (res.dialogs.length === 0) {
          setScrapeError('No joined channels or groups were found on this Telegram account.');
        }
      }
    } finally {
      setIsLoadingDialogs(false);
    }
  };

  const handleRunChannelScrape = async () => {
    setScrapeError(null);
    setAddedScrapedSuccess(false);
    setBulkDispatchFeedback(null);
    if (!targetChannel.trim()) {
      setScrapeError(
        'Enter a channel/group @username, t.me link, invite link, or select one from your joined chats.'
      );
      return;
    }
    if (scrapeFilter === 'search' && !scrapeSearchKeyword.trim()) {
      setScrapeError(
        'Enter a search keyword when using Filter by Name / Handle, or switch Filter to "All Accessible Members".'
      );
      return;
    }

    setIsScraping(true);
    try {
      const res = await scrapeTelegramChannelOrGroup({
        target: targetChannel.trim(),
        sessionId: selectedSessionId || undefined,
        mode: scrapeMode,
        filter: scrapeFilter,
        searchQuery: scrapeFilter === 'search' ? scrapeSearchKeyword.trim() : undefined,
        limit: scrapeLimit,
        excludeBots,
        excludeDeleted,
        onlyWithUsernameOrPhone,
        autoJoinPublic,
      });
      setScrapeResponse(res);
      if (res.success && Array.isArray(res.members)) {
        setSelectedScrapedUids(
          res.members
            .filter((m) => !m.isBot && Boolean(m.telegramUsername))
            .map((m) => m.telegramUid)
        );
      } else {
        setSelectedScrapedUids([]);
      }
      if (!res.success) {
        setScrapeError(res.error || 'Could not extract members from the target channel/group.');
      }
    } finally {
      setIsScraping(false);
    }
  };

  const scrapedMembers = scrapeResponse?.members || [];

  const filteredScrapedMembers = useMemo(() => {
    const q = memberTableSearch.trim().toLowerCase();
    return scrapedMembers.filter((m) => {
      if (memberFilterTab === 'username' && !m.telegramUsername) return false;
      if (memberFilterTab === 'phone' && !m.hasPhone) return false;
      if (
        memberFilterTab === 'recent' &&
        m.activityStatus !== 'online' &&
        m.activityStatus !== 'recently' &&
        m.activityStatus !== 'last_week'
      ) {
        return false;
      }
      if (memberFilterTab === 'admins' && m.memberRole !== 'admin' && m.memberRole !== 'creator') {
        return false;
      }
      if (q) {
        const hay = `${m.fullName} ${m.telegramUsername || ''} ${m.telegramUid} ${m.phoneNumber}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scrapedMembers, memberFilterTab, memberTableSearch]);

  const filteredDialogs = useMemo(() => {
    const q = dialogSearch.trim().toLowerCase();
    if (!q) return dialogs;
    return dialogs.filter(
      (d) =>
        d.title.toLowerCase().includes(q) ||
        (d.username || '').toLowerCase().includes(q) ||
        d.id.includes(q)
    );
  }, [dialogs, dialogSearch]);

  const buildContactsFromScrapedMembers = (listToSave: ScrapedTelegramMember[]): Partial<Contact>[] => {
    const channelTitle =
      scrapeResponse?.channelInfo?.title || targetChannel.trim() || 'Telegram Channel';
    return listToSave.map((m, idx) => {
      const isRecent =
        m.activityStatus === 'online' ||
        m.activityStatus === 'recently' ||
        m.activityStatus === 'last_week';
      const fallbackIdentifier = `tg:${m.telegramUid}`.slice(0, 40);
      return {
        id: `c_scr_${m.telegramUid}_${Date.now()}_${idx}`.slice(0, 64),
        name: m.fullName,
        phoneNumber: m.hasPhone && m.phoneNumber ? m.phoneNumber : fallbackIdentifier,
        telegramUsername: m.telegramUsername,
        telegramUid: m.telegramUid,
        hasTelegram: true,
        telegramStatus: isRecent ? 'active' : 'inactive',
        lastSeen: `${ACTIVITY_LABELS[m.activityStatus]} (${channelTitle})`,
        stage: 'lead',
        tags: ['Channel Scraper', channelTitle.slice(0, 48)],
        group: channelTitle.slice(0, 80),
        optInStatus: 'implicit_opt_in',
        optInDate: new Date().toISOString().slice(0, 10),
        optInSource: 'Telegram Channel & Group Scraper',
        googleContactSynced: false,
        assignedToAgentId: currentUser.id,
        notes: `Scraped from ${channelTitle} (${m.memberRole}) via MTProto Gateway.`,
      };
    });
  };

  const handleAddScrapedMembersToCRM = () => {
    const listToSave = filteredScrapedMembers.length > 0 ? filteredScrapedMembers : scrapedMembers;
    if (listToSave.length === 0) return;

    onAddContactsToCrm(buildContactsFromScrapedMembers(listToSave));
    setAddedScrapedSuccess(true);
    setTimeout(() => setAddedScrapedSuccess(false), 3500);
  };

  const handleDispatchBulkToScraped = async () => {
    const listToSend = filteredScrapedMembers.length > 0 ? filteredScrapedMembers : scrapedMembers;
    if (listToSend.length === 0 || !bulkMessageText.trim() || !onSendBroadcastToScraped) return;

    setIsDispatchingBulk(true);
    setBulkDispatchFeedback(null);
    try {
      const channelTitle =
        scrapeResponse?.channelInfo?.title || targetChannel.trim() || 'Telegram Group';
      const recipients = buildContactsFromScrapedMembers(listToSend);
      await onSendBroadcastToScraped({
        campaignName: `Scraped Outreach: ${channelTitle.slice(0, 48)}`,
        messageText: bulkMessageText.trim(),
        groupTag: channelTitle.slice(0, 48),
        minDelaySeconds: Math.max(1, bulkMinDelay),
        maxDelaySeconds: Math.max(bulkMinDelay, bulkMaxDelay),
        sessionId: selectedSessionId || scrapeResponse?.sessionId || undefined,
        recipients,
      });
      setBulkDispatchFeedback(
        `Saved ${recipients.length} members to CRM & started MTProto dispatch (check Broadcast Campaigns for live delivery progress).`
      );
    } catch (err: any) {
      setBulkDispatchFeedback(err?.message || 'Failed to launch broadcast.');
    } finally {
      setIsDispatchingBulk(false);
    }
  };

  const handleSendSingleDm = async () => {
    if (!dmTargetMember || !dmText.trim()) return;
    const targetAddr = dmTargetMember.telegramUsername
      ? `@${dmTargetMember.telegramUsername}`
      : dmTargetMember.hasPhone && dmTargetMember.phoneNumber
      ? dmTargetMember.phoneNumber
      : dmTargetMember.telegramUid;

    setIsSendingDm(true);
    setDmFeedback(null);
    try {
      const res = await sendMTProtoDirectMessage(targetAddr, dmText.trim());
      if (res.success) {
        setDmFeedback(`Message delivered to ${dmTargetMember.fullName} (${targetAddr}).`);
        setDmText('');
      } else {
        setDmFeedback(`Failed: ${res.error || 'Could not deliver message.'}`);
      }
    } finally {
      setIsSendingDm(false);
    }
  };

  const handleSendScrapedPhonesToChecker = () => {
    const phones = scrapedMembers
      .filter((m) => m.hasPhone && m.phoneNumber)
      .map((m) => m.phoneNumber);
    if (phones.length === 0) return;
    setRawInput(Array.from(new Set(phones)).join('\n'));
    setViewTab('phone_checker');
  };

  const handleCopyScrapedHandles = async () => {
    const list = filteredScrapedMembers.length > 0 ? filteredScrapedMembers : scrapedMembers;
    const handles = list
      .map((m) => (m.telegramUsername ? `@${m.telegramUsername}` : m.phoneNumber || m.telegramUid))
      .filter(Boolean)
      .join('\n');
    if (!handles) return;
    try {
      await navigator.clipboard.writeText(handles);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = handles;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
      } finally {
        document.body.removeChild(ta);
      }
    }
    setCopiedUsernames(true);
    setTimeout(() => setCopiedUsernames(false), 2000);
  };

  const handleExportScrapedExcel = () => {
    const list = filteredScrapedMembers.length > 0 ? filteredScrapedMembers : scrapedMembers;
    if (list.length === 0) return;
    const rows = list.map((m) => ({
      'Full Name': m.fullName,
      'Username': m.telegramUsername ? `@${m.telegramUsername}` : 'N/A',
      'Telegram UID': m.telegramUid,
      'Phone Number': m.hasPhone ? m.phoneNumber : 'Hidden',
      'Activity Status': ACTIVITY_LABELS[m.activityStatus],
      'Role': m.memberRole,
      'Premium': m.isPremium ? 'Yes' : 'No',
      'Verified': m.isVerified ? 'Yes' : 'No',
      'Source Channel / Group': m.sourceChannel,
      'Extracted At': new Date().toISOString(),
    }));
    const safeTitle = (scrapeResponse?.channelInfo?.title || 'Channel')
      .replace(/[^a-zA-Z0-9_-]/g, '_')
      .slice(0, 30);
    exportToExcel(rows, `TelePulse_Scraped_${safeTitle}_${Date.now()}.xlsx`, 'Scraped_Members');
  };

  const handleExportScrapedCSV = () => {
    const list = filteredScrapedMembers.length > 0 ? filteredScrapedMembers : scrapedMembers;
    if (list.length === 0) return;
    const rows = list.map((m) => ({
      full_name: m.fullName,
      username: m.telegramUsername || '',
      telegram_uid: m.telegramUid,
      phone_number: m.hasPhone ? m.phoneNumber : '',
      activity_status: m.activityStatus,
      role: m.memberRole,
      is_premium: m.isPremium,
      source_channel: m.sourceChannel,
    }));
    const safeTitle = (scrapeResponse?.channelInfo?.title || 'Channel')
      .replace(/[^a-zA-Z0-9_-]/g, '_')
      .slice(0, 30);
    exportToCSV(rows, `TelePulse_Scraped_${safeTitle}_${Date.now()}.csv`);
  };

  const filteredResults = results.filter((r) => {
    if (activeFilter === 'telegram') return r.hasTelegram;
    if (activeFilter === 'with_username') return Boolean(r.telegramUsername);
    if (activeFilter === 'unregistered') return r.isValid && !r.hasTelegram && r.status !== 'unverified';
    if (activeFilter === 'unverified') return r.status === 'unverified';
    if (activeFilter === 'invalid') return !r.isValid;
    return true;
  });

  const totalTested = results.length;
  const activeTelegramCount = results.filter((r) => r.hasTelegram).length;
  const withUsernameCount = results.filter((r) => Boolean(r.telegramUsername)).length;
  const unregisteredCount = results.filter(
    (r) => r.isValid && !r.hasTelegram && r.status !== 'unverified'
  ).length;
  const unverifiedCount = results.filter((r) => r.status === 'unverified').length;
  const invalidCount = results.filter((r) => !r.isValid).length;
  const firstUnverifiedError = results.find((r) => r.status === 'unverified' && r.error)?.error;

  const scrapedWithUsernameCount = scrapedMembers.filter((m) => Boolean(m.telegramUsername)).length;
  const scrapedWithPhoneCount = scrapedMembers.filter((m) => m.hasPhone).length;
  const scrapedRecentCount = scrapedMembers.filter(
    (m) =>
      m.activityStatus === 'online' ||
      m.activityStatus === 'recently' ||
      m.activityStatus === 'last_week'
  ).length;
  const scrapedAdminsCount = scrapedMembers.filter(
    (m) => m.memberRole === 'admin' || m.memberRole === 'creator'
  ).length;

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-neutral-900 dark:text-white">
              {t.phoneFilter}
            </h1>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-sky-100 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300">
              E.164 &amp; Non-Admin MTProto Scraper
            </span>
          </div>
          <p className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">
            Normalize phone numbers, verify live Telegram accounts via MTProto, or scrape member IDs, @usernames &amp; public phones from Telegram groups &amp; channels without admin rights.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={onOpenGoogleSync}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-800 hover:bg-neutral-100 dark:hover:bg-neutral-900 text-neutral-700 dark:text-neutral-300 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5 text-emerald-500" />
            <span>Google Sync</span>
          </button>
        </div>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-1.5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setViewTab('phone_checker')}
            className={`flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg transition-all ${
              viewTab === 'phone_checker'
                ? 'bg-sky-600 text-white shadow-sm'
                : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800 hover:text-neutral-900 dark:hover:text-white'
            }`}
          >
            <Phone className="w-3.5 h-3.5" />
            <span>Phone Number Filter &amp; Checker</span>
          </button>
          <button
            type="button"
            onClick={() => setViewTab('channel_scraper')}
            className={`flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg transition-all ${
              viewTab === 'channel_scraper'
                ? 'bg-sky-600 text-white shadow-sm'
                : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800 hover:text-neutral-900 dark:hover:text-white'
            }`}
          >
            <Users className="w-3.5 h-3.5" />
            <span>Channel &amp; Group Scraper</span>
            {scrapedMembers.length > 0 && (
              <span className="px-1.5 py-0.5 text-[10px] rounded-full bg-white/20 text-current font-mono">
                {scrapedMembers.length}
              </span>
            )}
          </button>
        </div>

        <div className="flex items-center gap-2 px-2">
          <span className="text-[11px] text-neutral-500 dark:text-neutral-400">MTProto Account:</span>
          <select
            value={selectedSessionId}
            onChange={(e) => setSelectedSessionId(e.target.value)}
            className="px-2.5 py-1 text-xs rounded-md border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white"
          >
            <option value="">
              Auto ({activeUserbotSessions.length > 0 ? `${activeUserbotSessions.length} active` : 'First Connected'})
            </option>
            {userbotSessions.map((ub) => (
              <option key={ub.id} value={ub.id}>
                {ub.label || ub.phone} ({ub.healthStatus})
              </option>
            ))}
          </select>
        </div>
      </div>

      {viewTab === 'phone_checker' ? (
        <>
          {uploadError && (
            <div className="p-3 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/30 text-xs text-rose-700 dark:text-rose-300 flex items-center justify-between gap-2">
              <span>{uploadError}</span>
              <button
                type="button"
                onClick={() => setUploadError(null)}
                className="text-[11px] font-semibold underline"
              >
                Dismiss
              </button>
            </div>
          )}

          {unverifiedCount > 0 && (
            <div className="p-3 rounded-xl border border-amber-200 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold">
                  Live Telegram verification unavailable ({unverifiedCount} unverified):{' '}
                </span>
                <span>
                  {firstUnverifiedError ||
                    'Connect at least one active Telegram account in Telegram Accounts to verify live account registration.'}
                </span>
              </div>
            </div>
          )}

          {/* Input / Control Panel */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Left 2 Cols: Textarea & Controls */}
            <div className="lg:col-span-2 p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-semibold text-neutral-800 dark:text-neutral-200 flex items-center gap-1.5">
                  <span>Paste Phone Numbers (Local or International, one per line)</span>
                </label>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={handleLoadDemoDataset}
                    className="text-[11px] text-sky-600 dark:text-sky-400 hover:underline flex items-center gap-1"
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>Load Sample Dataset</span>
                  </button>
                  <label className="cursor-pointer text-[11px] text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white flex items-center gap-1">
                    <Upload className="w-3 h-3" />
                    <span>Import CSV/Excel</span>
                    <input
                      type="file"
                      accept=".csv,.xlsx,.xls"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950/60">
                <div className="flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300">
                  <Globe className="w-3.5 h-3.5 text-sky-500" />
                  <span className="font-medium">
                    Default Country Dial Code (for local numbers without +):
                  </span>
                </div>
                <select
                  value={defaultCountryCode}
                  onChange={(e) => handleCountryCodeChange(e.target.value)}
                  className="px-2.5 py-1 text-xs rounded-md border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white font-mono"
                >
                  <option value="">International Only (+ / 00 required)</option>
                  {COUNTRY_DIAL_CODES.map((c) => (
                    <option key={c.code} value={c.code}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </div>

              <textarea
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                rows={6}
                placeholder="01712345678&#10;+14155552671&#10;+447911123456"
                className="w-full font-mono text-xs p-3 rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-neutral-100 focus:outline-none focus:ring-1 focus:ring-sky-500"
              />

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setUseMTProtoEngine(!useMTProtoEngine)}
                    className={`flex items-center gap-1.5 px-2.5 py-1 text-[11px] rounded-lg border transition-colors ${
                      useMTProtoEngine
                        ? 'border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-200 font-semibold'
                        : 'border-neutral-200 dark:border-neutral-800 text-neutral-600 dark:text-neutral-400'
                    }`}
                  >
                    <Sparkles className="w-3 h-3 text-amber-500" />
                    <span>
                      {useMTProtoEngine
                        ? 'Engine: Live MTProto Check'
                        : 'Mode: Format Validation Only'}
                    </span>
                  </button>
                  <span className="text-[11px] text-neutral-500">
                    {rawInput.split(/[\n,;]+/).filter((l) => l.trim().length > 0).length} numbers ready
                  </span>
                </div>

                <button
                  onClick={handleRunCheck}
                  disabled={isProcessing || !rawInput.trim()}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:bg-neutral-400 text-white text-xs font-semibold shadow-sm transition-all shadow-sky-600/20"
                >
                  <Search className={`w-3.5 h-3.5 ${isProcessing ? 'animate-spin' : ''}`} />
                  <span>
                    {isProcessing ? 'Scanning Telegram Network...' : 'Verify Telegram Numbers Now'}
                  </span>
                </button>
              </div>
            </div>

            {/* Right Col: Quick Summary & Filter Stats */}
            <div className="p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
                Batch Verification Metrics
              </h2>

              <div className="space-y-2.5">
                <div className="flex items-center justify-between p-2 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-100 dark:border-neutral-800/60">
                  <span className="text-xs text-neutral-600 dark:text-neutral-400">Total Scanned</span>
                  <span className="text-xs font-bold text-neutral-900 dark:text-white">{totalTested}</span>
                </div>

                <div className="flex items-center justify-between p-2 rounded-lg bg-emerald-50/50 dark:bg-emerald-950/20 border border-emerald-100 dark:border-emerald-900/40">
                  <span className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                    Active on Telegram
                  </span>
                  <span className="text-xs font-bold text-emerald-700 dark:text-emerald-300">
                    {activeTelegramCount}{' '}
                    {totalTested > 0 && `(${Math.round((activeTelegramCount / totalTested) * 100)}%)`}
                  </span>
                </div>

                <div className="flex items-center justify-between p-2 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-100 dark:border-neutral-800/60">
                  <span className="text-xs text-neutral-600 dark:text-neutral-400 flex items-center gap-1.5">
                    <XCircle className="w-3.5 h-3.5 text-neutral-400" />
                    No Telegram Account
                  </span>
                  <span className="text-xs font-bold text-neutral-800 dark:text-neutral-200">
                    {unregisteredCount}
                  </span>
                </div>

                {unverifiedCount > 0 && (
                  <div className="flex items-center justify-between p-2 rounded-lg bg-sky-50/50 dark:bg-sky-950/20 border border-sky-100 dark:border-sky-900/40">
                    <span className="text-xs text-sky-700 dark:text-sky-400 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 text-sky-500" />
                      Valid Format (Unverified)
                    </span>
                    <span className="text-xs font-bold text-sky-700 dark:text-sky-300">
                      {unverifiedCount}
                    </span>
                  </div>
                )}

                <div className="flex items-center justify-between p-2 rounded-lg bg-amber-50/40 dark:bg-amber-950/20 border border-amber-100 dark:border-amber-900/40">
                  <span className="text-xs text-amber-700 dark:text-amber-400 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-500" />
                    Invalid Format
                  </span>
                  <span className="text-xs font-bold text-amber-700 dark:text-amber-300">
                    {invalidCount}
                  </span>
                </div>
              </div>

              {results.length > 0 && (
                <div className="space-y-2 pt-2 border-t border-neutral-100 dark:border-neutral-800">
                  {activeTelegramCount > 0 ? (
                    <button
                      onClick={handleAddVerifiedToCRM}
                      className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white transition-colors shadow-sm"
                    >
                      <UserPlus className="w-3.5 h-3.5" />
                      <span>Add {activeTelegramCount} Telegram Leads to CRM</span>
                    </button>
                  ) : unverifiedCount > 0 ? (
                    <button
                      onClick={handleAddValidFormatToCRM}
                      className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white transition-colors shadow-sm"
                    >
                      <UserPlus className="w-3.5 h-3.5" />
                      <span>Add {unverifiedCount} Normalized Numbers to CRM</span>
                    </button>
                  ) : null}

                  <button
                    type="button"
                    onClick={() => void handleIdentifyUsernames()}
                    disabled={isIdentifyingUsernames}
                    className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white transition-colors shadow-sm"
                  >
                    <AtSign className={`w-3.5 h-3.5 ${isIdentifyingUsernames ? 'animate-spin' : ''}`} />
                    <span>
                      {isIdentifyingUsernames
                        ? 'Identifying @Usernames...'
                        : `Identify Telegram @Usernames (${withUsernameCount} found)`}
                    </span>
                  </button>

                  {onSendToTelethonEngine && (
                    <div className="space-y-1.5 pt-1 border-t border-neutral-100 dark:border-neutral-800">
                      <label className="flex items-center gap-2 text-[11px] text-neutral-600 dark:text-neutral-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={onlyActiveWithUsername}
                          onChange={(e) => setOnlyActiveWithUsername(e.target.checked)}
                          className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                        />
                        <span>Only active Telegram users with @username</span>
                      </label>
                      <button
                        type="button"
                        onClick={handleSendFilteredToTelethon}
                        disabled={getEligibleTelethonFilteredRows().length === 0}
                        className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 text-sky-700 dark:text-sky-300 disabled:opacity-40 transition-colors"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>
                          Add {getEligibleTelethonFilteredRows().length} to Telethon Dispatch
                        </span>
                      </button>
                    </div>
                  )}

                  {addedSuccess && (
                    <div className="text-[11px] text-emerald-600 dark:text-emerald-400 text-center font-medium">
                      ✓ Contacts successfully saved to TelePulse CRM!
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <button
                      onClick={handleExportExcel}
                      className="flex items-center justify-center gap-1 py-1.5 px-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 text-neutral-800 dark:text-neutral-200 transition-colors"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-600" />
                      <span>Excel (.xlsx)</span>
                    </button>
                    <button
                      onClick={handleExportCSV}
                      className="flex items-center justify-center gap-1 py-1.5 px-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 text-neutral-800 dark:text-neutral-200 transition-colors"
                    >
                      <FileText className="w-3.5 h-3.5 text-sky-600" />
                      <span>CSV File</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Verification Results Table */}
          {results.length > 0 && (
            <div className="p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-1 p-1 bg-neutral-100 dark:bg-neutral-800 rounded-lg">
                  <button
                    onClick={() => setActiveFilter('all')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      activeFilter === 'all'
                        ? 'bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    All ({results.length})
                  </button>
                  <button
                    onClick={() => setActiveFilter('telegram')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      activeFilter === 'telegram'
                        ? 'bg-white dark:bg-neutral-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Active ({activeTelegramCount})
                  </button>
                  <button
                    onClick={() => setActiveFilter('with_username')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      activeFilter === 'with_username'
                        ? 'bg-white dark:bg-neutral-900 text-indigo-600 dark:text-indigo-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    @Usernames ({withUsernameCount})
                  </button>
                  <button
                    onClick={() => setActiveFilter('unregistered')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      activeFilter === 'unregistered'
                        ? 'bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Unregistered ({unregisteredCount})
                  </button>
                  {unverifiedCount > 0 && (
                    <button
                      onClick={() => setActiveFilter('unverified')}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                        activeFilter === 'unverified'
                          ? 'bg-white dark:bg-neutral-900 text-sky-600 dark:text-sky-400 shadow-sm'
                          : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                      }`}
                    >
                      Unverified ({unverifiedCount})
                    </button>
                  )}
                  <button
                    onClick={() => setActiveFilter('invalid')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      activeFilter === 'invalid'
                        ? 'bg-white dark:bg-neutral-900 text-amber-600 dark:text-amber-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Invalid ({invalidCount})
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      const activeWithHandle = results
                        .filter((r) => r.hasTelegram && Boolean(r.telegramUsername))
                        .map((r) => r.formattedNumber);
                      setSelectedFormattedNumbers(activeWithHandle);
                    }}
                    className="px-2.5 py-1.5 text-[11px] font-semibold rounded-md border border-emerald-500/30 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                  >
                    Select Active w/ @Username ({results.filter((r) => r.hasTelegram && Boolean(r.telegramUsername)).length})
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleIdentifyUsernames()}
                    disabled={isIdentifyingUsernames}
                    className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-md border border-indigo-500/30 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-700 dark:text-indigo-300 disabled:opacity-50"
                  >
                    <AtSign className={`w-3.5 h-3.5 ${isIdentifyingUsernames ? 'animate-spin' : ''}`} />
                    <span>{isIdentifyingUsernames ? 'Identifying...' : 'Identify @Usernames'}</span>
                  </button>
                  {onSendToTelethonEngine && (
                    <button
                      type="button"
                      onClick={handleSendFilteredToTelethon}
                      disabled={getEligibleTelethonFilteredRows().length === 0}
                      className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>
                        Add ({getEligibleTelethonFilteredRows().length}) to Telethon Dispatch
                      </span>
                    </button>
                  )}
                  <button
                    onClick={handleCopyNumbers}
                    className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-700 dark:text-neutral-300"
                  >
                    {copied ? (
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>
                      {copied
                        ? 'Copied'
                        : activeTelegramCount > 0
                        ? 'Copy Active Numbers'
                        : 'Copy Valid Numbers'}
                    </span>
                  </button>
                </div>
              </div>

              {usernameStatusMsg && (
                <div className="p-2.5 rounded-lg border border-indigo-500/30 bg-indigo-500/10 text-xs text-indigo-700 dark:text-indigo-300">
                  {usernameStatusMsg}
                </div>
              )}

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-neutral-200 dark:border-neutral-800 text-neutral-400 uppercase tracking-wider font-semibold">
                    <tr>
                      <th className="py-2.5 px-3 w-8">
                        <input
                          type="checkbox"
                          checked={
                            filteredResults.filter((r) => r.isValid).length > 0 &&
                            filteredResults
                              .filter((r) => r.isValid)
                              .every((r) => selectedFormattedNumbers.includes(r.formattedNumber))
                          }
                          onChange={(e) => {
                            const visibleValid = filteredResults
                              .filter((r) => r.isValid)
                              .map((r) => r.formattedNumber);
                            if (e.target.checked) {
                              setSelectedFormattedNumbers((prev) =>
                                Array.from(new Set([...prev, ...visibleValid]))
                              );
                            } else {
                              const visSet = new Set(visibleValid);
                              setSelectedFormattedNumbers((prev) => prev.filter((n) => !visSet.has(n)));
                            }
                          }}
                          className="rounded border-neutral-300"
                        />
                      </th>
                      <th className="py-2.5 px-3">Input Number</th>
                      <th className="py-2.5 px-3">Standardized E.164</th>
                      <th className="py-2.5 px-3">Country</th>
                      <th className="py-2.5 px-3">Telegram Status</th>
                      <th className="py-2.5 px-3">Telegram UID / Handle</th>
                      <th className="py-2.5 px-3">Gateway Source</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60 font-normal">
                    {filteredResults.map((r, idx) => (
                      <tr
                        key={idx}
                        className="hover:bg-neutral-50/50 dark:hover:bg-neutral-800/40 transition-colors"
                      >
                        <td className="py-2.5 px-3">
                          <input
                            type="checkbox"
                            disabled={!r.isValid}
                            checked={selectedFormattedNumbers.includes(r.formattedNumber)}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedFormattedNumbers((prev) =>
                                  prev.includes(r.formattedNumber) ? prev : [...prev, r.formattedNumber]
                                );
                              } else {
                                setSelectedFormattedNumbers((prev) =>
                                  prev.filter((n) => n !== r.formattedNumber)
                                );
                              }
                            }}
                            className="rounded border-neutral-300"
                          />
                        </td>
                        <td className="py-2.5 px-3 font-mono text-neutral-600 dark:text-neutral-400">
                          {r.phoneNumber}
                        </td>
                        <td className="py-2.5 px-3 font-mono font-medium text-neutral-900 dark:text-white">
                          {r.formattedNumber}
                        </td>
                        <td className="py-2.5 px-3 text-neutral-600 dark:text-neutral-300">
                          {r.countryCode}
                        </td>
                        <td className="py-2.5 px-3">
                          {r.hasTelegram ? (
                            <div className="flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400 font-medium">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>Has Telegram ({r.status})</span>
                            </div>
                          ) : !r.isValid ? (
                            <div className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400 font-medium">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              <span>Invalid Format</span>
                            </div>
                          ) : r.status === 'unverified' ? (
                            <div className="space-y-0.5">
                              <div className="flex items-center gap-1.5 text-sky-600 dark:text-sky-400 font-medium">
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                <span>
                                  {r.verificationSource === 'Format Check Only'
                                    ? 'Format Valid (Unchecked)'
                                    : 'Unverified (MTProto Offline)'}
                                </span>
                              </div>
                              {r.error && (
                                <div
                                  className="text-[10px] text-amber-600 dark:text-amber-400 max-w-xs truncate"
                                  title={r.error}
                                >
                                  {r.error}
                                </div>
                              )}
                            </div>
                          ) : (
                            <div className="flex items-center gap-1.5 text-neutral-500 font-medium">
                              <XCircle className="w-3.5 h-3.5" />
                              <span>No Telegram Account</span>
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-neutral-600 dark:text-neutral-400">
                          {r.hasTelegram ? (
                            <div className="space-y-0.5">
                              {r.telegramUsername && (
                                <span className="text-sky-600 dark:text-sky-400 font-medium">
                                  @{r.telegramUsername}
                                </span>
                              )}
                              <div className="text-[10px] text-neutral-400">{r.telegramUid}</div>
                            </div>
                          ) : (
                            <span>—</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-neutral-400 text-[11px]">
                          {r.verificationSource}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      ) : (
        /* Channel & Group Scraper View */
        <>
          {scrapeError && (
            <div className="p-3 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/30 text-xs text-rose-700 dark:text-rose-300 flex items-center justify-between gap-2">
              <span>{scrapeError}</span>
              <button
                type="button"
                onClick={() => setScrapeError(null)}
                className="text-[11px] font-semibold underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {scrapeResponse?.extractionNote && (
            <div className="p-3 rounded-xl border border-amber-200 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
              <span>{scrapeResponse.extractionNote}</span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Left 2 Cols: Target Channel/Group + Joined Dialog Picker + Extraction Settings */}
            <div className="lg:col-span-2 p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200 flex items-center gap-1.5">
                    <Radio className="w-3.5 h-3.5 text-sky-500" />
                    <span>Target Public Group or Channel (No Admin Permission Required)</span>
                  </h2>
                  <p className="text-[11px] text-neutral-500 dark:text-neutral-400 mt-0.5">
                    For public Groups/Supergroups, collects members via non-admin search + message/reply/reaction mining. For Broadcast Channels, auto-discovers linked discussion groups &amp; comments.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleLoadJoinedDialogs}
                  disabled={isLoadingDialogs}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-sky-200 dark:border-sky-800 bg-sky-50 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/60 transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isLoadingDialogs ? 'animate-spin' : ''}`} />
                  <span>{isLoadingDialogs ? 'Loading Chats...' : 'Load Joined Channels & Groups'}</span>
                </button>
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Hash className="w-3.5 h-3.5 text-neutral-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={targetChannel}
                    onChange={(e) => setTargetChannel(e.target.value)}
                    placeholder="@public_group_name, https://t.me/group_link, t.me/+invite, or -100123456789"
                    className="w-full pl-8 pr-3 py-2 text-xs font-mono rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-neutral-100 focus:outline-none focus:ring-1 focus:ring-sky-500"
                  />
                </div>
              </div>

              {/* Joined Channels & Groups Quick Picker */}
              {dialogs.length > 0 && (
                <div className="p-3 rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950/60 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-neutral-700 dark:text-neutral-300">
                      Joined Channels &amp; Groups ({dialogs.length}) — {dialogsLoadedSessionLabel}
                    </span>
                    <input
                      type="text"
                      value={dialogSearch}
                      onChange={(e) => setDialogSearch(e.target.value)}
                      placeholder="Filter joined chats..."
                      className="px-2.5 py-1 text-[11px] rounded-md border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white"
                    />
                  </div>
                  <div className="max-h-44 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 pr-1">
                    {filteredDialogs.map((d) => {
                      const selectVal = d.username ? `@${d.username}` : d.id;
                      const isSelected =
                        targetChannel.trim() === selectVal || targetChannel.trim() === d.id;
                      return (
                        <button
                          key={d.id}
                          type="button"
                          onClick={() => setTargetChannel(selectVal)}
                          className={`text-left p-2 rounded-lg border text-xs transition-colors flex items-center justify-between gap-2 ${
                            isSelected
                              ? 'border-sky-500 bg-sky-50 dark:bg-sky-950/40 text-sky-900 dark:text-sky-100'
                              : 'border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 hover:border-sky-300 dark:hover:border-sky-700'
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="font-semibold text-neutral-900 dark:text-white truncate">
                              {d.title}
                            </div>
                            <div className="text-[10px] font-mono text-neutral-500 truncate">
                              {d.username ? `@${d.username}` : d.id}
                              {typeof d.participantsCount === 'number'
                                ? ` • ${d.participantsCount.toLocaleString()} members`
                                : ''}
                            </div>
                          </div>
                          <span
                            className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                              d.type === 'channel'
                                ? 'bg-violet-100 dark:bg-violet-950/50 text-violet-700 dark:text-violet-300'
                                : d.type === 'supergroup'
                                ? 'bg-sky-100 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300'
                                : 'bg-emerald-100 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                            }`}
                          >
                            {d.type}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Extraction Controls */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-neutral-600 dark:text-neutral-400">
                    Non-Admin Extraction Method
                  </label>
                  <select
                    value={scrapeMode}
                    onChange={(e) => setScrapeMode(e.target.value as any)}
                    className="w-full px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white"
                  >
                    <option value="auto">Auto (Members + Linked Group + Comments)</option>
                    <option value="deep_search">Deep A-Z Group Scan (No Admin)</option>
                    <option value="recent_senders">Message, Comment &amp; Reaction Senders</option>
                    <option value="participants">Participants List Only</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-neutral-600 dark:text-neutral-400">
                    Filter Inside Results
                  </label>
                  <select
                    value={scrapeFilter}
                    onChange={(e) => setScrapeFilter(e.target.value as any)}
                    className="w-full px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white"
                  >
                    <option value="all">All Accessible Members (Recommended)</option>
                    <option value="admins">Admins &amp; Creators Only</option>
                    <option value="search">Filter by Name / Keyword</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-neutral-600 dark:text-neutral-400">
                    Max Members Limit
                  </label>
                  <select
                    value={scrapeLimit}
                    onChange={(e) => setScrapeLimit(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white font-mono"
                  >
                    <option value={50}>50 members</option>
                    <option value={100}>100 members</option>
                    <option value={200}>200 members</option>
                    <option value={500}>500 members</option>
                    <option value={1000}>1,000 members</option>
                    <option value={2000}>2,000 members</option>
                  </select>
                </div>
              </div>

              {scrapeFilter === 'search' && (
                <div className="space-y-1">
                  <input
                    type="text"
                    value={scrapeSearchKeyword}
                    onChange={(e) => setScrapeSearchKeyword(e.target.value)}
                    placeholder="Optional keyword to match member names or @usernames (switch Filter above to All to get everyone)..."
                    className="w-full px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-neutral-700 dark:text-neutral-300 pt-1">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={excludeBots}
                    onChange={(e) => setExcludeBots(e.target.checked)}
                    className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                  />
                  <span>Exclude Bots</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={excludeDeleted}
                    onChange={(e) => setExcludeDeleted(e.target.checked)}
                    className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                  />
                  <span>Exclude Deleted Accounts</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={onlyWithUsernameOrPhone}
                    onChange={(e) => setOnlyWithUsernameOrPhone(e.target.checked)}
                    className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                  />
                  <span>Only w/ @Username or Phone</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoJoinPublic}
                    onChange={(e) => setAutoJoinPublic(e.target.checked)}
                    className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                  />
                  <span>Auto-join if not a member</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-neutral-100 dark:border-neutral-800">
                <span className="text-[11px] text-neutral-500 dark:text-neutral-400 max-w-md">
                  Scrapes Telegram User IDs &amp; @usernames (plus public phone numbers if visible) so you can message every extracted member directly via MTProto.
                </span>

                <button
                  type="button"
                  onClick={handleRunChannelScrape}
                  disabled={isScraping || !targetChannel.trim()}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:bg-neutral-400 text-white text-xs font-semibold shadow-sm transition-all shadow-sky-600/20"
                >
                  <Users className={`w-3.5 h-3.5 ${isScraping ? 'animate-pulse' : ''}`} />
                  <span>
                    {isScraping ? 'Scanning Group / Channel...' : 'Scrape Channel / Group Members'}
                  </span>
                </button>
              </div>
            </div>

            {/* Right Col: Scrape Metrics & Export Actions */}
            <div className="p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
                Scrape Metrics &amp; Messaging
              </h2>

              {scrapeResponse?.channelInfo && (
                <div className="p-3 rounded-lg border border-sky-200 dark:border-sky-900/60 bg-sky-50/60 dark:bg-sky-950/20 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-neutral-900 dark:text-white truncate">
                      {scrapeResponse.channelInfo.title}
                    </span>
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase bg-sky-100 dark:bg-sky-900 text-sky-700 dark:text-sky-300">
                      {scrapeResponse.channelInfo.type}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-neutral-500 dark:text-neutral-400">
                    {scrapeResponse.channelInfo.username
                      ? `@${scrapeResponse.channelInfo.username}`
                      : scrapeResponse.channelInfo.id}
                    {typeof scrapeResponse.channelInfo.participantsCount === 'number' &&
                      ` • ${scrapeResponse.channelInfo.participantsCount.toLocaleString()} total`}
                  </div>
                  <div className="text-[10px] text-neutral-500">
                    Method:{' '}
                    {scrapeResponse.usedMethod === 'linked_discussion'
                      ? `Linked Group (${scrapeResponse.linkedGroupTitle || 'Discussion'})`
                      : scrapeResponse.usedMethod === 'deep_search'
                      ? 'Non-Admin Deep A-Z Search'
                      : scrapeResponse.usedMethod === 'recent_senders'
                      ? 'Messages, Comments & Reactions'
                      : 'Group Participants List'}
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="flex items-center justify-between p-2 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-100 dark:border-neutral-800/60">
                  <span className="text-xs text-neutral-600 dark:text-neutral-400">Extracted Members</span>
                  <span className="text-xs font-bold text-neutral-900 dark:text-white">
                    {scrapedMembers.length}
                  </span>
                </div>

                <div className="flex items-center justify-between p-2 rounded-lg bg-sky-50/50 dark:bg-sky-950/20 border border-sky-100 dark:border-sky-900/40">
                  <span className="text-xs text-sky-700 dark:text-sky-400 flex items-center gap-1.5">
                    <AtSign className="w-3.5 h-3.5 text-sky-500" />
                    With @Username
                  </span>
                  <span className="text-xs font-bold text-sky-700 dark:text-sky-300">
                    {scrapedWithUsernameCount}
                  </span>
                </div>

                <div className="flex items-center justify-between p-2 rounded-lg bg-emerald-50/50 dark:bg-emerald-950/20 border border-emerald-100 dark:border-emerald-900/40">
                  <span className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                    <Phone className="w-3.5 h-3.5 text-emerald-500" />
                    With Public Phone
                  </span>
                  <span className="text-xs font-bold text-emerald-700 dark:text-emerald-300">
                    {scrapedWithPhoneCount}
                  </span>
                </div>

                <div className="flex items-center justify-between p-2 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-100 dark:border-neutral-800/60">
                  <span className="text-xs text-neutral-600 dark:text-neutral-400 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                    Recently Active
                  </span>
                  <span className="text-xs font-bold text-neutral-800 dark:text-neutral-200">
                    {scrapedRecentCount}
                  </span>
                </div>
              </div>

              {scrapedMembers.length > 0 && (
                <div className="space-y-2 pt-2 border-t border-neutral-100 dark:border-neutral-800">
                  {onSendBroadcastToScraped && (
                    <button
                      type="button"
                      onClick={() => setShowBulkComposer((v) => !v)}
                      className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white transition-colors shadow-sm"
                    >
                      <MessageSquare className="w-3.5 h-3.5" />
                      <span>
                        Send Text Message to {(filteredScrapedMembers.length || scrapedMembers.length).toLocaleString()} Members
                      </span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={handleAddScrapedMembersToCRM}
                    className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white transition-colors shadow-sm"
                  >
                    <UserPlus className="w-3.5 h-3.5" />
                    <span>
                      Add {(filteredScrapedMembers.length || scrapedMembers.length).toLocaleString()} Members to CRM
                    </span>
                  </button>

                  {onSendToTelethonEngine && (() => {
                    const selectedPool =
                      selectedScrapedUids.length > 0
                        ? scrapedMembers.filter((m) => selectedScrapedUids.includes(m.telegramUid))
                        : filteredScrapedMembers;
                    const eligibleScraped = onlyScrapedWithUsername
                      ? selectedPool.filter((m) => !m.isBot && Boolean(m.telegramUsername))
                      : selectedPool.filter((m) => !m.isBot);
                    return (
                      <div className="space-y-1.5 pt-1 border-t border-neutral-100 dark:border-neutral-800">
                        <label className="flex items-center gap-2 text-[11px] text-neutral-600 dark:text-neutral-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={onlyScrapedWithUsername}
                            onChange={(e) => setOnlyScrapedWithUsername(e.target.checked)}
                            className="rounded border-neutral-300 text-indigo-600 focus:ring-indigo-500"
                          />
                          <span>Only active users with @username</span>
                        </label>
                        <button
                          type="button"
                          disabled={eligibleScraped.length === 0}
                          onClick={() => {
                            if (eligibleScraped.length === 0) return;
                            onSendToTelethonEngine(
                              eligibleScraped.map((m, idx) => ({
                                id: `scr_${m.telegramUid}_${idx}`,
                                phone:
                                  m.hasPhone && m.phoneNumber
                                    ? m.phoneNumber
                                    : m.telegramUsername
                                    ? `@${m.telegramUsername.replace(/^@+/, '')}`
                                    : m.telegramUid,
                                firstName: m.fullName || 'Member',
                                username: m.telegramUsername ? m.telegramUsername.replace(/^@+/, '') : undefined,
                                userId: m.telegramUid,
                                source: 'Channel Scraper',
                              }))
                            );
                          }}
                          className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg border border-indigo-500/40 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-700 dark:text-indigo-300 disabled:opacity-40 transition-colors"
                        >
                          <Send className="w-3.5 h-3.5" />
                          <span>
                            Add {eligibleScraped.length.toLocaleString()} to Telethon Dispatch
                          </span>
                        </button>
                      </div>
                    );
                  })()}

                  {scrapedWithPhoneCount > 0 && (
                    <button
                      type="button"
                      onClick={handleSendScrapedPhonesToChecker}
                      className="w-full flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg border border-sky-300 dark:border-sky-800 text-sky-700 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-sky-950/30 transition-colors"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Verify {scrapedWithPhoneCount} Phones in Checker</span>
                    </button>
                  )}

                  {addedScrapedSuccess && (
                    <div className="text-[11px] text-emerald-600 dark:text-emerald-400 text-center font-medium">
                      ✓ Scraped members saved to TelePulse CRM!
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <button
                      type="button"
                      onClick={handleExportScrapedExcel}
                      className="flex items-center justify-center gap-1 py-1.5 px-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 text-neutral-800 dark:text-neutral-200 transition-colors"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-600" />
                      <span>Excel (.xlsx)</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleExportScrapedCSV}
                      className="flex items-center justify-center gap-1 py-1.5 px-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 text-neutral-800 dark:text-neutral-200 transition-colors"
                    >
                      <FileText className="w-3.5 h-3.5 text-sky-600" />
                      <span>CSV File</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Bulk Text Message Composer for Scraped Members */}
          {showBulkComposer && scrapedMembers.length > 0 && onSendBroadcastToScraped && (
            <div className="p-5 rounded-xl border border-sky-200 dark:border-sky-800 bg-sky-50/40 dark:bg-sky-950/20 shadow-sm space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-bold text-neutral-900 dark:text-white flex items-center gap-1.5">
                    <MessageSquare className="w-4 h-4 text-sky-500" />
                    <span>
                      Send Bulk Telegram Text Message to {(filteredScrapedMembers.length || scrapedMembers.length).toLocaleString()} Scraped Members
                    </span>
                  </h3>
                  <p className="text-[11px] text-neutral-500 dark:text-neutral-400">
                    Automatically routes via @username, Telegram UID, or phone number using your connected MTProto session. Supports <code className="font-mono">{'{{name}}'}</code> personalization.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowBulkComposer(false)}
                  className="text-xs text-neutral-500 hover:text-neutral-900 dark:hover:text-white"
                >
                  Close
                </button>
              </div>

              <textarea
                value={bulkMessageText}
                onChange={(e) => setBulkMessageText(e.target.value)}
                rows={3}
                placeholder="Write your Telegram message here..."
                className="w-full text-xs p-3 rounded-lg border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500"
              />

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3 text-xs text-neutral-700 dark:text-neutral-300">
                  <label className="flex items-center gap-1.5">
                    <span>Min Delay (s):</span>
                    <input
                      type="number"
                      min={1}
                      max={60}
                      value={bulkMinDelay}
                      onChange={(e) => setBulkMinDelay(Number(e.target.value) || 2)}
                      className="w-16 px-2 py-1 rounded border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 font-mono text-xs"
                    />
                  </label>
                  <label className="flex items-center gap-1.5">
                    <span>Max Delay (s):</span>
                    <input
                      type="number"
                      min={1}
                      max={120}
                      value={bulkMaxDelay}
                      onChange={(e) => setBulkMaxDelay(Number(e.target.value) || 6)}
                      className="w-16 px-2 py-1 rounded border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 font-mono text-xs"
                    />
                  </label>
                </div>

                <button
                  type="button"
                  onClick={handleDispatchBulkToScraped}
                  disabled={isDispatchingBulk || !bulkMessageText.trim()}
                  className="flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:bg-neutral-400 text-white text-xs font-semibold shadow-sm"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>
                    {isDispatchingBulk ? 'Launching MTProto Dispatch...' : 'Save to CRM & Send Messages Now'}
                  </span>
                </button>
              </div>

              {bulkDispatchFeedback && (
                <div className="p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-700 dark:text-emerald-300">
                  {bulkDispatchFeedback}
                </div>
              )}
            </div>
          )}

          {/* Quick Single DM Panel */}
          {dmTargetMember && (
            <div className="p-4 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50/40 dark:bg-emerald-950/20 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-neutral-900 dark:text-white">
                  Direct Message → {dmTargetMember.fullName}{' '}
                  <span className="font-mono text-sky-600 dark:text-sky-400">
                    ({dmTargetMember.telegramUsername ? `@${dmTargetMember.telegramUsername}` : dmTargetMember.telegramUid})
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setDmTargetMember(null);
                    setDmFeedback(null);
                  }}
                  className="text-xs text-neutral-500 hover:text-neutral-900 dark:hover:text-white"
                >
                  Cancel
                </button>
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="text"
                  value={dmText}
                  onChange={(e) => setDmText(e.target.value)}
                  placeholder="Type direct message..."
                  className="flex-1 px-3 py-2 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-950 text-neutral-900 dark:text-white"
                />
                <button
                  type="button"
                  onClick={handleSendSingleDm}
                  disabled={isSendingDm || !dmText.trim()}
                  className="flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:bg-neutral-400 text-white text-xs font-semibold"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>{isSendingDm ? 'Sending...' : 'Send DM'}</span>
                </button>
              </div>
              {dmFeedback && (
                <div className="text-[11px] text-neutral-700 dark:text-neutral-300 font-medium">
                  {dmFeedback}
                </div>
              )}
            </div>
          )}

          {/* Scraped Members Table */}
          {scrapedMembers.length > 0 && (
            <div className="p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 shadow-sm space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-1 p-1 bg-neutral-100 dark:bg-neutral-800 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setMemberFilterTab('all')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      memberFilterTab === 'all'
                        ? 'bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    All ({scrapedMembers.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setMemberFilterTab('username')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      memberFilterTab === 'username'
                        ? 'bg-white dark:bg-neutral-900 text-sky-600 dark:text-sky-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    With @Username ({scrapedWithUsernameCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setMemberFilterTab('phone')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      memberFilterTab === 'phone'
                        ? 'bg-white dark:bg-neutral-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    With Phone ({scrapedWithPhoneCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setMemberFilterTab('recent')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      memberFilterTab === 'recent'
                        ? 'bg-white dark:bg-neutral-900 text-emerald-600 dark:text-emerald-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Recently Active ({scrapedRecentCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setMemberFilterTab('admins')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                      memberFilterTab === 'admins'
                        ? 'bg-white dark:bg-neutral-900 text-violet-600 dark:text-violet-400 shadow-sm'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Admins ({scrapedAdminsCount})
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setSelectedScrapedUids(
                        filteredScrapedMembers
                          .filter((m) => !m.isBot && Boolean(m.telegramUsername))
                          .map((m) => m.telegramUid)
                      )
                    }
                    className="px-2.5 py-1.5 text-[11px] font-semibold rounded-md border border-indigo-500/30 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-700 dark:text-indigo-300 shrink-0"
                  >
                    Select w/ @Username ({filteredScrapedMembers.filter((m) => !m.isBot && Boolean(m.telegramUsername)).length})
                  </button>
                  {onSendToTelethonEngine && (() => {
                    const selectedPool =
                      selectedScrapedUids.length > 0
                        ? scrapedMembers.filter((m) => selectedScrapedUids.includes(m.telegramUid))
                        : filteredScrapedMembers;
                    const eligibleScraped = onlyScrapedWithUsername
                      ? selectedPool.filter((m) => !m.isBot && Boolean(m.telegramUsername))
                      : selectedPool.filter((m) => !m.isBot);
                    return (
                      <button
                        type="button"
                        disabled={eligibleScraped.length === 0}
                        onClick={() => {
                          if (eligibleScraped.length === 0) return;
                          onSendToTelethonEngine(
                            eligibleScraped.map((m, idx) => ({
                              id: `scr_${m.telegramUid}_${idx}`,
                              phone:
                                m.hasPhone && m.phoneNumber
                                  ? m.phoneNumber
                                  : m.telegramUsername
                                  ? `@${m.telegramUsername.replace(/^@+/, '')}`
                                  : m.telegramUid,
                              firstName: m.fullName || 'Member',
                              username: m.telegramUsername ? m.telegramUsername.replace(/^@+/, '') : undefined,
                              userId: m.telegramUid,
                              source: 'Channel Scraper',
                            }))
                          );
                        }}
                        className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white shrink-0"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>Add ({eligibleScraped.length}) to Telethon Dispatch</span>
                      </button>
                    );
                  })()}
                  <input
                    type="text"
                    value={memberTableSearch}
                    onChange={(e) => setMemberTableSearch(e.target.value)}
                    placeholder="Search extracted members..."
                    className="px-2.5 py-1.5 text-xs rounded-md border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={handleCopyScrapedHandles}
                    className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-700 dark:text-neutral-300 shrink-0"
                  >
                    {copiedUsernames ? (
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedUsernames ? 'Copied' : 'Copy Handles'}</span>
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-neutral-200 dark:border-neutral-800 text-neutral-400 uppercase tracking-wider font-semibold">
                    <tr>
                      <th className="py-2.5 px-3 w-8">
                        <input
                          type="checkbox"
                          aria-label="Select all scraped members"
                          checked={
                            filteredScrapedMembers.length > 0 &&
                            filteredScrapedMembers.every((m) => selectedScrapedUids.includes(m.telegramUid))
                          }
                          onChange={(e) => {
                            const visibleUids = filteredScrapedMembers.map((m) => m.telegramUid);
                            if (e.target.checked) {
                              setSelectedScrapedUids((prev) => Array.from(new Set([...prev, ...visibleUids])));
                            } else {
                              const visSet = new Set(visibleUids);
                              setSelectedScrapedUids((prev) => prev.filter((id) => !visSet.has(id)));
                            }
                          }}
                          className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                        />
                      </th>
                      <th className="py-2.5 px-3">Member</th>
                      <th className="py-2.5 px-3">@Username</th>
                      <th className="py-2.5 px-3">Telegram UID</th>
                      <th className="py-2.5 px-3">Phone Number</th>
                      <th className="py-2.5 px-3">Activity</th>
                      <th className="py-2.5 px-3">Role</th>
                      <th className="py-2.5 px-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60 font-normal">
                    {filteredScrapedMembers.map((m) => (
                      <tr
                        key={m.telegramUid}
                        className="hover:bg-neutral-50/50 dark:hover:bg-neutral-800/40 transition-colors"
                      >
                        <td className="py-2.5 px-3">
                          <input
                            type="checkbox"
                            checked={selectedScrapedUids.includes(m.telegramUid)}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedScrapedUids((prev) =>
                                  prev.includes(m.telegramUid) ? prev : [...prev, m.telegramUid]
                                );
                              } else {
                                setSelectedScrapedUids((prev) =>
                                  prev.filter((id) => id !== m.telegramUid)
                                );
                              }
                            }}
                            className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                          />
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="font-medium text-neutral-900 dark:text-white">
                              {m.fullName}
                            </span>
                            {m.isPremium && (
                              <span className="px-1.5 py-0.5 text-[10px] rounded bg-amber-100 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 font-semibold">
                                Premium
                              </span>
                            )}
                            {m.isVerified && (
                              <span className="px-1.5 py-0.5 text-[10px] rounded bg-sky-100 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300 font-semibold">
                                Verified
                              </span>
                            )}
                            {m.isBot && (
                              <span className="px-1.5 py-0.5 text-[10px] rounded bg-neutral-200 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300 font-semibold">
                                Bot
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono">
                          {m.telegramUsername ? (
                            <span className="text-sky-600 dark:text-sky-400 font-medium">
                              @{m.telegramUsername}
                            </span>
                          ) : (
                            <span className="text-neutral-400">—</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-neutral-600 dark:text-neutral-400">
                          {m.telegramUid}
                        </td>
                        <td className="py-2.5 px-3 font-mono">
                          {m.hasPhone ? (
                            <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                              {m.phoneNumber}
                            </span>
                          ) : (
                            <span className="text-neutral-400 text-[11px]">Hidden by privacy</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`text-[11px] font-medium ${
                              m.activityStatus === 'online' || m.activityStatus === 'recently'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : m.activityStatus === 'last_week'
                                ? 'text-sky-600 dark:text-sky-400'
                                : 'text-neutral-500'
                            }`}
                          >
                            {ACTIVITY_LABELS[m.activityStatus]}
                          </span>
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                              m.memberRole === 'creator' || m.memberRole === 'admin'
                                ? 'bg-violet-100 dark:bg-violet-950/50 text-violet-700 dark:text-violet-300'
                                : 'bg-neutral-100 dark:bg-neutral-800 text-neutral-600 dark:text-neutral-400'
                            }`}
                          >
                            {m.memberRole === 'sender' ? 'Msg Sender' : m.memberRole}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setDmTargetMember(m);
                              setDmFeedback(null);
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-semibold rounded border border-sky-200 dark:border-sky-800 text-sky-700 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-sky-950/40"
                          >
                            <Send className="w-3 h-3" />
                            <span>DM</span>
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
};
