import React, { useState, useEffect } from 'react';
import {
  Users,
  Search,
  Download,
  Upload,
  Plus,
  Trash2,
  Edit2,
  CheckCircle2,
  XCircle,
  FileSpreadsheet,
  FileText,
  RefreshCw,
  Tag,
  Phone,
  Mail,
  Building,
  UserCheck,
  AlertTriangle,
  ArrowUpDown,
  MessageSquare,
  Send,
  Bot,
  User,
  Sparkles,
  PhoneCall,
  FolderPlus,
  Layers,
  Zap,
  Check,
  Copy,
  ExternalLink,
  ShieldAlert,
  AtSign,
} from 'lucide-react';
import {
  Contact,
  LeadStage,
  OptInStatus,
  UserAccount,
  GoogleContactsSync,
  ChatMessage,
  ContactGroup,
  TelegramLookupResult,
  TelethonQueuedTarget,
  AudienceList,
  ModeratorRoutingConfig,
  UserRole,
} from '../types';
import {
  COUNTRY_DIAL_CODES,
  batchFilterPhoneNumbers,
  batchFilterWithMTProto,
  exportToCSV,
  exportToExcel,
  getSavedDefaultCountryCode,
  identifyTelegramUsernames,
  normalizePhoneNumber,
  parseUploadedSpreadsheet,
  saveDefaultCountryCode,
} from '../services/telegramService';
import { translations, SupportedLanguage } from '../translations';

interface ContactManagerProps {
  contacts: Contact[];
  chats: Record<string, ChatMessage[]>;
  currentUser: UserAccount;
  allUsers: UserAccount[];
  googleSync: GoogleContactsSync;
  lang: SupportedLanguage;
  audienceLists?: AudienceList[];
  onSaveAudienceList?: (audience: AudienceList) => void;
  onAddContact: (contact: Omit<Contact, 'id' | 'createdAt'>) => void;
  onUpdateContact: (id: string, updates: Partial<Contact>) => void;
  onDeleteContact: (id: string) => void;
  onDeleteSelectedContacts?: (ids: string[]) => void;
  onDeleteAllContacts?: () => void;
  onBulkOptContacts?: (optInStatus: 'explicit_opt_in' | 'opted_out', contactIds?: string[]) => void;
  onBulkAddContacts: (newContacts: Partial<Contact>[]) => void;
  onTriggerGoogleSync: () => void;
  onSendMessage: (contactId: string, text: string) => void;
  onSimulateCustomerReply: (contactId: string, text: string) => void;
  onNavigateToLiveChat?: (contactId?: string) => void;
  onCreateCampaign?: (campaignData: any) => void;
  moderatorRouting?: ModeratorRoutingConfig;
  onAssignModerator?: (contactId: string, moderatorId: string) => void;
  onRouteContactsToModerator?: (moderatorId: string, scope: 'all' | 'unassigned' | string[]) => number | void;
  onDistributeRoundRobin?: (scope: 'all' | 'unassigned', targetRoles?: UserRole[]) => number | void;
  onSendToTelethonEngine?: (targets: TelethonQueuedTarget[]) => void;
}

const DEFAULT_CONTACT_GROUPS: ContactGroup[] = [
  { id: 'grp_01', name: 'VIP Enterprise Clients', description: 'Priority accounts with high volume Telegram broadcasts', color: '#10b981', createdAt: '2026-03-01' },
  { id: 'grp_02', name: 'Bangladesh E-Commerce', description: 'Dhaka & Chittagong online stores for SMS tracking', color: '#3b82f6', createdAt: '2026-03-05' },
  { id: 'grp_03', name: 'Telegram Verified Active', description: 'Filter-verified numbers with active Telegram profiles', color: '#06b6d4', createdAt: '2026-03-10' },
  { id: 'grp_04', name: 'Wholesale B2B Buyers', description: 'Direct distributors and bulk shipment clients', color: '#8b5cf6', createdAt: '2026-03-12' },
];

const CONTACT_GROUPS_STORAGE_KEY = 'telepulse_contact_groups_v1';

export const ContactManager: React.FC<ContactManagerProps> = ({
  contacts,
  chats,
  currentUser,
  allUsers,
  googleSync,
  lang,
  audienceLists = [],
  onSaveAudienceList,
  onAddContact,
  onUpdateContact,
  onDeleteContact,
  onDeleteSelectedContacts,
  onDeleteAllContacts,
  onBulkOptContacts,
  onBulkAddContacts,
  onTriggerGoogleSync,
  onNavigateToLiveChat,
  onCreateCampaign,
  moderatorRouting,
  onAssignModerator,
  onRouteContactsToModerator,
  onDistributeRoundRobin,
  onSendToTelethonEngine,
}) => {
  const t = translations.en;
  const canAssignContacts = currentUser.role === 'admin' || currentUser.role === 'editor';
  const assignableUsers = allUsers.filter((u) => u.status !== 'suspended');
  const [selectedContactIds, setSelectedContactIds] = useState<string[]>([]);
  const [confirmDeleteSelected, setConfirmDeleteSelected] = useState(false);
  const [bulkGroupTarget, setBulkGroupTarget] = useState<string>('');
  const [bulkUserActionId, setBulkUserActionId] = useState<string>('');
  const [bulkTargetModId, setBulkTargetModId] = useState<string>(
    moderatorRouting?.defaultModeratorId || assignableUsers[0]?.id || ''
  );
  const [distributionRoles, setDistributionRoles] = useState<UserRole[]>(
    moderatorRouting?.targetRoles && moderatorRouting.targetRoles.length > 0
      ? moderatorRouting.targetRoles
      : ['viewer', 'moderator', 'editor', 'admin']
  );
  const [isDeleteAllModalOpen, setIsDeleteAllModalOpen] = useState(false);
  const resolvedBulkTargetId =
    assignableUsers.find((u) => u.id === bulkTargetModId)?.id || assignableUsers[0]?.id || '';

  // Sub-tabs in Contact Management module:
  // 1. 'directory': Contact List & Table
  // 2. 'groups': Contact Groups (Create & Manage)
  // 3. 'checker': Phone Filter & Telegram Checker
  // 4. 'campaign': Campaign Dispatch
  const [activeSubTab, setActiveSubTab] = useState<'directory' | 'groups' | 'checker' | 'campaign'>('directory');

  // Groups state (persisted to localStorage)
  const [groups, setGroups] = useState<ContactGroup[]>(() => {
    try {
      const saved = localStorage.getItem(CONTACT_GROUPS_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {}
    return DEFAULT_CONTACT_GROUPS;
  });
  const [confirmDeleteGroupId, setConfirmDeleteGroupId] = useState<string | null>(null);
  const [isNewGroupModalOpen, setIsNewGroupModalOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupDesc, setNewGroupDesc] = useState('');
  const [newGroupColor, setNewGroupColor] = useState('#3b82f6');
  const [selectedGroupFilter, setSelectedGroupFilter] = useState<string>('all');

  useEffect(() => {
    try {
      localStorage.setItem(CONTACT_GROUPS_STORAGE_KEY, JSON.stringify(groups));
    } catch {}
  }, [groups]);

  useEffect(() => {
    const validIds = new Set(contacts.map((c) => c.id));
    setSelectedContactIds((prev) => {
      const filtered = prev.filter((id) => validIds.has(id));
      return filtered.length === prev.length ? prev : filtered;
    });
  }, [contacts]);

  // Search & Filter State
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedStage, setSelectedStage] = useState<string>('all');
  const [selectedOptIn, setSelectedOptIn] = useState<string>('all');
  const [selectedTelegramFilter, setSelectedTelegramFilter] = useState<'all' | 'verified' | 'unverified'>('all');

  // Modal States
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [isImportModalOpen, setIsImportModalOpen] = useState(false);
  const [isEditingContact, setIsEditingContact] = useState<Contact | null>(null);

  const [defaultCountryCode, setDefaultCountryCode] = useState<string>(() =>
    getSavedDefaultCountryCode()
  );
  const [formPhoneError, setFormPhoneError] = useState<string | null>(null);
  const [campaignLaunchError, setCampaignLaunchError] = useState<string | null>(null);

  const handleCountryCodeChange = (code: string) => {
    setDefaultCountryCode(code);
    saveDefaultCountryCode(code);
  };

  // Form States for Add/Edit
  const [formName, setFormName] = useState('');
  const [formPhone, setFormPhone] = useState('');
  const [formCompany, setFormCompany] = useState('');
  const [formEmail, setFormEmail] = useState('');
  const [formTelegram, setFormTelegram] = useState('');
  const [formStage, setFormStage] = useState<LeadStage>('lead');
  const [formOptIn, setFormOptIn] = useState<OptInStatus>('explicit_opt_in');
  const [formTags, setFormTags] = useState('New Lead');
  const [formGroup, setFormGroup] = useState<string>('VIP Enterprise Clients');
  const [formAgent, setFormAgent] = useState<string>(currentUser.id);

  // CSV/Excel Import & Opt-In/Opt-Out Automation State
  const [importFileName, setImportFileName] = useState('');
  const [csvPreviewRows, setCsvPreviewRows] = useState<any[]>([]);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importDefaultOptIn, setImportDefaultOptIn] = useState<OptInStatus>('explicit_opt_in');
  const [importRunMtprotoCheck, setImportRunMtprotoCheck] = useState(true);
  const [importAudienceName, setImportAudienceName] = useState('');
  const [importSummary, setImportSummary] = useState<{
    totalRows: number;
    validNew: number;
    mergedExisting: number;
    duplicatesSkipped: number;
    optOutPreserved: number;
    detectedVariables: string[];
  } | null>(null);
  const [audienceNameInput, setAudienceNameInput] = useState('');
  const [audienceSavedToast, setAudienceSavedToast] = useState<string | null>(null);

  // Phone Filter & Telegram Checker sub-module state
  const [checkerRawInput, setCheckerRawInput] = useState(
    `01712345678\n+880 1819 876543\n+1 (415) 555-2671\n+33 6 12 34 56 78\n+971 50 123 4567\n+44 7911 123456\nINVALID-NUMBER-00`
  );
  const [checkerIsProcessing, setCheckerIsProcessing] = useState(false);
  const [checkerResults, setCheckerResults] = useState<TelegramLookupResult[]>([]);
  const [checkerFilterTab, setCheckerFilterTab] = useState<
    'all' | 'telegram' | 'with_username' | 'unregistered' | 'invalid'
  >('all');
  const [checkerSelectedPhones, setCheckerSelectedPhones] = useState<string[]>([]);
  const [checkerOnlyActiveWithUsername, setCheckerOnlyActiveWithUsername] = useState(true);
  const [checkerIsIdentifying, setCheckerIsIdentifying] = useState(false);
  const [checkerUsernameStatus, setCheckerUsernameStatus] = useState<string | null>(null);
  const [checkerTargetGroup, setCheckerTargetGroup] = useState('Telegram Verified Active');
  const [checkerAddSuccess, setCheckerAddSuccess] = useState(false);

  // Campaign launcher sub-module state
  const [campaignName, setCampaignName] = useState('New Contact Group Broadcast');
  const [campaignTargetGroup, setCampaignTargetGroup] = useState('all');
  const [campaignSelectedOnlyIds, setCampaignSelectedOnlyIds] = useState<string[] | null>(null);
  const [campaignMessage, setCampaignMessage] = useState(
    'Hello {{name}}, welcome to TelePulse Enterprise! Reply directly here if you need any assistance from our team.'
  );
  const [campaignRate, setCampaignRate] = useState(25);
  const [campaignLaunchedSuccess, setCampaignLaunchedSuccess] = useState(false);

  // Filtered Contacts
  const filteredContacts = contacts.filter((c) => {
    const matchesSearch =
      c.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      c.phoneNumber.includes(searchQuery) ||
      (c.company && c.company.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (c.telegramUsername && c.telegramUsername.toLowerCase().includes(searchQuery.toLowerCase()));

    const matchesStage = selectedStage === 'all' || c.stage === selectedStage;
    const matchesOptIn = selectedOptIn === 'all' || c.optInStatus === selectedOptIn;
    const matchesTelegram =
      selectedTelegramFilter === 'all' ||
      (selectedTelegramFilter === 'verified' && c.hasTelegram) ||
      (selectedTelegramFilter === 'unverified' && !c.hasTelegram);
    const matchesGroup =
      selectedGroupFilter === 'all' ||
      c.group === selectedGroupFilter ||
      (c.tags && c.tags.includes(selectedGroupFilter));

    return matchesSearch && matchesStage && matchesOptIn && matchesTelegram && matchesGroup;
  });

  // Export handlers
  const handleExportExcel = () => {
    const exportRows = filteredContacts.map((c) => ({
      ID: c.id,
      Name: c.name,
      'Phone Number': c.phoneNumber,
      Group: c.group || 'Unassigned',
      'Has Telegram': c.hasTelegram ? 'Yes' : 'No',
      'Telegram Handle': c.telegramUsername ? `@${c.telegramUsername}` : '',
      Company: c.company || '',
      Email: c.email || '',
      'Lead Stage': c.stage,
      Tags: c.tags.join(', '),
      'Opt-In Status': c.optInStatus,
    }));
    exportToExcel(exportRows, `TelePulse_Contacts_${Date.now()}.xlsx`, 'Contacts');
  };

  const handleExportCSV = () => {
    const exportRows = filteredContacts.map((c) => ({
      name: c.name,
      phone: c.phoneNumber,
      group: c.group || '',
      telegram: c.telegramUsername || '',
      company: c.company || '',
      email: c.email || '',
      stage: c.stage,
      tags: c.tags.join(';'),
    }));
    exportToCSV(exportRows, `TelePulse_Contacts_${Date.now()}.csv`);
  };

  // Add Contact Form Submit
  const handleCreateContactSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormPhoneError(null);
    const { formatted, isValid } = normalizePhoneNumber(
      formPhone,
      defaultCountryCode || undefined
    );
    if (!isValid || !formatted) {
      setFormPhoneError(
        'Enter a valid local number (with country dial code selected) or international +number.'
      );
      return;
    }

    onAddContact({
      name: formName,
      phoneNumber: formatted,
      company: formCompany,
      email: formEmail,
      telegramUsername: formTelegram ? formTelegram.replace('@', '') : undefined,
      telegramUid: undefined,
      hasTelegram: true,
      telegramStatus: 'active',
      stage: formStage,
      tags: formTags.split(',').map((t) => t.trim()).filter(Boolean),
      group: formGroup,
      optInStatus: formOptIn,
      optInDate: new Date().toISOString().slice(0, 10),
      optInSource: 'Contact Module',
      googleContactSynced: true,
      assignedToAgentId: formAgent,
      notes: 'Added via Contact Management Module.',
    });

    setIsAddModalOpen(false);
    setFormName('');
    setFormPhone('');
    setFormCompany('');
    setFormEmail('');
    setFormTelegram('');
  };

  // Create Group Submit
  const handleCreateGroup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newGroupName.trim()) return;
    const newG: ContactGroup = {
      id: `grp_${Date.now()}`,
      name: newGroupName.trim(),
      description: newGroupDesc.trim() || 'Custom Contact Group',
      color: newGroupColor,
      createdAt: new Date().toISOString().slice(0, 10),
    };
    setGroups((prev) => [...prev, newG]);
    setNewGroupName('');
    setNewGroupDesc('');
    setIsNewGroupModalOpen(false);
  };

  const handleDeleteGroup = (grp: ContactGroup) => {
    setGroups((prev) => prev.filter((g) => g.id !== grp.id));
    setConfirmDeleteGroupId(null);
    if (selectedGroupFilter === grp.name) {
      setSelectedGroupFilter('all');
    }
    if (checkerTargetGroup === grp.name) {
      const remaining = groups.find((g) => g.id !== grp.id);
      setCheckerTargetGroup(remaining?.name || '');
    }
    if (campaignTargetGroup === grp.name) {
      setCampaignTargetGroup('all');
    }
    // Strip deleted group name from contacts carrying it
    for (const c of contacts) {
      const hasGroupField = c.group === grp.name;
      const hasGroupTag = Array.isArray(c.tags) && c.tags.includes(grp.name);
      if (hasGroupField || hasGroupTag) {
        onUpdateContact(c.id, {
          ...(hasGroupField ? { group: undefined } : {}),
          ...(hasGroupTag ? { tags: c.tags.filter((tItem) => tItem !== grp.name) } : {}),
        });
      }
    }
    setAudienceSavedToast(`Contact group "${grp.name}" deleted.`);
    setTimeout(() => setAudienceSavedToast(null), 4000);
  };

  // Parse CSV/Excel File with E.164 normalization, merge into existing CRM contacts, Opt-In/Opt-Out compliance & dynamic variable detection
  const handleSpreadsheetUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportFileName(file.name);
    setImportError(null);
    setImporting(true);
    try {
      const rows = await parseUploadedSpreadsheet(file);
      if (!rows || rows.length === 0) {
        setCsvPreviewRows([]);
        setImportSummary(null);
        setImportError('The uploaded CSV/Excel file has no data rows. Please check the file and try again.');
        return;
      }

      const existingByPhone = new Map<string, Contact>();
      for (const c of contacts) {
        const key = c.phoneNumber.replace(/\D/g, '');
        if (key) existingByPhone.set(key, c);
      }
      const seenInBatch = new Set<string>();
      const detectedVars = new Set<string>();
      let validNew = 0;
      let mergedExisting = 0;
      let duplicatesSkipped = 0;
      let optOutPreserved = 0;
      const normalizedRows: any[] = [];

      const parseCsvConsentValue = (rawVal: string): OptInStatus | null => {
        const v = rawVal.trim().toLowerCase();
        if (!v) return null;
        if (/(dnc|do_not_contact|do not contact|suppress)/i.test(v)) return 'dnc_suppressed';
        if (
          v === 'false' ||
          v === 'no' ||
          v === '0' ||
          /(opt.?out|unsub|stop|reject|blocked|declined)/i.test(v)
        ) {
          return 'opted_out';
        }
        if (/(implicit|pending|soft)/i.test(v)) return 'implicit_opt_in';
        if (
          v === 'true' ||
          v === 'yes' ||
          v === '1' ||
          /(opt.?in|explicit|subscrib|active|consented|verified)/i.test(v)
        ) {
          return 'explicit_opt_in';
        }
        return null;
      };

      for (const row of rows) {
        const keys = Object.keys(row);
        const phoneKey = keys.find((k) => /phone|mobile|tel|contact|number/i.test(k)) || keys[0];
        const nameKey = keys.find((k) => /name|first_name|customer|full_name/i.test(k));
        const companyKey = keys.find((k) => /company|org|business/i.test(k));
        const emailKey = keys.find((k) => /email|mail/i.test(k));
        const groupKey = keys.find((k) => /^(group|segment|list|category)$/i.test(k.trim()));
        const tagsKey = keys.find((k) => /^(tags?|labels?)$/i.test(k.trim()));
        const telegramKey = keys.find((k) => /telegram|tg_user|handle/i.test(k));
        const optKey = keys.find((k) => /opt|consent|subscribe|unsub|dnc|status/i.test(k));

        const rawPhone = String(row[phoneKey] ?? '').trim();
        const { formatted, isValid, countryCode } = normalizePhoneNumber(
          rawPhone,
          defaultCountryCode || undefined
        );
        if (!isValid || !formatted) continue;

        const digits = formatted.replace(/\D/g, '');
        if (seenInBatch.has(digits)) {
          duplicatesSkipped++;
          continue;
        }
        seenInBatch.add(digits);

        const existing = existingByPhone.get(digits);

        // Dynamic custom variables from all other columns (Order_Number, Customer_Tier, etc.)
        const customFields: Record<string, string> = {};
        for (const k of keys) {
          if (
            k !== phoneKey &&
            k !== emailKey &&
            k !== companyKey &&
            k !== groupKey &&
            k !== tagsKey &&
            k !== optKey
          ) {
            const cleanKey = k.trim().replace(/\s+/g, '_');
            const val = String(row[k] ?? '').trim();
            if (val) {
              customFields[cleanKey] = val;
              detectedVars.add(cleanKey);
            }
          }
        }

        const rawOpt = optKey ? String(row[optKey] ?? '') : '';
        const parsedRowOpt = parseCsvConsentValue(rawOpt);
        const csvOptStatus: OptInStatus = parsedRowOpt ?? importDefaultOptIn;

        let effectiveOptStatus: OptInStatus = csvOptStatus;
        let complianceAction: 'new_opt_in' | 'new_opt_out' | 'merged' | 'opt_out_preserved' | 'opt_out_applied' =
          csvOptStatus === 'opted_out' || csvOptStatus === 'dnc_suppressed' ? 'new_opt_out' : 'new_opt_in';

        if (existing) {
          const existingSuppressed =
            existing.optInStatus === 'opted_out' || existing.optInStatus === 'dnc_suppressed';
          const incomingSuppressed =
            csvOptStatus === 'opted_out' || csvOptStatus === 'dnc_suppressed';

          if (existingSuppressed) {
            // Strict compliance: never override existing Opt-Out / DNC status via CSV import
            effectiveOptStatus = existing.optInStatus;
            optOutPreserved++;
            complianceAction = 'opt_out_preserved';
          } else if (incomingSuppressed) {
            // Incoming CSV explicitly flags Opt-Out / Unsubscribe / DNC
            effectiveOptStatus = csvOptStatus;
            optOutPreserved++;
            complianceAction = 'opt_out_applied';
          } else {
            effectiveOptStatus =
              csvOptStatus === 'explicit_opt_in'
                ? 'explicit_opt_in'
                : existing.optInStatus;
            complianceAction = 'merged';
          }
          mergedExisting++;
        } else {
          if (csvOptStatus === 'opted_out' || csvOptStatus === 'dnc_suppressed') {
            optOutPreserved++;
          }
          validNew++;
        }

        const parsedTags = tagsKey
          ? String(row[tagsKey] ?? '')
              .split(/[;,]/)
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        const rawTgHandle = telegramKey ? String(row[telegramKey] ?? '').trim().replace(/^@/, '') : '';

        normalizedRows.push({
          existingId: existing?.id,
          isExistingMerge: Boolean(existing),
          complianceAction,
          name:
            (nameKey ? String(row[nameKey] ?? '').trim() : '') ||
            existing?.name ||
            `Lead ${formatted.slice(-4)}`,
          phoneNumber: formatted,
          countryCode,
          company: companyKey ? String(row[companyKey] ?? '').trim() : '',
          email: emailKey ? String(row[emailKey] ?? '').trim() : '',
          group: groupKey ? String(row[groupKey] ?? '').trim() : '',
          tags: parsedTags,
          telegramUsername: rawTgHandle || undefined,
          optInStatus: effectiveOptStatus,
          customFields,
        });
      }

      if (normalizedRows.length === 0) {
        setCsvPreviewRows([]);
        setImportSummary(null);
        setImportError(
          'No valid international phone numbers were detected. Ensure your CSV includes a Phone/Mobile column with valid numbers.'
        );
        return;
      }

      setCsvPreviewRows(normalizedRows);
      setImportAudienceName(file.name.replace(/\.(xlsx|xls|csv)$/i, ''));
      setImportSummary({
        totalRows: rows.length,
        validNew,
        mergedExisting,
        duplicatesSkipped,
        optOutPreserved,
        detectedVariables: Array.from(detectedVars),
      });
    } catch (err: any) {
      setCsvPreviewRows([]);
      setImportSummary(null);
      setImportError(err?.message || 'Failed to parse uploaded CSV/Excel file.');
    } finally {
      setImporting(false);
    }
  };

  const handleConfirmImport = async () => {
    if (csvPreviewRows.length === 0) return;
    setImporting(true);
    try {
      let tgLookupMap = new Map<string, TelegramLookupResult>();
      if (importRunMtprotoCheck) {
        const checked = await batchFilterWithMTProto(
          csvPreviewRows.map((r) => r.phoneNumber),
          defaultCountryCode || undefined
        );
        for (const res of checked) {
          tgLookupMap.set(res.formattedNumber, res);
        }
      }

      const batchSeed = Date.now();
      const prepared: Partial<Contact>[] = csvPreviewRows.map((row, idx) => {
        const tg = tgLookupMap.get(row.phoneNumber);
        const resolvedId = row.existingId || `c_${batchSeed}_${idx}`;
        const isSuppressed =
          row.optInStatus === 'opted_out' || row.optInStatus === 'dnc_suppressed';
        return {
          id: resolvedId,
          name: row.name,
          phoneNumber: row.phoneNumber,
          company: row.company,
          email: row.email,
          hasTelegram: tg ? (tg.status === 'unverified' ? true : tg.hasTelegram) : true,
          telegramUid: tg?.telegramUid,
          telegramUsername: row.telegramUsername || tg?.telegramUsername,
          telegramStatus: tg ? (tg.hasTelegram ? 'active' : 'unknown') : 'active',
          stage: 'lead',
          group: row.group || importAudienceName || 'CSV Import Audience',
          tags: Array.from(
            new Set([
              'CSV/Excel Import',
              ...(importAudienceName ? [importAudienceName] : []),
              ...(row.tags || []),
            ])
          ),
          optInStatus: row.optInStatus || importDefaultOptIn,
          optInMethod:
            importDefaultOptIn === 'explicit_opt_in' ? 'explicit_csv_consent' : 'auto_assigned',
          optInDate: new Date().toISOString().slice(0, 10),
          optInSource: `File: ${importFileName} (CSV Compliance Gate)`,
          optOutTimestamp: isSuppressed ? new Date().toISOString() : undefined,
          optOutReason: isSuppressed ? 'Opt-Out / DNC enforced during CSV import' : undefined,
          customFields: row.customFields,
          assignedToAgentId: currentUser.id,
        };
      });

      onBulkAddContacts(prepared);

      if (onSaveAudienceList && importAudienceName.trim()) {
        const eligibleIds = prepared
          .filter((c) => c.optInStatus !== 'opted_out' && c.optInStatus !== 'dnc_suppressed')
          .map((c) => c.id!)
          .filter(Boolean);
        onSaveAudienceList({
          id: `aud_${batchSeed}`,
          name: importAudienceName.trim(),
          description: `Imported from ${importFileName} (${importSummary?.validNew ?? 0} new, ${importSummary?.mergedExisting ?? 0} merged, ${importSummary?.optOutPreserved ?? 0} opt-out enforced/preserved).`,
          contactIds: eligibleIds,
          source: importFileName,
          createdAt: new Date().toISOString().slice(0, 10),
        });
      }

      const newCount = importSummary?.validNew ?? prepared.length;
      const mergedCount = importSummary?.mergedExisting ?? 0;
      const suppressedCount = importSummary?.optOutPreserved ?? 0;

      setIsImportModalOpen(false);
      setCsvPreviewRows([]);
      setImportSummary(null);
      setImportError(null);
      setAudienceSavedToast(
        `CSV processed: ${newCount} new added, ${mergedCount} existing merged, ${suppressedCount} opt-out compliance preserved/enforced.`
      );
      setTimeout(() => setAudienceSavedToast(null), 6000);
    } finally {
      setImporting(false);
    }
  };

  const handleDownloadSampleExcel = () => {
    exportToExcel(
      [
        { First_Name: 'Ariful Islam', Phone: '+8801712345678', Company: 'Dhaka Mart', Order_Number: 'ORD-5501', Customer_Tier: 'VIP', Opt_In_Consent: 'opt_in' },
        { First_Name: 'Sumaiya Akter', Phone: '+8801819876543', Company: 'StyleBD', Order_Number: 'ORD-5502', Customer_Tier: 'Gold', Opt_In_Consent: 'opt_in' },
        { First_Name: 'Tariq Hassan', Phone: '+966509876543', Company: 'Red Sea Commerce', Order_Number: 'ORD-5503', Customer_Tier: 'Standard', Opt_In_Consent: 'opt_out' },
      ],
      'TelePulse_Sample_Contacts.xlsx',
      'Contacts'
    );
  };

  const handleDownloadSampleCSV = () => {
    exportToCSV(
      [
        { First_Name: 'Ariful Islam', Phone: '+8801712345678', Company: 'Dhaka Mart', Email: 'ariful@dhakamart.com', Order_Number: 'ORD-5501', Customer_Tier: 'VIP', Opt_In_Consent: 'opt_in' },
        { First_Name: 'Sumaiya Akter', Phone: '+8801819876543', Company: 'StyleBD', Email: 'sumaiya@stylebd.com', Order_Number: 'ORD-5502', Customer_Tier: 'Gold', Opt_In_Consent: 'opt_in' },
        { First_Name: 'Tariq Hassan', Phone: '+966509876543', Company: 'Red Sea Commerce', Email: 'tariq@redsea.sa', Order_Number: 'ORD-5503', Customer_Tier: 'Standard', Opt_In_Consent: 'opt_out' },
      ],
      'TelePulse_Sample_Contacts.csv'
    );
  };

  const handleSaveCurrentFilterAsAudience = () => {
    if (!audienceNameInput.trim() || !onSaveAudienceList) return;
    const eligible = filteredContacts.filter((c) => c.optInStatus !== 'opted_out' && c.optInStatus !== 'dnc_suppressed');
    onSaveAudienceList({
      id: `aud_${Date.now()}`,
      name: audienceNameInput.trim(),
      description: `Saved segment (${eligible.length} opted-in contacts)`,
      contactIds: eligible.map((c) => c.id),
      source: 'Filtered CRM Directory',
      createdAt: new Date().toISOString().slice(0, 10),
    });
    setAudienceNameInput('');
    setAudienceSavedToast(`Audience list saved (${eligible.length} opted-in contacts).`);
    setTimeout(() => setAudienceSavedToast(null), 4000);
  };

  // Run Phone Filter & Telegram Checker
  const handleRunChecker = async () => {
    setCheckerIsProcessing(true);
    setCheckerAddSuccess(false);
    setCheckerUsernameStatus(null);
    setCheckerSelectedPhones([]);
    const dialCode = defaultCountryCode || undefined;
    try {
      const lines = checkerRawInput.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
      let results = await batchFilterWithMTProto(lines, dialCode);
      const needUsername = results.filter((r) => r.isValid && !r.telegramUsername);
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
            }))
          );
          if (idRes.success && idRes.results.length > 0) {
            const byPhone = new Map(idRes.results.map((item) => [item.formattedNumber, item]));
            results = results.map((row) => {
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
          // keep base results
        }
      }
      setCheckerResults(results);
      const activeWithHandle = results
        .filter((r) => r.hasTelegram && Boolean(r.telegramUsername))
        .map((r) => r.formattedNumber);
      setCheckerSelectedPhones(activeWithHandle);
      if (results.some((r) => r.hasTelegram)) {
        setCheckerUsernameStatus(
          `Found ${results.filter((r) => r.hasTelegram).length} active Telegram account(s), ${activeWithHandle.length} with confirmed @username selected.`
        );
      }
    } catch {
      const lines = checkerRawInput.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
      const results = batchFilterPhoneNumbers(lines, dialCode);
      setCheckerResults(results);
      setCheckerSelectedPhones([]);
    } finally {
      setCheckerIsProcessing(false);
    }
  };

  const filteredCheckerResults = checkerResults.filter((r) => {
    if (checkerFilterTab === 'telegram') return r.hasTelegram;
    if (checkerFilterTab === 'with_username') return Boolean(r.telegramUsername);
    if (checkerFilterTab === 'unregistered') return r.isValid && !r.hasTelegram && r.status !== 'unverified';
    if (checkerFilterTab === 'invalid') return !r.isValid;
    return true;
  });

  const handleIdentifyCheckerUsernames = async () => {
    const validMissingHandle = filteredCheckerResults.filter((r) => r.isValid && !r.telegramUsername);
    const candidates =
      validMissingHandle.length > 0
        ? validMissingHandle
        : filteredCheckerResults.filter((r) => r.isValid);
    if (candidates.length === 0) {
      setCheckerUsernameStatus('Filter at least one valid phone number first.');
      return;
    }
    setCheckerIsIdentifying(true);
    setCheckerUsernameStatus(null);
    try {
      const res = await identifyTelegramUsernames(
        candidates.map((c) => ({
          phoneNumber: c.phoneNumber,
          formattedNumber: c.formattedNumber,
          telegramUid: c.telegramUid,
          telegramUsername: c.telegramUsername,
          profileName: c.profileName,
          hasTelegram: c.hasTelegram,
        }))
      );
      if (!res.success) {
        setCheckerUsernameStatus(res.error || 'Could not identify Telegram usernames.');
        return;
      }
      const byPhone = new Map(res.results.map((item) => [item.formattedNumber, item]));
      const newlyConfirmed: string[] = [];
      setCheckerResults((prev) =>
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
          };
        })
      );
      if (newlyConfirmed.length > 0) {
        setCheckerSelectedPhones((prev) => Array.from(new Set([...prev, ...newlyConfirmed])));
      }
      const withUsernameCount = res.results.filter((r) => Boolean(r.telegramUsername)).length;
      const resolvedCount = res.results.filter((r) => r.hasTelegram).length;
      setCheckerUsernameStatus(
        `Identified ${withUsernameCount} @username(s) and ${resolvedCount} Telegram account(s) across ${res.results.length} filtered number(s).`
      );
    } finally {
      setCheckerIsIdentifying(false);
    }
  };

  const getEligibleCheckerTelethonRows = () => {
    const basePool =
      checkerSelectedPhones.length > 0
        ? checkerResults.filter((r) => checkerSelectedPhones.includes(r.formattedNumber))
        : filteredCheckerResults;
    return checkerOnlyActiveWithUsername
      ? basePool.filter((r) => r.isValid && r.hasTelegram && Boolean(r.telegramUsername && r.telegramUsername.trim()))
      : basePool.filter((r) => r.isValid && r.hasTelegram);
  };

  const handleSendCheckerToTelethon = () => {
    if (!onSendToTelethonEngine) return;
    const pool = getEligibleCheckerTelethonRows();
    if (pool.length === 0) {
      setCheckerUsernameStatus(
        checkerOnlyActiveWithUsername
          ? 'No active Telegram users with a @username selected. Identify @Usernames or check active contacts with @usernames.'
          : 'Select at least one active Telegram account to add to Telethon Message Dispatch.'
      );
      return;
    }

    const targets: TelethonQueuedTarget[] = pool.map((r, idx) => ({
      id: `tl_chk_${r.formattedNumber}_${idx}`,
      phone: r.formattedNumber,
      firstName: r.profileName || `Contact ${idx + 1}`,
      username: r.telegramUsername ? r.telegramUsername.replace(/^@+/, '') : undefined,
      userId: r.telegramUid,
      source: 'Telegram Checker',
    }));
    onSendToTelethonEngine(targets);
  };

  // Add Verified or Normalized Numbers to Contact Group
  const handleAddVerifiedToGroup = () => {
    const selectedValid =
      checkerSelectedPhones.length > 0
        ? checkerResults.filter(
            (r) => checkerSelectedPhones.includes(r.formattedNumber) && r.isValid && (r.hasTelegram || r.status === 'unverified')
          )
        : [];
    const verified = checkerResults.filter((r) => r.isValid && r.hasTelegram);
    const fallbackValid =
      selectedValid.length > 0
        ? selectedValid
        : verified.length > 0
        ? verified
        : checkerResults.filter((r) => r.isValid && r.status === 'unverified');
    if (fallbackValid.length === 0) return;

    const newContacts: Partial<Contact>[] = fallbackValid.map((v, i) => ({
      name: v.profileName || `Contact ${v.countryCode} ${i + 1}`,
      phoneNumber: v.formattedNumber,
      telegramUsername: v.telegramUsername,
      telegramUid: v.telegramUid,
      hasTelegram: true,
      telegramStatus: v.hasTelegram ? 'active' : 'unknown',
      stage: 'lead',
      group: checkerTargetGroup,
      tags: [v.hasTelegram ? 'Telegram Filtered' : 'E.164 Normalized', checkerTargetGroup],
      optInStatus: 'explicit_opt_in',
      optInDate: new Date().toISOString().slice(0, 10),
      optInSource: 'Phone Filter & Telegram Checker',
      assignedToAgentId: currentUser.id,
    }));

    onBulkAddContacts(newContacts);
    setCheckerAddSuccess(true);
    setTimeout(() => setCheckerAddSuccess(false), 4000);
  };

  // Group Campaign Eligibility Summary
  const campaignPool = campaignSelectedOnlyIds && campaignSelectedOnlyIds.length > 0
    ? contacts.filter((c) => campaignSelectedOnlyIds.includes(c.id))
    : campaignTargetGroup === 'all'
    ? contacts
    : contacts.filter((c) => c.group === campaignTargetGroup || c.tags.includes(campaignTargetGroup));
  const campaignEligible = campaignPool.filter(
    (c) => c.optInStatus !== 'opted_out' && c.optInStatus !== 'dnc_suppressed'
  );
  const campaignSuppressedCount = campaignPool.length - campaignEligible.length;

  // Launch Campaign from Contacts
  const handleLaunchCampaignSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setCampaignLaunchError(null);
    if (campaignEligible.length === 0) {
      setCampaignLaunchError(
        'No opted-in eligible contacts in this target group. Opt-out / DNC contacts are automatically suppressed.'
      );
      return;
    }

    const newCamp = {
      name: campaignName.trim() || 'Contact Group Broadcast',
      messageText: campaignMessage.trim(),
      targetSegment:
        campaignSelectedOnlyIds && campaignSelectedOnlyIds.length > 0
          ? 'all'
          : campaignTargetGroup === 'all'
          ? 'all'
          : `group:${campaignTargetGroup}`,
      recipientContactIds:
        campaignSelectedOnlyIds && campaignSelectedOnlyIds.length > 0
          ? campaignEligible.map((c) => c.id)
          : undefined,
      recipientCount: campaignEligible.length,
      status: 'running' as const,
      sendRatePerSecond: campaignRate,
      sendingEngine: 'mtproto' as const,
      autoAppendOptOutFooter: true,
      tags: [
        campaignSelectedOnlyIds && campaignSelectedOnlyIds.length > 0
          ? `Selected (${campaignEligible.length})`
          : campaignTargetGroup,
        'Telegram Bulk',
      ],
    };

    if (onCreateCampaign) {
      onCreateCampaign(newCamp);
    }
    setCampaignLaunchedSuccess(true);
    setTimeout(() => setCampaignLaunchedSuccess(false), 4500);
  };

  return (
    <div className="space-y-5">
      {/* Module Title Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white dark:bg-neutral-900 p-4 sm:p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 shadow-sm">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <h1 className="text-xl font-bold tracking-tight text-neutral-900 dark:text-white flex items-center gap-2">
              <Users className="w-5 h-5 text-sky-500" />
              <span>Contact Management Module</span>
            </h1>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-sky-100 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300">
              Groups, Filter &amp; Campaigns Integrated
            </span>
            <span className={`text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded ${
              currentUser.role === 'admin'
                ? 'bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-400'
                : currentUser.role === 'editor'
                ? 'bg-cyan-100 dark:bg-cyan-950/60 text-cyan-700 dark:text-cyan-400'
                : 'bg-emerald-100 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400'
            }`}>
              {currentUser.role === 'admin'
                ? 'Admin Mode'
                : currentUser.role === 'editor'
                ? 'Editor Mode'
                : 'Viewer Mode'}
            </span>
          </div>
          <p className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">
            Manage your contact directory, organize contact groups, route leads to moderators, verify Telegram numbers, and launch broadcast campaigns.
          </p>
        </div>

        {/* Live Chat Direct Navigation Link Button */}
        {onNavigateToLiveChat && (
          <button
            onClick={() => onNavigateToLiveChat()}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800 hover:bg-emerald-100 dark:hover:bg-emerald-900 transition-colors shadow-sm shrink-0"
          >
            <MessageSquare className="w-3.5 h-3.5 text-emerald-500" />
            <span>Open Live Chat Menu</span>
            <ExternalLink className="w-3 h-3 text-emerald-400 ml-0.5" />
          </button>
        )}
      </div>

      {/* Sub-Tab Navigation Bar */}
      <div className="flex items-center gap-2 border-b border-neutral-200 dark:border-neutral-800 pb-2 overflow-x-auto">
        <button
          onClick={() => setActiveSubTab('directory')}
          className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap ${
            activeSubTab === 'directory'
              ? 'bg-sky-600 text-white shadow-sm'
              : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
          }`}
        >
          <Users className="w-3.5 h-3.5" />
          <span>1. Contacts Directory</span>
          <span className="text-[10px] px-1.5 py-0.2 rounded-full bg-sky-700/50 text-sky-100">
            {contacts.length}
          </span>
        </button>

        <button
          onClick={() => setActiveSubTab('groups')}
          className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap ${
            activeSubTab === 'groups'
              ? 'bg-sky-600 text-white shadow-sm'
              : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>2. Contact Groups</span>
          <span className="text-[10px] px-1.5 py-0.2 rounded-full bg-neutral-200 dark:bg-neutral-800 text-neutral-600 dark:text-neutral-300">
            {groups.length}
          </span>
        </button>

        <button
          onClick={() => setActiveSubTab('checker')}
          className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap ${
            activeSubTab === 'checker'
              ? 'bg-sky-600 text-white shadow-sm'
              : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
          }`}
        >
          <PhoneCall className="w-3.5 h-3.5" />
          <span>3. Phone Filter &amp; Telegram Checker</span>
        </button>

        <button
          onClick={() => setActiveSubTab('campaign')}
          className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap ${
            activeSubTab === 'campaign'
              ? 'bg-sky-600 text-white shadow-sm'
              : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
          }`}
        >
          <Zap className="w-3.5 h-3.5" />
          <span>4. Campaign Dispatch</span>
        </button>
      </div>

      {/* ==================== SUB-TAB 1: CONTACTS DIRECTORY ==================== */}
      {activeSubTab === 'directory' && (
        <div className="space-y-4">
          {/* Action Toolbar */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2 flex-wrap">
              {/* Search */}
              <div className="relative">
                <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-neutral-400" />
                <input
                  type="text"
                  placeholder="Search contacts, phone, group..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-9 pr-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500 w-56 sm:w-64"
                />
              </div>

              {/* Group Filter */}
              <select
                value={selectedGroupFilter}
                onChange={(e) => setSelectedGroupFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 text-neutral-700 dark:text-neutral-300 focus:outline-none focus:ring-1 focus:ring-sky-500"
              >
                <option value="all">All Groups</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.name}>{g.name}</option>
                ))}
              </select>

              {/* Stage Filter */}
              <select
                value={selectedStage}
                onChange={(e) => setSelectedStage(e.target.value)}
                className="px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 text-neutral-700 dark:text-neutral-300 focus:outline-none focus:ring-1 focus:ring-sky-500"
              >
                <option value="all">All Stages</option>
                <option value="lead">Lead</option>
                <option value="qualified">Qualified</option>
                <option value="opportunity">Opportunity</option>
                <option value="customer">Customer</option>
              </select>

              {/* Telegram Status Filter */}
              <select
                value={selectedTelegramFilter}
                onChange={(e) => setSelectedTelegramFilter(e.target.value as any)}
                className="px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 text-neutral-700 dark:text-neutral-300 focus:outline-none focus:ring-1 focus:ring-sky-500"
              >
                <option value="all">All Telegram</option>
                <option value="verified">Verified Active</option>
                <option value="unverified">No Telegram</option>
              </select>
            </div>

            {/* Buttons: Add Contact, Import, Export */}
            <div className="flex items-center gap-2 flex-wrap">
              {currentUser.role !== 'viewer' && (
                <>
                  <button
                    onClick={() => setIsAddModalOpen(true)}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500 shadow-sm whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Add Contact</span>
                  </button>

                  <button
                    onClick={() => {
                      setImportError(null);
                      setIsImportModalOpen(true);
                    }}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-700 dark:text-neutral-300 whitespace-nowrap shrink-0"
                  >
                    <Upload className="w-3.5 h-3.5 text-sky-500" />
                    <span>Import CSV</span>
                  </button>
                </>
              )}

              <button
                onClick={handleExportCSV}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-700 dark:text-neutral-300 whitespace-nowrap shrink-0"
              >
                <FileText className="w-3.5 h-3.5 text-sky-500" />
                <span>Export CSV</span>
              </button>

              <button
                onClick={handleExportExcel}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-700 dark:text-neutral-300 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5 text-emerald-500" />
                <span>Export Excel</span>
              </button>
            </div>
          </div>

          {/* Bulk Contact Assignment & Multi-Role Distribution Bar (Admin & Editor ONLY) */}
          {canAssignContacts && assignableUsers.length > 0 && onRouteContactsToModerator && (
            <div className="p-3.5 rounded-xl border border-purple-200 dark:border-purple-900/50 bg-purple-50/40 dark:bg-purple-950/20 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <UserCheck className="w-4 h-4 text-purple-600 dark:text-purple-400 shrink-0" />
                  <span className="font-semibold text-neutral-800 dark:text-neutral-100">
                    Assign &amp; Distribute Contacts:
                  </span>
                  <select
                    value={resolvedBulkTargetId}
                    onChange={(e) => setBulkTargetModId(e.target.value)}
                    className="px-2.5 py-1 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-neutral-900 dark:text-neutral-100 font-medium"
                  >
                    {assignableUsers.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.name} (@{u.username} · {u.role.toUpperCase()})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {selectedContactIds.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        if (!resolvedBulkTargetId) return;
                        const targetUser = assignableUsers.find((u) => u.id === resolvedBulkTargetId);
                        onRouteContactsToModerator(resolvedBulkTargetId, selectedContactIds);
                        setAudienceSavedToast(
                          `Assigned ${selectedContactIds.length} selected contact(s) to ${targetUser?.name || 'User'} (${targetUser?.role || ''}).`
                        );
                        setSelectedContactIds([]);
                        setTimeout(() => setAudienceSavedToast(null), 4000);
                      }}
                      className="px-2.5 py-1 text-xs font-semibold rounded-lg bg-purple-600 hover:bg-purple-500 text-white transition-colors"
                    >
                      Assign Selected ({selectedContactIds.length})
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => {
                      if (!resolvedBulkTargetId) return;
                      const targetUser = assignableUsers.find((u) => u.id === resolvedBulkTargetId);
                      onRouteContactsToModerator(resolvedBulkTargetId, 'unassigned');
                      setAudienceSavedToast(
                        `All unassigned contacts assigned to ${targetUser?.name || 'User'} (${targetUser?.role || ''}).`
                      );
                      setTimeout(() => setAudienceSavedToast(null), 4000);
                    }}
                    className="px-2.5 py-1 text-xs font-semibold rounded-lg border border-purple-200 dark:border-purple-800 bg-white dark:bg-neutral-900 text-purple-700 dark:text-purple-300 hover:bg-purple-50 dark:hover:bg-purple-950/40 transition-colors"
                  >
                    Assign Unassigned
                  </button>

                  <button
                    type="button"
                    disabled={contacts.length === 0}
                    onClick={() => {
                      if (!resolvedBulkTargetId) return;
                      const targetUser = assignableUsers.find((u) => u.id === resolvedBulkTargetId);
                      onRouteContactsToModerator(resolvedBulkTargetId, 'all');
                      setAudienceSavedToast(
                        `All ${contacts.length} contacts assigned to ${targetUser?.name || 'User'} (${targetUser?.role || ''}).`
                      );
                      setTimeout(() => setAudienceSavedToast(null), 4000);
                    }}
                    className="px-2.5 py-1 text-xs font-semibold rounded-lg bg-neutral-900 dark:bg-purple-600 text-white hover:opacity-90 disabled:opacity-40 transition-colors"
                  >
                    Assign All ({contacts.length})
                  </button>
                </div>
              </div>

              {onDistributeRoundRobin && (
                <div className="pt-2 border-t border-purple-200/60 dark:border-purple-800/40 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] font-semibold text-neutral-700 dark:text-neutral-300">
                      Distribute Across Roles:
                    </span>
                    {(['viewer', 'moderator', 'editor', 'admin'] as UserRole[]).map((roleKey) => {
                      const activeCount = assignableUsers.filter((u) => u.role === roleKey).length;
                      const checked = distributionRoles.includes(roleKey);
                      return (
                        <label
                          key={roleKey}
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] cursor-pointer transition-colors ${
                            checked
                              ? 'border-purple-400 dark:border-purple-600 bg-white dark:bg-neutral-900 text-purple-700 dark:text-purple-300 font-semibold'
                              : 'border-neutral-200 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              setDistributionRoles((prev) =>
                                e.target.checked
                                  ? Array.from(new Set([...prev, roleKey]))
                                  : prev.filter((r) => r !== roleKey)
                              );
                            }}
                            className="accent-purple-600"
                          />
                          <span className="capitalize">{roleKey}</span>
                          <span className="text-[10px] opacity-70 tabular-nums">({activeCount})</span>
                        </label>
                      );
                    })}
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={
                        contacts.length === 0 ||
                        distributionRoles.length === 0 ||
                        assignableUsers.filter((u) => distributionRoles.includes(u.role)).length === 0
                      }
                      onClick={() => {
                        const poolCount = assignableUsers.filter((u) =>
                          distributionRoles.includes(u.role)
                        ).length;
                        onDistributeRoundRobin('unassigned', distributionRoles);
                        setAudienceSavedToast(
                          `Distributed unassigned contacts evenly across ${poolCount} user(s) in ${distributionRoles.join(', ')}.`
                        );
                        setTimeout(() => setAudienceSavedToast(null), 4000);
                      }}
                      className="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-neutral-700 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-neutral-800 disabled:opacity-40 transition-colors"
                    >
                      Distribute Unassigned
                    </button>

                    <button
                      type="button"
                      disabled={
                        contacts.length === 0 ||
                        distributionRoles.length === 0 ||
                        assignableUsers.filter((u) => distributionRoles.includes(u.role)).length === 0
                      }
                      onClick={() => {
                        const poolCount = assignableUsers.filter((u) =>
                          distributionRoles.includes(u.role)
                        ).length;
                        onDistributeRoundRobin('all', distributionRoles);
                        setAudienceSavedToast(
                          `Distributed all ${contacts.length} contacts evenly across ${poolCount} user(s) in ${distributionRoles.join(', ')}.`
                        );
                        setTimeout(() => setAudienceSavedToast(null), 4000);
                      }}
                      className="px-2.5 py-1 text-[11px] font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white disabled:opacity-40 transition-colors"
                    >
                      Distribute All Evenly
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Opt-In / Opt-Out & Audience Save Strip */}
          {audienceSavedToast && (
            <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300 text-xs flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
              <span>{audienceSavedToast}</span>
            </div>
          )}

          <div className="p-3.5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
            <div className="flex items-center gap-4 text-xs flex-wrap">
              <span className="font-semibold text-neutral-800 dark:text-neutral-200">
                Opt-In / Opt-Out Compliance:
              </span>
              <span className="tabular-nums text-emerald-600 dark:text-emerald-400 font-medium">
                {contacts.filter((c) => c.optInStatus === 'explicit_opt_in' || c.optInStatus === 'implicit_opt_in').length} Opted-In
              </span>
              <span className="text-neutral-300 dark:text-neutral-700">·</span>
              <span className="tabular-nums text-rose-600 dark:text-rose-400 font-medium">
                {contacts.filter((c) => c.optInStatus === 'opted_out' || c.optInStatus === 'dnc_suppressed').length} Opted-Out (Auto-Suppressed)
              </span>
              {audienceLists.length > 0 && (
                <>
                  <span className="text-neutral-300 dark:text-neutral-700">·</span>
                  <span className="tabular-nums text-sky-600 dark:text-sky-400 font-medium">
                    {audienceLists.length} Saved Audiences
                  </span>
                </>
              )}
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              {currentUser.role !== 'viewer' && onBulkOptContacts && (
                <>
                  <button
                    type="button"
                    disabled={contacts.length === 0}
                    onClick={() => {
                      const targetIds = selectedContactIds.length > 0 ? selectedContactIds : undefined;
                      onBulkOptContacts('explicit_opt_in', targetIds);
                      setAudienceSavedToast(
                        targetIds
                          ? `Opted-In ${targetIds.length} selected contact(s) in one click.`
                          : `Opted-In all ${contacts.length} contacts in one click.`
                      );
                      setTimeout(() => setAudienceSavedToast(null), 4000);
                    }}
                    className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/50 disabled:opacity-40 whitespace-nowrap flex items-center gap-1"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>{selectedContactIds.length > 0 ? `Opt-In Selected (${selectedContactIds.length})` : 'Opt-In All'}</span>
                  </button>

                  <button
                    type="button"
                    disabled={contacts.length === 0}
                    onClick={() => {
                      const targetIds = selectedContactIds.length > 0 ? selectedContactIds : undefined;
                      onBulkOptContacts('opted_out', targetIds);
                      setAudienceSavedToast(
                        targetIds
                          ? `Opted-Out ${targetIds.length} selected contact(s) in one click.`
                          : `Opted-Out all ${contacts.length} contacts in one click.`
                      );
                      setTimeout(() => setAudienceSavedToast(null), 4000);
                    }}
                    className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/50 disabled:opacity-40 whitespace-nowrap flex items-center gap-1"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>{selectedContactIds.length > 0 ? `Opt-Out Selected (${selectedContactIds.length})` : 'Opt-Out All'}</span>
                  </button>
                </>
              )}

              {currentUser.role !== 'viewer' && onDeleteAllContacts && (
                <button
                  type="button"
                  disabled={contacts.length === 0}
                  onClick={() => setIsDeleteAllModalOpen(true)}
                  className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 hover:bg-rose-100 dark:hover:bg-rose-900/50 disabled:opacity-40 whitespace-nowrap flex items-center gap-1"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete All</span>
                </button>
              )}

              {onSaveAudienceList && currentUser.role !== 'viewer' && (
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    placeholder="Save filtered as Audience..."
                    value={audienceNameInput}
                    onChange={(e) => setAudienceNameInput(e.target.value)}
                    className="px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 w-44"
                  />
                  <button
                    type="button"
                    onClick={handleSaveCurrentFilterAsAudience}
                    disabled={!audienceNameInput.trim()}
                    className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-neutral-900 dark:bg-sky-600 text-white hover:opacity-90 disabled:opacity-40 whitespace-nowrap"
                  >
                    Save Audience
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Sticky Selected Contacts Action Bar */}
          {selectedContactIds.length > 0 && (
            <div className="sticky top-2 z-20 p-3 rounded-xl border border-sky-300 dark:border-sky-800 bg-sky-50/95 dark:bg-sky-950/95 backdrop-blur-sm shadow-lg flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="px-2.5 py-1 rounded-full bg-sky-600 text-white text-xs font-bold tabular-nums">
                  {selectedContactIds.length} Selected
                </span>

                {currentUser.role !== 'viewer' && (
                  confirmDeleteSelected ? (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          const count = selectedContactIds.length;
                          if (onDeleteSelectedContacts) {
                            onDeleteSelectedContacts(selectedContactIds);
                          } else {
                            selectedContactIds.forEach((id) => onDeleteContact(id));
                          }
                          setSelectedContactIds([]);
                          setConfirmDeleteSelected(false);
                          setAudienceSavedToast(`Deleted ${count} selected contact(s).`);
                          setTimeout(() => setAudienceSavedToast(null), 4000);
                        }}
                        className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-rose-600 hover:bg-rose-500 text-white"
                      >
                        Confirm Delete ({selectedContactIds.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteSelected(false)}
                        className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-neutral-300 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-neutral-700 dark:text-neutral-200"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteSelected(true)}
                      className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-rose-600 hover:bg-rose-500 text-white inline-flex items-center gap-1.5 shadow-sm"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Delete Selected ({selectedContactIds.length})</span>
                    </button>
                  )
                )}

                {currentUser.role !== 'viewer' && onBulkOptContacts && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        onBulkOptContacts('explicit_opt_in', selectedContactIds);
                        setAudienceSavedToast(`Opted-In ${selectedContactIds.length} selected contact(s).`);
                        setTimeout(() => setAudienceSavedToast(null), 3500);
                      }}
                      className="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Opt-In</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onBulkOptContacts('opted_out', selectedContactIds);
                        setAudienceSavedToast(`Opted-Out ${selectedContactIds.length} selected contact(s).`);
                        setTimeout(() => setAudienceSavedToast(null), 3500);
                      }}
                      className="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-amber-600 hover:bg-amber-500 text-white inline-flex items-center gap-1"
                    >
                      <XCircle className="w-3.5 h-3.5" />
                      <span>Opt-Out</span>
                    </button>
                  </>
                )}

                {currentUser.role !== 'viewer' && groups.length > 0 && (
                  <div className="flex items-center gap-1">
                    <select
                      value={bulkGroupTarget || groups[0]?.name || ''}
                      onChange={(e) => setBulkGroupTarget(e.target.value)}
                      className="px-2 py-1.5 text-xs rounded-lg border border-sky-200 dark:border-sky-800 bg-white dark:bg-neutral-900 text-neutral-800 dark:text-neutral-200"
                    >
                      {groups.map((g) => (
                        <option key={g.id} value={g.name}>{g.name}</option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => {
                        const targetGrp = bulkGroupTarget || groups[0]?.name;
                        if (!targetGrp) return;
                        selectedContactIds.forEach((id) => {
                          const c = contacts.find((item) => item.id === id);
                          const nextTags = Array.from(new Set([...(c?.tags || []), targetGrp]));
                          onUpdateContact(id, { group: targetGrp, tags: nextTags });
                        });
                        setAudienceSavedToast(`Assigned ${selectedContactIds.length} contact(s) to group "${targetGrp}".`);
                        setTimeout(() => setAudienceSavedToast(null), 3500);
                      }}
                      className="px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-sky-300 dark:border-sky-700 bg-white dark:bg-neutral-900 text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/40"
                    >
                      Add to Group
                    </button>
                  </div>
                )}

                {canAssignContacts && onRouteContactsToModerator && assignableUsers.length > 0 && (
                  <div className="flex items-center gap-1">
                    <select
                      value={bulkUserActionId || resolvedBulkTargetId}
                      onChange={(e) => setBulkUserActionId(e.target.value)}
                      className="px-2 py-1.5 text-xs rounded-lg border border-purple-200 dark:border-purple-800 bg-white dark:bg-neutral-900 text-neutral-800 dark:text-neutral-200"
                    >
                      {assignableUsers.map((u) => (
                        <option key={u.id} value={u.id}>
                          {u.name} ({u.role})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => {
                        const targetUid = bulkUserActionId || resolvedBulkTargetId;
                        if (!targetUid) return;
                        const uObj = assignableUsers.find((u) => u.id === targetUid);
                        onRouteContactsToModerator(targetUid, selectedContactIds);
                        setAudienceSavedToast(
                          `Assigned ${selectedContactIds.length} selected contact(s) to ${uObj?.name || 'User'}.`
                        );
                        setTimeout(() => setAudienceSavedToast(null), 3500);
                      }}
                      className="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-purple-600 hover:bg-purple-500 text-white"
                    >
                      Assign User
                    </button>
                  </div>
                )}

                {currentUser.role !== 'viewer' && onCreateCampaign && (
                  <button
                    type="button"
                    onClick={() => {
                      setCampaignSelectedOnlyIds(selectedContactIds);
                      setCampaignName(`Selected Broadcast (${selectedContactIds.length})`);
                      setActiveSubTab('campaign');
                    }}
                    className="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-neutral-900 dark:bg-sky-600 text-white hover:opacity-90 inline-flex items-center gap-1"
                  >
                    <Zap className="w-3.5 h-3.5" />
                    <span>Launch Broadcast</span>
                  </button>
                )}

                {onSendToTelethonEngine && (
                  <button
                    type="button"
                    onClick={() => {
                      const chosen = contacts.filter((c) => selectedContactIds.includes(c.id));
                      const targets: TelethonQueuedTarget[] = chosen
                        .filter((c) => c.phoneNumber || c.telegramUsername || c.telegramUid)
                        .map((c, idx) => ({
                          id: `tl_crm_${c.id}_${idx}`,
                          phone:
                            (c.phoneNumber || '').replace(/\s+/g, '') ||
                            (c.telegramUsername ? `@${c.telegramUsername.replace(/^@+/, '')}` : String(c.telegramUid || '')),
                          firstName: (c.name || '').trim() || `Contact ${idx + 1}`,
                          username: c.telegramUsername ? c.telegramUsername.replace(/^@+/, '') : undefined,
                          userId: c.telegramUid || undefined,
                          source: c.group || 'Contact Management',
                        }));
                      if (targets.length === 0) {
                        setAudienceSavedToast('Selected contacts do not contain phone numbers or Telegram handles.');
                        setTimeout(() => setAudienceSavedToast(null), 3500);
                        return;
                      }
                      onSendToTelethonEngine(targets);
                    }}
                    className="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>Add to Telethon Dispatch ({selectedContactIds.length})</span>
                  </button>
                )}
              </div>

              <button
                type="button"
                onClick={() => {
                  setSelectedContactIds([]);
                  setConfirmDeleteSelected(false);
                }}
                className="px-2.5 py-1 text-xs font-medium text-neutral-600 dark:text-neutral-300 hover:text-neutral-900 dark:hover:text-white"
              >
                Clear Selection
              </button>
            </div>
          )}

          {/* Contacts Table */}
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl overflow-hidden shadow-sm">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-neutral-50 dark:bg-neutral-950/50 border-b border-neutral-200 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400">
                  <tr>
                    <th className="py-3 pl-4 pr-2 w-8">
                      <input
                        type="checkbox"
                        checked={filteredContacts.length > 0 && filteredContacts.every((c) => selectedContactIds.includes(c.id))}
                        onChange={(e) => {
                          if (e.target.checked) {
                            setSelectedContactIds(filteredContacts.map((c) => c.id));
                          } else {
                            setSelectedContactIds([]);
                          }
                        }}
                        aria-label="Select all filtered contacts"
                        className="rounded border-neutral-300 dark:border-neutral-700"
                      />
                    </th>
                    <th className="py-3 px-4 font-semibold">Name &amp; Custom Fields</th>
                    <th className="py-3 px-4 font-semibold">Phone Number</th>
                    <th className="py-3 px-4 font-semibold">Telegram</th>
                    <th className="py-3 px-4 font-semibold">Assigned User</th>
                    <th className="py-3 px-4 font-semibold">Opt-In / Opt-Out</th>
                    <th className="py-3 px-4 font-semibold">Stage</th>
                    <th className="py-3 px-4 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60">
                  {filteredContacts.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-10 text-center text-neutral-400">
                        No contacts match the active filters.
                      </td>
                    </tr>
                  ) : (
                    filteredContacts.map((contact) => {
                      const isOptedOut = contact.optInStatus === 'opted_out' || contact.optInStatus === 'dnc_suppressed';
                      const isChecked = selectedContactIds.includes(contact.id);
                      return (
                        <tr key={contact.id} className="hover:bg-neutral-50/80 dark:hover:bg-neutral-800/30 transition-colors">
                          <td className="py-3 pl-4 pr-2">
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSelectedContactIds((prev) => [...prev, contact.id]);
                                } else {
                                  setSelectedContactIds((prev) => prev.filter((id) => id !== contact.id));
                                }
                              }}
                              aria-label={`Select ${contact.name}`}
                              className="rounded border-neutral-300 dark:border-neutral-700"
                            />
                          </td>
                          <td className="py-3 px-4">
                            <div className="font-semibold text-neutral-900 dark:text-white">{contact.name}</div>
                            {contact.company && (
                              <div className="text-[11px] text-neutral-400">{contact.company}</div>
                            )}
                            {contact.customFields && Object.keys(contact.customFields).length > 0 && (
                              <div className="text-[10px] font-mono text-sky-600 dark:text-sky-400 mt-0.5 truncate max-w-xs">
                                {Object.entries(contact.customFields)
                                  .slice(0, 3)
                                  .map(([k, v]) => `${k}: ${v}`)
                                  .join(' · ')}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-neutral-600 dark:text-neutral-300">
                            {contact.phoneNumber}
                          </td>
                          <td className="py-3 px-4">
                            {contact.hasTelegram ? (
                              <div className="flex items-center gap-1.5 text-sky-600 dark:text-sky-400 font-mono text-[11px]">
                                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                                <span>{contact.telegramUsername ? `@${contact.telegramUsername}` : 'Active UID'}</span>
                              </div>
                            ) : (
                              <span className="text-[11px] text-neutral-400">Unregistered</span>
                            )}
                          </td>
                          <td className="py-3 px-4">
                            {canAssignContacts ? (
                              <select
                                value={contact.assignedModeratorId || ''}
                                onChange={(e) => {
                                  if (onAssignModerator) {
                                    onAssignModerator(contact.id, e.target.value);
                                  } else {
                                    onUpdateContact(contact.id, { assignedModeratorId: e.target.value || undefined });
                                  }
                                }}
                                className="px-2 py-1 text-[11px] rounded-md border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 text-neutral-800 dark:text-neutral-200"
                              >
                                <option value="">Unassigned</option>
                                {assignableUsers.map((u) => (
                                  <option key={u.id} value={u.id}>
                                    {u.name} ({u.role})
                                  </option>
                                ))}
                              </select>
                            ) : (
                              <span className="text-[11px] text-neutral-500">
                                {(() => {
                                  const assigned = allUsers.find((u) => u.id === contact.assignedModeratorId);
                                  return assigned ? `${assigned.name} (${assigned.role})` : 'Unassigned';
                                })()}
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4">
                            <div className="flex items-center gap-2">
                              <span
                                className={`text-[11px] font-medium px-2 py-0.5 rounded ${
                                  isOptedOut
                                    ? 'bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300'
                                    : contact.optInStatus === 'explicit_opt_in'
                                    ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                                    : 'bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300'
                                }`}
                              >
                                {isOptedOut
                                  ? 'Opted-Out'
                                  : contact.optInStatus === 'explicit_opt_in'
                                  ? 'Opted-In'
                                  : 'Implicit'}
                              </span>
                              {currentUser.role !== 'viewer' && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onUpdateContact(contact.id, {
                                      optInStatus: isOptedOut ? 'explicit_opt_in' : 'opted_out',
                                      optOutTimestamp: isOptedOut ? undefined : new Date().toISOString(),
                                      optOutReason: isOptedOut ? undefined : 'Manual Opt-Out Toggle',
                                    })
                                  }
                                  className="text-[10px] text-neutral-400 hover:text-sky-500 underline"
                                >
                                  {isOptedOut ? 'Re-Opt' : 'Opt-Out'}
                                </button>
                              )}
                            </div>
                          </td>
                          <td className="py-3 px-4">
                            <span className="text-[10px] font-semibold uppercase px-2 py-0.5 rounded bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300">
                              {contact.stage}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              {onNavigateToLiveChat && (
                                <button
                                  onClick={() => onNavigateToLiveChat(contact.id)}
                                  title="Open Live Chat with this contact"
                                  className="p-1.5 rounded-md text-emerald-600 hover:bg-emerald-50 dark:hover:bg-emerald-950 transition-colors"
                                >
                                  <MessageSquare className="w-3.5 h-3.5" />
                                </button>
                              )}
                              {currentUser.role !== 'viewer' && (
                                <button
                                  onClick={() => onDeleteContact(contact.id)}
                                  className="p-1.5 rounded-md text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950 transition-colors"
                                  title="Delete Contact"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ==================== SUB-TAB 2: CONTACT GROUPS ==================== */}
      {activeSubTab === 'groups' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-bold text-neutral-900 dark:text-white">
                Contact Groups Management
              </h2>
              <p className="text-xs text-neutral-500">
                Organize leads into dedicated groups and launch targeted broadcasts with one click.
              </p>
            </div>

            {currentUser.role !== 'viewer' && (
              <button
                onClick={() => setIsNewGroupModalOpen(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500 shadow-sm"
              >
                <FolderPlus className="w-3.5 h-3.5" />
                <span>Create New Group</span>
              </button>
            )}
          </div>

          {/* Group Cards Grid */}
          {groups.length === 0 ? (
            <div className="p-8 rounded-xl border border-dashed border-neutral-300 dark:border-neutral-700 text-center text-xs text-neutral-500 dark:text-neutral-400">
              No contact groups yet. Click &quot;Create New Group&quot; above to add one.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              {groups.map((grp) => {
                const memberCount = contacts.filter(
                  (c) => c.group === grp.name || (c.tags && c.tags.includes(grp.name))
                ).length;

                return (
                  <div
                    key={grp.id}
                    className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-4 shadow-sm space-y-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-3.5 h-3.5 rounded-full shrink-0"
                          style={{ backgroundColor: grp.color }}
                        />
                        <h3 className="text-sm font-bold text-neutral-900 dark:text-white truncate">
                          {grp.name}
                        </h3>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="text-xs font-mono font-bold px-2 py-0.5 rounded-full bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300">
                          {memberCount} members
                        </span>

                        {currentUser.role !== 'viewer' && (
                          confirmDeleteGroupId === grp.id ? (
                            <div className="flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => handleDeleteGroup(grp)}
                                className="px-2 py-0.5 text-[10px] font-semibold rounded bg-rose-600 hover:bg-rose-500 text-white"
                              >
                                Delete
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteGroupId(null)}
                                className="px-1.5 py-0.5 text-[10px] rounded border border-neutral-300 dark:border-neutral-700 text-neutral-600 dark:text-neutral-300"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteGroupId(grp.id)}
                              title={`Delete group "${grp.name}"`}
                              className="p-1 rounded-md text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/50 transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )
                        )}
                      </div>
                    </div>

                    <p className="text-xs text-neutral-500 dark:text-neutral-400 line-clamp-2">
                      {grp.description}
                    </p>

                    <div className="pt-2 border-t border-neutral-100 dark:border-neutral-800 flex items-center justify-between text-xs">
                      <button
                        onClick={() => {
                          setSelectedGroupFilter(grp.name);
                          setActiveSubTab('directory');
                        }}
                        className="text-sky-600 dark:text-sky-400 font-medium hover:underline"
                      >
                        View Contacts
                      </button>

                      <button
                        onClick={() => {
                          setCampaignSelectedOnlyIds(null);
                          setCampaignTargetGroup(grp.name);
                          setActiveSubTab('campaign');
                        }}
                        className="text-emerald-600 dark:text-emerald-400 font-semibold hover:underline flex items-center gap-1"
                      >
                        <Zap className="w-3 h-3" />
                        <span>Launch Broadcast</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ==================== SUB-TAB 3: PHONE FILTER & TELEGRAM CHECKER ==================== */}
      {activeSubTab === 'checker' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-5 shadow-sm space-y-4">
            <div>
              <h2 className="text-base font-bold text-neutral-900 dark:text-white flex items-center gap-2">
                <PhoneCall className="w-4 h-4 text-sky-500" />
                <span>Phone Number Filter &amp; Telegram Checker</span>
              </h2>
              <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-1">
                Batch validate numbers, verify Telegram registration, and save verified contacts straight into your groups.
              </p>
            </div>

            {/* Input Box */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
                  Enter Phone Numbers (Local or International, one per line):
                </label>
                <select
                  value={defaultCountryCode}
                  onChange={(e) => handleCountryCodeChange(e.target.value)}
                  className="px-2.5 py-1 text-xs rounded-md border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 font-mono"
                >
                  <option value="">International Only (+ / 00)</option>
                  {COUNTRY_DIAL_CODES.map((c) => (
                    <option key={c.code} value={c.code}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </div>
              <textarea
                rows={5}
                value={checkerRawInput}
                onChange={(e) => setCheckerRawInput(e.target.value)}
                placeholder="01712345678&#10;+1 415 555 2671&#10;+44 7911 123456"
                className="w-full p-3 font-mono text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500"
              />
            </div>

            {/* Action Bar */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  onClick={handleRunChecker}
                  disabled={checkerIsProcessing || !checkerRawInput.trim()}
                  className="px-4 py-2 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500 disabled:opacity-50 flex items-center gap-1.5 shadow-sm"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${checkerIsProcessing ? 'animate-spin' : ''}`} />
                  <span>{checkerIsProcessing ? 'Checking...' : 'Run Telegram Checker'}</span>
                </button>

                {checkerResults.length > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleIdentifyCheckerUsernames()}
                    disabled={checkerIsIdentifying}
                    className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50 flex items-center gap-1.5 shadow-sm"
                  >
                    <AtSign className={`w-3.5 h-3.5 ${checkerIsIdentifying ? 'animate-spin' : ''}`} />
                    <span>{checkerIsIdentifying ? 'Identifying @Usernames...' : 'Identify @Usernames'}</span>
                  </button>
                )}
              </div>

              {checkerResults.length > 0 && (
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs text-neutral-500">Target Group:</span>
                  <select
                    value={checkerTargetGroup}
                    onChange={(e) => setCheckerTargetGroup(e.target.value)}
                    className="px-2.5 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900"
                  >
                    {groups.map((g) => (
                      <option key={g.id} value={g.name}>{g.name}</option>
                    ))}
                  </select>

                  <button
                    type="button"
                    onClick={handleAddVerifiedToGroup}
                    disabled={!checkerResults.some((r) => r.isValid && (r.hasTelegram || r.status === 'unverified'))}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-40 flex items-center gap-1.5 shadow-sm"
                  >
                    <UserCheck className="w-3.5 h-3.5" />
                    <span>
                      {checkerResults.some((r) => r.hasTelegram)
                        ? 'Save Verified to Group'
                        : 'Save Normalized to Group'}
                    </span>
                  </button>

                  {onSendToTelethonEngine && (
                    <div className="flex items-center gap-2 flex-wrap">
                      <label className="flex items-center gap-1.5 text-[11px] text-neutral-600 dark:text-neutral-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={checkerOnlyActiveWithUsername}
                          onChange={(e) => setCheckerOnlyActiveWithUsername(e.target.checked)}
                          className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                        />
                        <span>Only active w/ @username</span>
                      </label>
                      <button
                        type="button"
                        onClick={handleSendCheckerToTelethon}
                        disabled={getEligibleCheckerTelethonRows().length === 0}
                        className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500 disabled:opacity-40 flex items-center gap-1.5 shadow-sm"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>
                          Add {getEligibleCheckerTelethonRows().length} to Telethon Dispatch
                        </span>
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>

            {checkerUsernameStatus && (
              <div className="p-3 rounded-lg bg-indigo-50 dark:bg-indigo-950/50 border border-indigo-200 dark:border-indigo-800 text-indigo-800 dark:text-indigo-200 text-xs flex items-center gap-2">
                <AtSign className="w-4 h-4 text-indigo-500 shrink-0" />
                <span>{checkerUsernameStatus}</span>
              </div>
            )}

            {checkerAddSuccess && (
              <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-300 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300 text-xs flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                <span>
                  Contacts successfully added to group &quot;{checkerTargetGroup}&quot;!
                </span>
              </div>
            )}

            {checkerResults.some((r) => r.status === 'unverified') && (
              <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 text-amber-800 dark:text-amber-200 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold">
                    Live MTProto verification unavailable for {checkerResults.filter((r) => r.status === 'unverified').length} number(s):{' '}
                  </span>
                  <span>
                    {checkerResults.find((r) => r.status === 'unverified' && r.error)?.error ||
                      'Connect an active Telegram account in Telegram Accounts or Telegram Settings (Telethon) to verify live registration.'}
                  </span>
                </div>
              </div>
            )}

            {/* Results Table */}
            {checkerResults.length > 0 && (
              <div className="pt-3 border-t border-neutral-100 dark:border-neutral-800 space-y-3">
                <div className="flex items-center justify-between text-xs flex-wrap gap-2">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-semibold text-neutral-900 dark:text-white mr-1">
                      Lookup Results: ({checkerResults.length})
                    </span>
                    {[
                      { id: 'all', label: `All (${checkerResults.length})` },
                      { id: 'telegram', label: `Active (${checkerResults.filter((r) => r.hasTelegram).length})` },
                      { id: 'with_username', label: `@Usernames (${checkerResults.filter((r) => Boolean(r.telegramUsername)).length})` },
                      { id: 'unregistered', label: `Unregistered (${checkerResults.filter((r) => r.isValid && !r.hasTelegram && r.status !== 'unverified').length})` },
                      { id: 'invalid', label: `Invalid (${checkerResults.filter((r) => !r.isValid).length})` },
                    ].map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setCheckerFilterTab(tab.id as any)}
                        className={`px-2 py-0.5 rounded-md text-[11px] font-semibold transition-colors ${
                          checkerFilterTab === tab.id
                            ? 'bg-sky-600 text-white'
                            : 'bg-neutral-100 dark:bg-neutral-800 text-neutral-600 dark:text-neutral-300 hover:bg-neutral-200 dark:hover:bg-neutral-700'
                        }`}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>
                  <div className="text-[11px] text-neutral-500">
                    Selected: <strong className="text-neutral-800 dark:text-neutral-200">{checkerSelectedPhones.length}</strong>
                  </div>
                </div>

                <div className="max-h-72 overflow-y-auto border border-neutral-200 dark:border-neutral-800 rounded-lg">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-neutral-50 dark:bg-neutral-950 text-neutral-500">
                      <tr>
                        <th className="py-2.5 px-3 w-8">
                          <input
                            type="checkbox"
                            aria-label="Select all filtered numbers"
                            checked={
                              filteredCheckerResults.some((r) => r.isValid) &&
                              filteredCheckerResults
                                .filter((r) => r.isValid)
                                .every((r) => checkerSelectedPhones.includes(r.formattedNumber))
                            }
                            onChange={(e) => {
                              const validPhones = filteredCheckerResults
                                .filter((r) => r.isValid)
                                .map((r) => r.formattedNumber);
                              if (e.target.checked) {
                                setCheckerSelectedPhones((prev) => Array.from(new Set([...prev, ...validPhones])));
                              } else {
                                setCheckerSelectedPhones((prev) => prev.filter((p) => !validPhones.includes(p)));
                              }
                            }}
                            className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500"
                          />
                        </th>
                        <th className="py-2.5 px-3">Number</th>
                        <th className="py-2.5 px-3">Country</th>
                        <th className="py-2.5 px-3">Telegram Status</th>
                        <th className="py-2.5 px-3">Telegram Handle / Name / UID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60">
                      {filteredCheckerResults.map((r, i) => {
                        const isChecked = checkerSelectedPhones.includes(r.formattedNumber);
                        return (
                          <tr key={i} className="hover:bg-neutral-50/50 dark:hover:bg-neutral-900/40">
                            <td className="py-2 px-3">
                              <input
                                type="checkbox"
                                disabled={!r.isValid}
                                checked={isChecked}
                                onChange={(e) => {
                                  if (e.target.checked) {
                                    setCheckerSelectedPhones((prev) =>
                                      prev.includes(r.formattedNumber) ? prev : [...prev, r.formattedNumber]
                                    );
                                  } else {
                                    setCheckerSelectedPhones((prev) =>
                                      prev.filter((p) => p !== r.formattedNumber)
                                    );
                                  }
                                }}
                                className="rounded border-neutral-300 text-sky-600 focus:ring-sky-500 disabled:opacity-40"
                              />
                            </td>
                            <td className="py-2 px-3 font-mono font-medium">{r.formattedNumber}</td>
                            <td className="py-2 px-3 uppercase text-neutral-500">{r.countryCode || 'N/A'}</td>
                            <td className="py-2 px-3">
                              {r.hasTelegram ? (
                                <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 flex items-center gap-1 w-max">
                                  <CheckCircle2 className="w-3 h-3" />
                                  <span>Active</span>
                                </span>
                              ) : !r.isValid ? (
                                <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-amber-100 dark:bg-amber-950 text-amber-700 dark:text-amber-300">
                                  Invalid Format
                                </span>
                              ) : r.status === 'unverified' ? (
                                <div className="space-y-0.5">
                                  <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-sky-100 dark:bg-sky-950 text-sky-700 dark:text-sky-300 inline-block">
                                    Unverified (MTProto Offline)
                                  </span>
                                  {r.error && (
                                    <div className="text-[10px] text-amber-600 dark:text-amber-400 max-w-xs truncate" title={r.error}>
                                      {r.error}
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-neutral-100 dark:bg-neutral-800 text-neutral-400">
                                  Unregistered
                                </span>
                              )}
                            </td>
                            <td className="py-2 px-3 font-mono text-[11px] text-sky-600">
                              <div className="flex flex-col">
                                <span>
                                  {r.telegramUsername ? `@${r.telegramUsername}` : r.telegramUid || '—'}
                                </span>
                                {r.profileName && (
                                  <span className="text-[10px] font-sans text-neutral-500 dark:text-neutral-400">
                                    {r.profileName}
                                  </span>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== SUB-TAB 4: CAMPAIGN DISPATCH ==================== */}
      {activeSubTab === 'campaign' && (
        <div className="space-y-4">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-5 shadow-sm space-y-4">
            <div>
              <h2 className="text-base font-bold text-neutral-900 dark:text-white flex items-center gap-2">
                <Zap className="w-4 h-4 text-sky-500" />
                <span>Launch Campaign to Contacts</span>
              </h2>
              <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-1">
                Select target group, customize message template with dynamic variables, and launch your campaign.
              </p>
            </div>

            <form onSubmit={handleLaunchCampaignSubmit} className="space-y-4 max-w-2xl">
              <div>
                <label className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
                  Campaign Name:
                </label>
                <input
                  type="text"
                  value={campaignName}
                  onChange={(e) => setCampaignName(e.target.value)}
                  className="w-full mt-1 px-3 py-2 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500"
                  required
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
                  Target Audience:
                </label>
                {campaignSelectedOnlyIds && campaignSelectedOnlyIds.length > 0 ? (
                  <div className="mt-1 px-3 py-2 rounded-lg border border-sky-300 dark:border-sky-800 bg-sky-50 dark:bg-sky-950/40 flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-sky-800 dark:text-sky-200">
                      Targeting {campaignSelectedOnlyIds.length} Selected Contact(s) from Directory
                    </span>
                    <button
                      type="button"
                      onClick={() => setCampaignSelectedOnlyIds(null)}
                      className="text-[11px] text-sky-600 dark:text-sky-400 underline"
                    >
                      Switch to Group
                    </button>
                  </div>
                ) : (
                  <select
                    value={campaignTargetGroup}
                    onChange={(e) => {
                      setCampaignTargetGroup(e.target.value);
                      setCampaignLaunchError(null);
                    }}
                    className="w-full mt-1 px-3 py-2 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500"
                  >
                    <option value="all">All Contacts</option>
                    {groups.map((g) => (
                      <option key={g.id} value={g.name}>{g.name}</option>
                    ))}
                  </select>
                )}
                <div className="mt-1.5 flex items-center justify-between text-[11px] px-2.5 py-1.5 rounded-lg border border-emerald-200 dark:border-emerald-900/50 bg-emerald-50/60 dark:bg-emerald-950/20">
                  <span className="text-emerald-700 dark:text-emerald-300 font-medium">
                    Opt-In Eligible: <strong className="tabular-nums">{campaignEligible.length}</strong>
                  </span>
                  <span className="text-amber-700 dark:text-amber-400 tabular-nums">
                    Auto-Suppressed (Opt-Out): <strong>{campaignSuppressedCount}</strong>
                  </span>
                </div>
              </div>

              <div>
                <label className="text-xs font-semibold text-neutral-700 dark:text-neutral-300 flex items-center justify-between">
                  <span>Message Body:</span>
                  <span className="text-[10px] text-sky-600 font-mono">
                    Tags: {'{{name}}'}, {'{{phone}}'}, {'{{company}}'}
                  </span>
                </label>
                <textarea
                  rows={4}
                  value={campaignMessage}
                  onChange={(e) => setCampaignMessage(e.target.value)}
                  className="w-full mt-1 p-3 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 text-neutral-900 dark:text-white focus:outline-none focus:ring-1 focus:ring-sky-500"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
                    Speed (msg/sec):
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    value={campaignRate}
                    onChange={(e) => setCampaignRate(Number(e.target.value))}
                    className="w-full mt-1 px-3 py-2 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950"
                  />
                </div>
                <div className="flex flex-col justify-end">
                  <div className="text-[11px] text-neutral-500 bg-sky-50 dark:bg-sky-950/40 p-2 rounded-lg border border-sky-200 dark:border-sky-800">
                    Dedicated MTProto Pool + Opt-Out Footer Active.
                  </div>
                </div>
              </div>

              {campaignLaunchError && (
                <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/50 border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{campaignLaunchError}</span>
                </div>
              )}

              {campaignLaunchedSuccess && (
                <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-300 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300 text-xs flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  <span>
                    Campaign launched for {campaignEligible.length} opted-in contact(s)! Live progress tracking active in Campaigns tab.
                  </span>
                </div>
              )}

              <button
                type="submit"
                disabled={currentUser.role === 'viewer'}
                className="px-5 py-2.5 rounded-lg text-xs font-bold bg-sky-600 text-white hover:bg-sky-500 disabled:opacity-40 flex items-center gap-2 shadow-sm shadow-sky-600/20"
              >
                <Zap className="w-4 h-4" />
                <span>Launch Broadcast Now</span>
              </button>
            </form>
          </div>
        </div>
      )}

      {/* ==================== ADD CONTACT MODAL ==================== */}
      {isAddModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-6 max-w-md w-full shadow-2xl space-y-4">
            <h3 className="text-base font-bold text-neutral-900 dark:text-white">
              Add New Contact
            </h3>

            <form onSubmit={handleCreateContactSubmit} className="space-y-3">
              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Full Name:
                </label>
                <input
                  type="text"
                  required
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                  className="w-full mt-1 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950"
                />
              </div>

              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Phone Number (Local or International):
                </label>
                <div className="flex gap-1.5 mt-1">
                  <select
                    value={defaultCountryCode}
                    onChange={(e) => handleCountryCodeChange(e.target.value)}
                    className="w-24 px-2 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 font-mono"
                  >
                    <option value="">Intl</option>
                    {COUNTRY_DIAL_CODES.map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.code}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    required
                    value={formPhone}
                    onChange={(e) => {
                      setFormPhone(e.target.value);
                      setFormPhoneError(null);
                    }}
                    placeholder="01712345678 or +8801712345678"
                    className="flex-1 min-w-0 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 font-mono"
                  />
                </div>
                {formPhoneError && (
                  <p className="text-[11px] text-rose-500 mt-1">{formPhoneError}</p>
                )}
              </div>

              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Group:
                </label>
                <select
                  value={formGroup}
                  onChange={(e) => setFormGroup(e.target.value)}
                  className="w-full mt-1 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950"
                >
                  {groups.map((g) => (
                    <option key={g.id} value={g.name}>{g.name}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Telegram Handle:
                </label>
                <input
                  type="text"
                  value={formTelegram}
                  onChange={(e) => setFormTelegram(e.target.value)}
                  placeholder="@username"
                  className="w-full mt-1 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 font-mono"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-neutral-100 dark:border-neutral-800">
                <button
                  type="button"
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium text-neutral-600 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500"
                >
                  Save Contact
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================== CREATE GROUP MODAL ==================== */}
      {isNewGroupModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl p-6 max-w-md w-full shadow-2xl space-y-4">
            <h3 className="text-base font-bold text-neutral-900 dark:text-white">
              Create Contact Group
            </h3>

            <form onSubmit={handleCreateGroup} className="space-y-3">
              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Group Name:
                </label>
                <input
                  type="text"
                  required
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder="e.g. Wholesale Enterprise Clients"
                  className="w-full mt-1 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950"
                />
              </div>

              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Description:
                </label>
                <input
                  type="text"
                  value={newGroupDesc}
                  onChange={(e) => setNewGroupDesc(e.target.value)}
                  placeholder="e.g. Regular buyers for bulk updates"
                  className="w-full mt-1 px-3 py-1.5 text-xs rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950"
                />
              </div>

              <div>
                <label className="text-xs font-medium text-neutral-600 dark:text-neutral-400">
                  Color:
                </label>
                <div className="flex items-center gap-3 mt-1">
                  {['#3b82f6', '#10b981', '#8b5cf6', '#f59e0b', '#ec4899', '#06b6d4'].map((col) => (
                    <button
                      key={col}
                      type="button"
                      onClick={() => setNewGroupColor(col)}
                      className={`w-6 h-6 rounded-full border-2 ${newGroupColor === col ? 'border-black dark:border-white scale-110' : 'border-transparent'}`}
                      style={{ backgroundColor: col }}
                    />
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-neutral-100 dark:border-neutral-800">
                <button
                  type="button"
                  onClick={() => setIsNewGroupModalOpen(false)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium text-neutral-600 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-sky-600 text-white hover:bg-sky-500"
                >
                  Create Group
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================== SMART CSV / EXCEL INGESTION & OPT-IN COMPLIANCE MODAL ==================== */}
      {isImportModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl p-6 max-w-2xl w-full shadow-2xl space-y-4 my-8">
            <div className="flex items-center justify-between pb-3 border-b border-neutral-100 dark:border-neutral-800">
              <div>
                <h3 className="text-base font-bold text-neutral-900 dark:text-white flex items-center gap-2">
                  <FileSpreadsheet className="w-4 h-4 text-emerald-500" />
                  <span>CSV / Excel Import &amp; Compliance Merge</span>
                </h3>
                <p className="text-xs text-neutral-500 mt-0.5">
                  E.164 normalization, merge into existing CRM contacts, and strict Opt-In / Opt-Out enforcement.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIsImportModalOpen(false)}
                className="text-neutral-400 hover:text-neutral-200 text-sm"
              >
                ✕
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-semibold text-neutral-700 dark:text-neutral-300 mb-1">
                  Default Consent Policy (when CSV omits consent column):
                </label>
                <select
                  value={importDefaultOptIn}
                  onChange={(e) => setImportDefaultOptIn(e.target.value as OptInStatus)}
                  className="w-full text-xs px-3 py-2 rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950"
                >
                  <option value="explicit_opt_in">Explicit Opt-In (Verified Consent Lead)</option>
                  <option value="implicit_opt_in">Implicit Opt-In (Send Opt-Out Notice)</option>
                  <option value="opted_out">Opted-Out (Suppress Broadcasts)</option>
                </select>
              </div>

              <div className="flex flex-col justify-end">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleDownloadSampleCSV}
                    className="flex-1 px-3 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 flex items-center justify-center gap-1.5 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5 text-sky-500" />
                    <span>Sample .csv</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadSampleExcel}
                    className="flex-1 px-3 py-2 text-xs font-medium rounded-lg border border-neutral-200 dark:border-neutral-700 hover:bg-neutral-50 dark:hover:bg-neutral-800 flex items-center justify-center gap-1.5 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Sample .xlsx</span>
                  </button>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-semibold text-neutral-700 dark:text-neutral-300 mb-1">
                  Default Country Dial Code (for local CSV numbers):
                </label>
                <select
                  value={defaultCountryCode}
                  onChange={(e) => handleCountryCodeChange(e.target.value)}
                  className="w-full text-xs px-3 py-2 rounded-lg border border-neutral-200 dark:border-neutral-700 bg-neutral-50 dark:bg-neutral-950 font-mono"
                >
                  <option value="">International Only (+ / 00)</option>
                  {COUNTRY_DIAL_CODES.map((c) => (
                    <option key={c.code} value={c.code}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex flex-col justify-end">
                <label className="flex items-center gap-2 text-xs text-neutral-700 dark:text-neutral-300 p-2 rounded-lg border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950">
                  <input
                    type="checkbox"
                    checked={importRunMtprotoCheck}
                    onChange={(e) => setImportRunMtprotoCheck(e.target.checked)}
                    className="accent-sky-600"
                  />
                  <span>
                    Verify Telegram registration via MTProto on import
                  </span>
                </label>
              </div>
            </div>

            <div>
              <input
                type="file"
                accept=".csv,.xlsx,.xls"
                onChange={handleSpreadsheetUpload}
                className="w-full text-xs p-3 rounded-lg border border-dashed border-sky-400 bg-sky-50/40 dark:bg-sky-950/20 cursor-pointer"
              />
              <p className="text-[11px] text-neutral-400 mt-1">
                Supports <span className="font-mono">.csv</span>, <span className="font-mono">.xlsx</span>, and <span className="font-mono">.xls</span>. Existing opted-out/DNC contacts are never re-opted-in by CSV re-imports.
              </p>
            </div>

            {importError && (
              <div className="p-3 rounded-lg border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 text-xs flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{importError}</span>
              </div>
            )}

            {importSummary && (
              <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-950 space-y-3 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-center">
                  <div className="p-2 rounded bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800">
                    <div className="text-[10px] text-neutral-400">Total Rows</div>
                    <div className="font-bold tabular-nums">{importSummary.totalRows}</div>
                  </div>
                  <div className="p-2 rounded bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800">
                    <div className="text-[10px] text-neutral-400">Valid New</div>
                    <div className="font-bold tabular-nums text-emerald-600">{importSummary.validNew}</div>
                  </div>
                  <div className="p-2 rounded bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800">
                    <div className="text-[10px] text-neutral-400">Existing Merge</div>
                    <div className="font-bold tabular-nums text-sky-600">{importSummary.mergedExisting}</div>
                  </div>
                  <div className="p-2 rounded bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800">
                    <div className="text-[10px] text-neutral-400">Opt-Out Enforced</div>
                    <div className="font-bold tabular-nums text-rose-600">{importSummary.optOutPreserved}</div>
                  </div>
                  <div className="p-2 rounded bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800">
                    <div className="text-[10px] text-neutral-400">CSV Duplicates</div>
                    <div className="font-bold tabular-nums text-amber-600">{importSummary.duplicatesSkipped}</div>
                  </div>
                </div>

                {csvPreviewRows.length > 0 && (
                  <div className="max-h-36 overflow-y-auto border border-neutral-200 dark:border-neutral-800 rounded-lg bg-white dark:bg-neutral-900">
                    <table className="w-full text-left text-[11px]">
                      <thead className="bg-neutral-100 dark:bg-neutral-800/80 text-neutral-500">
                        <tr>
                          <th className="py-1.5 px-2.5">Name</th>
                          <th className="py-1.5 px-2.5">Phone (E.164)</th>
                          <th className="py-1.5 px-2.5">Action</th>
                          <th className="py-1.5 px-2.5">Compliance</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60">
                        {csvPreviewRows.slice(0, 6).map((r, idx) => (
                          <tr key={idx}>
                            <td className="py-1.5 px-2.5 font-medium truncate max-w-[130px]">{r.name}</td>
                            <td className="py-1.5 px-2.5 font-mono tabular-nums">{r.phoneNumber}</td>
                            <td className="py-1.5 px-2.5">
                              <span className={r.isExistingMerge ? 'text-sky-600 font-semibold' : 'text-emerald-600 font-semibold'}>
                                {r.isExistingMerge ? 'Merge Existing' : 'New Contact'}
                              </span>
                            </td>
                            <td className="py-1.5 px-2.5">
                              <span
                                className={
                                  r.optInStatus === 'opted_out' || r.optInStatus === 'dnc_suppressed'
                                    ? 'text-rose-600 font-semibold'
                                    : r.optInStatus === 'implicit_opt_in'
                                    ? 'text-amber-600'
                                    : 'text-emerald-600'
                                }
                              >
                                {r.complianceAction === 'opt_out_preserved'
                                  ? 'Opt-Out Preserved'
                                  : r.complianceAction === 'opt_out_applied'
                                  ? 'Opt-Out Applied'
                                  : r.optInStatus === 'opted_out'
                                  ? 'Opted-Out'
                                  : r.optInStatus === 'dnc_suppressed'
                                  ? 'DNC Suppressed'
                                  : r.optInStatus === 'implicit_opt_in'
                                  ? 'Implicit Opt-In'
                                  : 'Explicit Opt-In'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {importSummary.detectedVariables.length > 0 && (
                  <div className="text-[11px] text-neutral-600 dark:text-neutral-300">
                    Detected Campaign Variables:{' '}
                    <span className="font-mono text-sky-600 dark:text-sky-400">
                      {importSummary.detectedVariables.map((v) => `{{${v}}}`).join(', ')}
                    </span>
                  </div>
                )}

                <div>
                  <label className="block text-xs font-semibold text-neutral-700 dark:text-neutral-300 mb-1">
                    Save as Reusable Audience List Name:
                  </label>
                  <input
                    type="text"
                    value={importAudienceName}
                    onChange={(e) => setImportAudienceName(e.target.value)}
                    className="w-full text-xs px-3 py-1.5 rounded-lg border border-neutral-200 dark:border-neutral-700 bg-white dark:bg-neutral-900"
                  />
                </div>
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-neutral-100 dark:border-neutral-800">
              <button
                type="button"
                onClick={() => setIsImportModalOpen(false)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium text-neutral-600 hover:bg-neutral-100 dark:hover:bg-neutral-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={importing || csvPreviewRows.length === 0}
                onClick={handleConfirmImport}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-40 whitespace-nowrap"
              >
                {importing ? 'Processing...' : `Import & Merge ${csvPreviewRows.length} Contacts`}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== DELETE ALL CONTACTS CONFIRMATION MODAL ==================== */}
      {isDeleteAllModalOpen && onDeleteAllContacts && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-full bg-rose-100 dark:bg-rose-950/60 text-rose-600 dark:text-rose-400 flex items-center justify-center shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-neutral-900 dark:text-white">
                  Delete All Contacts ({contacts.length})?
                </h3>
                <p className="text-xs text-neutral-500 dark:text-neutral-400 mt-0.5">
                  This clears all processed contacts and synced conversation threads from the shared workspace. You can import new contacts anytime.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-neutral-100 dark:border-neutral-800">
              <button
                type="button"
                onClick={() => setIsDeleteAllModalOpen(false)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium text-neutral-600 dark:text-neutral-300 hover:bg-neutral-100 dark:hover:bg-neutral-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  onDeleteAllContacts();
                  setSelectedContactIds([]);
                  setIsDeleteAllModalOpen(false);
                  setAudienceSavedToast('All contacts deleted after processing.');
                  setTimeout(() => setAudienceSavedToast(null), 4000);
                }}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white"
              >
                Confirm Delete All
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
