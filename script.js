(() => {
  'use strict';

  const STORE_KEY = 'cybershield.workspace.v1';
  let MAX_FILE_BYTES = 25 * 1024 * 1024;
  let MAX_LOG_BYTES = 2 * 1024 * 1024;
  const severities = ['critical', 'high', 'medium', 'low'];
  const defaultSettings = () => ({
    general: { workspaceName: 'CyberShield Pro', operatorLabel: 'Local operator', landingView: 'dashboard' },
    users: [],
    rolePermissions: [
      { role: 'Administrator' },
      { role: 'Analyst' },
      { role: 'Responder' },
      { role: 'Viewer' }
    ],
    accessPolicy: {
      Administrator: { view: true, analyze: true, records: true, configure: true, export: true },
      Analyst: { view: true, analyze: true, records: true, configure: false, export: true },
      Responder: { view: true, analyze: true, records: true, configure: false, export: true },
      Viewer: { view: true, analyze: false, records: false, configure: false, export: false }
    },
    passwordPolicy: { minLength: 14, uppercase: true, lowercase: true, number: true, symbol: true, history: 5, maxAgeDays: 0, lockoutAttempts: 5, lockoutMinutes: 15 },
    mfaPolicy: { admin: true, analyst: true, responder: true, viewer: false, authenticator: true, securityKey: true, recoveryCodes: true },
    sessionPolicy: { idleMinutes: 30, maxHours: 12 },
    notifications: { inAppAlerts: true, minSeverity: 'medium' },
    detection: { authThreshold: 5, windowMinutes: 10 },
    account: { displayName: 'Local operator', email: '' },
    security: { redactAuditIdentifiers: false },
    scan: { fileLimitMb: 25, logLimitMb: 2 },
    system: { dateTimeMode: 'local', compactLayout: false },
    apiIntegrations: [],
    backendBaseUrl: ''
  });

  function normalizeSettings(value = {}) {
    const defaults = defaultSettings();
    const stored = value && typeof value === 'object' ? value : {};

    return {
      ...defaults,
      ...stored,
      general: { ...defaults.general, ...(stored.general || {}), landingView: 'dashboard' },
      users: Array.isArray(stored.users) ? stored.users.filter((user) => user && typeof user === 'object' && !Array.isArray(user)) : [],
      rolePermissions: defaults.rolePermissions.map((role) => ({ role: role.role })),
      accessPolicy: Object.fromEntries(Object.entries(defaults.accessPolicy).map(([role, scopes]) => [role, Object.fromEntries(Object.keys(scopes).map((scope) => [scope, Boolean(stored.accessPolicy?.[role]?.[scope] ?? scopes[scope])]))])),
      passwordPolicy: { ...defaults.passwordPolicy, ...(stored.passwordPolicy || {}) },
      mfaPolicy: { ...defaults.mfaPolicy, ...(stored.mfaPolicy || {}) },
      sessionPolicy: {
        idleMinutes: Math.max(5, Math.min(480, Number(stored.sessionPolicy?.idleMinutes) || defaults.sessionPolicy.idleMinutes)),
        maxHours: Math.max(1, Math.min(168, Number(stored.sessionPolicy?.maxHours) || defaults.sessionPolicy.maxHours))
      },
      notifications: { ...defaults.notifications, ...(stored.notifications || {}), minSeverity: severities.includes(stored.notifications?.minSeverity) ? stored.notifications.minSeverity : defaults.notifications.minSeverity },
      detection: { ...defaults.detection, ...(stored.detection || {}) },
      account: { ...defaults.account, ...(stored.account || {}), displayName: stored.account?.displayName || stored.general?.operatorLabel || defaults.account.displayName },
      security: { ...defaults.security, ...(stored.security || {}), redactAuditIdentifiers: Boolean(stored.security?.redactAuditIdentifiers) },
      scan: {
        fileLimitMb: [5, 10, 25, 50].includes(Number(stored.scan?.fileLimitMb)) ? Number(stored.scan.fileLimitMb) : defaults.scan.fileLimitMb,
        logLimitMb: [1, 2, 4].includes(Number(stored.scan?.logLimitMb)) ? Number(stored.scan.logLimitMb) : defaults.scan.logLimitMb
      },
      system: { ...defaults.system, ...(stored.system || {}), dateTimeMode: stored.system?.dateTimeMode === 'utc' ? 'utc' : 'local', compactLayout: Boolean(stored.system?.compactLayout) },
      apiIntegrations: Array.isArray(stored.apiIntegrations) ? stored.apiIntegrations.filter((item) => item && typeof item === 'object' && !Array.isArray(item)) : [],
      backendBaseUrl: String(stored.backendBaseUrl || '').trim().replace(/\/$/, '')
    };
  }

  const emptyState = () => ({ events: [], observations: [], incidents: [], assets: [], vulnerabilities: [], indicators: [], activity: [], playbooks: [], automationRuns: [], forensicEvidence: [], forensicLedger: [], settings: defaultSettings() });
  let workspaceStorageStatus = 'Browser storage ready';
  let state = loadState();
  let backendStatus = { state: 'local', message: 'Backend is not connected. Local browser tools remain available.', providers: [], aiProviders: [], services: { node: 'not-connected', python: 'not-connected', php: 'not-connected', mysql: 'not-connected' } };
  const BACKEND_TOKEN_KEY = 'cybershield.backend.session-token';
  let toastTimer;
  let dialogKind = '';
  let dialogRecordId = '';
  const threatRuns = { attack: null, suspicious: null, data: null, file: null, phishingData: null };
  const phishingRuns = { fakeSite: null, email: null, url: null, data: null };
  let lastFileHashReport = null;
  let lastVulnerabilityScan = [];
  const vulnerabilityStatuses = ['open', 'triaging', 'patch planned', 'patch in progress', 'remediated', 'accepted'];
  let lastIncidentCandidates = [];
  const incidentStatuses = ['open', 'triaging', 'investigating', 'contained', 'recovering', 'resolved'];
  const incidentContainmentStages = ['not started', 'in progress', 'completed'];
  const incidentRemovalStages = ['not started', 'in progress', 'removed / verified'];
  const incidentRecoveryStages = ['not started', 'in progress', 'validation', 'recovered'];
  const assetTypes = ['Endpoint', 'Server', 'Network device', 'Cloud resource', 'Application', 'Other'];
  const assetLifecycles = ['discovered', 'active', 'maintenance', 'retired'];
  const assetMonitoringStates = ['monitored', 'attention', 'offline', 'unknown'];
  const intelTypes = ['SHA-256', 'MD5', 'Domain', 'IPv4', 'IPv6', 'URL', 'CVE', 'Malware family', 'Threat actor', 'Other'];
  const intelCategories = ['IOC', 'Malware intelligence', 'Threat actor', 'CVE', 'Other'];
  let lastAssetCandidates = [];
  let lastIntelCandidates = [];

  function loadState() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      const saved = JSON.parse(raw || 'null');
      if (raw) workspaceStorageStatus = 'Saved in browser';
      const loaded = { ...emptyState(), ...(saved && typeof saved === 'object' ? saved : {}) };
      delete loaded.ruleState;
      for (const key of ['playbooks', 'automationRuns', 'forensicEvidence', 'forensicLedger']) {
        if (!Array.isArray(loaded[key])) loaded[key] = [];
      }
      loaded.settings = normalizeSettings(loaded.settings);
      return loaded;
    } catch {
      workspaceStorageStatus = 'Save unavailable';
      return emptyState();
    }
  }

  function persist() {

    state.updatedAt = timestamp();
    let saved = true;
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(state));
    } catch {
      saved = false;
      toast('Changes are only in memory. Browser storage is full or disabled. Export a backup before leaving.', true);
    }
    workspaceStorageStatus = saved ? 'Saved in browser' : 'Save unavailable';
    renderAll();
    return saved;
  }

  function backendToken() {
    try { return sessionStorage.getItem(BACKEND_TOKEN_KEY) || ''; }
    catch { return ''; }
  }

  function setBackendStatus(status, message, providers = [], services = null, aiProviders = backendStatus.aiProviders || []) {
    const fallbackServices = status === 'checking'
      ? { node: 'checking', python: 'checking', php: 'checking', mysql: 'checking' }
      : status === 'connected'
        ? backendStatus.services
        : { node: 'unavailable', python: 'unavailable', php: 'unavailable', mysql: 'unavailable' };
    backendStatus = { state: status, message, providers: Array.isArray(providers) ? providers : [], aiProviders: Array.isArray(aiProviders) ? aiProviders : [], services: services || fallbackServices };
    renderBackendStatus();
  }

  function renderBackendStatus() {
    const panel = document.querySelector('#settings-api-list');
    const badge = document.querySelector('#backend-status-badge');
    const topBadge = document.querySelector('#connection-pill');
    const providerBadges = ['#provider-coverage-badge', '#url-provider-coverage', '#hash-provider-coverage']
      .map((selector) => document.querySelector(selector)).filter(Boolean);
    if (panel) {
      panel.textContent = backendStatus.message;
      panel.dataset.state = backendStatus.state;
    }
    if (badge) {
      badge.textContent = backendStatus.state === 'connected' ? 'CONNECTED' : backendStatus.state === 'error' ? 'CHECK FAILED' : state.settings.backendBaseUrl ? 'TOKEN REQUIRED' : 'LOCAL ONLY';
      badge.dataset.state = backendStatus.state;
    }
    if (topBadge) {
      const label = backendStatus.state === 'connected' ? 'BACKEND CONNECTED' : 'LOCAL WORKSPACE';
      topBadge.innerHTML = `<i></i> ${label}`;
    }
    const providerLabel = backendStatus.state !== 'connected'
      ? 'BACKEND REQUIRED'
      : backendStatus.providers.length ? `${backendStatus.providers.length} PROVIDER${backendStatus.providers.length === 1 ? '' : 'S'} CONFIGURED` : 'NO PROVIDERS CONFIGURED';
    for (const providerBadge of providerBadges) providerBadge.textContent = providerLabel;
    const aiBadge = document.querySelector('#ai-provider-status');
    if (aiBadge) {
      const configured = backendStatus.aiProviders || [];
      aiBadge.textContent = backendStatus.state !== 'connected' ? 'BACKEND REQUIRED' : configured.length ? configured.map((name) => name.toUpperCase()).join(' + ') + ' READY' : 'AI KEYS NOT CONFIGURED';
    }

    const serviceLabels = { online: 'Online', ready: 'Ready', checking: 'Checking', unavailable: 'Unavailable', 'not-connected': 'Not connected' };
    for (const key of ['node', 'python', 'php', 'mysql']) {
      const service = document.querySelector(`#stack-service-${key}`);
      if (!service) continue;
      const status = backendStatus.services?.[key] || 'not-connected';
      service.textContent = serviceLabels[status] || 'Unknown';
      service.closest('.stack-service')?.setAttribute('data-state', status);
    }

    const dashboardNote = document.querySelector('#dashboard-backend-note');
    if (dashboardNote) {
      dashboardNote.textContent = backendStatus.state === 'connected'
        ? `Node.js gateway connected. Python analyzer: ${serviceLabels[backendStatus.services.python] || 'Unknown'}; PHP data API: ${serviceLabels[backendStatus.services.php] || 'Unknown'}; MySQL: ${serviceLabels[backendStatus.services.mysql] || 'Unknown'}. Workspace sync is manual; no background device or network monitoring runs.`
        : 'Provider lookups and server storage are unavailable until a backend is connected. No background monitoring runs.';
    }
  }

  async function backendRequest(path, options = {}) {
    const baseUrl = state.settings.backendBaseUrl;
    const token = backendToken();
    if (!baseUrl) throw new Error('Set the backend URL in Settings first.');
    if (!token) throw new Error('Paste the session API token in Settings and connect again.');
    const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(`${baseUrl}${path}`, {
      method: options.method || 'GET',
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.timeout(options.timeoutMs || 12000)
    });
    let payload = {};
    try { payload = await response.json(); } catch { payload = {}; }
    if (!response.ok) throw new Error(payload.error || `Backend returned HTTP ${response.status}.`);
    return payload;
  }

  async function checkBackendConnection() {
    setBackendStatus('checking', 'Checking authenticated backend health…');
    try {
      const health = await backendRequest('/api/v1/health');
      const providers = Array.isArray(health.providers) ? health.providers : [];
      const aiProviders = Array.isArray(health.ai_providers) ? health.ai_providers : [];
      const storage = health.storage?.status === 'ok' ? 'MySQL connected' : 'MySQL unavailable';
      const analyzer = health.analyzer?.status === 'ok' ? 'Python analyzer ready' : 'Python analyzer unavailable';
      const providerSummary = providers.length ? `${providers.length} provider key${providers.length === 1 ? '' : 's'} configured` : 'no external provider keys configured';
      const services = {
        node: 'online',
        python: health.analyzer?.status === 'ok' ? 'online' : 'unavailable',
        php: health.storage?.status === 'ok' ? 'online' : 'unavailable',
        mysql: health.storage?.status === 'ok' ? 'online' : 'unavailable'
      };
      setBackendStatus('connected', `Connected to ${state.settings.backendBaseUrl}. ${storage}; ${analyzer}; ${providerSummary}.`, providers, services, aiProviders);
    } catch (error) {
      setBackendStatus('error', error.message || 'Backend health check failed.');
      throw error;
    }
  }

  async function connectBackend(event) {
    event.preventDefault();
    const target = event.currentTarget;
    const endpointText = value(target, 'endpoint').trim();
    const token = value(target, 'token').trim();
    let endpoint;
    try {
      const parsed = new URL(endpointText);
      const localHttp = parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
      if ((!localHttp && parsed.protocol !== 'https:') || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) throw new Error('Use an HTTPS backend origin, or HTTP on localhost without a path.');
      endpoint = parsed.href.replace(/\/$/, '');
    } catch (error) {
      setBackendStatus('error', error.message || 'Enter a valid backend URL.');
      return;
    }
    if (token.length < 32) return setBackendStatus('error', 'The session API token must contain at least 32 characters.');
    try { sessionStorage.setItem(BACKEND_TOKEN_KEY, token); }
    catch { return setBackendStatus('error', 'Session storage is unavailable; the API token cannot be kept safely in this tab.'); }
    state.settings.backendBaseUrl = endpoint;
    target.elements.namedItem('token').value = '';
    persist();
    try {
      await checkBackendConnection();
      logActivity('settings.backend.connect');
      persist();
      toast('Backend connected for this browser tab.');
    } catch (error) {
      toast(error.message || 'Backend connection failed.', true);
    }
  }

  async function uploadWorkspace() {
    if (!confirm('Upload the complete workspace snapshot to this backend? It includes events, alerts, incidents, assets, vulnerabilities, indicators, activity, and local profile/user-register settings.')) return;
    try {
      const result = await backendRequest('/api/v1/workspace', { method: 'PUT', body: { workspace: state } });
      setBackendStatus('connected', `Workspace snapshot uploaded. Server version ${result.version || 'saved'} · ${result.updated_at || 'time unavailable'}.`, backendStatus.providers);
      logActivity('settings.backend.workspace-upload');
      persist();
      toast('Workspace snapshot uploaded to the configured backend.');
    } catch (error) {
      setBackendStatus('error', error.message || 'Workspace upload failed.');
      toast(error.message || 'Workspace upload failed.', true);
    }
  }

  async function restoreWorkspace() {
    if (!confirm('Replace this browser’s complete workspace with the server snapshot? Export a backup first if you need the current browser data.')) return;
    try {
      const result = await backendRequest('/api/v1/workspace');
      if (!result.workspace || typeof result.workspace !== 'object') throw new Error('The backend returned no valid workspace snapshot.');
      const incoming = result.workspace;
      state = { ...emptyState(), ...incoming, settings: normalizeSettings(incoming.settings) };
      applyDetectionDefaults();
      applyScanDefaults();
      persist();
      setBackendStatus('connected', `Server workspace restored · version ${result.version || 'unknown'}.`, backendStatus.providers);
      toast('Server workspace restored in this browser.');
    } catch (error) {
      setBackendStatus('error', error.message || 'Workspace restore failed.');
      toast(error.message || 'Workspace restore failed.', true);
    }
  }

  function disconnectBackend() {
    try { sessionStorage.removeItem(BACKEND_TOKEN_KEY); } catch { /* Session token is already unavailable. */ }
    setBackendStatus('local', state.settings.backendBaseUrl ? 'Backend URL is saved, but this tab has no active token.' : 'Backend is not connected. Local browser tools remain available.');
    toast('Backend disconnected from this browser tab.');
  }

  async function requestProviderLookup(type, indicator, output) {
    if (!output) return;
    output.textContent = 'Checking configured providers…';
    try {
      const result = await backendRequest('/api/v1/lookup', { method: 'POST', body: { type, value: indicator } });
      const providers = Array.isArray(result.results) ? result.results : [];
      const title = result.verdict === 'malicious' ? 'Provider match requires review' : result.verdict === 'no_match' ? 'No match from the configured providers' : 'Inconclusive provider coverage';
      const rows = providers.length
        ? `<ul>${providers.map((provider) => `<li><strong>${escapeHTML(provider.name || 'Provider')}</strong>: ${escapeHTML(provider.status || 'unknown')} — ${escapeHTML(provider.detail || '')}</li>`).join('')}</ul>`
        : '<p>No provider returned a result.</p>';
      output.innerHTML = `<div class="result-title">${escapeHTML(title)}</div><p>${escapeHTML(result.summary || 'Review provider coverage and timestamps before making a decision.')}</p>${rows}<small>Checked ${escapeHTML(result.checked_at || timestamp())}. A no-match result does not establish safety.</small>`;
    } catch (error) {
      output.textContent = error.message || 'Provider lookup failed.';
    }
  }

  async function runProviderLookup(event) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const type = formElement.dataset.providerType || value(formElement, 'type');
    const indicator = value(formElement, 'value').trim();
    const output = document.querySelector(`#${formElement.dataset.providerOutput || 'provider-lookup-result'}`);
    await requestProviderLookup(type, indicator, output);
  }

  async function runIpProviderLookup() {
    const indicator = document.querySelector('#reputation-address')?.value.trim() || '';
    await requestProviderLookup('ip', indicator, document.querySelector('#ip-provider-result'));
  }

  async function runAIReview() {
    const output = document.querySelector('#ai-review-result');
    const button = document.querySelector('[data-action="ai-review"]');
    const evidence = document.querySelector('#ai-evidence-input')?.value || '';
    const providers = ['gemini', 'claude'].filter((name) => document.querySelector(`#ai-use-${name}`)?.checked);
    if (!evidence.trim()) { output.textContent = 'Add a short, authorized, redacted evidence excerpt first.'; return; }
    if (!providers.length) { output.textContent = 'Select Gemini, Claude, or both.'; return; }
    if (!document.querySelector('#ai-data-consent')?.checked) { output.textContent = 'Confirm the data-sharing notice before sending this evidence.'; return; }
    if (evidence.length > 12000) { output.textContent = 'Evidence exceeds the 12,000-character limit.'; return; }
    button.disabled = true;
    output.textContent = 'Sending the confirmed evidence to selected provider(s)…';
    try {
      const result = await backendRequest('/api/v1/ai/analyze', {
        method: 'POST', timeoutMs: 65000,
        body: { category: document.querySelector('#ai-evidence-category').value, evidence, providers, data_share_confirmed: true }
      });
      const rows = Array.isArray(result.results) ? result.results : [];
      output.innerHTML = rows.length ? rows.map((item) => item.status === 'ok'
        ? `<section class="ai-response-block"><h3>${escapeHTML(item.name)}${item.model ? ` · ${escapeHTML(item.model)}` : ''}</h3><pre class="ai-response">${escapeHTML(item.text || '')}</pre></section>`
        : `<section class="ai-response-block"><h3>${escapeHTML(item.name || 'Provider')} · ${escapeHTML(item.status || 'unavailable')}</h3><p>${escapeHTML(item.detail || 'No analysis returned.')}</p></section>`).join('')
        : '<p>No provider returned an analysis.</p>';
      output.insertAdjacentHTML('beforeend', `<small>Reviewed ${escapeHTML(result.analyzed_at || timestamp())}. This result is advisory and was not saved in the workspace.</small>`);
    } catch (error) {
      output.textContent = error.message || 'AI evidence review failed. Check the backend and provider setup.';
    } finally {
      button.disabled = false;
    }
  }

  function clearAIReview() {
    document.querySelector('#ai-evidence-input').value = '';
    document.querySelector('#ai-data-consent').checked = false;
    document.querySelector('#ai-review-result').textContent = 'No evidence has been sent. Select a provider and confirm data sharing before review.';
  }

  function escapeHTML(value) {
    return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
  }

  function id() {
    return globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  }

  function timestamp() {
    return new Date().toISOString();
  }

  function niceDate(value) {
    const date = new Date(value);
    if (Number.isNaN(date.valueOf())) return '—';
    return state.settings.system.dateTimeMode === 'utc'
      ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }).format(date)
      : date.toLocaleString();
  }

  function formatBytes(value) {
    const bytes = Number(value);
    if (!Number.isFinite(bytes) || bytes < 0) return '—';
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    return `${(bytes / (1024 ** index)).toFixed(index > 1 ? 2 : 1)} ${units[index]}`;
  }

  function toast(message, isError = false) {
    const node = document.querySelector('#toast');
    node.textContent = message;
    node.classList.toggle('error', isError);
    node.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.remove('show'), 3000);
  }

  function logActivity(label) {
    state.activity.unshift({ id: id(), label, date: timestamp() });
    state.activity = state.activity.slice(0, 500);
  }

  function switchView(name) {
    const target = document.querySelector(`#view-${CSS.escape(name)}`);
    if (!target) return;
    if (name === 'alerts') {
      resetAlertFilters();
      renderAlerts();
    }
    if (name !== 'logs') stopLogWatch();
    document.querySelectorAll('.view').forEach((view) => view.classList.toggle('active', view === target));
    document.querySelectorAll('.nav-item').forEach((button) => button.classList.toggle('active', button.dataset.view === name));
    document.querySelector('#breadcrumb-current').textContent = target.dataset.title || name;
    if (name === 'ip') renderIpReview();
    document.querySelector('#main-content').scrollTop = 0;
    document.querySelector('#sidebar').classList.remove('open');
    document.querySelector('#mobile-menu').setAttribute('aria-expanded', 'false');
    document.querySelector('#header-alert-panel').hidden = true;
    document.querySelector('#header-alert-button').setAttribute('aria-expanded', 'false');
    if (location.hash !== `#${name}`) history.replaceState(null, '', `#${name}`);
  }

  function makeTable(headers, rows, emptyText) {
    if (!rows.length) return `<div class="empty-message">${escapeHTML(emptyText)}</div>`;
    return `<table class="data-table"><thead><tr>${headers.map((head) => `<th>${escapeHTML(head)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
  }

  function severityPill(value) {
    const safe = severities.includes(value) ? value : 'low';
    return `<span class="pill ${safe}">${safe}</span>`;
  }

  function eventRows(list, recent = false) {
    const sorted = [...list].sort((a, b) => b.date.localeCompare(a.date));
    const rows = sorted.slice(0, recent ? 5 : sorted.length).map((event) => recent
      ? `<tr><td>${escapeHTML(niceDate(event.date))}</td><td title="${escapeHTML(event.details || '')}">${escapeHTML(event.title)}</td><td>${escapeHTML(event.source || 'Manual')}</td><td>${severityPill(event.severity)}</td></tr>`
      : `<tr><td>${escapeHTML(niceDate(event.observedAt || event.date))}</td><td>${escapeHTML(event.title)}</td><td>${escapeHTML(event.type || 'Other')}</td><td>${escapeHTML(event.asset || '—')}</td><td>${escapeHTML(event.indicator || '—')}</td><td>${escapeHTML(event.source || 'Manual')}</td><td>${severityPill(event.severity)}</td><td>${escapeHTML(event.status || 'open')}</td><td class="details-cell">${escapeHTML(event.details || '—')}</td><td><div class="row-actions"><button class="mini-button" data-event-status="${escapeHTML(event.id)}">${event.status === 'resolved' ? 'Reopen' : 'Resolve'}</button><button class="mini-button" data-event-delete="${escapeHTML(event.id)}">Delete</button></div></td></tr>`);
    return rows;
  }

  function renderHeaderStatus() {
    const active = [...(state.events || [])].filter((item) => item.status !== 'resolved')
      .sort((a, b) => Date.parse(b.date || 0) - Date.parse(a.date || 0));
    const count = document.querySelector('#header-alert-count');
    const button = document.querySelector('#header-alert-button');
    count.textContent = active.length > 99 ? '99+' : String(active.length);
    count.hidden = active.length === 0;
    button.setAttribute('aria-label', `Active alerts: ${active.length}`);
    document.querySelector('#header-alert-list').innerHTML = active.length
      ? active.slice(0, 5).map((item) => `<button class="header-alert-row" type="button" data-view="alerts"><span>${severityPill(item.severity)} <strong>${escapeHTML(item.title)}</strong><small>${escapeHTML(item.source || 'Local workspace')} · ${escapeHTML(item.status || 'open')}</small></span><time>${escapeHTML(niceDate(item.date))}</time></button>`).join('')
      : '<p class="header-alert-empty">No active alerts in this browser.</p>';
  }

  function renderWorkspaceFooter() {
    const workspaceName = state.settings.general.workspaceName || 'CyberShield Pro';
    const saveText = workspaceStorageStatus === 'Saved in browser' ? 'Saved' : workspaceStorageStatus === 'Browser storage ready' ? 'Storage ready' : 'Save issue';
    document.querySelector('#workspace-status-detail').textContent = `${workspaceName} · ${saveText}`;
    document.querySelector('#workspace-status-detail').title = workspaceStorageStatus;
    document.querySelector('#workspace-status-dot').classList.toggle('save-error', workspaceStorageStatus === 'Save unavailable');
  }
  const eventHistoryPageSize = 25;
  let eventHistoryPage = 0;

  function securityEventHistory() {
    return [
      ...state.events.map((item) => ({ ...item, recordKind: 'event', status: item.status || 'open' })),
      ...(state.observations || []).map((item) => ({ ...item, recordKind: 'observation', status: 'observed' }))
    ].sort((a, b) => Date.parse(b.observedAt || b.date || 0) - Date.parse(a.observedAt || a.date || 0));
  }

  function securityEventCategory(item) {
    return item.recordKind === 'observation'
      ? (Object.hasOwn(alertKinds, item.category) ? item.category : 'threat')
      : alertKind(item) || 'general';
  }

  function renderEvents() {
    const history = securityEventHistory();
    const active = state.events.filter((item) => item.status !== 'resolved');
    const monitored = state.observations || [];
    document.querySelector('#event-stat-total').textContent = history.length;
    document.querySelector('#event-stat-active').textContent = active.length;
    document.querySelector('#event-stat-file').textContent = monitored.filter((item) => ['file', 'malware'].includes(item.category)).length;
    document.querySelector('#event-stat-ip').textContent = monitored.filter((item) => item.category === 'ip').length;
    document.querySelector('#event-stat-threat').textContent = monitored.filter((item) => ['threat', 'phishing'].includes(item.category)).length;

    const query = document.querySelector('#event-search').value.trim().toLowerCase();
    const category = document.querySelector('#event-category').value;
    const status = document.querySelector('#event-status').value;
    const rows = history.filter((item) => {
      if (category !== 'all' && securityEventCategory(item) !== category) return false;
      if (status !== 'all' && item.status !== status) return false;
      return !query || [item.title, item.type, item.source, item.asset, item.indicator, item.details]
        .some((value) => String(value || '').toLowerCase().includes(query));
    });
    const pages = Math.ceil(rows.length / eventHistoryPageSize);
    eventHistoryPage = Math.max(0, Math.min(eventHistoryPage, pages - 1));
    const start = eventHistoryPage * eventHistoryPageSize;
    const visible = rows.slice(start, start + eventHistoryPageSize);
    const rendered = visible.map((item) => {
      const kind = securityEventCategory(item);
      const label = alertKinds[kind]?.label || 'General';
      const date = niceDate(item.observedAt || item.date);
      const statusLabel = item.recordKind === 'observation' ? 'Observed activity' : item.status;
      const actions = item.recordKind === 'observation'
        ? (() => {
          const generated = (state.events || []).some((event) => event.observationId === item.id);
          return `<button class="mini-button" type="button" data-generate-event-alert="${escapeHTML(item.id)}" ${generated ? 'disabled' : ''}>${generated ? 'Alert generated' : 'Generate alert'}</button>`;
        })()
        : `<div class="row-actions"><button class="mini-button" type="button" data-history-status="${escapeHTML(item.id)}" data-status="acknowledged" ${item.status === 'acknowledged' || item.status === 'resolved' ? 'disabled' : ''}>Acknowledge</button><button class="mini-button" type="button" data-history-status="${escapeHTML(item.id)}" data-status="${item.status === 'resolved' ? 'open' : 'resolved'}">${item.status === 'resolved' ? 'Reopen' : 'Resolve'}</button></div>`;
      return `<tr><td>${escapeHTML(date)}</td><td class="event-title-cell" title="${escapeHTML(item.details || '')}"><strong>${escapeHTML(item.title || 'Untitled event')}</strong></td><td><span class="event-tag">${escapeHTML(label)}</span></td><td>${escapeHTML(item.type || 'Review')}</td><td>${escapeHTML(item.source || 'Manual')}</td><td>${escapeHTML([item.asset, item.indicator].filter(Boolean).join(' · ') || '—')}</td><td>${severityPill(item.severity)}</td><td class="${item.recordKind === 'observation' ? 'event-status-observed' : ''}">${escapeHTML(statusLabel)}</td><td class="event-detail-cell">${escapeHTML(item.details || '—')}</td><td>${actions}</td></tr>`;
    });
    document.querySelector('#events-table').innerHTML = makeTable(['Observed', 'Finding', 'Category', 'Type', 'Source', 'Asset / indicator', 'Severity', 'Status', 'Evidence summary', 'Actions'], rendered, 'No records match these filters.');
    document.querySelector('#event-count').textContent = rows.length ? `Showing ${start + 1}–${Math.min(start + eventHistoryPageSize, rows.length)} of ${rows.length} matching records · ${history.length} total history entries.` : `0 matching records · ${history.length} total history entries.`;
    document.querySelector('#event-pager').hidden = pages < 2;
    document.querySelector('#event-page').textContent = `Page ${eventHistoryPage + 1} of ${Math.max(1, pages)}`;
    document.querySelector('#event-previous').disabled = eventHistoryPage === 0;
    document.querySelector('#event-next').disabled = eventHistoryPage + 1 >= pages;
  }

  function recordObservation(category, title, source, details, options = {}) {
    if (!Array.isArray(state.observations)) state.observations = [];
    const date = timestamp();
    const item = {
      id: id(), recordKind: 'observation', date, observedAt: date, category, title,
      type: options.type || 'Local analysis', source, severity: severities.includes(options.severity) ? options.severity : 'low',
      asset: options.asset || '', indicator: options.indicator || '', details: String(details || '')
    };
    if (Number.isFinite(options.matchCount)) item.matchCount = Math.max(0, Math.floor(options.matchCount));
    if (Array.isArray(options.matches)) {
      item.matches = options.matches.slice(0, 100).map((match) => ({
        type: String(match.type || '').slice(0, 40), value: String(match.value || '').slice(0, 2048),
        confidence: severities.includes(match.confidence) ? match.confidence : 'medium',
        source: String(match.source || 'Operator supplied').slice(0, 240), recordType: String(match.recordType || '').slice(0, 40)
      }));
      item.matchesTruncated = Number.isFinite(options.matchCount) && options.matchCount > item.matches.length;
    }
    state.observations.unshift(item);
    state.observations = state.observations.slice(0, 1000);
    return item;
  }

  function highestSeverity(items, fallback = 'low') {
    const weight = { low: 1, medium: 2, high: 3, critical: 4 };
    return items.reduce((top, item) => (weight[item.severity] || 0) > (weight[top] || 0) ? item.severity : top, fallback);
  }

  function generateAlertFromObservation(observationId) {
    const item = (state.observations || []).find((entry) => entry.id === observationId);
    if (!item) return;
    if (state.events.some((event) => event.observationId === item.id)) return toast('An alert was already generated from this activity.');
    const category = Object.hasOwn(alertKinds, item.category) ? item.category : 'threat';
    const record = {
      id: id(), date: timestamp(), observedAt: item.observedAt || item.date, observationId: item.id,
      alertCategory: category, title: item.title, type: category === 'ip' ? 'IP reputation' : category === 'log' ? 'Log analysis' : category === 'file' || category === 'malware' ? 'File analysis' : category === 'phishing' ? 'Phishing review' : 'Threat detection',
      source: item.source, severity: item.severity, asset: item.asset, indicator: item.indicator,
      details: item.details, status: 'open'
    };
    state.events.unshift(record);
    logActivity('event.alert.generate · ' + item.title);
    if (persist()) toast('Alert generated and added to the Alerts queue.');
  }

  // Alerts and Security Events share one record, including its review status.
  const alertKinds = {
    threat: { label: 'Threat', view: 'threat', tool: 'Threat Detection', icon: 'M12 3 4 6v6c0 4 4 7 8 9 4-2 8-5 8-9V6Z M12 8v4m0 4h.01' },
    phishing: { label: 'Phishing', view: 'phishing', tool: 'Phishing Detection', icon: 'M3 5h18v14H3z M3 6l9 7 9-7' },
    malware: { label: 'Malware', view: 'hash', tool: 'File Hash Analyzer', icon: 'M7 12a5 5 0 0 1 10 0v4a5 5 0 0 1-10 0z M9 8 7 4m8 4 2-4M7 13H3m14 0h4M7 16l-4 3m14-3 4 3M7 10 4 8m13 2 3-2M12 13v7' },
    ip: { label: 'IP', view: 'ip', tool: 'IP Reputation', icon: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M3 12h18M12 3q-8 9 0 18 8-9 0-18Z' },
    file: { label: 'File', view: 'hash', tool: 'File Hash Analyzer', icon: 'M5 3h9l5 5v13H5z M14 3v6h5M9 13h6m-6 4h4' },
    log: { label: 'Log', view: 'logs', tool: 'Log Analyzer', icon: 'M4 4h16v16H4z M8 8h8m-8 4h8m-8 4h4' }
  };
  const alertControl = (key) => document.getElementById('alert-' + key);
  const alertPageSize = 20;
  let alertFilter = '';
  let alertPage = 0;

  // Classify records from earlier workspaces without rewriting their evidence.
  function alertKind(item) {
    if (Object.hasOwn(alertKinds, item.alertCategory)) return item.alertCategory;
    if (item.logKey || item.source === 'Log Analyzer' || item.type === 'Log analysis') return 'log';
    if (item.source === 'Phishing Detection' || item.type === 'Phishing review') return 'phishing';
    if (['IP attack', 'Spam report', 'IP alert'].includes(item.type) || item.source === 'IP Reputation') return 'ip';
    if (item.type === 'Malware alert' || /^Threat: (Local SHA-256 indicator match|EICAR antivirus test marker)/i.test(item.title)) return 'malware';
    if (item.type === 'File analysis' || /^Threat: (Executable or script-capable extension|File signature)/i.test(item.title)) return 'file';
    if (['Threat detection', 'Access anomaly', 'URL review', 'Vulnerability'].includes(item.type)) return 'threat';
    return '';
  }

  function alertLabel(item) {
    return alertKinds[alertKind(item)]?.label || 'General';
  }

  function matchingAlerts() {
    const status = alertControl('status').value;
    const severity = alertControl('severity').value;
    const query = alertControl('search').value.trim().toLowerCase();
    return state.events.filter((item) => {
      if (status === 'active' ? item.status === 'resolved' : status !== 'all' && (item.status || 'open') !== status) return false;
      if (severity !== 'all' && item.severity !== severity) return false;
      return !query || [item.title, item.type, item.source, item.asset, item.indicator, item.details, alertLabel(item)]
        .some((value) => String(value || '').toLowerCase().includes(query));
    });
  }

  function inAlertCategory(item) {
    return !alertFilter || alertKind(item) === alertFilter;
  }

  function alertRow(item) {
    const status = item.status || 'open';
    const next = status === 'resolved' ? 'open' : 'resolved';
    const action = (value, label) => `<button class="mini-button" type="button" data-alert-status="${value}" data-id="${escapeHTML(item.id)}">${label}</button>`;
    const fields = [
      ['Source', item.source || 'Manual'], ['Event type', item.type], ['Asset', item.asset],
      ['Indicator', item.indicator], ['Recorded', niceDate(item.date)], ['Notes', item.details]
    ];
    return `<article class="alert-row">
      <div class="alert-meta">${severityPill(item.severity)}<span>${alertLabel(item)}</span></div>
      <details>
        <summary>${escapeHTML(item.title)}<small>${escapeHTML(item.source || 'Manual')} · ${escapeHTML(niceDate(item.observedAt || item.date))}</small></summary>
        <dl>${fields.filter(([, value]) => value).map(([key, value]) => `<dt>${key}</dt><dd>${escapeHTML(value)}</dd>`).join('')}</dl>
      </details>
      <div class="alert-actions">
        <span class="alert-state">${escapeHTML(status)}</span>
        ${status === 'open' ? action('acknowledged', 'Acknowledge') : ''}
        ${action(next, next === 'open' ? 'Reopen' : 'Resolve')}
      </div>
    </article>`;
  }

  function renderAlerts() {
    const active = state.events.filter((item) => item.status !== 'resolved');
    const critical = active.filter((item) => item.severity === 'critical').length;
    alertControl('summary').textContent = `${active.length} active · ${critical} critical · ${state.events.length - active.length} resolved in this browser`;
    const matches = matchingAlerts();
    const selected = alertKinds[alertFilter];
    for (const button of alertControl('categories').children) {
      const key = button.dataset.category;
      button.setAttribute('aria-pressed', String(key === alertFilter));
      button.querySelector('strong').textContent = matches.filter((item) => alertKind(item) === key).length;
    }
    const rows = matches.filter(inAlertCategory);
    alertControl('queue-title').textContent = selected ? selected.label + ' alerts' : 'All categories';
    const pages = Math.ceil(rows.length / alertPageSize);
    alertPage = Math.max(0, Math.min(alertPage, pages - 1));
    const start = alertPage * alertPageSize;
    const end = Math.min(start + alertPageSize, rows.length);
    alertControl('count').textContent = (rows.length ? `Showing ${start + 1}–${end} of ${rows.length}` : '0 results')
      + ' · Category counts reflect the search, status and severity filters.';
    alertControl('list').innerHTML = rows.length ? rows.slice(start, end).map(alertRow).join('')
      : `<div class="alert-empty"><strong>${state.events.length ? 'No matching alerts' : 'No alerts recorded yet'}</strong>
        <p>${state.events.length ? 'Change the filters or reset them to see all active alerts.' : 'Save a finding from a security tool or add an alert manually.'}</p>
        ${selected ? `<button type="button" class="button subtle" data-view="${selected.view}">Open ${selected.tool} →</button>` : ''}</div>`;
    alertControl('export').disabled = !rows.length;
    alertControl('pager').hidden = pages < 2;
    alertControl('page').textContent = `Page ${alertPage + 1} of ${Math.max(pages, 1)}`;
    alertControl('previous').disabled = alertPage === 0;
    alertControl('next').disabled = alertPage + 1 >= pages;
  }

  function resetAlertFilters(category = '') {
    alertFilter = category;
    alertPage = 0;
    alertControl('search').value = '';
    alertControl('status').value = 'active';
    alertControl('severity').value = 'all';
  }

  function changeAlertStatus(item, status) {
    if (!item || item.status === status) return;
    item.status = status;
    logActivity(`alert.${status} · ${item.title}`);
    if (persist()) toast(status === 'open' ? 'Alert reopened.' : `Alert ${status}.`);
  }

  function bindAlerts() {
    const categories = alertControl('categories');
    categories.innerHTML = Object.entries(alertKinds).map(([key, kind]) => `
      <button type="button" data-category="${key}" aria-pressed="false">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="${kind.icon}"/></svg>
        <span>${kind.label} alerts</span><strong>0</strong>
      </button>`).join('');
    categories.addEventListener('click', (event) => {
      const button = event.target.closest('[data-category]');
      if (!button) return;
      alertFilter = alertFilter === button.dataset.category ? '' : button.dataset.category;
      alertPage = 0;
      renderAlerts();
    });
    for (const name of ['search', 'status', 'severity']) {
      alertControl(name).addEventListener('input', () => { alertPage = 0; renderAlerts(); });
    }
    alertControl('reset').addEventListener('click', () => { resetAlertFilters(); renderAlerts(); });
    alertControl('add').addEventListener('click', () => openDialog('alert'));
    alertControl('export').addEventListener('click', () => exportCsv('alerts'));
    for (const [name, step] of [['previous', -1], ['next', 1]]) {
      alertControl(name).addEventListener('click', () => {
        alertPage += step;
        renderAlerts();
        alertControl('list').querySelector('summary')?.focus();
      });
    }
    alertControl('list').addEventListener('click', (event) => {
      const button = event.target.closest('[data-alert-status]');
      if (!button) return;
      const row = button.closest('.alert-row');
      const index = [...row.parentElement.children].indexOf(row);
      changeAlertStatus(state.events.find((item) => item.id === button.dataset.id), button.dataset.alertStatus);
      const rows = alertControl('list').querySelectorAll('summary');
      (rows[index] || rows[rows.length - 1] || alertControl('reset')).focus();
    });
  }

  function renderSettings() {
    const settings = normalizeSettings(state.settings);
    state.settings = settings;
    const setFields = (formId, values, checkboxes = []) => {
      const form = document.getElementById(formId);
      if (!form) return;
      for (const [key, value] of Object.entries(values)) {
        const field = form.elements.namedItem(key);
        if (field && !checkboxes.includes(key)) field.value = String(value);
      }
      for (const key of checkboxes) {
        const field = form.elements.namedItem(key);
        if (field) field.checked = Boolean(values[key]);
      }
    };
    setFields('settings-account-form', { ...settings.account, ...settings.security }, ['redactAuditIdentifiers']);
    setFields('settings-password-form', settings.passwordPolicy, ['uppercase', 'lowercase', 'number', 'symbol']);
    setFields('settings-mfa-form', settings.mfaPolicy, ['admin', 'analyst', 'responder', 'viewer', 'authenticator', 'securityKey', 'recoveryCodes']);
    setFields('settings-session-form', settings.sessionPolicy);
    setFields('settings-notification-form', settings.notifications, ['inAppAlerts']);
    setFields('settings-scan-form', settings.scan);
    setFields('settings-detection-form', settings.detection);
    setFields('settings-system-form', settings.system, ['compactLayout']);
    document.querySelector('#operator-name').textContent = settings.account.displayName || 'Local operator';
    document.documentElement.classList.toggle('compact-layout', settings.system.compactLayout);
    document.title = `${settings.general.workspaceName || 'CyberShield Pro'} — Security Operations`;

    const userRows = settings.users.map((user) => `<tr><td>${escapeHTML(user.name)}</td><td>${escapeHTML(user.email || '—')}</td><td><select aria-label="Role for ${escapeHTML(user.name)}" data-settings-user-role="${escapeHTML(user.id)}">${settings.rolePermissions.map((role) => `<option ${user.role === role.role ? 'selected' : ''}>${escapeHTML(role.role)}</option>`).join('')}</select></td><td><span class="settings-status ${user.status === 'active' ? 'active' : 'inactive'}">${user.status === 'active' ? 'Active' : 'Suspended'}</span></td><td><button class="mini-button" type="button" data-settings-user-status="${escapeHTML(user.id)}">${user.status === 'active' ? 'Suspend' : 'Restore'}</button> <button class="mini-button" type="button" data-settings-user-remove="${escapeHTML(user.id)}">Remove</button></td></tr>`);
    document.querySelector('#settings-users').innerHTML = userRows.length
      ? makeTable(['Display name', 'Email', 'Local role', 'Status', 'Action'], userRows, '')
      : '<div class="empty-message">No local users yet. Add a register entry below.</div>';

    const endpointField = document.querySelector('#settings-api-form')?.elements.namedItem('endpoint');
    if (endpointField) endpointField.value = settings.backendBaseUrl || '';
    renderBackendStatus();

    const permissionLabels = { view: 'View', analyze: 'Analyze', records: 'Manage records', configure: 'Configure', export: 'Export' };
    const permissionRows = Object.entries(settings.accessPolicy).map(([role, scopes]) => `<tr><th scope="row">${escapeHTML(role)}</th>${Object.entries(permissionLabels).map(([key, label]) => `<td><label class="settings-permission-check"><input type="checkbox" name="${escapeHTML(role)}:${key}" aria-label="${escapeHTML(role)}: ${escapeHTML(label)}" ${scopes[key] ? 'checked' : ''}><span>${escapeHTML(label)}</span></label></td>`).join('')}</tr>`);
    document.querySelector('#settings-permissions').innerHTML = makeTable(['Role', ...Object.values(permissionLabels)], permissionRows, 'No role templates available.');

    const activity = Array.isArray(state.activity) ? state.activity : [];
    document.querySelector('#settings-audit-count').textContent = `${activity.length.toLocaleString()} local entr${activity.length === 1 ? 'y' : 'ies'} · newest 30 shown`;
    const auditRows = activity.slice(0, 30).map((entry) => `<tr><td>${escapeHTML(niceDate(entry.date))}</td><td>${escapeHTML(auditLabel(entry.label || 'Workspace update'))}</td></tr>`);
    document.querySelector('#settings-audit-log').innerHTML = makeTable(['Time', 'Activity'], auditRows, 'No workspace activity has been recorded yet.');

    const requiredRoles = ['admin', 'analyst', 'responder', 'viewer'].filter((role) => settings.mfaPolicy[role]).length;
    document.querySelector('#settings-snapshot').innerHTML = `
      <div class="settings-snapshot-item"><span>Scan limits</span><strong>${settings.scan.fileLimitMb} MB files · ${settings.scan.logLimitMb} MB logs</strong></div>
      <div class="settings-snapshot-item"><span>Login detection</span><strong>${settings.detection.authThreshold} failures · ${settings.detection.windowMinutes} min</strong></div>
      <div class="settings-snapshot-item"><span>Session policy</span><strong>${settings.sessionPolicy.idleMinutes} min idle · ${settings.sessionPolicy.maxHours} h max</strong></div>
      <div class="settings-snapshot-item"><span>MFA policy</span><strong>${requiredRoles} of 4 roles selected</strong></div>
      <div class="settings-snapshot-item"><span>Backend connection</span><strong>${settings.backendBaseUrl ? 'URL configured' : 'Not configured'} · ${settings.users.length} local users</strong></div>
      <div class="settings-snapshot-item"><span>Audit history</span><strong>${activity.length.toLocaleString()} local entries</strong></div>`;
  }

  function auditLabel(value) {
    const label = String(value || '');
    if (!state.settings.security.redactAuditIdentifiers) return label;
    return label
      .replace(/https?:\/\/[^\s|]+/gi, '[URL]')
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[EMAIL]')
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[IP]')
      .replace(/\b(?:[a-f\d]{1,4}:){2,7}[a-f\d]{0,4}\b/gi, '[IP]')
      .replace(/\b[a-f\d]{64}\b/gi, '[SHA-256]');
  }

  function applyDetectionDefaults() {
    const { authThreshold, windowMinutes } = state.settings.detection;
    for (const idValue of ['threat-fail-threshold', 'log-threshold']) {
      const field = document.getElementById(idValue);
      if (field) field.value = String(authThreshold);
    }
    for (const idValue of ['threat-window', 'log-window']) {
      const field = document.getElementById(idValue);
      if (field) field.value = String(windowMinutes);
    }
  }

  function applyScanDefaults() {
    MAX_FILE_BYTES = state.settings.scan.fileLimitMb * 1024 * 1024;
    MAX_LOG_BYTES = state.settings.scan.logLimitMb * 1024 * 1024;
    for (const field of ['threat-log-input', 'log-paste']) {
      const input = document.getElementById(field);
      if (input) input.maxLength = MAX_LOG_BYTES;
    }
    document.querySelectorAll('[data-scan-limit="file"]').forEach((node) => { node.textContent = node.textContent.replace(/MAX\s+\d+\s*MB/i, `MAX ${state.settings.scan.fileLimitMb} MB`); });
    document.querySelectorAll('[data-scan-limit="log"]').forEach((node) => {
      node.textContent = node.textContent.replace(/\d+\s*MB/i, `${state.settings.scan.logLimitMb} MB`);
      if (node.id === 'log-size-limit') node.textContent = `${state.settings.scan.logLimitMb} MB · 20,000 records`;
    });
  }

  function bindSettings() {
    const form = (idValue) => document.getElementById(idValue);
    const value = (target, key) => target.elements.namedItem(key).value;
    const checked = (target, key) => target.elements.namedItem(key).checked;
    const save = (message, activity) => { logActivity(activity); if (persist()) toast(message); };

    form('settings-account-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      const displayName = value(target, 'displayName').trim();
      const email = value(target, 'email').trim().toLowerCase();
      if (!displayName) return toast('Enter a display name for the local profile.', true);
      state.settings.account = { displayName, email };
      state.settings.security = { redactAuditIdentifiers: checked(target, 'redactAuditIdentifiers') };
      save('Account and privacy settings saved.', `settings.account · ${displayName} · activity masking ${state.settings.security.redactAuditIdentifiers ? 'enabled' : 'disabled'}`);
    });

    form('settings-password-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.passwordPolicy = {
        minLength: Math.max(8, Math.min(128, Number(value(target, 'minLength')) || 14)),
        history: Math.max(0, Math.min(24, Number(value(target, 'history')) || 0)),
        uppercase: checked(target, 'uppercase'), lowercase: checked(target, 'lowercase'),
        number: checked(target, 'number'), symbol: checked(target, 'symbol'),
        maxAgeDays: Math.max(0, Math.min(365, Number(value(target, 'maxAgeDays')) || 0)),
        lockoutAttempts: Math.max(0, Math.min(50, Number(value(target, 'lockoutAttempts')) || 0)),
        lockoutMinutes: Math.max(1, Math.min(1440, Number(value(target, 'lockoutMinutes')) || 15))
      };
      save('Password policy template saved locally. It is not enforced by this static site.', 'settings.password-policy · saved');
    });

    form('settings-mfa-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.mfaPolicy = {
        admin: checked(target, 'admin'), analyst: checked(target, 'analyst'), responder: checked(target, 'responder'), viewer: checked(target, 'viewer'),
        authenticator: checked(target, 'authenticator'), securityKey: checked(target, 'securityKey'),
        recoveryCodes: checked(target, 'recoveryCodes')
      };
      save('MFA policy template saved locally. Enrollment needs an identity provider.', 'settings.mfa-policy · saved');
    });

    form('settings-session-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.sessionPolicy = {
        idleMinutes: Math.max(5, Math.min(480, Number(value(target, 'idleMinutes')) || 30)),
        maxHours: Math.max(1, Math.min(168, Number(value(target, 'maxHours')) || 12))
      };
      save('Session policy template saved locally. This workspace cannot enforce sign-in sessions.', `settings.session-policy · ${state.settings.sessionPolicy.idleMinutes} min idle · ${state.settings.sessionPolicy.maxHours} h max`);
    });

    form('settings-permissions-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.accessPolicy = Object.fromEntries(Object.entries(defaultSettings().accessPolicy).map(([role, scopes]) => [role, Object.fromEntries(Object.keys(scopes).map((scope) => [scope, Boolean(target.elements.namedItem(`${role}:${scope}`)?.checked)]))]));
      save('Role permission templates saved locally. They do not restrict app access.', 'settings.role-permissions · templates saved');
    });

    form('settings-notification-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.notifications = { inAppAlerts: checked(target, 'inAppAlerts'), minSeverity: value(target, 'minSeverity') };
      save('In-app notification preferences saved.', 'settings.notifications · saved');
    });

    form('settings-scan-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.scan = {
        fileLimitMb: [5, 10, 25, 50].includes(Number(value(target, 'fileLimitMb'))) ? Number(value(target, 'fileLimitMb')) : 25,
        logLimitMb: [1, 2, 4].includes(Number(value(target, 'logLimitMb'))) ? Number(value(target, 'logLimitMb')) : 2
      };
      applyScanDefaults();
      logVersion++;
      stopLogWatch();
      if (logRun) renderLogRun(null);
      save('Scan limits saved and applied to local analyzers.', `settings.scan-limits · files ${state.settings.scan.fileLimitMb} MB · text ${state.settings.scan.logLimitMb} MB`);
    });

    form('settings-detection-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.detection = {
        authThreshold: Math.max(3, Math.min(50, Number(value(target, 'authThreshold')) || 5)),
        windowMinutes: [5, 10, 15, 30, 60].includes(Number(value(target, 'windowMinutes'))) ? Number(value(target, 'windowMinutes')) : 10
      };
      applyDetectionDefaults();
      logVersion++;
      stopLogWatch();
      if (logRun) renderLogRun(null);
      save('Detection defaults saved and applied to both analyzers.', 'settings.detection-defaults · saved');
    });

    form('settings-system-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      state.settings.system = { dateTimeMode: value(target, 'dateTimeMode') === 'utc' ? 'utc' : 'local', compactLayout: checked(target, 'compactLayout') };
      document.documentElement.classList.toggle('compact-layout', state.settings.system.compactLayout);
      save('System display preferences saved.', `settings.system · ${state.settings.system.dateTimeMode} time · compact ${state.settings.system.compactLayout ? 'on' : 'off'}`);
    });

    form('settings-api-form').addEventListener('submit', connectBackend);
    form('provider-lookup-form').addEventListener('submit', runProviderLookup);
    form('url-provider-form').addEventListener('submit', runProviderLookup);
    form('hash-provider-form').addEventListener('submit', runProviderLookup);
    document.querySelector('#ip-provider-lookup').addEventListener('click', runIpProviderLookup);

    form('settings-user-form').addEventListener('submit', (event) => {
      event.preventDefault();
      const target = event.currentTarget;
      const name = value(target, 'name').trim();
      const email = value(target, 'email').trim().toLowerCase();
      const role = value(target, 'role');
      if (!name) return toast('Enter a display name for the local user.', true);
      if (email && state.settings.users.some((user) => user.email?.toLowerCase() === email)) return toast('That email is already in the local register.', true);
      state.settings.users.unshift({ id: id(), name, email, role, status: 'active', addedAt: timestamp() });
      target.reset();
      save('Local user entry added. No login account was created.', `settings.user.add · ${name} · ${role}`);
    });

    document.querySelector('#settings-users').addEventListener('change', (event) => {
      const select = event.target.closest('[data-settings-user-role]');
      const user = state.settings.users.find((item) => item.id === select?.dataset.settingsUserRole);
      if (!select || !user) return;
      user.role = select.value;
      save(`Local role updated for ${user.name}.`, `settings.user.role · ${user.name} · ${user.role}`);
    });
    document.querySelector('#settings-users').addEventListener('click', (event) => {
      const button = event.target.closest('[data-settings-user-status]');
      const remove = event.target.closest('[data-settings-user-remove]');
      const userId = button?.dataset.settingsUserStatus || remove?.dataset.settingsUserRemove;
      const user = state.settings.users.find((item) => item.id === userId);
      if (remove && user && confirm(`Remove ${user.name} from the local register?`)) {
        state.settings.users = state.settings.users.filter((item) => item.id !== user.id);
        save(`Local user entry ${user.name} removed.`, `settings.user.remove · ${user.name}`);
        return;
      }
      if (!button || !user) return;
      user.status = user.status === 'active' ? 'suspended' : 'active';
      save(`Local user entry ${user.status}.`, `settings.user.status · ${user.name} · ${user.status}`);
    });
  }

  function renderDashboard() {
    const history = securityEventHistory();
    const activeAlerts = (state.events || []).filter((item) => item.status !== 'resolved');
    const openIncidents = (state.incidents || []).filter((item) => item.status !== 'resolved');
    const openVulnerabilities = (state.vulnerabilities || []).filter((item) => !['remediated', 'accepted'].includes(item.status));
    const counts = Object.fromEntries(severities.map((severity) => [severity, activeAlerts.filter((item) => item.severity === severity).length]));
    const largestSeverityCount = Math.max(1, ...Object.values(counts));

    document.querySelector('#dashboard-stat-records').textContent = history.length.toLocaleString();
    document.querySelector('#dashboard-stat-alerts').textContent = activeAlerts.length.toLocaleString();
    document.querySelector('#dashboard-stat-critical').textContent = counts.critical.toLocaleString();
    document.querySelector('#dashboard-stat-incidents').textContent = openIncidents.length.toLocaleString();
    document.querySelector('#dashboard-stat-assets').textContent = (state.assets || []).length.toLocaleString();
    document.querySelector('#dashboard-stat-vulnerabilities').textContent = openVulnerabilities.length.toLocaleString();
    document.querySelector('#dashboard-status-events').textContent = history.length.toLocaleString();
    document.querySelector('#dashboard-status-indicators').textContent = (state.indicators || []).length.toLocaleString();
    document.querySelector('#dashboard-status-incidents').textContent = (state.incidents || []).length.toLocaleString();
    document.querySelector('#dashboard-status-assets').textContent = (state.assets || []).length.toLocaleString();
    document.querySelector('#dashboard-refresh-time').textContent = niceDate(timestamp());
    document.querySelector('#dashboard-severity-breakdown').innerHTML = severities.map((severity) => {
      const count = counts[severity];
      const width = Math.round(count / largestSeverityCount * 100);
      return `<div class="dashboard-severity-row"><span class="dashboard-severity-label ${severity}">${severity}</span><div class="dashboard-severity-track" role="img" aria-label="${severity}: ${count} active alert${count === 1 ? '' : 's'}"><i class="${severity}" style="width:${width}%"></i></div><strong>${count}</strong></div>`;
    }).join('');

    const recentRows = history.slice(0, 7).map((item) => {
      const title = item.title || 'Security record';
      const source = item.source || (item.recordKind === 'observation' ? 'Local analysis' : 'Operator entry');
      const status = item.recordKind === 'observation' ? 'Observed' : (item.status || 'Open');
      return `<tr><td>${escapeHTML(niceDate(item.observedAt || item.date))}</td><td><strong>${escapeHTML(title)}</strong><small>${escapeHTML(item.details || '')}</small></td><td>${escapeHTML(source)}</td><td>${severityPill(item.severity || 'low')}</td><td>${escapeHTML(status)}</td></tr>`;
    });
    document.querySelector('#dashboard-recent-events').innerHTML = makeTable(['Time', 'Record', 'Source', 'Severity', 'Status'], recentRows, 'No records yet. Run a workspace analysis or add an event to populate the dashboard.');

    const recentActivity = (state.activity || []).slice(0, 6);
    document.querySelector('#dashboard-recent-activity').innerHTML = recentActivity.length
      ? recentActivity.map((item) => `<div class="dashboard-activity-row"><span class="dashboard-activity-dot" aria-hidden="true"></span><div><strong>${escapeHTML(auditLabel(item.label || 'Workspace update'))}</strong><time>${escapeHTML(niceDate(item.date))}</time></div></div>`).join('')
      : '<p class="dashboard-empty">Workspace changes will appear here.</p>';
  }

  function renderAll() {
    renderDashboard();
    renderEvents();
    renderAlerts();

    renderVulnerabilityWorkspace();
    renderIncidentWorkspace();
    renderAssetWorkspace();
    renderIntelWorkspace();
    renderReportsWorkspace();
    renderSettings();
    renderThreatAlerts();
    renderPhishingAlerts();
    if (logRun) renderLogAlerts();
    if (document.querySelector('#view-ip').classList.contains('active')) renderIpReview();
  }

  function renderIncidentWorkspace() {
    const incidents = Array.isArray(state.incidents) ? state.incidents : [];
    const active = incidents.filter((item) => item.status !== 'resolved');
    document.querySelector('#incident-stat-active').textContent = active.length;
    document.querySelector('#incident-stat-priority').textContent = active.filter((item) => ['critical', 'high'].includes(item.severity)).length;
    document.querySelector('#incident-stat-containment').textContent = active.filter((item) => item.containment !== 'completed').length;
    document.querySelector('#incident-stat-recovery').textContent = active.filter((item) => item.recovery !== 'recovered').length;
    const query = document.querySelector('#incident-search').value.trim().toLowerCase();
    const severity = document.querySelector('#incident-severity-filter').value;
    const status = document.querySelector('#incident-status-filter').value;
    const filtered = incidents.filter((item) => {
      if (severity !== 'all' && item.severity !== severity) return false;
      if (status !== 'all' && item.status !== status) return false;
      return !query || [item.title, item.category, item.asset, item.owner, item.details, item.containmentPlan, item.removalPlan, item.recoveryNotes, item.preventionNotes]
        .some((value) => String(value || '').toLowerCase().includes(query));
    }).sort((a, b) => ({ critical: 4, high: 3, medium: 2, low: 1 }[b.severity] || 0) - ({ critical: 4, high: 3, medium: 2, low: 1 }[a.severity] || 0));
    const select = (options, selected, attribute, title) => `<select class="status-select" data-${attribute}="${escapeHTML(title.id)}" aria-label="${escapeHTML(title.label)}">${options.map((value) => `<option value="${escapeHTML(value)}" ${selected === value ? 'selected' : ''}>${escapeHTML(value)}</option>`).join('')}</select>`;
    const rows = filtered.map((item) => `<tr>
      <td class="incident-title-cell"><strong>${escapeHTML(item.title)}</strong><small>${escapeHTML(item.details || 'No analysis notes added.')}</small><small>Created ${escapeHTML(niceDate(item.date))}</small></td>
      <td>${escapeHTML(item.category || 'Other')}<br>${severityPill(item.severity)}</td>
      <td>${escapeHTML(item.asset || 'Unassigned')}<small>${escapeHTML(item.owner || 'No owner')}</small></td>
      <td>${select(incidentStatuses, item.status || 'open', 'incident-status', { id: item.id, label: `Case status for ${item.title}` })}</td>
      <td>${select(incidentContainmentStages, item.containment || 'not started', 'incident-containment', { id: item.id, label: `Containment stage for ${item.title}` })}<small>${escapeHTML(item.containmentPlan || 'No containment notes')}</small></td>
      <td>${select(incidentRemovalStages, item.removal || 'not started', 'incident-removal', { id: item.id, label: `Threat removal stage for ${item.title}` })}<small>${escapeHTML(item.removalPlan || 'No removal notes')}</small></td>
      <td>${select(incidentRecoveryStages, item.recovery || 'not started', 'incident-recovery', { id: item.id, label: `Recovery stage for ${item.title}` })}<small>${escapeHTML(item.recoveryNotes || item.preventionNotes || 'No recovery / prevention notes')}</small></td>
      <td><div class="row-actions"><button class="mini-button" type="button" data-edit-incident="${escapeHTML(item.id)}">Edit</button><button class="mini-button" type="button" data-incident-report="${escapeHTML(item.id)}">Report</button><button class="mini-button" type="button" data-delete-record="incidents:${escapeHTML(item.id)}">Delete</button></div></td>
    </tr>`);
    document.querySelector('#incident-count').textContent = filtered.length ? `Showing ${filtered.length} of ${incidents.length} incident cases.` : `${incidents.length} incident cases · no matches for these filters.`;
    document.querySelector('#incidents-table').innerHTML = makeTable(['Incident / analysis', 'Classification / severity', 'Asset / owner', 'Case status', 'Containment', 'Threat removal', 'Recovery / prevention', 'Actions'], rows, 'No incident cases yet. Analyze authorized evidence or create a manual case.');
  }

  function calculateAssetRisk(asset) {
    let score = ({ low: 20, medium: 40, high: 62, critical: 82 }[asset.criticality] || 40);
    if (asset.internetFacing) score += 10;
    if (asset.lifecycle === 'discovered') score += 5;
    if (asset.monitoring === 'attention') score += 12;
    else if (asset.monitoring === 'offline') score += 18;
    else if (!asset.monitoring || asset.monitoring === 'unknown') score += 8;
    if (/\b(?:end[- ]of[- ]life|unsupported|unpatched|overdue|expired|outdated)\b/i.test(`${asset.platform || ''} ${asset.software || ''} ${asset.softwareVersion || ''} ${asset.riskNotes || ''}`)) score += 15;
    return Math.max(0, Math.min(100, score));
  }

  function renderAssetWorkspace() {
    const assets = Array.isArray(state.assets) ? state.assets : [];
    const risk = (item) => Number.isFinite(Number(item.riskScore)) ? Number(item.riskScore) : calculateAssetRisk(item);
    document.querySelector('#asset-stat-total').textContent = assets.length;
    document.querySelector('#asset-stat-monitored').textContent = assets.filter((item) => item.monitoring === 'monitored').length;
    document.querySelector('#asset-stat-attention').textContent = assets.filter((item) => ['attention', 'offline'].includes(item.monitoring)).length;
    document.querySelector('#asset-stat-risk').textContent = assets.filter((item) => risk(item) >= 75).length;
    const query = document.querySelector('#asset-search').value.trim().toLowerCase();
    const type = document.querySelector('#asset-type-filter').value;
    const monitor = document.querySelector('#asset-monitor-filter').value;
    const filtered = assets.filter((item) => {
      if (type !== 'all' && item.type !== type) return false;
      if (monitor !== 'all' && (item.monitoring || 'unknown') !== monitor) return false;
      return !query || [item.name, item.type, item.hardwareModel, item.serialNumber, item.platform, item.software, item.softwareVersion, item.owner, item.notes, item.riskNotes, item.lifecycle]
        .some((value) => String(value || '').toLowerCase().includes(query));
    }).sort((a, b) => risk(b) - risk(a));
    const monitorOptions = (selected) => assetMonitoringStates.map((value) => `<option value="${value}" ${selected === value ? 'selected' : ''}>${value}</option>`).join('');
    const lifecycleOptions = (selected) => assetLifecycles.map((value) => `<option value="${value}" ${selected === value ? 'selected' : ''}>${value}</option>`).join('');
    const rows = filtered.map((item) => {
      const itemRisk = risk(item);
      return `<tr>
        <td class="asset-name-cell"><strong>${escapeHTML(item.name)}</strong><small>${escapeHTML(item.type || 'Other')} · ${escapeHTML(item.lifecycle || 'active')}</small><small>${escapeHTML(item.notes || item.riskNotes || '')}</small></td>
        <td>${escapeHTML(item.hardwareModel || 'Not recorded')}<small>${escapeHTML(item.serialNumber || 'No serial / resource ID')}</small></td>
        <td>${escapeHTML(item.platform || 'Platform not recorded')}<small>${escapeHTML([item.software, item.softwareVersion].filter(Boolean).join(' · ') || 'Software not recorded')}</small></td>
        <td>${escapeHTML(item.criticality || 'medium')}<small><span class="asset-risk ${itemRisk >= 75 ? 'high' : itemRisk >= 45 ? 'medium' : 'low'}">Risk ${itemRisk}/100</span>${item.internetFacing ? ' · Internet-facing' : ''}</small></td>
        <td><select class="status-select" data-asset-monitoring="${escapeHTML(item.id)}" aria-label="Monitoring state for ${escapeHTML(item.name)}">${monitorOptions(item.monitoring || 'unknown')}</select><small>${item.lastSeen ? `Last seen: ${escapeHTML(item.lastSeen)}` : 'Last seen not recorded'}</small></td>
        <td><select class="status-select" data-asset-lifecycle="${escapeHTML(item.id)}" aria-label="Lifecycle for ${escapeHTML(item.name)}">${lifecycleOptions(item.lifecycle || 'active')}</select></td>
        <td>${escapeHTML(item.owner || 'No owner')}<small>${escapeHTML(item.riskNotes || '')}</small></td>
        <td><div class="row-actions"><button class="mini-button" type="button" data-edit-asset="${escapeHTML(item.id)}">Edit</button><button class="mini-button" type="button" data-delete-record="assets:${escapeHTML(item.id)}">Delete</button></div></td>
      </tr>`;
    });
    document.querySelector('#asset-count').textContent = filtered.length ? `Showing ${filtered.length} of ${assets.length} inventoried assets.` : `${assets.length} inventoried assets · no matches for these filters.`;
    document.querySelector('#assets-table').innerHTML = makeTable(['Asset / lifecycle', 'Hardware', 'Software / platform', 'Criticality / risk', 'Monitoring', 'Lifecycle', 'Owner / risk notes', 'Actions'], rows, 'No assets in inventory. Review an authorized inventory export or add an asset manually.');
  }

  function intelRecordCategory(item) {
    if (intelCategories.includes(item.category)) return item.category;
    const type = String(item.type || '').toLowerCase();
    if (type === 'cve') return 'CVE';
    if (type === 'threat actor') return 'Threat actor';
    if (type === 'malware family') return 'Malware intelligence';
    return 'IOC';
  }

  function intelIsExpired(item) {
    return Boolean(item.expiresAt && new Date(`${item.expiresAt}T23:59:59`).valueOf() < Date.now());
  }

  function intelIsIoc(item) {
    return ['sha-256', 'sha256', 'md5', 'domain', 'hostname', 'ipv4', 'ipv6', 'ip', 'url', 'uri', 'cve'].includes(String(item.type || '').toLowerCase());
  }

  function renderIntelWorkspace() {
    const items = Array.isArray(state.indicators) ? state.indicators : [];
    const active = items.filter((item) => !intelIsExpired(item));
    document.querySelector('#intel-stat-total').textContent = items.length;
    document.querySelector('#intel-stat-ioc').textContent = active.filter(intelIsIoc).length;
    document.querySelector('#intel-stat-network').textContent = active.filter((item) => intelIsIoc(item) && ['Domain', 'Hostname', 'IPv4', 'IPv6', 'URL', 'URI'].includes(item.type)).length;
    document.querySelector('#intel-stat-context').textContent = active.filter((item) => ['Malware intelligence', 'Threat actor', 'CVE'].includes(intelRecordCategory(item))).length;
    const query = document.querySelector('#intel-search').value.trim().toLowerCase();
    const category = document.querySelector('#intel-category-filter').value;
    const type = document.querySelector('#intel-type-filter').value;
    const filtered = items.filter((item) => {
      if (category !== 'all' && intelRecordCategory(item) !== category) return false;
      if (type !== 'all' && item.type !== type) return false;
      return !query || [item.value, item.type, item.category, item.source, item.notes, item.affectedProduct, item.fixedVersion, item.malwareFamily, item.actorAliases, item.motivation, item.targetSectors, item.techniques, item.reference]
        .some((value) => String(value || '').toLowerCase().includes(query));
    }).sort((a, b) => Number(intelIsExpired(a)) - Number(intelIsExpired(b)) || Date.parse(b.date || 0) - Date.parse(a.date || 0));
    const rows = filtered.map((item) => {
      const context = [item.affectedProduct && `Product: ${item.affectedProduct}`, item.cvss && `CVSS ${item.cvss}`, item.fixedVersion && `Fixed: ${item.fixedVersion}`, item.malwareFamily && `Family: ${item.malwareFamily}`, item.actorAliases && `Aliases: ${item.actorAliases}`, item.motivation && `Motivation: ${item.motivation}`, item.targetSectors && `Targets: ${item.targetSectors}`, item.techniques && `Techniques: ${item.techniques}`].filter(Boolean).join(' · ');
      const expiry = intelIsExpired(item) ? '<span class="pill medium">expired</span>' : escapeHTML(item.expiresAt || 'No expiry');
      return `<tr>
        <td class="intel-value-cell"><strong>${escapeHTML(item.value)}</strong><small>${escapeHTML(item.ipCategory || item.type || 'IOC')}</small></td>
        <td>${escapeHTML(intelRecordCategory(item))}<small>${escapeHTML(item.type || 'Other')}</small></td>
        <td>${severityPill(item.confidence)}</td>
        <td class="intel-context-cell">${escapeHTML(context || 'No extra context')}</td>
        <td>${escapeHTML(item.source || 'Operator supplied')}<small>${item.reference ? escapeHTML(item.reference) : escapeHTML(niceDate(item.date))}</small></td>
        <td>${expiry}</td>
        <td class="intel-notes-cell">${escapeHTML(item.notes || '—')}</td>
        <td><div class="row-actions"><button class="mini-button" type="button" data-edit-indicator="${escapeHTML(item.id)}">Edit</button><button class="mini-button" type="button" data-delete-record="indicators:${escapeHTML(item.id)}">Delete</button></div></td>
      </tr>`;
    });
    document.querySelector('#intel-count').textContent = filtered.length ? `Showing ${filtered.length} of ${items.length} intelligence records · expired records are excluded from live local IOC matching.` : `${items.length} intelligence records · no matches for these filters.`;
    document.querySelector('#intel-table').innerHTML = makeTable(['IOC / entity', 'Category / type', 'Confidence', 'Malware / actor / CVE context', 'Source / reference', 'Expires', 'Notes', 'Actions'], rows, 'No intelligence records yet. Add verified local IOCs, malware context, actor information, or CVE notes.');
  }

  function normalizeIntelRecord(raw, sourceFallback = 'Imported source') {
    if (typeof raw === 'string') raw = { value: raw };
    if (!raw || typeof raw !== 'object') return null;
    const fields = Object.fromEntries(Object.entries(raw).map(([key, value]) => [String(key).toLowerCase().replace(/[^a-z0-9]/g, ''), value]));
    const pick = (...keys) => {
      for (const key of keys) if (fields[key] !== undefined && fields[key] !== null && fields[key] !== '') return String(fields[key]).trim();
      return '';
    };
    let value = pick('value', 'indicator', 'ioc', 'ip', 'ipaddress', 'domain', 'hostname', 'url', 'hash', 'sha256', 'md5', 'cve', 'actor', 'threatactor', 'malwarefamily', 'name');
    if (!value) return null;
    const rawCategory = pick('category', 'recordcategory', 'intelcategory').toLowerCase().replace(/[^a-z0-9]/g, '');
    let rawType = pick('type', 'indicatortype', 'ioctype', 'kind').toLowerCase().replace(/[^a-z0-9]/g, '');
    if (!rawType) rawType = rawCategory.includes('malware') ? 'malwarefamily' : rawCategory.includes('actor') ? 'threatactor' : rawCategory === 'cve' || /^CVE-\d{4}-\d{4,}$/i.test(value) ? 'cve' : parseIp(value)?.family.toLowerCase() || (/^https?:\/\//i.test(value) ? 'url' : /^[a-f\d]{64}$/i.test(value) ? 'sha256' : /^[a-f\d]{32}$/i.test(value) ? 'md5' : /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i.test(value) || rawCategory === 'ioc' ? 'domain' : 'other');
    const typeAliases = { sha256: 'SHA-256', sha2: 'SHA-256', hash: 'SHA-256', md5: 'MD5', domain: 'Domain', hostname: 'Domain', fqdn: 'Domain', ipv4: 'IPv4', ipv6: 'IPv6', ip: parseIp(value)?.family || 'Other', url: 'URL', uri: 'URL', cve: 'CVE', malware: 'Malware family', malwarefamily: 'Malware family', threatactor: 'Threat actor', actor: 'Threat actor' };
    const type = typeAliases[rawType] || intelTypes.find((candidate) => candidate.toLowerCase().replace(/[^a-z0-9]/g, '') === rawType) || 'Other';
    const category = rawCategory.includes('malware') ? 'Malware intelligence' : rawCategory.includes('actor') ? 'Threat actor' : rawCategory === 'cve' ? 'CVE' : rawCategory === 'other' ? 'Other'
      : type === 'CVE' ? 'CVE' : type === 'Threat actor' ? 'Threat actor' : type === 'Malware family' ? 'Malware intelligence' : 'IOC';
    const normalizeDate = (value) => {
      if (!value) return '';
      if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        const parsed = new Date(`${value}T00:00:00Z`);
        return !Number.isNaN(parsed.valueOf()) && parsed.toISOString().slice(0, 10) === value ? value : '';
      }
      if (/^\d{4}-\d{2}-\d{2}T/.test(value)) {
        const parsed = new Date(value);
        return Number.isNaN(parsed.valueOf()) ? '' : parsed.toISOString().slice(0, 10);
      }
      return '';
    };
    const rawExpiry = pick('expiresat', 'expiry', 'expires');
    const expiry = normalizeDate(rawExpiry);
    if (rawExpiry && !expiry) return null;
    const record = {
      value, type, category,
      confidence: severities.find((item) => item === pick('confidence', 'severity', 'risk').toLowerCase()) || 'medium',
      source: (pick('source', 'publisher', 'provider', 'origin') || sourceFallback).slice(0, 240),
      ipCategory: ['Blacklist', 'Malicious IP', 'Spam source'].includes(pick('ipcategory', 'listcategory')) ? pick('ipcategory', 'listcategory') : 'Blacklist',
      firstSeen: normalizeDate(pick('firstseen', 'firstobserved')), lastSeen: normalizeDate(pick('lastseen', 'lastobserved')), expiresAt: expiry,
      malwareFamily: pick('malwarefamily', 'family').slice(0, 240), platform: pick('platform', 'operatingsystem').slice(0, 240), actorAliases: pick('actoraliases', 'aliases').slice(0, 500),
      motivation: pick('motivation').slice(0, 500), targetSectors: pick('targetsectors', 'targets', 'sectors').slice(0, 500), techniques: pick('techniques', 'ttps', 'attacktechniques').slice(0, 1000),
      affectedProduct: pick('affectedproduct', 'product', 'affected').slice(0, 500), cvss: pick('cvss', 'cvssscore'), fixedVersion: pick('fixedversion', 'remediationversion').slice(0, 240),
      reference: pick('reference', 'referenceurl', 'advisory', 'link').slice(0, 1000), notes: pick('notes', 'context', 'description').slice(0, 2000)
    };
    if (['IPv4', 'IPv6'].includes(type)) {
      const parsed = parseIp(record.value);
      if (parsed?.family !== type) return null;
      record.value = parsed.address;
    } else if (type === 'SHA-256' && !/^[a-f\d]{64}$/i.test(record.value)) return null;
    else if (type === 'MD5' && !/^[a-f\d]{32}$/i.test(record.value)) return null;
    else if (type === 'CVE') {
      if (!/^CVE-\d{4}-\d{4,}$/i.test(record.value)) return null;
      record.value = record.value.toUpperCase();
    } else if (type === 'Domain') {
      try {
        const hostname = new URL(/^https?:\/\//i.test(record.value) ? record.value : `https://${record.value}`).hostname.toLowerCase().replace(/^www\./, '');
        if (!hostname || hostname.length > 253 || !hostname.split('.').every((label) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label))) return null;
        record.value = hostname;
      }
      catch { return null; }
    } else if (type === 'URL') {
      try {
        const parsed = new URL(/^https?:\/\//i.test(record.value) ? record.value : `https://${record.value}`);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
        record.value = parsed.href;
      } catch { return null; }
    }
    record.value = record.value.slice(0, 2048);
    if (record.notes) record.notes = record.notes.slice(0, 2000);
    const cvss = Number(record.cvss);
    if (record.cvss && (!Number.isFinite(cvss) || cvss < 0 || cvss > 10)) return null;
    record.cvss = record.cvss ? cvss.toFixed(1) : '';
    return record;
  }

  function parseIntelImport(evidence, sourceName = 'Imported source') {
    const trimmed = evidence.trim();
    if (!trimmed) return [];
    try {
      const parsed = JSON.parse(trimmed);
      const records = Array.isArray(parsed) ? parsed : [parsed.indicators, parsed.iocs, parsed.threatIndicators, parsed.records, parsed.objects, parsed.data, parsed.results].find(Array.isArray) || [parsed];
      return records.map((record) => normalizeIntelRecord(record, sourceName)).filter(Boolean).slice(0, 500);
    } catch { /* Continue with CSV or one-value-per-line text. */ }
    const lines = trimmed.split(/\r?\n/).filter((line) => line.trim());
    const rows = lines.map(csvValues);
    const headers = (rows[0] || []).map((value) => value.toLowerCase().replace(/[^a-z0-9]/g, ''));
    const hasHeader = headers.some((value) => ['value', 'indicator', 'ioc', 'ip', 'ipaddress', 'domain', 'hostname', 'url', 'hash', 'sha256', 'md5', 'cve', 'actor', 'threatactor'].includes(value));
    const records = hasHeader && rows.length > 1
      ? rows.slice(1).map((values) => normalizeIntelRecord(Object.fromEntries(headers.map((key, index) => [key, values[index] || ''])), sourceName))
      : lines.map((line) => normalizeIntelRecord(line.trim(), sourceName));
    const unique = new Map();
    for (const record of records.filter(Boolean)) unique.set(`${record.type}:${record.value.toLowerCase()}`, record);
    return [...unique.values()].slice(0, 500);
  }

  async function reviewIntelImport() {
    const file = document.querySelector('#intel-import-file').files[0];
    const pasted = document.querySelector('#intel-import-input').value.trim();
    if (file && file.size > MAX_LOG_BYTES) return toast(`Choose an intelligence file smaller than ${MAX_LOG_BYTES / 1048576} MB.`, true);
    if (!file && !pasted) return toast('Choose a file or paste intelligence records first.', true);
    document.querySelector('#intel-import-summary').textContent = 'Reading supplied intelligence locally…';
    let fileText = '';
    try { fileText = file ? await file.text() : ''; }
    catch { return toast('Unable to read this intelligence file.', true); }
    if (new Blob([pasted, fileText]).size > MAX_LOG_BYTES) return toast(`Combined intelligence is too large. Keep it under ${MAX_LOG_BYTES / 1048576} MB.`, true);
    const imported = [...parseIntelImport(pasted, 'Pasted source'), ...parseIntelImport(fileText, file?.name || 'Imported source')];
    lastIntelCandidates = [...new Map(imported.map((item) => [`${item.type}:${item.value.toLowerCase()}`, item])).values()].slice(0, 500);
    document.querySelector('#intel-import-add-all').disabled = lastIntelCandidates.length === 0;
    document.querySelector('#intel-import-summary').textContent = lastIntelCandidates.length
      ? `${lastIntelCandidates.length} valid record${lastIntelCandidates.length === 1 ? '' : 's'} ready for review. Unsupported or malformed rows were skipped.`
      : 'No valid intelligence rows found. Check the type and value fields.';
    document.querySelector('#intel-import-results').innerHTML = lastIntelCandidates.map((item, index) => `<article class="intel-import-item"><div><strong>${escapeHTML(item.value)}</strong><small>${escapeHTML(item.category)} · ${escapeHTML(item.type)} · ${escapeHTML(item.confidence)} confidence · ${escapeHTML(item.source)}</small><small>${escapeHTML(item.notes || item.affectedProduct || item.malwareFamily || item.actorAliases || 'No context notes')}</small></div><button type="button" class="mini-button" data-intel-create="${index}">Add</button></article>`).join('');
    logActivity(`intel.import.review · ${lastIntelCandidates.length} candidate(s)`);
    persist();
  }

  function addIntelRecord(item, notify = true) {
    if (!item?.value) return false;
    const duplicate = state.indicators.some((saved) => saved.type === item.type && String(saved.value).toLowerCase() === String(item.value).toLowerCase());
    if (duplicate) { if (notify) toast('This indicator or intelligence record is already saved.'); return false; }
    state.indicators.unshift({ id: id(), date: timestamp(), ...item });
    logActivity(`intel.create · ${item.type} · ${item.value}`);
    return true;
  }

  function addReviewedIntel() {
    if (!lastIntelCandidates.length) return toast('Review an intelligence file first.', true);
    const count = lastIntelCandidates.reduce((total, item) => total + (addIntelRecord(item, false) ? 1 : 0), 0);
    if (!count) return toast('All reviewed records are already saved.');
    persist();
    toast(`${count} intelligence record${count === 1 ? '' : 's'} saved locally.`);
  }

  function extractIntelCandidates(text) {
    const found = new Map();
    let truncated = false;
    const add = (type, value, line) => {
      const key = `${type}:${value.toLowerCase()}`;
      if (found.has(key)) return;
      if (found.size >= 500) { truncated = true; return; }
      found.set(key, { type, value, line: line.slice(0, 240) });
    };
    const lines = String(text || '').split(/\r?\n/);
    lines.forEach((line) => {
      for (const match of line.matchAll(/https?:\/\/[^\s<>{}"']+/gi)) {
        try { const parsed = new URL(match[0].replace(/[),.;!?]+$/, '')); add('URL', parsed.href, line); add('Domain', parsed.hostname.toLowerCase(), line); } catch { /* Ignore malformed URL text. */ }
      }
      for (const match of line.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
        const parsed = parseIp(match[0]);
        if (parsed) add(parsed.family, parsed.address, line);
      }
      for (const match of line.matchAll(/(?<![\w:])(?:[a-f\d]{0,4}:){2,7}[a-f\d]{0,4}(?![\w:])/gi)) {
        const parsed = parseIp(match[0]);
        if (parsed) add(parsed.family, parsed.address, line);
      }
      for (const match of line.matchAll(/\b[a-f\d]{64}\b/gi)) add('SHA-256', match[0].toLowerCase(), line);
      for (const match of line.matchAll(/\b[a-f\d]{32}\b/gi)) add('MD5', match[0].toLowerCase(), line);
      for (const match of line.matchAll(/\bCVE-\d{4}-\d{4,}\b/gi)) add('CVE', match[0].toUpperCase(), line);
      for (const match of line.matchAll(/(?<![@\w])(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}\b/gi)) add('Domain', match[0].toLowerCase(), line);
    });
    return { items: [...found.values()], truncated };
  }

  function intelMatchesCandidate(candidate, item) {
    const type = String(item.type || '').toLowerCase();
    const value = String(item.value || '').trim().toLowerCase();
    if (candidate.type === 'IPv4' || candidate.type === 'IPv6') return ['ipv4', 'ipv6', 'ip'].includes(type) && parseIp(value)?.address === candidate.value.toLowerCase();
    if (candidate.type === 'SHA-256') return ['sha-256', 'sha256', 'hash'].includes(type) && value === candidate.value.toLowerCase();
    if (candidate.type === 'MD5') return type === 'md5' && value === candidate.value.toLowerCase();
    if (candidate.type === 'CVE') return type === 'cve' && value === candidate.value.toLowerCase();
    let savedHost = value;
    if (['url', 'uri'].includes(type)) {
      try { savedHost = new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase(); } catch { /* Keep original indicator. */ }
    }
    if (candidate.type === 'Domain') {
      if (['domain', 'hostname'].includes(type)) return candidate.value.toLowerCase() === savedHost || candidate.value.toLowerCase().endsWith(`.${savedHost}`);
      if (['url', 'uri'].includes(type)) return candidate.value.toLowerCase() === savedHost || candidate.value.toLowerCase().endsWith(`.${savedHost}`);
    }
    if (candidate.type === 'URL') {
      if (['url', 'uri'].includes(type)) {
        try { return new URL(value.includes('://') ? value : `https://${value}`).href.toLowerCase() === candidate.value.toLowerCase(); } catch { return value === candidate.value.toLowerCase(); }
      }
      if (['domain', 'hostname'].includes(type)) {
        try { const host = new URL(candidate.value).hostname.toLowerCase(); return host === savedHost || host.endsWith(`.${savedHost}`); } catch { return false; }
      }
    }
    return false;
  }

  async function runIntelSweep() {
    const file = document.querySelector('#intel-sweep-file').files[0];
    const pasted = document.querySelector('#intel-sweep-input').value.trim();
    if (file && file.size > MAX_LOG_BYTES) return toast(`Choose a report smaller than ${MAX_LOG_BYTES / 1048576} MB.`, true);
    if (!file && !pasted) return toast('Choose a report or paste evidence first.', true);
    let fileText = '';
    try { fileText = file ? await file.text() : ''; }
    catch { return toast('Unable to read this report file.', true); }
    const evidence = [pasted, fileText].filter(Boolean).join('\n');
    if (new Blob([evidence]).size > MAX_LOG_BYTES) return toast(`Combined evidence is too large. Keep it under ${MAX_LOG_BYTES / 1048576} MB.`, true);
    const extraction = extractIntelCandidates(evidence);
    const candidates = extraction.items;
    const indicators = activeThreatIndicators().filter(intelIsIoc);
    const matches = [];
    let matchCount = 0;
    let highest = 'low';
    const severityOrder = { low: 1, medium: 2, high: 3, critical: 4 };
    for (const candidate of candidates) for (const indicator of indicators) if (intelMatchesCandidate(candidate, indicator)) {
      matchCount++;
      const confidence = severities.includes(indicator.confidence) ? indicator.confidence : 'medium';
      if (severityOrder[confidence] > severityOrder[highest]) highest = confidence;
      if (matches.length < 100) matches.push({ candidate, indicator });
    }
    const capNote = extraction.truncated ? ' Candidate extraction was capped at 500 unique values.' : '';
    const matchNote = matchCount > matches.length ? ` Showing the first ${matches.length} matches.` : '';
    document.querySelector('#intel-sweep-summary').textContent = `${extraction.truncated ? 'At least ' : ''}${candidates.length} unique indicator(s) extracted · ${matchCount} exact / domain local match(es) against ${indicators.length} active IOC record(s).${capNote}${matchNote} ${matchCount ? 'Review the matched source and confidence.' : 'No configured IOC matched; this is not proof the evidence is benign.'}`;
    document.querySelector('#intel-sweep-results').innerHTML = matches.map(({ candidate, indicator }) => `<article class="intel-sweep-match"><div><strong>${escapeHTML(candidate.value)}</strong>${severityPill(indicator.confidence)}<small>Matched ${escapeHTML(indicator.type)} record · ${escapeHTML(indicator.source || 'Operator supplied')} · ${escapeHTML(indicator.ipCategory || intelRecordCategory(indicator))}</small><small>Evidence line: ${escapeHTML(redactSensitiveEvidence(candidate.line))}</small></div></article>`).join('');
    recordObservation('threat', 'Local IOC sweep', 'Threat Intelligence', `${candidates.length} unique indicator(s) extracted · ${matchCount} local IOC match(es); raw supplied evidence was not stored.`, { type: 'IOC detection', severity: highest, indicator: matchCount ? `${matchCount} local match(es)` : '', matchCount, matches: matches.map(({ candidate, indicator }) => ({ type: candidate.type, value: candidate.value, confidence: indicator.confidence, source: indicator.source, recordType: indicator.type })) });
    logActivity(`intel.ioc-sweep · ${candidates.length} extracted · ${matchCount} matched`);
    persist();
  }

  function renderVulnerabilityWorkspace() {
    const findings = Array.isArray(state.vulnerabilities) ? state.vulnerabilities : [];
    const resolved = (item) => ['remediated', 'accepted'].includes(item.status);
    document.querySelector('#vuln-stat-total').textContent = findings.length;
    document.querySelector('#vuln-stat-priority').textContent = findings.filter((item) => ['critical', 'high'].includes(item.severity) && !resolved(item)).length;
    document.querySelector('#vuln-stat-pending').textContent = findings.filter((item) => !resolved(item)).length;
    document.querySelector('#vuln-stat-fixed').textContent = findings.filter((item) => item.status === 'remediated').length;

    const query = document.querySelector('#vuln-search').value.trim().toLowerCase();
    const severity = document.querySelector('#vuln-severity-filter').value;
    const status = document.querySelector('#vuln-status-filter').value;
    const filtered = findings.filter((item) => {
      if (severity !== 'all' && item.severity !== severity) return false;
      if (status !== 'all' && item.status !== status) return false;
      return !query || [item.title, item.asset, item.reference, item.owner, item.details, item.remediation, item.patchVersion]
        .some((value) => String(value || '').toLowerCase().includes(query));
    }).sort((a, b) => ({ critical: 4, high: 3, medium: 2, low: 1 }[b.severity] || 0) - ({ critical: 4, high: 3, medium: 2, low: 1 }[a.severity] || 0));
    const rows = filtered.map((item) => {
      const statusOptions = vulnerabilityStatuses.map((value) => `<option value="${escapeHTML(value)}" ${item.status === value ? 'selected' : ''}>${escapeHTML(value === 'accepted' ? 'risk accepted' : value)}</option>`).join('');
      const cvss = item.cvss !== '' && item.cvss !== undefined && item.cvss !== null ? `CVSS ${escapeHTML(item.cvss)}` : 'CVSS not supplied';
      const risk = Number.isFinite(Number(item.riskScore)) ? Number(item.riskScore) : calculateVulnerabilityRisk(item.severity, item.cvss, item.criticality, item.internetFacing);
      return `<tr>
        <td class="vuln-title-cell"><strong>${escapeHTML(item.title)}</strong><small>${escapeHTML(item.details || 'No evidence notes supplied.')}</small></td>
        <td>${escapeHTML(item.asset || 'Unassigned')}<small>${escapeHTML(item.component || '')}</small></td>
        <td>${severityPill(item.severity)}</td>
        <td>${item.reference ? `<code>${escapeHTML(item.reference)}</code>` : '—'}<small>${cvss}</small></td>
        <td><span class="vuln-risk ${risk >= 75 ? 'high' : risk >= 45 ? 'medium' : 'low'}">${risk}/100</span></td>
        <td class="vuln-remediation-cell">${escapeHTML(item.remediation || 'Review the affected component and follow vendor guidance.')}</td>
        <td><select class="status-select" data-vuln-status="${escapeHTML(item.id)}" aria-label="Patch status for ${escapeHTML(item.title)}">${statusOptions}</select><small>${item.patchVersion ? `Patch: ${escapeHTML(item.patchVersion)}` : 'Patch reference not set'}</small></td>
        <td>${escapeHTML(item.dueDate || 'No target date')}<small>${escapeHTML(item.owner || 'No owner')}</small></td>
        <td><div class="row-actions"><button class="mini-button" type="button" data-edit-vulnerability="${escapeHTML(item.id)}">Edit</button><button class="mini-button" type="button" data-delete-record="vulnerabilities:${escapeHTML(item.id)}">Delete</button></div></td>
      </tr>`;
    });
    document.querySelector('#vuln-count').textContent = filtered.length ? `Showing ${filtered.length} of ${findings.length} tracked findings.` : `${findings.length} tracked findings · no matches for these filters.`;
    document.querySelector('#vulnerabilities-table').innerHTML = makeTable(['Finding / evidence', 'Asset / component', 'Severity', 'CVE / CVSS', 'Risk', 'Suggested action', 'Patch status', 'Target / owner', 'Actions'], rows, 'No findings tracked yet. Analyze authorized evidence or add a verified finding.');
  }

  function calculateVulnerabilityRisk(severity, cvss, criticality, internetFacing) {
    const score = Number(cvss);
    const hasCvss = cvss !== '' && cvss !== null && cvss !== undefined;
    const base = hasCvss && Number.isFinite(score) && score >= 0 && score <= 10
      ? Math.round(score * 10)
      : ({ critical: 92, high: 76, medium: 52, low: 26 }[severity] || 26);
    const assetAdjustment = { low: 0, medium: 5, high: 10, critical: 15 }[criticality] || 0;
    return Math.min(100, base + assetAdjustment + (internetFacing ? 10 : 0));
  }

  function severityFromCvss(value) {
    if (value === '' || value === null || value === undefined) return '';
    const score = Number(value);
    if (!Number.isFinite(score) || score < 0 || score > 10) return '';
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
  }

  function redactSensitiveEvidence(value) {
    return String(value || '').replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/gi, '[PRIVATE KEY REDACTED]')
      .replace(/(\b(?:authorization|cookie|set-cookie)\b\s*[:=]\s*)[^\r\n]+/gi, '$1[REDACTED]')
      .replace(/(\b[\w.-]*(?:password|passwd|secret(?:[_-]?access)?[_-]?key|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|connection[_-]?string|refresh[_-]?token)\b\s*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^"',\s}]+)/gi, '$1"[REDACTED]"')
      .slice(0, 700);
  }

  const vulnerabilityRules = [
    { id: 'legacy-tls', pattern: /\b(?:SSL\s*v?3(?:\.0)?|TLS\s*v?1\.[01])\b|\b(?:SSLv3|TLSv1(?:\.0|\.1)?)\b/i, title: 'Legacy TLS or SSL protocol observed', severity: 'high', remediation: 'Disable SSLv3 and TLS 1.0/1.1; enable current TLS versions and verify client compatibility.' },
    { id: 'default-credentials', pattern: /\b(?:default|factory) credentials?\b|\bdefault password\b/i, title: 'Default credentials may be in use', severity: 'critical', remediation: 'Replace vendor defaults with unique credentials, review authentication logs, and store secrets in an approved vault.' },
    { id: 'weak-ssh', pattern: /\b(?:PasswordAuthentication|PermitRootLogin)\s*(?:yes|true)\b/i, title: 'Risky SSH authentication setting', severity: 'high', remediation: 'Review SSH access policy; disable direct root login and prefer managed key based access with MFA where supported.' },
    { id: 'public-exposure', pattern: /\b(?:0\.0\.0\.0\/0|publicly accessible|public access enabled|allow all inbound)\b/i, title: 'Broad or public network exposure observed', severity: 'high', remediation: 'Confirm the intended exposure and restrict inbound rules to required ports and trusted source ranges.' },
    { id: 'debug-mode', pattern: /\bdebug\s*(?:mode\s*)?(?:=|:)?\s*(?:true|enabled|on)\b/i, title: 'Debug mode appears enabled', severity: 'medium', remediation: 'Disable debug mode in production and check that detailed errors or secrets are not exposed to users.' },
    { id: 'directory-listing', pattern: /\b(?:directory listing|autoindex)\s*(?:=|:)?\s*(?:true|enabled|on)\b/i, title: 'Directory listing appears enabled', severity: 'medium', remediation: 'Disable directory indexing unless explicitly required; review exposed files and access controls.' },
    { id: 'missing-patch', pattern: /\b(?:unpatched|missing (?:security )?updates?|pending security patches?)\b/i, title: 'Missing or pending security patches reported', severity: 'high', remediation: 'Confirm the affected product and version, test the vendor security update, then schedule deployment and verification.' },
    { id: 'unsupported-software', pattern: /\b(?:end[- ]of[- ]life|unsupported software|out of support)\b/i, title: 'Unsupported software lifecycle reported', severity: 'high', remediation: 'Plan migration to a supported release; until then, document compensating controls and exposure.' },
    { id: 'plain-http', pattern: /\bhttp:\/\/[^\s"'<>]+/i, title: 'Unencrypted HTTP endpoint observed', severity: 'medium', remediation: 'Use HTTPS with a valid certificate and redirect HTTP traffic where appropriate; verify sensitive data is not sent in clear text.' },
    { id: 'weak-mfa', pattern: /\b(?:MFA|multi[- ]factor authentication)\s*(?:=|:)?\s*(?:disabled|off|not enabled|false)\b/i, title: 'Multi-factor authentication appears disabled', severity: 'high', remediation: 'Enable MFA for exposed and privileged accounts, then verify recovery and break-glass procedures.' }
  ];

  function vulnerabilityCvssFromLine(line) {
    const match = line.match(/(?:cvss(?:\s*(?:base\s*)?score)|security[- ]severity|baseScore)["']?\s*[:=]\s*["']?(10(?:\.0)?|[0-9](?:\.[0-9])?)/i)
      || line.match(/\bCVSS\s*:\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)(?!\s*\/)/i);
    if (!match) return '';
    const value = Number(match[1]);
    return value >= 0 && value <= 10 ? value.toFixed(1) : '';
  }

  function suggestedCveAction() {
    return 'Confirm the affected product and version against the vendor advisory; apply the fixed release or documented mitigation, then rescan.';
  }

  function assessVulnerabilityEvidence(evidence, asset, criticality, internetFacing) {
    const lines = evidence.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    const candidates = [];
    const seen = new Set();
    const add = (finding) => {
      const key = `${finding.reference || finding.ruleId}:${finding.asset}:${finding.title}`.toLowerCase();
      if (seen.has(key) || candidates.length >= 100) return;
      seen.add(key);
      finding.riskScore = calculateVulnerabilityRisk(finding.severity, finding.cvss, criticality, internetFacing);
      candidates.push(finding);
    };
    const cvePattern = /\bCVE-\d{4}-\d{4,}\b/gi;
    for (const match of evidence.matchAll(cvePattern)) {
      const reference = match[0].toUpperCase();
      const line = lines.find((value) => value.toUpperCase().includes(reference)) || reference;
      const cvss = vulnerabilityCvssFromLine(line);
      const severity = severityFromCvss(cvss) || (/\bcritical\b/i.test(line) ? 'critical' : /\bhigh\b/i.test(line) ? 'high' : /\bmedium\b/i.test(line) ? 'medium' : 'medium');
      add({ title: `${reference} identified in supplied evidence`, asset, component: '', reference, severity, cvss, criticality, internetFacing, status: 'open', ruleId: 'cve-reference', details: redactSensitiveEvidence(line), remediation: suggestedCveAction() });
    }
    for (const line of lines) {
      for (const rule of vulnerabilityRules) {
        if (!rule.pattern.test(line)) continue;
        rule.pattern.lastIndex = 0;
        const cvss = vulnerabilityCvssFromLine(line);
        add({ title: rule.title, asset, component: '', reference: '', severity: severityFromCvss(cvss) || rule.severity, cvss, criticality, internetFacing, status: 'open', ruleId: rule.id, details: redactSensitiveEvidence(line), remediation: rule.remediation });
      }
    }
    return candidates;
  }

  async function analyzeVulnerabilityEvidence() {
    const file = document.querySelector('#vuln-report-file').files[0];
    const pasted = document.querySelector('#vuln-evidence-input').value.trim();
    const summary = document.querySelector('#vuln-scan-summary');
    if (file && file.size > MAX_LOG_BYTES) return toast(`Choose a report smaller than ${MAX_LOG_BYTES / 1048576} MB.`, true);
    if (!file && !pasted) return toast('Choose a report or paste authorized evidence first.', true);
    summary.textContent = 'Reading supplied evidence locally…';
    let report = '';
    try { report = file ? await file.text() : ''; }
    catch { summary.textContent = 'The selected report could not be read.'; return toast('Unable to read this report file.', true); }
    const evidence = [pasted, report].filter(Boolean).join('\n');
    if (new Blob([evidence]).size > MAX_LOG_BYTES) return toast(`Combined evidence is too large. Keep it under ${MAX_LOG_BYTES / 1048576} MB.`, true);
    const asset = document.querySelector('#vuln-scan-asset').value.trim() || 'Unassigned asset';
    const criticality = document.querySelector('#vuln-scan-criticality').value;
    const internetFacing = document.querySelector('#vuln-scan-exposed').checked;
    lastVulnerabilityScan = assessVulnerabilityEvidence(evidence, asset, criticality, internetFacing);
    document.querySelector('#vuln-track-all').disabled = lastVulnerabilityScan.length === 0;
    const count = lastVulnerabilityScan.length;
    summary.textContent = count
      ? `${count} potential finding${count === 1 ? '' : 's'} from local evidence rules. Review each result before tracking; this is not a live or comprehensive vulnerability scan.`
      : 'No configured local rule matched this evidence. That does not establish that the asset is safe.';
    document.querySelector('#vuln-scan-findings').innerHTML = lastVulnerabilityScan.map((item, index) => `<article class="vuln-scan-finding"><div><div class="vuln-finding-heading"><strong>${escapeHTML(item.title)}</strong>${severityPill(item.severity)}<span class="vuln-risk ${item.riskScore >= 75 ? 'high' : item.riskScore >= 45 ? 'medium' : 'low'}">Risk ${item.riskScore}/100</span></div><p>${escapeHTML(item.details)}</p><small>${item.reference ? `${escapeHTML(item.reference)} · ` : ''}${item.cvss ? `CVSS ${escapeHTML(item.cvss)} · ` : ''}${escapeHTML(item.remediation)}</small></div><button class="mini-button" type="button" data-vuln-track="${index}">Track</button></article>`).join('');
    logActivity(`vulnerability.assess · ${count} candidate findings`);
    persist();
  }

  function trackVulnerabilityCandidate(item, notify = true) {
    if (!item) return false;
    const duplicate = state.vulnerabilities.some((entry) => entry.asset === item.asset && (entry.reference && item.reference ? entry.reference.toLowerCase() === item.reference.toLowerCase() : entry.title === item.title && entry.details === item.details));
    if (duplicate) { if (notify) toast('This finding is already tracked for the asset.'); return false; }
    state.vulnerabilities.unshift({ id: id(), date: timestamp(), ...item });
    logActivity(`vulnerability.create · ${item.reference || item.title}`);
    return true;
  }

  function trackAllVulnerabilityCandidates() {
    if (!lastVulnerabilityScan.length) return toast('Run an evidence assessment first.', true);
    const added = lastVulnerabilityScan.reduce((count, item) => count + (trackVulnerabilityCandidate(item, false) ? 1 : 0), 0);
    if (!added) return toast('All findings from this assessment are already tracked.');
    persist();
    toast(`${added} finding${added === 1 ? '' : 's'} added to the patch tracker.`);
  }

  function exportVulnerabilityReport() {
    const columns = ['date', 'title', 'asset', 'component', 'severity', 'cvss', 'riskScore', 'reference', 'status', 'owner', 'dueDate', 'patchVersion', 'remediation', 'details'];
    const csv = [columns.map(csvCell).join(','), ...state.vulnerabilities.map((item) => columns.map((key) => csvCell(item[key] ?? '')).join(','))].join('\r\n');
    download(`vulnerability-report-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
    logActivity('report.export · vulnerability CSV');
    persist();
  }

  const incidentPlaybooks = {
    'Account compromise': {
      containmentPlan: 'Use approved identity controls to suspend or restrict the affected account, revoke active sessions, and preserve authentication evidence.',
      removalPlan: 'Reset exposed credentials, remove unauthorized access methods, review privileged changes, and verify MFA and recovery settings.',
      recoveryNotes: 'Restore normal access only after identity validation; monitor sign-in events for renewed suspicious activity.',
      preventionNotes: 'Require MFA, review conditional access and recovery paths, and tune alerts for repeated failures and unusual sign-ins.'
    },
    Malware: {
      containmentPlan: 'If confirmed, isolate the affected endpoint using an approved EDR or network control and preserve relevant evidence.',
      removalPlan: 'Quarantine artifacts with approved endpoint tools, verify persistence removal, and update protection controls before reconnecting.',
      recoveryNotes: 'Restore from a known-good source, validate integrity and backups, then monitor the endpoint after reconnecting.',
      preventionNotes: 'Review endpoint coverage, patch cadence, least privilege, backup restore tests, and user reporting paths.'
    },
    'Data exposure': {
      containmentPlan: 'Restrict the exposed access path, preserve access logs, and identify the data and accounts within the authorized scope.',
      removalPlan: 'Revoke exposed credentials or tokens, remove unintended public access, and verify access controls with the service owner.',
      recoveryNotes: 'Confirm data integrity and service availability; complete required internal review and communications through approved processes.',
      preventionNotes: 'Review data classification, least-privilege permissions, secret handling, retention, and monitoring for bulk access.'
    },
    'Service disruption': {
      containmentPlan: 'Apply approved traffic or service controls, preserve operational logs, and coordinate changes with the service owner.',
      removalPlan: 'Remove the confirmed source of disruption or faulty change using the service team’s change process.',
      recoveryNotes: 'Restore service from a known-good state and validate health, dependencies, backups, and user-facing functions.',
      preventionNotes: 'Review resilience, capacity alerts, change safeguards, recovery objectives, and tested rollback procedures.'
    },
    'Suspicious activity': {
      containmentPlan: 'Preserve relevant logs and limit affected access only under an approved response procedure.',
      removalPlan: 'Remove unauthorized changes after confirming scope and ownership; verify there are no related persistence mechanisms.',
      recoveryNotes: 'Validate affected systems and accounts with their owners, then monitor for recurrence.',
      preventionNotes: 'Improve audit coverage, least privilege, alert thresholds, and analyst review procedures for similar activity.'
    },
    Other: {
      containmentPlan: 'Confirm scope and choose a proportionate containment action with the responsible system owner.',
      removalPlan: 'Document the confirmed cause and remove it through an approved, reversible change procedure.',
      recoveryNotes: 'Validate system health and data integrity with the owner before closing the case.',
      preventionNotes: 'Record the root cause, control gap, follow-up owner, and a review date.'
    }
  };

  const incidentDetectionRules = [
    { category: 'Account compromise', title: 'Possible account compromise indicators', severity: 'high', pattern: /\b(?:account compromise|credential compromise|unauthorized login|unrecognized sign[- ]?in|impossible travel|successful login after repeated failures)\b/i },
    { category: 'Account compromise', title: 'Repeated authentication failure indicators', severity: 'medium', pattern: /\b(?:repeated|multiple|brute[- ]force|password spray)[\w\s-]{0,50}\b(?:login|sign.?in|authentication|account)\b/i },
    { category: 'Malware', title: 'Possible malware or ransomware indicators', severity: 'critical', pattern: /\b(?:ransomware|malware detected|trojan detected|virus detected|malicious payload|files? encrypted by)\b/i },
    { category: 'Data exposure', title: 'Possible data exposure or exfiltration indicators', severity: 'high', pattern: /\b(?:data exfiltration|data exfil|sensitive data exposure|data leak|unauthorized data export|large outbound transfer)\b/i },
    { category: 'Service disruption', title: 'Possible service disruption indicators', severity: 'high', pattern: /\b(?:service outage|service unavailable|denial[- ]of[- ]service|dos attack|critical service stopped|system downtime)\b/i },
    { category: 'Suspicious activity', title: 'Possible suspicious system activity', severity: 'high', pattern: /\b(?:privilege escalation|suspicious process|unauthorized access|persistence mechanism|unexpected admin|lateral movement)\b/i }
  ];

  function analyzeIncidentText(evidence, asset) {
    const candidates = [];
    const seen = new Set();
    for (const line of evidence.split(/\r?\n/).map((value) => value.trim()).filter(Boolean)) {
      for (const rule of incidentDetectionRules) {
        if (!rule.pattern.test(line)) continue;
        const key = `${rule.category}:${line}`.toLowerCase();
        if (seen.has(key) || candidates.length >= 100) continue;
        seen.add(key);
        const plan = incidentPlaybooks[rule.category] || incidentPlaybooks.Other;
        candidates.push({
          title: rule.title, category: rule.category, severity: rule.severity, status: 'open', asset,
          containment: 'not started', removal: 'not started', recovery: 'not started', owner: '',
          details: redactSensitiveEvidence(line), ...plan
        });
      }
    }
    return candidates;
  }

  async function analyzeIncidentEvidence() {
    const file = document.querySelector('#incident-report-file').files[0];
    const pasted = document.querySelector('#incident-evidence-input').value.trim();
    const summary = document.querySelector('#incident-scan-summary');
    if (file && file.size > MAX_LOG_BYTES) return toast(`Choose a report smaller than ${MAX_LOG_BYTES / 1048576} MB.`, true);
    if (!file && !pasted) return toast('Choose a report or paste authorized evidence first.', true);
    summary.textContent = 'Reviewing supplied evidence locally…';
    lastIncidentCandidates = [];
    document.querySelector('#incident-scan-findings').innerHTML = '';
    document.querySelector('#incident-create-all').disabled = true;
    let report = '';
    try { report = file ? await file.text() : ''; }
    catch { summary.textContent = 'The selected report could not be read.'; return toast('Unable to read this report file.', true); }
    const evidence = [pasted, report].filter(Boolean).join('\n');
    if (new Blob([evidence]).size > MAX_LOG_BYTES) return toast(`Combined evidence is too large. Keep it under ${MAX_LOG_BYTES / 1048576} MB.`, true);
    const asset = document.querySelector('#incident-detect-asset').value.trim() || 'Unassigned asset';
    lastIncidentCandidates = analyzeIncidentText(evidence, asset);
    const count = lastIncidentCandidates.length;
    document.querySelector('#incident-create-all').disabled = count === 0;
    summary.textContent = count
      ? `${count} possible incident indicator${count === 1 ? '' : 's'} found in supplied evidence. Review and create a case for confirmed activity.`
      : 'No configured local indicator matched. This does not prove that no incident occurred.';
    document.querySelector('#incident-scan-findings').innerHTML = lastIncidentCandidates.map((item, index) => `<article class="incident-scan-finding"><div><div class="incident-finding-heading"><strong>${escapeHTML(item.title)}</strong>${severityPill(item.severity)}<span class="incident-category-tag">${escapeHTML(item.category)}</span></div><p>${escapeHTML(item.details)}</p><small>Containment: ${escapeHTML(item.containmentPlan)} · Removal: ${escapeHTML(item.removalPlan)}</small></div><button class="mini-button" type="button" data-incident-create="${index}">Create case</button></article>`).join('');
    logActivity(`incident.analyze · ${count} candidate indicators`);
    persist();
  }

  function createIncidentCase(item, notify = true) {
    if (!item) return false;
    const duplicate = state.incidents.some((entry) => entry.title === item.title && entry.asset === item.asset && entry.details === item.details && entry.status !== 'resolved');
    if (duplicate) { if (notify) toast('A matching active case already exists.'); return false; }
    state.incidents.unshift({ id: id(), date: timestamp(), ...item });
    logActivity(`incident.create · ${item.category} · ${item.title}`);
    return true;
  }

  function createAllIncidentCases() {
    if (!lastIncidentCandidates.length) return toast('Analyze evidence first.', true);
    const count = lastIncidentCandidates.reduce((total, item) => total + (createIncidentCase(item, false) ? 1 : 0), 0);
    if (!count) return toast('All candidate cases are already present in the register.');
    persist();
    toast(`${count} incident case${count === 1 ? '' : 's'} added to the register.`);
  }

  function exportIncidentRegister() {
    const columns = ['date', 'title', 'category', 'severity', 'status', 'asset', 'owner', 'details', 'containment', 'containmentPlan', 'removal', 'removalPlan', 'recovery', 'recoveryNotes', 'preventionNotes'];
    const csv = [columns.map(csvCell).join(','), ...state.incidents.map((item) => columns.map((key) => csvCell(item[key] ?? '')).join(','))].join('\r\n');
    download(`incident-register-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
    logActivity('report.export · incident register CSV');
    persist();
  }

  function exportIncidentCase(caseId) {
    const item = state.incidents.find((incident) => incident.id === caseId);
    if (!item) return toast('Incident case not found.', true);
    const safeName = String(item.title || 'incident').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'incident';
    download(`${safeName}-incident-report.json`, JSON.stringify({ exportedAt: timestamp(), ...item }, null, 2), 'application/json');
    logActivity(`report.export · incident · ${item.title}`);
    persist();
  }

  function assetText(value) {
    if (value === null || value === undefined) return '';
    if (Array.isArray(value)) return value.map(assetText).filter(Boolean).join('; ').slice(0, 500);
    if (typeof value === 'object') return JSON.stringify(value).slice(0, 500);
    return String(value).trim().slice(0, 500);
  }

  function assetFromObject(row) {
    if (typeof row === 'string') {
      const name = row.trim().slice(0, 160);
      return name ? { name, type: 'Other', criticality: 'medium', lifecycle: 'discovered', monitoring: 'unknown', internetFacing: false } : null;
    }
    if (!row || typeof row !== 'object') return null;
    const normalized = Object.fromEntries(Object.entries(row).map(([key, value]) => [String(key).toLowerCase().replace(/[^a-z0-9]/g, ''), value]));
    const pick = (...keys) => {
      for (const key of keys) if (normalized[key] !== undefined && normalized[key] !== null && normalized[key] !== '') return assetText(normalized[key]);
      return '';
    };
    const name = pick('name', 'assetname', 'hostname', 'host', 'devicename', 'device', 'ipaddress', 'ip', 'fqdn', 'resourceid', 'asset', 'id');
    if (!name) return null;
    const rawType = pick('type', 'assettype', 'category', 'deviceclass').toLowerCase();
    const type = rawType.includes('server') ? 'Server'
      : /endpoint|workstation|laptop|desktop|mobile/.test(rawType) ? 'Endpoint'
        : /network|router|switch|firewall/.test(rawType) ? 'Network device'
          : /cloud|virtual machine|vm|resource/.test(rawType) ? 'Cloud resource'
            : /application|web app|software service/.test(rawType) ? 'Application'
              : assetTypes.find((value) => value.toLowerCase() === rawType) || 'Other';
    const rawCriticality = pick('criticality', 'businesscriticality', 'priority').toLowerCase();
    const criticality = ['critical', 'high', 'medium', 'low'].find((value) => rawCriticality.includes(value)) || 'medium';
    const rawLifecycle = pick('lifecycle', 'lifecyclestatus', 'assetstate').toLowerCase();
    const lifecycle = assetLifecycles.find((value) => value === rawLifecycle) || 'discovered';
    const rawMonitor = pick('monitoring', 'monitoringstatus', 'health', 'healthstatus').toLowerCase();
    const monitoring = /offline|down|unreachable/.test(rawMonitor) ? 'offline'
      : /attention|warning|degraded|alert/.test(rawMonitor) ? 'attention'
        : /monitor|healthy|online|active|up/.test(rawMonitor) ? 'monitored' : 'unknown';
    const exposed = pick('internetfacing', 'publicfacing', 'publicaccess', 'exposed').toLowerCase();
    const item = {
      name, type, criticality, lifecycle, monitoring,
      hardwareModel: pick('hardwaremodel', 'model', 'devicemodel', 'hardware'),
      serialNumber: pick('serialnumber', 'serial', 'resourceid', 'assetid'),
      platform: pick('platform', 'os', 'operatingsystem', 'osname'),
      software: pick('software', 'application', 'applications', 'installedsoftware', 'product'),
      softwareVersion: pick('softwareversion', 'version', 'productversion', 'osversion'),
      owner: pick('owner', 'assignedto', 'team', 'department'),
      internetFacing: ['yes', 'true', '1', 'public'].includes(exposed),
      lastSeen: pick('lastseen', 'lastupdated', 'observedat'),
      notes: pick('notes', 'comments', 'description'),
      riskNotes: pick('risknotes', 'risk', 'findings', 'vulnerabilitynotes')
    };
    item.riskScore = calculateAssetRisk(item);
    return item;
  }

  function parseAssetInventory(evidence) {
    const trimmed = evidence.trim();
    if (!trimmed) return [];
    try {
      const parsed = JSON.parse(trimmed);
      const records = Array.isArray(parsed) ? parsed
        : [parsed.assets, parsed.devices, parsed.hosts, parsed.resources, parsed.items].find(Array.isArray) || [parsed];
      return records.map(assetFromObject).filter(Boolean).slice(0, 500);
    } catch { /* Continue with CSV or line based inventory text. */ }
    const lines = trimmed.split(/\r?\n/).filter((line) => line.trim());
    const parsedRows = lines.map((line) => csvValues(line));
    const header = (parsedRows[0] || []).map((value) => value.toLowerCase().replace(/[^a-z0-9]/g, ''));
    const hasHeader = header.some((value) => ['name', 'assetname', 'hostname', 'host', 'devicename', 'ipaddress', 'asset'].includes(value));
    if (hasHeader && parsedRows.length > 1) {
      return parsedRows.slice(1).map((values) => assetFromObject(Object.fromEntries(header.map((key, index) => [key, values[index] || ''])))).filter(Boolean).slice(0, 500);
    }
    return lines.map((line) => assetFromObject(line)).filter(Boolean).slice(0, 500);
  }

  async function reviewAssetInventory() {
    const file = document.querySelector('#asset-inventory-file').files[0];
    const pasted = document.querySelector('#asset-inventory-input').value.trim();
    const summary = document.querySelector('#asset-discovery-summary');
    if (file && file.size > MAX_LOG_BYTES) return toast(`Choose an inventory file smaller than ${MAX_LOG_BYTES / 1048576} MB.`, true);
    if (!file && !pasted) return toast('Choose an inventory file or paste asset rows first.', true);
    summary.textContent = 'Reading inventory locally…';
    let report = '';
    try { report = file ? await file.text() : ''; }
    catch { summary.textContent = 'The selected inventory could not be read.'; return toast('Unable to read this inventory file.', true); }
    const evidence = [pasted, report].filter(Boolean).join('\n');
    if (new Blob([evidence]).size > MAX_LOG_BYTES) return toast(`Combined inventory is too large. Keep it under ${MAX_LOG_BYTES / 1048576} MB.`, true);
    lastAssetCandidates = parseAssetInventory(evidence);
    document.querySelector('#asset-discovery-create-all').disabled = lastAssetCandidates.length === 0;
    summary.textContent = lastAssetCandidates.length
      ? `${lastAssetCandidates.length} recognizable asset row${lastAssetCandidates.length === 1 ? '' : 's'} found. Review and add only assets in your authorized inventory.`
      : 'No recognizable asset rows found. Use a header such as name, hostname, type, platform, owner, or paste one asset identifier per line.';
    document.querySelector('#asset-discovery-results').innerHTML = lastAssetCandidates.map((item, index) => `<article class="asset-discovery-item"><div><strong>${escapeHTML(item.name)}</strong><small>${escapeHTML([item.type, item.hardwareModel, item.platform, item.software].filter(Boolean).join(' · ') || 'Details can be completed in the inventory')}</small><small>Criticality ${escapeHTML(item.criticality)} · monitoring ${escapeHTML(item.monitoring)} · risk ${item.riskScore}/100</small></div><button class="mini-button" type="button" data-asset-create="${index}">Add asset</button></article>`).join('');
    logActivity(`asset.discovery.review · ${lastAssetCandidates.length} candidates`);
    persist();
  }

  function createAssetRecord(item, notify = true) {
    if (!item?.name) return false;
    const duplicate = state.assets.some((asset) => asset.name.trim().toLowerCase() === item.name.trim().toLowerCase());
    if (duplicate) { if (notify) toast('An asset with this name is already in the inventory.'); return false; }
    const asset = { id: id(), date: timestamp(), lifecycle: 'discovered', monitoring: 'unknown', criticality: 'medium', ...item };
    asset.riskScore = calculateAssetRisk(asset);
    state.assets.unshift(asset);
    logActivity(`asset.create · ${asset.name}`);
    return true;
  }

  function addReviewedAssets() {
    if (!lastAssetCandidates.length) return toast('Review an inventory first.', true);
    const count = lastAssetCandidates.reduce((total, item) => total + (createAssetRecord(item, false) ? 1 : 0), 0);
    if (!count) return toast('All reviewed assets are already in the inventory.');
    persist();
    toast(`${count} asset${count === 1 ? '' : 's'} added to the inventory.`);
  }

  function exportAssetReport() {
    const columns = ['name', 'type', 'hardwareModel', 'serialNumber', 'platform', 'software', 'softwareVersion', 'criticality', 'riskScore', 'internetFacing', 'monitoring', 'lifecycle', 'owner', 'lastSeen', 'notes', 'riskNotes'];
    const safeCell = (value) => {
      const textValue = String(value ?? '');
      return csvCell(/^\s*[=+\-@\t\r\n]/.test(textValue) ? `'${textValue}` : textValue);
    };
    const csv = [columns.map(safeCell).join(','), ...state.assets.map((item) => columns.map((key) => safeCell(item[key])).join(','))].join('\r\n');
    download(`asset-inventory-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
    logActivity('report.export · asset inventory CSV');
    persist();
  }

  const moduleReportDefinitions = [
    { key: 'threat', mark: 'TD', title: 'Threat Detection', view: 'threat', description: 'Saved authentication, suspicious activity, file, and data protection review records.' },
    { key: 'vulnerability', mark: 'VU', title: 'Vulnerability', view: 'vulnerabilities', description: 'Tracked findings, severity, CVE references, risk, and remediation / patch status.' },
    { key: 'url', mark: 'URL', title: 'URL Scan', view: 'url', description: 'Saved URL structure, phishing, malware, safety, and local indicator reviews.' },
    { key: 'phishing', mark: 'PH', title: 'Phishing', view: 'phishing', description: 'Saved email, look-alike site, URL, and sensitive-data review summaries.' },
    { key: 'ip', mark: 'IP', title: 'IP Reputation', view: 'ip', description: 'Saved local IP reviews and related IP alerts.' },
    { key: 'logs', mark: 'LOG', title: 'Log Analysis', view: 'logs', description: 'Saved log snapshot summaries and alerts selected for the workspace.' },
    { key: 'incident', mark: 'IR', title: 'Incident Response', view: 'incidents', description: 'Incident classification, case status, containment, removal, recovery, and prevention notes.' },
    { key: 'asset', mark: 'AS', title: 'Asset Inventory', view: 'assets', description: 'Hardware, software, lifecycle, monitoring, ownership, and asset risk records.' },
    { key: 'intelligence', mark: 'TI', title: 'Threat Intelligence', view: 'intel', description: 'Locally saved indicators with type, confidence, source, expiry, and notes.' },
  ];

  function reportRecords(kind) {
    const events = state.events || [];
    const observations = state.observations || [];
    let records;
    if (kind === 'threat') records = [...observations.filter((item) => item.source === 'Threat Detection'), ...events.filter((item) => item.source === 'Threat Detection')];
    else if (kind === 'vulnerability') records = [...(state.vulnerabilities || []), ...events.filter((item) => item.type === 'Vulnerability')];
    else if (kind === 'url') records = [...observations.filter((item) => item.source === 'URL Security'), ...events.filter((item) => item.source === 'URL Security')];
    else if (kind === 'phishing') records = [...observations.filter((item) => item.source === 'Phishing Detection' || item.category === 'phishing'), ...events.filter((item) => item.source === 'Phishing Detection' || item.alertCategory === 'phishing')];
    else if (kind === 'ip') records = [...observations.filter((item) => item.source === 'IP Reputation' || item.category === 'ip'), ...events.filter((item) => item.source === 'IP Reputation' || item.alertCategory === 'ip')];
    else if (kind === 'logs') records = [...observations.filter((item) => item.source === 'Log Analyzer' || item.category === 'log'), ...events.filter((item) => item.source === 'Log Analyzer' || item.alertCategory === 'log')];
    else if (kind === 'incident') records = state.incidents || [];
    else if (kind === 'asset') records = state.assets || [];
    else if (kind === 'intelligence') records = [...(state.indicators || []), ...observations.filter((item) => item.source === 'Threat Intelligence')];
    else return [];
    const unique = new Map();
    for (const item of records) {
      const key = item.id || JSON.stringify(item);
      if (!unique.has(key)) unique.set(key, item);
    }
    return [...unique.values()].sort((a, b) => Date.parse(b.observedAt || b.date || b.generatedAt || 0) - Date.parse(a.observedAt || a.date || a.generatedAt || 0));
  }

  function renderReportsWorkspace() {
    const reports = moduleReportDefinitions.map((definition) => ({ ...definition, records: reportRecords(definition.key) }));
    const ids = new Set(reports.flatMap((report) => report.records.map((item) => item.id || JSON.stringify(item))));
    document.querySelector('#report-stat-types').textContent = reports.length;
    document.querySelector('#report-stat-records').textContent = ids.size;
    document.querySelector('#report-stat-updated').textContent = state.updatedAt ? niceDate(state.updatedAt) : 'No records yet';
    document.querySelector('#module-report-grid').innerHTML = reports.map((report) => {
      const last = report.records[0];
      const latest = last ? niceDate(last.observedAt || last.date || last.generatedAt) : 'No saved records yet';
      return `<article class="panel report-module-card">
        <div class="report-module-heading"><span class="report-module-mark" aria-hidden="true">${escapeHTML(report.mark)}</span><div><h2>${escapeHTML(report.title)} report</h2><p>${escapeHTML(report.description)}</p></div></div>
        <div class="report-module-meta"><span><b>${report.records.length}</b> record${report.records.length === 1 ? '' : 's'}</span><span>Latest: ${escapeHTML(latest)}</span></div>
        <div class="report-module-actions"><button type="button" class="button subtle" data-action="export-module-report" data-report="${report.key}" data-format="csv">Download CSV</button><button type="button" class="button subtle" data-action="export-module-report" data-report="${report.key}" data-format="json">Download JSON</button><button type="button" class="mini-button" data-view="${report.view}">Open tool</button></div>
      </article>`;
    }).join('');
  }

  function reportCsvValue(value) {
    if (Array.isArray(value)) value = value.join(' | ');
    else if (value && typeof value === 'object') value = JSON.stringify(value);
    const textValue = String(value ?? '');
    return csvCell(/^\s*[=+\-@\t\r\n]/.test(textValue) ? `'${textValue}` : textValue);
  }

  function exportModuleReport(kind, format) {
    const definition = moduleReportDefinitions.find((item) => item.key === kind);
    if (!definition) return toast('Unknown report type.', true);
    const records = reportRecords(kind);
    const generatedAt = timestamp();
    const report = { reportType: definition.title, generatedAt, scope: 'Local browser workspace records available at generation time.', recordCount: records.length, records };
    const filename = `cybershield-${kind}-report-${generatedAt.slice(0, 10)}`;
    if (format === 'json') download(`${filename}.json`, JSON.stringify(report, null, 2), 'application/json');
    else {
      const columns = [...new Set(['recordType', 'id', 'date', 'observedAt', 'title', 'type', 'category', 'severity', 'status', 'source', 'asset', 'indicator', 'details', ...records.flatMap((item) => Object.keys(item))])];
      const lines = [columns.map(reportCsvValue).join(','), ...records.map((item) => columns.map((key) => reportCsvValue(key === 'recordType' ? definition.title : item[key])).join(','))];
      download(`${filename}.csv`, lines.join('\r\n'), 'text/csv;charset=utf-8');
    }
    logActivity(`report.export · ${kind} · ${format.toUpperCase()}`);
    persist();
  }

  function renderThreatAlerts() {
    const target = document.querySelector('#threat-alert-feed');
    if (!target) return;
    const items = state.events.filter((event) => event.source === 'Threat Detection' && event.status !== 'resolved').slice(0, 8);
    target.innerHTML = items.length ? items.map((event) => `<div class="activity-row"><span><b>${severityPill(event.severity)}</b> ${escapeHTML(event.title)}<small>${escapeHTML(event.details || '')}</small></span><time>${escapeHTML(niceDate(event.date))}</time></div>`).join('') : '<div class="empty-message">No open Threat Detection alerts recorded yet.</div>';
  }

  function renderPhishingAlerts() {
    const target = document.querySelector('#phishing-alert-feed');
    if (!target) return;
    const items = state.events.filter((event) => event.source === 'Phishing Detection' && event.status !== 'resolved').slice(0, 8);
    target.innerHTML = items.length ? items.map((event) => `<div class="activity-row"><span><b>${severityPill(event.severity)}</b> ${escapeHTML(event.title)}<small>${escapeHTML(event.details || '')}</small></span><time>${escapeHTML(niceDate(event.date))}</time></div>`).join('') : '<div class="empty-message">No open phishing alerts recorded yet.</div>';
  }

  const ruleEnabled = () => true;

  function showResult(selector, heading, level, items) {
    const target = document.querySelector(selector);
    target.innerHTML = `<div class="result-title"><span class="risk ${level}">${escapeHTML(level.toUpperCase())}</span> ${escapeHTML(heading)}</div><ul>${items.map((item) => `<li>${escapeHTML(item)}</li>`).join('')}</ul>`;
  }

  function csvValues(line) {
    const values = [];
    let value = '';
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const char = line[i];
      if (char === '"' && quoted && line[i + 1] === '"') { value += '"'; i++; }
      else if (char === '"') quoted = !quoted;
      else if (char === ',' && !quoted) { values.push(value.trim()); value = ''; }
      else value += char;
    }
    values.push(value.trim());
    return values;
  }

  function flattenObject(value, prefix = '', out = {}) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return out;
    Object.entries(value).forEach(([key, item]) => {
      const path = prefix ? `${prefix}.${key}` : key;
      if (item && typeof item === 'object' && !Array.isArray(item)) flattenObject(item, path, out);
      else if (item == null || ['string', 'number', 'boolean'].includes(typeof item)) out[path.toLowerCase().replace(/[^a-z0-9]/g, '')] = String(item ?? '');
    });
    return out;
  }

  function normalizeThreatEvent(source, raw) {
    const fields = flattenObject(source);
    const get = (...names) => {
      for (const name of names) if (fields[name]) return fields[name];
      return '';
    };
    const text = `${raw || ''} ${Object.values(fields).join(' ')}`.trim();
    const eventId = get('eventid', 'eventcode', 'winlogeventid', 'id', 'event') || text.match(/\b(?:event\s*id|eventid|eid)[=: ]+(\d+)\b/i)?.[1] || '';
    const timestampValue = get('@timestamp', 'timestamp', 'datetime', 'date', 'time', 'eventtime', 'createdat');
    const parsedDate = timestampValue ? new Date(/^\d{10}(?:\d{3})?$/.test(timestampValue)
      ? Number(timestampValue) * (timestampValue.length === 10 ? 1000 : 1) : timestampValue) : null;
    const host = get('host', 'hostname', 'computer', 'computername', 'devicename', 'agentname', 'devicehostname', 'winlogcomputername');
    const user = get('user', 'username', 'account', 'accountname', 'targetusername', 'winlogeventdatatargetusername', 'subjectusername', 'userprincipalname', 'principal') || text.match(/(?:invalid user|user|account)[ =:]+([a-z0-9._@-]+)/i)?.[1] || text.match(/for\s+(?:invalid user\s+)?([a-z0-9._@-]+)\s+from\s+/i)?.[1] || '';
    const sourceIp = get('sourceip', 'srcip', 'src', 'clientip', 'remoteip', 'ipaddress', 'sourceaddress', 'ip', 'remoteaddr', 'winlogeventdataipaddress') || text.match(/(?:from|src|source ip)[ =:]+((?:\d{1,3}\.){3}\d{1,3}|[a-f0-9:]{3,})/i)?.[1] || '';
    const destinationIp = get('destinationip', 'destip', 'dstip', 'dst', 'dest', 'destinationaddress', 'serverip');
    const process = get('process', 'processname', 'image', 'commandline', 'executable', 'parentprocess');
    const low = `${text} ${eventId}`.toLowerCase();
    const status = get('status', 'result', 'outcome', 'action', 'eventoutcome', 'eventaction', 'logonstatus', 'authenticationstatus').toLowerCase();
    const failedAuth = ['4625'].includes(eventId) || /failed (?:password|publickey|keyboard-interactive)|authentication failure|failed logon|login failed|invalid user|sign.?in failed|logon failure/.test(low) || (/(?:auth|login|logon|sign.?in)/.test(low) && /\b(failed|failure|denied)\b/.test(status));
    const successfulAuth = eventId === '4624' || /accepted password|successful login|login successful|authentication succeeded|logon successful|sign.?in successful/.test(low) || (/(?:auth|login|logon|sign.?in)/.test(low) && /\b(success|succeeded|allowed)\b/.test(status));
    const privileged = /sudo:|privilege escalation|administrator group|added to (?:the )?(?:admin|root|privileged) group|role assigned|admin account created|member added to.*(?:admin|domain admins)/.test(low) || ['4672', '4728', '4729', '4732', '4733', '4756', '4757'].includes(eventId);
    const unauthorized = /unauthorized access|access denied|permission denied|account lockout|privilege escalation|unapproved access|invalid access attempt/.test(low);
    const execution = /powershell|pwsh|encodedcommand|rundll32|regsvr32|mshta|wscript|cscript|wmic|cmd\.exe|bash\s+-c|python\s+-c|chmod\s+\+x/.test(low);
    const network = eventId === '3' || Boolean(destinationIp) || /outbound connection|network connection|connection established|connect(?:ed)? to|destination ip/.test(low);
    const level = get('level', 'loglevel', 'severity', 'priority').toLowerCase();
    const httpStatus = get('httpstatus', 'httpstatuscode', 'httpresponsestatuscode', 'statuscode', 'responsecode') || status;
    return { raw: String(raw || JSON.stringify(source)).slice(0, 1200), timestamp: parsedDate && !Number.isNaN(parsedDate.valueOf()) ? parsedDate.toISOString() : '', level, httpStatus, host, user, sourceIp, destinationIp, process, eventId, failedAuth, successfulAuth, privileged, unauthorized, execution, network, text: low.slice(0, 8000) };
  }

  function parseThreatEvents(raw, keepRows = false) {
    if (raw.trim().startsWith('[')) {
      try {
        const records = JSON.parse(raw);
        if (Array.isArray(records) && records.every((record) => record && typeof record === 'object' && !Array.isArray(record))) {
          if (records.length > 20000) return { error: 'Log text contains more than 20,000 events. Split the input into smaller batches.' };
          const events = records.map((record) => normalizeThreatEvent(record, JSON.stringify(record)));
          if (keepRows) return { events, format: 'JSON array' };
          const unique = [...new Map(events.map((item) => [`${item.timestamp}|${item.raw}`, item])).values()];
          return { events: unique, inputCount: events.length, duplicates: events.length - unique.length, invalidTimestamps: unique.filter((item) => !item.timestamp).length, format: 'JSON array' };
        }
      } catch { /* continue with line-oriented parsers */ }
    }
    const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (lines.length > 20001) return { error: 'Log text contains more than 20,000 records. Split the input into smaller batches.' };
    if (!lines.length) return { error: 'Paste log events before analysis.' };
    const events = [];
    const headerCells = csvValues(lines[0]).map((cell) => cell.toLowerCase().replace(/[^a-z0-9]/g, ''));
    const isCsv = lines.length > 1 && headerCells.length > 1 && headerCells.some((key) => ['timestamp', 'datetime', 'eventid', 'eventtime', 'hostname', 'host', 'username', 'user', 'sourceip', 'srcip', 'src', 'event', 'message', 'process', 'action', 'level', 'status', 'severity', 'ip', 'result'].includes(key));
    if (lines.length - Number(isCsv) > 20000) return { error: 'Split the input into batches of at most 20,000 records.' };
    if (isCsv && headerCells.length > 256) return { error: 'Choose a CSV log with at most 256 columns.' };
    if (isCsv) {
      for (const line of lines.slice(1)) {
        const cells = csvValues(line);
        const row = Object.fromEntries(headerCells.map((key, index) => [key, cells[index] || '']));
        events.push(normalizeThreatEvent(row, line));
      }
    } else {
      for (const line of lines) {
        let record;
        if (line.startsWith('{')) {
          try { record = JSON.parse(line); } catch { record = null; }
        }
        if (record && typeof record === 'object' && !Array.isArray(record)) events.push(normalizeThreatEvent(record, line));
        else {
          const pairs = {};
          for (const match of line.matchAll(/(?:^|[\s,;])([\w.-]+)=(["'])(.*?)\2|(?:^|[\s,;])([\w.-]+)=([^\s,;]+)/g)) pairs[(match[1] || match[4]).toLowerCase().replace(/[^a-z0-9]/g, '')] = match[3] ?? match[5];
          const stamp = line.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/)?.[0];
          if (stamp && !pairs.timestamp) pairs.timestamp = stamp;
          events.push(normalizeThreatEvent(pairs, line));
        }
      }
    }
    if (keepRows) return { events, format: isCsv ? 'CSV' : lines[0].startsWith('{') ? 'JSONL / text' : 'Plain text / key-value' };
    const unique = [...new Map(events.map((item) => [`${item.timestamp}|${item.raw}`, item])).values()];
    return { events: unique, inputCount: lines.length, duplicates: events.length - unique.length, invalidTimestamps: unique.filter((item) => !item.timestamp).length, format: isCsv ? 'CSV' : lines[0].startsWith('{') ? 'JSONL / text' : 'Plain text / key-value' };
  }

  function activeThreatIndicators() {
    const now = Date.now();
    return state.indicators.filter((item) => !item.expiresAt || new Date(`${item.expiresAt}T23:59:59`).valueOf() >= now);
  }

  function eventIndicatorCandidates(event) {
    const values = new Set([event.host, event.user, event.sourceIp, event.destinationIp, event.process].filter(Boolean).map((value) => String(value).toLowerCase()));
    const patterns = [
      /https?:\/\/[^\s<>"']+/gi,
      /\b[a-f0-9]{64}\b/gi,
      /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      /\b(?:[a-z0-9-]+\.)+[a-z]{2,63}\b/gi,
      /\b[a-z0-9._:-]{5,}\b/gi
    ];
    for (const pattern of patterns) for (const match of event.text.matchAll(pattern)) values.add(match[0].replace(/[),.;!?]+$/, '').toLowerCase());
    for (const candidate of [...values]) {
      const labels = candidate.split('.');
      for (let i = 1; i < labels.length - 1; i++) values.add(labels.slice(i).join('.'));
    }
    return values;
  }

  // The threat workspace runs deterministic checks only on data explicitly supplied by the operator.
  function renderThreatFindings(targetId, heading, findings, meta = []) {
    const target = document.querySelector(`#${targetId}`);
    const sorted = [...findings].sort((a, b) => ({ critical: 4, high: 3, medium: 2, low: 1 }[b.severity] || 0) - ({ critical: 4, high: 3, medium: 2, low: 1 }[a.severity] || 0));
    target.innerHTML = `<h3>${escapeHTML(heading)}</h3><div class="threat-run-summary"><b>${sorted.length} finding(s)</b>${meta.map((item) => `<span>${escapeHTML(item)}</span>`).join('')}</div>${sorted.length ? `<div class="threat-findings">${sorted.map((item) => `<article><div class="result-title"><span class="risk ${item.severity === 'medium' ? 'medium' : item.severity === 'low' ? 'low' : ''}">${escapeHTML(item.severity.toUpperCase())}</span>${escapeHTML(item.title)}</div><p>${escapeHTML(item.detail)}</p>${item.evidence ? `<small>${escapeHTML(item.evidence)}</small>` : ''}</article>`).join('')}</div>` : '<p class="empty-state">No configured indicator matched. This does not prove the input is safe.</p>'}<p class="scan-limitation">Heuristic review of supplied data only. Validate findings with authorized sources before response.</p>`;
  }

  function detectAttacks() {
    const raw = document.querySelector('#threat-log-input').value;
    if (new Blob([raw]).size > MAX_LOG_BYTES) return toast(`Log text exceeds the ${MAX_LOG_BYTES / 1048576} MB limit.`, true);
    const parsed = parseThreatEvents(raw);
    if (parsed.error) return toast(parsed.error, true);
    const events = parsed.events;
    const minutes = Number(document.querySelector('#threat-window').value) || 10;
    const threshold = Math.max(3, Math.min(50, Number(document.querySelector('#threat-fail-threshold').value) || 5));
    const windowMs = minutes * 60000;
    const findings = [];
    const failed = events.filter((event) => event.failedAuth);
    const byAccountSource = new Map();
    const bySource = new Map();
    for (const event of failed) {
      const key = `${event.user || 'unknown account'}|${event.sourceIp || 'unknown source'}`;
      if (!byAccountSource.has(key)) byAccountSource.set(key, []);
      byAccountSource.get(key).push(event);
      if (event.sourceIp) {
        if (!bySource.has(event.sourceIp)) bySource.set(event.sourceIp, []);
        bySource.get(event.sourceIp).push(event);
      }
    }
    for (const [key, group] of byAccountSource) {
      const [user, ip] = key.split('|');
      const timed = group.filter((event) => event.timestamp).sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
      let start = 0;
      let maxCount = 0;
      for (let end = 0; end < timed.length; end++) {
        while (start < end && Date.parse(timed[end].timestamp) - Date.parse(timed[start].timestamp) > windowMs) start++;
        maxCount = Math.max(maxCount, end - start + 1);
      }
      const failureWindowCount = timed.length ? maxCount : group.length;
      if (ruleEnabled('repeated-auth') && failureWindowCount >= threshold) {
        findings.push({ id: `auth-${key}`, sourceIp: group[0].sourceIp, observedAt: timed.at(-1)?.timestamp, severity: failureWindowCount >= threshold * 2 ? 'high' : 'medium', title: 'Repeated sign-in failures', detail: `${failureWindowCount} failures for ${user}${ip !== 'unknown source' ? ` from ${ip}` : ''}. Check authentication policy and source context.`, evidence: `${group.length} supplied failed-auth event(s)` });
      }
      if (ruleEnabled('success-after-fail') && timed.length) {
        const successes = events.filter((event) => event.successfulAuth && event.timestamp && `${event.user || 'unknown account'}|${event.sourceIp || 'unknown source'}` === key)
          .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
        let failureStart = 0;
        let failureEnd = 0;
        let matchedSuccess = null;
        for (const event of successes) {
          const successTime = Date.parse(event.timestamp);
          while (failureEnd < timed.length && Date.parse(timed[failureEnd].timestamp) <= successTime) failureEnd++;
          while (failureStart < failureEnd && successTime - Date.parse(timed[failureStart].timestamp) > windowMs) failureStart++;
          if (failureEnd - failureStart >= threshold) { matchedSuccess = event; break; }
        }
        if (matchedSuccess) findings.push({ id: `success-${key}`, sourceIp: matchedSuccess.sourceIp, observedAt: matchedSuccess.timestamp, severity: 'high', title: 'Successful sign-in after repeated failures', detail: `A successful sign-in followed at least ${threshold} failures for ${user}${ip !== 'unknown source' ? ` / ${ip}` : ''} inside the configured window; verify MFA and session activity.`, evidence: 'Correlation uses supplied records only; timestamps and log completeness matter.' });
      }
    }
    for (const [ip, group] of bySource) {
      const timed = group.filter((event) => event.timestamp).sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
      let windowUsers = new Map();
      let start = 0;
      let maxUsers = 0;
      for (let end = 0; end < timed.length; end++) {
        while (start < end && Date.parse(timed[end].timestamp) - Date.parse(timed[start].timestamp) > windowMs) {
          const expiredUser = timed[start++].user;
          if (expiredUser && windowUsers.has(expiredUser)) {
            const remaining = windowUsers.get(expiredUser) - 1;
            if (remaining) windowUsers.set(expiredUser, remaining);
            else windowUsers.delete(expiredUser);
          }
        }
        const user = timed[end].user;
        if (user) windowUsers.set(user, (windowUsers.get(user) || 0) + 1);
        maxUsers = Math.max(maxUsers, windowUsers.size);
      }
      const distinctUsers = timed.length ? maxUsers : new Set(group.map((event) => event.user).filter(Boolean)).size;
      if (ruleEnabled('spray-auth') && distinctUsers >= threshold) findings.push({ id: `spray-${ip}`, sourceIp: ip, observedAt: timed.at(-1)?.timestamp, severity: 'high', title: 'Possible password-spray behavior', detail: `Source ${ip} attempted authentication against ${distinctUsers} distinct accounts in the configured window. Review rate limits and identity-provider logs.`, evidence: 'Source address is an indicator, not an identity.' });
    }
    const active = ruleEnabled('ioc-match') ? activeThreatIndicators().filter(intelIsIoc) : [];
    for (const event of events) for (const indicator of active) {
      if (eventIndicatorCandidates(event).has(String(indicator.value).toLowerCase())) findings.push({ id: `ioc-${indicator.id}-${event.timestamp}`, severity: severities.includes(indicator.confidence) ? indicator.confidence : 'medium', title: `Matched local ${indicator.type || 'indicator'}`, detail: `Supplied event matched an operator-entered indicator (${indicator.value}). Confirm source, scope and indicator freshness.`, evidence: event.timestamp ? `Event time ${event.timestamp}` : 'Event has no usable timestamp.' });
    }
    threatRuns.attack = { generatedAt: timestamp(), count: events.length, findings };
    renderThreatFindings('threat-attack-result', 'Attack behavior and source triage', findings, [`${events.length} log record(s)`, `${minutes} minute window`, `threshold ${threshold}`, `${parsed.invalidTimestamps} missing timestamp(s)`]);
    logActivity(`threat.attack-triage · ${events.length} records · ${findings.length} finding(s)`);
    recordObservation('threat', 'Authentication and source triage', 'Threat Detection', `${events.length} supplied record(s) · ${findings.length} finding(s) · ${minutes}-minute window`, { type: 'Threat detection', severity: highestSeverity(findings) });
    persist();
  }

  function analyzeSuspiciousActivity() {
    const raw = document.querySelector('#suspicious-input').value;
    if (new Blob([raw]).size > MAX_LOG_BYTES) return toast(`Activity input exceeds the ${MAX_LOG_BYTES / 1048576} MB limit.`, true);
    const parsed = parseThreatEvents(raw);
    if (parsed.error) return toast(parsed.error, true);
    const findings = [];
    const seen = new Set();
    const suspiciousEnabled = ruleEnabled('suspicious-activity');
    const add = (idValue, severity, title, detail, evidence) => { if (!seen.has(idValue)) { seen.add(idValue); findings.push({ id: idValue, severity, title, detail, evidence }); } };
    const byHost = new Map();
    parsed.events.forEach((event, index) => {
      const hostKey = event.host || `record-${index + 1}`;
      if (!byHost.has(hostKey)) byHost.set(hostKey, []);
      byHost.get(hostKey).push(event);
      if (suspiciousEnabled && ruleEnabled('suspicious-execution') && event.execution) add(`exec-${index}`, /encodedcommand|powershell.{0,30}-(?:enc|e)\b/.test(event.text) ? 'high' : 'medium', 'Script or proxy execution indicator', `Record ${index + 1} includes a command interpreter or proxy execution term. Validate the parent process, signer and command context.`, event.process || `Host ${event.host || 'unknown'}`);
      if (suspiciousEnabled && ruleEnabled('privileged-change') && (event.privileged || event.unauthorized)) add(`priv-${index}`, 'high', 'Possible unauthorized access or privilege change', `Record ${index + 1} describes denied access, administrator, role, group membership or privilege escalation activity. Confirm the action was authorized.`, `${event.host || 'Unknown host'} · ${event.user || 'unknown account'}`);
      if (suspiciousEnabled && /audit log.{0,20}(?:clear|delete|disable)|security (?:tool|service|control).{0,20}(?:disable|stop|tamper)|defender.{0,20}(?:disable|exclusion)|firewall.{0,20}(?:disable|off)/.test(event.text)) add(`tamper-${index}`, 'high', 'Possible security-control or logging tampering', `Record ${index + 1} mentions disabling a security control or clearing logs. Check administrative change records.`, `${event.host || 'Unknown host'} · ${event.timestamp || 'time unavailable'}`);
      if (suspiciousEnabled && /scheduled task|schtasks|startup folder|run key|cron job|launch agent|service install|persistence/.test(event.text)) add(`persist-${index}`, 'medium', 'Persistence-related activity', `Record ${index + 1} mentions a scheduled task, autorun location, service or persistence mechanism. Confirm expected software deployment.`, `${event.host || 'Unknown host'} · ${event.process || 'process not parsed'}`);
      if (suspiciousEnabled && ruleEnabled('credential-access') && /credential dump|password dump|token theft|credential theft|lsass|sam database|browser password/.test(event.text)) add(`cred-${index}`, 'high', 'Credential-access indicator', `Record ${index + 1} contains credential-access language. Validate with endpoint telemetry and protect affected credentials if confirmed.`, `${event.host || 'Unknown host'} · ${event.user || 'unknown account'}`);
      if (suspiciousEnabled && ruleEnabled('malware-indicators') && /malware detected|ransomware detected|virus detected|trojan detected|malicious activity detected/.test(event.text)) add(`malware-${index}`, 'high', 'Malware warning in supplied event', `Record ${index + 1} contains a malware or virus detection message. Validate it with the source endpoint security product.`, `${event.host || 'Unknown host'} · ${event.timestamp || 'time unavailable'}`);
      if (suspiciousEnabled && /exfiltrat|large upload|bulk download|mass download|data staging|archive created/.test(event.text)) add(`exfil-${index}`, 'medium', 'Possible data staging or transfer', `Record ${index + 1} describes bulk movement or staging language. Check egress volume, destination and approved business context.`, `${event.host || 'Unknown host'} · ${event.destinationIp || 'destination not parsed'}`);
    });
    for (const [host, group] of byHost) {
      const execEvent = group.find((event) => event.execution && event.timestamp);
      const networkEvent = group.find((event) => ruleEnabled('network-activity') && event.network && event.timestamp && execEvent && Date.parse(event.timestamp) >= Date.parse(execEvent.timestamp) && Date.parse(event.timestamp) - Date.parse(execEvent.timestamp) <= 30 * 60000);
      if (suspiciousEnabled && execEvent && networkEvent && ruleEnabled('execution-network-chain')) add(`chain-${host}`, 'high', 'Execution followed by network activity', `Host ${host} has a supplied execution record followed by network activity within 30 minutes. Validate process-to-connection attribution.`, `${execEvent.timestamp} → ${networkEvent.timestamp}; destination ${networkEvent.destinationIp || 'not parsed'}`);
    }
    threatRuns.suspicious = { generatedAt: timestamp(), count: parsed.events.length, findings };
    renderThreatFindings('suspicious-result', 'Suspicious activity review', findings, [`${parsed.events.length} record(s)`, `${parsed.events.filter((event) => event.network).length} network event(s) in supplied data`, `${parsed.invalidTimestamps} missing timestamp(s)`]);
    logActivity(`threat.activity-review · ${findings.length} finding(s)`);
    recordObservation('threat', 'Suspicious activity review', 'Threat Detection', `${parsed.events.length} supplied record(s) · ${findings.length} finding(s)`, { type: 'Threat detection', severity: highestSeverity(findings) });
    persist();
  }

  function luhnValid(value) {
    const digits = value.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0; let doubleDigit = false;
    for (let i = digits.length - 1; i >= 0; i--) { let n = Number(digits[i]); if (doubleDigit) { n *= 2; if (n > 9) n -= 9; } sum += n; doubleDigit = !doubleDigit; }
    return sum % 10 === 0;
  }

  function scanSensitiveData(inputSelector = '#data-protection-input', outputSelector = '#data-protection-result', runKey = 'data') {
    const raw = document.querySelector(inputSelector).value;
    if (new Blob([raw]).size > MAX_LOG_BYTES) return toast(`Text exceeds the ${MAX_LOG_BYTES / 1048576} MB limit.`, true);
    if (!raw.trim()) return toast('Paste authorized text to inspect.', true);
    const patterns = [
      ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g],
      ['Credential assignment', /\b(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*([^\s,;"']{4,})/gi],
      ['AWS access key ID', /\bAKIA[0-9A-Z]{16}\b/g],
      ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g],
      ['JWT-like value', /\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b/g]
    ];
    const found = [];
    const lines = raw.split(/\r?\n/);
    lines.forEach((line, index) => {
      for (const [type, pattern] of patterns) {
        pattern.lastIndex = 0;
        for (const match of line.matchAll(pattern)) {
          const token = match[2] || match[0];
          const masked = token.length > 8 ? `${token.slice(0, 3)}••••${token.slice(-3)}` : '••••••';
          found.push({ id: `${type}-${index}-${match.index}`, severity: type === 'Private key' || type === 'Credential assignment' ? 'high' : 'medium', title: type, detail: `Possible ${type.toLowerCase()} on line ${index + 1}. Rotate/revoke only after validating exposure and follow your incident process.`, evidence: `Line ${index + 1} · masked value ${masked}` });
          if (found.length >= 250) break;
        }
      }
      for (const match of line.matchAll(/\b(?:\d[ -]*?){13,19}\b/g)) if (luhnValid(match[0])) found.push({ id: `card-${index}-${match.index}`, severity: 'high', title: 'Payment-card-like number', detail: `A number passing a format checksum appears on line ${index + 1}. This is not validation that it is an active card.`, evidence: `Line ${index + 1} · masked value ••••${match[0].replace(/\D/g, '').slice(-4)}` });
    });
    const capped = found.slice(0, 250);
    const safeFindings = capped.map(({ id: itemId, severity, title, detail, evidence }) => ({ id: itemId, severity, title, detail, evidence }));
    if (runKey === 'phishingData') {
      threatRuns.phishingData = { generatedAt: timestamp(), findings: safeFindings };
      phishingRuns.data = { generatedAt: timestamp(), severity: safeFindings.some((item) => item.severity === 'high') ? 'high' : safeFindings.length ? 'medium' : 'low', findingCount: safeFindings.length };
    } else threatRuns.data = { generatedAt: timestamp(), findings: safeFindings };
    renderThreatFindings(outputSelector.replace(/^#/, ''), 'Sensitive-data review', capped, [`${capped.length} potential match(es)`, 'Values masked in results']);
    logActivity(`${runKey === 'phishingData' ? 'phishing' : 'threat'}.data-review · ${capped.length} potential match(es)`);
    if (runKey !== 'phishingData') {
      recordObservation('threat', 'Sensitive-data pattern review', 'Threat Detection', `${capped.length} potential pattern match(es) · matched values were not saved`, { type: 'Data protection review', severity: safeFindings.some((item) => item.severity === 'high') ? 'high' : safeFindings.length ? 'medium' : 'low' });
      persist();
    } else {
      const severity = safeFindings.some((item) => item.severity === 'high') ? 'high' : safeFindings.length ? 'medium' : 'low';
      recordObservation('phishing', 'Sensitive-data exposure review', 'Phishing Detection', `${capped.length} potential pattern match(es) · matched values were masked and not stored.`, { type: 'Data exposure review', severity });
      persist();
    }
  }

  function saveFindingAlerts(findings) {
    if (!findings.length) return toast('No matching findings to save. Run the check first.', true);
    const key = (item) => JSON.stringify([alertKind(item), item.source, item.title, item.indicator || '',
      item.details, item.source === 'Phishing Detection' ? item.observedAt : '']);
    const active = new Set(state.events.filter((item) => item.status !== 'resolved').map(key));
    const pending = [];
    for (const finding of findings) {
      const identity = key(finding);
      if (active.has(identity)) continue;
      active.add(identity);
      const date = timestamp();
      pending.push({ id: id(), date, observedAt: date, indicator: '', asset: '', ...finding, status: 'open' });
    }
    if (!pending.length) return toast('These findings already have active alerts.');
    state.events.unshift(...pending);
    logActivity(`alert.save · ${pending[0].source} · ${pending.length}`);
    if (persist()) toast(pending.length === 1 ? alertLabel(pending[0]) + ' alert saved.' : pending.length + ' alerts saved.');
  }

  function offerAlert(output, finding) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'button subtle save-finding';
    button.textContent = 'Save ' + alertLabel(finding) + ' alert';
    const observedAt = timestamp();
    button.addEventListener('click', () => saveFindingAlerts([{ ...finding, observedAt }]));
    output.append(button);
  }

  function recordThreatCategory(category) {
    const run = threatRuns[category];
    if (!run) return toast('Run this check before recording an alert.', true);
    const findings = run.findings.map((finding) => {
      const malwareSignal = /^(hash|eicar)-/.test(finding.id);
      return {
        alertCategory: category === 'file' ? (malwareSignal ? 'malware' : 'file') : 'threat',
        source: 'Threat Detection', type: category === 'file' ? 'File analysis' : 'Threat detection',
        severity: finding.severity, title: 'Threat: ' + finding.title, details: finding.detail,
        indicator: run.sha256 || parseIp(finding.sourceIp)?.address || '',
        observedAt: finding.observedAt || run.generatedAt
      };
    });
    saveFindingAlerts(findings);
  }

  function exportThreatReport(category) {
    const report = threatRuns[category];
    if (!report) return toast('Run the relevant analysis before exporting.', true);
    const safe = category === 'data' ? { generatedAt: report.generatedAt, findings: report.findings.map(({ severity, title, detail }) => ({ severity, title, detail })) } : report;
    download(`threat-${category}-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(safe, null, 2), 'application/json');
  }

  function parseEmailMessage(raw) {
    const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const splitAt = text.search(/\n\s*\n/);
    const rawHeaders = splitAt < 0 ? '' : text.slice(0, splitAt);
    const body = splitAt < 0 ? text : text.slice(splitAt).replace(/^\n+/, '');
    const unfolded = rawHeaders.replace(/\n[ \t]+/g, ' ');
    const headers = {};
    for (const line of unfolded.split('\n')) {
      const match = line.match(/^([\w-]+):\s*(.*)$/);
      if (match) headers[match[1].toLowerCase()] = headers[match[1].toLowerCase()] ? `${headers[match[1].toLowerCase()]}, ${match[2]}` : match[2];
    }
    return { headers, body, headerText: rawHeaders };
  }

  function emailAddress(value) {
    return String(value || '').match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i)?.[0]?.toLowerCase() || '';
  }

  function analyzePhishing() {
    if (!ruleEnabled('phishing-signals')) {
      phishingRuns.email = null;
      document.querySelector('#phishing-result').textContent = 'Phishing analysis uses the built-in local checks.';
      return;
    }
    const raw = document.querySelector('#phishing-input').value;
    if (new Blob([raw]).size > MAX_LOG_BYTES) return toast(`Pasted email exceeds the ${MAX_LOG_BYTES / 1048576} MB limit.`, true);
    const analyzeText = (text, source = 'Pasted email') => {
      if (!text.trim()) return toast('Paste an email first.', true);
      const { headers, body, headerText } = parseEmailMessage(text);
      const findings = [];
      let score = 0;
      const flag = (message, points) => { findings.push(message); score += points; };
      const from = emailAddress(headers.from);
      const replyTo = emailAddress(headers['reply-to']);
      const returnPath = emailAddress(headers['return-path']);
      if (!headers.from) flag('From header is missing; the sender could not be identified from the supplied content.', 8);
      if (from && replyTo && from.split('@')[1] !== replyTo.split('@')[1]) flag(`Reply-To domain (${replyTo.split('@')[1]}) differs from From domain (${from.split('@')[1]}). Verify through a trusted channel.`, 18);
      if (from && returnPath && from.split('@')[1] !== returnPath.split('@')[1]) flag(`Return-Path domain (${returnPath.split('@')[1]}) differs from From domain (${from.split('@')[1]}); this can have legitimate mailing-list causes.`, 8);
      const auth = headers['authentication-results'] || headers['arc-authentication-results'] || '';
      const authItems = ['spf', 'dkim', 'dmarc'].map((name) => {
        const match = auth.match(new RegExp(`(?:^|[;\\s])${name}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)`, 'i'));
        return `${name.toUpperCase()}: ${match ? match[1].toUpperCase() : auth ? 'not stated' : 'not supplied'}`;
      });
      for (const name of ['SPF', 'DKIM', 'DMARC']) if (new RegExp(`(?:^|[;\\s])${name.toLowerCase()}\\s*=\\s*(?:fail|softfail|permerror)`, 'i').test(auth)) flag(`${name} authentication result reports a failure in the supplied Authentication-Results header.`, 14);
      const displayName = (headers.from || '').replace(/<[^>]*>/g, '').replace(/"/g, '').toLowerCase();
      const brandDomains = { paypal: ['paypal.com'], microsoft: ['microsoft.com', 'outlook.com', 'live.com'], google: ['google.com', 'gmail.com'], apple: ['apple.com', 'icloud.com'], amazon: ['amazon.com'], netflix: ['netflix.com'], adobe: ['adobe.com'], docusign: ['docusign.com'] };
      for (const [brand, domains] of Object.entries(brandDomains)) {
        if (displayName.includes(brand) && from && !domains.some((domain) => from.split('@')[1] === domain || from.split('@')[1].endsWith(`.${domain}`))) {
          flag(`Sender display name mentions ${brand}, but the sender domain is ${from.split('@')[1]}. Verify the sender independently.`, 12);
          break;
        }
      }
      if (!auth) findings.push('SPF/DKIM/DMARC results were not present in the supplied Authentication-Results headers; this is unknown, not a failure.');

      const content = `${headers.subject || ''}\n${body}`;
      if (/\b(urgent|immediately|within\s+\d+\s+hours?|account.{0,20}(?:closed|suspended|locked)|act now|verify (?:now|immediately))\b/i.test(content)) flag('Urgency or account-pressure language may be pushing a rushed action.', 8);
      if (/\b(password|one[- ]time code|\botp\b|recovery code|login credentials|verify your account|sign in to avoid)\b/i.test(content)) flag('Message requests or pressures the reader around credentials or authentication codes.', 16);
      if (/\b(gift cards?|wire transfer|crypto(?:currency)?|payment details|bank details|change.{0,15}bank account)\b/i.test(content)) flag('Unexpected payment or financial-transfer language detected.', 13);
      if (/\b(enable macros|disable (?:your )?antivirus|turn off (?:security|defender)|open the attached document|run the attachment)\b/i.test(content)) flag('Message asks the reader to weaken security or execute/open content.', 16);
      if (/\b(dear customer|dear user|valued customer)\b/i.test(content)) flag('Generic greeting detected; this is a weak signal by itself.', 3);
      if (/\b(unusual sign.?in|suspicious activity|mailbox full|voicemail|shared document|invoice attached|missed delivery)\b/i.test(content)) flag('Common notification pretext detected; check whether it matches an expected action.', 5);
      if (/\b(keep this (?:secret|confidential)|do not tell|bypass (?:the )?(?:usual )?process)\b/i.test(content)) flag('Secrecy or process-bypass language detected.', 12);
      const attachmentNames = [...new Set([...text.matchAll(/(?:filename\*?\s*=|name\s*=)\s*(?:UTF-8''|"|')?([^\r\n;"']+)/gi)].map((match) => match[1].trim()).filter(Boolean))].slice(0, 20);
      const riskyAttachmentNames = attachmentNames.filter((name) => /\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|jar|lnk|wsf|reg|iso|img)(?:\.|$)/i.test(name) || /\.(?:pdf|docx?|xlsx?|jpg|png)\.(?:exe|js|scr|bat|cmd|ps1)$/i.test(name));
      if (attachmentNames.length) findings.push(`Attachment filename(s) found in email text: ${attachmentNames.join(', ')}. File contents were not provided or inspected.`);
      if (riskyAttachmentNames.length) flag(`Potentially executable or double-extension attachment name(s): ${riskyAttachmentNames.join(', ')}.`, 18);
      const htmlLinks = [...body.matchAll(/<a\b[^>]*href\s*=\s*['"]([^'"]+)['"][^>]*>([\s\S]*?)<\/a\s*>/gi)].map((match) => ({ url: match[1].replace(/&amp;/gi, '&'), label: match[2].replace(/<[^>]*>/g, '').trim() })).filter((item) => /^https?:\/\//i.test(item.url));
      const plainLinks = (body.match(/https?:\/\/[^\s<>"']+/gi) || []).map((url) => ({ url: url.replace(/[),.;!?]+$/, ''), label: '' }));
      const links = [...new Map([...plainLinks, ...htmlLinks].map((item) => [item.url, item])).values()].slice(0, 30);
      if (links.length > 0) findings.push(`Extracted ${links.length} link(s). They are inspected locally below and are not opened.`);
      if (links.length > 10) flag('Message contains more than 10 links; large link counts can merit review.', 5);
      const inspectedLinks = links.map((item) => ({ ...item, triage: inspectUrl(item.url) }));
      for (const link of inspectedLinks) {
        if (link.triage.valid && link.triage.score >= 18) flag(`Link ${link.triage.host} has local URL indicators: ${link.triage.findings.slice(0, 2).join(' ')}`, Math.min(14, Math.max(5, Math.round(link.triage.score / 4))));
        const labelDomain = itemDomain(link.label);
        if (labelDomain && link.triage.valid && labelDomain !== link.triage.host && !link.triage.host.endsWith(`.${labelDomain}`)) flag(`Link text suggests ${labelDomain}, but its actual destination is ${link.triage.host}.`, 16);
      }
      const level = score >= 40 ? 'high' : score >= 18 ? 'medium' : 'low';
      const title = score >= 40 ? 'Multiple strong indicators — investigate' : score >= 18 ? 'Review recommended' : findings.length ? 'Some indicators found' : 'No common indicators found';
      phishingRuns.email = { generatedAt: timestamp(), score: Math.min(100, score), severity: level, findingCount: findings.length };
      const summary = [`Source: ${source}.`, `Local triage score: ${Math.min(100, score)}/100. This is a heuristic priority, not a probability or final verdict.`, `From: ${from || 'Not parsed'} · Reply-To: ${replyTo || 'Not supplied'} · Return-Path: ${returnPath || 'Not supplied'}`, ...authItems, ...(findings.length ? findings : ['No configured content or identity indicator matched.']), 'No message or link was sent to a reputation service. No URL was opened. A clean result does not prove the email is legitimate.'];
      showResult('#phishing-result', title, level, summary);
      if (inspectedLinks.length) {
        const target = document.querySelector('#phishing-result');
        const block = document.createElement('div');
        block.className = 'phishing-links';
        block.innerHTML = `<h4>Extracted link review (${inspectedLinks.length})</h4>${inspectedLinks.map((link, i) => `<div class="phishing-link-row"><b>${i + 1}. ${escapeHTML(link.label || link.triage.host || 'Unparsed link')}</b><span class="pill ${link.triage.severity}">${escapeHTML(link.triage.valid ? `${link.triage.score}/100 triage` : 'invalid')}</span><code>${escapeHTML(link.url)}</code><small>${escapeHTML(link.triage.findings.join(' '))}</small>${link.triage.valid ? `<a class="external-report-link" href="${virusTotalSearchUrl(link.url)}" target="_blank" rel="noopener noreferrer">Optional public reputation search ↗</a>` : ''}</div>`).join('')}<p class="external-share-note">Optional reputation links open VirusTotal. Clicking shares that URL with the external provider. Do not submit private or confidential links.</p>`;
        target.append(block);
      }
      recordObservation('phishing', 'Email phishing review', 'Phishing Detection', `Local triage priority ${Math.min(100, score)}/100 · ${findings.length} finding(s) · ${links.length} link(s) reviewed; message content and sender details were not stored.`, { type: 'Email review', severity: level });
      logActivity(`phishing.email-review · score ${Math.min(100, score)} · ${findings.length} indicator(s)`); persist();
    };
    analyzeText(raw);
  }

  function itemDomain(value) {
    const match = String(value || '').match(/(?:https?:\/\/)?(?:www\.)?([a-z0-9-]+\.[a-z]{2,})/i);
    return match?.[1]?.toLowerCase() || '';
  }

  function inspectUrl(rawValue) {
    const raw = String(rawValue || '').trim();
    if (!raw) return { input: raw, valid: false, label: 'Invalid', severity: 'medium', score: 0, findings: ['Empty URL entry.'] };
    if (/[\u0000-\u001f\u007f]/.test(raw)) return { input: raw, valid: false, label: 'Invalid', severity: 'high', score: 35, findings: ['Contains control characters; rejected before parsing.'] };
    let parsed;
    try { parsed = new URL(raw); } catch { return { input: raw, valid: false, label: 'Invalid', severity: 'medium', score: 0, findings: ['Could not parse. Enter a complete URL including https:// or http://.'] }; }
    if (!['http:', 'https:'].includes(parsed.protocol)) return { input: raw, valid: false, label: 'Unsupported scheme', severity: 'high', score: 30, host: parsed.hostname || '—', findings: [`Scheme ${parsed.protocol} is not supported; only HTTP and HTTPS are inspected.`] };

    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const findings = [];
    let score = 0;
    const flag = (message, points) => { findings.push(message); score += points; };
    if (parsed.protocol === 'http:') flag('HTTP provides no transport encryption; this alone does not establish that the site is malicious.', 12);
    if (parsed.username || parsed.password) flag('Contains embedded user information before the hostname; this can obscure the actual destination.', 22);
    if (host.split('.').some((part) => part.startsWith('xn--'))) flag('Hostname contains a Punycode label. Inspect its Unicode appearance and intended spelling.', 14);
    if (/[\u0400-\u04ff]/.test(host) && /[a-z]/i.test(host)) flag('Hostname mixes Cyrillic and Latin characters; this can be a look-alike signal.', 18);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) flag('Uses a literal IP address rather than an ordinary DNS hostname.', 12);
    const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)?.slice(1).map(Number);
    if (ipv4 && ipv4.every((part) => part >= 0 && part <= 255)) {
      const [a, b] = ipv4;
      if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) flag('IP literal is in a private, loopback, or link-local range. Do not submit this internal indicator to public lookup services.', 28);
    }
    if (/^(?:\[::1\]|::1|\[fe80:)/i.test(parsed.hostname)) flag('IPv6 address appears to be loopback or link-local; it is not a public destination.', 28);
    if (/^(localhost|.*\.localhost|.*\.local|.*\.internal)$/i.test(host)) flag('Hostname appears to refer to a local/private network name. Do not send it to an external reputation service.', 25);
    if (host.split('.').length > 5) flag('Has an unusually deep subdomain chain; read the registrable domain from right to left.', 8);
    if (host.length > 55) flag('Hostname is unusually long.', 7);
    if (parsed.port && !['80', '443'].includes(parsed.port)) flag(`Uses non-default port ${parsed.port}; confirm this is expected.`, 8);
    if (/\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|rb\.gy|is\.gd|cutt\.ly)\b/i.test(host)) flag('Uses a known URL-shortening hostname; its final destination has not been resolved.', 12);
    if (/%(?![\da-f]{2})/i.test(parsed.pathname + parsed.search)) flag('Contains malformed percent-encoding.', 12);
    else if (/%[\da-f]{2}/i.test(parsed.pathname + parsed.search)) flag('Path or query contains percent-encoded characters. Encoding can be legitimate; inspect the decoded meaning.', 3);
    if (raw.length > 2048) flag('URL is unusually long (over 2,048 characters).', 7);
    if (/[\\]/.test(raw)) flag('Contains a backslash; parsers and applications may interpret it differently.', 10);
    const redirectKeys = [...parsed.searchParams.keys()].filter((key) => /^(redirect|redirect_uri|return|returnurl|next|continue|destination|dest|url|target)$/i.test(key));
    if (redirectKeys.length) flag(`Contains possible redirect parameter(s): ${[...new Set(redirectKeys)].join(', ')}. The destination is not followed.`, 8);
    if (/\.(?:exe|scr|bat|cmd|ps1|js|vbs|hta|apk)(?:$|[?#])/i.test(parsed.pathname)) flag('Path ends with a commonly executable or installable file extension; verify the source before downloading.', 8);
    if (!findings.length) findings.push('No configured structural warning was identified. This does not mean the URL is safe or reputation-checked.');
    score = Math.min(100, score);
    const severity = score >= 40 ? 'high' : score >= 18 ? 'medium' : 'low';
    const label = score >= 40 ? 'Higher review priority' : score >= 18 ? 'Review recommended' : 'Few local indicators';
    return { input: raw, valid: true, normalized: parsed.href, host, domain: host.split('.').slice(-2).join('.') || host, scheme: parsed.protocol.slice(0, -1), port: parsed.port || 'default', path: parsed.pathname || '/', queryCount: [...parsed.searchParams.keys()].length, fragment: parsed.hash ? 'Present' : 'None', score, severity, label, findings };
  }

  function urlIndicatorMatches(raw, host, normalizedUrl = '') {
    const input = raw.trim().toLowerCase();
    const normalizedHost = String(host || '').toLowerCase().replace(/^www\./, '');
    const matches = [];
    for (const indicator of activeThreatIndicators()) {
      const type = String(indicator.type || '').toLowerCase();
      if (!['url', 'domain', 'hostname', 'uri'].includes(type)) continue;
      const value = String(indicator.value || '').trim().toLowerCase();
      let indicatorHost = value;
      try { indicatorHost = new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase().replace(/^www\./, ''); } catch { /* compare as entered */ }
      let exactUrl = false;
      if (type === 'url' || type === 'uri') {
        try { exactUrl = new URL(value.includes('://') ? value : `https://${value}`).href.toLowerCase() === String(normalizedUrl).toLowerCase() || value === input; } catch { exactUrl = value === input; }
      }
      const hostMatch = ['domain', 'hostname'].includes(type) && indicatorHost && (normalizedHost === indicatorHost || normalizedHost.endsWith(`.${indicatorHost}`));
      if (exactUrl || hostMatch) matches.push(indicator);
    }
    return matches;
  }

  function brandLookalikeSignals(hostname) {
    const host = String(hostname || '').toLowerCase();
    const brands = { paypal: ['paypal.com', 'paypal.in'], microsoft: ['microsoft.com', 'outlook.com', 'live.com', 'microsoftonline.com'], google: ['google.com', 'google.co.in', 'gmail.com'], apple: ['apple.com', 'icloud.com'], amazon: ['amazon.com', 'amazon.in'], netflix: ['netflix.com'], adobe: ['adobe.com'], docusign: ['docusign.com', 'docusign.net'], facebook: ['facebook.com', 'fb.com'], instagram: ['instagram.com'] };
    const signals = [];
    for (const [brand, officialDomains] of Object.entries(brands)) {
      if (host.includes(brand) && !officialDomains.some((domain) => host === domain || host.endsWith(`.${domain}`))) signals.push(`Hostname includes “${brand}” but is outside the known domain list (${officialDomains.join(', ')}). Verify from a bookmark.`);
    }
    const base = host.split('.').slice(-2).join('.');
    const [candidate, tld] = base.split('.');
    if (candidate && tld) {
      const lookalike = Object.values(brands).flat().find((domain) => {
        const [officialName, officialTld] = domain.split('.');
        return officialTld === tld && candidate !== officialName && Math.min(candidate.length, officialName.length) >= 4 && hostnameEditDistance(candidate, officialName) <= 1;
      });
      if (lookalike) signals.push(`Base domain “${base}” is one character from known brand domain ${lookalike}. This can be a look-alike; verify independently.`);
    }
    return [...new Set(signals)];
  }

  function scanUrlFeature(feature) {
    const config = {
      phishing: { input: '#url-phishing-input', output: '#url-phishing-result', title: 'Phishing URL review' },
      malware: { input: '#url-malware-input', output: '#url-malware-result', title: 'Malware-related URL review' },
      safety: { input: '#url-safety-input', output: '#url-safety-result', title: 'Website safety review' },
      blacklist: { input: '#url-blacklist-input', output: '#url-blacklist-result', title: 'Local blacklist lookup' },
      threat: { input: '#url-threat-input', output: '#url-threat-result', title: 'URL threat signal review' }
    }[feature];
    if (feature === 'phishing' && !ruleEnabled('phishing-signals')) {
      document.querySelector(config.output).textContent = 'Phishing URL analysis uses the built-in local checks.';
      return;
    }
    if (feature === 'malware' && !ruleEnabled('malware-indicators')) {
      document.querySelector(config.output).textContent = 'Malware URL analysis uses the built-in local checks.';
      return;
    }
    const raw = document.querySelector(config.input).value.trim();
    if (!raw) return toast('Enter a URL or hostname first.', true);
    if (raw.length > 8192) return toast('URL exceeds the 8 KB inspection limit.', true);
    const parseValue = feature === 'blacklist' && !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? `https://${raw}` : raw;
    const result = inspectUrl(parseValue);
    const host = result.valid ? result.host : '';
    const indicators = urlIndicatorMatches(raw, host, result.normalized || '');
    const findings = [];
    let score = result.valid ? result.score : 0;
    if (!result.valid) findings.push(...result.findings);

    if (feature === 'phishing') {
      if (result.valid) findings.push(...brandLookalikeSignals(host));
      if (result.valid && /(?:login|signin|verify|account|password|wallet|billing|payment)/i.test(`${result.path} ${new URL(result.normalized).search}`)) findings.push('URL path or query contains sign-in, verification, account, or payment language. This is common on legitimate sites too; verify the hostname carefully.');
      if (result.valid) score += brandLookalikeSignals(host).length * 24;
      if (result.valid && /(?:login|signin|verify|account|password|wallet|billing|payment)/i.test(`${result.path} ${new URL(result.normalized).search}`)) score += 7;
    } else if (feature === 'malware') {
      if (result.valid && /\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|js|jse|hta|msi|jar|apk|dmg|iso)(?:$|\/)/i.test(new URL(result.normalized).pathname)) { findings.push('URL path points to a commonly executable or installable file type. The file was not downloaded or examined.'); score += 22; }
      if (result.valid && /\.(?:zip|rar|7z|iso)\.(?:exe|scr|js|bat|ps1)$/i.test(new URL(result.normalized).pathname)) { findings.push('Filename has an archive-plus-executable double extension; inspect the real destination and source.'); score += 18; }
      if (indicators.length) findings.push(`${indicators.length} active local URL/domain indicator match(es) found.`);
    } else if (feature === 'safety') {
      if (result.valid && result.scheme === 'https') findings.push('The URL uses HTTPS. This does not validate the certificate, page content, owner, or trustworthiness.');
      if (result.valid && result.scheme === 'http') findings.push('The URL uses unencrypted HTTP; credentials and content may be exposed in transit.');
      if (result.valid && !result.findings.length) findings.push('No configured URL-structure warning matched. Certificate and page safety were not checked.');
    } else if (feature === 'blacklist') {
      if (indicators.length) {
        findings.push(...indicators.map((item) => `MATCH · ${item.type}: ${item.value} · confidence ${item.confidence} · source ${item.source || 'manual'}${item.expiresAt ? ` · expiry ${item.expiresAt}` : ''}. Verify indicator provenance.`));
        score = Math.max(score, ...indicators.map((item) => ({ critical: 80, high: 65, medium: 45, low: 20 }[String(item.confidence).toLowerCase()] || 40)));
      } else findings.push('No active matching URL/domain entry was found in this browser’s local indicator list. No external blacklist was queried.');
    } else if (feature === 'threat') {
      if (result.valid) findings.push(...result.findings);
      if (indicators.length) findings.push(...indicators.map((item) => `Local threat-intelligence match: ${item.type} ${item.value} (${item.confidence}; ${item.source || 'manual source'}).`));
      if (result.valid && result.findings.length >= 3) { findings.push('Multiple independent URL structure signals are present; prioritize analyst review.'); score += 10; }
      if (!result.findings.length && !indicators.length) findings.push('No configured local threat indicator or URL-structure rule matched. This does not establish safety.');
    }

    const hasEvidence = feature === 'blacklist' ? indicators.length
      : feature === 'malware' ? findings.length : score || (feature === 'threat' && indicators.length);
    if (feature === 'malware' && !indicators.length && result.valid && !findings.length) findings.push('No known local URL/domain indicator or executable path signal matched. This does not rule out malware.');
    if (feature === 'phishing' && !findings.length) findings.push('No configured phishing URL clue matched. This does not prove the website is genuine.');
    score = Math.min(100, Math.max(0, score));
    let severity = score >= 40 ? 'high' : score >= 18 ? 'medium' : 'low';
    if (feature === 'blacklist' && indicators.length) {
      const confidence = String(indicators[0].confidence || '').toLowerCase();
      if (['critical', 'high', 'medium', 'low'].includes(confidence)) severity = confidence;
    }
    const heading = feature === 'blacklist' ? indicators.length ? 'Active local blacklist match' : 'No local blacklist match' : `${config.title} · ${score}/100 local priority`;
    showResult(config.output, heading, severity, [...(host ? [`Hostname: ${host}`] : []), ...findings, 'Local heuristic only. No DNS, page fetch, redirect following, file download, certificate validation, or live provider query was performed.']);
    if (result.valid && hasEvidence && feature !== 'safety') {
      offerAlert(document.querySelector(config.output), {
        alertCategory: ['phishing', 'malware'].includes(feature) ? feature : 'threat',
        type: 'URL review', source: 'URL Security', title: config.title, severity, indicator: host,
        details: `${indicators.length} local list matches. Review priority ${score}/100. Only the hostname was retained. No page or file was fetched.`
      });
    }
    if (result.valid) {
      const category = feature === 'phishing' ? 'phishing' : feature === 'malware' ? 'malware' : 'threat';
      recordObservation(category, config.title, 'URL Security', `Local review priority ${score}/100 · ${indicators.length} saved indicator match(es). URL path and query were not stored; no page was opened.`, { type: 'URL monitoring review', severity, indicator: host });
    }
    logActivity(`url.${feature}-scan · ${findings.length} signal(s)`); persist();
  }

  function clearUrlFeature(feature) {
    const config = {
      phishing: ['url-phishing-input', 'url-phishing-result', 'Phishing-related URL clues will appear here.'],
      malware: ['url-malware-input', 'url-malware-result', 'Malware-related URL indicators will appear here.'],
      safety: ['url-safety-input', 'url-safety-result', 'Local website-safety findings will appear here.'],
      blacklist: ['url-blacklist-input', 'url-blacklist-result', 'No network blacklist is connected. Local indicator matches will appear here.'],
      threat: ['url-threat-input', 'url-threat-result', 'Combined local threat signals will appear here.']
    }[feature];
    document.querySelector(`#${config[0]}`).value = '';
    document.querySelector(`#${config[1]}`).textContent = config[2];
  }

  function renderUrlResult(result, selector = '#url-result') {
    const target = document.querySelector(selector);
    const details = result.valid ? [
      `Normalized URL: ${result.normalized}`,
      `Hostname: ${result.host} · likely registrable domain (simple display only): ${result.domain}`,
      `Scheme: ${result.scheme} · Port: ${result.port} · Path: ${result.path}`,
      `Query parameters: ${result.queryCount} · Fragment: ${result.fragment}`,
      `Local triage score: ${result.score}/100 (${result.label}). This is a heuristic priority, not a probability or safety verdict.`,
      ...result.findings,
      'No request was made to this URL. No DNS, redirect, page-content, malware, or external reputation check was performed.'
    ] : result.findings;
    showResult(selector, result.valid ? `${result.host} · local structure review` : result.label, result.severity, details);
    if (result.valid) appendExternalReport(selector, result.input);
  }

  function hostnameEditDistance(left, right) {
    const previous = Array.from({ length: right.length + 1 }, (_, index) => index);
    for (let i = 1; i <= left.length; i++) {
      const current = [i];
      for (let j = 1; j <= right.length; j++) current[j] = Math.min(current[j - 1] + 1, previous[j] + 1, previous[j - 1] + (left[i - 1] === right[j - 1] ? 0 : 1));
      for (let j = 0; j <= right.length; j++) previous[j] = current[j];
    }
    return previous[right.length];
  }

  function analyzeFakeWebsite() {
    if (!ruleEnabled('phishing-signals')) {
      phishingRuns.fakeSite = null;
      document.querySelector('#fake-site-result').textContent = 'Website phishing analysis uses the built-in local checks.';
      return;
    }
    const raw = document.querySelector('#fake-site-input').value.trim();
    if (!raw) return toast('Enter the suspected website URL first.', true);
    const result = inspectUrl(raw);
    const findings = [...result.findings];
    let score = result.score;
    const host = String(result.host || '').toLowerCase();
    const brandDomains = { paypal: ['paypal.com', 'paypal.in'], microsoft: ['microsoft.com', 'outlook.com', 'live.com', 'microsoftonline.com'], google: ['google.com', 'google.co.in', 'gmail.com'], apple: ['apple.com', 'icloud.com'], amazon: ['amazon.com', 'amazon.in'], netflix: ['netflix.com'], adobe: ['adobe.com'], docusign: ['docusign.com', 'docusign.net'], facebook: ['facebook.com', 'fb.com'], instagram: ['instagram.com'] };
    for (const [brand, domains] of Object.entries(brandDomains)) {
      if (!host.includes(brand)) continue;
      const legitimateHost = domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
      if (!legitimateHost) { findings.push(`Hostname contains the brand name “${brand}” but is outside the listed official domain(s): ${domains.join(', ')}. Verify using a known bookmark or official app.`); score += 22; }
      break;
    }
    const candidateDomain = host.split('.').slice(-2).join('.');
    const [candidateLabel, candidateTld] = candidateDomain.split('.');
    if (candidateLabel && candidateTld) {
      const typoOf = Object.values(brandDomains).flat().find((official) => {
        const [officialLabel, officialTld] = official.split('.');
        return officialTld === candidateTld && candidateLabel !== officialLabel && Math.min(candidateLabel.length, officialLabel.length) >= 4 && hostnameEditDistance(candidateLabel, officialLabel) <= 1;
      });
      if (typoOf) { findings.push(`The base domain “${candidateDomain}” is one character away from a known brand domain (${typoOf}). This may be a look-alike; verify from a trusted bookmark.`); score += 24; }
    }
    const suspiciousLoginWords = /(?:login|signin|secure|verify|account|update|wallet|support)/i;
    const baseDomain = host.split('.').slice(-2).join('.');
    if (result.valid && suspiciousLoginWords.test(result.path || '') && /(?:xn--|\d{2,}|[-_])/.test(baseDomain)) { findings.push('Login or account wording is combined with an unusual-looking base domain. This is a weak signal; verify independently.'); score += 8; }
    const match = state.indicators.find((item) => {
      const type = String(item.type || '').toLowerCase();
      const expired = item.expiresAt && new Date(`${item.expiresAt}T23:59:59`).valueOf() < Date.now();
      return !expired && ['url', 'domain', 'hostname'].includes(type) && [raw.toLowerCase(), host].includes(String(item.value || '').toLowerCase());
    });
    if (match) { findings.push(`Matches a locally saved ${match.type} indicator (${match.confidence} confidence). Validate its source and expiry.`); score += 30; }
    score = Math.min(100, score);
    const severity = score >= 40 ? 'high' : score >= 18 ? 'medium' : 'low';
    const heading = !result.valid ? 'URL could not be parsed' : score >= 40 ? 'Multiple website indicators — investigate' : score >= 18 ? 'Website review recommended' : 'No common look-alike signals found';
    phishingRuns.fakeSite = result.valid ? { generatedAt: timestamp(), score, severity, findingCount: findings.length } : null;
    showResult('#fake-site-result', heading, severity, [result.valid ? `Hostname reviewed: ${host}` : 'No site request was made.', `Local structure score: ${score}/100. This is not a probability or verdict.`, ...findings, 'This tool did not visit the website, inspect its certificate/page, resolve redirects, or query live reputation. A clean result cannot prove a site is genuine.']);
    recordObservation('phishing', 'Website look-alike review', 'Phishing Detection', `Local structure priority ${score}/100 · ${findings.length} signal(s); no page was fetched.`, { type: 'Website review', severity, indicator: host });
    logActivity(`phishing.fake-site-review · score ${score}`); persist();
  }

  function checkPhishingUrl() {
    if (!ruleEnabled('phishing-signals')) {
      phishingRuns.url = null;
      document.querySelector('#phishing-url-result').textContent = 'Phishing URL analysis uses the built-in local checks.';
      return;
    }
    const raw = document.querySelector('#phishing-url-input').value.trim();
    if (!raw) return toast('Enter a URL to check.', true);
    const result = inspectUrl(raw);
    renderUrlResult(result, '#phishing-url-result');
    phishingRuns.url = result.valid ? { generatedAt: timestamp(), score: result.score, severity: result.severity, findingCount: result.findings.length } : null;
    recordObservation('phishing', 'Suspicious URL review', 'Phishing Detection', `Local URL priority ${result.score}/100 · ${result.findings.length} structural signal(s); URL path and query were not stored.`, { type: 'URL review', severity: result.severity, indicator: result.host || '' });
    logActivity(`phishing.url-review · ${result.findings.length} signal(s)`); persist();
  }

  function recordPhishingAlert(category) {
    const run = phishingRuns[category];
    if (!run) return toast('Run a valid phishing check before saving an alert.', true);
    if (!run.findingCount || run.score === 0) return toast('No phishing review signals to save.', true);
    const titles = { fakeSite: 'Website look-alike review', email: 'Email phishing review', url: 'Suspicious URL review', data: 'Sensitive-data exposure review' };
    const details = category === 'data' ? `${run.findingCount} potential sensitive-data matches. Values omitted.`
      : `Local review priority ${run.score}/100. Check the original source independently. Submitted content omitted.`;
    saveFindingAlerts([{ alertCategory: 'phishing', type: 'Phishing review', source: 'Phishing Detection',
      title: 'Phishing: ' + titles[category], severity: run.severity, observedAt: run.generatedAt, details }]);
  }

  function virusTotalSearchUrl(value) {
    return `https://www.virustotal.com/gui/search/${encodeURIComponent(value)}`;
  }

  function appendExternalReport(selector, value) {
    const notice = document.createElement('p');
    notice.className = 'external-share-note';
    notice.textContent = 'Optional external lookup: clicking opens VirusTotal and shares this indicator with that service. Do not submit confidential or personal indicators.';
    document.querySelector(selector).append(notice);
    const link = document.createElement('a');
    link.className = 'external-report-link';
    link.href = virusTotalSearchUrl(value);
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = 'Open public VirusTotal report/search ↗';
    document.querySelector(selector).append(link);
  }

  function identifyFileSignature(bytes) {
    const hex = [...bytes.slice(0, 8)].map((byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
    const ascii = [...bytes.slice(0, 16)].map((byte) => byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.').join('');
    if (hex.startsWith('4D5A')) return { type: 'Windows PE executable signature (MZ)', concern: 'Executable file format; expected only when the source and purpose are trusted.' };
    if (hex.startsWith('7F454C46')) return { type: 'ELF executable signature', concern: 'Executable file format; expected only when the source and purpose are trusted.' };
    if (['FEEDFACE', 'FEEDFACF', 'CEFAEDFE', 'CFFAEDFE', 'CAFEBABE'].some((sig) => hex.startsWith(sig))) return { type: 'Mach-O or universal binary signature', concern: 'Executable file format; validate its origin before use.' };
    if (hex.startsWith('25504446')) return { type: 'PDF document signature', concern: '' };
    if (hex.startsWith('504B0304')) return { type: 'ZIP-based container signature', concern: 'Could be an archive or an Office Open XML document; internal contents were not unpacked.' };
    if (hex.startsWith('D0CF11E0A1B11AE1')) return { type: 'OLE compound document signature', concern: 'Legacy Office compound document; macros and embedded content were not inspected.' };
    if (hex.startsWith('89504E47')) return { type: 'PNG image signature', concern: '' };
    if (hex.startsWith('FFD8FF')) return { type: 'JPEG image signature', concern: '' };
    if (hex.startsWith('47494638')) return { type: 'GIF image signature', concern: '' };
    if (hex.startsWith('526172211A07')) return { type: 'RAR archive signature', concern: 'Archive contents were not unpacked or scanned.' };
    if (hex.startsWith('377ABCAF271C')) return { type: '7-Zip archive signature', concern: 'Archive contents were not unpacked or scanned.' };
    if (hex.startsWith('1F8B')) return { type: 'GZIP compressed data signature', concern: 'Compressed contents were not unpacked or scanned.' };
    if (hex.startsWith('424D')) return { type: 'BMP bitmap image signature', concern: '' };
    if (ascii.startsWith('RIFF') && String.fromCharCode(...bytes.slice(8, 12)) === 'WAVE') return { type: 'WAVE audio signature', concern: '' };
    if (ascii.startsWith('RIFF') && String.fromCharCode(...bytes.slice(8, 12)) === 'WEBP') return { type: 'WebP image signature', concern: '' };
    if (ascii.startsWith('OggS')) return { type: 'Ogg container signature', concern: 'Container contents were not deeply parsed.' };
    if (String.fromCharCode(...bytes.slice(0, 16)).startsWith('SQLite format 3')) return { type: 'SQLite database signature', concern: 'Database contents were not inspected.' };
    const text = new TextDecoder().decode(bytes.slice(0, 256)).replace(/^\uFEFF/, '').trimStart();
    if (/^(?:<!doctype\s+html|<html\b)/i.test(text)) return { type: 'HTML text document', concern: 'HTML can contain active content; opening behavior was not inspected.' };
    if (/^\{[\s\S]*[}:,]/.test(text) || /^\[[\s\S]*[\]},]/.test(text)) return { type: 'JSON-like text document', concern: '' };
    if (/^<\?xml\b/i.test(text)) return { type: 'XML text document', concern: 'XML entities and external references were not evaluated.' };
    if (ascii.startsWith('#!')) return { type: 'Script with interpreter declaration (shebang)', concern: 'Script content was not semantically audited.' };
    return { type: bytes.length ? 'Unrecognized or generic data signature' : 'Empty file', concern: '' };
  }

  async function hashFileObject(file) {
    if (!file) throw new Error('Choose a file first.');
    if (file.size > MAX_FILE_BYTES) throw new Error(`File exceeds the ${MAX_FILE_BYTES / 1048576} MB limit.`);
    if (!globalThis.crypto?.subtle) throw new Error('SHA-256 needs HTTPS or localhost in this browser.');
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    const hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
    return { hash, bytes, signature: identifyFileSignature(bytes.slice(0, 512)) };
  }

  function fileExtension(file) { return file.name.includes('.') ? file.name.split('.').pop().toLowerCase() : '(none)'; }

  function signatureExtensionMismatch(file, signature) {
    const ext = fileExtension(file);
    if (/Windows PE executable|ELF executable|Mach-O/.test(signature.type) && !['exe', 'dll', 'sys', 'scr', 'com', 'bin', 'so', 'dylib', 'app'].includes(ext)) return `Executable header does not match the .${ext} filename extension.`;
    if (/PDF document/.test(signature.type) && ext !== 'pdf') return `PDF signature does not match the .${ext} filename extension.`;
    if (/PNG image/.test(signature.type) && ext !== 'png') return `PNG signature does not match the .${ext} filename extension.`;
    if (/JPEG image/.test(signature.type) && !['jpg', 'jpeg'].includes(ext)) return `JPEG signature does not match the .${ext} filename extension.`;
    if (/ZIP-based container/.test(signature.type) && !['zip', 'docx', 'xlsx', 'pptx', 'odt', 'ods'].includes(ext)) return `ZIP-based signature does not match the .${ext} filename extension.`;
    return '';
  }

  async function scanFileLocally() {
    const file = document.querySelector('#threat-file-input').files[0];
    if (!file) return toast('Choose a file before running local triage.', true);
    if (!ruleEnabled('malware-indicators')) {
      document.querySelector('#threat-file-result').textContent = 'Local malware indicator analysis uses the built-in checks.';
      threatRuns.file = null;
      return;
    }
    if (file.size > MAX_FILE_BYTES) return toast(`File exceeds the ${MAX_FILE_BYTES / 1048576} MB local inspection limit.`, true);
    if (!globalThis.crypto?.subtle) return toast('SHA-256 needs a secure context: HTTPS or localhost.', true);
    const output = document.querySelector('#threat-file-result');
    output.textContent = 'Reading selected file in memory and calculating SHA-256…';
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      const digest = await crypto.subtle.digest('SHA-256', buffer);
      if (document.querySelector('#threat-file-input').files[0] !== file) return;
      const hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
      const signature = identifyFileSignature(bytes);
      const textSample = new TextDecoder().decode(bytes.slice(0, Math.min(bytes.length, 2 * 1024 * 1024)));
      const eicarMarker = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
      const isEicarTestFile = textSample.includes(eicarMarker);
      const extension = file.name.includes('.') ? file.name.split('.').pop().toLowerCase() : '(none)';
      const riskyExtensions = new Set(['exe', 'dll', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'hta', 'msi', 'jar', 'lnk', 'wsf', 'reg']);
      const flags = [];
      if (riskyExtensions.has(extension)) flags.push(`File extension .${extension} can run code or alter system configuration.`);
      if (signature.concern) flags.push(signature.concern);
      if (/executable signature/i.test(signature.type) && !riskyExtensions.has(extension)) flags.push('Executable header does not match a recognized executable filename extension.');
      if (/PDF document/i.test(signature.type) && extension !== 'pdf') flags.push('PDF header does not match the filename extension.');
      const localMatch = findHashIndicator(hash);
      if (localMatch) flags.push(`SHA-256 matches a locally recorded indicator (${localMatch.confidence} confidence).`);
      if (isEicarTestFile) flags.push('Standard EICAR antivirus test marker detected. This is a harmless test signature, not malware identification.');
      const fileFindings = [];
      if (localMatch) fileFindings.push({ id: `hash-${hash}`, severity: ['critical', 'high', 'medium'].includes(localMatch.confidence) ? localMatch.confidence : 'high', title: 'Local SHA-256 indicator match', detail: 'The calculated digest matches an indicator entered in this browser workspace. Validate indicator provenance and freshness.', evidence: `SHA-256 ${hash}` });
      if (isEicarTestFile) fileFindings.push({ id: `eicar-${hash}`, severity: 'medium', title: 'EICAR antivirus test marker', detail: 'The standard harmless EICAR test string was found. This confirms only this exact test signature.', evidence: 'The file was not executed or uploaded.' });
      if (riskyExtensions.has(extension)) fileFindings.push({ id: `extension-${hash}`, severity: 'medium', title: 'Executable or script-capable extension', detail: `The .${extension} extension can execute code or change configuration. Extension alone does not mean malware.`, evidence: `${file.name} · ${signature.type}` });
      if (signature.concern) fileFindings.push({ id: `signature-${hash}`, severity: 'medium', title: 'File signature requires review', detail: signature.concern, evidence: signature.type });
      const mismatch = signatureExtensionMismatch(file, signature);
      if (mismatch) fileFindings.push({ id: 'mismatch-' + hash, severity: 'medium', title: 'File signature and extension differ', detail: mismatch, evidence: signature.type });
      threatRuns.file = { generatedAt: timestamp(), fileName: file.name, size: file.size, sha256: hash, findings: fileFindings };
      const level = localMatch || riskyExtensions.has(extension) ? 'medium' : 'low';
      const verdict = localMatch ? 'Local indicator match — treat as suspicious pending validation' : flags.length ? 'Review recommended — risk indicators found' : 'No configured local indicators found — safety is not established';
      output.innerHTML = `<div class="result-title"><span class="risk ${level}">${escapeHTML(verdict)}</span></div><dl class="scan-details"><dt>File name</dt><dd>${escapeHTML(file.name)}</dd><dt>File size</dt><dd>${escapeHTML(file.size.toLocaleString())} bytes</dd><dt>Browser MIME type</dt><dd>${escapeHTML(file.type || 'Not provided')}</dd><dt>Extension</dt><dd>${escapeHTML(extension)}</dd><dt>Header signature</dt><dd>${escapeHTML(signature.type)}</dd><dt>SHA-256</dt><dd><code>${hash}</code></dd></dl><ul>${(flags.length ? flags : ['No configured local pattern matched. This does not prove the file is benign.']).map((x) => `<li>${escapeHTML(x)}</li>`).join('')}</ul><p class="scan-limitation">Local static triage only: no antivirus engine, archive extraction, behavioral execution, or cloud reputation feed was used. The file was not uploaded or executed.</p><a class="external-report-link" href="${virusTotalSearchUrl(hash)}" target="_blank" rel="noopener noreferrer">Open public VirusTotal hash report/search ↗</a>`;
      logActivity(`file.triage · ${file.name}`);
      logActivity(`file.local-triage · ${file.name}`);
      recordObservation(localMatch || isEicarTestFile ? 'malware' : 'file', 'Local file triage · ' + file.name, 'Threat Detection', `SHA-256 ${hash} · ${signature.type} · ${fileFindings.length} review signal(s); file bytes were not stored.`, { type: 'File activity', severity: localMatch ? (['critical', 'high', 'medium'].includes(localMatch.confidence) ? localMatch.confidence : 'high') : fileFindings.length ? 'medium' : 'low', asset: file.name, indicator: hash });
      persist();
    } catch {
      output.textContent = 'Local file inspection failed. Try a smaller file or use HTTPS/localhost.';
      toast('Could not inspect this file in the browser.', true);
    }
  }

  function bindSecurityEvents() {
    const search = document.querySelector('#event-search');
    const category = document.querySelector('#event-category');
    const status = document.querySelector('#event-status');
    for (const control of [search, category, status]) {
      control.addEventListener(control === search ? 'input' : 'change', () => {
        eventHistoryPage = 0;
        renderEvents();
      });
    }
    document.querySelector('#event-reset').addEventListener('click', () => {
      search.value = '';
      category.value = 'all';
      status.value = 'all';
      eventHistoryPage = 0;
      renderEvents();
    });
    document.querySelector('#event-previous').addEventListener('click', () => {
      eventHistoryPage = Math.max(0, eventHistoryPage - 1);
      renderEvents();
    });
    document.querySelector('#event-next').addEventListener('click', () => {
      eventHistoryPage++;
      renderEvents();
    });
  }

  // Address lookups are read-only. Temporary lists and the last query stay in this tab.
  const ipCategories = { malicious: 'Malicious IP', spam: 'Spam source', blacklist: 'Blacklist' };
  const ipLists = new Map();
  const ipField = document.querySelector('#reputation-address');
  const ipMessage = document.querySelector('#reputation-message');
  const ipListMessage = document.querySelector('#ip-list-message');
  const ipIntro = ipMessage.textContent;
  let currentIp = null;
  let listVersion = 0;

  function parseIp(value) {
    const raw = String(value || '').trim();
    if (!raw || raw.length > 45) return null;
    const isQuad = (text) => /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(text)
      && text.split('.').every((part) => Number(part) <= 255);
    if (!raw.includes(':')) return isQuad(raw) ? { address: raw, family: 'IPv4' } : null;
    if (!/^[a-f\d:.]+$/i.test(raw) || (raw.includes('.') && !isQuad(raw.slice(raw.lastIndexOf(':') + 1)))) return null;
    try {
      // The browser's IPv6 parser compresses equivalent spellings without making a request.
      const address = new URL('http://[' + raw + ']/').hostname.slice(1, -1);
      return { address, family: 'IPv6' };
    } catch { return null; }
  }

  function ipEvidence(ip) {
    const lists = { malicious: [], spam: [], blacklist: [] };
    const confidencePoints = { low: 15, medium: 30, high: 50, critical: 70 };
    const coverage = { malicious: 0, spam: 0, blacklist: 0 };
    let activeCount = 0;
    for (const item of activeThreatIndicators().filter(intelIsIoc)) {
      if (!['ipv4', 'ipv6', 'ip'].includes(String(item.type).toLowerCase())) continue;
      const parsed = parseIp(item.value);
      if (!parsed) continue;
      activeCount++;
      const kind = Object.keys(ipCategories).find((key) => ipCategories[key] === item.ipCategory) || 'blacklist';
      coverage[kind]++;
      if (parsed.address !== ip?.address) continue;
      const confidence = severities.includes(item.confidence) ? item.confidence : 'medium';
      const until = item.expiresAt ? ' · expires ' + item.expiresAt : '';
      lists[kind].push({
        source: (item.source || 'Threat Intelligence') + ' · ' + confidence + ' confidence' + until,
        points: confidencePoints[confidence]
      });
    }
    let temporaryCount = 0;
    for (const [kind, list] of ipLists) {
      temporaryCount += list.addresses.size;
      coverage[kind] += list.addresses.size;
      if (list.addresses.has(ip?.address)) {
        lists[kind].push({ source: list.name + ' · loaded in this tab', points: kind === 'malicious' ? 50 : 30 });
      }
    }

    const history = ip ? state.events.filter((item) => parseIp(item.indicator)?.address === ip.address)
      .sort((a, b) => Date.parse(b.observedAt || b.date) - Date.parse(a.observedAt || a.date)) : [];
    const open = history.filter((item) => item.status !== 'resolved');
    const reports = {
      malicious: open.filter((item) => ['IP attack', 'Threat detection', 'Access anomaly'].includes(item.type)),
      spam: open.filter((item) => item.type === 'Spam report'),
      blacklist: []
    };
    return { lists, reports, history, activeCount, temporaryCount, coverage };
  }

  function ipRiskScore(lists, reports) {
    const open = [...reports.malicious, ...reports.spam];
    const reportPoints = { low: 10, medium: 25, high: 45, critical: 65 };
    const list = Object.values(lists).flat().reduce((max, item) => Math.max(max, item.points), 0);
    const report = open.reduce((max, item) => Math.max(max, reportPoints[item.severity] || 10), 0);
    const repeat = Math.min(10, Math.max(0, open.length - 1) * 5);
    const total = Math.min(100, list + report + repeat);
    const rating = total >= 75 ? 'Critical' : total >= 50 ? 'High' : total >= 25 ? 'Moderate' : total ? 'Low' : 'Unrated';
    return { total, rating, list, report, repeat };
  }

  function renderIpSignals(kind, matches, reports, hasSource) {
    const descriptions = {
      malicious: 'Checks malicious IP lists and open attack reports.',
      spam: 'Checks spam source lists and open spam reports.',
      blacklist: 'Checks active blacklist entries for an exact match.'
    };
    const label = document.querySelector('#ip-' + kind + '-state');
    const detail = document.querySelector('#ip-' + kind + '-detail');
    const hits = matches.length + reports.length;
    label.dataset.hit = hits ? 'yes' : 'no';
    label.textContent = !currentIp ? 'Pending' : matches.length ? 'Listed' : reports.length ? 'Reported' : hasSource ? 'No match' : 'No data';
    if (!currentIp) {
      detail.textContent = descriptions[kind];
    } else if (hits) {
      const sources = matches.map((item) => item.source);
      for (const item of reports) sources.push(item.title + ' · ' + (item.source || 'Security Events') + ' · ' + niceDate(item.observedAt || item.date));
      const rows = sources.map((source) => '<li>' + escapeHTML(source) + '</li>').join('');
      detail.innerHTML = '<details><summary>' + matches.length + ' list matches · ' + reports.length + ' open reports</summary><ul>' + rows + '</ul></details>';
    } else {
      detail.textContent = hasSource ? 'No match in the available local records.' : 'No list or open report for this category.';
    }
  }

  function renderIpHistory(history) {
    document.querySelector('#ip-history-count').textContent = currentIp ? '(' + history.length + ')' : '';
    const rows = history.map((event) => {
      const cells = [niceDate(event.observedAt || event.date), event.title, event.type || 'Other', event.source || 'Manual'];
      return '<tr>' + cells.map((value) => '<td>' + escapeHTML(value) + '</td>').join('')
        + '<td>' + severityPill(event.severity) + '</td><td>' + escapeHTML(event.status || 'open') + '</td></tr>';
    });
    document.querySelector('#ip-history').innerHTML = makeTable(
      ['Observed', 'Finding', 'Category', 'Source', 'Severity', 'Status'], rows,
      currentIp ? 'No security events are linked to this address.' : 'Check an IP to view its recorded activity.'
    );
  }

  function renderIpReview() {
    const { lists, reports, history, activeCount, temporaryCount, coverage } = ipEvidence(currentIp);
    document.querySelector('#ip-coverage').textContent = activeCount + ' saved · ' + temporaryCount + ' in this tab';
    const score = ipRiskScore(lists, reports);
    document.querySelector('#save-ip-alert').disabled = !currentIp || !score.total;
    const ring = document.querySelector('#ip-ring');
    ring.style.setProperty('--score', score.total + '%');
    ring.dataset.rating = score.rating.toLowerCase();
    document.querySelector('#ip-points').textContent = score.total || '—';
    document.querySelector('#ip-rating').textContent = currentIp ? score.rating : 'Awaiting IP';
    document.querySelector('#ip-rating-note').textContent = !currentIp ? 'List matches and open reports determine review priority.'
      : score.total ? 'Review the matching sources and event history below.' : 'No current evidence to score. Safety is unknown.';
    document.querySelector('#ip-breakdown').textContent = score.total
      ? 'List match +' + score.list + ' · Open report +' + score.report + ' · Repeats +' + score.repeat : '';
    for (const kind of Object.keys(ipCategories)) renderIpSignals(kind, lists[kind], reports[kind], coverage[kind]);
    renderIpHistory(history);
    if (currentIp) ipMessage.textContent = currentIp.family + ' · ' + currentIp.address + ' · ' + score.rating
      + (score.total ? ' (' + score.total + '/100)' : '') + ' · ' + history.length + ' linked events';
  }

  function saveIpAlert() {
    if (!currentIp) return;
    const { lists, reports } = ipEvidence(currentIp);
    const score = ipRiskScore(lists, reports);
    if (!score.total) return toast('No current IP evidence to save.', true);
    const signals = Object.keys(ipCategories).filter((key) => lists[key].length || reports[key].length)
      .map((key) => `${ipCategories[key]} · ${lists[key].length} list matches, ${reports[key].length} active reports`);
    // This is a snapshot. Only the underlying reports should contribute to the IP score.
    saveFindingAlerts([{ alertCategory: 'ip', type: 'IP reputation', source: 'IP Reputation',
      title: 'IP review · ' + currentIp.address, indicator: currentIp.address,
      severity: score.rating === 'Moderate' ? 'medium' : score.rating.toLowerCase(),
      details: [`Local priority ${score.total}/100`, ...signals].join(' · ') }]);
  }

  function resetIpReview() {
    const hadResult = Boolean(currentIp);
    currentIp = null;
    ipField.removeAttribute('aria-invalid');
    ipMessage.textContent = ipIntro;
    if (hadResult) renderIpReview();
  }

  function checkReputation(event) {
    event.preventDefault();
    currentIp = parseIp(ipField.value);
    ipField.setAttribute('aria-invalid', String(!currentIp));
    if (!currentIp) {
      ipMessage.textContent = 'Enter a single IPv4 or IPv6 address without a URL, port or network prefix.';
      ipField.focus();
    }
    renderIpReview();
    if (currentIp) {
      const { lists, reports } = ipEvidence(currentIp);
      const score = ipRiskScore(lists, reports);
      const matches = Object.keys(ipCategories).filter((kind) => lists[kind].length || reports[kind].length);
      recordObservation('ip', 'IP reputation review · ' + currentIp.address, 'IP Reputation', `Local priority ${score.total}/100 · ${score.rating} · ${matches.length} matching source category(s); no provider was contacted.`, { type: 'IP monitoring review', severity: score.rating === 'Critical' ? 'critical' : score.rating === 'High' ? 'high' : score.rating === 'Moderate' ? 'medium' : 'low', indicator: currentIp.address });
      logActivity('ip.review · ' + currentIp.address + ' · ' + score.rating);
      persist();
    }
  }

  function openIpRecord(kind) {
    const ip = parseIp(ipField.value);
    if (ipField.value.trim() && !ip) return document.querySelector('#reputation-form').requestSubmit();
    openDialog(kind);
    if (kind === 'event') {
      document.querySelector('#field-type').value = 'IP attack';
      document.querySelector('#field-indicator').value = ip?.address || '';
    } else {
      document.querySelector('#field-type').value = ip?.family || 'IPv4';
      document.querySelector('#field-value').value = ip?.address || '';
      updateIpCategory();
    }
  }

  function updateIpCategory() {
    const category = document.querySelector('#field-ipCategory');
    if (!category) return;
    const isIp = ['IPv4', 'IPv6'].includes(document.querySelector('#field-type').value);
    category.disabled = !isIp;
    category.closest('.dialog-field').hidden = !isIp;
  }

  function updateIntelCategoryFields() {
    const category = document.querySelector('#field-category')?.value || 'IOC';
    const visible = new Set(['value', 'type', 'category', 'confidence', 'source', 'firstSeen', 'lastSeen', 'expiresAt', 'reference', 'notes', 'ipCategory']);
    if (category === 'Malware intelligence') ['malwareFamily', 'platform', 'techniques'].forEach((name) => visible.add(name));
    if (category === 'Threat actor') ['actorAliases', 'motivation', 'targetSectors', 'techniques'].forEach((name) => visible.add(name));
    if (category === 'CVE') ['affectedProduct', 'cvss', 'fixedVersion'].forEach((name) => visible.add(name));
    if (category === 'Other') ['malwareFamily', 'platform', 'actorAliases', 'motivation', 'targetSectors', 'techniques', 'affectedProduct', 'cvss', 'fixedVersion'].forEach((name) => visible.add(name));
    for (const field of document.querySelectorAll('#dialog-fields [data-dialog-field]')) field.hidden = !visible.has(field.dataset.dialogField);
    updateIpCategory();
  }

  function renderIpLists() {
    document.querySelector('#ip-loaded-lists').innerHTML = [...ipLists].map(([kind, list]) =>
      '<div><span>' + ipCategories[kind] + ' · ' + escapeHTML(list.name) + ' (' + list.addresses.size + ')</span>'
      + '<button type="button" class="mini-button" data-remove-list="' + kind + '" aria-label="Remove ' + ipCategories[kind] + ' list">Remove</button></div>'
    ).join('');
    renderIpReview();
  }

  async function loadIpList(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = document.querySelector('#ip-list-file').files[0];
    const kind = document.querySelector('#ip-list-kind').value;
    const version = ++listVersion;
    if (!file || file.size > MAX_LOG_BYTES) {
      ipListMessage.textContent = `Choose a text file up to ${MAX_LOG_BYTES / 1048576} MB.`;
      return;
    }
    ipListMessage.textContent = 'Reading local addresses…';
    try {
      const text = await file.text();
      if (version !== listVersion) return;
      const addresses = new Set();
      let skipped = 0;
      for (const line of text.split(/\r\n?|\n/)) {
        const value = line.split('#', 1)[0].trim();
        if (!value) continue;
        const ip = parseIp(value);
        if (ip) addresses.add(ip.address);
        else skipped++;
      }
      if (!addresses.size) {
        ipListMessage.textContent = 'No valid addresses found. Use one IP per line. Existing lists were kept.';
        return;
      }
      ipLists.set(kind, { name: file.name, addresses });
      ipListMessage.textContent = 'Loaded ' + addresses.size + ' unique addresses. Skipped ' + skipped + ' invalid lines.';
      form.querySelector('input[type=file]').value = '';
      renderIpLists();
    } catch {
      ipListMessage.textContent = 'The file could not be read. Choose a plain text IP list.';
    }
  }

  // Log Analyzer works with supplied snapshots. Raw log lines are not stored; grouped alerts follow the built-in local checks.
  const logControl = (name) => document.getElementById('log-' + name);
  const logFilters = [...document.querySelectorAll('[data-log-filter]')];
  const logIntro = logControl('status').textContent;
  const logPageSize = 25;
  let logRun = null;
  let logFilter = 'all';
  let logPage = 0;
  let logAlertPage = 0;
  let logSource = 'paste';
  let logVersion = 0;
  let logWatcher = null;

  function logIndicatorIndex() {
    const index = new Set();
    if (!ruleEnabled('ioc-match')) return index;
    for (const item of activeThreatIndicators().filter(intelIsIoc)) {
      const value = String(item.value || '').trim();
      if (!value) continue;
      const type = String(item.type).toLowerCase();
      if (['ip', 'ipv4', 'ipv6'].includes(type)) {
        const ip = parseIp(value);
        if (ip) index.add(ip.address);
      } else if (type === 'url') {
        try { index.add(new URL(value).href); } catch { /* Ignore malformed records. */ }
      } else if (['domain', 'hostname', 'sha-256', 'sha256', 'hash', 'md5', 'cve'].includes(type)) {
        index.add(value.toLowerCase());
      }
    }
    return index;
  }

  function logHasIndicator(event, index, sourceIp) {
    if (!ruleEnabled('ioc-match')) return false;
    const listed = (ip) => ip && (index.has(ip) || [...ipLists.values()].some((list) => list.addresses.has(ip)));
    if (listed(sourceIp) || listed(parseIp(event.destinationIp)?.address)) return true;
    if (!index.size && !ipLists.size) return false;
    if (index.has(event.host.toLowerCase())) return true;
    for (const [token] of event.raw.matchAll(/https?:\/\/[^\s<>"']+|[a-z0-9_.:-]+/gi)) {
      const value = token.replace(/[.,:]+$/, '');
      if (index.has(value.toLowerCase())) return true;
      if (/^https?:\/\//i.test(value)) {
        try {
          const url = new URL(value.replace(/[);!]+$/, ''));
          if (index.has(url.href) || index.has(url.hostname) || listed(parseIp(url.hostname)?.address)) return true;
        } catch { /* Malformed link in a record. */ }
      } else if (/[.:]/.test(token) && listed(parseIp(token)?.address)) return true;
    }
    return false;
  }

  function buildLogReport(text, threshold, minutes) {
    const parsed = parseThreatEvents(text, true);
    if (parsed.error || !parsed.events.length) throw new Error(parsed.error || 'No log records found.');
    const indicators = logIndicatorIndex();
    const groups = new Map();
    const flagged = (row, title, severity = 'medium', category = 'Threat detection', reason = '') => {
      if (row.signals.includes(title)) return;
      row.signals.push(title);
      if (category === 'Threat detection') row.threat = true;
      const user = title === 'Failures across multiple accounts' ? '' : row.user;
      const key = JSON.stringify([title, row.ip, row.host, user]);
      if (!groups.has(key)) groups.set(key, { title, severity, category, ip: row.ip, host: row.host, user, hits: 0, last: '', reason });
      const group = groups.get(key);
      group.hits++;
      if (row.time > group.last) group.last = row.time;
    };
    const displayField = (field) => /^[a-z0-9_@.$\\-]{1,120}$/i.test(field) ? field : '';
    const rows = parsed.events.map((event, index) => {
      const words = event.text.replace(/[_-]+/g, ' ');
      const failed = event.failedAuth || /\b(failed (?:login|sign in|authentication)|failed to log in|(?:login|logon|sign in|authentication) (?:failure|denied|failed)|incorrect password|invalid credentials)\b/.test(words);
      const success = !failed && (event.successfulAuth || /\b(accepted publickey|logged in|(?:login|logon|sign in|authentication) (?:success|succeeded|accepted)|successful (?:logon|authentication|sign in))\b/.test(words));
      const logout = ['4634', '4647'].includes(event.eventId) || /\b(logout|logged out|logoff|signed out|session closed)\b/.test(words);
      const status = /^[45]\d\d$/.test(event.httpStatus) ? event.httpStatus : event.text.match(/http\/[\d.]+["']?\s+([45]\d\d)\b|\bhttp(?: status)?[ =:]+([45]\d\d)\b/i)?.slice(1).find(Boolean);
      const critical = /\b(?:fatal|panic|critical|emerg)\b/.test(event.level || event.text);
      const error = Boolean(status || critical || /^(?:error|err|alert)$/.test(event.level)
        || /\b(?:error|exception|timeout|timed out|connection refused|out of memory|segmentation fault|traceback)\b/i.test(words.replace(/\b(?:no|zero|0) errors?\b|"error"\s*:\s*(?:null|false|0|"")/gi, '')));
      const ip = parseIp(event.sourceIp)?.address || parseIp(event.raw.split(/\s/, 1)[0])?.address || '';
      const network = ruleEnabled('network-activity') && event.network;
      const activity = failed ? 'Failed login' : success ? 'Successful login' : logout ? 'Logout'
        : event.privileged || event.unauthorized ? 'Access activity' : event.execution ? 'Process activity' : network ? 'Network activity'
        : /\b(?:created|deleted|modified|updated|downloaded|uploaded|file access)\b/.test(words) ? 'Change or file access'
        : error ? 'Application error' : 'Other activity';
      const row = {
        record: index + 1, time: event.timestamp, user: displayField(event.user), host: displayField(event.host),
        ip, activity, success, failed, error, network, threat: false, signals: []
      };
      if (network) row.signals.push('Network activity observed');
      if (error) row.signals.push(status ? 'HTTP ' + status : critical ? 'Critical error' : 'Error detected');
      if (critical) flagged(row, 'Critical system error', 'high', 'Log analysis');
      if (logHasIndicator(event, indicators, ip)) flagged(row, 'Local indicator match', 'high');
      if ((event.privileged || event.unauthorized) && ruleEnabled('privileged-change')) flagged(row, 'Unauthorized access or privilege activity', 'high');
      if (ruleEnabled('suspicious-activity') && event.execution && ruleEnabled('suspicious-execution')) flagged(row, 'Script or process execution');
      if (ruleEnabled('suspicious-activity') && ruleEnabled('credential-access') && /\b(?:credential dump|password dump|token theft|credential theft)\b/.test(words)) flagged(row, 'Credential access warning', 'high');
      if (ruleEnabled('suspicious-activity') && (event.eventId === '1102' || /\b(?:(?:audit|security) log (?:was )?cleared|(?:antivirus|firewall) (?:was )?disabled)\b/.test(words))) flagged(row, 'Security control or audit change', 'high');
      if (ruleEnabled('malware-indicators') && /\b(?:malware detected|ransomware detected|virus detected|trojan detected|malicious activity detected)\b/.test(words)) flagged(row, 'Malware warning in log', 'high');
      return row;
    });

    // Process timestamps in order, even when the source file is newest first.
    const timed = rows.filter((row) => row.time).sort((a, b) => a.time.localeCompare(b.time) || a.record - b.record);
    const windowMs = minutes * 60000;
    const failureReason = 'At least ' + threshold + ' failed logins in ' + minutes + ' minutes';
    const sprayReason = 'At least ' + threshold + ' accounts from one IP in ' + minutes + ' minutes';
    const failures = new Map();
    const sources = new Map();
    const executions = new Map();
    for (const row of timed) {
      const event = parsed.events[row.record - 1];
      const now = Date.parse(row.time);
      if (row.host && ruleEnabled('suspicious-activity') && ruleEnabled('network-activity') && ruleEnabled('execution-network-chain')) {
        const previous = executions.get(row.host);
        if (event.network && previous != null && now - previous <= windowMs) {
          flagged(row, 'Network activity after execution', 'high');
          executions.delete(row.host);
        }
        if (event.execution) executions.set(row.host, now);
      }
      if ((!row.failed && !row.success) || (!row.ip && !row.user)) continue;
      const key = JSON.stringify([row.user, row.ip, row.host]);
      const times = failures.get(key) || [];
      while (times.length && now - times[0] > windowMs) times.shift();
      if (row.success) {
        if (times.length >= threshold && ruleEnabled('success-after-fail')) flagged(row, 'Login after repeated failures', 'high', 'Threat detection', failureReason);
        failures.delete(key);
        continue;
      }
      times.push(now);
      if (times.length > threshold) times.shift();
      failures.set(key, times);
      if (times.length >= threshold && ruleEnabled('repeated-auth')) flagged(row, 'Repeated failed logins', 'medium', 'Threat detection', failureReason);
      if (row.ip && row.user && ruleEnabled('spray-auth')) {
        if (!sources.has(row.ip)) sources.set(row.ip, new Map());
        const users = sources.get(row.ip);
        users.delete(row.user);
        users.set(row.user, now);
        while (users.size > threshold || now - users.values().next().value > windowMs) users.delete(users.keys().next().value);
        if (users.size >= threshold) flagged(row, 'Failures across multiple accounts', 'high', 'Threat detection', sprayReason);
      }
    }
    const alerts = [...groups.values()].sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) || b.hits - a.hits);
    const counts = { all: rows.length, success: 0, failed: 0, error: 0, threat: 0, network: 0 };
    for (const row of rows) for (const key of ['success', 'failed', 'error', 'threat', 'network']) if (row[key]) counts[key]++;
    return {
      generatedAt: timestamp(), format: parsed.format, threshold, minutes, enabledRules: ['repeated-auth', 'success-after-fail', 'spray-auth', 'ioc-match', 'network-activity', 'suspicious-activity', 'malware-indicators', 'phishing-signals', 'auto-log-alerts'],
      missingTime: rows.length - timed.length, counts, alerts, rows
    };
  }

  function renderLogRows() {
    const query = logControl('search').value.trim().toLowerCase();
    const rows = (logRun?.rows || []).filter((row) => (logFilter === 'all' || row[logFilter])
      && (!query || [row.time, row.user, row.ip, row.host, row.activity, ...row.signals].join(' ').toLowerCase().includes(query)));
    logPage = Math.max(0, Math.min(logPage, Math.ceil(rows.length / logPageSize) - 1));
    const start = logPage * logPageSize;
    const visible = rows.slice(start, start + logPageSize);
    const html = visible.map((row) => {
      const cells = [row.record, row.time ? niceDate(row.time) : 'Undated', row.activity, row.user || '—', row.ip || '—', row.host || '—', row.signals.join(' · ') || '—'];
      const kind = row.threat ? 'threat' : row.failed || row.error ? 'error' : row.success ? 'success' : 'other';
      return '<tr data-kind="' + kind + '">' + cells.map((cell) => '<td>' + escapeHTML(cell) + '</td>').join('') + '</tr>';
    });
    logControl('rows').innerHTML = makeTable(['#', 'Observed', 'Activity', 'Account', 'Source IP', 'Host', 'Findings'], html,
      logRun ? 'No entries match these filters.' : 'Analyze a log to display its activity in source order.');
    logControl('range').textContent = rows.length ? (start + 1) + '–' + (start + visible.length) + ' of ' + rows.length : '0 entries';
    logControl('prev').disabled = logPage === 0;
    logControl('next').disabled = start + visible.length >= rows.length;
    for (const button of logFilters) {
      button.setAttribute('aria-pressed', String(logFilter === button.dataset.logFilter));
      button.querySelector('strong').textContent = logRun?.counts[button.dataset.logFilter] ?? '—';
    }
  }

  function logAlertKey(item) {
    return JSON.stringify([item.title, item.user, item.ip, item.host, item.last]);
  }

  function renderLogAlerts() {
    const alerts = logRun?.alerts || [];
    logControl('alert-total').textContent = logRun ? '(' + alerts.length + ')' : '';
    const area = logControl('alerts');
    if (!alerts.length) {
      area.innerHTML = '<p class="log-empty">' + (logRun
        ? 'No alert rule matched this snapshot. Review individual failures and errors in the activity monitor.'
        : 'Alerts will appear here for review. Save individual summaries to the workspace.') + '</p>';
      return;
    }
    const saved = new Map(state.events.filter((item) => item.source === 'Log Analyzer' && item.logKey).map((item) => [item.logKey, item.status]));
    const start = Math.min(logAlertPage * 5, Math.floor((alerts.length - 1) / 5) * 5);
    logAlertPage = start / 5;
    area.innerHTML = alerts.slice(start, start + 5).map((item, offset) => {
      const status = saved.get(logAlertKey(item));
      const context = [item.reason, item.user, item.ip, item.host, item.last ? niceDate(item.last) : 'Undated', item.hits > 1 && item.hits + ' triggers'].filter(Boolean);
      return '<div class="log-alert-item">' + severityPill(item.severity) + '<div><strong>' + escapeHTML(item.title)
        + '</strong><small>' + escapeHTML(context.join(' · ')) + '</small></div>'
        + '<button class="button subtle" type="button" data-save-log="' + (start + offset) + '"' + (status ? ' disabled' : '') + '>'
        + (status === 'resolved' ? 'Resolved' : status ? 'Saved' : 'Save alert') + '</button></div>';
    }).join('');
    if (alerts.length > 5) {
      area.innerHTML += '<div class="log-pager"><span>' + (start + 1) + '–' + Math.min(start + 5, alerts.length) + ' of ' + alerts.length
        + '</span><button class="button subtle" data-alert-page="-1" type="button"' + (!start ? ' disabled' : '') + '>Previous alerts</button>'
        + '<button class="button subtle" data-alert-page="1" type="button"' + (start + 5 >= alerts.length ? ' disabled' : '') + '>Next alerts</button></div>';
    }
  }

  function saveLogAlert(index) {
    const item = logRun?.alerts[index];
    if (!item) return;
    const added = saveLogAlertEvents([item]);
    if (!added) return toast('This alert has already been saved.');
    if (persist()) toast('Log alert added to Security Events and Alerts.');
  }

  function saveLogAlertEvents(alerts) {
    const savedKeys = new Set(state.events.filter((event) => event.logKey).map((event) => event.logKey));
    const pending = [];
    for (const item of alerts.slice(0, 500)) {
      const logKey = logAlertKey(item);
      if (savedKeys.has(logKey)) continue;
      savedKeys.add(logKey);
      const date = timestamp();
      const details = [item.reason, item.hits + (item.hits === 1 ? ' trigger' : ' triggers'), item.user && 'Account ' + item.user, item.last ? 'Last observed ' + niceDate(item.last) : 'No source timestamp'].filter(Boolean).join(' · ');
      pending.push({ id: id(), date, observedAt: item.last || date, source: 'Log Analyzer', alertCategory: 'log', logKey,
        title: item.title, severity: item.severity, type: item.category, indicator: item.ip, asset: item.host, details, status: 'open' });
    }
    if (!pending.length) return 0;
    state.events.unshift(...pending);
    state.events = state.events.slice(0, 2000);
    logActivity(`log.alert · ${pending.length} saved`);
    return pending.length;
  }

  function exportLogReport(format) {
    if (!logRun) return;
    const name = 'log-report-' + logRun.generatedAt.slice(0, 10);
    if (format === 'json') return download(name + '.json', JSON.stringify(logRun, null, 2), 'application/json');
    const columns = ['record', 'time', 'user', 'ip', 'host', 'activity', 'success', 'failed', 'threat', 'error', 'network', 'signals'];
    const csv = logRun.rows.map((row) => columns.map((column) => {
      const value = column === 'signals' ? row.signals.join(' | ') : String(row[column]);
      return csvCell(/^[=+\-@\t\r]/.test(value) ? "'" + value : value);
    }).join(','));
    download(name + '.csv', [columns.join(','), ...csv].join('\r\n'), 'text/csv;charset=utf-8');
  }

  function renderLogRun(report) {
    logRun = report;
    logControl('csv').disabled = logControl('json').disabled = !report;
    renderLogRows();
    renderLogAlerts();
  }

  function stopLogWatch() {
    if (!logWatcher) return;
    clearTimeout(logWatcher.timer);
    logWatcher = null;
    logControl('watch').textContent = 'Watch file…';
    logControl('watch').setAttribute('aria-pressed', 'false');
    logControl('upload').disabled = false;
    logControl('run').disabled = false;
    logControl('status').textContent = logRun ? 'File monitoring stopped. Showing the last snapshot.' : logIntro;
  }

  function invalidateLogRun() {
    logVersion++;
    stopLogWatch();
    logFilter = 'all';
    logPage = logAlertPage = 0;
    logControl('search').value = '';
    logControl('run').disabled = false;
    logControl('status').textContent = logIntro;
    if (logRun) renderLogRun(null);
  }

  function selectLogSource(source) {
    invalidateLogRun();
    logSource = source;
    for (const name of ['paste', 'file']) {
      logControl(name + '-mode').setAttribute('aria-pressed', String(source === name));
      logControl(name + '-pane').hidden = name !== source;
    }
  }

  async function readLogSnapshot(file, watcher = null) {
    if (file && file.size > MAX_LOG_BYTES) throw new Error(`File exceeds ${MAX_LOG_BYTES / 1048576} MB. Choose a smaller log.`);
    const version = logVersion;
    const text = file ? new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer()) : logControl('paste').value;
    if (version !== logVersion || watcher !== logWatcher) return;
    if (!text.trim()) {
      if (!watcher) throw new Error('Paste log entries or select a non-empty file.');
      renderLogRun(null);
      logControl('status').textContent = 'Watching an empty file. Waiting for entries…';
      return;
    }
    if (text.includes('\0')) throw new Error('Use a UTF-8 text log. Binary files cannot be analyzed.');
    if (!file && new Blob([text]).size > MAX_LOG_BYTES) throw new Error(`Pasted logs exceed ${MAX_LOG_BYTES / 1048576} MB. Split the input into smaller batches.`);
    const report = buildLogReport(text, Number(logControl('threshold').value), Number(logControl('window').value));
    renderLogRun(report);
    const savedLogKeys = new Set(state.events.filter((item) => item.logKey).map((item) => item.logKey));
    const newAlertGroups = report.alerts.filter((item) => !savedLogKeys.has(logAlertKey(item)));
    const generatedAlerts = ruleEnabled('auto-log-alerts') ? saveLogAlertEvents(report.alerts) : 0;
    recordObservation('log', 'Log snapshot analyzed', 'Log Analyzer', `${report.counts.all} parsed record(s) · ${report.alerts.length} alert group(s) · ${generatedAlerts} alert(s) saved automatically · ${report.missingTime} undated record(s)`, { type: 'Log monitoring review', severity: highestSeverity(report.alerts) });
    logActivity('log.snapshot · ' + report.counts.all + ' record(s)');
    const saved = persist();
    const severityRank = { low: 1, medium: 2, high: 3, critical: 4 };
    const notification = state.settings.notifications;
    if (saved && generatedAlerts && notification.inAppAlerts && newAlertGroups.some((item) => (severityRank[item.severity] || 0) >= (severityRank[notification.minSeverity] || 2))) {
      toast(`${generatedAlerts} grouped log alert${generatedAlerts === 1 ? '' : 's'} saved to the workspace.`);
    }
    const origin = watcher ? 'Watching ' + file.name + ' · ' : '';
    logControl('status').textContent = origin + report.format + ' · ' + report.counts.all + ' records · ' + report.alerts.length
      + ' alert groups · ' + generatedAlerts + ' saved alerts · ' + report.counts.network + ' network entries · ' + report.missingTime + ' undated · ' + niceDate(report.generatedAt);
  }

  function logReadError(error) {
    stopLogWatch();
    renderLogRun(null);
    logControl('status').textContent = error instanceof TypeError || error instanceof DOMException
      ? 'Could not read the file. Choose an accessible UTF-8 text log.' : error.message;
  }

  async function runLogSnapshot(event) {
    event.preventDefault();
    invalidateLogRun();
    const version = logVersion;
    const file = logSource === 'file' ? logControl('upload').files[0] : null;
    if (logSource === 'file' && !file) {
      logControl('status').textContent = 'Choose a file first.';
      return;
    }
    logControl('run').disabled = true;
    logControl('status').textContent = 'Analyzing local records…';
    try { await readLogSnapshot(file); }
    catch (error) { if (version === logVersion) logReadError(error); }
    finally { if (version === logVersion && !logWatcher) logControl('run').disabled = false; }
  }

  async function pollLogFile(watcher) {
    try {
      const file = await watcher.handle.getFile();
      if (watcher !== logWatcher) return;
      const stamp = file.size + '/' + file.lastModified;
      if (stamp !== watcher.stamp) {
        await readLogSnapshot(file, watcher);
        watcher.stamp = stamp;
      }
      if (watcher === logWatcher) watcher.timer = setTimeout(() => pollLogFile(watcher), 5000);
    } catch (error) { if (watcher === logWatcher) logReadError(error); }
  }

  async function toggleLogWatch() {
    if (logWatcher) return stopLogWatch();
    if (!logControl('workbench').reportValidity()) return;
    const version = logVersion;
    try {
      const [handle] = await window.showOpenFilePicker({ multiple: false });
      if (version !== logVersion || !document.querySelector('#view-logs').classList.contains('active')) return;
      invalidateLogRun();
      logWatcher = { handle, timer: null, stamp: null };
      logControl('upload').value = '';
      logControl('upload').disabled = true;
      logControl('run').disabled = true;
      logControl('watch').textContent = 'Stop watching';
      logControl('watch').setAttribute('aria-pressed', 'true');
      logControl('status').textContent = 'Reading ' + handle.name + '…';
      await pollLogFile(logWatcher);
    } catch (error) {
      if (error.name !== 'AbortError' && version === logVersion) {
        logControl('status').textContent = 'File monitoring is unavailable. Choose a file and select Analyze logs.';
      }
    }
  }

  function bindLogAnalyzer() {
    if (typeof window.showOpenFilePicker === 'function' && window.isSecureContext) {
      logControl('watch').hidden = false;
      logControl('watch').addEventListener('click', toggleLogWatch);
      logControl('watch-note').textContent = 'Watch file opens a separate picker and checks the chosen file for changes every 5 seconds while this view is open.';
    }
    logControl('workbench').addEventListener('submit', runLogSnapshot);
    logControl('workbench').addEventListener('reset', () => selectLogSource('paste'));
    for (const name of ['paste', 'file']) {
      logControl(name + '-mode').addEventListener('click', () => {
        if (logSource !== name) selectLogSource(name);
      });
    }
    for (const name of ['paste', 'threshold', 'window', 'upload']) logControl(name).addEventListener('input', invalidateLogRun);
    for (const button of logFilters) button.addEventListener('click', () => {
      logFilter = button.dataset.logFilter;
      logPage = 0;
      renderLogRows();
    });
    logControl('search').addEventListener('input', () => { logPage = 0; renderLogRows(); });
    logControl('prev').addEventListener('click', () => { logPage--; renderLogRows(); });
    logControl('next').addEventListener('click', () => { logPage++; renderLogRows(); });
    logControl('alerts').addEventListener('click', (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.dataset.saveLog != null) saveLogAlert(Number(button.dataset.saveLog));
      if (button.dataset.alertPage) {
        logAlertPage += Number(button.dataset.alertPage);
        renderLogAlerts();
      }
    });
    for (const format of ['csv', 'json']) logControl(format).addEventListener('click', () => exportLogReport(format));
    window.addEventListener('pagehide', stopLogWatch);
    renderLogRun(null);
  }

  async function calculateFileHash() {
    const file = document.querySelector('#file-input').files[0];
    const output = document.querySelector('#file-result');
    if (!file) return toast('Choose a file first.', true);
    output.textContent = 'Generating SHA-256 fingerprint locally…';
    try {
      const { hash, signature } = await hashFileObject(file);
      const indicator = findHashIndicator(hash);
      lastFileHashReport = { generatedAt: timestamp(), fileName: file.name, sizeBytes: file.size, mimeType: file.type || '', sha256: hash, signature: signature.type, localIndicatorMatch: indicator ? { type: indicator.type, confidence: indicator.confidence, source: indicator.source || '', expiresAt: indicator.expiresAt || '' } : null, limitation: 'Digest matching is not an antivirus verdict. A missing local match does not prove safety.' };
      output.innerHTML = `<div class="result-title">SHA-256 fingerprint generated</div><dl class="scan-details"><dt>File</dt><dd>${escapeHTML(file.name)}</dd><dt>Size</dt><dd>${escapeHTML(file.size.toLocaleString())} bytes</dd><dt>SHA-256</dt><dd><code>${hash}</code></dd></dl><div class="button-row"><button class="button subtle" data-action="copy-file-hash">Copy hash</button><button class="button subtle" data-action="export-file-hash">Download JSON</button></div><p class="scan-limitation">The digest is a file fingerprint, not encryption or a malware verdict. The file was not uploaded or executed.</p>`;
      recordObservation(indicator ? 'malware' : 'file', 'SHA-256 generated · ' + file.name, 'File Hash Analyzer', `${file.size} byte(s) · ${signature.type} · ${indicator ? 'matched a locally saved indicator' : 'no local hash indicator matched'}; file bytes were not stored.`, { type: 'File activity', severity: indicator ? (['critical', 'high', 'medium'].includes(indicator.confidence) ? indicator.confidence : 'high') : 'low', asset: file.name, indicator: hash });
      logActivity(`file.hash · ${file.name}`); persist();
    } catch (error) { output.textContent = escapeHTML(error.message || 'Hash calculation failed in this browser.'); }
  }

  async function checkFileIntegrity() {
    const file = document.querySelector('#integrity-file-input').files[0];
    const expected = document.querySelector('#expected-sha-input').value.trim().toLowerCase();
    const output = document.querySelector('#integrity-result');
    if (!/^[a-f0-9]{64}$/.test(expected)) return toast('Enter a valid 64-character SHA-256 reference digest.', true);
    if (!file) return toast('Choose the file you want to verify.', true);
    output.textContent = 'Calculating file digest and comparing with the reference…';
    try {
      const { hash } = await hashFileObject(file);
      if (document.querySelector('#integrity-file-input').files[0] !== file ||
          document.querySelector('#expected-sha-input').value.trim().toLowerCase() !== expected) return;
      const matches = hash === expected;
      output.innerHTML = `<div class="result-title"><span class="risk ${matches ? 'low' : 'high'}">${matches ? 'INTEGRITY MATCH' : 'INTEGRITY MISMATCH'}</span></div><p><b>File:</b> ${escapeHTML(file.name)}</p><p><b>Expected:</b> <code>${expected}</code></p><p><b>Calculated:</b> <code>${hash}</code></p><p>${matches ? 'The selected file bytes match the supplied reference digest.' : 'The selected file bytes differ from the supplied reference digest. Confirm that the reference came from a trusted channel.'}</p><p class="scan-limitation">This verifies a digest comparison only. It does not establish publisher identity or safety.</p>`;
      if (!matches) offerAlert(output, {
        alertCategory: 'file', type: 'File analysis', source: 'File Hash Analyzer', title: 'File integrity mismatch',
        severity: 'high', indicator: hash, details: 'Calculated SHA-256 differs from the reference ' + expected + '. Verify the reference and file version.'
      });
      recordObservation('file', matches ? 'File integrity matched · ' + file.name : 'File integrity mismatch · ' + file.name, 'File Hash Analyzer', matches ? 'Calculated SHA-256 matched the supplied reference.' : 'Calculated SHA-256 differed from the supplied reference. Verify the reference and version.', { type: 'File integrity review', severity: matches ? 'low' : 'high', asset: file.name, indicator: hash });
      logActivity(`file.integrity · ${matches ? 'match' : 'mismatch'}`); persist();
    } catch (error) { output.textContent = escapeHTML(error.message || 'Integrity check failed.'); }
  }

  async function compareFileHashes() {
    const first = document.querySelector('#compare-file-a').files[0];
    const second = document.querySelector('#compare-file-b').files[0];
    const output = document.querySelector('#comparison-result');
    if (!first || !second) return toast('Choose both files before comparing.', true);
    output.textContent = 'Calculating both SHA-256 fingerprints…';
    try {
      const [a, b] = await Promise.all([hashFileObject(first), hashFileObject(second)]);
      const same = a.hash === b.hash;
      output.innerHTML = `<div class="result-title"><span class="risk ${same ? 'low' : 'medium'}">${same ? 'HASHES MATCH' : 'HASHES DIFFER'}</span></div><p><b>${escapeHTML(first.name)}</b> · ${escapeHTML(first.size.toLocaleString())} bytes<br><code>${a.hash}</code></p><p><b>${escapeHTML(second.name)}</b> · ${escapeHTML(second.size.toLocaleString())} bytes<br><code>${b.hash}</code></p><p>${same ? 'The files have identical SHA-256 digests; their content bytes are overwhelmingly likely to be identical.' : 'The files have different SHA-256 digests, so their content bytes differ.'}</p>`;
      recordObservation('file', same ? 'Two file hashes match' : 'Two file hashes differ', 'File Hash Analyzer', `${first.name} and ${second.name} · ${same ? 'identical SHA-256 digests' : 'different SHA-256 digests'}; file bytes were not stored.`, { type: 'File comparison', severity: same ? 'low' : 'medium', asset: first.name + ' · ' + second.name, indicator: a.hash + ' · ' + b.hash });
      logActivity(`file.hash-compare · ${same ? 'match' : 'different'}`); persist();
    } catch (error) { output.textContent = escapeHTML(error.message || 'Could not compare these files.'); }
  }

  async function checkFileMalwareIndicators() {
    const file = document.querySelector('#malware-file-input').files[0];
    const output = document.querySelector('#malware-result');
    if (!file) return toast('Choose a file for local indicator checks.', true);
    if (!ruleEnabled('malware-indicators')) { output.textContent = 'Local malware indicator analysis uses the built-in checks.'; return; }
    output.textContent = 'Checking digest, file signature and local indicators…';
    try {
      const { hash, bytes, signature } = await hashFileObject(file);
      if (document.querySelector('#malware-file-input').files[0] !== file) return;
      const extension = fileExtension(file);
      const indicator = findHashIndicator(hash);
      const sample = new TextDecoder().decode(bytes.slice(0, Math.min(bytes.length, 2 * 1024 * 1024)));
      const eicarMarker = new TextEncoder().encode('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
      let eicar = false;
      for (let offset = 0; offset <= bytes.length - eicarMarker.length && !eicar; offset++) {
        if (bytes[offset] !== eicarMarker[0]) continue;
        let match = true;
        for (let index = 1; index < eicarMarker.length; index++) if (bytes[offset + index] !== eicarMarker[index]) { match = false; break; }
        eicar = match;
      }
      const risky = new Set(['exe', 'dll', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'hta', 'msi', 'jar', 'lnk', 'wsf', 'reg']);
      const mismatch = signatureExtensionMismatch(file, signature);
      const findings = [];
      if (indicator) findings.push(`SHA-256 matches a saved indicator (${indicator.confidence} confidence; source ${indicator.source || 'manual'}). Validate the IOC's provenance and freshness.`);
      if (eicar) findings.push('Standard EICAR antivirus test marker found. EICAR is a harmless test string, not malware.');
      if (risky.has(extension)) findings.push(`.${extension} can run code or alter system state; extension alone does not show that a file is malicious.`);
      if (signature.concern) findings.push(signature.concern);
      if (mismatch) findings.push(mismatch);
      const level = indicator ? (['critical', 'high', 'medium'].includes(indicator.confidence) ? indicator.confidence : 'high') : eicar || mismatch ? 'medium' : 'low';
      const heading = indicator ? 'Local malware indicator match — investigate' : eicar ? 'EICAR test marker detected' : findings.length ? 'Review indicators found' : 'No configured malware indicator matched';
      showResult('#malware-result', heading, level, [`SHA-256: ${hash}`, `Signature: ${signature.type}`, `Local indicator: ${indicator ? 'match' : 'no match'}`, ...(findings.length ? findings : ['No configured local indicator matched. This is not evidence the file is safe.']), 'No file was uploaded, executed, or checked by an antivirus engine.']);
      if (findings.length) offerAlert(output, {
        alertCategory: indicator || eicar ? 'malware' : 'file', type: 'File analysis', source: 'File Hash Analyzer',
        title: indicator || eicar ? heading : 'File type requires review', severity: level, indicator: hash, details: findings.join(' ')
      });
      recordObservation(indicator || eicar ? 'malware' : 'file', 'Local file indicator review · ' + file.name, 'File Hash Analyzer', `SHA-256 ${hash} · ${signature.type} · ${findings.length} review signal(s); no antivirus engine was used.`, { type: 'File malware triage', severity: level, asset: file.name, indicator: hash });
      logActivity(`file.malware-triage · ${indicator ? 'indicator match' : `${findings.length} review signal(s)`}`); persist();
    } catch (error) { output.textContent = escapeHTML(error.message || 'Could not inspect the selected file.'); }
  }

  async function identifySelectedFile() {
    const file = document.querySelector('#identify-file-input').files[0];
    const output = document.querySelector('#identify-result');
    if (!file) return toast('Choose a file to identify.', true);
    if (file.size > MAX_FILE_BYTES) return toast(`File exceeds the ${MAX_FILE_BYTES / 1048576} MB identification limit.`, true);
    try {
      const bytes = new Uint8Array(await file.slice(0, 512).arrayBuffer());
      if (document.querySelector('#identify-file-input').files[0] !== file) return;
      const signature = identifyFileSignature(bytes);
      const ext = fileExtension(file);
      const mismatch = signatureExtensionMismatch(file, signature);
      showResult('#identify-result', signature.type, mismatch ? 'medium' : 'low', [`File name: ${file.name}`, `Extension: .${ext}`, `Browser MIME: ${file.type || 'not reported'}`, `Detected from header bytes: ${signature.type}`, ...(mismatch ? [mismatch] : ['No known extension/signature mismatch was found.']), ...(signature.concern ? [signature.concern] : []), 'Identification is best-effort and does not inspect all file contents.']);
      if (mismatch) offerAlert(output, {
        alertCategory: 'file', type: 'File analysis', source: 'File Hash Analyzer', title: 'File signature and extension differ',
        severity: 'medium', asset: file.name, details: mismatch
      });
      recordObservation(mismatch ? 'file' : 'file', 'File signature reviewed · ' + file.name, 'File Hash Analyzer', mismatch || `Header signature identified as ${signature.type}; no mismatch was found in the checked signatures.`, { type: 'File identification', severity: mismatch ? 'medium' : 'low', asset: file.name });
      logActivity(`file.identify · ${signature.type}`); persist();
    } catch (error) { output.textContent = escapeHTML(error.message || 'File identification failed.'); }
  }

  function findHashIndicator(hash) {
    const now = Date.now();
    return state.indicators.find((item) => ['sha-256', 'sha256', 'hash'].includes(String(item.type || '').toLowerCase()) && String(item.value || '').trim().toLowerCase() === hash && (!item.expiresAt || new Date(`${item.expiresAt}T23:59:59`).valueOf() >= now));
  }

  async function copyFileHash() {
    if (!lastFileHashReport?.sha256) return toast('Calculate a file digest first.', true);
    try { await navigator.clipboard.writeText(lastFileHashReport.sha256); toast('SHA-256 digest copied.'); }
    catch { toast('Clipboard access is unavailable. Select and copy the digest from the result.', true); }
  }

  function exportFileHashReport() {
    if (!lastFileHashReport) return toast('Calculate a file digest before exporting.', true);
    download(`sha256-report-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(lastFileHashReport, null, 2), 'application/json');
  }

  function addEventDialog() { openDialog('event'); }

  const dialogSchemas = {
    event: { title: 'Record security event', collection: 'events', fields: [
      ['title', 'Finding or event title', 'text', true], ['type', 'Event category', 'select', true, ['Threat detection', 'IP attack', 'Spam report', 'Phishing review', 'Malware alert', 'URL review', 'File analysis', 'Log analysis', 'Vulnerability', 'Access anomaly', 'Other']], ['severity', 'Severity', 'select', true, severities], ['source', 'Detection source or tool', 'text', false], ['asset', 'Affected asset or system', 'text', false], ['indicator', 'Related indicator (IP, URL, hash)', 'text', false], ['occurredAt', 'Time observed (optional)', 'datetime-local', false], ['details', 'Description, evidence summary, and analyst notes', 'textarea', false]
    ] },
    asset: { title: 'Add asset to inventory', collection: 'assets', fields: [
      ['name', 'Asset name or identifier', 'text', true], ['type', 'Asset type', 'select', true, assetTypes], ['criticality', 'Business criticality', 'select', true, ['low', 'medium', 'high', 'critical']],
      ['lifecycle', 'Lifecycle status', 'select', true, assetLifecycles], ['monitoring', 'Monitoring state', 'select', true, assetMonitoringStates],
      ['hardwareModel', 'Hardware model / device class', 'text', false], ['serialNumber', 'Serial number / resource ID', 'text', false], ['platform', 'Operating system / platform', 'text', false],
      ['software', 'Key software / applications', 'text', false], ['softwareVersion', 'Software or OS version', 'text', false], ['owner', 'Owner or team', 'text', false],
      ['internetFacing', 'Internet-facing?', 'select', true, ['No', 'Yes']], ['lastSeen', 'Last seen date', 'date', false], ['notes', 'Inventory notes', 'textarea', false], ['riskNotes', 'Risk / lifecycle review notes', 'textarea', false]
    ] },
    vulnerability: { title: 'Track vulnerability finding', collection: 'vulnerabilities', fields: [
      ['title', 'Finding title', 'text', true], ['asset', 'Affected asset', 'text', true], ['component', 'Product or component', 'text', false],
      ['severity', 'Severity', 'select', true, severities], ['cvss', 'CVSS base score, 0–10 (optional)', 'number', false],
      ['criticality', 'Asset criticality', 'select', true, ['low', 'medium', 'high', 'critical']], ['internetFacing', 'Internet-facing?', 'select', true, ['No', 'Yes']],
      ['status', 'Patch workflow status', 'select', true, vulnerabilityStatuses], ['reference', 'CVE or tracking reference', 'text', false],
      ['owner', 'Patch owner', 'text', false], ['dueDate', 'Target remediation date', 'date', false], ['patchVersion', 'Target patch / fixed version', 'text', false],
      ['remediation', 'Remediation suggestion', 'textarea', false], ['details', 'Evidence and analyst notes', 'textarea', false]
    ] },
    incident: { title: 'Create incident case', collection: 'incidents', fields: [
      ['title', 'Incident title', 'text', true], ['category', 'Classification', 'select', true, ['Account compromise', 'Malware', 'Data exposure', 'Service disruption', 'Suspicious activity', 'Other']],
      ['severity', 'Severity', 'select', true, severities], ['status', 'Case status', 'select', true, incidentStatuses], ['asset', 'Affected asset or system', 'text', false], ['owner', 'Assigned owner', 'text', false],
      ['containment', 'Containment stage', 'select', true, incidentContainmentStages], ['removal', 'Threat removal stage', 'select', true, incidentRemovalStages], ['recovery', 'System recovery stage', 'select', true, incidentRecoveryStages],
      ['details', 'Evidence and analysis notes', 'textarea', false], ['containmentPlan', 'Containment actions / notes', 'textarea', false], ['removalPlan', 'Threat removal / verification notes', 'textarea', false],
      ['recoveryNotes', 'Recovery and validation notes', 'textarea', false], ['preventionNotes', 'Lessons and future prevention', 'textarea', false]
    ] },
    indicator: { title: 'Add threat indicator', collection: 'indicators', fields: [
      ['value', 'Indicator / entity name', 'text', true], ['type', 'Indicator type', 'select', true, intelTypes], ['category', 'Intelligence category', 'select', true, intelCategories],
      ['ipCategory', 'IP list category', 'select', true, ['Blacklist', 'Malicious IP', 'Spam source']], ['confidence', 'Confidence', 'select', true, severities],
      ['source', 'Source / publisher', 'text', false], ['firstSeen', 'First seen date', 'date', false], ['lastSeen', 'Last seen date', 'date', false], ['expiresAt', 'Expiry date (optional)', 'date', false],
      ['malwareFamily', 'Malware family', 'text', false], ['platform', 'Malware platform', 'text', false], ['actorAliases', 'Threat actor aliases', 'text', false], ['motivation', 'Actor motivation', 'text', false],
      ['targetSectors', 'Reported target sectors', 'text', false], ['techniques', 'Reported tactics / techniques', 'text', false], ['affectedProduct', 'CVE affected product / version', 'text', false],
      ['cvss', 'CVSS base score, 0–10', 'number', false], ['fixedVersion', 'Fixed / mitigated version', 'text', false], ['reference', 'Advisory URL or source ID', 'text', false], ['notes', 'Context and handling notes', 'textarea', false]
    ] }
  };
  dialogSchemas.alert = {
    title: 'Add alert', collection: 'events',
    fields: dialogSchemas.event.fields.map((field) => field[0] === 'type'
      ? ['type', 'Alert category', 'select', true, Object.values(alertKinds).map((kind) => kind.label + ' alert')]
      : field)
  };

  function openDialog(kind, existingRecord = null) {
    dialogKind = kind;
    dialogRecordId = existingRecord?.id || '';
    const schema = dialogSchemas[kind];
    if (!schema) return;
    document.querySelector('#dialog-save').textContent = existingRecord ? 'Save changes' : kind === 'alert' ? 'Save alert' : 'Save record';
    document.querySelector('#dialog-title').textContent = existingRecord
      ? kind === 'incident' ? 'Edit incident case' : kind === 'vulnerability' ? 'Edit vulnerability finding' : `Edit ${kind} record`
      : schema.title;
    const fields = document.querySelector('#dialog-fields');
    fields.innerHTML = schema.fields.map(([name, label, type, required, options]) => {
      const inputId = `field-${name}`;
      let control;
      if (type === 'select') control = `<select id="${inputId}" name="${name}" ${required ? 'required' : ''}>${options.map((option) => `<option value="${escapeHTML(option)}">${escapeHTML(option)}</option>`).join('')}</select>`;
      else if (type === 'textarea') control = `<textarea id="${inputId}" name="${name}" ${required ? 'required' : ''}></textarea>`;
      else control = `<input id="${inputId}" name="${name}" type="${['datetime-local', 'date', 'number'].includes(type) ? type : 'text'}" ${type === 'number' ? 'min="0" max="10" step="0.1"' : ''} ${required ? 'required' : ''} ${['datetime-local', 'date', 'number'].includes(type) ? '' : 'maxlength="240"'}>`;
      return `<div class="dialog-field" data-dialog-field="${name}"><label for="${inputId}">${escapeHTML(label)}${required ? ' *' : ''}</label>${control}</div>`;
    }).join('');
    if (existingRecord) {
      for (const [name] of schema.fields) {
        const field = document.querySelector(`#field-${CSS.escape(name)}`);
        const defaultValue = name === 'criticality' ? 'medium'
          : name === 'type' ? 'Other'
            : name === 'lifecycle' ? 'active'
              : name === 'monitoring' ? 'unknown'
                : name === 'category' && kind === 'indicator' ? intelRecordCategory(existingRecord)
          : name === 'category' ? 'Other'
            : ['status', 'containment', 'removal', 'recovery'].includes(name) ? 'open' : '';
        const safeDefault = ['containment', 'removal', 'recovery'].includes(name) ? 'not started' : defaultValue;
        if (field) field.value = name === 'internetFacing' ? (existingRecord[name] ? 'Yes' : 'No') : String(existingRecord[name] ?? safeDefault);
      }
    }
    if (kind === 'vulnerability' && !existingRecord) {
      document.querySelector('#field-severity').value = 'medium';
      document.querySelector('#field-status').value = 'open';
      document.querySelector('#field-criticality').value = 'medium';
      document.querySelector('#field-internetFacing').value = 'No';
    }
    if (kind === 'incident' && !existingRecord) {
      document.querySelector('#field-category').value = 'Other';
      document.querySelector('#field-severity').value = 'medium';
      document.querySelector('#field-status').value = 'open';
      document.querySelector('#field-containment').value = 'not started';
      document.querySelector('#field-removal').value = 'not started';
      document.querySelector('#field-recovery').value = 'not started';
    }
    if (kind === 'asset' && !existingRecord) {
      document.querySelector('#field-type').value = 'Other';
      document.querySelector('#field-criticality').value = 'medium';
      document.querySelector('#field-lifecycle').value = 'discovered';
      document.querySelector('#field-monitoring').value = 'unknown';
      document.querySelector('#field-internetFacing').value = 'No';
    }
    if (kind === 'indicator' && !existingRecord) {
      document.querySelector('#field-type').value = 'SHA-256';
      document.querySelector('#field-category').value = 'IOC';
      document.querySelector('#field-confidence').value = 'medium';
      document.querySelector('#field-ipCategory').value = 'Blacklist';
    }
    if (kind === 'indicator') {
      updateIpCategory();
      document.querySelector('#field-type').addEventListener('change', () => {
        const type = document.querySelector('#field-type').value;
        const category = { 'Malware family': 'Malware intelligence', 'Threat actor': 'Threat actor', CVE: 'CVE' }[type];
        const categoryField = document.querySelector('#field-category');
        if (category) categoryField.value = category;
        else if (['Malware intelligence', 'Threat actor', 'CVE'].includes(categoryField.value)) categoryField.value = 'IOC';
        updateIntelCategoryFields();
      });
      document.querySelector('#field-category').addEventListener('change', () => {
        const suggestedType = { 'Malware intelligence': 'Malware family', 'Threat actor': 'Threat actor', CVE: 'CVE' }[document.querySelector('#field-category').value];
        if (suggestedType) document.querySelector('#field-type').value = suggestedType;
        updateIntelCategoryFields();
      });
      updateIntelCategoryFields();
    }
    if (kind === 'alert') {
      const type = document.querySelector('#field-type');
      const updateIndicator = () => {
        const required = type.value === 'IP alert';
        document.querySelector('#field-indicator').required = required;
        fields.querySelector('label[for="field-indicator"]').textContent = required ? 'IP address *' : 'Related indicator (IP, URL, hash)';
      };
      type.addEventListener('change', updateIndicator);
      type.value = alertKinds[alertFilter || 'threat'].label + ' alert';
      document.querySelector('#field-severity').value = 'medium';
      updateIndicator();
    }
    document.querySelector('#record-dialog').showModal();
    fields.querySelector('input,textarea,select')?.focus();
  }

  function saveDialog(event) {
    event.preventDefault();
    const schema = dialogSchemas[dialogKind];
    if (!schema) return;
    const formData = new FormData(document.querySelector('#record-form'));
    const existing = dialogRecordId ? state[schema.collection].find((item) => item.id === dialogRecordId) : null;
    const record = existing ? { ...existing } : { id: id(), date: timestamp() };
    schema.fields.forEach(([name]) => { record[name] = String(formData.get(name) || '').trim(); });
    if (dialogKind === 'vulnerability') {
      const cvss = record.cvss === '' ? '' : Number(record.cvss);
      if (record.cvss !== '' && (!Number.isFinite(cvss) || cvss < 0 || cvss > 10)) return reportFieldError('cvss', 'Enter a CVSS score between 0 and 10.');
      record.cvss = record.cvss === '' ? '' : cvss.toFixed(1);
      record.internetFacing = record.internetFacing === 'Yes';
      record.riskScore = calculateVulnerabilityRisk(record.severity, record.cvss, record.criticality, record.internetFacing);
    }
    if (dialogKind === 'incident') {
      const playbook = incidentPlaybooks[record.category] || incidentPlaybooks.Other;
      record.status = incidentStatuses.includes(record.status) ? record.status : 'open';
      record.containment = incidentContainmentStages.includes(record.containment) ? record.containment : 'not started';
      record.removal = incidentRemovalStages.includes(record.removal) ? record.removal : 'not started';
      record.recovery = incidentRecoveryStages.includes(record.recovery) ? record.recovery : 'not started';
      for (const [key, value] of Object.entries(playbook)) if (!record[key]) record[key] = value;
    }
    if (dialogKind === 'asset') {
      record.internetFacing = record.internetFacing === 'Yes';
      record.riskScore = calculateAssetRisk(record);
    }
    if (dialogKind === 'indicator') {
      record.category = intelCategories.includes(record.category) ? record.category : 'IOC';
      const cvss = record.cvss === '' ? '' : Number(record.cvss);
      if (record.cvss !== '' && (!Number.isFinite(cvss) || cvss < 0 || cvss > 10)) return reportFieldError('cvss', 'Enter a CVSS score between 0 and 10.');
      record.cvss = record.cvss === '' ? '' : cvss.toFixed(1);
      if (['IPv4', 'IPv6'].includes(record.type)) {
        const ip = parseIp(record.value);
        if (ip?.family !== record.type) return reportFieldError('value', 'Enter a valid ' + record.type + ' address for this indicator.');
        record.value = ip.address;
      } else if (record.type === 'SHA-256' && !/^[a-f\d]{64}$/i.test(record.value)) {
        return reportFieldError('value', 'Enter a 64-character hexadecimal SHA-256 digest.');
      } else if (record.type === 'MD5' && !/^[a-f\d]{32}$/i.test(record.value)) {
        return reportFieldError('value', 'Enter a 32-character hexadecimal MD5 digest.');
      } else if (record.type === 'CVE') {
        if (!/^CVE-\d{4}-\d{4,}$/i.test(record.value)) return reportFieldError('value', 'Enter a CVE identifier such as CVE-2025-12345.');
        record.value = record.value.toUpperCase();
      } else if (record.type === 'Domain') {
        try {
          const parsed = new URL(/^https?:\/\//i.test(record.value) ? record.value : `https://${record.value}`);
          if (parsed.username || parsed.password || !parsed.hostname.includes('.')) throw new Error('invalid domain');
          record.value = parsed.hostname.toLowerCase().replace(/^www\./, '');
        } catch { return reportFieldError('value', 'Enter a hostname such as example.org.'); }
      } else if (record.type === 'URL') {
        try {
          const parsed = new URL(/^https?:\/\//i.test(record.value) ? record.value : `https://${record.value}`);
          if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('invalid URL');
          record.value = parsed.href;
        } catch { return reportFieldError('value', 'Enter an HTTP or HTTPS URL without embedded credentials.'); }
      }
      if (!['IPv4', 'IPv6'].includes(record.type)) delete record.ipCategory;
    }
    if (dialogKind === 'alert' && !record.title) return reportFieldError('title', 'Enter an alert title.');
    if (schema.collection === 'events' && ['IP attack', 'Spam report', 'IP alert'].includes(record.type)) {
      const ip = parseIp(record.indicator);
      if (!ip) return reportFieldError('indicator', 'Enter the IPv4 or IPv6 address linked to this report.');
      record.indicator = ip.address;
    }
    if (record.occurredAt) {
      const observed = new Date(record.occurredAt);
      record.observedAt = Number.isNaN(observed.valueOf()) ? record.date : observed.toISOString();
    } else record.observedAt = record.date;
    if (schema.collection === 'events') record.status = 'open';
    if (dialogKind === 'alert') {
      record.alertCategory = Object.keys(alertKinds).find((key) => alertKinds[key].label + ' alert' === record.type);
      resetAlertFilters(record.alertCategory);
    }
    if (existing) state[schema.collection] = state[schema.collection].map((item) => item.id === record.id ? record : item);
    else state[schema.collection].unshift(record);
    logActivity(`${dialogKind}.create · ${record.title || record.name || record.value}`);
    const saved = persist();
    document.querySelector('#record-dialog').close();
    document.querySelector('#record-form').reset();
    dialogRecordId = '';
    if (saved) toast(existing ? 'Finding updated locally.' : `${schema.title.replace(/^(Record |Add |Create |Track )/, '')} saved locally.`);
  }

  function csvCell(value) { return `"${String(value ?? '').replace(/"/g, '""')}"`; }
  function download(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportCsv(kind) {
    const columns = kind === 'events'
      ? ['record', 'category', 'date', 'observedAt', 'title', 'type', 'asset', 'indicator', 'source', 'severity', 'status', 'details']
      : ['date', 'observedAt', 'title', 'type', 'asset', 'indicator', 'source', 'severity', 'status', 'details'];
    const items = kind === 'alerts' ? matchingAlerts().filter(inAlertCategory)
      : kind === 'events' ? securityEventHistory() : state.events;
    if (kind === 'alerts') columns.unshift('category');
    const csv = [columns.map(csvCell).join(','), ...items.map((item) => columns.map((key) => {
      const value = key === 'category' ? (kind === 'events' ? (alertKinds[securityEventCategory(item)]?.label || 'General') : alertLabel(item))
        : key === 'record' ? (item.recordKind === 'observation' ? 'Observed activity' : 'Alert/event')
          : String(item[key] ?? '');
      return csvCell(/^\s*[=+\-@]|^[\t\r\n]/.test(value) ? "'" + value : value);
    }).join(','))].join('\r\n');
    download(`${kind}-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8');
    logActivity(`report.export · ${kind} CSV`); persist();
  }

  function exportBackup() {
    const activity = Array.isArray(state.activity) ? state.activity : [];
    const snapshot = {
      ...state,
      activity: state.settings.security.redactAuditIdentifiers ? activity.map((entry) => ({ ...entry, label: auditLabel(entry.label) })) : activity
    };
    download(`cybershield-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify({ exportedAt: timestamp(), ...snapshot }, null, 2), 'application/json');
    logActivity('report.export · JSON backup'); persist();
  }

  function exportAuditLog() {
    const entries = Array.isArray(state.activity) ? state.activity : [];
    const rows = [['timestamp', 'activity'], ...entries.map((entry) => {
      const label = auditLabel(entry.label || 'Workspace update');
      const safeLabel = /^\s*[=+\-@]|^[\t\r\n]/.test(label) ? `'${label}` : label;
      return [entry.date || '', safeLabel];
    })];
    download(`cybershield-audit-${new Date().toISOString().slice(0, 10)}.csv`, rows.map((row) => row.map(csvCell).join(',')).join('\r\n'), 'text/csv;charset=utf-8');
    logActivity('settings.audit-export · CSV');
    persist();
    toast('Local audit CSV downloaded.');
  }

  function handleClick(event) {
    const viewButton = event.target.closest('[data-view]');
    if (viewButton) return switchView(viewButton.dataset.view);
    const go = event.target.closest('[data-go]');
    if (go) { if (go.dataset.action === 'add-event') addEventDialog(); else switchView(go.dataset.go); return; }
    const actionButton = event.target.closest('[data-action]');
    if (actionButton) {
      const actions = {
        'add-event': addEventDialog,
        'backend-upload': uploadWorkspace,
        'backend-restore': restoreWorkspace,
        'backend-disconnect': disconnectBackend,
        'ai-review': runAIReview,
        'ai-review-clear': clearAIReview,
        'header-alerts-toggle': () => {
          const button = document.querySelector('#header-alert-button');
          const panel = document.querySelector('#header-alert-panel');
          panel.hidden = !panel.hidden;
          button.setAttribute('aria-expanded', String(!panel.hidden));
        },
        'dashboard-refresh': renderDashboard,
        'add-asset': () => openDialog('asset'),
        'add-vulnerability': () => openDialog('vulnerability'),
        'vuln-analyze': analyzeVulnerabilityEvidence,
        'vuln-track-all': trackAllVulnerabilityCandidates,
        'vuln-clear': () => {
          document.querySelector('#vuln-report-file').value = '';
          document.querySelector('#vuln-evidence-input').value = '';
          document.querySelector('#vuln-scan-summary').textContent = 'Choose evidence to begin. No host or network scan is performed.';
          document.querySelector('#vuln-scan-findings').innerHTML = '';
          document.querySelector('#vuln-track-all').disabled = true;
          lastVulnerabilityScan = [];
        },
        'export-vulnerabilities': exportVulnerabilityReport,
        'add-incident': () => openDialog('incident'),
        'incident-analyze': analyzeIncidentEvidence,
        'incident-create-all': createAllIncidentCases,
        'incident-clear': () => {
          document.querySelector('#incident-report-file').value = '';
          document.querySelector('#incident-evidence-input').value = '';
          document.querySelector('#incident-scan-summary').textContent = 'No evidence analyzed. This workspace does not monitor devices or networks.';
          document.querySelector('#incident-scan-findings').innerHTML = '';
          document.querySelector('#incident-create-all').disabled = true;
          lastIncidentCandidates = [];
        },
        'export-incidents': exportIncidentRegister,
        'add-indicator': () => openDialog('indicator'),
        'intel-import-review': reviewIntelImport,
        'intel-import-add-all': addReviewedIntel,
        'intel-import-clear': () => {
          document.querySelector('#intel-import-file').value = '';
          document.querySelector('#intel-import-input').value = '';
          document.querySelector('#intel-import-summary').textContent = 'No intelligence imported. This workspace has no live feed connection.';
          document.querySelector('#intel-import-results').innerHTML = '';
          document.querySelector('#intel-import-add-all').disabled = true;
          lastIntelCandidates = [];
        },
        'intel-sweep': runIntelSweep,
        'intel-sweep-clear': () => {
          document.querySelector('#intel-sweep-file').value = '';
          document.querySelector('#intel-sweep-input').value = '';
          document.querySelector('#intel-sweep-summary').textContent = 'No IOC review run. Raw input is not stored; reports can include matched indicator values, source, and confidence.';
          document.querySelector('#intel-sweep-results').innerHTML = '';
        },
        'asset-discovery-analyze': reviewAssetInventory,
        'asset-discovery-create-all': addReviewedAssets,
        'asset-discovery-clear': () => {
          document.querySelector('#asset-inventory-file').value = '';
          document.querySelector('#asset-inventory-input').value = '';
          document.querySelector('#asset-discovery-summary').textContent = 'No inventory reviewed. This workspace does not probe networks or discover devices automatically.';
          document.querySelector('#asset-discovery-results').innerHTML = '';
          document.querySelector('#asset-discovery-create-all').disabled = true;
          lastAssetCandidates = [];
        },
        'export-assets': exportAssetReport,
        'export-module-report': () => exportModuleReport(actionButton.dataset.report, actionButton.dataset.format),
        'detect-attacks': detectAttacks,
        'analyze-suspicious': analyzeSuspiciousActivity,
        'scan-sensitive-data': scanSensitiveData,
        'record-attack-alerts': () => recordThreatCategory('attack'),
        'record-suspicious-alerts': () => recordThreatCategory('suspicious'),
        'record-data-alert': () => recordThreatCategory('data'),
        'record-file-alert': () => recordThreatCategory('file'),
        'export-attack-report': () => exportThreatReport('attack'),
        'export-suspicious-report': () => exportThreatReport('suspicious'),
        'analyze-phishing': analyzePhishing,
        'detect-fake-site': analyzeFakeWebsite,
        'check-phishing-url': checkPhishingUrl,
        'scan-phishing-data': () => scanSensitiveData('#phishing-data-input', '#phishing-data-result', 'phishingData'),
        'alert-fake-site': () => recordPhishingAlert('fakeSite'),
        'alert-phishing-email': () => recordPhishingAlert('email'),
        'alert-phishing-url': () => recordPhishingAlert('url'),
        'alert-phishing-data': () => recordPhishingAlert('data'),
        'url-phishing-scan': () => scanUrlFeature('phishing'),
        'url-malware-scan': () => scanUrlFeature('malware'),
        'url-safety-scan': () => scanUrlFeature('safety'),
        'url-blacklist-scan': () => scanUrlFeature('blacklist'),
        'url-threat-scan': () => scanUrlFeature('threat'),
        'url-phishing-clear': () => clearUrlFeature('phishing'),
        'url-malware-clear': () => clearUrlFeature('malware'),
        'url-safety-clear': () => clearUrlFeature('safety'),
        'url-blacklist-clear': () => clearUrlFeature('blacklist'),
        'url-threat-clear': () => clearUrlFeature('threat'),
        'ip-add-event': () => openIpRecord('event'),
        'ip-add-indicator': () => openIpRecord('indicator'),
        'scan-file': scanFileLocally,
        'hash-file': calculateFileHash,
        'check-file-integrity': checkFileIntegrity,
        'compare-file-hashes': compareFileHashes,
        'check-file-malware': checkFileMalwareIndicators,
        'identify-file': identifySelectedFile,
        'copy-file-hash': copyFileHash,
        'export-file-hash': exportFileHashReport,
        'clear-file-hash': () => { document.querySelector('#file-input').value = ''; document.querySelector('#file-result').textContent = 'Choose a file to begin.'; lastFileHashReport = null; },
        'clear-file-integrity': () => { document.querySelector('#integrity-file-input').value = ''; document.querySelector('#expected-sha-input').value = ''; document.querySelector('#integrity-result').textContent = 'Choose a file and enter a trusted reference digest.'; },
        'clear-file-malware': () => { document.querySelector('#malware-file-input').value = ''; document.querySelector('#malware-result').textContent = 'No file is scanned until you select it and run the check.'; },
        'clear-file-compare': () => { document.querySelector('#compare-file-a').value = ''; document.querySelector('#compare-file-b').value = ''; document.querySelector('#comparison-result').textContent = 'Select two files to compare their hashes.'; },
        'clear-file-identify': () => { document.querySelector('#identify-file-input').value = ''; document.querySelector('#identify-result').textContent = 'Select a file to inspect its header signature.'; },
        'clear-attack-logs': () => { document.querySelector('#threat-log-input').value = ''; document.querySelector('#threat-attack-result').textContent = 'Attack-behavior findings will appear here.'; threatRuns.attack = null; },
        'clear-suspicious': () => { document.querySelector('#suspicious-input').value = ''; document.querySelector('#suspicious-result').textContent = 'Activity review findings will appear here.'; threatRuns.suspicious = null; },
        'clear-sensitive-data': () => { document.querySelector('#data-protection-input').value = ''; document.querySelector('#data-protection-result').textContent = 'Sensitive-data findings will appear here. Matched values will be masked.'; threatRuns.data = null; },
        'clear-phishing': () => { document.querySelector('#phishing-input').value = ''; document.querySelector('#phishing-result').textContent = 'Email indicators and extracted link checks appear here.'; phishingRuns.email = null; },
        'clear-fake-site': () => { document.querySelector('#fake-site-input').value = ''; document.querySelector('#fake-site-result').textContent = 'Enter a URL. This tool does not visit the site or verify its ownership/content.'; phishingRuns.fakeSite = null; },
        'clear-phishing-url': () => { document.querySelector('#phishing-url-input').value = ''; document.querySelector('#phishing-url-result').textContent = 'Local URL structure and indicator findings appear here.'; phishingRuns.url = null; },
        'clear-phishing-data': () => { document.querySelector('#phishing-data-input').value = ''; document.querySelector('#phishing-data-result').textContent = 'Potential matches will be masked; raw text is not added to alerts.'; phishingRuns.data = null; threatRuns.phishingData = null; },
        'export-backup': exportBackup,
        'settings-export-audit': exportAuditLog,
        'settings-test-notification': () => toast('Test banner · in-app log notification preferences are active.'),
        print: () => window.print(),
        reset: resetWorkspace
      };
      const action = actions[actionButton.dataset.action];
      if (action) { const result = action(); if (result?.catch) result.catch(() => toast('Action failed. Check the input and try again.', true)); }
      return;
    }
    const createAsset = event.target.closest('[data-asset-create]');
    if (createAsset) {
      if (createAssetRecord(lastAssetCandidates[Number(createAsset.dataset.assetCreate)])) { persist(); toast('Asset added to the inventory.'); }
      return;
    }
    const createIntel = event.target.closest('[data-intel-create]');
    if (createIntel) {
      const item = lastIntelCandidates[Number(createIntel.dataset.intelCreate)];
      if (addIntelRecord(item)) { persist(); toast('Intelligence record saved locally.'); }
      return;
    }
    const editIntel = event.target.closest('[data-edit-indicator]');
    if (editIntel) {
      const item = state.indicators.find((indicator) => indicator.id === editIntel.dataset.editIndicator);
      if (item) openDialog('indicator', item);
      return;
    }
    const editAsset = event.target.closest('[data-edit-asset]');
    if (editAsset) {
      const item = state.assets.find((asset) => asset.id === editAsset.dataset.editAsset);
      if (item) openDialog('asset', item);
      return;
    }
    const createIncident = event.target.closest('[data-incident-create]');
    if (createIncident) {
      if (createIncidentCase(lastIncidentCandidates[Number(createIncident.dataset.incidentCreate)])) { persist(); toast('Incident case added to the register.'); }
      return;
    }
    const editIncident = event.target.closest('[data-edit-incident]');
    if (editIncident) {
      const item = state.incidents.find((incident) => incident.id === editIncident.dataset.editIncident);
      if (item) openDialog('incident', item);
      return;
    }
    const incidentReport = event.target.closest('[data-incident-report]');
    if (incidentReport) { exportIncidentCase(incidentReport.dataset.incidentReport); return; }
    const generated = event.target.closest('[data-generate-event-alert]');
    if (generated) { generateAlertFromObservation(generated.dataset.generateEventAlert); return; }
    const trackVulnerability = event.target.closest('[data-vuln-track]');
    if (trackVulnerability) {
      const item = lastVulnerabilityScan[Number(trackVulnerability.dataset.vulnTrack)];
      if (trackVulnerabilityCandidate(item)) { persist(); toast('Finding added to the patch tracker.'); }
      return;
    }
    const editVulnerability = event.target.closest('[data-edit-vulnerability]');
    if (editVulnerability) {
      const item = state.vulnerabilities.find((record) => record.id === editVulnerability.dataset.editVulnerability);
      if (item) openDialog('vulnerability', item);
      return;
    }
    const historyStatus = event.target.closest('[data-history-status]');
    if (historyStatus) {
      changeAlertStatus(state.events.find((item) => item.id === historyStatus.dataset.historyStatus), historyStatus.dataset.status);
      return;
    }
    const eventStatus = event.target.closest('[data-event-status]');
    if (eventStatus) {
      const item = state.events.find((x) => x.id === eventStatus.dataset.eventStatus);
      if (item) changeAlertStatus(item, item.status === 'resolved' ? 'open' : 'resolved');
      return;
    }
    const eventDelete = event.target.closest('[data-event-delete]');
    if (eventDelete) { state.events = state.events.filter((x) => x.id !== eventDelete.dataset.eventDelete); logActivity('event.delete'); persist(); return; }
    const deleteRecord = event.target.closest('[data-delete-record]');
    if (deleteRecord) {
      const [collection, recordId] = deleteRecord.dataset.deleteRecord.split(':');
      if (Array.isArray(state[collection])) { state[collection] = state[collection].filter((x) => x.id !== recordId); logActivity(`${collection}.delete`); persist(); }
      return;
    }
    const exportButton = event.target.closest('[data-export]');
    if (exportButton) exportCsv(exportButton.dataset.export);
  }

  function reportFieldError(name, message) {
    const field = document.querySelector('#field-' + name);
    field.setCustomValidity(message);
    field.reportValidity();
    field.setCustomValidity('');
  }

  function resetWorkspace() {
    if (!confirm('Delete all locally stored CyberShield workspace records? This cannot be undone.')) return;
    state = emptyState();
    resetAlertFilters();
    logControl('workbench').reset();
    applyDetectionDefaults();
    applyScanDefaults();
    listVersion++;
    ipLists.clear();
    document.querySelector('#ip-list-form').reset();
    document.querySelector('#reputation-form').reset();
    ipListMessage.textContent = '';
    renderIpLists();
    persist();
    toast('Workspace data cleared.');
  }

  function bindAlertSources() {
    document.querySelector('#save-ip-alert').addEventListener('click', saveIpAlert);
    const inputs = {
      'threat-log-input': [threatRuns, 'attack'], 'threat-window': [threatRuns, 'attack'],
      'threat-fail-threshold': [threatRuns, 'attack'], 'threat-file-input': [threatRuns, 'file'],
      'suspicious-input': [threatRuns, 'suspicious'], 'data-protection-input': [threatRuns, 'data'],
      'phishing-input': [phishingRuns, 'email'], 'fake-site-input': [phishingRuns, 'fakeSite'],
      'phishing-url-input': [phishingRuns, 'url'], 'phishing-data-input': [phishingRuns, 'data']
    };
    for (const [name, [runs, key]] of Object.entries(inputs)) {
      document.getElementById(name).addEventListener('input', () => { runs[key] = null; });
    }
    for (const field of document.querySelectorAll('#view-hash input, #view-url input')) {
      field.addEventListener('input', () => field.closest('.tool-card')?.querySelector('.save-finding')?.remove());
    }
  }
  bindSettings();
  applyDetectionDefaults();
  applyScanDefaults();
  bindAlerts();
  bindAlertSources();
  bindLogAnalyzer();
  bindSecurityEvents();
  document.querySelector('#reputation-form').addEventListener('submit', checkReputation);
  document.querySelector('#reputation-form').addEventListener('reset', resetIpReview);
  ipField.addEventListener('input', resetIpReview);
  document.querySelector('#ip-list-form').addEventListener('submit', loadIpList);
  document.querySelector('#ip-list-form').addEventListener('change', () => {
    listVersion++;
    ipListMessage.textContent = '';
  });
  document.querySelector('#ip-loaded-lists').addEventListener('click', (event) => {
    const button = event.target.closest('[data-remove-list]');
    if (!button) return;
    listVersion++;
    ipLists.delete(button.dataset.removeList);
    ipListMessage.textContent = 'List removed from this tab.';
    renderIpLists();
  });
  document.addEventListener('click', handleClick);
  document.querySelector('#record-form').addEventListener('submit', saveDialog);
  document.querySelector('#mobile-menu').addEventListener('click', () => {
    const sidebar = document.querySelector('#sidebar');
    const open = !sidebar.classList.contains('open');
    sidebar.classList.toggle('open', open);
    document.querySelector('#mobile-menu').setAttribute('aria-expanded', String(open));
  });
  document.addEventListener('change', (event) => {
    if (event.target.matches('[data-incident-status]')) {
      const item = state.incidents.find((x) => x.id === event.target.dataset.incidentStatus);
      if (item) { item.status = event.target.value; logActivity(`incident.status · ${item.status}`); persist(); }
    }
    for (const [selector, field] of [['[data-asset-monitoring]', 'monitoring'], ['[data-asset-lifecycle]', 'lifecycle']]) {
      if (event.target.matches(selector)) {
        const datasetKey = field === 'monitoring' ? 'assetMonitoring' : 'assetLifecycle';
        const item = state.assets.find((asset) => asset.id === event.target.dataset[datasetKey]);
        if (item) { item[field] = event.target.value; item.riskScore = calculateAssetRisk(item); logActivity(`asset.${field} · ${item.name} · ${item[field]}`); persist(); toast(`${field === 'monitoring' ? 'Monitoring' : 'Lifecycle'} state updated.`); }
      }
    }
    for (const [selector, field, actionName] of [
      ['[data-incident-containment]', 'containment', 'containment'],
      ['[data-incident-removal]', 'removal', 'removal'],
      ['[data-incident-recovery]', 'recovery', 'recovery']
    ]) {
      if (event.target.matches(selector)) {
        const item = state.incidents.find((incident) => incident.id === event.target.dataset[`incident${actionName[0].toUpperCase()}${actionName.slice(1)}`]);
        if (item) { item[field] = event.target.value; logActivity(`incident.${field} · ${item.title} · ${item[field]}`); persist(); toast(`${field[0].toUpperCase()}${field.slice(1)} stage updated.`); }
      }
    }
    if (event.target.matches('[data-vuln-status]')) {
      const item = state.vulnerabilities.find((record) => record.id === event.target.dataset.vulnStatus);
      if (item) { item.status = event.target.value; logActivity(`vulnerability.patch.status · ${item.status}`); persist(); toast('Patch status updated.'); }
    }
    if (event.target.matches('#vuln-severity-filter, #vuln-status-filter')) renderVulnerabilityWorkspace();
  });
  document.querySelector('#vuln-search').addEventListener('input', renderVulnerabilityWorkspace);
  document.querySelector('#incident-search').addEventListener('input', renderIncidentWorkspace);
  document.querySelectorAll('#incident-severity-filter, #incident-status-filter').forEach((field) => field.addEventListener('change', renderIncidentWorkspace));
  document.querySelector('#asset-search').addEventListener('input', renderAssetWorkspace);
  document.querySelectorAll('#asset-type-filter, #asset-monitor-filter').forEach((field) => field.addEventListener('change', renderAssetWorkspace));
  document.querySelector('#intel-search').addEventListener('input', renderIntelWorkspace);
  document.querySelectorAll('#intel-category-filter, #intel-type-filter').forEach((field) => field.addEventListener('change', renderIntelWorkspace));
  document.addEventListener('click', (event) => {
    const wrap = document.querySelector('#header-alert-wrap');
    if (!wrap.contains(event.target)) {
      document.querySelector('#header-alert-panel').hidden = true;
      document.querySelector('#header-alert-button').setAttribute('aria-expanded', 'false');
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      document.querySelector('#sidebar').classList.remove('open');
      document.querySelector('#header-alert-panel').hidden = true;
      document.querySelector('#header-alert-button').setAttribute('aria-expanded', 'false');
    }
  });
  document.querySelectorAll('[data-dialog-close]').forEach((button) => button.addEventListener('click', () => document.querySelector('#record-dialog').close()));
  document.querySelector('#record-dialog').addEventListener('click', (event) => {
    if (event.target === event.currentTarget) event.currentTarget.close();
  });
  window.addEventListener('storage', (event) => {
    if (event.key === STORE_KEY) {
      workspaceStorageStatus = event.newValue ? 'Saved in browser' : 'Browser storage ready';
      state = loadState();
      applyDetectionDefaults();
      applyScanDefaults();
      renderAll();
    }
  });

  const requestedView = location.hash.slice(1);
  const rememberedView = state.settings.general.landingView;
  const usableRememberedView = document.querySelector(`#view-${CSS.escape(rememberedView)}`) ? rememberedView : 'dashboard';
  const initialView = requestedView && document.querySelector(`#view-${CSS.escape(requestedView)}`)
    ? requestedView : usableRememberedView;
  switchView(initialView);
  renderAll();
  if (state.settings.backendBaseUrl && backendToken()) checkBackendConnection().catch(() => {});
})();
