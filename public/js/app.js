// Short names for the risk IDs the server attaches to rows (src/logs/signals.js).
// A service account signing in is labelled, but is nothing to look into.
const isFlagged = (log) => (log.risks || []).some((risk) => risk.id !== 'service-login');

const RISK_LABELS = {
  'failed-login': 'Failed login',
  'brute-force': 'Brute force',
  'password-spray': 'Password spray',
  'login-after-failures': 'Login after failures',
  'admin-login': 'Admin login',
  'config-change': 'Config change',
  'environment-change': 'Environment change',
  'credential-change': 'Password change',
  'access-denied-burst': 'Denied burst',
  'agent-privileged-action': 'Agent privileged action',
  'no-authentication': 'No authentication',
  'service-login': 'Service login',
  'service-account-address': 'New service address',
  'secret-in-log': 'Secret in log'
};

const ROW_BATCH = 300; // rows drawn at a time
const HOUR = 60 * 60 * 1000;
const RECON_WINDOW = 12 * HOUR - 60 * 1000; // either side; the tenant allows 24 hours in all

document.addEventListener('alpine:init', () => {
  Alpine.data('app', () => ({
    // Connection
    connected: false,
    connecting: false,
    connectionError: '',
    origin: '',
    apiKey: '',
    apiSecret: '',
    showKey: false,
    showSecret: false,
    tenantName: '',
    savedConnections: [],
    selectedTenantId: '',
    keychainWarning: '',
    approveCustomDomain: false,
    showSavedDropdown: false,

    get needsDomainApproval() {
      if (this.selectedTenantId) return false;
      let hostname;
      try {
        hostname = new URL(this.origin).hostname.toLowerCase();
      } catch {
        return false;
      }
      const isDefault = ['.forgeblocks.com', '.id.forgerock.io']
        .some(suffix => hostname.endsWith(suffix) && hostname.length > suffix.length);
      return !isDefault;
    },

    // WebSocket
    ws: null,
    reconnectAttempts: 0,
    reconnecting: false,
    maxReconnectAttempts: 10,

    // Tailing
    tailing: false,
    paused: false,
    logs: [],
    _logIdCounter: 0,

    // Filters
    activeSources: ['am-everything', 'idm-everything'],
    availableSources: [
      { id: 'am-everything', label: 'AM Everything' },
      { id: 'am-access', label: 'AM Access' },
      { id: 'am-authentication', label: 'AM Authentication' },
      { id: 'am-config', label: 'AM Config' },
      { id: 'am-core', label: 'AM Core' },
      { id: 'am-activity', label: 'AM Activity' },
      { id: 'idm-everything', label: 'IDM Everything' },
      { id: 'idm-access', label: 'IDM Access' },
      { id: 'idm-activity', label: 'IDM Activity' },
      { id: 'idm-authentication', label: 'IDM Authentication' },
      { id: 'idm-config', label: 'IDM Config' },
      { id: 'idm-core', label: 'IDM Core' },
      { id: 'idm-sync', label: 'IDM Sync' },
      { id: 'environment-access', label: 'Environment Access' }
    ],
    logLevelFilter: 'ALL',
    textSearch: '',
    transactionIdFilter: '',
    riskFilter: 'ALL',      // ALL | ANY | HIGH
    actorFilter: 'ALL',     // ALL | ANY | AI | AUTOMATION
    trackingIdFilter: '',   // follow one session or token across requests

    // Look and layout. The trace panel sits beside the log list: it can be
    // resized, given the full width, and takes it all when there is no room
    // for both.
    theme: document.documentElement.dataset.theme === 'light' ? 'light' : 'dark',
    wrapLines: false,
    workspaceWidth: 0,
    traceWidth: 520,
    traceMaximised: false,
    resizing: false,

    // Rows are drawn in batches as you scroll, so a full buffer stays quick.
    renderLimit: ROW_BATCH,

    // Incidents: flagged rows that belong together
    incidentFilter: '',
    showIncidents: true,

    // Full view of one log entry
    inspected: null,
    inspectorWrap: true,
    _inspectorReturnFocus: null,

    // Trace view: one request end to end
    _traceRequestCounter: 0,
    _traceReturnFocus: null,
    showTrace: false,
    traceLoading: false,
    traceError: '',
    trace: null,

    // Noise filter categories
    noiseCategories: [],
    enabledNoiseCategories: [],
    showNoiseDropdown: false,

    // Settings
    showSettings: false,
    pollFrequency: 10,
    maxLogBuffer: 5000,
    autoScroll: true,

    // Custom noise filters (user-added)
    customNoiseLoggers: [],

    // Export
    showExport: false,
    exportFormat: 'json',
    exportScope: 'filtered',
    exportMasked: true,

    // Recons
    showRecons: false,
    recons: [],
    reconsDay: 0,
    reconsLoading: false,
    reconsError: '',
    reconsTruncated: false,
    reconIdToOpen: '',
    reconGroup: '',
    reconLimit: 50,
    comparison: null,       // this recon against the run before it
    comparisonLoading: false,
    comparisonError: '',

    // Following one person
    showUserSearch: false,
    userToFollow: '',
    userDay: 0,
    userKind: '',           // show only this kind of step
    traceBack: null,        // what the panel showed before a step was opened

    // Names for IDs: learnt from loaded entries, and given by the user
    learntNames: {},
    givenNames: {},

    // History
    showHistory: false,
    historyStart: '',
    historyEnd: '',
    historyTxnId: '',
    historyQueryFilter: '',
    historyLoading: false,
    historyError: '',
    historyNextCookie: null,

    // Rate limit
    rateLimit: { limit: 0, remaining: 0, resetTime: 0 },

    async init() {
      this._restoreLayout();
      try {
        const res = await fetch('/api/config');
        const config = await res.json();
        this.pollFrequency = config.pollFrequency || 10;
        this.maxLogBuffer = config.maxLogBuffer || 5000;
      } catch (e) {
        console.error('Failed to load config:', e);
      }

      await this.refreshTenants();
      this._migrateLegacyConnections();

      try {
        const res = await fetch('/api/categories');
        const data = await res.json();
        if (data.noiseCategories) {
          this.noiseCategories = data.noiseCategories;
          const saved = localStorage.getItem('aic-sentinel-noise-categories');
          const defaults = data.noiseCategories.filter(c => c.defaultEnabled).map(c => c.id);
          if (saved) {
            // A category added since the selection was saved starts at its default.
            const known = JSON.parse(localStorage.getItem('aic-sentinel-noise-known') || '[]');
            const chosen = JSON.parse(saved);
            this.enabledNoiseCategories = [...chosen, ...defaults.filter(id => !known.includes(id) && !chosen.includes(id))];
          } else {
            this.enabledNoiseCategories = defaults;
          }
          localStorage.setItem('aic-sentinel-noise-known', JSON.stringify(data.noiseCategories.map(c => c.id)));
        }
      } catch (e) {
        console.error('Failed to load categories:', e);
      }

      try {
        const saved = localStorage.getItem('aic-sentinel-custom-noise');
        if (saved) this.customNoiseLoggers = JSON.parse(saved);
      } catch {}

      this.$watch('origin', value => {
        const tenant = this.savedConnections.find(item => item.id === this.selectedTenantId);
        if (tenant && tenant.origin !== value) this.selectedTenantId = '';
      });

      this.$watch('pollFrequency', () => {
        if (this.tailing) this.restartTail();
      });
    },

    async refreshTenants() {
      try {
        const res = await fetch('/api/tenants');
        const data = await res.json();
        this.savedConnections = Array.isArray(data.tenants)
          ? data.tenants
            .filter(tenant => tenant && typeof tenant.id === 'string' && typeof tenant.origin === 'string')
            .map(({ id, name, origin, approvedCustomDomain }) => ({ id, name, origin, approvedCustomDomain: Boolean(approvedCustomDomain) }))
          : [];
        this.keychainWarning = data.keychain?.persistent === false ? data.keychain.message : '';
        localStorage.setItem('aic-sentinel-connections', JSON.stringify(this.savedConnections));
      } catch (e) {
        this.connectionError = 'Failed to load saved tenants: ' + e.message;
      }
    },

    _migrateLegacyConnections() {
      try {
        const saved = JSON.parse(localStorage.getItem('aic-sentinel-connections') || '[]');
        const safe = Array.isArray(saved) ? saved
          .filter(conn => conn && conn.id && conn.origin)
          .map(({ id, name, origin, approvedCustomDomain }) => ({ id, name, origin, approvedCustomDomain: Boolean(approvedCustomDomain) })) : [];
        localStorage.setItem('aic-sentinel-connections', JSON.stringify(safe));
      } catch {} finally {
        localStorage.removeItem('aic-sentinel-connection');
        localStorage.removeItem('aic-sentinel-session');
      }
    },

    // ── Look and layout ─────────────────────────────────────────────────
    _restoreLayout() {
      try {
        this.wrapLines = localStorage.getItem('aic-sentinel-wrap-lines') === '1';
        this.showIncidents = localStorage.getItem('aic-sentinel-incidents') !== '0';
        this.givenNames = JSON.parse(localStorage.getItem('aic-sentinel-names') || '{}');
        const width = Number(localStorage.getItem('aic-sentinel-trace-width'));
        if (width > 0) this.traceWidth = width;
      } catch {}
      this.$nextTick(() => {
        const workspace = this.$refs.workspace;
        if (!workspace) return;
        const measure = () => { this.workspaceWidth = Math.round(workspace.getBoundingClientRect().width); };
        measure();
        if (window.ResizeObserver) new ResizeObserver(measure).observe(workspace);
        else window.addEventListener('resize', measure);
      });
    },

    _remember(key, value) {
      try { localStorage.setItem(key, value); } catch {}
    },

    toggleTheme() {
      this.theme = this.theme === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = this.theme;
      this._remember('aic-sentinel-theme', this.theme);
    },

    toggleWrap() {
      this.wrapLines = !this.wrapLines;
      this._remember('aic-sentinel-wrap-lines', this.wrapLines ? '1' : '0');
    },

    get traceOpen() {
      return this.showTrace && Boolean(this.trace);
    },

    // Is there room for the list and the trace side by side?
    get canSplit() {
      return this.workspaceWidth >= PANEL_MIN_WIDTH + LIST_MIN_WIDTH;
    },

    get traceFull() {
      return this.traceMaximised || !this.canSplit;
    },

    get traceWidthPx() {
      return clampPanelWidth(this.traceWidth, this.workspaceWidth);
    },

    get tracePaneStyle() {
      return { width: this.traceFull ? 'auto' : this.traceWidthPx + 'px' };
    },

    // The list drops columns as it narrows, so the message keeps its room.
    // What a row no longer shows is in its details.
    get listMode() {
      const width = this.traceOpen && !this.traceFull ? this.workspaceWidth - this.traceWidthPx : this.workspaceWidth;
      if (width > 0 && width < 640) return 'is-tight';
      if (width > 0 && width < 1040) return 'is-compact';
      return '';
    },

    setTraceWidth(width) {
      this.traceWidth = clampPanelWidth(width, this.workspaceWidth);
      this._remember('aic-sentinel-trace-width', String(this.traceWidth));
    },

    resetTraceWidth() {
      this.setTraceWidth(520);
    },

    startResize(event) {
      const workspace = this.$refs.workspace;
      const handle = event.currentTarget;
      if (!workspace) return;
      event.preventDefault();
      const right = workspace.getBoundingClientRect().right;
      const move = (moveEvent) => { this.traceWidth = clampPanelWidth(right - moveEvent.clientX, this.workspaceWidth); };
      const stop = () => {
        handle.removeEventListener('pointermove', move);
        handle.removeEventListener('pointerup', stop);
        handle.removeEventListener('pointercancel', stop);
        document.body.classList.remove('is-resizing');
        this.resizing = false;
        this.setTraceWidth(this.traceWidth);
      };
      if (handle.setPointerCapture) handle.setPointerCapture(event.pointerId);
      handle.addEventListener('pointermove', move);
      handle.addEventListener('pointerup', stop);
      handle.addEventListener('pointercancel', stop);
      document.body.classList.add('is-resizing');
      this.resizing = true;
    },

    splitterKeydown(event) {
      const step = event.shiftKey ? 96 : 24;
      if (event.key === 'ArrowLeft') this.setTraceWidth(this.traceWidthPx + step);
      else if (event.key === 'ArrowRight') this.setTraceWidth(this.traceWidthPx - step);
      else if (event.key === 'Home') this.setTraceWidth(this.workspaceWidth);
      else if (event.key === 'End') this.setTraceWidth(0);
      else if (event.key === 'Enter') this.traceMaximised = true;
      else return;
      event.preventDefault();
    },

    sourceClass(source) {
      if (!source) return '';
      if (source.startsWith('am-')) return 'source-am';
      if (source.startsWith('idm-')) return 'source-idm';
      return 'source-env';
    },

    rowTone(log) {
      const level = (log.level || '').toUpperCase();
      if (level === 'ERROR' || level === 'SEVERE') return 'is-error';
      if (level === 'WARN' || level === 'WARNING') return 'is-warn';
      return '';
    },

    levelClass(log) {
      const level = (log.level || '').toUpperCase();
      if (level === 'SEVERE') return 'level-ERROR';
      return level === 'ERROR' || level === 'WARN' || level === 'WARNING' ? 'level-' + level : 'quiet';
    },

    isTraced(log) {
      if (!this.traceOpen || !log.transactionId) return false;
      if (this.trace.scope === 'recon') return Boolean(log.payload) && log.payload.reconId === this.trace.traceId;
      if (this.trace.scope === 'user') return this.trace.requestIds.has(log.traceId);
      if (this.trace.scope === 'ciba') return this.trace.steps.some(step => step.requestId === log.traceId);
      const id = log.traceId || log.transactionId;
      if (this.trace.scope === 'journey') return (this.trace.requests || []).some(request => request.traceId === id);
      return id === this.trace.traceId;
    },

    // ── Drawing rows in batches ─────────────────────────────────────────
    get visibleLogs() {
      const rows = this.filteredLogs;
      return rows.length > this.renderLimit ? rows.slice(0, this.renderLimit) : rows;
    },

    showMoreRows() {
      this.renderLimit = nextRenderLimit(this.renderLimit, this.filteredLogs.length);
    },

    // ── Incidents ───────────────────────────────────────────────────────
    get incidents() {
      return buildIncidents(this.logs);
    },

    toggleIncidents() {
      this.showIncidents = !this.showIncidents;
      this._remember('aic-sentinel-incidents', this.showIncidents ? '1' : '0');
    },

    toggleIncident(incident) {
      this.incidentFilter = this.incidentFilter === incident.key ? '' : incident.key;
      this.renderLimit = ROW_BATCH;
    },

    riskName(riskId) {
      return RISK_LABELS[riskId] || 'Risk';
    },

    incidentWhen(incident) {
      const from = this.formatTime(incident.firstAt).slice(0, 8);
      const to = this.formatTime(incident.lastAt).slice(0, 8);
      return from === to ? from : `${from} to ${to}`;
    },

    rowKeydown(event, log) {
      if (event.target !== event.currentTarget) return;
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        log.expanded = !log.expanded;
      } else if (event.key === 't' && log.transactionId) {
        event.preventDefault();
        this.traceTransaction(log);
      } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        const group = event.currentTarget.parentElement;
        const next = event.key === 'ArrowDown' ? group.nextElementSibling : group.previousElementSibling;
        const row = next && next.querySelector('.log-row');
        if (row) { event.preventDefault(); row.focus(); }
      }
    },

    // The risk rail: where flagged and AI agent entries sit in the list.
    get railMarks() {
      return buildRailMarks(this.filteredLogs);
    },

    railTitle(mark) {
      const what = mark.kind === 'ai' ? 'AI agent' : mark.kind + ' risk';
      return mark.count > 1 ? `${mark.count} entries here, most serious: ${what}` : `Go to this entry: ${what}`;
    },

    jumpToLog(id) {
      // The row may be further down than has been drawn yet.
      const index = this.filteredLogs.findIndex(log => log.id === id);
      if (index < 0) return;
      if (index >= this.renderLimit) this.renderLimit = index + ROW_BATCH;
      this.autoScroll = false;
      this.$nextTick(() => {
        const row = this.$refs.logContainer && this.$refs.logContainer.querySelector(`[data-log-id="${Number(id)}"]`);
        if (!row) return;
        row.scrollIntoView({ block: 'center' });
        row.focus({ preventScroll: true });
      });
    },

    get activeFilterCount() {
      return [
        this.logLevelFilter !== 'ALL', this.riskFilter !== 'ALL', this.actorFilter !== 'ALL',
        this.textSearch, this.transactionIdFilter, this.trackingIdFilter, this.incidentFilter
      ].filter(Boolean).length;
    },

    clearFilters() {
      this.logLevelFilter = 'ALL';
      this.riskFilter = 'ALL';
      this.actorFilter = 'ALL';
      this.textSearch = '';
      this.transactionIdFilter = '';
      this.trackingIdFilter = '';
      this.incidentFilter = '';
    },

    // Full view of one entry: every field and the whole payload.
    openInspector(log) {
      this._inspectorReturnFocus = document.activeElement;
      this.inspected = log;
      this.$nextTick(() => this.$refs.inspectorClose && this.$refs.inspectorClose.focus());
    },

    closeInspector() {
      this.inspected = null;
      if (this._inspectorReturnFocus && this._inspectorReturnFocus.focus) this._inspectorReturnFocus.focus();
      this._inspectorReturnFocus = null;
    },

    traceFromInspector() {
      const log = this.inspected;
      this.inspected = null;
      this._inspectorReturnFocus = null;
      this.traceTransaction(log);
    },

    // Noise category helpers
    get enabledNoiseCategoryCount() {
      return this.enabledNoiseCategories.length;
    },

    get totalNoiseCategoryCount() {
      return this.noiseCategories.length;
    },

    get noiseCategoriesByLevel() {
      const groups = { high: [], medium: [], low: [], idm: [] };
      for (const cat of this.noiseCategories) {
        if (cat.id.startsWith('idm-')) {
          groups.idm.push(cat);
        } else {
          groups[cat.noise || 'medium'].push(cat);
        }
      }
      return groups;
    },

    isNoiseCategoryEnabled(id) {
      return this.enabledNoiseCategories.includes(id);
    },

    toggleNoiseCategory(id) {
      const idx = this.enabledNoiseCategories.indexOf(id);
      if (idx >= 0) {
        this.enabledNoiseCategories.splice(idx, 1);
      } else {
        this.enabledNoiseCategories.push(id);
      }
      this._saveNoisePreferences();
      this._sendNoiseUpdate();
    },

    enableAllNoiseCategories() {
      this.enabledNoiseCategories = this.noiseCategories.map(c => c.id);
      this._saveNoisePreferences();
      this._sendNoiseUpdate();
    },

    disableAllNoiseCategories() {
      this.enabledNoiseCategories = [];
      this._saveNoisePreferences();
      this._sendNoiseUpdate();
    },

    _saveNoisePreferences() {
      localStorage.setItem('aic-sentinel-noise-categories', JSON.stringify(this.enabledNoiseCategories));
    },

    _sendNoiseUpdate() {
      if (this.ws && this.ws.readyState === WebSocket.OPEN && this.tailing) {
        this.ws.send(JSON.stringify({
          type: 'update_filters',
          enabledNoiseCategories: this.enabledNoiseCategories
        }));
      }
    },

    getCategoryLoggerCount(cat) {
      let count = (cat.loggers || []).length;
      if (cat.prefixes && cat.prefixes.length > 0) {
        count += cat.prefixes.length; // each prefix counts as 1 (covers many)
      }
      return count;
    },


    get filteredLogs() {
      let result = this.logs;

      // Custom noise loggers (always applied, independent of noise filter toggle)
      if (this.customNoiseLoggers.length > 0) {
        const muteSet = new Set(this.customNoiseLoggers);
        // A flagged row is never hidden by muting its logger.
        result = result.filter(l => !muteSet.has(l.logger) || (l.risks && l.risks.length > 0));
      }

      // Level filter
      if (this.logLevelFilter !== 'ALL') {
        // The same severity goes by different names in AM, IDM and Java's logger.
        const same = { ERROR: ['ERROR', 'SEVERE'], WARN: ['WARN', 'WARNING'], WARNING: ['WARN', 'WARNING'] };
        const wanted = same[this.logLevelFilter] || [this.logLevelFilter];
        result = result.filter(l => wanted.includes(l.level));
      }

      // Risk and actor filters
      if (this.riskFilter === 'ANY') {
        result = result.filter(isFlagged);
      } else if (this.riskFilter === 'HIGH') {
        result = result.filter(l => this.riskSeverity(l) === 'high');
      }
      if (this.actorFilter === 'ANY') {
        result = result.filter(l => l.actor);
      } else if (this.actorFilter === 'AI') {
        result = result.filter(l => l.actor && l.actor.kind === 'ai-agent');
      } else if (this.actorFilter === 'AUTOMATION') {
        result = result.filter(l => l.actor && l.actor.kind === 'automation');
      }

      // One incident: the rows that make it up
      if (this.incidentFilter) {
        const incident = this.incidents.find(item => item.key === this.incidentFilter);
        if (incident) {
          const ids = new Set(incident.rowIds);
          result = result.filter(l => ids.has(l.id));
        }
      }

      // Session filter: rows that share a tracking ID
      if (this.trackingIdFilter) {
        result = result.filter(l => l.trackingIds && l.trackingIds.includes(this.trackingIdFilter));
      }

      // Text search
      if (this.textSearch) {
        const q = this.textSearch.toLowerCase();
        result = result.filter(l =>
          (l.message && this.named(l.message).toLowerCase().includes(q)) ||
          (l.logger && l.logger.toLowerCase().includes(q)) ||
          (l._payloadStr && l._payloadStr.toLowerCase().includes(q))
        );
      }

      // Transaction ID filter
      if (this.transactionIdFilter) {
        const txn = this.transactionIdFilter.toLowerCase();
        result = result.filter(l => l.transactionId && l.transactionId.toLowerCase().includes(txn));
      }

      return result;
    },

    async connect() {
      this.connecting = true;
      this.connectionError = '';
      try {
        if (this.selectedTenantId) {
          const res = await fetch(`/api/tenants/${encodeURIComponent(this.selectedTenantId)}/test`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }
          });
          const data = await res.json();
          if (!data.success) {
            this.connectionError = data.error || 'Connection failed';
            if (/No saved credentials/i.test(this.connectionError)) this.selectedTenantId = '';
            return;
          }
        } else {
          const res = await fetch('/api/tenants', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ origin: this.origin, apiKey: this.apiKey, apiSecret: this.apiSecret, approveCustomDomain: this.needsDomainApproval && this.approveCustomDomain })
          });
          const data = await res.json();
          if (!data.success) {
            this.connectionError = data.error || 'Connection failed';
            return;
          }
          this.selectedTenantId = data.tenant.id;
          this.savedConnections = [...this.savedConnections.filter(tenant => tenant.id !== data.tenant.id), data.tenant];
          this.keychainWarning = data.keychain?.persistent === false ? data.keychain.message : '';
          this.apiKey = '';
          this.apiSecret = '';
        }

        const tenant = this.savedConnections.find(item => item.id === this.selectedTenantId);
        this.tenantName = tenant?.name || this.origin.replace(/^https?:\/\//, '');
        this.connected = true;
        this.connectWebSocket();
      } catch (e) {
        this.connectionError = 'Network error: ' + e.message;
      } finally {
        this.connecting = false;
      }
    },

    connectWebSocket() {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      this.ws = new WebSocket(`${proto}//${window.location.host}/ws/tail`);

      this.ws.onopen = () => {
        this.reconnectAttempts = 0;
        this.reconnecting = false;
        this.ws.send(JSON.stringify({ type: 'connect', tenantId: this.selectedTenantId }));
      };

      this.ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        this.handleWsMessage(msg);
      };

      this.ws.onclose = () => {
        this.tailing = false;
        if (this.connected && this.reconnectAttempts < this.maxReconnectAttempts) {
          this.reconnecting = true;
          const delay = Math.min(1000 * Math.pow(2, this.reconnectAttempts), 30000);
          this.reconnectAttempts++;
          setTimeout(() => this.connectWebSocket(), delay);
        } else if (this.reconnectAttempts >= this.maxReconnectAttempts) {
          this.reconnecting = false;
          this.connectionError = 'Connection lost after ' + this.maxReconnectAttempts + ' attempts';
        }
      };

      this.ws.onerror = () => {};
    },

    handleWsMessage(msg) {
      switch (msg.type) {
        case 'logs':
          if (!this.paused && msg.logs) {
            this.appendLogs(msg.logs);
          }
          if (msg.rateLimit) this.rateLimit = msg.rateLimit;
          break;
        case 'connected':
          this.startTail();
          break;
        case 'error':
          console.error('WS error:', msg.error);
          break;
      }
    },

    appendLogs(newLogs) {
      for (const log of newLogs) {
        log.id = ++this._logIdCounter;
        log.expanded = false;
        log._payloadStr = JSON.stringify(log.payload);
      }
      this._learnNames(newLogs);
      // Prepend newest first (reverse the chronological batch, then unshift)
      this.logs.unshift(...newLogs.reverse());
      // Trim old logs from the end
      if (this.logs.length > this.maxLogBuffer) {
        this.logs.length = this.maxLogBuffer;
      }
      this.$nextTick(() => {
        if (this.autoScroll && this.$refs.logContainer) {
          this.$refs.logContainer.scrollTop = 0;
        }
      });
    },

    startTail() {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      this.ws.send(JSON.stringify({
        type: 'start_tail',
        sources: this.activeSources,
        enabledNoiseCategories: this.enabledNoiseCategories,
        pollFrequency: this.pollFrequency
      }));
      this.tailing = true;
    },

    stopTail() {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      this.ws.send(JSON.stringify({ type: 'stop_tail' }));
      this.tailing = false;
    },

    restartTail() {
      if (this.tailing) {
        this.stopTail();
        setTimeout(() => this.startTail(), 100);
      }
    },

    togglePause() {
      this.paused = !this.paused;
    },

    clearLogs() {
      this.logs = [];
      this._logIdCounter = 0;
      this.renderLimit = ROW_BATCH;
      this.incidentFilter = '';
    },

    resumeAutoScroll() {
      this.autoScroll = true;
      if (this.$refs.logContainer) {
        this.$refs.logContainer.scrollTop = 0;
      }
    },

    handleScroll() {
      const el = this.$refs.logContainer;
      if (!el) return;
      const atTop = el.scrollTop < 50;
      if (!atTop && this.autoScroll) {
        this.autoScroll = false;
      }
      // Draw the next batch shortly before the end is reached; back at the
      // top, go back to one batch.
      if (el.scrollHeight - el.scrollTop - el.clientHeight < 800 && this.renderLimit < this.filteredLogs.length) {
        this.showMoreRows();
      } else if (atTop && this.renderLimit > ROW_BATCH) {
        this.renderLimit = ROW_BATCH;
      }
    },

    disconnect() {
      this.stopTail();
      if (this.ws) { this.ws.close(); this.ws = null; }
      this.connected = false;
      this.tailing = false;
      this.reconnecting = false;
      this.closeTrace();
      this.logs = [];
    },

    // Saved tenants
    loadSavedConnection(idx) {
      const tenant = this.savedConnections[idx];
      if (!tenant) return;
      this.selectedTenantId = tenant.id;
      this.origin = tenant.origin;
      this.tenantName = tenant.name;
      this.showSavedDropdown = false;
    },

    async deleteSavedConnection(idx) {
      const tenant = this.savedConnections[idx];
      if (!tenant) return;
      if (!confirm(`Delete "${tenant.name}" and its saved credentials from your keychain?`)) return;
      try {
        const res = await fetch(`/api/tenants/${encodeURIComponent(tenant.id)}`, { method: 'DELETE' });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Unable to forget tenant');
        if (this.selectedTenantId === tenant.id) this.disconnect();
        this.savedConnections.splice(idx, 1);
        localStorage.setItem('aic-sentinel-connections', JSON.stringify(this.savedConnections));
        if (this.selectedTenantId === tenant.id) {
          this.selectedTenantId = '';
          this.tenantName = '';
          this.origin = '';
        }
      } catch (e) {
        this.connectionError = 'Unable to forget tenant: ' + e.message;
      }
    },

    // Category presets (filtering applied reactively in filteredLogs getter)

    // History
    setHistoryRange(minutes) {
      const end = new Date();
      const start = new Date(end.getTime() - minutes * 60000);
      this.historyEnd = toDatetimeLocal(end);
      this.historyStart = toDatetimeLocal(start);
    },

    async searchHistory() {
      if (!this.historyStart || !this.historyEnd) {
        this.historyError = 'Please set both start and end times';
        return;
      }
      this.historyError = '';
      this.historyLoading = true;
      this.historyNextCookie = null;

      // Stop live tailing during history search
      this.stopTail();
      this.clearLogs();

      try {
        await this._fetchHistoryPage(null);
      } catch (e) {
        this.historyError = 'Search failed: ' + e.message;
      } finally {
        this.historyLoading = false;
      }
    },

    async loadMoreHistory() {
      if (!this.historyNextCookie) return;
      this.historyLoading = true;
      try {
        await this._fetchHistoryPage(this.historyNextCookie);
      } catch (e) {
        this.historyError = 'Load more failed: ' + e.message;
      } finally {
        this.historyLoading = false;
      }
    },

    async _fetchHistoryPage(cookie) {
      const res = await fetch('/api/logs/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantId: this.selectedTenantId,
          source: this.activeSources.join(','),
          beginTime: datetimeLocalToISO(this.historyStart),
          endTime: datetimeLocalToISO(this.historyEnd),
          transactionId: this.historyTxnId || undefined,
          queryFilter: this.historyQueryFilter || undefined,
          enabledNoiseCategories: this.enabledNoiseCategories,
          cookie: cookie || undefined
        })
      });
      const data = await res.json();
      if (data.error) {
        this.historyError = data.error;
        return;
      }

      if (data.result) {
        // The server returns display rows, the same shape the live tail sends.
        this.appendLogs(data.result);
      }
      this.historyNextCookie = data.pagedResultsCookie || null;
    },

    resumeTailing() {
      this.startTail();
      this.showHistory = false;
    },

    // Export
    exportLogs() {
      const chosen = this.exportScope === 'filtered' ? this.filteredLogs : this.logs;
      const data = this.exportMasked
        ? chosen.map(log => ({ ...log, message: maskSecrets(log.message), payload: maskSecrets(log.payload) }))
        : chosen;
      let content, ext, mime;
      const ts = new Date().toISOString().replace(/[:.]/g, '-');

      switch (this.exportFormat) {
        case 'json':
          content = JSON.stringify(data.map(l => l.payload), null, 2);
          ext = 'json';
          mime = 'application/json';
          break;
        case 'text':
          content = this._exportAsText(data);
          ext = 'txt';
          mime = 'text/plain';
          break;
        case 'csv':
          content = this._exportAsCsv(data);
          ext = 'csv';
          mime = 'text/csv';
          break;
      }

      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aic-sentinel-logs-${ts}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      this.showExport = false;
    },

    _exportAsText(data) {
      let lines = [
        '=== AIC Sentinel Log Export ===',
        'Tenant: ' + this.origin,
        'Exported: ' + new Date().toISOString(),
        'Source: ' + this.activeSources.join(', '),
        'Noise categories: ' + this.enabledNoiseCategoryCount + '/' + this.totalNoiseCategoryCount + ' enabled',
        'Filters: ' +
          (this.logLevelFilter !== 'ALL' ? 'Level=' + this.logLevelFilter + ', ' : '') +
          (this.textSearch ? 'Search="' + this.textSearch + '", ' : '') +
          (this.transactionIdFilter ? 'TxnID=' + this.transactionIdFilter + ', ' : '') +
          (this.riskFilter !== 'ALL' ? 'Risk=' + this.riskFilter + ', ' : '') +
          (this.actorFilter !== 'ALL' ? 'Actor=' + this.actorFilter + ', ' : '') +
          (this.trackingIdFilter ? 'Session=' + this.trackingIdFilter + ', ' : '') +
          (this.customNoiseLoggers.length > 0 ? this.customNoiseLoggers.length + ' custom muted' : ''),
        'Total entries: ' + data.length,
        ''
      ];
      for (const log of data) {
        lines.push('---');
        lines.push(`[${log.timestamp}] [${log.level || '-'}] [${log.source}]`);
        if (log.logger) lines.push('Logger: ' + log.logger);
        if (log.transactionId) lines.push('Transaction: ' + log.transactionId);
        if (log.message) lines.push('Message: ' + log.message);
        for (const risk of (log.risks || [])) lines.push(`Risk (${risk.severity}): ${risk.reason}`);
        if (log.actor) lines.push('Actor: ' + this.actorLabel(log.actor) + ' — ' + this.actorTitle(log.actor));
        lines.push('Payload:');
        lines.push(JSON.stringify(log.payload, null, 2));
        lines.push('');
      }
      return lines.join('\n');
    },

    _exportAsCsv(data) {
      // A spreadsheet runs a cell that starts like a formula, and log content
      // such as a username is chosen by whoever sent the request.
      const escape = (v) => '"' + String(v || '').replace(/^(?=[=+\-@\t\r])/, "'").replace(/"/g, '""') + '"';
      let lines = ['timestamp,source,level,logger,transactionId,message,payloadJson,risks,actor'];
      for (const log of data) {
        lines.push([
          escape(log.timestamp), escape(log.source), escape(log.level),
          escape(log.logger), escape(log.transactionId), escape(log.message),
          escape(JSON.stringify(log.payload)),
          escape((log.risks || []).map(risk => `${risk.severity}: ${risk.reason}`).join('; ')),
          escape(this.actorLabel(log.actor))
        ].join(','));
      }
      return lines.join('\n');
    },

    // ── Risks and actors ────────────────────────────────────────────────
    get riskyLogCount() {
      return this.logs.reduce((count, log) => count + (isFlagged(log) ? 1 : 0), 0);
    },

    get agentLogCount() {
      return this.logs.reduce((count, log) => count + (log.actor && log.actor.kind === 'ai-agent' ? 1 : 0), 0);
    },

    riskSeverity(log) {
      return log.risks && log.risks.length > 0 ? log.risks[0].severity : '';
    },

    riskLabel(log) {
      if (!log.risks || log.risks.length === 0) return '';
      const label = RISK_LABELS[log.risks[0].id] || 'Risk';
      return log.risks.length > 1 ? `${label} +${log.risks.length - 1}` : label;
    },

    riskTitle(log) {
      return (log.risks || []).map(risk => `${risk.severity.toUpperCase()}: ${risk.reason}`).join('\n');
    },

    actorLabel(actor) {
      if (!actor) return '';
      const kind = actor.kind === 'ai-agent' ? 'AI agent' : 'Automation';
      return `${kind}: ${actor.name}${actor.confidence === 'suspected' ? ' (suspected)' : ''}`;
    },

    actorTitle(actor) {
      if (!actor) return '';
      return actor.evidence + (actor.inherited ? ' (identified on another event of this request)' : '');
    },

    // ── Trace view ──────────────────────────────────────────────────────
    // Follow one request end to end. AIC numbers each event of a request
    // (id/0, id/1, ...), so trace on the shared part. What is already on
    // screen is shown at once; the full trace is then fetched from the tenant.
    async traceTransaction(log, { requestOnly = false } = {}) {
      const id = log.traceId || log.transactionId;
      if (!id) return;
      this.traceBack = null;
      // Part of a recon: the recon is what someone wants to follow.
      if (!requestOnly && log.payload && log.payload.reconId) return this.openRecon(log.payload.reconId, log);
      // The list is left as it is, with this request's rows highlighted, so
      // the next request is one click away.
      this.historyTxnId = id;

      const trace = { ...this._traceFromBuffer(id), origin: log };
      const isCurrent = () => this.trace && this.trace.request === trace.request;
      this._traceReturnFocus = document.activeElement;
      this.trace = trace;
      this.traceError = '';
      this.showTrace = true;
      this.traceLoading = true;

      // A request lasts seconds, so an hour either side of the clicked event is ample.
      const clicked = Date.parse(log.timestamp);
      const centre = Number.isNaN(clicked) ? Date.now() : clicked;
      const hour = 60 * 60 * 1000;
      try {
        const res = await fetch('/api/logs/trace', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenantId: this.selectedTenantId,
            transactionId: id,
            beginTime: new Date(centre - hour).toISOString(),
            endTime: new Date(Math.min(centre + hour, Date.now())).toISOString()
          })
        });
        const data = await res.json();
        if (!isCurrent()) return; // closed, or another trace was opened meanwhile
        if (data.error) {
          this.traceError = data.error;
        } else if (data.events.length >= trace.events.length) {
          // Stored logs lag the live tail by a few seconds; never replace what
          // is on screen with a less complete answer.
          this.trace = { ...this._keepListRisks(data, trace), request: trace.request, origin: log, scope: 'request', complete: true };
        }
      } catch (e) {
        if (isCurrent()) this.traceError = 'Network error: ' + e.message;
      } finally {
        if (isCurrent()) this.traceLoading = false;
      }
    },

    _traceFromBuffer(id) {
      const events = this.logs
        .filter(log => (log.traceId || log.transactionId) === id)
        .map(log => ({ ...log, expanded: false }))
        .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
      const first = events.length > 0 ? Date.parse(events[0].timestamp) : 0;
      let previous = first;
      for (const event of events) {
        const at = Date.parse(event.timestamp);
        event.offsetMs = at - first;
        event.stepMs = at - previous;
        previous = at;
      }
      // `request` identifies this opening of the panel, so a slow answer for an
      // earlier one is never applied to a later one.
      return { traceId: id, scope: 'request', request: ++this._traceRequestCounter, events, steps: [], requests: [], summary: null, truncated: false, complete: false };
    },

    // A login is several requests, one per screen. Show them as one journey,
    // found by the tracking ID of the authentication session they share.
    async showJourney() {
      const current = this.trace;
      const trackingId = current && current.summary && current.summary.journeyTrackingId;
      if (!trackingId) return;
      const request = ++this._traceRequestCounter;
      current.request = request;
      const isCurrent = () => this.trace && this.trace.request === request;
      this.traceError = '';
      this.traceLoading = true;

      const first = current.events.length > 0 ? Date.parse(current.events[0].timestamp) : NaN;
      const centre = Number.isNaN(first) ? Date.now() : first;
      const hour = 60 * 60 * 1000;
      try {
        const res = await fetch('/api/logs/journey', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenantId: this.selectedTenantId,
            trackingId,
            beginTime: new Date(centre - hour).toISOString(),
            endTime: new Date(Math.min(centre + hour, Date.now())).toISOString()
          })
        });
        const data = await res.json();
        if (!isCurrent()) return;
        if (data.error) {
          this.traceError = data.error;
        } else {
          this.trace = {
            ...data,
            traceId: trackingId, scope: 'journey', request, origin: current.origin, complete: true,
            events: data.events.map(event => ({ ...event, expanded: false }))
          };
        }
      } catch (e) {
        if (isCurrent()) this.traceError = 'Network error: ' + e.message;
      } finally {
        if (isCurrent()) this.traceLoading = false;
      }
    },

    showRequestOnly() {
      if (this.trace && this.trace.origin) this.traceTransaction(this.trace.origin, { requestOnly: true });
    },

    // Open something larger than a request in the trace panel, found in the
    // tenant by an ID its entries share.
    async _openByID(scope, id, { origin = null, at = Date.now(), reach = HOUR, path, field, read }) {
      const request = ++this._traceRequestCounter;
      const isCurrent = () => this.trace && this.trace.request === request;
      if (!this.showTrace) this._traceReturnFocus = document.activeElement;
      this.traceBack = null;
      this.trace = { traceId: id, scope, request, origin, user: null, requestIds: new Set(), events: [], steps: [], requests: [], summary: null, recon: null, ciba: null, truncated: false, complete: false };
      this.traceError = '';
      this.showTrace = true;
      this.traceLoading = true;
      try {
        const res = await fetch(path, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenantId: this.selectedTenantId,
            [field]: id,
            beginTime: new Date(at - reach).toISOString(),
            endTime: new Date(Math.min(at + reach, Date.now())).toISOString()
          })
        });
        const data = await res.json();
        if (!isCurrent()) return;
        if (data.error) this.traceError = data.error;
        else this.trace = { ...this.trace, ...read(data), truncated: Boolean(data.truncated), complete: true };
      } catch (e) {
        if (isCurrent()) this.traceError = 'Network error: ' + e.message;
      } finally {
        if (isCurrent()) this.traceLoading = false;
      }
    },

    // ── Recons ──────────────────────────────────────────────────────────
    openRecon(reconId, origin = null, at = null) {
      const when = at || Date.parse(origin && origin.timestamp) || Date.now();
      this.reconGroup = '';
      this.reconLimit = 50;
      this.comparison = null;
      this.comparisonError = '';
      this.comparisonLoading = false;
      return this._openByID('recon', reconId, {
        origin, at: when, reach: RECON_WINDOW, path: '/api/logs/recon', field: 'reconId',
        read: (recon) => {
          this._learnNames(recon.objects);
          this._addNames(recon.names);
          return { recon: { ...recon, objects: recon.objects.map((object, index) => ({ ...object, index, expanded: object.failed && index < 3 })) } };
        }
      });
    },

    openReconByID() {
      const id = this.reconIdToOpen.trim();
      if (!id) return;
      this.showRecons = false;
      this.openRecon(id, null, this._reconsWindow().end - RECON_WINDOW);
    },

    _reconsWindow() {
      const end = Date.now() - this.reconsDay * 24 * HOUR;
      return { begin: end - 24 * HOUR + 60 * 1000, end };
    },

    toggleRecons() {
      this.showRecons = !this.showRecons;
      if (this.showRecons) this.loadRecons();
    },

    async loadRecons() {
      const day = this.reconsDay = Number(this.reconsDay) || 0;
      const { begin, end } = this._reconsWindow();
      this.reconsLoading = true;
      this.reconsError = '';
      this.recons = [];
      try {
        const res = await fetch('/api/logs/recons', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tenantId: this.selectedTenantId, beginTime: new Date(begin).toISOString(), endTime: new Date(end).toISOString() })
        });
        const data = await res.json();
        if (day !== Number(this.reconsDay)) return; // another day was chosen meanwhile
        if (data.error) this.reconsError = data.error;
        else {
          this._addNames(data.names);
          this.recons = data.runs;
          this.reconsTruncated = data.truncated;
        }
      } catch (e) {
        this.reconsError = 'Network error: ' + e.message;
      } finally {
        if (day === Number(this.reconsDay)) this.reconsLoading = false;
      }
    },

    openReconRun(run) {
      this.showRecons = false;
      this.openRecon(run.reconId, null, Date.parse(run.startedAt || run.endedAt));
    },

    // One word for how a recon went. SUCCESS only means it ran to the end.
    reconState(run) {
      if (!run) return { text: '', mark: 'mark-plain' };
      if (!run.finished) return { text: 'not finished', mark: 'mark-medium' };
      if (run.state && run.state !== 'SUCCESS') return { text: run.state.toLowerCase(), mark: 'mark-high' };
      if (run.failed > 0) return { text: `finished, ${run.failed} failed`, mark: 'mark-high' };
      return { text: 'finished', mark: 'mark-ok' };
    },

    reconChanges(run) {
      if (!run) return '';
      const parts = [['created', run.created], ['updated', run.updated], ['deleted', run.deleted], ['linked', run.linked]]
        .filter(([, count]) => count > 0).map(([what, count]) => `${count} ${what}`);
      return parts.join(', ') || (run.finished ? 'nothing changed' : '');
    },

    // Situations IDM only reports, in words: "1 ambiguous, 1 source missing".
    reconAttention(run) {
      return ((run && run.attention) || []).map(({ situation, count }) => `${count} ${situation.toLowerCase().replace(/_/g, ' ')}`).join(', ');
    },

    // What was done with an object or a group of them, and its colour.
    reconOutcome(item) {
      const action = item.action || 'no action';
      if (item.failed) return { text: `${action} failed`, mark: 'mark-high' };
      if (item.attention) return { text: action, mark: 'mark-medium' };
      if (item.unchanged) return { text: 'no change needed', mark: 'mark-plain' };
      return { text: action, mark: item.changed ? 'mark-ok' : 'mark-plain' };
    },

    get reconObjects() {
      const recon = this.trace && this.trace.recon;
      if (!recon) return [];
      // Nothing chosen: what failed or changed, or everything if nothing did.
      if (this.reconGroup) return recon.objects.filter(object => object.group === this.reconGroup);
      const notable = recon.objects.filter(object => object.failed || object.changed || object.attention);
      return notable.length > 0 ? notable : recon.objects;
    },

    get reconObjectsTitle() {
      const recon = this.trace && this.trace.recon;
      if (!recon) return '';
      const count = this.reconObjects.length;
      const group = recon.groups.find(item => item.key === this.reconGroup);
      if (group) return `${count} ${group.situation || 'unknown'}, ${group.action || 'no action'}`;
      return recon.objects.some(object => object.failed || object.changed || object.attention) ? `${count} that failed, changed or need attention` : `All ${count} objects`;
    },

    // ── Comparing with the run before ───────────────────────────────────
    async compareRecon() {
      const { run } = this.trace.recon;
      const request = this.trace.request;
      const isCurrent = () => this.trace && this.trace.request === request;
      const at = Date.parse(run.startedAt || run.endedAt);
      this.comparisonLoading = true;
      this.comparisonError = '';
      try {
        const res = await fetch('/api/logs/recon/compare', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenantId: this.selectedTenantId, reconId: run.reconId,
            beginTime: new Date(at - RECON_WINDOW).toISOString(),
            endTime: new Date(Math.min(at + RECON_WINDOW, Date.now())).toISOString()
          })
        });
        const data = await res.json();
        if (!isCurrent()) return;
        if (data.error) this.comparisonError = data.error;
        else this.comparison = data;
      } catch (e) {
        if (isCurrent()) this.comparisonError = 'Network error: ' + e.message;
      } finally {
        if (isCurrent()) this.comparisonLoading = false;
      }
    },

    // The parts of a comparison that have something in them.
    get comparisonParts() {
      const compared = this.comparison;
      if (!compared || !compared.previous) return [];
      return [
        { key: 'started', title: 'New problems', mark: 'mark-high' },
        { key: 'changed', title: 'Failing for another reason', mark: 'mark-high' },
        { key: 'remaining', title: 'Still a problem', mark: 'mark-medium' },
        { key: 'fixed', title: 'No longer a problem', mark: 'mark-ok' },
        { key: 'unseen', title: 'Not compared this time', mark: 'mark-plain' }
      ].map(part => ({ ...part, items: compared[part.key] })).filter(part => part.items.length > 0);
    },

    comparisonWarning() {
      const compared = this.comparison;
      if (!compared || !compared.previous) return '';
      if (compared.truncated) return 'One of the runs is too large to list whole. Its failures are compared, but some records may be missing.';
      if ([compared.current, compared.previous].some(run => run.state !== 'SUCCESS')) return 'One of the runs did not finish, so some records were not compared.';
      return '';
    },

    openPreviousRun() {
      const { previous } = this.comparison;
      this._openFrom('the later run', () => this.openRecon(previous.reconId, null, Date.parse(previous.startedAt || previous.endedAt)));
    },

    // Open something from the panel, with a way back to what it shows now.
    _openFrom(name, open) {
      const back = { name, trace: this.trace, comparison: this.comparison };
      open();
      this.traceBack = back;
    },

    goBack() {
      const { trace, comparison } = this.traceBack;
      this._traceRequestCounter++; // whatever is still loading no longer counts
      this.trace = { ...trace, request: this._traceRequestCounter };
      this.comparison = comparison;
      this.traceLoading = false;
      this.comparisonLoading = false;
      this.traceError = '';
      this.traceBack = null;
    },

    // ── Following one person ────────────────────────────────────────────
    followUser(user, at = Date.now()) {
      const who = String(user || '').trim();
      if (!who) return;
      this.showUserSearch = false;
      this.userKind = '';
      return this._openByID('user', who, {
        at, reach: RECON_WINDOW, path: '/api/logs/user', field: 'user',
        read: (activity) => {
          this._addNames(activity.names);
          return { user: activity, requestIds: new Set(activity.steps.map(step => step.requestId)) };
        }
      });
    },

    // From a trace or recon: the same person, around the same time.
    followFrom(user) {
      const { events, recon, summary } = this.trace;
      const at = Date.parse((recon && recon.run.startedAt) || (summary && summary.startedAt) || (events[0] && events[0].timestamp)) || Date.now();
      this._openFrom('what was open', () => this.followUser(user, at));
    },

    searchUser() {
      this.followUser(this.userToFollow, Date.now() - Number(this.userDay) * 24 * HOUR - RECON_WINDOW);
    },

    // The managed user a recon object is about, or its name when none exists yet.
    userOf(object) {
      const id = /^managed\/\w*user\/([^/]+)$/.exec(object.targetId || '');
      return id ? id[1] : object.name || '';
    },

    get userSteps() {
      const steps = (this.trace && this.trace.user && this.trace.user.steps) || [];
      return this.userKind ? steps.filter(step => step.kind === this.userKind) : steps;
    },

    get userKinds() {
      const names = { 'sign-in': 'Sign-ins', account: 'Account changes', recon: 'Recons', sync: 'Syncs', request: 'Requests', action: 'Actions on others' };
      const steps = (this.trace && this.trace.user && this.trace.user.steps) || [];
      return Object.entries(names).map(([kind, name]) => ({ kind, name, count: steps.filter(step => step.kind === kind).reduce((sum, step) => sum + step.count, 0) }))
        .filter(({ count }) => count > 0);
    },

    openUserStep(step) {
      if (!step.requestId && !step.reconId) return;
      this._openFrom(this.named(this.trace.traceId), () => {
        if (step.reconId) this.openRecon(step.reconId, null, Date.parse(step.at));
        else this.traceTransaction({ traceId: step.requestId, transactionId: step.transactionId, timestamp: step.at }, { requestOnly: true });
      });
    },

    // ── CIBA ────────────────────────────────────────────────────────────
    openCiba() {
      const { summary, origin, events } = this.trace;
      const at = Date.parse(events[0] && events[0].timestamp) || Date.now();
      return this._openByID('ciba', summary.journeyTrackingId, {
        origin, at, path: '/api/logs/ciba', field: 'trackingId',
        read: (ciba) => ({
          ciba, steps: ciba.steps, summary: ciba.summary,
          events: ciba.events.map(event => ({ ...event, expanded: false }))
        })
      });
    },

    cibaOutcome(ciba) {
      return { issued: { text: 'token issued', mark: 'mark-ok' }, refused: { text: 'refused', mark: 'mark-high' } }[ciba && ciba.outcome] ||
        { text: 'waiting for the customer', mark: 'mark-medium' };
    },

    laneName(step) {
      return { agent: 'Agent', tenant: 'Tenant', customer: 'Customer' }[step.lane];
    },

    // ── Names for IDs ───────────────────────────────────────────────────
    get names() {
      return { ...this.learntNames, ...this.givenNames };
    },

    named(text) {
      return withNames(text, this.names);
    },

    _learnNames(rows) {
      const learnt = {};
      for (const row of rows) {
        for (const [id, name] of Object.entries(namesInPayload(row.payload))) {
          // A real name beats "service account …", whichever is seen last.
          if (!/^service account /.test(name) || !this.learntNames[id]) learnt[id] = name;
        }
      }
      if (Object.keys(learnt).some(id => this.learntNames[id] !== learnt[id])) this.learntNames = { ...this.learntNames, ...learnt };
    },

    // Names the server looked up: { id: name }.
    _addNames(names) {
      const learnt = { ...this.learntNames };
      for (const [id, name] of Object.entries(names || {})) {
        if (!learnt[id] || !/^service account /.test(name)) learnt[id] = name;
      }
      this.learntNames = learnt;
    },

    giveName(id) {
      const name = window.prompt(`Name to show for ${id}. Leave empty to remove it. Kept in this browser only.`, this.names[id.toLowerCase()] || '');
      if (name === null) return;
      const names = { ...this.givenNames };
      if (name.trim()) names[id.toLowerCase()] = name.trim().slice(0, 80);
      else delete names[id.toLowerCase()];
      this.givenNames = names;
      this._remember('aic-sentinel-names', JSON.stringify(names));
    },

    // What the panel is showing, in its title and its status line.
    get traceTitle() {
      return { journey: 'Journey', recon: 'Recon', ciba: 'CIBA request', user: 'User activity' }[this.trace && this.trace.scope] || 'Request trace';
    },

    get traceIdName() {
      return { journey: 'tracking ID of this journey', recon: 'recon ID', user: 'username or ID', ciba: 'tracking ID of this CIBA request' }[this.trace && this.trace.scope] || 'request ID';
    },

    get traceStatus() {
      const trace = this.trace;
      if (!trace) return '';
      if (trace.scope === 'journey') return `Whole journey from the tenant: ${trace.requests.length} ${trace.requests.length === 1 ? 'request' : 'requests'}.`;
      if (trace.scope === 'recon') return trace.recon && trace.recon.run.mapping ? 'Whole recon from the tenant.' : 'No entries with this recon ID were logged in this period.';
      if (trace.scope === 'user') return trace.user && trace.user.steps.length > 0 ? 'From AM and IDM, over 24 hours.' : 'Nothing was logged for this user in this period. Usernames must match exactly.';
      if (trace.scope === 'ciba') return 'Whole CIBA request from the tenant.';
      return 'Full trace from the tenant, across AM and IDM.';
    },

    // Steps of the journey, with a line wherever the person was shown a
    // screen and how long they took on it.
    get journeyStepRows() {
      const trace = this.trace;
      if (!trace || !trace.steps || trace.scope === 'ciba') return [];
      const waited = new Map((trace.requests || []).map(request => [request.traceId, request.waitedMs]));
      const rows = [];
      let number = 0;
      let previous = null;
      for (const step of trace.steps) {
        if (previous !== null && step.requestId !== previous && waited.get(step.requestId) != null) {
          rows.push({ pause: true, text: `${this.formatDuration(waited.get(step.requestId))} on this screen before continuing` });
        }
        previous = step.requestId;
        rows.push({ ...step, number: step.final ? '' : ++number });
      }
      return rows;
    },

    stepOutcomeClass(step) {
      if (!step.final) return 'mark-plain';
      const outcome = String(step.outcome).toUpperCase();
      if (outcome === 'FAILED') return 'mark-high';
      return outcome === 'SUCCESSFUL' || outcome === 'SUCCESS' ? 'mark-ok' : 'mark-plain';
    },

    // In a journey, the line that opens each request on the timeline.
    requestHeading(event, index) {
      const trace = this.trace;
      if (!trace || trace.scope !== 'journey' || event.requestIndex === null || event.requestIndex === undefined) return '';
      if (index > 0 && trace.events[index - 1].requestIndex === event.requestIndex) return '';
      const request = trace.requests[event.requestIndex];
      if (!request) return '';
      const wait = request.waitedMs != null ? `, ${this.formatDuration(request.waitedMs)} after the one before` : '';
      return `Request ${request.index + 1} of ${trace.requests.length}${wait}`;
    },

    // The tenant's trace only knows this one request. Risks that come from a
    // pattern across requests (brute force, spray) were found in the log list,
    // so carry them over to the matching events and the summary.
    _keepListRisks(fromTenant, fromList) {
      const key = (event) => `${event.timestamp}|${event.transactionId}|${event.message}`;
      const listRisks = new Map(fromList.events.map(event => [key(event), event.risks || []]));
      const summaryRisks = new Map(fromTenant.summary.risks.map(risk => [risk.id, risk]));
      const order = { high: 0, medium: 1, low: 2 };
      const events = fromTenant.events.map(event => {
        const known = new Set((event.risks || []).map(risk => risk.id));
        const extra = (listRisks.get(key(event)) || []).filter(risk => !known.has(risk.id));
        for (const risk of extra) if (!summaryRisks.has(risk.id)) summaryRisks.set(risk.id, risk);
        if (extra.length === 0) return event;
        return { ...event, risks: [...event.risks, ...extra].sort((a, b) => order[a.severity] - order[b.severity]) };
      });
      const risks = [...summaryRisks.values()].sort((a, b) => order[a.severity] - order[b.severity]);
      return { ...fromTenant, events, summary: { ...fromTenant.summary, risks } };
    },

    closeTrace() {
      this.showTrace = false;
      this.trace = null;
      this.traceLoading = false;
      this.traceMaximised = false;
      if (this._traceReturnFocus && this._traceReturnFocus.focus) this._traceReturnFocus.focus();
      this._traceReturnFocus = null;
    },

    // Show every request made with the same session or token.
    followSession(trackingId) {
      this.trackingIdFilter = trackingId;
      this.transactionIdFilter = '';
      this.closeTrace();
    },

    formatOffset(ms) {
      if (ms === null || ms === undefined || Number.isNaN(ms)) return '';
      return '+' + this.formatDuration(ms);
    },

    formatDuration(ms) {
      if (ms === null || ms === undefined || Number.isNaN(ms)) return '-';
      if (ms < 1000) return ms + 'ms';
      if (ms < 60000) return (ms / 1000).toFixed(2) + 's';
      return Math.floor(ms / 60000) + 'm ' + Math.round((ms % 60000) / 1000) + 's';
    },

    // The stretch of the request an event closes: from the previous event to
    // this one, as CSS for its bar on the timeline.
    traceBarStyle(event) {
      const duration = this.trace && this.trace.events.length > 0
        ? this.trace.events[this.trace.events.length - 1].offsetMs
        : 0;
      if (!(duration > 0) || event.offsetMs === null || event.offsetMs === undefined) return { left: '0%', width: '0%' };
      const percent = (ms) => Math.min(Math.max((ms / duration) * 100, 0), 100);
      const start = percent(event.offsetMs - (event.stepMs || 0));
      return { left: start + '%', width: (percent(event.offsetMs) - start) + '%' };
    },

    // The event that took longest to arrive after the one before it.
    get slowestTraceStep() {
      const events = this.trace ? this.trace.events : [];
      let slowest = -1;
      events.forEach((event, index) => {
        // Between two requests of a journey the wait is the person, not the tenant.
        if (this.requestHeading(event, index)) return;
        if (index > 0 && event.stepMs > 0 && (slowest < 0 || event.stepMs > events[slowest].stepMs)) slowest = index;
      });
      return events.length > 2 ? slowest : -1;
    },

    copyText(text) {
      navigator.clipboard.writeText(text);
    },

    // Custom noise management
    muteLogger(loggerName) {
      if (!loggerName || this.customNoiseLoggers.includes(loggerName)) return;
      this.customNoiseLoggers.push(loggerName);
      localStorage.setItem('aic-sentinel-custom-noise', JSON.stringify(this.customNoiseLoggers));
    },

    unmuteLogger(loggerName) {
      this.customNoiseLoggers = this.customNoiseLoggers.filter(l => l !== loggerName);
      localStorage.setItem('aic-sentinel-custom-noise', JSON.stringify(this.customNoiseLoggers));
    },

    isLoggerMuted(loggerName) {
      return this.customNoiseLoggers.includes(loggerName);
    },


    handleKeydown(event) {
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && event.key.toLowerCase() === 'h') {
        event.preventDefault();
        this.showHistory = !this.showHistory;
      }
      if (event.key === 'Escape') {
        if (this.inspected) { this.closeInspector(); return; }
        if (this.showSettings || this.showHistory || this.showRecons || this.showUserSearch || this.showExport || this.showNoiseDropdown) {
          this.showRecons = false;
          this.showUserSearch = false;
          this.showSettings = false;
          this.showHistory = false;
          this.showExport = false;
          this.showNoiseDropdown = false;
          return;
        }
        if (this.showTrace) { this.closeTrace(); return; }
        this.showSettings = false;
        this.showHistory = false;
        this.showExport = false;
        this.showNoiseDropdown = false;
      }
    },

    copyPayload(log) {
      navigator.clipboard.writeText(JSON.stringify(log.payload, null, 2));
    },

    // Re-export utility functions for Alpine template access
    formatTime,
    formatDateTime,
    formatSource,
    shortSource,
    shortLogger,
    syntaxHighlight,
    toDatetimeLocal,
    datetimeLocalToISO
  }));
});
