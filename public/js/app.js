// Short names for the risk IDs the server attaches to rows (src/logs/signals.js).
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
  'agent-privileged-action': 'Agent privileged action'
};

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
          if (saved) this.enabledNoiseCategories = JSON.parse(saved);
          else this.enabledNoiseCategories = data.noiseCategories.filter(c => c.defaultEnabled).map(c => c.id);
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
        result = result.filter(l => l.level === this.logLevelFilter);
      }

      // Risk and actor filters
      if (this.riskFilter === 'ANY') {
        result = result.filter(l => l.risks && l.risks.length > 0);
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

      // Session filter: rows that share a tracking ID
      if (this.trackingIdFilter) {
        result = result.filter(l => l.trackingIds && l.trackingIds.includes(this.trackingIdFilter));
      }

      // Text search
      if (this.textSearch) {
        const q = this.textSearch.toLowerCase();
        result = result.filter(l =>
          (l.message && l.message.toLowerCase().includes(q)) ||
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
      const data = this.exportScope === 'filtered' ? this.filteredLogs : this.logs;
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
      const escape = (v) => '"' + String(v || '').replace(/"/g, '""') + '"';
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
      return this.logs.reduce((count, log) => count + (log.risks && log.risks.length > 0 ? 1 : 0), 0);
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
    async traceTransaction(log) {
      const id = log.traceId || log.transactionId;
      if (!id) return;
      this.transactionIdFilter = id;
      this.historyTxnId = id;

      const trace = this._traceFromBuffer(id);
      const isCurrent = () => this.trace && this.trace.request === trace.request;
      this._traceReturnFocus = document.activeElement;
      this.trace = trace;
      this.traceError = '';
      this.showTrace = true;
      this.traceLoading = true;
      this.$nextTick(() => this.$refs.traceClose && this.$refs.traceClose.focus());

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
          this.trace = { ...this._keepListRisks(data, trace), request: trace.request, complete: true };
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
      return { traceId: id, request: ++this._traceRequestCounter, events, summary: null, truncated: false, complete: false };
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

    // Where an event sits along the request, as CSS for its timeline marker.
    traceMarkerStyle(event) {
      const duration = this.trace && this.trace.events.length > 0
        ? this.trace.events[this.trace.events.length - 1].offsetMs
        : 0;
      const percent = duration > 0 && event.offsetMs !== null ? (event.offsetMs / duration) * 100 : 0;
      return { left: Math.min(Math.max(percent, 0), 100) + '%' };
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
    formatSource,
    syntaxHighlight,
    toDatetimeLocal,
    datetimeLocalToISO
  }));
});
