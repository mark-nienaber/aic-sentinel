const LogClient = require('../api/logClient');
const { validateAicOrigin } = require('../security/originPolicy');

/**
 * A failure that is about the saved tenant itself rather than the tenant's API.
 * code: invalid | unknown_tenant | no_credentials
 */
class TenantError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'TenantError';
    this.code = code;
  }
}

/**
 * The lifecycle of a saved tenant: a browser-safe profile, credentials held in
 * the OS keychain, and an origin that is validated every time it is used.
 *
 * Callers never see credentials and never assemble a LogClient themselves.
 * Every method that fails throws an Error whose message is fit to show the
 * user: TenantError for problems with the saved tenant, LogApiError for
 * problems reported by the tenant, plain Error for a rejected origin.
 */
class SavedTenants {
  constructor({ tenantRegistry, credentialStore, lookup, LogClientClass = LogClient }) {
    this._registry = tenantRegistry;
    this._credentials = credentialStore;
    this._lookup = lookup;
    this._LogClientClass = LogClientClass;
  }

  /** Browser-safe profiles: { id, name, origin, approvedCustomDomain }. */
  list() {
    return this._registry.list();
  }

  /** { persistent, message } — whether credentials outlive this process. */
  keychainStatus() {
    return this._credentials.isAvailable();
  }

  /**
   * Validate the origin, prove the credentials against the tenant, then save.
   * Nothing is saved unless every step succeeds. Resolves to the new profile.
   */
  async onboard({ name, origin, apiKey, apiSecret, approveCustomDomain = false } = {}) {
    if (!origin || !apiKey || !apiSecret) {
      throw new TenantError('invalid', 'Missing required fields: origin, apiKey, apiSecret');
    }

    const safeOrigin = await this._validate(origin, Boolean(approveCustomDomain));
    const probe = this._client(safeOrigin, { apiKey, apiSecret });
    await this._using(probe, () => probe.testConnection());

    const tenant = this._registry.save({
      name: name || safeOrigin.hostname,
      origin: safeOrigin.origin,
      approvedCustomDomain: safeOrigin.isCustomDomain
    });
    // Never throws: the store falls back to memory when the keychain is unavailable.
    this._credentials.save(tenant.id, { apiKey, apiSecret });
    return tenant;
  }

  /** Remove credentials, then the profile. Throws unknown_tenant if absent. */
  forget(tenantId) {
    if (!this._registry.get(tenantId)) throw new TenantError('unknown_tenant', 'Unknown tenant');
    // Credentials first: a failure here leaves the profile, so forgetting can be retried.
    this._credentials.remove(tenantId);
    if (!this._registry.remove(tenantId)) throw new Error('Unable to remove tenant profile');
  }

  /**
   * Resolve a LogClient for a saved tenant. The caller owns the client and
   * must destroy() it.
   */
  async openClient(tenantId) {
    const tenant = this._registry.get(tenantId);
    if (!tenant) throw new TenantError('unknown_tenant', 'Unknown tenant');

    const credentials = this._credentials.get(tenantId);
    if (!credentials) throw new TenantError('no_credentials', 'No saved credentials for tenant');

    const safeOrigin = await this._validate(tenant.origin, tenant.approvedCustomDomain);
    return this._client(safeOrigin, credentials);
  }

  /** Resolves when the saved tenant still accepts its saved credentials. */
  async checkConnection(tenantId) {
    const client = await this.openClient(tenantId);
    await this._using(client, () => client.testConnection());
  }

  _validate(origin, allowCustomDomain) {
    const options = { allowCustomDomain };
    if (this._lookup) options.lookup = this._lookup;
    return validateAicOrigin(origin, options);
  }

  _client(safeOrigin, { apiKey, apiSecret }) {
    return new this._LogClientClass({ origin: safeOrigin.origin, lookup: safeOrigin.lookup, apiKey, apiSecret });
  }

  async _using(client, use) {
    try {
      return await use();
    } finally {
      client.destroy();
    }
  }
}

module.exports = SavedTenants;
module.exports.TenantError = TenantError;
