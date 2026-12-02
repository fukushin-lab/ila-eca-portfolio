import { base64url, challengeFor } from './common.mjs';

const PKCE_KEY = 'ila-eca-pkce-v1';
const PKCE_LIFETIME_MS = 10 * 60 * 1000;

export class CognitoSession {
  constructor(config, { storage = sessionStorage, cryptoApi = crypto, fetcher = globalThis.fetch.bind(globalThis),
    locationApi = location, historyApi = history, clock = () => Date.now() } = {}) {
    this.config = config;
    this.storage = storage;
    this.crypto = cryptoApi;
    this.fetch = fetcher;
    this.location = locationApi;
    this.history = historyApi;
    this.clock = clock;
    this.token = null;
    this.expiresAt = 0;
  }

  random() {
    return base64url(this.crypto.getRandomValues(new Uint8Array(32)));
  }

  async login() {
    const verifier = this.random();
    const state = this.random();
    this.storage.setItem(PKCE_KEY, JSON.stringify({ verifier, state, started: this.clock() }));
    const params = new URLSearchParams({
      response_type: 'code', client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri, scope: this.config.scope,
      state, code_challenge: await challengeFor(verifier, this.crypto), code_challenge_method: 'S256',
    });
    this.location.assign(`${this.config.cognitoDomain}/oauth2/authorize?${params}`);
  }

  async finishLogin() {
    const url = new URL(this.location.href);
    if (!url.searchParams.has('code') && !url.searchParams.has('error')) return false;
    // Clear one-time code/error query before doing anything that could fail.
    this.history.replaceState(null, '', this.config.redirectUri);
    const recordText = this.storage.getItem(PKCE_KEY);
    this.storage.removeItem(PKCE_KEY);
    let record;
    try { record = JSON.parse(recordText); } catch { throw new Error('AUTH_SESSION_MISSING'); }
    if (!record || typeof record.verifier !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(record.verifier)
      || !record.state || url.searchParams.get('state') !== record.state
      || typeof record.started !== 'number' || this.clock() - record.started > PKCE_LIFETIME_MS
      || this.clock() < record.started) throw new Error('AUTH_STATE_INVALID_OR_EXPIRED');
    if (url.searchParams.has('error')) throw new Error('AUTH_PROVIDER_DENIED');
    const codes = url.searchParams.getAll('code');
    if (codes.length !== 1 || !codes[0] || url.searchParams.getAll('state').length !== 1) throw new Error('AUTH_CODE_INVALID');
    const res = await this.fetch(`${this.config.cognitoDomain}/oauth2/token`, {
      method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id: this.config.clientId,
        redirect_uri: this.config.redirectUri, code: codes[0], code_verifier: record.verifier }),
    });
    if (!res.ok) throw new Error('AUTH_CODE_EXCHANGE_FAILED');
    const result = await res.json();
    if (result.token_type?.toLowerCase() !== 'bearer' || typeof result.access_token !== 'string'
      || !result.access_token || !Number.isInteger(result.expires_in) || result.expires_in <= 0) throw new Error('AUTH_TOKEN_RESPONSE_INVALID');
    // No ID token, refresh token, or access token is written to browser storage.
    this.token = result.access_token;
    this.expiresAt = this.clock() + result.expires_in * 1000;
    return true;
  }

  accessToken() {
    if (!this.token || this.clock() >= this.expiresAt - 30_000) {
      this.clear();
      throw new Error('AUTH_LOGIN_REQUIRED');
    }
    return this.token;
  }

  clear() {
    this.token = null;
    this.expiresAt = 0;
    this.storage.removeItem(PKCE_KEY);
  }

  logout() {
    this.clear();
    const params = new URLSearchParams({ client_id: this.config.clientId, logout_uri: this.config.redirectUri });
    this.location.assign(`${this.config.cognitoDomain}/logout?${params}`);
  }
}
