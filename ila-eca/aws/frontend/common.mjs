export const MAX_FILE_BYTES = 2 * 1024 * 1024;

export function base64url(bytes) {
  const text = Array.from(bytes, (value) => String.fromCharCode(value)).join('');
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function challengeFor(verifier, cryptoApi = globalThis.crypto) {
  return base64url(new Uint8Array(await cryptoApi.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
}

export function validateConfig(input, origin) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('CONFIG_INVALID');
  const result = {};
  for (const key of ['apiBaseUrl', 'cognitoDomain', 'redirectUri']) {
    const url = new URL(input[key]);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw new Error('CONFIG_HTTPS_URL_REQUIRED');
    if (key !== 'redirectUri' && url.pathname !== '/') throw new Error('CONFIG_ORIGIN_ONLY_REQUIRED');
    result[key] = key === 'redirectUri' ? url.href : url.origin;
  }
  if (new URL(result.redirectUri).origin !== origin || new URL(result.redirectUri).pathname !== '/') throw new Error('CONFIG_REDIRECT_MISMATCH');
  if (typeof input.clientId !== 'string' || !/^[a-zA-Z0-9]{1,128}$/.test(input.clientId)) throw new Error('CONFIG_CLIENT_ID_INVALID');
  if (input.scope !== 'openid ila-eca/api') throw new Error('CONFIG_SCOPE_INVALID');
  return { ...result, clientId: input.clientId, scope: input.scope };
}

export function parseInput(text) {
  return JSON.parse(text, (_key, value) => {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('INPUT_NONFINITE_JSON');
    return value;
  });
}

export function safeArtifactUrl(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('ARTIFACT_HTTPS_URL_REQUIRED');
  // URLs are produced by authenticated backend presigning; do not render model
  // strings as links. Restrict downloads to S3's us-east-1/AWS HTTPS endpoints.
  if (!/(?:^|\.)s3(?:[.-]us-east-1)?\.amazonaws\.com$/.test(url.hostname)) throw new Error('ARTIFACT_HOST_INVALID');
  return url.href;
}

export function requestIdentity(caseId, body) {
  return JSON.stringify([caseId, body]);
}

export function selectedMaterials(records) {
  return records.map((record) => {
    if (typeof record.material_id !== 'string' || !/^[A-Za-z0-9_.-]+$/.test(record.material_id)
      || typeof record.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(record.sha256)) throw new Error('MATERIAL_DESCRIPTOR_INVALID');
    return { material_id: record.material_id, sha256: record.sha256 };
  });
}
