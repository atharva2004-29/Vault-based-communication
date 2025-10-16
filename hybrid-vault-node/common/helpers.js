// common/helpers.js
// Utilities shared by vault, server, and client: canonical JSON, SPKI pin computation.

const crypto = require('crypto');

/**
 * Deterministic JSON stringify with sorted keys (1-level deep; for our canonical payloads).
 * For nested objects, apply recursively.
 */
function sortKeys(obj) {
  if (obj === null || typeof obj !== 'object' || obj instanceof Buffer) return obj;
  if (Array.isArray(obj)) return obj.map(sortKeys);
  const out = {};
  for (const k of Object.keys(obj).sort()) {
    out[k] = sortKeys(obj[k]);
  }
  return out;
}
function canonicalStringify(obj) {
  return JSON.stringify(sortKeys(obj));
}

/**
 * Compute SPKI pin from a DER-encoded SPKI buffer:
 * pin = "sha256/" + base64( SHA256(SPKI_DER) )
 */
function spkiPinFromDer(spkiDer) {
  const hash = crypto.createHash('sha256').update(spkiDer).digest('base64');
  return `sha256/${hash}`;
}

module.exports = {
  canonicalStringify,
  spkiPinFromDer,
};
