// vault/server.js
// Express-based Vault with in-memory store + transparency log.
// Generates Ed25519 keypair on first run and stores to vault/keys/vault_key.json

const fs = require('fs');
const path = require('path');
const express = require('express');
const sodium = require('libsodium-wrappers-sumo');
const { canonicalStringify } = require('../common/helpers');

const VAULT_PORT = process.env.VAULT_PORT || 3000;
const KEYS_PATH = path.join(__dirname, 'keys', 'vault_key.json');

// In-memory store
const bindings = new Map(); // domain -> latest binding object (with sigs)
const log = []; // append-only log entries

async function ensureKeys() {
  await sodium.ready;
  if (!fs.existsSync(KEYS_PATH)) {
    const kp = sodium.crypto_sign_keypair(); // Ed25519
    const obj = {
      ed25519_public: Buffer.from(kp.publicKey).toString('base64'),
      ed25519_secret: Buffer.from(kp.privateKey).toString('base64'),
      created_at: Date.now(),
    };
    fs.mkdirSync(path.dirname(KEYS_PATH), { recursive: true });
    fs.writeFileSync(KEYS_PATH, JSON.stringify(obj, null, 2));
    console.log('[Vault] Generated new Ed25519 keypair at', KEYS_PATH);
  }
  const json = JSON.parse(fs.readFileSync(KEYS_PATH, 'utf8'));
  return {
    publicKey: Buffer.from(json.ed25519_public, 'base64'),
    privateKey: Buffer.from(json.ed25519_secret, 'base64'),
  };
}

function vaultSign(privateKey, payloadObj) {
  const msg = Buffer.from(canonicalStringify(payloadObj));
  const sig = sodium.crypto_sign_detached(msg, privateKey);
  return Buffer.from(sig).toString('base64');
}

function verifyServerSig(server_pub_ed25519_b64, payloadObj, sig_b64) {
  const msg = Buffer.from(canonicalStringify(payloadObj));
  const pk = Buffer.from(server_pub_ed25519_b64, 'base64');
  const sig = Buffer.from(sig_b64, 'base64');
  return sodium.crypto_sign_verify_detached(sig, msg, pk);
}

(async () => {
  await sodium.ready;
  const keys = await ensureKeys();

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Health
  app.get('/health', (req, res) => res.json({ ok: true }));

  // Publish vault public key for demo convenience (in prod, distribute out-of-band)
  app.get('/vault_pub', (req, res) => {
    res.json({
      ed25519_public: Buffer.from(keys.publicKey).toString('base64'),
    });
  });

  /**
   * POST /register
   * Body: {
   *   domain, spki_pin, ephemeral_pub, server_random, signing_pub, sig_server, valid_until, policy
   * }
   * - Verify server signature over canonical_server_binding = { domain, ephemeral_pub, server_random, valid_until, algorithm: "X25519" }
   * - If ok, compute vault_sig over canonical_vault_binding = { domain, spki_pin, ephemeral_pub, server_random, signing_pub, valid_until, policy }
   * - Store and log
   */
  app.post('/register', (req, res) => {
    const {
      domain, spki_pin, ephemeral_pub, server_random,
      signing_pub, sig_server, valid_until, policy,
    } = req.body || {};

    if (!domain || !spki_pin || !ephemeral_pub || !server_random || !signing_pub || !sig_server || !valid_until) {
      return res.status(400).json({ error: 'missing fields' });
    }
    // Verify server signature
    const canonical_server_binding = {
      algorithm: 'X25519',
      domain,
      ephemeral_pub,
      server_random,
      valid_until,
    };
    const ok = verifyServerSig(signing_pub, canonical_server_binding, sig_server);
    if (!ok) {
      return res.status(400).json({ error: 'invalid server signature' });
    }

    const canonical_vault_binding = {
      domain, spki_pin, ephemeral_pub, server_random, signing_pub, valid_until, policy: policy || {},
    };
    const vault_sig = vaultSign(keys.privateKey, canonical_vault_binding);

    const record = {
      ...canonical_vault_binding,
      sig_server, // include original for clients that want to re-check
      vault_sig,
      log_index: log.length,
      created_at: Date.now(),
    };
    bindings.set(domain, record);
    log.push({ index: record.log_index, binding: record });
    console.log('[Vault] Registered binding for', domain, 'log_index=', record.log_index);
    return res.json(record);
  });

  // GET /binding/:domain
  app.get('/binding/:domain', (req, res) => {
    const b = bindings.get(req.params.domain);
    if (!b) return res.status(404).json({ error: 'not found' });
    res.json(b);
  });

  // GET /log/:start
  app.get('/log/:start', (req, res) => {
    const start = parseInt(req.params.start, 10) || 0;
    if (start < 0 || start >= log.length) return res.json([]);
    res.json(log.slice(start));
  });

  app.listen(VAULT_PORT, () => {
    console.log(`[Vault] Listening on http://127.0.0.1:${VAULT_PORT}`);
    console.log(`[Vault] Vault public key saved at ${KEYS_PATH}`);
  });
})().catch(err => {
  console.error('Vault fatal error:', err);
  process.exit(1);
});
