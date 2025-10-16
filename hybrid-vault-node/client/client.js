// client/client.js
// Demo client: loads Vault PubKey, fetches binding, verifies, resolves, connects with TLS and SPKI pin check.

const fs = require('fs');
const path = require('path');
const tls = require('tls');
const dns = require('dns').promises;
const crypto = require('crypto');
const sodium = require('libsodium-wrappers-sumo');
const { canonicalStringify, spkiPinFromDer } = require('../common/helpers');

const VAULT_URL = process.env.VAULT_URL || 'http://127.0.0.1:3000';
const DOMAIN = process.env.DOMAIN || 'api.local';
const SERVER_HOST = process.env.SERVER_HOST || '127.0.0.1';
const SERVER_PORT = Number(process.env.SERVER_PORT || 8443);

// For demo bootstrapping: read vault pubkey from file written by Vault.
const VAULT_PUB_PATH = path.join(__dirname, '..', 'vault', 'keys', 'vault_key.json');

async function loadVaultPubKey() {
  const json = JSON.parse(fs.readFileSync(VAULT_PUB_PATH, 'utf8'));
  return Buffer.from(json.ed25519_public, 'base64');
}

function verifyVaultSig(vault_pub, payloadObj, sig_b64) {
  const msg = Buffer.from(canonicalStringify(payloadObj));
  const sig = Buffer.from(sig_b64, 'base64');
  return sodium.crypto_sign_verify_detached(sig, msg, vault_pub);
}

function verifyServerSig(server_pub_b64, payloadObj, sig_b64) {
  const msg = Buffer.from(canonicalStringify(payloadObj));
  const pk = Buffer.from(server_pub_b64, 'base64');
  const sig = Buffer.from(sig_b64, 'base64');
  return sodium.crypto_sign_verify_detached(sig, msg, pk);
}

function computeSpkiPinFromCertRaw(certRawBuffer) {
  const x509 = new crypto.X509Certificate(certRawBuffer);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  return spkiPinFromDer(spkiDer);
}

(async () => {
  await sodium.ready;

  const vault_pub = await loadVaultPubKey();
  console.log('[Client] Loaded Vault pubkey.');

  // Fetch binding
  const resp = await fetch(`${VAULT_URL}/binding/${encodeURIComponent(DOMAIN)}`);
  if (!resp.ok) throw new Error(`Failed to fetch binding: ${resp.status}`);
  const binding = await resp.json();

  const canonical_vault_binding = {
    domain: binding.domain,
    spki_pin: binding.spki_pin,
    ephemeral_pub: binding.ephemeral_pub,
    server_random: binding.server_random,
    signing_pub: binding.signing_pub,
    valid_until: binding.valid_until,
    policy: binding.policy || {},
  };
  const okVault = verifyVaultSig(vault_pub, canonical_vault_binding, binding.vault_sig);
  if (!okVault) throw new Error('vault_sig verification failed');

  // Optional: verify the original server signature too
  const canonical_server_binding = {
    algorithm: 'X25519',
    domain: binding.domain,
    ephemeral_pub: binding.ephemeral_pub,
    server_random: binding.server_random,
    valid_until: binding.valid_until,
  };
  const okServer = verifyServerSig(binding.signing_pub, canonical_server_binding, binding.sig_server);
  if (!okServer) throw new Error('server sig verification failed');

  // Enforce basic policy
  if ((binding.policy?.min_tls || '1.3') !== '1.3') {
    throw new Error('Policy requires TLS 1.3 in this demo');
  }

  // Resolve domain (demo uses 127.0.0.1)
  let addr = SERVER_HOST;
  if (binding.policy?.allow_dns_resolution) {
    try {
      const records = await dns.lookup(DOMAIN, { all: true });
      if (records.length) addr = records[0].address;
    } catch (e) {
      // ignore DNS errors in demo; use provided host
    }
  }

  // TLS connect with SPKI pin check
  await new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: addr,
      port: SERVER_PORT,
      servername: DOMAIN, // SNI
      minVersion: 'TLSv1.3',
      checkServerIdentity: (hostname, cert) => {
        try {
          const pin = computeSpkiPinFromCertRaw(cert.raw);
          if (pin !== binding.spki_pin) {
            throw new Error(`SPKI pin mismatch: expected ${binding.spki_pin}, got ${pin}`);
          }
          return undefined; // success
        } catch (e) {
          return e;
        }
      }
    }, () => {
      console.log('[Client] TLS connected. Authorized =', socket.authorized);
      socket.write('ping\n');
    });

    socket.on('data', (d) => {
      process.stdout.write('[Client] Received: ' + d.toString());
      if (String(d).includes('pong')) {
        socket.end();
        resolve();
      }
    });
    socket.on('error', reject);
    socket.on('end', () => {});
  });

  console.log('[Client] Success. Pin verified and roundtrip completed.');
})().catch(err => {
  console.error('Client error:', err.message || err);
  process.exit(1);
});
