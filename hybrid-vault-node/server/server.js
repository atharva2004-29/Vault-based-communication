// server/server.js
// Demo TLS server with self-signed cert. Registers binding with Vault.

const fs = require('fs');
const path = require('path');
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');
const forge = require('node-forge');
const sodium = require('libsodium-wrappers-sumo');
const { canonicalStringify, spkiPinFromDer } = require('../common/helpers');

const SERVER_PORT = Number(process.env.SERVER_PORT || 8443);
const SERVER_HOST = process.env.SERVER_HOST || '127.0.0.1';
const VAULT_URL = process.env.VAULT_URL || 'http://127.0.0.1:3000';
const DOMAIN = process.env.DOMAIN || 'api.local';

const KEYS_DIR = path.join(__dirname, 'keys');
const SERVER_KEYS = path.join(KEYS_DIR, 'server_keys.json');
const CERT_PEM = path.join(KEYS_DIR, 'server_cert.pem');
const KEY_PEM = path.join(KEYS_DIR, 'server_key.pem');

async function ensureServerSigningKeys() {
  await sodium.ready;
  fs.mkdirSync(KEYS_DIR, { recursive: true });
  if (fs.existsSync(SERVER_KEYS)) {
    const json = JSON.parse(fs.readFileSync(SERVER_KEYS, 'utf8'));
    return {
      ed_priv: Buffer.from(json.ed25519_secret, 'base64'),
      ed_pub: Buffer.from(json.ed25519_public, 'base64'),
    };
  }
  const kp = sodium.crypto_sign_keypair();
  const json = {
    ed25519_public: Buffer.from(kp.publicKey).toString('base64'),
    ed25519_secret: Buffer.from(kp.privateKey).toString('base64'),
    created_at: Date.now(),
  };
  fs.writeFileSync(SERVER_KEYS, JSON.stringify(json, null, 2));
  console.log('[Server] Generated Ed25519 signing keypair.');
  return { ed_priv: kp.privateKey, ed_pub: kp.publicKey };
}

function generateSelfSignedCert() {
  // Generate RSA 2048 key for TLS (for demo). Could use EC P-256 as well.
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = String(Math.floor(Math.random() * 1e16));
  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 60000);
  cert.validity.notAfter = new Date(now.getTime() + 365*24*60*60*1000);
  const attrs = [
    { name: 'commonName', value: DOMAIN },
    { name: 'organizationName', value: 'Demo Hybrid Vault Server' },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames: [{ type: 2, value: DOMAIN }] }, // DNS
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const certPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(keys.privateKey);
  return { certPem, keyPem };
}

function getSpkiDerFromCertPem(certPem) {
  // Use Node's X509Certificate to export SPKI DER.
  const x509 = new crypto.X509Certificate(certPem);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  return spkiDer;
}

async function registerWithVault({ spki_pin, signing_pub_b64, ed_priv, ed_pub }) {
  await sodium.ready;
  // Ephemeral X25519 and server_random
  const eph = sodium.crypto_kx_keypair(); // X25519
  const ephemeral_pub_b64 = Buffer.from(eph.publicKey).toString('base64');
  const server_random = crypto.randomBytes(32).toString('hex');
  const valid_until = Math.floor(Date.now() / 1000) + 60 * 60; // 1 hour

  const canonical_server_binding = {
    algorithm: 'X25519',
    domain: DOMAIN,
    ephemeral_pub: ephemeral_pub_b64,
    server_random,
    valid_until,
  };
  const msg = Buffer.from(canonicalStringify(canonical_server_binding));
  const sig_server_b64 = Buffer.from(sodium.crypto_sign_detached(msg, ed_priv)).toString('base64');

  const policy = {
    min_tls: "1.3",
    allowed_curves: ["x25519"],
    allowed_ciphers: ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
    allow_dns_resolution: true,
    mtls_required: false,
  };

  // Use global fetch (Node >=18)
  const resp = await fetch(`${VAULT_URL}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      domain: DOMAIN,
      spki_pin,
      ephemeral_pub: ephemeral_pub_b64,
      server_random,
      signing_pub: signing_pub_b64,
      sig_server: sig_server_b64,
      valid_until,
      policy,
    }),
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Vault register failed: ${resp.status} ${text}`);
  }
  const data = await resp.json();
  console.log('[Server] Registered with Vault:', data);
}

(async () => {
  await sodium.ready;
  const { ed_priv, ed_pub } = await ensureServerSigningKeys();

  // Generate (or reuse) TLS cert
  fs.mkdirSync(path.dirname(CERT_PEM), { recursive: true });
  let certPem, keyPem;
  if (fs.existsSync(CERT_PEM) && fs.existsSync(KEY_PEM)) {
    certPem = fs.readFileSync(CERT_PEM, 'utf8');
    keyPem  = fs.readFileSync(KEY_PEM, 'utf8');
  } else {
    const gen = generateSelfSignedCert();
    certPem = gen.certPem;
    keyPem  = gen.keyPem;
    fs.writeFileSync(CERT_PEM, certPem);
    fs.writeFileSync(KEY_PEM, keyPem);
    console.log('[Server] Wrote self-signed TLS cert and key.');
  }

  // Compute SPKI pin
  const spkiDer = getSpkiDerFromCertPem(certPem);
  const spki_pin = spkiPinFromDer(spkiDer);
  const signing_pub_b64 = Buffer.from(ed_pub).toString('base64');

  // Register with Vault
  await registerWithVault({ spki_pin, signing_pub_b64, ed_priv, ed_pub });

  // Start TLS server
  const server = tls.createServer({
    key: keyPem,
    cert: certPem,
    minVersion: 'TLSv1.3',
    requestCert: false,
  }, (socket) => {
    socket.write('hello from secure server\n');
    socket.setEncoding('utf8');
    socket.on('data', (d) => {
      if (String(d).trim() === 'ping') {
        socket.write('pong\n');
      } else {
        socket.write(`you said: ${String(d).trim()}\n`);
      }
    });
  });

  server.listen(SERVER_PORT, SERVER_HOST, () => {
    console.log(`[Server] TLS listening on ${SERVER_HOST}:${SERVER_PORT} for ${DOMAIN}`);
  });
})().catch(err => {
  console.error('Server fatal error:', err);
  process.exit(1);
});
