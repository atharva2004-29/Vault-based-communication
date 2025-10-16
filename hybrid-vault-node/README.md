# Hybrid Vault (No CA) — Node.js Demo

This is a runnable prototype of a **hybrid Vault-based PKI** where **Vault is the single trust anchor** (no external CA).
- **Vault**: signs domain → SPKI pin bindings (and policy). Has a tiny transparency log.
- **Server**: runs TLS with a **self-signed** cert. Registers binding with Vault.
- **Client**: fetches binding from Vault, verifies Vault signature, checks SPKI pin,
  enforces policy, then connects over TLS.

> **Node requirement:** Node.js >= 18.

## Quick start

Open three terminals, from project root:

1) Install deps:
```bash
npm i
```

2) Start Vault:
```bash
npm run start:vault
```
It will print the **Vault public key** path and save it to `vault/keys/vault_key.json`.

3) Start the example TLS Server:
```bash
npm run start:server
```
It will generate a self-signed TLS cert, register its binding with Vault for domain `api.local`,
and start TLS on `127.0.0.1:8443`.

4) Run the Client:
```bash
npm run start:client
```
The client fetches `GET http://127.0.0.1:3000/binding/api.local`, verifies `vault_sig`,
compares the SPKI pin to the server certificate, and performs a TLS 1.3 connection.

## Scripts
- `start:vault` – runs the Vault REST API at `http://127.0.0.1:3000` (HTTP for demo; use TLS+mTLS in prod).
- `start:server` – runs the demo TLS server at `127.0.0.1:8443` and registers with Vault.
- `start:client` – runs the demo client that verifies and connects to the server.
- `test` – runs a simple integration test.

## Notes (Prototype vs Production)
- Vault keys are generated in-process and stored on disk (prototype). In production, use HSM/KMS and mTLS.
- Transparency log is in-memory append-only + monotonic index. Replace with durable storage and a Merkle log.
- Client loads the Vault public key from local file for bootstrapping convenience.
- Policies included are basic (min TLS version, curves, ciphers). Extend as needed.
