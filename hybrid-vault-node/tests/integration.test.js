// tests/integration.test.js
const { expect } = require('chai');
const { spawn } = require('child_process');
const path = require('path');

const root = path.resolve(__dirname, '..');

function wait(ms) { return new Promise(r => setTimeout(r, ms)); }

describe('Hybrid Vault demo integration', function() {
  this.timeout(20000);

  let vaultProc, serverProc, clientProc;

  afterEach(() => {
    for (const p of [clientProc, serverProc, vaultProc]) {
      if (p && !p.killed) p.kill('SIGTERM');
    }
  });

  it('runs vault -> server -> client successfully', async () => {
    vaultProc = spawn('node', ['vault/server.js'], { cwd: root, env: process.env });
    vaultProc.stdout.on('data', d => process.stdout.write('[vault] ' + d));
    vaultProc.stderr.on('data', d => process.stderr.write('[vault] ' + d));
    await wait(1500);

    serverProc = spawn('node', ['server/server.js'], { cwd: root, env: process.env });
    serverProc.stdout.on('data', d => process.stdout.write('[server] ' + d));
    serverProc.stderr.on('data', d => process.stderr.write('[server] ' + d));
    await wait(1500);

    clientProc = spawn('node', ['client/client.js'], { cwd: root, env: process.env });
    let output = '';
    clientProc.stdout.on('data', d => { output += d.toString(); process.stdout.write('[client] ' + d); });
    clientProc.stderr.on('data', d => process.stderr.write('[client] ' + d));
    await new Promise((resolve) => clientProc.on('exit', resolve));

    expect(output).to.include('Success. Pin verified');
  });
});
