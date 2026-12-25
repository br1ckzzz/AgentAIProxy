'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const extDir = path.resolve(__dirname, '..', 'browser-extension');
const hook = require(path.join(extDir, 'unlock-hook.js'));

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (error) {
    failed++;
    console.error(`  FAIL  ${name}\n        ${error.stack || error.message}`);
  }
}

function buildFlowBatch(payload, { unit = 'bytes', delta = 0, rpcId = 'cPZSdc' } = {}) {
  const envelope = [['wrb.fr', rpcId, JSON.stringify(payload), null, null, null, 'generic']];
  const line = JSON.stringify(envelope);
  const measured = unit === 'bytes' ? Buffer.byteLength(line, 'utf8') : line.length;
  return `)]}'\n\n${measured + delta}\n${line}\n25\n[["di",12]]\n`;
}

function makeFlowPayload(flagValue, flagIndex = 30) {
  const arr = Array(35).fill('x');
  arr[flagIndex] = flagValue;
  return arr;
}

console.log('Running AgentAIProxy browser-extension tests...\n');

test('Manifest includes scripting permission, unlock host_permissions, and content_scripts', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
  assert.ok(manifest.permissions.includes('scripting'));
  assert.ok(manifest.permissions.includes('proxy'));
  assert.deepEqual(manifest.host_permissions, [
    'http://127.0.0.1/*',
    'https://flow.google.com/*',
    'https://flowmusic.app/*',
    'https://www.flowmusic.app/*',
    'https://aistudio.google.com/*',
  ]);
  assert.equal(manifest.content_scripts[0].js[0], 'unlock-status.js');
});

test('All browser-extension JS files have valid syntax', () => {
  for (const file of ['background.js', 'popup.js', 'unlock-hook.js', 'unlock-status.js']) {
    const code = fs.readFileSync(path.join(extDir, file), 'utf8');
    assert.doesNotThrow(() => new vm.Script(code, { filename: file }), `Syntax error in ${file}`);
  }
});

test('Temporary full-browser mode enforces 15-minute TTL and resets on browser startup', () => {
  const bg = fs.readFileSync(path.join(extDir, 'background.js'), 'utf8');
  assert.ok(bg.includes('FULL_PROXY_TTL_MS = 15 * 60 * 1000'));
  assert.ok(bg.includes('fullProxyExpiresAt'));
  assert.ok(bg.includes('chrome.runtime.onStartup.addListener'));
  assert.ok(bg.includes('bridgeMode.paused && wantFull'));
  assert.ok(bg.includes('/proxy.pac?probe=1&fallback=1'));
});

test('Flow: patches cPZSdc flag and recalculates chunk prefix', () => {
  const raw = buildFlowBatch(makeFlowPayload(false, 30), { unit: 'bytes', delta: 1 });
  const result = hook.patch(raw);
  assert.equal(result.patched, 1);
  assert.equal(result.before, false);
  const lines = result.body.split('\n');
  assert.equal(JSON.parse(JSON.parse(lines[3])[0][2])[30], true);
  assert.equal(Number(lines[2]), Buffer.byteLength(lines[3], 'utf8') + 1);
});

test('Flow Music: patches props.initialProps.ssr.country and /__api/* flags', () => {
  const nextData = {
    props: { initialProps: { ssr: { country: 'RU', isMobile: false } } },
  };
  const r1 = hook.patchFlowMusicNextData(nextData);
  assert.equal(r1.patched, 1);
  assert.equal(nextData.props.initialProps.ssr.country, 'US');

  const r2 = hook.patchFlowMusicApiResponse(
    '/__api/users/me',
    JSON.stringify({ is_in_restricted_remix_region: true }),
  );
  assert.equal(r2.patched, 1);
  assert.equal(JSON.parse(r2.body).is_in_restricted_remix_region, false);
});

test('AI Studio: patches GetLoggingContext 403 and flags downstream AppletService 403', () => {
  const lcUrl =
    'https://alkalimakersuite-pa.clients6.google.com/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GetLoggingContext';
  const r1 = hook.patchAiStudioResponse(lcUrl, 403, '[7,"Region not supported."]');
  assert.equal(r1.action, 'patch');
  assert.equal(r1.status, 200);
  assert.equal(r1.body, hook.AISTUDIO_LOGGING_CONTEXT_BODY);

  const appletUrl =
    'https://alkalimakersuite-pa.clients6.google.com/$rpc/google.internal.alkali.applications.makersuite.v1.applets.AppletService/ListBundledApplications';
  const r2 = hook.patchAiStudioResponse(appletUrl, 403, '[7,"Permission denied."]');
  assert.equal(r2.action, 'server-blocked');
  assert.equal(r2.method, 'ListBundledApplications');
});

test('Runtime (Flow Music): patches #__NEXT_DATA__ synchronously via Document.prototype.getElementById', () => {
  const hookCode = fs.readFileSync(path.join(extDir, 'unlock-hook.js'), 'utf8');
  const nextScript = {
    id: '__NEXT_DATA__',
    textContent: JSON.stringify({ props: { initialProps: { ssr: { country: 'RU' } } } }),
  };
  class MockDoc {
    constructor() {
      this.readyState = 'loading';
      this.documentElement = {};
    }
    getElementById(id) {
      return id === '__NEXT_DATA__' ? nextScript : null;
    }
    addEventListener() {}
  }
  class MockXHR {
    open() {}
    setRequestHeader() {}
    send() {}
    get responseText() {
      return '';
    }
    get response() {
      return '';
    }
  }
  const sandbox = {
    URL,
    Headers,
    Response,
    Request,
    TextEncoder,
    TextDecoder,
    console: { info() {}, warn() {}, error() {} },
    location: { origin: 'https://www.flowmusic.app', href: 'https://www.flowmusic.app/' },
    XMLHttpRequest: MockXHR,
    Document: MockDoc,
    document: new MockDoc(),
    CustomEvent: class {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    fetch: async () => new Response('', { status: 200 }),
    addEventListener() {},
    dispatchEvent() {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(hookCode, sandbox, { filename: 'unlock-hook.js' });

  const el = sandbox.document.getElementById('__NEXT_DATA__');
  assert.equal(JSON.parse(el.textContent).props.initialProps.ssr.country, 'US');
  assert.equal(sandbox.__aapUnlockDiagnostic.state, hook.STATE.applied);
});

console.log(`\nResult: ${passed} passed, ${failed} failed.`);
if (failed > 0) process.exit(1);
