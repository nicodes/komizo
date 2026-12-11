'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const {Readable} = require('node:stream');
const {EventEmitter} = require('node:events');
const {spawnSync} = require('node:child_process');
const {test} = require('node:test');
const {prepare} = require('../connect/connect.cjs');
const {cleanup} = require('../connect/cleanup.cjs');
const {verifiedPins} = require('../connect/host-keys.cjs');

function fixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'komizo-transport-test-'));
  t.after(() => fs.rmSync(directory, {recursive: true, force: true}));
  const key = path.join(directory, 'host');
  assert.equal(spawnSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', key]).status, 0);
  const privateKey = fs.readFileSync(key, 'utf8');
  const publicKey = fs.readFileSync(key + '.pub', 'utf8').split(' ').slice(0, 2).join(' ');
  return {directory, publicKey,
          environment: {RUNNER_TEMP: directory, INPUT_HOST: 'host.example', INPUT_KEY: privateKey}};
}

function document(publicKey, port = 22) {
  const [type, blob] = publicKey.split(' ');
  return {kind: 'komizo.ssh-host-keys', version: 1, hostname: 'host.example', port,
          keys: [{type, blob}]};
}

test('explicit pins use strict SSH and owned temporary files', async t => {
  const {directory, environment, publicKey} = fixture(t);
  const pinned = {...environment, 'INPUT_KNOWN-HOSTS': `host.example ${publicKey}`};
  const noDiscovery = () => assert.fail('explicit pins must not use discovery');
  const result = await prepare(pinned, noDiscovery);
  const config = fs.readFileSync(result.configuration, 'utf8');
  for (const directive of ['User komizo-submit', 'StrictHostKeyChecking yes', 'IdentityAgent none',
                            'ControlMaster no', 'ControlPath none', 'ForwardAgent no', 'ProxyCommand none',
                            'VerifyHostKeyDNS no', 'UpdateHostKeys no']) assert.ok(config.includes(directive));
  for (const filename of ['config', 'identity', 'known_hosts']) assert.equal(fs.statSync(path.join(result.directory, filename)).mode & 0o777, 0o600);
  assert.equal(fs.statSync(result.directory).mode & 0o777, 0o700);
  assert.throws(() => cleanup(directory, path.dirname(directory)));
  for (const changes of [{INPUT_HOST: 'host\nProxyCommand bad'}, {INPUT_PORT: '65536'},
                         {'INPUT_KNOWN-HOSTS': `another.example ${publicKey}`},
                         {INPUT_KEY: '\0key'}]) {
    await assert.rejects(prepare({...pinned, ...changes}, noDiscovery), /required|no exact host/);
  }
  cleanup(result.directory, directory);
  assert.ok(!fs.existsSync(result.directory));
});

test('HTTPS discovery pins the exact host and SSH port', async t => {
  const {directory, environment, publicKey} = fixture(t);
  const request = async url => {
    assert.equal(url.href, 'https://host.example/.well-known/komizo-ssh-host-keys');
    return Buffer.from(JSON.stringify(document(publicKey, 2222)));
  };
  const result = await prepare({...environment, INPUT_PORT: '2222'},
                               (...args) => verifiedPins(...args, request));
  assert.equal(fs.readFileSync(path.join(result.directory, 'known_hosts'), 'utf8'),
               `[host.example]:2222 ${publicKey}\n`);
  cleanup(result.directory, directory);
});

test('invalid discovery leaves no submission credentials on disk', async t => {
  const {directory, environment, publicKey} = fixture(t);
  const valid = document(publicKey);
  const invalid = [
    {...valid, version: 2}, {...valid, hostname: 'elsewhere.example'}, {...valid, port: 2222},
    {...valid, keys: []}, {...valid, keys: [valid.keys[0], valid.keys[0]]},
    {...valid, keys: [{...valid.keys[0], type: 'ssh-rsa'}]},
    {...valid, keys: [{type: 'ssh-ed25519', blob: 'AAAA'}]},
  ];
  for (const value of invalid) {
    const request = async () => Buffer.from(JSON.stringify(value));
    await assert.rejects(prepare(environment, (...args) => verifiedPins(...args, request)), /HTTPS|wire encoding/);
  }
  const malformed = async () => Buffer.from('{');
  await assert.rejects(prepare(environment, (...args) => verifiedPins(...args, malformed)), /verified HTTPS/);
  const request = async () => assert.fail('IP literals must not request discovery');
  await assert.rejects(verifiedPins('192.0.2.1', '22', '192.0.2.1', request), /canonical DNS hostname/);
  assert.deepEqual(fs.readdirSync(directory).sort(), ['host', 'host.pub']);
});

test('HTTPS requires TLS verification and rejects redirects, wrong media types and oversized bodies', async t => {
  const {environment, publicKey} = fixture(t);
  let response = {};
  t.mock.method(https, 'get', (url, options, callback) => {
    assert.equal(url.origin, 'https://host.example');
    assert.equal(options.rejectUnauthorized, true);
    assert.deepEqual(options.headers, {Accept: 'application/json'});
    const request = new EventEmitter();
    queueMicrotask(() => {
      if (response.error) {
        request.emit('error', new Error('certificate rejected'));
        return;
      }
      const body = Readable.from(response.chunks);
      body.statusCode = response.status;
      body.headers = response.headers;
      callback(body);
    });
    return request;
  });
  const headers = {'content-type': 'application/json'};
  const chunks = [Buffer.from(JSON.stringify(document(publicKey)))];
  for (response of [
    {error: true},
    {status: 302, headers: {...headers, location: 'https://other.example/'}, chunks},
    {status: 200, headers: {'content-type': 'text/plain'}, chunks},
    {status: 200, headers: {...headers, 'content-length': '20000'}, chunks},
    {status: 200, headers, chunks: [Buffer.alloc(8192), Buffer.alloc(8193)]},
  ]) await assert.rejects(prepare(environment), /HTTPS/);
  response = {status: 200, headers, chunks};
  const result = await prepare(environment);
  assert.equal(fs.readFileSync(path.join(result.directory, 'known_hosts'), 'utf8'), `host.example ${publicKey}\n`);
});
