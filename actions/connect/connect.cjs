'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {HostVerificationError, verifiedPins} = require('./host-keys.cjs');

function ordinaryDirectory(directory) {
  const absolute = path.resolve(directory);
  for (let current = absolute;; current = path.dirname(current)) {
    const info = fs.lstatSync(current);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('Transport parent must be an ordinary directory');
    if (path.dirname(current) === current) break;
  }
  return absolute;
}
async function prepare(environment, resolvePins = verifiedPins) {
  const host = environment.INPUT_HOST || environment.KOMIZO_SERVER_URL || '';
  const port = environment.INPUT_PORT || '22';
  const key = environment.INPUT_KEY || environment.KOMIZO_DEPLOY_KEY || '';
  const pins = environment['INPUT_KNOWN-HOSTS'] || environment.KOMIZO_KNOWN_HOSTS || '';
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$/.test(host) || host.includes('..') ||
      !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535 ||
      !key || Buffer.byteLength(key) > 65536 || key.includes('\0') ||
      Buffer.byteLength(pins) > 65536 || pins.includes('\0')) throw new Error('A bounded host, private key and valid host pins are required');
  const parent = ordinaryDirectory(environment.RUNNER_TEMP || os.tmpdir());
  if (/[\r\n\0"%\\]/.test(parent)) throw new Error('Transport parent has unsupported characters');
  const lookup = port === '22' ? host : `[${host}]:${port}`;
  const trustedPins = pins || await resolvePins(host, port, lookup);
  const directory = fs.mkdtempSync(path.join(parent, 'komizo-submit-'));
  fs.chmodSync(directory, 0o700);
  const configuration = path.join(directory, 'config');
  try {
    fs.writeFileSync(path.join(directory, 'identity'), key.replace(/\s*$/, '\n'), {mode: 0o600, flag: 'wx'});
    fs.writeFileSync(path.join(directory, 'known_hosts'), trustedPins.replace(/\s*$/, '\n'), {mode: 0o600, flag: 'wx'});
    const checked = spawnSync('ssh-keygen', ['-F', lookup, '-f', path.join(directory, 'known_hosts')],
                              {stdio: 'ignore', timeout: 10000});
    if (checked.status !== 0) throw new Error('Host pins contain no exact host and port entry');
    const text = `Host deploy-target\n  HostName ${host}\n  Port ${port}\n  User komizo-submit\n  IdentityFile "${directory}/identity"\n  UserKnownHostsFile "${directory}/known_hosts"\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  VerifyHostKeyDNS no\n  UpdateHostKeys no\n  IdentitiesOnly yes\n  IdentityAgent none\n  BatchMode yes\n  ControlMaster no\n  ControlPath none\n  ForwardAgent no\n  ForwardX11 no\n  ClearAllForwardings yes\n  PermitLocalCommand no\n  ProxyCommand none\n  ProxyJump none\n  RequestTTY no\n`;
    fs.writeFileSync(configuration, text, {mode: 0o600, flag: 'wx'});
    return {directory, configuration};
  } catch (error) {
    fs.rmSync(directory, {recursive: true, force: true});
    throw error;
  }
}
async function main() {
  let prepared;
  try {
    prepared = await prepare(process.env);
    const {directory, configuration} = prepared;
    fs.appendFileSync(process.env.GITHUB_STATE, `directory=${directory}\n`);
    fs.appendFileSync(process.env.GITHUB_ENV, `KOMIZO_SSH_CONFIG=${configuration}\n`);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `ssh-config=${configuration}\n`);
  } catch (error) {
    if (prepared) fs.rmSync(prepared.directory, {recursive: true, force: true});
    const detail = error instanceof HostVerificationError
      ? error.message : 'Verify the SSH host, private key and host pins.';
    process.stderr.write(`Komizo transport preparation refused. ${detail}\n`);
    process.exitCode = 1;
  }
}
module.exports = {prepare, ordinaryDirectory};
if (require.main === module) main();
