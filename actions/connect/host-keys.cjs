'use strict';
const https = require('node:https');
const {isIP} = require('node:net');
const {spawnSync} = require('node:child_process');

const maximumBytes = 16 * 1024;
const keyTypes = new Set(['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256',
                          'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521']);

class HostVerificationError extends Error {}

function fetchDocument(url) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, {
      agent: false,
      rejectUnauthorized: true,
      signal: AbortSignal.timeout(10000),
      headers: {Accept: 'application/json'},
    }, async response => {
      try {
        if (response.statusCode !== 200 ||
            response.headers['content-type']?.split(';', 1)[0] !== 'application/json' ||
            Number(response.headers['content-length']) > maximumBytes) {
          throw new HostVerificationError('Invalid HTTPS SSH host key response.');
        }
        let size = 0;
        const chunks = [];
        for await (const chunk of response) {
          size += chunk.length;
          if (size > maximumBytes) throw new HostVerificationError('HTTPS SSH host key response exceeds bounds.');
          chunks.push(chunk);
        }
        resolve(Buffer.concat(chunks, size));
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    request.on('error', reject);
  });
}

function publicKey(key) {
  if (key === null || typeof key !== 'object' || Object.keys(key).length !== 2 ||
      !keyTypes.has(key.type) || typeof key.blob !== 'string' ||
      key.blob.length > 4096 || !/^[A-Za-z0-9+/]+={0,2}$/.test(key.blob) ||
      Buffer.from(key.blob, 'base64').toString('base64') !== key.blob) {
    throw new HostVerificationError('Invalid SSH public key in HTTPS discovery.');
  }
  const bytes = Buffer.from(key.blob, 'base64');
  if (bytes.length <= 4 + key.type.length || bytes.readUInt32BE(0) !== key.type.length ||
      !bytes.subarray(4, 4 + key.type.length).equals(Buffer.from(key.type))) {
    throw new HostVerificationError('SSH public key type differs from its wire encoding.');
  }
  const line = `${key.type} ${key.blob}`;
  const checked = spawnSync('ssh-keygen', ['-l', '-f', '-'], {
    input: line + '\n', stdio: ['pipe', 'ignore', 'ignore'], timeout: 1000,
  });
  if (checked.status !== 0) throw new HostVerificationError('Invalid OpenSSH public key in HTTPS discovery.');
  return line;
}

async function verifiedPins(host, port, lookup, request = fetchDocument) {
  if (host.length > 253 || isIP(host) || !host.includes('.') ||
      !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new HostVerificationError('HTTPS host key discovery requires a canonical DNS hostname.');
  }
  let document;
  try {
    const url = new URL(`https://${host}/.well-known/komizo-ssh-host-keys`);
    if (url.hostname !== host) throw new HostVerificationError('HTTPS discovery hostname is not canonical.');
    const bytes = await request(url);
    document = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
  } catch (error) {
    if (error instanceof HostVerificationError) throw error;
    throw new HostVerificationError('Could not read SSH host keys over verified HTTPS.');
  }
  if (document === null || typeof document !== 'object' || Object.keys(document).length !== 5 ||
      document.kind !== 'komizo.ssh-host-keys' || document.version !== 1 ||
      document.hostname !== host || document.port !== Number(port) ||
      !Array.isArray(document.keys) || !document.keys.length || document.keys.length > 16) {
    throw new HostVerificationError('HTTPS SSH host key document does not match the configured host and port.');
  }
  const keys = document.keys.map(publicKey);
  if (new Set(keys).size !== keys.length) throw new HostVerificationError('Duplicate HTTPS SSH host key.');
  return keys.map(key => `${lookup} ${key}`).join('\n');
}

module.exports = {HostVerificationError, verifiedPins};
