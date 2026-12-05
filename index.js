'use strict';

const fs = require('fs');
const net = require('net');
const Agent = require('ssh-agent-js/client');
const {randomBytes, createHash, createHmac, createCipheriv, createDecipheriv, timingSafeEqual} = require('crypto');

const PREFIX = 'ssh-agent-crypt:v3:';
const NAMESPACE = 'ssh-agent-crypt';
const LEGACY = {'ssh-agent-crypt:v2:': {namespace: 'file', fingerprint: true}, 'ssh-agent-crypt:v1:': {namespace: 'file', fingerprint: false}};

function publicKeyFile(selector) {
  if(!selector || !fs.existsSync(selector))
    return null;
  const line = fs.readFileSync(selector, 'utf8').trim();
  const match = /^((?:ssh-|ecdsa-sha2-|sk-)\S+)[ \t]+([A-Za-z0-9+/]+={0,2})(?:\s|$)/.exec(line);
  if(!match)
    throw new Error('Expected an OpenSSH public key file');
  const blob = Buffer.from(match[2], 'base64');
  if(Agent.publicKeyType(blob) !== match[1])
    throw new Error('SSH public key type does not match its blob');
  return blob;
}

function sshString(value) {
  const bytes = Buffer.from(value);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

const KEY_TYPES = ['ssh-rsa', 'ssh-ed25519'];

async function signWithAgent(selector, data, env) {
  const publicKey = publicKeyFile(selector);
  if(!env.SSH_AUTH_SOCK)
    throw new Error('No SSH agent socket (SSH_AUTH_SOCK is not set)');
  const socket = net.connect(env.SSH_AUTH_SOCK);
  const agent = new Agent(socket);
  try {
    const key = await agent.lookupKey(publicKey || selector, {types: KEY_TYPES});
    const rsa = key.type === 'ssh-rsa';
    const {wire} = await agent.sign(key.blob, data, {flags: rsa ? Agent.RSA_SHA2_512 : 0});
    return {key, wire};
  } finally {
    socket.destroy();
  }
}

async function deriveKeys(namespace, salt, selector, {env = process.env} = {}) {
  // Reproduce OpenSSH's SSHSIG envelope, not just the raw agent signature.
  const fields = [sshString(namespace), sshString(''), sshString('sha512')];
  const message = createHash('sha512').update(salt).digest();
  const data = Buffer.concat([Buffer.from('SSHSIG'), ...fields, sshString(message)]);
  const {key, wire} = await signWithAgent(selector, data, env);
  const version = Buffer.from([0, 0, 0, 1]);
  const blob = Buffer.concat([
    Buffer.from('SSHSIG'), version, sshString(key.blob), ...fields, sshString(wire),
  ]);
  const material = createHash('sha512').update(blob).digest('hex');
  return {
    fingerprint: key.fingerprintSHA256,
    enc: createHash('sha256').update('enc:' + material).digest(),
    mac: createHash('sha256').update('mac:' + material).digest(),
  };
}

// A missing key falls back to the environment (same syntax as the CLI
// argument): SSH_AGENT_CRYPT_KEY, then the vauth identity variables. An
// embedded fingerprint still wins when decrypting v2/v3 payloads.
const DEFAULT_KEY_ENV = ['SSH_AGENT_CRYPT_KEY', 'VAUTH_USER_IDENTITY', 'VAUTH_USER_MAIL'];
const defaultKey = (key, {env = process.env} = {}) => key || DEFAULT_KEY_ENV.map(name => env[name]).find(Boolean);

exports.encrypt = async function(input, key, options) {
  key = defaultKey(key, options);
  const salt = randomBytes(32).toString('base64');
  const iv = randomBytes(16);
  const keys = await deriveKeys(NAMESPACE, salt, key, options);
  const cipher = createCipheriv('aes-256-cbc', keys.enc, iv);
  const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]).toString('base64');
  const payload = `${keys.fingerprint}.${salt}.${iv.toString('hex')}.${ciphertext}`;
  const mac = createHmac('sha256', keys.mac).update(PREFIX + payload).digest('hex');
  return `${PREFIX}${payload}.${mac}\n`;
};

// decrypt(input, key, {env}) resolves to the plaintext as a Buffer.
exports.decrypt = async function(input, key, options) {
  const line = input.toString().split('\n')[0].replace(/\r$/, '');
  let selector = key, namespace = NAMESPACE, withFingerprint = true, authenticatedPrefix = PREFIX;
  const prefix = [PREFIX, ...Object.keys(LEGACY)].find(candidate => line.startsWith(candidate));
  if(!prefix)
    throw new Error('Unsupported format header');
  if(LEGACY[prefix])
    ({namespace, fingerprint: withFingerprint} = LEGACY[prefix]), authenticatedPrefix = '';
  const payload = line.slice(prefix.length);
  const parts = payload.split('.');
  if(withFingerprint) {
    const fingerprint = parts.shift();
    if(!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))
      throw new Error('Invalid key fingerprint');
    selector = key || fingerprint;
  }
  if(parts.length !== 4)
    throw new Error('Invalid payload');
  selector = defaultKey(selector, options);
  const [salt, iv, ciphertext, mac] = parts;
  if(!/^[0-9a-fA-F]{64}$/.test(mac))
    throw new Error('Authentication failed');
  const keys = await deriveKeys(namespace, salt, selector, options);
  const authenticated = authenticatedPrefix + payload.slice(0, payload.lastIndexOf('.'));
  const expected = createHmac('sha256', keys.mac).update(authenticated).digest();
  const actual = Buffer.from(mac, 'hex');
  if(actual.length !== expected.length || !timingSafeEqual(actual, expected))
    throw new Error('Authentication failed');
  const decipher = createDecipheriv('aes-256-cbc', keys.enc, Buffer.from(iv, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64')), decipher.final()]);
};
