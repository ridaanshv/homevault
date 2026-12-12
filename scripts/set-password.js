'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { hashPassword } = require('../src/auth');

const MIN_PASSWORD_LEN = 12;

function promptHidden(queryText) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      const rl = readline.createInterface({ input: process.stdin });
      rl.once('line', (line) => {
        rl.close();
        resolve(line.trim());
      });
      return;
    }

    process.stdout.write(queryText);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let value = '';
    function onData(char) {
      const code = char.charCodeAt(0);
      if (char === '\r' || char === '\n' || char === '\u0004') {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener('data', onData);
        process.stdout.write('\n');
        resolve(value);
      } else if (code === 3) {
        stdin.setRawMode(false);
        process.stdout.write('\nCancelled.\n');
        process.exit(1);
      } else if (code === 127 || code === 8) {
        if (value.length > 0) {
          value = value.slice(0, -1);
        }
      } else if (code >= 32) {
        value += char;
      }
    }

    stdin.on('data', onData);
  });
}

function readPipedTwoLines() {
  return new Promise((resolve) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => {
      const lines = data.split(/\r?\n/);
      resolve([lines[0] || '', lines[1] || '']);
    });
  });
}

function upsertEnvValue(envContent, key, newValue) {
  const regex = new RegExp(`^${key}=.*$`, 'm');
  if (regex.test(envContent)) {
    return envContent.replace(regex, `${key}=${newValue}`);
  }
  const suffix = envContent.endsWith('\n') ? '' : '\n';
  return `${envContent}${suffix}${key}=${newValue}\n`;
}

function getEnvValue(envContent, key) {
  const match = envContent.match(new RegExp(`^${key}=(.*)$`, 'm'));
  return match ? match[1].trim() : '';
}

async function main() {
  const rootDir = path.join(__dirname, '..');
  const envPath = path.join(rootDir, '.env');
  const examplePath = path.join(rootDir, '.env.example');

  let firstPassword;
  let secondPassword;

  if (process.stdin.isTTY) {
    firstPassword = await promptHidden('Enter new password (min 12 chars): ');
    secondPassword = await promptHidden('Confirm new password: ');
  } else {
    [firstPassword, secondPassword] = await readPipedTwoLines();
  }

  if (firstPassword.length < MIN_PASSWORD_LEN) {
    console.error(`Error: Password must be at least ${MIN_PASSWORD_LEN} characters long.`);
    process.exit(1);
  }

  if (firstPassword !== secondPassword) {
    console.error('Error: Passwords do not match.');
    process.exit(1);
  }

  const scryptHash = hashPassword(firstPassword);

  let envContent = '';
  if (fs.existsSync(envPath)) {
    envContent = fs.readFileSync(envPath, 'utf8');
  } else if (fs.existsSync(examplePath)) {
    envContent = fs.readFileSync(examplePath, 'utf8');
  }

  envContent = upsertEnvValue(envContent, 'PASSWORD_HASH', scryptHash);

  const existingSecret = getEnvValue(envContent, 'SESSION_SECRET');
  if (!existingSecret || existingSecret.length < 32) {
    const generatedSecret = crypto.randomBytes(32).toString('hex');
    envContent = upsertEnvValue(envContent, 'SESSION_SECRET', generatedSecret);
    console.log('Generated new SESSION_SECRET in .env.');
  }

  fs.writeFileSync(envPath, envContent, { encoding: 'utf8', mode: 0o600 });
  console.log('Password hash updated in .env. All existing device sessions have been invalidated.');
}

main().catch((err) => {
  console.error('Failed to set password:', err.message);
  process.exit(1);
});
