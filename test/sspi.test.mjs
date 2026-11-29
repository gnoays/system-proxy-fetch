
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { negotiateAuth } from '../dist/auth.mjs';

const KERBEROS = 'kerberos';
const required = process.env.SYSTEM_PROXY_FETCH_SSPI === '1';
let skip = false;
if (process.platform !== 'win32') {
  skip = 'SSPI is Windows only';
} else {
  try {
    await import(KERBEROS);
  } catch (error) {
    if (required) throw new Error('SYSTEM_PROXY_FETCH_SSPI=1 but the kerberos package does not load', { cause: error });
    skip = 'the kerberos package is not installed';
  }
}

const NTLMSSP = Buffer.from('NTLMSSP\0', 'latin1');
const PROXY = new URL('http://proxy.invalid:3128');

async function firstToken(mechanism) {
  const session = negotiateAuth({ mechanism }).start(PROXY);
  let value;
  try {
    value = await session.respond(['Negotiate'], true);
  } catch (error) {
    return { error };
  }
  return value === undefined ? { none: true } : { token: Buffer.from(value.replace(/^Negotiate\s+/, ''), 'base64') };
}

const describe = ({ token, error }) =>
  token ? `token ${token.subarray(0, 48).toString('hex')}` : error ? `error ${error.message}` : 'no token';

const SSPI_ERROR = /^Negotiate as HTTP\/proxy\.invalid failed: /;

test('SSPI: SPNEGO on a machine with no domain carries NTLM', { skip }, async () => {
  const result = await firstToken('spnego');
  assert.ok(result.token?.includes(NTLMSSP), `expected NTLM inside SPNEGO, got ${describe(result)}`);
});

test("SSPI: mechanism 'kerberos' lets no NTLM out", { skip }, async () => {
  const result = await firstToken('kerberos');
  if (result.error) assert.match(result.error.message, SSPI_ERROR);
  assert.ok(!result.token?.includes(NTLMSSP), `NTLM left under 'kerberos': ${describe(result)}`);
  console.log(`'kerberos' on a machine with no domain: ${describe(result)}`);
});
