import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditAuthRequest,
  auditCallback,
  auditDiscoveryMetadata,
  auditEndpointUrl,
  auditRedirectUri,
  auditTokenRequest,
  createOAuthPolicy,
  createPkcePair,
  generateState,
  neutralizeTerminal,
  verifyState
} from '../src/index.mjs';

const ISSUER = 'https://issuer.example.com';
const REDIRECT = 'https://app.example/cb';
const STATE = generateState();
const PAIR = createPkcePair();

function encode(values) {
  return new URLSearchParams(values).toString();
}

function codes(result) {
  return result.findings.map((finding) => finding.code.slice('OAUTHCAGE_'.length));
}

const CALLBACK = { code: 'abcdefghijklmnop1234', state: STATE, iss: ISSUER };
const CALLBACK_OPTIONS = { expectedState: STATE, expectedIssuer: ISSUER };
const TOKEN = { grant_type: 'authorization_code', code: 'abcdefghijklmnop1234', redirect_uri: REDIRECT, code_verifier: PAIR.verifier, client_id: 'client' };
const TOKEN_OPTIONS = { registeredRedirectUris: [REDIRECT], expectedCodeChallenge: PAIR.challenge };
const AUTH = { response_type: 'code', client_id: 'client', redirect_uri: REDIRECT, state: STATE, code_challenge: PAIR.challenge, code_challenge_method: 'S256' };

for (const host of ['a.1.b.example.com', 'login.0x1f.eu.example.com', 'a.1.example.com.', 'b\u00fccher.example']) {
  test('ordinary DNS name passes ' + host, () => {
    assert.deepEqual(codes(auditEndpointUrl('https://' + host + '/jwks')), []);
    const uri = 'https://' + host + '/cb';
    assert.equal(auditRedirectUri(uri, [uri]).ok, true);
  });
}

for (const host of ['\uff11\uff12\uff17.0.0.1', '\u246f\u2468.254.169.254', '127.0.0x.1', '0x.0x.0x.0x', '1.2.3.4.5', 'foo.1', '127.0.0.1.']) {
  test('host that URL parsers read as IPv4 is refused ' + JSON.stringify(host), () => {
    assert.ok(codes(auditEndpointUrl('https://' + host + '/jwks')).includes('ENDPOINT_IP_OBFUSCATED'));
    const uri = 'https://' + host + '/cb';
    assert.equal(auditRedirectUri(uri, [uri]).ok, false);
  });
}

for (const host of ['foo.\uff49nternal', 'a.b\u3002internal', 'foo.\uff4cocalhost']) {
  test('internal name is refused after IDNA mapping ' + JSON.stringify(host), () => {
    assert.ok(codes(auditEndpointUrl('https://' + host + '/jwks')).includes('ENDPOINT_INTERNAL_HOST'));
  });
}

for (const host of ['[3fff::1]', '192.88.99.1']) {
  test('special purpose range is refused ' + host, () => {
    assert.deepEqual(codes(auditEndpointUrl('https://' + host + '/jwks')), ['ENDPOINT_IP_NOT_PUBLIC']);
  });
}

test('the Arabic letter mark is a bidi control everywhere', () => {
  for (const uri of ['https://app.example/a\u061cb', 'https://app.example/a%D8%9Cb', 'https://app.example/cb?x=%D8%9C']) {
    assert.ok(codes(auditRedirectUri(uri, [uri])).includes('BIDI_CONTROL'), uri);
  }
  assert.ok(codes(auditCallback(encode({ ...CALLBACK, extra: 'a\u061cb' }), CALLBACK_OPTIONS)).includes('BIDI_CONTROL'));
  assert.equal(neutralizeTerminal('a\u061cb').includes('\u061c'), false);
});

for (const value of [undefined, null, 5]) {
  test('a supplied expected value that is not a string fails closed ' + String(value), () => {
    assert.ok(codes(auditCallback(encode(CALLBACK), { ...CALLBACK_OPTIONS, expectedState: value })).includes('STATE_MISMATCH'));
    const policy = createOAuthPolicy('strict', { requireIssuerInCallback: false });
    assert.ok(codes(auditCallback(encode(CALLBACK), { ...CALLBACK_OPTIONS, expectedIssuer: value, policy })).includes('ISSUER_EXPECTED_REQUIRED'));
    assert.ok(codes(auditTokenRequest(encode(TOKEN), { ...TOKEN_OPTIONS, expectedCodeChallenge: value })).includes('PKCE_INVALID_CHALLENGE'));
  });
}

test('a stored challenge requires a verifier even when the policy does not', () => {
  const { code_verifier: omitted, ...withoutVerifier } = TOKEN;
  assert.equal(typeof omitted, 'string');
  const policy = createOAuthPolicy('strict', { requirePkce: false });
  assert.ok(codes(auditTokenRequest(encode(withoutVerifier), { ...TOKEN_OPTIONS, policy })).includes('PKCE_REQUIRED'));
  const { expectedCodeChallenge: unused, ...noChallenge } = TOKEN_OPTIONS;
  assert.equal(typeof unused, 'string');
  assert.equal(auditTokenRequest(encode(withoutVerifier), { ...noChallenge, policy }).ok, true);
});

test('scope options of the wrong type are refused', () => {
  const query = encode({ ...CALLBACK, scope: 'openid admin' });
  for (const option of [{ requestedScope: ['openid'] }, { expectedScope: null }, { allowedScopes: 'openid' }, { deniedScopes: 'admin' }]) {
    assert.throws(() => auditCallback(query, { ...CALLBACK_OPTIONS, ...option }), { code: 'OAUTHCAGE_INVALID_OPTIONS' });
  }
});

test('duplicates are found when a parameter value holds a question mark', () => {
  assert.ok(codes(auditCallback('code=otherotherother1234&x=?y=1&' + encode(CALLBACK), CALLBACK_OPTIONS)).includes('DUPLICATE_PARAMETER'));
  assert.ok(codes(auditTokenRequest('code=otherotherother1234&x=?y=1&' + encode(TOKEN), TOKEN_OPTIONS)).includes('DUPLICATE_PARAMETER'));
  assert.ok(codes(auditTokenRequest('a:=1&client_secret=x&x=?y=1&' + encode(TOKEN), { ...TOKEN_OPTIONS, policy: 'spa' })).includes('CLIENT_SECRET_DENIED'));
});

test('token request body with a raw question mark in a value is read whole', () => {
  const redirect = REDIRECT + '?tenant=a';
  const { redirect_uri: omitted, ...rest } = TOKEN;
  assert.equal(omitted, REDIRECT);
  assert.deepEqual(codes(auditTokenRequest(encode(rest) + '&redirect_uri=' + redirect, { ...TOKEN_OPTIONS, registeredRedirectUris: [redirect] })), []);
});

test('callback forms used by servers and native apps are read', () => {
  for (const base of ['', '?', '/cb?', 'cb?', REDIRECT + '?', 'https://app.example/a=b?', 'com.example.app:/cb?']) {
    assert.deepEqual(codes(auditCallback(base + encode(CALLBACK), CALLBACK_OPTIONS)), [], base);
  }
});

test('Referer secrets are found whatever their value looks like', () => {
  for (const value of ['a'.repeat(5000), 'a%00b', '%FF', '']) {
    const referer = 'https://a.example/?access_token=' + value;
    assert.deepEqual(codes(auditCallback(encode(CALLBACK), { ...CALLBACK_OPTIONS, referer })), ['SECRET_IN_REFERER'], value.slice(0, 10));
  }
  assert.deepEqual(codes(auditCallback(encode(CALLBACK), { ...CALLBACK_OPTIONS, referer: 'https://a.example/?q=a%00b' })), []);
});

test('fragment response mode variants are refused', () => {
  const result = auditAuthRequest(encode({ ...AUTH, response_mode: 'fragment.jwt' }), { registeredRedirectUris: [REDIRECT] });
  assert.deepEqual(codes(result), ['RESPONSE_MODE_DENIED']);
});

test('a pushed authorization request needs only client_id and request_uri', () => {
  const values = { client_id: 'client', request_uri: 'urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c' };
  assert.deepEqual(codes(auditAuthRequest(encode(values), { policy: 'confidential' })), []);
  assert.equal(auditAuthRequest(encode(values), { policy: 'strict' }).ok, false);
  assert.equal(auditAuthRequest(encode({ ...values, request_uri: 'https://evil.example/r' }), { policy: 'confidential' }).ok, false);
  assert.ok(codes(auditAuthRequest(encode({ ...values, response_type: 'token' }), { policy: 'confidential' })).includes('IMPLICIT_GRANT_DENIED'));
});

for (const value of ['012345678901234567890123', 'abcdefghijklmnopqrstuvwxyz0123456789', '0123456789abcdef0123456789abcdef', 'zyxwvutsrqponmlkjihgfedcba9876543210']) {
  test('repeated or sequential state is refused ' + value.slice(0, 12), () => {
    assert.throws(() => verifyState(value, value), { code: 'OAUTHCAGE_STATE_PREDICTABLE' });
  });
}

test('random states in common encodings are accepted', () => {
  for (let index = 0; index < 2000; index += 1) {
    const state = generateState();
    const hex = Buffer.from(state, 'base64url').toString('hex').slice(0, 32);
    assert.equal(verifyState(state, state), true);
    assert.equal(verifyState(hex, hex), true);
  }
});

test('direct redirect options keep the rest of a custom policy', () => {
  const policy = createOAuthPolicy('native', { allowLoopbackHttp: false });
  const uri = 'http://127.0.0.1/cb';
  assert.equal(auditRedirectUri(uri, [uri], { policy, maxUriLength: 500 }).ok, false);
});

test('every published backend endpoint is audited', () => {
  const metadata = {
    issuer: ISSUER,
    authorization_endpoint: ISSUER + '/authorize',
    token_endpoint: ISSUER + '/token',
    jwks_uri: ISSUER + '/jwks',
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    id_token_signing_alg_values_supported: ['RS256'],
    code_challenge_methods_supported: ['S256']
  };
  assert.deepEqual(codes(auditDiscoveryMetadata(metadata, { expectedIssuer: ISSUER })), []);
  for (const key of ['registration_endpoint', 'device_authorization_endpoint', 'backchannel_authentication_endpoint']) {
    const result = auditDiscoveryMetadata({ ...metadata, [key]: 'https://127.0.0.1/x' }, { expectedIssuer: ISSUER });
    assert.deepEqual(codes(result), ['ENDPOINT_IP_NOT_PUBLIC'], key);
  }
});

test('CLI refuses a repeated single value option', () => {
  const cli = fileURLToPath(new URL('../bin/oauthcage.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [cli, 'audit-callback', encode(CALLBACK), '--expected-state', 'x', '--expected-state', 'y', '--expected-issuer', ISSUER], { encoding: 'utf8' });
  assert.equal(result.status, 2);
});

test('a custom policy fails when a supplied expected value has nothing to compare', () => {
  const policy = createOAuthPolicy('strict', { requireState: false, requireIssuerInCallback: false, requirePkce: false });
  const callback = encode({ code: CALLBACK.code });
  const { code_verifier: verifier, ...withoutVerifier } = TOKEN;
  const token = (options) => codes(auditTokenRequest(encode(withoutVerifier), { registeredRedirectUris: [REDIRECT], policy, ...options }));
  assert.ok(verifier);
  assert.deepEqual(codes(auditCallback(callback, { policy })), []);
  assert.deepEqual(token({}), []);
  for (const [state, issuer, challenge] of [[undefined, undefined, undefined], [null, null, null], [STATE, ISSUER, PAIR.challenge]]) {
    assert.deepEqual(codes(auditCallback(callback, { policy, expectedState: state })), ['STATE_REQUIRED']);
    assert.deepEqual(codes(auditCallback(callback, { policy, expectedIssuer: issuer })), ['ISSUER_REQUIRED']);
    assert.deepEqual(token({ expectedCodeChallenge: challenge }), ['PKCE_REQUIRED']);
  }
});
