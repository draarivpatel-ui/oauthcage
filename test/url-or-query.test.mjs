import assert from 'node:assert/strict';
import test from 'node:test';
import { auditAuthRequest, auditCallback, generateState } from '../src/index.mjs';

const STATE = generateState();
const ISSUER = 'https://issuer.example';
const QUERY = `code=abcdefghijklmnopqr&state=${STATE}&iss=${encodeURIComponent(ISSUER)}`;
const callback = (text, options = {}) => auditCallback(text, { expectedState: STATE, expectedIssuer: ISSUER, ...options });
const codes = (result) => result.findings.map((finding) => finding.code);

test('a URL without a query is not read as parameters because of an ampersand', () => {
  for (const base of ['javascript:alert(1)//&', ' javascript:alert(1)//&', 'http://evil.example/&', 'https://evil.example&',
    '//evil.example/&', '/\\evil.example/&', '\\\\evil.example&', '/cb&']) {
    assert.equal(callback(base + QUERY).ok, false, base);
  }
});

test('an ampersand in the path does not hide the query', () => {
  for (const base of ['https://app.example/t&c/callback?', '/t&c?', 't&c?']) {
    assert.deepEqual(codes(callback(base + QUERY)), [], base);
    for (const name of ['code', 'access_token', 'refresh_token', 'client_secret']) {
      const result = callback('?' + QUERY, { referer: base + name + '=SECRETSECRET' });
      assert.ok(codes(result).includes('OAUTHCAGE_SECRET_IN_REFERER'), base + name);
    }
  }
  const duplicate = callback('https://app.example/t&c?code=other&' + QUERY);
  assert.ok(codes(duplicate).includes('OAUTHCAGE_DUPLICATE_PARAMETER'));
});

test('a bare query may hold a question mark in a value', () => {
  assert.deepEqual(codes(callback(QUERY + '&x=/a?b=c')), []);
  assert.equal(auditAuthRequest('https://as.example/a&b?response_type=token').ok, false);
});

test('an OAuth parameter in front of the query is refused', () => {
  for (const name of ['access_token', 'refresh_token', 'id_token', 'client_secret', 'code_verifier', 'password', 'access%5Ftoken']) {
    for (const base of ['https://app.example/', '/cb', '//app.example/a;b']) {
      assert.ok(codes(callback(`${base}&${name}=secret?x=1&${QUERY}`)).includes('OAUTHCAGE_SECRET_LEAK'), base + name);
      assert.ok(codes(callback(`${base}&${name}?${QUERY}`)).includes('OAUTHCAGE_SECRET_LEAK'), base + name);
    }
  }
  for (const name of ['code', 'state', 'error', 'iss', 'nonce', 'scope']) {
    assert.ok(codes(callback(`https://app.example/&${name}?${QUERY}`)).includes('OAUTHCAGE_DUPLICATE_PARAMETER'), name);
    assert.ok(codes(callback(`https://app.example/&${name}=other?x=1&${QUERY}`)).includes('OAUTHCAGE_DUPLICATE_PARAMETER'), name);
  }
  assert.deepEqual(codes(callback(`https://app.example/a&b=c/callback?${QUERY}`)), []);
  assert.deepEqual(codes(callback(`https://app.example/a&state-of-art/code&more/callback?${QUERY}`)), []);
});
