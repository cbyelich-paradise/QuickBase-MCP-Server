/**
 * Tests for secret masking of Pipelines relay output.
 *
 * Every credential below is made up. Each fixture is shaped like what the
 * Pipelines endpoints return (YAML export, designer tree, step config,
 * activity log) so the masking is exercised offline, without the relay.
 */
import axios from 'axios';
import {
  REDACTED,
  RedactingRelayTransport,
  isSecretName,
  redactSecrets,
  redactSecretsInText,
  withSecretRedaction,
} from '../src/utils/secretRedaction';
import { QuickBaseClient } from '../src/quickbase/client';
import type { RelayResult, RelayTransport } from '../src/relay/types';
import { RelayError } from '../src/relay/errors';
import { ErrorCode } from '@modelcontextprotocol/sdk/types.js';

jest.mock('axios');
const mockedAxios = axios as jest.Mocked<typeof axios>;

const FAKE_KEY = 'FAKEkey0123456789abcdefFAKE';
const FAKE_TOKEN = 'faketoken_0123456789ABCDEFfake';
const FAKE_PASSWORD = 'Not-A-Real-Pass-42';

/** True when none of the fake credentials survives anywhere in `output`. */
function leaksNothing(output: unknown): boolean {
  const text = typeof output === 'string' ? output : JSON.stringify(output);
  return ![FAKE_KEY, FAKE_TOKEN, FAKE_PASSWORD].some((secret) => text.includes(secret));
}

// ─── isSecretName ────────────────────────────────────────────────────────────

describe('isSecretName', () => {
  it.each([
    'X-API-Key', 'x-api-key', 'api_key', 'apiKey', 'Authorization', 'Proxy-Authorization',
    'access_token', 'refreshToken', 'client_secret', 'password', 'passwd', 'X-Hub-Signature',
    'X-Webhook-Secret', 'Cookie', 'credentials', 'secretKey', 'privateKey', 'sig', 'sessionid',
    'Ocp-Apim-Subscription-Key', 'x-functions-key', 'oauth', 'auth', 'key', 'pass', 'pw', 'pin',
    'otp', 'session', 'sid', 'jwt', 'creds', 'passcode',
  ])('treats %s as a secret', (name) => {
    expect(isSecretName(name)).toBe(true);
  });

  it.each([
    'name', 'value', 'author', 'design', 'passage', 'compass', 'bypass', 'authorId', 'tableId', 'fieldId', 'keyFieldId', 'primaryKey',
    'stepKey', 'Content-Type', 'url', 'token_type', 'auth_url', 'tokenExpiresIn', 'password_field',
    'apiKeyId', 'description', 'header',
  ])('leaves %s alone in a property name', (name) => {
    expect(isSecretName(name)).toBe(false);
  });

  it('fails closed on any name containing "key" in a header or query string', () => {
    expect(isSecretName('Key', 'header')).toBe(true);
    expect(isSecretName('key', 'query')).toBe(true);
    expect(isSecretName('Idempotency-Key', 'header')).toBe(false);
    expect(isSecretName('X-Custom-Key-Value', 'header')).toBe(true);
  });
});

// ─── Text (YAML export, header blocks, URLs) ─────────────────────────────────

describe('redactSecretsInText', () => {
  it('masks a header in a YAML headers block and keeps its name', () => {
    const yaml = [
      '- WEBHOOKS make_request -> b:',
      '    inputs-meta:',
      '      url: https://flow.example.test/api/contacts',
      '      method: POST',
      '      headers:',
      `        X-API-Key: ${FAKE_KEY}`,
      '        Content-Type: application/json',
    ].join('\n');
    const out = redactSecretsInText(yaml);
    expect(out).toContain(`        X-API-Key: ${REDACTED}`);
    expect(out).toContain('        Content-Type: application/json');
    expect(out).toContain('url: https://flow.example.test/api/contacts');
    expect(leaksNothing(out)).toBe(true);
  });

  it('masks quoted YAML values and keeps the quotes', () => {
    const out = redactSecretsInText(`password: '${FAKE_PASSWORD}'\napi_key: "${FAKE_KEY}"`);
    expect(out).toBe(`password: '${REDACTED}'\napi_key: "${REDACTED}"`);
  });

  it('masks the value of a key/value header pair split over YAML lines, in either order', () => {
    const yaml = [
      '      headers:',
      '        - key: X-API-Key',
      `          value: ${FAKE_KEY}`,
      '        - value: application/json',
      '          key: Content-Type',
      `        - value: ${FAKE_TOKEN}`,
      '          name: Authorization',
    ].join('\n');
    const out = redactSecretsInText(yaml);
    expect(out).toContain('- key: X-API-Key');
    expect(out).toContain(`          value: ${REDACTED}`);
    expect(out).toContain('- value: application/json');
    expect(out).toContain(`        - value: ${REDACTED}`);
    expect(leaksNothing(out)).toBe(true);
  });

  it('masks a header pair split over pretty-printed JSON lines', () => {
    const json = JSON.stringify({ headers: [{ key: 'X-API-Key', value: FAKE_KEY }] }, null, 2);
    const out = redactSecretsInText(json);
    expect(out).toContain('"key": "X-API-Key"');
    expect(out).toContain(`"value": "${REDACTED}"`);
    expect(JSON.parse(out)).toEqual({ headers: [{ key: 'X-API-Key', value: REDACTED }] });
  });

  it('masks headers held as a one-line JSON string inside YAML', () => {
    const yaml = `      headers: '[{"key":"Content-Type","value":"application/json"},{"key":"X-API-Key","value":"${FAKE_KEY}"}]'`;
    const out = redactSecretsInText(yaml);
    expect(out).toContain('{"key":"Content-Type","value":"application/json"}');
    expect(out).toContain(`{"key":"X-API-Key","value":"${REDACTED}"}`);
    expect(leaksNothing(out)).toBe(true);
  });

  it('masks a JSON request body held as a string, including escaped quotes', () => {
    const body = `      body: '{"apikey": "${FAKE_KEY}", "contact_id": "{{a.id}}", "table": "bq1234abc"}'`;
    const out = redactSecretsInText(body);
    expect(out).toContain(`"apikey": "${REDACTED}"`);
    expect(out).toContain('"contact_id": "{{a.id}}"');
    expect(out).toContain('"table": "bq1234abc"');

    const escaped = `{\\"token\\":\\"${FAKE_TOKEN}\\",\\"id\\":7}`;
    expect(redactSecretsInText(escaped)).toBe(`{\\"token\\":\\"${REDACTED}\\",\\"id\\":7}`);
  });

  it('masks secret query parameters and keeps the host, path and other parameters', () => {
    const url = `url: https://api.example.test/v2/items?api_key=${FAKE_KEY}&recordId=42&token=${FAKE_TOKEN}&sig=abc123def`;
    const out = redactSecretsInText(url);
    expect(out).toBe(
      `url: https://api.example.test/v2/items?api_key=${REDACTED}&recordId=42&token=${REDACTED}&sig=${REDACTED}`
    );
    expect(redactSecretsInText(`https://maps.example.test/geo?key=${FAKE_KEY}&q=x`))
      .toBe(`https://maps.example.test/geo?key=${REDACTED}&q=x`);
  });

  it('leaves template references alone: they name a value, they are not one', () => {
    const yaml = 'api_key: "{{a.api_key}}"\nurl: https://x.example.test/?token={{b.token}}';
    expect(redactSecretsInText(yaml)).toBe(yaml);
  });

  it('masks Authorization headers whatever the scheme', () => {
    expect(redactSecretsInText(`Authorization: Bearer ${FAKE_TOKEN}`)).toBe(`Authorization: ${REDACTED}`);
    expect(redactSecretsInText(`{"Authorization": "Token ${FAKE_TOKEN}"}`)).toBe(`{"Authorization": "${REDACTED}"}`);
    expect(redactSecretsInText(`sent with authorization=Token ${FAKE_TOKEN} today`))
      .toBe(`sent with authorization=${REDACTED} today`);
    expect(redactSecretsInText(`QB-USER-TOKEN ${FAKE_TOKEN}`)).toBe(`QB-USER-TOKEN ${REDACTED}`);
  });

  it('masks bearer and basic credentials found anywhere in prose', () => {
    expect(redactSecretsInText(`curl -H "x: Bearer ${FAKE_TOKEN}"`)).not.toContain(FAKE_TOKEN);
    expect(redactSecretsInText('use Basic dXNlcjpwYXNz here')).toBe(`use Basic ${REDACTED} here`);
    expect(redactSecretsInText('Basic authentication is required')).toBe('Basic authentication is required');
  });

  it('masks a password in a URL and keeps the user and host', () => {
    expect(redactSecretsInText(`ftp://svc_user:${FAKE_PASSWORD}@files.example.test/in`))
      .toBe(`ftp://svc_user:${REDACTED}@files.example.test/in`);
  });

  it('masks credentials recognisable by shape', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.ZmFrZXNpZ25hdHVyZQ';
    expect(redactSecretsInText(`note ${jwt} end`)).toBe(`note ${REDACTED} end`);
    expect(redactSecretsInText('https://hooks.slack.com/services/T0FAKE/B0FAKE/fakefakefakefake'))
      .toBe(`https://hooks.slack.com/services/T0FAKE/B0FAKE/${REDACTED}`);
    expect(redactSecretsInText('-----BEGIN PRIVATE KEY-----\nFAKEFAKE\n-----END PRIVATE KEY-----'))
      .toBe(`-----BEGIN PRIVATE KEY-----${REDACTED}-----END PRIVATE KEY-----`);
  });

  it('masks a YAML block scalar under a secret name', () => {
    const yaml = ['client_secret: |', `  ${FAKE_KEY}`, `  ${FAKE_TOKEN}`, 'next: value'].join('\n');
    expect(redactSecretsInText(yaml)).toBe(['client_secret: |', `  ${REDACTED}`, `  ${REDACTED}`, 'next: value'].join('\n'));
  });

  it('keeps Windows line endings', () => {
    expect(redactSecretsInText(`X-API-Key: ${FAKE_KEY}\r\nAccept: */*\r\n`))
      .toBe(`X-API-Key: ${REDACTED}\r\nAccept: */*\r\n`);
  });

  it('leaves ordinary pipeline content untouched', () => {
    const yaml = [
      '# Pipeline Create Zoho Contact',
      '- META:',
      '    name: Create Zoho Contact',
      '    author: someone',
      '- QUICKBASE[abc] record_created -> a:',
      '    inputs-meta:',
      '      table: bq1234abc',
      '      key_field_id: 3',
      '      fields: [6, 7, 8]',
      '      url: https://realm.quickbase.example.test/db/bq1234abc?a=dr&rid=12',
      '      description: Basic flow for new contacts',
    ].join('\n');
    expect(redactSecretsInText(yaml)).toBe(yaml);
  });

  it('is idempotent and handles empty input', () => {
    const once = redactSecretsInText(`X-API-Key: ${FAKE_KEY}`);
    expect(redactSecretsInText(once)).toBe(once);
    expect(redactSecretsInText('')).toBe('');
  });
});

// ─── Structured data (designer tree, step config, activity) ─────────────────

describe('redactSecrets', () => {
  it('masks secret-named properties and header pairs, keeping structure and IDs', () => {
    const tree = {
      id: 4784743953580032,
      name: 'Create Zoho Contact',
      steps: [
        {
          stepId: 'b',
          tableId: 'bq1234abc',
          fieldId: 6,
          config: {
            url: `https://flow.example.test/api?apikey=${FAKE_KEY}`,
            headers: [
              { key: 'X-API-Key', value: FAKE_KEY },
              { name: 'Content-Type', value: 'application/json' },
            ],
            password: FAKE_PASSWORD,
            requiresAuth: true,
            body: `{"token":"${FAKE_TOKEN}"}`,
          },
        },
      ],
    };
    const out = redactSecrets(tree) as typeof tree;
    expect(out.id).toBe(4784743953580032);
    expect(out.steps[0].tableId).toBe('bq1234abc');
    expect(out.steps[0].fieldId).toBe(6);
    expect(out.steps[0].config.headers).toEqual([
      { key: 'X-API-Key', value: REDACTED },
      { name: 'Content-Type', value: 'application/json' },
    ]);
    expect(out.steps[0].config.password).toBe(REDACTED);
    expect(out.steps[0].config.requiresAuth).toBe(true);
    expect(out.steps[0].config.url).toBe(`https://flow.example.test/api?apikey=${REDACTED}`);
    expect(out.steps[0].config.body).toBe(`{"token":"${REDACTED}"}`);
    expect(leaksNothing(out)).toBe(true);
  });

  it('treats every name under a headers object as a header name', () => {
    const out = redactSecrets({ requestHeaders: { Key: FAKE_KEY, Accept: 'application/json' } });
    expect(out).toEqual({ requestHeaders: { Key: REDACTED, Accept: 'application/json' } });
  });

  it('masks numeric secrets but leaves empty values, booleans and nulls', () => {
    expect(redactSecrets({ pin_password: 1234, token: '', secret: null, apiKey: false }))
      .toEqual({ pin_password: REDACTED, token: '', secret: null, apiKey: false });
  });

  it('recurses into a secret-named object instead of hiding it', () => {
    expect(redactSecrets({ auth: { type: 'bearer', token: FAKE_TOKEN } }))
      .toEqual({ auth: { type: 'bearer', token: REDACTED } });
  });

  it('does not modify its input', () => {
    const input = { headers: { 'X-API-Key': FAKE_KEY } };
    redactSecrets(input);
    expect(input.headers['X-API-Key']).toBe(FAKE_KEY);
  });

  it('passes non-objects through', () => {
    expect(redactSecrets(42)).toBe(42);
    expect(redactSecrets(null)).toBeNull();
    expect(redactSecrets(undefined)).toBeUndefined();
  });
});

// ─── Harder shapes ──────────────────────────────────────────────────────────

describe('harder shapes', () => {
  it.each([
    [`headers: {"X-API-Key": "${FAKE_KEY}"}`, `headers: {"X-API-Key": "${REDACTED}"}`],
    [`{"headers":{"X-API-Key":"${FAKE_KEY}"}}`, `{"headers":{"X-API-Key":"${REDACTED}"}}`],
    [`headers: {X-API-Key: ${FAKE_KEY}}`, `headers: {X-API-Key: ${REDACTED}}`],
    [`Error: token=${FAKE_TOKEN}`, `Error: token=${REDACTED}`],
  ])('masks an assignment that directly follows another: %s', (input, expected) => {
    expect(redactSecretsInText(input)).toBe(expected);
  });

  it('masks a quoted value up to its real closing quote, past escaped quotes', () => {
    expect(redactSecretsInText(`{"password":"ab\\"${FAKE_PASSWORD}"}`)).toBe(`{"password":"${REDACTED}"}`);
  });

  it('masks a bare key unless it holds a header name', () => {
    expect(redactSecrets({ key: FAKE_KEY })).toEqual({ key: REDACTED });
    expect(redactSecretsInText(`key: ${FAKE_KEY}`)).toBe(`key: ${REDACTED}`);
    expect(redactSecretsInText(`{"key":"${FAKE_KEY}"}`)).toBe(`{"key":"${REDACTED}"}`);
    expect(redactSecretsInText('key: Content-Type')).toBe('key: Content-Type');
  });

  it('masks every scalar under a secret-named list or object, keeping descriptors', () => {
    expect(redactSecrets({ api_keys: [FAKE_KEY, FAKE_TOKEN] })).toEqual({ api_keys: [REDACTED, REDACTED] });
    expect(redactSecrets({ password: { plain: FAKE_PASSWORD, type: 'static' } }))
      .toEqual({ password: { plain: REDACTED, type: 'static' } });
    expect(redactSecrets({ headers: { 'X-API-Key': { value: FAKE_KEY } } }))
      .toEqual({ headers: { 'X-API-Key': { value: REDACTED } } });
  });

  it('masks list items and children under a secret YAML key, and continuation lines', () => {
    const yaml = [
      'api_keys:', `  - ${FAKE_KEY}`, `  - ${FAKE_TOKEN}`,
      'client_secret:', `  value: ${FAKE_PASSWORD}`, '  type: static',
      `token: ${FAKE_TOKEN}`, `  ${FAKE_KEY}`,
      'next: kept',
    ].join('\n');
    expect(redactSecretsInText(yaml)).toBe([
      'api_keys:', `  - ${REDACTED}`, `  - ${REDACTED}`,
      'client_secret:', `  value: ${REDACTED}`, '  type: static',
      `token: ${REDACTED}`, `  ${REDACTED}`,
      'next: kept',
    ].join('\n'));
  });

  it('masks a pretty-printed JSON array under a secret name', () => {
    const json = JSON.stringify({ apiKeys: [FAKE_KEY], other: 1 }, null, 2);
    expect(JSON.parse(redactSecretsInText(json))).toEqual({ apiKeys: [REDACTED], other: 1 });
  });

  it('finds the value of a YAML header pair past nested lines, and masks a block value', () => {
    const yaml = [
      '- key: X-API-Key',
      '  meta:',
      '    source: vault',
      '  value: |',
      `    ${FAKE_KEY}`,
      '- key: Accept',
      '  value: text/plain',
    ].join('\n');
    expect(redactSecretsInText(yaml)).toBe([
      '- key: X-API-Key', '  meta:', '    source: vault', '  value: |', `    ${REDACTED}`,
      '- key: Accept', '  value: text/plain',
    ].join('\n'));
  });

  it('recognises header pairs under other names and in any case', () => {
    expect(redactSecrets({ label: 'X-API-Key', value: FAKE_KEY })).toEqual({ label: 'X-API-Key', value: REDACTED });
    expect(redactSecrets({ headerKey: 'Authorization', headerValue: FAKE_TOKEN }))
      .toEqual({ headerKey: 'Authorization', headerValue: REDACTED });
    expect(redactSecrets({ Name: 'X-API-Key', Value: FAKE_KEY })).toEqual({ Name: 'X-API-Key', Value: REDACTED });
    expect(redactSecretsInText(`[{"label":"X-API-Key","value":"${FAKE_KEY}"}]`))
      .toBe(`[{"label":"X-API-Key","value":"${REDACTED}"}]`);
    expect(redactSecrets(['X-API-Key', FAKE_KEY])).toEqual(['X-API-Key', REDACTED]);
    expect(redactSecretsInText(`headers: [['X-API-Key', '${FAKE_KEY}'], ['Accept', 'x']]`))
      .toBe(`headers: [['X-API-Key', '${REDACTED}'], ['Accept', 'x']]`);
  });

  it('treats names under headers as header names in lists and in YAML blocks', () => {
    expect(redactSecrets({ headers: [{ Key: FAKE_KEY, Accept: 'x' }] })).toEqual({ headers: [{ Key: REDACTED, Accept: 'x' }] });
    expect(redactSecretsInText(`headers:\n  Key: ${FAKE_KEY}\n  Accept: x\nkey_field_id: 3`))
      .toBe(`headers:\n  Key: ${REDACTED}\n  Accept: x\nkey_field_id: 3`);
  });

  it('masks a literal inside template braces but not a reference', () => {
    expect(redactSecretsInText(`api_key: "{{ '${FAKE_KEY}' }}"`)).toBe(`api_key: "${REDACTED}"`);
    expect(redactSecretsInText('api_key: "{{ a.api_key | trim }}"')).toBe('api_key: "{{ a.api_key | trim }}"');
  });

  it('masks URL credentials in their other forms', () => {
    expect(redactSecretsInText(`https://${FAKE_TOKEN}@git.example.test/repo`)).toBe(`https://${REDACTED}@git.example.test/repo`);
    expect(redactSecretsInText('ssh://git@git.example.test/repo')).toBe('ssh://git@git.example.test/repo');
    expect(redactSecretsInText(`https://svc:p@${FAKE_PASSWORD}@h.example.test/`)).toBe(`https://svc:${REDACTED}@h.example.test/`);
    expect(redactSecretsInText(`https://app.example.test/cb#access_token=${FAKE_TOKEN}&state=1`))
      .toBe(`https://app.example.test/cb#access_token=${REDACTED}&state=1`);
    expect(redactSecretsInText(`https://x.example.test/?api%5Fkey=${FAKE_KEY}`)).toBe(`https://x.example.test/?api%5Fkey=${REDACTED}`);
  });

  it('masks webhook URLs whose path is the credential, keeping the host', () => {
    expect(redactSecretsInText('https://hooks.zapier.com/hooks/catch/123/abcFAKE9/'))
      .toBe(`https://hooks.zapier.com/hooks/catch/123/${REDACTED}/`);
    expect(redactSecretsInText('https://maker.ifttt.com/trigger/evt/with/key/FAKEkey123'))
      .toBe(`https://maker.ifttt.com/trigger/evt/with/key/${REDACTED}`);
    expect(redactSecretsInText('https://eofake123abc.m.pipedream.net/path')).toBe(`https://${REDACTED}.m.pipedream.net/path`);
  });

  it('masks more credential shapes, a short Basic credential and a key with no END marker', () => {
    expect(redactSecretsInText(`k AIza${'F'.repeat(35)} x`)).toBe(`k ${REDACTED} x`);
    expect(redactSecretsInText(`k sk-ant-${'f'.repeat(24)} x`)).toBe(`k ${REDACTED} x`);
    expect(redactSecretsInText('Basic dTpwMTIz')).toBe(`Basic ${REDACTED}`);
    expect(redactSecretsInText('BASIC AUTHENTICATION REQUIRED')).toBe('BASIC AUTHENTICATION REQUIRED');
    expect(redactSecretsInText('-----BEGIN RSA PRIVATE KEY-----\nFAKE\nFAKE'))
      .toBe(`-----BEGIN RSA PRIVATE KEY-----${REDACTED}`);
  });

  it('stays fast and bounded on crafted input', () => {
    const started = Date.now();
    redactSecretsInText('a.'.repeat(50_000));
    redactSecretsInText(`{key: ${' '.repeat(50_000)}x}`);
    const chained = redactSecretsInText(`${'a:'.repeat(5_000)}token: ${FAKE_KEY}`);
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(chained).not.toContain(FAKE_KEY);
  });
});

// ─── Review fixes ───────────────────────────────────────────────────────────

describe('review fixes', () => {
  it('masks a header pair whatever order its name properties come in', () => {
    expect(redactSecrets({ name: 'Foo', key: 'X-API-Key', value: FAKE_KEY }))
      .toEqual({ name: 'Foo', key: 'X-API-Key', value: REDACTED });
    expect(redactSecrets({ key: 'X-API-Key', name: 'Foo', value: FAKE_KEY }))
      .toEqual({ key: 'X-API-Key', name: 'Foo', value: REDACTED });
    expect(redactSecretsInText(`{"name":"Foo","key":"X-API-Key","value":"${FAKE_KEY}"}`))
      .toBe(`{"name":"Foo","key":"X-API-Key","value":"${REDACTED}"}`);
    expect(redactSecretsInText(`- name: Foo\n  key: X-API-Key\n  value: ${FAKE_KEY}`))
      .toBe(`- name: Foo\n  key: X-API-Key\n  value: ${REDACTED}`);
  });

  it('masks a pair value holding a brace', () => {
    expect(redactSecretsInText(`{"key":"X-API-Key","value":"p{ss${FAKE_PASSWORD}"}`))
      .toBe(`{"key":"X-API-Key","value":"${REDACTED}"}`);
    expect(redactSecretsInText(`{"key":"X-API-Key","value":"ab}${FAKE_PASSWORD}"}`))
      .toBe(`{"key":"X-API-Key","value":"${REDACTED}"}`);
  });

  it('treats short credential words at the end of a name as secrets', () => {
    expect(redactSecrets({ smtp_pass: FAKE_PASSWORD, db_pass: FAKE_PASSWORD, userPin: '1234', dbCred: FAKE_TOKEN }))
      .toEqual({ smtp_pass: REDACTED, db_pass: REDACTED, userPin: REDACTED, dbCred: REDACTED });
    expect(redactSecretsInText(`smtp_pass: ${FAKE_PASSWORD}`)).toBe(`smtp_pass: ${REDACTED}`);
    expect(isSecretName('user_pswd')).toBe(true);
    expect(isSecretName('pin_length')).toBe(false);
  });

  it('masks a list or object written inline after a secret name, also inside a JSON body', () => {
    expect(redactSecretsInText(`{"apiKeys": ["${FAKE_KEY}"], "n": 1}`)).toBe(`{"apiKeys": ${REDACTED}, "n": 1}`);
    expect(redactSecretsInText(`{"x":1,"auth":{"type":"basic","value":"${FAKE_PASSWORD}"}}`))
      .toBe(`{"x":1,"auth":${REDACTED}}`);
    expect(redactSecrets({ body: `{"x":1,"apiKeys":["${FAKE_KEY}"]}` })).toEqual({ body: `{"x":1,"apiKeys":${REDACTED}}` });
    expect(redactSecretsInText(`truncated: {"token": ["${FAKE_TOKEN}`)).toBe(`truncated: {"token": ${REDACTED}`);
  });

  it('keeps a bare key only when it holds a header name', () => {
    expect(redactSecrets({ key: 'Abcdefghijkl' })).toEqual({ key: REDACTED });
    expect(redactSecretsInText('key: Abcdefghijkl')).toBe(`key: ${REDACTED}`);
    expect(redactSecretsInText('key: X-API-Key')).toBe('key: X-API-Key');
    expect(redactSecretsInText(`{"key":"Authorization","value":"${FAKE_TOKEN}"}`))
      .toBe(`{"key":"Authorization","value":"${REDACTED}"}`);
  });

  it('masks a value whose quote never closes', () => {
    expect(redactSecretsInText(`Error: apikey: "${FAKE_KEY}`)).toBe(`Error: apikey: "${REDACTED}`);
    expect(redactSecretsInText(`note: 'unclosed and harmless`)).toBe(`note: 'unclosed and harmless`);
  });

  it('reads names starting with _ or dashes, and quoted names with spaces', () => {
    expect(redactSecretsInText(`{"_token":"${FAKE_TOKEN}"}`)).toBe(`{"_token":"${REDACTED}"}`);
    expect(redactSecretsInText(`{"Client Secret":"${FAKE_TOKEN}"}`)).toBe(`{"Client Secret":"${REDACTED}"}`);
    expect(redactSecretsInText(`run --password=${FAKE_PASSWORD} now`)).toBe(`run --password=${REDACTED} now`);
  });

  it('masks PGP private key blocks and secret XML elements', () => {
    expect(redactSecretsInText(`-----BEGIN PGP PRIVATE KEY BLOCK-----\n${FAKE_KEY}\n-----END PGP PRIVATE KEY BLOCK-----`))
      .toBe(`-----BEGIN PGP PRIVATE KEY BLOCK-----${REDACTED}-----END PGP PRIVATE KEY BLOCK-----`);
    expect(redactSecretsInText(`<qdbapi><password>${FAKE_PASSWORD}</password><udata>x</udata></qdbapi>`))
      .toBe(`<qdbapi><password>${REDACTED}</password><udata>x</udata></qdbapi>`);
    expect(redactSecretsInText(`<ns:apiKey a="1">${FAKE_KEY}</ns:apiKey>`)).toBe(`<ns:apiKey a="1">${REDACTED}</ns:apiKey>`);
  });

  it('masks a bare key holding a digit-bearing credential such as key-<hex>', () => {
    // Built at run time so GitHub's secret scanning does not take the made-up value for a real Mailgun key.
    const mailgunShaped = ['key', '0123456789abcdef'.repeat(2)].join('-');
    expect(redactSecrets({ key: mailgunShaped })).toEqual({ key: REDACTED });
  });

  it('still reads a flat object that holds a stray apostrophe or an unclosed quote', () => {
    expect(redactSecretsInText(`{key: X-API-Key, value: ${FAKE_KEY}, note: don't}`))
      .toBe(`{key: X-API-Key, value: ${REDACTED}, note: don't}`);
  });

  it('masks a multi-line list after a secret name that is not at the start of its line, keeping its shape', () => {
    const text = `{"n": 1, "apiKeys": [\n  "${FAKE_KEY}",\n  "${FAKE_TOKEN}"\n], "m": 2}`;
    expect(redactSecretsInText(text)).toBe(`{"n": 1, "apiKeys": [\n  "${REDACTED}",\n  "${REDACTED}"\n], "m": 2}`);
  });

  it('masks a list that starts on the name line and continues on the next lines', () => {
    expect(redactSecretsInText(`{"apiKeys": ["${FAKE_KEY}",\n"${FAKE_TOKEN}"], "n": 1}`))
      .toBe(`{"apiKeys": ["${REDACTED}",\n"${REDACTED}"], "n": 1}`);
    expect(redactSecretsInText(`"apiKeys": ["${FAKE_KEY}",\n"${FAKE_TOKEN}"]\nnext: kept`))
      .toBe(`"apiKeys": ["${REDACTED}",\n"${REDACTED}"]\nnext: kept`);
  });

  it('masks a one-line list whose items follow a long run of spaces', () => {
    expect(redactSecretsInText(`{"apiKeys": [${' '.repeat(70)}"${FAKE_KEY}"]}`)).toBe(`{"apiKeys": ${REDACTED}}`);
  });

  it('masks a list in escaped JSON without swallowing the rest of the text', () => {
    expect(redactSecretsInText(`{\\"apiKeys\\":[\\"${FAKE_KEY}\\"],\\"n\\":1}`)).toBe(`{\\"apiKeys\\":${REDACTED},\\"n\\":1}`);
  });

  it('does not read a URL host as a name, so ports and paths stay readable', () => {
    expect(redactSecretsInText('https://auth-service:8080/x')).toBe('https://auth-service:8080/x');
  });

  it('reads a quoted name that starts with dashes', () => {
    expect(redactSecretsInText(`{"--password": "${FAKE_PASSWORD}"}`)).toBe(`{"--password": "${REDACTED}"}`);
  });

  it('treats names ending in sid as secrets', () => {
    expect(isSecretName('accountSid')).toBe(true);
    expect(isSecretName('connect.sid')).toBe(true);
    expect(isSecretName('userId')).toBe(false);
  });

  it('keeps a header name held in an XML key element', () => {
    expect(redactSecretsInText('<key>X-API-Key</key>')).toBe('<key>X-API-Key</key>');
  });

  it('masks a crafted unbroken a:a:a... line instead of scanning it quadratically', () => {
    const started = Date.now();
    const out = redactSecretsInText(`${'a:'.repeat(50_000)}${FAKE_KEY}`);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(out).not.toContain(FAKE_KEY);
  });

  it('recognises headers properties by their normalised name', () => {
    expect(redactSecrets({ request_headers: { Key: FAKE_KEY } })).toEqual({ request_headers: { Key: REDACTED } });
    expect(redactSecrets({ 'HEADERS-': { Key: FAKE_KEY } })).toEqual({ 'HEADERS-': { Key: REDACTED } });
  });
});

// ─── Line terminators inside values ─────────────────────────────────────────

describe('line terminators inside a value', () => {
  const HEAD = 'FAKEhead0123';
  const TAIL = 'FAKEtail4567';
  // Indented so that, where the terminator is a real line break (CRLF), the tail is a continuation line under the key.
  const PAD = '        ';
  const terminators: Array<[string, string]> = [
    ['CR', '\r'], ['CRLF', '\r\n'], ['U+2028', '\u2028'], ['U+2029', '\u2029'], ['U+0085', '\u0085'],
  ];

  it.each(terminators)('masks a secret block holding %s without throwing', (_label, t) => {
    const yaml = `password: |\n  ${HEAD}${t}${PAD}${TAIL}\n  more\nnext: kept`;
    const out = redactSecretsInText(yaml);
    expect(out).not.toContain(HEAD);
    expect(out).not.toContain(TAIL);
    expect(out).toContain('next: kept');
  });

  it.each(terminators)('masks a secret field whose value holds %s', (_label, t) => {
    const out = redactSecretsInText(`token: ${HEAD}${t}${PAD}${TAIL}\nnext: kept`);
    expect(out).not.toContain(HEAD);
    expect(out).not.toContain(TAIL);
    expect(out).toContain('next: kept');
  });

  it.each(terminators)('returns a pipeline YAML holding %s in a secret block, masked', async (_label, t) => {
    mockedAxios.create.mockReturnValue({
      get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn(),
      interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
      defaults: { headers: { post: {}, put: {}, patch: {} } },
    } as any);
    const client = new QuickBaseClient({
      realm: 'realm.example.test', userToken: 'not-used', appId: 'app', timeout: 1000, maxRetries: 0,
    });
    const yaml = `- WEBHOOKS make_request -> b:\n    client_secret: |\n      ${HEAD}${t}${PAD}${TAIL}`;
    client.setRelayClient({
      request: jest.fn().mockResolvedValue({ status: 200, data: yaml }),
      isActive: true,
      currentUser: 'realm.example.test',
    });
    const out = await client.getPipelineYaml('1');
    expect(out).not.toContain(HEAD);
    expect(out).not.toContain(TAIL);
  });
});

// ─── The relay seam ─────────────────────────────────────────────────────────

function fakeTransport(answer: RelayResult | Error): jest.Mocked<RelayTransport> {
  return {
    request: jest.fn().mockImplementation(async () => {
      if (answer instanceof Error) throw answer;
      return answer;
    }),
    isActive: true,
    currentUser: 'realm.example.test',
    acquireExclusive: jest.fn().mockResolvedValue(undefined),
    releaseExclusive: jest.fn().mockResolvedValue(undefined),
  } as unknown as jest.Mocked<RelayTransport>;
}

describe('RedactingRelayTransport', () => {
  it('masks data and error text, and forwards the exact call', async () => {
    const inner = fakeTransport({ status: 500, data: { apiKey: FAKE_KEY }, error: `bad Authorization: Bearer ${FAKE_TOKEN}` });
    const relay = new RedactingRelayTransport(inner);
    const result = await relay.request('/api/x', 'GET');
    expect(inner.request).toHaveBeenCalledWith('/api/x', 'GET');
    expect(result).toEqual({ status: 500, data: { apiKey: REDACTED }, error: `bad Authorization: ${REDACTED}` });
  });

  it('does not add an error field the relay did not send', async () => {
    const relay = new RedactingRelayTransport(fakeTransport({ status: 200, data: 'ok' }));
    const result = await relay.request('/api/x', 'GET');
    expect(result).toEqual({ status: 200, data: 'ok' });
    expect('error' in result).toBe(false);
  });

  it('masks the message of an error the transport throws', async () => {
    const relay = new RedactingRelayTransport(fakeTransport(new Error(`failed ?token=${FAKE_TOKEN}`)));
    await expect(relay.request('/api/x', 'GET')).rejects.toThrow(`failed ?token=${REDACTED}`);
  });

  it('masks the stack and detail of a thrown relay error and keeps its class', async () => {
    const original = new RelayError('timeout', ErrorCode.InternalError, `slow ?token=${FAKE_TOKEN}`);
    const relay = new RedactingRelayTransport(fakeTransport(original));
    const err = (await relay.request('/api/x', 'GET').catch((e: unknown) => e)) as RelayError;
    expect(err).toBe(original);
    expect(err.kind).toBe('timeout');
    expect(leaksNothing([err.message, err.stack, err.detail])).toBe(true);
  });

  it('masks a thrown non-Error value, a non-string error field and lock errors', async () => {
    const throwsObject = { request: jest.fn().mockRejectedValue({ password: FAKE_PASSWORD }), isActive: true, currentUser: null };
    await expect(new RedactingRelayTransport(throwsObject).request('/api/x', 'GET')).rejects.toEqual({ password: REDACTED });

    const objectError = fakeTransport({ status: 500, data: null, error: { token: FAKE_TOKEN } as unknown as string });
    expect(await new RedactingRelayTransport(objectError).request('/api/x', 'GET'))
      .toEqual({ status: 500, data: null, error: { token: REDACTED } });

    const lockFails = fakeTransport({ status: 200, data: null });
    lockFails.acquireExclusive = jest.fn().mockRejectedValue(new Error(`busy Bearer ${FAKE_TOKEN}`));
    await expect(new RedactingRelayTransport(lockFails).acquireExclusive()).rejects.toThrow(`busy Bearer ${REDACTED}`);
  });

  it('delegates state and the impersonation lock', async () => {
    const inner = fakeTransport({ status: 200, data: null });
    const relay = new RedactingRelayTransport(inner);
    expect(relay.isActive).toBe(true);
    expect(relay.currentUser).toBe('realm.example.test');
    await relay.acquireExclusive();
    await relay.releaseExclusive();
    expect(inner.acquireExclusive).toHaveBeenCalledTimes(1);
    expect(inner.releaseExclusive).toHaveBeenCalledTimes(1);
  });

  it('tolerates a transport without the optional lock methods', async () => {
    const relay = new RedactingRelayTransport({ request: jest.fn(), isActive: false, currentUser: null });
    await expect(relay.acquireExclusive()).resolves.toBeUndefined();
    await expect(relay.releaseExclusive()).resolves.toBeUndefined();
  });

  it('withSecretRedaction does not wrap twice', () => {
    const once = withSecretRedaction(fakeTransport({ status: 200, data: null }));
    expect(withSecretRedaction(once)).toBe(once);
  });
});

// ─── End to end through QuickBaseClient ──────────────────────────────────────

describe('QuickBaseClient pipeline methods return masked relay data', () => {
  function makeClient(answer: (path: string) => RelayResult): QuickBaseClient {
    mockedAxios.create.mockReturnValue({
      get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn(),
      interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
      defaults: { headers: { post: {}, put: {}, patch: {} } },
    } as any);
    const client = new QuickBaseClient({
      realm: 'realm.example.test', userToken: 'not-used', appId: 'app', timeout: 1000, maxRetries: 0,
    });
    client.setRelayClient({
      request: jest.fn().mockImplementation(async (path: string) => answer(path)),
      isActive: true,
      currentUser: 'realm.example.test',
    });
    return client;
  }

  const yaml = ['- WEBHOOKS make_request -> b:', '    headers:', `      X-API-Key: ${FAKE_KEY}`].join('\n');
  const tree = {
    trigger: { tableId: 'bq1234abc', webhookSecret: FAKE_TOKEN },
    steps: [{ headers: [{ key: 'X-API-Key', value: FAKE_KEY }] }],
  };

  it('masks secrets in getPipelineYaml output', async () => {
    const client = makeClient(() => ({ status: 200, data: yaml }));
    const out = await client.getPipelineYaml('4784743953580032');
    expect(out).toContain(`X-API-Key: ${REDACTED}`);
    expect(leaksNothing(out)).toBe(true);
  });

  it('masks secrets in getPipelineDetail and getPipelineTriggerSummary output', async () => {
    const client = makeClient(() => ({ status: 200, data: tree }));
    const detail = await client.getPipelineDetail('1');
    expect(detail._trigger).toEqual({ tableId: 'bq1234abc', webhookSecret: REDACTED });
    expect(leaksNothing(detail)).toBe(true);
    expect(leaksNothing(await client.getPipelineTriggerSummary('1'))).toBe(true);
  });

  it('masks secrets in getPipelineStepConfig and batchGetPipelineSteps output', async () => {
    const client = makeClient(() => ({ status: 200, data: { config: { api_key: FAKE_KEY } } }));
    expect(leaksNothing(await client.getPipelineStepConfig('1', 'b'))).toBe(true);
    expect(leaksNothing(await client.batchGetPipelineSteps([{ pipelineId: '1', stepId: 'b' }]))).toBe(true);
  });

  it('masks secrets in getPipelineActivity and listPipelines output', async () => {
    const client = makeClient(() => ({
      status: 200,
      data: { items: [{ request: `GET https://x.example.test/?token=${FAKE_TOKEN}` }], pipelines: [] },
    }));
    expect(leaksNothing(await client.getPipelineActivity('1'))).toBe(true);
    expect(leaksNothing(await client.listPipelines())).toBe(true);
  });

  it('masks secrets in error messages built from a relay answer', async () => {
    const client = makeClient(() => ({ status: 400, data: { echo: { password: FAKE_PASSWORD } } }));
    const err = await client.getPipelineDetail('1').catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain(REDACTED);
    expect(leaksNothing((err as Error).message)).toBe(true);
  });
});
