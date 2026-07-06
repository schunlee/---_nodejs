const Algorithm = 'SDK-HMAC-SHA256';
const HeaderXDate = 'X-Sdk-Date';
const HeaderAuthorization = 'x-Authorization';
const HeaderContentSha256 = 'x-sdk-content-sha256';

const hexTable = new Array<string>(256);
for (let i = 0; i < 256; ++i) {
  hexTable[i] = '%' + ((i < 16 ? '0' : '') + i.toString(16)).toUpperCase();
}

const noEscape = [
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0,
  0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
  0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
];

export function urlEncode(str: string): string {
  if (typeof str !== 'string') {
    str = String(str);
  }
  let out = '';
  let lastPos = 0;

  for (let i = 0; i < str.length; ++i) {
    const c = str.charCodeAt(i);
    if (c < 0x80) {
      if (noEscape[c] === 1) continue;
      if (lastPos < i) out += str.slice(lastPos, i);
      lastPos = i + 1;
      out += hexTable[c];
      continue;
    }
    if (lastPos < i) out += str.slice(lastPos, i);
    if (c < 0x800) {
      lastPos = i + 1;
      out += hexTable[0xc0 | (c >> 6)] + hexTable[0x80 | (c & 0x3f)];
      continue;
    }
    if (c < 0xd800 || c >= 0xe000) {
      lastPos = i + 1;
      out +=
        hexTable[0xe0 | (c >> 12)] +
        hexTable[0x80 | ((c >> 6) & 0x3f)] +
        hexTable[0x80 | (c & 0x3f)];
      continue;
    }
    ++i;
    if (i >= str.length) throw new URIError('ERR_INVALID_URI');
    const c2 = str.charCodeAt(i) & 0x3ff;
    lastPos = i + 1;
    const cp = 0x10000 + (((c & 0x3ff) << 10) | c2);
    out +=
      hexTable[0xf0 | (cp >> 18)] +
      hexTable[0x80 | ((cp >> 12) & 0x3f)] +
      hexTable[0x80 | ((cp >> 6) & 0x3f)] +
      hexTable[0x80 | (cp & 0x3f)];
  }
  if (lastPos === 0) return str;
  if (lastPos < str.length) return out + str.slice(lastPos);
  return out;
}

async function hmacSha256(key: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(body: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body));
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export type QueryMap = Record<string, string | string[]>;

export class HttpRequest {
  method: string;
  scheme: string;
  host: string;
  uri: string;
  query: QueryMap;
  headers: Record<string, string>;
  body: string;

  constructor(
    method: string,
    url: string,
    headers: Record<string, string> = {},
    body = '',
    extraQuery: QueryMap = {},
  ) {
    this.method = method ?? '';
    this.query = { ...extraQuery };
    this.headers = { ...headers };
    this.body = body ?? '';

    let pathUrl = url.trim();
    const schemeIdx = pathUrl.indexOf('://');
    if (schemeIdx !== -1) {
      this.scheme = pathUrl.slice(0, schemeIdx).toLowerCase();
      pathUrl = pathUrl.slice(schemeIdx + 3);
    } else {
      // 与官方 demo 一致：未写协议时默认 http（部分 APIG 仅支持 http）
      this.scheme = 'http';
    }

    const qIdx = pathUrl.indexOf('?');
    if (qIdx !== -1) {
      const queryStr = pathUrl.slice(qIdx + 1);
      pathUrl = pathUrl.slice(0, qIdx);
      for (const part of queryStr.split('&')) {
        if (!part) continue;
        const eq = part.indexOf('=');
        const key = decodeURIComponent(eq >= 0 ? part.slice(0, eq) : part);
        const value = decodeURIComponent(eq >= 0 ? part.slice(eq + 1) : '');
        if (!key) continue;
        this._addQuery(key, value);
      }
    }

    const slashIdx = pathUrl.indexOf('/');
    if (slashIdx === -1) {
      this.host = pathUrl;
      this.uri = '/';
    } else {
      this.host = pathUrl.slice(0, slashIdx);
      this.uri = decodeURI(pathUrl.slice(slashIdx));
    }
  }

  private _addQuery(key: string, value: string) {
    if (this.query[key] === undefined) {
      this.query[key] = [value];
    } else if (Array.isArray(this.query[key])) {
      (this.query[key] as string[]).push(value);
    } else {
      this.query[key] = [this.query[key] as string, value];
    }
  }
}

export function findHeader(r: HttpRequest, header: string): string | null {
  for (const k in r.headers) {
    if (k.toLowerCase() === header.toLowerCase()) return r.headers[k];
  }
  return null;
}

function canonicalURI(r: HttpRequest): string {
  const parts = r.uri.split('/');
  const uri = parts.map((v) => urlEncode(v));
  let urlpath = uri.join('/');
  if (!urlpath.endsWith('/')) urlpath += '/';
  return urlpath;
}

function canonicalQueryString(r: HttpRequest): string {
  const keys = Object.keys(r.query).sort();
  const parts: string[] = [];
  for (const key of keys) {
    const encodedKey = urlEncode(key);
    const value = r.query[key];
    if (Array.isArray(value)) {
      const sorted = [...value].sort();
      for (const v of sorted) parts.push(`${encodedKey}=${urlEncode(v)}`);
    } else {
      parts.push(`${encodedKey}=${urlEncode(value)}`);
    }
  }
  return parts.join('&');
}

function canonicalHeaders(r: HttpRequest, signedHeaders: string[]): string {
  const headers: Record<string, string> = {};
  for (const key in r.headers) headers[key.toLowerCase()] = r.headers[key];
  return (
    signedHeaders.map((h) => `${h}:${headers[h].trim()}`).join('\n') + '\n'
  );
}

function signedHeaders(r: HttpRequest): string[] {
  return Object.keys(r.headers)
    .map((k) => k.toLowerCase())
    .sort();
}

async function canonicalRequest(
  r: HttpRequest,
  signed: string[],
): Promise<string> {
  let hexencode = findHeader(r, HeaderContentSha256);
  if (hexencode === null) {
    hexencode = await sha256Hex(r.body);
  }
  return (
    r.method +
    '\n' +
    canonicalURI(r) +
    '\n' +
    canonicalQueryString(r) +
    '\n' +
    canonicalHeaders(r, signed) +
    '\n' +
    signed.join(';') +
    '\n' +
    hexencode
  );
}

async function stringToSignAsync(canonical: string, t: string): Promise<string> {
  const hash = await sha256Hex(canonical);
  return Algorithm + '\n' + t + '\n' + hash;
}

function authHeaderValue(
  signature: string,
  key: string,
  signed: string[],
): string {
  return (
    Algorithm +
    ' Access=' +
    key +
    ', SignedHeaders=' +
    signed.join(';') +
    ', Signature=' +
    signature
  );
}

function twoChar(n: number): string {
  return n >= 10 ? String(n) : '0' + n;
}

function getTime(): string {
  const d = new Date();
  return (
    d.getUTCFullYear() +
    twoChar(d.getUTCMonth() + 1) +
    twoChar(d.getUTCDate()) +
    'T' +
    twoChar(d.getUTCHours()) +
    twoChar(d.getUTCMinutes()) +
    twoChar(d.getUTCSeconds()) +
    'Z'
  );
}

export interface SignedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

export class Signer {
  Key = '';
  Secret = '';

  async sign(r: HttpRequest): Promise<SignedRequest> {
    let headerTime = findHeader(r, HeaderXDate);
    if (headerTime === null) {
      headerTime = getTime();
      r.headers[HeaderXDate] = headerTime;
    }
    if (r.method !== 'PUT' && r.method !== 'PATCH' && r.method !== 'POST') {
      r.body = '';
    }

    if (findHeader(r, 'host') === null) {
      r.headers.host = r.host;
    }

    const signed = signedHeaders(r);
    const canonical = await canonicalRequest(r, signed);
    const toSign = await stringToSignAsync(canonical, headerTime);
    const signature = await hmacSha256(this.Secret, toSign);

    const headers = { ...r.headers };
    headers[HeaderAuthorization] = authHeaderValue(signature, this.Key, signed);
    headers.Authorization = headers[HeaderAuthorization];

    let queryString = canonicalQueryString(r);
    if (queryString) queryString = '?' + queryString;

    const path = encodeURI(r.uri) + queryString;

    return {
      url: `${r.scheme}://${r.host}${path}`,
      method: r.method,
      headers,
      body: r.body,
    };
  }
}
