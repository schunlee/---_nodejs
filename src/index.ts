import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { HttpRequest, Signer, type QueryMap } from './signer';

export interface Env {
  HUAWEICLOUD_SDK_AK: string;
  HUAWEICLOUD_SDK_SK: string;
  ASSETS: Fetcher;
  /** 可选，JSON 对象字符串，合并到每次请求的 Header */
  DEFAULT_HEADERS?: string;
}

type ParamRow = { key: string; value: string };

type ProxyBody = {
  url: string;
  method?: string;
  /** URL 查询参数 */
  params?: ParamRow[];
  /** 请求体键值，服务端组装为 JSON */
  payload?: ParamRow[];
  headers?: Record<string, string>;
  /** 兼容旧版：直接传 JSON 字符串 */
  body?: string;
};

function parsePayloadValue(value: string): unknown {
  const v = value ?? '';
  if (v === 'true') return true;
  if (v === 'false') return false;
  if (v === 'null') return null;
  if (/^-?\d+$/.test(v)) return Number(v);
  if (/^-?\d+\.\d+([eE][+-]?\d+)?$/.test(v)) return Number(v);
  const trimmed = v.trim();
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return v;
    }
  }
  return v;
}

function payloadToBody(payload: ParamRow[] | undefined): string {
  if (!payload?.length) return '';
  const obj: Record<string, unknown> = {};
  for (const { key, value } of payload) {
    const k = key?.trim();
    if (!k) continue;
    obj[k] = parsePayloadValue(value);
  }
  return Object.keys(obj).length ? JSON.stringify(obj) : '';
}

function paramsToQuery(params: ParamRow[] | undefined): QueryMap {
  const query: QueryMap = {};
  if (!params) return query;
  for (const { key, value } of params) {
    const k = key?.trim();
    if (!k) continue;
    if (query[k] === undefined) {
      query[k] = value ?? '';
    } else if (Array.isArray(query[k])) {
      (query[k] as string[]).push(value ?? '');
    } else {
      query[k] = [query[k] as string, value ?? ''];
    }
  }
  return query;
}

function parseDefaultHeaders(raw: string | undefined): Record<string, string> {
  if (!raw?.trim()) return {};
  try {
    const obj = JSON.parse(raw) as Record<string, string>;
    return typeof obj === 'object' && obj !== null ? obj : {};
  } catch {
    return {};
  }
}

const app = new Hono<{ Bindings: Env }>();

app.use('/api/*', cors({ origin: '*' }));

app.post('/api/proxy', async (c) => {
  const ak = c.env.HUAWEICLOUD_SDK_AK;
  const sk = c.env.HUAWEICLOUD_SDK_SK;
  if (!ak || !sk) {
    return c.json(
      { error: '请在 Worker 环境变量中配置 HUAWEICLOUD_SDK_AK 与 HUAWEICLOUD_SDK_SK' },
      500,
    );
  }

  let payload: ProxyBody;
  try {
    payload = await c.req.json<ProxyBody>();
  } catch {
    return c.json({ error: '请求体须为 JSON' }, 400);
  }

  const url = payload.url?.trim();
  if (!url) {
    return c.json({ error: 'url 不能为空' }, 400);
  }

  const method = (payload.method ?? 'POST').toUpperCase();
  const extraQuery = paramsToQuery(payload.params);
  const headers = {
    ...parseDefaultHeaders(c.env.DEFAULT_HEADERS),
    ...(payload.headers ?? {}),
  };

  const body =
    payload.body?.trim() ||
    payloadToBody(payload.payload) ||
    '';
  const req = new HttpRequest(method, url, headers, body, extraQuery);
  const signer = new Signer();
  signer.Key = ak;
  signer.Secret = sk;

  let signed;
  try {
    signed = await signer.sign(req);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return c.json({ error: '签名失败: ' + msg }, 400);
  }

  const hasBody = ['POST', 'PUT', 'PATCH'].includes(method);
  let upstream: Response;
  try {
    upstream = await fetch(signed.url, {
      method: signed.method,
      headers: signed.headers,
      body: hasBody && signed.body ? signed.body : undefined,
    });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return c.json({ error: '请求华为云失败: ' + msg }, 502);
  }

  const text = await upstream.text();
  const respHeaders: Record<string, string> = {};
  upstream.headers.forEach((v, k) => {
    respHeaders[k] = v;
  });

  return c.json({
    status: upstream.status,
    statusText: upstream.statusText,
    headers: respHeaders,
    body: text,
  });
});

app.get('/*', async (c) => {
  return c.env.ASSETS.fetch(c.req.raw);
});

export default app;
