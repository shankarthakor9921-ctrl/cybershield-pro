'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const PORT = Number(process.env.PORT || 8080);
const API_TOKEN = process.env.CYBERSHIELD_API_TOKEN || '';
const INTERNAL_TOKEN = process.env.DATA_API_SHARED_TOKEN || '';
const ANALYZER_URL = process.env.ANALYZER_URL || 'http://127.0.0.1:8001';
const DATA_API_URL = process.env.DATA_API_URL || 'http://127.0.0.1:8081';
const SITE_ROOT = path.resolve(process.env.SITE_ROOT || path.resolve(__dirname, '../..'));
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || 'http://localhost:8080')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean)
);
const rateBuckets = new Map();
const aiRateBuckets = new Map();
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8'
};
const MAX_JSON_BYTES = 10 * 1024 * 1024;

if (API_TOKEN.length < 32) {
  throw new Error('CYBERSHIELD_API_TOKEN must be a random value with at least 32 characters.');
}
if (INTERNAL_TOKEN.length < 32) {
  throw new Error('DATA_API_SHARED_TOKEN must be a different random value with at least 32 characters.');
}
if (API_TOKEN === INTERNAL_TOKEN) {
  throw new Error('The operator API token and internal service token must be different values.');
}

function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cache-Control', 'no-store');
}

function applyCors(req, res) {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (!allowedOrigins.has(origin)) return false;
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.setHeader('Access-Control-Max-Age', '600');
  res.setHeader('Vary', 'Origin');
  return true;
}

function sameSecret(left, right) {
  const a = Buffer.from(String(left || ''));
  const b = Buffer.from(String(right || ''));
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

function authorized(req, res) {
  const header = String(req.headers.authorization || '');
  const supplied = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (sameSecret(supplied, API_TOKEN)) return true;
  sendJson(res, 401, { error: 'A valid operator API token is required.' });
  return false;
}

function withinRateLimit(req, res) {
  const key = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (rateBuckets.size > 10000) {
    for (const [address, entry] of rateBuckets) {
      if (now - entry.startedAt > 60000) rateBuckets.delete(address);
      if (rateBuckets.size <= 8000) break;
    }
    bucket = rateBuckets.get(key);
  }
  if (!bucket && rateBuckets.size >= 10000) {
    sendJson(res, 429, { error: 'Gateway is busy. Wait one minute and retry.' });
    return false;
  }
  if (!bucket || now - bucket.startedAt > 60000) {
    rateBuckets.set(key, { startedAt: now, count: 1 });
    return true;
  }
  bucket.count += 1;
  if (bucket.count <= 90) return true;
  sendJson(res, 429, { error: 'Rate limit reached. Wait one minute and retry.' });
  return false;
}

function withinAiRateLimit(req, res) {
  const key = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let bucket = aiRateBuckets.get(key);
  if (aiRateBuckets.size > 10000) {
    for (const [address, entry] of aiRateBuckets) {
      if (now - entry.startedAt > 60000) aiRateBuckets.delete(address);
      if (aiRateBuckets.size <= 8000) break;
    }
    bucket = aiRateBuckets.get(key);
  }
  if (!bucket && aiRateBuckets.size >= 10000) {
    sendJson(res, 429, { error: 'AI review capacity is busy. Wait one minute and retry.' });
    return false;
  }
  if (!bucket || now - bucket.startedAt > 60000) {
    aiRateBuckets.set(key, { startedAt: now, count: 1 });
    return true;
  }
  bucket.count += 1;
  if (bucket.count <= 10) return true;
  sendJson(res, 429, { error: 'AI analysis limit reached. Wait one minute before trying again.' });
  return false;
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_JSON_BYTES) throw Object.assign(new Error('Request body exceeds the 10 MB limit.'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Object.assign(new Error('Request body must be valid JSON.'), { status: 400 });
  }
}

async function internalRequest(baseUrl, route, options = {}) {
  const headers = { Accept: 'application/json' };
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (baseUrl === DATA_API_URL) headers['X-Internal-Token'] = INTERNAL_TOKEN;
  const response = await fetch(baseUrl + route, {
    method: options.method || 'GET',
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    signal: AbortSignal.timeout(options.timeoutMs || 10000)
  });
  let payload = {};
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) throw Object.assign(new Error(payload.error || payload.detail || 'An internal service returned an error.'), { status: response.status });
  return payload;
}

async function handleApi(req, res, url) {
  if (!authorized(req, res)) return;
  if (!withinRateLimit(req, res)) return;

  if (req.method === 'GET' && url.pathname === '/api/v1/health') {
    const checks = await Promise.allSettled([
      internalRequest(ANALYZER_URL, '/health'),
      internalRequest(DATA_API_URL, '/health')
    ]);
    const analyzer = checks[0].status === 'fulfilled' ? checks[0].value : { status: 'unavailable' };
    const storage = checks[1].status === 'fulfilled' ? checks[1].value : { status: 'unavailable' };
    return sendJson(res, 200, {
      status: analyzer.status === 'ok' && storage.status === 'ok' ? 'ok' : 'degraded',
      analyzer,
      storage,
      providers: Array.isArray(analyzer.providers) ? analyzer.providers : [],
      ai_providers: Array.isArray(analyzer.ai_providers) ? analyzer.ai_providers : [],
      checked_at: new Date().toISOString()
    });
  }

  if (req.method === 'POST' && url.pathname === '/api/v1/lookup') {
    const body = await readJson(req);
    const result = await internalRequest(ANALYZER_URL, '/lookup', { method: 'POST', body });
    return sendJson(res, 200, result);
  }

  if (req.method === 'POST' && url.pathname === '/api/v1/ai/analyze') {
    if (!withinAiRateLimit(req, res)) return;
    const body = await readJson(req);
    const result = await internalRequest(ANALYZER_URL, '/ai/analyze', { method: 'POST', body, timeoutMs: 55000 });
    return sendJson(res, 200, result);
  }

  if (url.pathname === '/api/v1/workspace' && req.method === 'GET') {
    const result = await internalRequest(DATA_API_URL, '/workspace');
    return sendJson(res, 200, result);
  }

  if (url.pathname === '/api/v1/workspace' && req.method === 'PUT') {
    const body = await readJson(req);
    if (!body || !body.workspace || typeof body.workspace !== 'object' || Array.isArray(body.workspace)) {
      return sendJson(res, 400, { error: 'The workspace property must be a JSON object.' });
    }
    const result = await internalRequest(DATA_API_URL, '/workspace', { method: 'PUT', body });
    return sendJson(res, 200, result);
  }

  return sendJson(res, 404, { error: 'API route not found.' });
}

async function handle(req, res) {
  applySecurityHeaders(res);
  if (!applyCors(req, res)) return sendJson(res, 403, { error: 'This browser origin is not allowed.' });
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname.startsWith('/api/')) return handleApi(req, res, url);
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' });

  const files = new Map([
    ['/', 'index.html'],
    ['/index.html', 'index.html'],
    ['/styles.css', 'styles.css'],
    ['/script.js', 'script.js']
  ]);
  const fileName = files.get(url.pathname);
  if (!fileName) return sendJson(res, 404, { error: 'Page not found.' });
  const filePath = path.join(SITE_ROOT, fileName);
  try {
    const stat = await fs.promises.stat(filePath);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[path.extname(filePath)] || 'application/octet-stream',
      'Content-Length': stat.size,
      'Cache-Control': 'no-cache'
    });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  } catch {
    sendJson(res, 404, { error: 'Static site file is missing.' });
  }
}

http.createServer((req, res) => {
  handle(req, res).catch((error) => {
    const status = Number(error.status) || 502;
    if (!res.headersSent) sendJson(res, status, { error: error.message || 'Request failed.' });
    else res.end();
  });
}).listen(PORT, '0.0.0.0', () => {
  process.stdout.write('CyberShield gateway listening on port ' + PORT + '\n');
});

