/**
 * MP Telegram Bot + Weeztix/OpenTicket OAuth + Stats Polling + Trend + Event Night + Promo Codes
 * Render Free: instance spins down; we ACK webhook immediately + auto-poll on first command.
 *
 * ENV required:
 * BOT_TOKEN
 * OAUTH_CLIENT_ID
 * OAUTH_CLIENT_SECRET
 * OAUTH_CLIENT_REDIRECT
 * WEEZTIX_EVENT_GUID          (can be pure GUID OR "GUID?as=....")
 * MP_CAPACITY
 *
 * After connecting (seed only):
 * WEEZTIX_REFRESH_TOKEN
 *
 * Optional:
 * WEEZTIX_POLL_SECONDS (default 90)
 * ADMIN_CHAT_ID
 * WEEZTIX_API_BASE (default https://api.weeztix.com) - dashboard API base
 * WEEZTIX_AS (optional; if set, overrides any ?as=... embedded in WEEZTIX_EVENT_GUID)
 *
 * Orders stats (/trend_vendite, /best, /last10):
 * ORDERS_SINCE (ISO date, e.g. 2026-10-01) - when sales for the current event started; default: all orders
 * ORDER_CHANNELS (default "shop") - purchase channels counted as sales
 * NO_SALES_HOURS (default 12; 0 = off) - alert after this many hours without a sale
 *
 * Redis (Upstash REST):
 * REDIS_URL
 * REDIS_TOKEN
 */

const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const OrderStats = require('./orders-stats');

const app = express();
app.use(express.json());

// -------------------- Telegram --------------------
const BOT_TOKEN = process.env.BOT_TOKEN;
if (!BOT_TOKEN) {
  console.error('Missing BOT_TOKEN in environment');
  process.exit(1);
}
const TELEGRAM_API = `https://api.telegram.org/bot${BOT_TOKEN}`;

async function tgSend(chatId, text) {
  await axios.post(`${TELEGRAM_API}/sendMessage`, { chat_id: chatId, text }, { timeout: 15000 });
}

// Telegram message size limit: chunk long replies safely
async function tgSendLong(chatId, text, chunkSize = 3500) {
  if (!text || typeof text !== 'string') return;
  for (let i = 0; i < text.length; i += chunkSize) {
    await tgSend(chatId, text.slice(i, i + chunkSize));
  }
}

// -------------------- Generic retry helper --------------------
async function withRetry(fn, {
  retries = 2,
  initialDelayMs = 800,
  factor = 2,
  shouldRetry = (err) => {
    const status = err?.response?.status;
    const code = err?.code;
    if (code === 'ECONNABORTED') return true; // axios timeout
    if (!status) return true;                // network/DNS
    if (status === 429) return true;         // rate limit
    return false;
  }
} = {}) {
  let attempt = 0;
  let delay = initialDelayMs;
  while (true) {
    try {
      return await fn();
    } catch (e) {
      attempt++;
      if (attempt > retries || !shouldRetry(e)) throw e;
      await new Promise(r => setTimeout(r, delay));
      delay *= factor;
    }
  }
}

// -------------------- MP config --------------------
const MP_CAPACITY = Number(process.env.MP_CAPACITY || 0);
const ADMIN_CHAT_ID = process.env.ADMIN_CHAT_ID || null;

// Organizer opt-in alerts (DM)
const alertSubscribers = new Set();

// Overall event sell-out alerts (based on MP_CAPACITY)
const selloutAlerts = { p80: false, p90: false, p95: false, p100: false };

// Door alerts (scanned-based)
const doorAlerts = { p70: false, p85: false, p95: false };

// Per-ticket-wave alerts: ticketId -> {p80, p90, p100}
const ticketWaveAlerts = new Map();

function getTicketAlertState(id) {
  if (!ticketWaveAlerts.has(id)) ticketWaveAlerts.set(id, { p80: false, p90: false, p100: false });
  return ticketWaveAlerts.get(id);
}

async function broadcastAlert(message) {
  const ids = Array.from(alertSubscribers);
  for (const id of ids) {
    try {
      await tgSend(id, message);
    } catch {
      alertSubscribers.delete(id);
    }
  }
}

// -------------------- Redis (Upstash REST) --------------------
const REDIS_URL = process.env.REDIS_URL || '';
const REDIS_TOKEN = process.env.REDIS_TOKEN || '';

function redisAvailable() {
  return Boolean(REDIS_URL && REDIS_TOKEN);
}

async function redisGet(key) {
  if (!redisAvailable()) return null;
  try {
    const url = `${REDIS_URL}/get/${encodeURIComponent(key)}`;
    const r = await axios.post(url, null, {
      headers: { Authorization: `Bearer ${REDIS_TOKEN}` },
      timeout: 3000
    });
    return typeof r.data?.result === 'string' ? r.data.result : null;
  } catch (e) {
    console.error('Redis GET error:', e?.response?.data || e.message || e);
    return null;
  }
}

async function redisSet(key, value) {
  if (!redisAvailable()) return;
  try {
    const url = `${REDIS_URL}/set/${encodeURIComponent(key)}`;
    await axios.post(url, value, {
      headers: {
        Authorization: `Bearer ${REDIS_TOKEN}`,
        'Content-Type': 'text/plain'
      },
      timeout: 3000
    });
  } catch (e) {
    console.error('Redis SET error:', e?.response?.data || e.message || e);
  }
}

// -------------------- Ticket mapping (fallback — /event/{guid}/ticket 404s for this tenant) --------------------
const TICKET_MAP = {
  "04917b6f-5669-4d98-a85d-1c7f8be24e0b": "Wave 3",
  "2e7f5a74-b80f-49ce-bb8a-571fdde430c1": "Wave 1",
  "8ca0ea97-c33d-4803-a628-bbc962e13538": "Wave 2",
  "b69a81d2-5347-40bb-b5bd-2e7c8f647cad": "Omaggio"
};
const PRICE_MAP = {
  "Wave 1":   13.82,
  "Wave 2":   16.74,
  "Wave 3":   9.81,
  "Omaggio":  0
};

// Auto-discovered from /event/{guid}/ticket response
let weeztixTicketNameById = {};  // {guid: name}
let weeztixTicketPriceById = {}; // {guid: price_eur}
let weeztixTicketSoldOutById = {}; // {guid: true} when Weeztix flags the ticket as sold out

// Status fields a Weeztix ticket object may carry. The dashboard's manual ticket status
// ("Sold out", "Coming soon", ...) is exposed as status_overrule; the others are fallbacks.
const TICKET_STATUS_FIELDS = ['status_overrule', 'statusOverrule', 'status', 'state', 'availability'];

function ticketStatusSummary(t) {
  if (!t || typeof t !== 'object') return '';
  return TICKET_STATUS_FIELDS
    .filter(f => t[f] != null && t[f] !== '')
    .map(f => `${f}=${typeof t[f] === 'object' ? JSON.stringify(t[f]) : t[f]}`)
    .join(', ');
}

// Sold out is driven by the ticket's status as set in Weeztix, never by remaining stock:
// some waves are set to sold out for marketing while tickets are still left.
function isSoldOutFlag(t) {
  if (!t || typeof t !== 'object') return false;
  if (t.sold_out === true || t.soldOut === true || t.is_sold_out === true || t.isSoldOut === true) return true;
  return TICKET_STATUS_FIELDS.some(f => {
    const v = t[f];
    if (v == null || typeof v === 'object') return false;
    const st = String(v).toLowerCase().replace(/[\s-]/g, '_');
    return st === 'sold_out' || st === 'soldout';
  });
}

function ticketLabel(id) {
  return weeztixTicketNameById[id] || TICKET_MAP[id] || id;
}

// -------------------- OAuth connect/callback --------------------
let OAUTH_STATE = null;

app.get('/weeztix/connect', (req, res) => {
  OAUTH_STATE = crypto.randomBytes(16).toString('hex');

  const clientId = process.env.OAUTH_CLIENT_ID;
  const redirectUri = process.env.OAUTH_CLIENT_REDIRECT;

  if (!clientId || !redirectUri) {
    return res.status(500).send('Missing OAUTH_CLIENT_ID or OAUTH_CLIENT_REDIRECT in env');
  }

  const url = new URL('https://login.weeztix.com/login');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('state', OAUTH_STATE);

  return res.redirect(url.toString());
});

app.get('/weeztix/callback', async (req, res) => {
  try {
    const code = req.query.code;
    const state = req.query.state;

    if (!code) return res.status(400).send('Missing code');
    if (!state || state !== OAUTH_STATE) return res.status(400).send('Bad state');

    const clientId = process.env.OAUTH_CLIENT_ID;
    const clientSecret = process.env.OAUTH_CLIENT_SECRET;
    const redirectUri = process.env.OAUTH_CLIENT_REDIRECT;

    if (!clientId || !clientSecret || !redirectUri) {
      return res.status(500).send('Missing OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET / OAUTH_CLIENT_REDIRECT');
    }

    const params = new URLSearchParams();
    params.append('grant_type', 'authorization_code');
    params.append('client_id', clientId);
    params.append('client_secret', clientSecret);
    params.append('redirect_uri', redirectUri);
    params.append('code', code);

    const r = await axios.post('https://auth.weeztix.com/tokens', params, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      timeout: 15000
    });

    console.log('WEEZTIX TOKEN RESPONSE:', {
      has_access_token: !!r.data?.access_token,
      has_refresh_token: !!r.data?.refresh_token
    });

    if (r.data?.refresh_token && typeof r.data.refresh_token === 'string') {
      await redisSet('weeztix_refresh_token', r.data.refresh_token);
      console.log('🔑 Saved initial refresh_token to Redis');
    }

    return res.send('✅ Weeztix connected. Refresh token persisted to Redis.');
  } catch (e) {
    console.error('Callback error:', e?.response?.data || e.message || e);
    return res.status(500).send('Token exchange failed. Check logs.');
  }
});

// -------------------- Tokens --------------------
let WEEZTIX_ACCESS_TOKEN = null;
let WEEZTIX_REFRESH_TOKEN_RUNTIME = null;
let REFRESH_IN_FLIGHT = null;

(async () => {
  try {
    const fromRedis = await redisGet('weeztix_refresh_token');
    if (fromRedis) {
      WEEZTIX_REFRESH_TOKEN_RUNTIME = fromRedis;
      console.log('🔑 Loaded refresh token from Redis');
    } else if (process.env.WEEZTIX_REFRESH_TOKEN) {
      WEEZTIX_REFRESH_TOKEN_RUNTIME = process.env.WEEZTIX_REFRESH_TOKEN;
      console.log('🔑 Using refresh token from ENV (seeding Redis)');
      await redisSet('weeztix_refresh_token', WEEZTIX_REFRESH_TOKEN_RUNTIME);
    } else {
      console.warn('⚠️ No refresh token in Redis or ENV yet. Use /weeztix/connect.');
    }
  } catch (e) {
    console.error('Startup refresh token load error:', e?.message || e);
  }
})();

async function refreshAccessToken() {
  if (REFRESH_IN_FLIGHT) return REFRESH_IN_FLIGHT;

  REFRESH_IN_FLIGHT = (async () => {
    const clientId = process.env.OAUTH_CLIENT_ID;
    const clientSecret = process.env.OAUTH_CLIENT_SECRET;
    if (!clientId || !clientSecret) throw new Error('Missing OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET');

    const tokenFromRedis = await redisGet('weeztix_refresh_token');
    const refreshToken = tokenFromRedis || WEEZTIX_REFRESH_TOKEN_RUNTIME || process.env.WEEZTIX_REFRESH_TOKEN;
    if (!refreshToken) throw new Error('Missing refresh token');

    const basicAuth = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');

    const params = new URLSearchParams();
    params.append('grant_type', 'refresh_token');
    params.append('refresh_token', refreshToken);

    const r = await axios.post('https://auth.weeztix.com/tokens', params, {
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Authorization': `Basic ${basicAuth}`
      },
      timeout: 15000
    });

    const at = r.data?.access_token;
    const dotCount = (typeof at === 'string') ? (at.match(/\./g) || []).length : -1;
    console.log('🧪 access_token dots:', dotCount, 'type:', typeof at, 'preview:', (at || '').slice(0, 25));
    if (!at || typeof at !== 'string' || dotCount < 2) throw new Error('Non-JWT access_token');

    WEEZTIX_ACCESS_TOKEN = at;

    if (r.data.refresh_token && typeof r.data.refresh_token === 'string') {
      WEEZTIX_REFRESH_TOKEN_RUNTIME = r.data.refresh_token;
      await redisSet('weeztix_refresh_token', r.data.refresh_token);
      console.log('🔁 Refresh token rotated & persisted');

      if (ADMIN_CHAT_ID) {
        try { await tgSend(ADMIN_CHAT_ID, '🔁 Weeztix: refresh_token rotated and persisted to Redis.'); } catch (_) {}
      }
    }

    return WEEZTIX_ACCESS_TOKEN;
  })();

  try {
    return await REFRESH_IN_FLIGHT;
  } finally {
    REFRESH_IN_FLIGHT = null;
  }
}

async function ensureAccessToken() {
  if (!WEEZTIX_ACCESS_TOKEN) await refreshAccessToken();
}

// -------------------- Robust parsing of WEEZTIX_EVENT_GUID + ?as=... --------------------
// Night-only event (brunch event deleted)
const WEEZTIX_EVENT_GUID_NIGHT_RAW = (process.env.WEEZTIX_EVENT_GUID_NIGHT || process.env.WEEZTIX_EVENT_GUID || '').trim();
const WEEZTIX_EVENT_GUID_NIGHT = WEEZTIX_EVENT_GUID_NIGHT_RAW.split('?')[0];
const EMBEDDED_QS_PART = WEEZTIX_EVENT_GUID_NIGHT_RAW.split('?')[1];
const EMBEDDED_QS = EMBEDDED_QS_PART ? `?${EMBEDDED_QS_PART}` : '';

// Strip accidental leading '?as=' if user set the full query string instead of just the GUID value
const WEEZTIX_AS = (process.env.WEEZTIX_AS || '').trim().replace(/^\?as=/i, '').replace(/^as=/i, '');
const AS_QS = WEEZTIX_AS ? `?as=${encodeURIComponent(WEEZTIX_AS)}` : '';

function qsForDashboard() {
  return AS_QS || EMBEDDED_QS || '';
}

const WEEZTIX_EVENT_GUID = WEEZTIX_EVENT_GUID_NIGHT;

// -------------------- API base --------------------
const WEEZTIX_API_BASE = process.env.WEEZTIX_API_BASE || 'https://api.weeztix.com';
const WEEZTIX_POLL_SECONDS = Number(process.env.WEEZTIX_POLL_SECONDS || 90);

// -------------------- Company scoping --------------------
let weeztixCompanyGuid = null;

async function fetchCompanyGuidIfNeeded() {
  if (weeztixCompanyGuid) return weeztixCompanyGuid;

  const cached = await redisGet('weeztix_company_guid');
  if (cached) {
    weeztixCompanyGuid = cached;
    return weeztixCompanyGuid;
  }

  await ensureAccessToken();

  try {
    const r = await axios.get('https://auth.weeztix.com/users/me', {
      headers: { Authorization: `Bearer ${WEEZTIX_ACCESS_TOKEN}` },
      timeout: 15000
    });

    const data = r.data || {};
    const candidates = [];
    const pushIfGuid = (x) => { if (typeof x === 'string' && x.length >= 30) candidates.push(x); };

    if (Array.isArray(data.companies)) {
      for (const c of data.companies) {
        pushIfGuid(c?.guid);
        pushIfGuid(c?.id);
      }
    }
    pushIfGuid(data.company_guid);
    pushIfGuid(data.companyGuid);
    pushIfGuid(data.company?.guid);

    if (candidates.length) {
      weeztixCompanyGuid = candidates[0];
      await redisSet('weeztix_company_guid', weeztixCompanyGuid);
      return weeztixCompanyGuid;
    }
    return null;
  } catch {
    return null;
  }
}

async function weeztixGet(path, { timeout = 20000, companyScoped = false } = {}) {
  await ensureAccessToken();
  const headers = { Authorization: `Bearer ${WEEZTIX_ACCESS_TOKEN}` };
  if (companyScoped) {
    const cg = await fetchCompanyGuidIfNeeded();
    if (cg) headers['Company'] = cg;
  }
  return axios.get(`${WEEZTIX_API_BASE}${path}`, { headers, timeout });
}

// -------------------- Stats polling --------------------
let weeztixLastOkAt = null;
let weeztixLastError = null;
let weeztixLastRaw = null;
let weeztixTicketStats = []; // [{id, sold, scanned}]

const statsSeries = []; // [{ts, soldTotal, scannedTotal}]
const SERIES_KEEP_MS = 48 * 60 * 60 * 1000;

function parseWeeztixStats(data) {
  const out = [];

  // Multi-event envelope: top-level keys are event names, each value has .aggregations
  if (data && !data.aggregations && typeof data === 'object' && !Array.isArray(data)) {
    const eventEntries = Object.values(data).filter(v => v && v.aggregations);
    if (eventEntries.length) {
      for (const eventData of eventEntries) {
        for (const item of parseWeeztixStats(eventData)) {
          const existing = out.find(x => x.id === item.id);
          if (existing) { existing.sold += item.sold; existing.scanned += item.scanned; }
          else out.push({ ...item });
        }
      }
      return out;
    }
  }

  const aggs = data && data.aggregations ? data.aggregations : null;
  if (!aggs) return out;

  const getBuckets = (obj, path) => {
    let cur = obj;
    for (const p of path) {
      if (!cur || typeof cur !== 'object') return null;
      cur = cur[p];
    }
    return Array.isArray(cur) ? cur : null;
  };

  const soldBuckets =
    getBuckets(aggs, ['ticketCount', 'statistics', 'statistics', 'buckets']) ||
    getBuckets(aggs, ['ticketCount', 'statistics', 'buckets']) ||
    getBuckets(aggs, ['ticketCount', 'buckets']);

  if (!soldBuckets || soldBuckets.length === 0) return out;

  let scannedBuckets = null;
  for (const [k, v] of Object.entries(aggs)) {
    const key = String(k).toLowerCase();
    if (key.includes('scan') || key.includes('scanned') || key.includes('check') || key.includes('entry')) {
      scannedBuckets =
        getBuckets(v, ['statistics', 'statistics', 'buckets']) ||
        getBuckets(v, ['statistics', 'buckets']) ||
        getBuckets(v, ['buckets']);
      if (scannedBuckets && scannedBuckets.length) break;
    }
  }

  const soldById = {};
  for (const b of soldBuckets) if (b?.key) soldById[String(b.key)] = Number(b.doc_count || 0);

  const scannedById = {};
  if (scannedBuckets?.length) {
    for (const b of scannedBuckets) if (b?.key) scannedById[String(b.key)] = Number(b.doc_count || 0);
  }

  for (const [id, sold] of Object.entries(soldById)) {
    out.push({ id, sold, scanned: scannedById[id] || 0 });
  }
  return out;
}

async function fetchStatsForGuid(guid) {
  const statsUrl = `https://api.weeztix.com/statistics/dashboard/${guid}${qsForDashboard()}`;
  const callApi = async () => {
    await ensureAccessToken();
    return axios.get(statsUrl, {
      headers: { Authorization: `Bearer ${WEEZTIX_ACCESS_TOKEN}` },
      timeout: 30000
    });
  };
  try {
    return await withRetry(() => callApi(), { retries: 2, initialDelayMs: 800 });
  } catch (e) {
    const status = e?.response?.status;
    const msg = e?.response?.data?.error_description || '';
    if (status === 401 || (status === 400 && msg.includes('JWT'))) {
      await refreshAccessToken();
      return withRetry(() => callApi(), { retries: 2, initialDelayMs: 800 });
    }
    throw e;
  }
}

async function fetchWeeztixStats() {
  try {
    if (!WEEZTIX_EVENT_GUID) {
      weeztixLastError = 'Missing WEEZTIX_EVENT_GUID';
      return;
    }

    const allParsed = [];

    try {
      const resp = await fetchStatsForGuid(WEEZTIX_EVENT_GUID);
      weeztixLastRaw = resp.data ?? { _empty: true };
      const parsed = parseWeeztixStats(resp.data);
      allParsed.push(...parsed);
    } catch (e) {
      console.error(`fetchWeeztixStats: failed for guid ${WEEZTIX_EVENT_GUID}:`, e?.message || e);
    }

    const parsed = allParsed;
    if (!parsed.length) {
      weeztixLastError = 'Stats fetched but no data from any event GUID';
      return;
    }

    weeztixTicketStats = parsed;
    weeztixLastOkAt = new Date().toISOString();
    weeztixLastError = null;

    const soldTotalNow = weeztixTicketStats.reduce((sum, t) => sum + (Number(t.sold) || 0), 0);
    const scannedTotalNow = weeztixTicketStats.reduce((sum, t) => sum + (Number(t.scanned) || 0), 0);

    statsSeries.push({ ts: Date.now(), soldTotal: soldTotalNow, scannedTotal: scannedTotalNow });
    const cutoff = Date.now() - SERIES_KEEP_MS;
    while (statsSeries.length && statsSeries[0].ts < cutoff) statsSeries.shift();

    // Alerts
    if (MP_CAPACITY > 0 && alertSubscribers.size > 0) {
      const pctSold = soldTotalNow / MP_CAPACITY;
      if (pctSold >= 0.80 && !selloutAlerts.p80) { selloutAlerts.p80 = true; await broadcastAlert(`🔥 80% SOLD OUT\n\nVenduti: ${soldTotalNow}/${MP_CAPACITY}`); }
      if (pctSold >= 0.90 && !selloutAlerts.p90) { selloutAlerts.p90 = true; await broadcastAlert(`🚀 90% SOLD OUT\n\nVenduti: ${soldTotalNow}/${MP_CAPACITY}`); }
      if (pctSold >= 0.95 && !selloutAlerts.p95) { selloutAlerts.p95 = true; await broadcastAlert(`🚨 95% SOLD OUT\n\nVenduti: ${soldTotalNow}/${MP_CAPACITY}\nValuta chiusura biglietti.`); }
      if (pctSold >= 1.00 && !selloutAlerts.p100) { selloutAlerts.p100 = true; await broadcastAlert(`🟥 SOLD OUT\n\nVenduti: ${soldTotalNow}/${MP_CAPACITY}\nChiudi ticketing.`); }
    }

    if (MP_CAPACITY > 0 && alertSubscribers.size > 0 && scannedTotalNow > 0) {
      const pctDoor = scannedTotalNow / MP_CAPACITY;
      if (pctDoor >= 0.70 && !doorAlerts.p70) { doorAlerts.p70 = true; await broadcastAlert(`🚪 Porta: 70% capienza\nEntrati: ${scannedTotalNow}/${MP_CAPACITY}`); }
      if (pctDoor >= 0.85 && !doorAlerts.p85) { doorAlerts.p85 = true; await broadcastAlert(`⚠️ Porta: 85% capienza\nEntrati: ${scannedTotalNow}/${MP_CAPACITY}\nOcchio fila / sicurezza.`); }
      if (pctDoor >= 0.95 && !doorAlerts.p95) { doorAlerts.p95 = true; await broadcastAlert(`🚨 Porta: 95% capienza\nEntrati: ${scannedTotalNow}/${MP_CAPACITY}\nValuta STOP ingressi.`); }
    }

    // Per-ticket-wave alerts
    if (alertSubscribers.size > 0) {
      for (const t of weeztixTicketStats) {
        const cap = weeztixCapByTicketId[t.id];
        if (!cap || cap <= 0) continue;
        const sold = Number(t.sold) || 0;
        const remaining = Math.max(0, cap - sold);
        const pct = sold / cap;
        const label = ticketLabel(t.id);
        const state = getTicketAlertState(t.id);

        if (pct >= 0.80 && !state.p80) {
          state.p80 = true;
          await broadcastAlert(`🔥 ${label}: 80% esaurito\nVenduti: ${sold}/${cap} | Rimasti: ${remaining}`);
        }
        if (pct >= 0.90 && !state.p90) {
          state.p90 = true;
          await broadcastAlert(`🚀 ${label}: 90% esaurito\nVenduti: ${sold}/${cap} | Rimasti: ${remaining}`);
        }
        if (pct >= 1.00 && !state.p100) {
          state.p100 = true;
          await broadcastAlert(`🟥 ${label}: ESAURITO\nVenduti: ${sold}/${cap} | Rimasti: 0`);
        }
      }
    }

  } catch (e) {
    const code = e?.code;
    const status = e?.response?.status;
    const dataStr = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 800) : '';
    if (code === 'ECONNABORTED') weeztixLastError = `Timeout: stats call exceeded 30000ms`;
    else if (status) weeztixLastError = `HTTP ${status}: ${dataStr || '(no body)'}`;
    else weeztixLastError = e?.message || String(e);
  }
}

setInterval(fetchWeeztixStats, WEEZTIX_POLL_SECONDS * 1000);

// -------------------- Cold-start fix --------------------
const STATS_MAX_AGE_MS = 5 * 60 * 1000;

function lastOkAgeMs() {
  if (!weeztixLastOkAt) return Infinity;
  const ts = Date.parse(weeztixLastOkAt);
  return Number.isFinite(ts) ? (Date.now() - ts) : Infinity;
}

async function ensureStatsFresh() {
  if (lastOkAgeMs() > STATS_MAX_AGE_MS) {
    console.log('⏳ Cold-start or stale stats → auto-polling now...');
    await fetchWeeztixStats();
  }
}

// -------------------- Capacities (deep extraction + HARD OVERRIDE for available_stock) --------------------
let weeztixCapByTicketId = {};
let weeztixCapMetaByTicketId = {}; // {id: {fieldPath, rawValue, derived}}
let weeztixCapLastOkAt = null;
let weeztixCapLastError = null;
let weeztixCapDebug = [];

const CAP_CACHE_MAX_AGE_MS = 6 * 60 * 60 * 1000;

function capAgeMs() {
  if (!weeztixCapLastOkAt) return Infinity;
  const ts = Date.parse(weeztixCapLastOkAt);
  return Number.isFinite(ts) ? (Date.now() - ts) : Infinity;
}

function extractTicketArray(obj) {
  if (!obj) return null;
  if (Array.isArray(obj)) return obj;

  const candidates = [
    obj.tickets, obj.ticketTypes, obj.ticket_types, obj.ticket, obj.data, obj.results, obj.items
  ];
  for (const c of candidates) if (Array.isArray(c)) return c;

  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v) && k.toLowerCase().includes('ticket')) return v;
  }

  // Handle numeric-keyed object: {0: {...}, 1: {...}}
  const keys = Object.keys(obj);
  if (keys.length && keys.every(k => /^\d+$/.test(k))) {
    return keys.map(k => obj[k]);
  }

  return null;
}

function extractTicketId(t) {
  return t?.guid || t?.id || t?.ticket_guid || t?.ticketGuid || t?.ticket_type_guid || t?.ticketTypeGuid || null;
}

function collectNumericFields(obj, prefix = '', depth = 0, out = []) {
  if (!obj || typeof obj !== 'object' || depth > 6) return out;
  if (Array.isArray(obj)) {
    if (obj.length > 25) return out;
    obj.forEach((v, i) => collectNumericFields(v, `${prefix}[${i}]`, depth + 1, out));
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'number' && Number.isFinite(v)) out.push({ path, value: v });
    else if (typeof v === 'string' && v.trim() !== '' && !Number.isNaN(Number(v))) out.push({ path, value: Number(v) });
    else if (v && typeof v === 'object') collectNumericFields(v, path, depth + 1, out);
  }
  return out;
}

function scoreCapacityPath(pathLower) {
  let score = 0;

  // strong positives
  const strong = ['capacity', 'stock', 'inventory', 'quota', 'available_stock'];
  const medium = ['limit', 'max_sales', 'maxsales', 'max_tickets', 'maxtickets'];

  for (const s of strong) if (pathLower.includes(s)) score += 50;
  for (const m of medium) if (pathLower.includes(m)) score += 25;

  // big boost if explicitly available_stock
  if (pathLower.includes('available_stock')) score += 80;

  // negatives (avoid pricing / per-order limits)
  const negatives = [
    'price', 'vat', 'fee', 'commission', 'service', 'tax',
    'per_order', 'perorder', 'max_per', 'maxper', 'min_per', 'minper',
    'order', 'checkout'
  ];
  for (const n of negatives) if (pathLower.includes(n)) score -= 30;

  if (pathLower.endsWith('.capacity') || pathLower.endsWith('.stock') || pathLower.endsWith('.available_stock')) score += 20;
  return score;
}

function extractCapacityDeep(ticketObj, soldById) {
  const id = extractTicketId(ticketObj);
  const fields = collectNumericFields(ticketObj);

  if (!fields.length) return { cap: null, meta: null };

  let best = null;
  for (const f of fields) {
    const p = String(f.path || '');
    const pl = p.toLowerCase();
    const s = scoreCapacityPath(pl);
    if (s <= 0) continue;
    if (!best || s > best.score) best = { ...f, score: s };
  }
  if (!best) return { cap: null, meta: null };

  const pl = best.path.toLowerCase();
  // ✅ HARD EARLY RETURN: in this tenant, available_stock is TOTAL capacity, never remaining.
// This prevents any later logic from setting derived=true or altering cap.
if (pl.includes('available_stock')) {
  const cap = Number(best.value);
  if (!Number.isFinite(cap) || cap < 0) return { cap: null, meta: null };
  return {
    cap,
    meta: { fieldPath: best.path, rawValue: best.value, derived: false }
  };
}

  let cap = Number(best.value);
  let derived = false;

  // Derive only when clearly "remaining/left"
  if (
    pl.includes('remaining') ||
    pl.includes('left') ||
    pl.includes('remaining_count') ||
    pl.includes('remainingcount') ||
    pl.includes('stock_left') ||
    pl.includes('stockleft')
  ) {
    const sold = (soldById && id) ? Number(soldById[id] || 0) : 0;
    cap = Number(best.value) + sold;
    derived = true;
  }

  if (!Number.isFinite(cap) || cap < 0) return { cap: null, meta: null };

  return { cap, meta: { fieldPath: best.path, rawValue: best.value, derived } };
}

// Tries several Weeztix endpoints for an event's ticket list and returns the first non-empty one.
// /event/{guid}/ticket can 404 (wrong/recreated event GUID, or the ?as= scope hides it), so we also
// try without ?as= and the company-wide /ticket listing filtered by event.
function ticketBelongsToEvent(t, guid) {
  const ev = t?.event_id ?? t?.event_guid ?? t?.eventGuid ?? t?.event?.guid ?? t?.event?.id
    ?? (Array.isArray(t?.events) ? t.events.map(e => e?.guid || e?.id || e) : undefined);
  if (ev == null) return null; // unknown: no event field on the ticket
  return Array.isArray(ev) ? ev.includes(guid) : String(ev) === guid;
}

async function fetchEventTickets(guid, debug = []) {
  const qs = qsForDashboard();
  const sep = qs ? '&' : '?';
  const attempts = [
    { path: `/event/${guid}/ticket${qs}` },
    { path: `/event/${guid}/tickets${qs}` },
    ...(qs ? [{ path: `/event/${guid}/ticket` }] : []),
    { path: `/ticket${qs}${sep}event=${guid}`, filter: true },
    { path: `/ticket${qs}`, filter: true },
  ];

  for (const { path, filter } of attempts) {
    try {
      const r = await withRetry(
        () => weeztixGet(path, { timeout: 20000, companyScoped: true }),
        { retries: 1, initialDelayMs: 500 }
      );
      const data = r.data;
      let arr = extractTicketArray(data);
      const total = arr ? arr.length : 0;
      if (arr && filter) {
        const matched = arr.filter(t => ticketBelongsToEvent(t, guid) === true);
        const unknown = arr.every(t => ticketBelongsToEvent(t, guid) === null);
        // If tickets carry no event field we can't filter; keep only those already known for this event.
        arr = matched.length ? matched
          : unknown ? arr.filter(t => TICKET_MAP[extractTicketId(t)] || weeztixTicketNameById[extractTicketId(t)])
          : [];
      }
      debug.push({
        path, ok: true, status: r.status, items: total, kept: arr ? arr.length : 0,
        topKeys: data && typeof data === 'object' && !Array.isArray(data) ? Object.keys(data).slice(0, 12) : null
      });
      if (arr && arr.length) return { arr, path };
    } catch (e) {
      debug.push({ path, ok: false, status: e?.response?.status, msg: e?.message });
    }
  }
  return { arr: null, path: null };
}

async function fetchCapacitiesFromApi() {
  weeztixCapDebug = [];
  weeztixCapLastError = null;
  weeztixCapMetaByTicketId = {};

  if (!WEEZTIX_EVENT_GUID) {
    weeztixCapLastError = 'Missing WEEZTIX_EVENT_GUID';
    return;
  }

  const soldById = {};
  for (const t of weeztixTicketStats) soldById[t.id] = Number(t.sold || 0);

  const eventGuids = [WEEZTIX_EVENT_GUID];

  const combinedMap = {};
  const combinedMetaMap = {};
  const combinedNameById = {};
  const combinedPriceById = {};
  const combinedSoldOutById = {};

  for (const guid of eventGuids) {
    const { arr } = await fetchEventTickets(guid, weeztixCapDebug);
    if (!arr) continue;

    for (const t of arr) {
      const id = extractTicketId(t);
      if (!id) continue;

      const tName = t.name || t.title || t.label;
      if (tName) combinedNameById[String(id)] = tName;
      if (typeof t.min_price === 'number') combinedPriceById[String(id)] = t.min_price / 100;
      if (isSoldOutFlag(t)) combinedSoldOutById[String(id)] = true;

      const { cap, meta } = extractCapacityDeep(t, soldById);
      if (cap != null) {
        combinedMap[String(id)] = cap;
        if (meta) combinedMetaMap[String(id)] = meta;
      }
    }
  }

  if (Object.keys(combinedNameById).length || Object.keys(combinedMap).length) {
    weeztixCapByTicketId = combinedMap;
    weeztixCapMetaByTicketId = combinedMetaMap;
    Object.assign(weeztixTicketNameById, combinedNameById);
    Object.assign(weeztixTicketPriceById, combinedPriceById);
    weeztixTicketSoldOutById = combinedSoldOutById;
    weeztixCapLastOkAt = new Date().toISOString();
    weeztixCapLastError = null;

    await redisSet('weeztix_ticket_capacities', JSON.stringify({ ts: weeztixCapLastOkAt, map: combinedMap, metaMap: combinedMetaMap, nameById: combinedNameById, priceById: combinedPriceById, soldOutById: combinedSoldOutById }));
    return;
  }

  const all404 = weeztixCapDebug.length && weeztixCapDebug.every(d => !d.ok && d.status === 404);
  weeztixCapLastError = all404
    ? `Tutti gli endpoint ticket rispondono 404: l'evento ${WEEZTIX_EVENT_GUID} probabilmente non esiste più (o non è visibile con ?as=). Usa /debugevents e aggiorna WEEZTIX_EVENT_GUID.`
    : 'Could not auto-detect ticket capacities from API (endpoint/fields differ). Use /ticket_raw + /capacities_debug.';
}

async function ensureCapacitiesFresh() {
  if (capAgeMs() <= CAP_CACHE_MAX_AGE_MS && Object.keys(weeztixCapByTicketId).length) return;

  const cached = await redisGet('weeztix_ticket_capacities');
  if (cached) {
    try {
      const obj = JSON.parse(cached);
      if (obj?.map && typeof obj.map === 'object') {
        const redisAgeMs = obj.ts ? (Date.now() - Date.parse(obj.ts)) : Infinity;
        if (redisAgeMs <= CAP_CACHE_MAX_AGE_MS) {
          weeztixCapByTicketId = obj.map;
          weeztixCapMetaByTicketId = obj.metaMap || {};
          if (obj.nameById) Object.assign(weeztixTicketNameById, obj.nameById);
          if (obj.priceById) Object.assign(weeztixTicketPriceById, obj.priceById);
          weeztixTicketSoldOutById = obj.soldOutById || {};
          weeztixCapLastOkAt = obj.ts || new Date().toISOString();
          weeztixCapLastError = null;
          return;
        }
        // Redis cache is stale — fall through to live API fetch
      }
    } catch (_) {}
  }

  await fetchCapacitiesFromApi();
}

// -------------------- /biglietti helpers --------------------
function groupSoldByLabel() {
  const grouped = {};
  let total = 0;
  for (const t of weeztixTicketStats) {
    const label = ticketLabel(t.id);
    const v = Number(t.sold || 0);
    grouped[label] = (grouped[label] || 0) + v;
    total += v;
  }
  return { grouped, total };
}

function groupCapacityByLabel() {
  const grouped = {};
  let total = 0;
  for (const [ticketId, cap] of Object.entries(weeztixCapByTicketId || {})) {
    const label = ticketLabel(ticketId);
    const v = Number(cap || 0);
    if (!Number.isFinite(v) || v <= 0) continue;
    grouped[label] = (grouped[label] || 0) + v;
    total += v;
  }
  return { grouped, total };
}

// -------------------- Promo codes (/passwords) --------------------
function extractCouponTicketGuids(coupon) {
  const out = new Set();
  const pushGuid = (g) => { if (typeof g === 'string' && g.length >= 30) out.add(g); };

  const arrays = [
    coupon?.ticket_guids, coupon?.ticketGuids,
    coupon?.tickets, coupon?.ticket_types, coupon?.ticketTypes,
    coupon?.discounted_products, coupon?.discountedProducts,
    coupon?.applies_to_ticket_guids, coupon?.appliesToTicketGuids,
    coupon?.applies_to, coupon?.appliesTo
  ];

  for (const a of arrays) {
    if (Array.isArray(a)) {
      for (const x of a) {
        if (typeof x === 'string') pushGuid(x);
        else pushGuid(x?.guid || x?.id || x?.ticket_guid || x?.ticketGuid);
      }
    }
  }

  pushGuid(coupon?.ticket_guid);
  pushGuid(coupon?.ticketGuid);

  return Array.from(out);
}

function extractCouponCodesFromObject(coupon) {
  const out = [];
  const candidates = [coupon?.codes, coupon?.couponCodes, coupon?.coupon_codes, coupon?.couponcodes];
  for (const c of candidates) {
    if (Array.isArray(c)) {
      for (const x of c) {
        if (typeof x === 'string') out.push(x);
        else if (typeof x?.code === 'string') out.push(x.code);
      }
    }
  }
  return out;
}

function isCouponEnabled(c) {
  const status = String(c?.status || c?.state || '').toLowerCase();
  if (status && (status.includes('disabled') || status.includes('archived') || status.includes('trashed'))) return false;
  if (c?.deleted_at || c?.deletedAt || c?.archived_at || c?.archivedAt) return false;
  if (typeof c?.enabled === 'boolean') return c.enabled;
  if (typeof c?.active === 'boolean') return c.active;
  if (typeof c?.isActive === 'boolean') return c.isActive;
  return true;
}

async function fetchCouponCodesBestEffort(couponGuid) {
  const qs = qsForDashboard();
  const paths = [
    `/coupon/normal${qs}`,
    `/coupon/${couponGuid}${qs}`,
    `/coupon/${couponGuid}/codes${qs}`,
    `/coupon/${couponGuid}/couponcodes${qs}`,
    `/coupon/${couponGuid}/couponCodes${qs}`
  ];

  for (const p of paths) {
    try {
      const r = await weeztixGet(p, { timeout: 20000, companyScoped: true });
      const data = r.data;

      const embedded = extractCouponCodesFromObject(data);
      if (embedded.length) return embedded;

      if (Array.isArray(data)) {
        const codes = data.map(x => (typeof x === 'string' ? x : x?.code)).filter(Boolean);
        if (codes.length) return codes;
      }

      if (Array.isArray(data?.results)) {
        const codes = data.results.map(x => x?.code).filter(Boolean);
        if (codes.length) return codes;
      }
    } catch (_) {}
  }
  return [];
}

async function handlePasswordsCommand(chatId) {
  await ensureAccessToken();
  await fetchCompanyGuidIfNeeded();

  let coupons = [];
  try {
    const r = await weeztixGet(`/coupon/normal${qsForDashboard()}`, { timeout: 25000, companyScoped: true });
    coupons = Array.isArray(r.data) ? r.data : (Array.isArray(r.data?.results) ? r.data.results : []);
  } catch (e) {
    const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 1200) : (e?.message || String(e));
    await tgSend(chatId, `❌ /passwords: impossibile leggere i coupon.\nDettagli: ${detail}`);
    return;
  }

  coupons = coupons.filter(isCouponEnabled);
  if (!coupons.length) {
    await tgSend(chatId, '🔑 /passwords\nNessun promo code/coupon attivo trovato.');
    return;
  }

  const lines = [];
  lines.push('🔑 PASSWORDS (promo codes attivi)\n');

  for (const c of coupons) {
    const guid = c?.guid || c?.id;
    const name = c?.name || c?.title || c?.description || '(coupon)';
    const ticketGuids = extractCouponTicketGuids(c);
    const ticketLabels = ticketGuids.length ? Array.from(new Set(ticketGuids.map(ticketLabel))) : [];

    let codes = extractCouponCodesFromObject(c);
    if (!codes.length && guid) codes = await fetchCouponCodesBestEffort(guid);

    for (const code of codes) {
      lines.push(`• ${code} — ${name}${ticketLabels.length ? ` → ${ticketLabels.join(', ')}` : ''}`);
    }
  }

  await tgSendLong(chatId, lines.join('\n'));
}

// -------------------- Debug helpers --------------------
async function handleTicketRaw(chatId) {
  const qs = qsForDashboard();
  const events = [
    { label: 'NIGHT', guid: WEEZTIX_EVENT_GUID }
  ];
  for (const { label, guid } of events) {
    try {
      const dbg = [];
      const { arr, path } = await fetchEventTickets(guid, dbg);
      if (arr && arr.length) {
        const lines = arr.map(t => {
          const id = extractTicketId(t);
          const price = typeof t.min_price === 'number' ? `€${(t.min_price / 100).toFixed(2)}` : 'n/d';
          const status = ticketStatusSummary(t) || 'status=n/d';
          return `• ${t.name || '?'} | ${id || '?'} | stock=${t.available_stock ?? 'n/d'} | price=${price} | ${status}`;
        }).join('\n');
        await tgSend(chatId, `🧾 TICKET LIST – ${label} (${arr.length} types)\nvia ${path}\n\n${lines}`);
      } else {
        await tgSendLong(chatId, `🧾 TICKET RAW – ${label}: nessuna lista ticket trovata\n\n${JSON.stringify(dbg, null, 2).slice(0, 3500)}\n\nSe sono tutti 404, controlla il GUID con /debugevents.`);
      }
    } catch (e) {
      const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 1200) : (e?.message || String(e));
      await tgSend(chatId, `❌ /ticket_raw ${label} failed: ${detail}`);
    }
  }
}

// Probe likely Weeztix order/transaction endpoints and show status + shape of each,
// so we can see which one returns per-order data (timestamps, emails, amounts).
async function handleOrdersDebug(chatId) {
  const qs = qsForDashboard();
  const sep = qs ? '&' : '?';
  const g = WEEZTIX_EVENT_GUID;
  const paths = [
    `/order${qs}`,
    `/orders${qs}`,
    `/transaction${qs}`,
    `/transactions${qs}`,
    `/event/${g}/order${qs}`,
    `/event/${g}/orders${qs}`,
    `/event/${g}/transaction${qs}`,
    `/event/${g}/ticket/sold${qs}`,
    `/order${qs}${sep}event=${g}`,
    `/transaction${qs}${sep}event=${g}`
  ];

  const shapeOf = (v, depth = 0) => {
    if (Array.isArray(v)) return `array(${v.length})`;
    if (v && typeof v === 'object') return depth ? 'object' : `{${Object.keys(v).slice(0, 25).join(', ')}}`;
    return typeof v;
  };

  const lines = [];
  for (const path of paths) {
    try {
      const r = await weeztixGet(path, { timeout: 25000, companyScoped: true });
      const d = r.data;
      const arr = extractTicketArray(d) || (Array.isArray(d) ? d : null);
      lines.push(`✅ ${r.status} ${path}\n   shape: ${shapeOf(d)}${arr ? `\n   items: ${arr.length}\n   first: ${JSON.stringify(arr[0]).slice(0, 1200)}` : `\n   body: ${JSON.stringify(d).slice(0, 600)}`}`);
    } catch (e) {
      const st = e?.response?.status || 'ERR';
      const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 150) : (e?.message || '');
      lines.push(`❌ ${st} ${path}  ${detail}`);
    }
  }
  await tgSendLong(chatId, `🧪 ORDERS DEBUG\nEvent GUID: ${g}\n\n${lines.join('\n\n')}`);
}

// Inspect /orders metadata: pagination, sort order, available __filters/__includes/__rules,
// and what each include adds to an order. Used to design /trend, /best and /last10.
async function handleOrdersMeta(chatId) {
  const qs = qsForDashboard();
  const sep = qs ? '&' : '?';
  const g = WEEZTIX_EVENT_GUID;
  const out = [];
  const short = (v, n = 900) => JSON.stringify(v)?.slice(0, n);

  const base = await weeztixGet(`/orders${qs}`, { timeout: 25000, companyScoped: true });
  const d = base.data || {};
  const rows = Array.isArray(d.data) ? d.data : [];
  out.push(
    `PAGING: total=${d.total} per_page=${d.per_page} last_page=${d.last_page} current=${d.current_page}\n` +
    `FIRST created_at=${rows[0]?.created_at} | LAST on page=${rows[rows.length - 1]?.created_at}\n` +
    `ORDER KEYS: ${Object.keys(rows[0] || {}).join(', ')}\n` +
    `STATUSES on page: ${[...new Set(rows.map(r => r.status))].join(', ')}\n` +
    `__filters: ${short(d.__filters)}\n__includes: ${short(d.__includes)}\n__rules: ${short(d.__rules, 700)}`
  );

  const tryReq = async (label, path) => {
    try {
      const r = await weeztixGet(path, { timeout: 25000, companyScoped: true });
      const rr = Array.isArray(r.data?.data) ? r.data.data : [];
      const newKeys = Object.keys(rr[0] || {}).filter(k => !(k in (rows[0] || {})));
      out.push(`✅ ${label}: total=${r.data?.total} per_page=${r.data?.per_page} items=${rr.length}` +
        (newKeys.length ? `\n   new keys: ${newKeys.join(', ')}\n   sample: ${short(Object.fromEntries(newKeys.map(k => [k, rr[0][k]])), 1200)}` : ''));
    } catch (e) {
      out.push(`❌ ${label}: ${e?.response?.status || 'ERR'} ${short(e?.response?.data, 200) || e?.message}`);
    }
  };

  await tryReq('per_page=100', `/orders${qs}${sep}per_page=100`);
  const inc = d.__includes;
  const incNames = Array.isArray(inc) ? inc : (inc && typeof inc === 'object' ? Object.keys(inc) : []);
  for (const name of incNames.slice(0, 8)) {
    await tryReq(`include=${name}`, `/orders${qs}${sep}include=${encodeURIComponent(name)}`);
  }
  await tryReq('event filter (event_guid)', `/orders${qs}${sep}event_guid=${g}`);
  await tryReq('event filter (filter[event])', `/orders${qs}${sep}filter[event]=${g}`);

  await tgSendLong(chatId, `🧪 ORDERS META\n\n${out.join('\n\n')}`);
}

// -------------------- Orders (sales trend / best times / last buyers) --------------------
// /orders is company-wide (all events of the shop) and has no event filter, so use
// ORDERS_SINCE (ISO date, e.g. 2026-10-01) to mark when sales for the current event started.
// ORDER_CHANNELS: purchase channels counted as sales (default "shop").
const ORDERS_SINCE_MS = process.env.ORDERS_SINCE ? Date.parse(process.env.ORDERS_SINCE) || 0 : 0;
const ORDER_CHANNELS = (process.env.ORDER_CHANNELS || 'shop').split(',').map(s => s.trim()).filter(Boolean);
const ORDERS_CACHE_MS = 5 * 60 * 1000;
let ordersCache = { at: 0, rows: [] };
let ordersInflight = null;

async function fetchOrdersPage(page, perPage) {
  const qs = qsForDashboard();
  const sep = qs ? '&' : '?';
  const base = `/orders${qs}${sep}per_page=${perPage}&page=${page}&include=tickets_count`;
  const call = (path) => withRetry(() => weeztixGet(path, { timeout: 30000, companyScoped: true }), { retries: 2, initialDelayMs: 800 });
  try {
    return (await call(`${base}&status_equals=paid`)).data;
  } catch (e) {
    if (e?.response?.status === 400) return (await call(base)).data; // filter rejected: filter client-side below
    throw e;
  }
}

const keepOrder = (o) => o && o.status === 'paid' && ORDER_CHANNELS.includes(o.purchase_channel);

// All qualifying orders since ORDERS_SINCE (or ever), newest first. Cached for 5 min.
async function loadOrders({ force = false } = {}) {
  if (!force && Date.now() - ordersCache.at < ORDERS_CACHE_MS) return ordersCache.rows;
  if (ordersInflight) return ordersInflight;
  ordersInflight = (async () => {
    const seen = new Set();
    const rows = [];
    for (let page = 1; page <= 300; page++) {
      const d = await fetchOrdersPage(page, 100);
      const data = Array.isArray(d?.data) ? d.data : [];
      let oldest = Infinity;
      for (const o of data) {
        const r = OrderStats.toRow(o);
        if (r.ts < oldest) oldest = r.ts;
        if (!keepOrder(o) || seen.has(r.guid)) continue;
        if (ORDERS_SINCE_MS && r.ts < ORDERS_SINCE_MS) continue;
        seen.add(r.guid);
        rows.push(r);
      }
      if (!data.length || page >= (d.last_page || 1)) break;
      if (ORDERS_SINCE_MS && oldest < ORDERS_SINCE_MS) break; // newest-first: nothing older is needed
    }
    ordersCache = { at: Date.now(), rows };
    return rows;
  })().finally(() => { ordersInflight = null; });
  return ordersInflight;
}

// Only the latest orders (cheap): scans a few pages until n qualifying ones are found.
async function loadLatestOrders(n = 10) {
  const rows = [];
  for (let page = 1; page <= 5 && rows.length < n; page++) {
    const d = await fetchOrdersPage(page, 50);
    const data = Array.isArray(d?.data) ? d.data : [];
    for (const o of data) if (keepOrder(o)) rows.push(OrderStats.toRow(o));
    if (!data.length || page >= (d.last_page || 1)) break;
  }
  return rows;
}

async function handleOrdersCommand(chatId, kind) {
  try {
    if (kind === 'last10') {
      await tgSend(chatId, OrderStats.formatLast(await loadLatestOrders(10), 10));
      return;
    }
    const cold = Date.now() - ordersCache.at >= ORDERS_CACHE_MS;
    if (cold) await tgSend(chatId, '⏳ Carico gli ordini da Weeztix…');
    const rows = await loadOrders();
    if (!rows.length) {
      await tgSend(chatId, '📭 Nessun ordine pagato trovato' + (ORDERS_SINCE_MS ? ` dal ${process.env.ORDERS_SINCE}` : '') + '.');
      return;
    }
    if (kind === 'today') {
      await tgSend(chatId, OrderStats.formatToday(OrderStats.computeToday(rows, Date.now())));
    } else if (kind === 'trend') {
      await tgSend(chatId, OrderStats.formatTrend(OrderStats.computeTrend(rows, Date.now(), ORDERS_SINCE_MS)) +
        (ORDERS_SINCE_MS ? '' : '\n\nℹ️ ORDERS_SINCE non impostato: "dall\'inizio" include tutti gli eventi dello shop.'));
    } else {
      await tgSend(chatId, OrderStats.formatBest(OrderStats.computeBest(rows)));
    }
  } catch (e) {
    const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 800) : (e?.message || String(e));
    await tgSend(chatId, `❌ Errore ordini: ${detail}`);
  }
}

// -------------------- Waves (sold / share / revenue / scanned) --------------------
async function handleWavesCommand(chatId) {
  await ensureStatsFresh();
  await ensureCapacitiesFresh();
  if (!weeztixTicketStats.length) {
    await tgSend(chatId, `🎟 /waves: nessun dato ancora.\nUltimo OK: ${weeztixLastOkAt || 'mai'}\nErrore: ${weeztixLastError || '—'}`);
    return;
  }
  const by = {};
  for (const t of weeztixTicketStats) {
    const label = ticketLabel(t.id);
    const e = by[label] || (by[label] = { sold: 0, scanned: 0 });
    e.sold += Number(t.sold || 0);
    e.scanned += Number(t.scanned || 0);
  }
  const { grouped: caps } = groupCapacityByLabel();
  const totalSold = Object.values(by).reduce((a, e) => a + e.sold, 0);
  const totalScanned = Object.values(by).reduce((a, e) => a + e.scanned, 0);
  let revenue = 0;
  const lines = Object.entries(by).sort((a, b) => b[1].sold - a[1].sold).map(([label, e]) => {
    const price = PRICE_MAP[label];
    if (typeof price === 'number') revenue += price * e.sold;
    const share = totalSold ? Math.round((e.sold / totalSold) * 100) : 0;
    const cap = caps[label];
    return `• ${label}: ${e.sold} (${share}%)` +
      (cap ? ` · cap ${cap}, rimasti ${Math.max(0, cap - e.sold)}` : '') +
      (typeof price === 'number' && price > 0 ? ` · ~€${(price * e.sold).toFixed(0)}` : '') +
      (e.scanned ? ` · entrati ${e.scanned} (${Math.round((e.scanned / Math.max(1, e.sold)) * 100)}%)` : '');
  });
  await tgSendLong(chatId,
    `🎟 VENDITE PER WAVE\n\n${lines.join('\n')}\n\n` +
    `Totale: ${totalSold}${MP_CAPACITY ? `/${MP_CAPACITY}` : ''} venduti · ~€${revenue.toFixed(0)} (prezzi di listino, fee escluse)\n` +
    (totalScanned ? `🚪 Entrati: ${totalScanned} (${Math.round((totalScanned / Math.max(1, totalSold)) * 100)}% dei venduti)` : '🚪 Entrati: nessuna scansione ancora'));
}

// -------------------- Promo codes usage (best effort: shows whatever usage fields Weeztix exposes) --------------------
async function handlePromoCommand(chatId) {
  let coupons = [];
  try {
    const r = await weeztixGet(`/coupon/normal${qsForDashboard()}`, { timeout: 25000, companyScoped: true });
    coupons = Array.isArray(r.data) ? r.data : (Array.isArray(r.data?.results) ? r.data.results : (Array.isArray(r.data?.data) ? r.data.data : []));
  } catch (e) {
    const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 800) : (e?.message || String(e));
    await tgSend(chatId, `❌ /promo: impossibile leggere i coupon.\n${detail}`);
    return;
  }
  coupons = coupons.filter(isCouponEnabled);
  if (!coupons.length) { await tgSend(chatId, '🏷 /promo: nessun promo code attivo.'); return; }

  const usageKey = /(used|usage|redeem|uses|count|sold|orders)/i;
  const lines = [];
  let foundUsage = false;
  for (const c of coupons) {
    const name = c?.name || c?.title || c?.description || '(coupon)';
    const usage = Object.entries(c).filter(([k, v]) => typeof v === 'number' && usageKey.test(k));
    if (usage.length) foundUsage = true;
    lines.push(`• ${name}${usage.length ? ' — ' + usage.map(([k, v]) => `${k}=${v}`).join(', ') : ''}`);
  }
  await tgSendLong(chatId,
    `🏷 PROMO CODES (${coupons.length})\n\n${lines.join('\n')}\n\n` +
    (foundUsage ? '' : `ℹ️ Weeztix non espone l'uso dei coupon in questa lista, né sugli ordini.\nCampi disponibili: ${Object.keys(coupons[0] || {}).join(', ')}`));
}

// -------------------- No-sales alert --------------------
// Every 15 min: if the newest paid order is older than NO_SALES_HOURS (default 12; 0 = off),
// alert once per gap. Only between 09:00 and 23:00 Brussels time, and not once sold out.
const NO_SALES_HOURS = Number(process.env.NO_SALES_HOURS || 12);
let noSalesAlertedFor = 0;

async function checkNoSales() {
  try {
    if (!NO_SALES_HOURS || selloutAlerts.p100) return;
    const rows = await loadLatestOrders(1);
    if (!rows.length) return;
    const lastTs = Math.max(...rows.map(r => r.ts));
    const gapH = (Date.now() - lastTs) / 3600000;
    const hour = Number(new Intl.DateTimeFormat('en-GB', { timeZone: OrderStats.TZ, hour: 'numeric', hourCycle: 'h23' }).format(new Date()));
    if (gapH < NO_SALES_HOURS || noSalesAlertedFor === lastTs || hour < 9 || hour >= 23) return;
    noSalesAlertedFor = lastTs;
    const msg = `😴 Nessuna vendita da ${Math.floor(gapH)}h\nUltimo ordine: ${new Date(lastTs).toLocaleString('it-BE', { timeZone: OrderStats.TZ })}\nForse è ora di una story / un post?`;
    const targets = new Set([...alertSubscribers, ...(ADMIN_CHAT_ID ? [ADMIN_CHAT_ID] : [])].map(String));
    for (const id of targets) { try { await tgSend(id, msg); } catch (_) {} }
  } catch (e) {
    console.error('checkNoSales error:', e?.response?.data || e?.message || e);
  }
}
setInterval(checkNoSales, 15 * 60 * 1000);

async function handleCapacitiesDebug(chatId) {
  await ensureStatsFresh();
  await ensureCapacitiesFresh();

  const keys = Object.keys(weeztixCapByTicketId || {});
  const sample = keys.slice(0, 15).map(k => {
    const meta = weeztixCapMetaByTicketId[k];
    const m = meta ? ` (field=${meta.fieldPath}, derived=${meta.derived})` : '';
    return `• ${ticketLabel(k)} (${k.slice(0, 8)}…): cap=${weeztixCapByTicketId[k]}${m}`;
  }).join('\n');

  const dbg = JSON.stringify(weeztixCapDebug, null, 2).slice(0, 2500);

  await tgSendLong(chatId,
    `🧪 CAPACITIES DEBUG\n` +
    `Event GUID: ${WEEZTIX_EVENT_GUID}\n` +
    `QS used: ${qsForDashboard() || '(none)'}\n` +
    `Ultimo OK cap: ${weeztixCapLastOkAt || 'mai'}\n` +
    `Errore cap: ${weeztixCapLastError || '—'}\n` +
    `Entries: ${keys.length}\n\n` +
    `Sample:\n${sample || '(vuoto)'}\n\n` +
    `Tried endpoints:\n${dbg}`
  );
}

// -------------------- Spam guard ("SI MA STAI CALMO") --------------------
// If the same user prompts the bot 3 times within 60 seconds, reply with a warning.
const SPAM_WINDOW_MS = 60 * 1000;
const SPAM_THRESHOLD = 3;
const userPromptTimes = new Map(); // key: `${chatId}:${userId}` -> number[] (timestamps)

function registerPromptAndCheckSpam(chatId, userId) {
  const key = `${chatId}:${userId}`;
  const now = Date.now();
  const recent = (userPromptTimes.get(key) || []).filter(t => now - t < SPAM_WINDOW_MS);
  recent.push(now);

  if (recent.length >= SPAM_THRESHOLD) {
    userPromptTimes.delete(key); // reset so the warning fires once per burst
    return true;
  }
  userPromptTimes.set(key, recent);
  return false;
}

// Periodically drop stale entries so the map doesn't grow forever
setInterval(() => {
  const now = Date.now();
  for (const [key, times] of userPromptTimes) {
    if (!times.some(t => now - t < SPAM_WINDOW_MS)) userPromptTimes.delete(key);
  }
}, 5 * 60 * 1000).unref();

// -------------------- Telegram webhook (ACK immediately, process async) --------------------
app.post('/webhook', (req, res) => {
  res.sendStatus(200);

  setImmediate(async () => {
    try {
      const msg = req.body.message;
      if (!msg) return;

      const chatId = msg.chat.id;
      const text = (msg.text || '').trim();

      if (text && registerPromptAndCheckSpam(chatId, msg.from?.id ?? chatId)) {
        await tgSend(chatId, 'SI MA STAI CALMO');
      }

      // --- meta/ops ---
      if (text === '/whoami') {
        await tgSend(chatId, `🆔 Il tuo chat ID è: ${chatId}`);
        return;
      }

      if (text.startsWith('/auth_check')) {
        try {
          await refreshAccessToken();
          await tgSend(chatId, '✅ OAuth OK: access token ottenuto.');
        } catch (e) {
          const detail = e?.response?.data ? JSON.stringify(e.response.data) : (e?.message || String(e));
          await tgSend(chatId, `❌ OAuth FAIL: ${detail}`);
        }
        return;
      }

      if (text.startsWith('/poll_now')) {
        await fetchWeeztixStats();
        await tgSend(chatId, `✅ Poll fatto.\nUltimo OK: ${weeztixLastOkAt || 'mai'}\nErrore: ${weeztixLastError || '—'}`);
        return;
      }

      // --- alerts ---
      if (text.startsWith('/alerts_on')) {
        alertSubscribers.add(chatId);
        await tgSend(chatId, '🔔 Alert attivati.\nRiceverai notifiche al 80%, 90% e 100% (esaurito) per ogni wave.');
        return;
      }

      if (text.startsWith('/alerts_off')) {
        alertSubscribers.delete(chatId);
        await tgSend(chatId, '🔕 Alert disattivati.');
        return;
      }

      // --- debugging ---
      if (text.startsWith('/debugweeztix')) {
        await ensureStatsFresh();
        const sample = weeztixTicketStats.slice(0, 12)
          .map(t => `• ${ticketLabel(t.id)} (${t.id.slice(0, 8)}…) | sold=${t.sold} | scanned=${t.scanned}`)
          .join('\n');

        await tgSend(
          chatId,
          `🛠 DEBUG WEEZTIX\nUltimo OK: ${weeztixLastOkAt || 'mai'}\nErrore: ${weeztixLastError || '—'}\nTicket rows: ${weeztixTicketStats.length}\nSubs alerts: ${alertSubscribers.size}\nMP_CAPACITY: ${MP_CAPACITY || '—'}\n\nSample:\n${sample || '(vuoto)'}`
        );
        return;
      }

      if (text.startsWith('/debugweeztix_raw')) {
        await ensureStatsFresh();
        const preview = weeztixLastRaw ? JSON.stringify(weeztixLastRaw, null, 2).slice(0, 3500) : '(vuoto)';
        await tgSend(chatId, `🧾 WEEZTIX RAW (trimmed)\n\n${preview}`);
        return;
      }

      if (text.startsWith('/ticket_raw')) {
        await handleTicketRaw(chatId);
        return;
      }

      if (text.startsWith('/orders_meta')) {
        try {
          await handleOrdersMeta(chatId);
        } catch (e) {
          const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 800) : (e?.message || String(e));
          await tgSend(chatId, `❌ /orders_meta errore: ${detail}`);
        }
        return;
      }

      if (text.startsWith('/orders_debug')) {
        try {
          await handleOrdersDebug(chatId);
        } catch (e) {
          await tgSend(chatId, `❌ /orders_debug errore: ${e?.message || String(e)}`);
        }
        return;
      }

      if (text.startsWith('/debugevents')) {
        try {
          const qs = qsForDashboard();
          const r = await weeztixGet(`/event${qs}`, { timeout: 25000, companyScoped: true });
          const arr = Array.isArray(r.data) ? r.data
            : Array.isArray(r.data?.results) ? r.data.results
            : Array.isArray(r.data?.data) ? r.data.data
            : null;
          if (arr && arr.length) {
            const lines = arr.map(e => `• ${e.name || e.title || '?'} | ${e.guid || e.id || '?'}`).join('\n');
            await tgSend(chatId, `📋 EVENTI (${arr.length})\n\n${lines}`);
          } else {
            const preview = JSON.stringify(r.data, null, 2).slice(0, 3000);
            await tgSend(chatId, `📋 EVENTI RAW\n\n${preview}`);
          }
        } catch (e) {
          const detail = e?.response?.data ? JSON.stringify(e.response.data).slice(0, 1200) : (e?.message || String(e));
          await tgSend(chatId, `❌ /debugevents failed: ${detail}`);
        }
        return;
      }

      if (text.startsWith('/refresh_caps')) {
        await tgSend(chatId, '🔄 Svuoto cache capacità e ri-fetcho da API...');
        await redisSet('weeztix_ticket_capacities', '{}');
        weeztixCapByTicketId = {};
        weeztixCapMetaByTicketId = {};
        weeztixCapLastOkAt = null;
        ticketWaveAlerts.clear();
        await fetchCapacitiesFromApi();
        const count = Object.keys(weeztixCapByTicketId).length;
        await tgSend(chatId, count
          ? `✅ Capacità aggiornate: ${count} ticket trovati.\nUltimo OK: ${weeztixCapLastOkAt}`
          : `❌ Nessuna capacità trovata.\nErrore: ${weeztixCapLastError || '—'}`);
        return;
      }

      if (text.startsWith('/capacities_debug')) {
        await handleCapacitiesDebug(chatId);
        return;
      }

      // --- new features ---
      if (text.startsWith('/passwords')) {
        await handlePasswordsCommand(chatId);
        return;
      }

      if (text.startsWith('/biglietti')) {
        try {
        await ensureStatsFresh();
        await ensureCapacitiesFresh();

        const { grouped: soldByLabel, total: soldTotal } = groupSoldByLabel();
        const { grouped: capByLabel } = groupCapacityByLabel();

        if (!weeztixTicketStats.length && !Object.keys(capByLabel).length) {
          await tgSend(chatId,
            `🎟️ Nessun dato ancora.\n\n` +
            `Stats — Ultimo OK: ${weeztixLastOkAt || 'mai'}\nErrore: ${weeztixLastError || '—'}\n\n` +
            `Capacità — Ultimo OK: ${weeztixCapLastOkAt || 'mai'}\nErrore: ${weeztixCapLastError || '—'}\n\n` +
            `Prova /debugevents per vedere gli eventi disponibili, poi aggiorna WEEZTIX_EVENT_GUID_BRUNCH / WEEZTIX_EVENT_GUID_NIGHT e fai /refresh_caps.`
          );
          return;
        }

        // Build price-per-label map
        const priceByLabel = {};
        for (const t of weeztixTicketStats) {
          const label = ticketLabel(t.id);
          const price = weeztixTicketPriceById[t.id] ?? PRICE_MAP[label];
          if (typeof price === 'number' && !(label in priceByLabel)) priceByLabel[label] = price;
        }
        // Also pick up prices for labels that appear only in cap (no sales yet)
        for (const ticketId of Object.keys(weeztixCapByTicketId || {})) {
          const label = ticketLabel(ticketId);
          if (!(label in priceByLabel)) {
            const price = weeztixTicketPriceById[ticketId] ?? PRICE_MAP[label];
            if (typeof price === 'number') priceByLabel[label] = price;
          }
        }

        // Labels whose every ticket type is flagged sold out by Weeztix
        const flagIdsByLabel = {};
        for (const id of new Set([...weeztixTicketStats.map(t => t.id), ...Object.keys(weeztixCapByTicketId || {})])) {
          const label = ticketLabel(id);
          (flagIdsByLabel[label] || (flagIdsByLabel[label] = [])).push(!!weeztixTicketSoldOutById[id]);
        }
        const flaggedSoldOut = (label) => (flagIdsByLabel[label] || []).length > 0 && flagIdsByLabel[label].every(Boolean);

        const allLabelSet = new Set([...Object.keys(soldByLabel), ...Object.keys(capByLabel)]);
        const labels = [...allLabelSet].sort((a, b) => a.localeCompare(b, 'it'));
        const lines = labels.map(label => {
          const sold = soldByLabel[label] || 0;
          const cap = capByLabel[label];
          const price = priceByLabel[label];
          const priceStr = typeof price === 'number' ? ` | €${price.toFixed(2)}/cad` : '';
          if (typeof cap === 'number' && cap > 0) {
            const remaining = Math.max(0, cap - sold);
            const soldOut = flaggedSoldOut(label);
            return `${soldOut ? '🟥 SOLD OUT · ' : '• '}${label}${priceStr}: sold=${sold} | remaining=${remaining}/${cap}`;
          }
          const soldOut = flaggedSoldOut(label);
          return `${soldOut ? '🟥 SOLD OUT · ' : '• '}${label}${priceStr}: sold=${sold} | remaining=n/d`;
        }).join('\n\n');

        let revenue = 0;
        for (const t of weeztixTicketStats) {
          const price = weeztixTicketPriceById[t.id] ?? PRICE_MAP[ticketLabel(t.id)];
          if (typeof price === 'number') revenue += price * Number(t.sold || 0);
        }

        let soldPctLine = '';
        if (MP_CAPACITY > 0) {
          const pct = Math.round((soldTotal / MP_CAPACITY) * 100);
          soldPctLine = `\n📊 Sold-out: ${pct}% (${soldTotal}/${MP_CAPACITY})`;
        }

        const capNote = (Object.keys(weeztixCapByTicketId || {}).length)
          ? ''
          : '\nℹ️ Capacità per wave non trovata. Usa /ticket_raw e /capacities_debug.';

        await tgSend(
          chatId,
          `🎟 BIGLIETTI\n\n${lines}\n\nTotale sold: ${soldTotal}${soldPctLine}\n💸 Revenue stimata: €${revenue.toFixed(2)}\nAggiornato: ${weeztixLastOkAt || weeztixCapLastOkAt}${capNote}`
        );
        } catch (e) {
          await tgSend(chatId, `❌ /biglietti errore: ${e?.message || String(e)}`);
        }
        return;
      }

      if (text.startsWith('/oggi')) {
        await handleOrdersCommand(chatId, 'today');
        return;
      }

      if (text.startsWith('/waves')) {
        try { await handleWavesCommand(chatId); } catch (e) { await tgSend(chatId, `❌ /waves errore: ${e?.message || String(e)}`); }
        return;
      }

      if (text.startsWith('/promo')) {
        try { await handlePromoCommand(chatId); } catch (e) { await tgSend(chatId, `❌ /promo errore: ${e?.message || String(e)}`); }
        return;
      }

      if (text.startsWith('/trend_vendite')) {
        await handleOrdersCommand(chatId, 'trend');
        return;
      }

      if (text.startsWith('/best')) {
        await handleOrdersCommand(chatId, 'best');
        return;
      }

      if (text.startsWith('/last10')) {
        await handleOrdersCommand(chatId, 'last10');
        return;
      }

      // --- trend ---
      if (text.startsWith('/trend')) {
        await ensureStatsFresh();

        if (statsSeries.length < 2) {
          await tgSend(chatId, '📈 Trend: serve qualche minuto di dati. Fai /poll_now e riprova tra 2–3 minuti.');
          return;
        }

        const now = Date.now();
        const soldNow = statsSeries[statsSeries.length - 1].soldTotal;

        const findClosest = (msAgo) => {
          const target = now - msAgo;
          for (const p of statsSeries) if (p.ts >= target) return p;
          return statsSeries[0];
        };

        const p1h = findClosest(60 * 60 * 1000);
        const p24h = findClosest(24 * 60 * 60 * 1000);

        const delta1h = soldNow - p1h.soldTotal;
        const delta24h = soldNow - p24h.soldTotal;

        const hoursCovered24 = Math.max(1, (now - p24h.ts) / (60 * 60 * 1000));
        const avgPerHour24 = delta24h / hoursCovered24;

        let etaLine = '⏳ ETA sold-out: n/d';
        if (MP_CAPACITY > 0) {
          const remaining = Math.max(0, MP_CAPACITY - soldNow);
          const pace = delta1h > 0 ? delta1h : (avgPerHour24 > 0 ? avgPerHour24 : 0);

          if (remaining === 0) etaLine = '🟥 SOLD OUT';
          else if (pace > 0) {
            const etaTs = now + (remaining / pace) * 60 * 60 * 1000;
            etaLine = `⏳ ETA sold-out: ~${new Date(etaTs).toLocaleString('it-BE', { timeZone: 'Europe/Brussels' })} (pace ~${pace.toFixed(1)}/h)`;
          } else etaLine = '⏳ ETA sold-out: n/d (pace ~0)';
        }

        await tgSend(
          chatId,
          `📈 TREND VENDITE\n` +
          `Ultima ora: +${delta1h}\n` +
          `Media (ultime ${hoursCovered24.toFixed(1)}h): ${avgPerHour24.toFixed(1)}/h\n` +
          `${etaLine}\n` +
          `Venduti ora: ${soldNow}${MP_CAPACITY ? `/${MP_CAPACITY}` : ''}`
        );
        return;
      }

      // --- night ---
      if (text.startsWith('/night')) {
        await ensureStatsFresh();

        if (statsSeries.length < 2) {
          await tgSend(chatId, '🌙 Event Night: serve qualche punto dati. Fai /poll_now e riprova tra 2–3 minuti.');
          return;
        }

        const now = Date.now();
        const last = statsSeries[statsSeries.length - 1];

        const target15 = now - 15 * 60 * 1000;
        let p15 = null;
        for (const p of statsSeries) { if (p.ts >= target15) { p15 = p; break; } }
        p15 = p15 || statsSeries[0];

        const scannedNow = last.scannedTotal || 0;
        const soldNow = last.soldTotal || 0;

        const delta15 = scannedNow - (p15.scannedTotal || 0);
        const perHour = delta15 * 4;

        const useProxy = scannedNow === 0;
        const used = useProxy ? soldNow : scannedNow;

        let capLine = 'Capienza: n/d';
        if (MP_CAPACITY > 0) capLine = `Capienza: ${Math.round((used / MP_CAPACITY) * 100)}% (${used}/${MP_CAPACITY})`;

        const paceLine = useProxy
          ? '⚡ Ritmo ingressi: n/d (scanned non disponibile)'
          : `⚡ Ritmo ingressi (ult 15m): ${delta15} (+${perHour}/h)`;

        const proxyNote = useProxy
          ? '\nℹ️ Nota: non vedo “scanned” da Weeztix → uso i venduti come proxy (non ideale per la porta).'
          : '';

        await tgSend(
          chatId,
          `🌙 EVENT NIGHT\n🚪 Entrati: ${useProxy ? 'n/d' : scannedNow}\n🎟 Venduti: ${soldNow}\n${paceLine}\n📊 ${capLine}${proxyNote}`
        );
        return;
      }

      // Default: ignore unknown commands
    } catch (e) {
      console.error('Telegram webhook async error:', e?.response?.data || e.message || e);
      try {
        if (ADMIN_CHAT_ID) await tgSend(ADMIN_CHAT_ID, `⚠️ Bot error: ${e?.message || String(e)}`);
      } catch (_) {}
    }
  });
});

// -------------------- Root --------------------
app.get('/', (req, res) => {
  res.send('MP Telegram Bot is running 🇮🇹');
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
  process.exit(1);
});

const PORT = process.env.PORT || 3000;
// -------------------- Register Telegram webhook on startup --------------------
// Telegram only knows the webhook URL if someone set it. Re-register on every boot so a
// removed/changed webhook (or a redeploy to a new URL) heals itself.
// URL = WEBHOOK_URL if set (full URL), else RENDER_EXTERNAL_URL (set by Render) + /webhook.
async function ensureWebhook() {
  const base = (process.env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
  const url = process.env.WEBHOOK_URL || (base ? `${base}/webhook` : '');
  if (!url) {
    console.warn('⚠️ No WEBHOOK_URL / RENDER_EXTERNAL_URL: skipping setWebhook');
    return;
  }
  try {
    const info = (await axios.get(`${TELEGRAM_API}/getWebhookInfo`, { timeout: 15000 })).data?.result || {};
    if (info.url !== url) {
      await axios.post(`${TELEGRAM_API}/setWebhook`, { url }, { timeout: 15000 });
      console.log(`🔗 Webhook set to ${url} (was: ${info.url || 'none'})`);
    } else {
      console.log(`🔗 Webhook already correct: ${url}`);
    }
    if (info.last_error_message) console.warn('Telegram last webhook error:', info.last_error_message);
  } catch (e) {
    console.error('setWebhook failed:', e?.response?.data || e.message || e);
  }
}

const server = app.listen(PORT, () => {
  console.log('Bot live on port', PORT);
  ensureWebhook();
});
server.on('error', (err) => {
  console.error('Server listen error:', err);
  process.exit(1);
});
