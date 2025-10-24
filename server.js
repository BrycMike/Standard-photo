import 'dotenv/config';
import express from 'express';
import crypto from 'crypto';
import morgan from 'morgan';
import bodyParser from 'body-parser';
import Database from 'better-sqlite3';

// Node 18+ has global fetch
const app = express();
app.use(morgan('tiny'));

// IMPORTANT: We need the raw body for signature verification. Keep a raw copy alongside JSON.
app.use(bodyParser.json({ verify: (req, res, buf) => { req.rawBody = buf } }));
app.use(bodyParser.urlencoded({ extended: false, verify: (req, res, buf) => { req.rawBody = buf } }));

const {
  PORT = 3000,
  HITPAY_API_KEY,
  HITPAY_SALT,
  HITPAY_BASE = 'https://api.hit-pay.com/v1',
  PUBLIC_BASE_URL,
  CURRENCY = 'SGD',
  PRICE_PER_SESSION = '2.00',
  WEBHOOK_TOLERANCE_SEC = '600',
} = process.env;

if (!HITPAY_API_KEY || !HITPAY_SALT || !PUBLIC_BASE_URL) {
  console.warn('[WARN] Missing .env values. Fill HITPAY_API_KEY, HITPAY_SALT, PUBLIC_BASE_URL before production.');
}

// --- SQLite setup ---
const db = new Database('./db.sqlite');
db.pragma('journal_mode = wal');
db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    amount TEXT NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    provider_id TEXT,
    qr_text TEXT,
    qr_image_url TEXT,
    created_at INTEGER NOT NULL,
    paid_at INTEGER
  );
`);

function nowSec(){ return Math.floor(Date.now()/1000); }

// Generate a short, unique, URL-safe id
function genId() {
  return crypto.randomBytes(8).toString('hex');
}

// Create a payment request with QR code (no redirect flow)
app.post('/create-session', async (req, res) => {
  try {
    const sessionId = genId();
    const amount = (req.body?.amount ?? PRICE_PER_SESSION).toString();
    const currency = (req.body?.currency ?? CURRENCY).toString();
    const name = (req.body?.name ?? 'Standard Photos Session').toString();

    const params = new URLSearchParams();
    params.set('amount', amount);
    params.set('currency', currency);
    params.set('name', name);
    // Ask HitPay to generate a native QR for this request
    params.set('generate_qr', 'true');
    // Optional: restrict methods if you want QR-only methods. Otherwise HitPay decides.
    // params.append('payment_methods[]', 'paynow'); // example

    // Optionally attach metadata for reconciliation
    params.set('reference_number', sessionId);
    params.set('webhook', `${PUBLIC_BASE_URL}/hitpay-webhook`);

    const resp = await fetch(`${HITPAY_BASE}/payment-requests`, {
      method: 'POST',
      headers: {
        'X-BUSINESS-API-KEY': HITPAY_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: params.toString()
    });

    const data = await resp.json();
    if (!resp.ok) {
      console.error('HitPay create error:', data);
      return res.status(500).json({ ok:false, error: 'hitpay_error', details: data });
    }

    // HitPay response fields vary; support both qr_text and qr_image_url if present
    const qrText = data?.qr_text || data?.qrcode_text || null;
    const qrImageUrl = data?.qr_image_url || data?.qrcode_url || null;
    const providerId = data?.id || data?.payment_request_id || null;

    db.prepare(`INSERT INTO sessions (id, amount, currency, status, provider_id, qr_text, qr_image_url, created_at)
                VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)`)
      .run(sessionId, amount, currency, providerId, qrText, qrImageUrl, nowSec());

    return res.json({
      ok: true,
      sessionId,
      amount, currency,
      providerId,
      qr_text: qrText,
      qr_image_url: qrImageUrl
    });
  } catch (e) {
    console.error('create-session error', e);
    return res.status(500).json({ ok:false, error: 'server_error' });
  }
});

// HitPay webhook – verify signature & mark session paid
// Header name differs in docs; we allow a few common variants
function getSignatureHeader(req){
  return req.header('X-Hitpay-Signature') || req.header('x-hitpay-signature') ||
         req.header('X-Signature') || req.header('x-signature');
}

// HMAC check – HitPay typically signs the raw body with your SALT
function isValidSignature(rawBody, signature){
  if (!signature || !HITPAY_SALT) return false;
  const digest = crypto.createHmac('sha256', HITPAY_SALT).update(rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(digest));
}

app.post('/hitpay-webhook', (req, res) => {
  const sig = getSignatureHeader(req);
  const raw = req.rawBody || Buffer.from(JSON.stringify(req.body));
  const valid = isValidSignature(raw, sig);
  if (!valid){
    console.warn('[WEBHOOK] Invalid signature');
    return res.status(400).send('bad signature');
  }

  const p = req.body || {};
  // Expect fields like: status, payment_request_id, reference_number
  const status = (p.status || '').toLowerCase();
  const paymentReqId = p.payment_request_id || p.id || null;
  const reference = p.reference_number || null;

  // Try match by reference first (our sessionId), then provider id
  let row = null;
  if (reference){
    row = db.prepare('SELECT * FROM sessions WHERE id = ?').get(reference);
  }
  if (!row && paymentReqId){
    row = db.prepare('SELECT * FROM sessions WHERE provider_id = ?').get(paymentReqId);
  }
  if (!row){
    console.warn('[WEBHOOK] Session not found for payload:', p);
    return res.status(200).send('ok'); // don't retry endlessly
  }

  if (status === 'completed' || status === 'succeeded' || status === 'paid'){
    db.prepare('UPDATE sessions SET status = ?, paid_at = ? WHERE id = ?')
      .run('paid', nowSec(), row.id);
  } else if (status === 'failed' || status === 'cancelled' || status === 'expired'){
    db.prepare('UPDATE sessions SET status = ? WHERE id = ?').run(status, row.id);
  }

  return res.status(200).send('ok');
});

// Kiosk polls here to know if payment finished
app.get('/status/:id', (req, res) => {
  const id = req.params.id;
  const row = db.prepare('SELECT * FROM sessions WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ ok:false, error:'not_found' });
  return res.json({ ok:true, status: row.status, qr_text: row.qr_text, qr_image_url: row.qr_image_url });
});

app.listen(PORT, () => {
  console.log(`[Standard Photos] Backend running on :${PORT}`);
});
