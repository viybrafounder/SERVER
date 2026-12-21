const express = require('express');
const cors = require('cors');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

let RtcTokenBuilder, RtcRole;
try {
  const agoraToken = require('agora-token');
  RtcTokenBuilder = agoraToken.RtcTokenBuilder;
  RtcRole = agoraToken.RtcRole;
} catch (e) {
  try {
    const agoraAccessToken = require('agora-access-token');
    RtcTokenBuilder = agoraAccessToken.RtcTokenBuilder;
    RtcRole = agoraAccessToken.RtcRole;
  } catch (err) {
    console.error('Neither agora-token nor agora-access-token could be loaded:', err.message);
  }
}

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 8080;
// Security note: production-ல இவை Render Environment Variables-ல இருந்து மட்டும் வரணும்;
// GitHub repo public-ஆ இருந்தா Agora Certificate-ஐ rotate பண்ணிக்கோங்க.
const AGORA_APP_ID = process.env.AGORA_APP_ID || '796483ae1e4448c2a31d9f122561a2c8';
const AGORA_APP_CERTIFICATE = process.env.AGORA_APP_CERTIFICATE || 'a199c5bd432c4a7e98562738c9e70ecb';

// Expiration time in seconds (default 24h)
const EXPIRATION_TIME_IN_SECONDS = 3600 * 24;

const generateToken = (channelName, uid, roleInput) => {
  if (!AGORA_APP_ID || AGORA_APP_ID.trim() === '') {
    throw new Error('Server misconfiguration: AGORA_APP_ID is not configured');
  }
  if (!AGORA_APP_CERTIFICATE || AGORA_APP_CERTIFICATE.trim() === '') {
    throw new Error('Server misconfiguration: AGORA_APP_CERTIFICATE is not configured');
  }
  if (!channelName || typeof channelName !== 'string' || channelName.trim() === '') {
    throw new Error('Missing parameter: channelName is required');
  }

  const targetChannel = channelName.trim();
  const numericUid = Number(uid) || 0;
  let role = RtcRole ? (RtcRole.PUBLISHER || 1) : 1;
  if (roleInput === 'subscriber' || roleInput === 'audience' || roleInput === 2) {
    role = RtcRole ? (RtcRole.SUBSCRIBER || 2) : 2;
  }

  const currentTimestamp = Math.floor(Date.now() / 1000);
  const privilegeExpiredTs = currentTimestamp + EXPIRATION_TIME_IN_SECONDS;

  if (!RtcTokenBuilder) {
    throw new Error('Agora Token Builder library is not available on server');
  }

  const token = RtcTokenBuilder.buildTokenWithUid(
    AGORA_APP_ID,
    AGORA_APP_CERTIFICATE,
    targetChannel,
    numericUid,
    role,
    privilegeExpiredTs,
    privilegeExpiredTs
  );

  if (!token || typeof token !== 'string' || token.trim() === '') {
    throw new Error('Failed to generate valid Agora RTC token: token is empty');
  }

  return token;
};

app.get('/ping', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

app.post('/fetch-token', (req, res) => {
  try {
    const { channelName, uid, role } = req.body || {};
    console.log(`[TOKEN_SERVER] Request received | channel: "${channelName}", uid: ${uid}, role: ${role}`);
    const token = generateToken(channelName, uid, role);
    console.log(`[TOKEN_SERVER] Token generated successfully (length: ${token.length})`);
    return res.json({
      token,
      channelName: (channelName || '').trim(),
      uid: Number(uid) || 0,
    });
  } catch (error) {
    console.error('[TOKEN_SERVER_ERROR]', error.message);
    return res.status(500).json({ error: error.message });
  }
});

app.get('/rtc/:channelName/:role/:tokentype/:uid', (req, res) => {
  try {
    const { channelName, role, uid } = req.params;
    console.log(`[TOKEN_SERVER] GET Request | channel: "${channelName}", uid: ${uid}`);
    const token = generateToken(channelName, uid, role);
    return res.json({ rtcToken: token, token });
  } catch (error) {
    console.error('[TOKEN_SERVER_ERROR]', error.message);
    return res.status(500).json({ error: error.message });
  }
});

// ============================================================================
// Push Notification Relay (FCM HTTP v1 REST API, zero extra deps)
// ============================================================================
const crypto = require('crypto');
const https = require('https');

let cachedFcmAccessToken = '';
let cachedFcmTokenExpiryMs = 0;

const httpsJsonRequest = (urlStr, method, headers, bodyStr) =>
  new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 443,
        path: u.pathname + u.search,
        method,
        headers: {
          ...headers,
          'Content-Length': Buffer.byteLength(bodyStr),
        },
      },
      res => {
        let data = '';
        res.on('data', chunk => {
          data += chunk;
        });
        res.on('end', () => {
          resolve({ status: res.statusCode || 500, body: data });
        });
      },
    );
    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });

const getGoogleAccessToken = async serviceAccount => {
  if (cachedFcmAccessToken && Date.now() < cachedFcmTokenExpiryMs - 60000) {
    return cachedFcmAccessToken;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const claimB64 = Buffer.from(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore',
      aud: 'https://oauth2.googleapis.com/token',
      iat: nowSec,
      exp: nowSec + 3600,
    }),
  ).toString('base64url');

  const signInput = `${headerB64}.${claimB64}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signInput);
  const signatureB64 = signer.sign(serviceAccount.private_key, 'base64url');
  const assertion = `${signInput}.${signatureB64}`;

  const formBody = `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${encodeURIComponent(assertion)}`;
  const resp = await httpsJsonRequest(
    'https://oauth2.googleapis.com/token',
    'POST',
    { 'Content-Type': 'application/x-www-form-urlencoded' },
    formBody,
  );
  const parsed = JSON.parse(resp.body || '{}');
  if (!parsed.access_token) {
    throw new Error(`OAuth token exchange failed: ${resp.body}`);
  }
  cachedFcmAccessToken = parsed.access_token;
  cachedFcmTokenExpiryMs = Date.now() + (Number(parsed.expires_in || 3600) * 1000);
  return cachedFcmAccessToken;
};

const getFcmAccessToken = getGoogleAccessToken;

const decodeFirestoreValue = val => {
  if (!val || typeof val !== 'object') return undefined;
  if ('stringValue' in val) return val.stringValue;
  if ('booleanValue' in val) return Boolean(val.booleanValue);
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('timestampValue' in val) return val.timestampValue;
  if ('nullValue' in val) return null;
  if (val.arrayValue && Array.isArray(val.arrayValue.values)) {
    return val.arrayValue.values.map(decodeFirestoreValue);
  }
  if (val.mapValue && val.mapValue.fields) {
    return decodeFirestoreDocFields(val.mapValue.fields);
  }
  return undefined;
};

const decodeFirestoreDocFields = fields => {
  const out = {};
  if (!fields || typeof fields !== 'object') return out;
  for (const [k, v] of Object.entries(fields)) {
    out[k] = decodeFirestoreValue(v);
  }
  return out;
};

const normalizeServerGender = raw => {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'female' || s === 'f' || s === 'woman' || s === 'girl') return 'female';
  if (s === 'male' || s === 'm' || s === 'man' || s === 'boy') return 'male';
  return '';
};

const isServerFemaleOrHost = data => {
  const norm = normalizeServerGender(data?.gender);
  if (norm === 'female') return true;
  if (norm === 'male') return false;
  const role = String(data?.role || '').trim().toLowerCase();
  const kyc = String(data?.kyc_status || data?.kycStatus || '').trim().toLowerCase();
  return Boolean(data?.is_host || data?.isHost || role === 'host' || kyc === 'approved');
};

const isServerAccountSuspended = data => {
  if (!data) return false;
  if (data.is_suspended === true || data.isSuspended === true) return true;
  const st = String(data.account_status || data.accountStatus || data.status || '').trim().toLowerCase();
  return st === 'suspended' || st === 'banned' || st === 'deleted';
};

const lastOnlineNotifyMsBySender = new Map();
const ONLINE_NOTIFY_COOLDOWN_MS = 3 * 60 * 1000;
const ONLINE_NOTIFY_BATCH_LIMIT = 30;

const chatPushCooldowns = new Map();
const CHAT_PUSH_COOLDOWN_MS = 2000;

app.post('/send-push', async (req, res) => {
  try {
    const {
      token,
      type,
      direction,
      eventId,
      callRequestId,
      senderId,
      senderName,
      senderGender,
      receiverId,
      receiverGender,
      callType,
      receiverPlatform,
      receiverSupportsCallStateValidation,
      title,
      body,
    } = req.body || {};

    // Strict Male -> Female rule for chat/calls; allow user_online in either opposite-gender direction
    const sGender = String(senderGender || '').trim().toLowerCase();
    const rGender = String(receiverGender || '').trim().toLowerCase();
    const isOnlineAlert =
      type === 'user_online' &&
      ((direction === 'male_to_female' && sGender === 'male' && rGender === 'female') ||
        (direction === 'female_to_male' && sGender === 'female' && rGender === 'male'));
    if (!isOnlineAlert && (direction !== 'male_to_female' || sGender !== 'male' || rGender !== 'female')) {
      return res.json({ sent: false, skipped: true, reason: 'male_to_female_only' });
