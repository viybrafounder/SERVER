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
    privilegeExpiredTs,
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
  cachedFcmTokenExpiryMs = Date.now() + Number(parsed.expires_in || 3600) * 1000;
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
const PER_MALE_ONLINE_COOLDOWN_MS = 5 * 60 * 1000; // 5 mins per individual male user
let lastFemaleToMaleOnlineNotifyMs = 0;
const FEMALE_TO_MALE_COOLDOWN_MS = 15 * 60 * 1000; // 15 mins global cooldown for male recipients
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
      gameType,
      receiverPlatform,
      receiverSupportsCallStateValidation,
      title,
      body,
    } = req.body || {};

    const sGender = String(senderGender || '').trim().toLowerCase();
    const rGender = String(receiverGender || '').trim().toLowerCase();
    const isOnlineAlert =
      type === 'user_online' &&
      ((direction === 'male_to_female' && sGender === 'male' && rGender === 'female') ||
        (direction === 'female_to_male' && sGender === 'female' && rGender === 'male'));
    if (!isOnlineAlert && (direction !== 'male_to_female' || sGender !== 'male' || rGender !== 'female')) {
      return res.json({ sent: false, skipped: true, reason: 'male_to_female_only' });
    }

    if (!token || !title || !body) {
      return res.status(400).json({ sent: false, error: 'Missing token, title, or body' });
    }

    const rawSa = process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '';
    if (!rawSa.trim()) {
      return res.status(503).json({
        sent: false,
        error: 'FIREBASE_SERVICE_ACCOUNT_JSON is not configured on push server',
      });
    }

    const serviceAccount = JSON.parse(rawSa);
    const projectId = serviceAccount.project_id || 'viybra-backup-6d378';
    const accessToken = await getFcmAccessToken(serviceAccount);

    const platform = String(receiverPlatform || '').trim().toLowerCase();
    const isCallLifecyclePush =
      type === 'incoming_call' || type === 'call_cancelled' || type === 'missed_call';
    const isDataOnlyCallPush = type === 'call_cancelled';

    const androidConfig = {
      priority: 'high',
      ...(type === 'incoming_call'
        ? {
            ttl: '25s',
            notification: {
              channel_id: 'viybra_incoming_calls_v2',
              icon: 'ic_stat_viybra',
              color: '#000000',
              sound: 'default',
              default_vibrate_timings: true,
              notification_priority: 'PRIORITY_MAX',
              visibility: 'PUBLIC',
              ...(eventId || callRequestId ? { tag: String(eventId || `incoming_${callRequestId}`) } : {}),
            },
          }
        : type === 'call_cancelled'
          ? { ttl: '0s' }
          : {
              ttl: '120s',
              notification: {
                channel_id: 'viybra_female_alerts',
                icon: 'ic_stat_viybra',
                color: '#000000',
                sound: 'default',
                default_vibrate_timings: true,
              },
            }),
    };

    const fcmPayload = JSON.stringify({
      message: {
        token,
        ...(!isDataOnlyCallPush && type !== 'call_cancelled'
          ? {
              notification: {
                title: String(title),
                body: String(body),
              },
            }
          : {}),
        android: androidConfig,
        data: {
          direction: String(direction || 'male_to_female'),
          type: String(type || 'chat'),
          eventId: String(eventId || ''),
          callRequestId: String(callRequestId || ''),
          senderId: String(senderId || ''),
          senderName: String(senderName || ''),
          receiverId: String(receiverId || ''),
          receiverPlatform: platform || 'android',
          callType: String(callType || 'audio'),
          gameType: String(gameType || ''),
          title: String(title),
          body: String(body),
          isCallLifecyclePush: String(isCallLifecyclePush),
        },
      },
    });

    const fcmResp = await httpsJsonRequest(
      `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`,
      'POST',
      {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      fcmPayload,
    );

    if (fcmResp.status >= 200 && fcmResp.status < 300) {
      return res.json({ sent: true });
    }
    return res.status(fcmResp.status).json({ sent: false, details: fcmResp.body });
  } catch (err) {
    console.error('[PUSH_SERVER_ERROR]', err.message);
    return res.status(500).json({ sent: false, error: err.message });
  }
});

/**
 * Notify the last 30 recently active offline opposite-gender users
 * when a Male or KYC-approved Female comes online (matching BAE logic, 30 on both sides).
 */
app.post('/notify-online', async (req, res) => {
  try {
    const { senderId, senderName, senderGender, eventId, force } = req.body || {};
    const cleanSenderId = String(senderId || '').trim();
    const sGender = normalizeServerGender(senderGender);
    if (!cleanSenderId || (sGender !== 'male' && sGender !== 'female')) {
      return res.status(400).json({ sent: false, error: 'Missing valid senderId or senderGender' });
    }

    const nowMs = Date.now();
    if (!force) {
      if (sGender === 'male') {
        const lastSentMs = lastOnlineNotifyMsBySender.get(cleanSenderId) || 0;
        if (nowMs - lastSentMs < PER_MALE_ONLINE_COOLDOWN_MS) {
          return res.json({ sent: false, throttled: true, reason: 'user_cooldown' });
        }
      } else {
        if (lastFemaleToMaleOnlineNotifyMs && nowMs - lastFemaleToMaleOnlineNotifyMs < FEMALE_TO_MALE_COOLDOWN_MS) {
          return res.json({ sent: false, throttled: true, reason: 'male_global_cooldown' });
        }
      }
    }

    const rawSa = process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '';
    if (!rawSa.trim()) {
      return res.status(503).json({
        sent: false,
        error: 'FIREBASE_SERVICE_ACCOUNT_JSON is not configured on push server',
      });
    }

    const serviceAccount = JSON.parse(rawSa);
    const projectId = serviceAccount.project_id || 'viybra-backup-6d378';
    const accessToken = await getGoogleAccessToken(serviceAccount);

    const targetGender = sGender === 'male' ? 'female' : 'male';
    const genderValues =
      targetGender === 'female'
        ? [{ stringValue: 'Female' }, { stringValue: 'female' }, { stringValue: 'FEMALE' }]
        : [{ stringValue: 'Male' }, { stringValue: 'male' }, { stringValue: 'MALE' }];

    // Query target gender users directly (single-field IN requires no composite index)
    const runQueryResp = await httpsJsonRequest(
      `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents:runQuery`,
      'POST',
      {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      JSON.stringify({
        structuredQuery: {
          from: [{ collectionId: 'users' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'gender' },
              op: 'IN',
              value: { arrayValue: { values: genderValues } },
            },
          },
          limit: 150,
        },
      }),
    );

    if (runQueryResp.status < 200 || runQueryResp.status >= 300) {
      return res.status(runQueryResp.status).json({
        sent: false,
        error: 'Firestore query failed',
        details: runQueryResp.body,
      });
    }

    let rows = [];
    try {
      rows = JSON.parse(runQueryResp.body || '[]');
    } catch {
      rows = [];
    }

    const direction = sGender === 'male' ? 'male_to_female' : 'female_to_male';
    const targetTab = sGender === 'male' ? 'calls' : 'home';
    let resolvedSenderName = String(senderName || '').trim();

    if (!resolvedSenderName) {
      try {
        const senderDocResp = await httpsJsonRequest(
          `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/users/${encodeURIComponent(cleanSenderId)}`,
          'GET',
          { Authorization: `Bearer ${accessToken}` },
          '',
        );
        if (senderDocResp.status >= 200 && senderDocResp.status < 300) {
          const parsedDoc = JSON.parse(senderDocResp.body || '{}');
          const senderData = decodeFirestoreDocFields(parsedDoc.fields);
          resolvedSenderName = String(senderData.display_name || senderData.name || '').trim();
          if (isServerAccountSuspended(senderData)) {
            return res.json({ sent: false, skipped: true, reason: 'sender_suspended' });
          }
          if (sGender === 'female') {
            const kyc = String(senderData.kyc_status || senderData.kycStatus || '').trim().toLowerCase();
            if (kyc && kyc !== 'approved') {
              return res.json({ sent: false, skipped: true, reason: 'female_kyc_not_approved' });
            }
          }
        }
      } catch {}
    }

    const candidates = [];
    for (const row of rows) {
      const doc = row?.document;
      if (!doc?.name || !doc?.fields) continue;
      const docUid = doc.name.split('/').pop() || '';
      if (docUid === cleanSenderId) continue;

      const data = decodeFirestoreDocFields(doc.fields);
      if (isServerAccountSuspended(data)) continue;

      // Skip users who are ALREADY ONLINE or IN A CALL (same as BAE)
      if (data.is_online === true || data.call_state === 'in_call' || data.call_state === 'busy') {
        continue;
      }

      const rNorm = normalizeServerGender(data.gender);
      const rIsFemale = isServerFemaleOrHost(data);

      if (targetGender === 'female') {
        if (!rIsFemale || rNorm === 'male') continue;
        const kyc = String(data.kyc_status || data.kycStatus || '').trim().toLowerCase();
        if (kyc === 'pending' || kyc === 'rejected' || kyc === 'removed' || kyc === 'none') continue;
      } else {
        if (rNorm !== 'male' || rIsFemale) continue;
      }

      const rawLastSeen = data.last_seen || data.updated_at || data.fcm_updated_at || '';
      const lastSeenMs = rawLastSeen ? new Date(rawLastSeen).getTime() || 0 : 0;
      const token = String(data.fcm_token || '').trim();

      candidates.push({ uid: docUid, token, lastSeenMs });
    }

    // Sort by last_seen descending and take top 30 most recently active offline users
    candidates.sort((a, b) => b.lastSeenMs - a.lastSeenMs);
    const top30 = candidates.slice(0, ONLINE_NOTIFY_BATCH_LIMIT);

    const seenTokens = new Set();
    const recipients = [];
    for (const c of top30) {
      if (c.token && c.token.length > 10 && !seenTokens.has(c.token)) {
        seenTokens.add(c.token);
        recipients.push({ uid: c.uid, token: c.token });
      }
    }

    const displayName = resolvedSenderName || (sGender === 'female' ? 'A friend' : 'Someone');
    const title = `${displayName} is Online Now 🟢`;
    const body =
      sGender === 'female'
        ? `Tap to call or chat with ${displayName} on Viybra`
        : `Open Viybra & go online to connect with ${displayName}`;
    const cleanEventId = String(eventId || `online_${cleanSenderId}_${nowMs}`);

    const buildAndroidAndData = (receiverId = '') => ({
      android: {
        priority: 'high',
        ttl: '300s',
        notification: {
          channel_id: 'viybra_female_alerts',
          icon: 'ic_stat_viybra',
          color: '#000000',
          sound: 'default',
          default_vibrate_timings: true,
        },
      },
      data: {
        direction,
        type: 'user_online',
        eventId: cleanEventId,
        senderId: cleanSenderId,
        senderName: displayName,
        senderGender: sGender === 'female' ? 'Female' : 'Male',
        receiverId,
        targetTab,
        title,
        body,
      },
    });

    let notifiedCount = 0;
    let mode = 'direct_token_multicast';

    if (recipients.length > 0) {
      const results = await Promise.allSettled(
        recipients.map(r => {
          const fcmPayload = JSON.stringify({
            message: {
              token: r.token,
              notification: { title, body },
              ...buildAndroidAndData(r.uid),
            },
          });
          return httpsJsonRequest(
            `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`,
            'POST',
            {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${accessToken}`,
            },
            fcmPayload,
          );
        }),
      );

      notifiedCount = results.filter(
        r => r.status === 'fulfilled' && r.value.status >= 200 && r.value.status < 300,
      ).length;
    } else {
      // Fallback broadcast to gender topic (same as BAE)
      const fallbackTopic = targetGender === 'female' ? 'female_users' : 'male_users';
      mode = `topic_${fallbackTopic}`;
      const topicPayload = JSON.stringify({
        message: {
          topic: fallbackTopic,
          notification: { title, body },
          ...buildAndroidAndData(''),
        },
      });
      const topicResp = await httpsJsonRequest(
        `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`,
        'POST',
        {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        topicPayload,
      );
      if (topicResp.status >= 200 && topicResp.status < 300) {
        notifiedCount = 1;
      }
    }

    if (sGender === 'male') {
      lastOnlineNotifyMsBySender.set(cleanSenderId, nowMs);
      if (lastOnlineNotifyMsBySender.size > 1000) {
        const oldestKey = lastOnlineNotifyMsBySender.keys().next().value;
        if (oldestKey) lastOnlineNotifyMsBySender.delete(oldestKey);
      }
    } else {
      lastFemaleToMaleOnlineNotifyMs = nowMs;
    }

    return res.json({
      sent: true,
      notifiedCount,
      candidateCount: top30.length,
      targetGender,
      mode,
    });
  } catch (err) {
    console.error('[ONLINE_PUSH_SERVER_ERROR]', err.message);
    return res.status(500).json({ sent: false, error: err.message });
  }
});

/**
 * Bidirectional chat push notification (Male -> Female & Female -> Male).
 * Zero extra deps: uses Firestore REST batchGet + FCM HTTP v1 REST API.
 */
app.post('/notify-chat', async (req, res) => {
  try {
    const {
      senderId,
      receiverId,
      chatId,
      messageText = '',
      messageType = 'text',
    } = req.body || {};

    const cleanSenderId = String(senderId || '').trim();
    const cleanReceiverId = String(receiverId || '').trim();
    const cleanChatId = String(chatId || '').trim();

    if (
      !cleanSenderId ||
      !cleanReceiverId ||
      !cleanChatId ||
      cleanSenderId === cleanReceiverId ||
      cleanSenderId === '.' ||
      cleanSenderId === '..' ||
      cleanReceiverId === '.' ||
      cleanReceiverId === '..' ||
      cleanSenderId.includes('/') ||
      cleanReceiverId.includes('/')
    ) {
      return res.status(400).json({ sent: false, error: 'Invalid chat notification payload' });
    }

    const cooldownKey = `${cleanSenderId}_${cleanReceiverId}`;
    const nowMs = Date.now();
    const lastSentMs = chatPushCooldowns.get(cooldownKey) || 0;
    if (nowMs - lastSentMs < CHAT_PUSH_COOLDOWN_MS) {
      return res.status(200).json({ sent: false, skipped: true, reason: 'cooldown' });
    }

    const rawSa = process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '';
    if (!rawSa.trim()) {
      return res.status(503).json({
        sent: false,
        error: 'FIREBASE_SERVICE_ACCOUNT_JSON is not configured on push server',
      });
    }

    const serviceAccount = JSON.parse(rawSa);
    const projectId = serviceAccount.project_id || 'viybra-backup-6d378';
    const accessToken = await getGoogleAccessToken(serviceAccount);

    const dbBase = `projects/${projectId}/databases/(default)/documents`;
    const batchResp = await httpsJsonRequest(
      `https://firestore.googleapis.com/v1/${dbBase}:batchGet`,
      'POST',
      {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      JSON.stringify({
        documents: [
          `${dbBase}/users/${cleanSenderId}`,
          `${dbBase}/users/${cleanReceiverId}`,
        ],
      }),
    );

    if (batchResp.status < 200 || batchResp.status >= 300) {
      return res.status(batchResp.status).json({
        sent: false,
        error: 'Firestore batchGet failed',
        details: batchResp.body,
      });
    }

    let rows = [];
    try {
      rows = JSON.parse(batchResp.body || '[]');
    } catch {
      rows = [];
    }

    const docsById = {};
    for (const row of rows) {
      if (row?.found?.name && row?.found?.fields) {
        const uid = row.found.name.split('/').pop() || '';
        docsById[uid] = decodeFirestoreDocFields(row.found.fields);
      }
    }

    const sender = docsById[cleanSenderId];
    const receiver = docsById[cleanReceiverId];
    if (!sender || !receiver) {
      return res.status(404).json({ sent: false, error: 'User not found' });
    }

    if (isServerAccountSuspended(sender) || isServerAccountSuspended(receiver)) {
      return res.status(200).json({ sent: false, skipped: true, reason: 'suspended' });
    }

    const sNorm = normalizeServerGender(sender.gender);
    const sIsFemale = isServerFemaleOrHost(sender);
    const rNorm = normalizeServerGender(receiver.gender);
    const rIsFemale = isServerFemaleOrHost(receiver);

    const sGender = sIsFemale && sNorm !== 'male' ? 'female' : sNorm === 'male' && !sIsFemale ? 'male' : '';
    const rGender = rIsFemale && rNorm !== 'male' ? 'female' : rNorm === 'male' && !rIsFemale ? 'male' : '';

    const isOppositeGender =
      (sGender === 'male' && rGender === 'female') ||
      (sGender === 'female' && rGender === 'male');

    if (!isOppositeGender) {
      return res.status(200).json({ sent: false, skipped: true, reason: 'same_or_invalid_gender' });
    }

    const fcmToken = String(receiver.fcm_token || '').trim();
    if (!fcmToken) {
      return res.status(200).json({ sent: false, skipped: true, reason: 'missing_fcm_token' });
    }

    const senderName = String(
      sender.display_name || sender.name || sender.displayName || 'New Message',
    ).trim();

    let bodyText = 'Sent you a message';
    if (messageType === 'image') {
      bodyText = '📷 Sent a photo';
    } else if (messageType === 'audio') {
      bodyText = '🎤 Sent a voice message';
    } else if (typeof messageText === 'string' && messageText.trim().length > 0) {
      const cleaned = messageText.trim();
      bodyText = cleaned.length > 80 ? `${cleaned.slice(0, 77)}...` : cleaned;
    }

    const direction = sGender === 'male' ? 'male_to_female' : 'female_to_male';

    const fcmPayload = JSON.stringify({
      message: {
        token: fcmToken,
        notification: {
          title: senderName,
          body: bodyText,
        },
        android: {
          priority: 'high',
          notification: {
            channel_id: 'viybra_female_alerts',
            icon: 'ic_stat_viybra',
            color: '#000000',
            sound: 'default',
            default_vibrate_timings: true,
            tag: `chat_${cleanChatId}`,
          },
        },
        data: {
          direction,
          type: 'chat_message',
          chatId: cleanChatId,
          senderId: cleanSenderId,
          senderName,
          senderGender: sGender === 'female' ? 'Female' : 'Male',
          receiverId: cleanReceiverId,
          targetScreen: 'Chat',
          title: senderName,
          body: bodyText,
        },
      },
    });

    const fcmResp = await httpsJsonRequest(
      `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`,
      'POST',
      {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${accessToken}`,
      },
      fcmPayload,
    );

    if (fcmResp.status >= 200 && fcmResp.status < 300) {
      chatPushCooldowns.set(cooldownKey, nowMs);
      if (chatPushCooldowns.size > 1000) {
        const oldestKey = chatPushCooldowns.keys().next().value;
        if (oldestKey) chatPushCooldowns.delete(oldestKey);
      }
      return res.status(200).json({ sent: true, direction });
    }

    let isUnregistered = false;
    try {
      const errJson = JSON.parse(fcmResp.body || '{}');
      const details = errJson?.error?.details;
      if (Array.isArray(details)) {
        isUnregistered = details.some(d => d?.errorCode === 'UNREGISTERED');
      }
    } catch {}

    if (isUnregistered) {
      await httpsJsonRequest(
        `https://firestore.googleapis.com/v1/${dbBase}/users/${encodeURIComponent(cleanReceiverId)}?updateMask.fieldPaths=fcm_token`,
        'PATCH',
        {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        JSON.stringify({ fields: {} }),
      ).catch(() => {});
      return res.status(200).json({ sent: false, skipped: true, reason: 'invalid_token_cleared' });
    }

    return res.status(fcmResp.status).json({ sent: false, details: fcmResp.body });
  } catch (err) {
    console.error('[CHAT_PUSH_SERVER_ERROR]', err.message);
    return res.status(500).json({ sent: false, error: err.message });
  }
});

const os = require('os');
const { exec } = require('child_process');

let lastReversedCount = -1;
const reverseAllDevices = () => {
  exec('adb devices', (err, stdout) => {
    if (!err && stdout) {
      const lines = stdout.split('\n').map(l => l.trim()).filter(Boolean);
      let count = 0;
      for (const line of lines) {
        const parts = line.split(/\s+/);
        if (parts.length >= 2 && parts[1] === 'device') {
          const serial = parts[0];
          exec(`adb -s ${serial} reverse tcp:8080 tcp:8080`);
          exec(`adb -s ${serial} reverse tcp:8081 tcp:8081`);
          count++;
        }
      }
      if (count !== lastReversedCount) {
        lastReversedCount = count;
        if (count > 0) {
          console.log(`✅ [AUTO-REVERSE] Port 8080 & 8081 mapped on ${count} physical/emulator device(s).`);
        }
      }
    }
  });
};

app.listen(PORT, '0.0.0.0', () => {
  console.log(`=================================================`);
  console.log(`🚀 Agora Token Server running on port ${PORT}`);
  console.log(`   App ID: ${AGORA_APP_ID}`);
  console.log(`   App Cert: ${AGORA_APP_CERTIFICATE ? 'Configured ✅' : 'Not set ❌'}`);

  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`   LAN IP [${name}]: http://${net.address}:${PORT}/fetch-token`);
      }
    }
  }
  console.log(`=================================================`);

  if (!process.env.RENDER && process.env.NODE_ENV !== 'production') {
    reverseAllDevices();
    setInterval(reverseAllDevices, 10000);
  }
});