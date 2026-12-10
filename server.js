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
// Male -> Female Push Notification Relay (FCM HTTP v1 API, zero extra deps)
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

const getFcmAccessToken = async serviceAccount => {
  if (cachedFcmAccessToken && Date.now() < cachedFcmTokenExpiryMs - 60000) {
    return cachedFcmAccessToken;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const claimB64 = Buffer.from(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: 'https://www.googleapis.com/auth/firebase.messaging',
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

app.post('/send-push', async (req, res) => {
  try {
    const {
      token,
      type,
      direction,
      eventId,
      senderId,
      senderName,
      senderGender,
      receiverId,
      receiverGender,
      callType,
      title,
      body,
    } = req.body || {};

    // Strict Male -> Female rule: never send Female -> Male
    const sGender = String(senderGender || '').trim().toLowerCase();
    const rGender = String(receiverGender || '').trim().toLowerCase();
    if (direction !== 'male_to_female' || sGender !== 'male' || rGender !== 'female') {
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

    const fcmPayload = JSON.stringify({
      message: {
        token,
        notification: {
          title: String(title),
          body: String(body),
        },
        android: {
          priority: 'high',
          notification: {
            channel_id: 'viybra_female_alerts',
            sound: 'default',
            default_vibrate_timings: true,
          },
        },
        data: {
          direction: 'male_to_female',
          type: String(type || 'chat'),
          eventId: String(eventId || ''),
          senderId: String(senderId || ''),
          senderName: String(senderName || ''),
          receiverId: String(receiverId || ''),
          callType: String(callType || 'audio'),
          title: String(title),
          body: String(body),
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
  
  // Print all local IP addresses for easy device connection
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`   LAN IP [${name}]: http://${net.address}:${PORT}/fetch-token`);
      }
    }
  }
  console.log(`=================================================`);

  // Run ADB reverse only for local development (not on cloud hosts like Render)
  if (!process.env.RENDER && process.env.NODE_ENV !== 'production') {
    reverseAllDevices();
    setInterval(reverseAllDevices, 10000);
  }
});
