import dotenv from 'dotenv';
dotenv.config({ path: '.env.local' });
dotenv.config();
import express, { type NextFunction, type Request, type Response } from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { WebSocket, WebSocketServer } from 'ws';
import {
  authenticateToken,
  requireAuth,
  requireResponderOrAdmin,
  SESSION_COOKIE_NAME,
  type AuthContextUser,
  type AuthRequest,
} from './src/middleware/auth.ts';
import {
  acknowledgeOrUpdateIncident,
  authorizeDispatchAccess,
  createContact,
  createSosIncident,
  deleteContact,
  ensureSettings,
  formatSettingsDto,
  getAuthorizedOperationsState,
  getContactResponseContext,
  getShareLocationContext,
  getTrustedIncomingForContactUser,
  getUserBundle,
  loginEmailUser,
  normalizeAvailabilityStatus,
  normalizeContactCategory,
  normalizeContactDecision,
  normalizeContactTier,
  processDueEscalations,
  recordLocationUpdate,
  registerEmailUser,
  respondAsSignedInContact,
  respondByContactToken,
  sendTestSmsToContact,
  setIncidentStatusByCitizen,
  setMutualContactConsent,
  updateContact,
  updateContactLocationByToken,
  updateMyContactLocation,
  updateOperationsSettings,
  updateResponderLocation,
  updateSmsDeliveryByProviderSid,
  updateUserProfile,
  type ResponderActionStatus,
} from './src/db/queries.ts';
import { parseCookies, verifyTwilioSignature } from './src/lib/security.ts';
import { isSmsGatewayConfigured } from './src/lib/notifier.ts';
import { checkDatabaseConnection, getDatabaseConnectionInfo } from './src/db/index.ts';
import { EscalationWorker } from './src/lib/escalation-worker.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env['PORT'] || 3000);
const IS_PRODUCTION = process.env['NODE_ENV'] === 'production';

interface AuthedSocket {
  ws: WebSocket;
  user: AuthContextUser;
}

const clients = new Set<AuthedSocket>();

function sendJson(ws: WebSocket, payload: Record<string, unknown>) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function broadcastScoped(
  payload: Record<string, unknown>,
  ownerProfileId?: number | null,
  extraProfileIds: number[] = [],
) {
  const extraSet = new Set(extraProfileIds);
  for (const client of clients) {
    if (client.ws.readyState !== WebSocket.OPEN) continue;
    const isStaff = client.user.role === 'responder' || client.user.role === 'admin';
    const isOwner = typeof ownerProfileId === 'number' && client.user.profileId === ownerProfileId;
    const isExtra = extraSet.has(client.user.profileId);
    if (isStaff || isOwner || isExtra) {
      sendJson(client.ws, payload);
    }
  }
}

function broadcastAllAuthed(payload: Record<string, unknown>) {
  for (const client of clients) {
    if (client.ws.readyState === WebSocket.OPEN) {
      sendJson(client.ws, payload);
    }
  }
}

function isValidCoordinate(val: unknown, min: number, max: number): val is number {
  return typeof val === 'number' && Number.isFinite(val) && val >= min && val <= max;
}

function isSecureRequest(req: Request): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0]?.trim().toLowerCase() === 'https') {
    return true;
  }
  return req.secure || req.protocol === 'https';
}

function getAppBaseUrl(req: Request): string {
  const envAppUrl = process.env['APP_URL']?.trim();
  if (envAppUrl) return envAppUrl.replace(/\/$/, '');
  const proto = isSecureRequest(req) ? 'https' : 'http';
  const host = req.get('host') || `localhost:${PORT}`;
  return `${proto}://${host}`;
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const secure = isSecureRequest(req);
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure,
    sameSite: secure ? 'none' : 'lax',
    path: '/',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

function clearSessionCookie(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure,
    sameSite: secure ? 'none' : 'lax',
    path: '/',
  });
}

function enforceCookieMutationOrigin(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }
  if (req.path.startsWith('/api/webhooks/')) {
    next();
    return;
  }
  const hasBearer = Boolean(req.headers.authorization?.startsWith('Bearer '));
  const hasCookie = Boolean(parseCookies(req.headers.cookie)[SESSION_COOKIE_NAME]);
  if (!hasBearer && hasCookie) {
    const origin = req.headers.origin;
    if (origin) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        const reqHost = (req.get('x-forwarded-host') || req.get('host') || '').split(',')[0]?.trim().toLowerCase();
        if (reqHost && originHost !== reqHost) {
          res.status(403).json({ error: 'Cross-origin cookie mutation blocked' });
          return;
        }
      } catch {
        res.status(403).json({ error: 'Invalid request origin' });
        return;
      }
    }
  }
  next();
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(enforceCookieMutationOrigin);

  app.get('/api/health', async (_req, res) => {
    const dbStatus = await checkDatabaseConnection();
    res.json({
      ok: true,
      database: dbStatus.ok ? 'connected' : 'unavailable',
      ...(dbStatus.ok ? {} : { databaseErrorCode: dbStatus.code || 'UNAVAILABLE' }),
    });
  });

  app.get('/api/public-config', async (_req, res) => {
    try {
      const row = await ensureSettings();
      res.json({
        settings: formatSettingsDto(row),
        smsGatewayConfigured: isSmsGatewayConfigured(),
      });
    } catch (error) {
      console.error('GET /api/public-config error:', error);
      res.status(500).json({ error: 'Failed to load SafeReach configuration' });
    }
  });

  // Email + Password Auth
  app.post('/api/auth/register', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const email = typeof body['email'] === 'string' ? body['email'] : '';
      const password = typeof body['password'] === 'string' ? body['password'] : '';
      const fullName = typeof body['fullName'] === 'string' ? body['fullName'] : '';
      const countryCode = typeof body['countryCode'] === 'string' ? body['countryCode'] : '+1';
      const phone = typeof body['phone'] === 'string' ? body['phone'] : '';

      const { profile, token } = await registerEmailUser({
        email,
        password,
        fullName,
        countryCode,
        phone,
      });

      setSessionCookie(req, res, token);
      const bundle = await getUserBundle(profile.id);
      res.status(201).json({ token, ...bundle });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Registration failed';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const email = typeof body['email'] === 'string' ? body['email'] : '';
      const password = typeof body['password'] === 'string' ? body['password'] : '';

      const { profile, token } = await loginEmailUser({ email, password });
      setSessionCookie(req, res, token);
      const bundle = await getUserBundle(profile.id);
      res.json({ token, ...bundle });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Invalid credentials';
      res.status(401).json({ error: message });
    }
  });

  app.post('/api/auth/logout', (req, res) => {
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  // Citizen private account bundle (supports optional ?lat=&lng= for live km distances)
  app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rawLat = req.query['lat'];
      const rawLng = req.query['lng'];
      const lat = typeof rawLat === 'string' && rawLat.trim() !== '' ? Number(rawLat) : NaN;
      const lng = typeof rawLng === 'string' && rawLng.trim() !== '' ? Number(rawLng) : NaN;
      const refCoords =
        isValidCoordinate(lat, -90, 90) && isValidCoordinate(lng, -180, 180)
          ? { latitude: lat, longitude: lng }
          : null;

      const bundle = await getUserBundle(req.user!.profileId, refCoords);
      res.json(bundle);
    } catch (error: unknown) {
      console.error('GET /api/me error:', error);
      res.status(500).json({ error: 'Failed to load profile' });
    }
  });

  app.get('/api/me/trusted-alerts', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incoming = await getTrustedIncomingForContactUser(req.user!.profileId);
      res.json(incoming);
    } catch (error: unknown) {
      console.error('GET /api/me/trusted-alerts error:', error);
      res.status(500).json({ error: 'Failed to load trusted contact alerts' });
    }
  });

  app.put('/api/me/location-sharing', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const consentGranted = body['consentGranted'] === true;
      const availabilityStatus = normalizeAvailabilityStatus(body['availabilityStatus']);
      const lat = body['latitude'];
      const lng = body['longitude'];
      const hasCoords = isValidCoordinate(lat, -90, 90) && isValidCoordinate(lng, -180, 180);

      if (consentGranted && lat !== undefined && lat !== null && !hasCoords) {
        res.status(400).json({ error: 'Invalid GPS coordinates provided.' });
        return;
      }

      const accuracyMeters =
        typeof body['accuracyMeters'] === 'number' && Number.isFinite(body['accuracyMeters'])
          ? body['accuracyMeters']
          : null;

      const result = await updateMyContactLocation({
        profileId: req.user!.profileId,
        consentGranted,
        availabilityStatus,
        latitude: consentGranted && hasCoords ? (lat as number) : null,
        longitude: consentGranted && hasCoords ? (lng as number) : null,
        accuracyMeters,
      });

      if (result.ownerProfileIds.length > 0) {
        broadcastScoped(
          { type: 'contact:location_updated', contactUserId: req.user!.profileId },
          null,
          result.ownerProfileIds,
        );
      }

      res.json({ myLocationSharing: result.myLocationSharing });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : 'Failed to update contact location sharing';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/me/trusted-by/:contactId/consent', requireAuth, async (req: AuthRequest, res) => {
    try {
      const contactId = Number(req.params['contactId']);
      if (!Number.isInteger(contactId) || contactId <= 0) {
        res.status(400).json({ error: 'Invalid contact link ID' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body['consentGranted'] !== 'boolean') {
        res.status(400).json({ error: 'Explicit boolean consentGranted is required.' });
        return;
      }

      const updated = await setMutualContactConsent({
        contactUserId: req.user!.profileId,
        contactId,
        consentGranted: body['consentGranted'],
      });

      if (!updated) {
        res.status(404).json({ error: 'Trusted contact link not found or access denied.' });
        return;
      }

      broadcastScoped(
        { type: 'contact:location_updated', contactId: updated.id },
        updated.userId,
      );

      res.json({
        contactId: updated.id,
        locationConsentGranted: updated.locationConsentGranted,
        consentGrantedAt: updated.consentGrantedAt ? updated.consentGrantedAt.toISOString() : null,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update consent';
      res.status(400).json({ error: message });
    }
  });

  app.put('/api/me/profile', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const profile = await updateUserProfile(req.user!.profileId, {
        fullName: typeof body['fullName'] === 'string' ? body['fullName'] : undefined,
        countryCode: typeof body['countryCode'] === 'string' ? body['countryCode'] : undefined,
        phone: typeof body['phone'] === 'string' ? body['phone'] : undefined,
        bloodType: typeof body['bloodType'] === 'string' ? body['bloodType'] : undefined,
        homeCity: typeof body['homeCity'] === 'string' ? body['homeCity'] : undefined,
        medicalNotes: typeof body['medicalNotes'] === 'string' ? body['medicalNotes'] : undefined,
      });
      if (!profile) {
        res.status(404).json({ error: 'Profile not found' });
        return;
      }
      res.json({ profile });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update profile';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/me/contacts', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const name = typeof body['name'] === 'string' ? body['name'].trim() : '';
      const phone = typeof body['phone'] === 'string' ? body['phone'].trim() : '';
      const contactEmail =
        typeof body['contactEmail'] === 'string' ? body['contactEmail'].trim() : '';
      const relationship = typeof body['relationship'] === 'string' ? body['relationship'].trim() : '';
      const rawTier = normalizeContactTier(body['tier']);
      const rawCat = body['category'];
      const hasValidCategory =
        rawCat === 'Family' || rawCat === 'NearbyTrusted' || rawCat === 'Backup';

      if (!name || !phone || !relationship || (!rawTier && !hasValidCategory)) {
        res.status(400).json({
          error:
            'Contact name, valid phone number, relationship, and category (Family, NearbyTrusted, Backup) are required.',
        });
        return;
      }

      const category = normalizeContactCategory(rawCat, rawTier);
      const contact = await createContact(req.user!.profileId, {
        name,
        phone,
        contactEmail,
        relationship,
        tier: rawTier ?? undefined,
        category,
      });
      res.status(201).json({ contact });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to save contact';
      res.status(400).json({ error: message });
    }
  });

  app.patch('/api/me/contacts/:id', requireAuth, async (req: AuthRequest, res) => {
    try {
      const contactId = Number(req.params['id']);
      if (!Number.isInteger(contactId) || contactId <= 0) {
        res.status(400).json({ error: 'Invalid contact ID' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const tier = normalizeContactTier(body['tier']) ?? undefined;
      const rawCat = body['category'];
      const category =
        rawCat === 'Family' || rawCat === 'NearbyTrusted' || rawCat === 'Backup'
          ? rawCat
          : undefined;

      const updated = await updateContact(req.user!.profileId, contactId, {
        name: typeof body['name'] === 'string' ? body['name'] : undefined,
        phone: typeof body['phone'] === 'string' ? body['phone'] : undefined,
        contactEmail: typeof body['contactEmail'] === 'string' ? body['contactEmail'] : undefined,
        relationship: typeof body['relationship'] === 'string' ? body['relationship'] : undefined,
        tier,
        category,
      });
      if (!updated) {
        res.status(404).json({ error: 'Contact not found or access denied' });
        return;
      }
      res.json({ contact: updated });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update contact';
      res.status(400).json({ error: message });
    }
  });

  app.delete('/api/me/contacts/:id', requireAuth, async (req: AuthRequest, res) => {
    try {
      const contactId = Number(req.params['id']);
      if (!Number.isInteger(contactId) || contactId <= 0) {
        res.status(400).json({ error: 'Invalid contact ID' });
        return;
      }

      const ok = await deleteContact(req.user!.profileId, contactId);
      if (!ok) {
        res.status(404).json({ error: 'Contact not found or access denied' });
        return;
      }
      res.json({ deleted: true });
    } catch (error: unknown) {
      console.error('DELETE /api/me/contacts/:id error:', error);
      res.status(500).json({ error: 'Failed to delete contact' });
    }
  });

  app.post('/api/me/contacts/:id/test-sms', requireAuth, async (req: AuthRequest, res) => {
    try {
      const contactId = Number(req.params['id']);
      if (!Number.isInteger(contactId) || contactId <= 0) {
        res.status(400).json({ error: 'Invalid contact ID' });
        return;
      }

      const result = await sendTestSmsToContact({
        profileId: req.user!.profileId,
        contactId,
        appBaseUrl: getAppBaseUrl(req),
      });

      if (!result) {
        res.status(404).json({ error: 'Contact not found or access denied' });
        return;
      }

      res.json(result);
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to send test SMS';
      console.error('POST /api/me/contacts/:id/test-sms error:', error);
      res.status(400).json({ error: message });
    }
  });

  // Public Tokenized Contact Location Consent & Live GPS Sharing (Second-Device Support)
  app.get('/api/share-location/:token', async (req, res) => {
    try {
      const token = typeof req.params['token'] === 'string' ? req.params['token'] : '';
      const context = await getShareLocationContext(token);
      if (!context) {
        res.status(404).json({ error: 'Location sharing link is invalid or expired.' });
        return;
      }
      res.json(context);
    } catch (error) {
      console.error('GET /api/share-location/:token error:', error);
      res.status(500).json({ error: 'Failed to load location sharing invite' });
    }
  });

  app.post('/api/share-location/:token', async (req, res) => {
    try {
      const token = typeof req.params['token'] === 'string' ? req.params['token'] : '';
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body['consentGranted'] !== 'boolean') {
        res.status(400).json({ error: 'Explicit boolean consentGranted is required.' });
        return;
      }
      const consentGranted = body['consentGranted'];
      const availabilityStatus = normalizeAvailabilityStatus(body['availabilityStatus']);
      const lat = body['latitude'];
      const lng = body['longitude'];
      const hasCoords = isValidCoordinate(lat, -90, 90) && isValidCoordinate(lng, -180, 180);

      if (consentGranted && lat !== undefined && lat !== null && !hasCoords) {
        res.status(400).json({ error: 'Valid GPS latitude and longitude are required.' });
        return;
      }

      const accuracyMeters =
        typeof body['accuracyMeters'] === 'number' && Number.isFinite(body['accuracyMeters'])
          ? body['accuracyMeters']
          : null;

      const result = await updateContactLocationByToken({
        rawToken: token,
        consentGranted,
        availabilityStatus,
        latitude: consentGranted && hasCoords ? (lat as number) : null,
        longitude: consentGranted && hasCoords ? (lng as number) : null,
        accuracyMeters,
      });

      broadcastScoped(
        { type: 'contact:location_updated', contactId: result.context.contactId },
        result.ownerProfileId,
      );

      res.json(result.context);
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update shared location';
      res.status(400).json({ error: message });
    }
  });

  // Citizen SOS Creation, GPS Stream Updates, and Citizen Resolve/Cancel
  app.post('/api/incidents/sos', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const latitude = body['latitude'];
      const longitude = body['longitude'];
      if (!isValidCoordinate(latitude, -90, 90) || !isValidCoordinate(longitude, -180, 180)) {
        res.status(400).json({
          error: 'Valid GPS coordinates (latitude and longitude) are required to dispatch an SOS.',
        });
        return;
      }

      const accuracyMeters =
        typeof body['accuracyMeters'] === 'number' && Number.isFinite(body['accuracyMeters'])
          ? body['accuracyMeters']
          : null;
      const batteryLevel =
        typeof body['batteryLevel'] === 'number' && Number.isFinite(body['batteryLevel'])
          ? Math.round(body['batteryLevel'])
          : null;
      const batteryCharging =
        typeof body['batteryCharging'] === 'boolean' ? body['batteryCharging'] : null;
      const locationLabel =
        typeof body['locationLabel'] === 'string' ? body['locationLabel'] : undefined;

      const result = await createSosIncident({
        profileId: req.user!.profileId,
        latitude,
        longitude,
        accuracyMeters,
        batteryLevel,
        batteryCharging,
        locationLabel,
        appBaseUrl: getAppBaseUrl(req),
      });

      broadcastScoped(
        {
          type: 'incident:created',
          incident: result.incident,
        },
        req.user!.profileId,
        result.notifiedContactUserIds,
      );

      res.status(result.createdNew ? 201 : 200).json({
        incident: result.incident,
        createdNew: result.createdNew,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to create SOS alert';
      res.status(400).json({ error: message });
    }
  });

  // Public Tokenized Emergency Contact Response (Accept or Decline)
  app.get('/api/respond/:token', async (req, res) => {
    try {
      const token = typeof req.params['token'] === 'string' ? req.params['token'] : '';
      const context = await getContactResponseContext(token);
      if (!context) {
        res.status(404).json({ error: 'Invalid or expired emergency response link.' });
        return;
      }
      res.json(context);
    } catch (error) {
      console.error('GET /api/respond/:token error:', error);
      res.status(500).json({ error: 'Failed to load emergency alert details' });
    }
  });

  app.post('/api/respond/:token/acknowledge', async (req, res) => {
    try {
      const token = typeof req.params['token'] === 'string' ? req.params['token'] : '';
      const body = (req.body ?? {}) as Record<string, unknown>;
      const note = typeof body['note'] === 'string' ? body['note'] : '';
      const parsedDecision = body['decision'] ? normalizeContactDecision(body['decision']) : 'ACCEPT';
      if (!parsedDecision) {
        res.status(400).json({ error: 'decision must be ACCEPT or DECLINE' });
        return;
      }

      const result = await respondByContactToken(
        token,
        parsedDecision,
        note,
        getAppBaseUrl(req),
      );

      broadcastScoped(
        {
          type: parsedDecision === 'ACCEPT' ? 'incident:acknowledged' : 'incident:updated',
          incident: result.incident,
        },
        result.ownerProfileId,
        result.escalatedBackupUserIds,
      );

      res.json({
        contactAck: result.contactAck,
        incident: result.incident,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to record response';
      res.status(400).json({ error: message });
    }
  });

  // Signed-in Contact Accept or Decline directly from their SafeReach app
  app.post('/api/incidents/:id/contact-respond', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incidentId = Number(req.params['id']);
      if (!Number.isInteger(incidentId) || incidentId <= 0) {
        res.status(400).json({ error: 'Invalid incident ID' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const decision = normalizeContactDecision(body['decision']);
      if (!decision) {
        res.status(400).json({ error: 'decision must be ACCEPT or DECLINE' });
        return;
      }
      const note = typeof body['note'] === 'string' ? body['note'] : '';

      const result = await respondAsSignedInContact({
        contactUserId: req.user!.profileId,
        incidentId,
        decision,
        note,
        appBaseUrl: getAppBaseUrl(req),
      });

      broadcastScoped(
        {
          type: decision === 'ACCEPT' ? 'incident:acknowledged' : 'incident:updated',
          incident: result.incident,
        },
        result.ownerProfileId,
        [req.user!.profileId, ...result.escalatedBackupUserIds],
      );

      res.json({ incident: result.incident });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to record response';
      res.status(403).json({ error: message });
    }
  });

  // Real Twilio SMS Delivery Status Callback Webhook
  app.post('/api/webhooks/twilio/status', async (req, res) => {
    try {
      const authToken = process.env['TWILIO_AUTH_TOKEN']?.trim();
      if (authToken) {
        const signature = req.headers['x-twilio-signature'];
        const sigStr = typeof signature === 'string' ? signature : '';
        const base = getAppBaseUrl(req);
        const fullUrl = `${base}${req.originalUrl}`;
        const rawBody = (req.body ?? {}) as Record<string, unknown>;
        const strParams: Record<string, string> = {};
        for (const [k, v] of Object.entries(rawBody)) {
          strParams[k] = typeof v === 'string' ? v : String(v ?? '');
        }
        const ok = verifyTwilioSignature({
          authToken,
          signature: sigStr,
          url: fullUrl,
          bodyParams: strParams,
        });
        if (!ok) {
          res.status(403).send('Invalid Twilio signature');
          return;
        }
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const messageSid =
        typeof body['MessageSid'] === 'string'
          ? body['MessageSid']
          : typeof body['SmsSid'] === 'string'
            ? body['SmsSid']
            : '';
      const providerStatus =
        typeof body['MessageStatus'] === 'string'
          ? body['MessageStatus']
          : typeof body['SmsStatus'] === 'string'
            ? body['SmsStatus']
            : '';
      const errorMessage =
        typeof body['ErrorMessage'] === 'string'
          ? body['ErrorMessage']
          : typeof body['ErrorCode'] === 'string'
            ? `Error ${body['ErrorCode']}`
            : '';

      if (messageSid && providerStatus) {
        const updated = await updateSmsDeliveryByProviderSid({
          messageSid,
          providerStatus,
          errorMessage,
        });
        if (updated) {
          broadcastScoped(
            {
              type: 'sms:status',
              incidentId: updated.incidentId,
            },
            updated.ownerProfileId,
          );
        }
      }
      res.status(200).send('OK');
    } catch (error) {
      console.error('Twilio webhook error:', error);
      res.status(500).send('Error');
    }
  });

  app.post('/api/incidents/:id/location', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incidentId = Number(req.params['id']);
      if (!Number.isInteger(incidentId) || incidentId <= 0) {
        res.status(400).json({ error: 'Invalid incident ID' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const latitude = body['latitude'];
      const longitude = body['longitude'];
      if (!isValidCoordinate(latitude, -90, 90) || !isValidCoordinate(longitude, -180, 180)) {
        res.status(400).json({ error: 'Valid GPS latitude and longitude are required' });
        return;
      }

      const updated = await recordLocationUpdate({
        profileId: req.user!.profileId,
        incidentId,
        latitude,
        longitude,
        accuracyMeters:
          typeof body['accuracyMeters'] === 'number' && Number.isFinite(body['accuracyMeters'])
            ? body['accuracyMeters']
            : null,
        batteryLevel:
          typeof body['batteryLevel'] === 'number' && Number.isFinite(body['batteryLevel'])
            ? Math.round(body['batteryLevel'])
            : null,
        batteryCharging:
          typeof body['batteryCharging'] === 'boolean' ? body['batteryCharging'] : null,
        speed:
          typeof body['speed'] === 'number' && Number.isFinite(body['speed'])
            ? body['speed']
            : null,
        heading:
          typeof body['heading'] === 'number' && Number.isFinite(body['heading'])
            ? body['heading']
            : null,
      });

      broadcastScoped(
        {
          type: 'incident:location',
          incident: updated.incident,
        },
        req.user!.profileId,
        updated.notifiedContactUserIds,
      );

      res.json({ incident: updated.incident });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update location';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/incidents/:id/status', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incidentId = Number(req.params['id']);
      if (!Number.isInteger(incidentId) || incidentId <= 0) {
        res.status(400).json({ error: 'Invalid incident ID' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const status = body['status'];
      if (status !== 'Resolved' && status !== 'Cancelled') {
        res.status(400).json({ error: 'Citizen status must be Resolved or Cancelled' });
        return;
      }

      const updated = await setIncidentStatusByCitizen({
        profileId: req.user!.profileId,
        incidentId,
        status,
      });

      if (!updated) {
        res.status(404).json({ error: 'Incident not found or access denied' });
        return;
      }

      broadcastScoped(
        {
          type: 'incident:updated',
          incident: updated.incident,
        },
        req.user!.profileId,
        updated.notifiedContactUserIds,
      );

      res.json({ incident: updated.incident });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update incident status';
      res.status(400).json({ error: message });
    }
  });

  // Authorized Responder & Admin Console Endpoints
  app.post('/api/dispatch/authorize', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const passcode = typeof body['passcode'] === 'string' ? body['passcode'] : '';
      const targetRole = body['targetRole'] === 'admin' ? 'admin' : 'responder';
      const unitCode = typeof body['unitCode'] === 'string' ? body['unitCode'] : '';
      const officerName = typeof body['officerName'] === 'string' ? body['officerName'] : '';

      const result = await authorizeDispatchAccess({
        profileId: req.user!.profileId,
        passcode,
        targetRole,
        unitCode,
        officerName,
      });

      for (const client of clients) {
        if (client.user.profileId === req.user!.profileId) {
          client.user.role = result.profile.role;
        }
      }

      res.json(result);
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Dispatch authorization failed';
      res.status(403).json({ error: message });
    }
  });

  app.get('/api/operations', requireAuth, requireResponderOrAdmin, async (_req: AuthRequest, res) => {
    try {
      const ops = await getAuthorizedOperationsState();
      res.json(ops);
    } catch (error: unknown) {
      console.error('GET /api/operations error:', error);
      res.status(500).json({ error: 'Failed to load operations dashboard' });
    }
  });

  app.put(
    '/api/operations/settings',
    requireAuth,
    requireResponderOrAdmin,
    async (req: AuthRequest, res) => {
      try {
        const body = (req.body ?? {}) as Record<string, unknown>;
        const sosCountdownSeconds = Number(body['sosCountdownSeconds']);
        const escalationTimeoutSeconds = Number(body['escalationTimeoutSeconds']);
        const clusterRadiusMeters = Number(body['clusterRadiusMeters']);
        const nearbyRadiusKm =
          body['nearbyRadiusKm'] !== undefined ? Number(body['nearbyRadiusKm']) : 5;

        if (
          !Number.isInteger(sosCountdownSeconds) ||
          sosCountdownSeconds < 3 ||
          sosCountdownSeconds > 15 ||
          !Number.isInteger(escalationTimeoutSeconds) ||
          escalationTimeoutSeconds < 5 ||
          escalationTimeoutSeconds > 300 ||
          !Number.isInteger(clusterRadiusMeters) ||
          clusterRadiusMeters < 50 ||
          clusterRadiusMeters > 2000 ||
          !Number.isFinite(nearbyRadiusKm) ||
          nearbyRadiusKm < 1 ||
          nearbyRadiusKm > 50
        ) {
          res.status(400).json({ error: 'Configuration thresholds are out of allowed range.' });
          return;
        }

        const settings = await updateOperationsSettings({
          sosCountdownSeconds,
          escalationTimeoutSeconds,
          clusterRadiusMeters,
          nearbyRadiusKm,
        });

        broadcastAllAuthed({ type: 'settings:updated', settings });
        res.json({ settings });
      } catch (error: unknown) {
        console.error('PUT /api/operations/settings error:', error);
        res.status(500).json({ error: 'Failed to save operations settings' });
      }
    },
  );

  app.post(
    '/api/incidents/:id/acknowledge',
    requireAuth,
    requireResponderOrAdmin,
    async (req: AuthRequest, res) => {
      try {
        const incidentId = Number(req.params['id']);
        if (!Number.isInteger(incidentId) || incidentId <= 0) {
          res.status(400).json({ error: 'Invalid incident ID' });
          return;
        }

        const body = (req.body ?? {}) as Record<string, unknown>;
        const actionStatus = body['actionStatus'];
        const validActions: ResponderActionStatus[] = ['Acknowledged', 'En Route', 'Resolved'];
        if (!validActions.includes(actionStatus as ResponderActionStatus)) {
          res.status(400).json({
            error: 'actionStatus must be Acknowledged, En Route, or Resolved',
          });
          return;
        }

        const updated = await acknowledgeOrUpdateIncident({
          responderProfileId: req.user!.profileId,
          incidentId,
          actionStatus: actionStatus as ResponderActionStatus,
        });

        if (!updated) {
          res.status(404).json({ error: 'Incident not found' });
          return;
        }

        broadcastScoped(
          {
            type: 'incident:acknowledged',
            incident: updated.incident,
          },
          updated.incident.userId,
          updated.notifiedContactUserIds,
        );

        res.json({ incident: updated.incident });
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : 'Failed to acknowledge incident';
        res.status(400).json({ error: message });
      }
    },
  );

  app.put(
    '/api/responder/location',
    requireAuth,
    requireResponderOrAdmin,
    async (req: AuthRequest, res) => {
      try {
        const body = (req.body ?? {}) as Record<string, unknown>;
        const shareLocation = body['shareLocation'] === true;
        const latitude = body['latitude'];
        const longitude = body['longitude'];

        if (
          shareLocation &&
          (!isValidCoordinate(latitude, -90, 90) || !isValidCoordinate(longitude, -180, 180))
        ) {
          res.status(400).json({
            error: 'Valid GPS coordinates are required when responder location sharing is enabled.',
          });
          return;
        }

        const responder = await updateResponderLocation({
          profileId: req.user!.profileId,
          shareLocation,
          latitude: shareLocation ? (latitude as number) : null,
          longitude: shareLocation ? (longitude as number) : null,
        });

        broadcastAllAuthed({
          type: 'responder:location',
          responder,
        });

        res.json({ responder });
      } catch (error: unknown) {
        const message =
          error instanceof Error ? error.message : 'Failed to update responder location';
        res.status(400).json({ error: message });
      }
    },
  );

  if (!IS_PRODUCTION) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', (request, socket, head) => {
    const pathname = new URL(request.url || '/', 'http://localhost').pathname;
    if (pathname === '/ws') {
      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    } else {
      socket.destroy();
    }
  });

  wss.on('connection', async (ws, request) => {
    let clientRecord: AuthedSocket | null = null;

    const cookieToken = parseCookies(request.headers.cookie)[SESSION_COOKIE_NAME];
    if (cookieToken) {
      const cookieUser = await authenticateToken(cookieToken);
      if (cookieUser && ws.readyState === WebSocket.OPEN) {
        clientRecord = { ws, user: cookieUser };
        clients.add(clientRecord);
        sendJson(ws, { type: 'auth:ok', profileId: cookieUser.profileId, role: cookieUser.role });
      }
    }

    const authTimeout = setTimeout(() => {
      if (!clientRecord && ws.readyState === WebSocket.OPEN) {
        ws.close(4001, 'Authentication required');
      }
    }, 10000);

    ws.on('message', async (raw) => {
      try {
        const parsed = JSON.parse(raw.toString()) as { type?: string; token?: string };
        if (parsed.type === 'auth' && typeof parsed.token === 'string') {
          const candidateToken =
            parsed.token === 'cookie' ? cookieToken || '' : parsed.token;
          const user = await authenticateToken(candidateToken);
          if (!user) {
            sendJson(ws, { type: 'auth:error', error: 'Invalid session token' });
            ws.close(4003, 'Invalid session');
            return;
          }
          clearTimeout(authTimeout);
          if (clientRecord) {
            clients.delete(clientRecord);
          }
          clientRecord = { ws, user };
          clients.add(clientRecord);
          sendJson(ws, { type: 'auth:ok', profileId: user.profileId, role: user.role });
        }
      } catch {
        // Ignore malformed client frames
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimeout);
      if (clientRecord) {
        clients.delete(clientRecord);
      }
    });
  });

  const dbInfo = getDatabaseConnectionInfo();
  const initialDb = await checkDatabaseConnection();
  if (initialDb.ok) {
    console.log(
      `[DB] Connected to PostgreSQL (${dbInfo.host}:${dbInfo.port}, db=${dbInfo.database}, user=${dbInfo.user}).`,
    );
  } else {
    console.error(
      `[DB] PostgreSQL unavailable (${dbInfo.host}:${dbInfo.port}, db=${dbInfo.database}, user=${dbInfo.user}, configured=${dbInfo.configured}): ${initialDb.code || ''} ${initialDb.message || ''}`.trim(),
    );
  }

  const escalationWorker = new EscalationWorker({
    baseIntervalMs: 1000,
    maxBackoffMs: 30000,
    runTick: async () => {
      const escalated = await processDueEscalations(process.env['APP_URL']?.trim());
      for (const item of escalated) {
        broadcastScoped(
          {
            type: 'incident:escalated',
            incidentId: item.incidentId,
            incidentCode: item.incidentCode,
          },
          item.ownerProfileId,
          item.notifiedContactUserIds,
        );
      }
    },
  });
  escalationWorker.start();

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`SafeReach server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
